//! The guards of the administration interface on PostgreSQL: the ports'
//! contracts, row-level security, two servers claiming one key and taking
//! one lock at once, a kept answer sealed, and the cleanup. See
//! `docs/architecture/contexts/tenant.md`, "Guards of the administration
//! interface".

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    Database, ExpiredKind, ExpiredRowCleanup, PgIdempotencyStore, PgResourceLocks,
};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::sealing::testing::FakeSecretBox;
use hodor_kernel::{Secret, TenantContext, TenantId, Timestamp, UserId};
use hodor_tenant::api::{Claim, IdempotencyKey, InterfaceGuardPorts, InterfaceGuards, KeptAnswer};
use hodor_tenant::testing::{run_idempotency_contract, run_lock_contract};
use std::sync::Arc;
use time::Duration;

fn moment() -> Timestamp {
    Timestamp::from_unix_timestamp(1_800_000_000).expect("moment")
}

fn guards(database: &Database, clock: Arc<FixedClock>) -> InterfaceGuards {
    InterfaceGuards::new(InterfaceGuardPorts {
        units_of_work: Arc::new(database.clone()),
        keys: Arc::new(PgIdempotencyStore),
        locks: Arc::new(PgResourceLocks),
        secrets: Some(Arc::new(FakeSecretBox)),
        digest: Arc::new(FakeDigest),
        clock,
    })
}

#[tokio::test]
async fn the_postgres_keys_and_locks_pass_their_contracts() {
    let database = TestDatabase::start().await;
    run_idempotency_contract(database.app(), &PgIdempotencyStore).await;
    run_lock_contract(database.app(), &PgResourceLocks).await;
}

#[tokio::test]
async fn a_tenant_sees_only_its_own_keys_and_locks() {
    let database = TestDatabase::start().await;
    let clock = Arc::new(FixedClock::at(moment()));
    let guards = guards(database.app(), clock);
    let acme = TenantContext::assume(TenantId::generate());
    let globex = TenantContext::assume(TenantId::generate());
    let caller = UserId::generate();
    let key = IdempotencyKey::parse("shared-value").expect("key");
    let request = guards.fingerprint("POST", "/users", b"{}");
    let Claim::Claimed(claim) = guards
        .claim(&acme, caller, &key, request)
        .await
        .expect("claim")
    else {
        panic!("claimed");
    };
    guards
        .keep(
            &acme,
            claim,
            &KeptAnswer {
                status: 201,
                location: None,
                body: b"{\"secret\":\"acme's\"}".to_vec(),
            },
        )
        .await
        .expect("kept");
    let _lock = guards
        .lock(&acme, "/users/1")
        .await
        .expect("lock")
        .expect("taken");

    // Under row-level security, Globex sees none of Acme's rows.
    let mut transaction = database.app().begin(&globex).await.expect("begin");
    let keys: i64 = sqlx::query_scalar("SELECT count(*) FROM tenant.idempotency_key")
        .fetch_one(transaction.connection())
        .await
        .expect("keys");
    let locks: i64 = sqlx::query_scalar("SELECT count(*) FROM tenant.resource_lock")
        .fetch_one(transaction.connection())
        .await
        .expect("locks");
    assert_eq!((keys, locks), (0, 0));
    // Nor can it write a row of Acme's.
    let written = sqlx::query(
        "INSERT INTO tenant.resource_lock (tenant_id, resource, holder, expires_at)
         VALUES ($1, '/users/2', $2, $3)",
    )
    .bind(acme.tenant_id().as_uuid())
    .bind(caller.as_uuid())
    .bind(moment())
    .execute(transaction.connection())
    .await;
    assert!(written.is_err(), "a row of another tenant is refused");
    drop(transaction);

    // The same caller and key in Globex is a key of its own, and Globex
    // locks the same path for itself.
    assert!(matches!(
        guards
            .claim(&globex, caller, &key, request)
            .await
            .expect("globex"),
        Claim::Claimed(_)
    ));
    assert!(
        guards
            .lock(&globex, "/users/1")
            .await
            .expect("lock")
            .is_some()
    );

    // What is stored is sealed: the body is not in the row.
    let mut transaction = database.app().begin(&acme).await.expect("begin");
    let stored: Vec<u8> = sqlx::query_scalar("SELECT sealed_answer FROM tenant.idempotency_key")
        .fetch_one(transaction.connection())
        .await
        .expect("stored");
    assert!(
        !stored.windows(5).any(|window| window == b"acme'"),
        "the answer is sealed"
    );
    drop(transaction);
    assert!(matches!(
        guards
            .claim(&acme, caller, &key, request)
            .await
            .expect("repeat"),
        Claim::Answered(KeptAnswer { status: 201, .. })
    ));
}

#[tokio::test]
async fn two_servers_claiming_one_key_at_once_give_it_to_one() {
    let database = TestDatabase::start().await;
    let url = Secret::from(database.app_url().to_owned());
    let first = Database::connect(&url, 5).await.expect("first server");
    let second = Database::connect(&url, 5).await.expect("second server");
    let tenant = TenantContext::assume(TenantId::generate());
    let caller = UserId::generate();
    let clock = Arc::new(FixedClock::at(moment()));

    let mut tasks = Vec::new();
    for round in 0..10 {
        let server = if round % 2 == 0 { &first } else { &second };
        let guards = guards(server, clock.clone());
        let tenant = tenant.clone();
        tasks.push(tokio::spawn(async move {
            let key = IdempotencyKey::parse("once").expect("key");
            let request = guards.fingerprint("POST", "/users", b"{}");
            let claim = guards
                .claim(&tenant, caller, &key, request)
                .await
                .expect("claim");
            let lock = guards.lock(&tenant, "/users/1").await.expect("lock");
            (claim, lock.is_some())
        }));
    }
    let (mut claimed, mut locked) = (0, 0);
    for task in tasks {
        let (claim, lock) = task.await.expect("done");
        match claim {
            Claim::Claimed(_) => claimed += 1,
            Claim::InProgress => {}
            other => panic!("{other:?}"),
        }
        locked += usize::from(lock);
    }
    assert_eq!((claimed, locked), (1, 1));
}

#[tokio::test]
async fn keys_past_their_day_and_locks_past_their_time_are_removed() {
    let database = TestDatabase::start().await;
    let clock = Arc::new(FixedClock::at(moment()));
    let guards = guards(database.app(), clock.clone());
    let tenant = TenantContext::assume(TenantId::generate());
    let caller = UserId::generate();
    for value in ["old", "young"] {
        let key = IdempotencyKey::parse(value).expect("key");
        let request = guards.fingerprint("POST", "/users", value.as_bytes());
        guards
            .claim(&tenant, caller, &key, request)
            .await
            .expect("claim");
        guards
            .lock(&tenant, &format!("/users/{value}"))
            .await
            .expect("lock");
        clock.advance(Duration::hours(12));
    }

    for kind in [ExpiredKind::IdempotencyKeys, ExpiredKind::ResourceLocks] {
        let cleanup = ExpiredRowCleanup::new(
            kind,
            kind.default_retention_days(),
            database.platform().clone(),
            database.app().clone(),
        );
        // A day after the first: the first key's day has passed, and both
        // locks' 30 seconds.
        let report = cleanup
            .run(moment() + Duration::hours(24), 100)
            .await
            .expect("cleanup");
        let expected = if kind == ExpiredKind::IdempotencyKeys {
            1
        } else {
            2
        };
        assert_eq!(report.removed, expected, "{kind}");
    }
    let mut transaction = database.app().begin(&tenant).await.expect("begin");
    let left: Vec<String> = sqlx::query_scalar("SELECT key FROM tenant.idempotency_key")
        .fetch_all(transaction.connection())
        .await
        .expect("left");
    assert_eq!(left, ["young"]);
}
