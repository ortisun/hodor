//! The cleanup of rows that stopped being useful, on PostgreSQL. See
//! `docs/operations/deployment.md`, under "Cleanup".

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{ExpiredKind, ExpiredRowCleanup};
use hodor_kernel::{TenantContext, TenantId, Timestamp};
use sqlx::types::Uuid;
use time::Duration;

/// A moment far from the epoch, so that "long ago" is still a valid time.
fn now() -> Timestamp {
    Timestamp::UNIX_EPOCH + Duration::days(20_000)
}

fn job(database: &TestDatabase, kind: ExpiredKind) -> ExpiredRowCleanup {
    ExpiredRowCleanup::new(
        kind,
        kind.default_retention_days(),
        database.platform().clone(),
        database.app().clone(),
    )
}

/// A 32-byte value that differs for every `seed`.
fn hash(seed: u128) -> Vec<u8> {
    let mut bytes = seed.to_be_bytes().to_vec();
    bytes.extend_from_slice(&seed.to_le_bytes());
    bytes
}

/// Inserts a session that started at `started`, was last active at
/// `active` with an idle timeout of one hour, expires absolutely at
/// `absolute`, and was revoked at `revoked` if given.
async fn session(
    database: &TestDatabase,
    tenant: &TenantContext,
    seed: u128,
    started: Timestamp,
    active: Timestamp,
    absolute: Timestamp,
    revoked: Option<Timestamp>,
) -> Uuid {
    let id = Uuid::now_v7();
    let mut transaction = database.app().begin(tenant).await.expect("begin");
    sqlx::query(
        "INSERT INTO session.session (tenant_id, id, user_id, token_hash, signed_in_at,
             assurance, methods, started_at, last_activity_at, idle_timeout_seconds,
             absolute_expires_at, revoked_at, revocation_reason)
         VALUES ($1, $2, $3, $4, $5, 'single_factor', '{password}', $5, $6, 3600, $7, $8,
             CASE WHEN $8::timestamptz IS NULL THEN NULL ELSE 'signed_out' END)",
    )
    .bind(tenant.tenant_id().as_uuid())
    .bind(id)
    .bind(Uuid::now_v7())
    .bind(hash(seed))
    .bind(started)
    .bind(active)
    .bind(absolute)
    .bind(revoked)
    .execute(transaction.connection())
    .await
    .expect("a session");
    transaction.commit().await.expect("commit");
    id
}

async fn sessions_left(database: &TestDatabase, tenant: &TenantContext) -> Vec<Uuid> {
    let mut transaction = database.app().begin(tenant).await.expect("begin");
    let rows: Vec<(Uuid,)> = sqlx::query_as("SELECT id FROM session.session ORDER BY id")
        .fetch_all(transaction.connection())
        .await
        .expect("sessions");
    rows.into_iter().map(|(id,)| id).collect()
}

#[tokio::test]
async fn every_kind_of_row_can_be_looked_for_and_removed() {
    let database = TestDatabase::start().await;
    // Every query is run against the real schema: a condition that names a
    // column that does not exist fails here.
    for kind in ExpiredKind::ALL {
        let report = job(&database, kind)
            .run(now(), 10)
            .await
            .unwrap_or_else(|error| panic!("{kind}: {error:?}"));
        assert_eq!(report.removed, 0, "{kind}");
    }
}

#[tokio::test]
async fn sessions_are_removed_a_retention_after_they_ended_in_every_tenant() {
    let database = TestDatabase::start().await;
    let now = now();
    let long_ago = now - Duration::days(30);
    let lately = now - Duration::days(2);
    let mut kept = Vec::new();
    let mut tenants = Vec::new();
    for tenant_seed in 0..2_u128 {
        let tenant = TenantContext::assume(TenantId::generate());
        let seed = tenant_seed * 100;
        // Ended long ago, three ways: revoked, idle, absolute.
        session(
            &database,
            &tenant,
            seed + 1,
            long_ago,
            long_ago,
            now,
            Some(long_ago),
        )
        .await;
        session(
            &database,
            &tenant,
            seed + 2,
            long_ago,
            long_ago,
            now + Duration::days(1),
            None,
        )
        .await;
        session(
            &database,
            &tenant,
            seed + 3,
            long_ago - Duration::days(1),
            long_ago + Duration::days(29),
            long_ago,
            None,
        )
        .await;
        // Ended within the retention, and still in use.
        let recent = session(
            &database,
            &tenant,
            seed + 4,
            lately,
            lately,
            now,
            Some(lately),
        )
        .await;
        let live = session(
            &database,
            &tenant,
            seed + 5,
            now - Duration::minutes(5),
            now - Duration::minutes(5),
            now + Duration::days(1),
            None,
        )
        .await;
        let mut expected = vec![recent, live];
        expected.sort();
        kept.push(expected);
        tenants.push(tenant);
    }

    let report = job(&database, ExpiredKind::Sessions)
        .run(now, 100)
        .await
        .expect("a pass");
    assert_eq!(report.tenants, 2);
    assert_eq!(report.removed, 6);
    for (tenant, kept) in tenants.iter().zip(kept) {
        assert_eq!(sessions_left(&database, tenant).await, kept);
    }
}

#[tokio::test]
async fn two_workers_remove_each_row_once() {
    let database = TestDatabase::start().await;
    let now = now();
    let long_ago = now - Duration::days(30);
    let tenant = TenantContext::assume(TenantId::generate());
    for seed in 0..40 {
        session(
            &database,
            &tenant,
            seed,
            long_ago,
            long_ago,
            now,
            Some(long_ago),
        )
        .await;
    }

    let one = job(&database, ExpiredKind::Sessions);
    let two = job(&database, ExpiredKind::Sessions);
    let mut removed = 0;
    // Batches smaller than the rows, so that the two passes overlap.
    for _ in 0..10 {
        let (first, second) = tokio::join!(one.run(now, 5), two.run(now, 5));
        removed += first.expect("first").removed + second.expect("second").removed;
    }
    assert_eq!(removed, 40, "every row removed, none twice");
    assert!(sessions_left(&database, &tenant).await.is_empty());
}

#[tokio::test]
async fn a_batch_is_the_most_removed_in_one_tenant() {
    let database = TestDatabase::start().await;
    let now = now();
    let long_ago = now - Duration::days(30);
    let tenant = TenantContext::assume(TenantId::generate());
    for seed in 0..7 {
        session(
            &database,
            &tenant,
            seed,
            long_ago,
            long_ago,
            now,
            Some(long_ago),
        )
        .await;
    }
    let cleanup = job(&database, ExpiredKind::Sessions);
    assert_eq!(cleanup.run(now, 5).await.expect("a pass").removed, 5);
    assert_eq!(cleanup.run(now, 5).await.expect("a pass").removed, 2);
    assert_eq!(cleanup.run(now, 5).await.expect("a pass").tenants, 0);
}

#[tokio::test]
async fn a_retention_set_by_the_operator_keeps_rows_longer() {
    let database = TestDatabase::start().await;
    let now = now();
    let tenant = TenantContext::assume(TenantId::generate());
    let ended = now - Duration::days(10);
    session(&database, &tenant, 1, ended, ended, now, Some(ended)).await;

    let longer = ExpiredRowCleanup::new(
        ExpiredKind::Sessions,
        30,
        database.platform().clone(),
        database.app().clone(),
    );
    assert_eq!(longer.run(now, 10).await.expect("a pass").removed, 0);
    assert_eq!(
        job(&database, ExpiredKind::Sessions)
            .run(now, 10)
            .await
            .expect("a pass")
            .removed,
        1,
        "past the default of seven days"
    );
}

/// A tenant's row whose retention of ended sessions is `days`.
async fn tenant_keeping_sessions(database: &TestDatabase, days: u32) -> TenantContext {
    let tenant = TenantContext::assume(TenantId::generate());
    sqlx::query(
        "INSERT INTO tenant.tenant
             (tenant_id, id, slug, display_name, status, settings, created_at, updated_at)
         VALUES ($1, $1, $2, 'A tenant', 'active', $3, now(), now())",
    )
    .bind(tenant.tenant_id().as_uuid())
    .bind(format!("t-{}", tenant.tenant_id().as_uuid().simple()))
    .bind(serde_json::json!({ "retention": { "sessions_days": days } }))
    .execute(database.owner())
    .await
    .expect("a tenant");
    tenant
}

#[tokio::test]
async fn a_tenant_that_keeps_its_sessions_for_its_own_time_replaces_the_installations() {
    let database = TestDatabase::start().await;
    let now = now();
    let ended = now - Duration::days(10);
    // Installation: 7 days. One tenant keeps 30, another none at all, and
    // a third has no row to say anything and follows the installation.
    let longer = tenant_keeping_sessions(&database, 30).await;
    let shorter = tenant_keeping_sessions(&database, 0).await;
    let silent = TenantContext::assume(TenantId::generate());
    let just_ended = now - Duration::hours(1);
    let kept_longer = session(&database, &longer, 1, ended, ended, now, Some(ended)).await;
    session(
        &database,
        &shorter,
        2,
        just_ended,
        just_ended,
        now,
        Some(just_ended),
    )
    .await;
    session(&database, &silent, 3, ended, ended, now, Some(ended)).await;

    let report = job(&database, ExpiredKind::Sessions)
        .run(now, 10)
        .await
        .expect("a pass");
    assert_eq!((report.tenants, report.removed), (2, 2));
    assert_eq!(sessions_left(&database, &longer).await, [kept_longer]);
    assert!(sessions_left(&database, &shorter).await.is_empty());
    assert!(sessions_left(&database, &silent).await.is_empty());
}

#[tokio::test]
async fn messages_are_removed_once_done_and_never_while_pending() {
    let database = TestDatabase::start().await;
    let now = now();
    let long_ago = now - Duration::days(60);
    let tenant = TenantContext::assume(TenantId::generate());
    let mut transaction = database.app().begin(&tenant).await.expect("begin");
    for (status, sent) in [
        ("sent", Some(long_ago)),
        ("failed", None),
        ("expired", None),
        ("pending", None),
    ] {
        sqlx::query(
            "INSERT INTO notification.message (tenant_id, id, recipient, template, locale,
                 variables, status, attempts, next_attempt_at, expires_at, created_at, sent_at)
             VALUES ($1, $2, 'ana@example.com', 'registration', 'en', '{}', $3, 1, $4, $4, $4, $5)",
        )
        .bind(tenant.tenant_id().as_uuid())
        .bind(Uuid::now_v7())
        .bind(status)
        .bind(long_ago)
        .bind(sent)
        .execute(transaction.connection())
        .await
        .expect("a message");
    }
    transaction.commit().await.expect("commit");

    let report = job(&database, ExpiredKind::Messages)
        .run(now, 10)
        .await
        .expect("a pass");
    assert_eq!(report.removed, 3);
    let mut transaction = database.app().begin(&tenant).await.expect("begin");
    let left: Vec<(String,)> = sqlx::query_as("SELECT status FROM notification.message")
        .fetch_all(transaction.connection())
        .await
        .expect("messages");
    assert_eq!(left, [("pending".to_owned(),)]);
}

#[tokio::test]
async fn links_are_removed_a_retention_after_they_were_used_replaced_or_expired() {
    let database = TestDatabase::start().await;
    let now = now();
    let long_ago = now - Duration::days(30);
    let tenant = TenantContext::assume(TenantId::generate());
    let mut transaction = database.app().begin(&tenant).await.expect("begin");
    let insert = "INSERT INTO authentication.verification_token (tenant_id, id, purpose,
                      token_hash, email, locale, created_at, expires_at, used_at, replaced_at)
                  VALUES ($1, $2, 'registration', $3, 'ana@example.com', 'en', $4, $5, $6, $7)";
    let rows: [(Timestamp, Option<Timestamp>, Option<Timestamp>); 4] = [
        (long_ago + Duration::hours(1), Some(long_ago), None),
        (now + Duration::hours(1), None, Some(long_ago)),
        (long_ago, None, None),
        // Still good: not used, not replaced, not expired.
        (now + Duration::hours(1), None, None),
    ];
    for (seed, (expires, used, replaced)) in (0_u128..).zip(rows) {
        sqlx::query(insert)
            .bind(tenant.tenant_id().as_uuid())
            .bind(Uuid::now_v7())
            .bind(hash(seed))
            .bind(long_ago - Duration::hours(1))
            .bind(expires)
            .bind(used)
            .bind(replaced)
            .execute(transaction.connection())
            .await
            .expect("a link");
    }
    transaction.commit().await.expect("commit");

    let report = job(&database, ExpiredKind::VerificationTokens)
        .run(now, 10)
        .await
        .expect("a pass");
    assert_eq!(report.removed, 3, "the link still good is kept");
}

#[tokio::test]
async fn codes_and_links_to_sign_in_are_removed_a_day_after_they_expired() {
    let database = TestDatabase::start().await;
    let now = now();
    let tenant = TenantContext::assume(TenantId::generate());
    let mut transaction = database.app().begin(&tenant).await.expect("begin");
    let insert = "INSERT INTO authentication.email_sign_in (tenant_id, transaction_id, method,
                      secret_hash, identifier_key, user_id, created_at, expires_at, used_at)
                  VALUES ($1, $2, 'email_code', $3, $3, $4, $5, $6, $7)";
    let two_days_ago = now - Duration::days(2);
    let rows: [(Timestamp, Option<Timestamp>); 3] = [
        // Expired two days ago, used or not.
        (two_days_ago, Some(two_days_ago - Duration::minutes(5))),
        (two_days_ago, None),
        // Expired within the retention.
        (now - Duration::hours(1), None),
    ];
    for (seed, (expires, used)) in (0_u128..).zip(rows) {
        sqlx::query(insert)
            .bind(tenant.tenant_id().as_uuid())
            .bind(Uuid::now_v7())
            .bind(hash(seed + 500))
            .bind(Uuid::now_v7())
            .bind(expires - Duration::minutes(10))
            .bind(expires)
            .bind(used)
            .execute(transaction.connection())
            .await
            .expect("a code");
    }
    transaction.commit().await.expect("commit");

    let report = job(&database, ExpiredKind::EmailSignIns)
        .run(now, 10)
        .await
        .expect("a pass");
    assert_eq!(report.removed, 2, "the one expired within a day is kept");
    assert_eq!(ExpiredKind::EmailSignIns.default_retention_days(), 1);
}

#[tokio::test]
async fn codes_by_text_message_are_removed_a_day_after_they_expired() {
    let database = TestDatabase::start().await;
    let now = now();
    let tenant = TenantContext::assume(TenantId::generate());
    let mut transaction = database.app().begin(&tenant).await.expect("begin");
    let insert = "INSERT INTO authentication.text_message_code (tenant_id, id, purpose,
                      transaction_id, number_key, phone_number, user_id, code_hash, created_at,
                      expires_at)
                  VALUES ($1, $2, $3, $4, $5, $6, $7, $5, $8, $9)";
    let two_days_ago = now - Duration::days(2);
    let rows: [(&str, Timestamp); 3] = [
        // Expired two days ago, of a sign-in and of a verification.
        ("sign_in", two_days_ago),
        ("phone_verification", two_days_ago),
        // Expired within the retention.
        ("second_factor", now - Duration::hours(1)),
    ];
    for (seed, (purpose, expires)) in (0_u128..).zip(rows) {
        let verification = purpose == "phone_verification";
        sqlx::query(insert)
            .bind(tenant.tenant_id().as_uuid())
            .bind(Uuid::now_v7())
            .bind(purpose)
            .bind((!verification).then(Uuid::now_v7))
            .bind(hash(seed + 700))
            .bind(verification.then_some("+5511912345678"))
            .bind(Uuid::now_v7())
            .bind(expires - Duration::minutes(5))
            .bind(expires)
            .execute(transaction.connection())
            .await
            .expect("a code");
    }
    transaction.commit().await.expect("commit");

    let report = job(&database, ExpiredKind::TextMessageCodes)
        .run(now, 10)
        .await
        .expect("a pass");
    assert_eq!(report.removed, 2, "the one expired within a day is kept");
    assert_eq!(ExpiredKind::TextMessageCodes.default_retention_days(), 1);
}

#[test]
fn kinds_are_named_once_each() {
    let mut names: Vec<&str> = ExpiredKind::ALL.iter().map(|kind| kind.name()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), ExpiredKind::ALL.len());
    for kind in ExpiredKind::ALL {
        assert_eq!(kind.name().parse::<ExpiredKind>(), Ok(kind));
    }
    assert!("audit_records".parse::<ExpiredKind>().is_err());
}

mod account_deletions {
    //! Finding the persons whose deletion, which they asked for, is due.
    //! See `docs/architecture/contexts/identity.md`, "Deletion asked by the
    //! person".

    use super::now;
    use hodor_adapters_postgres::testing::TestDatabase;
    use hodor_adapters_postgres::{DueAccountDeletions, PgUserRepository};
    use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
    use hodor_kernel::clock::testing::FixedClock;
    use hodor_kernel::{Caller, TenantContext, TenantId, UnitOfWorkFactory, UserId};
    use std::sync::Arc;
    use time::Duration;

    async fn person(
        identity: &IdentityService,
        tenant: &TenantContext,
        email: &str,
        grace_days: Option<i64>,
    ) -> UserId {
        let id = identity
            .create(
                tenant,
                CreateUser {
                    kind: UserKind::Human,
                    identifiers: vec![(IdentifierKind::Email, email.to_owned())],
                    profile: Profile::default(),
                    confirmed: true,
                },
                Caller::system(),
            )
            .await
            .expect("a person")
            .id();
        if let Some(days) = grace_days {
            identity
                .request_deletion(tenant, id, Duration::days(days), Caller::system())
                .await
                .expect("asked");
        }
        id
    }

    #[tokio::test]
    async fn the_persons_due_are_found_in_every_tenant_a_batch_in_each() {
        let database = TestDatabase::start().await;
        // The requests are made 20 days before the moment looked at.
        let clock = Arc::new(FixedClock::at(now() - Duration::days(20)));
        let identity = IdentityService::new(
            Arc::new(database.app().clone()),
            Arc::new(PgUserRepository),
            clock,
        );
        let (acme, globex) = (
            TenantContext::assume(TenantId::generate()),
            TenantContext::assume(TenantId::generate()),
        );
        let mut due_at_acme = Vec::new();
        for (n, days) in [3, 1, 2].into_iter().enumerate() {
            due_at_acme.push((
                days,
                person(&identity, &acme, &format!("a{n}@example.com"), Some(days)).await,
            ));
        }
        person(&identity, &acme, "later@example.com", Some(30)).await;
        person(&identity, &acme, "kept@example.com", None).await;
        let at_globex = person(&identity, &globex, "g@example.com", Some(0)).await;
        // One asked, then signed in.
        let cancelled = person(&identity, &globex, "back@example.com", Some(0)).await;
        let mut uow = UnitOfWorkFactory::begin(database.app(), &globex)
            .await
            .expect("begin");
        identity
            .cancel_deletion_in(uow.as_mut(), cancelled, Caller::system())
            .await
            .expect("cancelled");
        uow.commit().await.expect("commit");

        let finder = DueAccountDeletions::new(database.platform().clone());
        let found = finder.due(now(), 2).await.expect("found");

        let mut by_tenant: Vec<(TenantId, Vec<UserId>)> = found
            .into_iter()
            .map(|(tenant, users)| (tenant.tenant_id(), users))
            .collect();
        by_tenant.sort_by_key(|(tenant, _)| *tenant);
        let mut expected = vec![
            (acme.tenant_id(), {
                // The longest due first, two of three.
                due_at_acme.sort_by_key(|(days, _)| *days);
                vec![due_at_acme[0].1, due_at_acme[1].1]
            }),
            (globex.tenant_id(), vec![at_globex]),
        ];
        expected.sort_by_key(|(tenant, _)| *tenant);
        assert_eq!(by_tenant, expected);

        assert!(
            finder
                .due(now() - Duration::days(20) - Duration::seconds(1), 10)
                .await
                .expect("found")
                .is_empty(),
            "nothing is due before it was asked"
        );
    }
}

#[tokio::test]
async fn browser_recognition_expires_after_ninety_days_of_inactivity() {
    let database = TestDatabase::start().await;
    let tenant = tenant_keeping_sessions(&database, 30).await;
    let now = now();
    for age in [89, 90] {
        sqlx::query(
            "INSERT INTO session.known_device
                (tenant_id, id, user_id, secret_hash, first_seen, last_seen)
             VALUES ($1, gen_random_uuid(), gen_random_uuid(), $2, $3, $3)",
        )
        .bind(tenant.tenant_id().as_uuid())
        .bind(vec![0_u8; 32])
        .bind(now - Duration::days(age))
        .execute(database.owner())
        .await
        .expect("add browser");
    }
    let cleanup = job(&database, ExpiredKind::KnownDevices);
    assert_eq!(cleanup.run(now, 10).await.expect("first pass").removed, 1);
    assert_eq!(
        cleanup
            .run(now + Duration::days(1), 10)
            .await
            .expect("second pass")
            .removed,
        1
    );
}

#[tokio::test]
async fn sign_in_history_uses_its_own_retention_in_each_tenant() {
    let database = TestDatabase::start().await;
    let short = tenant_keeping_sessions(&database, 30).await;
    let standard = tenant_keeping_sessions(&database, 0).await;
    sqlx::query("UPDATE tenant.tenant SET settings=jsonb_set(settings,'{retention,sign_in_history_days}','2') WHERE id=$1")
        .bind(short.tenant_id().as_uuid()).execute(database.owner()).await.expect("set history retention");
    let now = now();
    for tenant in [&short, &standard] {
        sqlx::query("INSERT INTO session.sign_in_history (tenant_id,user_id,recorded_at,outcome,assurance,methods)
        VALUES ($1,gen_random_uuid(),$2,'refused_by_limit','single_factor',ARRAY['password'])")
        .bind(tenant.tenant_id().as_uuid()).bind(now-Duration::days(3)).execute(database.owner()).await.expect("add history");
    }
    let cleanup = job(&database, ExpiredKind::SignInHistory);
    assert_eq!(cleanup.run(now, 10).await.expect("first pass").removed, 1);
    let left: Uuid = sqlx::query_scalar("SELECT tenant_id FROM session.sign_in_history")
        .fetch_one(database.owner())
        .await
        .expect("remaining tenant");
    assert_eq!(left, standard.tenant_id().as_uuid());
    assert_eq!(
        cleanup
            .run(now + Duration::days(90), 10)
            .await
            .expect("second pass")
            .removed,
        1
    );
}
