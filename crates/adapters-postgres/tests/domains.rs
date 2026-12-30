//! Verified domains on PostgreSQL: the contract, and what only a real
//! database can show: two tenants verifying one name at the same moment,
//! leases taken by several workers at once, the platform table written by
//! its trigger alone, and a purged tenant's names freed.

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{PgDomainHolders, PgDomainStore, PgDueDomainChecks};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::CountingRandom;
use hodor_kernel::{Caller, TenantContext, TenantId, Timestamp};
use hodor_tenant::api::{
    CHECK_INTERVAL, DomainChecker, DomainPorts, DomainService, DomainStatus, TxtAnswer,
};
use hodor_tenant::testing::{DomainStorePorts, FakeResolver, run_domain_contract};
use std::collections::BTreeSet;
use std::sync::Arc;
use time::Duration;

#[tokio::test]
async fn the_postgres_store_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_domain_contract(DomainStorePorts {
        units_of_work: database.app(),
        store: &PgDomainStore,
        holders: &PgDomainHolders::new(database.app().clone()),
        due: &PgDueDomainChecks::new(database.platform().clone()),
    })
    .await;
}

/// A moment far from every other test's, so that the search across
/// tenants of this database finds this test's domains first.
fn moment() -> Timestamp {
    Timestamp::UNIX_EPOCH - Duration::days(3650)
}

fn service(
    database: &TestDatabase,
    resolver: &FakeResolver,
    clock: &Arc<FixedClock>,
) -> DomainService {
    DomainService::new(DomainPorts {
        units_of_work: Arc::new(database.app().clone()),
        store: Arc::new(PgDomainStore),
        holders: Arc::new(PgDomainHolders::new(database.app().clone())),
        hosts: Arc::new(hodor_adapters_postgres::PgHostStore),
        resolver: Arc::new(resolver.clone()),
        random: Arc::new(CountingRandom::default()),
        clock: clock.clone(),
    })
}

#[tokio::test]
async fn two_tenants_verifying_one_name_at_once_do_not_both_hold_it() {
    let database = TestDatabase::start().await;
    let resolver = FakeResolver::default();
    let clock = Arc::new(FixedClock::at(moment()));
    let service = service(&database, &resolver, &clock);
    for round in 0..5 {
        let name = format!("race{round}.example.com");
        let mut claims = Vec::new();
        for _ in 0..4 {
            let tenant = TenantContext::assume(TenantId::generate());
            let domain = service
                .claim(&tenant, &name, Caller::system())
                .await
                .expect("claimed");
            claims.push((tenant, domain));
        }
        // Every tenant publishes its own record: the name holds them all.
        let values = claims
            .iter()
            .map(|(_, domain)| domain.record_value())
            .collect();
        resolver.answer(
            &format!("_hodor-challenge.{name}"),
            TxtAnswer::Records(values),
        );
        let mut racers = Vec::new();
        for (tenant, domain) in &claims {
            let service = service.clone();
            let tenant = tenant.clone();
            let id = domain.id();
            racers.push(tokio::spawn(async move {
                service.verify(&tenant, id, Caller::system()).await
            }));
        }
        let mut verified = 0;
        for racer in racers {
            match racer.await.expect("racer") {
                Ok(domain) => {
                    assert_eq!(domain.status(), DomainStatus::Verified);
                    verified += 1;
                }
                Err(error) => assert_eq!(error.code(), "tenant.domain_taken"),
            }
        }
        assert_eq!(verified, 1, "round {round}");
        let (held,): (i64,) =
            sqlx::query_as("SELECT count(*) FROM platform.verified_domain WHERE name = $1")
                .bind(&name)
                .fetch_one(database.owner())
                .await
                .expect("count");
        assert_eq!(held, 1);
    }
}

#[tokio::test]
async fn six_workers_leasing_at_once_never_take_one_domain_twice() {
    let database = TestDatabase::start().await;
    let resolver = FakeResolver::default();
    let clock = Arc::new(FixedClock::at(moment()));
    let service = service(&database, &resolver, &clock);
    let mut ids = BTreeSet::new();
    for index in 0..10 {
        let tenant = TenantContext::assume(TenantId::generate());
        let domain = service
            .claim(
                &tenant,
                &format!("lease{index}.example.com"),
                Caller::system(),
            )
            .await
            .expect("claimed");
        resolver.publish(&domain);
        service
            .verify(&tenant, domain.id(), Caller::system())
            .await
            .expect("verified");
        ids.insert(domain.id());
    }
    clock.advance(CHECK_INTERVAL);
    let checker = DomainChecker::new(
        service.clone(),
        Arc::new(PgDueDomainChecks::new(database.platform().clone())),
    );
    let mut workers = Vec::new();
    for _ in 0..6 {
        let checker = checker.clone();
        workers.push(tokio::spawn(async move {
            checker.lease_due(8).await.expect("leased")
        }));
    }
    let mut leased = Vec::new();
    for worker in workers {
        leased.extend(worker.await.expect("worker"));
    }
    let taken: BTreeSet<_> = leased.iter().map(|lease| lease.id).collect();
    assert_eq!(taken.len(), leased.len(), "no domain leased twice");
    assert_eq!(taken, ids, "every due domain leased");
    for lease in leased {
        assert_eq!(checker.check(lease).await.expect("checked"), "found");
    }
    assert!(checker.lease_due(8).await.expect("leased").is_empty());
}

#[tokio::test]
async fn only_the_trigger_writes_the_platform_table() {
    let database = TestDatabase::start().await;
    let refused = sqlx::query(
        "INSERT INTO platform.verified_domain (name, tenant_id, domain_id)
         VALUES ('forged.example.com', gen_random_uuid(), gen_random_uuid())",
    )
    .execute(database.app().pool())
    .await
    .expect_err("the application role only reads it");
    assert!(
        refused.to_string().contains("permission denied"),
        "{refused}"
    );
    for statement in [
        "DELETE FROM platform.verified_domain",
        "UPDATE platform.verified_domain SET tenant_id = gen_random_uuid()",
    ] {
        let refused = sqlx::query(statement)
            .execute(database.platform())
            .await
            .expect_err("the platform role only reads it");
        assert!(
            refused.to_string().contains("permission denied"),
            "{refused}"
        );
    }
}

/// Runs `statement` as the owner, inside `tenant`.
async fn run(
    database: &TestDatabase,
    tenant: sqlx::types::Uuid,
    statement: String,
) -> Result<(), sqlx::Error> {
    let mut transaction = database.owner().begin().await.expect("begin");
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(tenant.to_string())
        .execute(&mut *transaction)
        .await
        .expect("tenant");
    sqlx::query(sqlx::AssertSqlSafe(statement))
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await
}

#[tokio::test]
async fn the_database_refuses_a_domain_whose_fields_do_not_fit_its_state() {
    let database = TestDatabase::start().await;
    let tenant = TenantId::generate().as_uuid();
    let token = "A".repeat(43);
    let insert =
        |status: &str, name: &str, next: bool, lost: bool| {
            format!(
            "INSERT INTO tenant.domain (tenant_id, id, name, token, status, claimed_by, claimed_at,
                 verified_at, next_check_at, lost_at, failing_since)
             VALUES ('{tenant}', gen_random_uuid(), '{name}', '{token}', '{status}',
                 '{{\"kind\":\"system\"}}', now(), now(), {}, {}, {})",
            if next { "now()" } else { "NULL" },
            if lost { "now()" } else { "NULL" },
            if lost || status == "failing" { "now()" } else { "NULL" },
        )
        };
    for (statement, why) in [
        (
            insert("verified", "a.example.com", false, false),
            "held without a next check",
        ),
        (
            insert("unverified", "b.example.com", true, false),
            "unheld with a next check",
        ),
        (
            insert("verified", "c.example.com", true, true),
            "lost while held",
        ),
        (
            insert("pending", "d.example.com", false, false),
            "an unknown status",
        ),
        (
            insert("unverified", "Upper.example.com", false, false),
            "a name not lowercased",
        ),
        (
            insert("unverified", "under_score.example.com", false, false),
            "a character DNS does not write",
        ),
    ] {
        assert!(run(&database, tenant, statement).await.is_err(), "{why}");
    }
    // A failed lookup is kept only on a held domain whose last check it is.
    let lookup =
        |status: &str, name: &str, outcome: &str| {
            format!(
            "INSERT INTO tenant.domain (tenant_id, id, name, token, status, claimed_by, claimed_at,
                 verified_at, checked_at, check_outcome, lookup_failing_since, next_check_at)
             VALUES ('{tenant}', gen_random_uuid(), '{name}', '{token}', '{status}',
                 '{{\"kind\":\"system\"}}', now(), now(), now(), '{outcome}', now(), {})",
            if status == "unverified" { "NULL" } else { "now()" },
        )
        };
    for (statement, why) in [
        (
            lookup("unverified", "f.example.com", "lookup_failed"),
            "a failed lookup kept while unverified",
        ),
        (
            lookup("verified", "g.example.com", "found"),
            "a failed lookup kept after an answer",
        ),
    ] {
        assert!(run(&database, tenant, statement).await.is_err(), "{why}");
    }
    let kept = run(
        &database,
        tenant,
        lookup("verified", "h.example.com", "lookup_failed"),
    )
    .await;
    assert!(
        kept.is_ok(),
        "a verified domain whose lookups fail: {kept:?}"
    );
    let accepted = run(
        &database,
        tenant,
        insert("unverified", "e.example.com", false, true),
    )
    .await;
    assert!(accepted.is_ok(), "a lost domain: {accepted:?}");
}

#[tokio::test]
async fn a_released_or_lost_domain_frees_its_name() {
    let database = TestDatabase::start().await;
    let resolver = FakeResolver::default();
    let clock = Arc::new(FixedClock::at(moment()));
    let service = service(&database, &resolver, &clock);
    let holders = PgDomainHolders::new(database.app().clone());
    let holder = |name: &'static str| {
        let holders = holders.clone();
        async move {
            use hodor_tenant::api::{DomainHolders as _, DomainName};
            holders
                .holder(&DomainName::parse(name).expect("name"))
                .await
                .expect("holder")
        }
    };
    let acme = TenantContext::assume(TenantId::generate());
    let domain = service
        .claim(&acme, "freed.example.com", Caller::system())
        .await
        .expect("claimed");
    resolver.publish(&domain);
    service
        .verify(&acme, domain.id(), Caller::system())
        .await
        .expect("verified");
    assert_eq!(holder("freed.example.com").await, Some(acme.tenant_id()));
    service
        .release(&acme, domain.id(), Caller::system())
        .await
        .expect("released");
    assert_eq!(holder("freed.example.com").await, None);

    let domain = service
        .claim(&acme, "freed.example.com", Caller::system())
        .await
        .expect("claimed again");
    resolver.publish(&domain);
    service
        .verify(&acme, domain.id(), Caller::system())
        .await
        .expect("verified");
    resolver.answer(&domain.record_name(), TxtAnswer::NoRecords);
    clock.advance(CHECK_INTERVAL);
    let first = service
        .verify(&acme, domain.id(), Caller::system())
        .await
        .expect("checked");
    assert_eq!(first.status(), DomainStatus::Failing);
    assert_eq!(holder("freed.example.com").await, Some(acme.tenant_id()));
    clock.advance(hodor_tenant::api::GRACE);
    let lost = service
        .verify(&acme, domain.id(), Caller::system())
        .await
        .expect("checked");
    assert_eq!(lost.status(), DomainStatus::Unverified);
    assert_eq!(holder("freed.example.com").await, None);
}
