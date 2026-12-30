//! Tenants' hosts on PostgreSQL: the contract, and what only a real
//! database can show: the host removed with its domain released or lost in
//! one transaction, the platform table written by its trigger alone, and a
//! row of it that its domain does not back never answered.

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    PgDomainHolders, PgDomainStore, PgDueDomainChecks, PgHostDirectory, PgHostStore,
    PgTenantDirectory, PgTenantRepository,
};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::CountingRandom;
use hodor_kernel::{Caller, TenantContext, Timestamp, UnitOfWorkFactory};
use hodor_tenant::api::{
    CHECK_INTERVAL, DomainChecker, DomainName, DomainPorts, DomainService, DomainStatus, GRACE,
    HostOffer, HostPorts, HostService, RETRY_INTERVAL, Slug, Tenant, TenantRepository as _,
    TxtAnswer,
};
use hodor_tenant::testing::{FakeResolver, HostStorePorts, run_host_contract};
use std::sync::Arc;
use time::Duration;

#[tokio::test]
async fn the_postgres_store_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_host_contract(HostStorePorts {
        units_of_work: database.app(),
        store: &PgHostStore,
        domains: &PgDomainStore,
        directory: &PgHostDirectory::new(database.app().clone()),
        tenants: &PgTenantRepository,
    })
    .await;
}

/// A moment far from every other test's, so that the search across
/// tenants of this database finds this test's domains first.
fn moment() -> Timestamp {
    Timestamp::UNIX_EPOCH - Duration::days(7300)
}

struct World {
    domains: DomainService,
    hosts: HostService,
    checker: DomainChecker,
    resolver: FakeResolver,
    clock: Arc<FixedClock>,
}

fn world(database: &TestDatabase) -> World {
    let resolver = FakeResolver::default();
    let clock = Arc::new(FixedClock::at(moment()));
    let domains = DomainService::new(DomainPorts {
        units_of_work: Arc::new(database.app().clone()),
        store: Arc::new(PgDomainStore),
        holders: Arc::new(PgDomainHolders::new(database.app().clone())),
        hosts: Arc::new(PgHostStore),
        resolver: Arc::new(resolver.clone()),
        random: Arc::new(CountingRandom::default()),
        clock: clock.clone(),
    });
    let hosts = HostService::new(HostPorts {
        units_of_work: Arc::new(database.app().clone()),
        store: Arc::new(PgHostStore),
        domains: Arc::new(PgDomainStore),
        hosts: Arc::new(PgHostDirectory::new(database.app().clone())),
        directory: Arc::new(PgTenantDirectory::new(database.app().clone())),
        clock: clock.clone(),
        offer: HostOffer::new(
            Some(DomainName::parse("tenants.hodor.example.net").expect("a name")),
            443,
            Vec::new(),
        ),
    });
    let checker = DomainChecker::new(
        domains.clone(),
        Arc::new(PgDueDomainChecks::new(database.platform().clone())),
    );
    World {
        domains,
        hosts,
        checker,
        resolver,
        clock,
    }
}

async fn tenant(database: &TestDatabase, label: &str) -> TenantContext {
    let slug = Slug::parse(&format!(
        "{label}-{}",
        &hodor_kernel::TenantId::generate()
            .as_uuid()
            .simple()
            .to_string()[20..]
    ))
    .expect("a slug");
    let (mut tenant, _) = Tenant::create(slug, "Example", moment()).expect("a tenant");
    tenant.activate(moment()).expect("activated");
    let context = TenantContext::assume(tenant.id());
    let units: &dyn UnitOfWorkFactory = database.app();
    let mut uow = units.begin(&context).await.expect("begin");
    PgTenantRepository
        .insert(uow.as_mut(), &tenant)
        .await
        .expect("insert");
    uow.commit().await.expect("commit");
    context
}

impl World {
    async fn hosted(&self, tenant: &TenantContext, name: &str) -> hodor_tenant::api::TenantDomain {
        let domain = self
            .domains
            .claim(tenant, name, Caller::system())
            .await
            .expect("claimed");
        self.resolver.publish(&domain);
        let domain = self
            .domains
            .verify(tenant, domain.id(), Caller::system())
            .await
            .expect("verified");
        self.hosts
            .set(tenant, domain.id(), Caller::system())
            .await
            .expect("made");
        domain
    }
}

#[tokio::test]
async fn releasing_a_domain_removes_its_host_in_the_same_transaction() {
    let database = TestDatabase::start().await;
    let world = world(&database);
    let acme = tenant(&database, "release").await;
    let name = format!(
        "release-{}.example.com",
        acme.tenant_id().as_uuid().simple()
    );
    let domain = world.hosted(&acme, &name).await;
    assert!(world.hosts.is_served(&name).await.expect("read"));
    world
        .domains
        .release(&acme, domain.id(), Caller::system())
        .await
        .expect("released");
    assert!(!world.hosts.is_served(&name).await.expect("read"));
    assert_eq!(world.hosts.get(&acme).await.expect("read").host, None);
    let (rows,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM platform.tenant_host WHERE name = $1")
            .bind(&name)
            .fetch_one(database.owner())
            .await
            .expect("count");
    assert_eq!(rows, 0);
}

#[tokio::test]
async fn a_domain_lost_by_the_worker_loses_its_host() {
    let database = TestDatabase::start().await;
    let world = world(&database);
    let acme = tenant(&database, "lost").await;
    let name = format!("lost-{}.example.com", acme.tenant_id().as_uuid().simple());
    let domain = world.hosted(&acme, &name).await;
    world
        .resolver
        .answer(&domain.record_name(), TxtAnswer::NoRecords);
    world.clock.advance(CHECK_INTERVAL);
    let mut elapsed = Duration::ZERO;
    loop {
        for lease in world.checker.lease_due(8).await.expect("leased") {
            world.checker.check(lease).await.expect("checked");
        }
        if elapsed > GRACE {
            break;
        }
        world.clock.advance(RETRY_INTERVAL);
        elapsed += RETRY_INTERVAL;
    }
    let lost = world.domains.get(&acme, domain.id()).await.expect("read");
    assert_eq!(lost.status(), DomainStatus::Unverified);
    assert_eq!(world.hosts.get(&acme).await.expect("read").host, None);
    assert!(!world.hosts.is_served(&name).await.expect("read"));
}

#[tokio::test]
async fn only_the_trigger_writes_the_platform_table() {
    let database = TestDatabase::start().await;
    let refused = sqlx::query(
        "INSERT INTO platform.tenant_host (name, tenant_id, host_id)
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
        "DELETE FROM platform.tenant_host",
        "UPDATE platform.tenant_host SET tenant_id = gen_random_uuid()",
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

#[tokio::test]
async fn a_row_its_domain_does_not_back_is_never_answered() {
    let database = TestDatabase::start().await;
    let world = world(&database);
    let acme = tenant(&database, "forged").await;
    let name = format!("forged-{}.example.com", acme.tenant_id().as_uuid().simple());
    // Left behind by hand, as no trigger would: no domain holds the name.
    sqlx::query("INSERT INTO platform.tenant_host (name, tenant_id, host_id) VALUES ($1, $2, gen_random_uuid())")
        .bind(&name)
        .bind(acme.tenant_id().as_uuid())
        .execute(database.owner())
        .await
        .expect("inserted by the owner");
    assert_eq!(world.hosts.tenant_of(&name).await.expect("read"), None);
    assert!(!world.hosts.is_served(&name).await.expect("read"));
}

#[tokio::test]
async fn a_host_is_answered_only_for_the_tenant_that_holds_its_domain() {
    let database = TestDatabase::start().await;
    let world = world(&database);
    let acme = tenant(&database, "holder").await;
    let globex = tenant(&database, "other").await;
    let name = format!("holder-{}.example.com", acme.tenant_id().as_uuid().simple());
    world.hosted(&acme, &name).await;
    let found = world
        .hosts
        .tenant_of(&name)
        .await
        .expect("read")
        .expect("found");
    assert_eq!(found.tenant_id, acme.tenant_id());
    // Globex can neither claim the name nor make it a host.
    let refused = world
        .domains
        .claim(&globex, &name, Caller::system())
        .await
        .expect_err("held by acme");
    assert_eq!(refused.code(), "tenant.domain_taken");
    assert_eq!(world.hosts.get(&globex).await.expect("read").host, None);
}
