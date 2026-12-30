//! A tenant's host, run against the in-memory ports: made on a verified
//! domain, replaced, removed, removed with its domain released or lost,
//! and found across the installation only while its domain is held.

use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::CountingRandom;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{Actor, Caller, TenantContext, Timestamp, UnitOfWorkFactory as _, UserId};
use hodor_tenant::api::{
    CHECK_INTERVAL, DomainChecker, DomainName, DomainPorts, DomainService, DomainStatus, GRACE,
    HostOffer, HostService, RETRY_INTERVAL, Slug, Tenant, TenantDomain, TenantRepository as _,
    TenantStatus, TxtAnswer,
};
use hodor_tenant::testing::{
    FakeResolver, HostStorePorts, InMemoryDomains, InMemoryHostDirectory, InMemoryTenants,
    in_memory_hosts, run_host_contract,
};
use std::sync::Arc;

const START: Timestamp = Timestamp::UNIX_EPOCH;

struct World {
    domains: DomainService,
    hosts: HostService,
    checker: DomainChecker,
    store: InMemoryDomains,
    resolver: FakeResolver,
    clock: Arc<FixedClock>,
    units_of_work: InMemoryUnitOfWorkFactory,
    tenants: InMemoryTenants,
    acme: TenantContext,
    globex: TenantContext,
}

fn offer() -> HostOffer {
    HostOffer::new(
        Some(DomainName::parse("tenants.hodor.example.net").expect("a name")),
        443,
        vec!["hodor.example.net".into()],
    )
}

async fn tenant(
    world_tenants: &InMemoryTenants,
    units: &InMemoryUnitOfWorkFactory,
    slug: &str,
) -> TenantContext {
    let slug = if slug == "system" {
        Slug::system()
    } else {
        Slug::parse(slug).expect("a slug")
    };
    let (mut tenant, _) = Tenant::create(slug, "Example", START).expect("a tenant");
    tenant.activate(START).expect("activated");
    let context = TenantContext::assume(tenant.id());
    let mut uow = units.begin(&context).await.expect("begin");
    world_tenants
        .insert(uow.as_mut(), &tenant)
        .await
        .expect("insert");
    uow.commit().await.expect("commit");
    context
}

async fn world_offering(offer: HostOffer) -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let store = InMemoryDomains::default();
    let tenants = InMemoryTenants::default();
    let clock = Arc::new(FixedClock::at(START));
    let resolver = FakeResolver::default();
    let domains = DomainService::new(DomainPorts {
        units_of_work: Arc::new(units_of_work.clone()),
        store: Arc::new(store.clone()),
        holders: Arc::new(store.clone()),
        hosts: Arc::new(store.clone()),
        resolver: Arc::new(resolver.clone()),
        random: Arc::new(CountingRandom::default()),
        clock: clock.clone(),
    });
    let hosts = in_memory_hosts(
        Arc::new(units_of_work.clone()),
        store.clone(),
        tenants.clone(),
        clock.clone(),
        offer,
    );
    let checker = DomainChecker::new(domains.clone(), Arc::new(store.clone()));
    let acme = tenant(&tenants, &units_of_work, "acme").await;
    let globex = tenant(&tenants, &units_of_work, "globex").await;
    World {
        domains,
        hosts,
        checker,
        store,
        resolver,
        clock,
        units_of_work,
        tenants,
        acme,
        globex,
    }
}

async fn world() -> World {
    world_offering(offer()).await
}

fn administrator() -> Caller {
    Caller {
        actor: Actor::User(UserId::generate()),
        ..Caller::system()
    }
}

impl World {
    async fn verified(&self, tenant: &TenantContext, name: &str) -> TenantDomain {
        let domain = self
            .domains
            .claim(tenant, name, administrator())
            .await
            .expect("claimed");
        self.resolver.publish(&domain);
        let domain = self
            .domains
            .verify(tenant, domain.id(), administrator())
            .await
            .expect("verified");
        assert_eq!(domain.status(), DomainStatus::Verified);
        domain
    }

    fn last_event(&self) -> hodor_kernel::EventEnvelope {
        self.units_of_work
            .committed_events()
            .pop()
            .expect("an event")
    }

    async fn host_name(&self, tenant: &TenantContext) -> Option<String> {
        self.hosts
            .get(tenant)
            .await
            .expect("read")
            .host
            .map(|host| host.name().to_string())
    }

    /// Runs the worker's checks until none is due.
    async fn check_due(&self) {
        for lease in self.checker.lease_due(8).await.expect("leased") {
            self.checker.check(lease).await.expect("checked");
        }
    }
}

#[tokio::test]
async fn the_in_memory_store_keeps_the_contract() {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let domains = InMemoryDomains::default();
    let tenants = InMemoryTenants::default();
    run_host_contract(HostStorePorts {
        units_of_work: &units_of_work,
        store: &domains,
        domains: &domains,
        directory: &InMemoryHostDirectory::new(domains.clone(), tenants.clone()),
        tenants: &tenants,
    })
    .await;
}

#[tokio::test]
async fn a_verified_domain_is_made_the_host_with_its_issuer() {
    let world = world().await;
    let read = world.hosts.get(&world.acme).await.expect("read");
    assert_eq!(read.host, None);
    assert_eq!(read.issuer, None);
    assert_eq!(read.target.as_deref(), Some("tenants.hodor.example.net"));

    let domain = world.verified(&world.acme, "login.example.com").await;
    let read = world
        .hosts
        .set(&world.acme, domain.id(), administrator())
        .await
        .expect("made");
    let host = read.host.expect("a host");
    assert_eq!(host.name().as_str(), "login.example.com");
    assert_eq!(host.domain_id(), domain.id());
    assert_eq!(read.issuer.as_deref(), Some("https://login.example.com"));
    let event = world.last_event();
    assert_eq!(event.event_type, "tenant.host_set");
    assert_eq!(event.payload["name"], "login.example.com");
    assert_eq!(event.payload["issuer"], "https://login.example.com");
    assert_eq!(event.payload["replaced"], serde_json::Value::Null);
    assert_eq!(
        world.host_name(&world.acme).await.as_deref(),
        Some("login.example.com")
    );

    // Made again, nothing changes and nothing is recorded.
    let before = world.units_of_work.committed_events().len();
    let again = world
        .hosts
        .set(&world.acme, domain.id(), administrator())
        .await
        .expect("the same host");
    assert_eq!(again.host.expect("a host").id(), host.id());
    assert_eq!(world.units_of_work.committed_events().len(), before);
}

#[tokio::test]
async fn the_issuer_names_the_port_the_hosts_are_answered_at() {
    let world = world_offering(HostOffer::new(
        Some(DomainName::parse("tenants.hodor.example.net").expect("a name")),
        8443,
        Vec::new(),
    ))
    .await;
    let domain = world.verified(&world.acme, "login.example.com").await;
    let read = world
        .hosts
        .set(&world.acme, domain.id(), administrator())
        .await
        .expect("made");
    assert_eq!(
        read.issuer.as_deref(),
        Some("https://login.example.com:8443")
    );
}

#[tokio::test]
async fn making_another_host_replaces_the_first_at_once() {
    let world = world().await;
    let first = world.verified(&world.acme, "old.example.com").await;
    let second = world.verified(&world.acme, "login.example.com").await;
    world
        .hosts
        .set(&world.acme, first.id(), administrator())
        .await
        .expect("made");
    world
        .hosts
        .set(&world.acme, second.id(), administrator())
        .await
        .expect("replaced");
    let event = world.last_event();
    assert_eq!(event.event_type, "tenant.host_set");
    assert_eq!(event.payload["replaced"], "old.example.com");
    assert_eq!(
        world
            .hosts
            .tenant_of("old.example.com")
            .await
            .expect("read"),
        None
    );
    assert!(
        world
            .hosts
            .tenant_of("login.example.com")
            .await
            .expect("read")
            .is_some()
    );
}

#[tokio::test]
async fn a_host_is_refused_by_each_rule() {
    let world = world().await;
    let claimed = world
        .domains
        .claim(&world.acme, "claimed.example.com", administrator())
        .await
        .expect("claimed");
    let refused = world
        .hosts
        .set(&world.acme, claimed.id(), administrator())
        .await
        .expect_err("unverified");
    assert_eq!(refused.code(), "tenant.host_domain_not_verified");

    let failing = world.verified(&world.acme, "failing.example.com").await;
    world
        .resolver
        .answer(&failing.record_name(), TxtAnswer::NoRecords);
    world.clock.advance(CHECK_INTERVAL);
    world.check_due().await;
    assert_eq!(
        world
            .domains
            .get(&world.acme, failing.id())
            .await
            .expect("read")
            .status(),
        DomainStatus::Failing
    );
    let refused = world
        .hosts
        .set(&world.acme, failing.id(), administrator())
        .await
        .expect_err("failing");
    assert_eq!(refused.code(), "tenant.host_domain_not_verified");

    let reserved = world.verified(&world.acme, "hodor.example.net").await;
    let refused = world
        .hosts
        .set(&world.acme, reserved.id(), administrator())
        .await
        .expect_err("reserved");
    assert_eq!(refused.code(), "tenant.host_reserved");

    let globex_domain = world.verified(&world.globex, "globex.example.com").await;
    let refused = world
        .hosts
        .set(&world.acme, globex_domain.id(), administrator())
        .await
        .expect_err("another tenant's domain");
    assert_eq!(refused.code(), "tenant.domain_not_found");
    let refused = world
        .hosts
        .set_by_name(&world.acme, "not a name", administrator())
        .await
        .expect_err("not a name");
    assert_eq!(refused.code(), "tenant.domain_not_found");

    let refused = world
        .hosts
        .remove(&world.acme, administrator())
        .await
        .expect_err("no host");
    assert_eq!(refused.code(), "tenant.host_not_found");
    assert_eq!(world.host_name(&world.acme).await, None);
}

#[tokio::test]
async fn no_host_is_made_where_the_installation_offers_none() {
    let world = world_offering(HostOffer::none()).await;
    let domain = world.verified(&world.acme, "login.example.com").await;
    let refused = world
        .hosts
        .set(&world.acme, domain.id(), administrator())
        .await
        .expect_err("not offered");
    assert_eq!(refused.code(), "tenant.hosts_not_offered");
    assert_eq!(
        world.hosts.get(&world.acme).await.expect("read").target,
        None
    );
}

#[tokio::test]
async fn the_system_tenant_has_no_host() {
    let world = world().await;
    let system = tenant(&world.tenants, &world.units_of_work, "system").await;
    let domain = world.verified(&system, "login.example.com").await;
    let refused = world
        .hosts
        .set(&system, domain.id(), administrator())
        .await
        .expect_err("the system tenant");
    assert_eq!(refused.code(), "tenant.system_tenant_protected");
}

#[tokio::test]
async fn removing_the_host_stops_it_at_once() {
    let world = world().await;
    world.verified(&world.acme, "login.example.com").await;
    world
        .hosts
        .set_by_name(&world.acme, "login.example.com", administrator())
        .await
        .expect("made");
    world
        .hosts
        .remove(&world.acme, administrator())
        .await
        .expect("removed");
    let event = world.last_event();
    assert_eq!(event.event_type, "tenant.host_removed");
    assert_eq!(event.payload["reason"], "removed");
    assert_eq!(world.host_name(&world.acme).await, None);
    assert!(
        !world
            .hosts
            .is_served("login.example.com")
            .await
            .expect("read")
    );
}

#[tokio::test]
async fn releasing_the_domain_removes_its_host_first() {
    let world = world().await;
    let domain = world.verified(&world.acme, "login.example.com").await;
    world
        .hosts
        .set(&world.acme, domain.id(), administrator())
        .await
        .expect("made");
    world
        .domains
        .release(&world.acme, domain.id(), administrator())
        .await
        .expect("released");
    let types = world.units_of_work.committed_event_types();
    let at = types.len();
    assert_eq!(
        &types[at - 2..],
        ["tenant.host_removed", "tenant.domain_released"]
    );
    let removal = &world.units_of_work.committed_events()[at - 2];
    assert_eq!(removal.payload["reason"], "domain_released");
    assert_eq!(world.host_name(&world.acme).await, None);
    assert_eq!(
        world
            .hosts
            .tenant_of("login.example.com")
            .await
            .expect("read"),
        None
    );
}

#[tokio::test]
async fn a_failing_domain_keeps_its_host_and_a_lost_one_loses_it() {
    let world = world().await;
    let domain = world.verified(&world.acme, "login.example.com").await;
    world
        .hosts
        .set(&world.acme, domain.id(), administrator())
        .await
        .expect("made");
    world
        .resolver
        .answer(&domain.record_name(), TxtAnswer::NoRecords);
    world.clock.advance(CHECK_INTERVAL);
    world.check_due().await;
    assert!(
        world
            .hosts
            .is_served("login.example.com")
            .await
            .expect("read")
    );

    let mut elapsed = time::Duration::ZERO;
    while elapsed < GRACE {
        world.clock.advance(RETRY_INTERVAL);
        elapsed += RETRY_INTERVAL;
        world.check_due().await;
    }
    assert_eq!(
        world
            .domains
            .get(&world.acme, domain.id())
            .await
            .expect("read")
            .status(),
        DomainStatus::Unverified
    );
    assert_eq!(world.host_name(&world.acme).await, None);
    let events = world.units_of_work.committed_events();
    let removal = events
        .iter()
        .find(|event| event.event_type == "tenant.host_removed")
        .expect("the host removed");
    assert_eq!(removal.payload["reason"], "domain_lost");
    assert_eq!(removal.metadata.actor, Actor::System);
    let removal_at = events
        .iter()
        .position(|event| event.event_type == "tenant.host_removed");
    let loss_at = events
        .iter()
        .position(|event| event.event_type == "tenant.domain_verification_lost");
    assert!(removal_at < loss_at, "the host is removed with the loss");
}

#[tokio::test]
async fn a_lost_domain_checked_by_an_administrator_loses_its_host_too() {
    let world = world().await;
    let domain = world.verified(&world.acme, "login.example.com").await;
    world
        .hosts
        .set(&world.acme, domain.id(), administrator())
        .await
        .expect("made");
    world
        .resolver
        .answer(&domain.record_name(), TxtAnswer::NoRecords);
    world
        .domains
        .verify(&world.acme, domain.id(), administrator())
        .await
        .expect("failing");
    world.clock.advance(GRACE);
    let lost = world
        .domains
        .verify(&world.acme, domain.id(), administrator())
        .await
        .expect("lost");
    assert_eq!(lost.status(), DomainStatus::Unverified);
    assert_eq!(world.host_name(&world.acme).await, None);
}

#[tokio::test]
async fn a_host_is_served_only_for_an_active_tenant_holding_its_domain() {
    let world = world().await;
    let domain = world.verified(&world.acme, "login.example.com").await;
    world
        .hosts
        .set(&world.acme, domain.id(), administrator())
        .await
        .expect("made");
    assert!(
        world
            .hosts
            .is_served("login.example.com")
            .await
            .expect("read")
    );
    assert!(
        world
            .hosts
            .is_served("LOGIN.example.com.")
            .await
            .expect("read")
    );
    assert!(
        !world
            .hosts
            .is_served("other.example.com")
            .await
            .expect("read")
    );
    assert!(!world.hosts.is_served("not a name").await.expect("read"));
    let found = world
        .hosts
        .tenant_of("login.example.com")
        .await
        .expect("read")
        .expect("found");
    assert_eq!(found.tenant_id, world.acme.tenant_id());
    assert_eq!(found.slug.as_str(), "acme");
    let listed = world.hosts.list().await.expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name.as_str(), "login.example.com");
    assert_eq!(listed[0].tenant.slug.as_str(), "acme");

    // Suspended, the tenant's host is found but not served.
    let mut uow = world.units_of_work.begin(&world.acme).await.expect("begin");
    let mut tenant = world
        .tenants
        .get(uow.as_mut())
        .await
        .expect("get")
        .expect("acme");
    tenant.suspend("a test", START).expect("suspended");
    world
        .tenants
        .update(uow.as_mut(), &tenant)
        .await
        .expect("update");
    uow.commit().await.expect("commit");
    assert_eq!(
        world
            .hosts
            .tenant_of("login.example.com")
            .await
            .expect("read")
            .expect("found")
            .status,
        TenantStatus::Suspended
    );
    assert!(
        !world
            .hosts
            .is_served("login.example.com")
            .await
            .expect("read")
    );
}

#[tokio::test]
async fn no_host_is_found_where_the_installation_offers_none() {
    let world = world().await;
    let domain = world.verified(&world.acme, "login.example.com").await;
    world
        .hosts
        .set(&world.acme, domain.id(), administrator())
        .await
        .expect("made");
    // The same store, read by an installation that stopped offering hosts.
    let none = in_memory_hosts(
        Arc::new(world.units_of_work.clone()),
        world.store.clone(),
        world.tenants.clone(),
        world.clock.clone(),
        HostOffer::none(),
    );
    assert_eq!(
        none.tenant_of("login.example.com").await.expect("read"),
        None
    );
    assert!(!none.is_served("login.example.com").await.expect("read"));
    assert!(
        world
            .hosts
            .tenant_of("login.example.com")
            .await
            .expect("read")
            .is_some()
    );
}

#[tokio::test]
async fn one_tenant_never_reads_or_removes_another_tenants_host() {
    let world = world().await;
    let domain = world.verified(&world.acme, "login.example.com").await;
    world
        .hosts
        .set(&world.acme, domain.id(), administrator())
        .await
        .expect("made");
    assert_eq!(
        world.hosts.get(&world.globex).await.expect("read").host,
        None
    );
    let refused = world
        .hosts
        .remove(&world.globex, administrator())
        .await
        .expect_err("globex has none");
    assert_eq!(refused.code(), "tenant.host_not_found");
    let refused = world
        .hosts
        .set(&world.globex, domain.id(), administrator())
        .await
        .expect_err("acme's domain");
    assert_eq!(refused.code(), "tenant.domain_not_found");
    // Globex cannot even claim the name acme holds, so never makes it a host.
    let refused = world
        .domains
        .claim(&world.globex, "login.example.com", administrator())
        .await
        .expect_err("held");
    assert_eq!(refused.code(), "tenant.domain_taken");
    assert_eq!(
        world.host_name(&world.acme).await.as_deref(),
        Some("login.example.com")
    );
}
