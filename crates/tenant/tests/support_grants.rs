//! Support grants, run against the in-memory ports: asked from the system
//! tenant, answered by the tenant they reach, and never seen or used from
//! any other.

use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{Actor, Caller, TenantContext, Timestamp, UserId};
use hodor_tenant::api::{
    CreateTenant, SupportGrant, SupportGrantId, SupportGrantService, SupportGrantState,
    SupportRead, SupportRequest, TenantService,
};
use hodor_tenant::testing::{
    InMemorySupportGrants, InMemoryTenants, SupportGrantPorts, in_memory_support_grants,
    run_support_grant_contract,
};
use std::sync::Arc;
use time::Duration;

struct World {
    grants: SupportGrantService,
    tenants: TenantService,
    store: InMemorySupportGrants,
    clock: Arc<FixedClock>,
    units_of_work: InMemoryUnitOfWorkFactory,
    system: TenantContext,
    acme: TenantContext,
    globex: TenantContext,
    /// A platform administrator, by their identifier in the system tenant.
    support: UserId,
}

fn create(slug: &str, system: bool) -> CreateTenant {
    CreateTenant {
        slug: slug.to_owned(),
        display_name: "Example".to_owned(),
        open_registration: false,
        system,
    }
}

async fn world() -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let tenants = InMemoryTenants::default();
    let store = InMemorySupportGrants::default();
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH));
    let service = TenantService::new(
        Arc::new(units_of_work.clone()),
        Arc::new(tenants.clone()),
        Arc::new(tenants.clone()),
        clock.clone(),
    );
    let mut contexts = Vec::new();
    for (slug, system) in [("system", true), ("acme", false), ("globex", false)] {
        let tenant = service
            .create(create(slug, system), Caller::system())
            .await
            .expect("tenant");
        contexts.push(TenantContext::assume(tenant.id()));
    }
    let globex = contexts.pop().expect("globex");
    let acme = contexts.pop().expect("acme");
    let system = contexts.pop().expect("system");
    World {
        grants: in_memory_support_grants(
            Arc::new(units_of_work.clone()),
            store.clone(),
            tenants,
            clock.clone(),
        ),
        tenants: service,
        store,
        clock,
        units_of_work,
        system,
        acme,
        globex,
        support: UserId::generate(),
    }
}

fn request(person: UserId) -> SupportRequest {
    SupportRequest {
        requested_by: person,
        requester: "support@hodor.example".to_owned(),
        reason: "Ticket 4512: ana cannot sign in".to_owned(),
        scope: vec!["users:read".to_owned(), "audit:read".to_owned()],
        minutes: 60,
    }
}

fn as_person(person: UserId) -> Caller {
    Caller {
        actor: Actor::User(person),
        ..Caller::system()
    }
}

fn read(person: UserId, permission: &str) -> SupportRead<'_> {
    SupportRead {
        person,
        permission,
        operation: "GET /users/{user_id}",
        path: "/users/0193f1c2",
    }
}

impl World {
    async fn ask(&self, slug: &str) -> SupportGrant {
        self.grants
            .ask(
                &self.system,
                slug,
                request(self.support),
                as_person(self.support),
            )
            .await
            .expect("asked")
    }

    async fn approved(&self) -> SupportGrant {
        let grant = self.ask("acme").await;
        self.grants
            .approve(&self.acme, grant.id(), Caller::system())
            .await
            .expect("approved")
    }

    fn events_of(&self, tenant: &TenantContext) -> Vec<(String, Actor)> {
        self.units_of_work
            .committed_events()
            .into_iter()
            .filter(|event| event.metadata.tenant_id == tenant.tenant_id())
            .filter(|event| event.event_type.starts_with("tenant.support_grant"))
            .map(|event| (event.event_type, event.metadata.actor))
            .collect()
    }
}

#[tokio::test]
async fn the_in_memory_store_passes_the_contract() {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    run_support_grant_contract(SupportGrantPorts {
        units_of_work: &units_of_work,
        grants: &InMemorySupportGrants::default(),
    })
    .await;
}

#[tokio::test]
async fn a_grant_asked_from_the_system_tenant_is_written_and_recorded_in_the_tenant_it_reaches() {
    let world = world().await;
    let grant = world.ask("acme").await;
    assert_eq!(
        grant.state_at(Timestamp::UNIX_EPOCH),
        SupportGrantState::Requested
    );
    assert_eq!(
        world.grants.get(&world.acme, grant.id()).await,
        Ok(grant.clone())
    );
    assert_eq!(
        world.events_of(&world.acme),
        vec![(
            "tenant.support_grant_requested".to_owned(),
            Actor::User(world.support)
        )]
    );
    assert!(world.events_of(&world.system).is_empty());
    assert!(
        world
            .grants
            .list(&world.system)
            .await
            .expect("list")
            .is_empty()
    );
    assert!(
        world
            .grants
            .list(&world.globex)
            .await
            .expect("list")
            .is_empty()
    );
    assert_eq!(
        world.grants.asked(&world.system, "acme").await,
        Ok(vec![grant.clone()])
    );
    assert_eq!(
        world
            .grants
            .asked_one(&world.system, "acme", grant.id())
            .await,
        Ok(grant)
    );
}

#[tokio::test]
async fn only_the_system_tenant_asks_and_never_of_itself_or_of_a_tenant_not_active() {
    let world = world().await;
    for from in [&world.acme, &world.globex] {
        let refused = world
            .grants
            .ask(from, "globex", request(world.support), Caller::system())
            .await
            .expect_err("not the system tenant");
        assert_eq!(refused.code(), "tenant.not_found");
        let refused = world
            .grants
            .asked(from, "acme")
            .await
            .expect_err("not the system tenant");
        assert_eq!(refused.code(), "tenant.not_found");
    }
    let refused = world
        .grants
        .ask(
            &world.system,
            "system",
            request(world.support),
            Caller::system(),
        )
        .await
        .expect_err("the system tenant");
    assert_eq!(refused.code(), "tenant.system_tenant_protected");
    let refused = world
        .grants
        .ask(
            &world.system,
            "initech",
            request(world.support),
            Caller::system(),
        )
        .await
        .expect_err("no such tenant");
    assert_eq!(refused.code(), "tenant.not_found");

    world
        .tenants
        .suspend(&world.globex, "unpaid", Caller::system())
        .await
        .expect("suspended");
    let refused = world
        .grants
        .ask(
            &world.system,
            "globex",
            request(world.support),
            Caller::system(),
        )
        .await
        .expect_err("suspended");
    assert_eq!(refused.code(), "tenant.not_active");
    assert!(world.events_of(&world.globex).is_empty());
}

#[tokio::test]
async fn an_approved_grant_admits_its_person_within_its_scope_and_records_each_read() {
    let world = world().await;
    let grant = world.approved().await;
    let admitted = world
        .grants
        .admit(
            &world.acme,
            grant.id(),
            read(world.support, "users:read"),
            Caller::system(),
        )
        .await
        .expect("admitted");
    assert_eq!(admitted.id(), grant.id());
    let used = world
        .units_of_work
        .committed_events()
        .into_iter()
        .rev()
        .find(|event| event.event_type == "tenant.support_grant_used")
        .expect("recorded");
    assert_eq!(used.metadata.tenant_id, world.acme.tenant_id());
    assert_eq!(used.metadata.actor, Actor::User(world.support));
    assert_eq!(used.payload["grant_id"], grant.id().to_string());
    assert_eq!(used.payload["operation"], "GET /users/{user_id}");
    assert_eq!(used.payload["path"], "/users/0193f1c2");

    let outside = world
        .grants
        .admit(
            &world.acme,
            grant.id(),
            read(world.support, "keys:read"),
            Caller::system(),
        )
        .await
        .expect_err("outside the scope");
    assert_eq!(outside.code(), "tenant.support_grant_outside_scope");
}

#[tokio::test]
async fn a_grant_admits_nobody_else_nowhere_else_and_never_before_or_after_it_is_in_force() {
    let world = world().await;
    let waiting = world.ask("acme").await;
    let refused = world
        .grants
        .admit(
            &world.acme,
            waiting.id(),
            read(world.support, "users:read"),
            Caller::system(),
        )
        .await
        .expect_err("waiting");
    assert_eq!(refused.code(), "tenant.support_grant_not_in_force");

    let grant = world.approved().await;
    let attempts = [
        // Another platform administrator.
        (&world.acme, grant.id(), UserId::generate()),
        // Another tenant: the grant is unknown there.
        (&world.globex, grant.id(), world.support),
        // The system tenant itself.
        (&world.system, grant.id(), world.support),
        // A grant that does not exist.
        (&world.acme, SupportGrantId::generate(), world.support),
    ];
    for (tenant, id, person) in attempts {
        let refused = world
            .grants
            .admit(tenant, id, read(person, "users:read"), Caller::system())
            .await
            .expect_err("not in force");
        assert_eq!(refused.code(), "tenant.support_grant_not_in_force");
    }
    assert!(
        world.events_of(&world.globex).is_empty(),
        "nothing is recorded in a tenant the grant does not reach"
    );

    world.clock.advance(Duration::minutes(60));
    let refused = world
        .grants
        .admit(
            &world.acme,
            grant.id(),
            read(world.support, "users:read"),
            Caller::system(),
        )
        .await
        .expect_err("expired");
    assert_eq!(refused.code(), "tenant.support_grant_not_in_force");
    let read_back = world
        .grants
        .get(&world.acme, grant.id())
        .await
        .expect("grant");
    assert_eq!(
        read_back.state_at(Timestamp::UNIX_EPOCH + Duration::minutes(60)),
        SupportGrantState::Expired
    );
}

#[tokio::test]
async fn an_ended_or_denied_grant_is_never_good_again() {
    let world = world().await;
    let grant = world.approved().await;
    let ended = world
        .grants
        .end(&world.acme, grant.id(), Caller::system())
        .await
        .expect("ended");
    assert_eq!(
        ended.state_at(Timestamp::UNIX_EPOCH),
        SupportGrantState::Ended
    );
    for change in [
        world
            .grants
            .approve(&world.acme, grant.id(), Caller::system())
            .await,
        world
            .grants
            .end(&world.acme, grant.id(), Caller::system())
            .await,
        world
            .grants
            .withdraw(&world.system, "acme", grant.id(), Caller::system())
            .await,
    ] {
        assert_eq!(
            change.expect_err("ended").code(),
            "tenant.support_grant_invalid_transition"
        );
    }
    let refused = world
        .grants
        .admit(
            &world.acme,
            grant.id(),
            read(world.support, "users:read"),
            Caller::system(),
        )
        .await
        .expect_err("ended");
    assert_eq!(refused.code(), "tenant.support_grant_not_in_force");

    let denied = world.ask("acme").await;
    world
        .grants
        .deny(&world.acme, denied.id(), Caller::system())
        .await
        .expect("denied");
    let refused = world
        .grants
        .approve(&world.acme, denied.id(), Caller::system())
        .await
        .expect_err("denied");
    assert_eq!(refused.code(), "tenant.support_grant_invalid_transition");
}

#[tokio::test]
async fn a_request_unanswered_for_a_day_expires() {
    let world = world().await;
    let grant = world.ask("acme").await;
    world.clock.advance(Duration::hours(24));
    let refused = world
        .grants
        .approve(&world.acme, grant.id(), Caller::system())
        .await
        .expect_err("expired");
    assert_eq!(refused.code(), "tenant.support_grant_invalid_transition");
}

#[tokio::test]
async fn the_platform_withdraws_and_the_end_is_recorded_in_the_tenant() {
    let world = world().await;
    let grant = world.approved().await;
    let withdrawn = world
        .grants
        .withdraw(&world.system, "acme", grant.id(), as_person(world.support))
        .await
        .expect("withdrawn");
    assert_eq!(
        withdrawn.snapshot().ended_by,
        Some(Actor::User(world.support))
    );
    let events = world.events_of(&world.acme);
    assert_eq!(
        events.last(),
        Some(&(
            "tenant.support_grant_ended".to_owned(),
            Actor::User(world.support)
        ))
    );
    let ended = world
        .units_of_work
        .committed_events()
        .into_iter()
        .rev()
        .find(|event| event.event_type == "tenant.support_grant_ended")
        .expect("ended");
    assert_eq!(ended.payload["by"], "platform");

    // A tenant cannot withdraw, nor reach another tenant's grant.
    let refused = world
        .grants
        .withdraw(&world.acme, "acme", grant.id(), Caller::system())
        .await
        .expect_err("not the system tenant");
    assert_eq!(refused.code(), "tenant.not_found");
    let refused = world
        .grants
        .withdraw(&world.system, "globex", grant.id(), Caller::system())
        .await
        .expect_err("acme's grant");
    assert_eq!(refused.code(), "tenant.support_grant_not_found");
}

#[tokio::test]
async fn a_tenant_never_answers_or_reads_a_grant_of_another() {
    let world = world().await;
    let grant = world.ask("acme").await;
    for refused in [
        world.grants.get(&world.globex, grant.id()).await,
        world
            .grants
            .approve(&world.globex, grant.id(), Caller::system())
            .await,
        world
            .grants
            .deny(&world.globex, grant.id(), Caller::system())
            .await,
        world
            .grants
            .end(&world.globex, grant.id(), Caller::system())
            .await,
    ] {
        assert_eq!(
            refused.expect_err("acme's grant").code(),
            "tenant.support_grant_not_found"
        );
    }
    let still = world
        .grants
        .get(&world.acme, grant.id())
        .await
        .expect("grant");
    assert_eq!(
        still.state_at(Timestamp::UNIX_EPOCH),
        SupportGrantState::Requested
    );
}

#[tokio::test]
async fn a_read_whose_record_cannot_be_written_is_refused() {
    let world = world().await;
    let grant = world.approved().await;
    world.store.fail();
    let refused = world
        .grants
        .admit(
            &world.acme,
            grant.id(),
            read(world.support, "users:read"),
            Caller::system(),
        )
        .await
        .expect_err("storage is down");
    assert_eq!(refused.code(), "storage.unavailable");
    world.store.recover();
}

#[tokio::test]
async fn the_listing_gives_the_hundred_most_recent_newest_first() {
    let world = world().await;
    let mut asked = Vec::new();
    for _ in 0..102 {
        asked.push(world.ask("acme").await.id());
        world.clock.advance(Duration::seconds(1));
    }
    let listed = world.grants.list(&world.acme).await.expect("list");
    assert_eq!(listed.len(), 100);
    assert_eq!(listed[0].id(), asked[101]);
    assert_eq!(listed[99].id(), asked[2]);
}
