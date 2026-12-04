//! The use cases of break-glass accounts, run against the in-memory ports.

use hodor_identity::api::{
    BreakGlassService, BreakGlassUse, CreateUser, IdentifierKind, IdentityService, Profile,
    UserKind,
};
use hodor_identity::testing::{
    BreakGlassPorts, InMemoryBreakGlassAccounts, InMemoryUsers, run_break_glass_contract,
};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{Actor, Caller, TenantContext, TenantId, Timestamp, UserId};
use std::sync::Arc;
use time::Duration;

struct World {
    service: BreakGlassService,
    identity: IdentityService,
    units_of_work: InMemoryUnitOfWorkFactory,
    clock: Arc<FixedClock>,
    tenant: TenantContext,
}

fn world() -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let users = InMemoryUsers::default();
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH));
    World {
        service: BreakGlassService::new(
            Arc::new(units_of_work.clone()),
            Arc::new(InMemoryBreakGlassAccounts::over(users.clone())),
            Arc::new(users.clone()),
            clock.clone(),
        ),
        identity: IdentityService::new(
            Arc::new(units_of_work.clone()),
            Arc::new(users),
            clock.clone(),
        ),
        units_of_work,
        clock,
        tenant: TenantContext::assume(TenantId::generate()),
    }
}

impl World {
    async fn user(&self, tenant: &TenantContext, kind: UserKind, email: &str) -> UserId {
        let identifiers = if kind == UserKind::Human {
            vec![(IdentifierKind::Email, email.to_owned())]
        } else {
            Vec::new()
        };
        self.identity
            .create(
                tenant,
                CreateUser {
                    kind,
                    identifiers,
                    profile: Profile {
                        display_name: Some(email.to_owned()),
                        locale: None,
                    },
                    confirmed: true,
                },
                Caller::system(),
            )
            .await
            .expect("user")
            .id()
    }

    fn events_since(&self, before: usize) -> Vec<String> {
        self.units_of_work.committed_event_types()[before..].to_vec()
    }
}

#[tokio::test]
async fn the_in_memory_store_passes_the_contract() {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let users = InMemoryUsers::default();
    run_break_glass_contract(BreakGlassPorts {
        units_of_work: &units_of_work,
        users: &users,
        accounts: &InMemoryBreakGlassAccounts::over(users.clone()),
    })
    .await;
}

#[tokio::test]
async fn a_person_is_marked_and_the_marking_is_recorded() {
    let world = world();
    let ana = world
        .user(&world.tenant, UserKind::Human, "ana@example.com")
        .await;
    let administrator = UserId::generate();
    let before = world.units_of_work.committed_event_types().len();
    let caller = Caller {
        actor: Actor::User(administrator),
        ..Caller::system()
    };
    let account = world
        .service
        .mark(&world.tenant, ana, "In the safe", caller)
        .await
        .expect("marked");
    assert_eq!(account.snapshot().marked_by, Actor::User(administrator));
    assert_eq!(
        world.events_since(before),
        vec!["identity.break_glass_account_marked"]
    );
    assert_eq!(world.service.get(&world.tenant, ana).await, Ok(account));
}

#[tokio::test]
async fn a_use_of_a_marked_person_is_counted_and_recorded_with_the_person_as_actor() {
    let world = world();
    let ana = world
        .user(&world.tenant, UserKind::Human, "ana@example.com")
        .await;
    world
        .service
        .mark(&world.tenant, ana, "In the safe", Caller::system())
        .await
        .expect("marked");
    world.clock.advance(Duration::hours(2));
    let before = world.units_of_work.committed_event_types().len();
    let marked = world
        .service
        .record_use(
            &world.tenant,
            ana,
            BreakGlassUse::SignIn,
            Some("session".to_owned()),
            Caller::system(),
        )
        .await
        .expect("recorded");
    assert!(marked);
    let events = world.units_of_work.committed_events();
    let used = events.last().expect("an event");
    assert_eq!(used.event_type, "identity.break_glass_account_used");
    assert_eq!(used.metadata.actor, Actor::User(ana));
    assert_eq!(used.payload["how"], "sign_in");
    assert_eq!(used.payload["session_id"], "session");
    assert_eq!(world.events_since(before).len(), 1);

    let account = world.service.get(&world.tenant, ana).await.expect("mark");
    assert_eq!(account.snapshot().uses, 1);
    assert_eq!(
        account.snapshot().first_used_at,
        Some(Timestamp::UNIX_EPOCH + Duration::hours(2))
    );
}

#[tokio::test]
async fn a_use_of_someone_unmarked_records_nothing() {
    let world = world();
    let ana = world
        .user(&world.tenant, UserKind::Human, "ana@example.com")
        .await;
    let before = world.units_of_work.committed_event_types().len();
    let marked = world
        .service
        .record_use(
            &world.tenant,
            ana,
            BreakGlassUse::StepUp,
            None,
            Caller::system(),
        )
        .await
        .expect("nothing to record");
    assert!(!marked);
    assert!(world.events_since(before).is_empty());
}

#[tokio::test]
async fn marking_again_starts_the_count_from_nothing() {
    let world = world();
    let ana = world
        .user(&world.tenant, UserKind::Human, "ana@example.com")
        .await;
    world
        .service
        .mark(&world.tenant, ana, "In the safe", Caller::system())
        .await
        .expect("marked");
    world
        .service
        .record_use(
            &world.tenant,
            ana,
            BreakGlassUse::AccessToken,
            None,
            Caller::system(),
        )
        .await
        .expect("recorded");
    let again = world
        .service
        .mark(&world.tenant, ana, "Sealed again", Caller::system())
        .await
        .expect("marked again");
    assert!(!again.was_used());
    assert_eq!(again.snapshot().reason, "Sealed again");
}

#[tokio::test]
async fn a_workload_an_unknown_user_and_an_eleventh_mark_are_refused() {
    let world = world();
    let robot = world
        .user(&world.tenant, UserKind::ServiceAccount, "robot")
        .await;
    let refused = world
        .service
        .mark(&world.tenant, robot, "reason", Caller::system())
        .await
        .expect_err("not a person");
    assert_eq!(refused.code(), "identity.break_glass_account_not_a_person");

    let refused = world
        .service
        .mark(
            &world.tenant,
            UserId::generate(),
            "reason",
            Caller::system(),
        )
        .await
        .expect_err("no such user");
    assert_eq!(refused.code(), "identity.user_not_found");

    let mut marked = Vec::new();
    for index in 0..10 {
        let user = world
            .user(
                &world.tenant,
                UserKind::Human,
                &format!("emergency-{index}@example.com"),
            )
            .await;
        world
            .service
            .mark(&world.tenant, user, "reason", Caller::system())
            .await
            .expect("marked");
        marked.push(user);
    }
    let eleventh = world
        .user(&world.tenant, UserKind::Human, "eleventh@example.com")
        .await;
    let refused = world
        .service
        .mark(&world.tenant, eleventh, "reason", Caller::system())
        .await
        .expect_err("too many");
    assert_eq!(refused.code(), "identity.break_glass_accounts_too_many");
    // One of the ten is marked again: it is not an eleventh.
    world
        .service
        .mark(&world.tenant, marked[3], "again", Caller::system())
        .await
        .expect("marked again");
}

#[tokio::test]
async fn a_mark_is_taken_away_once_and_the_removal_is_recorded() {
    let world = world();
    let ana = world
        .user(&world.tenant, UserKind::Human, "ana@example.com")
        .await;
    let unmarked = world
        .service
        .unmark(&world.tenant, ana, Caller::system())
        .await
        .expect_err("not marked");
    assert_eq!(unmarked.code(), "identity.break_glass_account_not_found");
    world
        .service
        .mark(&world.tenant, ana, "In the safe", Caller::system())
        .await
        .expect("marked");
    let before = world.units_of_work.committed_event_types().len();
    world
        .service
        .unmark(&world.tenant, ana, Caller::system())
        .await
        .expect("unmarked");
    assert_eq!(
        world.events_since(before),
        vec!["identity.break_glass_account_unmarked"]
    );
    assert!(
        world
            .service
            .list(&world.tenant)
            .await
            .expect("list")
            .is_empty()
    );
    let missing = world
        .service
        .get(&world.tenant, UserId::generate())
        .await
        .expect_err("no such user");
    assert_eq!(missing.code(), "identity.user_not_found");
}

#[tokio::test]
async fn a_mark_of_one_tenant_is_nothing_in_another() {
    let world = world();
    let globex = TenantContext::assume(TenantId::generate());
    let ana = world
        .user(&world.tenant, UserKind::Human, "ana@example.com")
        .await;
    world
        .service
        .mark(&world.tenant, ana, "In the safe", Caller::system())
        .await
        .expect("marked");
    assert!(world.service.list(&globex).await.expect("list").is_empty());
    let marked = world
        .service
        .record_use(&globex, ana, BreakGlassUse::SignIn, None, Caller::system())
        .await
        .expect("nothing");
    assert!(!marked);
    let refused = world
        .service
        .mark(&globex, ana, "reason", Caller::system())
        .await
        .expect_err("acme's user");
    assert_eq!(refused.code(), "identity.user_not_found");
    let account = world.service.get(&world.tenant, ana).await.expect("mark");
    assert_eq!(account.snapshot().uses, 0);
}
