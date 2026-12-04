//! A person's data: a deletion the person asks for, cancelled by signing
//! in and carried out when due; the erasure that marking a person Deleted
//! asks for; the users among some identifiers; and an export recorded. See
//! `docs/architecture/contexts/identity.md`, "A person's data".

use hodor_identity::api::{
    CreateUser, DELETION_REQUESTED, IdentifierKind, IdentityService, Profile, USER_REMOVED,
    UserKind, UserStatus,
};
use hodor_identity::testing::{InMemoryUsers, RecordingEraser, RecordingPersonAccess};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{
    Caller, ErrorKind, TenantContext, TenantId, Timestamp, UnitOfWorkFactory, UserId,
};
use std::sync::Arc;
use time::Duration;

struct World {
    service: IdentityService,
    units_of_work: InMemoryUnitOfWorkFactory,
    clock: Arc<FixedClock>,
    access: RecordingPersonAccess,
    eraser: RecordingEraser,
    tenant: TenantContext,
}

fn world() -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH));
    let access = RecordingPersonAccess::default();
    let eraser = RecordingEraser::default();
    let service = IdentityService::new(
        Arc::new(units_of_work.clone()),
        Arc::new(InMemoryUsers::default()),
        clock.clone(),
    )
    .with_person_access(Arc::new(access.clone()))
    .with_eraser(Arc::new(eraser.clone()));
    World {
        service,
        units_of_work,
        clock,
        access,
        eraser,
        tenant: TenantContext::assume(TenantId::generate()),
    }
}

async fn active(world: &World, email: &str) -> UserId {
    let user = world
        .service
        .create(
            &world.tenant,
            CreateUser {
                kind: UserKind::Human,
                identifiers: vec![
                    (IdentifierKind::Email, email.to_owned()),
                    (IdentifierKind::Username, email.replace('@', "-")),
                ],
                profile: Profile::default(),
                confirmed: true,
            },
            Caller::system(),
        )
        .await
        .expect("create");
    if user.status() != UserStatus::Active {
        world
            .service
            .activate(&world.tenant, user.id(), Caller::system())
            .await
            .expect("activate");
    }
    user.id()
}

const GRACE: Duration = Duration::days(14);

#[tokio::test]
async fn asking_marks_the_deletion_due_and_ends_what_the_person_holds() {
    let world = world();
    let id = active(&world, "ana@example.com").await;
    let before = world.units_of_work.committed_events().len();

    let user = world
        .service
        .request_deletion(&world.tenant, id, GRACE, Caller::system())
        .await
        .expect("asked");

    let due = Timestamp::UNIX_EPOCH + GRACE;
    assert_eq!(user.deletion_due_at(), Some(due));
    assert_eq!(user.status(), UserStatus::Active);
    let events = world.units_of_work.committed_events();
    assert_eq!(events.len(), before + 1);
    assert_eq!(events[before].event_type, "identity.deletion_requested");
    assert_eq!(
        events[before].payload["due_at"],
        serde_json::json!("1970-01-15T00:00:00Z")
    );
    assert_eq!(
        world.access.calls(),
        [(world.tenant.tenant_id(), id, DELETION_REQUESTED)]
    );
    assert!(world.eraser.calls().is_empty(), "nothing is erased yet");
}

#[tokio::test]
async fn asking_twice_or_for_someone_who_is_not_active_is_refused() {
    let world = world();
    let id = active(&world, "ana@example.com").await;
    world
        .service
        .request_deletion(&world.tenant, id, GRACE, Caller::system())
        .await
        .expect("asked");

    let again = world
        .service
        .request_deletion(&world.tenant, id, GRACE, Caller::system())
        .await
        .expect_err("asked already");
    assert_eq!(again.code(), "identity.invalid_transition");

    let suspended = active(&world, "bia@example.com").await;
    world
        .service
        .suspend(&world.tenant, suspended, "on leave", Caller::system())
        .await
        .expect("suspend");
    let error = world
        .service
        .request_deletion(&world.tenant, suspended, GRACE, Caller::system())
        .await
        .expect_err("suspended");
    assert_eq!(error.code(), "identity.invalid_transition");
    assert_eq!(
        world.access.calls().len(),
        2,
        "one deletion, one suspension"
    );
}

#[tokio::test]
async fn a_sign_in_cancels_a_deletion_that_is_due_and_nothing_else() {
    let world = world();
    let id = active(&world, "ana@example.com").await;
    world
        .service
        .request_deletion(&world.tenant, id, GRACE, Caller::system())
        .await
        .expect("asked");

    let mut uow = world.units_of_work.begin(&world.tenant).await.expect("uow");
    let cancelled = world
        .service
        .cancel_deletion_in(uow.as_mut(), id, Caller::system())
        .await
        .expect("cancelled");
    uow.commit().await.expect("commit");
    assert!(cancelled);
    assert_eq!(
        world
            .units_of_work
            .committed_event_types()
            .last()
            .map(String::as_str),
        Some("identity.deletion_cancelled")
    );
    let user = world.service.get(&world.tenant, id).await.expect("user");
    assert_eq!(user.deletion_due_at(), None);

    let count = world.units_of_work.committed_events().len();
    let mut uow = world.units_of_work.begin(&world.tenant).await.expect("uow");
    let cancelled = world
        .service
        .cancel_deletion_in(uow.as_mut(), id, Caller::system())
        .await
        .expect("nothing to cancel");
    uow.commit().await.expect("commit");
    assert!(!cancelled);
    assert_eq!(world.units_of_work.committed_events().len(), count);
}

#[tokio::test]
async fn a_deletion_is_carried_out_only_once_due_and_only_if_still_asked() {
    let world = world();
    let id = active(&world, "ana@example.com").await;
    world
        .service
        .request_deletion(&world.tenant, id, GRACE, Caller::system())
        .await
        .expect("asked");

    world.clock.advance(GRACE - Duration::seconds(1));
    let early = world
        .service
        .carry_out_deletion(&world.tenant, id)
        .await
        .expect("not yet");
    assert!(!early);
    assert_eq!(
        world
            .service
            .get(&world.tenant, id)
            .await
            .expect("user")
            .status(),
        UserStatus::Active
    );

    world.clock.advance(Duration::seconds(1));
    let before = world.units_of_work.committed_events().len();
    let done = world
        .service
        .carry_out_deletion(&world.tenant, id)
        .await
        .expect("due");
    assert!(done);
    let user = world.service.get(&world.tenant, id).await.expect("user");
    assert_eq!(user.status(), UserStatus::Deleted);
    assert_eq!(user.deletion_due_at(), None);
    assert!(user.identifiers().is_empty());
    let events = world.units_of_work.committed_events();
    assert_eq!(
        events[before..]
            .iter()
            .map(|event| event.event_type.as_str())
            .collect::<Vec<_>>(),
        ["identity.user_deactivated", "identity.user_deleted"]
    );
    assert!(
        events[before..]
            .iter()
            .all(|event| event.metadata.actor == hodor_kernel::Actor::System),
        "Hodor itself is the actor"
    );
    assert_eq!(
        world.access.calls().last(),
        Some(&(world.tenant.tenant_id(), id, USER_REMOVED))
    );

    // Done once: a second pass finds nothing due.
    let again = world
        .service
        .carry_out_deletion(&world.tenant, id)
        .await
        .expect("nothing due");
    assert!(!again);
}

#[tokio::test]
async fn a_cancelled_deletion_is_never_carried_out() {
    let world = world();
    let id = active(&world, "ana@example.com").await;
    world
        .service
        .request_deletion(&world.tenant, id, Duration::ZERO, Caller::system())
        .await
        .expect("asked");
    let mut uow = world.units_of_work.begin(&world.tenant).await.expect("uow");
    world
        .service
        .cancel_deletion_in(uow.as_mut(), id, Caller::system())
        .await
        .expect("cancelled");
    uow.commit().await.expect("commit");

    world.clock.advance(Duration::days(1));
    let done = world
        .service
        .carry_out_deletion(&world.tenant, id)
        .await
        .expect("nothing due");
    assert!(!done);
    assert_eq!(
        world
            .service
            .get(&world.tenant, id)
            .await
            .expect("user")
            .status(),
        UserStatus::Active
    );
    assert!(world.eraser.calls().is_empty());
}

#[tokio::test]
async fn marking_a_person_deleted_erases_the_other_contexts_with_their_addresses() {
    let world = world();
    let id = active(&world, "Ana@Example.com").await;

    world
        .service
        .remove_person(&world.tenant, id, Caller::system())
        .await
        .expect("removed");

    let calls = world.eraser.calls();
    assert_eq!(calls.len(), 1);
    let (tenant, person, identifiers) = &calls[0];
    assert_eq!(*tenant, world.tenant.tenant_id());
    assert_eq!(*person, id);
    assert_eq!(
        identifiers,
        &[
            (IdentifierKind::Email, "ana@example.com".to_owned()),
            (IdentifierKind::Username, "ana-example.com".to_owned()),
        ]
    );
}

#[tokio::test]
async fn a_refused_removal_erases_nothing() {
    let world = world();
    let id = active(&world, "ana@example.com").await;
    let error = world
        .service
        .mark_deleted(&world.tenant, id, Caller::system())
        .await
        .expect_err("an active person is deactivated first");
    assert_eq!(error.kind(), ErrorKind::Conflict);
    assert!(world.eraser.calls().is_empty());
}

#[tokio::test]
async fn the_users_among_some_identifiers_are_those_of_the_tenant() {
    let world = world();
    let ana = active(&world, "ana@example.com").await;
    let bia = active(&world, "bia@example.com").await;
    let elsewhere = TenantContext::assume(TenantId::generate());
    let other = world
        .service
        .create(
            &elsewhere,
            CreateUser {
                kind: UserKind::Human,
                identifiers: vec![(IdentifierKind::Email, "caio@example.com".to_owned())],
                profile: Profile::default(),
                confirmed: false,
            },
            Caller::system(),
        )
        .await
        .expect("create")
        .id();
    let nobody = UserId::generate();

    let among = world
        .service
        .users_among(&world.tenant, &[ana, nobody, bia, other])
        .await
        .expect("among");

    assert_eq!(among.len(), 2);
    assert!(among.contains(&ana));
    assert!(among.contains(&bia));
}

#[tokio::test]
async fn an_export_is_recorded_with_who_made_it() {
    let world = world();
    let id = active(&world, "ana@example.com").await;

    world
        .service
        .record_export(&world.tenant, id, Caller::system())
        .await
        .expect("recorded");

    let events = world.units_of_work.committed_events();
    let last = events.last().expect("an event");
    assert_eq!(last.event_type, "identity.personal_data_exported");
    assert_eq!(last.payload["user_id"], serde_json::json!(id.to_string()));

    let missing = world
        .service
        .record_export(&world.tenant, UserId::generate(), Caller::system())
        .await
        .expect_err("no such person");
    assert_eq!(missing.kind(), ErrorKind::NotFound);
}
