//! Phone numbers as login identifiers: added only verified, one a person,
//! unique in the tenant and moved to whoever verifies them. See
//! `docs/architecture/contexts/identity.md`, "Phone numbers".

use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
use hodor_identity::testing::InMemoryUsers;
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{Caller, TenantContext, TenantId, Timestamp, UnitOfWorkFactory, UserId};
use std::sync::Arc;

struct World {
    service: IdentityService,
    units_of_work: InMemoryUnitOfWorkFactory,
    tenant: TenantContext,
}

fn world() -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    World {
        service: IdentityService::new(
            Arc::new(units_of_work.clone()),
            Arc::new(InMemoryUsers::default()),
            Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH)),
        ),
        units_of_work,
        tenant: TenantContext::assume(TenantId::generate()),
    }
}

impl World {
    async fn person(&self, email: &str) -> UserId {
        self.service
            .create(
                &self.tenant,
                CreateUser {
                    kind: UserKind::Human,
                    identifiers: vec![(IdentifierKind::Email, email.to_owned())],
                    profile: Profile::default(),
                    confirmed: true,
                },
                Caller::system(),
            )
            .await
            .expect("create")
            .id()
    }

    async fn give(&self, user: UserId, phone: &str) -> Option<UserId> {
        let mut uow = self.units_of_work.begin(&self.tenant).await.expect("begin");
        let (_, taken_from) = self
            .service
            .give_verified_phone_in(uow.as_mut(), user, phone, Caller::system())
            .await
            .expect("give");
        uow.commit().await.expect("commit");
        taken_from
    }

    async fn phone_of(&self, user: UserId) -> Option<(String, bool, bool)> {
        self.service
            .get(&self.tenant, user)
            .await
            .expect("get")
            .primary_identifier(IdentifierKind::Phone)
            .map(|phone| {
                (
                    phone.value.normalized().to_owned(),
                    phone.is_verified(),
                    phone.primary,
                )
            })
    }

    fn events(&self) -> Vec<(String, serde_json::Value)> {
        self.units_of_work
            .committed_events()
            .into_iter()
            .map(|event| (event.event_type, event.payload))
            .collect()
    }
}

#[tokio::test]
async fn a_number_given_is_verified_primary_and_finds_the_person() {
    let world = world();
    let ana = world.person("ana@example.com").await;
    assert_eq!(world.give(ana, "+55 (11) 91234-5678").await, None);
    assert_eq!(
        world.phone_of(ana).await,
        Some(("+5511912345678".to_owned(), true, true))
    );
    let found = world
        .service
        .find_by_login(&world.tenant, "+55 11 91234 5678")
        .await
        .expect("find")
        .map(|user| user.id());
    assert_eq!(found, Some(ana));
    let types: Vec<String> = world.events().into_iter().map(|(kind, _)| kind).collect();
    assert!(types.ends_with(&[
        "identity.identifier_added".to_owned(),
        "identity.identifier_verified".to_owned()
    ]));
    // No event carries the number.
    assert!(!format!("{:?}", world.events()).contains("5511912345678"));
}

#[tokio::test]
async fn a_new_number_replaces_the_one_the_person_had() {
    let world = world();
    let ana = world.person("ana@example.com").await;
    world.give(ana, "+5511912345678").await;
    world.give(ana, "+351912345678").await;
    assert_eq!(
        world.phone_of(ana).await.map(|(number, ..)| number),
        Some("+351912345678".to_owned())
    );
    let user = world.service.get(&world.tenant, ana).await.expect("get");
    let phones = user
        .identifiers()
        .iter()
        .filter(|identifier| identifier.value.kind() == IdentifierKind::Phone)
        .count();
    assert_eq!(phones, 1);
    assert!(
        world
            .service
            .find_by_login(&world.tenant, "+5511912345678")
            .await
            .expect("find")
            .is_none()
    );
    // Giving the same number again is refused.
    let mut uow = world
        .units_of_work
        .begin(&world.tenant)
        .await
        .expect("begin");
    let again = world
        .service
        .give_verified_phone_in(uow.as_mut(), ana, "+351 912 345 678", Caller::system())
        .await
        .expect_err("the same number");
    assert_eq!(again.code(), "identity.identifier_duplicate");
}

#[tokio::test]
async fn a_number_moves_to_whoever_verifies_it_and_the_other_is_named() {
    let world = world();
    let ana = world.person("ana@example.com").await;
    let bia = world.person("bia@example.com").await;
    world.give(ana, "+5511912345678").await;
    assert_eq!(world.give(bia, "+5511912345678").await, Some(ana));
    assert_eq!(world.phone_of(ana).await, None);
    assert_eq!(
        world.phone_of(bia).await.map(|(number, ..)| number),
        Some("+5511912345678".to_owned())
    );
    let removed = world
        .events()
        .into_iter()
        .find(|(kind, _)| kind == "identity.identifier_removed")
        .expect("removed from ana");
    assert_eq!(removed.1["reason"], "claimed_by_another");
    assert_eq!(removed.1["user_id"], ana.to_string());
    assert_eq!(removed.1["identifier_kind"], "phone");
}

#[tokio::test]
async fn nobody_adds_a_number_any_other_way() {
    let world = world();
    let ana = world.person("ana@example.com").await;
    let refused = world
        .service
        .add_identifier(
            &world.tenant,
            ana,
            IdentifierKind::Phone,
            "+5511912345678",
            Caller::system(),
        )
        .await
        .expect_err("refused");
    assert_eq!(refused.code(), "identity.phone_number_refused");
    let refused = world
        .service
        .create(
            &world.tenant,
            CreateUser {
                kind: UserKind::Human,
                identifiers: vec![(IdentifierKind::Phone, "+5511912345678".to_owned())],
                profile: Profile::default(),
                confirmed: true,
            },
            Caller::system(),
        )
        .await
        .expect_err("refused");
    assert_eq!(refused.code(), "identity.phone_number_refused");
    let mut uow = world
        .units_of_work
        .begin(&world.tenant)
        .await
        .expect("begin");
    let malformed = world
        .service
        .give_verified_phone_in(uow.as_mut(), ana, "11 91234-5678", Caller::system())
        .await
        .expect_err("no country code");
    assert_eq!(malformed.code(), "identity.phone_number_invalid");
}

#[tokio::test]
async fn removing_a_number_is_recorded_and_a_missing_one_is_said() {
    let world = world();
    let ana = world.person("ana@example.com").await;
    let missing = world
        .service
        .remove_phone(&world.tenant, ana, Caller::system())
        .await
        .expect_err("none");
    assert_eq!(missing.code(), "identity.phone_number_not_found");
    world.give(ana, "+5511912345678").await;
    world
        .service
        .remove_phone(&world.tenant, ana, Caller::system())
        .await
        .expect("remove");
    assert_eq!(world.phone_of(ana).await, None);
    let removed = world
        .events()
        .into_iter()
        .rfind(|(kind, _)| kind == "identity.identifier_removed")
        .expect("recorded");
    assert_eq!(removed.1["reason"], "removed");
}

#[tokio::test]
async fn another_tenant_does_not_find_the_number() {
    let world = world();
    let ana = world.person("ana@example.com").await;
    world.give(ana, "+5511912345678").await;
    let elsewhere = TenantContext::assume(TenantId::generate());
    assert!(
        world
            .service
            .find_by_login(&elsewhere, "+5511912345678")
            .await
            .expect("find")
            .is_none()
    );
}
