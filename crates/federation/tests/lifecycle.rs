//! A provider's lifecycle, run against the in-memory stores: disabling
//! with a policy, the worker's batches, and the groups mappings give and
//! take away. See `docs/architecture/contexts/federation.md`, "Disabling a
//! provider" and "Groups from a provider".

use hodor_federation::api::{
    ChangeProvider, CreateProvider, DisablePolicy, FederationService, GroupMapping,
    MappedMembership, MappedMembershipStore as _, PersonSessions, ProviderKind, ProviderSettings,
    Subject,
};
use hodor_federation::testing::{InMemoryFederation, run_lifecycle_contract};
use hodor_identity::api::{
    CreateUser, GroupMember, GroupService, IdentifierKind, IdentityService, Profile, UserKind,
};
use hodor_identity::testing::{FixedGroupPolicy, InMemoryGroups, InMemoryUsers};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::sealing::testing::FakeSecretBox;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{
    Caller, DomainError, ErrorKind, GroupId, Secret, TenantContext, TenantId, Timestamp,
    UnitOfWork, UnitOfWorkFactory as _, UserId,
};
use std::sync::{Arc, Mutex};

/// Remembers whose sessions were ended, and why.
#[derive(Debug, Default, Clone)]
struct RecordingSessions {
    ended: Arc<Mutex<Vec<(UserId, &'static str)>>>,
}

impl RecordingSessions {
    fn ended(&self) -> Vec<(UserId, &'static str)> {
        self.ended.lock().expect("not poisoned").clone()
    }
}

#[async_trait::async_trait]
impl PersonSessions for RecordingSessions {
    async fn end(
        &self,
        _uow: &mut dyn UnitOfWork,
        person: UserId,
        reason: &'static str,
        _caller: Caller,
    ) -> Result<(), DomainError> {
        self.ended
            .lock()
            .expect("not poisoned")
            .push((person, reason));
        Ok(())
    }
}

struct World {
    service: FederationService,
    stores: InMemoryFederation,
    groups: GroupService,
    identity: IdentityService,
    sessions: RecordingSessions,
    units_of_work: InMemoryUnitOfWorkFactory,
    tenant: TenantContext,
}

fn world() -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let stores = InMemoryFederation::default();
    let users = Arc::new(InMemoryUsers::default());
    let group_store = Arc::new(InMemoryGroups::default());
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH));
    let groups = GroupService::new(
        Arc::new(units_of_work.clone()),
        group_store.clone(),
        users.clone(),
        Arc::new(FixedGroupPolicy(5)),
        clock.clone(),
    );
    let identity = IdentityService::new(Arc::new(units_of_work.clone()), users, clock.clone())
        .with_groups(group_store);
    let sessions = RecordingSessions::default();
    World {
        service: FederationService::new(
            Arc::new(units_of_work.clone()),
            Arc::new(stores.clone()),
            Arc::new(stores.clone()),
            Arc::new(FakeSecretBox),
            clock,
        )
        .with_mapped_groups(Arc::new(stores.clone()), groups.clone())
        .with_person_sessions(Arc::new(sessions.clone())),
        stores,
        groups,
        identity,
        sessions,
        units_of_work,
        tenant: TenantContext::assume(TenantId::generate()),
    }
}

fn settings() -> ProviderSettings {
    ProviderSettings {
        saml: None,
        display_name: "Corporate".to_owned(),
        issuer: "https://login.corporate.example".to_owned(),
        client_id: "hodor".to_owned(),
        scopes: ProviderSettings::default_scopes(),
        creates_users: true,
        trusts_email: false,
        automatic_linking_domains: Vec::new(),
        directory: None,
        apple: None,
        microsoft: None,
        custom_attributes: Default::default(),
        precedence: Default::default(),
        group_mappings: Vec::new(),
        on_disable: Default::default(),
    }
}

fn mapping(value: &str, group_id: GroupId) -> GroupMapping {
    GroupMapping {
        claim: "groups".to_owned(),
        value: value.to_owned(),
        group_id,
    }
}

impl World {
    async fn provider(
        &self,
        alias: &str,
        settings: ProviderSettings,
    ) -> hodor_federation::api::IdentityProvider {
        self.service
            .create_provider(
                &self.tenant,
                CreateProvider {
                    alias: alias.to_owned(),
                    kind: ProviderKind::OpenIdConnect,
                    settings,
                    client_secret: Secret::from("the-client-secret".to_owned()),
                },
                Caller::system(),
            )
            .await
            .expect("create")
    }

    async fn group(&self, name: &str) -> GroupId {
        self.groups
            .create(&self.tenant, name, None, Caller::system())
            .await
            .expect("a group")
            .id()
    }

    async fn person(&self, email: &str) -> UserId {
        self.identity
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
            .expect("a person")
            .id()
    }

    async fn link(&self, provider: &hodor_federation::api::IdentityProvider, people: &[UserId]) {
        let mut uow = self.units_of_work.begin(&self.tenant).await.expect("begin");
        for (place, person) in people.iter().enumerate() {
            self.service
                .link(
                    uow.as_mut(),
                    provider.id(),
                    Subject::parse(&format!("subject-{}-{place}", provider.alias().as_str()))
                        .expect("subject"),
                    *person,
                    Caller::system(),
                )
                .await
                .expect("link");
        }
        uow.commit().await.expect("commit");
    }

    /// Gives `person` `group` as if `provider`'s mapping had: the
    /// membership and its record.
    async fn give(
        &self,
        provider: &hodor_federation::api::IdentityProvider,
        person: UserId,
        group: GroupId,
    ) {
        self.groups
            .add_member(
                &self.tenant,
                group,
                GroupMember::User(person),
                Caller::system(),
            )
            .await
            .expect("member");
        let mut uow = self.units_of_work.begin(&self.tenant).await.expect("begin");
        self.stores
            .insert(
                uow.as_mut(),
                &MappedMembership {
                    provider_id: provider.id(),
                    user_id: person,
                    group_id: group,
                    given_at: Timestamp::UNIX_EPOCH,
                },
            )
            .await
            .expect("record");
        uow.commit().await.expect("commit");
    }

    async fn groups_of(&self, person: UserId) -> Vec<GroupId> {
        self.groups
            .direct_groups(&self.tenant, person)
            .await
            .expect("groups")
            .into_iter()
            .collect()
    }

    fn events_of(&self, event_type: &str) -> Vec<serde_json::Value> {
        self.units_of_work
            .committed_events()
            .into_iter()
            .filter(|event| event.event_type == event_type)
            .map(|event| event.payload)
            .collect()
    }
}

#[tokio::test]
async fn the_in_memory_stores_pass_the_lifecycle_contract() {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let stores = InMemoryFederation::default();
    run_lifecycle_contract(&units_of_work, &stores, &stores, &stores).await;
}

#[tokio::test]
async fn disabling_keeps_a_run_of_the_policy_and_enabling_stops_it() {
    let world = world();
    let mut with_policy = settings();
    with_policy.on_disable = DisablePolicy::EndSessions;
    let provider = world.provider("corporate", with_policy).await;

    // Its own policy, when the administrator gives none.
    let disabled = world
        .service
        .disable_provider(&world.tenant, provider.id(), None, Caller::system())
        .await
        .expect("disable");
    assert!(!disabled.is_enabled());
    let run = disabled.snapshot().policy_run.expect("a run");
    assert_eq!(run.policy, DisablePolicy::EndSessions);
    assert_eq!((run.after, run.people), (None, 0));
    assert_eq!(
        world.events_of("federation.provider_disabled")[0]["policy"],
        "end_sessions"
    );

    // The same policy again changes nothing; another starts a new run.
    world
        .service
        .disable_provider(
            &world.tenant,
            provider.id(),
            Some(DisablePolicy::EndSessions),
            Caller::system(),
        )
        .await
        .expect("again");
    assert_eq!(world.events_of("federation.provider_disabled").len(), 1);
    let unlinking = world
        .service
        .disable_provider(
            &world.tenant,
            provider.id(),
            Some(DisablePolicy::Unlink),
            Caller::system(),
        )
        .await
        .expect("unlink");
    assert_eq!(
        unlinking.snapshot().policy_run.expect("a run").policy,
        DisablePolicy::Unlink
    );
    assert_eq!(
        world.events_of("federation.provider_disabled")[1]["policy"],
        "unlink"
    );

    // Enabling stops the run and says how far it went.
    let enabled = world
        .service
        .enable_provider(&world.tenant, provider.id(), Caller::system())
        .await
        .expect("enable");
    assert!(enabled.is_enabled());
    assert_eq!(enabled.snapshot().policy_run, None);
    let applied = world.events_of("federation.provider_policy_applied");
    assert_eq!(applied.len(), 1);
    assert_eq!(applied[0]["policy"], "unlink");
    assert_eq!(applied[0]["complete"], false);
    let types = world.units_of_work.committed_event_types();
    assert_eq!(
        types[types.len() - 2..],
        [
            "federation.provider_policy_applied",
            "federation.provider_enabled"
        ]
    );

    // Under `keep` nothing is kept for the worker.
    world
        .service
        .disable_provider(
            &world.tenant,
            provider.id(),
            Some(DisablePolicy::Keep),
            Caller::system(),
        )
        .await
        .expect("keep");
    let kept = world
        .service
        .provider(&world.tenant, provider.id())
        .await
        .expect("read");
    assert_eq!(kept.snapshot().policy_run, None);
    assert_eq!(
        world
            .service
            .apply_policy(&world.tenant, provider.id())
            .await
            .expect("nothing to do"),
        None
    );
}

#[tokio::test]
async fn ending_sessions_goes_a_hundred_people_at_a_time_and_keeps_the_links() {
    let world = world();
    let provider = world.provider("corporate", settings()).await;
    let mut people: Vec<UserId> = (0..150).map(|_| UserId::generate()).collect();
    world.link(&provider, &people).await;
    people.sort();
    world
        .service
        .disable_provider(
            &world.tenant,
            provider.id(),
            Some(DisablePolicy::EndSessions),
            Caller::system(),
        )
        .await
        .expect("disable");

    let first = world
        .service
        .apply_policy(&world.tenant, provider.id())
        .await
        .expect("first")
        .expect("a run");
    assert_eq!((first.people, first.finished), (100, false));
    let run = world
        .service
        .provider(&world.tenant, provider.id())
        .await
        .expect("read")
        .snapshot()
        .policy_run
        .expect("still running");
    assert_eq!((run.after, run.people), (Some(people[99]), 100));
    assert!(
        world
            .events_of("federation.provider_policy_applied")
            .is_empty()
    );

    let second = world
        .service
        .apply_policy(&world.tenant, provider.id())
        .await
        .expect("second")
        .expect("a run");
    assert_eq!((second.people, second.finished), (50, true));
    assert_eq!(
        world
            .service
            .apply_policy(&world.tenant, provider.id())
            .await
            .expect("done"),
        None
    );

    let ended = world.sessions.ended();
    assert_eq!(
        ended.iter().map(|(person, _)| *person).collect::<Vec<_>>(),
        people
    );
    assert!(
        ended
            .iter()
            .all(|(_, reason)| *reason == "provider_disabled")
    );
    let applied = world.events_of("federation.provider_policy_applied");
    assert_eq!(applied.len(), 1);
    assert_eq!(applied[0]["people"], 150);
    assert_eq!(applied[0]["complete"], true);
    assert_eq!(applied[0]["policy"], "end_sessions");
    // The links stay: enabling the provider again lets them back in.
    assert_eq!(
        world
            .service
            .links_of(&world.tenant, people[0])
            .await
            .expect("links")
            .len(),
        1
    );
    assert!(world.events_of("federation.identity_unlinked").is_empty());
}

#[tokio::test]
async fn unlinking_removes_the_links_and_the_groups_only_this_provider_gave() {
    let world = world();
    let (finance, sales, staff) = (
        world.group("Finance").await,
        world.group("Sales").await,
        world.group("Staff").await,
    );
    let mut corporate_settings = settings();
    corporate_settings.group_mappings = vec![mapping("finance", finance), mapping("staff", staff)];
    let corporate = world.provider("corporate", corporate_settings).await;
    let mut partner_settings = settings();
    partner_settings.issuer = "https://login.partner.example".to_owned();
    partner_settings.group_mappings = vec![mapping("staff", staff)];
    let partner = world.provider("partner", partner_settings).await;

    let ana = world.person("ana@example.com").await;
    world.link(&corporate, &[ana]).await;
    world.link(&partner, &[ana]).await;
    world.give(&corporate, ana, finance).await;
    world.give(&corporate, ana, staff).await;
    // `staff` is held by the partner's mapping too; `sales` was given by hand.
    world
        .stores
        .insert(
            world
                .units_of_work
                .begin(&world.tenant)
                .await
                .expect("begin")
                .as_mut(),
            &MappedMembership {
                provider_id: partner.id(),
                user_id: ana,
                group_id: staff,
                given_at: Timestamp::UNIX_EPOCH,
            },
        )
        .await
        .expect("record");
    world
        .groups
        .add_member(
            &world.tenant,
            sales,
            GroupMember::User(ana),
            Caller::system(),
        )
        .await
        .expect("by hand");

    world
        .service
        .disable_provider(
            &world.tenant,
            corporate.id(),
            Some(DisablePolicy::Unlink),
            Caller::system(),
        )
        .await
        .expect("disable");
    let progress = world
        .service
        .apply_policy(&world.tenant, corporate.id())
        .await
        .expect("apply")
        .expect("a run");
    assert_eq!((progress.people, progress.finished), (1, true));

    let links = world
        .service
        .links_of(&world.tenant, ana)
        .await
        .expect("links");
    assert_eq!(
        links
            .iter()
            .map(|link| link.provider_id)
            .collect::<Vec<_>>(),
        [partner.id()]
    );
    let unlinked = world.events_of("federation.identity_unlinked");
    assert_eq!(unlinked.len(), 1);
    assert_eq!(unlinked[0]["through"], "provider_disabled");
    assert_eq!(unlinked[0]["proof"], "administrator");

    let mut left = world.groups_of(ana).await;
    left.sort();
    let mut expected = vec![sales, staff];
    expected.sort();
    assert_eq!(left, expected, "finance taken away, staff held by partner");
    let records = world.stores.stored_memberships();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].provider_id, partner.id());
    let synchronized = world.events_of("federation.groups_synchronized");
    assert_eq!(synchronized.len(), 1);
    assert_eq!(synchronized[0]["through"], "unlink");
    assert_eq!(
        synchronized[0]["removed"].as_array().expect("list").len(),
        2
    );
    assert_eq!(world.sessions.ended(), [(ana, "provider_disabled")]);
}

#[tokio::test]
async fn a_mapping_removed_takes_its_group_away_on_the_next_pass() {
    let world = world();
    let (finance, staff) = (world.group("Finance").await, world.group("Staff").await);
    let mut corporate_settings = settings();
    corporate_settings.group_mappings = vec![mapping("finance", finance), mapping("staff", staff)];
    let corporate = world
        .provider("corporate", corporate_settings.clone())
        .await;
    let ana = world.person("ana@example.com").await;
    world.give(&corporate, ana, finance).await;
    world.give(&corporate, ana, staff).await;
    assert_eq!(
        world
            .service
            .take_away_unbacked(&world.tenant)
            .await
            .expect("pass"),
        0,
        "every record is backed"
    );

    corporate_settings.group_mappings = vec![mapping("staff", staff)];
    let changed = world
        .service
        .change_provider(
            &world.tenant,
            ChangeProvider {
                id: corporate.id(),
                settings: corporate_settings,
            },
            Caller::system(),
        )
        .await
        .expect("change");
    assert_eq!(changed.snapshot().settings.group_mappings.len(), 1);
    let changed_event = world.events_of("federation.provider_changed");
    assert_eq!(
        changed_event[0]["settings"],
        serde_json::json!(["group_mappings"])
    );

    assert_eq!(
        world
            .service
            .take_away_unbacked(&world.tenant)
            .await
            .expect("pass"),
        1
    );
    assert_eq!(world.groups_of(ana).await, [staff]);
    let synchronized = world.events_of("federation.groups_synchronized");
    assert_eq!(synchronized.len(), 1);
    assert_eq!(synchronized[0]["through"], "mapping_changed");
    assert_eq!(
        world
            .service
            .take_away_unbacked(&world.tenant)
            .await
            .expect("pass"),
        0
    );
}

#[tokio::test]
async fn a_mapping_names_a_group_of_the_tenant_and_needs_groups_wired() {
    let world = world();
    let mut broken = settings();
    broken.group_mappings = vec![
        mapping("finance", world.group("Finance").await),
        mapping("sales", GroupId::generate()),
    ];
    let error = world
        .service
        .create_provider(
            &world.tenant,
            CreateProvider {
                alias: "corporate".to_owned(),
                kind: ProviderKind::OpenIdConnect,
                settings: broken.clone(),
                client_secret: Secret::from("the-client-secret".to_owned()),
            },
            Caller::system(),
        )
        .await
        .expect_err("a group of nobody");
    assert_eq!(error.kind(), ErrorKind::Invalid);
    assert_eq!(error.code(), "federation.group_mappings_invalid");
    assert!(
        error.detail().is_some_and(|detail| detail.contains('2')),
        "{error:?}"
    );

    // Without groups wired, a mapping cannot be checked, so it is refused.
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let stores = InMemoryFederation::default();
    let unwired = FederationService::new(
        Arc::new(units_of_work),
        Arc::new(stores.clone()),
        Arc::new(stores),
        Arc::new(FakeSecretBox),
        Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH)),
    );
    let error = unwired
        .create_provider(
            &world.tenant,
            CreateProvider {
                alias: "corporate".to_owned(),
                kind: ProviderKind::OpenIdConnect,
                settings: broken,
                client_secret: Secret::from("the-client-secret".to_owned()),
            },
            Caller::system(),
        )
        .await
        .expect_err("not wired");
    assert_eq!(error.code(), "federation.groups_not_configured");

    // Nor can a policy run without sessions wired.
    let error = unwired
        .apply_policy(&world.tenant, hodor_federation::api::ProviderId::generate())
        .await
        .expect_err("not wired");
    assert_eq!(error.code(), "federation.sessions_not_configured");
}
