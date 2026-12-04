//! The use cases of custom attributes, run against the in-memory ports.
//! Specified in `docs/architecture/contexts/identity.md`, "Custom
//! attributes".

use hodor_identity::api::{
    AttributeChange, AttributeService, AttributeSettings, AttributeType, CUSTOM_ATTRIBUTES,
    CreateUser, Defined, Editor, IdentifierKind, IdentityService, Profile, UserKind,
};
use hodor_identity::testing::{
    AttributePorts, InMemoryAttributeSchema, InMemoryUsers, run_attribute_contract,
};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::list::ListQuery;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{
    Caller, ErrorKind, TenantContext, TenantId, Timestamp, UnitOfWorkFactory, UserId,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

struct World {
    attributes: AttributeService,
    identity: IdentityService,
    units_of_work: InMemoryUnitOfWorkFactory,
    tenant: TenantContext,
}

fn world() -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let users = Arc::new(InMemoryUsers::default());
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH));
    let identity = IdentityService::new(
        Arc::new(units_of_work.clone()),
        users.clone(),
        clock.clone(),
    );
    let attributes = AttributeService::new(
        Arc::new(units_of_work.clone()),
        Arc::new(InMemoryAttributeSchema::default()),
        users,
        identity.clone(),
        clock,
    );
    World {
        attributes,
        identity,
        units_of_work,
        tenant: TenantContext::assume(TenantId::generate()),
    }
}

fn object(value: Value) -> BTreeMap<String, Value> {
    value
        .as_object()
        .expect("an object")
        .iter()
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

impl World {
    async fn define(&self, name: &str, settings: AttributeSettings) {
        self.attributes
            .define(&self.tenant, name, settings, Caller::system())
            .await
            .expect("defined");
    }

    /// A tenant with a required department only administrators set, and
    /// pronouns and a badge number the person keeps.
    async fn with_schema(self) -> Self {
        self.define(
            "department",
            AttributeSettings {
                required: true,
                scim_attribute: Some("department".into()),
                ..AttributeSettings::of(AttributeType::Text {
                    max_length: 40,
                    allowed_values: vec!["Sales".into(), "Support".into()],
                })
            },
        )
        .await;
        self.define(
            "pronouns",
            AttributeSettings {
                editable_by: Editor::Person,
                ..AttributeSettings::of(AttributeType::text())
            },
        )
        .await;
        self.define(
            "badge_number",
            AttributeSettings {
                editable_by: Editor::Person,
                scim_attribute: Some("employeeNumber".into()),
                ..AttributeSettings::of(AttributeType::Integer {
                    minimum: Some(1),
                    maximum: Some(99_999),
                })
            },
        )
        .await;
        self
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
            .expect("created")
            .id()
    }

    async fn values(&self, user: UserId) -> Value {
        let user = self.identity.get(&self.tenant, user).await.expect("there");
        json!(user.snapshot().attributes)
    }

    async fn change(&self, user: UserId, change: AttributeChange) -> Result<Value, String> {
        self.attributes
            .change(&self.tenant, user, change, Caller::system())
            .await
            .map(|user| json!(user.snapshot().attributes))
            .map_err(|error| error.code().to_owned())
    }
}

#[tokio::test]
async fn the_in_memory_schema_passes_the_contract() {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let schema = InMemoryAttributeSchema::default();
    run_attribute_contract(AttributePorts {
        units_of_work: &units_of_work,
        schema: &schema,
    })
    .await;
}

#[tokio::test]
async fn an_administrator_sets_every_value_and_a_value_that_breaks_the_schema_is_refused() {
    let world = world().with_schema().await;
    let ana = world.person("ana@example.com").await;

    let values = world
        .change(
            ana,
            AttributeChange::Administrator(object(
                json!({"department": "Sales", "badge_number": 4512}),
            )),
        )
        .await
        .expect("set");
    assert_eq!(values, json!({"department": "Sales", "badge_number": 4512}));

    for (body, code) in [
        (
            json!({"department": "Marketing"}),
            "identity.attribute_invalid",
        ),
        (
            json!({"department": "Sales", "badge_number": "4512"}),
            "identity.attribute_invalid",
        ),
        (
            json!({"department": "Sales", "shoe_size": 42}),
            "identity.attribute_unknown",
        ),
        (json!({"badge_number": 1}), "identity.attribute_required"),
    ] {
        assert_eq!(
            world
                .change(ana, AttributeChange::Administrator(object(body.clone())))
                .await,
            Err(code.to_owned()),
            "{body}"
        );
    }
    assert_eq!(
        world.values(ana).await,
        json!({"department": "Sales", "badge_number": 4512}),
        "a refused change changed nothing"
    );
}

#[tokio::test]
async fn the_person_is_refused_an_attribute_only_administrators_edit() {
    let world = world().with_schema().await;
    let ana = world.person("ana@example.com").await;
    world
        .change(
            ana,
            AttributeChange::Administrator(object(json!({"department": "Sales"}))),
        )
        .await
        .expect("set");

    let refused = world
        .change(
            ana,
            AttributeChange::Person(object(
                json!({"pronouns": "she/her", "department": "Support"}),
            )),
        )
        .await;
    assert_eq!(refused, Err("identity.attribute_not_editable".to_owned()));

    let values = world
        .change(
            ana,
            AttributeChange::Person(object(json!({"pronouns": "she/her"}))),
        )
        .await
        .expect("own");
    assert_eq!(
        values,
        json!({"department": "Sales", "pronouns": "she/her"})
    );
}

#[tokio::test]
async fn an_operator_changes_some_values_as_text_and_keeps_the_others() {
    let world = world().with_schema().await;
    let ana = world.person("ana@example.com").await;
    assert_eq!(
        world
            .change(
                ana,
                AttributeChange::Operator(vec![("badge_number".into(), Some("12".into()))])
            )
            .await,
        Err("identity.attribute_required".to_owned()),
        "an operator is an administrator"
    );
    let values = world
        .change(
            ana,
            AttributeChange::Operator(vec![
                ("department".into(), Some("Support".into())),
                ("badge_number".into(), Some("12".into())),
            ]),
        )
        .await
        .expect("set");
    assert_eq!(values, json!({"department": "Support", "badge_number": 12}));
    let values = world
        .change(
            ana,
            AttributeChange::Operator(vec![("badge_number".into(), None)]),
        )
        .await
        .expect("cleared");
    assert_eq!(values, json!({"department": "Support"}));
}

#[tokio::test]
async fn scim_sets_the_attributes_its_enterprise_extension_names_strictly() {
    let world = world().with_schema().await;
    let ana = world.person("ana@example.com").await;
    let scim = |enterprise: Vec<(&'static str, Option<&'static str>)>| {
        let world = &world;
        async move {
            let mut uow = world
                .units_of_work
                .begin(&world.tenant)
                .await
                .expect("begin");
            let enterprise: Vec<(&str, Option<String>)> = enterprise
                .into_iter()
                .map(|(name, text)| (name, text.map(str::to_owned)))
                .collect();
            let changed = world
                .attributes
                .change_by_scim_in(uow.as_mut(), ana, &enterprise, Caller::system())
                .await;
            match changed {
                Ok(user) => {
                    uow.commit().await.expect("commit");
                    Ok(json!(user.snapshot().attributes))
                }
                Err(error) => Err((error.code().to_owned(), error.message().to_owned())),
            }
        }
    };
    let values = scim(vec![
        ("department", Some("Sales")),
        ("employeeNumber", Some("701")),
        ("costCenter", Some("anything: no attribute names it")),
    ])
    .await
    .expect("set");
    assert_eq!(values, json!({"department": "Sales", "badge_number": 701}));

    let (code, message) = scim(vec![("employeeNumber", Some("seven"))])
        .await
        .expect_err("refused");
    assert_eq!(code, "identity.attribute_invalid");
    assert!(message.starts_with("badge_number "), "{message}");
    assert!(
        message.contains("employeeNumber") && !message.contains("seven"),
        "{message}"
    );

    let values = scim(vec![("employeeNumber", None)]).await.expect("cleared");
    assert_eq!(values, json!({"department": "Sales"}));
}

#[tokio::test]
async fn a_provider_gives_what_holds_and_leaves_out_the_rest() {
    let world = world().with_schema().await;
    let ana = world.person("ana@example.com").await;
    let mut uow = world
        .units_of_work
        .begin(&world.tenant)
        .await
        .expect("begin");
    let user = world
        .attributes
        .give_from_provider_in(
            uow.as_mut(),
            ana,
            &object(json!({"department": "Marketing", "badge_number": "77", "nothing": "x"})),
            Caller::system(),
        )
        .await
        .expect("given");
    uow.commit().await.expect("commit");
    assert_eq!(
        json!(user.snapshot().attributes),
        json!({"badge_number": 77})
    );
}

#[tokio::test]
async fn a_bound_narrowed_below_a_value_held_is_refused_and_a_removal_removes_every_value() {
    let world = world().with_schema().await;
    let ana = world.person("ana@example.com").await;
    let bia = world.person("bia@example.com").await;
    for (who, department) in [(ana, "Sales"), (bia, "Support")] {
        world
            .change(
                who,
                AttributeChange::Administrator(object(
                    json!({"department": department, "badge_number": 900}),
                )),
            )
            .await
            .expect("set");
    }
    let narrowed = |allowed: Vec<&str>| AttributeSettings {
        required: true,
        scim_attribute: Some("department".into()),
        ..AttributeSettings::of(AttributeType::Text {
            max_length: 40,
            allowed_values: allowed.into_iter().map(str::to_owned).collect(),
        })
    };
    let error = world
        .attributes
        .define(
            &world.tenant,
            "department",
            narrowed(vec!["Sales"]),
            Caller::system(),
        )
        .await
        .expect_err("Support is held");
    assert_eq!(error.code(), "identity.attribute_values_out_of_bounds");
    assert!(
        error
            .message()
            .contains("department leave out the values of 1 "),
        "{}",
        error.message()
    );
    assert_eq!(
        world
            .attributes
            .get(&world.tenant, "department")
            .await
            .expect("there")
            .settings()
            .kind,
        AttributeType::Text {
            max_length: 40,
            allowed_values: vec!["Sales".into(), "Support".into()]
        },
        "nothing changed"
    );
    let (widened, defined) = world
        .attributes
        .define(
            &world.tenant,
            "department",
            narrowed(vec!["Sales", "Support", "Engineering"]),
            Caller::system(),
        )
        .await
        .expect("widened");
    assert_eq!(defined, Defined::Replaced);
    assert_eq!(widened.snapshot().version, 1);

    let error = world
        .attributes
        .define(
            &world.tenant,
            "department",
            AttributeSettings::of(AttributeType::Boolean),
            Caller::system(),
        )
        .await
        .expect_err("another type");
    assert_eq!(error.code(), "identity.attribute_type_fixed");

    let removed = world
        .attributes
        .remove(&world.tenant, "badge_number", Caller::system())
        .await
        .expect("removed");
    assert_eq!(removed, 2);
    assert_eq!(world.values(ana).await, json!({"department": "Sales"}));
    assert_eq!(
        world
            .attributes
            .remove(&world.tenant, "badge_number", Caller::system())
            .await
            .expect_err("gone")
            .kind(),
        ErrorKind::NotFound
    );
}

#[tokio::test]
async fn no_event_carries_a_value_and_the_schema_s_events_carry_names() {
    let world = world().with_schema().await;
    let ana = world.person("ana@example.com").await;
    world
        .change(
            ana,
            AttributeChange::Administrator(object(
                json!({"department": "Support", "badge_number": 31337}),
            )),
        )
        .await
        .expect("set");
    world
        .attributes
        .remove(&world.tenant, "pronouns", Caller::system())
        .await
        .expect("removed");
    let types = world.units_of_work.committed_event_types();
    for expected in [
        "identity.attribute_defined",
        "identity.attributes_changed",
        "identity.attribute_removed",
    ] {
        assert!(types.iter().any(|kind| kind == expected), "{types:?}");
    }
    let published = format!("{:?}", world.units_of_work.committed_events());
    for value in ["Support", "31337"] {
        assert!(
            !published.contains(value),
            "{value} leaked into {published}"
        );
    }
}

#[tokio::test]
async fn the_schema_is_listed_with_filters_and_one_tenant_never_sees_another_s() {
    let world = world().with_schema().await;
    let query = |pairs: &[(&str, &str)]| {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        ListQuery::read(
            &CUSTOM_ATTRIBUTES,
            pairs.iter().map(|(n, v)| (n.as_str(), v.as_str())),
        )
        .expect("a query")
    };
    let names = |page: hodor_kernel::Page<hodor_identity::api::AttributeDefinition>| {
        page.items
            .iter()
            .map(|definition| definition.name().to_owned())
            .collect::<Vec<_>>()
    };
    let all = world
        .attributes
        .find(&world.tenant, &query(&[]))
        .await
        .expect("found");
    // Defined at the same moment, so in the order of their names.
    assert_eq!(names(all), ["badge_number", "department", "pronouns"]);
    let editable = world
        .attributes
        .find(
            &world.tenant,
            &query(&[("filter[editable_by]", "person"), ("sort", "-name")]),
        )
        .await
        .expect("found");
    assert_eq!(names(editable), ["pronouns", "badge_number"]);

    let elsewhere = TenantContext::assume(TenantId::generate());
    assert!(
        world
            .attributes
            .find(&elsewhere, &query(&[]))
            .await
            .expect("found")
            .items
            .is_empty()
    );
    assert_eq!(
        world
            .attributes
            .get(&elsewhere, "department")
            .await
            .expect_err("not there")
            .code(),
        "identity.attribute_not_found"
    );
    // Another tenant's administrator reaches neither the schema nor a
    // person's values.
    let ana = world.person("ana@example.com").await;
    let reached = world
        .attributes
        .change(
            &elsewhere,
            ana,
            AttributeChange::Administrator(BTreeMap::new()),
            Caller::system(),
        )
        .await
        .expect_err("not there");
    assert_eq!(reached.code(), "identity.user_not_found");
    assert_eq!(
        world
            .attributes
            .remove(&elsewhere, "department", Caller::system())
            .await
            .expect_err("not there")
            .code(),
        "identity.attribute_not_found"
    );
}
