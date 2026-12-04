//! A tenant's custom attributes on PostgreSQL.

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    PgAttributeSchemaRepository, PgTenantDirectory, PgTenantRepository, PgUserRepository,
};
use hodor_identity::api::{
    AttributeChange, AttributeService, AttributeSettings, AttributeType, CreateUser,
    IdentifierKind, IdentityService, Profile, UserKind,
};
use hodor_identity::testing::{AttributePorts, run_attribute_contract};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::{Caller, TenantContext, Timestamp, UserId};
use hodor_tenant::api::{CreateTenant, TenantService};
use serde_json::json;
use std::sync::Arc;

struct World {
    attributes: AttributeService,
    identity: IdentityService,
    tenant: TenantContext,
}

async fn world(database: &TestDatabase, slug: &str) -> World {
    let units = || Arc::new(database.app().clone());
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH));
    let tenants = TenantService::new(
        units(),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.app().clone())),
        clock.clone(),
    );
    let tenant = tenants
        .create(
            CreateTenant {
                slug: slug.to_owned(),
                display_name: "Acme".to_owned(),
                open_registration: false,
                system: false,
            },
            Caller::system(),
        )
        .await
        .expect("a tenant");
    let identity = IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone());
    World {
        attributes: AttributeService::new(
            units(),
            Arc::new(PgAttributeSchemaRepository),
            Arc::new(PgUserRepository),
            identity.clone(),
            clock,
        ),
        identity,
        tenant: TenantContext::assume(tenant.id()),
    }
}

fn department(allowed: &[&str]) -> AttributeSettings {
    AttributeSettings {
        scim_attribute: Some("department".into()),
        ..AttributeSettings::of(AttributeType::Text {
            max_length: 40,
            allowed_values: allowed.iter().map(|value| (*value).to_owned()).collect(),
        })
    }
}

impl World {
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

    async fn set(&self, user: UserId, value: &str) -> Result<(), String> {
        let values = [("department".to_owned(), json!(value))]
            .into_iter()
            .collect();
        self.attributes
            .change(
                &self.tenant,
                user,
                AttributeChange::Administrator(values),
                Caller::system(),
            )
            .await
            .map(|_| ())
            .map_err(|error| error.code().to_owned())
    }
}

#[tokio::test]
async fn the_postgres_schema_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_attribute_contract(AttributePorts {
        units_of_work: database.app(),
        schema: &PgAttributeSchemaRepository,
    })
    .await;
}

#[tokio::test]
async fn a_narrowing_and_a_new_value_never_cross() {
    let database = TestDatabase::start().await;
    let world = world(&database, "acme").await;
    let ana = world.person("ana@example.com").await;
    // Many rounds, so that the two requests really overlap in some.
    for round in 0..20 {
        world
            .attributes
            .define(
                &world.tenant,
                "department",
                department(&["Sales", "Support"]),
                Caller::system(),
            )
            .await
            .expect("widened");
        world.set(ana, "Sales").await.expect("Sales");
        let (narrowed, set) = tokio::join!(
            world.attributes.define(
                &world.tenant,
                "department",
                department(&["Sales"]),
                Caller::system()
            ),
            world.set(ana, "Support"),
        );
        let held = world
            .identity
            .get(&world.tenant, ana)
            .await
            .expect("there")
            .snapshot()
            .attributes["department"]
            .clone();
        let schema = world
            .attributes
            .get(&world.tenant, "department")
            .await
            .expect("there");
        assert!(
            schema.holds(&held),
            "round {round}: {narrowed:?} {set:?} left {held} out of the schema"
        );
        if narrowed.is_ok() {
            assert_eq!(held, json!("Sales"), "round {round}");
        }
        // Whichever was first, the other one saw it.
        assert!(
            narrowed.is_ok() != set.is_ok() || held == json!("Sales"),
            "round {round}"
        );
    }
}

#[tokio::test]
async fn the_database_keeps_attributes_off_a_workload_and_definitions_in_their_bounds() {
    let database = TestDatabase::start().await;
    let world = world(&database, "acme").await;
    let tenant = world.tenant.tenant_id().as_uuid();
    let owner = database.owner().clone();
    let refused = |statement: String| {
        let owner = owner.clone();
        async move {
            sqlx::query(sqlx::AssertSqlSafe(statement.clone()))
                .bind(tenant)
                .execute(&owner)
                .await
                .expect_err(&statement);
        }
    };
    refused(
        r#"INSERT INTO identity."user" (tenant_id, id, kind, status, created_at, updated_at, attributes)
           VALUES ($1, gen_random_uuid(), 'agent', 'active', now(), now(), '{"department": "Sales"}')"#
            .to_owned(),
    )
    .await;
    refused(
        r#"INSERT INTO identity."user" (tenant_id, id, kind, status, created_at, updated_at, attributes)
           VALUES ($1, gen_random_uuid(), 'human', 'active', now(), now(), '[]')"#
            .to_owned(),
    )
    .await;
    let insert = |definition: &str| {
        format!(
            "INSERT INTO identity.attribute_definition (name, display_name, type, max_length, \
             allowed_values, minimum, maximum, editable_by, scim_attribute, tenant_id, required, \
             created_at, updated_at) SELECT n, d, t, l::integer, a::text[], mi::bigint, \
             ma::bigint, e, s, $1, false, now(), now() FROM (VALUES {definition}) \
             AS given (n, d, t, l, a, mi, ma, e, s)"
        )
    };
    for definition in [
        "('status', 'Status', 'boolean', NULL, NULL, NULL, NULL, 'administrators', NULL)",
        "('Department', 'D', 'boolean', NULL, NULL, NULL, NULL, 'administrators', NULL)",
        "('department', 'D', 'text', 201, NULL, NULL, NULL, 'administrators', NULL)",
        "('department', 'D', 'text', NULL, NULL, NULL, NULL, 'administrators', NULL)",
        "('department', 'D', 'boolean', 10, NULL, NULL, NULL, 'administrators', NULL)",
        "('department', 'D', 'boolean', NULL, '{Sales}', NULL, NULL, 'administrators', NULL)",
        "('badge', 'B', 'integer', NULL, NULL, 5, 1, 'administrators', NULL)",
        "('badge', 'B', 'integer', NULL, NULL, 9007199254740992, NULL, 'administrators', NULL)",
        "('badge', 'B', 'integer', NULL, NULL, NULL, NULL, 'everyone', NULL)",
        "('badge', 'B', 'integer', NULL, NULL, NULL, NULL, 'person', 'manager')",
    ] {
        refused(insert(definition)).await;
    }
    // The same statement holds a definition that keeps the rules.
    sqlx::query(sqlx::AssertSqlSafe(insert(
        "('badge', 'B', 'integer', NULL, NULL, 1, 5, 'person', 'employeeNumber')",
    )))
    .bind(tenant)
    .execute(&owner)
    .await
    .expect("a definition in its bounds");
}
