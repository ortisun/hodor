//! The types of authorization details on PostgreSQL: the store's contract,
//! and the database's own rules for a type and for the types a client may
//! ask for.

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    PgApplicationStore, PgAuthorizationDetailsTypeStore, PgClientStore, PgResourceServerStore,
};
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::{TenantContext, TenantId, Timestamp, UnitOfWorkFactory};
use hodor_oauth::api::{
    Application, ApplicationSettings, ApplicationStore as _, Audience, AuthorizationDetailsType,
    AuthorizationDetailsTypeSettings, AuthorizationDetailsTypeStore as _, Client, ClientSecret,
    ClientSettings, ClientStore as _, ClientType, GrantType, LanguageDisplay, ResourceServer,
    ResourceServerSettings, ResourceServerStore as _, TypeDisplay,
};
use hodor_oauth::testing::{
    AuthorizationDetailsTypeStorePorts, DistinctRandom, run_authorization_details_type_contract,
};
use sqlx::types::Uuid;
use std::collections::BTreeMap;

#[tokio::test]
async fn the_postgres_store_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_authorization_details_type_contract(AuthorizationDetailsTypeStorePorts {
        units_of_work: database.app(),
        applications: &PgApplicationStore,
        clients: &PgClientStore,
        resource_servers: &PgResourceServerStore,
        types: &PgAuthorizationDetailsTypeStore,
    })
    .await;
}

/// An application and its resource server of `tenant`, stored.
async fn a_server(database: &TestDatabase, tenant: &TenantContext) -> ResourceServer {
    let application = Application::create(
        ApplicationSettings {
            name: "Payments".to_owned(),
            first_party: false,
        },
        Timestamp::UNIX_EPOCH,
    )
    .expect("application");
    let server = ResourceServer::create(
        application.id(),
        Audience::parse("https://payments.example.com").expect("audience"),
        ResourceServerSettings {
            name: "Payments interface".to_owned(),
            scopes: Vec::new(),
        },
        Timestamp::UNIX_EPOCH,
    )
    .expect("resource server");
    let mut uow = UnitOfWorkFactory::begin(database.app(), tenant)
        .await
        .expect("begin");
    PgApplicationStore
        .insert(uow.as_mut(), &application)
        .await
        .expect("application");
    PgResourceServerStore
        .insert(uow.as_mut(), &server)
        .await
        .expect("resource server");
    uow.commit().await.expect("commit");
    server
}

#[tokio::test]
async fn the_database_keeps_a_type_to_its_shape_and_its_tenant() {
    let database = TestDatabase::start().await;
    let acme = TenantContext::assume(TenantId::generate());
    let globex = TenantContext::assume(TenantId::generate());
    let server = a_server(&database, &acme).await;
    let theirs = a_server(&database, &globex).await;
    let insert = "INSERT INTO oauth.authorization_details_type
                      (tenant_id, id, resource_server_id, type, display, schema, created_at,
                       updated_at)
                  VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, now(), now())";
    let display = r#"{"en":{"name":"Payment","summary":"Pay"}}"#;
    let schema = r#"{"type":"object"}"#;
    let large = format!(
        r#"{{"type":"object","description":"{}"}}"#,
        "x".repeat(40_000)
    );
    let cases = [
        ("an empty type", server.id().as_uuid(), "", display, schema),
        (
            "a type with a space",
            server.id().as_uuid(),
            "payment initiation",
            display,
            schema,
        ),
        (
            "a type too long",
            server.id().as_uuid(),
            &"x".repeat(256),
            display,
            schema,
        ),
        (
            "a display without English",
            server.id().as_uuid(),
            "payment",
            r#"{"pt-BR":{"name":"Pagamento","summary":"Pagar"}}"#,
            schema,
        ),
        (
            "a display that is a list",
            server.id().as_uuid(),
            "payment",
            "[]",
            schema,
        ),
        (
            "a schema that is a list",
            server.id().as_uuid(),
            "payment",
            display,
            "[]",
        ),
        (
            "a schema too large",
            server.id().as_uuid(),
            "payment",
            display,
            large.as_str(),
        ),
        (
            "another tenant's resource server",
            theirs.id().as_uuid(),
            "payment",
            display,
            schema,
        ),
        (
            "no resource server",
            Uuid::now_v7(),
            "payment",
            display,
            schema,
        ),
    ];
    for (case, resource_server, type_name, display, schema) in cases {
        let refused = sqlx::query(insert)
            .bind(acme.tenant_id().as_uuid())
            .bind(Uuid::now_v7())
            .bind(resource_server)
            .bind(type_name)
            .bind(display)
            .bind(schema)
            .execute(database.owner())
            .await;
        assert!(refused.is_err(), "{case}");
    }
    sqlx::query(insert)
        .bind(acme.tenant_id().as_uuid())
        .bind(Uuid::now_v7())
        .bind(server.id().as_uuid())
        .bind("https://scheme.example.org/payment")
        .bind(display)
        .bind(schema)
        .execute(database.owner())
        .await
        .expect("a type of its shape");

    // A client may ask for at most 20 types.
    let client = Client::create(
        server.snapshot().application_id,
        ClientType::Confidential,
        ClientSettings::new(
            "Shop",
            ClientType::Confidential,
            vec![GrantType::AuthorizationCode],
            vec!["https://shop.example.com/callback".to_owned()],
        ),
        ClientSecret::DEFAULT_LIFETIME,
        Timestamp::UNIX_EPOCH,
        &DistinctRandom,
        &FakeDigest,
    )
    .expect("client")
    .0;
    let mut uow = UnitOfWorkFactory::begin(database.app(), &acme)
        .await
        .expect("begin");
    PgClientStore
        .insert(uow.as_mut(), &client)
        .await
        .expect("client");
    uow.commit().await.expect("commit");
    let given = |count: usize| {
        let types: Vec<String> = (0..count).map(|number| format!("type_{number}")).collect();
        sqlx::query(
            "UPDATE oauth.client SET authorization_details_types = $1
             WHERE tenant_id = $2 AND id = $3",
        )
        .bind(types)
        .bind(acme.tenant_id().as_uuid())
        .bind(client.id().as_uuid())
        .execute(database.owner())
    };
    assert!(given(21).await.is_err(), "a twenty-first type");
    given(20).await.expect("twenty types");

    // Under row-level security, a tenant sees only its own types.
    let mut uow = UnitOfWorkFactory::begin(database.app(), &globex)
        .await
        .expect("begin");
    assert!(
        PgAuthorizationDetailsTypeStore
            .list(uow.as_mut())
            .await
            .expect("list")
            .is_empty()
    );
}

#[tokio::test]
async fn a_schema_with_text_the_database_cannot_keep_is_refused_as_a_schema() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    let server = a_server(&database, &tenant).await;
    let kind = AuthorizationDetailsType::create(
        server.id(),
        "payment",
        AuthorizationDetailsTypeSettings {
            display: TypeDisplay::new(BTreeMap::from([(
                "en".to_owned(),
                LanguageDisplay {
                    name: "Payment".to_owned(),
                    summary: "Pay".to_owned(),
                },
            )])),
            schema: serde_json::json!({
                "type": "object",
                "properties": { "note": { "type": "string", "description": "a\u{0}b" } }
            }),
        },
        Timestamp::UNIX_EPOCH,
    )
    .expect("a type Hodor reads");
    let mut uow = UnitOfWorkFactory::begin(database.app(), &tenant)
        .await
        .expect("begin");
    let refused = PgAuthorizationDetailsTypeStore
        .insert(uow.as_mut(), &kind)
        .await
        .expect_err("refused");
    assert_eq!(refused.code(), "oauth.authorization_details_schema_invalid");
}
