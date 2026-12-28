//! The types of authorization details of a resource server, on the
//! in-memory stores: the store's contract, the use cases an administrator
//! runs, their bounds and events, the check of a sample detail, and the
//! types a client may ask for.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Rich authorization
//! requests".

use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{Caller, DomainError, TenantContext, TenantId, Timestamp};
use hodor_oauth::api::{
    ApplicationId, ApplicationPorts, ApplicationService, ApplicationSettings,
    AuthorizationDetailsType, AuthorizationDetailsTypeId, AuthorizationDetailsTypeSettings,
    ClientSettings, ClientType, CreateClient, CreateResourceServer, GrantType, LanguageDisplay,
    RegisterAuthorizationDetailsType, RegisterClient, RegistrationSettings, RegistrationWay,
    ResourceServerId, ResourceServerSettings, SummaryPart, TypeDisplay,
};
use hodor_oauth::testing::{
    AuthorizationDetailsTypeStorePorts, DistinctRandom, FakeDestinations, InMemoryStores,
    client_registration_service, run_authorization_details_type_contract,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use time::Duration;

const NOW: Timestamp = Timestamp::UNIX_EPOCH;

struct World {
    service: ApplicationService,
    stores: InMemoryStores,
    units_of_work: InMemoryUnitOfWorkFactory,
    tenant: TenantContext,
}

fn service_on(stores: &InMemoryStores, units: &InMemoryUnitOfWorkFactory) -> ApplicationService {
    ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(units.clone()),
        applications: Arc::new(stores.applications.clone()),
        clients: Arc::new(stores.clients.clone()),
        resource_servers: Arc::new(stores.resource_servers.clone()),
        digest: Arc::new(FakeDigest),
        random: Arc::new(DistinctRandom),
        clock: Arc::new(FixedClock::at(NOW)),
    })
}

fn world() -> World {
    let stores = InMemoryStores::default();
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let service = service_on(&stores, &units_of_work)
        .with_authorization_details_types(Arc::new(stores.authorization_details_types.clone()));
    World {
        service,
        stores,
        units_of_work,
        tenant: TenantContext::assume(TenantId::generate()),
    }
}

fn display() -> TypeDisplay {
    TypeDisplay::new(BTreeMap::from([
        (
            "en".to_owned(),
            LanguageDisplay {
                name: "Payment".to_owned(),
                summary: "Pay {/instructedAmount/amount} {/instructedAmount/currency} to \
                          {/creditorName}"
                    .to_owned(),
            },
        ),
        (
            "pt-BR".to_owned(),
            LanguageDisplay {
                name: "Pagamento".to_owned(),
                summary: "Pagar {/instructedAmount/amount} a {/creditorName}".to_owned(),
            },
        ),
    ]))
}

fn schema() -> Value {
    json!({
        "type": "object",
        "required": ["instructedAmount", "creditorName"],
        "properties": {
            "instructedAmount": {
                "type": "object",
                "required": ["currency", "amount"],
                "properties": {
                    "currency": { "type": "string", "pattern": "^[A-Z]{3}$", "maxLength": 3 },
                    "amount": { "type": "string", "pattern": "^[0-9]{1,12}\\.[0-9]{2}$", "maxLength": 15 }
                }
            },
            "creditorName": { "type": "string", "minLength": 1, "maxLength": 70 }
        }
    })
}

fn settings() -> AuthorizationDetailsTypeSettings {
    AuthorizationDetailsTypeSettings {
        display: display(),
        schema: schema(),
    }
}

fn payment(type_name: &str) -> Value {
    json!({
        "type": type_name,
        "instructedAmount": { "currency": "EUR", "amount": "45.00" },
        "creditorName": "Merchant A"
    })
}

impl World {
    async fn server(&self, audience: &str) -> ResourceServerId {
        let application = self
            .service
            .create_application(
                &self.tenant,
                ApplicationSettings {
                    name: "Payments".to_owned(),
                    first_party: false,
                },
                Caller::system(),
            )
            .await
            .expect("application");
        self.service
            .create_resource_server(
                &self.tenant,
                CreateResourceServer {
                    application_id: application.id(),
                    audience: audience.to_owned(),
                    settings: ResourceServerSettings {
                        name: "Payments interface".to_owned(),
                        scopes: Vec::new(),
                    },
                },
                Caller::system(),
            )
            .await
            .expect("resource server")
            .id()
    }

    async fn register(
        &self,
        server: ResourceServerId,
        type_name: &str,
    ) -> Result<AuthorizationDetailsType, DomainError> {
        self.service
            .register_authorization_details_type(
                &self.tenant,
                RegisterAuthorizationDetailsType {
                    resource_server_id: server,
                    type_name: type_name.to_owned(),
                    settings: settings(),
                },
                Caller::system(),
            )
            .await
    }

    async fn application(&self) -> ApplicationId {
        self.service
            .create_application(
                &self.tenant,
                ApplicationSettings {
                    name: "Shop".to_owned(),
                    first_party: false,
                },
                Caller::system(),
            )
            .await
            .expect("application")
            .id()
    }

    async fn client(
        &self,
        application: ApplicationId,
        types: &[&str],
    ) -> Result<hodor_oauth::api::Client, DomainError> {
        let mut settings = ClientSettings::new(
            "Shop",
            ClientType::Confidential,
            vec![GrantType::AuthorizationCode],
            vec!["https://shop.example.com/callback".to_owned()],
        );
        settings.authorization_details_types =
            types.iter().map(|name| (*name).to_owned()).collect();
        self.service
            .create_client(
                &self.tenant,
                CreateClient {
                    application_id: application,
                    client_type: ClientType::Confidential,
                    settings,
                    secret_lifetime: None,
                },
                Caller::system(),
            )
            .await
            .map(|(client, _)| client)
    }
}

#[tokio::test]
async fn the_in_memory_store_passes_the_contract() {
    let stores = InMemoryStores::default();
    run_authorization_details_type_contract(AuthorizationDetailsTypeStorePorts {
        units_of_work: &InMemoryUnitOfWorkFactory::default(),
        applications: &stores.applications,
        clients: &stores.clients,
        resource_servers: &stores.resource_servers,
        types: &stores.authorization_details_types,
    })
    .await;
}

#[tokio::test]
async fn an_administrator_registers_reads_changes_and_removes_a_type() {
    let world = world();
    let server = world.server("https://payments.example.com").await;
    let kind = world
        .register(server, "payment_initiation")
        .await
        .expect("registered");
    assert_eq!(kind.resource_server_id(), server);
    assert_eq!(kind.type_name(), "payment_initiation");
    assert_eq!(
        world
            .service
            .authorization_details_type(&world.tenant, server, kind.id())
            .await
            .expect("read"),
        kind
    );
    assert_eq!(
        world
            .service
            .authorization_details_types(&world.tenant, server)
            .await
            .expect("listed"),
        vec![kind.clone()]
    );

    // The same settings change nothing.
    let same = world
        .service
        .change_authorization_details_type(
            &world.tenant,
            server,
            kind.id(),
            settings(),
            Caller::system(),
        )
        .await
        .expect("unchanged");
    assert_eq!(same, kind);
    let mut narrower = settings();
    narrower.schema["properties"]["creditorName"]["maxLength"] = json!(40);
    let changed = world
        .service
        .change_authorization_details_type(
            &world.tenant,
            server,
            kind.id(),
            narrower.clone(),
            Caller::system(),
        )
        .await
        .expect("changed");
    assert_eq!(changed.snapshot().settings, narrower);
    let stored = world
        .service
        .authorization_details_type(&world.tenant, server, kind.id())
        .await
        .expect("read");
    assert_eq!(stored.snapshot().settings, narrower);
    assert_eq!(stored.snapshot().version, 1);

    world
        .service
        .remove_authorization_details_type(&world.tenant, server, kind.id(), Caller::system())
        .await
        .expect("removed");
    let gone = world
        .service
        .authorization_details_type(&world.tenant, server, kind.id())
        .await
        .expect_err("removed");
    assert_eq!(gone.code(), "oauth.authorization_details_type_not_found");

    assert_eq!(
        world.units_of_work.committed_event_types(),
        [
            "oauth.application_created",
            "oauth.resource_server_created",
            "oauth.authorization_details_type_created",
            "oauth.authorization_details_type_changed",
            "oauth.authorization_details_type_removed",
        ]
    );
    let events = world.units_of_work.committed_events();
    let created = &events[2].payload;
    assert_eq!(created["type"], "payment_initiation");
    assert_eq!(created["resource_server_id"], server.to_string());
    assert_eq!(
        created["authorization_details_type_id"],
        kind.id().to_string()
    );
    assert_eq!(
        created["schema_sha256"].as_str().map(str::len),
        Some(64),
        "{created}"
    );
    assert_ne!(events[3].payload["schema_sha256"], created["schema_sha256"]);
    assert!(events[4].payload.get("schema_sha256").is_none());
    // No event carries the words of the consent page.
    let written: String = events
        .iter()
        .map(|event| event.payload.to_string())
        .collect();
    assert!(!written.contains("Merchant"), "{written}");
    assert!(!written.contains("Pagamento"), "{written}");
}

#[tokio::test]
async fn a_type_is_registered_only_on_a_resource_server_of_the_tenant_and_named_once() {
    let world = world();
    let server = world.server("https://payments.example.com").await;
    let refused = world
        .register(ResourceServerId::generate(), "payment_initiation")
        .await
        .expect_err("no such resource server");
    assert_eq!(refused.code(), "oauth.resource_server_not_found");
    let elsewhere = World {
        tenant: TenantContext::assume(TenantId::generate()),
        service: world.service.clone(),
        stores: world.stores.clone(),
        units_of_work: world.units_of_work.clone(),
    };
    let refused = elsewhere
        .register(server, "payment_initiation")
        .await
        .expect_err("another tenant's resource server");
    assert_eq!(refused.code(), "oauth.resource_server_not_found");

    world
        .register(server, "payment_initiation")
        .await
        .expect("registered");
    let files = world.server("https://files.example.com").await;
    let taken = world
        .register(files, "payment_initiation")
        .await
        .expect_err("taken");
    assert_eq!(taken.code(), "oauth.authorization_details_type_taken");

    for (type_name, code) in [
        (
            "payment initiation",
            "oauth.authorization_details_type_invalid",
        ),
        ("", "oauth.authorization_details_type_invalid"),
    ] {
        let refused = world
            .register(server, type_name)
            .await
            .expect_err("refused");
        assert_eq!(refused.code(), code, "{type_name:?}");
    }
    let mut unsupported = settings();
    unsupported.schema["oneOf"] = json!([]);
    let refused = world
        .service
        .register_authorization_details_type(
            &world.tenant,
            RegisterAuthorizationDetailsType {
                resource_server_id: server,
                type_name: "file_access".to_owned(),
                settings: unsupported,
            },
            Caller::system(),
        )
        .await
        .expect_err("refused");
    assert_eq!(
        refused.code(),
        "oauth.authorization_details_schema_unsupported"
    );
    assert_eq!(
        world
            .service
            .authorization_details_types(&world.tenant, server)
            .await
            .expect("listed")
            .len(),
        1
    );
}

#[tokio::test]
async fn a_resource_server_holds_twenty_types_and_a_tenant_two_hundred() {
    let world = world();
    let mut servers = Vec::new();
    for number in 0..11 {
        servers.push(
            world
                .server(&format!("https://interface-{number}.example.com"))
                .await,
        );
    }
    for number in 0..20 {
        world
            .register(servers[0], &format!("type_{number:02}"))
            .await
            .expect("registered");
    }
    let refused = world
        .register(servers[0], "type_20")
        .await
        .expect_err("a twenty-first");
    assert_eq!(refused.code(), "oauth.too_many_authorization_details_types");
    for server in &servers[1..10] {
        for number in 0..20 {
            world
                .register(*server, &format!("type_{server}_{number:02}"))
                .await
                .expect("registered");
        }
    }
    let refused = world
        .register(servers[10], "one_too_many")
        .await
        .expect_err("a two hundred and first");
    assert_eq!(refused.code(), "oauth.too_many_authorization_details_types");
}

#[tokio::test]
async fn a_type_is_found_only_under_its_own_resource_server() {
    let world = world();
    let payments = world.server("https://payments.example.com").await;
    let files = world.server("https://files.example.com").await;
    let kind = world
        .register(payments, "payment_initiation")
        .await
        .expect("registered");
    for (server, code) in [
        (files, "oauth.authorization_details_type_not_found"),
        (
            ResourceServerId::generate(),
            "oauth.resource_server_not_found",
        ),
    ] {
        let read = world
            .service
            .authorization_details_type(&world.tenant, server, kind.id())
            .await
            .expect_err("not there");
        assert_eq!(read.code(), code);
        let changed = world
            .service
            .change_authorization_details_type(
                &world.tenant,
                server,
                kind.id(),
                settings(),
                Caller::system(),
            )
            .await
            .expect_err("not there");
        assert_eq!(changed.code(), code);
        let removed = world
            .service
            .remove_authorization_details_type(&world.tenant, server, kind.id(), Caller::system())
            .await
            .expect_err("not there");
        assert_eq!(removed.code(), code);
        let checked = world
            .service
            .check_authorization_details_sample(
                &world.tenant,
                server,
                kind.id(),
                &payment("payment_initiation"),
            )
            .await
            .expect_err("not there");
        assert_eq!(checked.code(), code);
    }
    assert!(
        world
            .service
            .authorization_details_types(&world.tenant, files)
            .await
            .expect("listed")
            .is_empty()
    );
    let unknown = world
        .service
        .authorization_details_types(&world.tenant, ResourceServerId::generate())
        .await
        .expect_err("no such resource server");
    assert_eq!(unknown.code(), "oauth.resource_server_not_found");
    let missing = world
        .service
        .authorization_details_type(
            &world.tenant,
            payments,
            AuthorizationDetailsTypeId::generate(),
        )
        .await
        .expect_err("no such type");
    assert_eq!(missing.code(), "oauth.authorization_details_type_not_found");
    // By its identifier alone, it is found whichever its resource server.
    let found = world
        .service
        .authorization_details_type_by_id(&world.tenant, kind.id())
        .await
        .expect("found");
    assert_eq!(found.resource_server_id(), payments);
    let missing = world
        .service
        .authorization_details_type_by_id(&world.tenant, AuthorizationDetailsTypeId::generate())
        .await
        .expect_err("no such type");
    assert_eq!(missing.code(), "oauth.authorization_details_type_not_found");
}

#[tokio::test]
async fn a_sample_detail_is_checked_and_answered_as_the_consent_page_would_show_it() {
    let world = world();
    let server = world.server("https://payments.example.com").await;
    let kind = world
        .register(server, "payment_initiation")
        .await
        .expect("registered");
    let events = world.units_of_work.committed_events().len();
    let summaries = world
        .service
        .check_authorization_details_sample(
            &world.tenant,
            server,
            kind.id(),
            &payment("payment_initiation"),
        )
        .await
        .expect("checked")
        .expect("valid");
    let text = |text: &str| SummaryPart::Text {
        text: text.to_owned(),
    };
    let value = |value: &str| SummaryPart::Value {
        value: json!(value),
    };
    assert_eq!(
        summaries["en"],
        [
            text("Pay "),
            value("45.00"),
            text(" "),
            value("EUR"),
            text(" to "),
            value("Merchant A"),
        ]
    );
    assert_eq!(
        summaries["pt-BR"],
        [
            text("Pagar "),
            value("45.00"),
            text(" a "),
            value("Merchant A")
        ]
    );

    let mut wrong = payment("payment_initiation");
    wrong["instructedAmount"]["currency"] = json!("euro");
    let failure = world
        .service
        .check_authorization_details_sample(&world.tenant, server, kind.id(), &wrong)
        .await
        .expect("checked")
        .expect_err("refused");
    assert_eq!(failure.pointer, "/instructedAmount/currency");
    assert!(!failure.description().contains("euro"));
    for (sample, pointer) in [
        (payment("file_access"), "/type"),
        (
            {
                let mut more = payment("payment_initiation");
                more["remittance"] = json!("invoice 12");
                more
            },
            "/remittance",
        ),
    ] {
        let failure = world
            .service
            .check_authorization_details_sample(&world.tenant, server, kind.id(), &sample)
            .await
            .expect("checked")
            .expect_err("refused");
        assert_eq!(failure.pointer, pointer);
    }
    assert_eq!(
        world.units_of_work.committed_events().len(),
        events,
        "a check changes nothing"
    );
}

#[tokio::test]
async fn a_client_asks_only_for_types_of_its_tenant_and_loses_a_removed_one() {
    let world = world();
    let server = world.server("https://payments.example.com").await;
    let payment = world
        .register(server, "payment_initiation")
        .await
        .expect("registered");
    world
        .register(server, "account_information")
        .await
        .expect("registered");
    let application = world.application().await;

    let refused = world
        .client(application, &["payment_initiation", "file_access"])
        .await
        .expect_err("a type the tenant does not have");
    assert_eq!(
        refused.code(),
        "oauth.client_authorization_details_types_invalid"
    );
    assert!(
        refused
            .detail()
            .is_some_and(|why| why.contains("file_access")),
        "{refused:?}"
    );
    // Another tenant's type is no type of this one.
    let elsewhere = World {
        tenant: TenantContext::assume(TenantId::generate()),
        service: world.service.clone(),
        stores: world.stores.clone(),
        units_of_work: world.units_of_work.clone(),
    };
    let their_application = elsewhere.application().await;
    let refused = elsewhere
        .client(their_application, &["payment_initiation"])
        .await
        .expect_err("Acme's type");
    assert_eq!(
        refused.code(),
        "oauth.client_authorization_details_types_invalid"
    );

    let client = world
        .client(application, &["payment_initiation", "account_information"])
        .await
        .expect("created");
    let mut changed = client.snapshot().settings.clone();
    changed.authorization_details_types =
        vec!["payment_initiation".to_owned(), "unknown".to_owned()];
    let refused = world
        .service
        .change_client(&world.tenant, client.id(), changed, Caller::system())
        .await
        .expect_err("a type the tenant does not have");
    assert_eq!(
        refused.code(),
        "oauth.client_authorization_details_types_invalid"
    );

    world
        .service
        .remove_authorization_details_type(&world.tenant, server, payment.id(), Caller::system())
        .await
        .expect("removed");
    let now = world
        .service
        .client(&world.tenant, client.id())
        .await
        .expect("client");
    assert_eq!(
        now.snapshot().settings.authorization_details_types,
        ["account_information"]
    );
    // The client as it is now is changed with the types that are left.
    let mut renamed = now.snapshot().settings.clone();
    renamed.name = "Shop on the web".to_owned();
    world
        .service
        .change_client(&world.tenant, client.id(), renamed, Caller::system())
        .await
        .expect("changed");
}

#[tokio::test]
async fn without_a_store_of_types_none_is_registered_and_no_client_is_given_one() {
    let world = world();
    let bare = service_on(&world.stores, &world.units_of_work);
    let server = world.server("https://payments.example.com").await;
    world
        .register(server, "payment_initiation")
        .await
        .expect("registered");
    let refused = bare
        .register_authorization_details_type(
            &world.tenant,
            RegisterAuthorizationDetailsType {
                resource_server_id: server,
                type_name: "file_access".to_owned(),
                settings: settings(),
            },
            Caller::system(),
        )
        .await
        .expect_err("no store");
    assert_eq!(
        refused.code(),
        "oauth.authorization_details_types_unavailable"
    );
    let application = world.application().await;
    let mut settings = ClientSettings::new(
        "Shop",
        ClientType::Confidential,
        vec![GrantType::AuthorizationCode],
        vec!["https://shop.example.com/callback".to_owned()],
    );
    settings.authorization_details_types = vec!["payment_initiation".to_owned()];
    let refused = bare
        .create_client(
            &world.tenant,
            CreateClient {
                application_id: application,
                client_type: ClientType::Confidential,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect_err("types it cannot check");
    assert_eq!(
        refused.code(),
        "oauth.client_authorization_details_types_invalid"
    );
}

#[tokio::test]
async fn a_client_that_registered_itself_is_given_no_type() {
    let world = world();
    let clock = Arc::new(FixedClock::at(NOW + Duration::days(1)));
    let registration =
        client_registration_service(Arc::new(world.units_of_work.clone()), &world.stores, clock);
    let service = world
        .service
        .clone()
        .with_destinations(Arc::new(FakeDestinations));
    let server = world.server("https://payments.example.com").await;
    world
        .register(server, "payment_initiation")
        .await
        .expect("registered");
    let application = world.application().await;
    registration
        .replace(
            &world.tenant,
            RegistrationSettings {
                enabled: true,
                application_id: Some(application),
                ways: vec![RegistrationWay::Open],
                ..RegistrationSettings::default()
            },
            Caller::system(),
        )
        .await
        .expect("open");
    let registered = service
        .register_client(
            &registration,
            &world.tenant,
            RegisterClient {
                body: json!({
                    "redirect_uris": ["https://portal.partner.example/callback"],
                    "client_name": "Partner portal",
                }),
                initial_access_token: None,
                address_hash: Some([7; 32]),
            },
            Caller::system(),
        )
        .await
        .expect("registered")
        .client;
    assert!(
        registered
            .snapshot()
            .settings
            .authorization_details_types
            .is_empty()
    );
    let mut given = registered.snapshot().settings.clone();
    given.authorization_details_types = vec!["payment_initiation".to_owned()];
    let refused = service
        .change_client(&world.tenant, registered.id(), given, Caller::system())
        .await
        .expect_err("a registered client asks for no type");
    assert_eq!(
        refused.code(),
        "oauth.client_authorization_details_types_invalid"
    );
}
