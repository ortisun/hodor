//! Software statements, on the in-memory stores: the issuers a tenant
//! names, and a client that registers itself with a statement of one, by
//! itself or with an initial access token; each refusal; and the keys at
//! an issuer's address.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Software
//! statements", and Decision 0085.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{
    Caller, Clock as _, DomainError, ErrorKind, HttpClient, HttpRequest, HttpResponse, PublicKey,
    SignatureAlgorithm, TenantContext, TenantId, Timestamp,
};
use hodor_oauth::api::{
    AllowedBy, ApplicationId, ApplicationPorts, ApplicationService, ApplicationSettings, Client,
    ClientKey, ClientKeySets, ClientRegistrationPorts, ClientRegistrationService,
    ClientSecretValue, NewInitialAccessToken, NewSoftwareStatementIssuer, RegisterClient,
    RegistrationPolicy, RegistrationSettings, RegistrationWay, SoftwareStatementIssuer,
    SoftwareStatementPorts,
};
use hodor_oauth::testing::{
    DistinctRandom, FakeDestinations, FakeVerifier, InMemoryClientRegistrations,
    InMemoryInitialAccessTokens, InMemorySoftwareStatementIssuers, InMemoryStores, SectorDocuments,
    fake_signature,
};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use time::Duration;

const ISSUER: &str = "https://directory.ecosystem.example";
const KEYS_ADDRESS: &str = "https://directory.ecosystem.example/jwks";
const CALLBACK: &str = "https://portal.partner.example/callback";

/// The issuer's key set address: what it answers, and how often it was
/// asked.
#[derive(Clone, Default)]
struct Directory {
    keys: Arc<Mutex<Vec<Value>>>,
    asked: Arc<Mutex<usize>>,
}

impl Directory {
    fn publish(&self, keys: Vec<Value>) {
        *self.keys.lock().expect("lock") = keys;
    }

    fn asked(&self) -> usize {
        *self.asked.lock().expect("lock")
    }
}

#[async_trait::async_trait]
impl HttpClient for Directory {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, DomainError> {
        *self.asked.lock().expect("lock") += 1;
        if request.url != KEYS_ADDRESS {
            return Err(DomainError::new(
                ErrorKind::Unavailable,
                "http.unreachable",
                "the address did not answer",
            ));
        }
        Ok(HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: json!({ "keys": *self.keys.lock().expect("lock") })
                .to_string()
                .into_bytes(),
        })
    }
}

struct World {
    units: InMemoryUnitOfWorkFactory,
    clock: Arc<FixedClock>,
    applications: ApplicationService,
    registration: ClientRegistrationService,
    directory: Directory,
}

fn world() -> World {
    let units = InMemoryUnitOfWorkFactory::default();
    let stores = InMemoryStores::default();
    let clock = Arc::new(FixedClock::at(
        Timestamp::UNIX_EPOCH + Duration::days(20_000),
    ));
    let directory = Directory::default();
    let registration = ClientRegistrationService::new(ClientRegistrationPorts {
        units_of_work: Arc::new(units.clone()),
        registrations: Arc::new(InMemoryClientRegistrations::new(&stores.applications)),
        tokens: Arc::new(InMemoryInitialAccessTokens::default()),
        applications: Arc::new(stores.applications.clone()),
        clients: Arc::new(stores.clients.clone()),
        digest: Arc::new(FakeDigest),
        random: Arc::new(DistinctRandom),
        clock: clock.clone(),
    })
    .with_software_statements(SoftwareStatementPorts {
        issuers: Arc::new(InMemorySoftwareStatementIssuers::default()),
        verifier: Arc::new(FakeVerifier),
        key_sets: Some(ClientKeySets::new(
            Arc::new(directory.clone()),
            clock.clone(),
        )),
        destinations: Some(Arc::new(FakeDestinations)),
    });
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(units.clone()),
        applications: Arc::new(stores.applications),
        clients: Arc::new(stores.clients),
        resource_servers: Arc::new(stores.resource_servers),
        digest: Arc::new(FakeDigest),
        random: Arc::new(DistinctRandom),
        clock: clock.clone(),
    })
    .with_destinations(Arc::new(FakeDestinations))
    .with_sector_documents(Arc::new(SectorDocuments::default()));
    World {
        units,
        clock,
        applications,
        registration,
        directory,
    }
}

fn tenant() -> TenantContext {
    TenantContext::assume(TenantId::generate())
}

/// A public P-256 key of the issuer, as a JSON Web Key.
fn jwk(kid: &str, seed: u8) -> Value {
    json!({
        "kty": "EC", "crv": "P-256", "kid": kid,
        "x": URL_SAFE_NO_PAD.encode([seed; 32]),
        "y": URL_SAFE_NO_PAD.encode([seed.wrapping_add(1); 32]),
    })
}

fn public(jwk: &Value) -> PublicKey {
    ClientKey::parse(&jwk.to_string(), Timestamp::UNIX_EPOCH)
        .expect("a key")
        .verifying_key(SignatureAlgorithm::Es256)
        .expect("an ES256 key")
}

fn encode(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(value.to_string())
}

/// A statement with `claims`, signed with `ES256` by `key`.
fn signed(header: &Value, claims: &Value, key: &Value) -> String {
    let input = format!("{}.{}", encode(header), encode(claims));
    let signature = fake_signature(SignatureAlgorithm::Es256, &public(key), input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn statement_by(key: &Value, claims: &Value) -> String {
    signed(&json!({"alg": "ES256", "kid": key["kid"]}), claims, key)
}

impl World {
    fn claims(&self) -> Value {
        let now = self.clock.now().unix_timestamp();
        json!({
            "iss": ISSUER,
            "iat": now,
            "exp": now + 3600,
            "jti": "statement-1",
            "software_id": "4NRB1-0XZABZI9E6-5SM3R",
            "client_name": "Partner portal",
            "redirect_uris": [CALLBACK],
            "scope": "openid profile",
        })
    }

    async fn turned_on_with(
        &self,
        tenant: &TenantContext,
        ways: &[RegistrationWay],
        policy: RegistrationPolicy,
    ) -> ApplicationId {
        let application = self
            .applications
            .create_application(
                tenant,
                ApplicationSettings {
                    name: "Partners".to_owned(),
                    first_party: false,
                },
                Caller::system(),
            )
            .await
            .expect("application")
            .id();
        self.registration
            .replace(
                tenant,
                RegistrationSettings {
                    enabled: true,
                    application_id: Some(application),
                    ways: ways.to_vec(),
                    policy,
                    ..RegistrationSettings::default()
                },
                Caller::system(),
            )
            .await
            .expect("on");
        application
    }

    async fn turned_on(&self, tenant: &TenantContext, ways: &[RegistrationWay]) -> ApplicationId {
        self.turned_on_with(tenant, ways, RegistrationPolicy::default())
            .await
    }

    async fn trusts(&self, tenant: &TenantContext, keys: &[Value]) -> SoftwareStatementIssuer {
        self.registration
            .add_issuer(
                tenant,
                NewSoftwareStatementIssuer {
                    issuer: ISSUER.to_owned(),
                    name: "Ecosystem directory".to_owned(),
                    keys: keys.iter().map(ToString::to_string).collect(),
                    jwks_uri: None,
                },
                Caller::system(),
            )
            .await
            .expect("trusted")
    }

    async fn register(
        &self,
        tenant: &TenantContext,
        token: Option<&str>,
        body: Value,
    ) -> Result<(Client, Option<ClientSecretValue>), DomainError> {
        self.applications
            .register_client(
                &self.registration,
                tenant,
                RegisterClient {
                    body,
                    initial_access_token: token.map(str::to_owned),
                    address_hash: Some([7; 32]),
                },
                Caller::system(),
            )
            .await
            .map(|registered| (registered.client, registered.secret))
    }

    async fn clients_of(&self, tenant: &TenantContext, application: ApplicationId) -> usize {
        self.applications
            .clients(tenant, application)
            .await
            .expect("clients")
            .len()
    }

    fn registered_events(&self) -> Vec<Value> {
        self.units
            .committed_events()
            .into_iter()
            .filter(|event| event.event_type == "oauth.client_registered")
            .map(|event| event.payload)
            .collect()
    }
}

fn with_statement(statement: &str) -> Value {
    json!({ "software_statement": statement })
}

fn code(result: Result<(Client, Option<ClientSecretValue>), DomainError>) -> String {
    result.expect_err("refused").code().to_owned()
}

#[tokio::test]
async fn a_client_registers_itself_with_a_statement_whose_claims_win() {
    let world = world();
    let acme = tenant();
    let application = world
        .turned_on(&acme, &[RegistrationWay::SoftwareStatement])
        .await;
    let key = jwk("directory-1", 1);
    let issuer = world.trusts(&acme, std::slice::from_ref(&key)).await;
    let statement = statement_by(&key, &world.claims());

    // The body names another name and another address: the statement's
    // claims win, and what the statement does not name stays.
    let body = json!({
        "software_statement": statement,
        "client_name": "Chosen by the client",
        "redirect_uris": ["https://elsewhere.example/cb"],
        "logo_uri": "https://portal.partner.example/logo.png",
    });
    let (client, secret) = world.register(&acme, None, body).await.expect("registered");
    assert!(secret.is_some());
    assert!(client.is_registered());
    assert_eq!(client.application_id(), application);
    let settings = &client.snapshot().settings;
    assert_eq!(settings.name, "Partner portal");
    assert_eq!(settings.redirect_uris, vec![CALLBACK.to_owned()]);
    assert_eq!(
        settings.logo_uri.as_deref(),
        Some("https://portal.partner.example/logo.png")
    );
    assert_eq!(settings.allowed_scopes, vec!["openid", "profile"]);

    let events = world.registered_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["way"], "software_statement");
    assert_eq!(events[0]["issuer_id"], issuer.id().to_string());
    assert!(events[0].get("token_id").is_none());
    assert!(
        !events[0].to_string().contains(&statement),
        "the statement itself is not kept"
    );
}

#[tokio::test]
async fn a_statement_with_an_initial_access_token_is_allowed_by_the_token_and_still_wins() {
    let world = world();
    let acme = tenant();
    world
        .turned_on(
            &acme,
            &[
                RegistrationWay::InitialAccessToken,
                RegistrationWay::SoftwareStatement,
            ],
        )
        .await;
    let key = jwk("directory-1", 1);
    let issuer = world.trusts(&acme, std::slice::from_ref(&key)).await;
    let (token, value) = world
        .registration
        .issue_token(
            &acme,
            NewInitialAccessToken {
                name: "Partner portal team".to_owned(),
                lifetime: Duration::days(7),
                max_registrations: 1,
            },
            Caller::system(),
        )
        .await
        .expect("token");
    let mut body = with_statement(&statement_by(&key, &world.claims()));
    body["client_name"] = json!("Chosen by the client");
    let (client, _) = world
        .register(&acme, Some(value.expose()), body)
        .await
        .expect("registered");
    assert_eq!(client.snapshot().settings.name, "Partner portal");
    let events = world.registered_events();
    assert_eq!(events[0]["way"], "initial_access_token");
    assert_eq!(events[0]["token_id"], token.id().to_string());
    assert_eq!(events[0]["issuer_id"], issuer.id().to_string());

    // With a token, a bad statement still refuses the registration, and
    // the token is not spent.
    let (_, another) = world
        .registration
        .issue_token(
            &acme,
            NewInitialAccessToken {
                name: "Second team".to_owned(),
                lifetime: Duration::days(7),
                max_registrations: 1,
            },
            Caller::system(),
        )
        .await
        .expect("token");
    let forged = statement_by(&jwk("directory-1", 9), &world.claims());
    assert_eq!(
        code(
            world
                .register(&acme, Some(another.expose()), with_statement(&forged))
                .await
        ),
        "oauth.software_statement_invalid"
    );
    assert!(
        world
            .register(
                &acme,
                Some(another.expose()),
                json!({ "redirect_uris": [CALLBACK] })
            )
            .await
            .is_ok(),
        "the token was not spent by the refusal"
    );
}

#[tokio::test]
async fn the_policy_still_bounds_what_a_statement_says() {
    let world = world();
    let acme = tenant();
    let application = world
        .turned_on_with(
            &acme,
            &[RegistrationWay::SoftwareStatement],
            RegistrationPolicy {
                hosts: Some(vec!["portal.partner.example".to_owned()]),
                ..RegistrationPolicy::default()
            },
        )
        .await;
    let key = jwk("directory-1", 1);
    world.trusts(&acme, std::slice::from_ref(&key)).await;
    for (member, value, expected) in [
        (
            "grant_types",
            json!(["authorization_code", "client_credentials"]),
            "oauth.registration_grant_not_allowed",
        ),
        (
            "scope",
            json!("openid groups"),
            "oauth.registration_scope_not_allowed",
        ),
        (
            "redirect_uris",
            json!(["https://elsewhere.example/cb"]),
            "oauth.registration_redirect_host_not_allowed",
        ),
    ] {
        let mut claims = world.claims();
        claims[member] = value;
        let statement = statement_by(&key, &claims);
        assert_eq!(
            code(
                world
                    .register(&acme, None, with_statement(&statement))
                    .await
            ),
            expected,
            "{member}"
        );
    }
    assert_eq!(world.clients_of(&acme, application).await, 0);
}

#[tokio::test]
async fn a_statement_the_tenant_does_not_accept_is_refused_and_stores_nothing() {
    let world = world();
    let acme = tenant();
    let application = world
        .turned_on(&acme, &[RegistrationWay::SoftwareStatement])
        .await;
    let key = jwk("directory-1", 1);
    world.trusts(&acme, std::slice::from_ref(&key)).await;
    let now = world.clock.now().unix_timestamp();

    let mut stranger = world.claims();
    stranger["iss"] = json!("https://another.directory.example");
    let mut expired = world.claims();
    expired["exp"] = json!(now - 120);
    let mut early = world.claims();
    early["nbf"] = json!(now + 120);
    let unsigned = format!(
        "{}.{}.",
        encode(&json!({"alg": "none"})),
        encode(&world.claims())
    );
    let other_key = statement_by(&jwk("directory-1", 9), &world.claims());
    let hmac = signed(
        &json!({"alg": "HS256", "kid": "directory-1"}),
        &world.claims(),
        &key,
    );
    for (statement, expected) in [
        (
            statement_by(&key, &stranger),
            "oauth.software_statement_unapproved",
        ),
        (
            statement_by(&key, &expired),
            "oauth.software_statement_invalid",
        ),
        (
            statement_by(&key, &early),
            "oauth.software_statement_invalid",
        ),
        (unsigned, "oauth.software_statement_invalid"),
        (other_key, "oauth.software_statement_invalid"),
        (hmac, "oauth.software_statement_invalid"),
        ("not a token".to_owned(), "oauth.software_statement_invalid"),
    ] {
        assert_eq!(
            code(
                world
                    .register(&acme, None, with_statement(&statement))
                    .await
            ),
            expected,
            "{statement}"
        );
    }
    // A statement that is not text admits nothing: here, the tenant takes
    // no registration without a token or a statement.
    assert_eq!(
        code(
            world
                .register(&acme, None, json!({ "software_statement": 7 }))
                .await
        ),
        "oauth.initial_access_token_required"
    );
    assert_eq!(world.clients_of(&acme, application).await, 0);
    assert!(world.registered_events().is_empty());
}

#[tokio::test]
async fn a_statement_is_read_only_where_the_tenant_allows_the_way() {
    let world = world();
    let acme = tenant();
    world
        .turned_on(
            &acme,
            &[RegistrationWay::InitialAccessToken, RegistrationWay::Open],
        )
        .await;
    let key = jwk("directory-1", 1);
    world.trusts(&acme, std::slice::from_ref(&key)).await;
    let statement = statement_by(&key, &world.claims());
    let (_, token) = world
        .registration
        .issue_token(
            &acme,
            NewInitialAccessToken {
                name: "Partner portal team".to_owned(),
                lifetime: Duration::days(7),
                max_registrations: 1,
            },
            Caller::system(),
        )
        .await
        .expect("token");
    // Refused even where the tenant is open, and even with a good token.
    for presented in [None, Some(token.expose())] {
        assert_eq!(
            code(
                world
                    .register(&acme, presented, with_statement(&statement))
                    .await
            ),
            "oauth.software_statement_unapproved"
        );
    }
    // Off, the address is no address, statement or not.
    let globex = tenant();
    assert_eq!(
        code(
            world
                .register(&globex, None, with_statement(&statement))
                .await
        ),
        "oauth.client_registration_off"
    );
}

#[tokio::test]
async fn a_statement_trusted_by_one_tenant_is_refused_by_another() {
    let world = world();
    let (acme, globex) = (tenant(), tenant());
    for tenant in [&acme, &globex] {
        world
            .turned_on(tenant, &[RegistrationWay::SoftwareStatement])
            .await;
    }
    let key = jwk("directory-1", 1);
    let issuer = world.trusts(&acme, std::slice::from_ref(&key)).await;
    let statement = statement_by(&key, &world.claims());

    assert_eq!(
        code(
            world
                .register(&globex, None, with_statement(&statement))
                .await
        ),
        "oauth.software_statement_unapproved"
    );
    // Globex sees nothing of Acme's issuer, and cannot remove it.
    assert!(
        world
            .registration
            .issuers(&globex)
            .await
            .expect("list")
            .is_empty()
    );
    for error in [
        world
            .registration
            .issuer(&globex, issuer.id())
            .await
            .expect_err("unknown"),
        world
            .registration
            .remove_issuer(&globex, issuer.id(), Caller::system())
            .await
            .expect_err("unknown"),
    ] {
        assert_eq!(error.code(), "oauth.software_statement_issuer_not_found");
    }
    // Where it belongs, the same statement registers a client.
    assert!(
        world
            .register(&acme, None, with_statement(&statement))
            .await
            .is_ok()
    );

    // Globex may trust the same `iss` with keys of its own; Acme's key
    // still signs nothing there.
    world.trusts(&globex, &[jwk("globex-1", 5)]).await;
    assert_eq!(
        code(
            world
                .register(&globex, None, with_statement(&statement))
                .await
        ),
        "oauth.software_statement_invalid"
    );
}

#[tokio::test]
async fn an_issuer_removed_stops_its_statements_at_once() {
    let world = world();
    let acme = tenant();
    world
        .turned_on(&acme, &[RegistrationWay::SoftwareStatement])
        .await;
    let key = jwk("directory-1", 1);
    let issuer = world.trusts(&acme, std::slice::from_ref(&key)).await;
    let statement = statement_by(&key, &world.claims());
    let (client, _) = world
        .register(&acme, None, with_statement(&statement))
        .await
        .expect("registered");

    world
        .registration
        .remove_issuer(&acme, issuer.id(), Caller::system())
        .await
        .expect("removed");
    assert_eq!(
        code(
            world
                .register(&acme, None, with_statement(&statement))
                .await
        ),
        "oauth.software_statement_unapproved"
    );
    assert!(
        world
            .applications
            .client(&acme, client.id())
            .await
            .expect("still there")
            .is_enabled(),
        "a client already registered is not changed"
    );
    assert!(
        world
            .units
            .committed_event_types()
            .iter()
            .any(|kind| kind == "oauth.software_statement_issuer_removed")
    );

    // An issuer removed between the check of its statement and the unit
    // of work that stores the client refuses the registration there.
    let issuer = world.trusts(&acme, std::slice::from_ref(&key)).await;
    world
        .registration
        .remove_issuer(&acme, issuer.id(), Caller::system())
        .await
        .expect("removed");
    let mut uow = hodor_kernel::UnitOfWorkFactory::begin(&world.units, &acme)
        .await
        .expect("begin");
    assert_eq!(
        world
            .registration
            .admit_with(uow.as_mut(), None, Some(issuer.id()), Caller::system())
            .await
            .expect_err("removed meanwhile")
            .code(),
        "oauth.software_statement_unapproved"
    );
}

#[tokio::test]
async fn admission_by_a_statement_is_its_own_way() {
    let world = world();
    let acme = tenant();
    world
        .turned_on(&acme, &[RegistrationWay::SoftwareStatement])
        .await;
    let issuer = world.trusts(&acme, &[jwk("directory-1", 1)]).await;
    let mut uow = hodor_kernel::UnitOfWorkFactory::begin(&world.units, &acme)
        .await
        .expect("begin");
    let admission = world
        .registration
        .admit_with(uow.as_mut(), None, Some(issuer.id()), Caller::system())
        .await
        .expect("admitted");
    assert_eq!(
        admission.allowed_by,
        AllowedBy::SoftwareStatement(issuer.id())
    );
    // Without a statement, a tenant that allows statements only is not
    // open.
    assert_eq!(
        world
            .registration
            .admit(uow.as_mut(), None, Caller::system())
            .await
            .expect_err("not open")
            .code(),
        "oauth.initial_access_token_required"
    );
}

#[tokio::test]
async fn the_keys_at_an_issuers_address_are_fetched_and_kept() {
    let world = world();
    let acme = tenant();
    world
        .turned_on(&acme, &[RegistrationWay::SoftwareStatement])
        .await;
    let issuer = world
        .registration
        .add_issuer(
            &acme,
            NewSoftwareStatementIssuer {
                issuer: ISSUER.to_owned(),
                name: "Ecosystem directory".to_owned(),
                keys: Vec::new(),
                jwks_uri: Some(KEYS_ADDRESS.to_owned()),
            },
            Caller::system(),
        )
        .await
        .expect("trusted");
    assert_eq!(issuer.jwks_uri(), Some(KEYS_ADDRESS));
    assert_eq!(
        world.directory.asked(),
        0,
        "nothing fetched when it is named"
    );

    let first = jwk("directory-1", 1);
    world.directory.publish(vec![first.clone()]);
    for _ in 0..3 {
        world
            .register(
                &acme,
                None,
                with_statement(&statement_by(&first, &world.claims())),
            )
            .await
            .expect("registered");
    }
    assert_eq!(world.directory.asked(), 1, "fetched once, then kept");

    // A key the kept set lacks is fetched again, but not twice a minute.
    let rotated = jwk("directory-2", 3);
    world.directory.publish(vec![first, rotated.clone()]);
    assert_eq!(
        code(
            world
                .register(
                    &acme,
                    None,
                    with_statement(&statement_by(&rotated, &world.claims()))
                )
                .await
        ),
        "oauth.software_statement_invalid",
        "asked less than a minute ago"
    );
    world.clock.advance(Duration::seconds(61));
    world
        .register(
            &acme,
            None,
            with_statement(&statement_by(&rotated, &world.claims())),
        )
        .await
        .expect("the new key is fetched");
    assert_eq!(world.directory.asked(), 2);
}

#[tokio::test]
async fn issuers_are_named_by_their_rules_and_counted() {
    let world = world();
    let acme = tenant();
    let named = |issuer: &str| NewSoftwareStatementIssuer {
        issuer: issuer.to_owned(),
        name: "Directory".to_owned(),
        keys: vec![jwk("one", 1).to_string()],
        jwks_uri: None,
    };
    // Named while registration is off.
    let first = world
        .registration
        .add_issuer(&acme, named("Directory 0"), Caller::system())
        .await
        .expect("named while off");
    assert_eq!(
        world
            .registration
            .add_issuer(&acme, named("Directory 0"), Caller::system())
            .await
            .expect_err("taken")
            .code(),
        "oauth.software_statement_issuer_taken"
    );
    for n in 1..20 {
        world
            .registration
            .add_issuer(&acme, named(&format!("Directory {n}")), Caller::system())
            .await
            .expect("within the bound");
    }
    assert_eq!(
        world
            .registration
            .add_issuer(&acme, named("Directory 20"), Caller::system())
            .await
            .expect_err("a twenty-first")
            .code(),
        "oauth.too_many_software_statement_issuers"
    );
    let listed = world.registration.issuers(&acme).await.expect("list");
    assert_eq!(listed.len(), 20);
    assert_eq!(
        world
            .registration
            .issuer(&acme, first.id())
            .await
            .expect("one")
            .issuer(),
        "Directory 0"
    );
    assert!(
        world
            .units
            .committed_event_types()
            .iter()
            .filter(|kind| *kind == "oauth.software_statement_issuer_added")
            .count()
            == 20
    );
    let mut invalid = named("Directory 21");
    invalid.jwks_uri = Some(KEYS_ADDRESS.to_owned());
    assert_eq!(
        world
            .registration
            .add_issuer(&acme, invalid, Caller::system())
            .await
            .expect_err("both")
            .code(),
        "oauth.software_statement_issuer_invalid"
    );
}

#[tokio::test]
async fn a_server_that_reads_no_statement_names_no_issuer_and_refuses_every_statement() {
    let units = InMemoryUnitOfWorkFactory::default();
    let stores = InMemoryStores::default();
    let clock = Arc::new(FixedClock::at(
        Timestamp::UNIX_EPOCH + Duration::days(20_000),
    ));
    let registration = ClientRegistrationService::new(ClientRegistrationPorts {
        units_of_work: Arc::new(units),
        registrations: Arc::new(InMemoryClientRegistrations::new(&stores.applications)),
        tokens: Arc::new(InMemoryInitialAccessTokens::default()),
        applications: Arc::new(stores.applications),
        clients: Arc::new(stores.clients.clone()),
        digest: Arc::new(FakeDigest),
        random: Arc::new(DistinctRandom),
        clock,
    });
    let acme = tenant();
    assert_eq!(
        registration
            .issuers(&acme)
            .await
            .expect_err("not wired")
            .code(),
        "oauth.software_statements_not_wired"
    );
}
