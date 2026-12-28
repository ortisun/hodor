//! The JWT bearer grant through the use cases of the token endpoint and of
//! the issuers of assertions, on the in-memory stores: an assertion of an
//! issuer the tenant trusts, presented by a client the issuer lists, traded
//! once for an access token for the person or the workload its subject
//! rule names, and nothing else.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::sealing::testing::FakeSecretBox;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{
    Actor, Caller, ClientActorId, Clock as _, CorrelationId, DomainError, ErrorKind, HttpClient,
    HttpRequest, HttpResponse, PublicKey, SignatureAlgorithm, SignatureVerifier, TenantContext,
    TenantId, Timestamp, UserId,
};
use hodor_keys::api::{KeyAlgorithm, KeyService, RotationPolicy};
use hodor_keys::testing::{FakeKeyProvider, InMemoryKeys};
use hodor_oauth::api::{
    ApplicationId, ApplicationPorts, ApplicationService, ApplicationSettings, AssertionIssuer,
    AssertionIssuerPorts, AssertionIssuerService, AssertionIssuerSettings, AuthorizationCodePorts,
    AuthorizationCodeService, BasicCredentials, BindingForm, ClientId, ClientKeySets,
    ClientSettings, ClientType, CreateClient, CreateResourceServer, GrantType, IssuedTokens,
    Issuer, JWT_BEARER_GRANT, JwtBearerPorts, LinkedProviderId, ResourceServerSettings,
    ScopeDefinition, SubjectRuleForm, SubjectType, TokenError, TokenPorts, TokenQuery,
    TokenRequest, TokenService,
};
use hodor_oauth::testing::{
    AssertionIssuerStorePorts, AssertionSubjectsOf, DistinctRandom, FakeDestinations, FakeVerifier,
    InMemoryAccessTokenRecords, InMemoryAssertionIssuers, InMemoryAuthorizationCodes,
    InMemoryAuthorizationRequests, InMemoryClientAssertions, InMemoryGrants,
    InMemoryJwtBearerAssertions, InMemoryPairwiseSecrets, InMemoryRefreshTokens, InMemoryStores,
    MembershipsOf, StandingOf, fake_signature, pairwise_subjects, run_assertion_issuer_contract,
    run_jwt_bearer_assertion_contract,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use time::Duration;

const ISSUER: &str = "https://hodor.example.com/tenants/acme";
const TOKEN_ENDPOINT: &str = "https://hodor.example.com/tenants/acme/oauth2/token";
const INTROSPECTION: &str = "https://hodor.example.com/tenants/acme/oauth2/introspect";
const REDIRECT: &str = "https://partner.example.com/callback";
const PARTNER: &str = "https://tokens.partner.example";
const ADDRESS: &str = "https://tokens.partner.example/jwks";
const INVOICES: &str = "https://api.invoices.example.com";
const DEPLOYMENTS: &str = "urn:example:deployments";

const ISSUER_OF: Issuer<'static> = Issuer {
    issuer: ISSUER,
    token_endpoint: TOKEN_ENDPOINT,
};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Key set addresses and what each answers, in place of the guarded
/// outbound client. Every request is counted.
#[derive(Clone, Default)]
struct Addresses {
    answers: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    asked: Arc<Mutex<usize>>,
}

impl Addresses {
    fn serve(&self, keys: &[Value]) {
        lock(&self.answers).insert(
            ADDRESS.to_owned(),
            json!({ "keys": keys }).to_string().into_bytes(),
        );
    }

    fn asked(&self) -> usize {
        *lock(&self.asked)
    }
}

#[async_trait::async_trait]
impl HttpClient for Addresses {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, DomainError> {
        *lock(&self.asked) += 1;
        let answer = lock(&self.answers).get(&request.url).cloned();
        answer
            .map(|body| HttpResponse {
                status: 200,
                headers: Vec::new(),
                body,
            })
            .ok_or_else(|| {
                DomainError::new(
                    ErrorKind::Unavailable,
                    "http.unreachable",
                    "the address did not answer",
                )
            })
    }
}

/// Checks both the stand-in signatures of assertions and those of the fake
/// key provider, which signs the tenant's access tokens here.
#[derive(Debug, Clone, Copy)]
struct BothFakes;

impl SignatureVerifier for BothFakes {
    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        key: &PublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        FakeVerifier.verify(algorithm, key, message, signature)
            || (signature.starts_with(b"fake|") && signature.ends_with(message))
    }
}

struct World {
    units: InMemoryUnitOfWorkFactory,
    clock: Arc<FixedClock>,
    addresses: Addresses,
    register: InMemoryAccessTokenRecords,
    standing: StandingOf,
    subjects: AssertionSubjectsOf,
    keys: KeyService,
    applications: ApplicationService,
    issuers: AssertionIssuerService,
    tokens: TokenService,
    /// The same token endpoint, given no ports of the grant.
    unwired: TokenService,
}

fn world() -> World {
    let units = InMemoryUnitOfWorkFactory::default();
    let stores = InMemoryStores::default();
    let grants = InMemoryGrants::new(&stores.clients);
    let clock = Arc::new(FixedClock::at(
        Timestamp::UNIX_EPOCH + Duration::days(20_000),
    ));
    let addresses = Addresses::default();
    let register = InMemoryAccessTokenRecords::new(&stores.clients);
    let issuer_store = InMemoryAssertionIssuers::with_register(&register);
    let standing = StandingOf::default();
    let subjects = AssertionSubjectsOf::new(&standing);
    let codes = AuthorizationCodeService::new(AuthorizationCodePorts {
        units_of_work: Arc::new(units.clone()),
        applications: Arc::new(stores.applications.clone()),
        clients: Arc::new(stores.clients.clone()),
        resource_servers: Arc::new(stores.resource_servers.clone()),
        requests: Arc::new(InMemoryAuthorizationRequests::new(&stores.clients)),
        grants: Arc::new(grants.clone()),
        codes: Arc::new(InMemoryAuthorizationCodes::new(&grants)),
        memberships: Arc::new(MembershipsOf::default()),
        verifier: Arc::new(FakeVerifier),
        digest: Arc::new(FakeDigest),
        random: Arc::new(DistinctRandom),
        clock: clock.clone(),
    });
    let keys = KeyService::new(
        Arc::new(units.clone()),
        Arc::new(InMemoryKeys::default()),
        Arc::new(FakeKeyProvider),
        clock.clone(),
    );
    let token_ports = TokenPorts {
        units_of_work: Arc::new(units.clone()),
        applications: Arc::new(stores.applications.clone()),
        clients: Arc::new(stores.clients.clone()),
        resource_servers: Arc::new(stores.resource_servers.clone()),
        grants: Arc::new(grants.clone()),
        assertions: Arc::new(InMemoryClientAssertions::new(&stores.clients)),
        refresh_tokens: Arc::new(InMemoryRefreshTokens::new(&grants)),
        access_tokens: Arc::new(register.clone()),
        standing: Arc::new(standing.clone()),
        memberships: Arc::new(MembershipsOf::default()),
        mapping: hodor_oauth::api::ClaimMapping::new(
            Arc::new(units.clone()),
            Arc::new(hodor_oauth::testing::InMemoryClaimMappers::new(
                &stores.clients,
            )),
            Arc::new(MembershipsOf::default()),
            Arc::new(hodor_oauth::testing::ClaimSourcesOf::default()),
        ),
        secrets: Arc::new(FakeSecretBox),
        codes,
        keys: keys.clone(),
        verifier: Arc::new(BothFakes),
        digest: Arc::new(FakeDigest),
        random: Arc::new(DistinctRandom),
        clock: clock.clone(),
    };
    let pairwise = pairwise_subjects(
        Arc::new(units.clone()),
        Arc::new(InMemoryPairwiseSecrets::default()),
    );
    let unwired = TokenService::new(token_ports.clone());
    let tokens = TokenService::new(token_ports)
        .with_client_key_sets(ClientKeySets::new(
            Arc::new(addresses.clone()),
            clock.clone(),
        ))
        .with_pairwise_subjects(pairwise)
        .with_jwt_bearer(JwtBearerPorts {
            issuers: Arc::new(issuer_store.clone()),
            assertions: Arc::new(InMemoryJwtBearerAssertions::default()),
            subjects: Arc::new(subjects.clone()),
        });
    let issuers = AssertionIssuerService::new(AssertionIssuerPorts {
        units_of_work: Arc::new(units.clone()),
        issuers: Arc::new(issuer_store),
        clients: Arc::new(stores.clients.clone()),
        subjects: Arc::new(subjects.clone()),
        destinations: Some(Arc::new(FakeDestinations)),
        clock: clock.clone(),
    });
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(units.clone()),
        applications: Arc::new(stores.applications),
        clients: Arc::new(stores.clients),
        resource_servers: Arc::new(stores.resource_servers),
        digest: Arc::new(FakeDigest),
        random: Arc::new(DistinctRandom),
        clock: clock.clone(),
    });
    World {
        units,
        clock,
        addresses,
        register,
        standing,
        subjects,
        keys,
        applications,
        issuers,
        tokens,
        unwired,
    }
}

/// A P-256 key named `kid`, made from `fill`: as it is published, and as
/// the verifier reads it.
fn key(kid: &str, fill: u8) -> (Value, PublicKey) {
    let x = vec![fill; 32];
    let y = vec![fill.wrapping_add(1); 32];
    let jwk = json!({
        "kty": "EC", "crv": "P-256", "kid": kid,
        "x": URL_SAFE_NO_PAD.encode(&x), "y": URL_SAFE_NO_PAD.encode(&y),
    });
    (jwk, PublicKey::P256 { x, y })
}

/// A tenant with a signing key and two resource servers: one for invoices,
/// defining `invoices:read` and `invoices:write`, and one for deployments,
/// defining `deployments:write`.
async fn tenant(world: &World) -> (TenantContext, ApplicationId) {
    let tenant = TenantContext::assume(TenantId::generate());
    world
        .keys
        .rotate_now(
            &tenant,
            KeyAlgorithm::Es256,
            &RotationPolicy::DEFAULT,
            Caller::system(),
        )
        .await
        .expect("a signing key");
    let application = world
        .applications
        .create_application(
            &tenant,
            ApplicationSettings {
                name: "Partner".to_owned(),
                first_party: false,
            },
            Caller::system(),
        )
        .await
        .expect("application")
        .id();
    for (audience, scopes) in [
        (INVOICES, vec!["invoices:read", "invoices:write"]),
        (DEPLOYMENTS, vec!["deployments:write"]),
    ] {
        let server = world
            .applications
            .create_application(
                &tenant,
                ApplicationSettings {
                    name: audience.to_owned(),
                    first_party: true,
                },
                Caller::system(),
            )
            .await
            .expect("application")
            .id();
        world
            .applications
            .create_resource_server(
                &tenant,
                CreateResourceServer {
                    application_id: server,
                    audience: audience.to_owned(),
                    settings: ResourceServerSettings {
                        name: audience.to_owned(),
                        scopes: scopes
                            .into_iter()
                            .map(|name| ScopeDefinition {
                                name: name.to_owned(),
                                description: "a scope".to_owned(),
                            })
                            .collect(),
                    },
                },
                Caller::system(),
            )
            .await
            .expect("resource server");
    }
    (tenant, application)
}

/// A confidential client and its secret.
#[derive(Clone)]
struct Partner {
    id: ClientId,
    secret: String,
}

impl Partner {
    fn credentials(&self) -> BasicCredentials {
        BasicCredentials {
            client_id: self.id.to_string(),
            secret: hodor_kernel::Secret::from(self.secret.clone()),
        }
    }
}

async fn partner_with(
    world: &World,
    tenant: &TenantContext,
    application: ApplicationId,
    grants: Vec<GrantType>,
    subject_type: SubjectType,
) -> Partner {
    let redirects = if grants.contains(&GrantType::AuthorizationCode) {
        vec![REDIRECT.to_owned()]
    } else {
        Vec::new()
    };
    let mut settings = ClientSettings::new(
        "Partner token service",
        ClientType::Confidential,
        grants,
        redirects,
    );
    settings.allowed_scopes = vec![
        "invoices:read".to_owned(),
        "invoices:write".to_owned(),
        "deployments:write".to_owned(),
    ];
    settings.subject_type = subject_type;
    let (client, secret) = world
        .applications
        .create_client(
            tenant,
            CreateClient {
                application_id: application,
                client_type: ClientType::Confidential,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("client");
    Partner {
        id: client.id(),
        secret: secret.expect("a secret").expose().to_owned(),
    }
}

async fn a_partner(world: &World, tenant: &TenantContext, application: ApplicationId) -> Partner {
    partner_with(
        world,
        tenant,
        application,
        vec![GrantType::JwtBearer],
        SubjectType::Public,
    )
    .await
}

fn user_id_rule() -> SubjectRuleForm {
    SubjectRuleForm {
        kind: "user_id".to_owned(),
        identity_provider_id: None,
        bindings: None,
    }
}

fn settings(partners: &[&Partner], key: &Value, rule: SubjectRuleForm) -> AssertionIssuerSettings {
    AssertionIssuerSettings {
        name: "Partner token service".to_owned(),
        keys: vec![key.to_string()],
        jwks_uri: None,
        algorithms: None,
        client_ids: partners.iter().map(|one| one.id.to_string()).collect(),
        scopes: vec![
            "invoices:read".to_owned(),
            "invoices:write".to_owned(),
            "deployments:write".to_owned(),
        ],
        max_lifetime_seconds: None,
        subject_rule: rule,
    }
}

async fn trust(
    world: &World,
    tenant: &TenantContext,
    settings: &AssertionIssuerSettings,
) -> AssertionIssuer {
    world
        .issuers
        .add(tenant, ISSUER, PARTNER, settings, Caller::system())
        .await
        .expect("named")
}

fn encode(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(value.to_string())
}

fn signed(header: &Value, claims: &Value, key: &PublicKey) -> String {
    let input = format!("{}.{}", encode(header), encode(claims));
    let signature = fake_signature(SignatureAlgorithm::Es256, key, input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// The claims of an assertion of [`PARTNER`] about `sub`, issued now for
/// five minutes.
fn claims(world: &World, sub: &str, jti: &str) -> Value {
    let now = world.clock.now();
    json!({
        "iss": PARTNER,
        "sub": sub,
        "aud": ISSUER,
        "iat": now.unix_timestamp(),
        "exp": (now + Duration::minutes(5)).unix_timestamp(),
        "jti": jti,
    })
}

fn assertion(world: &World, sub: &str, jti: &str, key: &PublicKey) -> String {
    signed(&json!({"alg": "ES256"}), &claims(world, sub, jti), key)
}

async fn present_to(
    tokens: &TokenService,
    tenant: &TenantContext,
    partner: &Partner,
    assertion: &str,
    extra: &[(&str, &str)],
) -> Result<IssuedTokens, TokenError> {
    let mut pairs = vec![
        ("grant_type".to_owned(), JWT_BEARER_GRANT.to_owned()),
        ("assertion".to_owned(), assertion.to_owned()),
    ];
    pairs.extend(
        extra
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
    );
    let request = TokenRequest::parse(Some(partner.credentials()), pairs)?;
    tokens
        .token(tenant, ISSUER_OF, request, CorrelationId::generate())
        .await
        .expect("storage")
}

async fn present(
    world: &World,
    tenant: &TenantContext,
    partner: &Partner,
    assertion: &str,
    extra: &[(&str, &str)],
) -> Result<IssuedTokens, TokenError> {
    present_to(&world.tokens, tenant, partner, assertion, extra).await
}

fn claims_of(token: &IssuedTokens) -> Value {
    let part = token
        .access_token
        .expose()
        .split('.')
        .nth(1)
        .expect("a payload")
        .to_owned();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).expect("base64url")).expect("json")
}

async fn active(world: &World, tenant: &TenantContext, partner: &Partner, token: &str) -> bool {
    let query = TokenQuery::parse(
        Some(partner.credentials()),
        [("token".to_owned(), token.to_owned())],
    )
    .expect("a query");
    let answer = world
        .tokens
        .introspect(tenant, ISSUER_OF, INTROSPECTION, query)
        .await
        .expect("storage")
        .expect("answered");
    answer["active"] == json!(true)
}

fn events_of(world: &World, event_type: &str) -> Vec<hodor_kernel::EventEnvelope> {
    world
        .units
        .committed_events()
        .into_iter()
        .filter(|event| event.event_type == event_type)
        .collect()
}

fn the_partner_acts(event: &hodor_kernel::EventEnvelope, partner: &Partner) {
    assert_eq!(
        event.metadata.actor,
        Actor::Client(ClientActorId::from_uuid(partner.id.as_uuid()))
    );
}

#[tokio::test]
async fn a_person_is_traded_for_an_access_token_and_nothing_else() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let partner = a_partner(&world, &tenant, application).await;
    let (jwk, public) = key("partner-1", 7);
    let issuer = trust(
        &world,
        &tenant,
        &settings(&[&partner], &jwk, user_id_rule()),
    )
    .await;
    let person = UserId::generate();
    world.subjects.person(tenant.tenant_id(), person);

    let token = present(
        &world,
        &tenant,
        &partner,
        &assertion(&world, &person.to_string(), "first", &public),
        &[("scope", "invoices:read")],
    )
    .await
    .expect("a token");

    assert_eq!(token.token_type, "Bearer");
    assert_eq!(token.scope, "invoices:read");
    assert!(token.refresh_token.is_none(), "never a refresh token");
    assert!(token.id_token.is_none(), "never an ID token");
    let claims = claims_of(&token);
    assert_eq!(claims["sub"], person.to_string());
    assert_eq!(claims["client_id"], partner.id.to_string());
    assert_eq!(claims["aud"], json!(INVOICES));
    for absent in [
        "act",
        "auth_time",
        "acr",
        "amr",
        "org_id",
        "groups",
        "principal_kind",
    ] {
        assert!(claims.get(absent).is_none(), "{absent}");
    }
    // Nothing of the assertion is copied into the token.
    assert_ne!(claims["jti"], "first");
    let records = world.register.all(tenant.tenant_id());
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].principal_id, Some(person));
    assert_eq!(records[0].assertion_issuer_id, Some(issuer.id()));
    assert_eq!(records[0].grant_id, None);
    assert_eq!(records[0].family_id, None);

    let issued = events_of(&world, "oauth.jwt_bearer_token_issued");
    assert_eq!(issued.len(), 1);
    the_partner_acts(&issued[0], &partner);
    let payload = &issued[0].payload;
    assert_eq!(payload["client_id"], partner.id.to_string());
    assert_eq!(payload["issuer_id"], issuer.id().to_string());
    assert_eq!(payload["issuer"], PARTNER);
    assert_eq!(payload["assertion_jti"], "first");
    assert_eq!(payload["subject_id"], person.to_string());
    assert_eq!(payload["subject_kind"], "person");
    assert_eq!(payload["scopes"], json!(["invoices:read"]));
    assert_eq!(payload["audiences"], json!([INVOICES]));
    assert!(payload.get("sub").is_none());
    assert!(payload.get("assertion").is_none());
    // No grant and no consent were recorded.
    assert!(
        world
            .units
            .committed_event_types()
            .iter()
            .all(|kind| !kind.contains("grant_") && !kind.contains("consent")),
        "{:?}",
        world.units.committed_event_types()
    );

    // Under `user_id`, a workload names nobody, and so does a person of
    // another tenant.
    let workload = UserId::generate();
    world
        .subjects
        .workload(tenant.tenant_id(), workload, "service_account");
    let elsewhere = UserId::generate();
    world.subjects.person(TenantId::generate(), elsewhere);
    for (sub, jti) in [(workload, "workload"), (elsewhere, "elsewhere")] {
        let refused = present(
            &world,
            &tenant,
            &partner,
            &assertion(&world, &sub.to_string(), jti, &public),
            &[],
        )
        .await
        .expect_err("nobody");
        assert_eq!(refused.error, "invalid_grant", "{jti}");
    }
}

#[tokio::test]
async fn a_pairwise_client_knows_the_person_by_its_pairwise_identifier() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let partner = partner_with(
        &world,
        &tenant,
        application,
        vec![GrantType::AuthorizationCode, GrantType::JwtBearer],
        SubjectType::Pairwise,
    )
    .await;
    let (jwk, public) = key("partner-1", 7);
    trust(
        &world,
        &tenant,
        &settings(&[&partner], &jwk, user_id_rule()),
    )
    .await;
    let person = UserId::generate();
    world.subjects.person(tenant.tenant_id(), person);

    let token = present(
        &world,
        &tenant,
        &partner,
        &assertion(&world, &person.to_string(), "first", &public),
        &[],
    )
    .await
    .expect("a token");

    let sub = claims_of(&token)["sub"].as_str().expect("sub").to_owned();
    assert!(!sub.is_empty());
    assert_ne!(sub, person.to_string());
    assert_eq!(
        world.register.all(tenant.tenant_id())[0].principal_id,
        Some(person)
    );
}

#[tokio::test]
async fn a_workload_is_named_by_one_of_the_issuers_bindings() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let partner = a_partner(&world, &tenant, application).await;
    let (jwk, public) = key("ci-1", 9);
    let billing = UserId::generate();
    world
        .subjects
        .workload(tenant.tenant_id(), billing, "service_account");
    let rule = SubjectRuleForm {
        kind: "workload_bindings".to_owned(),
        identity_provider_id: None,
        bindings: Some(vec![BindingForm {
            subject: "repo:acme/billing:ref:refs/heads/main".to_owned(),
            workload_id: billing.to_string(),
        }]),
    };
    trust(&world, &tenant, &settings(&[&partner], &jwk, rule)).await;

    let token = present(
        &world,
        &tenant,
        &partner,
        &assertion(
            &world,
            "repo:acme/billing:ref:refs/heads/main",
            "job-1",
            &public,
        ),
        &[("resource", DEPLOYMENTS)],
    )
    .await
    .expect("a token");
    let claims = claims_of(&token);
    assert_eq!(claims["sub"], billing.to_string());
    assert_eq!(claims["principal_kind"], "service_account");
    assert_eq!(claims["scope"], "deployments:write");
    assert!(claims.get("act").is_none());
    let issued = events_of(&world, "oauth.jwt_bearer_token_issued");
    assert_eq!(issued[0].payload["subject_kind"], "service_account");

    // Another subject of the same issuer, or the workload's own identifier,
    // names nobody.
    for (sub, jti) in [
        ("repo:acme/billing:ref:refs/heads/feature", "job-2"),
        (billing.to_string().as_str(), "job-3"),
    ] {
        let refused = present(
            &world,
            &tenant,
            &partner,
            &assertion(&world, sub, jti, &public),
            &[],
        )
        .await
        .expect_err("nobody");
        assert_eq!(refused.error, "invalid_grant");
    }
    let refused = events_of(&world, "oauth.jwt_bearer_assertion_refused");
    assert_eq!(refused.len(), 2);
    assert!(
        refused
            .iter()
            .all(|event| event.payload["reason"] == "subject_unknown")
    );
}

#[tokio::test]
async fn a_linked_identity_names_the_person_while_the_provider_is_enabled() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let partner = a_partner(&world, &tenant, application).await;
    let (jwk, public) = key("partner-1", 7);
    let provider = LinkedProviderId::generate();
    let person = UserId::generate();
    world.subjects.provider(tenant.tenant_id(), provider, true);
    world
        .subjects
        .link(tenant.tenant_id(), provider, "248289761001", person);
    let rule = SubjectRuleForm {
        kind: "linked_identity".to_owned(),
        identity_provider_id: Some(provider.to_string()),
        bindings: None,
    };
    trust(&world, &tenant, &settings(&[&partner], &jwk, rule)).await;

    let token = present(
        &world,
        &tenant,
        &partner,
        &assertion(&world, "248289761001", "first", &public),
        &[],
    )
    .await
    .expect("a token");
    assert_eq!(claims_of(&token)["sub"], person.to_string());

    // The person's identifier is not a subject at the provider; a disabled
    // provider links nobody.
    present(
        &world,
        &tenant,
        &partner,
        &assertion(&world, &person.to_string(), "second", &public),
        &[],
    )
    .await
    .expect_err("not a link");
    world.subjects.provider(tenant.tenant_id(), provider, false);
    present(
        &world,
        &tenant,
        &partner,
        &assertion(&world, "248289761001", "third", &public),
        &[],
    )
    .await
    .expect_err("disabled");
}

#[tokio::test]
async fn an_assertion_is_used_once_even_when_its_subject_was_refused() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let partner = a_partner(&world, &tenant, application).await;
    let other = a_partner(&world, &tenant, application).await;
    let (jwk, public) = key("partner-1", 7);
    trust(
        &world,
        &tenant,
        &settings(&[&partner, &other], &jwk, user_id_rule()),
    )
    .await;
    let person = UserId::generate();
    world.subjects.person(tenant.tenant_id(), person);

    let nobody = assertion(&world, &UserId::generate().to_string(), "nobody", &public);
    let first = present(&world, &tenant, &partner, &nobody, &[])
        .await
        .expect_err("nobody");
    let again = present(&world, &tenant, &partner, &nobody, &[])
        .await
        .expect_err("used");
    assert_eq!(
        (first.error, first.description),
        (again.error, again.description),
        "the same answer for every refusal"
    );

    let once = assertion(&world, &person.to_string(), "once", &public);
    present(&world, &tenant, &partner, &once, &[])
        .await
        .expect("a token");
    // Neither the same client nor another the issuer lists uses it again.
    for client in [&partner, &other] {
        let refused = present(&world, &tenant, client, &once, &[])
            .await
            .expect_err("used");
        assert_eq!(refused.error, "invalid_grant");
    }

    let refused = events_of(&world, "oauth.jwt_bearer_assertion_refused");
    let reasons: Vec<_> = refused
        .iter()
        .map(|event| event.payload["reason"].as_str().expect("reason").to_owned())
        .collect();
    assert_eq!(
        reasons,
        ["subject_unknown", "replayed", "replayed", "replayed"]
    );
    the_partner_acts(&refused[0], &partner);
    assert_eq!(refused[0].payload["assertion_jti"], "nobody");
    assert!(refused[0].payload.get("subject_id").is_none());
    assert!(refused[0].payload.get("sub").is_none());
    the_partner_acts(&refused[3], &other);
}

#[tokio::test]
async fn a_person_who_may_not_sign_in_is_refused_and_recorded() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let partner = a_partner(&world, &tenant, application).await;
    let (jwk, public) = key("partner-1", 7);
    trust(
        &world,
        &tenant,
        &settings(&[&partner], &jwk, user_id_rule()),
    )
    .await;
    let person = UserId::generate();
    world.subjects.person(tenant.tenant_id(), person);
    world.standing.bar(person);

    let refused = present(
        &world,
        &tenant,
        &partner,
        &assertion(&world, &person.to_string(), "first", &public),
        &[],
    )
    .await
    .expect_err("inactive");
    assert_eq!(refused.error, "invalid_grant");
    let events = events_of(&world, "oauth.jwt_bearer_assertion_refused");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].payload["reason"], "subject_inactive");
    assert_eq!(events[0].payload["subject_id"], person.to_string());
    assert_eq!(events[0].payload["subject_kind"], "person");
    assert!(world.register.all(tenant.tenant_id()).is_empty());
}

#[tokio::test]
async fn every_refusal_of_an_assertion_reads_the_same_and_only_those_after_the_signature_are_recorded()
 {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let partner = a_partner(&world, &tenant, application).await;
    let stranger = a_partner(&world, &tenant, application).await;
    let (jwk, public) = key("partner-1", 7);
    let (_, other_key) = key("other", 40);
    trust(
        &world,
        &tenant,
        &settings(&[&partner], &jwk, user_id_rule()),
    )
    .await;
    let person = UserId::generate();
    world.subjects.person(tenant.tenant_id(), person);
    let sub = person.to_string();
    let now = world.clock.now().unix_timestamp();
    let with = |change: &dyn Fn(&mut Value), jti: &str| {
        let mut claims = claims(&world, &sub, jti);
        change(&mut claims);
        signed(&json!({"alg": "ES256"}), &claims, &public)
    };

    let mut refused = vec![
        ("not three parts", "a.b".to_owned()),
        (
            "unsigned",
            format!(
                "{}.{}.",
                encode(&json!({"alg": "none"})),
                encode(&claims(&world, &sub, "0"))
            ),
        ),
        (
            "an unknown issuer",
            with(
                &|claims| claims["iss"] = json!("https://elsewhere.example"),
                "1",
            ),
        ),
        (
            "the tenant's own issuer",
            with(&|claims| claims["iss"] = json!(ISSUER), "2"),
        ),
        (
            "an algorithm the issuer lacks",
            signed(
                &json!({"alg": "HS256"}),
                &claims(&world, &sub, "3"),
                &public,
            ),
        ),
        (
            "crit",
            signed(
                &json!({"alg": "ES256", "crit": ["exp"]}),
                &claims(&world, &sub, "4"),
                &public,
            ),
        ),
        (
            "an access token",
            signed(
                &json!({"alg": "ES256", "typ": "at+jwt"}),
                &claims(&world, &sub, "5"),
                &public,
            ),
        ),
        (
            "a key the issuer does not have",
            signed(
                &json!({"alg": "ES256"}),
                &claims(&world, &sub, "6"),
                &other_key,
            ),
        ),
        (
            "a key named in the header",
            signed(
                &json!({"alg": "ES256", "kid": "other", "jwk": key("other", 40).0}),
                &claims(&world, &sub, "7"),
                &other_key,
            ),
        ),
        (
            "another audience",
            with(
                &|claims| claims["aud"] = json!("https://elsewhere.example"),
                "8",
            ),
        ),
        (
            "two audiences",
            with(
                &|claims| claims["aud"] = json!([ISSUER, TOKEN_ENDPOINT]),
                "9",
            ),
        ),
        (
            "expired",
            with(
                &|claims| {
                    claims["iat"] = json!(now - 600);
                    claims["exp"] = json!(now - 61);
                },
                "10",
            ),
        ),
        (
            "issued in the future",
            with(&|claims| claims["iat"] = json!(now + 120), "11"),
        ),
        (
            "living too long",
            with(&|claims| claims["exp"] = json!(now + 301), "12"),
        ),
        (
            "without iat",
            with(
                &|claims| {
                    claims.as_object_mut().expect("claims").remove("iat");
                },
                "13",
            ),
        ),
        (
            "without jti",
            with(
                &|claims| {
                    claims.as_object_mut().expect("claims").remove("jti");
                },
                "14",
            ),
        ),
        (
            "for another client",
            with(
                &|claims| claims["client_id"] = json!(stranger.id.to_string()),
                "15",
            ),
        ),
        (
            "not yet valid",
            with(&|claims| claims["nbf"] = json!(now + 120), "16"),
        ),
    ];
    // A client the issuer does not list.
    let not_listed = present(
        &world,
        &tenant,
        &stranger,
        &assertion(&world, &sub, "17", &public),
        &[],
    )
    .await
    .expect_err("not listed");
    assert_eq!(not_listed.error, "invalid_grant", "not listed");
    let description = not_listed.description;
    for (why, assertion) in refused.drain(..) {
        let answer = present(&world, &tenant, &partner, &assertion, &[])
            .await
            .expect_err(why);
        assert_eq!(answer.error, "invalid_grant", "{why}");
        assert_eq!(answer.description, description, "{why}");
    }
    assert!(events_of(&world, "oauth.jwt_bearer_assertion_refused").is_empty());
    assert!(world.register.all(tenant.tenant_id()).is_empty());

    // The token endpoint is an audience too, and an assertion refused before
    // its signature verified was not spent.
    let good = with(&|claims| claims["aud"] = json!([TOKEN_ENDPOINT]), "17");
    present(&world, &tenant, &partner, &good, &[])
        .await
        .expect("the token endpoint as its audience");

    // A missing assertion is the only refusal of another kind.
    let missing = TokenRequest::parse(
        Some(partner.credentials()),
        vec![("grant_type".to_owned(), JWT_BEARER_GRANT.to_owned())],
    )
    .expect_err("missing");
    assert_eq!(missing.error, "invalid_request");
}

#[tokio::test]
async fn the_token_carries_what_the_client_the_issuer_the_servers_and_the_assertion_all_allow() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let partner = a_partner(&world, &tenant, application).await;
    let (jwk, public) = key("partner-1", 7);
    let mut narrow = settings(&[&partner], &jwk, user_id_rule());
    narrow.scopes = vec!["invoices:read".to_owned(), "deployments:write".to_owned()];
    trust(&world, &tenant, &narrow).await;
    let person = UserId::generate();
    world.subjects.person(tenant.tenant_id(), person);
    let sub = person.to_string();
    let mut next = 0;
    let mut fresh = |scope: Option<&str>| {
        next += 1;
        let mut claims = claims(&world, &sub, &format!("jti-{next}"));
        if let Some(scope) = scope {
            claims["scope"] = json!(scope);
        }
        signed(&json!({"alg": "ES256"}), &claims, &public)
    };

    // Without `scope`, everything all four allow, for each server.
    let all = present(&world, &tenant, &partner, &fresh(None), &[])
        .await
        .expect("a token");
    assert_eq!(all.scope, "invoices:read deployments:write");
    assert_eq!(claims_of(&all)["aud"], json!([INVOICES, DEPLOYMENTS]));
    // The assertion's own `scope` narrows it.
    let narrowed = present(
        &world,
        &tenant,
        &partner,
        &fresh(Some("invoices:read")),
        &[],
    )
    .await
    .expect("a token");
    assert_eq!(narrowed.scope, "invoices:read");
    // A scope the issuer does not give, or the assertion does not allow.
    for (assertion, asked) in [
        (fresh(None), "invoices:write"),
        (fresh(Some("invoices:read")), "deployments:write"),
    ] {
        let refused = present(&world, &tenant, &partner, &assertion, &[("scope", asked)])
            .await
            .expect_err(asked);
        assert_eq!(refused.error, "invalid_scope", "{asked}");
    }
    // None left.
    let refused = present(
        &world,
        &tenant,
        &partner,
        &fresh(Some("invoices:write")),
        &[],
    )
    .await
    .expect_err("none left");
    assert_eq!(refused.error, "invalid_scope");
    // A resource names one server, and every scope must be its own.
    let one = present(
        &world,
        &tenant,
        &partner,
        &fresh(None),
        &[("resource", INVOICES)],
    )
    .await
    .expect("a token");
    assert_eq!(one.scope, "invoices:read");
    assert_eq!(claims_of(&one)["aud"], json!(INVOICES));
    let refused = present(
        &world,
        &tenant,
        &partner,
        &fresh(None),
        &[("resource", "https://unknown.example")],
    )
    .await
    .expect_err("no such server");
    assert_eq!(refused.error, "invalid_target");
    let refused = present(
        &world,
        &tenant,
        &partner,
        &fresh(None),
        &[("resource", INVOICES), ("scope", "deployments:write")],
    )
    .await
    .expect_err("another server's scope");
    assert_eq!(refused.error, "invalid_scope");
}

#[tokio::test]
async fn only_a_client_with_the_grant_presents_assertions_and_only_where_the_grant_is_answered() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let partner = a_partner(&world, &tenant, application).await;
    let without = partner_with(
        &world,
        &tenant,
        application,
        vec![GrantType::ClientCredentials],
        SubjectType::Public,
    )
    .await;
    let (jwk, public) = key("partner-1", 7);
    trust(
        &world,
        &tenant,
        &settings(&[&partner, &without], &jwk, user_id_rule()),
    )
    .await;
    let person = UserId::generate();
    world.subjects.person(tenant.tenant_id(), person);
    let sub = person.to_string();

    let refused = present(
        &world,
        &tenant,
        &without,
        &assertion(&world, &sub, "1", &public),
        &[],
    )
    .await
    .expect_err("no grant");
    assert_eq!(refused.error, "unauthorized_client");
    let refused = present_to(
        &world.unwired,
        &tenant,
        &partner,
        &assertion(&world, &sub, "2", &public),
        &[],
    )
    .await
    .expect_err("not answered");
    assert_eq!(refused.error, "unsupported_grant_type");
    // A wrong secret is refused before anything else.
    let mut liar = partner.clone();
    liar.secret = "wrong".to_owned();
    let refused = present(
        &world,
        &tenant,
        &liar,
        &assertion(&world, &sub, "3", &public),
        &[],
    )
    .await
    .expect_err("not the client");
    assert_eq!(refused.error, "invalid_client");
}

#[tokio::test]
async fn the_token_is_in_force_until_the_person_is_barred_or_the_issuer_removed() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let partner = a_partner(&world, &tenant, application).await;
    let (jwk, public) = key("partner-1", 7);
    let issuer = trust(
        &world,
        &tenant,
        &settings(&[&partner], &jwk, user_id_rule()),
    )
    .await;
    let (barred, kept) = (UserId::generate(), UserId::generate());
    for person in [barred, kept] {
        world.subjects.person(tenant.tenant_id(), person);
    }
    let token_of = |person: UserId, jti: &'static str| {
        let assertion = assertion(&world, &person.to_string(), jti, &public);
        let (world, tenant, partner) = (&world, &tenant, &partner);
        async move {
            present(world, tenant, partner, &assertion, &[])
                .await
                .expect("a token")
                .access_token
                .expose()
                .to_owned()
        }
    };
    let of_barred = token_of(barred, "1").await;
    let of_kept = token_of(kept, "2").await;
    assert!(active(&world, &tenant, &partner, &of_barred).await);

    world.standing.bar(barred);
    assert!(!active(&world, &tenant, &partner, &of_barred).await);
    assert!(active(&world, &tenant, &partner, &of_kept).await);

    world
        .issuers
        .remove(&tenant, issuer.id(), Caller::system())
        .await
        .expect("removed");
    assert!(!active(&world, &tenant, &partner, &of_kept).await);
    assert!(world.register.all(tenant.tenant_id()).is_empty());
    // Its assertions are refused from the next request.
    present(
        &world,
        &tenant,
        &partner,
        &assertion(&world, &kept.to_string(), "3", &public),
        &[],
    )
    .await
    .expect_err("no such issuer");
}

#[tokio::test]
async fn a_deleted_or_disabled_workload_gets_no_token_and_stops_its_tokens() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let partner = a_partner(&world, &tenant, application).await;
    let (jwk, public) = key("ci-1", 9);
    let (agent, gone) = (UserId::generate(), UserId::generate());
    world.subjects.workload(tenant.tenant_id(), agent, "agent");
    world.subjects.workload(tenant.tenant_id(), gone, "agent");
    let rule = SubjectRuleForm {
        kind: "workload_bindings".to_owned(),
        identity_provider_id: None,
        bindings: Some(vec![
            BindingForm {
                subject: "agent".to_owned(),
                workload_id: agent.to_string(),
            },
            BindingForm {
                subject: "gone".to_owned(),
                workload_id: gone.to_string(),
            },
        ]),
    };
    trust(&world, &tenant, &settings(&[&partner], &jwk, rule)).await;
    let token = present(
        &world,
        &tenant,
        &partner,
        &assertion(&world, "agent", "1", &public),
        &[],
    )
    .await
    .expect("a token");
    let token = token.access_token.expose().to_owned();
    assert!(active(&world, &tenant, &partner, &token).await);
    world.standing.bar(agent);
    assert!(!active(&world, &tenant, &partner, &token).await);
    let refused = present(
        &world,
        &tenant,
        &partner,
        &assertion(&world, "agent", "2", &public),
        &[],
    )
    .await
    .expect_err("disabled");
    assert_eq!(refused.error, "invalid_grant");
    world.subjects.delete_workload(tenant.tenant_id(), gone);
    present(
        &world,
        &tenant,
        &partner,
        &assertion(&world, "gone", "3", &public),
        &[],
    )
    .await
    .expect_err("deleted");
    let reasons: Vec<_> = events_of(&world, "oauth.jwt_bearer_assertion_refused")
        .iter()
        .map(|event| event.payload["reason"].as_str().expect("reason").to_owned())
        .collect();
    assert_eq!(reasons, ["subject_inactive", "subject_unknown"]);
}

#[tokio::test]
async fn an_issuers_keys_are_fetched_at_its_address_and_kept() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let partner = a_partner(&world, &tenant, application).await;
    let (jwk, public) = key("partner-1", 7);
    let mut at_address = settings(&[&partner], &jwk, user_id_rule());
    at_address.keys = Vec::new();
    at_address.jwks_uri = Some(ADDRESS.to_owned());
    trust(&world, &tenant, &at_address).await;
    let person = UserId::generate();
    world.subjects.person(tenant.tenant_id(), person);
    let sub = person.to_string();
    let named = |jti: &str| {
        signed(
            &json!({"alg": "ES256", "kid": "partner-1"}),
            &claims(&world, &sub, jti),
            &public,
        )
    };

    // No keys until the address answers.
    present(&world, &tenant, &partner, &named("1"), &[])
        .await
        .expect_err("no keys");
    world.clock.advance(Duration::minutes(2));
    world.addresses.serve(&[jwk]);
    present(&world, &tenant, &partner, &named("2"), &[])
        .await
        .expect("a token");
    let asked = world.addresses.asked();
    present(&world, &tenant, &partner, &named("3"), &[])
        .await
        .expect("a token");
    assert_eq!(world.addresses.asked(), asked, "the kept set is used");

    // A burst of `kid` values the issuer does not have fetches its set once
    // a minute at most.
    world.clock.advance(Duration::minutes(2));
    for one in 0..5 {
        let unknown = signed(
            &json!({"alg": "ES256", "kid": format!("unknown-{one}")}),
            &claims(&world, &sub, &format!("burst-{one}")),
            &public,
        );
        present(&world, &tenant, &partner, &unknown, &[])
            .await
            .expect_err("an unknown key");
    }
    assert_eq!(
        world.addresses.asked(),
        asked + 1,
        "one fetch for the burst"
    );
}

#[tokio::test]
async fn naming_an_issuer_checks_every_rule_and_records_what_changed() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let partner = a_partner(&world, &tenant, application).await;
    let (jwk, _) = key("partner-1", 7);
    let base = settings(&[&partner], &jwk, user_id_rule());
    let add = |issuer: &'static str, settings: AssertionIssuerSettings| {
        let (world, tenant) = (&world, &tenant);
        async move {
            world
                .issuers
                .add(tenant, ISSUER, issuer, &settings, Caller::system())
                .await
        }
    };

    // The tenant's own issuer is never named.
    let own = add(ISSUER, base.clone()).await.expect_err("own");
    assert_eq!(own.code(), "oauth.assertion_issuer_invalid");
    // A client that is not the tenant's.
    let mut foreign = base.clone();
    foreign.client_ids = vec![ClientId::generate().to_string()];
    assert_eq!(
        add("https://a.example", foreign)
            .await
            .expect_err("foreign")
            .code(),
        "oauth.assertion_issuer_client_invalid"
    );
    // A provider or a workload that is not the tenant's.
    let mut unknown_provider = base.clone();
    unknown_provider.subject_rule = SubjectRuleForm {
        kind: "linked_identity".to_owned(),
        identity_provider_id: Some(LinkedProviderId::generate().to_string()),
        bindings: None,
    };
    assert_eq!(
        add("https://b.example", unknown_provider)
            .await
            .expect_err("provider")
            .code(),
        "oauth.assertion_issuer_subject_invalid"
    );
    let person = UserId::generate();
    world.subjects.person(tenant.tenant_id(), person);
    let mut a_person = base.clone();
    a_person.subject_rule = SubjectRuleForm {
        kind: "workload_bindings".to_owned(),
        identity_provider_id: None,
        bindings: Some(vec![BindingForm {
            subject: "job".to_owned(),
            workload_id: person.to_string(),
        }]),
    };
    assert_eq!(
        add("https://c.example", a_person)
            .await
            .expect_err("a person is no workload")
            .code(),
        "oauth.assertion_issuer_subject_invalid"
    );
    // An address Hodor may not call.
    let mut internal = base.clone();
    internal.keys = Vec::new();
    internal.jwks_uri = Some("https://internal.example/jwks".to_owned());
    assert_eq!(
        add("https://d.example", internal)
            .await
            .expect_err("internal")
            .code(),
        "oauth.client_jwks_uri_forbidden"
    );
    assert!(
        world
            .issuers
            .issuers(&tenant)
            .await
            .expect("list")
            .is_empty()
    );

    // Named once, twenty at most.
    let first = add(PARTNER, base.clone()).await.expect("named");
    assert_eq!(
        add(PARTNER, base.clone()).await.expect_err("taken").code(),
        "oauth.assertion_issuer_taken"
    );
    for n in 1..20 {
        world
            .issuers
            .add(
                &tenant,
                ISSUER,
                &format!("issuer-{n}"),
                &base,
                Caller::system(),
            )
            .await
            .expect("named");
    }
    assert_eq!(
        add("one-too-many", base.clone())
            .await
            .expect_err("twenty-first")
            .code(),
        "oauth.too_many_assertion_issuers"
    );
    let listed = world.issuers.issuers(&tenant).await.expect("list");
    assert_eq!(listed.len(), 20);

    // Changed whole, its issuer kept; removed once.
    let mut changed_settings = base.clone();
    changed_settings.name = "Partner, renamed".to_owned();
    changed_settings.scopes = vec!["invoices:read".to_owned()];
    let changed = world
        .issuers
        .replace(&tenant, first.id(), &changed_settings, Caller::system())
        .await
        .expect("changed");
    assert_eq!(changed.issuer(), PARTNER);
    assert_eq!(changed.snapshot().scopes, vec!["invoices:read".to_owned()]);
    world
        .issuers
        .remove(&tenant, first.id(), Caller::system())
        .await
        .expect("removed");
    assert_eq!(
        world
            .issuers
            .remove(&tenant, first.id(), Caller::system())
            .await
            .expect_err("once")
            .code(),
        "oauth.assertion_issuer_not_found"
    );
    // Another tenant knows none of them.
    let other = TenantContext::assume(TenantId::generate());
    assert_eq!(
        world
            .issuers
            .issuer(&other, changed.id())
            .await
            .expect_err("not theirs")
            .code(),
        "oauth.assertion_issuer_not_found"
    );

    let added = events_of(&world, "oauth.assertion_issuer_added");
    assert_eq!(added.len(), 20);
    assert_eq!(added[0].payload["issuer"], PARTNER);
    assert_eq!(added[0].payload["keys"], 1);
    assert_eq!(added[0].payload["subject_rule"], "user_id");
    assert_eq!(
        added[0].payload["client_ids"],
        json!([partner.id.to_string()])
    );
    let changed = events_of(&world, "oauth.assertion_issuer_changed");
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0].payload["name"], "Partner, renamed");
    let removed = events_of(&world, "oauth.assertion_issuer_removed");
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].payload["issuer"], PARTNER);
}

#[tokio::test]
async fn the_in_memory_stores_pass_their_contracts() {
    let units = InMemoryUnitOfWorkFactory::default();
    let stores = InMemoryStores::default();
    let register = InMemoryAccessTokenRecords::new(&stores.clients);
    let issuers = InMemoryAssertionIssuers::with_register(&register);
    run_assertion_issuer_contract(AssertionIssuerStorePorts {
        units_of_work: &units,
        applications: &stores.applications,
        clients: &stores.clients,
        access_tokens: &register,
        issuers: &issuers,
    })
    .await;
    run_jwt_bearer_assertion_contract(&units, &InMemoryJwtBearerAssertions::default()).await;
}
