//! A client held to the FAPI 2.0 Security Profile, through the use cases on
//! the in-memory stores: every rule refuses a request that breaks it, at
//! the pushed request, authorization and token endpoints, and a refresh
//! token is the same after a refresh, refused from another client or
//! without its binding.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Security profiles",
//! and Decision 0092.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::sealing::testing::FakeSecretBox;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{
    Caller, Clock as _, CorrelationId, PublicKey, SignatureAlgorithm, TenantContext, TenantId,
    Timestamp, UnitOfWorkFactory as _, UserId,
};
use hodor_keys::api::{KeyAlgorithm, KeyService, RotationPolicy};
use hodor_keys::testing::{FakeKeyProvider, InMemoryKeys};
use hodor_oauth::api::{
    ASSERTION_TYPE, ApplicationId, ApplicationPorts, ApplicationService, ApplicationSettings,
    AuthenticationMethod, AuthorizationCodePorts, AuthorizationCodeService,
    AuthorizationParameters, AuthorizationRefusal, Client, ClientId, ClientSettings,
    ClientStore as _, ClientType, CreateClient, CreateResourceServer, FamilyStatus,
    ForwardedIdentity, GrantType, IdTokenAlgorithm, IssuedTokens, Issuer, PushedRequest,
    PushedRequestPolicy, ResourceServerSettings, ScopeDefinition, SecurityProfile, SignedInPerson,
    TokenError, TokenPorts, TokenRequest, TokenService, s256_challenge,
};
use hodor_oauth::testing::{
    DistinctRandom, FakeVerifier, InMemoryAccessTokenRecords, InMemoryAuthorizationCodes,
    InMemoryAuthorizationRequests, InMemoryClientAssertions, InMemoryClients, InMemoryGrants,
    InMemoryRefreshTokens, InMemoryStores, MembershipsOf, StandingOf, fake_signature,
};
use hodor_session::api::SessionId;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use time::Duration;

const ISSUER: &str = "https://hodor.example.com/tenants/acme";
const TOKEN_ENDPOINT: &str = "https://hodor.example.com/tenants/acme/oauth2/token";
const PUSH_ENDPOINT: &str = "https://hodor.example.com/tenants/acme/oauth2/par";
const REDIRECT: &str = "https://bank.example.com/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const AUDIENCE: &str = "https://api.bank.example.com";
const ISSUER_OF: Issuer<'static> = Issuer {
    issuer: ISSUER,
    token_endpoint: TOKEN_ENDPOINT,
};

/// Every assertion of a test has a `jti` of its own.
static ASSERTIONS: AtomicU32 = AtomicU32::new(0);

struct World {
    units: InMemoryUnitOfWorkFactory,
    clock: Arc<FixedClock>,
    clients: InMemoryClients,
    families: InMemoryRefreshTokens,
    codes: AuthorizationCodeService,
    applications: ApplicationService,
    keys: KeyService,
    tokens: TokenService,
}

fn world() -> World {
    let units = InMemoryUnitOfWorkFactory::default();
    let stores = InMemoryStores::default();
    let requests = InMemoryAuthorizationRequests::new(&stores.clients);
    let grants = InMemoryGrants::new(&stores.clients);
    let code_store = InMemoryAuthorizationCodes::new(&grants);
    let families = InMemoryRefreshTokens::new(&grants);
    let clock = Arc::new(FixedClock::at(
        Timestamp::UNIX_EPOCH + Duration::days(20_000),
    ));
    let codes = AuthorizationCodeService::new(AuthorizationCodePorts {
        units_of_work: Arc::new(units.clone()),
        applications: Arc::new(stores.applications.clone()),
        clients: Arc::new(stores.clients.clone()),
        resource_servers: Arc::new(stores.resource_servers.clone()),
        requests: Arc::new(requests),
        grants: Arc::new(grants.clone()),
        codes: Arc::new(code_store),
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
    let tokens = TokenService::new(TokenPorts {
        units_of_work: Arc::new(units.clone()),
        applications: Arc::new(stores.applications.clone()),
        clients: Arc::new(stores.clients.clone()),
        resource_servers: Arc::new(stores.resource_servers.clone()),
        grants: Arc::new(grants.clone()),
        assertions: Arc::new(InMemoryClientAssertions::new(&stores.clients)),
        refresh_tokens: Arc::new(families.clone()),
        access_tokens: Arc::new(InMemoryAccessTokenRecords::new(&stores.clients)),
        standing: Arc::new(StandingOf::default()),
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
        codes: codes.clone(),
        keys: keys.clone(),
        verifier: Arc::new(FakeVerifier),
        digest: Arc::new(FakeDigest),
        random: Arc::new(DistinctRandom),
        clock: clock.clone(),
    });
    let clients = stores.clients.clone();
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
        clients,
        families,
        codes,
        applications,
        keys,
        tokens,
    }
}

/// A tenant with an active signing key, an application and a resource
/// server.
async fn tenant(world: &World) -> (TenantContext, ApplicationId) {
    let tenant = TenantContext::assume(TenantId::generate());
    world
        .keys
        .rotate_now(
            &tenant,
            KeyAlgorithm::Ps256,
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
                name: "Bank".to_owned(),
                first_party: true,
            },
            Caller::system(),
        )
        .await
        .expect("application");
    world
        .applications
        .create_resource_server(
            &tenant,
            CreateResourceServer {
                application_id: application.id(),
                audience: AUDIENCE.to_owned(),
                settings: ResourceServerSettings {
                    name: "Accounts".to_owned(),
                    scopes: vec![ScopeDefinition {
                        name: "accounts".to_owned(),
                        description: "reads accounts".to_owned(),
                    }],
                },
            },
            Caller::system(),
        )
        .await
        .expect("resource server");
    (tenant, application.id())
}

/// A client held to the FAPI 2.0 Security Profile, keeping every rule:
/// `private_key_jwt` with one P-256 key, pushed requests, PKCE, tokens
/// bound to its certificate, ID tokens signed with `PS256`.
struct ProfileClient {
    id: ClientId,
    key: PublicKey,
}

fn profile_settings() -> ClientSettings {
    let mut settings = ClientSettings::new(
        "Open banking",
        ClientType::Confidential,
        vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
        vec![REDIRECT.to_owned()],
    );
    settings.authentication_method = AuthenticationMethod::PrivateKeyJwt;
    settings.require_pushed_requests = true;
    settings.certificate_bound_access_tokens = true;
    settings.id_token_algorithm = IdTokenAlgorithm::Ps256;
    settings.allowed_scopes = vec![
        "openid".to_owned(),
        "offline_access".to_owned(),
        "accounts".to_owned(),
    ];
    settings.security_profile = Some(SecurityProfile::Fapi2Security);
    settings
}

async fn profile_client(
    world: &World,
    tenant: &TenantContext,
    application: ApplicationId,
) -> ProfileClient {
    let (client, _) = world
        .applications
        .create_client(
            tenant,
            CreateClient {
                application_id: application,
                client_type: ClientType::Confidential,
                settings: profile_settings(),
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("a client that keeps its profile");
    let x = vec![5_u8; 32];
    let y = vec![6_u8; 32];
    let jwk = json!({
        "kty": "EC", "crv": "P-256", "kid": "bank-1",
        "x": URL_SAFE_NO_PAD.encode(&x), "y": URL_SAFE_NO_PAD.encode(&y),
    })
    .to_string();
    world
        .applications
        .add_client_key(tenant, client.id(), &jwk, Caller::system())
        .await
        .expect("key");
    ProfileClient {
        id: client.id(),
        key: PublicKey::P256 { x, y },
    }
}

impl ProfileClient {
    /// An assertion of the client, signed with `algorithm`, for `aud`.
    fn assertion_for(&self, algorithm: SignatureAlgorithm, aud: &Value, now: Timestamp) -> String {
        let encode = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        let name = match algorithm {
            SignatureAlgorithm::Es256 => "ES256",
            SignatureAlgorithm::Rs256 => "RS256",
            SignatureAlgorithm::Ps256 => "PS256",
            SignatureAlgorithm::EdDsa => "EdDSA",
        };
        let header = encode(&json!({"alg": name, "kid": "bank-1"}));
        let claims = encode(&json!({
            "iss": self.id.to_string(),
            "sub": self.id.to_string(),
            "aud": aud,
            "exp": (now + Duration::minutes(1)).unix_timestamp(),
            "jti": format!("assertion-{}", ASSERTIONS.fetch_add(1, Ordering::Relaxed)),
        }));
        let input = format!("{header}.{claims}");
        let signature = fake_signature(algorithm, &self.key, input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    /// The form fields of an assertion the profile accepts: `ES256`, for
    /// the issuer as a string.
    fn proving(&self, now: Timestamp) -> Vec<(String, String)> {
        self.proving_with(SignatureAlgorithm::Es256, &json!(ISSUER), now)
    }

    fn proving_with(
        &self,
        algorithm: SignatureAlgorithm,
        aud: &Value,
        now: Timestamp,
    ) -> Vec<(String, String)> {
        vec![
            (
                "client_assertion_type".to_owned(),
                ASSERTION_TYPE.to_owned(),
            ),
            (
                "client_assertion".to_owned(),
                self.assertion_for(algorithm, aud, now),
            ),
        ]
    }
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

/// The authorization request the client pushes.
fn request_form() -> Vec<(String, String)> {
    let challenge = s256_challenge(VERIFIER, &FakeDigest);
    pairs(&[
        ("response_type", "code"),
        ("redirect_uri", REDIRECT),
        ("scope", "openid offline_access accounts"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ])
}

async fn push_with(
    world: &World,
    tenant: &TenantContext,
    mut form: Vec<(String, String)>,
    proving: Vec<(String, String)>,
    policy: &PushedRequestPolicy,
) -> Result<(String, i64), TokenError> {
    form.extend(proving);
    let request = PushedRequest::parse(None, form)?;
    world
        .tokens
        .push(tenant, ISSUER_OF, PUSH_ENDPOINT, request, policy)
        .await
        .expect("storage")
        .map(|answer| (answer.reference.expose().to_owned(), answer.expires_in))
}

/// Tokens for a new person through the whole flow: pushed, brought to the
/// authorization endpoint, the code redeemed with the certificate `bound`.
async fn signed_in(
    world: &World,
    tenant: &TenantContext,
    client: &ProfileClient,
    bound: &str,
) -> IssuedTokens {
    let now = world.clock.now();
    let (reference, _) = push_with(
        world,
        tenant,
        request_form(),
        client.proving(now),
        &PushedRequestPolicy::default(),
    )
    .await
    .expect("pushed");
    let parameters = AuthorizationParameters::from_pairs(pairs(&[
        ("client_id", &client.id.to_string()),
        ("request_uri", &reference),
    ]));
    let request = world
        .codes
        .check(tenant, ISSUER, &parameters, &PushedRequestPolicy::default())
        .await
        .expect("storage")
        .expect("the pushed request");
    let person = SignedInPerson {
        user_id: UserId::generate(),
        session_id: SessionId::generate(),
        signed_in_at: now - Duration::minutes(2),
        methods: vec!["password".to_owned()],
        acr: None,
    };
    let code = world
        .codes
        .issue_code(tenant, &request, &person, Caller::system())
        .await
        .expect("code");
    let mut form = pairs(&[
        ("grant_type", "authorization_code"),
        ("code", code.expose()),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
    ]);
    form.extend(client.proving(now));
    ask(world, tenant, form, Some(bound)).await.expect("tokens")
}

/// A token request, with the certificate `bound` forwarded when given.
async fn ask(
    world: &World,
    tenant: &TenantContext,
    form: Vec<(String, String)>,
    bound: Option<&str>,
) -> Result<IssuedTokens, TokenError> {
    let request = TokenRequest::parse(None, form)?.with_forwarded(bound.map(certificate));
    world
        .tokens
        .token(tenant, ISSUER_OF, request, CorrelationId::generate())
        .await
        .expect("storage")
}

async fn refresh(
    world: &World,
    tenant: &TenantContext,
    client: &ProfileClient,
    token: &str,
    bound: Option<&str>,
) -> Result<IssuedTokens, TokenError> {
    let mut form = pairs(&[("grant_type", "refresh_token"), ("refresh_token", token)]);
    form.extend(client.proving(world.clock.now()));
    ask(world, tenant, form, bound).await
}

fn certificate(name: &str) -> ForwardedIdentity {
    ForwardedIdentity::Certificate {
        certificate: name.as_bytes().to_vec(),
        chain: Vec::new(),
    }
}

fn refresh_token(tokens: &IssuedTokens) -> String {
    tokens
        .refresh_token
        .as_ref()
        .expect("a refresh token")
        .expose()
        .clone()
}

/// Stores `client` changed by `change`, past every rule, as a client saved
/// under an older rule or changed in storage would be.
async fn change_in_storage(
    world: &World,
    tenant: &TenantContext,
    client: ClientId,
    change: impl FnOnce(&mut ClientSettings),
) {
    let mut uow = world.units.begin(tenant).await.expect("begin");
    let stored = world
        .clients
        .get(uow.as_mut(), client)
        .await
        .expect("get")
        .expect("there");
    let mut snapshot = stored.snapshot().clone();
    change(&mut snapshot.settings);
    world
        .clients
        .update(uow.as_mut(), &Client::from_snapshot(snapshot))
        .await
        .expect("stored");
    uow.commit().await.expect("commit");
}

#[tokio::test]
async fn a_refresh_token_is_the_same_after_a_refresh_and_works_again() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let client = profile_client(&world, &tenant, application).await;
    let tokens = signed_in(&world, &tenant, &client, "A").await;
    let first = refresh_token(&tokens);
    let family = world
        .families
        .all(tenant.tenant_id())
        .into_iter()
        .find(|family| family.client_id == client.id)
        .expect("a family");
    assert!(family.is_bound(), "bound to the certificate");

    world.clock.advance(Duration::minutes(5));
    let refreshed = refresh(&world, &tenant, &client, &first, Some("A"))
        .await
        .expect("refreshed");
    assert_eq!(refresh_token(&refreshed), first, "not rotated");
    assert_ne!(
        refreshed.access_token.expose(),
        tokens.access_token.expose()
    );
    world.clock.advance(Duration::minutes(5));
    let again = refresh(&world, &tenant, &client, &first, Some("A"))
        .await
        .expect("the same token again, long after the retry window");
    assert_eq!(refresh_token(&again), first);
    let family = world
        .families
        .all(tenant.tenant_id())
        .into_iter()
        .find(|kept| kept.id == family.id)
        .expect("still there");
    assert_eq!(family.generation, 1, "never moved");
    assert_eq!(family.status, FamilyStatus::Active);
    assert_eq!(family.last_used_at, world.clock.now(), "its use recorded");
}

#[tokio::test]
async fn a_refresh_token_is_refused_without_its_binding_and_from_another_client() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let client = profile_client(&world, &tenant, application).await;
    let token = refresh_token(&signed_in(&world, &tenant, &client, "A").await);

    // Without a certificate the client gets nothing, as any client that
    // asks for certificate-bound tokens; with another one, the family
    // refuses it.
    let error = refresh(&world, &tenant, &client, &token, None)
        .await
        .expect_err("without a certificate");
    assert_eq!(error.error, "invalid_request", "{}", error.reason);
    let error = refresh(&world, &tenant, &client, &token, Some("B"))
        .await
        .expect_err("with another certificate");
    assert_eq!(error.error, "invalid_grant", "{}", error.reason);
    refresh(&world, &tenant, &client, &token, Some("A"))
        .await
        .expect("nothing was revoked");

    // Another client of the tenant, held to the same profile, with the
    // same certificate: the token has leaked, and the family ends.
    let other = profile_client(&world, &tenant, application).await;
    let error = refresh(&world, &tenant, &other, &token, Some("A"))
        .await
        .expect_err("another client");
    assert_eq!(error.error, "invalid_grant");
    let error = refresh(&world, &tenant, &client, &token, Some("A"))
        .await
        .expect_err("the family was revoked");
    assert_eq!(error.error, "invalid_grant");
}

#[tokio::test]
async fn a_client_taken_out_of_the_profile_rotates_again() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let client = profile_client(&world, &tenant, application).await;
    let token = refresh_token(&signed_in(&world, &tenant, &client, "A").await);
    change_in_storage(&world, &tenant, client.id, |settings| {
        settings.security_profile = None;
    })
    .await;
    let rotated = refresh(&world, &tenant, &client, &token, Some("A"))
        .await
        .expect("refreshed");
    assert_ne!(refresh_token(&rotated), token, "rotated");
}

#[tokio::test]
async fn a_refresh_token_of_one_tenant_is_unknown_in_another() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let (elsewhere, other_application) = self::tenant(&world).await;
    let client = profile_client(&world, &tenant, application).await;
    let foreign = profile_client(&world, &elsewhere, other_application).await;
    let token = refresh_token(&signed_in(&world, &tenant, &client, "A").await);

    let error = refresh(&world, &elsewhere, &foreign, &token, Some("A"))
        .await
        .expect_err("not a token of that tenant");
    assert_eq!(
        (error.error, error.reason),
        ("invalid_grant", "the refresh token is unknown")
    );
    // The client of the token, named at the other tenant, is unknown there.
    let error = refresh(&world, &elsewhere, &client, &token, Some("A"))
        .await
        .expect_err("not a client of that tenant");
    assert_eq!(error.error, "invalid_client");
    let kept = refresh(&world, &tenant, &client, &token, Some("A"))
        .await
        .expect("untouched where it belongs");
    assert_eq!(refresh_token(&kept), token);
}

#[tokio::test]
async fn an_assertion_names_the_issuer_alone_and_is_never_rs256() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let client = profile_client(&world, &tenant, application).await;
    let now = world.clock.now();
    for aud in [
        json!(TOKEN_ENDPOINT),
        json!(PUSH_ENDPOINT),
        json!([ISSUER]),
        json!([ISSUER, TOKEN_ENDPOINT]),
    ] {
        let error = push_with(
            &world,
            &tenant,
            request_form(),
            client.proving_with(SignatureAlgorithm::Es256, &aud, now),
            &PushedRequestPolicy::default(),
        )
        .await
        .expect_err("not the issuer alone");
        assert_eq!(error.error, "invalid_client", "{aud}");
        assert!(error.reason.contains("issuer alone"), "{}", error.reason);
    }
    let error = push_with(
        &world,
        &tenant,
        request_form(),
        client.proving_with(SignatureAlgorithm::Rs256, &json!(ISSUER), now),
        &PushedRequestPolicy::default(),
    )
    .await
    .expect_err("RS256");
    assert_eq!(error.error, "invalid_client");
    assert!(
        error.reason.contains("security profile"),
        "{}",
        error.reason
    );

    // An ordinary client of the tenant may still name the token endpoint.
    change_in_storage(&world, &tenant, client.id, |settings| {
        settings.security_profile = None;
    })
    .await;
    push_with(
        &world,
        &tenant,
        request_form(),
        client.proving_with(SignatureAlgorithm::Es256, &json!(TOKEN_ENDPOINT), now),
        &PushedRequestPolicy::default(),
    )
    .await
    .expect("no profile");
}

#[tokio::test]
async fn a_pushed_request_lives_under_600_seconds() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let client = profile_client(&world, &tenant, application).await;
    let longest = PushedRequestPolicy {
        lifetime: Duration::seconds(600),
        required: false,
    };
    let (_, expires_in) = push_with(
        &world,
        &tenant,
        request_form(),
        client.proving(world.clock.now()),
        &longest,
    )
    .await
    .expect("pushed");
    assert_eq!(expires_in, 599);
}

#[tokio::test]
async fn a_request_that_was_not_pushed_is_refused() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let client = profile_client(&world, &tenant, application).await;
    let not_pushed = || async {
        let mut form = request_form();
        form.push(("client_id".to_owned(), client.id.to_string()));
        let refusal = world
            .codes
            .check(
                &tenant,
                ISSUER,
                &AuthorizationParameters::from_pairs(form),
                &PushedRequestPolicy::default(),
            )
            .await
            .expect("storage")
            .expect_err("not pushed");
        let AuthorizationRefusal::Redirect(error) = refusal else {
            panic!("answered at the redirect address");
        };
        (error.error, error.description.into_owned())
    };
    assert_eq!(
        not_pushed().await,
        (
            "invalid_request",
            "this client must push its authorization requests".to_owned()
        )
    );
    // Its setting changed in storage: it no longer keeps its profile.
    change_in_storage(&world, &tenant, client.id, |settings| {
        settings.require_pushed_requests = false;
    })
    .await;
    let (error, description) = not_pushed().await;
    assert_eq!(error, "unauthorized_client", "{description}");
    assert!(description.contains("pushes its requests"));
}

#[tokio::test]
async fn a_request_object_signed_with_rs256_is_refused() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let client = profile_client(&world, &tenant, application).await;
    let now = world.clock.now();
    let encode = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let challenge = s256_challenge(VERIFIER, &FakeDigest);
    for (algorithm, name) in [
        (SignatureAlgorithm::Rs256, "RS256"),
        (SignatureAlgorithm::Es256, "ES256"),
    ] {
        let header = encode(&json!({"alg": name, "kid": "bank-1"}));
        let claims = encode(&json!({
            "iss": client.id.to_string(),
            "aud": ISSUER,
            "client_id": client.id.to_string(),
            "response_type": "code",
            "redirect_uri": REDIRECT,
            "scope": "openid accounts",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "exp": (now + Duration::minutes(1)).unix_timestamp(),
        }));
        let input = format!("{header}.{claims}");
        let signature = fake_signature(algorithm, &client.key, input.as_bytes());
        let object = format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature));
        let answer = push_with(
            &world,
            &tenant,
            pairs(&[("request", &object)]),
            client.proving(now),
            &PushedRequestPolicy::default(),
        )
        .await;
        match algorithm {
            SignatureAlgorithm::Rs256 => {
                let error = answer.expect_err("RS256");
                assert_eq!(error.error, "invalid_request_object", "{}", error.reason);
            }
            _ => {
                answer.expect("ES256");
            }
        }
    }
}

#[tokio::test]
async fn a_client_that_no_longer_keeps_its_profile_gets_nothing() {
    let world = world();
    let (tenant, application) = tenant(&world).await;
    let client = profile_client(&world, &tenant, application).await;
    let token = refresh_token(&signed_in(&world, &tenant, &client, "A").await);
    // A pushed reference taken after the change is refused too.
    let (reference, _) = push_with(
        &world,
        &tenant,
        request_form(),
        client.proving(world.clock.now()),
        &PushedRequestPolicy::default(),
    )
    .await
    .expect("pushed");
    change_in_storage(&world, &tenant, client.id, |settings| {
        settings.certificate_bound_access_tokens = false;
    })
    .await;

    let error = refresh(&world, &tenant, &client, &token, Some("A"))
        .await
        .expect_err("its tokens are bound to nothing now");
    assert_eq!(error.error, "unauthorized_client");
    assert!(
        error.reason.contains("binds its tokens"),
        "{}",
        error.reason
    );
    let error = push_with(
        &world,
        &tenant,
        request_form(),
        client.proving(world.clock.now()),
        &PushedRequestPolicy::default(),
    )
    .await
    .expect_err("at the pushed request endpoint");
    assert_eq!(error.error, "unauthorized_client");
    let refusal = world
        .codes
        .check(
            &tenant,
            ISSUER,
            &AuthorizationParameters::from_pairs(pairs(&[
                ("client_id", &client.id.to_string()),
                ("request_uri", &reference),
            ])),
            &PushedRequestPolicy::default(),
        )
        .await
        .expect("storage")
        .expect_err("at the authorization endpoint");
    let AuthorizationRefusal::Redirect(error) = refusal else {
        panic!("answered at the pushed request's redirect address");
    };
    assert_eq!(error.error, "unauthorized_client");
    assert_eq!(error.redirect_uri, REDIRECT);
}
