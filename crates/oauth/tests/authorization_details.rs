//! Rich authorization requests (Issue-197) through the authorization and
//! token endpoints, on the in-memory stores: what the person agreed to
//! reaches the access token and the token response, narrowed but never
//! widened, and a type removed leaves the tokens issued after it.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::sealing::testing::FakeSecretBox;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{
    Caller, Clock as _, CorrelationId, TenantContext, TenantId, Timestamp, UnitOfWorkFactory as _,
    UserId,
};
use hodor_keys::api::{KeyAlgorithm, KeyService, RotationPolicy};
use hodor_keys::testing::{FakeKeyProvider, InMemoryKeys};
use hodor_oauth::api::{
    ApplicationPorts, ApplicationService, ApplicationSettings, AuthenticationMethod,
    AuthorizationCodePorts, AuthorizationCodeService, AuthorizationDetailsType,
    AuthorizationDetailsTypeSettings, AuthorizationDetailsTypeStore as _, AuthorizationParameters,
    ClientId, ClientSettings, ClientType, CreateClient, CreateResourceServer, GrantType,
    IssuedTokens, Issuer, LanguageDisplay, ResourceServerSettings, ScopeDefinition, SignedInPerson,
    TokenError, TokenPorts, TokenRequest, TokenService, TypeDisplay, s256_challenge,
};
use hodor_oauth::testing::{
    DistinctRandom, FakeVerifier, InMemoryAccessTokenRecords, InMemoryAuthorizationCodes,
    InMemoryAuthorizationDetailsTypes, InMemoryAuthorizationRequests, InMemoryGrants,
    InMemoryRefreshTokens, InMemoryStores, MembershipsOf, StandingOf,
};
use hodor_session::api::SessionId;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use time::Duration;

const REDIRECT: &str = "https://shop.example.com/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const ISSUER: &str = "https://hodor.example.com/tenants/acme";
const ENDPOINT: &str = "https://hodor.example.com/tenants/acme/oauth2/token";
const PAYMENTS: &str = "https://api.payments.example.com";
const PAYROLL: &str = "https://api.payroll.example.com";

const ISSUER_OF: Issuer<'static> = Issuer {
    issuer: ISSUER,
    token_endpoint: ENDPOINT,
};

struct World {
    units: InMemoryUnitOfWorkFactory,
    clock: Arc<FixedClock>,
    types: InMemoryAuthorizationDetailsTypes,
    codes: AuthorizationCodeService,
    applications: ApplicationService,
    keys: KeyService,
    tokens: TokenService,
}

fn world() -> World {
    let units = InMemoryUnitOfWorkFactory::default();
    let stores = InMemoryStores::default();
    let types = stores.authorization_details_types.clone();
    let requests = InMemoryAuthorizationRequests::new(&stores.clients);
    let grants = InMemoryGrants::new(&stores.clients);
    let code_store = InMemoryAuthorizationCodes::new(&grants);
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
    })
    .with_authorization_details_types(Arc::new(types.clone()));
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
        assertions: Arc::new(hodor_oauth::testing::InMemoryClientAssertions::new(
            &stores.clients,
        )),
        refresh_tokens: Arc::new(InMemoryRefreshTokens::new(&grants)),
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
    })
    .with_authorization_details_types(Arc::new(types.clone()));
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(units.clone()),
        applications: Arc::new(stores.applications),
        clients: Arc::new(stores.clients),
        resource_servers: Arc::new(stores.resource_servers),
        digest: Arc::new(FakeDigest),
        random: Arc::new(DistinctRandom),
        clock: clock.clone(),
    })
    .with_authorization_details_types(Arc::new(types.clone()));
    World {
        units,
        clock,
        types,
        codes,
        applications,
        keys,
        tokens,
    }
}

fn payment_settings() -> AuthorizationDetailsTypeSettings {
    AuthorizationDetailsTypeSettings {
        display: TypeDisplay::new(BTreeMap::from([(
            "en".to_owned(),
            LanguageDisplay {
                name: "Payment".to_owned(),
                summary: "Pay {/amount} to {/creditorName}".to_owned(),
            },
        )])),
        schema: json!({
            "type": "object",
            "required": ["amount", "creditorName"],
            "properties": {
                "amount": { "type": "string", "pattern": "^[0-9]{1,6}\\.[0-9]{2}$", "maxLength": 9 },
                "creditorName": { "type": "string", "maxLength": 70 },
                "remittance": {
                    "type": "array",
                    "items": { "type": "string", "maxLength": 20 },
                    "maxItems": 5
                }
            }
        }),
    }
}

/// A tenant with a signing key, the payments interface with its type of
/// details, the payroll interface, and a client allowed the type.
async fn tenant(world: &World) -> (TenantContext, ClientId, AuthorizationDetailsType) {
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
                name: "Shop".to_owned(),
                first_party: true,
            },
            Caller::system(),
        )
        .await
        .expect("application");
    let mut servers = Vec::new();
    for (audience, name, scope) in [
        (PAYMENTS, "Payments", "payments"),
        (PAYROLL, "Payroll", "read"),
    ] {
        // One resource server per application.
        let exposing = world
            .applications
            .create_application(
                &tenant,
                ApplicationSettings {
                    name: name.to_owned(),
                    first_party: true,
                },
                Caller::system(),
            )
            .await
            .expect("application");
        servers.push(
            world
                .applications
                .create_resource_server(
                    &tenant,
                    CreateResourceServer {
                        application_id: exposing.id(),
                        audience: audience.to_owned(),
                        settings: ResourceServerSettings {
                            name: name.to_owned(),
                            scopes: vec![ScopeDefinition {
                                name: scope.to_owned(),
                                description: String::new(),
                            }],
                        },
                    },
                    Caller::system(),
                )
                .await
                .expect("resource server"),
        );
    }
    let kind = AuthorizationDetailsType::create(
        servers[0].id(),
        "payment_initiation",
        payment_settings(),
        world.clock.now(),
    )
    .expect("a type");
    let mut uow = world.units.begin(&tenant).await.expect("begin");
    world
        .types
        .insert(uow.as_mut(), &kind)
        .await
        .expect("insert");
    uow.commit().await.expect("commit");
    let mut settings = ClientSettings::new(
        "Shop",
        ClientType::Public,
        vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
        vec![REDIRECT.to_owned()],
    );
    settings.authentication_method = AuthenticationMethod::None;
    settings.allowed_scopes = vec!["openid".to_owned(), "read".to_owned()];
    settings.authorization_details_types = vec!["payment_initiation".to_owned()];
    let (client, _) = world
        .applications
        .create_client(
            &tenant,
            CreateClient {
                application_id: application.id(),
                client_type: ClientType::Public,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("client");
    (tenant, client.id(), kind)
}

fn person(world: &World) -> SignedInPerson {
    SignedInPerson {
        user_id: UserId::generate(),
        session_id: SessionId::generate(),
        signed_in_at: world.clock.now() - Duration::minutes(2),
        methods: vec!["password".to_owned()],
        acr: None,
    }
}

fn agreed() -> Value {
    json!([{
        "type": "payment_initiation",
        "amount": "45.00",
        "creditorName": "Merchant A",
        "remittance": ["invoice 1", "invoice 2"],
    }])
}

/// A code for a request with `details`, as the authorization endpoint
/// would issue it.
async fn code_for(
    world: &World,
    tenant: &TenantContext,
    client: ClientId,
    details: &Value,
) -> String {
    let challenge = s256_challenge(VERIFIER, &FakeDigest);
    let parameters = AuthorizationParameters::from_pairs(
        [
            ("response_type", "code"),
            ("client_id", client.to_string().as_str()),
            ("redirect_uri", REDIRECT),
            ("scope", "read"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("authorization_details", details.to_string().as_str()),
        ]
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
    );
    let request = world
        .codes
        .check(
            tenant,
            ISSUER,
            &parameters,
            &hodor_oauth::api::PushedRequestPolicy::default(),
        )
        .await
        .expect("storage")
        .expect("a valid request");
    assert_eq!(request.audiences, [PAYROLL, PAYMENTS]);
    world
        .codes
        .issue_code(tenant, &request, &person(world), Caller::system())
        .await
        .expect("code")
        .expose()
        .to_owned()
}

fn form(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

async fn ask(
    world: &World,
    tenant: &TenantContext,
    client: ClientId,
    list: &[(&str, &str)],
) -> Result<IssuedTokens, TokenError> {
    let id = client.to_string();
    let mut list = list.to_vec();
    list.push(("client_id", &id));
    let request = TokenRequest::parse(None, form(&list))?;
    world
        .tokens
        .token(tenant, ISSUER_OF, request, CorrelationId::generate())
        .await
        .expect("storage")
}

fn claims_of(tokens: &IssuedTokens) -> Value {
    let payload = tokens
        .access_token
        .expose()
        .split('.')
        .nth(1)
        .expect("a payload")
        .to_owned();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url")).expect("json")
}

async fn redeemed(
    world: &World,
    tenant: &TenantContext,
    client: ClientId,
    asked: Option<&Value>,
) -> Result<IssuedTokens, TokenError> {
    let code = code_for(world, tenant, client, &agreed()).await;
    let asked = asked.map(Value::to_string);
    let mut list = vec![
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
        ("code_verifier", VERIFIER),
    ];
    if let Some(asked) = &asked {
        list.push(("authorization_details", asked));
    }
    ask(world, tenant, client, &list).await
}

#[tokio::test]
async fn what_the_person_agreed_to_reaches_the_access_token_and_the_response() {
    let world = world();
    let (tenant, client, _) = tenant(&world).await;
    let tokens = redeemed(&world, &tenant, client, None)
        .await
        .expect("tokens");
    assert_eq!(tokens.authorization_details.to_value(), agreed());
    let claims = claims_of(&tokens);
    assert_eq!(claims["authorization_details"], agreed());
    assert_eq!(claims["aud"], json!([PAYROLL, PAYMENTS]));
}

#[tokio::test]
async fn a_redemption_narrows_what_was_agreed_never_widens_it() {
    let world = world();
    let (tenant, client, _) = tenant(&world).await;
    let narrower = json!([{
        "type": "payment_initiation",
        "amount": "45.00",
        "creditorName": "Merchant A",
        "remittance": ["invoice 2"],
    }]);
    let tokens = redeemed(&world, &tenant, client, Some(&narrower))
        .await
        .expect("narrowed");
    assert_eq!(claims_of(&tokens)["authorization_details"], narrower);
    assert_eq!(tokens.authorization_details.to_value(), narrower);

    for wider in [
        json!([{ "type": "payment_initiation", "amount": "450.00", "creditorName": "Merchant A",
                 "remittance": ["invoice 1"] }]),
        json!([{ "type": "payment_initiation", "amount": "45.00", "creditorName": "Merchant A",
                 "remittance": ["invoice 3"] }]),
        // Leaving a member out is not narrowing: for some types it means "any".
        json!([{ "type": "payment_initiation", "amount": "45.00", "creditorName": "Merchant A" }]),
    ] {
        let refused = redeemed(&world, &tenant, client, Some(&wider))
            .await
            .expect_err("refused");
        assert_eq!(refused.error, "invalid_authorization_details", "{wider}");
    }
}

#[tokio::test]
async fn a_refresh_keeps_every_detail_of_the_grant_and_narrows_like_a_code() {
    let world = world();
    let (tenant, client, kind) = tenant(&world).await;
    let first = redeemed(
        &world,
        &tenant,
        client,
        Some(&json!([{
            "type": "payment_initiation", "amount": "45.00", "creditorName": "Merchant A",
            "remittance": ["invoice 1"],
        }])),
    )
    .await
    .expect("tokens");
    let mut token = first
        .refresh_token
        .as_ref()
        .expect("a refresh token")
        .expose()
        .clone();

    // Without the parameter, every detail of the grant, not those of the
    // code's redemption.
    let again = ask(
        &world,
        &tenant,
        client,
        &[("grant_type", "refresh_token"), ("refresh_token", &token)],
    )
    .await
    .expect("refreshed");
    assert_eq!(claims_of(&again)["authorization_details"], agreed());
    token = again.refresh_token.expect("next").expose().clone();

    // For the payroll interface alone, no detail of the payments one.
    let payroll = ask(
        &world,
        &tenant,
        client,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &token),
            ("resource", PAYROLL),
        ],
    )
    .await
    .expect("refreshed");
    assert!(claims_of(&payroll).get("authorization_details").is_none());
    assert!(payroll.authorization_details.is_empty());
    token = payroll.refresh_token.expect("next").expose().clone();

    // More than was agreed is refused.
    let wider = json!([{ "type": "payment_initiation", "amount": "99.00",
                         "creditorName": "Merchant A", "remittance": [] }]);
    let refused = ask(
        &world,
        &tenant,
        client,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", &token),
            ("authorization_details", &wider.to_string()),
        ],
    )
    .await
    .expect_err("refused");
    assert_eq!(refused.error, "invalid_authorization_details");

    // A type the tenant removed leaves every token issued after it.
    let mut uow = world.units.begin(&tenant).await.expect("begin");
    assert!(
        world
            .types
            .delete(uow.as_mut(), &kind)
            .await
            .expect("delete")
    );
    uow.commit().await.expect("commit");
    let after = ask(
        &world,
        &tenant,
        client,
        &[("grant_type", "refresh_token"), ("refresh_token", &token)],
    )
    .await
    .expect("refreshed");
    assert!(claims_of(&after).get("authorization_details").is_none());
}

#[test]
fn details_are_refused_where_no_person_agrees_to_them() {
    let details = agreed().to_string();
    for grant in [
        vec![("grant_type", "client_credentials")],
        vec![
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("assertion", "a.b.c"),
        ],
        vec![
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", "a-code"),
        ],
        vec![
            ("grant_type", "urn:openid:params:grant-type:ciba"),
            ("auth_req_id", "an-id"),
        ],
    ] {
        let mut list = grant.clone();
        list.push(("client_id", "a-client"));
        list.push(("authorization_details", &details));
        let refused = TokenRequest::parse(None, form(&list)).expect_err("refused");
        assert_eq!(refused.error, "invalid_request", "{grant:?}");
    }
    // A malformed parameter is refused before anything is redeemed.
    let refused = TokenRequest::parse(
        None,
        form(&[
            ("grant_type", "authorization_code"),
            ("code", "a-code"),
            ("redirect_uri", REDIRECT),
            ("client_id", "a-client"),
            ("authorization_details", "[{\"type\":1}]"),
        ]),
    )
    .expect_err("refused");
    assert_eq!(refused.error, "invalid_authorization_details");
}
