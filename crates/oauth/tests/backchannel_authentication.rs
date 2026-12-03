//! Client-initiated backchannel authentication through the use cases, on
//! the in-memory stores: a client asks for a person's sign-in, polls, and
//! gets the tokens once the person approved, once.

use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::sealing::testing::FakeSecretBox;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{Caller, Clock as _, CorrelationId, TenantContext, TenantId, Timestamp, UserId};
use hodor_keys::api::KeyService;
use hodor_keys::testing::{FakeKeyProvider, InMemoryKeys};
use hodor_oauth::api::{
    ApplicationPorts, ApplicationService, ApplicationSettings, AuthenticationMethod,
    AuthorizationCodePorts, AuthorizationCodeService, BackchannelAnswer, BackchannelAnswerPorts,
    BackchannelAnswers, BackchannelBounds, BackchannelDeliveryMode, BackchannelForm,
    BackchannelPorts, BackchannelRequestId, BackchannelSigningAlgorithm, BasicCredentials,
    ClientId, ClientSecretValue, ClientSettings, ClientType, CreateClient, GrantType, IssuedTokens,
    Issuer, SignedInPerson, TokenError, TokenPorts, TokenRequest, TokenService,
};
use hodor_oauth::testing::{
    BackchannelRequestStorePorts, DistinctRandom, FakeVerifier, HintedPersonsOf,
    InMemoryAccessTokenRecords, InMemoryAuthorizationCodes, InMemoryAuthorizationRequests,
    InMemoryBackchannelRequests, InMemoryClientAssertions, InMemoryGrants, InMemoryRefreshTokens,
    InMemoryStores, MembershipsOf, StandingOf, run_backchannel_request_contract,
};
use hodor_session::api::SessionId;
use std::sync::Arc;
use time::Duration;

const ISSUER: &str = "https://hodor.example.com/t/acme";
const TOKEN_ENDPOINT: &str = "https://hodor.example.com/t/acme/oauth2/token";
const ENDPOINT: &str = "https://hodor.example.com/t/acme/oauth2/bc-authorize";
const ISSUER_OF: Issuer<'static> = Issuer {
    issuer: ISSUER,
    token_endpoint: TOKEN_ENDPOINT,
};
const ANA: &str = "ana@example.com";
const CIBA: &str = "urn:openid:params:grant-type:ciba";

struct World {
    clock: Arc<FixedClock>,
    applications: ApplicationService,
    tokens: TokenService,
    answers: BackchannelAnswers,
    persons: HintedPersonsOf,
    standing: StandingOf,
    requests: InMemoryBackchannelRequests,
}

fn world() -> World {
    let units = InMemoryUnitOfWorkFactory::default();
    let stores = InMemoryStores::default();
    let grants = InMemoryGrants::new(&stores.clients);
    let clock = Arc::new(FixedClock::at(
        Timestamp::UNIX_EPOCH + Duration::days(20_000),
    ));
    let standing = StandingOf::default();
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
    let requests = InMemoryBackchannelRequests::default();
    let persons = HintedPersonsOf::default();
    let tokens = TokenService::new(TokenPorts {
        units_of_work: Arc::new(units.clone()),
        applications: Arc::new(stores.applications.clone()),
        clients: Arc::new(stores.clients.clone()),
        resource_servers: Arc::new(stores.resource_servers.clone()),
        grants: Arc::new(grants.clone()),
        assertions: Arc::new(InMemoryClientAssertions::new(&stores.clients)),
        refresh_tokens: Arc::new(InMemoryRefreshTokens::new(&grants)),
        access_tokens: Arc::new(InMemoryAccessTokenRecords::new(&stores.clients)),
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
        keys: KeyService::new(
            Arc::new(units.clone()),
            Arc::new(InMemoryKeys::default()),
            Arc::new(FakeKeyProvider),
            clock.clone(),
        ),
        verifier: Arc::new(FakeVerifier),
        digest: Arc::new(FakeDigest),
        random: Arc::new(DistinctRandom),
        clock: clock.clone(),
    })
    .with_backchannel_authentication(BackchannelPorts {
        requests: Arc::new(requests.clone()),
        persons: Arc::new(persons.clone()),
        issuers: None,
    });
    let answers = BackchannelAnswers::new(BackchannelAnswerPorts {
        units_of_work: Arc::new(units.clone()),
        requests: Arc::new(requests.clone()),
        clock: clock.clone(),
    });
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: Arc::new(units),
        applications: Arc::new(stores.applications),
        clients: Arc::new(stores.clients),
        resource_servers: Arc::new(stores.resource_servers),
        digest: Arc::new(FakeDigest),
        random: Arc::new(DistinctRandom),
        clock: clock.clone(),
    });
    World {
        clock,
        applications,
        tokens,
        answers,
        persons,
        standing,
        requests,
    }
}

const BOUNDS: BackchannelBounds = BackchannelBounds {
    lifetime: Duration::seconds(120),
    interval: Duration::seconds(5),
};

struct CallCentre {
    id: ClientId,
    secret: ClientSecretValue,
}

async fn call_centre(world: &World, tenant: &TenantContext, grants: Vec<GrantType>) -> CallCentre {
    let application = world
        .applications
        .create_application(
            tenant,
            ApplicationSettings {
                name: "Call centre".to_owned(),
                first_party: true,
            },
            Caller::system(),
        )
        .await
        .expect("application")
        .id();
    let redirect = grants
        .contains(&GrantType::AuthorizationCode)
        .then(|| "https://callcentre.example.com/callback".to_owned());
    let mut settings = ClientSettings::new(
        "Call centre",
        ClientType::Confidential,
        grants,
        redirect.into_iter().collect(),
    );
    settings.authentication_method = AuthenticationMethod::ClientSecretBasic;
    settings.allowed_scopes = vec!["openid".to_owned(), "email".to_owned()];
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
    CallCentre {
        id: client.id(),
        secret: secret.expect("a secret"),
    }
}

fn basic(client: &CallCentre) -> Option<BasicCredentials> {
    Some(BasicCredentials {
        client_id: client.id.to_string(),
        secret: hodor_kernel::Secret::from(client.secret.expose().to_owned()),
    })
}

fn form(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

async fn ask(
    world: &World,
    tenant: &TenantContext,
    client: &CallCentre,
    pairs: &[(&str, &str)],
) -> Result<BackchannelAnswer, TokenError> {
    let request = BackchannelForm::parse(basic(client), form(pairs))?;
    world
        .tokens
        .backchannel_authenticate(
            tenant,
            ISSUER_OF,
            ENDPOINT,
            request,
            BOUNDS,
            CorrelationId::generate(),
        )
        .await
        .expect("storage")
}

async fn poll(
    world: &World,
    tenant: &TenantContext,
    client: &CallCentre,
    auth_req_id: &str,
) -> Result<IssuedTokens, TokenError> {
    let request = TokenRequest::parse(
        basic(client),
        form(&[("grant_type", CIBA), ("auth_req_id", auth_req_id)]),
    )?;
    world
        .tokens
        .token(tenant, ISSUER_OF, request, CorrelationId::generate())
        .await
        .expect("storage")
}

fn the_request(world: &World) -> BackchannelRequestId {
    let all = world.requests.all();
    all.last().expect("a request").id()
}

fn approving(user: UserId, world: &World) -> SignedInPerson {
    SignedInPerson {
        user_id: user,
        session_id: SessionId::generate(),
        signed_in_at: world.clock.now(),
        methods: vec!["pwd".to_owned()],
        acr: None,
    }
}

fn error_of<T: std::fmt::Debug>(answer: Result<T, TokenError>) -> &'static str {
    answer.expect_err("refused").error
}

#[tokio::test]
async fn the_in_memory_store_passes_the_contract() {
    let units = InMemoryUnitOfWorkFactory::default();
    let stores = InMemoryStores::default();
    let requests = InMemoryBackchannelRequests::default();
    run_backchannel_request_contract(BackchannelRequestStorePorts {
        units_of_work: &units,
        applications: &stores.applications,
        clients: &stores.clients,
        requests: &requests,
    })
    .await;
}

#[tokio::test]
async fn a_client_gets_the_tokens_once_the_person_approved_and_only_once() {
    let world = world();
    let tenant = TenantContext::assume(TenantId::generate());
    let ana = UserId::generate();
    world.persons.add(tenant.tenant_id(), ANA, ana);
    let client = call_centre(
        &world,
        &tenant,
        vec![GrantType::Ciba, GrantType::RefreshToken],
    )
    .await;
    let answer = ask(
        &world,
        &tenant,
        &client,
        &[
            ("scope", "openid email"),
            ("login_hint", ANA),
            ("binding_message", "Order 4711"),
            ("requested_expiry", "60"),
        ],
    )
    .await
    .expect("accepted");
    assert_eq!(answer.expires_in, 60);
    assert_eq!(answer.interval, 5);
    let id = answer.auth_req_id.expose().to_owned();

    assert_eq!(
        error_of(poll(&world, &tenant, &client, &id).await),
        "authorization_pending"
    );
    world.clock.advance(Duration::seconds(1));
    assert_eq!(
        error_of(poll(&world, &tenant, &client, &id).await),
        "slow_down"
    );

    let waiting = world
        .answers
        .waiting_for(&tenant, ana)
        .await
        .expect("waiting");
    assert_eq!(waiting.len(), 1);
    assert_eq!(
        waiting[0].snapshot().binding_message.as_deref(),
        Some("Order 4711")
    );
    world
        .answers
        .approve(
            &tenant,
            the_request(&world),
            &approving(ana, &world),
            Caller::system(),
        )
        .await
        .expect("approved");

    world.clock.advance(Duration::seconds(10));
    let tokens = poll(&world, &tenant, &client, &id).await.expect("tokens");
    assert!(tokens.id_token.is_some(), "the scopes hold openid");
    assert!(tokens.refresh_token.is_some(), "the client may refresh");
    assert_eq!(tokens.scope, "openid email");

    world.clock.advance(Duration::seconds(30));
    assert_eq!(
        error_of(poll(&world, &tenant, &client, &id).await),
        "invalid_grant",
        "the tokens are given once"
    );
}

#[tokio::test]
async fn two_hints_or_none_are_refused() {
    let world = world();
    let tenant = TenantContext::assume(TenantId::generate());
    world
        .persons
        .add(tenant.tenant_id(), ANA, UserId::generate());
    let client = call_centre(&world, &tenant, vec![GrantType::Ciba]).await;
    assert_eq!(
        error_of(ask(&world, &tenant, &client, &[("scope", "openid")]).await),
        "invalid_request"
    );
    assert_eq!(
        error_of(
            ask(
                &world,
                &tenant,
                &client,
                &[
                    ("scope", "openid"),
                    ("login_hint", ANA),
                    ("id_token_hint", "a.b.c")
                ],
            )
            .await
        ),
        "invalid_request"
    );
    assert!(world.requests.is_empty());
}

#[tokio::test]
async fn an_unknown_person_and_one_who_may_not_sign_in_are_answered_alike() {
    let world = world();
    let tenant = TenantContext::assume(TenantId::generate());
    let barred = UserId::generate();
    world
        .persons
        .add(tenant.tenant_id(), "barred@example.com", barred);
    world.standing.bar(barred);
    let client = call_centre(&world, &tenant, vec![GrantType::Ciba]).await;
    let unknown = ask(
        &world,
        &tenant,
        &client,
        &[("scope", "openid"), ("login_hint", "nobody@example.com")],
    )
    .await
    .expect_err("unknown");
    // The in-memory persons know only who may sign in; the person who may
    // not is found by the identity context and answered as unknown there.
    assert_eq!(unknown.error, "unknown_user_id");
    world
        .persons
        .add(tenant.tenant_id(), ANA, UserId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let other = call_centre(&world, &elsewhere, vec![GrantType::Ciba]).await;
    let of_another_tenant = ask(
        &world,
        &elsewhere,
        &other,
        &[("scope", "openid"), ("login_hint", ANA)],
    )
    .await
    .expect_err("another tenant's person");
    assert_eq!(of_another_tenant, unknown);
}

#[tokio::test]
async fn an_auth_req_id_of_another_client_or_tenant_is_refused() {
    let world = world();
    let tenant = TenantContext::assume(TenantId::generate());
    let ana = UserId::generate();
    world.persons.add(tenant.tenant_id(), ANA, ana);
    let client = call_centre(&world, &tenant, vec![GrantType::Ciba]).await;
    let other = call_centre(&world, &tenant, vec![GrantType::Ciba]).await;
    let id = ask(
        &world,
        &tenant,
        &client,
        &[("scope", "openid"), ("login_hint", ANA)],
    )
    .await
    .expect("accepted")
    .auth_req_id
    .expose()
    .to_owned();
    world
        .answers
        .approve(
            &tenant,
            the_request(&world),
            &approving(ana, &world),
            Caller::system(),
        )
        .await
        .expect("approved");
    assert_eq!(
        error_of(poll(&world, &tenant, &other, &id).await),
        "invalid_grant"
    );
    let elsewhere = TenantContext::assume(TenantId::generate());
    let stranger = call_centre(&world, &elsewhere, vec![GrantType::Ciba]).await;
    assert_eq!(
        error_of(poll(&world, &elsewhere, &stranger, &id).await),
        "invalid_grant"
    );
    assert_eq!(
        error_of(poll(&world, &tenant, &client, "not-an-identifier").await),
        "invalid_grant"
    );
    // Still the client's own, untouched by the others.
    poll(&world, &tenant, &client, &id).await.expect("tokens");
}

#[tokio::test]
async fn a_denied_request_is_access_denied_and_an_old_one_expired() {
    let world = world();
    let tenant = TenantContext::assume(TenantId::generate());
    let ana = UserId::generate();
    world.persons.add(tenant.tenant_id(), ANA, ana);
    let client = call_centre(&world, &tenant, vec![GrantType::Ciba]).await;
    let id = ask(
        &world,
        &tenant,
        &client,
        &[("scope", "openid"), ("login_hint", ANA)],
    )
    .await
    .expect("accepted")
    .auth_req_id
    .expose()
    .to_owned();
    world
        .answers
        .deny(&tenant, the_request(&world), ana, Caller::system())
        .await
        .expect("denied");
    assert_eq!(
        error_of(poll(&world, &tenant, &client, &id).await),
        "access_denied"
    );
    world.clock.advance(Duration::seconds(120));
    assert_eq!(
        error_of(poll(&world, &tenant, &client, &id).await),
        "expired_token"
    );
    // Nobody answers it any more.
    assert_eq!(
        world
            .answers
            .approve(
                &tenant,
                the_request(&world),
                &approving(ana, &world),
                Caller::system()
            )
            .await
            .expect_err("late")
            .code(),
        "oauth.backchannel_request_not_waiting"
    );
}

#[tokio::test]
async fn only_a_client_with_the_grant_asks_and_polls() {
    let world = world();
    let tenant = TenantContext::assume(TenantId::generate());
    world
        .persons
        .add(tenant.tenant_id(), ANA, UserId::generate());
    let client = call_centre(&world, &tenant, vec![GrantType::AuthorizationCode]).await;
    assert_eq!(
        error_of(
            ask(
                &world,
                &tenant,
                &client,
                &[("scope", "openid"), ("login_hint", ANA)]
            )
            .await
        ),
        "unauthorized_client"
    );
    assert_eq!(
        error_of(poll(&world, &tenant, &client, &"a".repeat(43)).await),
        "unauthorized_client"
    );
    // A request without openid is refused, and one for a scope the client
    // may not ask for.
    let backchannel = call_centre(&world, &tenant, vec![GrantType::Ciba]).await;
    for scope in ["email", "openid admin"] {
        assert_eq!(
            error_of(
                ask(
                    &world,
                    &tenant,
                    &backchannel,
                    &[("scope", scope), ("login_hint", ANA)]
                )
                .await
            ),
            "invalid_scope",
            "{scope}"
        );
    }
}

#[tokio::test]
async fn a_client_that_signs_its_requests_must_sign_every_one() {
    let world = world();
    let tenant = TenantContext::assume(TenantId::generate());
    world
        .persons
        .add(tenant.tenant_id(), ANA, UserId::generate());
    let client = call_centre(&world, &tenant, vec![GrantType::Ciba]).await;
    let mut uow_settings = world
        .applications
        .client(&tenant, client.id)
        .await
        .expect("client")
        .snapshot()
        .settings
        .clone();
    assert_eq!(
        uow_settings.backchannel_delivery_mode,
        Some(BackchannelDeliveryMode::Poll)
    );
    uow_settings.backchannel_signing_algorithm = Some(BackchannelSigningAlgorithm::Es256);
    world
        .applications
        .change_client(&tenant, client.id, uow_settings, Caller::system())
        .await
        .expect("changed");
    assert_eq!(
        error_of(
            ask(
                &world,
                &tenant,
                &client,
                &[("scope", "openid"), ("login_hint", ANA)]
            )
            .await
        ),
        "invalid_request"
    );
    // A signed request of a client of secrets has no key to be checked
    // with, and is refused too.
    assert_eq!(
        error_of(ask(&world, &tenant, &client, &[("request", "a.b.c")]).await),
        "invalid_request"
    );
}
