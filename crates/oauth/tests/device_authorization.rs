//! The device authorization grant through the use cases, on the in-memory
//! stores: a device asks for its codes and polls, a person looks the user
//! code up and answers, and the device gets the tokens once.

use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::sealing::testing::FakeSecretBox;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{
    Caller, Clock as _, CorrelationId, DomainError, TenantContext, TenantId, Timestamp, UnitOfWork,
    UserId,
};
use hodor_keys::api::KeyService;
use hodor_keys::testing::{FakeKeyProvider, InMemoryKeys};
use hodor_oauth::api::{
    ApplicationPorts, ApplicationService, ApplicationSettings, AskedScope, AuthenticationMethod,
    AuthorizationCodePorts, AuthorizationCodeService, BasicCredentials, ClientId,
    ClientSecretValue, ClientSettings, ClientType, CreateClient, DeviceAnswerPorts, DeviceAnswers,
    DeviceAuthorization, DeviceAuthorizationAnswer, DeviceAuthorizationForm,
    DeviceAuthorizationStore, DeviceCodeHash, DeviceDecision, GrantType, IssuedTokens, Issuer,
    SignedInPerson, TokenError, TokenPorts, TokenRequest, TokenService, UserCodeHash,
    user_code_taken,
};
use hodor_oauth::testing::{
    DeviceAuthorizationStorePorts, DistinctRandom, FakeVerifier, InMemoryAccessTokenRecords,
    InMemoryAuthorizationCodes, InMemoryAuthorizationRequests, InMemoryClientAssertions,
    InMemoryDeviceAuthorizations, InMemoryGrants, InMemoryRefreshTokens, InMemoryStores,
    MembershipsOf, StandingOf, run_device_authorization_contract,
};
use hodor_session::api::SessionId;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use time::Duration;

const ISSUER: &str = "https://hodor.example.com/tenants/acme";
const TOKEN_ENDPOINT: &str = "https://hodor.example.com/tenants/acme/oauth2/token";
const ENDPOINT: &str = "https://hodor.example.com/tenants/acme/oauth2/device-authorization";
const ISSUER_OF: Issuer<'static> = Issuer {
    issuer: ISSUER,
    token_endpoint: TOKEN_ENDPOINT,
};
const DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// A store whose first inserts are refused as if the tenant held their
/// user code already.
#[derive(Clone)]
struct TakenFirst {
    inner: InMemoryDeviceAuthorizations,
    refusals: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl DeviceAuthorizationStore for TakenFirst {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        request: &DeviceAuthorization,
    ) -> Result<(), DomainError> {
        if self
            .refusals
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok()
        {
            return Err(user_code_taken());
        }
        self.inner.insert(uow, request).await
    }

    async fn find_for_update(
        &self,
        uow: &mut dyn UnitOfWork,
        hash: &DeviceCodeHash,
    ) -> Result<Option<DeviceAuthorization>, DomainError> {
        self.inner.find_for_update(uow, hash).await
    }

    async fn waiting_for_update(
        &self,
        uow: &mut dyn UnitOfWork,
        hash: &UserCodeHash,
        now: Timestamp,
    ) -> Result<Option<DeviceAuthorization>, DomainError> {
        self.inner.waiting_for_update(uow, hash, now).await
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        request: &DeviceAuthorization,
    ) -> Result<(), DomainError> {
        self.inner.update(uow, request).await
    }
}

struct World {
    clock: Arc<FixedClock>,
    applications: ApplicationService,
    tokens: TokenService,
    answers: DeviceAnswers,
    standing: StandingOf,
    requests: InMemoryDeviceAuthorizations,
    refusals: Arc<AtomicUsize>,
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
    let requests = InMemoryDeviceAuthorizations::default();
    let refusals = Arc::new(AtomicUsize::new(0));
    let store = TakenFirst {
        inner: requests.clone(),
        refusals: refusals.clone(),
    };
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
    .with_device_authorization(Arc::new(store.clone()));
    let answers = DeviceAnswers::new(DeviceAnswerPorts {
        units_of_work: Arc::new(units.clone()),
        requests: Arc::new(store),
        clients: Arc::new(stores.clients.clone()),
        applications: Arc::new(stores.applications.clone()),
        resource_servers: Arc::new(stores.resource_servers.clone()),
        digest: Arc::new(FakeDigest),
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
        standing,
        requests,
        refusals,
    }
}

/// A client of the tenant: public, unless it has a grant only a
/// confidential client has.
struct Device {
    id: ClientId,
    secret: Option<ClientSecretValue>,
}

async fn device(world: &World, tenant: &TenantContext, grants: Vec<GrantType>) -> Device {
    let application = world
        .applications
        .create_application(
            tenant,
            ApplicationSettings {
                name: "Films".to_owned(),
                first_party: false,
            },
            Caller::system(),
        )
        .await
        .expect("application")
        .id();
    let confidential = grants.contains(&GrantType::ClientCredentials);
    let client_type = if confidential {
        ClientType::Confidential
    } else {
        ClientType::Public
    };
    let redirect = grants
        .contains(&GrantType::AuthorizationCode)
        .then(|| "https://films.example.com/callback".to_owned());
    let mut settings = ClientSettings::new(
        "Living-room television",
        client_type,
        grants,
        redirect.into_iter().collect(),
    );
    if confidential {
        settings.authentication_method = AuthenticationMethod::ClientSecretBasic;
    }
    settings.allowed_scopes = vec![
        "openid".to_owned(),
        "profile".to_owned(),
        "offline_access".to_owned(),
    ];
    let (client, secret) = world
        .applications
        .create_client(
            tenant,
            CreateClient {
                application_id: application,
                client_type,
                settings,
                secret_lifetime: None,
            },
            Caller::system(),
        )
        .await
        .expect("client");
    Device {
        id: client.id(),
        secret,
    }
}

async fn television(world: &World, tenant: &TenantContext) -> Device {
    device(
        world,
        tenant,
        vec![GrantType::DeviceCode, GrantType::RefreshToken],
    )
    .await
}

fn form(
    device: &Device,
    pairs: &[(&str, &str)],
) -> (Option<BasicCredentials>, Vec<(String, String)>) {
    let mut form: Vec<(String, String)> = pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    let basic = match &device.secret {
        Some(secret) => Some(BasicCredentials {
            client_id: device.id.to_string(),
            secret: hodor_kernel::Secret::from(secret.expose().to_owned()),
        }),
        None => {
            form.push(("client_id".to_owned(), device.id.to_string()));
            None
        }
    };
    (basic, form)
}

async fn ask(
    world: &World,
    tenant: &TenantContext,
    device: &Device,
    pairs: &[(&str, &str)],
) -> Result<DeviceAuthorizationAnswer, TokenError> {
    let (basic, pairs) = form(device, pairs);
    let request = DeviceAuthorizationForm::parse(basic, pairs)?;
    world
        .tokens
        .device_authorize(
            tenant,
            ISSUER_OF,
            ENDPOINT,
            request,
            CorrelationId::generate(),
        )
        .await
        .expect("storage")
}

async fn codes(world: &World, tenant: &TenantContext, device: &Device) -> (String, String) {
    let answer = ask(
        world,
        tenant,
        device,
        &[("scope", "openid profile offline_access")],
    )
    .await
    .expect("accepted");
    (answer.device_code.expose().to_owned(), answer.user_code)
}

async fn poll(
    world: &World,
    tenant: &TenantContext,
    device: &Device,
    device_code: &str,
) -> Result<IssuedTokens, TokenError> {
    let (basic, pairs) = form(
        device,
        &[("grant_type", DEVICE_CODE), ("device_code", device_code)],
    );
    let request = TokenRequest::parse(basic, pairs)?;
    world
        .tokens
        .token(tenant, ISSUER_OF, request, CorrelationId::generate())
        .await
        .expect("storage")
}

fn person(world: &World) -> SignedInPerson {
    SignedInPerson {
        user_id: UserId::generate(),
        session_id: SessionId::generate(),
        signed_in_at: world.clock.now(),
        methods: vec!["pwd".to_owned()],
        acr: Some("single_factor".to_owned()),
    }
}

async fn answer(
    world: &World,
    tenant: &TenantContext,
    typed: &str,
    person: &SignedInPerson,
    decision: DeviceDecision,
) -> Result<DeviceAuthorization, DomainError> {
    world
        .answers
        .answer(tenant, typed, person, decision, CorrelationId::generate())
        .await
}

fn error_of<T: std::fmt::Debug>(answer: Result<T, TokenError>) -> &'static str {
    answer.expect_err("refused").error
}

fn code_of<T: std::fmt::Debug>(answer: Result<T, DomainError>) -> String {
    answer.expect_err("refused").code().to_owned()
}

#[tokio::test]
async fn the_in_memory_store_passes_the_contract() {
    let units = InMemoryUnitOfWorkFactory::default();
    let stores = InMemoryStores::default();
    let requests = InMemoryDeviceAuthorizations::default();
    run_device_authorization_contract(DeviceAuthorizationStorePorts {
        units_of_work: &units,
        applications: &stores.applications,
        clients: &stores.clients,
        requests: &requests,
    })
    .await;
}

#[tokio::test]
async fn a_device_gets_the_tokens_once_a_person_approved_and_only_once() {
    let world = world();
    let tenant = TenantContext::assume(TenantId::generate());
    let television = television(&world, &tenant).await;
    let asked = ask(
        &world,
        &tenant,
        &television,
        &[("scope", "openid profile offline_access")],
    )
    .await
    .expect("accepted");
    assert_eq!(asked.device_code.expose().len(), 43);
    assert_eq!(asked.user_code.len(), 9);
    assert_eq!(asked.verification_uri, format!("{ISSUER}/account/device"));
    assert_eq!(
        asked.verification_uri_complete,
        format!("{ISSUER}/account/device?user_code={}", asked.user_code)
    );
    assert_eq!(asked.expires_in, 600);
    assert_eq!(asked.interval, 5);
    let device_code = asked.device_code.expose().to_owned();

    assert_eq!(
        error_of(poll(&world, &tenant, &television, &device_code).await),
        "authorization_pending"
    );
    world.clock.advance(Duration::seconds(1));
    assert_eq!(
        error_of(poll(&world, &tenant, &television, &device_code).await),
        "slow_down"
    );

    // The person types the code in their own way and reads what it is for.
    let typed = asked.user_code.to_lowercase().replace('-', " ");
    let waiting = world
        .answers
        .look_up(&tenant, &typed)
        .await
        .expect("waiting");
    assert_eq!(waiting.user_code, asked.user_code);
    assert_eq!(waiting.application, "Films");
    assert_eq!(
        waiting.scopes,
        vec![
            AskedScope::OpenId {
                scope: "openid".to_owned()
            },
            AskedScope::OpenId {
                scope: "profile".to_owned()
            }
        ]
    );
    assert!(waiting.offline_access);
    assert_eq!(
        waiting.expires_at,
        world.clock.now() - Duration::seconds(1) + Duration::seconds(600)
    );

    let ana = person(&world);
    answer(&world, &tenant, &typed, &ana, DeviceDecision::Allow)
        .await
        .expect("approved");
    // Answered: the request is given however soon after the last poll.
    let tokens = poll(&world, &tenant, &television, &device_code)
        .await
        .expect("the tokens");
    assert!(tokens.id_token.is_some(), "openid gives an ID token");
    assert!(
        tokens.refresh_token.is_some(),
        "offline_access, and the refresh grant, give a refresh token"
    );
    assert_eq!(tokens.scope, "openid profile offline_access");
    let request = world.requests.all().pop().expect("the request");
    assert_eq!(request.snapshot().user_id, Some(ana.user_id));

    // Never again: neither the tokens nor the user code.
    assert_eq!(
        error_of(poll(&world, &tenant, &television, &device_code).await),
        "invalid_grant"
    );
    world.clock.advance(Duration::seconds(10));
    assert_eq!(
        error_of(poll(&world, &tenant, &television, &device_code).await),
        "invalid_grant"
    );
    assert_eq!(
        code_of(world.answers.look_up(&tenant, &typed).await),
        "oauth.user_code_unknown"
    );
}

#[tokio::test]
async fn a_user_code_is_used_once_and_a_denial_is_access_denied_at_every_poll() {
    let world = world();
    let tenant = TenantContext::assume(TenantId::generate());
    let television = television(&world, &tenant).await;
    let (device_code, user_code) = codes(&world, &tenant, &television).await;
    let ana = person(&world);
    answer(&world, &tenant, &user_code, &ana, DeviceDecision::Deny)
        .await
        .expect("denied");
    // Neither the same person nor another answers again.
    for decision in [DeviceDecision::Allow, DeviceDecision::Deny] {
        assert_eq!(
            code_of(answer(&world, &tenant, &user_code, &person(&world), decision).await),
            "oauth.user_code_unknown"
        );
        assert_eq!(
            code_of(answer(&world, &tenant, &user_code, &ana, decision).await),
            "oauth.user_code_unknown"
        );
    }
    assert_eq!(
        error_of(poll(&world, &tenant, &television, &device_code).await),
        "access_denied"
    );
    assert_eq!(
        error_of(poll(&world, &tenant, &television, &device_code).await),
        "access_denied",
        "however soon"
    );
}

#[tokio::test]
async fn a_device_code_of_another_client_is_refused_and_stays_good_for_its_own() {
    let world = world();
    let tenant = TenantContext::assume(TenantId::generate());
    let television = television(&world, &tenant).await;
    let thief = self::television(&world, &tenant).await;
    let (device_code, user_code) = codes(&world, &tenant, &television).await;
    answer(
        &world,
        &tenant,
        &user_code,
        &person(&world),
        DeviceDecision::Allow,
    )
    .await
    .expect("approved");
    let stolen = poll(&world, &tenant, &thief, &device_code).await;
    let unknown = poll(&world, &tenant, &thief, &"A".repeat(43)).await;
    assert_eq!(
        stolen.expect_err("another client's"),
        unknown.expect_err("unknown"),
        "answered as an unknown code"
    );
    poll(&world, &tenant, &television, &device_code)
        .await
        .expect("its own client still gets the tokens");
}

#[tokio::test]
async fn a_code_is_bound_to_its_tenant() {
    let world = world();
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let television = television(&world, &tenant).await;
    let other = self::television(&world, &elsewhere).await;
    let (device_code, user_code) = codes(&world, &tenant, &television).await;
    assert_eq!(
        code_of(world.answers.look_up(&elsewhere, &user_code).await),
        "oauth.user_code_unknown"
    );
    assert_eq!(
        code_of(
            answer(
                &world,
                &elsewhere,
                &user_code,
                &person(&world),
                DeviceDecision::Allow
            )
            .await
        ),
        "oauth.user_code_unknown"
    );
    assert_eq!(
        error_of(poll(&world, &elsewhere, &other, &device_code).await),
        "invalid_grant"
    );
    // Still waiting in its own tenant.
    world
        .answers
        .look_up(&tenant, &user_code)
        .await
        .expect("waiting");
}

#[tokio::test]
async fn a_request_expires_after_ten_minutes() {
    let world = world();
    let tenant = TenantContext::assume(TenantId::generate());
    let television = television(&world, &tenant).await;
    let (device_code, user_code) = codes(&world, &tenant, &television).await;
    world.clock.advance(Duration::seconds(599));
    world
        .answers
        .look_up(&tenant, &user_code)
        .await
        .expect("still waiting");
    world.clock.advance(Duration::seconds(1));
    assert_eq!(
        code_of(world.answers.look_up(&tenant, &user_code).await),
        "oauth.user_code_unknown"
    );
    assert_eq!(
        code_of(
            answer(
                &world,
                &tenant,
                &user_code,
                &person(&world),
                DeviceDecision::Allow
            )
            .await
        ),
        "oauth.user_code_unknown"
    );
    assert_eq!(
        error_of(poll(&world, &tenant, &television, &device_code).await),
        "expired_token"
    );
}

#[tokio::test]
async fn what_is_not_a_code_is_answered_as_an_unknown_one() {
    let world = world();
    let tenant = TenantContext::assume(TenantId::generate());
    for typed in ["", "WDJB-MJH", "AEIO-UAEI", "BBBB-BBBB"] {
        assert_eq!(
            code_of(world.answers.look_up(&tenant, typed).await),
            "oauth.user_code_unknown",
            "{typed}"
        );
    }
    let television = television(&world, &tenant).await;
    assert_eq!(
        error_of(poll(&world, &tenant, &television, "short").await),
        "invalid_grant"
    );
}

#[tokio::test]
async fn only_a_client_with_the_grant_asks_and_polls() {
    let world = world();
    let tenant = TenantContext::assume(TenantId::generate());
    let web = device(&world, &tenant, vec![GrantType::AuthorizationCode]).await;
    assert_eq!(
        error_of(ask(&world, &tenant, &web, &[("scope", "openid")]).await),
        "unauthorized_client"
    );
    assert_eq!(
        error_of(poll(&world, &tenant, &web, &"a".repeat(43)).await),
        "unauthorized_client"
    );
    // A confidential client with the grant proves who it is with its
    // secret, at both endpoints.
    let confidential = device(
        &world,
        &tenant,
        vec![GrantType::ClientCredentials, GrantType::DeviceCode],
    )
    .await;
    let (device_code, user_code) = codes(&world, &tenant, &confidential).await;
    answer(
        &world,
        &tenant,
        &user_code,
        &person(&world),
        DeviceDecision::Allow,
    )
    .await
    .expect("approved");
    let tokens = poll(&world, &tenant, &confidential, &device_code)
        .await
        .expect("tokens");
    assert!(tokens.refresh_token.is_none(), "no refresh grant");
}

#[tokio::test]
async fn the_scopes_are_required_and_only_those_the_client_may_ask_for() {
    let world = world();
    let tenant = TenantContext::assume(TenantId::generate());
    let television = television(&world, &tenant).await;
    for scope in ["", "openid admin", "films:watch"] {
        assert_eq!(
            error_of(ask(&world, &tenant, &television, &[("scope", scope)]).await),
            "invalid_scope",
            "{scope}"
        );
    }
    assert_eq!(
        error_of(
            ask(
                &world,
                &tenant,
                &television,
                &[
                    ("scope", "openid"),
                    ("resource", "https://unknown.example.com")
                ]
            )
            .await
        ),
        "invalid_target"
    );
    // Without openid, an access token alone.
    let (device_code, user_code) = {
        let asked = ask(&world, &tenant, &television, &[("scope", "profile")])
            .await
            .expect("accepted");
        (asked.device_code.expose().to_owned(), asked.user_code)
    };
    answer(
        &world,
        &tenant,
        &user_code,
        &person(&world),
        DeviceDecision::Allow,
    )
    .await
    .expect("approved");
    let tokens = poll(&world, &tenant, &television, &device_code)
        .await
        .expect("tokens");
    assert!(tokens.id_token.is_none());
    assert!(world.requests.all().len() == 1, "the refused asked nothing");
}

#[tokio::test]
async fn a_person_barred_after_approving_gets_the_device_nothing() {
    let world = world();
    let tenant = TenantContext::assume(TenantId::generate());
    let television = television(&world, &tenant).await;
    let (device_code, user_code) = codes(&world, &tenant, &television).await;
    let ana = person(&world);
    answer(&world, &tenant, &user_code, &ana, DeviceDecision::Allow)
        .await
        .expect("approved");
    world.standing.bar(ana.user_id);
    assert_eq!(
        error_of(poll(&world, &tenant, &television, &device_code).await),
        "access_denied"
    );
}

#[tokio::test]
async fn a_user_code_the_tenant_holds_is_drawn_again_up_to_three_times() {
    let world = world();
    let tenant = TenantContext::assume(TenantId::generate());
    let television = television(&world, &tenant).await;
    world.refusals.store(2, Ordering::SeqCst);
    codes(&world, &tenant, &television).await;
    assert_eq!(world.requests.all().len(), 1);
    world.refusals.store(3, Ordering::SeqCst);
    assert_eq!(
        error_of(ask(&world, &tenant, &television, &[("scope", "openid")]).await),
        "server_error"
    );
    assert_eq!(world.requests.all().len(), 1);
}
