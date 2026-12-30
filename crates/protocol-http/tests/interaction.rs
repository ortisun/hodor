//! The interaction interface, exercised over HTTP against the real
//! contexts running on their in-memory ports.

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use hodor_authentication::api::SignInRouting;
use hodor_authentication::api::{
    AccountService, AttemptGuard, AuthFlow, AuthenticationService, EmailAuthenticator,
    EmailSignInPorts, FlowEngine, FlowStep, HotpAuthenticator, IdentifierAuthenticator,
    PasswordAuthenticator, PhoneNumberService, RecoveryCodeAuthenticator, Requirement,
    TextMessageAuthenticator, TextMessagePorts, TotpAuthenticator,
};
use hodor_authentication::testing::{
    InMemoryAttempts, InMemoryEmailSignIns, InMemoryTextMessageCodes, InMemoryTransactions,
    InMemoryVerificationTokens,
};
use hodor_credential::api::{
    CredentialService, HotpDigits, HotpService, NewPassword, PasswordRules, RecoveryCodeService,
    STEP_SECONDS, TotpService, hotp_code, totp_code_at,
};
use hodor_credential::testing::{
    FakeHasher, FakeHmacSha1, InMemoryHotps, InMemoryPasswords, InMemoryRecoveryCodes,
    InMemoryTotps, base32_secret,
};
use hodor_federation::api::{
    CreateProvider, FederationService, ProviderKind, ProviderSettings, RoutingPorts,
    RoutingRuleInput, RoutingService,
};
use hodor_federation::testing::{
    InMemoryFederation, InMemoryRoutingRules, InMemoryVerifiedDomains,
};
use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
use hodor_identity::testing::InMemoryUsers;
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::{CountingRandom, FakeDigest};
use hodor_kernel::sealing::testing::FakeSecretBox;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{Caller, DomainError, Secret, TenantContext, Timestamp, UserId};
use hodor_notification::api::Notifier;
use hodor_notification::testing::InMemoryMessages;
use hodor_oauth::api::{
    ApplicationPorts, ApplicationService, ApplicationSettings, AuthorizationCodePorts,
    AuthorizationCodeService, AuthorizationParameters, ClientSettings, ClientType, CreateClient,
    GrantType, PushedRequestPolicy, s256_challenge,
};
use hodor_oauth::testing::{
    DistinctRandom, FakeVerifier, InMemoryAuthorizationCodes, InMemoryAuthorizationRequests,
    InMemoryGrants, InMemoryStores, MembershipsOf,
};
use hodor_protocol_http::{
    ForwardedHeader, InteractionState, Limits, ResolvedTenant, TenantResolver, TenantStatus,
    TrustedProxies, interaction_routes, parse_ranges, public_router_behind,
};
use hodor_session::api::SessionService;
use hodor_session::testing::{InMemorySessions, SequentialRandom};
use hodor_tenant::api::{CreateTenant, RequestLimitCeilings, RequestLimits, TenantService};
use hodor_tenant::testing::{InMemoryRequestLimiter, InMemoryTenants};
use http_body_util::BodyExt as _;
use std::collections::BTreeMap;
use std::sync::Arc;
use time::Duration;
use tower::ServiceExt as _;

const PASSWORD: &str = "correct horse battery staple";
const HOST: &str = "auth.example";

struct Tenants {
    acme: TenantContext,
    globex: TenantContext,
}

#[async_trait::async_trait]
impl TenantResolver for Tenants {
    async fn resolve(&self, slug: &str) -> Result<Option<ResolvedTenant>, DomainError> {
        let context = match slug {
            "acme" => self.acme.clone(),
            "globex" => self.globex.clone(),
            _ => return Ok(None),
        };
        Ok(Some(ResolvedTenant {
            context,
            status: TenantStatus::Active,
        }))
    }
}

struct World {
    router: Router,
    clock: Arc<FixedClock>,
    /// Authenticator applications; nobody has one unless a test gives it.
    totp: TotpService,
    /// Recovery codes; nobody has any unless a test makes them.
    recovery_codes: RecoveryCodeService,
    /// The tenants, for changing their policy.
    tenants: TenantService,
    ana: UserId,
    acme: TenantContext,
    /// The tenants' custom attributes.
    attributes: hodor_identity::api::AttributeService,
    /// What would be in people's mailboxes.
    messages: InMemoryMessages,
    /// People's passwords, for a test that gives a temporary one.
    credentials: CredentialService,
    /// People, for a test that adds one or reads one.
    identity: IdentityService,
    /// HOTP tokens; nobody has one unless a test gives it.
    hotp: HotpService,
    /// For a test that changes a person in its own unit of work.
    units_of_work: InMemoryUnitOfWorkFactory,
    /// The tenants' routing rules.
    routing: RoutingService,
    /// The tenants' identity providers, which rules name.
    federation: FederationService,
    /// Which tenant holds which domain verified.
    verified: InMemoryVerifiedDomains,
    /// The tenants' applications and clients.
    applications: ApplicationService,
    /// The pending authorization requests a browser holds.
    authorizations: AuthorizationCodeService,
    globex: TenantContext,
}

/// Ends a person's sessions when they ask for their deletion, as the
/// server's revoker does with their grants as well.
struct EndSessions(SessionService);

#[async_trait::async_trait]
impl hodor_identity::api::PersonAccess for EndSessions {
    async fn revoke_access(
        &self,
        uow: &mut dyn hodor_kernel::UnitOfWork,
        person: UserId,
        reason: &'static str,
        caller: Caller,
    ) -> Result<(), DomainError> {
        self.0
            .revoke_all_for_user_in(uow, person, None, reason, caller)
            .await
            .map(|_| ())
    }
}

impl World {
    /// The token in the link of the newest message, as a page would read
    /// it from the address bar.
    fn newest_token(&self) -> String {
        let message = self
            .messages
            .of_tenant(self.acme.tenant_id())
            .pop()
            .expect("a message was queued");
        let link = &message.snapshot().variables["link"];
        link.split_once("#token=").expect("token").1.to_owned()
    }

    fn templates(&self) -> Vec<&'static str> {
        self.messages
            .of_tenant(self.acme.tenant_id())
            .iter()
            .map(|message| message.snapshot().template.key())
            .collect()
    }
}

async fn world() -> World {
    world_behind(TrustedProxies::none()).await
}

async fn world_behind(proxies: TrustedProxies) -> World {
    world_of(proxies, false).await
}

/// A world whose flow asks, after the password, for a choice of a code of
/// an HOTP token or a code by text message, as a tenant's version may.
async fn world_with_a_choice() -> World {
    world_of(TrustedProxies::none(), true).await
}

async fn world_of(proxies: TrustedProxies, choice: bool) -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH));
    let digest = Arc::new(FakeDigest);
    let units = || Arc::new(units_of_work.clone());

    let tenant_rows = InMemoryTenants::default();
    let tenants = TenantService::new(
        units(),
        Arc::new(tenant_rows.clone()),
        Arc::new(tenant_rows.clone()),
        clock.clone(),
    );
    let sessions = hodor_protocol_http::browser_sessions(SessionService::new(
        units(),
        Arc::new(InMemorySessions::default()),
        digest.clone(),
        Arc::new(SequentialRandom::default()),
        clock.clone(),
    ));
    let users = Arc::new(InMemoryUsers::default());
    let identity = IdentityService::new(units(), users.clone(), clock.clone())
        .with_person_access(Arc::new(EndSessions(sessions.clone())));
    let attributes = hodor_identity::api::AttributeService::new(
        units(),
        Arc::new(hodor_identity::testing::InMemoryAttributeSchema::default()),
        users.clone(),
        identity.clone(),
        clock.clone(),
    );
    let credentials = CredentialService::new(
        units(),
        Arc::new(InMemoryPasswords::default()),
        Arc::new(FakeHasher::default()),
        clock.clone(),
    );
    let guard = AttemptGuard::new(
        units(),
        Arc::new(InMemoryAttempts::default()),
        digest.clone(),
        clock.clone(),
    );
    let providers = InMemoryFederation::default();
    let verified = InMemoryVerifiedDomains::default();
    let routing = RoutingService::new(RoutingPorts {
        units_of_work: units(),
        rules: Arc::new(InMemoryRoutingRules::default()),
        providers: Arc::new(providers.clone()),
        verified: Arc::new(verified.clone()),
        clock: clock.clone(),
    });
    let federation = FederationService::new(
        units(),
        Arc::new(providers.clone()),
        Arc::new(providers),
        Arc::new(FakeSecretBox),
        clock.clone(),
    );
    let held: Arc<dyn SignInRouting> = Arc::new(routing.clone());
    let oauth = InMemoryStores::default();
    let grants = InMemoryGrants::new(&oauth.clients);
    let authorizations = AuthorizationCodeService::new(AuthorizationCodePorts {
        units_of_work: units(),
        applications: Arc::new(oauth.applications.clone()),
        clients: Arc::new(oauth.clients.clone()),
        resource_servers: Arc::new(oauth.resource_servers.clone()),
        requests: Arc::new(InMemoryAuthorizationRequests::new(&oauth.clients)),
        grants: Arc::new(grants.clone()),
        codes: Arc::new(InMemoryAuthorizationCodes::new(&grants)),
        memberships: Arc::new(MembershipsOf::default()),
        verifier: Arc::new(FakeVerifier),
        digest: digest.clone(),
        random: Arc::new(DistinctRandom),
        clock: clock.clone(),
    });
    let applications = ApplicationService::new(ApplicationPorts {
        units_of_work: units(),
        applications: Arc::new(oauth.applications),
        clients: Arc::new(oauth.clients),
        resource_servers: Arc::new(oauth.resource_servers),
        digest: digest.clone(),
        random: Arc::new(DistinctRandom),
        clock: clock.clone(),
    });
    let engine = FlowEngine::new()
        .with(Arc::new(
            IdentifierAuthenticator::new(identity.clone(), digest.clone())
                .with_phone_policy(tenants.clone()),
        ))
        .with(Arc::new(
            PasswordAuthenticator::new(
                credentials.clone(),
                identity.clone(),
                tenants.clone(),
                guard.clone(),
            )
            .with_routing(held.clone()),
        ));
    let totp = TotpService::new(
        units(),
        Arc::new(InMemoryTotps::default()),
        Arc::new(FakeSecretBox),
        Arc::new(FakeHmacSha1),
        Arc::new(CountingRandom::default()),
        clock.clone(),
    );
    let recovery_codes = RecoveryCodeService::new(
        units(),
        Arc::new(InMemoryRecoveryCodes::default()),
        digest.clone(),
        Arc::new(CountingRandom::default()),
        clock.clone(),
    );
    let hotp = HotpService::new(
        units(),
        Arc::new(InMemoryHotps::default()),
        Arc::new(FakeSecretBox),
        Arc::new(FakeHmacSha1),
        Arc::new(CountingRandom::default()),
        clock.clone(),
    );
    let engine = engine
        .with(Arc::new(HotpAuthenticator::new(
            hotp.clone(),
            tenants.clone(),
            guard.clone(),
        )))
        .with(Arc::new(TotpAuthenticator::new(
            totp.clone(),
            tenants.clone(),
            guard.clone(),
        )))
        .with(Arc::new(RecoveryCodeAuthenticator::new(
            recovery_codes.clone(),
            tenants.clone(),
            guard.clone(),
        )));
    let messages = InMemoryMessages::default();
    let texts = Arc::new(TextMessagePorts {
        units_of_work: units(),
        codes: Arc::new(InMemoryTextMessageCodes::default()),
        identity: identity.clone(),
        tenants: tenants.clone(),
        notifier: Notifier::new(Arc::new(messages.clone()), clock.clone()),
        guard: guard.clone(),
        limits: RequestLimits::new(
            units(),
            Arc::new(tenant_rows),
            Arc::new(InMemoryRequestLimiter::default()),
            RequestLimitCeilings::default(),
            clock.clone(),
        ),
        digest: digest.clone(),
        random: Arc::new(CountingRandom::default()),
        clock: clock.clone(),
        host: HOST.to_owned(),
    });
    let engine = engine
        .with(Arc::new(TextMessageAuthenticator::step(texts.clone())))
        .with(Arc::new(
            TextMessageAuthenticator::sign_in(texts.clone()).with_routing(held.clone()),
        ));
    let by_email = EmailSignInPorts {
        units_of_work: units(),
        sent: Arc::new(InMemoryEmailSignIns::default()),
        identity: identity.clone(),
        tenants: tenants.clone(),
        notifier: Notifier::new(Arc::new(messages.clone()), clock.clone()),
        guard: guard.clone(),
        digest: digest.clone(),
        random: Arc::new(CountingRandom::default()),
        clock: clock.clone(),
        public_url: "https://auth.example".to_owned(),
    };
    let engine = engine
        .with(Arc::new(
            EmailAuthenticator::code(by_email.clone()).with_routing(held.clone()),
        ))
        .with(Arc::new(
            EmailAuthenticator::link(by_email).with_routing(held.clone()),
        ));
    let accounts = AccountService::new(
        units(),
        Arc::new(InMemoryVerificationTokens::default()),
        identity.clone(),
        credentials.clone(),
        sessions.clone(),
        tenants.clone(),
        Notifier::new(Arc::new(messages.clone()), clock.clone()),
        guard.clone(),
        digest.clone(),
        Arc::new(SequentialRandom::default()),
        clock.clone(),
        "https://auth.example",
    )
    .with_routing(held.clone());
    let authentication = AuthenticationService::new(
        units(),
        Arc::new(InMemoryTransactions::default()),
        engine,
        if choice {
            let mut flow = AuthFlow::built_in();
            flow.steps.push(FlowStep {
                key: "second_factor".to_owned(),
                authenticator: String::new(),
                requirement: Requirement::Conditional(
                    hodor_authentication::api::Condition::MultiFactorNotReached,
                ),
                substitutes: vec![RecoveryCodeAuthenticator::KIND.to_owned()],
                options: vec![
                    HotpAuthenticator::KIND.to_owned(),
                    TextMessageAuthenticator::STEP_KIND.to_owned(),
                ],
            });
            flow
        } else {
            AuthFlow::built_in()
                .with_step(
                    TotpAuthenticator::KIND,
                    TotpAuthenticator::KIND,
                    Requirement::Optional,
                )
                .with_step(
                    HotpAuthenticator::KIND,
                    HotpAuthenticator::KIND,
                    Requirement::Optional,
                )
                .with_step(
                    TextMessageAuthenticator::STEP_KIND,
                    TextMessageAuthenticator::STEP_KIND,
                    Requirement::Conditional(
                        hodor_authentication::api::Condition::MultiFactorNotReached,
                    ),
                )
                .with_substitute(TotpAuthenticator::KIND, RecoveryCodeAuthenticator::KIND)
                .with_substitute(HotpAuthenticator::KIND, RecoveryCodeAuthenticator::KIND)
                .with_substitute(
                    TextMessageAuthenticator::STEP_KIND,
                    RecoveryCodeAuthenticator::KIND,
                )
                .with_alternative(EmailAuthenticator::CODE_KIND, EmailAuthenticator::CODE_KIND)
                .with_alternative(EmailAuthenticator::LINK_KIND, EmailAuthenticator::LINK_KIND)
                .with_alternative(
                    TextMessageAuthenticator::SIGN_IN_KIND,
                    TextMessageAuthenticator::SIGN_IN_KIND,
                )
        },
        identity.clone(),
        sessions.clone(),
        tenants.clone(),
        digest.clone(),
        Arc::new(SequentialRandom::default()),
        clock.clone(),
    )
    .expect("the built-in flow is valid")
    .with_routing(held);

    let mut contexts = Vec::new();
    for slug in ["acme", "globex"] {
        let created = tenants
            .create(
                CreateTenant {
                    slug: slug.to_owned(),
                    display_name: slug.to_owned(),
                    // Acme accepts registrations; Globex does not.
                    open_registration: slug == "acme",
                    system: false,
                },
                Caller::system(),
            )
            .await
            .expect("tenant");
        contexts.push(TenantContext::assume(created.id()));
    }
    let (acme, globex) = (contexts[0].clone(), contexts[1].clone());

    let ana = identity
        .create(
            &acme,
            CreateUser {
                kind: UserKind::Human,
                identifiers: vec![(IdentifierKind::Email, "ana@example.com".to_owned())],
                profile: Profile::default(),
                confirmed: true,
            },
            Caller::system(),
        )
        .await
        .expect("user")
        .id();
    let password = Secret::from(PASSWORD.to_owned());
    let new = NewPassword {
        password: &password,
        rules: PasswordRules {
            min_length: 12,
            max_length: 128,
            history_depth: 5,
            reject_breached: false,
            refuse_when_unreachable: false,
        },
        own_names: &[],
    };
    credentials
        .set_password(&acme, ana, new, false, Caller::system())
        .await
        .expect("password");

    let factors = hodor_authentication::api::FactorService::new(
        identity.clone(),
        tenants.clone(),
        webauthn_service(units_of_work.clone(), clock.clone()),
        recovery_codes.clone(),
    )
    .with_totp(totp.clone())
    .with_hotp(hotp.clone())
    .with_attempt_guard(guard.clone(), digest.clone());
    let phone_numbers = PhoneNumberService::new(texts, factors.clone());
    let personal_data = hodor_protocol_http::PersonalData {
        identity: identity.clone(),
        groups: hodor_identity::api::GroupService::new(
            units(),
            Arc::new(hodor_identity::testing::InMemoryGroups::default()),
            users.clone(),
            Arc::new(hodor_identity::testing::FixedGroupPolicy(5)),
            clock.clone(),
        ),
        organizations: hodor_identity::api::OrganizationService::new(
            units(),
            Arc::new(hodor_identity::testing::InMemoryOrganizations::default()),
            Arc::new(hodor_identity::testing::InMemoryInvitations::default()),
            users.clone(),
            clock.clone(),
        ),
        factors: factors.clone(),
        sessions: sessions.clone(),
        consents: None,
        federation: None,
        audit: hodor_audit::api::AuditService::new(
            units(),
            Arc::new(hodor_audit::testing::InMemoryAuditLog::default()),
            digest.clone(),
            clock.clone(),
        ),
        clock: clock.clone(),
    };
    let state = InteractionState {
        authentication,
        accounts,
        sessions,
        factors,
        external: None,
        digest,
        clock: clock.clone(),
        front_channel: None,
        attributes: Some(attributes.clone()),
        consents: None,
        personal_data,
        routing: Some(routing.clone()),
        authorizations: Some(authorizations.clone()),
        phone_numbers: Some(phone_numbers),
    };
    let router = public_router_behind(
        Arc::new(Tenants {
            acme: acme.clone(),
            globex: globex.clone(),
        }),
        Router::new().nest("/interaction", interaction_routes(state)),
        Router::new(),
        Limits::default(),
        proxies,
    );
    World {
        router,
        clock,
        totp,
        recovery_codes,
        tenants,
        ana,
        acme,
        attributes,
        messages,
        credentials,
        identity,
        hotp,
        units_of_work,
        routing,
        federation,
        verified,
        applications,
        authorizations,
        globex,
    }
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: serde_json::Value,
}

impl Reply {
    fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|value| value.to_str().expect("ascii").to_owned())
            .collect()
    }

    fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or_default()
    }
}

/// A browser, as far as these tests need one: it keeps cookies and the
/// CSRF token, and sends them back.
#[derive(Default, Clone)]
struct Browser {
    cookies: BTreeMap<String, String>,
    csrf_token: Option<String>,
    origin: Option<&'static str>,
    /// The address of the connection, and the `X-Forwarded-For` it sends.
    connection: Option<(std::net::SocketAddr, String)>,
}

impl Browser {
    fn remember(&mut self, reply: &Reply) {
        for cookie in reply.set_cookies() {
            let pair = cookie.split(';').next().expect("name=value");
            let (name, value) = pair.split_once('=').expect("name=value");
            if cookie.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }
        if let Some(token) = reply.body["csrf_token"].as_str() {
            self.csrf_token = Some(token.to_owned());
        }
    }

    async fn send(
        &mut self,
        world: &World,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, HOST);
        if !self.cookies.is_empty() {
            let cookies: Vec<String> = self
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            request = request.header(header::COOKIE, cookies.join("; "));
        }
        if let Some(token) = &self.csrf_token {
            request = request.header("x-csrf-token", token);
        }
        if let Some(origin) = self.origin {
            request = request.header(header::ORIGIN, origin);
        }
        if let Some((_, forwarded)) = &self.connection {
            request = request.header("x-forwarded-for", forwarded);
        }
        let mut request = match body {
            Some(body) => request
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        }
        .expect("request");
        if let Some((peer, _)) = self.connection {
            request
                .extensions_mut()
                .insert(axum::extract::ConnectInfo(peer));
        }

        let response = world
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        let (parts, body) = response.into_parts();
        let bytes = body.collect().await.expect("body").to_bytes();
        let reply = Reply {
            status: parts.status,
            headers: parts.headers,
            body: serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        };
        self.remember(&reply);
        reply
    }

    async fn start(&mut self, world: &World) -> Reply {
        self.send(
            world,
            Method::POST,
            "/tenants/acme/interaction/sign-in",
            None,
        )
        .await
    }

    async fn identifier(&mut self, world: &World, typed: &str) -> Reply {
        let body = serde_json::json!({ "identifier": typed });
        self.send(
            world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/identifier",
            Some(body),
        )
        .await
    }

    async fn password(&mut self, world: &World, typed: &str) -> Reply {
        let body = serde_json::json!({ "password": typed });
        self.send(
            world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/password",
            Some(body),
        )
        .await
    }

    async fn code(&mut self, world: &World, typed: &str) -> Reply {
        let body = serde_json::json!({ "code": typed });
        self.send(
            world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/totp",
            Some(body),
        )
        .await
    }

    async fn recovery_code(&mut self, world: &World, typed: &str) -> Reply {
        let body = serde_json::json!({ "code": typed });
        self.send(
            world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/recovery_code",
            Some(body),
        )
        .await
    }

    async fn session(&mut self, world: &World, tenant: &str) -> Reply {
        self.send(
            world,
            Method::GET,
            &format!("/tenants/{tenant}/interaction/session"),
            None,
        )
        .await
    }
}

#[tokio::test]
async fn a_person_signs_in_and_the_browser_ends_up_with_a_session() {
    let world = world().await;
    let mut browser = Browser::default();

    let started = browser.start(&world).await;
    assert_eq!(started.status, StatusCode::CREATED);
    assert_eq!(started.body["status"], "pending");
    assert_eq!(started.body["step"], "identifier");

    let next = browser.identifier(&world, "Ana@Example.com").await;
    assert_eq!(
        (next.status, next.body["step"].as_str()),
        (StatusCode::OK, Some("password"))
    );

    let done = browser.password(&world, PASSWORD).await;
    assert_eq!(done.status, StatusCode::OK);
    assert_eq!(done.body, serde_json::json!({ "status": "completed" }));

    let session = browser.session(&world, "acme").await;
    assert_eq!(session.status, StatusCode::OK);
    assert_eq!(session.body["user_id"], world.ana.to_string());
    assert_eq!(session.body["assurance"], "single_factor");
    assert_eq!(session.body["methods"], serde_json::json!(["password"]));
    assert_eq!(session.body["signed_in_at"], "1970-01-01T00:00:00Z");
    assert_eq!(session.body["expires_at"], "1970-01-01T00:30:00Z");
}

#[tokio::test]
async fn the_cookies_have_every_attribute_the_specification_gives_them() {
    let world = world().await;
    let mut browser = Browser::default();

    let started = browser.start(&world).await;
    let cookies = started.set_cookies();
    assert_eq!(cookies.len(), 1);
    let sign_in = &cookies[0];
    assert!(sign_in.starts_with("__Secure-hodor_signin="), "{sign_in}");
    assert!(
        sign_in.ends_with(
            "; Path=/tenants/acme/interaction; Max-Age=600; HttpOnly; Secure; SameSite=Strict"
        ),
        "{sign_in}"
    );

    browser.identifier(&world, "ana@example.com").await;
    let done = browser.password(&world, PASSWORD).await;
    let cookies = done.set_cookies();
    assert_eq!(cookies.len(), 3, "{cookies:?}");
    assert!(cookies[2].starts_with("__Secure-hodor_device="));
    assert!(
        cookies[2]
            .ends_with("; Path=/tenants/acme; Max-Age=7776000; HttpOnly; Secure; SameSite=Lax")
    );
    assert_eq!(
        cookies[0],
        "__Secure-hodor_signin=; Path=/tenants/acme/interaction; Max-Age=0; HttpOnly; Secure; SameSite=Strict",
        "the sign-in cookie is removed"
    );
    let session = &cookies[1];
    assert!(session.starts_with("__Secure-hodor_session="), "{session}");
    // Twelve hours: the tenant's absolute session timeout.
    assert!(
        session.ends_with("; Path=/tenants/acme; Max-Age=43200; HttpOnly; Secure; SameSite=Lax"),
        "{session}"
    );
    let token = session.split(['=', ';']).nth(1).expect("value");
    assert_eq!(token.len(), 64);
}

#[tokio::test]
async fn nothing_about_a_sign_in_but_its_state_reaches_the_page() {
    let world = world().await;
    let mut browser = Browser::default();
    let started = browser.start(&world).await;
    let cookie = browser.cookies["__Secure-hodor_signin"].clone();
    let (transaction_id, secret) = cookie.split_once('.').expect("identifier and secret");

    // The body holds the state and the CSRF token, and neither the
    // identifier of the sign-in nor its secret.
    // Sorted here: a library used only by tests keeps the order of insertion.
    let mut keys: Vec<&String> = started.body.as_object().expect("object").keys().collect();
    keys.sort();
    assert_eq!(keys, ["csrf_token", "status", "step"]);
    let body = started.body.to_string();
    assert!(!body.contains(transaction_id) && !body.contains(secret));
    // The CSRF token is derived from the secret, but is not the secret.
    assert_ne!(started.body["csrf_token"], secret);

    // Sign-in responses are not to be cached.
    assert_eq!(started.headers[header::CACHE_CONTROL], "no-store");
}

#[tokio::test]
async fn a_wrong_password_is_a_normal_answer_and_five_of_them_end_the_sign_in() {
    let world = world().await;
    let mut browser = Browser::default();
    browser.start(&world).await;
    browser.identifier(&world, "ana@example.com").await;

    for attempts_left in (1..=4).rev() {
        let rejected = browser.password(&world, "a wrong guess").await;
        assert_eq!(rejected.status, StatusCode::OK);
        assert_eq!(rejected.body["status"], "rejected");
        assert_eq!(rejected.body["step"], "password");
        assert_eq!(rejected.body["attempts_left"], attempts_left);
        assert!(rejected.set_cookies().is_empty());
    }
    let failed = browser.password(&world, "a wrong guess").await;
    assert_eq!(failed.body, serde_json::json!({ "status": "failed" }));
    assert!(
        failed.set_cookies()[0].contains("Max-Age=0"),
        "the sign-in cookie is removed"
    );
    assert!(!browser.cookies.contains_key("__Secure-hodor_session"));

    // The cookie is gone, so the browser has no sign-in any more.
    let after = browser.password(&world, PASSWORD).await;
    assert_eq!(after.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_request_without_the_right_csrf_token_changes_nothing() {
    let world = world().await;
    let mut browser = Browser::default();
    browser.start(&world).await;
    let token = browser.csrf_token.clone().expect("token");

    for forged in [
        None,
        Some("0".repeat(64)),
        Some(token.to_uppercase()),
        Some(String::new()),
    ] {
        let mut attacker = browser.clone();
        attacker.csrf_token = forged.clone();
        let refused = attacker.identifier(&world, "ana@example.com").await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{forged:?}");
        assert_eq!(refused.code(), "request.csrf_token_invalid");
        let cancel = attacker
            .send(
                &world,
                Method::DELETE,
                "/tenants/acme/interaction/sign-in",
                None,
            )
            .await;
        assert_eq!(cancel.status, StatusCode::FORBIDDEN, "{forged:?}");
    }

    // The sign-in is still waiting for its first step.
    let state = browser
        .send(
            &world,
            Method::GET,
            "/tenants/acme/interaction/sign-in",
            None,
        )
        .await;
    assert_eq!(state.body["step"], "identifier");
}

#[tokio::test]
async fn a_request_that_names_another_origin_is_refused() {
    let world = world().await;
    let mut browser = Browser::default();
    browser.start(&world).await;

    for origin in [
        "https://evil.example",
        "https://auth.example.evil.example",
        "null",
    ] {
        let mut forged = browser.clone();
        forged.origin = Some(origin);
        let refused = forged.identifier(&world, "ana@example.com").await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{origin}");
        assert_eq!(refused.code(), "request.cross_origin");
        let start = forged.start(&world).await;
        assert_eq!(
            start.status,
            StatusCode::FORBIDDEN,
            "starting is refused too: {origin}"
        );
    }

    // The server's own origin is accepted, and reading is never refused.
    browser.origin = Some("https://auth.example");
    assert_eq!(
        browser.identifier(&world, "ana@example.com").await.status,
        StatusCode::OK
    );
    browser.origin = Some("https://evil.example");
    let read = browser
        .send(
            &world,
            Method::GET,
            "/tenants/acme/interaction/sign-in",
            None,
        )
        .await;
    assert_eq!(read.status, StatusCode::OK);
}

#[tokio::test]
async fn a_sign_in_cannot_be_continued_from_another_browser() {
    let world = world().await;
    let mut victim = Browser::default();
    victim.start(&world).await;
    let cookie = victim.cookies["__Secure-hodor_signin"].clone();
    let (transaction_id, secret) = cookie.split_once('.').expect("identifier and secret");

    let mut answers = Vec::new();
    for value in [
        None,
        Some(format!("{transaction_id}.{}", "0".repeat(64))),
        Some(transaction_id.to_owned()),
        Some(format!("not-an-identifier.{secret}")),
        Some("garbage".to_owned()),
    ] {
        let mut other = Browser::default();
        if let Some(value) = &value {
            other
                .cookies
                .insert("__Secure-hodor_signin".to_owned(), value.clone());
        }
        // Even with the victim's CSRF token.
        other.csrf_token = victim.csrf_token.clone();
        let read = other
            .send(
                &world,
                Method::GET,
                "/tenants/acme/interaction/sign-in",
                None,
            )
            .await;
        assert_eq!(read.status, StatusCode::NOT_FOUND, "{value:?}");
        assert_eq!(read.code(), "authentication.transaction_not_found");
        let mut body = read.body.clone();
        body.as_object_mut().expect("object").remove("request_id");
        answers.push(body.to_string());
    }
    assert!(
        answers.windows(2).all(|pair| pair[0] == pair[1]),
        "one answer for all: {answers:?}"
    );
}

#[tokio::test]
async fn the_wrong_step_is_refused_and_a_reload_finds_the_same_place() {
    let world = world().await;
    let mut browser = Browser::default();
    browser.start(&world).await;

    let out_of_order = browser.password(&world, PASSWORD).await;
    assert_eq!(out_of_order.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(out_of_order.code(), "authentication.unexpected_step");

    browser.identifier(&world, "ana@example.com").await;
    let token = browser.csrf_token.clone();
    // The page is reloaded: it lost its token, and asks again.
    browser.csrf_token = None;
    let reloaded = browser
        .send(
            &world,
            Method::GET,
            "/tenants/acme/interaction/sign-in",
            None,
        )
        .await;
    assert_eq!(reloaded.body["status"], "pending");
    assert_eq!(reloaded.body["step"], "password");
    assert_eq!(
        browser.csrf_token, token,
        "the token is the same for the whole sign-in"
    );
    assert_eq!(
        browser.password(&world, PASSWORD).await.body["status"],
        "completed"
    );
}

#[tokio::test]
async fn abandoning_a_sign_in_removes_it() {
    let world = world().await;
    let mut browser = Browser::default();
    browser.start(&world).await;

    let cancelled = browser
        .send(
            &world,
            Method::DELETE,
            "/tenants/acme/interaction/sign-in",
            None,
        )
        .await;
    assert_eq!(cancelled.status, StatusCode::NO_CONTENT);
    assert!(cancelled.set_cookies()[0].contains("Max-Age=0"));
    assert!(browser.cookies.is_empty());

    let gone = browser
        .send(
            &world,
            Method::GET,
            "/tenants/acme/interaction/sign-in",
            None,
        )
        .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn too_many_attempts_are_answered_with_how_long_to_wait() {
    let world = world().await;
    // Five wrong passwords, each in its own sign-in so that the limit that
    // is reached is the identifier's, not the transaction's.
    for _ in 0..5 {
        let mut browser = Browser::default();
        browser.start(&world).await;
        browser.identifier(&world, "ana@example.com").await;
        assert_eq!(
            browser.password(&world, "a wrong guess").await.body["status"],
            "rejected"
        );
    }

    let mut browser = Browser::default();
    browser.start(&world).await;
    browser.identifier(&world, "ana@example.com").await;
    let limited = browser.password(&world, PASSWORD).await;

    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.code(), "authentication.too_many_attempts");
    assert_eq!(limited.headers[header::RETRY_AFTER], "60");
    assert!(limited.set_cookies().is_empty(), "no session");
}

#[tokio::test]
async fn without_a_valid_session_there_is_one_answer() {
    let world = world().await;
    let mut signed_in = Browser::default();
    signed_in.start(&world).await;
    signed_in.identifier(&world, "ana@example.com").await;
    signed_in.password(&world, PASSWORD).await;
    let token = signed_in.cookies["__Secure-hodor_session"].clone();

    let mut answers = Vec::new();
    let mut ask = async |cookie: Option<String>, tenant: &str| {
        let mut browser = Browser::default();
        if let Some(cookie) = cookie {
            browser
                .cookies
                .insert("__Secure-hodor_session".to_owned(), cookie);
        }
        let reply = browser.session(&world, tenant).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.code(), "session.not_authenticated");
        let mut body = reply.body;
        body.as_object_mut().expect("object").remove("request_id");
        answers.push(body.to_string());
    };
    ask(None, "acme").await;
    ask(Some("garbage".to_owned()), "acme").await;
    ask(Some("f".repeat(64)), "acme").await;
    // A session of one tenant is nobody's session in another.
    ask(Some(token.clone()), "globex").await;

    // After the idle timeout the real token is not accepted either.
    world.clock.advance(Duration::minutes(30));
    ask(Some(token), "acme").await;
    assert!(
        answers.windows(2).all(|pair| pair[0] == pair[1]),
        "{answers:?}"
    );
}

#[tokio::test]
async fn a_body_of_the_wrong_shape_is_refused_before_anything_happens() {
    let world = world().await;
    let mut browser = Browser::default();
    browser.start(&world).await;

    let wrong_field = browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/identifier",
            Some(serde_json::json!({ "username": "ana" })),
        )
        .await;
    assert_eq!(wrong_field.status, StatusCode::UNPROCESSABLE_ENTITY);
    let not_json = browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/identifier",
            None,
        )
        .await;
    assert_eq!(not_json.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let state = browser
        .send(
            &world,
            Method::GET,
            "/tenants/acme/interaction/sign-in",
            None,
        )
        .await;
    assert_eq!(state.body["step"], "identifier", "nothing advanced");
}

impl Browser {
    async fn post(&mut self, world: &World, path: &str, body: serde_json::Value) -> Reply {
        self.send(
            world,
            Method::POST,
            &format!("/tenants/acme/interaction/{path}"),
            Some(body),
        )
        .await
    }

    /// Signs in from the first step and says whether it completed.
    async fn signs_in(&mut self, world: &World, email: &str, password: &str) -> bool {
        self.start(world).await;
        self.identifier(world, email).await;
        self.password(world, password).await.body["status"] == "completed"
    }
}

#[tokio::test]
async fn a_person_registers_through_their_mailbox_and_then_signs_in() {
    let world = world().await;
    let mut browser = Browser::default();

    let asked = browser
        .post(
            &world,
            "registration",
            serde_json::json!({ "email": "bia@example.com", "locale": "pt-BR" }),
        )
        .await;
    assert_eq!(asked.status, StatusCode::ACCEPTED);
    assert_eq!(asked.body, serde_json::json!({ "status": "accepted" }));
    assert!(asked.set_cookies().is_empty());

    let finished = browser
        .post(
            &world,
            "registration/complete",
            serde_json::json!({
                "token": world.newest_token(),
                "password": "a long passphrase for bia",
                "display_name": "Bia"
            }),
        )
        .await;
    // Finishing signs the person in, with the password just set.
    assert_eq!(finished.status, StatusCode::OK);
    assert_eq!(finished.body, serde_json::json!({ "status": "completed" }));
    assert!(finished.set_cookies().iter().any(
        |cookie| cookie.starts_with("__Secure-hodor_session=") && !cookie.contains("Max-Age=0")
    ));
    let session = browser.session(&world, "acme").await;
    assert_eq!(session.status, StatusCode::OK);
    assert_eq!(session.body["methods"], serde_json::json!(["password"]));

    assert!(
        browser
            .signs_in(&world, "bia@example.com", "a long passphrase for bia")
            .await
    );
}

#[tokio::test]
async fn asking_answers_the_same_whoever_the_address_belongs_to() {
    let world = world().await;
    let mut answers = Vec::new();
    for path in ["registration", "recovery"] {
        for email in ["ana@example.com", "nobody@example.com", "not an address"] {
            let reply = Browser::default()
                .post(&world, path, serde_json::json!({ "email": email }))
                .await;
            answers.push((reply.status, reply.body.to_string()));
        }
    }

    assert!(
        answers
            .iter()
            .all(|answer| *answer == (StatusCode::ACCEPTED, r#"{"status":"accepted"}"#.to_owned())),
        "{answers:?}"
    );
    // What differs is what reached the mailboxes: a note to the address
    // that has an account, a link to the one that has none, then a
    // recovery link to the one that has an account.
    assert_eq!(
        world.templates(),
        [
            "already_registered",
            "email_verification",
            "password_recovery"
        ]
    );
}

#[tokio::test]
async fn a_person_recovers_a_password_and_every_session_ends() {
    let world = world().await;
    let mut signed_in = Browser::default();
    assert!(
        signed_in
            .signs_in(&world, "ana@example.com", PASSWORD)
            .await
    );
    assert_eq!(
        signed_in.session(&world, "acme").await.status,
        StatusCode::OK
    );

    let mut browser = Browser::default();
    let asked = browser
        .post(
            &world,
            "recovery",
            serde_json::json!({ "email": "ana@example.com" }),
        )
        .await;
    assert_eq!(asked.status, StatusCode::ACCEPTED);
    let token = world.newest_token();

    // A password that is not acceptable is refused and the link stays good.
    let refused = browser
        .post(
            &world,
            "recovery/complete",
            serde_json::json!({ "token": token, "password": "short" }),
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);

    let reset = browser
        .post(
            &world,
            "recovery/complete",
            serde_json::json!({ "token": token, "password": "a different long passphrase" }),
        )
        .await;
    assert_eq!(reset.status, StatusCode::OK);
    assert_eq!(reset.body, serde_json::json!({ "status": "completed" }));
    // This browser is signed in anew, after every session ended.
    assert_eq!(browser.session(&world, "acme").await.status, StatusCode::OK);

    // The browser that was signed in no longer is.
    assert_eq!(
        signed_in.session(&world, "acme").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert!(
        !Browser::default()
            .signs_in(&world, "ana@example.com", PASSWORD)
            .await
    );
    assert!(
        Browser::default()
            .signs_in(&world, "ana@example.com", "a different long passphrase")
            .await
    );
    assert_eq!(world.templates().last(), Some(&"password_changed"));

    // The link worked once.
    let again = browser
        .post(
            &world,
            "recovery/complete",
            serde_json::json!({ "token": token, "password": "yet another long passphrase" }),
        )
        .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    assert_eq!(again.code(), "authentication.verification_token_invalid");
}

#[tokio::test]
async fn a_recovery_never_passes_the_second_factor() {
    use hodor_kernel::Clock as _;
    let world = world().await;
    let enrollment = world
        .totp
        .begin_enrollment(&world.acme, world.ana, "Acme", "ana@example.com")
        .await
        .expect("begin");
    let secret = base32_secret(enrollment.secret());
    let phone = || totp_code_at(&FakeHmacSha1, &secret, world.clock.now());
    world
        .totp
        .confirm_enrollment(
            &world.acme,
            world.ana,
            &Secret::from(phone()),
            Caller::system(),
        )
        .await
        .expect("confirm");
    world.clock.advance(Duration::seconds(STEP_SECONDS));

    let mut browser = Browser::default();
    browser
        .post(
            &world,
            "recovery",
            serde_json::json!({ "email": "ana@example.com" }),
        )
        .await;
    let reset = browser
        .post(
            &world,
            "recovery/complete",
            serde_json::json!({
                "token": world.newest_token(),
                "password": "a different long passphrase"
            }),
        )
        .await;
    assert_eq!(reset.status, StatusCode::OK);
    assert_eq!(reset.body["status"], "pending", "{}", reset.body);
    assert_eq!(reset.body["step"], "totp");
    assert!(reset.body["csrf_token"].is_string());
    assert_eq!(
        browser.session(&world, "acme").await.status,
        StatusCode::UNAUTHORIZED,
        "the mailbox alone signs nobody in"
    );
    let wrong = browser.code(&world, "000000").await;
    assert_eq!(wrong.body["status"], "rejected");
    let done = browser.code(&world, &phone()).await;
    assert_eq!(done.body, serde_json::json!({ "status": "completed" }));
    let session = browser.session(&world, "acme").await;
    assert_eq!(
        session.body["methods"],
        serde_json::json!(["password", "totp"])
    );
}

#[tokio::test]
async fn a_token_that_is_not_good_is_refused_in_one_way() {
    let world = world().await;
    for path in ["registration/complete", "recovery/complete"] {
        for token in ["", "abc", &"0".repeat(64)] {
            let reply = Browser::default()
                .post(
                    &world,
                    path,
                    serde_json::json!({ "token": token, "password": "a long enough passphrase" }),
                )
                .await;
            assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path} {token}");
            assert_eq!(reply.code(), "authentication.verification_token_invalid");
        }
    }
}

#[tokio::test]
async fn a_tenant_that_does_not_accept_registrations_says_so() {
    let world = world().await;
    let reply = Browser::default()
        .send(
            &world,
            Method::POST,
            "/tenants/globex/interaction/registration",
            Some(serde_json::json!({ "email": "bia@example.com" })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(reply.code(), "authentication.registration_closed");
}

#[tokio::test]
async fn asking_too_often_is_answered_with_how_long_to_wait() {
    let world = world().await;
    let mut last = None;
    for _ in 0..6 {
        last = Some(
            Browser::default()
                .post(
                    &world,
                    "recovery",
                    serde_json::json!({ "email": "ana@example.com" }),
                )
                .await,
        );
    }
    let last = last.expect("a reply");
    assert_eq!(last.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(last.code(), "authentication.too_many_attempts");
    assert!(last.headers.contains_key(header::RETRY_AFTER));
    assert_eq!(world.templates().len(), 5);
}

#[tokio::test]
async fn behind_a_trusted_proxy_each_client_has_a_limit_of_its_own() {
    let world = world_behind(TrustedProxies::new(
        parse_ranges("10.0.0.0/8").expect("ranges"),
        ForwardedHeader::XForwardedFor,
    ))
    .await;
    let proxy: std::net::SocketAddr = "10.0.0.1:4000".parse().expect("an address");
    let from = |client: &str| Browser {
        connection: Some((proxy, client.to_owned())),
        ..Browser::default()
    };

    // One client asks about many addresses until it is limited. Each
    // address is asked about once, so the limit reached is the client's.
    let mut asked = 0;
    let limited = loop {
        asked += 1;
        assert!(asked <= 200, "the client was never limited");
        let reply = from("203.0.113.7")
            .post(
                &world,
                "recovery",
                serde_json::json!({ "email": format!("person{asked}@example.com") }),
            )
            .await;
        if reply.status == StatusCode::TOO_MANY_REQUESTS {
            break reply;
        }
    };
    assert_eq!(limited.code(), "authentication.too_many_attempts");

    // A client behind the same proxy is not limited.
    let other = from("203.0.113.8")
        .post(
            &world,
            "recovery",
            serde_json::json!({ "email": "someone@example.com" }),
        )
        .await;
    assert_ne!(other.status, StatusCode::TOO_MANY_REQUESTS);

    // The limited client stays limited, whatever it writes at the start of
    // its own header.
    let forged = from("198.51.100.1, 203.0.113.7")
        .post(
            &world,
            "recovery",
            serde_json::json!({ "email": "another@example.com" }),
        )
        .await;
    assert_eq!(forged.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn account_requests_from_another_site_or_of_the_wrong_shape_are_refused() {
    let world = world().await;
    let mut elsewhere = Browser {
        origin: Some("https://evil.example"),
        ..Browser::default()
    };
    let forged = elsewhere
        .post(
            &world,
            "recovery",
            serde_json::json!({ "email": "ana@example.com" }),
        )
        .await;
    assert_eq!(forged.status, StatusCode::FORBIDDEN);
    assert_eq!(forged.code(), "request.cross_origin");

    let malformed = Browser::default()
        .post(&world, "registration", serde_json::json!({ "mail": "x" }))
        .await;
    assert!(malformed.status.is_client_error());
    assert!(world.templates().is_empty());
}

impl Browser {
    /// Asks who is signed in, which also hands the browser the CSRF token
    /// of its session.
    async fn whoami(&mut self, world: &World) -> Reply {
        self.session(world, "acme").await
    }

    async fn delete(&mut self, world: &World, path: &str) -> Reply {
        self.send(
            world,
            Method::DELETE,
            &format!("/tenants/acme/interaction/{path}"),
            None,
        )
        .await
    }

    async fn listed(&mut self, world: &World) -> Vec<serde_json::Value> {
        let reply = self
            .send(
                world,
                Method::GET,
                "/tenants/acme/interaction/sessions",
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        reply.body["sessions"].as_array().expect("sessions").clone()
    }
}

/// A browser signed in as Ana, holding the CSRF token of its session.
#[tokio::test]
async fn recognition_requires_a_separate_cookie_and_trust_requires_recent_multiple_factors() {
    let world = world().await;
    let mut browser = signed_in_browser(&world).await;
    let path = "/tenants/acme/interaction/devices";
    let list = browser.send(&world, Method::GET, path, None).await;
    let device = &list.body["items"][0];
    assert_eq!(device["current"], true, "{device}");
    assert!(device["trusted_until"].is_null());
    assert!(device.get("secret_hash").is_none());
    let mut other = browser.clone();
    other.cookies.remove("__Secure-hodor_device");
    assert_eq!(
        other.send(&world, Method::GET, path, None).await.body["items"][0]["current"],
        false
    );
    let refused = browser
        .send(&world, Method::PUT, &format!("{path}/current/trust"), None)
        .await;
    assert_eq!(refused.code(), "session.device_proof_required");
    let id = device["id"].as_str().expect("id");
    let route = format!("devices/{id}");
    assert_eq!(
        browser.delete(&world, &route).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        browser.delete(&world, &route).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        browser.send(&world, Method::GET, path, None).await.body["items"],
        serde_json::json!([])
    );
}

async fn signed_in_browser(world: &World) -> Browser {
    let mut browser = Browser::default();
    assert!(browser.signs_in(world, "ana@example.com", PASSWORD).await);
    assert_eq!(browser.whoami(world).await.status, StatusCode::OK);
    browser
}

#[tokio::test]
async fn signing_out_ends_the_session_on_the_server_and_removes_the_cookie() {
    let world = world().await;
    let mut browser = signed_in_browser(&world).await;
    // A copy of the cookie made before signing out, as a thief would hold.
    let mut copy = browser.clone();

    let reply = browser.delete(&world, "session").await;

    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let cleared = reply.set_cookies();
    assert_eq!(cleared.len(), 1);
    assert!(
        cleared[0].starts_with("__Secure-hodor_session=;"),
        "{cleared:?}"
    );
    assert!(cleared[0].contains("Max-Age=0") && cleared[0].contains("Path=/tenants/acme"));
    assert!(!browser.cookies.contains_key("__Secure-hodor_session"));
    // The session is over, not merely forgotten: the copy stops working.
    let after = copy.whoami(&world).await;
    assert_eq!(after.status, StatusCode::UNAUTHORIZED);
    assert_eq!(after.code(), "session.not_authenticated");
}

#[tokio::test]
async fn signing_out_ends_one_session_and_leaves_the_others() {
    let world = world().await;
    let mut laptop = signed_in_browser(&world).await;
    let mut phone = signed_in_browser(&world).await;

    assert_eq!(
        laptop.delete(&world, "session").await.status,
        StatusCode::NO_CONTENT
    );

    assert_eq!(phone.whoami(&world).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_person_sees_their_own_sessions_and_which_one_is_this() {
    let world = world().await;
    let mut laptop = signed_in_browser(&world).await;
    world.clock.advance(Duration::minutes(5));
    let mut phone = signed_in_browser(&world).await;

    let history = phone
        .send(
            &world,
            Method::GET,
            "/tenants/acme/interaction/sign-ins",
            None,
        )
        .await;
    assert_eq!(history.status, StatusCode::OK);
    let entries = history.body["items"].as_array().expect("sign-ins");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["outcome"], "signed_in");
    assert!(entries[0].get("token_hash").is_none());
    let listed = phone.listed(&world).await;
    assert_eq!(entries[0]["session_id"], listed[0]["session_id"]);

    assert_eq!(listed.len(), 2);
    // Newest first, and only the asking browser's is marked current.
    assert_eq!(listed[0]["current"], true);
    assert_eq!(listed[1]["current"], false);
    assert_eq!(
        listed[1]["session_id"],
        laptop.whoami(&world).await.body["session_id"]
    );
    for session in &listed {
        for field in ["started_at", "last_activity_at", "expires_at"] {
            assert!(session[field].is_string(), "{field}");
        }
        // Both started at the installation's address, on no tenant's host.
        assert!(session.as_object().expect("a session").contains_key("host"));
        assert_eq!(session["host"], serde_json::Value::Null);
    }
    // No token, of this session or of the other, is in the list.
    let shown = serde_json::Value::Array(listed).to_string();
    for browser in [&laptop, &phone] {
        assert!(!shown.contains(&browser.cookies["__Secure-hodor_session"]));
    }
}

#[tokio::test]
async fn a_person_ends_another_of_their_sessions_and_it_stops_working() {
    let world = world().await;
    let mut laptop = signed_in_browser(&world).await;
    let mut phone = signed_in_browser(&world).await;
    let phone_session = phone.whoami(&world).await.body["session_id"]
        .as_str()
        .expect("identifier")
        .to_owned();

    let reply = laptop
        .delete(&world, &format!("sessions/{phone_session}"))
        .await;

    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(reply.set_cookies().is_empty(), "the laptop stays signed in");
    assert_eq!(phone.whoami(&world).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(laptop.whoami(&world).await.status, StatusCode::OK);
    assert_eq!(laptop.listed(&world).await.len(), 1);

    // Ending it again, ending one that never existed and ending something
    // that is not an identifier are answered alike.
    for target in [
        phone_session.as_str(),
        "0193f1c9-0000-7000-8000-000000000000",
        "not-an-identifier",
    ] {
        let reply = laptop.delete(&world, &format!("sessions/{target}")).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{target}");
        assert_eq!(reply.code(), "session.not_found");
    }
}

#[tokio::test]
async fn ending_the_current_session_by_its_identifier_is_signing_out() {
    let world = world().await;
    let mut browser = signed_in_browser(&world).await;
    let current = browser.whoami(&world).await.body["session_id"]
        .as_str()
        .expect("identifier")
        .to_owned();
    let mut copy = browser.clone();

    let reply = browser.delete(&world, &format!("sessions/{current}")).await;

    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert_eq!(reply.set_cookies().len(), 1);
    assert_eq!(copy.whoami(&world).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_person_ends_every_session_but_this_one() {
    let world = world().await;
    let mut phone = signed_in_browser(&world).await;
    let mut tablet = signed_in_browser(&world).await;
    let mut laptop = signed_in_browser(&world).await;

    let reply = laptop.delete(&world, "sessions").await;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body, serde_json::json!({ "ended": 2 }));
    assert_eq!(phone.whoami(&world).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(tablet.whoami(&world).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(laptop.whoami(&world).await.status, StatusCode::OK);
}

#[tokio::test]
async fn one_person_cannot_end_or_see_the_sessions_of_another() {
    let world = world().await;
    let mut ana = signed_in_browser(&world).await;
    let ana_session = ana.whoami(&world).await.body["session_id"]
        .as_str()
        .expect("identifier")
        .to_owned();
    // Another person of the same tenant, registered through their mailbox.
    let mut bia = Browser::default();
    bia.post(
        &world,
        "registration",
        serde_json::json!({ "email": "bia@example.com" }),
    )
    .await;
    bia.post(
        &world,
        "registration/complete",
        serde_json::json!({ "token": world.newest_token(), "password": "a long passphrase for bia" }),
    )
    .await;
    let mut bia = Browser::default();
    assert!(
        bia.signs_in(&world, "bia@example.com", "a long passphrase for bia")
            .await
    );
    bia.whoami(&world).await;

    // Hers: the one registering started, and this one.
    let listed = bia.listed(&world).await;
    assert_eq!(listed.len(), 2);
    assert!(
        listed
            .iter()
            .all(|session| session["session_id"] != ana_session.as_str())
    );

    let reply = bia.delete(&world, &format!("sessions/{ana_session}")).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(reply.code(), "session.not_found");
    bia.delete(&world, "sessions").await;
    assert_eq!(ana.whoami(&world).await.status, StatusCode::OK);
}

#[tokio::test]
async fn changing_requests_need_the_session_csrf_token_and_the_same_origin() {
    let world = world().await;
    let mut browser = signed_in_browser(&world).await;
    let second = signed_in_browser(&world).await;

    for path in [
        "session",
        "sessions",
        "sessions/0193f1c9-0000-7000-8000-000000000000",
    ] {
        // Without the token, and with the token of another session.
        for token in [None, second.csrf_token.clone()] {
            let mut forged = browser.clone();
            forged.csrf_token = token;
            let reply = forged.delete(&world, path).await;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path}");
            assert_eq!(reply.code(), "request.csrf_token_invalid");
        }
        let mut elsewhere = browser.clone();
        elsewhere.origin = Some("https://evil.example");
        let reply = elsewhere.delete(&world, path).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(reply.code(), "request.cross_origin");
    }

    // Nothing was ended.
    assert_eq!(browser.listed(&world).await.len(), 2);
}

#[tokio::test]
async fn a_person_reads_and_replaces_their_own_profile() {
    let world = world().await;
    let mut browser = signed_in_browser(&world).await;
    let read = browser
        .send(
            &world,
            Method::GET,
            "/tenants/acme/interaction/profile",
            None,
        )
        .await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.body["claims"]["phone_number_verified"], false);

    let replaced = browser
        .send(
            &world,
            Method::PUT,
            "/tenants/acme/interaction/profile",
            Some(serde_json::json!({
            "display_name": "Ana Lima",
            "claims": {
                "given_name": "Ana",
                "phone_number": "+351 912 345 678",
                "phone_number_verified": true,
                "address": { "locality": "Lisboa", "country": "PT" },
            },
            })),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.body);
    assert_eq!(replaced.body["display_name"], "Ana Lima");
    assert_eq!(replaced.body["claims"]["phone_number"], "+351912345678");
    assert_eq!(
        replaced.body["claims"]["phone_number_verified"], false,
        "a person cannot vouch for their own number"
    );
    assert_eq!(replaced.body["claims"]["address"]["locality"], "Lisboa");
    let again = browser
        .send(
            &world,
            Method::GET,
            "/tenants/acme/interaction/profile",
            None,
        )
        .await;
    assert_eq!(again.body, replaced.body);

    let broken = browser
        .send(
            &world,
            Method::PUT,
            "/tenants/acme/interaction/profile",
            Some(serde_json::json!({ "claims": { "website": "not an address" } })),
        )
        .await;
    assert_eq!(broken.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(broken.code(), "identity.claim_invalid");

    // A change needs the session's CSRF token.
    let mut forged = browser.clone();
    forged.csrf_token = None;
    let refused = forged
        .send(
            &world,
            Method::PUT,
            "/tenants/acme/interaction/profile",
            Some(serde_json::json!({ "display_name": "Mallory" })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.code(), "request.csrf_token_invalid");
}

#[tokio::test]
async fn a_person_changes_only_the_attributes_they_may_edit() {
    use hodor_identity::api::{AttributeChange, AttributeSettings, AttributeType, Editor};
    let world = world().await;
    for (name, kind, editable_by) in [
        ("department", AttributeType::text(), Editor::Administrators),
        (
            "badge_number",
            AttributeType::Integer {
                minimum: Some(1),
                maximum: None,
            },
            Editor::Person,
        ),
        ("pronouns", AttributeType::text(), Editor::Person),
    ] {
        world
            .attributes
            .define(
                &world.acme,
                name,
                AttributeSettings {
                    editable_by,
                    scim_attribute: (name == "department").then(|| "department".to_owned()),
                    ..AttributeSettings::of(kind)
                },
                Caller::system(),
            )
            .await
            .expect("defined");
    }
    world
        .attributes
        .change(
            &world.acme,
            world.ana,
            AttributeChange::Administrator(
                [("department".to_owned(), serde_json::json!("Sales"))]
                    .into_iter()
                    .collect(),
            ),
            Caller::system(),
        )
        .await
        .expect("set");
    let mut browser = signed_in_browser(&world).await;
    let read = browser
        .send(
            &world,
            Method::GET,
            "/tenants/acme/interaction/attributes",
            None,
        )
        .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    assert_eq!(
        read.body["attributes"][0],
        serde_json::json!({
            "name": "badge_number", "display_name": "badge_number", "type": "integer",
            "minimum": 1, "required": false, "editable": true, "value": null
        })
    );
    assert_eq!(read.body["attributes"][1]["editable"], false);
    assert_eq!(read.body["attributes"][1]["value"], "Sales");
    assert!(
        !read.body.to_string().contains("scim"),
        "the SCIM attribute is not shown"
    );

    let refused = browser
        .send(
            &world,
            Method::PUT,
            "/tenants/acme/interaction/attributes",
            Some(serde_json::json!({ "attributes": { "department": "Support", "pronouns": "she/her" } })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "identity.attribute_not_editable");
    assert!(
        refused.body["detail"]
            .as_str()
            .is_some_and(|detail| detail.starts_with("department ")),
        "{}",
        refused.body
    );
    let broken = browser
        .send(
            &world,
            Method::PUT,
            "/tenants/acme/interaction/attributes",
            Some(serde_json::json!({ "attributes": { "badge_number": 0 } })),
        )
        .await;
    assert_eq!(broken.code(), "identity.attribute_invalid");

    let changed = browser
        .send(
            &world,
            Method::PUT,
            "/tenants/acme/interaction/attributes",
            Some(
                serde_json::json!({ "attributes": { "pronouns": "she/her", "badge_number": 12 } }),
            ),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.body);
    let values: Vec<&serde_json::Value> = changed.body["attributes"]
        .as_array()
        .expect("attributes")
        .iter()
        .map(|attribute| &attribute["value"])
        .collect();
    assert_eq!(
        values,
        [
            &serde_json::json!(12),
            &serde_json::json!("Sales"),
            &serde_json::json!("she/her")
        ]
    );

    // A change needs the session's CSRF token.
    let mut forged = browser.clone();
    forged.csrf_token = None;
    let forged = forged
        .send(
            &world,
            Method::PUT,
            "/tenants/acme/interaction/attributes",
            Some(serde_json::json!({ "attributes": {} })),
        )
        .await;
    assert_eq!(forged.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_routes_of_a_signed_in_person_refuse_everyone_else_in_one_way() {
    let world = world().await;
    let mut nobody = Browser::default();
    for (method, path) in [
        (Method::GET, "session"),
        (Method::DELETE, "session"),
        (Method::GET, "sessions"),
        (Method::DELETE, "sessions"),
        (Method::GET, "profile"),
        (Method::PUT, "profile"),
        (Method::GET, "attributes"),
        (Method::PUT, "attributes"),
        (
            Method::DELETE,
            "sessions/0193f1c9-0000-7000-8000-000000000000",
        ),
    ] {
        let reply = nobody
            .send(
                &world,
                method.clone(),
                &format!("/tenants/acme/interaction/{path}"),
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{method} {path}");
        assert_eq!(reply.code(), "session.not_authenticated");
    }
}

#[tokio::test]
async fn a_person_with_an_authenticator_application_gives_a_code_after_the_password() {
    use hodor_kernel::Clock as _;
    let world = world().await;
    let enrollment = world
        .totp
        .begin_enrollment(&world.acme, world.ana, "Acme", "ana@example.com")
        .await
        .expect("begin");
    let secret = base32_secret(enrollment.secret());
    let phone = || totp_code_at(&FakeHmacSha1, &secret, world.clock.now());
    world
        .totp
        .confirm_enrollment(
            &world.acme,
            world.ana,
            &Secret::from(phone()),
            Caller::system(),
        )
        .await
        .expect("confirm");
    world.clock.advance(Duration::seconds(STEP_SECONDS));

    let mut browser = Browser::default();
    browser.start(&world).await;
    browser.identifier(&world, "ana@example.com").await;
    let after_password = browser.password(&world, PASSWORD).await;
    assert_eq!(
        (
            after_password.body["status"].as_str(),
            after_password.body["step"].as_str()
        ),
        (Some("pending"), Some("totp"))
    );
    assert_eq!(
        browser.session(&world, "acme").await.status,
        StatusCode::UNAUTHORIZED
    );

    let wrong = browser.code(&world, "000000").await;
    assert_eq!(
        (
            wrong.status,
            wrong.body["status"].as_str(),
            wrong.body["step"].as_str()
        ),
        (StatusCode::OK, Some("rejected"), Some("totp"))
    );
    assert_eq!(wrong.body["attempts_left"], 4);

    let done = browser.code(&world, &phone()).await;
    assert_eq!(done.body, serde_json::json!({ "status": "completed" }));
    let session = browser.session(&world, "acme").await;
    assert_eq!(session.body["assurance"], "multi_factor");
    assert_eq!(
        session.body["methods"],
        serde_json::json!(["password", "totp"])
    );
}

#[tokio::test]
async fn a_person_who_lost_their_application_gives_a_recovery_code_once() {
    use hodor_kernel::Clock as _;
    let world = world().await;
    let enrollment = world
        .totp
        .begin_enrollment(&world.acme, world.ana, "Acme", "ana@example.com")
        .await
        .expect("begin");
    let secret = base32_secret(enrollment.secret());
    let code = totp_code_at(&FakeHmacSha1, &secret, world.clock.now());
    world
        .totp
        .confirm_enrollment(
            &world.acme,
            world.ana,
            &Secret::from(code),
            Caller::system(),
        )
        .await
        .expect("confirm");
    let codes = world
        .recovery_codes
        .generate(&world.acme, world.ana, Caller::system())
        .await
        .expect("generate");
    let written_down = codes.codes().next().expect("a code").to_owned();

    let mut browser = Browser::default();
    browser.start(&world).await;
    browser.identifier(&world, "ana@example.com").await;
    let after_password = browser.password(&world, PASSWORD).await;
    assert_eq!(after_password.body["step"], "totp");

    let wrong = browser.recovery_code(&world, "AAAA-AAAA-AAAA-AAAA").await;
    assert_eq!(
        (
            wrong.status,
            wrong.body["status"].as_str(),
            wrong.body["step"].as_str()
        ),
        (StatusCode::OK, Some("rejected"), Some("totp")),
        "a rejected substitute leaves the sign-in waiting for the step"
    );

    let typed = written_down.to_lowercase().replace('-', " ");
    let done = browser.recovery_code(&world, &typed).await;
    assert_eq!(done.body, serde_json::json!({ "status": "completed" }));
    let session = browser.session(&world, "acme").await;
    assert_eq!(session.body["assurance"], "multi_factor");
    assert_eq!(
        session.body["methods"],
        serde_json::json!(["password", "recovery_code"])
    );

    let mut again = Browser::default();
    again.start(&world).await;
    again.identifier(&world, "ana@example.com").await;
    again.password(&world, PASSWORD).await;
    let reused = again.recovery_code(&world, &written_down).await;
    assert_eq!(
        (reused.status, reused.body["status"].as_str()),
        (StatusCode::OK, Some("rejected")),
        "a recovery code is good for one sign-in"
    );
}

#[tokio::test]
async fn a_recovery_code_is_the_wrong_step_where_no_second_factor_is_asked() {
    let world = world().await;
    let mut browser = Browser::default();
    browser.start(&world).await;
    browser.identifier(&world, "ana@example.com").await;
    let early = browser.recovery_code(&world, "AAAA-AAAA-AAAA-AAAA").await;
    assert_eq!(early.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(early.code(), "authentication.unexpected_step");
}

#[tokio::test]
async fn a_code_sent_before_the_password_is_the_wrong_step() {
    let world = world().await;
    let mut browser = Browser::default();
    browser.start(&world).await;
    browser.identifier(&world, "ana@example.com").await;
    let early = browser.code(&world, "123456").await;
    assert_eq!(
        (early.status, early.code()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            "authentication.unexpected_step"
        )
    );
}

/// The WebAuthn use cases on the in-memory store, with real cryptography.
fn webauthn_service(
    units_of_work: InMemoryUnitOfWorkFactory,
    clock: Arc<FixedClock>,
) -> hodor_credential::api::WebAuthnService {
    hodor_credential::api::WebAuthnService::new(
        Arc::new(units_of_work),
        Arc::new(hodor_credential::testing::InMemoryWebAuthn::default()),
        hodor_credential::api::RelyingParty::from_public_address("https://auth.example")
            .expect("valid"),
        Arc::new(hodor_adapters_crypto::Sha256Digest),
        Arc::new(hodor_adapters_crypto::AwsLcVerifier),
        Arc::new(hodor_adapters_crypto::OsRandom),
        clock,
    )
}

impl Browser {
    async fn factors(&mut self, world: &World) -> Reply {
        self.send(
            world,
            Method::GET,
            "/tenants/acme/interaction/factors",
            None,
        )
        .await
    }

    async fn factor(&mut self, world: &World, method: Method, path: &str) -> Reply {
        self.send(
            world,
            method,
            &format!("/tenants/acme/interaction/factors/{path}"),
            None,
        )
        .await
    }

    /// Sets up an authenticator application through the routes, as the
    /// security page does, and answers the confirmation and the secret.
    async fn set_up_application(&mut self, world: &World) -> (Reply, Vec<u8>) {
        use hodor_kernel::Clock as _;
        let begun = self
            .factor(world, Method::POST, "authenticator-application")
            .await;
        assert_eq!(begun.status, StatusCode::CREATED, "{}", begun.body);
        let secret = base32_secret(begun.body["secret"].as_str().expect("secret"));
        assert!(
            begun.body["uri"]
                .as_str()
                .expect("uri")
                .starts_with("otpauth://totp/acme:ana%40example.com?secret="),
            "{}",
            begun.body
        );
        let code = totp_code_at(&FakeHmacSha1, &secret, world.clock.now());
        let confirmed = self
            .send(
                world,
                Method::POST,
                "/tenants/acme/interaction/factors/authenticator-application/confirmation",
                Some(serde_json::json!({ "code": code })),
            )
            .await;
        world.clock.advance(Duration::seconds(STEP_SECONDS));
        (confirmed, secret)
    }
}

#[tokio::test]
async fn a_person_sets_up_an_authenticator_application_and_keeps_the_recovery_codes() {
    use hodor_kernel::Clock as _;
    let world = world().await;
    let mut browser = signed_in_browser(&world).await;
    let before = browser.factors(&world).await;
    assert_eq!(before.status, StatusCode::OK);
    assert_eq!(before.body["authenticator_application"]["in_use"], false);
    assert_eq!(before.body["keys"], serde_json::json!([]));
    assert_eq!(before.body["recovery_codes"]["remaining"], 0);
    assert_eq!(before.body["second_factor_required"], false);
    assert!(before.body["recent_sign_in_until"].is_string());

    let (confirmed, secret) = browser.set_up_application(&world).await;
    assert_eq!(confirmed.status, StatusCode::OK, "{}", confirmed.body);
    let codes = confirmed.body["recovery_codes"].as_array().expect("codes");
    assert_eq!(codes.len(), 10);
    let after = browser.factors(&world).await;
    assert_eq!(after.body["authenticator_application"]["in_use"], true);
    assert_eq!(after.body["recovery_codes"]["remaining"], 10);

    // A new set replaces the old one, and is shown once.
    let again = browser.factor(&world, Method::POST, "recovery-codes").await;
    assert_eq!(again.status, StatusCode::CREATED);
    assert_eq!(
        again.body["recovery_codes"].as_array().map(Vec::len),
        Some(10)
    );
    assert_ne!(again.body["recovery_codes"][0], codes[0]);

    // Signing in now asks for a code of the application.
    let mut other = Browser::default();
    other.start(&world).await;
    other.identifier(&world, "ana@example.com").await;
    let step = other.password(&world, PASSWORD).await;
    assert_eq!(step.body["step"], "totp");
    let done = other
        .code(
            &world,
            &totp_code_at(&FakeHmacSha1, &secret, world.clock.now()),
        )
        .await;
    assert_eq!(done.body["status"], "completed");

    // Removing it, the last factor, takes the codes with it.
    let removed = browser
        .factor(&world, Method::DELETE, "authenticator-application")
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let left = browser.factors(&world).await;
    assert_eq!(left.body["authenticator_application"]["in_use"], false);
    assert_eq!(left.body["recovery_codes"]["remaining"], 0);
    let none = browser.factor(&world, Method::POST, "recovery-codes").await;
    assert_eq!(none.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(none.code(), "authentication.second_factor_missing");
}

#[tokio::test]
async fn a_wrong_code_confirms_nothing_and_the_enrollment_still_waits() {
    use hodor_kernel::Clock as _;
    let world = world().await;
    let mut browser = signed_in_browser(&world).await;
    let begun = browser
        .factor(&world, Method::POST, "authenticator-application")
        .await;
    let wrong = browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/factors/authenticator-application/confirmation",
            Some(serde_json::json!({ "code": "000000" })),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(wrong.code(), "credential.totp_code_wrong");
    let secret = base32_secret(begun.body["secret"].as_str().expect("secret"));
    let right = browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/factors/authenticator-application/confirmation",
            Some(serde_json::json!({
                "code": totp_code_at(&FakeHmacSha1, &secret, world.clock.now())
            })),
        )
        .await;
    assert_eq!(right.status, StatusCode::OK);
}

#[tokio::test]
async fn a_change_needs_a_sign_in_of_the_last_five_minutes() {
    let world = world().await;
    let mut browser = signed_in_browser(&world).await;
    world
        .clock
        .advance(Duration::minutes(5) + Duration::seconds(1));

    // Looking needs no recent sign-in; changing does.
    let listed = browser.factors(&world).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert!(listed.body["recent_sign_in_until"].is_null());
    for (method, path) in [
        (Method::POST, "authenticator-application"),
        (Method::DELETE, "authenticator-application"),
        (Method::POST, "recovery-codes"),
        (Method::DELETE, "keys/0193f1d1-0000-7000-8000-000000000000"),
    ] {
        let refused = browser.factor(&world, method.clone(), path).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{method} {path}");
        assert_eq!(
            refused.code(),
            "authentication.recent_sign_in_required",
            "{method} {path}"
        );
    }
    let registering = browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/webauthn/registrations",
            None,
        )
        .await;
    assert_eq!(registering.code(), "authentication.recent_sign_in_required");

    // Signing in again, in the same browser, allows changes again.
    assert!(browser.signs_in(&world, "ana@example.com", PASSWORD).await);
    assert_eq!(browser.whoami(&world).await.status, StatusCode::OK);
    let until = browser.factors(&world).await.body["recent_sign_in_until"].clone();
    assert!(until.is_string());
    let (confirmed, _) = browser.set_up_application(&world).await;
    assert_eq!(confirmed.status, StatusCode::OK, "{}", confirmed.body);
}

#[tokio::test]
async fn changes_need_the_csrf_token_and_a_session() {
    let world = world().await;
    let mut browser = signed_in_browser(&world).await;
    let mut forged = browser.clone();
    forged.csrf_token = Some("forged".to_owned());
    let refused = forged
        .factor(&world, Method::POST, "authenticator-application")
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.code(), "request.csrf_token_invalid");
    let mut stranger = Browser::default();
    for (method, path) in [
        (Method::GET, "/tenants/acme/interaction/factors"),
        (
            Method::POST,
            "/tenants/acme/interaction/factors/authenticator-application",
        ),
        (
            Method::POST,
            "/tenants/acme/interaction/factors/recovery-codes",
        ),
    ] {
        let reply = stranger.send(&world, method, path, None).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(reply.code(), "session.not_authenticated", "{path}");
    }
    // Nothing was begun by the forged request.
    assert_eq!(
        browser.factors(&world).await.body["authenticator_application"]["in_use"],
        false
    );
}

#[tokio::test]
async fn under_the_policy_the_last_second_factor_cannot_be_removed_by_the_person() {
    let world = world().await;
    let mut browser = signed_in_browser(&world).await;
    let (confirmed, _) = browser.set_up_application(&world).await;
    assert_eq!(confirmed.status, StatusCode::OK);
    let mut settings = world
        .tenants
        .get(&world.acme)
        .await
        .expect("tenant")
        .snapshot()
        .settings
        .clone();
    settings.authentication.second_factor = hodor_tenant::api::SecondFactorPolicy::Required;
    world
        .tenants
        .change_settings(&world.acme, settings, Caller::system())
        .await
        .expect("settings");
    assert_eq!(
        browser.factors(&world).await.body["second_factor_required"],
        true
    );
    let refused = browser
        .factor(&world, Method::DELETE, "authenticator-application")
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "authentication.last_second_factor");
    assert_eq!(
        browser.factors(&world).await.body["authenticator_application"]["in_use"],
        true
    );
}

impl World {
    /// Turns signing in by email on or off for Acme.
    async fn offer_by_email(&self, code: bool, link: bool) {
        let mut settings = self
            .tenants
            .get(&self.acme)
            .await
            .expect("tenant")
            .snapshot()
            .settings
            .clone();
        settings.authentication.email_sign_in.code = code;
        settings.authentication.email_sign_in.link = link;
        self.tenants
            .change_settings(&self.acme, settings, Caller::system())
            .await
            .expect("settings");
    }

    /// A variable of the message queued most recently for an address that
    /// has it. Each test asks once per address and variable, or in order.
    fn newest_to(&self, recipient: &str, variable: &str) -> Option<String> {
        let mut found: Vec<_> = self
            .messages
            .of_tenant(self.acme.tenant_id())
            .into_iter()
            .filter(|message| {
                message.snapshot().recipient == recipient
                    && message.snapshot().variables.contains_key(variable)
            })
            .collect();
        found.sort_by_key(|message| message.snapshot().id.to_string());
        found
            .pop()
            .and_then(|message| message.snapshot().variables.get(variable).cloned())
    }
}

impl Browser {
    async fn ask_by_email(&mut self, world: &World, step: &str, email: &str) -> Reply {
        self.send(
            world,
            Method::POST,
            &format!("/tenants/acme/interaction/sign-in/steps/{step}/send"),
            Some(serde_json::json!({ "email": email, "locale": "pt-BR" })),
        )
        .await
    }

    async fn email_code(&mut self, world: &World, typed: &str) -> Reply {
        self.send(
            world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/email_code",
            Some(serde_json::json!({ "code": typed })),
        )
        .await
    }

    async fn email_link(&mut self, world: &World, token: &str) -> Reply {
        self.send(
            world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/email_link",
            Some(serde_json::json!({ "token": token })),
        )
        .await
    }

    async fn alternatives(&mut self, world: &World) -> serde_json::Value {
        let reply = self
            .send(
                world,
                Method::GET,
                "/tenants/acme/interaction/sign-in/alternatives",
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        reply.body["alternatives"].clone()
    }
}

#[tokio::test]
async fn a_person_signs_in_with_a_code_and_then_with_a_link() {
    let world = world().await;
    let mut browser = Browser::default();
    assert_eq!(browser.alternatives(&world).await, serde_json::json!([]));
    world.offer_by_email(true, true).await;
    assert_eq!(
        browser.alternatives(&world).await,
        serde_json::json!(["email_code", "email_link"])
    );

    browser.start(&world).await;
    let asked = browser
        .ask_by_email(&world, "email_code", "ana@example.com")
        .await;
    assert_eq!(asked.status, StatusCode::ACCEPTED);
    assert_eq!(asked.body, serde_json::json!({ "status": "accepted" }));
    let code = world.newest_to("ana@example.com", "code").expect("a code");
    let signed_in = browser.email_code(&world, &code).await;
    assert_eq!(signed_in.status, StatusCode::OK);
    assert_eq!(signed_in.body["status"], "completed");
    assert!(browser.cookies.contains_key("__Secure-hodor_session"));
    assert!(!browser.cookies.contains_key("__Secure-hodor_signin"));
    let who = browser.session(&world, "acme").await;
    assert_eq!(who.body["methods"], serde_json::json!(["email_code"]));
    // The second time, the browser has no sign-in the code could belong to.
    let again = browser.email_code(&world, &code).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);

    let mut other = Browser::default();
    other.start(&world).await;
    other
        .ask_by_email(&world, "email_link", "ana@example.com")
        .await;
    let link = world.newest_to("ana@example.com", "link").expect("a link");
    let (page, token) = link.split_once("#token=").expect("a token");
    assert_eq!(
        page,
        "https://auth.example/tenants/acme/account/sign-in-link"
    );
    let signed_in = other.email_link(&world, token).await;
    assert_eq!(signed_in.body["status"], "completed");
    let again = other.email_link(&world, token).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn asking_by_email_answers_the_same_whoever_the_address_belongs_to() {
    let world = world().await;
    world.offer_by_email(true, true).await;
    let mut answers = Vec::new();
    for (step, address) in [
        ("email_code", "ana@example.com"),
        ("email_code", "nobody@example.com"),
        ("email_code", "not an address"),
        ("email_link", "ana@example.com"),
        ("email_link", "nobody@example.com"),
    ] {
        let mut browser = Browser::default();
        browser.start(&world).await;
        let asked = browser.ask_by_email(&world, step, address).await;
        answers.push((asked.status, asked.body.to_string(), asked.set_cookies()));
    }
    assert!(
        answers.windows(2).all(|pair| pair[0] == pair[1]),
        "one answer for all: {answers:?}"
    );
    assert_eq!(world.templates(), ["sign_in_code", "sign_in_link"]);
}

#[tokio::test]
async fn a_link_opened_in_another_browser_signs_that_browser_in_never() {
    let world = world().await;
    world.offer_by_email(false, true).await;
    let mut asking = Browser::default();
    asking.start(&world).await;
    asking
        .ask_by_email(&world, "email_link", "ana@example.com")
        .await;
    let link = world.newest_to("ana@example.com", "link").expect("a link");
    let token = link.split_once("#token=").expect("a token").1.to_owned();

    // A browser with no sign-in is told there is none, and gets no cookie.
    let mut elsewhere = Browser::default();
    let opened = elsewhere.email_link(&world, &token).await;
    assert_eq!(opened.status, StatusCode::NOT_FOUND);
    assert_eq!(opened.code(), "authentication.transaction_not_found");
    // A browser with a sign-in of its own gets a rejection.
    elsewhere.start(&world).await;
    let opened = elsewhere.email_link(&world, &token).await;
    assert_eq!(opened.body["status"], "rejected");
    // Even one that asked for a link for the same address.
    elsewhere
        .ask_by_email(&world, "email_link", "ana@example.com")
        .await;
    let opened = elsewhere.email_link(&world, &token).await;
    assert_eq!(opened.body["status"], "rejected");
    assert!(!elsewhere.cookies.contains_key("__Secure-hodor_session"));

    // The browser that asked still signs in with it.
    let signed_in = asking.email_link(&world, &token).await;
    assert_eq!(signed_in.body["status"], "completed");
}

#[tokio::test]
async fn asking_by_email_is_refused_where_it_is_not_offered_too_late_or_forged() {
    let world = world().await;
    let mut browser = Browser::default();
    browser.start(&world).await;
    let refused = browser
        .ask_by_email(&world, "email_code", "ana@example.com")
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.code(), "authentication.method_not_offered");
    let refused = browser.email_code(&world, "123456").await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    world.offer_by_email(true, false).await;
    let mut forged = browser.clone();
    forged.csrf_token = Some("0".repeat(64));
    let refused = forged
        .ask_by_email(&world, "email_code", "ana@example.com")
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.code(), "request.csrf_token_invalid");
    let mut other_site = browser.clone();
    other_site.origin = Some("https://evil.example");
    let refused = other_site
        .ask_by_email(&world, "email_code", "ana@example.com")
        .await;
    assert_eq!(refused.code(), "request.cross_origin");
    let refused = browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/email_code/send",
            Some(serde_json::json!({ "address": "ana@example.com" })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(world.templates().is_empty(), "nothing was sent");

    browser.identifier(&world, "ana@example.com").await;
    let refused = browser
        .ask_by_email(&world, "email_code", "ana@example.com")
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "authentication.unexpected_step");

    // A code of another tenant's sign-in is no code here: Globex has no
    // sign-in of this browser.
    let refused = browser
        .send(
            &world,
            Method::POST,
            "/tenants/globex/interaction/sign-in/steps/email_code/send",
            Some(serde_json::json!({ "email": "ana@example.com" })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_wrong_code_is_a_rejection_that_leaves_the_code_good() {
    let world = world().await;
    world.offer_by_email(true, false).await;
    let mut browser = Browser::default();
    browser.start(&world).await;
    browser
        .ask_by_email(&world, "email_code", "ana@example.com")
        .await;
    let code = world.newest_to("ana@example.com", "code").expect("a code");
    let wrong = if code == "000000" { "000001" } else { "000000" };
    let rejected = browser.email_code(&world, wrong).await;
    assert_eq!(rejected.status, StatusCode::OK);
    assert_eq!(rejected.body["status"], "rejected");
    assert_eq!(rejected.body["step"], "identifier");
    assert_eq!(rejected.body["attempts_left"], 4);
    let signed_in = browser.email_code(&world, &code).await;
    assert_eq!(signed_in.body["status"], "completed");
}

const TEMPORARY: &str = "temporary password given";
const CHOSEN: &str = "a password of my own choosing";

impl World {
    /// Gives Ana a password marked temporary, as an administrator does.
    async fn give_temporary_password(&self) {
        let password = Secret::from(TEMPORARY.to_owned());
        self.credentials
            .set_password(
                &self.acme,
                self.ana,
                NewPassword {
                    password: &password,
                    rules: PasswordRules {
                        min_length: 12,
                        max_length: 128,
                        history_depth: 5,
                        reject_breached: false,
                        refuse_when_unreachable: false,
                    },
                    own_names: &[],
                },
                true,
                Caller::system(),
            )
            .await
            .expect("temporary password");
    }
}

impl Browser {
    async fn new_password(&mut self, world: &World, typed: &str) -> Reply {
        self.post(
            world,
            "sign-in/steps/new_password",
            serde_json::json!({ "password": typed }),
        )
        .await
    }

    async fn put(&mut self, world: &World, path: &str, body: serde_json::Value) -> Reply {
        self.send(
            world,
            Method::PUT,
            &format!("/tenants/acme/interaction/{path}"),
            Some(body),
        )
        .await
    }
}

#[tokio::test]
async fn a_temporary_password_asks_for_a_new_one_before_the_session_starts() {
    let world = world().await;
    world.give_temporary_password().await;
    let mut browser = Browser::default();
    browser.start(&world).await;
    browser.identifier(&world, "ana@example.com").await;

    let waiting = browser.password(&world, TEMPORARY).await;

    assert_eq!(waiting.status, StatusCode::OK);
    assert_eq!(waiting.body["status"], "pending");
    assert_eq!(waiting.body["step"], "new_password");
    assert!(
        !browser.cookies.contains_key("__Secure-hodor_session"),
        "no session yet"
    );
    let other_step = browser.password(&world, TEMPORARY).await;
    assert_eq!(other_step.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(other_step.code(), "authentication.unexpected_step");
    let reused = browser.new_password(&world, TEMPORARY).await;
    assert_eq!(reused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(reused.code(), "credential.password_reused");

    let completed = browser.new_password(&world, CHOSEN).await;

    assert_eq!(completed.status, StatusCode::OK);
    assert_eq!(completed.body["status"], "completed");
    assert!(browser.cookies.contains_key("__Secure-hodor_session"));
    assert_eq!(browser.whoami(&world).await.status, StatusCode::OK);
    assert!(
        Browser::default()
            .signs_in(&world, "ana@example.com", CHOSEN)
            .await
    );
}

#[tokio::test]
async fn a_new_password_is_refused_to_a_sign_in_not_waiting_for_one() {
    let world = world().await;
    let mut browser = Browser::default();
    browser.start(&world).await;
    browser.identifier(&world, "ana@example.com").await;

    let refused = browser.new_password(&world, CHOSEN).await;

    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "authentication.unexpected_step");
    let without = Browser::default().new_password(&world, CHOSEN).await;
    assert_eq!(without.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_person_changes_their_password_and_their_other_sessions_end() {
    let world = world().await;
    let mut browser = Browser::default();
    assert!(browser.signs_in(&world, "ana@example.com", PASSWORD).await);
    browser.whoami(&world).await;
    let mut elsewhere = Browser::default();
    assert!(
        elsewhere
            .signs_in(&world, "ana@example.com", PASSWORD)
            .await
    );

    let wrong = browser
        .put(
            &world,
            "password",
            serde_json::json!({ "current_password": "not my password", "new_password": CHOSEN }),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.code(), "credential.current_password_wrong");

    let changed = browser
        .put(
            &world,
            "password",
            serde_json::json!({ "current_password": PASSWORD, "new_password": CHOSEN }),
        )
        .await;

    assert_eq!(changed.status, StatusCode::NO_CONTENT);
    assert_eq!(browser.whoami(&world).await.status, StatusCode::OK);
    assert_eq!(
        elsewhere.whoami(&world).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert!(
        Browser::default()
            .signs_in(&world, "ana@example.com", CHOSEN)
            .await
    );
    assert!(world.templates().contains(&"password_changed"));
}

#[tokio::test]
async fn changing_a_password_needs_the_csrf_token() {
    let world = world().await;
    let mut browser = Browser::default();
    assert!(browser.signs_in(&world, "ana@example.com", PASSWORD).await);
    browser.csrf_token = None;

    let refused = browser
        .put(
            &world,
            "password",
            serde_json::json!({ "current_password": PASSWORD, "new_password": CHOSEN }),
        )
        .await;

    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert!(
        Browser::default()
            .signs_in(&world, "ana@example.com", PASSWORD)
            .await
    );
}

#[tokio::test]
async fn a_person_changes_their_address_through_a_link_sent_to_it() {
    let world = world().await;
    let mut browser = Browser::default();
    assert!(browser.signs_in(&world, "ana@example.com", PASSWORD).await);
    browser.whoami(&world).await;

    let asked = browser
        .post(
            &world,
            "email",
            serde_json::json!({ "email": "ana.souza@example.com", "locale": "pt-BR" }),
        )
        .await;
    assert_eq!(asked.status, StatusCode::ACCEPTED);
    assert_eq!(asked.body["status"], "accepted");
    assert_eq!(
        world.templates().last().copied(),
        Some("email_change_verification")
    );
    assert!(
        !Browser::default()
            .signs_in(&world, "ana.souza@example.com", PASSWORD)
            .await,
        "the new address is not a login identifier yet"
    );

    // The link may be opened on another device, signed in or not.
    let confirmed = Browser::default()
        .post(
            &world,
            "email/confirm",
            serde_json::json!({ "token": world.newest_token() }),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK);
    assert_eq!(confirmed.body["email"], "ana.souza@example.com");
    assert_eq!(world.templates().last().copied(), Some("email_changed"));
    assert!(
        Browser::default()
            .signs_in(&world, "ana.souza@example.com", PASSWORD)
            .await
    );
    assert!(
        !Browser::default()
            .signs_in(&world, "ana@example.com", PASSWORD)
            .await
    );
    let profile = browser
        .send(
            &world,
            Method::GET,
            "/tenants/acme/interaction/profile",
            None,
        )
        .await;
    assert_eq!(profile.body["email"], "ana.souza@example.com");
}

#[tokio::test]
async fn changing_an_address_needs_a_recent_sign_in() {
    let world = world().await;
    let mut browser = Browser::default();
    assert!(browser.signs_in(&world, "ana@example.com", PASSWORD).await);
    browser.whoami(&world).await;
    world.clock.advance(Duration::minutes(6));

    let refused = browser
        .post(
            &world,
            "email",
            serde_json::json!({ "email": "ana.souza@example.com" }),
        )
        .await;

    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.code(), "authentication.recent_sign_in_required");
    assert!(world.messages.of_tenant(world.acme.tenant_id()).is_empty());
}

#[tokio::test]
async fn a_link_to_a_new_address_does_nothing_in_another_tenant() {
    let world = world().await;
    let mut browser = Browser::default();
    assert!(browser.signs_in(&world, "ana@example.com", PASSWORD).await);
    browser.whoami(&world).await;
    browser
        .post(
            &world,
            "email",
            serde_json::json!({ "email": "ana.souza@example.com" }),
        )
        .await;
    let token = world.newest_token();

    let elsewhere = Browser::default()
        .send(
            &world,
            Method::POST,
            "/tenants/globex/interaction/email/confirm",
            Some(serde_json::json!({ "token": token })),
        )
        .await;

    assert_eq!(elsewhere.status, StatusCode::NOT_FOUND);
    assert_eq!(
        elsewhere.code(),
        "authentication.verification_token_invalid"
    );
    let here = Browser::default()
        .post(
            &world,
            "email/confirm",
            serde_json::json!({ "token": token }),
        )
        .await;
    assert_eq!(here.status, StatusCode::OK);
}

// The person's data: Issue-177, Decision 0122.

impl World {
    /// Another person of Acme, with the same password as Ana.
    async fn another_person(&self, email: &str) -> UserId {
        let id = self
            .identity
            .create(
                &self.acme,
                CreateUser {
                    kind: UserKind::Human,
                    identifiers: vec![(IdentifierKind::Email, email.to_owned())],
                    profile: Profile::default(),
                    confirmed: true,
                },
                Caller::system(),
            )
            .await
            .expect("user")
            .id();
        let password = Secret::from(PASSWORD.to_owned());
        self.credentials
            .set_password(
                &self.acme,
                id,
                NewPassword {
                    password: &password,
                    rules: PasswordRules {
                        min_length: 12,
                        max_length: 128,
                        history_depth: 5,
                        reject_breached: false,
                        refuse_when_unreachable: false,
                    },
                    own_names: &[],
                },
                false,
                Caller::system(),
            )
            .await
            .expect("password");
        id
    }
}

#[tokio::test]
async fn a_person_downloads_their_own_data_and_nobody_elses() {
    let world = world().await;
    let bia = world.another_person("bia@example.com").await;
    let mut theirs = Browser::default();
    assert!(theirs.signs_in(&world, "bia@example.com", PASSWORD).await);
    let mut browser = Browser::default();
    assert!(browser.signs_in(&world, "ana@example.com", PASSWORD).await);
    browser.whoami(&world).await;

    let export = browser
        .send(&world, Method::GET, "/tenants/acme/interaction/data", None)
        .await;

    assert_eq!(export.status, StatusCode::OK, "{}", export.body);
    assert_eq!(
        export.headers[header::CONTENT_DISPOSITION],
        "attachment; filename=\"hodor-acme-data.json\""
    );
    assert_eq!(export.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(export.headers[header::CONTENT_TYPE], "application/json");
    assert_eq!(export.body["export"], "hodor.personal_data.v1");
    assert_eq!(export.body["person"]["id"], world.ana.to_string());
    assert_eq!(
        export.body["person"]["deletion_due_at"],
        serde_json::Value::Null
    );
    assert_eq!(export.body["sessions"].as_array().map(Vec::len), Some(1));
    let text = export.body.to_string();
    assert!(!text.contains(&bia.to_string()));
    assert!(!text.contains("bia@example.com"));
    for cookie in browser.cookies.values().chain(theirs.cookies.values()) {
        assert!(!text.contains(cookie.as_str()), "a session's token");
    }
}

#[tokio::test]
async fn the_download_needs_a_session_a_recent_sign_in_and_the_csrf_token() {
    let world = world().await;
    let nobody = Browser::default()
        .send(&world, Method::GET, "/tenants/acme/interaction/data", None)
        .await;
    assert_eq!(nobody.status, StatusCode::UNAUTHORIZED);

    let mut browser = Browser::default();
    assert!(browser.signs_in(&world, "ana@example.com", PASSWORD).await);
    browser.whoami(&world).await;
    let mut without_token = browser.clone();
    without_token.csrf_token = None;
    let refused = without_token
        .send(&world, Method::GET, "/tenants/acme/interaction/data", None)
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.body);

    world.clock.advance(Duration::minutes(6));
    let stale = browser
        .send(&world, Method::GET, "/tenants/acme/interaction/data", None)
        .await;
    assert_eq!(stale.status, StatusCode::FORBIDDEN);
    assert_eq!(stale.code(), "authentication.recent_sign_in_required");

    // Ana's session means nothing at Globex.
    let elsewhere = browser
        .send(
            &world,
            Method::GET,
            "/tenants/globex/interaction/data",
            None,
        )
        .await;
    assert_eq!(elsewhere.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn asking_for_deletion_signs_the_person_out_everywhere_and_a_sign_in_cancels_it() {
    let world = world().await;
    let mut elsewhere = Browser::default();
    assert!(
        elsewhere
            .signs_in(&world, "ana@example.com", PASSWORD)
            .await
    );
    let mut browser = Browser::default();
    assert!(browser.signs_in(&world, "ana@example.com", PASSWORD).await);
    browser.whoami(&world).await;

    let grace = browser
        .send(
            &world,
            Method::GET,
            "/tenants/acme/interaction/deletion",
            None,
        )
        .await;
    assert_eq!(grace.status, StatusCode::OK);
    assert_eq!(grace.body["grace_days"], 14);

    for typed in ["", "remove", "delete it"] {
        let refused = browser
            .post(
                &world,
                "deletion",
                serde_json::json!({ "confirmation": typed }),
            )
            .await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{typed}");
        assert_eq!(refused.code(), "identity.deletion_not_confirmed", "{typed}");
    }
    let asked = browser
        .post(
            &world,
            "deletion",
            serde_json::json!({ "confirmation": " Delete " }),
        )
        .await;
    assert_eq!(asked.status, StatusCode::ACCEPTED, "{}", asked.body);
    assert_eq!(asked.body["due_at"], "1970-01-15T00:00:00Z");
    assert!(
        asked
            .set_cookies()
            .iter()
            .any(|cookie| cookie.contains("Max-Age=0")),
        "the browser forgets its session"
    );
    assert!(world.templates().contains(&"account_deletion_requested"));

    // Every session ended, the other browser's too.
    for mut ended in [browser.clone(), elsewhere.clone()] {
        let gone = ended.whoami(&world).await;
        assert_eq!(gone.status, StatusCode::UNAUTHORIZED);
    }
    let user = world
        .identity
        .get(&world.acme, world.ana)
        .await
        .expect("ana");
    assert!(user.deletion_due_at().is_some());

    // Signing in again within the grace period keeps the account.
    world.clock.advance(Duration::days(13));
    let mut back = Browser::default();
    assert!(back.signs_in(&world, "ana@example.com", PASSWORD).await);
    let user = world
        .identity
        .get(&world.acme, world.ana)
        .await
        .expect("ana");
    assert_eq!(user.deletion_due_at(), None);
}

#[tokio::test]
async fn asking_for_deletion_needs_a_recent_sign_in() {
    let world = world().await;
    let anonymous = Browser::default()
        .post(
            &world,
            "deletion",
            serde_json::json!({ "confirmation": "delete" }),
        )
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    let mut browser = Browser::default();
    assert!(browser.signs_in(&world, "ana@example.com", PASSWORD).await);
    browser.whoami(&world).await;
    world.clock.advance(Duration::minutes(6));
    let stale = browser
        .post(
            &world,
            "deletion",
            serde_json::json!({ "confirmation": "delete" }),
        )
        .await;
    assert_eq!(stale.status, StatusCode::FORBIDDEN);
    assert_eq!(stale.code(), "authentication.recent_sign_in_required");
    let user = world
        .identity
        .get(&world.acme, world.ana)
        .await
        .expect("ana");
    assert_eq!(user.deletion_due_at(), None);
}

// The route of a sign-in: the tenant's routing rules, over HTTP. See
// `docs/api/interaction-api.md`, "The route of a sign-in".

const REDIRECT_URI: &str = "https://payroll.example.com/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

impl World {
    async fn provider(&self, alias: &str) {
        self.federation
            .create_provider(
                &self.acme,
                CreateProvider {
                    alias: alias.to_owned(),
                    kind: ProviderKind::OpenIdConnect,
                    settings: ProviderSettings {
                        saml: None,
                        display_name: format!("The {alias} provider"),
                        issuer: format!("https://{alias}.example.org"),
                        client_id: "hodor".to_owned(),
                        scopes: ProviderSettings::default_scopes(),
                        creates_users: true,
                        trusts_email: false,
                        automatic_linking_domains: Vec::new(),
                        directory: None,
                        apple: None,
                        microsoft: None,
                        custom_attributes: Default::default(),
                        precedence: Default::default(),
                        group_mappings: Vec::new(),
                        on_disable: Default::default(),
                    },
                    client_secret: Secret::from("secret".to_owned()),
                },
                Caller::system(),
            )
            .await
            .expect("provider");
    }

    async fn rule(&self, input: RoutingRuleInput) {
        self.routing
            .create(&self.acme, &input, Caller::system())
            .await
            .expect("rule");
    }

    /// Sends every address of example.com to the provider `corporate`
    /// alone, without Hodor's own ways.
    async fn route_example_com(&self) {
        self.provider("corporate").await;
        self.rule(RoutingRuleInput {
            name: "Example's people".to_owned(),
            domains: vec!["example.com".to_owned()],
            providers: vec!["corporate".to_owned()],
            ..RoutingRuleInput::default()
        })
        .await;
    }

    async fn person_named(&self, email: &str, username: &str) {
        let user = self
            .identity
            .create(
                &self.acme,
                CreateUser {
                    kind: UserKind::Human,
                    identifiers: vec![
                        (IdentifierKind::Email, email.to_owned()),
                        (IdentifierKind::Username, username.to_owned()),
                    ],
                    profile: Profile::default(),
                    confirmed: true,
                },
                Caller::system(),
            )
            .await
            .expect("user")
            .id();
        let password = Secret::from(PASSWORD.to_owned());
        let new = NewPassword {
            password: &password,
            rules: PasswordRules {
                min_length: 12,
                max_length: 128,
                history_depth: 5,
                reject_breached: false,
                refuse_when_unreachable: false,
            },
            own_names: &[],
        };
        self.credentials
            .set_password(&self.acme, user, new, false, Caller::system())
            .await
            .expect("password");
    }

    /// An application with a client, and a request of that client held for
    /// a browser: the application, and the browser's cookie of the request.
    async fn held_request(&self, name: &str) -> (uuid::Uuid, String) {
        let application = self
            .applications
            .create_application(
                &self.acme,
                ApplicationSettings {
                    name: name.to_owned(),
                    first_party: true,
                },
                Caller::system(),
            )
            .await
            .expect("application");
        let mut settings = ClientSettings::new(
            &format!("{name} web"),
            ClientType::Public,
            vec![GrantType::AuthorizationCode],
            vec![REDIRECT_URI.to_owned()],
        );
        settings.allowed_scopes = vec!["openid".to_owned()];
        let (client, _) = self
            .applications
            .create_client(
                &self.acme,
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
        let challenge = s256_challenge(VERIFIER, &FakeDigest);
        let client_id = client.id().to_string();
        let pairs: Vec<(String, String)> = [
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("scope", "openid"),
            ("state", "xyz"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ]
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
        let request = self
            .authorizations
            .check(
                &self.acme,
                "https://auth.example/tenants/acme",
                &AuthorizationParameters::from_pairs(pairs),
                &PushedRequestPolicy::default(),
            )
            .await
            .expect("storage")
            .expect("accepted");
        let (id, secret) = self
            .authorizations
            .hold(&self.acme, request)
            .await
            .expect("held");
        (
            application.id().as_uuid(),
            format!("{id}.{}", secret.expose()),
        )
    }
}

impl Browser {
    /// A browser that holds an application's pending request.
    fn holding(cookie: &str) -> Self {
        let mut browser = Self::default();
        browser
            .cookies
            .insert("__Secure-hodor_authorization".to_owned(), cookie.to_owned());
        browser
    }

    async fn route(&mut self, world: &World) -> Reply {
        self.send(
            world,
            Method::GET,
            "/tenants/acme/interaction/sign-in/route",
            None,
        )
        .await
    }

    async fn route_of(&mut self, world: &World, body: serde_json::Value) -> Reply {
        self.send(
            world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/route",
            Some(body),
        )
        .await
    }
}

fn aliases(reply: &Reply) -> Vec<String> {
    reply.body["providers"]
        .as_array()
        .expect("providers")
        .iter()
        .map(|provider| provider["alias"].as_str().expect("alias").to_owned())
        .collect()
}

#[tokio::test]
async fn without_a_rule_the_route_offers_every_enabled_provider_and_hodors_own_ways() {
    let world = world().await;
    world.provider("corporate").await;
    world.provider("partners").await;
    let mut browser = Browser::default();
    let route = browser.route(&world).await;
    assert_eq!(route.status, StatusCode::OK);
    assert_eq!(
        route.body,
        serde_json::json!({
            "routed": false,
            "providers": [
                { "alias": "corporate", "display_name": "The corporate provider", "kind": "openid_connect" },
                { "alias": "partners", "display_name": "The partners provider", "kind": "openid_connect" },
            ],
            "own_ways": true,
            "by_address": false,
        })
    );
    assert!(browser.cookies.is_empty(), "asking starts nothing");
}

#[tokio::test]
async fn two_addresses_of_a_routed_domain_get_one_answer_whether_or_not_anyone_has_them() {
    let world = world().await;
    world.route_example_com().await;
    world.verified.verify(world.acme.tenant_id(), "example.com");

    let before = Browser::default().route(&world).await;
    assert_eq!(before.body["routed"], false);
    assert_eq!(
        before.body["by_address"], true,
        "the page asks for the address"
    );

    let mut answers = Vec::new();
    for address in ["ana@example.com", "nobody@example.com"] {
        let mut browser = Browser::default();
        browser.start(&world).await;
        let route = browser
            .route_of(&world, serde_json::json!({ "address": address }))
            .await;
        assert_eq!(route.status, StatusCode::OK);
        assert_eq!(route.body["routed"], true);
        assert_eq!(route.body["own_ways"], false);
        assert_eq!(aliases(&route), ["corporate"]);
        let refused = browser.identifier(&world, address).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert_eq!(refused.code(), "authentication.method_not_offered");
        let described = browser
            .send(
                &world,
                Method::GET,
                "/tenants/acme/interaction/sign-in",
                None,
            )
            .await;
        assert_eq!(described.body["step"], "identifier", "the sign-in stays");
        let registration = browser
            .send(
                &world,
                Method::POST,
                "/tenants/acme/interaction/registration",
                Some(serde_json::json!({ "email": address })),
            )
            .await;
        assert_eq!(registration.code(), "authentication.method_not_offered");
        // Each answer names its own request; nothing else may differ.
        let without_request = |mut body: serde_json::Value| {
            body.as_object_mut()
                .map(|fields| fields.remove("request_id"));
            body
        };
        answers.push((
            route.body,
            refused.status,
            without_request(refused.body),
            without_request(registration.body),
        ));
    }
    assert_eq!(answers[0], answers[1], "nothing tells who has an account");
    assert!(world.templates().is_empty(), "nothing was sent");
}

#[tokio::test]
async fn a_domain_another_tenant_holds_verified_is_answered_as_one_no_rule_routes() {
    let world = world().await;
    world.route_example_com().await;
    world
        .verified
        .verify(world.globex.tenant_id(), "example.com");
    let mut browser = Browser::default();
    browser.start(&world).await;
    let route = browser
        .route_of(&world, serde_json::json!({ "domain": "example.com" }))
        .await;
    assert_eq!(route.body["routed"], false);
    assert_eq!(route.body["own_ways"], true);
    assert_eq!(aliases(&route), ["corporate"]);
    let next = browser.identifier(&world, "ana@example.com").await;
    assert_eq!(next.body["step"], "password");
}

#[tokio::test]
async fn a_domain_not_verified_routes_nothing() {
    let world = world().await;
    world.route_example_com().await;
    let mut browser = Browser::default();
    browser.start(&world).await;
    let route = browser
        .route_of(&world, serde_json::json!({ "address": "ana@example.com" }))
        .await;
    assert_eq!(route.body["routed"], false);
    browser.identifier(&world, "ana@example.com").await;
    let done = browser.password(&world, PASSWORD).await;
    assert_eq!(done.body["status"], "completed");
}

#[tokio::test]
async fn a_rule_of_one_application_is_never_applied_to_another() {
    let world = world().await;
    world.provider("corporate").await;
    let (payroll, payroll_cookie) = world.held_request("Payroll").await;
    let (_, wiki_cookie) = world.held_request("Wiki").await;
    world
        .rule(RoutingRuleInput {
            name: "Payroll through the corporate provider".to_owned(),
            application_id: Some(payroll),
            providers: vec!["corporate".to_owned()],
            ..RoutingRuleInput::default()
        })
        .await;

    let mut for_payroll = Browser::holding(&payroll_cookie);
    let route = for_payroll.route(&world).await;
    assert_eq!(route.body["routed"], true);
    assert_eq!(route.body["own_ways"], false);
    for_payroll.start(&world).await;
    let refused = for_payroll.identifier(&world, "ana@example.com").await;
    assert_eq!(refused.code(), "authentication.method_not_offered");
    let asked = for_payroll
        .route_of(&world, serde_json::json!({ "address": "ana@example.com" }))
        .await;
    assert_eq!(
        asked.body["routed"], true,
        "the sign-in keeps its application"
    );

    for mut browser in [Browser::holding(&wiki_cookie), Browser::default()] {
        let route = browser.route(&world).await;
        assert_eq!(route.body["routed"], false);
        browser.start(&world).await;
        let next = browser.identifier(&world, "ana@example.com").await;
        assert_eq!(next.body["step"], "password");
    }
}

#[tokio::test]
async fn a_username_of_a_routed_person_is_rejected_at_the_password_as_a_wrong_one() {
    let world = world().await;
    world.route_example_com().await;
    world.verified.verify(world.acme.tenant_id(), "example.com");
    world.person_named("bia@example.com", "bia.souza").await;
    let mut browser = Browser::default();
    browser.start(&world).await;
    let next = browser.identifier(&world, "bia.souza").await;
    assert_eq!(next.body["step"], "password");
    let rejected = browser.password(&world, PASSWORD).await;
    assert_eq!(rejected.status, StatusCode::OK);
    assert_eq!(rejected.body["status"], "rejected");
    assert_eq!(rejected.body["attempts_left"], 4);
    assert!(!browser.cookies.contains_key("__Secure-hodor_session"));
}

#[tokio::test]
async fn asking_the_route_of_an_address_needs_a_sign_in_its_token_and_one_value() {
    let world = world().await;
    let mut browser = Browser::default();
    let without = browser
        .route_of(&world, serde_json::json!({ "address": "ana@example.com" }))
        .await;
    assert_eq!(without.status, StatusCode::NOT_FOUND);
    assert_eq!(without.code(), "authentication.transaction_not_found");

    browser.start(&world).await;
    let token = browser.csrf_token.replace("wrong".to_owned());
    let forged = browser
        .route_of(&world, serde_json::json!({ "address": "ana@example.com" }))
        .await;
    assert_eq!(forged.status, StatusCode::FORBIDDEN);
    assert_eq!(forged.code(), "request.csrf_token_invalid");
    browser.csrf_token = token;

    for body in [
        serde_json::json!({}),
        serde_json::json!({ "address": "ana@example.com", "domain": "example.com" }),
        serde_json::json!({ "address": "a".repeat(256) }),
        serde_json::json!({ "domain": 5 }),
        serde_json::json!({ "identifier": "ana@example.com" }),
    ] {
        let refused = browser.route_of(&world, body.clone()).await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(refused.code(), "request.body_invalid");
    }
    let username = browser
        .route_of(&world, serde_json::json!({ "address": "ana.souza" }))
        .await;
    assert_eq!(username.status, StatusCode::OK);
    assert_eq!(username.body["routed"], false);
}

const ANA_PHONE: &str = "+5511912345678";

impl World {
    /// Sets Acme's text message policy, with Brazil as its one country.
    async fn use_texts(&self, phone_numbers: bool, sign_in: bool, second_factor: bool) {
        let mut settings = self
            .tenants
            .get(&self.acme)
            .await
            .expect("tenant")
            .snapshot()
            .settings
            .clone();
        let policy = &mut settings.authentication.text_messages;
        policy.phone_numbers = phone_numbers;
        policy.sign_in = sign_in;
        policy.second_factor = second_factor;
        policy.countries = if phone_numbers {
            vec!["55".to_owned()]
        } else {
            Vec::new()
        };
        self.tenants
            .change_settings(&self.acme, settings, Caller::system())
            .await
            .expect("settings");
    }

    /// Gives Ana her number, verified, as typing back a code would.
    async fn give_ana_her_phone(&self) {
        use hodor_kernel::UnitOfWorkFactory as _;
        let mut uow = self.units_of_work.begin(&self.acme).await.expect("begin");
        self.identity
            .give_verified_phone_in(uow.as_mut(), self.ana, ANA_PHONE, Caller::system())
            .await
            .expect("phone");
        uow.commit().await.expect("commit");
    }

    /// Puts an HOTP token in use for Ana, and answers its secret: the
    /// code of counter 0 was used to confirm it.
    async fn give_ana_a_token(&self) -> Vec<u8> {
        let enrollment = self
            .hotp
            .begin_enrollment(&self.acme, self.ana, "Acme", "ana@example.com")
            .await
            .expect("begin");
        let secret = base32_secret(enrollment.secret());
        self.hotp
            .confirm_enrollment(
                &self.acme,
                self.ana,
                &Secret::from(token_code(&secret, 0)),
                Caller::system(),
            )
            .await
            .expect("confirm");
        secret
    }
}

/// The code an HOTP token of `secret` shows at `counter`.
fn token_code(secret: &[u8], counter: u64) -> String {
    hotp_code(&FakeHmacSha1, secret, counter, HotpDigits::Six)
}

impl Browser {
    /// Starts a sign-in and gives Ana's identifier and password.
    async fn after_the_password(&mut self, world: &World) -> Reply {
        self.start(world).await;
        self.identifier(world, "ana@example.com").await;
        self.password(world, PASSWORD).await
    }

    async fn step(&mut self, world: &World, step: &str, body: Option<serde_json::Value>) -> Reply {
        self.send(
            world,
            Method::POST,
            &format!("/tenants/acme/interaction/sign-in/steps/{step}"),
            body,
        )
        .await
    }

    async fn phone(
        &mut self,
        world: &World,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Reply {
        self.send(
            world,
            method,
            &format!("/tenants/acme/interaction/{path}"),
            body,
        )
        .await
    }
}

#[tokio::test]
async fn an_hotp_token_is_set_up_on_the_security_page_and_asked_for_after_the_password() {
    let world = world().await;
    let mut browser = signed_in_browser(&world).await;
    assert_eq!(
        browser.factors(&world).await.body["hotp"],
        serde_json::json!({ "in_use": false })
    );
    let begun = browser.factor(&world, Method::POST, "hotp").await;
    assert_eq!(begun.status, StatusCode::CREATED, "{}", begun.body);
    let uri = begun.body["uri"].as_str().expect("uri");
    assert!(
        uri.starts_with("otpauth://hotp/") && uri.contains("counter=0"),
        "{uri}"
    );
    let secret = base32_secret(begun.body["secret"].as_str().expect("secret"));

    let wrong = browser
        .phone(
            &world,
            Method::POST,
            "factors/hotp/confirmation",
            Some(serde_json::json!({ "code": "000000" })),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::UNPROCESSABLE_ENTITY);
    let confirmed = browser
        .phone(
            &world,
            Method::POST,
            "factors/hotp/confirmation",
            Some(serde_json::json!({ "code": token_code(&secret, 0) })),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{}", confirmed.body);
    assert!(
        confirmed.body["recovery_codes"]
            .as_array()
            .is_some_and(|codes| !codes.is_empty()),
        "the first second factor comes with recovery codes: {}",
        confirmed.body
    );
    assert_eq!(browser.factors(&world).await.body["hotp"]["in_use"], true);

    let mut later = Browser::default();
    let pending = later.after_the_password(&world).await;
    assert_eq!(pending.body["status"], "pending", "{}", pending.body);
    assert_eq!(pending.body["step"], "hotp");
    let done = later
        .step(
            &world,
            "hotp",
            Some(serde_json::json!({ "code": token_code(&secret, 1) })),
        )
        .await;
    assert_eq!(done.body, serde_json::json!({ "status": "completed" }));
    assert_eq!(
        later.session(&world, "acme").await.body["methods"],
        serde_json::json!(["password", "hotp"])
    );

    // Removing it needs a recent sign-in, which the browser has.
    let removed = browser.factor(&world, Method::DELETE, "hotp").await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let again = browser.factor(&world, Method::DELETE, "hotp").await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    assert_eq!(again.code(), "credential.hotp_not_found");
}

#[tokio::test]
async fn a_token_pressed_too_often_is_brought_back_with_two_codes_in_a_row() {
    let world = world().await;
    let mut browser = signed_in_browser(&world).await;
    let secret = world.give_ana_a_token().await;

    // At the sign-in: one code past the look-ahead window is rejected, two
    // in a row are accepted.
    let mut signing_in = Browser::default();
    assert_eq!(
        signing_in.after_the_password(&world).await.body["step"],
        "hotp"
    );
    let far = signing_in
        .step(
            &world,
            "hotp",
            Some(serde_json::json!({ "code": token_code(&secret, 50) })),
        )
        .await;
    assert_eq!(far.body["status"], "rejected", "{}", far.body);
    let brought_back = signing_in
        .step(
            &world,
            "hotp",
            Some(serde_json::json!({
                "code": token_code(&secret, 50),
                "next_code": token_code(&secret, 51),
            })),
        )
        .await;
    assert_eq!(
        brought_back.body["status"], "completed",
        "{}",
        brought_back.body
    );

    // On the security page.
    let wrong = browser
        .phone(
            &world,
            Method::POST,
            "factors/hotp/resynchronization",
            Some(serde_json::json!({
                "code": token_code(&secret, 200),
                "next_code": token_code(&secret, 202),
            })),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(wrong.code(), "credential.hotp_code_wrong");
    let right = browser
        .phone(
            &world,
            Method::POST,
            "factors/hotp/resynchronization",
            Some(serde_json::json!({
                "code": token_code(&secret, 200),
                "next_code": token_code(&secret, 201),
            })),
        )
        .await;
    assert_eq!(right.status, StatusCode::OK, "{}", right.body);
    assert_eq!(right.body, serde_json::json!({}));
}

#[tokio::test]
async fn a_phone_number_is_added_by_typing_back_the_code_texted_to_it() {
    let world = world().await;
    let mut browser = signed_in_browser(&world).await;
    let factors = browser.factors(&world).await.body;
    assert_eq!(factors["phone_numbers"], false);
    assert_eq!(factors["phone_number"], serde_json::Value::Null);
    let off = browser
        .phone(
            &world,
            Method::POST,
            "phone-number",
            Some(serde_json::json!({ "phone_number": ANA_PHONE })),
        )
        .await;
    assert_eq!(off.status, StatusCode::FORBIDDEN);
    assert_eq!(off.code(), "authentication.method_not_offered");

    world.use_texts(true, false, true).await;
    assert_eq!(browser.factors(&world).await.body["phone_numbers"], true);
    let elsewhere = browser
        .phone(
            &world,
            Method::POST,
            "phone-number",
            Some(serde_json::json!({ "phone_number": "+351 912 345 678" })),
        )
        .await;
    assert_eq!(elsewhere.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        elsewhere.code(),
        "identity.phone_number_country_not_allowed"
    );
    // Asking needs a recent sign-in; three minutes is recent.
    world.clock.advance(Duration::minutes(3));
    let asked = browser
        .phone(
            &world,
            Method::POST,
            "phone-number",
            Some(serde_json::json!({ "phone_number": "+55 (11) 91234-5678", "locale": "pt-BR" })),
        )
        .await;
    assert_eq!(asked.status, StatusCode::ACCEPTED, "{}", asked.body);
    assert_eq!(asked.body, serde_json::json!({ "status": "accepted" }));
    let code = world.newest_to(ANA_PHONE, "code").expect("a text");

    // The code arrives three minutes later: the sign-in is no longer
    // recent, but confirming finishes what asking began.
    world.clock.advance(Duration::minutes(3));
    let mut recent = signed_in_browser(&world).await;

    let wrong = browser
        .phone(
            &world,
            Method::POST,
            "phone-number/confirmation",
            Some(serde_json::json!({ "code": "000000" })),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(wrong.code(), "authentication.phone_verification_code_wrong");
    let confirmed = browser
        .phone(
            &world,
            Method::POST,
            "phone-number/confirmation",
            Some(serde_json::json!({ "code": code })),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{}", confirmed.body);
    assert_eq!(confirmed.body["phone_number"], ANA_PHONE);
    assert_eq!(confirmed.body["second_factor"], true);
    assert!(
        confirmed.body["recovery_codes"].is_array(),
        "{}",
        confirmed.body
    );
    assert!(world.templates().contains(&"phone_number_added"));
    assert_eq!(
        browser.factors(&world).await.body["phone_number"],
        serde_json::json!({ "hint": "••78", "second_factor": true })
    );
    let used = browser
        .phone(
            &world,
            Method::POST,
            "phone-number/confirmation",
            Some(serde_json::json!({ "code": code })),
        )
        .await;
    assert_eq!(used.status, StatusCode::NOT_FOUND);
    assert_eq!(used.code(), "authentication.phone_verification_not_found");

    // Removing needs a recent sign-in.
    let stale = browser
        .phone(&world, Method::DELETE, "phone-number", None)
        .await;
    assert_eq!(stale.status, StatusCode::FORBIDDEN);
    assert_eq!(stale.code(), "authentication.recent_sign_in_required");
    let removed = recent
        .phone(&world, Method::DELETE, "phone-number", None)
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    let none = recent
        .phone(&world, Method::DELETE, "phone-number", None)
        .await;
    assert_eq!(none.status, StatusCode::NOT_FOUND);
    assert_eq!(none.code(), "identity.phone_number_not_found");
}

#[tokio::test]
async fn a_code_by_text_message_signs_in_in_place_of_the_identifier_and_the_password() {
    let world = world().await;
    world.give_ana_her_phone().await;
    let mut browser = Browser::default();
    browser.start(&world).await;
    let off = browser
        .step(
            &world,
            "text_message_code/send",
            Some(serde_json::json!({ "phone_number": ANA_PHONE })),
        )
        .await;
    assert_eq!(off.status, StatusCode::FORBIDDEN);
    assert_eq!(off.code(), "authentication.method_not_offered");

    world.use_texts(true, true, false).await;
    let alternatives = browser
        .send(
            &world,
            Method::GET,
            "/tenants/acme/interaction/sign-in/alternatives",
            None,
        )
        .await;
    assert!(
        alternatives.body["alternatives"]
            .as_array()
            .expect("alternatives")
            .contains(&serde_json::json!("text_message_code")),
        "{}",
        alternatives.body
    );
    // A number of nobody has the same answer, and nothing is texted.
    let nobody = browser
        .step(
            &world,
            "text_message_code/send",
            Some(serde_json::json!({ "phone_number": "+5521987654321" })),
        )
        .await;
    assert_eq!(nobody.status, StatusCode::ACCEPTED);
    assert_eq!(world.newest_to("+5521987654321", "code"), None);
    let asked = browser
        .step(
            &world,
            "text_message_code/send",
            Some(serde_json::json!({ "phone_number": "+55 11 91234-5678", "locale": "pt-BR" })),
        )
        .await;
    assert_eq!(asked.status, StatusCode::ACCEPTED, "{}", asked.body);
    assert_eq!(asked.body, nobody.body);
    let code = world.newest_to(ANA_PHONE, "code").expect("a text");
    let done = browser
        .step(
            &world,
            "text_message_code",
            Some(serde_json::json!({ "code": code })),
        )
        .await;
    assert_eq!(done.body, serde_json::json!({ "status": "completed" }));
    assert_eq!(
        browser.session(&world, "acme").await.body["methods"],
        serde_json::json!(["text_message_code"])
    );
}

#[tokio::test]
async fn at_a_choice_a_code_by_text_message_is_sent_and_checked_as_its_own_step() {
    let world = world_with_a_choice().await;
    world.give_ana_her_phone().await;
    world.give_ana_a_token().await;
    world.use_texts(true, false, true).await;
    let mut browser = Browser::default();
    let pending = browser.after_the_password(&world).await;
    assert_eq!(pending.body["step"], "second_factor", "{}", pending.body);
    assert_eq!(
        pending.body["options"],
        serde_json::json!(["hotp", "text_message"])
    );
    let sent = browser.step(&world, "text_message/send", None).await;
    assert_eq!(sent.status, StatusCode::ACCEPTED, "{}", sent.body);
    let code = world.newest_to(ANA_PHONE, "code").expect("a text");
    let done = browser
        .step(
            &world,
            "text_message",
            Some(serde_json::json!({ "code": code })),
        )
        .await;
    assert_eq!(done.body, serde_json::json!({ "status": "completed" }));
    assert_eq!(
        browser.session(&world, "acme").await.body["methods"],
        serde_json::json!(["password", "text_message"])
    );

    // With texts off as a second factor, the token alone is offered.
    world.use_texts(true, false, false).await;
    let mut browser = Browser::default();
    let pending = browser.after_the_password(&world).await;
    assert_eq!(pending.body["options"], serde_json::json!(["hotp"]));
    let refused = browser.step(&world, "text_message/send", None).await;
    assert_ne!(refused.status, StatusCode::ACCEPTED, "{}", refused.body);
}

#[tokio::test]
async fn after_the_password_a_code_by_text_message_is_the_second_factor() {
    let world = world().await;
    world.give_ana_her_phone().await;
    // Off as a second factor, the number is not asked for.
    let mut browser = Browser::default();
    assert_eq!(
        browser.after_the_password(&world).await.body["status"],
        "completed"
    );

    world.use_texts(true, false, true).await;
    let mut browser = Browser::default();
    let pending = browser.after_the_password(&world).await;
    assert_eq!(pending.body["step"], "text_message", "{}", pending.body);
    let sent = browser.step(&world, "text_message/send", None).await;
    assert_eq!(sent.status, StatusCode::ACCEPTED, "{}", sent.body);
    assert_eq!(
        sent.body,
        serde_json::json!({ "status": "accepted", "number_hint": "••78" })
    );
    let code = world.newest_to(ANA_PHONE, "code").expect("a text");
    let wrong = browser
        .step(
            &world,
            "text_message",
            Some(serde_json::json!({ "code": "000000" })),
        )
        .await;
    assert_eq!(wrong.body["status"], "rejected");
    let done = browser
        .step(
            &world,
            "text_message",
            Some(serde_json::json!({ "code": code })),
        )
        .await;
    assert_eq!(done.body, serde_json::json!({ "status": "completed" }));
    assert_eq!(
        browser.session(&world, "acme").await.body["methods"],
        serde_json::json!(["password", "text_message"])
    );
}

#[tokio::test]
async fn signing_in_again_replaces_the_session_of_this_browser_only() {
    let world = world().await;
    let mut browser = signed_in_browser(&world).await;
    let mut previous = browser.clone();
    let mut other = signed_in_browser(&world).await;
    assert!(browser.signs_in(&world, "ana@example.com", PASSWORD).await);
    assert_eq!(browser.session(&world, "acme").await.status, StatusCode::OK);
    assert_eq!(other.session(&world, "acme").await.status, StatusCode::OK);
    assert_eq!(
        previous.session(&world, "acme").await.status,
        StatusCode::UNAUTHORIZED
    );
}
