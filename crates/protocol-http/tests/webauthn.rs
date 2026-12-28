//! WebAuthn over the interaction interface: a signed-in person registers a
//! key, and then signs in with a password and the key; or registers a
//! passkey, and signs in with it alone. The contexts run on their
//! in-memory ports; the keys are real ones, in software.

#[path = "support/personal_data.rs"]
mod personal_data_support;
use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use hodor_adapters_crypto::testing::webauthn::SoftwareAuthenticator;
use hodor_authentication::api::{
    AccountService, AttemptGuard, AuthFlow, AuthenticationService, Condition, FactorService,
    FlowEngine, IdentifierAuthenticator, PasskeyAuthenticator, PasswordAuthenticator,
    RecoveryCodeAuthenticator, Requirement, WebAuthnAuthenticator,
};
use hodor_authentication::testing::{
    InMemoryAttempts, InMemoryTransactions, InMemoryVerificationTokens,
};
use hodor_credential::api::{CredentialService, NewPassword, PasswordRules, RecoveryCodeService};
use hodor_credential::testing::{FakeHasher, InMemoryPasswords, InMemoryRecoveryCodes};
use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
use hodor_identity::testing::InMemoryUsers;
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::{CountingRandom, FakeDigest};
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{Caller, DomainError, Secret, TenantContext, Timestamp};
use hodor_notification::api::Notifier;
use hodor_notification::testing::InMemoryMessages;
use hodor_protocol_http::{
    InteractionState, Limits, ResolvedTenant, TenantResolver, TenantStatus, interaction_routes,
    public_router,
};
use hodor_session::api::SessionService;
use hodor_session::testing::{InMemorySessions, SequentialRandom};
use hodor_tenant::api::SecondFactorPolicy;
use hodor_tenant::api::{CreateTenant, TenantService};
use hodor_tenant::testing::InMemoryTenants;
use http_body_util::BodyExt as _;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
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
    /// Recovery codes; nobody has any unless a test makes them.
    recovery_codes: RecoveryCodeService,
    identity: IdentityService,
    tenants: TenantService,
    acme: TenantContext,
    globex: TenantContext,
    ana: hodor_kernel::UserId,
}

async fn world() -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH));
    let digest = Arc::new(FakeDigest);
    let units = || Arc::new(units_of_work.clone());

    let tenant_rows = InMemoryTenants::default();
    let tenants = TenantService::new(
        units(),
        Arc::new(tenant_rows.clone()),
        Arc::new(tenant_rows),
        clock.clone(),
    );
    let identity = IdentityService::new(units(), Arc::new(InMemoryUsers::default()), clock.clone());
    let credentials = CredentialService::new(
        units(),
        Arc::new(InMemoryPasswords::default()),
        Arc::new(FakeHasher::default()),
        clock.clone(),
    );
    let sessions = SessionService::new(
        units(),
        Arc::new(InMemorySessions::default()),
        digest.clone(),
        Arc::new(SequentialRandom::default()),
        clock.clone(),
    );
    let guard = AttemptGuard::new(
        units(),
        Arc::new(InMemoryAttempts::default()),
        digest.clone(),
        clock.clone(),
    );
    let webauthn = webauthn_service(units_of_work.clone(), clock.clone());
    let engine = FlowEngine::new()
        .with(Arc::new(IdentifierAuthenticator::new(
            identity.clone(),
            digest.clone(),
        )))
        .with(Arc::new(PasswordAuthenticator::new(
            credentials.clone(),
            identity.clone(),
            tenants.clone(),
            guard.clone(),
        )))
        .with(Arc::new(WebAuthnAuthenticator::new(webauthn.clone())))
        .with(Arc::new(PasskeyAuthenticator::new(
            webauthn.clone(),
            identity.clone(),
            tenants.clone(),
            guard.clone(),
        )));
    let recovery_codes = RecoveryCodeService::new(
        units(),
        Arc::new(InMemoryRecoveryCodes::default()),
        digest.clone(),
        Arc::new(CountingRandom::default()),
        clock.clone(),
    );
    let engine = engine.with(Arc::new(RecoveryCodeAuthenticator::new(
        recovery_codes.clone(),
        tenants.clone(),
        guard.clone(),
    )));
    let messages = InMemoryMessages::default();
    let accounts = AccountService::new(
        units(),
        Arc::new(InMemoryVerificationTokens::default()),
        identity.clone(),
        credentials.clone(),
        sessions.clone(),
        tenants.clone(),
        Notifier::new(Arc::new(messages.clone()), clock.clone()),
        guard,
        digest.clone(),
        Arc::new(SequentialRandom::default()),
        clock.clone(),
        "https://auth.example",
    );
    let authentication = AuthenticationService::new(
        units(),
        Arc::new(InMemoryTransactions::default()),
        engine,
        // As the server runs it.
        AuthFlow::built_in()
            .with_step(
                WebAuthnAuthenticator::KIND,
                WebAuthnAuthenticator::KIND,
                Requirement::Conditional(Condition::MultiFactorNotReached),
            )
            .with_substitute(WebAuthnAuthenticator::KIND, RecoveryCodeAuthenticator::KIND)
            .with_alternative(PasskeyAuthenticator::KIND, PasskeyAuthenticator::KIND),
        identity.clone(),
        sessions.clone(),
        tenants.clone(),
        digest.clone(),
        Arc::new(SequentialRandom::default()),
        clock.clone(),
    )
    .expect("the built-in flow is valid");

    let mut contexts = Vec::new();
    for slug in ["acme", "globex"] {
        let created = tenants
            .create(
                CreateTenant {
                    slug: slug.to_owned(),
                    display_name: slug.to_uppercase(),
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
                profile: Profile {
                    display_name: Some("Ana Lima".to_owned()),
                    ..Profile::default()
                },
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

    let factors = FactorService::new(
        identity.clone(),
        tenants.clone(),
        webauthn,
        recovery_codes.clone(),
    );
    let personal_data = personal_data_support::personal_data(
        &units_of_work,
        &clock,
        &identity,
        &factors,
        &sessions,
    );
    let state = InteractionState {
        authentication,
        accounts,
        sessions,
        factors,
        external: None,
        digest,
        clock: clock.clone(),
        front_channel: None,
        attributes: None,
        consents: None,
        personal_data,
        routing: None,
        authorizations: None,
        phone_numbers: None,
    };
    let router = public_router(
        Arc::new(Tenants {
            acme: acme.clone(),
            globex: globex.clone(),
        }),
        Router::new().nest("/interaction", interaction_routes(state)),
        Router::new(),
        Limits::default(),
    );
    World {
        router,
        recovery_codes,
        identity,
        tenants,
        acme,
        globex,
        ana,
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
    /// The address the connection comes from, when a test needs one.
    address: Option<SocketAddr>,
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
        let mut request = match body {
            Some(body) => request
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        }
        .expect("request");
        if let Some(address) = self.address {
            request.extensions_mut().insert(ConnectInfo(address));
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

const ORIGIN: &str = "https://auth.example";
const STEPS: &str = "/tenants/acme/interaction/sign-in/steps";

impl Browser {
    async fn signed_in_with_password(world: &World) -> Self {
        let mut browser = Self::default();
        browser.start(world).await;
        browser.identifier(world, "ana@example.com").await;
        let done = browser.password(world, PASSWORD).await;
        assert_eq!(done.body["status"], "completed", "{:?}", done.body);
        // The CSRF token of the session.
        browser.session(world, "acme").await;
        browser
    }

    async fn register(&mut self, world: &World, key: &SoftwareAuthenticator) -> Reply {
        let begun = self
            .send(
                world,
                Method::POST,
                "/tenants/acme/interaction/webauthn/registrations",
                None,
            )
            .await;
        assert_eq!(begun.status, StatusCode::CREATED, "{:?}", begun.body);
        let id = begun.body["registration_id"]
            .as_str()
            .expect("an identifier");
        let body = key.register(&begun.body["public_key"]);
        self.send(
            world,
            Method::POST,
            &format!("/tenants/acme/interaction/webauthn/registrations/{id}"),
            Some(body),
        )
        .await
    }

    async fn options(&mut self, world: &World) -> Reply {
        self.send(
            world,
            Method::POST,
            &format!("{STEPS}/webauthn/options"),
            None,
        )
        .await
    }

    async fn answer(&mut self, world: &World, body: serde_json::Value) -> Reply {
        self.send(
            world,
            Method::POST,
            &format!("{STEPS}/webauthn"),
            Some(body),
        )
        .await
    }

    /// A new sign-in in the same browser, up to the WebAuthn step.
    async fn up_to_the_key(&mut self, world: &World) {
        self.start(world).await;
        self.identifier(world, "ana@example.com").await;
        let next = self.password(world, PASSWORD).await;
        assert_eq!(
            (next.body["status"].as_str(), next.body["step"].as_str()),
            (Some("pending"), Some("webauthn")),
            "{:?}",
            next.body
        );
    }
}

async fn registered_key(world: &World) -> (Browser, SoftwareAuthenticator) {
    let mut browser = Browser::signed_in_with_password(world).await;
    let key = SoftwareAuthenticator::new(ORIGIN);
    let registered = browser.register(world, &key).await;
    assert_eq!(
        registered.status,
        StatusCode::CREATED,
        "{:?}",
        registered.body
    );
    assert_eq!(registered.body["name"], "Software key");
    (browser, key)
}

#[tokio::test]
async fn a_person_with_a_key_signs_in_with_the_password_and_the_key() {
    let world = world().await;
    let (mut browser, key) = registered_key(&world).await;

    browser.up_to_the_key(&world).await;
    let options = browser.options(&world).await;
    assert_eq!(options.status, StatusCode::OK, "{:?}", options.body);
    let public_key = &options.body["public_key"];
    assert_eq!(public_key["rpId"], "auth.example");
    assert_eq!(public_key["allowCredentials"][0]["id"], key.credential_id());
    assert_eq!(public_key["userVerification"], "discouraged");

    let done = browser.answer(&world, key.answer(public_key)).await;
    assert_eq!(done.body["status"], "completed", "{:?}", done.body);
    let session = browser.session(&world, "acme").await;
    assert_eq!(
        session.body["assurance"], "phishing_resistant",
        "a password and a security key resist phishing"
    );
    assert_eq!(
        session.body["methods"],
        serde_json::json!(["password", "webauthn"])
    );
}

#[tokio::test]
async fn a_person_without_a_key_is_asked_for_nothing_more() {
    let world = world().await;
    let browser = Browser::signed_in_with_password(&world).await;
    drop(browser);
}

#[tokio::test]
async fn an_answer_by_another_key_or_to_a_used_challenge_is_a_rejection() {
    let world = world().await;
    let (mut browser, key) = registered_key(&world).await;
    browser.up_to_the_key(&world).await;

    let options = browser.options(&world).await.body["public_key"].clone();
    let stranger = SoftwareAuthenticator::new(ORIGIN);
    let refused = browser.answer(&world, stranger.answer(&options)).await;
    assert_eq!(
        (
            refused.body["status"].as_str(),
            refused.body["step"].as_str()
        ),
        (Some("rejected"), Some("webauthn"))
    );
    // The challenge was used up by the rejected answer.
    let refused = browser.answer(&world, key.answer(&options)).await;
    assert_eq!(refused.body["status"], "rejected");

    // The same key on a site that imitates Hodor's.
    let options = browser.options(&world).await.body["public_key"].clone();
    let phished = key.at_origin("https://auth.example.evil.example");
    let refused = browser.answer(&world, phished.answer(&options)).await;
    assert_eq!(refused.body["status"], "rejected");

    // Something that is not base64url is a rejection like any other.
    browser.options(&world).await;
    let refused = browser
        .answer(
            &world,
            serde_json::json!({
                "credential_id": "%%%", "client_data": "e30", "authenticator_data": "AA",
                "signature": "AA",
            }),
        )
        .await;
    assert_eq!(refused.body["status"], "rejected");

    let options = browser.options(&world).await.body["public_key"].clone();
    let done = browser.answer(&world, key.answer(&options)).await;
    assert_eq!(done.body["status"], "completed", "{:?}", done.body);
}

#[tokio::test]
async fn a_challenge_is_given_only_for_the_webauthn_step_of_ones_own_sign_in() {
    let world = world().await;
    let (mut browser, _key) = registered_key(&world).await;

    browser.start(&world).await;
    let early = browser.options(&world).await;
    assert_eq!(early.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(early.code(), "authentication.unexpected_step");

    // Without the CSRF token of the sign-in.
    browser.identifier(&world, "ana@example.com").await;
    browser.password(&world, PASSWORD).await;
    let mut forged = browser.clone();
    forged.csrf_token = Some("0".repeat(64));
    let refused = forged.options(&world).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    // Another browser has no sign-in to ask about.
    let mut stranger = Browser::default();
    let refused = stranger.options(&world).await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn registering_needs_a_session_and_its_csrf_token() {
    let world = world().await;
    let mut nobody = Browser::default();
    let refused = nobody
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/webauthn/registrations",
            None,
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);

    let mut browser = Browser::signed_in_with_password(&world).await;
    let mut forged = browser.clone();
    forged.csrf_token = None;
    let refused = forged
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/webauthn/registrations",
            None,
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);

    // A registration that is not one, and an answer from another site.
    let refused = browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/webauthn/registrations/not-an-identifier",
            Some(serde_json::json!({ "client_data": "e30", "attestation_object": "oA" })),
        )
        .await;
    assert_eq!(refused.code(), "credential.webauthn_registration_not_found");
    let elsewhere = SoftwareAuthenticator::new("https://evil.example");
    let refused = browser.register(&world, &elsewhere).await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "credential.webauthn_registration_refused");
}

#[tokio::test]
async fn a_key_registered_in_one_tenant_is_not_offered_in_another() {
    let world = world().await;
    let (_, key) = registered_key(&world).await;
    // Globex has no Ana: a sign-in there never reaches a key step, and the
    // key's answer is not something its sign-in takes.
    let mut browser = Browser::default();
    browser
        .send(
            &world,
            Method::POST,
            "/tenants/globex/interaction/sign-in",
            None,
        )
        .await;
    let refused = browser
        .send(
            &world,
            Method::POST,
            "/tenants/globex/interaction/sign-in/steps/webauthn",
            Some(key.answer(&serde_json::json!({ "challenge": "AA", "rpId": "auth.example" }))),
        )
        .await;
    assert_eq!(refused.code(), "authentication.unexpected_step");
}

impl Browser {
    async fn register_passkey(&mut self, world: &World, key: &SoftwareAuthenticator) -> Reply {
        let begun = self
            .send(
                world,
                Method::POST,
                "/tenants/acme/interaction/webauthn/registrations",
                Some(serde_json::json!({ "passkey": true })),
            )
            .await;
        assert_eq!(begun.status, StatusCode::CREATED, "{:?}", begun.body);
        let id = begun.body["registration_id"]
            .as_str()
            .expect("an identifier")
            .to_owned();
        let body = key.register(&begun.body["public_key"]);
        self.send(
            world,
            Method::POST,
            &format!("/tenants/acme/interaction/webauthn/registrations/{id}"),
            Some(body),
        )
        .await
    }

    async fn passkey_options(&mut self, world: &World, tenant: &str) -> Reply {
        self.send(
            world,
            Method::POST,
            &format!("/tenants/{tenant}/interaction/sign-in/steps/passkey/options"),
            None,
        )
        .await
    }

    async fn passkey_answer(
        &mut self,
        world: &World,
        tenant: &str,
        body: serde_json::Value,
    ) -> Reply {
        self.send(
            world,
            Method::POST,
            &format!("/tenants/{tenant}/interaction/sign-in/steps/passkey"),
            Some(body),
        )
        .await
    }

    /// A new sign-in in this browser, answered by `key` at once.
    async fn sign_in_with_passkey(
        &mut self,
        world: &World,
        tenant: &str,
        key: &SoftwareAuthenticator,
    ) -> Reply {
        self.send(
            world,
            Method::POST,
            &format!("/tenants/{tenant}/interaction/sign-in"),
            None,
        )
        .await;
        let options = self.passkey_options(world, tenant).await;
        assert_eq!(options.status, StatusCode::OK, "{:?}", options.body);
        let answer = key.answer(&options.body["public_key"]);
        self.passkey_answer(world, tenant, answer).await
    }
}

/// A passkey that holds a user handle, for a user of no tenant here.
fn unregistered_passkey() -> SoftwareAuthenticator {
    let passkey = SoftwareAuthenticator::passkey(ORIGIN);
    let _registration = passkey.register(&serde_json::json!({
        "challenge": "AA", "rp": { "id": "auth.example" }, "user": { "id": "AAAAAAAAAAAAAAAAAAAAAA" }
    }));
    passkey
}

async fn registered_passkey(world: &World) -> SoftwareAuthenticator {
    let mut browser = Browser::signed_in_with_password(world).await;
    let key = SoftwareAuthenticator::passkey(ORIGIN);
    let registered = browser.register_passkey(world, &key).await;
    assert_eq!(
        registered.status,
        StatusCode::CREATED,
        "{:?}",
        registered.body
    );
    assert_eq!(registered.body["name"], "Software passkey");
    key
}

#[tokio::test]
async fn a_passkey_is_asked_for_as_discoverable_and_names_the_tenant() {
    let world = world().await;
    let mut browser = Browser::signed_in_with_password(&world).await;
    let begun = browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/webauthn/registrations",
            Some(serde_json::json!({ "passkey": true })),
        )
        .await;
    assert_eq!(begun.status, StatusCode::CREATED, "{:?}", begun.body);
    let options = &begun.body["public_key"];
    assert_eq!(
        options["authenticatorSelection"],
        serde_json::json!({ "residentKey": "required", "userVerification": "required" })
    );
    assert_eq!(options["user"]["displayName"], "Ana Lima (ACME)");
    assert_eq!(options["user"]["name"], "ana@example.com");

    // No body, or a passkey not asked for, is a security key.
    let key = browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/webauthn/registrations",
            Some(serde_json::json!({ "passkey": false })),
        )
        .await;
    assert_eq!(
        key.body["public_key"]["authenticatorSelection"]["residentKey"],
        "preferred"
    );
    assert_eq!(key.body["public_key"]["user"]["displayName"], "Ana Lima");
    let refused = browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/webauthn/registrations",
            Some(serde_json::json!({ "passkey": "yes" })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn a_passkey_registration_needs_the_person_verified() {
    let world = world().await;
    let mut browser = Browser::signed_in_with_password(&world).await;
    let unlocked_by_nobody = SoftwareAuthenticator::new(ORIGIN);
    let refused = browser.register_passkey(&world, &unlocked_by_nobody).await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "credential.webauthn_registration_refused");
}

#[tokio::test]
async fn a_person_signs_in_with_a_passkey_alone() {
    let world = world().await;
    let key = registered_passkey(&world).await;

    let mut browser = Browser::default();
    let started = browser.start(&world).await;
    assert_eq!(started.body["step"], "identifier");
    let options = browser.passkey_options(&world, "acme").await;
    assert_eq!(options.status, StatusCode::OK, "{:?}", options.body);
    let public_key = &options.body["public_key"];
    assert_eq!(public_key["rpId"], "auth.example");
    assert_eq!(public_key["allowCredentials"], serde_json::json!([]));
    assert_eq!(public_key["userVerification"], "required");

    let done = browser
        .passkey_answer(&world, "acme", key.answer(public_key))
        .await;
    assert_eq!(done.body["status"], "completed", "{:?}", done.body);
    let session = browser.session(&world, "acme").await;
    assert_eq!(session.body["assurance"], "phishing_resistant");
    assert_eq!(session.body["methods"], serde_json::json!(["passkey"]));
}

#[tokio::test]
async fn a_passkey_satisfies_a_policy_that_requires_a_second_factor() {
    let world = world().await;
    let key = registered_passkey(&world).await;
    let mut settings = world
        .tenants
        .get(&world.acme)
        .await
        .expect("tenant")
        .snapshot()
        .settings
        .clone();
    settings.authentication.second_factor = SecondFactorPolicy::Required;
    world
        .tenants
        .change_settings(&world.acme, settings, Caller::system())
        .await
        .expect("settings");

    let mut browser = Browser::default();
    let done = browser.sign_in_with_passkey(&world, "acme", &key).await;
    assert_eq!(done.body["status"], "completed", "{:?}", done.body);
}

#[tokio::test]
async fn a_password_sign_in_still_asks_for_the_key_and_takes_the_passkey_for_it() {
    let world = world().await;
    let key = registered_passkey(&world).await;
    let mut browser = Browser::default();
    browser.up_to_the_key(&world).await;
    let options = browser.options(&world).await.body["public_key"].clone();
    assert_eq!(options["allowCredentials"][0]["id"], key.credential_id());
    let done = browser.answer(&world, key.answer(&options)).await;
    assert_eq!(done.body["status"], "completed", "{:?}", done.body);
    let session = browser.session(&world, "acme").await;
    assert_eq!(
        session.body["methods"],
        serde_json::json!(["password", "webauthn"])
    );
}

#[tokio::test]
async fn a_passkey_answer_that_does_not_hold_is_a_rejection() {
    let world = world().await;
    let key = registered_passkey(&world).await;
    let mut browser = Browser::default();
    browser.start(&world).await;

    let rejected = |reply: &Reply| {
        assert_eq!(
            (reply.body["status"].as_str(), reply.body["step"].as_str()),
            (Some("rejected"), Some("identifier")),
            "{:?}",
            reply.body
        );
    };
    // Without the user handle, which is what names the person.
    let options = browser.passkey_options(&world, "acme").await.body["public_key"].clone();
    let mut answer = key.answer(&options);
    answer["user_handle"] = serde_json::Value::Null;
    rejected(&browser.passkey_answer(&world, "acme", answer).await);
    // Without the person verified.
    let options = browser.passkey_options(&world, "acme").await.body["public_key"].clone();
    let unverified = key.without_verification();
    let mut answer = unverified.answer(&options);
    answer["user_handle"] = key.answer(&options)["user_handle"].clone();
    rejected(&browser.passkey_answer(&world, "acme", answer).await);
    // A passkey nobody registered, and an answer to a used challenge.
    let options = browser.passkey_options(&world, "acme").await.body["public_key"].clone();
    let stranger = unregistered_passkey();
    rejected(
        &browser
            .passkey_answer(&world, "acme", stranger.answer(&options))
            .await,
    );
    rejected(
        &browser
            .passkey_answer(&world, "acme", key.answer(&options))
            .await,
    );

    // The sign-in still waits for the identifier, and a passkey that holds
    // signs the person in.
    let done = browser.sign_in_with_passkey(&world, "acme", &key).await;
    assert_eq!(done.body["status"], "completed", "{:?}", done.body);
}

#[tokio::test]
async fn a_passkey_is_taken_only_at_the_start_of_a_sign_in() {
    let world = world().await;
    let key = registered_passkey(&world).await;
    let mut browser = Browser::default();
    browser.start(&world).await;
    let options = browser.passkey_options(&world, "acme").await.body["public_key"].clone();
    browser.identifier(&world, "ana@example.com").await;
    let refused = browser.passkey_options(&world, "acme").await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "authentication.unexpected_step");
    let refused = browser
        .passkey_answer(&world, "acme", key.answer(&options))
        .await;
    assert_eq!(refused.code(), "authentication.unexpected_step");
}

#[tokio::test]
async fn a_passkey_of_one_tenant_is_not_accepted_in_another() {
    let world = world().await;
    let key = registered_passkey(&world).await;
    let mut browser = Browser::default();
    let refused = browser.sign_in_with_passkey(&world, "globex", &key).await;
    assert_eq!(refused.body["status"], "rejected", "{:?}", refused.body);
    assert!(
        world
            .identity
            .find_by_login(&world.globex, "ana@example.com")
            .await
            .expect("lookup")
            .is_none(),
        "Globex never had Ana"
    );
}

#[tokio::test]
async fn a_passkey_of_a_user_who_may_not_sign_in_is_a_rejection() {
    let world = world().await;
    let key = registered_passkey(&world).await;
    let ana = world
        .identity
        .find_by_login(&world.acme, "ana@example.com")
        .await
        .expect("lookup")
        .expect("Ana");
    world
        .identity
        .suspend(&world.acme, ana.id(), "a test", Caller::system())
        .await
        .expect("suspended");
    let mut browser = Browser::default();
    let refused = browser.sign_in_with_passkey(&world, "acme", &key).await;
    assert_eq!(refused.body["status"], "rejected", "{:?}", refused.body);
}

#[tokio::test]
async fn passkey_answers_are_counted_against_the_address() {
    let world = world().await;
    let key = registered_passkey(&world).await;
    let address: SocketAddr = "203.0.113.7:4000".parse().expect("address");
    let stranger = unregistered_passkey();
    // Fifty answers from one address, the address's limit: ten times the
    // tenant's five, as for passwords.
    for _ in 0..50 {
        let mut browser = Browser {
            address: Some(address),
            ..Browser::default()
        };
        let refused = browser
            .sign_in_with_passkey(&world, "acme", &stranger)
            .await;
        assert_eq!(refused.body["status"], "rejected", "{:?}", refused.body);
    }
    // Now even the right passkey waits, from that address.
    let mut browser = Browser {
        address: Some(address),
        ..Browser::default()
    };
    let limited = browser.sign_in_with_passkey(&world, "acme", &key).await;
    assert_eq!(
        limited.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{:?}",
        limited.body
    );
    assert_eq!(limited.code(), "authentication.too_many_attempts");
    // From another address it is not.
    let mut elsewhere = Browser {
        address: Some("198.51.100.2:4000".parse().expect("address")),
        ..Browser::default()
    };
    let done = elsewhere.sign_in_with_passkey(&world, "acme", &key).await;
    assert_eq!(done.body["status"], "completed", "{:?}", done.body);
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

#[tokio::test]
async fn a_person_who_lost_their_key_gives_a_recovery_code_in_its_place() {
    let world = world().await;
    let (mut browser, _key) = registered_key(&world).await;
    let codes = world
        .recovery_codes
        .generate(&world.acme, world.ana, Caller::system())
        .await
        .expect("generate");
    let written_down = codes.codes().next().expect("a code").to_owned();

    browser.up_to_the_key(&world).await;
    let body = serde_json::json!({ "code": written_down });
    let done = browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/recovery_code",
            Some(body),
        )
        .await;
    assert_eq!(done.body["status"], "completed", "{:?}", done.body);
    let session = browser.session(&world, "acme").await;
    assert_eq!(session.body["assurance"], "multi_factor");
    assert_eq!(
        session.body["methods"],
        serde_json::json!(["password", "recovery_code"])
    );
}

#[tokio::test]
async fn the_first_key_comes_with_recovery_codes_shown_once() {
    let world = world().await;
    let mut browser = Browser::signed_in_with_password(&world).await;
    let first = browser
        .register(&world, &SoftwareAuthenticator::new(ORIGIN))
        .await;
    assert_eq!(first.status, StatusCode::CREATED, "{:?}", first.body);
    assert_eq!(
        first.body["recovery_codes"].as_array().map(Vec::len),
        Some(10)
    );
    let second = browser
        .register(&world, &SoftwareAuthenticator::new(ORIGIN))
        .await;
    assert_eq!(second.status, StatusCode::CREATED);
    assert!(second.body.get("recovery_codes").is_none());
    let factors = browser
        .send(
            &world,
            Method::GET,
            "/tenants/acme/interaction/factors",
            None,
        )
        .await;
    assert_eq!(factors.body["keys"].as_array().map(Vec::len), Some(2));
    assert_eq!(factors.body["recovery_codes"]["remaining"], 10);
    // Without `HODOR_SECRET_KEYS` in this world, no application is offered.
    assert!(factors.body["authenticator_application"].is_null());
    let offered = browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/factors/authenticator-application",
            None,
        )
        .await;
    assert_eq!(offered.status, StatusCode::NOT_FOUND);
    assert_eq!(offered.code(), "credential.totp_unavailable");
}

#[tokio::test]
async fn a_person_renames_and_removes_their_key_and_it_no_longer_answers() {
    let world = world().await;
    let (mut browser, key) = registered_key(&world).await;
    let listed = browser
        .send(
            &world,
            Method::GET,
            "/tenants/acme/interaction/factors",
            None,
        )
        .await;
    let id = listed.body["keys"][0]["id"]
        .as_str()
        .expect("id")
        .to_owned();
    assert_eq!(listed.body["keys"][0]["passkey"], false);
    assert!(listed.body["keys"][0]["last_used_at"].is_null());

    let renamed = browser
        .send(
            &world,
            Method::PATCH,
            &format!("/tenants/acme/interaction/factors/keys/{id}"),
            Some(serde_json::json!({ "name": "Office key" })),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::OK, "{:?}", renamed.body);
    assert_eq!(renamed.body["name"], "Office key");
    let refused = browser
        .send(
            &world,
            Method::PATCH,
            &format!("/tenants/acme/interaction/factors/keys/{id}"),
            Some(serde_json::json!({ "name": "   " })),
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.code(), "credential.webauthn_name_invalid");
    for unknown in ["0193f1d1-0000-7000-8000-000000000000", "not-an-identifier"] {
        let missing = browser
            .send(
                &world,
                Method::DELETE,
                &format!("/tenants/acme/interaction/factors/keys/{unknown}"),
                None,
            )
            .await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND, "{unknown}");
        assert_eq!(missing.code(), "credential.webauthn_credential_not_found");
    }

    let removed = browser
        .send(
            &world,
            Method::DELETE,
            &format!("/tenants/acme/interaction/factors/keys/{id}"),
            None,
        )
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    // The key is no longer asked for, and the codes went with it.
    let mut again = Browser::default();
    again.start(&world).await;
    again.identifier(&world, "ana@example.com").await;
    let done = again.password(&world, PASSWORD).await;
    assert_eq!(done.body["status"], "completed", "{:?}", done.body);
    let left = browser
        .send(
            &world,
            Method::GET,
            "/tenants/acme/interaction/factors",
            None,
        )
        .await;
    assert_eq!(left.body["keys"], serde_json::json!([]));
    assert_eq!(left.body["recovery_codes"]["remaining"], 0);
    drop(key);
}
