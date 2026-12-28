//! Signing in through an identity provider, over HTTP, against the real
//! contexts on their in-memory ports and a provider that signs real
//! tokens. Above all: the ways an account must not be reachable.

#[path = "support/held_keys.rs"]
mod held_keys_support;
#[path = "support/personal_data.rs"]
mod personal_data_support;
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use hodor_adapters_crypto::testing::{CLIENT_ID, CLIENT_SECRET, SigningKey, TestProvider};
use hodor_adapters_crypto::{AwsLcHmacSha256, AwsLcVerifier, Sha256Digest};
use hodor_adapters_ldap::LdapDirectoryClient;
use hodor_adapters_ldap::testing::{BASE, BIND_NAME, BIND_PASSWORD, Person, TestDirectory};
use hodor_authentication::api::{
    AccountService, AttemptGuard, AuthFlow, AuthenticationService, FlowEngine,
    IdentifierAuthenticator, LockoutRules, PasswordAuthenticator,
};
use hodor_authentication::testing::{
    InMemoryAttempts, InMemoryTransactions, InMemoryVerificationTokens,
};
use hodor_credential::api::{CredentialService, NewPassword, PasswordRules};
use hodor_credential::testing::{FakeHasher, InMemoryPasswords};
use hodor_federation::api::{
    AppleSettings, CreateProvider, DirectoryAnswer, DirectoryClient, DirectoryQuery,
    DirectorySettings, EXTERNAL_STEP, ExternalIdentityAuthenticator, ExternalSignIn,
    FACEBOOK_GRAPH_VERSION, FacebookClient, FederationService, GitHubClient, KeptAnswer,
    LockoutPolicy, MicrosoftSettings, OpenIdClient, ProviderId, ProviderKind, ProviderSettings,
    ProviderStatus, SamlClient, SamlSettings, saml_service_provider,
};
use hodor_federation::testing::{InMemoryFederation, InMemoryVerifiedDomains};
use hodor_identity::api::{
    AttributeService, AttributeSettings, AttributeType, CreateUser, IdentifierKind,
    IdentityService, Profile, UserKind,
};
use hodor_identity::testing::{
    FixedGroupPolicy, InMemoryAttributeSchema, InMemoryGroups, InMemoryUsers,
};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::sealing::testing::FakeSecretBox;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{
    Caller, Digest as _, DomainError, HttpClient, HttpRequest, HttpResponse, Secret, TenantContext,
    Timestamp, UserId,
};
use hodor_notification::api::Notifier;
use hodor_notification::testing::InMemoryMessages;
use hodor_protocol_http::{
    InteractionState, Limits, ResolvedTenant, TenantResolver, TenantStatus, interaction_routes,
    public_router,
};
use hodor_saml::testing::{ResponseDraft, TestIdentityProvider, encode};
use hodor_session::api::SessionService;
use hodor_session::testing::{InMemorySessions, SequentialRandom};
use hodor_tenant::api::{CreateTenant, TenantService};
use hodor_tenant::testing::InMemoryTenants;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::Mutex;
use time::Duration;
use tower::ServiceExt as _;

const HOST: &str = "auth.example";
const PUBLIC: &str = "https://auth.example";
const ISSUER: &str = "https://provider.example.com";
const NOW: i64 = 1_800_000_000;
const PASSWORD: &str = "correct horse battery staple";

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

/// GitHub, as far as Hodor talks to it: it answers a code with a token,
/// and a token with who the person is. Every request is kept.
#[derive(Clone, Default)]
struct FakeGitHub {
    /// What `/user` answers, and what `/user/emails` answers.
    person: Arc<Mutex<(Value, Value)>>,
    requests: Arc<Mutex<Vec<HttpRequest>>>,
}

impl FakeGitHub {
    fn is(&self, user: Value, emails: Value) {
        *self.person.lock().expect("person") = (user, emails);
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().expect("requests").clone()
    }
}

#[async_trait::async_trait]
impl HttpClient for FakeGitHub {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, DomainError> {
        self.requests
            .lock()
            .expect("requests")
            .push(request.clone());
        let (user, emails) = self.person.lock().expect("person").clone();
        let answer = |status: u16, body: Value| HttpResponse {
            status,
            headers: Vec::new(),
            body: body.to_string().into_bytes(),
        };
        let authorized = request
            .headers
            .iter()
            .any(|(name, value)| name == "authorization" && value == "Bearer token-of-github");
        Ok(match request.url.as_str() {
            "https://github.com/login/oauth/access_token" => {
                let form: HashMap<String, String> =
                    form_urlencoded::parse(request.body.as_deref().unwrap_or_default())
                        .into_owned()
                        .collect();
                let good = form.get("code").map(String::as_str) == Some("github-code")
                    && form.get("client_secret").map(String::as_str) == Some(CLIENT_SECRET);
                if good {
                    answer(
                        200,
                        json!({ "access_token": "token-of-github", "token_type": "bearer" }),
                    )
                } else {
                    // As GitHub does: a refusal with status 200.
                    answer(200, json!({ "error": "bad_verification_code" }))
                }
            }
            "https://api.github.com/user" if authorized => answer(200, user),
            "https://api.github.com/user/emails" if authorized => answer(200, emails),
            _ => answer(401, json!({ "message": "Bad credentials" })),
        })
    }
}

/// Facebook, as far as Hodor talks to it: it answers a code with a token,
/// and a token with the person. Every request is kept.
#[derive(Clone, Default)]
struct FakeFacebook {
    /// What the Graph interface's `/me` answers.
    person: Arc<Mutex<Value>>,
    requests: Arc<Mutex<Vec<HttpRequest>>>,
}

impl FakeFacebook {
    fn is(&self, person: Value) {
        *self.person.lock().expect("person") = person;
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().expect("requests").clone()
    }
}

#[async_trait::async_trait]
impl HttpClient for FakeFacebook {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, DomainError> {
        self.requests
            .lock()
            .expect("requests")
            .push(request.clone());
        let person = self.person.lock().expect("person").clone();
        let answer = |status: u16, body: Value| HttpResponse {
            status,
            headers: Vec::new(),
            body: body.to_string().into_bytes(),
        };
        let graph = format!("https://graph.facebook.com/{FACEBOOK_GRAPH_VERSION}");
        let path = request.url.split('?').next().unwrap_or_default();
        let authorized = request
            .headers
            .iter()
            .any(|(name, value)| name == "authorization" && value == "Bearer token-of-facebook");
        Ok(if path == format!("{graph}/oauth/access_token") {
            let form: HashMap<String, String> =
                form_urlencoded::parse(request.body.as_deref().unwrap_or_default())
                    .into_owned()
                    .collect();
            if form.get("code").map(String::as_str) == Some("facebook-code")
                && form.get("client_secret").map(String::as_str) == Some(CLIENT_SECRET)
            {
                answer(
                    200,
                    json!({ "access_token": "token-of-facebook", "token_type": "bearer", "expires_in": 5_183_944 }),
                )
            } else {
                answer(
                    400,
                    json!({ "error": { "message": "Invalid verification code format.", "type": "OAuthException", "code": 100 } }),
                )
            }
        } else if path == format!("{graph}/me") && authorized {
            answer(200, person)
        } else {
            answer(
                400,
                json!({ "error": { "message": "An active access token must be used.", "type": "OAuthException", "code": 2500 } }),
            )
        })
    }
}

struct World {
    router: Router,
    clock: Arc<FixedClock>,
    units_of_work: InMemoryUnitOfWorkFactory,
    provider: TestProvider,
    /// A provider acting as Sign in with Apple, at Apple's addresses.
    apple: TestProvider,
    /// A provider acting as Microsoft's identity platform, at its
    /// addresses.
    microsoft: TestProvider,
    /// The key that signs ID tokens as Apple and as Microsoft: RS256, as
    /// both sign.
    platform_key: SigningKey,
    github: FakeGitHub,
    facebook: FakeFacebook,
    /// A provider acting as LinkedIn, at its addresses.
    linkedin: TestProvider,
    key: SigningKey,
    federation: FederationService,
    identity: IdentityService,
    attributes: AttributeService,
    groups: hodor_identity::api::GroupService,
    credentials: CredentialService,
    acme: TenantContext,
    /// The provider `example` of the tenant acme.
    example: ProviderId,
    /// The federation stores, to look at what is kept.
    stores: InMemoryFederation,
    /// The domains each tenant holds verified.
    verified_domains: InMemoryVerifiedDomains,
    /// The sign-in through providers, as the authentication context
    /// reaches it when a sign-in completes.
    external: ExternalSignIn,
}

fn settings(creates_users: bool) -> ProviderSettings {
    ProviderSettings {
        saml: None,
        display_name: "Example".to_owned(),
        issuer: ISSUER.to_owned(),
        client_id: CLIENT_ID.to_owned(),
        scopes: ProviderSettings::default_scopes(),
        creates_users,
        trusts_email: false,
        automatic_linking_domains: Vec::new(),
        directory: None,
        // Given only where the tenant's schema has the attribute.
        apple: None,
        microsoft: None,
        custom_attributes: [
            ("department", "dept"),
            ("badge_number", "badge"),
            ("start_date", "start"),
        ]
        .into_iter()
        .map(|(name, claim)| (name.to_owned(), claim.to_owned()))
        .collect(),
        precedence: Default::default(),
        group_mappings: Vec::new(),
        on_disable: Default::default(),
    }
}

async fn world() -> World {
    world_with(None).await
}

/// A world whose sign-in can also ask this directory, as
/// `host:port`, through this client.
async fn world_with(directory: Option<(String, Arc<dyn DirectoryClient>)>) -> World {
    let units_of_work = InMemoryUnitOfWorkFactory::default();
    let clock = Arc::new(FixedClock::at(
        Timestamp::from_unix_timestamp(NOW).expect("a time"),
    ));
    let digest = Arc::new(Sha256Digest);
    let units = || Arc::new(units_of_work.clone());

    let tenant_rows = InMemoryTenants::default();
    let tenants = TenantService::new(
        units(),
        Arc::new(tenant_rows.clone()),
        Arc::new(tenant_rows),
        clock.clone(),
    );
    let users = Arc::new(InMemoryUsers::default());
    let identity = IdentityService::new(units(), users.clone(), clock.clone());
    let attributes = AttributeService::new(
        units(),
        Arc::new(InMemoryAttributeSchema::default()),
        users.clone(),
        identity.clone(),
        clock.clone(),
    );
    let groups = hodor_identity::api::GroupService::new(
        units(),
        Arc::new(InMemoryGroups::default()),
        users,
        Arc::new(FixedGroupPolicy(5)),
        clock.clone(),
    );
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

    let key = SigningKey::p256();
    let provider = TestProvider::new(ISSUER, &[("key-1", &key)]);
    let platform_key = SigningKey::rsa();
    let apple = TestProvider::at(
        APPLE,
        APPLE,
        apple_description(),
        &[("apple-key", &platform_key)],
    );
    let microsoft = TestProvider::at(
        MICROSOFT,
        ORGANIZATIONS,
        microsoft_description(),
        &[("microsoft-key", &platform_key)],
    );
    let linkedin = TestProvider::at(
        LINKEDIN,
        LINKEDIN_ISSUER,
        linkedin_description(),
        &[("linkedin-key", &platform_key)],
    );
    let stores = InMemoryFederation::default();
    let verified_domains = InMemoryVerifiedDomains::default();
    // A directory in a container is reached in the clear at a private
    // address: both lists name it, as they would on a development stack.
    let hosts: Vec<String> = directory.iter().map(|(host, _)| host.clone()).collect();
    let federation = FederationService::new(
        units(),
        Arc::new(stores.clone()),
        Arc::new(stores.clone()),
        Arc::new(FakeSecretBox),
        clock.clone(),
    )
    .allowing_development_hosts(&hosts)
    .allowing_directory_hosts(&hosts)
    .with_held_keys(Arc::new(held_keys_support::Held::new()))
    .with_mapped_groups(Arc::new(stores.clone()), groups.clone());
    let openid = OpenIdClient::new(
        Arc::new(Providers {
            elsewhere: provider.clone(),
            apple: apple.clone(),
            microsoft: microsoft.clone(),
            linkedin: linkedin.clone(),
        }),
        Arc::new(AwsLcVerifier),
        digest.clone(),
        Arc::new(SequentialRandom::default()),
        clock.clone(),
    );
    let github = FakeGitHub::default();
    let facebook = FakeFacebook::default();
    let external = ExternalSignIn::new(
        federation.clone(),
        openid,
        GitHubClient::new(
            Arc::new(github.clone()),
            Arc::new(SequentialRandom::default()),
        ),
        FacebookClient::new(
            Arc::new(facebook.clone()),
            Arc::new(SequentialRandom::default()),
            Arc::new(AwsLcHmacSha256),
        ),
        SamlClient::new(Arc::new(SequentialRandom::default())),
        identity.clone(),
        Arc::new(stores.clone()),
        units(),
        Arc::new(FakeSecretBox),
        digest.clone(),
        clock.clone(),
        PUBLIC,
    )
    .with_attributes(attributes.clone())
    .with_linking(Arc::new(stores.clone()), Arc::new(verified_domains.clone()));
    let external = match directory {
        Some((_, client)) => {
            external.with_directories(client, guard.clone(), Arc::new(FiveAttempts))
        }
        None => external,
    };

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
        .with(Arc::new(ExternalIdentityAuthenticator::new(
            external.clone(),
        )));
    let accounts = AccountService::new(
        units(),
        Arc::new(InMemoryVerificationTokens::default()),
        identity.clone(),
        credentials.clone(),
        sessions.clone(),
        tenants.clone(),
        Notifier::new(Arc::new(InMemoryMessages::default()), clock.clone()),
        guard,
        digest.clone(),
        Arc::new(SequentialRandom::default()),
        clock.clone(),
        PUBLIC,
    );
    let authentication = AuthenticationService::new(
        units(),
        Arc::new(InMemoryTransactions::default()),
        engine,
        AuthFlow::built_in().with_alternative(EXTERNAL_STEP, EXTERNAL_STEP),
        identity.clone(),
        sessions.clone(),
        tenants.clone(),
        digest.clone(),
        Arc::new(SequentialRandom::default()),
        clock.clone(),
    )
    .expect("the flow with its alternative is valid")
    .with_completion(Arc::new(external.clone()));

    let mut contexts = Vec::new();
    for slug in ["acme", "globex"] {
        let created = tenants
            .create(
                CreateTenant {
                    slug: slug.to_owned(),
                    display_name: slug.to_owned(),
                    open_registration: false,
                    system: false,
                },
                Caller::system(),
            )
            .await
            .expect("tenant");
        contexts.push(TenantContext::assume(created.id()));
    }
    let (acme, globex) = (contexts[0].clone(), contexts[1].clone());
    let example = federation
        .create_provider(
            &acme,
            CreateProvider {
                alias: "example".to_owned(),
                kind: ProviderKind::OpenIdConnect,
                settings: settings(true),
                client_secret: Secret::from(CLIENT_SECRET.to_owned()),
            },
            Caller::system(),
        )
        .await
        .expect("provider")
        .id();

    let factors = hodor_authentication::api::FactorService::new(
        identity.clone(),
        tenants.clone(),
        webauthn_service(units_of_work.clone(), clock.clone()),
        hodor_credential::api::RecoveryCodeService::new(
            Arc::new(units_of_work.clone()),
            Arc::new(hodor_credential::testing::InMemoryRecoveryCodes::default()),
            Arc::new(hodor_adapters_crypto::Sha256Digest),
            Arc::new(hodor_adapters_crypto::OsRandom),
            clock.clone(),
        ),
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
        external: Some(external.clone()),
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
            globex,
        }),
        Router::new().nest("/interaction", interaction_routes(state)),
        Router::new(),
        Limits::default(),
    );
    World {
        router,
        clock,
        units_of_work,
        provider,
        apple,
        microsoft,
        platform_key,
        github,
        facebook,
        linkedin,
        key,
        federation,
        identity,
        attributes,
        groups,
        credentials,
        acme,
        example,
        stores,
        verified_domains,
        external,
    }
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Reply {
    fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or_default()
    }

    fn sign_in_status(&self) -> &str {
        self.body["status"].as_str().unwrap_or_default()
    }
}

/// A browser, as far as these tests need one.
#[derive(Default, Clone)]
struct Browser {
    cookies: BTreeMap<String, String>,
    csrf_token: Option<String>,
}

/// What a browser carries away to a provider and back.
struct Departure {
    state: String,
    nonce: String,
}

impl Browser {
    async fn send(
        &mut self,
        world: &World,
        method: Method,
        path: &str,
        body: Option<Value>,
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
        let request = match body {
            Some(body) => request
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        }
        .expect("request");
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
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        };
        for cookie in reply.headers.get_all(header::SET_COOKIE) {
            let cookie = cookie.to_str().expect("ascii");
            let (name, value) = cookie
                .split(';')
                .next()
                .and_then(|pair| pair.split_once('='))
                .expect("name=value");
            if cookie.contains("Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }
        if let Some(token) = reply.body["csrf_token"].as_str() {
            self.csrf_token = Some(token.to_owned());
        }
        reply
    }

    /// Starts a sign-in in `tenant` and chooses the provider `alias`.
    async fn leave_for(&mut self, world: &World, tenant: &str, alias: &str) -> Departure {
        let started = self
            .send(
                world,
                Method::POST,
                &format!("/tenants/{tenant}/interaction/sign-in"),
                None,
            )
            .await;
        assert_eq!(started.status, StatusCode::CREATED, "{:?}", started.body);
        self.choose(world, tenant, alias).await
    }

    async fn choose(&mut self, world: &World, tenant: &str, alias: &str) -> Departure {
        let chosen = self
            .send(
                world,
                Method::POST,
                &format!("/tenants/{tenant}/interaction/sign-in/providers/{alias}"),
                None,
            )
            .await;
        assert_eq!(chosen.status, StatusCode::OK, "{:?}", chosen.body);
        let redirect = chosen.body["redirect"].as_str().expect("an address");
        let (address, query) = redirect.split_once('?').expect("a query");
        assert_eq!(address, format!("{ISSUER}/authorize"));
        let sent: HashMap<String, String> = form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        assert_eq!(
            sent["redirect_uri"],
            format!("{PUBLIC}/tenants/{tenant}/account/providers/{alias}/callback"),
            "the provider sends people back to a page of this tenant and provider"
        );
        Departure {
            state: sent["state"].clone(),
            nonce: sent["nonce"].clone(),
        }
    }

    /// Comes back from the provider with a code and a state.
    async fn come_back(
        &mut self,
        world: &World,
        tenant: &str,
        alias: &str,
        code: &str,
        state: &str,
    ) -> Reply {
        self.send(
            world,
            Method::POST,
            &format!("/tenants/{tenant}/interaction/sign-in/providers/{alias}/callback"),
            Some(json!({ "code": code, "state": state })),
        )
        .await
    }

    async fn who(&mut self, world: &World, tenant: &str) -> Reply {
        self.send(
            world,
            Method::GET,
            &format!("/tenants/{tenant}/interaction/session"),
            None,
        )
        .await
    }
}

impl World {
    /// Makes the provider answer `code` with a token for this person and request.
    fn provider_vouches(
        &self,
        code: &str,
        leaving: &Departure,
        subject: &str,
        email: Option<(&str, bool)>,
    ) {
        self.provider_says(code, leaving, subject, email, &json!({}));
    }

    /// As [`World::provider_vouches`], with these claims laid over the
    /// usual ones; a claim given as `null` is left out.
    fn provider_says(
        &self,
        code: &str,
        leaving: &Departure,
        subject: &str,
        email: Option<(&str, bool)>,
        said: &serde_json::Value,
    ) {
        let mut claims = json!({
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "sub": subject,
            "exp": NOW + 300,
            "iat": NOW,
            "nonce": leaving.nonce,
            "name": "Bia Example",
            "locale": "pt-BR",
            "given_name": "Bia",
            "family_name": "Example",
            "phone_number": "+1 (604) 555-1234",
            "phone_number_verified": true,
            "address": { "locality": "Recife", "country": "BR", "region": 26 },
            "birthdate": "the twelfth of April",
            "website": 7,
            "dept": " Sales ",
            "badge": "4512",
            "start": "yesterday",
        });
        if let Some((address, verified)) = email {
            claims["email"] = json!(address);
            claims["email_verified"] = json!(verified);
        }
        for (name, value) in said.as_object().into_iter().flatten() {
            match value {
                serde_json::Value::Null => {
                    claims.as_object_mut().expect("an object").remove(name);
                }
                value => claims[name] = value.clone(),
            }
        }
        let token = self
            .key
            .token(&json!({ "alg": "ES256", "kid": "key-1" }), &claims);
        self.provider.answer_code(code, &token);
    }

    /// One whole sign-in through `example`, the provider saying `said`
    /// beside the usual claims.
    async fn sign_in_saying(&self, subject: &str, said: serde_json::Value) -> Reply {
        let mut browser = Browser::default();
        let leaving = browser.leave_for(self, "acme", "example").await;
        self.provider_says(
            "code",
            &leaving,
            subject,
            Some(("bia@example.com", true)),
            &said,
        );
        browser
            .come_back(self, "acme", "example", "code", &leaving.state)
            .await
    }

    /// Replaces the settings of `example` through `change`.
    async fn change_example(&self, change: impl FnOnce(&mut ProviderSettings)) {
        let provider = self
            .federation
            .provider(&self.acme, self.example)
            .await
            .expect("example");
        let mut settings = provider.snapshot().settings.clone();
        change(&mut settings);
        self.federation
            .change_provider(
                &self.acme,
                hodor_federation::api::ChangeProvider {
                    id: self.example,
                    settings,
                },
                Caller::system(),
            )
            .await
            .expect("changed");
    }

    fn payloads(&self, event_type: &str) -> Vec<serde_json::Value> {
        self.units_of_work
            .committed_events()
            .into_iter()
            .filter(|event| event.event_type == event_type)
            .map(|event| event.payload)
            .collect()
    }

    /// One whole sign-in through the provider `example` of acme.
    async fn sign_in(&self, subject: &str, email: Option<(&str, bool)>) -> (Browser, Reply) {
        let mut browser = Browser::default();
        let leaving = browser.leave_for(self, "acme", "example").await;
        self.provider_vouches("code", &leaving, subject, email);
        let reply = browser
            .come_back(self, "acme", "example", "code", &leaving.state)
            .await;
        (browser, reply)
    }

    async fn user_with(&self, address: &str) -> Option<UserId> {
        self.identity
            .find_by_login(&self.acme, address)
            .await
            .expect("find")
            .map(|user| user.id())
    }

    fn refusals(&self) -> Vec<String> {
        self.units_of_work
            .committed_events()
            .iter()
            .filter(|event| event.event_type == "federation.sign_in_refused")
            .map(|event| {
                event.payload["reason"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned()
            })
            .collect()
    }

    fn count(&self, event_type: &str) -> usize {
        self.units_of_work
            .committed_event_types()
            .iter()
            .filter(|name| *name == event_type)
            .count()
    }

    /// Ana, who registered in acme with a password.
    async fn ana_with_a_password(&self) -> UserId {
        let ana = self
            .identity
            .create(
                &self.acme,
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
        self.credentials
            .set_password(&self.acme, ana, new, false, Caller::system())
            .await
            .expect("password");
        ana
    }
}

/// A rejection that says only that a link waits for the person to prove
/// their account, to the provider `alias` shown as `display_name`.
#[track_caller]
fn waits_for_link(reply: &Reply, alias: &str, display_name: &str) {
    assert_eq!(
        reply.body["link"],
        json!({ "provider": alias, "display_name": display_name }),
        "{:?}",
        reply.body
    );
    let mut rest = Reply {
        status: reply.status,
        headers: reply.headers.clone(),
        body: reply.body.clone(),
    };
    rest.body.as_object_mut().expect("an object").remove("link");
    rejected(&rest);
}

#[track_caller]
fn rejected(reply: &Reply) {
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    assert_eq!(reply.sign_in_status(), "rejected", "{:?}", reply.body);
    assert!(
        reply.headers.get(header::SET_COOKIE).is_none(),
        "no session"
    );
    // Nothing in the answer says why: it has the fields of any rejected
    // step and no other.
    let mut fields: Vec<&str> = reply
        .body
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    assert_eq!(fields, ["attempts_left", "csrf_token", "status", "step"]);
    assert_eq!(
        reply.body["step"], "identifier",
        "the sign-in is where it was"
    );
}

#[tokio::test]
async fn a_person_nobody_knows_is_created_and_signed_in_on_their_first_visit() {
    let world = world().await;
    let (mut browser, reply) = world
        .sign_in("subject-of-bia", Some(("bia@example.com", true)))
        .await;

    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    assert_eq!(reply.sign_in_status(), "completed");
    assert!(browser.cookies.contains_key("__Secure-hodor_session"));
    assert!(!browser.cookies.contains_key("__Secure-hodor_signin"));

    // The session says how the person got in.
    let session = browser.who(&world, "acme").await;
    assert_eq!(session.status, StatusCode::OK);
    assert_eq!(session.body["methods"], json!(["external"]));
    assert_eq!(session.body["assurance"], "single_factor");

    // The user exists with what the provider vouched for, already verified.
    let user = world
        .identity
        .find_by_login(&world.acme, "bia@example.com")
        .await
        .expect("find")
        .expect("created");
    assert_eq!(session.body["user_id"], user.id().to_string());
    assert!(user.may_sign_in());
    assert!(user.snapshot().identifiers[0].is_verified());
    assert_eq!(
        user.snapshot().profile.display_name.as_deref(),
        Some("Bia Example")
    );
    assert_eq!(user.snapshot().profile.locale.as_deref(), Some("pt-BR"));
    // The standard claims the provider gave, by their own names; what
    // breaks a rule or is not text is left out, and the rest kept.
    let claims = &user.snapshot().claims;
    assert_eq!(claims.given_name.as_deref(), Some("Bia"));
    assert_eq!(claims.family_name.as_deref(), Some("Example"));
    assert_eq!(claims.phone_number.as_deref(), Some("+16045551234"));
    assert!(claims.phone_number_verified, "the token said exactly true");
    let address = claims.address.as_ref().expect("an address");
    assert_eq!(address.locality.as_deref(), Some("Recife"));
    assert_eq!(address.region, None);
    assert_eq!(claims.birthdate, None);
    assert_eq!(claims.website, None);

    // And is linked to the external identity.
    let links = world
        .federation
        .links_of(&world.acme, user.id())
        .await
        .expect("links");
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].provider_id, world.example);
    assert_eq!(links[0].subject.expose(), "subject-of-bia");
    for event in [
        "identity.user_created",
        "federation.identity_linked",
        "session.started",
        "authentication.succeeded",
    ] {
        assert_eq!(world.count(event), 1, "{event}");
    }
    assert_eq!(
        world.links_recorded(),
        [("sign_in".into(), "new_person".into(), user.id().to_string())],
        "there was no account to prove"
    );
    assert!(world.refusals().is_empty());
}

impl World {
    /// Gives acme a department, a badge number and a start date.
    async fn with_schema(&self) {
        for (name, kind) in [
            ("department", AttributeType::text()),
            (
                "badge_number",
                AttributeType::Integer {
                    minimum: Some(1),
                    maximum: None,
                },
            ),
            ("start_date", AttributeType::Date),
        ] {
            self.attributes
                .define(
                    &self.acme,
                    name,
                    AttributeSettings::of(kind),
                    Caller::system(),
                )
                .await
                .expect("defined");
        }
    }
}

#[tokio::test]
async fn a_person_created_by_a_provider_gets_the_custom_attributes_it_maps_that_hold() {
    let world = world().await;
    world.with_schema().await;
    let (_, reply) = world
        .sign_in("subject-of-bia", Some(("bia@example.com", true)))
        .await;
    assert_eq!(reply.sign_in_status(), "completed", "{:?}", reply.body);
    let user = world
        .identity
        .find_by_login(&world.acme, "bia@example.com")
        .await
        .expect("find")
        .expect("created");
    // The text trimmed, the number read by the attribute's type, and the
    // date that is not one left out.
    assert_eq!(
        json!(user.snapshot().attributes),
        json!({"department": "Sales", "badge_number": 4512})
    );
    assert_eq!(world.count("identity.attributes_changed"), 1);
    let published = format!("{:?}", world.units_of_work.committed_events());
    assert!(!published.contains("Sales") && !published.contains("4512"));
}

#[tokio::test]
async fn a_later_sign_in_brings_up_to_date_what_the_precedence_names_and_nothing_else() {
    use hodor_federation::api::Precedence;
    let world = world().await;
    world.with_schema().await;
    let reply = world.sign_in_saying("subject-of-bia", json!({})).await;
    assert_eq!(reply.sign_in_status(), "completed", "{:?}", reply.body);
    let bia = world.user_with("bia@example.com").await.expect("created");

    // Without a precedence, every field is set once.
    let changed = json!({
        "name": "Beatriz Example", "given_name": "Beatriz", "family_name": "Other",
        "nickname": "Bea", "dept": "Support", "locale": "en",
    });
    world
        .sign_in_saying("subject-of-bia", changed.clone())
        .await;
    let read = world.identity.get(&world.acme, bia).await.expect("bia");
    assert_eq!(read.snapshot().claims.given_name.as_deref(), Some("Bia"));
    assert_eq!(world.count("federation.profile_synchronized"), 0);

    world
        .change_example(|settings| {
            settings.precedence = [
                ("name", Precedence::Provider),
                ("given_name", Precedence::Provider),
                ("family_name", Precedence::Person),
                ("nickname", Precedence::Person),
                ("locale", Precedence::Once),
                ("custom_attributes.department", Precedence::Provider),
            ]
            .into_iter()
            .map(|(field, precedence)| (field.to_owned(), precedence))
            .collect();
        })
        .await;
    let reply = world
        .sign_in_saying("subject-of-bia", changed.clone())
        .await;
    assert_eq!(reply.sign_in_status(), "completed", "{:?}", reply.body);
    let read = world.identity.get(&world.acme, bia).await.expect("bia");
    let state = read.snapshot();
    // The provider wins its fields; the person keeps theirs, an empty one
    // filled; `once` is left as it was.
    assert_eq!(
        state.profile.display_name.as_deref(),
        Some("Beatriz Example")
    );
    assert_eq!(state.claims.given_name.as_deref(), Some("Beatriz"));
    assert_eq!(state.claims.family_name.as_deref(), Some("Example"));
    assert_eq!(state.claims.nickname.as_deref(), Some("Bea"));
    assert_eq!(state.profile.locale.as_deref(), Some("pt-BR"));
    assert_eq!(state.attributes.get("department"), Some(&json!("Support")));
    let synchronized = world.payloads("federation.profile_synchronized");
    assert_eq!(synchronized.len(), 1);
    assert_eq!(synchronized[0]["user_id"], bia.to_string());
    // No value is said in any event.
    let published = format!("{:?}", world.units_of_work.committed_events());
    assert!(!published.contains("Beatriz") && !published.contains("Support"));

    // The same again changes nothing and says nothing.
    world.sign_in_saying("subject-of-bia", changed).await;
    assert_eq!(world.count("federation.profile_synchronized"), 1);

    // A field the provider wins and no longer gives is removed; the email
    // address is never brought up to date.
    world
        .sign_in_saying(
            "subject-of-bia",
            json!({ "given_name": null, "email": "elsewhere@example.com" }),
        )
        .await;
    let read = world.identity.get(&world.acme, bia).await.expect("bia");
    assert_eq!(read.snapshot().claims.given_name, None);
    assert_eq!(world.user_with("elsewhere@example.com").await, None);
}

#[tokio::test]
async fn a_sign_in_gives_and_takes_away_the_groups_its_mappings_name() {
    use hodor_federation::api::GroupMapping;
    use hodor_identity::api::GroupMember;
    let world = world().await;
    let group = |name: &'static str| {
        let world = &world;
        async move {
            world
                .groups
                .create(&world.acme, name, None, Caller::system())
                .await
                .expect("a group")
                .id()
        }
    };
    let (finance, staff, by_hand) = (
        group("Finance").await,
        group("Staff").await,
        group("Hand").await,
    );
    world
        .change_example(|settings| {
            settings.group_mappings = vec![
                GroupMapping {
                    claim: "groups".to_owned(),
                    value: "finance".to_owned(),
                    group_id: finance,
                },
                GroupMapping {
                    claim: "groups".to_owned(),
                    value: "staff".to_owned(),
                    group_id: staff,
                },
                GroupMapping {
                    claim: "groups".to_owned(),
                    value: "hand".to_owned(),
                    group_id: by_hand,
                },
            ];
        })
        .await;
    let groups_of = |user: UserId| {
        let world = &world;
        async move {
            world
                .groups
                .direct_groups(&world.acme, user)
                .await
                .expect("groups")
        }
    };

    // Created, and given what the claim says at once.
    let reply = world
        .sign_in_saying("subject-of-bia", json!({ "groups": ["finance", "staff"] }))
        .await;
    assert_eq!(reply.sign_in_status(), "completed", "{:?}", reply.body);
    let bia = world.user_with("bia@example.com").await.expect("created");
    assert_eq!(groups_of(bia).await, [finance, staff].into_iter().collect());
    // A group an administrator gave stays the administrator's.
    world
        .groups
        .add_member(
            &world.acme,
            by_hand,
            GroupMember::User(bia),
            Caller::system(),
        )
        .await
        .expect("by hand");

    // Out of `finance` at the provider, out of it here; `hand` named now,
    // but already held, so not recorded as given.
    world
        .sign_in_saying("subject-of-bia", json!({ "groups": ["staff", "hand"] }))
        .await;
    assert_eq!(groups_of(bia).await, [staff, by_hand].into_iter().collect());
    let synchronized = world.payloads("federation.groups_synchronized");
    assert_eq!(synchronized.len(), 2, "{synchronized:?}");
    assert_eq!(synchronized[1]["removed"], json!([finance.to_string()]));
    assert_eq!(synchronized[1]["through"], "sign_in");

    // A claim Hodor cannot read decides nothing.
    world
        .sign_in_saying(
            "subject-of-bia",
            json!({ "groups": null, "_claim_names": { "groups": "src1" },
                    "_claim_sources": { "src1": { "endpoint": "https://graph.example.com" } } }),
        )
        .await;
    assert_eq!(groups_of(bia).await, [staff, by_hand].into_iter().collect());
    // An absent claim means none of its values: `staff` goes, `hand`,
    // which the provider never gave, stays.
    world
        .sign_in_saying("subject-of-bia", json!({ "groups": null }))
        .await;
    assert_eq!(groups_of(bia).await, [by_hand].into_iter().collect());
    let records = world.stores.stored_memberships();
    assert!(records.is_empty(), "{records:?}");
}

#[tokio::test]
async fn the_same_external_identity_is_the_same_user_every_time() {
    let world = world().await;
    let (mut first, _) = world
        .sign_in("subject-of-bia", Some(("bia@example.com", true)))
        .await;
    // Later, with another address at the provider: the subject is what counts.
    let (mut second, reply) = world
        .sign_in("subject-of-bia", Some(("renamed@example.com", true)))
        .await;

    assert_eq!(reply.sign_in_status(), "completed");
    let (one, two) = (
        first.who(&world, "acme").await,
        second.who(&world, "acme").await,
    );
    assert_eq!(one.body["user_id"], two.body["user_id"]);
    assert_eq!(world.count("identity.user_created"), 1, "no second user");
    assert_eq!(world.count("federation.identity_linked"), 1);
    assert_eq!(
        world.user_with("renamed@example.com").await,
        None,
        "the profile is not rewritten"
    );
}

#[tokio::test]
async fn an_external_identity_is_never_let_into_an_existing_account_by_its_email_address() {
    let world = world().await;
    let ana = world.ana_with_a_password().await;

    // Somebody arrives from the provider with ana's address, vouched for.
    let (mut browser, reply) = world
        .sign_in("subject-of-a-stranger", Some(("ana@example.com", true)))
        .await;

    // Asked to sign in to the account, which they cannot.
    waits_for_link(&reply, "example", "Example");
    assert_eq!(
        browser.who(&world, "acme").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(world.refusals(), ["email_belongs_to_a_user"]);
    // Ana's account is exactly as it was: no link, no second user, the
    // same way in.
    assert!(
        world
            .federation
            .links_of(&world.acme, ana)
            .await
            .expect("links")
            .is_empty()
    );
    assert_eq!(world.user_with("ana@example.com").await, Some(ana));
    assert_eq!(world.count("identity.user_created"), 1);
    assert_eq!(world.count("federation.identity_linked"), 0);

    let mut hers = Browser::default();
    hers.send(
        &world,
        Method::POST,
        "/tenants/acme/interaction/sign-in",
        None,
    )
    .await;
    hers.send(
        &world,
        Method::POST,
        "/tenants/acme/interaction/sign-in/steps/identifier",
        Some(json!({ "identifier": "ana@example.com" })),
    )
    .await;
    let signed = hers
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/password",
            Some(json!({ "password": PASSWORD })),
        )
        .await;
    assert_eq!(signed.sign_in_status(), "completed");
    // Her own sign-in, in her own browser, finishes nothing the stranger
    // began: the link waited for the stranger's sign-in.
    assert!(
        world
            .federation
            .links_of(&world.acme, ana)
            .await
            .expect("links")
            .is_empty()
    );
    assert!(world.link_refusals().is_empty());

    // The same in any spelling of the address.
    let (_, reply) = world
        .sign_in("subject-of-another", Some(("ANA@Example.COM", true)))
        .await;
    waits_for_link(&reply, "example", "Example");
}

#[tokio::test]
async fn an_address_the_provider_does_not_vouch_for_creates_nobody() {
    let world = world().await;
    for (subject, email) in [
        ("subject-1", Some(("bia@example.com", false))),
        ("subject-2", None),
    ] {
        let (_, reply) = world.sign_in(subject, email).await;
        rejected(&reply);
    }
    assert_eq!(world.refusals(), ["no_vouched_email", "no_vouched_email"]);
    assert_eq!(world.count("identity.user_created"), 0);
    assert_eq!(world.user_with("bia@example.com").await, None);
}

#[tokio::test]
async fn a_provider_that_does_not_create_users_lets_in_only_whom_it_is_linked_to() {
    let world = world().await;
    let (_, created) = world
        .sign_in("subject-of-bia", Some(("bia@example.com", true)))
        .await;
    assert_eq!(created.sign_in_status(), "completed");

    world
        .federation
        .change_provider(
            &world.acme,
            hodor_federation::api::ChangeProvider {
                id: world.example,
                settings: settings(false),
            },
            Caller::system(),
        )
        .await
        .expect("change");

    let (_, known) = world
        .sign_in("subject-of-bia", Some(("bia@example.com", true)))
        .await;
    assert_eq!(known.sign_in_status(), "completed");
    let (_, unknown) = world
        .sign_in("subject-of-carla", Some(("carla@example.com", true)))
        .await;
    rejected(&unknown);
    assert_eq!(world.refusals(), ["not_linked"]);
    assert_eq!(world.user_with("carla@example.com").await, None);
}

#[tokio::test]
async fn a_linked_user_who_may_not_sign_in_is_refused() {
    let world = world().await;
    world
        .sign_in("subject-of-bia", Some(("bia@example.com", true)))
        .await;
    let bia = world.user_with("bia@example.com").await.expect("created");
    world
        .identity
        .suspend(&world.acme, bia, "left the company", Caller::system())
        .await
        .expect("suspend");

    let (_, reply) = world
        .sign_in("subject-of-bia", Some(("bia@example.com", true)))
        .await;
    rejected(&reply);
    assert_eq!(world.refusals(), ["user_may_not_sign_in"]);
}

#[tokio::test]
async fn an_answer_with_another_state_is_refused_and_the_trip_is_gone() {
    let world = world().await;
    let mut browser = Browser::default();
    let leaving = browser.leave_for(&world, "acme", "example").await;
    world.provider_vouches(
        "code",
        &leaving,
        "subject-of-bia",
        Some(("bia@example.com", true)),
    );

    let wrong = browser
        .come_back(&world, "acme", "example", "code", "not-the-state")
        .await;
    rejected(&wrong);
    // Even the right state no longer works: the pending authorization was used.
    let late = browser
        .come_back(&world, "acme", "example", "code", &leaving.state)
        .await;
    rejected(&late);

    assert_eq!(
        world.refusals(),
        ["state_mismatch", "no_pending_authorization"]
    );
    assert_eq!(world.count("identity.user_created"), 0);
    assert_eq!(
        world.provider.requests_to("/token"),
        0,
        "the code was never exchanged"
    );
}

#[tokio::test]
async fn an_answer_cannot_be_presented_twice() {
    let world = world().await;
    let mut browser = Browser::default();
    let leaving = browser.leave_for(&world, "acme", "example").await;
    world.provider_vouches(
        "code",
        &leaving,
        "subject-of-bia",
        Some(("bia@example.com", true)),
    );
    let first = browser
        .come_back(&world, "acme", "example", "code", &leaving.state)
        .await;
    assert_eq!(first.sign_in_status(), "completed");

    // Whoever saw the address of that answer tries it in a browser of their own.
    let mut thief = Browser::default();
    thief
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in",
            None,
        )
        .await;
    let replayed = thief
        .come_back(&world, "acme", "example", "code", &leaving.state)
        .await;
    rejected(&replayed);
    // And after making a pending authorization of their own, to have one at all.
    thief.choose(&world, "acme", "example").await;
    let replayed = thief
        .come_back(&world, "acme", "example", "code", &leaving.state)
        .await;
    rejected(&replayed);

    assert_eq!(
        world.refusals(),
        ["no_pending_authorization", "state_mismatch"]
    );
    assert_eq!(
        thief.who(&world, "acme").await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn an_answer_obtained_by_someone_else_cannot_be_finished_in_a_victims_browser() {
    let world = world().await;
    // The attacker goes to the provider as themself and keeps the answer.
    let mut attacker = Browser::default();
    let theirs = attacker.leave_for(&world, "acme", "example").await;
    world.provider_vouches(
        "attacker-code",
        &theirs,
        "subject-of-the-attacker",
        Some(("attacker@example.com", true)),
    );

    // The victim's browser is made to present it, with a pending authorization of its own
    // under way.
    let mut victim = Browser::default();
    victim.leave_for(&world, "acme", "example").await;
    let forged = victim
        .come_back(&world, "acme", "example", "attacker-code", &theirs.state)
        .await;

    rejected(&forged);
    assert_eq!(world.refusals(), ["state_mismatch"]);
    assert_eq!(
        victim.who(&world, "acme").await.status,
        StatusCode::UNAUTHORIZED
    );
    // The attacker's own pending authorization was not touched by any of it.
    let own = attacker
        .come_back(&world, "acme", "example", "attacker-code", &theirs.state)
        .await;
    assert_eq!(own.sign_in_status(), "completed");
}

#[tokio::test]
async fn an_answer_is_only_checked_against_the_provider_the_trip_was_made_for() {
    let world = world().await;
    let other_key = SigningKey::p256();
    world
        .federation
        .create_provider(
            &world.acme,
            CreateProvider {
                alias: "other".to_owned(),
                kind: ProviderKind::OpenIdConnect,
                settings: settings(true),
                client_secret: Secret::from(CLIENT_SECRET.to_owned()),
            },
            Caller::system(),
        )
        .await
        .expect("provider");
    drop(other_key);

    let mut browser = Browser::default();
    let leaving = browser.leave_for(&world, "acme", "example").await;
    world.provider_vouches(
        "code",
        &leaving,
        "subject-of-bia",
        Some(("bia@example.com", true)),
    );
    // Presented at the address of the other provider.
    let crossed = browser
        .come_back(&world, "acme", "other", "code", &leaving.state)
        .await;

    rejected(&crossed);
    assert_eq!(world.refusals(), ["another_provider"]);
    assert_eq!(world.count("identity.user_created"), 0);
}

#[tokio::test]
async fn a_disabled_provider_is_not_offered_and_signs_nobody_in() {
    let world = world().await;
    let mut browser = Browser::default();
    let offered = browser
        .send(
            &world,
            Method::GET,
            "/tenants/acme/interaction/sign-in/providers",
            None,
        )
        .await;
    assert_eq!(
        offered.body,
        json!({ "providers": [{ "alias": "example", "display_name": "Example", "kind": "openid_connect" }] }),
        "what the page shows, and nothing else"
    );

    // A pending authorization is under way when the provider is disabled.
    let leaving = browser.leave_for(&world, "acme", "example").await;
    world.provider_vouches(
        "code",
        &leaving,
        "subject-of-bia",
        Some(("bia@example.com", true)),
    );
    world
        .federation
        .set_provider_status(
            &world.acme,
            world.example,
            ProviderStatus::Disabled,
            Caller::system(),
        )
        .await
        .expect("disable");

    let finished = browser
        .come_back(&world, "acme", "example", "code", &leaving.state)
        .await;
    rejected(&finished);
    assert_eq!(world.refusals(), ["provider_not_offered"]);

    let offered = browser
        .send(
            &world,
            Method::GET,
            "/tenants/acme/interaction/sign-in/providers",
            None,
        )
        .await;
    assert_eq!(offered.body, json!({ "providers": [] }));
    let mut fresh = Browser::default();
    fresh
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in",
            None,
        )
        .await;
    let chosen = fresh
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/providers/example",
            None,
        )
        .await;
    assert_eq!(chosen.status, StatusCode::NOT_FOUND);
    assert_eq!(chosen.code(), "federation.provider_not_found");
}

#[tokio::test]
async fn the_provider_of_one_tenant_does_nothing_in_another() {
    let world = world().await;
    let mut browser = Browser::default();
    let offered = browser
        .send(
            &world,
            Method::GET,
            "/tenants/globex/interaction/sign-in/providers",
            None,
        )
        .await;
    assert_eq!(offered.body, json!({ "providers": [] }));

    browser
        .send(
            &world,
            Method::POST,
            "/tenants/globex/interaction/sign-in",
            None,
        )
        .await;
    let chosen = browser
        .send(
            &world,
            Method::POST,
            "/tenants/globex/interaction/sign-in/providers/example",
            None,
        )
        .await;
    assert_eq!(chosen.status, StatusCode::NOT_FOUND);
    assert_eq!(chosen.code(), "federation.provider_not_found");

    // An answer made for acme, presented to globex by a browser with a
    // sign-in there.
    let mut at_acme = Browser::default();
    let leaving = at_acme.leave_for(&world, "acme", "example").await;
    world.provider_vouches(
        "code",
        &leaving,
        "subject-of-bia",
        Some(("bia@example.com", true)),
    );
    let crossed = browser
        .come_back(&world, "globex", "example", "code", &leaving.state)
        .await;
    rejected(&crossed);
    assert_eq!(
        browser.who(&world, "globex").await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn choosing_a_provider_needs_a_sign_in_of_this_browser_and_its_token() {
    let world = world().await;
    // No sign-in at all.
    let mut nobody = Browser::default();
    let chosen = nobody
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/providers/example",
            None,
        )
        .await;
    assert_eq!(chosen.status, StatusCode::NOT_FOUND);
    assert_eq!(chosen.code(), "authentication.transaction_not_found");

    // A sign-in, but not the token a page of this origin would have.
    let mut browser = Browser::default();
    browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in",
            None,
        )
        .await;
    let mut without_token = browser.clone();
    without_token.csrf_token = None;
    for path in [
        "/tenants/acme/interaction/sign-in/providers/example",
        "/tenants/acme/interaction/sign-in/providers/example/callback",
    ] {
        let refused = without_token
            .send(
                &world,
                Method::POST,
                path,
                Some(json!({ "code": "c", "state": "s" })),
            )
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(refused.code(), "request.csrf_token_invalid");
    }

    // An alias that could not be one is a provider that does not exist.
    let odd = browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/providers/Not%20An%20Alias",
            None,
        )
        .await;
    assert_eq!(odd.status, StatusCode::NOT_FOUND);
    assert_eq!(odd.code(), "federation.provider_not_found");
}

#[tokio::test]
async fn a_sign_in_is_completed_by_its_steps_or_by_a_provider_never_by_part_of_each() {
    let world = world().await;
    world.ana_with_a_password().await;
    let mut browser = Browser::default();
    browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in",
            None,
        )
        .await;
    // An identifier is given first, naming ana.
    browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/identifier",
            Some(json!({ "identifier": "ana@example.com" })),
        )
        .await;
    // Then a provider vouches for somebody else.
    let leaving = browser.choose(&world, "acme", "example").await;
    world.provider_vouches(
        "code",
        &leaving,
        "subject-of-bia",
        Some(("bia@example.com", true)),
    );
    let mixed = browser
        .come_back(&world, "acme", "example", "code", &leaving.state)
        .await;

    assert_eq!(
        mixed.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{:?}",
        mixed.body
    );
    assert_eq!(mixed.code(), "authentication.unexpected_step");
    assert_eq!(
        browser.who(&world, "acme").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(world.count("identity.user_created"), 1, "only ana exists");
}

#[tokio::test]
async fn a_trip_expires_with_its_sign_in() {
    let world = world().await;
    let mut browser = Browser::default();
    let leaving = browser.leave_for(&world, "acme", "example").await;
    world.provider_vouches(
        "code",
        &leaving,
        "subject-of-bia",
        Some(("bia@example.com", true)),
    );

    world.clock.advance(Duration::minutes(11));
    let late = browser
        .come_back(&world, "acme", "example", "code", &leaving.state)
        .await;

    assert_ne!(late.sign_in_status(), "completed");
    assert!(!browser.cookies.contains_key("__Secure-hodor_session"));
    assert_eq!(world.count("identity.user_created"), 0);
}

#[tokio::test]
async fn a_provider_that_cannot_be_reached_is_an_error_and_not_a_rejection() {
    let world = world().await;
    let mut browser = Browser::default();
    browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in",
            None,
        )
        .await;
    world.provider.set_down(true);

    let chosen = browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/providers/example",
            None,
        )
        .await;

    assert_eq!(chosen.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(chosen.code(), "federation.provider_unavailable");
    // What went wrong with the provider is not told to the person.
    assert!(!chosen.body.to_string().contains("could not be fetched"));
}

#[tokio::test]
async fn rejections_through_a_provider_count_against_the_sign_in() {
    let world = world().await;
    let mut browser = Browser::default();
    browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in",
            None,
        )
        .await;
    let mut last = None;
    for _ in 0..5 {
        last = Some(
            browser
                .come_back(&world, "acme", "example", "code", "a-guess")
                .await,
        );
    }
    let last = last.expect("five answers");
    assert_eq!(last.sign_in_status(), "failed", "{:?}", last.body);
}

impl World {
    /// Adds a provider of the kind GitHub to acme.
    async fn with_github(&self) {
        self.federation
            .create_provider(
                &self.acme,
                CreateProvider {
                    alias: "github".to_owned(),
                    kind: ProviderKind::GitHub,
                    settings: ProviderSettings {
                        saml: None,
                        display_name: "GitHub".to_owned(),
                        issuer: "https://github.com".to_owned(),
                        client_id: "github-client".to_owned(),
                        scopes: ProviderSettings::default_scopes_for(ProviderKind::GitHub),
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
                    client_secret: Secret::from(CLIENT_SECRET.to_owned()),
                },
                Caller::system(),
            )
            .await
            .expect("provider");
    }

    /// One whole sign-in through GitHub with this code.
    async fn sign_in_with_github(&self, code: &str) -> (Browser, Reply) {
        let mut browser = Browser::default();
        browser
            .send(
                self,
                Method::POST,
                "/tenants/acme/interaction/sign-in",
                None,
            )
            .await;
        let reply = browser.continue_with_github(self, code).await;
        (browser, reply)
    }
}

impl Browser {
    /// Chooses GitHub in the sign-in of this browser, and comes back with
    /// this code.
    async fn continue_with_github(&mut self, world: &World, code: &str) -> Reply {
        let browser = self;
        let chosen = browser
            .send(
                world,
                Method::POST,
                "/tenants/acme/interaction/sign-in/providers/github",
                None,
            )
            .await;
        assert_eq!(chosen.status, StatusCode::OK, "{:?}", chosen.body);
        let redirect = chosen.body["redirect"].as_str().expect("an address");
        let (address, query) = redirect.split_once('?').expect("a query");
        assert_eq!(address, "https://github.com/login/oauth/authorize");
        let sent: HashMap<String, String> = form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        assert_eq!(sent["client_id"], "github-client");
        assert_eq!(sent["scope"], "read:user user:email");
        assert_eq!(
            sent["redirect_uri"],
            format!("{PUBLIC}/tenants/acme/account/providers/github/callback")
        );
        let state = sent["state"].clone();
        assert_eq!(state.len(), 64);
        browser
            .come_back(world, "acme", "github", code, &state)
            .await
    }
}

#[tokio::test]
async fn a_person_signs_in_through_github_by_their_number_and_their_verified_address() {
    let world = world().await;
    world.with_github().await;
    world.github.is(
        json!({
            "id": 583_231, "login": "octocat", "name": "The Octocat", "email": "shown@example.com",
            "avatar_url": "https://avatars.githubusercontent.com/u/583231?v=4",
            "blog": "https://github.blog",
        }),
        json!([
            { "email": "old@example.com", "primary": false, "verified": true },
            { "email": "unchecked@example.com", "primary": true, "verified": false },
            { "email": "octocat@example.com", "primary": true, "verified": true },
        ]),
    );

    let (mut browser, reply) = world.sign_in_with_github("github-code").await;
    assert_eq!(reply.sign_in_status(), "completed", "{:?}", reply.body);

    // Created with the address that is both primary and verified, not
    // the one in the profile and not an unverified one.
    let user = world
        .identity
        .find_by_login(&world.acme, "octocat@example.com")
        .await
        .expect("find")
        .expect("created");
    assert_eq!(
        user.snapshot().profile.display_name.as_deref(),
        Some("The Octocat")
    );
    let claims = &user.snapshot().claims;
    assert_eq!(
        claims.picture.as_deref(),
        Some("https://avatars.githubusercontent.com/u/583231?v=4")
    );
    assert_eq!(claims.website.as_deref(), Some("https://github.blog"));
    for other in [
        "shown@example.com",
        "unchecked@example.com",
        "old@example.com",
    ] {
        assert_eq!(world.user_with(other).await, None, "{other}");
    }
    // Linked by the number, never by the login name.
    let links = world
        .federation
        .links_of(&world.acme, user.id())
        .await
        .expect("links");
    assert_eq!(links[0].subject.expose(), "583231");
    let session = browser.who(&world, "acme").await;
    assert_eq!(session.body["user_id"], user.id().to_string());

    // The person renames themself at GitHub: still the same user here.
    world.github.is(
        json!({ "id": 583_231, "login": "renamed", "name": "Another Name" }),
        json!([{ "email": "other@example.com", "primary": true, "verified": true }]),
    );
    let (mut again, reply) = world.sign_in_with_github("github-code").await;
    assert_eq!(reply.sign_in_status(), "completed");
    assert_eq!(
        again.who(&world, "acme").await.body["user_id"],
        user.id().to_string()
    );
    assert_eq!(world.count("identity.user_created"), 1);

    // The client secret went to GitHub's token address and nowhere else.
    for request in world.github.requests() {
        let body =
            String::from_utf8_lossy(request.body.as_deref().unwrap_or_default()).into_owned();
        assert_eq!(
            body.contains("client_secret"),
            request.url.ends_with("/login/oauth/access_token"),
            "{}",
            request.url
        );
    }
}

#[tokio::test]
async fn github_signs_nobody_in_without_a_good_code_a_number_or_a_verified_address() {
    let world = world().await;
    world.with_github().await;
    let octocat = json!({ "id": 583_231, "login": "octocat" });
    let verified = json!([{ "email": "octocat@example.com", "primary": true, "verified": true }]);

    // A code GitHub refuses, which it does with status 200.
    world.github.is(octocat.clone(), verified.clone());
    let (_, reply) = world.sign_in_with_github("a-code-of-someone-else").await;
    rejected(&reply);

    // No address that is both primary and verified.
    world.github.is(
        octocat.clone(),
        json!([{ "email": "octocat@example.com", "primary": true, "verified": false }]),
    );
    let (_, reply) = world.sign_in_with_github("github-code").await;
    rejected(&reply);
    world.github.is(octocat, json!({ "message": "Not Found" }));
    let (_, reply) = world.sign_in_with_github("github-code").await;
    rejected(&reply);

    // An answer that does not say who the person is by number.
    for user in [
        json!({ "login": "octocat" }),
        json!({ "id": "583231" }),
        json!([]),
    ] {
        world.github.is(user, verified.clone());
        let (_, reply) = world.sign_in_with_github("github-code").await;
        rejected(&reply);
    }

    assert_eq!(world.count("identity.user_created"), 0);
    assert_eq!(
        world.refusals(),
        [
            "answer_refused",
            "no_vouched_email",
            "no_vouched_email",
            "answer_refused",
            "answer_refused",
            "answer_refused"
        ]
    );
}

#[tokio::test]
async fn github_does_not_open_an_account_that_exists_with_the_same_address() {
    let world = world().await;
    world.with_github().await;
    let ana = world.ana_with_a_password().await;
    world.github.is(
        json!({ "id": 99, "login": "not-ana" }),
        json!([{ "email": "ana@example.com", "primary": true, "verified": true }]),
    );

    let (_, reply) = world.sign_in_with_github("github-code").await;

    waits_for_link(&reply, "github", "GitHub");
    assert_eq!(world.refusals(), ["email_belongs_to_a_user"]);
    assert!(
        world
            .federation
            .links_of(&world.acme, ana)
            .await
            .expect("links")
            .is_empty()
    );
}

#[tokio::test]
async fn a_provider_trusted_with_addresses_creates_people_it_does_not_vouch_for_and_opens_no_account()
 {
    let world = world().await;
    let ana = world.ana_with_a_password().await;
    let mut trusting = settings(true);
    trusting.trusts_email = true;
    world
        .federation
        .change_provider(
            &world.acme,
            hodor_federation::api::ChangeProvider {
                id: world.example,
                settings: trusting,
            },
            Caller::system(),
        )
        .await
        .expect("change");

    // The provider gives an address and does not say it vouches: created.
    let (_, reply) = world
        .sign_in("subject-of-bia", Some(("bia@example.com", false)))
        .await;
    assert_eq!(reply.sign_in_status(), "completed", "{:?}", reply.body);
    assert!(world.user_with("bia@example.com").await.is_some());

    // No address at all still creates nobody.
    let (_, reply) = world.sign_in("subject-of-carla", None).await;
    rejected(&reply);

    // And trust in addresses never opens an account that exists.
    let (_, reply) = world
        .sign_in("subject-of-a-stranger", Some(("ana@example.com", false)))
        .await;
    waits_for_link(&reply, "example", "Example");
    assert!(
        world
            .federation
            .links_of(&world.acme, ana)
            .await
            .expect("links")
            .is_empty()
    );
    assert_eq!(
        world.refusals(),
        ["no_vouched_email", "email_belongs_to_a_user"]
    );
}

/// The lockout policy of these tests: five failures in fifteen minutes.
struct FiveAttempts;

#[async_trait::async_trait]
impl LockoutPolicy for FiveAttempts {
    async fn rules(&self, _tenant: &TenantContext) -> Result<LockoutRules, DomainError> {
        Ok(LockoutRules {
            max_failures: 5,
            window: Duration::minutes(15),
            first_lockout: Duration::minutes(1),
            longest_lockout: Duration::hours(1),
        })
    }
}

/// The real directory client, counting the questions it is asked.
struct Counting {
    inner: LdapDirectoryClient,
    asked: Arc<std::sync::atomic::AtomicUsize>,
    filters: Arc<Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl DirectoryClient for Counting {
    async fn verify(
        &self,
        query: &DirectoryQuery,
        password: &Secret<String>,
    ) -> Result<DirectoryAnswer, DomainError> {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.filters
            .lock()
            .expect("filters")
            .push(query.filter.clone());
        self.inner.verify(query, password).await
    }
}

const ANA_IN_DIRECTORY: Person<'static> = Person {
    uid: "ana",
    name: "Ana Example",
    email: "ana@example.com",
    password: "the directory password of ana",
};

struct DirectoryWorld {
    world: World,
    directory: TestDirectory,
    asked: Arc<std::sync::atomic::AtomicUsize>,
    filters: Arc<Mutex<Vec<String>>>,
}

/// A world with a real directory holding ana and bia, offered by acme as
/// the provider `company`.
async fn directory_world(trusts_email: bool) -> DirectoryWorld {
    let directory = TestDirectory::start().await;
    directory.add(&ANA_IN_DIRECTORY).await;
    directory
        .add(&Person {
            uid: "bia",
            name: "Bia Example",
            email: "bia@example.com",
            password: "the directory password of bia",
        })
        .await;
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let filters = Arc::new(Mutex::new(Vec::new()));
    let client = Counting {
        inner: LdapDirectoryClient::new(std::slice::from_ref(&directory.host)),
        asked: asked.clone(),
        filters: filters.clone(),
    };
    let world = world_with(Some((directory.host.clone(), Arc::new(client)))).await;
    world
        .federation
        .create_provider(
            &world.acme,
            CreateProvider {
                alias: "company".to_owned(),
                kind: ProviderKind::Ldap,
                settings: ProviderSettings {
                    saml: None,
                    display_name: "Company directory".to_owned(),
                    issuer: directory.address.clone(),
                    client_id: BIND_NAME.to_owned(),
                    scopes: Vec::new(),
                    creates_users: true,
                    trusts_email,
                    automatic_linking_domains: Vec::new(),
                    precedence: Default::default(),
                    group_mappings: Vec::new(),
                    on_disable: Default::default(),
                    directory: Some(DirectorySettings {
                        claim_attributes: [
                            ("family_name", "sn"),
                            ("nickname", "uid"),
                            ("phone_number", "telephoneNumber"),
                        ]
                        .into_iter()
                        .map(|(claim, attribute)| (claim.to_owned(), attribute.to_owned()))
                        .collect(),
                        ..DirectorySettings::new(BASE, "(uid={identifier})")
                    }),
                    apple: None,
                    microsoft: None,
                    custom_attributes: Default::default(),
                },
                client_secret: Secret::from(BIND_PASSWORD.to_owned()),
            },
            Caller::system(),
        )
        .await
        .expect("the directory provider");
    DirectoryWorld {
        world,
        directory,
        asked,
        filters,
    }
}

impl DirectoryWorld {
    fn asked(&self) -> usize {
        self.asked.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Signs in through the directory with what a person typed.
    async fn sign_in(&self, browser: &mut Browser, identifier: &str, password: &str) -> Reply {
        if !browser.cookies.contains_key("__Secure-hodor_signin") {
            browser
                .send(
                    &self.world,
                    Method::POST,
                    "/tenants/acme/interaction/sign-in",
                    None,
                )
                .await;
        }
        browser
            .send(
                &self.world,
                Method::POST,
                "/tenants/acme/interaction/sign-in/providers/company/password",
                Some(json!({ "identifier": identifier, "password": password })),
            )
            .await
    }
}

#[tokio::test]
async fn a_person_signs_in_through_the_directory_and_is_the_same_user_every_time() {
    let setup = directory_world(true).await;
    let world = &setup.world;

    // The page learns the provider is a directory, to ask for a password.
    let mut browser = Browser::default();
    let offered = browser
        .send(
            world,
            Method::GET,
            "/tenants/acme/interaction/sign-in/providers",
            None,
        )
        .await;
    assert_eq!(
        offered.body["providers"][0],
        json!({ "alias": "company", "display_name": "Company directory", "kind": "ldap" })
    );

    let reply = setup
        .sign_in(&mut browser, "ana", ANA_IN_DIRECTORY.password)
        .await;
    assert_eq!(reply.sign_in_status(), "completed", "{:?}", reply.body);
    let session = browser.who(world, "acme").await;
    assert_eq!(session.body["methods"], json!(["external"]));

    let ana = world
        .identity
        .find_by_login(&world.acme, "ana@example.com")
        .await
        .expect("find")
        .expect("created, the provider being trusted with addresses");
    assert_eq!(
        ana.snapshot().profile.display_name.as_deref(),
        Some("Ana Example")
    );
    // The claims its claim attributes name; an attribute the entry does
    // not have gives nothing.
    let claims = &ana.snapshot().claims;
    assert_eq!(claims.family_name.as_deref(), Some("Ana Example"));
    assert_eq!(claims.nickname.as_deref(), Some("ana"));
    assert_eq!(claims.phone_number, None);
    // Linked by the directory's unchanging identifier of the entry.
    let links = world
        .federation
        .links_of(&world.acme, ana.id())
        .await
        .expect("links");
    assert_eq!(links[0].subject.expose().len(), 36);

    // The directory changes her address: still the same user here.
    setup
        .directory
        .change_email("ana", "ana.renamed@example.com")
        .await;
    let mut again = Browser::default();
    let reply = setup
        .sign_in(&mut again, "ana", ANA_IN_DIRECTORY.password)
        .await;
    assert_eq!(reply.sign_in_status(), "completed");
    assert_eq!(
        again.who(world, "acme").await.body["user_id"],
        ana.id().to_string()
    );
    assert_eq!(world.count("identity.user_created"), 1);
}

#[tokio::test]
async fn every_refusal_of_the_directory_is_answered_alike() {
    let setup = directory_world(true).await;
    for (identifier, password, reason) in [
        ("ana", "a wrong password", "wrong_password"),
        ("ana", "the directory password of bia", "wrong_password"),
        ("nobody", "the directory password of ana", "not_found"),
        // A filter cannot be widened or closed by what is typed: these
        // are looked for as they are, and are nobody.
        ("*", "the directory password of ana", "not_found"),
        ("ana)(uid=*", "the directory password of ana", "not_found"),
        ("a*", "the directory password of ana", "not_found"),
        // An anonymous bind would succeed: the directory is not even asked.
        ("ana", "", "empty_password"),
    ] {
        let mut browser = Browser::default();
        let reply = setup.sign_in(&mut browser, identifier, password).await;
        rejected(&reply);
        assert_eq!(
            setup.world.refusals().last().map(String::as_str),
            Some(reason),
            "{identifier}"
        );
    }
    assert_eq!(setup.world.count("identity.user_created"), 0);
    // What was typed reached the directory only escaped.
    let filters = setup.filters.lock().expect("filters").clone();
    assert!(filters.contains(&"(uid=\\2a)".to_owned()), "{filters:?}");
    assert!(
        filters.contains(&"(uid=ana\\29\\28uid=\\2a)".to_owned()),
        "{filters:?}"
    );
    assert!(!filters.iter().any(|filter| filter.contains("(uid=*)")));
    assert_eq!(setup.asked(), 6, "the empty password was never asked about");
}

#[tokio::test]
async fn attempts_through_the_directory_are_limited_before_it_is_asked() {
    let setup = directory_world(true).await;
    for _ in 0..5 {
        let mut browser = Browser::default();
        rejected(&setup.sign_in(&mut browser, "ana", "a wrong guess").await);
    }
    assert_eq!(setup.asked(), 5);

    // Locked out: even the right password is refused, and the directory
    // is not asked.
    let mut browser = Browser::default();
    let locked = setup
        .sign_in(&mut browser, "ana", ANA_IN_DIRECTORY.password)
        .await;
    assert_eq!(
        locked.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{:?}",
        locked.body
    );
    assert_eq!(locked.code(), "authentication.too_many_attempts");
    assert_eq!(setup.asked(), 5);

    // Somebody else is not locked out by it.
    let mut other = Browser::default();
    let reply = setup
        .sign_in(&mut other, "bia", "the directory password of bia")
        .await;
    assert_eq!(reply.sign_in_status(), "completed");
}

#[tokio::test]
async fn a_directory_does_not_vouch_for_addresses_unless_its_provider_is_trusted() {
    let setup = directory_world(false).await;
    let mut browser = Browser::default();
    let reply = setup
        .sign_in(&mut browser, "ana", ANA_IN_DIRECTORY.password)
        .await;
    rejected(&reply);
    assert_eq!(setup.world.refusals(), ["no_vouched_email"]);
    assert_eq!(setup.world.count("identity.user_created"), 0);
}

#[tokio::test]
async fn a_directory_does_not_open_an_account_that_exists_with_the_same_address() {
    let setup = directory_world(true).await;
    let ana = setup.world.ana_with_a_password().await;
    let mut browser = Browser::default();
    let reply = setup
        .sign_in(&mut browser, "ana", ANA_IN_DIRECTORY.password)
        .await;
    waits_for_link(&reply, "company", "Company directory");
    assert_eq!(setup.world.refusals(), ["email_belongs_to_a_user"]);
    assert!(
        setup
            .world
            .federation
            .links_of(&setup.world.acme, ana)
            .await
            .expect("links")
            .is_empty()
    );
}

#[tokio::test]
async fn a_directory_is_not_left_for_and_another_provider_takes_no_password() {
    let setup = directory_world(true).await;
    let world = &setup.world;
    let mut browser = Browser::default();
    browser
        .send(
            world,
            Method::POST,
            "/tenants/acme/interaction/sign-in",
            None,
        )
        .await;
    let left = browser
        .send(
            world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/providers/company",
            None,
        )
        .await;
    assert_eq!(left.status, StatusCode::NOT_FOUND);
    assert_eq!(left.code(), "federation.provider_not_found");

    let reply = browser
        .send(
            world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/providers/example/password",
            Some(json!({ "identifier": "ana", "password": "x" })),
        )
        .await;
    rejected(&reply);
    assert_eq!(world.refusals(), ["another_kind"]);
    assert_eq!(setup.asked(), 0);
}

#[tokio::test]
async fn a_directory_that_is_not_on_the_list_cannot_be_added() {
    let world = world().await;
    let refused = world
        .federation
        .create_provider(
            &world.acme,
            CreateProvider {
                alias: "elsewhere".to_owned(),
                kind: ProviderKind::Ldap,
                settings: ProviderSettings {
                    saml: None,
                    display_name: "Somewhere".to_owned(),
                    issuer: "ldaps://ldap.internal.example:636".to_owned(),
                    client_id: BIND_NAME.to_owned(),
                    scopes: Vec::new(),
                    creates_users: true,
                    trusts_email: false,
                    automatic_linking_domains: Vec::new(),
                    directory: Some(DirectorySettings::new(BASE, "(uid={identifier})")),
                    apple: None,
                    microsoft: None,
                    custom_attributes: Default::default(),
                    precedence: Default::default(),
                    group_mappings: Vec::new(),
                    on_disable: Default::default(),
                },
                client_secret: Secret::from(BIND_PASSWORD.to_owned()),
            },
            Caller::system(),
        )
        .await
        .expect_err("not on the list");
    assert_eq!(refused.code(), "federation.directory_not_allowed");
}

// SAML identity providers. The response is posted by another site, kept,
// and read only when the browser that carried it finishes the sign-in.

const SAML_ISSUER: &str = "https://idp.corp.example/saml";
const SAML_SIGN_ON: &str = "https://idp.corp.example/sso";

/// The world, with a SAML provider `corp` in acme that trusts addresses.
async fn saml_world() -> (World, TestIdentityProvider) {
    let world = world().await;
    let identity_provider = TestIdentityProvider::rsa(SAML_ISSUER);
    world
        .federation
        .create_provider(
            &world.acme,
            CreateProvider {
                alias: "corp".to_owned(),
                kind: ProviderKind::Saml,
                settings: ProviderSettings {
                    display_name: "Corp".to_owned(),
                    issuer: SAML_ISSUER.to_owned(),
                    client_id: String::new(),
                    scopes: Vec::new(),
                    creates_users: true,
                    trusts_email: true,
                    automatic_linking_domains: Vec::new(),
                    precedence: Default::default(),
                    group_mappings: Vec::new(),
                    on_disable: Default::default(),
                    directory: None,
                    saml: Some(SamlSettings {
                        claim_attributes: [
                            ("given_name", "firstName"),
                            ("phone_number", "phone"),
                            ("address.country", "country"),
                        ]
                        .into_iter()
                        .map(|(claim, attribute)| (claim.to_owned(), attribute.to_owned()))
                        .collect(),
                        ..SamlSettings::new(SAML_SIGN_ON, identity_provider.certificate_pem())
                    }),
                    apple: None,
                    microsoft: None,
                    custom_attributes: [("department", "departmentNumber")]
                        .into_iter()
                        .map(|(name, attribute)| (name.to_owned(), attribute.to_owned()))
                        .collect(),
                },
                client_secret: Secret::from(String::new()),
            },
            Caller::system(),
        )
        .await
        .expect("a SAML provider");
    (world, identity_provider)
}

/// What a browser carries to a SAML identity provider.
struct SamlDeparture {
    relay_state: String,
    request_id: String,
}

/// The answer to a post to the assertion consumer: where the browser goes.
struct Posted {
    status: StatusCode,
    location: String,
}

impl Posted {
    /// The page's address, as somebody who knows only the state would write it.
    fn with_state_only(relay_state: &str) -> Self {
        Self {
            status: StatusCode::SEE_OTHER,
            location: format!(
                "/tenants/acme/account/providers/corp/callback?binding=saml&state={relay_state}"
            ),
        }
    }
}

impl Browser {
    async fn leave_for_saml(&mut self, world: &World) -> SamlDeparture {
        let started = self
            .send(
                world,
                Method::POST,
                "/tenants/acme/interaction/sign-in",
                None,
            )
            .await;
        assert_eq!(started.status, StatusCode::CREATED, "{:?}", started.body);
        let chosen = self
            .send(
                world,
                Method::POST,
                "/tenants/acme/interaction/sign-in/providers/corp",
                None,
            )
            .await;
        assert_eq!(chosen.status, StatusCode::OK, "{:?}", chosen.body);
        let redirect = chosen.body["redirect"].as_str().expect("an address");
        let (address, query) = redirect.split_once('?').expect("a query");
        assert_eq!(address, SAML_SIGN_ON);
        let sent: HashMap<String, String> = form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        let compressed = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            &sent["SAMLRequest"],
        )
        .expect("base64");
        let request = String::from_utf8(
            miniz_oxide::inflate::decompress_to_vec(&compressed).expect("deflate"),
        )
        .expect("text");
        let start = request.find(r#" ID=""#).expect("an identifier") + 5;
        let end = start + request[start..].find('"').expect("its end");
        assert!(request.contains(&format!(
            r#"AssertionConsumerServiceURL="{PUBLIC}/tenants/acme/interaction/sign-in/providers/corp/saml""#
        )));
        SamlDeparture {
            relay_state: sent["RelayState"].clone(),
            request_id: request[start..end].to_owned(),
        }
    }

    /// Finishes on the page the browser was sent to, with what its address
    /// carries.
    async fn finish_saml(&mut self, world: &World, posted: &Posted) -> Reply {
        let query = posted
            .location
            .split_once('?')
            .map_or("", |(_, query)| query);
        let carried: HashMap<String, String> = form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        let mut body = json!({ "state": carried.get("state").cloned().unwrap_or_default() });
        if let Some(receipt) = carried.get("receipt") {
            body["receipt"] = json!(receipt);
        }
        self.send(
            world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/providers/corp/callback",
            Some(body),
        )
        .await
    }
}

impl World {
    /// The identity provider's site makes a browser post `response`. No
    /// cookie goes with it, and its origin is the identity provider's.
    async fn post_saml(&self, response: &str, relay_state: &str) -> Posted {
        let body = form_urlencoded::Serializer::new(String::new())
            .append_pair("SAMLResponse", response)
            .append_pair("RelayState", relay_state)
            .finish();
        let request = Request::builder()
            .method(Method::POST)
            .uri("/tenants/acme/interaction/sign-in/providers/corp/saml")
            .header(header::HOST, HOST)
            .header(header::ORIGIN, "https://idp.corp.example")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .expect("request");
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        Posted {
            status: response.status(),
            location: response
                .headers()
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_owned(),
        }
    }

    /// The identity provider's signed response for this person, to the
    /// request with this identifier.
    fn saml_response(
        &self,
        identity_provider: &TestIdentityProvider,
        request_id: &str,
        subject: &str,
        email: &str,
    ) -> String {
        let service_provider = saml_service_provider(PUBLIC, "acme", "corp");
        let now = Timestamp::from_unix_timestamp(NOW).expect("now");
        let draft = ResponseDraft {
            name_id: subject.to_owned(),
            attributes: vec![
                ("email".to_owned(), vec![email.to_owned()]),
                ("name".to_owned(), vec!["Bia Corp".to_owned()]),
                ("firstName".to_owned(), vec!["Bia".to_owned()]),
                ("phone".to_owned(), vec!["+55 81 3333-4444".to_owned()]),
                ("country".to_owned(), vec!["BR".to_owned()]),
                ("departmentNumber".to_owned(), vec!["Support".to_owned()]),
            ],
            ..ResponseDraft::good(&service_provider, identity_provider, request_id, now)
        };
        encode(&identity_provider.respond(&draft))
    }
}

#[tokio::test]
async fn a_person_signs_in_through_a_saml_identity_provider_and_is_the_same_user_every_time() {
    let (world, identity_provider) = saml_world().await;
    let mut first_user = None;
    for _ in 0..2 {
        let mut browser = Browser::default();
        let leaving = browser.leave_for_saml(&world).await;
        let response = world.saml_response(
            &identity_provider,
            &leaving.request_id,
            "corp-0042",
            "bia@corp.example",
        );
        let posted = world.post_saml(&response, &leaving.relay_state).await;
        assert_eq!(posted.status, StatusCode::SEE_OTHER);
        let expected = format!(
            "/tenants/acme/account/providers/corp/callback?binding=saml&state={}&receipt=",
            leaving.relay_state
        );
        assert!(
            posted.location.starts_with(&expected),
            "{}",
            posted.location
        );
        let finished = browser.finish_saml(&world, &posted).await;
        assert_eq!(
            finished.sign_in_status(),
            "completed",
            "{:?}",
            finished.body
        );
        let user = world.user_with("bia@corp.example").await.expect("created");
        assert_eq!(*first_user.get_or_insert(user), user);
    }
    assert_eq!(world.count("identity.user_created"), 1);
    // The claims of its claim attributes, kept with the answer until the
    // sign-in finished; a telephone number from SAML is never verified.
    let user = world
        .identity
        .find_by_login(&world.acme, "bia@corp.example")
        .await
        .expect("find")
        .expect("created");
    let claims = &user.snapshot().claims;
    assert_eq!(claims.given_name.as_deref(), Some("Bia"));
    assert_eq!(claims.phone_number.as_deref(), Some("+558133334444"));
    assert!(!claims.phone_number_verified);
    assert_eq!(
        claims.address.as_ref().and_then(|a| a.country.as_deref()),
        Some("BR")
    );
    // The tenant has no schema, so its custom attribute gave nothing.
    assert!(user.snapshot().attributes.is_empty());
    assert!(world.refusals().is_empty(), "{:?}", world.refusals());
}

#[tokio::test]
async fn a_saml_response_s_custom_attributes_are_kept_with_its_answer_and_given_at_the_end() {
    let (world, identity_provider) = saml_world().await;
    world.with_schema().await;
    let mut browser = Browser::default();
    let leaving = browser.leave_for_saml(&world).await;
    let response = world.saml_response(
        &identity_provider,
        &leaving.request_id,
        "corp-0042",
        "bia@corp.example",
    );
    let posted = world.post_saml(&response, &leaving.relay_state).await;
    let finished = browser.finish_saml(&world, &posted).await;
    assert_eq!(
        finished.sign_in_status(),
        "completed",
        "{:?}",
        finished.body
    );
    let user = world
        .identity
        .find_by_login(&world.acme, "bia@corp.example")
        .await
        .expect("find")
        .expect("created");
    assert_eq!(
        json!(user.snapshot().attributes),
        json!({"department": "Support"})
    );
}

#[tokio::test]
async fn in_response_to_other_browser() {
    // A response obtained for one browser's request, kept for another
    // browser's sign-in, answers a request that sign-in never made.
    let (world, identity_provider) = saml_world().await;
    let mut attacker = Browser::default();
    let theirs = attacker.leave_for_saml(&world).await;
    let mut victim = Browser::default();
    let victims = victim.leave_for_saml(&world).await;
    let response = world.saml_response(
        &identity_provider,
        &theirs.request_id,
        "corp-eve",
        "eve@corp.example",
    );
    let posted = world.post_saml(&response, &victims.relay_state).await;
    rejected(&victim.finish_saml(&world, &posted).await);
    assert_eq!(world.refusals(), ["request"]);
    assert_eq!(world.user_with("eve@corp.example").await, None);
}

#[tokio::test]
async fn in_response_to_used() {
    let (world, identity_provider) = saml_world().await;
    let mut browser = Browser::default();
    let leaving = browser.leave_for_saml(&world).await;
    let response = world.saml_response(
        &identity_provider,
        &leaving.request_id,
        "corp-0042",
        "bia@corp.example",
    );
    let posted = world.post_saml(&response, &leaving.relay_state).await;
    let finished = browser.finish_saml(&world, &posted).await;
    assert_eq!(finished.sign_in_status(), "completed");

    // The same response presented again, with a new sign-in in progress.
    let mut again = Browser::default();
    let started = again
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in",
            None,
        )
        .await;
    assert_eq!(started.status, StatusCode::CREATED);
    let posted = world.post_saml(&response, &leaving.relay_state).await;
    rejected(&again.finish_saml(&world, &posted).await);
    assert_eq!(world.refusals(), ["no_pending_authorization"]);
}

#[tokio::test]
async fn relay_state_handed_to_victim() {
    // The attacker starts a sign-in and hands the address at the identity
    // provider to a victim who is signed in there. The victim's browser
    // posts the victim's response, which answers the attacker's request.
    let (world, identity_provider) = saml_world().await;
    let mut attacker = Browser::default();
    let theirs = attacker.leave_for_saml(&world).await;
    let victims_answer = world.saml_response(
        &identity_provider,
        &theirs.request_id,
        "corp-victim",
        "victim@corp.example",
    );
    let posted_by_the_victim = world.post_saml(&victims_answer, &theirs.relay_state).await;
    assert!(posted_by_the_victim.location.contains("&receipt="));
    // The attacker knows the state, not the receipt the victim's browser got.
    let reply = attacker
        .finish_saml(&world, &Posted::with_state_only(&theirs.relay_state))
        .await;
    rejected(&reply);
    assert_eq!(world.refusals(), ["receipt_mismatch"]);
    assert_eq!(world.user_with("victim@corp.example").await, None);
}

#[tokio::test]
async fn a_guessed_receipt_finishes_nothing() {
    let (world, identity_provider) = saml_world().await;
    let mut browser = Browser::default();
    let leaving = browser.leave_for_saml(&world).await;
    let response = world.saml_response(
        &identity_provider,
        &leaving.request_id,
        "corp-0042",
        "bia@corp.example",
    );
    world.post_saml(&response, &leaving.relay_state).await;
    let mut guessed = Posted::with_state_only(&leaving.relay_state);
    guessed
        .location
        .push_str(&format!("&receipt={}", "0".repeat(64)));
    rejected(&browser.finish_saml(&world, &guessed).await);
    assert_eq!(world.refusals(), ["receipt_mismatch"]);
}

#[tokio::test]
async fn relay_state_address() {
    let (world, identity_provider) = saml_world().await;
    let mut browser = Browser::default();
    let leaving = browser.leave_for_saml(&world).await;
    let response = world.saml_response(
        &identity_provider,
        &leaving.request_id,
        "corp-0042",
        "bia@corp.example",
    );
    let posted = world
        .post_saml(&response, "https://evil.example/landing")
        .await;
    assert_eq!(posted.status, StatusCode::SEE_OTHER);
    assert_eq!(
        posted.location, "/tenants/acme/account/providers/corp/callback?binding=saml",
        "the relay state is never written into the answer"
    );
    // Nothing was kept for this browser's sign-in.
    let reply = browser
        .finish_saml(&world, &Posted::with_state_only(&leaving.relay_state))
        .await;
    rejected(&reply);
    assert_eq!(world.refusals(), ["no_response"]);
}

#[tokio::test]
async fn a_response_that_is_not_base64_is_not_kept() {
    let (world, _) = saml_world().await;
    let mut browser = Browser::default();
    let leaving = browser.leave_for_saml(&world).await;
    let posted = world.post_saml("not\0base64", &leaving.relay_state).await;
    assert_eq!(posted.status, StatusCode::SEE_OTHER);
    rejected(&browser.finish_saml(&world, &posted).await);
    assert_eq!(world.refusals(), ["no_response"]);
}

#[tokio::test]
async fn a_forged_saml_response_is_refused_for_its_reason_and_the_first_one_wins() {
    let (world, identity_provider) = saml_world().await;
    let mut browser = Browser::default();
    let leaving = browser.leave_for_saml(&world).await;
    // Signed by somebody else who claims the same entity identifier.
    let impostor = TestIdentityProvider::rsa(SAML_ISSUER);
    let forged = world.saml_response(
        &impostor,
        &leaving.request_id,
        "corp-0042",
        "bia@corp.example",
    );
    let posted = world.post_saml(&forged, &leaving.relay_state).await;
    assert_eq!(posted.status, StatusCode::SEE_OTHER, "checked, and refused");
    // A second response does not replace the first: the first one wins.
    let good = world.saml_response(
        &identity_provider,
        &leaving.request_id,
        "corp-0042",
        "bia@corp.example",
    );
    world.post_saml(&good, &leaving.relay_state).await;
    rejected(&browser.finish_saml(&world, &posted).await);
    assert_eq!(world.refusals(), ["signature"]);
    assert_eq!(world.user_with("bia@corp.example").await, None);
}

#[tokio::test]
async fn hodor_describes_itself_to_a_saml_identity_provider() {
    let (world, _) = saml_world().await;
    let metadata = |alias: &str| {
        Request::builder()
            .uri(format!(
                "/tenants/acme/interaction/sign-in/providers/{alias}/saml/metadata"
            ))
            .header(header::HOST, HOST)
            .body(Body::empty())
            .expect("request")
    };
    let response = world
        .router
        .clone()
        .oneshot(metadata("corp"))
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "application/samlmetadata+xml"
    );
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let metadata_text = String::from_utf8(body.to_vec()).expect("text");
    assert!(metadata_text.contains(&format!(
        r#"entityID="{PUBLIC}/tenants/acme/interaction/sign-in/providers/corp/saml/metadata""#
    )));
    assert!(metadata_text.contains(&format!(
        r#"Location="{PUBLIC}/tenants/acme/interaction/sign-in/providers/corp/saml""#
    )));
    // A provider of another kind has no SAML metadata.
    let response = world
        .router
        .clone()
        .oneshot(metadata("example"))
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn only_a_posted_saml_response_may_be_larger_than_other_requests() {
    let (world, _) = saml_world().await;
    // Base64 in lines, as some identity providers write it: form encoding
    // makes the body larger than the response.
    let line = format!("{}+/\r\n", "A".repeat(74));
    let large = line.repeat(300 * 1024 / line.len());
    let posted = world.post_saml(&large, "some-state").await;
    assert_eq!(
        posted.status,
        StatusCode::SEE_OTHER,
        "accepted, and kept nowhere"
    );
    let mut browser = Browser::default();
    let reply = browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/providers/corp/callback",
            Some(json!({ "state": "A".repeat(100 * 1024) })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn a_saml_response_is_checked_when_it_arrives_and_only_its_answer_is_kept() {
    let (world, identity_provider) = saml_world().await;
    let answer_of = |relay_state: &str| {
        world
            .stores
            .pending_authorizations()
            .into_iter()
            .find(|pending| pending.state_hash == Sha256Digest.sha256(relay_state.as_bytes()))
            .and_then(|pending| pending.kept_answer)
    };

    // A good response: who the person is is known before anyone finishes.
    let mut browser = Browser::default();
    let leaving = browser.leave_for_saml(&world).await;
    assert_eq!(answer_of(&leaving.relay_state), None);
    let response = world.saml_response(
        &identity_provider,
        &leaving.request_id,
        "corp-0042",
        "bia@corp.example",
    );
    let posted = world.post_saml(&response, &leaving.relay_state).await;
    match answer_of(&leaving.relay_state) {
        Some(KeptAnswer::Verified { subject, email, .. }) => {
            assert_eq!(subject.expose(), "corp-0042");
            assert_eq!(email.as_deref(), Some("bia@corp.example"));
        }
        other => panic!("not verified on arrival: {other:?}"),
    }
    let finished = browser.finish_saml(&world, &posted).await;
    assert_eq!(finished.sign_in_status(), "completed");

    // Anything else posted is refused on arrival, and nothing of it is kept
    // but the reason.
    let mut browser = Browser::default();
    let leaving = browser.leave_for_saml(&world).await;
    let junk = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        "x".repeat(200 * 1024),
    );
    world.post_saml(&junk, &leaving.relay_state).await;
    assert_eq!(
        answer_of(&leaving.relay_state),
        Some(KeptAnswer::Refused {
            reason: "malformed"
        })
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

// Linking from the account page: Issue-176, Decision 0119.

impl Browser {
    /// Signs Ana in with her password, and reads the session for its
    /// CSRF token, as the pages do.
    async fn ana_signs_in(&mut self, world: &World) {
        self.send(
            world,
            Method::POST,
            "/tenants/acme/interaction/sign-in",
            None,
        )
        .await;
        self.send(
            world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/identifier",
            Some(json!({ "identifier": "ana@example.com" })),
        )
        .await;
        let signed = self
            .send(
                world,
                Method::POST,
                "/tenants/acme/interaction/sign-in/steps/password",
                Some(json!({ "password": PASSWORD })),
            )
            .await;
        assert_eq!(signed.sign_in_status(), "completed", "{:?}", signed.body);
        assert_eq!(self.who(world, "acme").await.status, StatusCode::OK);
    }

    /// Begins linking the provider `example`, and answers what is carried
    /// to it.
    async fn begin_link(&mut self, world: &World) -> Departure {
        let begun = self
            .send(
                world,
                Method::POST,
                "/tenants/acme/interaction/links/example",
                None,
            )
            .await;
        assert_eq!(begun.status, StatusCode::OK, "{:?}", begun.body);
        let redirect = begun.body["redirect"].as_str().expect("an address");
        let (_, query) = redirect.split_once('?').expect("a query");
        let sent: HashMap<String, String> = form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        assert_eq!(
            sent["redirect_uri"],
            format!("{PUBLIC}/tenants/acme/account/providers/example/callback"),
            "the provider's one callback page"
        );
        assert!(sent["state"].starts_with("link-"), "{}", sent["state"]);
        Departure {
            state: sent["state"].clone(),
            nonce: sent["nonce"].clone(),
        }
    }

    async fn finish_link(&mut self, world: &World, code: &str, state: &str) -> Reply {
        self.send(
            world,
            Method::POST,
            "/tenants/acme/interaction/links/example/callback",
            Some(json!({ "code": code, "state": state })),
        )
        .await
    }

    async fn links(&mut self, world: &World) -> Value {
        let listed = self
            .send(world, Method::GET, "/tenants/acme/interaction/links", None)
            .await;
        assert_eq!(listed.status, StatusCode::OK, "{:?}", listed.body);
        listed.body
    }
}

impl World {
    fn link_refusals(&self) -> Vec<String> {
        self.units_of_work
            .committed_events()
            .iter()
            .filter(|event| event.event_type == "federation.link_refused")
            .map(|event| {
                event.payload["reason"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned()
            })
            .collect()
    }
}

#[tokio::test]
async fn a_person_links_an_identity_after_proving_both_and_signs_in_through_it() {
    let world = world().await;
    let ana = world.ana_with_a_password().await;
    let mut browser = Browser::default();
    browser.ana_signs_in(&world).await;
    let listed = browser.links(&world).await;
    assert_eq!(listed["links"], json!([]));
    assert_eq!(
        listed["providers"],
        json!([{ "alias": "example", "display_name": "Example", "kind": "openid_connect" }])
    );

    let leaving = browser.begin_link(&world).await;
    // The provider says nothing of an address: the subject is enough.
    world.provider_vouches("code", &leaving, "subject-of-ana", None);
    let linked = browser.finish_link(&world, "code", &leaving.state).await;
    assert_eq!(linked.status, StatusCode::OK, "{:?}", linked.body);
    assert_eq!(linked.body, json!({ "status": "linked" }));

    let listed = browser.links(&world).await;
    let links = listed["links"].as_array().expect("links");
    assert_eq!(links.len(), 1);
    assert_eq!(links[0]["provider"], "example");
    assert_eq!(links[0]["display_name"], "Example");
    assert!(links[0]["id"].is_string());
    assert!(
        !listed.to_string().contains("subject-of-ana"),
        "the subject never leaves the server"
    );
    let recorded: Vec<Value> = world
        .units_of_work
        .committed_events()
        .into_iter()
        .filter(|event| event.event_type == "federation.identity_linked")
        .map(|event| event.payload)
        .collect();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0]["through"], "account_page");
    assert_eq!(recorded[0]["proof"], "recent_sign_in");
    assert_eq!(recorded[0]["user_id"], ana.to_string());

    // From then on, the provider signs Ana in.
    let (mut theirs, reply) = world.sign_in("subject-of-ana", None).await;
    assert_eq!(reply.sign_in_status(), "completed", "{:?}", reply.body);
    assert_eq!(
        theirs.who(&world, "acme").await.body["user_id"],
        ana.to_string()
    );
    assert_eq!(world.count("identity.user_created"), 1, "only Ana exists");
}

#[tokio::test]
async fn an_identity_linked_to_anyone_is_refused_and_an_address_links_nothing() {
    let world = world().await;
    world.ana_with_a_password().await;
    // Bia, created by the provider on her first visit.
    let (_, reply) = world
        .sign_in("subject-of-bia", Some(("bia@example.com", true)))
        .await;
    assert_eq!(reply.sign_in_status(), "completed");

    let mut browser = Browser::default();
    browser.ana_signs_in(&world).await;
    let leaving = browser.begin_link(&world).await;
    world.provider_vouches(
        "code",
        &leaving,
        "subject-of-bia",
        Some(("ana@example.com", true)),
    );
    let refused = browser.finish_link(&world, "code", &leaving.state).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{:?}", refused.body);
    assert_eq!(refused.code(), "federation.identity_already_linked");
    assert_eq!(browser.links(&world).await["links"], json!([]));
    assert_eq!(world.link_refusals(), ["already_linked"]);

    // An identity whose address is Ana's, at a sign-in, opens nothing: an
    // address is never a link.
    let (_, reply) = world
        .sign_in("subject-with-anas-address", Some(("ana@example.com", true)))
        .await;
    waits_for_link(&reply, "example", "Example");
}

#[tokio::test]
async fn a_link_is_finished_only_by_the_session_that_began_it_with_the_providers_answer() {
    let world = world().await;
    world.ana_with_a_password().await;
    let mut laptop = Browser::default();
    laptop.ana_signs_in(&world).await;
    let leaving = laptop.begin_link(&world).await;
    world.provider_vouches("code", &leaving, "subject-of-ana", None);

    // Another session of Ana's, another browser: nothing is waiting there.
    let mut phone = Browser::default();
    phone.ana_signs_in(&world).await;
    let elsewhere = phone.finish_link(&world, "code", &leaving.state).await;
    assert_eq!(elsewhere.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(elsewhere.code(), "federation.link_refused");

    // A sign-in that presents the state of a link finds nothing either.
    let mut stranger = Browser::default();
    stranger
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in",
            None,
        )
        .await;
    let taken = stranger
        .come_back(&world, "acme", "example", "code", &leaving.state)
        .await;
    rejected(&taken);

    // Another state in the right session: refused, and the link begun is
    // gone with it.
    let forged = laptop
        .finish_link(&world, "code", "link-0000000000000000")
        .await;
    assert_eq!(forged.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(forged.code(), "federation.link_refused");
    let late = laptop.finish_link(&world, "code", &leaving.state).await;
    assert_eq!(late.code(), "federation.link_refused");
    assert_eq!(laptop.links(&world).await["links"], json!([]));
    assert_eq!(
        world.link_refusals(),
        [
            "no_pending_authorization",
            "state_mismatch",
            "no_pending_authorization"
        ]
    );

    // Without the session's token, nothing is taken.
    let leaving = laptop.begin_link(&world).await;
    world.provider_vouches("code-2", &leaving, "subject-of-ana", None);
    let mut no_token = laptop.clone();
    no_token.csrf_token = None;
    let refused = no_token.finish_link(&world, "code-2", &leaving.state).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let linked = laptop.finish_link(&world, "code-2", &leaving.state).await;
    assert_eq!(linked.status, StatusCode::OK, "{:?}", linked.body);
}

#[tokio::test]
async fn linking_and_unlinking_need_a_recent_sign_in() {
    let world = world().await;
    world.ana_with_a_password().await;
    let mut browser = Browser::default();
    browser.ana_signs_in(&world).await;
    world.clock.advance(Duration::minutes(6));
    for (method, path) in [
        (
            Method::POST,
            "/tenants/acme/interaction/links/example".to_owned(),
        ),
        (
            Method::DELETE,
            format!("/tenants/acme/interaction/links/{}", UserId::generate()),
        ),
    ] {
        let reply = browser.send(&world, method.clone(), &path, None).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{method} {path}");
        assert_eq!(reply.code(), "authentication.recent_sign_in_required");
    }
    // A provider that does not exist is not offered.
    browser.ana_signs_in(&world).await;
    let reply = browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/links/nowhere",
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(reply.code(), "federation.provider_not_found");
}

#[tokio::test]
async fn a_person_unlinks_an_identity_but_never_their_last_way_in() {
    let world = world().await;
    world.ana_with_a_password().await;
    let mut ana = Browser::default();
    ana.ana_signs_in(&world).await;
    let leaving = ana.begin_link(&world).await;
    world.provider_vouches("code", &leaving, "subject-of-ana", None);
    ana.finish_link(&world, "code", &leaving.state).await;
    let ana_link = ana.links(&world).await["links"][0]["id"]
        .as_str()
        .expect("id")
        .to_owned();

    // Bia, created by the provider, has no password: her one link is her
    // last way in.
    let (mut bia, reply) = world
        .sign_in("subject-of-bia", Some(("bia@example.com", true)))
        .await;
    assert_eq!(reply.sign_in_status(), "completed");
    bia.who(&world, "acme").await;
    let bia_link = bia.links(&world).await["links"][0]["id"]
        .as_str()
        .expect("id")
        .to_owned();
    let last = bia
        .send(
            &world,
            Method::DELETE,
            &format!("/tenants/acme/interaction/links/{bia_link}"),
            None,
        )
        .await;
    assert_eq!(last.status, StatusCode::CONFLICT, "{:?}", last.body);
    assert_eq!(last.code(), "federation.last_way_in");

    // Nobody unlinks another's link: it is answered as none.
    for target in [ana_link.as_str(), "not-an-identifier"] {
        let reply = bia
            .send(
                &world,
                Method::DELETE,
                &format!("/tenants/acme/interaction/links/{target}"),
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{target}");
        assert_eq!(reply.code(), "federation.link_not_found");
    }

    // Ana has a password: her link goes.
    let removed = ana
        .send(
            &world,
            Method::DELETE,
            &format!("/tenants/acme/interaction/links/{ana_link}"),
            None,
        )
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{:?}", removed.body);
    assert_eq!(ana.links(&world).await["links"], json!([]));
    let recorded: Vec<Value> = world
        .units_of_work
        .committed_events()
        .into_iter()
        .filter(|event| event.event_type == "federation.identity_unlinked")
        .map(|event| event.payload)
        .collect();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0]["through"], "account_page");
    assert_eq!(recorded[0]["proof"], "recent_sign_in");
    let (_, reply) = world.sign_in("subject-of-ana", None).await;
    rejected(&reply);
}

// Sign in with Apple, and Microsoft accounts of several organizations,
// against providers that answer at their addresses with tokens of their
// shapes. Nothing reaches either.

const APPLE: &str = "https://appleid.apple.com";
const APPLE_CLIENT: &str = "com.example.signin";
const APPLE_SUBJECT: &str = "001234.5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d.1234";
const MICROSOFT: &str = "https://login.microsoftonline.com";
const ORGANIZATIONS: &str = "https://login.microsoftonline.com/organizations/v2.0";
const MICROSOFT_CLIENT: &str = "6731de76-14a6-49ae-97bc-6eba6914391e";
const CONTOSO: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const ELSEWHERE: &str = "0b1c2d3e-4f50-4617-8293-a4b5c6d7e8f9";

fn apple_description() -> Value {
    json!({
        "issuer": APPLE,
        "authorization_endpoint": format!("{APPLE}/auth/authorize"),
        "token_endpoint": format!("{APPLE}/auth/token"),
        "jwks_uri": format!("{APPLE}/auth/keys"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query", "fragment", "form_post"],
        "subject_types_supported": ["pairwise"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "email", "name"],
        "token_endpoint_auth_methods_supported": ["client_secret_post"],
    })
}

fn microsoft_description() -> Value {
    json!({
        "issuer": "https://login.microsoftonline.com/{tenantid}/v2.0",
        "authorization_endpoint": format!("{MICROSOFT}/organizations/oauth2/v2.0/authorize"),
        "token_endpoint": format!("{MICROSOFT}/organizations/oauth2/v2.0/token"),
        "jwks_uri": format!("{MICROSOFT}/organizations/discovery/v2.0/keys"),
        "response_modes_supported": ["query", "fragment", "form_post"],
        "id_token_signing_alg_values_supported": ["RS256"],
    })
}

/// Sends each request to the provider at whose address it is.
struct Providers {
    elsewhere: TestProvider,
    apple: TestProvider,
    microsoft: TestProvider,
    linkedin: TestProvider,
}

#[async_trait::async_trait]
impl HttpClient for Providers {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, DomainError> {
        if request.url.starts_with(APPLE) {
            self.apple.send(request).await
        } else if request.url.starts_with(MICROSOFT) {
            self.microsoft.send(request).await
        } else if request.url.starts_with(LINKEDIN) {
            self.linkedin.send(request).await
        } else {
            self.elsewhere.send(request).await
        }
    }
}

/// The world with an Apple provider `apple` in acme, whose key at Apple is
/// the one answered.
async fn apple_world() -> (World, SigningKey) {
    let world = world().await;
    let apple_key = SigningKey::p256();
    let mut settings = settings(true);
    settings.display_name = "Apple".to_owned();
    settings.issuer = APPLE.to_owned();
    settings.client_id = APPLE_CLIENT.to_owned();
    settings.scopes = ProviderSettings::default_scopes_for(ProviderKind::Apple);
    settings.custom_attributes = Default::default();
    settings.apple = Some(AppleSettings {
        team_id: "A1B2C3D4E5".to_owned(),
        key_id: "KEY1234567".to_owned(),
    });
    world
        .federation
        .create_provider(
            &world.acme,
            CreateProvider {
                alias: "apple".to_owned(),
                kind: ProviderKind::Apple,
                settings,
                client_secret: Secret::new(apple_key.p8()),
            },
            Caller::system(),
        )
        .await
        .expect("an Apple provider");
    (world, apple_key)
}

/// Where Apple's page posts, and what it posted.
struct ApplePost<'a> {
    code: &'a str,
    state: &'a str,
    user: Option<&'a str>,
    error: Option<&'a str>,
}

impl Browser {
    /// Starts a sign-in in acme and chooses Apple: the browser is sent to
    /// Apple, asking for its answer by a form post.
    async fn leave_for_apple(&mut self, world: &World) -> Departure {
        let started = self
            .send(
                world,
                Method::POST,
                "/tenants/acme/interaction/sign-in",
                None,
            )
            .await;
        assert_eq!(started.status, StatusCode::CREATED, "{:?}", started.body);
        let chosen = self
            .send(
                world,
                Method::POST,
                "/tenants/acme/interaction/sign-in/providers/apple",
                None,
            )
            .await;
        assert_eq!(chosen.status, StatusCode::OK, "{:?}", chosen.body);
        let redirect = chosen.body["redirect"].as_str().expect("an address");
        let (address, query) = redirect.split_once('?').expect("a query");
        assert_eq!(address, format!("{APPLE}/auth/authorize"));
        let sent: HashMap<String, String> = form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        assert_eq!(sent["response_mode"], "form_post");
        assert_eq!(sent["scope"], "name email");
        assert_eq!(
            sent["redirect_uri"],
            format!("{PUBLIC}/tenants/acme/interaction/sign-in/providers/apple/form-post")
        );
        assert!(!sent.contains_key("code_challenge"), "Apple takes no PKCE");
        Departure {
            state: sent["state"].clone(),
            nonce: sent["nonce"].clone(),
        }
    }

    /// Finishes on the page the browser was sent to, with what its address
    /// carries.
    async fn finish_apple(&mut self, world: &World, posted: &Posted) -> Reply {
        let query = posted
            .location
            .split_once('?')
            .map_or("", |(_, query)| query);
        let carried: HashMap<String, String> = form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        let mut body = json!({ "state": carried.get("state").cloned().unwrap_or_default() });
        if let Some(receipt) = carried.get("receipt") {
            body["receipt"] = json!(receipt);
        }
        self.send(
            world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/providers/apple/callback",
            Some(body),
        )
        .await
    }
}

impl World {
    /// Apple's page makes a browser post its answer. No cookie goes with
    /// it, and its origin is Apple's.
    async fn post_from_apple(&self, post: &ApplePost<'_>) -> Posted {
        let mut form = form_urlencoded::Serializer::new(String::new());
        form.append_pair("state", post.state);
        if let Some(error) = post.error {
            form.append_pair("error", error);
        } else {
            form.append_pair("code", post.code);
        }
        if let Some(user) = post.user {
            form.append_pair("user", user);
        }
        let request = Request::builder()
            .method(Method::POST)
            .uri("/tenants/acme/interaction/sign-in/providers/apple/form-post")
            .header(header::HOST, HOST)
            .header(header::ORIGIN, APPLE)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form.finish()))
            .expect("request");
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        Posted {
            status: response.status(),
            location: response
                .headers()
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_owned(),
        }
    }

    /// Makes Apple answer `code` with an ID token as Apple writes one.
    fn apple_vouches(&self, code: &str, nonce: &str, change: impl FnOnce(&mut Value)) {
        let mut claims = json!({
            "iss": APPLE,
            "aud": APPLE_CLIENT,
            "exp": NOW + 600,
            "iat": NOW - 5,
            "sub": APPLE_SUBJECT,
            "nonce": nonce,
            "c_hash": "kGfCNg2eLKgSs3mtKfz0lw",
            "email": "abc123xyz@privaterelay.appleid.com",
            "email_verified": "true",
            "is_private_email": "true",
            "auth_time": NOW - 10,
            "nonce_supported": true,
            "real_user_status": 2,
        });
        change(&mut claims);
        let token = self
            .platform_key
            .token(&json!({ "kid": "apple-key", "alg": "RS256" }), &claims);
        self.apple.answer_code(code, &token);
    }

    /// The client secret Hodor sent Apple with each exchange.
    fn apple_client_secrets(&self) -> Vec<String> {
        self.apple
            .requests()
            .into_iter()
            .filter(|request| request.url == format!("{APPLE}/auth/token"))
            .map(|request| {
                let form: HashMap<String, String> =
                    form_urlencoded::parse(request.body.as_deref().unwrap_or_default())
                        .into_owned()
                        .collect();
                assert!(!form.contains_key("code_verifier"));
                form["client_secret"].clone()
            })
            .collect()
    }

    /// One whole sign-in through Apple, posting `user`.
    async fn sign_in_with_apple(&self, user: Option<&str>) -> Reply {
        let mut browser = Browser::default();
        let leaving = browser.leave_for_apple(self).await;
        self.apple_vouches("apple-code", &leaving.nonce, |_| {});
        let posted = self
            .post_from_apple(&ApplePost {
                code: "apple-code",
                state: &leaving.state,
                user,
                error: None,
            })
            .await;
        assert_eq!(posted.status, StatusCode::SEE_OTHER);
        let expected = format!(
            "/tenants/acme/account/providers/apple/callback?binding=form_post&state={}&receipt=",
            leaving.state
        );
        assert!(
            posted.location.starts_with(&expected),
            "{}",
            posted.location
        );
        browser.finish_apple(self, &posted).await
    }
}

fn decoded(part: &str) -> Value {
    let bytes = base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, part)
        .expect("base64");
    serde_json::from_slice(&bytes).expect("JSON")
}

#[tokio::test]
async fn a_person_signs_in_with_apple_by_a_form_post_and_is_the_same_user_every_time() {
    let (world, apple_key) = apple_world().await;
    let finished = world
        .sign_in_with_apple(Some(
            r#"{"name":{"firstName":"Ana","lastName":"Silva"},"email":"someone@else.example"}"#,
        ))
        .await;
    assert_eq!(
        finished.sign_in_status(),
        "completed",
        "{:?}",
        finished.body
    );
    let user = world
        .identity
        .find_by_login(&world.acme, "abc123xyz@privaterelay.appleid.com")
        .await
        .expect("find")
        .expect("created with the address Apple vouches for");
    assert_eq!(
        user.snapshot().profile.display_name.as_deref(),
        Some("Ana Silva")
    );
    assert_eq!(user.snapshot().claims.given_name.as_deref(), Some("Ana"));
    assert_eq!(user.snapshot().claims.family_name.as_deref(), Some("Silva"));
    assert_eq!(world.user_with("someone@else.example").await, None);

    // The name Apple posts again is a suggestion for a new person only.
    let again = world
        .sign_in_with_apple(Some(r#"{"name":{"firstName":"Eve","lastName":"Other"}}"#))
        .await;
    assert_eq!(again.sign_in_status(), "completed", "{:?}", again.body);
    let same = world
        .identity
        .find_by_login(&world.acme, "abc123xyz@privaterelay.appleid.com")
        .await
        .expect("find")
        .expect("the same");
    assert_eq!(same.id(), user.id());
    assert_eq!(
        same.snapshot().profile.display_name.as_deref(),
        Some("Ana Silva")
    );
    assert_eq!(world.count("identity.user_created"), 1);

    // Each exchange went with a client secret of its own, signed by the
    // key Apple made, with Apple's identifiers, for five minutes.
    let secrets = world.apple_client_secrets();
    assert_eq!(secrets.len(), 2);
    for secret in secrets {
        let parts: Vec<&str> = secret.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(
            decoded(parts[0]),
            json!({ "alg": "ES256", "kid": "KEY1234567" })
        );
        let claims = decoded(parts[1]);
        assert_eq!(claims["iss"], "A1B2C3D4E5");
        assert_eq!(claims["sub"], APPLE_CLIENT);
        assert_eq!(claims["aud"], APPLE);
        assert_eq!(claims["iat"], NOW);
        assert_eq!(claims["exp"], NOW + 300);
        let signature =
            base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, parts[2])
                .expect("base64");
        assert!(hodor_kernel::SignatureVerifier::verify(
            &AwsLcVerifier,
            hodor_kernel::SignatureAlgorithm::Es256,
            &apple_key.public_key(),
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
            &signature,
        ));
    }
    assert!(world.refusals().is_empty(), "{:?}", world.refusals());
}

/// A change of the claims of a token.
type ChangeClaims = Box<dyn Fn(&mut Value)>;

#[tokio::test]
async fn apples_answer_is_refused_for_another_nonce_issuer_or_signature() {
    let (world, _) = apple_world().await;
    let cases: [(&str, ChangeClaims, bool); 3] = [
        (
            "another nonce",
            Box::new(|claims: &mut Value| claims["nonce"] = json!("another-request")),
            false,
        ),
        (
            "another issuer",
            Box::new(|claims: &mut Value| claims["iss"] = json!("https://evil.example")),
            false,
        ),
        ("another signer", Box::new(|_: &mut Value| {}), true),
    ];
    for (case, change, forged) in cases {
        let mut browser = Browser::default();
        let leaving = browser.leave_for_apple(&world).await;
        if forged {
            let mut claims = json!({
                "iss": APPLE, "aud": APPLE_CLIENT, "exp": NOW + 600, "iat": NOW,
                "sub": APPLE_SUBJECT, "nonce": leaving.nonce,
                "email": "abc123xyz@privaterelay.appleid.com", "email_verified": "true",
            });
            change(&mut claims);
            let token =
                SigningKey::rsa().token(&json!({ "kid": "apple-key", "alg": "RS256" }), &claims);
            world.apple.answer_code("apple-code", &token);
        } else {
            world.apple_vouches("apple-code", &leaving.nonce, |claims| change(claims));
        }
        let posted = world
            .post_from_apple(&ApplePost {
                code: "apple-code",
                state: &leaving.state,
                user: None,
                error: None,
            })
            .await;
        assert_eq!(posted.status, StatusCode::SEE_OTHER, "{case}");
        rejected(&browser.finish_apple(&world, &posted).await);
    }
    assert_eq!(
        world.refusals(),
        ["answer_refused", "answer_refused", "answer_refused"]
    );
    assert_eq!(world.count("identity.user_created"), 0);
}

#[tokio::test]
async fn an_apple_answer_for_another_state_is_exchanged_for_nobody() {
    let (world, _) = apple_world().await;
    let mut browser = Browser::default();
    let leaving = browser.leave_for_apple(&world).await;
    world.apple_vouches("apple-code", &leaving.nonce, |_| {});
    // A state no sign-in is waiting with: nothing is asked of Apple.
    let posted = world
        .post_from_apple(&ApplePost {
            code: "apple-code",
            state: "a-state-nobody-has",
            user: None,
            error: None,
        })
        .await;
    assert_eq!(posted.status, StatusCode::SEE_OTHER);
    assert!(posted.location.contains("&receipt="));
    assert!(world.apple_client_secrets().is_empty());
    rejected(
        &browser
            .finish_apple(&world, &Posted::form_post_with_state_only(&leaving.state))
            .await,
    );
    assert_eq!(world.refusals(), ["no_response"]);
}

#[tokio::test]
async fn an_apple_answer_obtained_by_someone_else_cannot_be_finished_in_their_browser() {
    let (world, _) = apple_world().await;
    let mut attacker = Browser::default();
    let theirs = attacker.leave_for_apple(&world).await;
    // The victim's browser posts the victim's answer to the attacker's
    // request; the attacker knows the state, not the receipt.
    world.apple_vouches("apple-code", &theirs.nonce, |_| {});
    let posted = world
        .post_from_apple(&ApplePost {
            code: "apple-code",
            state: &theirs.state,
            user: None,
            error: None,
        })
        .await;
    assert!(posted.location.contains("&receipt="));
    rejected(
        &attacker
            .finish_apple(&world, &Posted::form_post_with_state_only(&theirs.state))
            .await,
    );
    assert_eq!(world.refusals(), ["receipt_mismatch"]);
    // A second answer for the same state is never exchanged.
    world
        .post_from_apple(&ApplePost {
            code: "apple-code",
            state: &theirs.state,
            user: None,
            error: None,
        })
        .await;
    assert_eq!(world.apple_client_secrets().len(), 1);
}

#[tokio::test]
async fn a_cancelled_apple_sign_in_and_an_address_in_the_state_are_never_written_back() {
    let (world, _) = apple_world().await;
    let mut browser = Browser::default();
    let leaving = browser.leave_for_apple(&world).await;
    let posted = world
        .post_from_apple(&ApplePost {
            code: "",
            state: &leaving.state,
            user: None,
            error: Some("user_cancelled_authorize"),
        })
        .await;
    assert_eq!(posted.status, StatusCode::SEE_OTHER);
    assert_eq!(
        posted.location,
        format!(
            "/tenants/acme/account/providers/apple/callback?binding=form_post&error=user_cancelled_authorize&state={}",
            leaving.state
        )
    );
    for (state, error) in [
        ("https://evil.example/landing", None),
        ("a-state", Some("<script>")),
    ] {
        let posted = world
            .post_from_apple(&ApplePost {
                code: "apple-code",
                state,
                user: None,
                error,
            })
            .await;
        assert_eq!(posted.status, StatusCode::SEE_OTHER);
        assert!(!posted.location.contains("evil") && !posted.location.contains("script"));
    }
    assert!(
        world.apple_client_secrets().is_empty(),
        "nothing was claimed"
    );
    // The sign-in can still go on with Apple's real answer.
    world.apple_vouches("apple-code", &leaving.nonce, |_| {});
    let posted = world
        .post_from_apple(&ApplePost {
            code: "apple-code",
            state: &leaving.state,
            user: None,
            error: None,
        })
        .await;
    let finished = browser.finish_apple(&world, &posted).await;
    assert_eq!(
        finished.sign_in_status(),
        "completed",
        "{:?}",
        finished.body
    );
}

#[tokio::test]
async fn the_apple_provider_of_one_tenant_takes_no_answer_in_another() {
    let (world, _) = apple_world().await;
    let mut browser = Browser::default();
    let leaving = browser.leave_for_apple(&world).await;
    world.apple_vouches("apple-code", &leaving.nonce, |_| {});
    let body = form_urlencoded::Serializer::new(String::new())
        .append_pair("code", "apple-code")
        .append_pair("state", &leaving.state)
        .finish();
    let request = Request::builder()
        .method(Method::POST)
        .uri("/tenants/globex/interaction/sign-in/providers/apple/form-post")
        .header(header::HOST, HOST)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("request");
    let response = world
        .router
        .clone()
        .oneshot(request)
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(
        world.apple_client_secrets().is_empty(),
        "globex has no Apple provider, and acme's pending authorization is not globex's"
    );
}

impl Posted {
    /// The page's address after Apple's post, as somebody who knows only
    /// the state would write it.
    fn form_post_with_state_only(state: &str) -> Self {
        Self {
            status: StatusCode::SEE_OTHER,
            location: format!(
                "/tenants/acme/account/providers/apple/callback?binding=form_post&state={state}"
            ),
        }
    }
}

/// The world with a Microsoft provider `microsoft` in acme that lets in
/// Contoso only.
async fn microsoft_world() -> World {
    let world = world().await;
    let mut settings = settings(true);
    settings.display_name = "Microsoft".to_owned();
    settings.issuer = ORGANIZATIONS.to_owned();
    settings.client_id = MICROSOFT_CLIENT.to_owned();
    settings.custom_attributes = Default::default();
    settings.microsoft = Some(MicrosoftSettings {
        allowed_tenants: vec![CONTOSO.to_owned()],
        any_tenant: false,
    });
    world
        .federation
        .create_provider(
            &world.acme,
            CreateProvider {
                alias: "microsoft".to_owned(),
                kind: ProviderKind::Microsoft,
                settings,
                client_secret: Secret::from("the-secret-at-microsoft".to_owned()),
            },
            Caller::system(),
        )
        .await
        .expect("a Microsoft provider");
    world
}

impl World {
    /// One whole sign-in through Microsoft by a person of `tenant`.
    async fn sign_in_with_microsoft(&self, tenant: &str, change: impl FnOnce(&mut Value)) -> Reply {
        let mut browser = Browser::default();
        let started = browser
            .send(
                self,
                Method::POST,
                "/tenants/acme/interaction/sign-in",
                None,
            )
            .await;
        assert_eq!(started.status, StatusCode::CREATED);
        let chosen = browser
            .send(
                self,
                Method::POST,
                "/tenants/acme/interaction/sign-in/providers/microsoft",
                None,
            )
            .await;
        assert_eq!(chosen.status, StatusCode::OK, "{:?}", chosen.body);
        let redirect = chosen.body["redirect"].as_str().expect("an address");
        let (address, query) = redirect.split_once('?').expect("a query");
        assert_eq!(
            address,
            format!("{MICROSOFT}/organizations/oauth2/v2.0/authorize")
        );
        let sent: HashMap<String, String> = form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        let mut claims = json!({
            "ver": "2.0",
            "iss": format!("{MICROSOFT}/{tenant}/v2.0"),
            "sub": "AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ",
            "aud": MICROSOFT_CLIENT,
            "exp": NOW + 3600,
            "iat": NOW - 5,
            "nbf": NOW - 5,
            "name": "Ana Silva",
            "preferred_username": "ana@contoso.example",
            "oid": "00000000-0000-0000-66f3-3332eca7ea81",
            "email": "ana@contoso.example",
            "xms_edov": true,
            "tid": tenant,
            "nonce": sent["nonce"],
        });
        change(&mut claims);
        let token = self.platform_key.token(
            &json!({ "typ": "JWT", "alg": "RS256", "kid": "microsoft-key" }),
            &claims,
        );
        self.microsoft.answer_code("microsoft-code", &token);
        browser
            .come_back(self, "acme", "microsoft", "microsoft-code", &sent["state"])
            .await
    }
}

#[tokio::test]
async fn a_person_of_an_allowed_organization_signs_in_with_microsoft() {
    let world = microsoft_world().await;
    let finished = world.sign_in_with_microsoft(CONTOSO, |_| {}).await;
    assert_eq!(
        finished.sign_in_status(),
        "completed",
        "{:?}",
        finished.body
    );
    let ana = world
        .user_with("ana@contoso.example")
        .await
        .expect("created: the organization owns the address's domain");
    let again = world.sign_in_with_microsoft(CONTOSO, |_| {}).await;
    assert_eq!(again.sign_in_status(), "completed");
    assert_eq!(world.user_with("ana@contoso.example").await, Some(ana));
    assert_eq!(world.count("identity.user_created"), 1);
    // The secret went to Microsoft's token endpoint, as for any provider.
    assert_eq!(world.microsoft.requests_to("/oauth2/v2.0/token"), 2);
}

#[tokio::test]
async fn a_person_of_an_organization_not_allowed_or_of_another_issuer_is_refused() {
    let world = microsoft_world().await;
    rejected(&world.sign_in_with_microsoft(ELSEWHERE, |_| {}).await);
    // The issuer of an allowed organization, on a token of another.
    rejected(
        &world
            .sign_in_with_microsoft(ELSEWHERE, |claims| {
                claims["iss"] = json!(format!("{MICROSOFT}/{CONTOSO}/v2.0"));
            })
            .await,
    );
    // The organization allowed, the token of another issuer altogether.
    rejected(
        &world
            .sign_in_with_microsoft(CONTOSO, |claims| {
                claims["iss"] = json!(format!("https://sts.windows.net/{CONTOSO}/"));
            })
            .await,
    );
    assert_eq!(
        world.refusals(),
        ["answer_refused", "answer_refused", "answer_refused"]
    );
    assert_eq!(world.user_with("ana@contoso.example").await, None);
}

#[tokio::test]
async fn an_address_microsoft_does_not_vouch_for_creates_nobody() {
    let world = microsoft_world().await;
    let reply = world
        .sign_in_with_microsoft(CONTOSO, |claims| {
            claims.as_object_mut().expect("claims").remove("xms_edov");
        })
        .await;
    rejected(&reply);
    assert_eq!(world.user_with("ana@contoso.example").await, None);
}

const LINKEDIN: &str = "https://www.linkedin.com";
const LINKEDIN_ISSUER: &str = "https://www.linkedin.com/oauth";

/// LinkedIn's description, as it serves it: no way of presenting a secret
/// named, its keys at `jwks`, its token endpoint `accessToken`.
fn linkedin_description() -> Value {
    json!({
        "issuer": LINKEDIN_ISSUER,
        "authorization_endpoint": format!("{LINKEDIN}/oauth/v2/authorization"),
        "token_endpoint": format!("{LINKEDIN}/oauth/v2/accessToken"),
        "userinfo_endpoint": "https://api.linkedin.com/v2/userinfo",
        "jwks_uri": format!("{LINKEDIN}/oauth/openid/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["pairwise"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "profile", "email"],
    })
}

impl World {
    /// Adds a provider of this kind to acme, with what the kind creates by
    /// default.
    async fn with_kind(&self, alias: &str, kind: ProviderKind, issuer: &str, client_id: &str) {
        self.federation
            .create_provider(
                &self.acme,
                CreateProvider {
                    alias: alias.to_owned(),
                    kind,
                    settings: ProviderSettings {
                        saml: None,
                        display_name: alias.to_owned(),
                        issuer: issuer.to_owned(),
                        client_id: client_id.to_owned(),
                        scopes: ProviderSettings::default_scopes_for(kind),
                        creates_users: ProviderSettings::creates_users_by_default(kind),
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
                    client_secret: Secret::from(CLIENT_SECRET.to_owned()),
                },
                Caller::system(),
            )
            .await
            .expect("provider");
    }

    /// One whole sign-in through Facebook with this code, checking what
    /// is sent to Facebook's login dialog.
    async fn sign_in_with_facebook(&self, code: &str) -> (Browser, Reply) {
        let mut browser = Browser::default();
        browser
            .send(
                self,
                Method::POST,
                "/tenants/acme/interaction/sign-in",
                None,
            )
            .await;
        let chosen = browser
            .send(
                self,
                Method::POST,
                "/tenants/acme/interaction/sign-in/providers/facebook",
                None,
            )
            .await;
        assert_eq!(chosen.status, StatusCode::OK, "{:?}", chosen.body);
        let redirect = chosen.body["redirect"].as_str().expect("an address");
        let (address, query) = redirect.split_once('?').expect("a query");
        assert_eq!(
            address,
            format!("https://www.facebook.com/{FACEBOOK_GRAPH_VERSION}/dialog/oauth")
        );
        let sent: HashMap<String, String> = form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        assert_eq!(sent["client_id"], "1234567890123456");
        assert_eq!(sent["scope"], "public_profile,email");
        assert_eq!(sent["response_type"], "code");
        assert_eq!(
            sent["redirect_uri"],
            format!("{PUBLIC}/tenants/acme/account/providers/facebook/callback")
        );
        let reply = browser
            .come_back(self, "acme", "facebook", code, &sent["state"])
            .await;
        (browser, reply)
    }

    /// One whole sign-in through LinkedIn, whose token is made from the
    /// nonce Hodor sent.
    async fn sign_in_with_linkedin(&self, token: impl FnOnce(&str) -> Value) -> (Browser, Reply) {
        let mut browser = Browser::default();
        browser
            .send(
                self,
                Method::POST,
                "/tenants/acme/interaction/sign-in",
                None,
            )
            .await;
        let chosen = browser
            .send(
                self,
                Method::POST,
                "/tenants/acme/interaction/sign-in/providers/linkedin",
                None,
            )
            .await;
        assert_eq!(chosen.status, StatusCode::OK, "{:?}", chosen.body);
        let redirect = chosen.body["redirect"].as_str().expect("an address");
        let (address, query) = redirect.split_once('?').expect("a query");
        assert_eq!(address, format!("{LINKEDIN}/oauth/v2/authorization"));
        let sent: HashMap<String, String> = form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        assert!(!sent.contains_key("code_challenge"), "no PKCE for LinkedIn");
        let claims = token(&sent["nonce"]);
        self.linkedin.answer_code(
            "linkedin-code",
            &self
                .platform_key
                .token(&json!({ "alg": "RS256", "kid": "linkedin-key" }), &claims),
        );
        let reply = browser
            .come_back(self, "acme", "linkedin", "linkedin-code", &sent["state"])
            .await;
        (browser, reply)
    }
}

/// An ID token of LinkedIn's for this person: no nonce, as LinkedIn sends
/// none.
fn linkedin_claims(subject: &str, email: &str, verified: bool) -> Value {
    json!({
        "iss": LINKEDIN_ISSUER,
        "aud": "86abcdefghij12",
        "iat": NOW - 5,
        "exp": NOW + 3600,
        "sub": subject,
        "name": "Bia Example",
        "given_name": "Bia",
        "family_name": "Example",
        "locale": "pt-BR",
        "email": email,
        "email_verified": verified,
    })
}

#[tokio::test]
async fn facebook_signs_in_nobody_it_was_not_linked_to_and_creates_nobody() {
    let world = world().await;
    world
        .with_kind(
            "facebook",
            ProviderKind::Facebook,
            "https://www.facebook.com",
            "1234567890123456",
        )
        .await;
    let ana = world.ana_with_a_password().await;

    // A person nobody knows, and one whose address is Ana's: Facebook
    // vouches for neither address, and an address is never a link.
    for email in ["bia@example.com", "ana@example.com"] {
        world.facebook.is(json!({
            "id": "10158392012345678", "name": "Someone", "email": email,
        }));
        let (_, reply) = world.sign_in_with_facebook("facebook-code").await;
        rejected(&reply);
    }
    assert_eq!(world.refusals(), ["not_linked", "not_linked"]);
    assert_eq!(world.count("identity.user_created"), 1, "only Ana exists");
    assert_eq!(world.user_with("bia@example.com").await, None);
    assert!(
        world
            .federation
            .links_of(&world.acme, ana)
            .await
            .expect("links")
            .is_empty()
    );

    // Every call to the Graph interface is proven, and the secret is
    // posted to the token address and written nowhere else.
    for request in world.facebook.requests() {
        let body =
            String::from_utf8_lossy(request.body.as_deref().unwrap_or_default()).into_owned();
        assert!(!request.url.contains(CLIENT_SECRET), "{}", request.url);
        assert_eq!(
            body.contains("client_secret"),
            request.url.ends_with("/oauth/access_token"),
            "{}",
            request.url
        );
        if request.url.contains("/me?") {
            assert!(request.url.contains("appsecret_proof="), "{}", request.url);
        }
    }
}

#[tokio::test]
async fn a_person_links_facebook_from_the_account_page_and_signs_in_with_it() {
    let world = world().await;
    world
        .with_kind(
            "facebook",
            ProviderKind::Facebook,
            "https://www.facebook.com",
            "1234567890123456",
        )
        .await;
    let ana = world.ana_with_a_password().await;
    world.facebook.is(json!({
        "id": "10158392012345678", "name": "Ana on Facebook", "email": "someone-else@example.com",
    }));

    let mut browser = Browser::default();
    browser.ana_signs_in(&world).await;
    let begun = browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/links/facebook",
            None,
        )
        .await;
    assert_eq!(begun.status, StatusCode::OK, "{:?}", begun.body);
    let redirect = begun.body["redirect"].as_str().expect("an address");
    let (_, query) = redirect.split_once('?').expect("a query");
    let sent: HashMap<String, String> = form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    assert!(sent["state"].starts_with("link-"), "{}", sent["state"]);
    let linked = browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/links/facebook/callback",
            Some(json!({ "code": "facebook-code", "state": sent["state"] })),
        )
        .await;
    assert_eq!(linked.status, StatusCode::OK, "{:?}", linked.body);

    // Known by the application-scoped identifier, whatever the address.
    let (mut theirs, reply) = world.sign_in_with_facebook("facebook-code").await;
    assert_eq!(reply.sign_in_status(), "completed", "{:?}", reply.body);
    assert_eq!(
        theirs.who(&world, "acme").await.body["user_id"],
        ana.to_string()
    );
    let links = world
        .federation
        .links_of(&world.acme, ana)
        .await
        .expect("links");
    assert_eq!(links[0].subject.expose(), "10158392012345678");

    // A code Facebook refuses signs nobody in.
    let (_, reply) = world.sign_in_with_facebook("a-code-of-someone-else").await;
    rejected(&reply);
    assert_eq!(world.count("identity.user_created"), 1, "only Ana exists");
}

#[tokio::test]
async fn linkedin_creates_a_person_only_with_an_address_linkedin_vouches_for() {
    let world = world().await;
    world
        .with_kind(
            "linkedin",
            ProviderKind::LinkedIn,
            LINKEDIN_ISSUER,
            "86abcdefghij12",
        )
        .await;

    // A token without the nonce, as LinkedIn sends: accepted.
    let (mut browser, reply) = world
        .sign_in_with_linkedin(|_| linkedin_claims("782bbtaQ", "bia@example.com", true))
        .await;
    assert_eq!(reply.sign_in_status(), "completed", "{:?}", reply.body);
    let bia = world.user_with("bia@example.com").await.expect("created");
    assert_eq!(
        browser.who(&world, "acme").await.body["user_id"],
        bia.to_string()
    );
    // The secret went in the body, and no verifier with it.
    let exchanged = world
        .linkedin
        .requests()
        .into_iter()
        .find(|request| request.url.ends_with("/oauth/v2/accessToken"))
        .expect("the code was exchanged");
    let form: HashMap<String, String> =
        form_urlencoded::parse(exchanged.body.as_deref().unwrap_or_default())
            .into_owned()
            .collect();
    assert_eq!(form["client_secret"], CLIENT_SECRET);
    assert!(!form.contains_key("code_verifier"));

    // An address LinkedIn does not vouch for creates nobody.
    let (_, reply) = world
        .sign_in_with_linkedin(|_| linkedin_claims("9aZ3kLmN", "carla@example.com", false))
        .await;
    rejected(&reply);
    // A token carrying another request's nonce is refused.
    let (_, reply) = world
        .sign_in_with_linkedin(|_| {
            let mut claims = linkedin_claims("782bbtaQ", "bia@example.com", true);
            claims["nonce"] = json!("another-request");
            claims
        })
        .await;
    rejected(&reply);
    assert_eq!(world.user_with("carla@example.com").await, None);
    assert_eq!(world.count("identity.user_created"), 1);
    assert_eq!(world.refusals(), ["no_vouched_email", "answer_refused"]);
}

// Linking at a sign-in, with proof of control of the account: Decision
// 0127, `docs/architecture/contexts/federation.md`, "Linking at a sign-in".

impl World {
    /// Ana, who registered in acme with a password and proved her address.
    async fn ana_registered(&self) -> UserId {
        let ana = self.ana_with_a_password().await;
        let user = self
            .identity
            .find_by_login(&self.acme, "ana@example.com")
            .await
            .expect("find")
            .expect("ana");
        self.identity
            .verify_identifier(&self.acme, ana, user.identifiers()[0].id, Caller::system())
            .await
            .expect("verified");
        ana
    }

    /// Bia, with a password of her own and her address proved.
    async fn bia_registered(&self) -> UserId {
        let bia = self
            .identity
            .create(
                &self.acme,
                CreateUser {
                    kind: UserKind::Human,
                    identifiers: vec![(IdentifierKind::Email, "bia@example.com".to_owned())],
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
            .set_password(&self.acme, bia, new, false, Caller::system())
            .await
            .expect("password");
        bia
    }

    /// The provider `example` links by itself the accounts of `domains`.
    async fn links_automatically(&self, domains: &[&str]) {
        let mut policy = settings(true);
        policy.automatic_linking_domains = domains.iter().map(|&name| name.to_owned()).collect();
        self.federation
            .change_provider(
                &self.acme,
                hodor_federation::api::ChangeProvider {
                    id: self.example,
                    settings: policy,
                },
                Caller::system(),
            )
            .await
            .expect("change");
    }

    /// How each link was made and proved, with whom it is for, in order.
    fn links_recorded(&self) -> Vec<(String, String, String)> {
        self.units_of_work
            .committed_events()
            .into_iter()
            .filter(|event| event.event_type == "federation.identity_linked")
            .map(|event| {
                let field =
                    |name: &str| event.payload[name].as_str().unwrap_or_default().to_owned();
                (field("through"), field("proof"), field("user_id"))
            })
            .collect()
    }

    /// The subjects linked to `user`.
    async fn subjects_of(&self, user: UserId) -> Vec<String> {
        self.federation
            .links_of(&self.acme, user)
            .await
            .expect("links")
            .iter()
            .map(|link| link.subject.expose().to_owned())
            .collect()
    }
}

impl Browser {
    /// Signs in to an account in the sign-in of this browser, with its
    /// identifier and its password.
    async fn prove_with_password(&mut self, world: &World, identifier: &str) -> Reply {
        let named = self
            .send(
                world,
                Method::POST,
                "/tenants/acme/interaction/sign-in/steps/identifier",
                Some(json!({ "identifier": identifier })),
            )
            .await;
        assert_eq!(named.sign_in_status(), "pending", "{:?}", named.body);
        self.send(
            world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/password",
            Some(json!({ "password": PASSWORD })),
        )
        .await
    }

    /// The sign-in of this browser, read from its cookie.
    fn sign_in_id(&self) -> hodor_authentication::api::TransactionId {
        let value = &self.cookies["__Secure-hodor_signin"];
        let (id, _) = value.split_once('.').expect("identifier.secret");
        id.parse().expect("a sign-in identifier")
    }
}

#[tokio::test]
async fn a_person_who_proves_the_account_with_its_password_links_the_provider_to_it() {
    let world = world().await;
    let ana = world.ana_registered().await;

    let (mut browser, reply) = world
        .sign_in("subject-of-ana", Some(("ana@example.com", true)))
        .await;
    waits_for_link(&reply, "example", "Example");
    assert!(
        world.subjects_of(ana).await.is_empty(),
        "nothing linked yet"
    );
    // The sign-in page, opened afresh, is told the same.
    let described = browser
        .send(
            &world,
            Method::GET,
            "/tenants/acme/interaction/sign-in",
            None,
        )
        .await;
    assert_eq!(
        described.sign_in_status(),
        "pending",
        "{:?}",
        described.body
    );
    assert_eq!(
        described.body["link"],
        json!({ "provider": "example", "display_name": "Example" })
    );

    // In the same sign-in, Ana signs in to her account.
    let proved = browser.prove_with_password(&world, "ana@example.com").await;
    assert_eq!(proved.sign_in_status(), "completed", "{:?}", proved.body);
    assert_eq!(
        browser.who(&world, "acme").await.body["user_id"],
        ana.to_string()
    );
    assert_eq!(world.subjects_of(ana).await, ["subject-of-ana"]);
    assert_eq!(
        world.links_recorded(),
        [("sign_in".into(), "password".into(), ana.to_string())],
        "how it was proved is recorded"
    );
    assert!(world.link_refusals().is_empty());
    assert_eq!(world.count("identity.user_created"), 1, "only Ana exists");

    // From then on the provider signs her in to her account.
    let (mut later, reply) = world
        .sign_in("subject-of-ana", Some(("ana@example.com", true)))
        .await;
    assert_eq!(reply.sign_in_status(), "completed", "{:?}", reply.body);
    assert_eq!(
        later.who(&world, "acme").await.body["user_id"],
        ana.to_string()
    );
}

#[tokio::test]
async fn a_provider_that_creates_nobody_still_links_a_person_who_proves_the_account() {
    let world = world().await;
    let ana = world.ana_with_a_password().await;
    world
        .federation
        .change_provider(
            &world.acme,
            hodor_federation::api::ChangeProvider {
                id: world.example,
                settings: settings(false),
            },
            Caller::system(),
        )
        .await
        .expect("change");

    let (mut browser, reply) = world
        .sign_in("subject-of-ana", Some(("ana@example.com", true)))
        .await;
    waits_for_link(&reply, "example", "Example");
    let proved = browser.prove_with_password(&world, "ana@example.com").await;
    assert_eq!(proved.sign_in_status(), "completed", "{:?}", proved.body);
    assert_eq!(world.subjects_of(ana).await, ["subject-of-ana"]);
}

#[tokio::test]
async fn a_provider_already_linked_proves_the_account_too() {
    use hodor_kernel::UnitOfWorkFactory as _;
    let world = world().await;
    world.with_github().await;
    let ana = world.ana_registered().await;
    let github = world
        .federation
        .provider_by_alias(&world.acme, "github")
        .await
        .expect("github")
        .id();
    let mut uow = world.units_of_work.begin(&world.acme).await.expect("begin");
    world
        .federation
        .link(
            uow.as_mut(),
            github,
            hodor_federation::api::Subject::parse("4242").expect("subject"),
            ana,
            Caller::system(),
        )
        .await
        .expect("link");
    uow.commit().await.expect("commit");
    world.github.is(
        json!({ "id": 4242, "login": "ana" }),
        json!([{ "email": "ana@example.com", "primary": true, "verified": true }]),
    );

    let (mut browser, reply) = world
        .sign_in("subject-of-ana", Some(("ana@example.com", true)))
        .await;
    waits_for_link(&reply, "example", "Example");
    let proved = browser.continue_with_github(&world, "github-code").await;
    assert_eq!(proved.sign_in_status(), "completed", "{:?}", proved.body);

    let mut subjects = world.subjects_of(ana).await;
    subjects.sort();
    assert_eq!(subjects, ["4242", "subject-of-ana"]);
    assert_eq!(
        world.links_recorded().last().cloned(),
        Some(("sign_in".into(), "another_provider".into(), ana.to_string()))
    );
}

#[tokio::test]
async fn an_account_made_in_advance_with_someone_elses_address_does_not_capture_them() {
    let world = world().await;
    // Somebody made an account with Bia's address and a password of
    // their own; the provider vouches for Bia.
    let premade = world.bia_registered().await;

    let (mut browser, reply) = world
        .sign_in("subject-of-bia", Some(("bia@example.com", true)))
        .await;
    waits_for_link(&reply, "example", "Example");
    // Bia does not hold the password of that account: she cannot sign in
    // to it, and her identity is linked to nothing.
    let wrong = browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/identifier",
            Some(json!({ "identifier": "bia@example.com" })),
        )
        .await;
    assert_eq!(wrong.sign_in_status(), "pending");
    let wrong = browser
        .send(
            &world,
            Method::POST,
            "/tenants/acme/interaction/sign-in/steps/password",
            Some(json!({ "password": "not the password at all" })),
        )
        .await;
    assert_eq!(wrong.sign_in_status(), "rejected");
    assert!(world.subjects_of(premade).await.is_empty());
    assert_eq!(world.count("federation.identity_linked"), 0);
    // And the provider never signs her in to it.
    let (mut again, reply) = world
        .sign_in("subject-of-bia", Some(("bia@example.com", true)))
        .await;
    waits_for_link(&reply, "example", "Example");
    assert_eq!(
        again.who(&world, "acme").await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_sign_in_that_completes_as_another_account_links_nothing() {
    let world = world().await;
    let ana = world.ana_registered().await;
    let bia = world.bia_registered().await;

    // An identity with Ana's address waits; the sign-in completes as Bia.
    let (mut browser, reply) = world
        .sign_in("subject-with-anas-address", Some(("ana@example.com", true)))
        .await;
    waits_for_link(&reply, "example", "Example");
    let proved = browser.prove_with_password(&world, "bia@example.com").await;
    assert_eq!(proved.sign_in_status(), "completed", "{:?}", proved.body);
    assert_eq!(
        browser.who(&world, "acme").await.body["user_id"],
        bia.to_string(),
        "the sign-in completes as it would have"
    );
    assert!(world.subjects_of(ana).await.is_empty());
    assert!(world.subjects_of(bia).await.is_empty());
    assert_eq!(world.link_refusals(), ["another_person"]);
}

#[tokio::test]
async fn a_pending_link_is_made_only_by_the_accounts_own_way_in_once_and_in_time() {
    use hodor_authentication::api::SignInCompletion as _;
    let world = world().await;
    let ana = world.ana_registered().await;
    let methods = |names: &[&str]| {
        names
            .iter()
            .map(|&name| name.to_owned())
            .collect::<Vec<_>>()
    };

    // A code or a link by email proves the mailbox the provider vouched
    // for already: nothing is linked.
    for proved_by in [&["email_code"][..], &["email_link", "totp"]] {
        let (browser, reply) = world
            .sign_in("subject-of-ana", Some(("ana@example.com", true)))
            .await;
        waits_for_link(&reply, "example", "Example");
        world
            .external
            .completed(&world.acme, browser.sign_in_id(), ana, &methods(proved_by))
            .await
            .expect("completed");
    }
    assert!(world.subjects_of(ana).await.is_empty());
    assert_eq!(world.link_refusals(), ["not_proved", "not_proved"]);

    // A passkey proves it, once: the pending link is taken by the first
    // completion, and another tenant's completion finds nothing.
    let (browser, reply) = world
        .sign_in("subject-of-ana", Some(("ana@example.com", true)))
        .await;
    waits_for_link(&reply, "example", "Example");
    let globex = TenantContext::assume(hodor_kernel::TenantId::generate());
    world
        .external
        .completed(&globex, browser.sign_in_id(), ana, &methods(&["passkey"]))
        .await
        .expect("nothing there");
    assert!(world.subjects_of(ana).await.is_empty());
    for _ in 0..2 {
        world
            .external
            .completed(
                &world.acme,
                browser.sign_in_id(),
                ana,
                &methods(&["passkey"]),
            )
            .await
            .expect("completed");
    }
    assert_eq!(world.subjects_of(ana).await, ["subject-of-ana"]);
    assert_eq!(
        world.links_recorded(),
        [("sign_in".into(), "passkey".into(), ana.to_string())]
    );
    assert_eq!(world.link_refusals().len(), 2, "nothing more refused");

    // Too late: ten minutes passed.
    let (browser, reply) = world
        .sign_in("another-subject-of-ana", Some(("ana@example.com", true)))
        .await;
    waits_for_link(&reply, "example", "Example");
    world.clock.advance(Duration::minutes(10));
    world
        .external
        .completed(
            &world.acme,
            browser.sign_in_id(),
            ana,
            &methods(&["password"]),
        )
        .await
        .expect("completed");
    assert_eq!(world.subjects_of(ana).await, ["subject-of-ana"]);
    assert_eq!(
        world.link_refusals(),
        ["not_proved", "not_proved", "expired"]
    );
}

#[tokio::test]
async fn an_identity_linked_meanwhile_is_not_linked_again() {
    use hodor_authentication::api::SignInCompletion as _;
    let world = world().await;
    let ana = world.ana_registered().await;
    // Two sign-ins with the same identity wait for Ana.
    let (first, _) = world
        .sign_in("subject-of-ana", Some(("ana@example.com", true)))
        .await;
    let (second, _) = world
        .sign_in("subject-of-ana", Some(("ana@example.com", true)))
        .await;
    for browser in [&first, &second] {
        world
            .external
            .completed(
                &world.acme,
                browser.sign_in_id(),
                ana,
                &["password".to_owned()],
            )
            .await
            .expect("completed");
    }
    assert_eq!(world.subjects_of(ana).await, ["subject-of-ana"]);
    assert_eq!(world.link_refusals(), ["already_linked"]);
}

#[tokio::test]
async fn a_provider_links_by_itself_only_the_domains_it_names_and_the_tenant_verified() {
    let world = world().await;
    let ana = world.ana_registered().await;
    world.links_automatically(&["example.com"]).await;

    // The tenant has not verified example.com: the person proves the
    // account as with any provider.
    let (_, reply) = world
        .sign_in("subject-of-ana", Some(("ana@example.com", true)))
        .await;
    waits_for_link(&reply, "example", "Example");

    // Another tenant holding it is not this one.
    world
        .verified_domains
        .verify(hodor_kernel::TenantId::generate(), "example.com");
    let (_, reply) = world
        .sign_in("subject-of-ana", Some(("ana@example.com", true)))
        .await;
    waits_for_link(&reply, "example", "Example");

    // A domain the provider does not name.
    world
        .verified_domains
        .verify(world.acme.tenant_id(), "example.org");
    world.links_automatically(&["example.org"]).await;
    let (_, reply) = world
        .sign_in("subject-of-ana", Some(("ana@example.com", true)))
        .await;
    waits_for_link(&reply, "example", "Example");
    assert!(world.subjects_of(ana).await.is_empty());

    // Named, and verified by the tenant: linked by itself, and signed in.
    world.links_automatically(&["example.com"]).await;
    world
        .verified_domains
        .verify(world.acme.tenant_id(), "example.com");
    let (mut browser, reply) = world
        .sign_in("subject-of-ana", Some(("ana@example.com", true)))
        .await;
    assert_eq!(reply.sign_in_status(), "completed", "{:?}", reply.body);
    assert_eq!(
        browser.who(&world, "acme").await.body["user_id"],
        ana.to_string()
    );
    assert_eq!(world.subjects_of(ana).await, ["subject-of-ana"]);
    assert_eq!(
        world.links_recorded(),
        [("sign_in".into(), "trusted_domain".into(), ana.to_string())]
    );
}

#[tokio::test]
async fn automatic_linking_never_joins_an_address_nobody_proved_or_an_account_another_provider_holds()
 {
    use hodor_kernel::UnitOfWorkFactory as _;
    let world = world().await;
    world.links_automatically(&["example.com"]).await;
    world
        .verified_domains
        .verify(world.acme.tenant_id(), "example.com");

    // An account an administrator made with Ana's address, which nobody
    // proved.
    let made = world.ana_with_a_password().await;
    let (_, reply) = world
        .sign_in("subject-of-ana", Some(("ana@example.com", true)))
        .await;
    waits_for_link(&reply, "example", "Example");
    assert!(world.subjects_of(made).await.is_empty());

    // A provider that does not vouch for the address links nothing, and
    // asks nothing.
    let (_, reply) = world
        .sign_in("subject-of-ana", Some(("ana@example.com", false)))
        .await;
    rejected(&reply);

    // Bia's account, proved, but holding the link of a provider not
    // trusted for the domain, such as one that trusts every address.
    let bia = world.bia_registered().await;
    let user = world
        .identity
        .find_by_login(&world.acme, "bia@example.com")
        .await
        .expect("find")
        .expect("bia");
    world
        .identity
        .verify_identifier(&world.acme, bia, user.identifiers()[0].id, Caller::system())
        .await
        .expect("verified");
    world.with_github().await;
    let github = world
        .federation
        .provider_by_alias(&world.acme, "github")
        .await
        .expect("github")
        .id();
    let mut uow = world.units_of_work.begin(&world.acme).await.expect("begin");
    world
        .federation
        .link(
            uow.as_mut(),
            github,
            hodor_federation::api::Subject::parse("77").expect("subject"),
            bia,
            Caller::system(),
        )
        .await
        .expect("link");
    uow.commit().await.expect("commit");
    let (_, reply) = world
        .sign_in("subject-of-bia", Some(("bia@example.com", true)))
        .await;
    waits_for_link(&reply, "example", "Example");
    assert_eq!(world.subjects_of(bia).await, ["77"]);

    // An account that may not sign in is not joined either.
    world
        .identity
        .suspend(&world.acme, bia, "a review", Caller::system())
        .await
        .expect("suspended");
    let (_, reply) = world
        .sign_in("subject-of-bia", Some(("bia@example.com", true)))
        .await;
    waits_for_link(&reply, "example", "Example");
    assert_eq!(
        world.count("federation.identity_linked"),
        1,
        "the one made by hand"
    );
}
