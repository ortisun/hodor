//! The notifications of the ping and push modes of backchannel
//! authentication, sent by the worker binary, run as a real process against
//! a real database, to notification endpoints the test runs on this
//! machine.
//!
//! The requests are made and answered through the OAuth context's own
//! stores and use case, as the server and the person's answer leave them:
//! the endpoint seals the `client_notification_token` and the
//! `auth_req_id`, and `BackchannelAnswers` records the answer in the
//! outbox. This machine's addresses are what the guarded client refuses,
//! so the endpoints are reached through the development exception, and an
//! endpoint named `localhost` without it shows the refusal.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Ping and push",
//! and Decision 0101.

use axum::Extension;
use axum::body::Body;
use hodor_adapters_crypto::{LocalKeyProvider, OsRandom, SecretKeys, Sha256Digest};
use hodor_adapters_http::{GuardedHttpClient, OutboundPolicy};
use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    PgApplicationStore, PgBackchannelRequestStore, PgClientStore, PgKeyStore,
    PgResourceServerStore, PgSealingStateStore, PgTenantDirectory, PgTenantRepository,
    PgUserRepository,
};
use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
use hodor_kernel::{
    Caller, Clock as _, DestinationCheck, DomainError, Secret, SecretBox as _, SystemClock,
    TenantContext, UnitOfWorkFactory, UserId,
};
use hodor_keys::api::{KeyService, TenantSecretBox};
use hodor_oauth::api::{
    AUTH_REQ_ID_CLAIM, AUTH_REQ_ID_PURPOSE, AnswerChannel, ApplicationPorts, ApplicationService,
    ApplicationSettings, Approver, BackchannelAnswerPorts, BackchannelAnswers,
    BackchannelDeliveryMode, BackchannelRequest, BackchannelRequestId,
    BackchannelRequestStore as _, Client, ClientSettings, ClientType, CreateClient, GrantType,
    IdTokenAlgorithm, NOTIFICATION_TOKEN_PURPOSE, NewBackchannelRequest, NotificationSecrets,
    REFRESH_TOKEN_HASH_CLAIM, SignedInPerson, left_half_hash,
};
use hodor_session::api::{Assurance, SessionId};
use hodor_tenant::api::{CreateTenant, TenantService};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{DecodingKey, Validation, decode, decode_header};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tower::ServiceExt as _;

const PUBLIC_URL: &str = "https://login.example.com";

/// One request an endpoint received.
#[derive(Debug, Clone)]
struct Received {
    at: Instant,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Received {
    fn header(&self, name: &str) -> &str {
        self.headers
            .iter()
            .find(|(header, _)| header == name)
            .map_or("", |(_, value)| value.as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("a JSON body")
    }
}

/// How an endpoint answers each request, in turn: the last answer is
/// given to every request after it.
#[derive(Debug, Clone, Copy)]
struct Answer {
    status: u16,
    /// How long it waits before answering.
    delay: Duration,
}

const fn answer(status: u16) -> Answer {
    Answer {
        status,
        delay: Duration::ZERO,
    }
}

/// A client's notification endpoint on this machine: keeps every request
/// and answers each as it is told.
#[derive(Clone)]
struct Endpoint {
    port: u16,
    received: Arc<Mutex<Vec<Received>>>,
    answers: Arc<Mutex<VecDeque<Answer>>>,
    /// Where a redirect sends the caller.
    location: Arc<Mutex<String>>,
}

impl Endpoint {
    async fn start(answers: &[Answer]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let endpoint = Self {
            port: listener.local_addr().expect("address").port(),
            received: Arc::default(),
            answers: Arc::new(Mutex::new(answers.iter().copied().collect())),
            location: Arc::default(),
        };
        let serving = endpoint.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let serving = serving.clone();
                tokio::spawn(async move {
                    let Some(request) = read_request(&mut stream).await else {
                        return;
                    };
                    serving
                        .received
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(request);
                    let answer = {
                        let mut answers = serving.answers.lock().unwrap_or_else(|e| e.into_inner());
                        if answers.len() > 1 {
                            answers.pop_front().expect("an answer")
                        } else {
                            *answers.front().expect("an answer")
                        }
                    };
                    tokio::time::sleep(answer.delay).await;
                    let location = serving
                        .location
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    let status = answer.status;
                    let reply = format!(
                        "HTTP/1.1 {status} Answer\r\nlocation: {location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        endpoint
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/ciba/notify", self.port)
    }

    fn host(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    fn redirect_to(&self, location: &str) {
        location.clone_into(&mut self.location.lock().unwrap_or_else(|e| e.into_inner()));
    }

    fn received(&self) -> Vec<Received> {
        self.received
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

/// Reads one request: its head, then as many bytes of body as it says.
async fn read_request(stream: &mut tokio::net::TcpStream) -> Option<Received> {
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 4096];
    let head_end = loop {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        bytes.extend_from_slice(&chunk[..read]);
        if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break end;
        }
    };
    let head = String::from_utf8_lossy(&bytes[..head_end]).to_string();
    let headers: Vec<(String, String)> = head
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let length: usize = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse().ok())
        .unwrap_or(0);
    let mut body = bytes[head_end + 4..].to_vec();
    while body.len() < length {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    Some(Received {
        at: Instant::now(),
        headers,
        body,
    })
}

/// Says every address may be called, as a name that resolved to a public
/// address when it was set would.
struct EverywhereThen;

#[async_trait::async_trait]
impl DestinationCheck for EverywhereThen {
    async fn check(&self, _url: &str) -> Result<(), DomainError> {
        Ok(())
    }
}

/// The guarded client, with the development exception for these hosts.
fn guarded(hosts: &[String]) -> Arc<dyn DestinationCheck> {
    Arc::new(
        GuardedHttpClient::new(OutboundPolicy {
            development_hosts: hosts.to_vec(),
            ..OutboundPolicy::default()
        })
        .expect("client"),
    )
}

fn root_setting() -> String {
    format!("root:{}", SecretKeys::generate(&OsRandom).expose())
}

fn root_keys(root: &str) -> Arc<SecretKeys> {
    Arc::new(SecretKeys::parse(&Secret::new(root.to_owned())).expect("root keys"))
}

fn keys(database: &TestDatabase, root: &str) -> KeyService {
    KeyService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgKeyStore),
        Arc::new(LocalKeyProvider::new(root_keys(root))),
        Arc::new(SystemClock),
    )
}

/// The tenants' secrets, sealed as the server seals them.
fn secret_box(database: &TestDatabase, root: &str) -> TenantSecretBox {
    let root = root_keys(root);
    TenantSecretBox::new(
        Arc::new(database.app().clone()),
        Arc::new(PgKeyStore),
        Arc::new(LocalKeyProvider::new(root.clone())),
        Arc::new(PgSealingStateStore),
        Some(root),
        Arc::new(SystemClock),
    )
}

/// The tenant `acme` and Ana, a person of it who may sign in.
async fn acme(database: &TestDatabase) -> (TenantContext, UserId) {
    tenant_named(database, "acme").await
}

/// The tenant `slug` and Ana, a person of it who may sign in.
async fn tenant_named(database: &TestDatabase, slug: &str) -> (TenantContext, UserId) {
    let units = Arc::new(database.app().clone());
    let made = TenantService::new(
        units.clone(),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.app().clone())),
        Arc::new(SystemClock),
    )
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
    let tenant = TenantContext::assume(made.id());
    let ana = IdentityService::new(units, Arc::new(PgUserRepository), Arc::new(SystemClock))
        .create(
            &tenant,
            CreateUser {
                kind: UserKind::Human,
                identifiers: vec![(IdentifierKind::Email, "ana@example.com".to_owned())],
                profile: Profile::default(),
                confirmed: true,
            },
            Caller::system(),
        )
        .await
        .expect("Ana")
        .id();
    (tenant, ana)
}

/// An application of the tenant, and a way to make its clients, whose
/// notification endpoints are checked by `destinations`.
struct Applications {
    service: ApplicationService,
    application: hodor_oauth::api::ApplicationId,
}

fn desk(mode: BackchannelDeliveryMode, endpoint: String) -> ClientSettings {
    let mut settings = ClientSettings::new(
        "Call centre desk",
        ClientType::Confidential,
        vec![GrantType::Ciba, GrantType::RefreshToken],
        Vec::new(),
    );
    settings.allowed_scopes = vec!["openid".to_owned(), "offline_access".to_owned()];
    settings.id_token_algorithm = IdTokenAlgorithm::Es256;
    settings.backchannel_delivery_mode = Some(mode);
    settings.backchannel_notification_endpoint = Some(endpoint);
    settings
}

impl Applications {
    async fn of(
        database: &TestDatabase,
        tenant: &TenantContext,
        destinations: Arc<dyn DestinationCheck>,
    ) -> Self {
        let service = ApplicationService::new(ApplicationPorts {
            units_of_work: Arc::new(database.app().clone()),
            applications: Arc::new(PgApplicationStore),
            clients: Arc::new(PgClientStore),
            resource_servers: Arc::new(PgResourceServerStore),
            digest: Arc::new(Sha256Digest),
            random: Arc::new(OsRandom),
            clock: Arc::new(SystemClock),
        })
        .with_destinations(destinations);
        let application = service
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
        Self {
            service,
            application,
        }
    }

    async fn create(
        &self,
        tenant: &TenantContext,
        settings: ClientSettings,
    ) -> Result<Client, DomainError> {
        self.service
            .create_client(
                tenant,
                CreateClient {
                    application_id: self.application,
                    client_type: ClientType::Confidential,
                    settings,
                    secret_lifetime: None,
                },
                Caller::system(),
            )
            .await
            .map(|(client, _)| client)
    }

    async fn client(
        &self,
        tenant: &TenantContext,
        mode: BackchannelDeliveryMode,
        endpoint: String,
    ) -> Client {
        self.create(tenant, desk(mode, endpoint))
            .await
            .expect("client")
    }
}

/// What the tests do in the tenant, as the server and the person would.
struct World {
    database: TestDatabase,
    root: String,
    tenant: TenantContext,
    ana: UserId,
}

impl World {
    async fn start() -> Self {
        let database = TestDatabase::start().await;
        let root = root_setting();
        let (tenant, ana) = acme(&database).await;
        Self {
            database,
            root,
            tenant,
            ana,
        }
    }

    /// `client` asks for Ana's sign-in with `token`, as the endpoint
    /// accepts a request of a ping or push client: the token and the
    /// `auth_req_id` sealed in the request. Answers the request and its
    /// `auth_req_id`.
    async fn ask(&self, client: &Client, token: &str) -> (BackchannelRequestId, String) {
        self.ask_in(&self.tenant, self.ana, client, token).await
    }

    /// The same in `tenant`, for its person `person`.
    async fn ask_in(
        &self,
        tenant: &TenantContext,
        person: UserId,
        client: &Client,
        token: &str,
    ) -> (BackchannelRequestId, String) {
        let mode = client
            .snapshot()
            .settings
            .backchannel_delivery_mode
            .expect("a mode");
        let (mut request, auth_req_id) = BackchannelRequest::receive(
            NewBackchannelRequest {
                authorization_details: hodor_oauth::api::AuthorizationDetails::none(),
                client_id: client.id(),
                user_id: person,
                scopes: vec!["openid".to_owned(), "offline_access".to_owned()],
                audiences: Vec::new(),
                acr_values: None,
                binding_message: None,
                lifetime: time::Duration::seconds(300),
                interval: time::Duration::seconds(5),
                delivery_mode: mode,
            },
            SystemClock.now(),
            &OsRandom,
            &Sha256Digest,
        );
        request
            .keep_for_notification(NotificationSecrets {
                token: self.seal(tenant, NOTIFICATION_TOKEN_PURPOSE, token).await,
                auth_req_id: self
                    .seal(tenant, AUTH_REQ_ID_PURPOSE, auth_req_id.expose())
                    .await,
            })
            .expect("a mode that notifies");
        let mut uow = UnitOfWorkFactory::begin(self.database.app(), tenant)
            .await
            .expect("begin");
        PgBackchannelRequestStore
            .insert(uow.as_mut(), &request)
            .await
            .expect("request");
        uow.commit().await.expect("commit");
        (request.id(), auth_req_id.expose().to_owned())
    }

    async fn seal(
        &self,
        tenant: &TenantContext,
        purpose: &str,
        value: &str,
    ) -> hodor_kernel::SealedSecret {
        secret_box(&self.database, &self.root)
            .seal(tenant, purpose, &Secret::from(value.as_bytes().to_vec()))
            .await
            .expect("sealed")
    }

    fn answers(&self) -> BackchannelAnswers {
        BackchannelAnswers::new(BackchannelAnswerPorts {
            units_of_work: Arc::new(self.database.app().clone()),
            requests: Arc::new(PgBackchannelRequestStore),
            clients: Arc::new(PgClientStore),
            applications: Arc::new(PgApplicationStore),
            resource_servers: Arc::new(PgResourceServerStore),
            clock: Arc::new(SystemClock),
        })
    }

    /// Ana approves on the account page, after a sign-in that reaches the
    /// level asked.
    async fn approve(&self, request: BackchannelRequestId) {
        self.approve_in(&self.tenant, self.ana, request)
            .await
            .expect("approved");
    }

    /// `person` approves `request` on the account page of `tenant`.
    async fn approve_in(
        &self,
        tenant: &TenantContext,
        person: UserId,
        request: BackchannelRequestId,
    ) -> Result<(), DomainError> {
        self.answers()
            .approve(
                tenant,
                request,
                Approver {
                    person: &SignedInPerson {
                        user_id: person,
                        session_id: SessionId::generate(),
                        signed_in_at: SystemClock.now(),
                        methods: vec!["pwd".to_owned(), "otp".to_owned()],
                        acr: None,
                    },
                    reached: Some(Assurance::MultiFactor),
                    through: AnswerChannel::AccountPage,
                },
                &|_| Assurance::MultiFactor,
                Caller::system(),
            )
            .await
            .map(|_| ())
    }

    async fn deny(&self, request: BackchannelRequestId) {
        self.answers()
            .deny(
                &self.tenant,
                request,
                self.ana,
                AnswerChannel::AccountPage,
                Caller::system(),
            )
            .await
            .expect("denied");
    }

    fn worker(&self, settings: &[(&str, String)]) -> Child {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hodor-worker"));
        command
            .env_remove("HODOR_SMTP_URL")
            .env_remove("HODOR_MAIL_FROM")
            .env_remove("HODOR_OUTBOUND_DEVELOPMENT_HOSTS")
            .env("HODOR_SECRET_KEYS", &self.root)
            .env("HODOR_PUBLIC_URL", PUBLIC_URL)
            .env("HODOR_DATABASE_URL", self.database.app_url())
            .env("HODOR_PLATFORM_DATABASE_URL", self.database.platform_url())
            .env("HODOR_OPS_ADDR", "127.0.0.1:0")
            .env("HODOR_OUTBOX_POLL_INTERVAL_MS", "50")
            .env("HODOR_BACKCHANNEL_LOGOUT_POLL_INTERVAL_MS", "50")
            .env("HODOR_LOG_FORMAT", "pretty")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for (name, value) in settings {
            command.env(name, value);
        }
        command.spawn().expect("worker should start")
    }

    /// The status, attempts, last answer and last error of the one
    /// notification of `request`.
    async fn notification(
        &self,
        request: BackchannelRequestId,
    ) -> Option<(String, i32, Option<i32>, Option<String>)> {
        sqlx::query_as(
            "SELECT status, attempts, last_response_status, last_error
             FROM oauth.backchannel_notification WHERE request_id = $1",
        )
        .bind(request.as_uuid())
        .fetch_optional(self.database.owner())
        .await
        .expect("notification")
    }

    async fn ended_as(&self, request: BackchannelRequestId, status: &str) -> bool {
        eventually(30, || async {
            self.notification(request)
                .await
                .is_some_and(|notification| notification.0 == status)
        })
        .await
    }

    /// Whether the request still keeps its sealed values.
    async fn keeps_sealed(&self, request: BackchannelRequestId) -> bool {
        sqlx::query_scalar(
            "SELECT sealed_notification_token IS NOT NULL OR sealed_auth_req_id IS NOT NULL
             FROM oauth.backchannel_authentication_request WHERE id = $1",
        )
        .bind(request.as_uuid())
        .fetch_one(self.database.owner())
        .await
        .expect("request")
    }

    /// The status and the reason of revocation of each grant of `client`,
    /// oldest first.
    async fn grants_of(&self, client: &Client) -> Vec<(String, Option<String>)> {
        sqlx::query_as(
            "SELECT status, revocation_reason FROM oauth.authorization_grant
             WHERE client_id = $1 ORDER BY created_at, id",
        )
        .bind(client.id().as_uuid())
        .fetch_all(self.database.owner())
        .await
        .expect("grants")
    }

    async fn set_aside_events(&self) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM platform.outbox
             WHERE event_type = 'oauth.backchannel_notification_set_aside'",
        )
        .fetch_one(self.database.owner())
        .await
        .expect("outbox")
    }
}

async fn stop(mut worker: Child) {
    let status = Command::new("kill")
        .args(["-TERM", &worker.id().to_string()])
        .status()
        .expect("kill should run");
    assert!(status.success(), "sending SIGTERM failed");
    let status = tokio::task::spawn_blocking(move || worker.wait())
        .await
        .expect("wait task")
        .expect("worker exit status");
    assert!(
        status.success(),
        "the worker should exit with code 0: {status}"
    );
}

/// Waits up to `seconds` for `condition` to hold.
async fn eventually<F, Fut>(seconds: u64, mut condition: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let until = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < until {
        if condition().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// The tenant's published key set, as `/tenants/{slug}/oauth2/jwks` answers it.
async fn key_set(keys: KeyService, tenant: &TenantContext) -> JwkSet {
    let answer = hodor_protocol_http::key_set_routes(keys)
        .layer(Extension(tenant.clone()))
        .oneshot(
            http::Request::get("/oauth2/jwks")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("answer");
    assert_eq!(answer.status(), http::StatusCode::OK);
    let body = axum::body::to_bytes(answer.into_body(), 1 << 20)
        .await
        .expect("body");
    serde_json::from_slice(&body).expect("a key set")
}

/// The claims of an ID token, once its signature has been checked against
/// the key set with a library that is not Hodor's.
fn verified(token: &str, set: &JwkSet, client: &Client) -> Value {
    let header = decode_header(token).expect("header");
    let jwk = set.find(&header.kid.expect("kid")).expect("published");
    let mut validation = Validation::new(header.alg);
    validation.set_audience(&[client.id().to_string()]);
    validation.set_issuer(&[format!("{PUBLIC_URL}/tenants/acme")]);
    validation.set_required_spec_claims(&["iss", "aud", "exp", "sub"]);
    decode::<Value>(
        token,
        &DecodingKey::from_jwk(jwk).expect("decoding key"),
        &validation,
    )
    .expect("the signature checks against the tenant's key set")
    .claims
}

#[tokio::test]
async fn a_ping_carries_the_bearer_token_and_a_push_the_tokens_the_key_set_verifies() {
    let world = World::start().await;
    let tenant = &world.tenant;
    let (ping_endpoint, push_endpoint) = (
        Endpoint::start(&[answer(204)]).await,
        Endpoint::start(&[answer(200)]).await,
    );
    let hosts = vec![ping_endpoint.host(), push_endpoint.host()];
    let applications = Applications::of(&world.database, tenant, guarded(&hosts)).await;
    let pinged = applications
        .client(tenant, BackchannelDeliveryMode::Ping, ping_endpoint.url())
        .await;
    let pushed = applications
        .client(tenant, BackchannelDeliveryMode::Push, push_endpoint.url())
        .await;
    let (ping_request, ping_id) = world.ask(&pinged, "ping-token-8d67dc78").await;
    let (push_request, push_id) = world.ask(&pushed, "push.token_~+/==").await;
    // Nothing is sent before the person answers.
    let worker = world.worker(&[("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", hosts.join(","))]);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(ping_endpoint.received().is_empty());
    world.approve(ping_request).await;
    world.approve(push_request).await;

    assert!(world.ended_as(ping_request, "delivered").await);
    assert!(world.ended_as(push_request, "delivered").await);
    let ping = ping_endpoint.received()[0].clone();
    assert_eq!(ping.header("authorization"), "Bearer ping-token-8d67dc78");
    assert_eq!(ping.header("content-type"), "application/json");
    assert_eq!(ping.json(), json!({ "auth_req_id": ping_id }));

    let push = push_endpoint.received()[0].clone();
    assert_eq!(push.header("authorization"), "Bearer push.token_~+/==");
    assert_eq!(push.header("content-type"), "application/json");
    let body = push.json();
    assert_eq!(body["auth_req_id"], push_id);
    assert_eq!(body["token_type"], "Bearer");
    assert!(
        body["expires_in"]
            .as_i64()
            .is_some_and(|seconds| seconds > 0)
    );
    let access_token = body["access_token"].as_str().expect("an access token");
    let refresh_token = body["refresh_token"].as_str().expect("a refresh token");
    let id_token = body["id_token"].as_str().expect("an ID token");
    let set = key_set(keys(&world.database, &world.root), tenant).await;
    let claims = verified(id_token, &set, &pushed);
    assert_eq!(claims["sub"], world.ana.to_string());
    assert_eq!(claims[AUTH_REQ_ID_CLAIM], push_id);
    assert_eq!(
        claims["at_hash"],
        left_half_hash(access_token, IdTokenAlgorithm::Es256, &Sha256Digest)
    );
    assert_eq!(
        claims[REFRESH_TOKEN_HASH_CLAIM],
        left_half_hash(refresh_token, IdTokenAlgorithm::Es256, &Sha256Digest)
    );
    // The access token is signed with a published key too.
    let kid = decode_header(access_token)
        .expect("header")
        .kid
        .expect("kid");
    assert!(set.find(&kid).is_some());

    // What was sealed is erased once the notification ends, and the push
    // left one grant, in force.
    for request in [ping_request, push_request] {
        assert!(!world.keeps_sealed(request).await);
    }
    assert_eq!(
        world.grants_of(&pushed).await,
        [("active".to_owned(), None)]
    );
    assert!(
        world.grants_of(&pinged).await.is_empty(),
        "a ping client polls"
    );
    stop(worker).await;
    assert_eq!(ping_endpoint.received().len(), 1, "told once");
    assert_eq!(push_endpoint.received().len(), 1, "sent once");
}

#[tokio::test]
async fn an_endpoint_that_refuses_is_not_asked_again_and_one_that_fails_is() {
    let world = World::start().await;
    let tenant = &world.tenant;
    let refusing = Endpoint::start(&[answer(401)]).await;
    let failing = Endpoint::start(&[answer(503)]).await;
    let redirecting = Endpoint::start(&[answer(302)]).await;
    let elsewhere = Endpoint::start(&[answer(204)]).await;
    redirecting.redirect_to(&elsewhere.url());
    let slow = Endpoint::start(&[
        Answer {
            status: 204,
            delay: Duration::from_millis(2_500),
        },
        answer(204),
    ])
    .await;
    let hosts: Vec<String> = [&refusing, &failing, &redirecting, &elsewhere, &slow]
        .iter()
        .map(|endpoint| endpoint.host())
        .collect();
    let applications = Applications::of(&world.database, tenant, guarded(&hosts)).await;
    let mut requests = Vec::new();
    for endpoint in [&refusing, &failing, &redirecting, &slow] {
        let client = applications
            .client(tenant, BackchannelDeliveryMode::Ping, endpoint.url())
            .await;
        let (request, _) = world.ask(&client, "token").await;
        world.approve(request).await;
        requests.push(request);
    }
    let [refused, failed, redirected, timed_out] =
        <[BackchannelRequestId; 4]>::try_from(requests).expect("four");

    let worker = world.worker(&[
        ("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", hosts.join(",")),
        ("HODOR_BACKCHANNEL_LOGOUT_MAX_ATTEMPTS", "3".to_owned()),
        ("HODOR_BACKCHANNEL_LOGOUT_FIRST_RETRY_MS", "300".to_owned()),
        (
            "HODOR_BACKCHANNEL_LOGOUT_TIME_LIMIT_SECONDS",
            "1".to_owned(),
        ),
    ]);
    // A client that answers 401 refused the notification: it is set aside
    // at once, as the conformance suite's FAPI-CIBA plan expects.
    assert!(world.ended_as(refused, "set_aside").await);
    let set_aside = world.notification(refused).await.expect("notification");
    assert_eq!(set_aside.1, 1);
    assert_eq!(set_aside.2, Some(401));
    assert_eq!(set_aside.3.as_deref(), Some("the client answered 401"));
    // So is a redirect, which is never followed.
    assert!(world.ended_as(redirected, "set_aside").await);
    let set_aside = world.notification(redirected).await.expect("notification");
    assert_eq!((set_aside.1, set_aside.2), (1, Some(302)));
    // An answer of 503 is tried again, with growing waits, then set aside.
    assert!(world.ended_as(failed, "set_aside").await);
    let attempts = failing.received();
    assert_eq!(attempts.len(), 3);
    let first_wait = attempts[1].at - attempts[0].at;
    let second_wait = attempts[2].at - attempts[1].at;
    assert!(first_wait >= Duration::from_millis(300), "{first_wait:?}");
    assert!(second_wait > first_wait, "{second_wait:?}");
    // An endpoint that does not answer in time is tried again.
    assert!(world.ended_as(timed_out, "delivered").await);
    let delivered = world.notification(timed_out).await.expect("notification");
    assert_eq!((delivered.1, delivered.2), (2, Some(204)));

    for request in [refused, failed, redirected, timed_out] {
        assert!(!world.keeps_sealed(request).await, "erased");
    }
    assert_eq!(world.set_aside_events().await, 3);
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_eq!(refusing.received().len(), 1, "not asked again");
    assert_eq!(redirecting.received().len(), 1, "not asked again");
    assert!(elsewhere.received().is_empty(), "no redirect is followed");
    stop(worker).await;
}

#[tokio::test]
async fn a_push_that_does_not_arrive_is_revoked_and_a_denial_is_pushed_as_an_error() {
    let world = World::start().await;
    let tenant = &world.tenant;
    let flaky = Endpoint::start(&[answer(503), answer(200)]).await;
    let taking = Endpoint::start(&[answer(204)]).await;
    let hosts = vec![flaky.host(), taking.host()];
    let applications = Applications::of(&world.database, tenant, guarded(&hosts)).await;
    let retried = applications
        .client(tenant, BackchannelDeliveryMode::Push, flaky.url())
        .await;
    let refused = applications
        .client(tenant, BackchannelDeliveryMode::Push, taking.url())
        .await;
    let (approved, approved_id) = world.ask(&retried, "token").await;
    world.approve(approved).await;
    let (denied, denied_id) = world.ask(&refused, "token").await;
    world.deny(denied).await;

    let worker = world.worker(&[
        ("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", hosts.join(",")),
        ("HODOR_BACKCHANNEL_LOGOUT_FIRST_RETRY_MS", "300".to_owned()),
    ]);
    assert!(world.ended_as(approved, "delivered").await);
    let attempts = flaky.received();
    assert_eq!(attempts.len(), 2);
    let (first, second) = (attempts[0].json(), attempts[1].json());
    assert_eq!(first["auth_req_id"], approved_id);
    assert_ne!(
        first["access_token"], second["access_token"],
        "each attempt has tokens of its own"
    );
    // The tokens of the attempt that did not arrive are no longer in force.
    assert_eq!(
        world.grants_of(&retried).await,
        [
            ("revoked".to_owned(), Some("push_not_delivered".to_owned())),
            ("active".to_owned(), None),
        ]
    );

    assert!(world.ended_as(denied, "delivered").await);
    let error = taking.received()[0].json();
    assert_eq!(error["error"], "access_denied");
    assert_eq!(error["auth_req_id"], denied_id);
    assert!(error["error_description"].is_string());
    assert!(error.get("access_token").is_none());
    assert!(world.grants_of(&refused).await.is_empty());
    stop(worker).await;
}

#[tokio::test]
async fn an_endpoint_on_a_private_network_is_refused_and_an_expired_request_is_not_notified() {
    let world = World::start().await;
    let tenant = &world.tenant;
    let endpoint = Endpoint::start(&[answer(204)]).await;

    // Set through the guarded client, a private address is refused.
    let checked = Applications::of(&world.database, tenant, guarded(&[])).await;
    for url in [
        format!("https://127.0.0.1:{}/notify", endpoint.port),
        format!("https://localhost:{}/notify", endpoint.port),
        "https://10.1.2.3/notify".to_owned(),
        "https://169.254.169.254/latest/meta-data".to_owned(),
    ] {
        for mode in [BackchannelDeliveryMode::Ping, BackchannelDeliveryMode::Push] {
            let error = checked
                .create(tenant, desk(mode, url.clone()))
                .await
                .expect_err(&url);
            assert_eq!(
                error.code(),
                "oauth.client_backchannel_notification_endpoint_forbidden",
                "{url}"
            );
        }
    }

    // A name that resolved to a public address when it was set and leads
    // to this machine now is refused when it is called.
    let moved = Applications::of(&world.database, tenant, Arc::new(EverywhereThen)).await;
    let client = moved
        .client(
            tenant,
            BackchannelDeliveryMode::Ping,
            format!("https://localhost:{}/notify", endpoint.port),
        )
        .await;
    let (refused, _) = world.ask(&client, "token").await;
    world.approve(refused).await;
    // A request answered, then expired before its notification is due.
    let allowed = Applications::of(&world.database, tenant, guarded(&[endpoint.host()])).await;
    let late = allowed
        .client(tenant, BackchannelDeliveryMode::Ping, endpoint.url())
        .await;
    let (expired, _) = world.ask(&late, "token").await;
    world.approve(expired).await;
    sqlx::query(
        "UPDATE oauth.backchannel_authentication_request
         SET received_at = received_at - interval '1 hour',
             expires_at = expires_at - interval '1 hour',
             answered_at = answered_at - interval '1 hour'
         WHERE id = $1",
    )
    .bind(expired.as_uuid())
    .execute(world.database.owner())
    .await
    .expect("expired");

    let worker = world.worker(&[
        ("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", endpoint.host()),
        ("HODOR_BACKCHANNEL_LOGOUT_MAX_ATTEMPTS", "1".to_owned()),
    ]);
    assert!(world.ended_as(refused, "set_aside").await);
    let set_aside = world.notification(refused).await.expect("notification");
    assert_eq!(set_aside.2, None, "nothing answered");
    assert!(
        set_aside
            .3
            .as_deref()
            .is_some_and(|reason| reason.starts_with("http.destination_forbidden")),
        "{:?}",
        set_aside.3
    );
    assert!(world.ended_as(expired, "set_aside").await);
    let set_aside = world.notification(expired).await.expect("notification");
    assert_eq!(set_aside.1, 0, "no attempt");
    assert_eq!(set_aside.3.as_deref(), Some("the request has expired"));
    assert!(!world.keeps_sealed(expired).await);
    stop(worker).await;
    assert!(endpoint.received().is_empty(), "nothing was connected to");
}

#[tokio::test]
async fn a_notification_of_one_tenant_never_reaches_another() {
    let world = World::start().await;
    let acme = &world.tenant;
    let (globex, bea) = tenant_named(&world.database, "globex").await;
    let (acme_endpoint, globex_endpoint) = (
        Endpoint::start(&[answer(204)]).await,
        Endpoint::start(&[answer(204)]).await,
    );
    let hosts = vec![acme_endpoint.host(), globex_endpoint.host()];
    let acme_desk = Applications::of(&world.database, acme, guarded(&hosts))
        .await
        .client(acme, BackchannelDeliveryMode::Ping, acme_endpoint.url())
        .await;
    let globex_desk = Applications::of(&world.database, &globex, guarded(&hosts))
        .await
        .client(
            &globex,
            BackchannelDeliveryMode::Ping,
            globex_endpoint.url(),
        )
        .await;
    let (acme_request, acme_id) = world.ask(&acme_desk, "acme-token").await;
    let (globex_request, globex_id) = world
        .ask_in(&globex, bea, &globex_desk, "globex-token")
        .await;

    // Acme's request is not found through Globex, by its person or by
    // Globex's: nothing is answered, and nothing is to be sent.
    for person in [world.ana, bea] {
        let refused = world
            .approve_in(&globex, person, acme_request)
            .await
            .expect_err("another tenant's request");
        assert_eq!(refused.code(), "oauth.backchannel_request_not_waiting");
    }
    assert!(world.notification(acme_request).await.is_none());

    // Approved in its own tenant, it is told to its own client alone, with
    // its own token, by one worker serving both tenants.
    let worker = world.worker(&[("HODOR_OUTBOUND_DEVELOPMENT_HOSTS", hosts.join(","))]);
    world.approve(acme_request).await;
    assert!(world.ended_as(acme_request, "delivered").await);
    let told = acme_endpoint.received();
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].header("authorization"), "Bearer acme-token");
    assert_eq!(told[0].json(), json!({ "auth_req_id": acme_id }));
    assert!(
        globex_endpoint.received().is_empty(),
        "Globex waits for Bea"
    );
    assert!(world.notification(globex_request).await.is_none());

    world
        .approve_in(&globex, bea, globex_request)
        .await
        .expect("approved");
    assert!(world.ended_as(globex_request, "delivered").await);
    let told = globex_endpoint.received();
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].header("authorization"), "Bearer globex-token");
    assert_eq!(told[0].json(), json!({ "auth_req_id": globex_id }));
    stop(worker).await;
    assert_eq!(acme_endpoint.received().len(), 1, "Acme told once");
}
