//! Client-initiated backchannel authentication against the real server
//! binary and a real database: the tenant's policy, which hides the
//! endpoint and the grant while it is off; a client that asks for a
//! person's sign-in and polls until the person approved, and gets its
//! tokens once; exactly one hint; a person who cannot be asked answered as
//! nobody; another client's `auth_req_id`; the clients that may have the
//! grant, through the administration interface and dynamic registration;
//! and the person's answer, on the account page after a sign-in that
//! reaches the level of the approval, or through the tenant's
//! authentication device service within the tenant's bound; the message by
//! email and the event, which never carry the hint; the limits per client
//! and person.
//!
//! Every answer goes through the server's own routes: the interaction
//! interface the account page calls, and the operations of the
//! administration interface the device service calls.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Client-initiated
//! backchannel authentication", and Decisions 0095 and 0100.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hodor_adapters_crypto::{
    Argon2Parameters, Argon2idHasher, AwsLcHmacSha1, HashingLimits, LocalKeyProvider, OsRandom,
    SecretKeys, Sha256Digest,
};
use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    PgAccessTokenStore, PgKeyStore, PgPasswordStore, PgRoleAssignmentStore, PgSealingStateStore,
    PgTenantDirectory, PgTenantRepository, PgTotpStore, PgUserRepository,
};
use hodor_authorization::api::{AuthorizationService, Role};
use hodor_credential::api::{
    AccessTokenService, CredentialService, NewPassword, PasswordRules, TotpService, totp_code_at,
};
use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
use hodor_kernel::{Caller, Clock as _, Secret, SystemClock, TenantContext, UserId};
use hodor_keys::api::TenantSecretBox;
use hodor_tenant::api::{CreateTenant, TenantService};
use reqwest::header::HeaderMap;
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use std::sync::Arc;

mod support;
use support::{Browser, MEMORY_KIBIBYTES, PASSES, Server, base32, start_server_with};

/// A root key for tests only, written here in the clear.
const ROOT_KEY: &str = "test:gV8TjmTiZoYOlhsN4OdTTiWMwWa1t/o5RPNGCdbBNro=";
const CIBA: &str = "urn:openid:params:grant-type:ciba";
const ANA: &str = "ana@example.com";
const BEA: &str = "bea@example.com";
const CARL: &str = "carl@example.com";
const ISSUER: &str = "http://localhost:8080/t/acme";
const PASSWORD: &str = "correct horse battery staple";

struct World {
    server: Server,
    database: TestDatabase,
    context: TenantContext,
    /// The administrator's access token of the credential context.
    administrator: String,
    /// The administrator.
    root: UserId,
    /// Ana, who may sign in, with a password.
    ana: UserId,
    /// The application the clients belong to.
    application: String,
    /// The API key of the tenant's authentication device service: a
    /// service account holding only `authentication_device_service`, with
    /// a key of the one scope `backchannel-authentication:answer`.
    device: String,
}

/// A tenant `acme` with an administrator, Ana, who may sign in with a
/// password, Bea, who is suspended, Carl, who was deactivated, a signing
/// key and an authentication device service.
async fn world() -> World {
    let database = TestDatabase::start().await;
    let units = || Arc::new(database.app().clone());
    let clock = Arc::new(SystemClock);
    let tenant = TenantService::new(
        units(),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.app().clone())),
        clock.clone(),
    )
    .create(
        CreateTenant {
            slug: "acme".to_owned(),
            display_name: "Acme".to_owned(),
            open_registration: false,
            system: false,
        },
        Caller::system(),
    )
    .await
    .expect("tenant");
    let context = TenantContext::assume(tenant.id());
    let identity = IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone());
    let mut people = Vec::new();
    for (email, kind) in [
        ("root@example.com", UserKind::Human),
        (ANA, UserKind::Human),
        (BEA, UserKind::Human),
        (CARL, UserKind::Human),
    ] {
        let created = identity
            .create(
                &context,
                CreateUser {
                    kind,
                    identifiers: vec![(IdentifierKind::Email, email.to_owned())],
                    profile: Profile::default(),
                    confirmed: true,
                },
                Caller::system(),
            )
            .await
            .unwrap_or_else(|error| panic!("{email}: {error:?}"));
        if email == ANA {
            // Ana proved her address: a message may be sent to it.
            identity
                .verify_identifier(
                    &context,
                    created.id(),
                    created.identifiers()[0].id,
                    Caller::system(),
                )
                .await
                .expect("verified");
        }
        people.push(created.id());
    }
    let hasher = Argon2idHasher::new(
        Argon2Parameters {
            memory_kibibytes: MEMORY_KIBIBYTES,
            passes: PASSES,
            lanes: 1,
        },
        HashingLimits {
            concurrent: 2,
            queued: 8,
        },
        Arc::new(OsRandom),
    )
    .expect("hasher");
    CredentialService::new(
        units(),
        Arc::new(PgPasswordStore),
        Arc::new(hasher),
        clock.clone(),
    )
    .set_password(
        &context,
        people[1],
        NewPassword {
            password: &Secret::from(PASSWORD.to_owned()),
            rules: PasswordRules {
                min_length: 12,
                max_length: 128,
                history_depth: 5,
            },
            own_names: &[],
        },
        false,
        Caller::system(),
    )
    .await
    .expect("password");
    identity
        .suspend(&context, people[2], "a test", Caller::system())
        .await
        .expect("suspended");
    identity
        .deactivate(&context, people[3], Caller::system())
        .await
        .expect("deactivated");
    AuthorizationService::new(units(), Arc::new(PgRoleAssignmentStore), clock.clone())
        .assign(
            &context,
            people[0],
            Role::TenantAdministrator,
            Caller::system(),
        )
        .await
        .expect("role");
    let (_, secret) = AccessTokenService::new(
        units(),
        Arc::new(PgAccessTokenStore),
        Arc::new(Sha256Digest),
        Arc::new(OsRandom),
        clock,
    )
    .issue(
        &context,
        people[0],
        "Backchannel",
        time::Duration::minutes(30),
        Caller::system(),
    )
    .await
    .expect("token");
    let server = start_server_with(&database, &[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let mut world = World {
        server,
        database,
        context,
        administrator: secret.expose().to_owned(),
        root: people[0],
        ana: people[1],
        application: String::new(),
        device: String::new(),
    };
    world.admin(Method::POST, "/keys/sig:rotate", None).await;
    let account = world
        .admin(
            Method::POST,
            "/service-accounts",
            Some(json!({ "name": "Telephone application", "owners": [world.root] })),
        )
        .await;
    let account = account["id"].as_str().expect("id").to_owned();
    AuthorizationService::new(
        Arc::new(world.database.app().clone()),
        Arc::new(PgRoleAssignmentStore),
        Arc::new(SystemClock),
    )
    .assign(
        &world.context,
        account.parse().expect("an identifier"),
        Role::AuthenticationDeviceService,
        Caller::system(),
    )
    .await
    .expect("role");
    let made = world
        .admin(
            Method::POST,
            &format!("/service-accounts/{account}/api-keys"),
            Some(json!({
                "name": "Telephone application",
                "scopes": ["backchannel-authentication:answer"],
            })),
        )
        .await;
    world.device = made["api_key"].as_str().expect("the key").to_owned();
    let application = world
        .admin(
            Method::POST,
            "/applications",
            Some(json!({ "name": "Call centre", "first_party": true })),
        )
        .await;
    world.application = application["id"].as_str().expect("id").to_owned();
    world
}

/// A client of the call centre, as a confidential client with a secret
/// that asks for a sign-in through the backchannel: its identifier and
/// secret.
struct Desk {
    id: String,
    secret: String,
}

impl World {
    async fn admin_answer(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        self.admin_as(&self.administrator, method, path, body).await
    }

    /// A request to the administration interface with `token`.
    async fn admin_as(
        &self,
        token: &str,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let url = format!("{}/t/acme/api/v1/admin{path}", self.server.base);
        let mut request = Client::new().request(method, url).bearer_auth(token);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("response");
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    /// A request to the administration interface, which must succeed.
    async fn admin(&self, method: Method, path: &str, body: Option<Value>) -> Value {
        let (status, answer) = self.admin_answer(method.clone(), path, body).await;
        assert!(status.is_success(), "{method} {path}: {status} {answer}");
        answer
    }

    /// Turns the tenant's backchannel authentication on, or off, letting
    /// its authentication device service vouch for multi-factor.
    async fn offer(&self, enabled: bool) {
        self.policy(json!({
            "enabled": enabled, "lifetime_seconds": 120, "interval_seconds": 5,
            "device_service_assurance": "multi_factor",
        }))
        .await;
    }

    /// Sets the tenant's backchannel authentication policy.
    async fn policy(&self, policy: Value) -> Value {
        self.admin(Method::PUT, "/backchannel-authentication", Some(policy))
            .await
    }

    /// A new client with the grant, made through the administration
    /// interface with `more` members besides.
    async fn desk(&self, more: Value) -> Desk {
        let mut body = json!({
            "name": "Call centre desk",
            "type": "confidential",
            "grant_types": [CIBA, "refresh_token"],
            "allowed_scopes": ["openid", "offline_access"],
        });
        for (name, value) in more.as_object().expect("members") {
            body[name] = value.clone();
        }
        let made = self
            .admin(
                Method::POST,
                &format!("/applications/{}/clients", self.application),
                Some(body),
            )
            .await;
        Desk {
            id: made["id"].as_str().expect("id").to_owned(),
            secret: made["client_secret"].as_str().expect("secret").to_owned(),
        }
    }

    /// Posts a form to an endpoint of the tenant as `desk`.
    async fn post(
        &self,
        endpoint: &str,
        desk: &Desk,
        pairs: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap, Value) {
        let basic = STANDARD.encode(format!("{}:{}", desk.id, desk.secret));
        let response = Client::new()
            .post(format!("{}/t/acme/oauth2/{endpoint}", self.server.base))
            .header("authorization", format!("Basic {basic}"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(
                form_urlencoded::Serializer::new(String::new())
                    .extend_pairs(pairs.iter().copied())
                    .finish(),
            )
            .send()
            .await
            .expect("response");
        let status = response.status();
        let headers = response.headers().clone();
        (
            status,
            headers,
            response.json().await.unwrap_or(Value::Null),
        )
    }

    /// Asks for `login_hint`'s sign-in as `desk`; answers its
    /// `auth_req_id`.
    async fn ask(&self, desk: &Desk, login_hint: &str) -> String {
        let (status, _, answer) = self
            .post(
                "bc-authorize",
                desk,
                &[
                    ("scope", "openid offline_access"),
                    ("login_hint", login_hint),
                ],
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        answer["auth_req_id"].as_str().expect("an id").to_owned()
    }

    /// Polls the token endpoint as `desk` for `auth_req_id`.
    async fn poll(&self, desk: &Desk, auth_req_id: &str) -> (StatusCode, Value) {
        let (status, _, answer) = self
            .post(
                "token",
                desk,
                &[("grant_type", CIBA), ("auth_req_id", auth_req_id)],
            )
            .await;
        (status, answer)
    }

    /// Lets a client poll again at once, as if its interval had passed.
    async fn interval_passes(&self) {
        sqlx::query(
            "UPDATE oauth.backchannel_authentication_request
             SET last_polled_at = last_polled_at - interval '2 minutes'
             WHERE last_polled_at IS NOT NULL",
        )
        .execute(self.database.owner())
        .await
        .expect("the interval passes");
    }

    /// The identifiers of the requests waiting for Ana, newest first, as
    /// the authentication device service reads them.
    async fn waiting_for_ana(&self) -> Vec<String> {
        let (status, listed) = self
            .admin_as(
                &self.device,
                Method::GET,
                &format!("/users/{}/backchannel-authentication-requests", self.ana),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{listed}");
        listed["items"]
            .as_array()
            .expect("items")
            .iter()
            .map(|item| item["id"].as_str().expect("id").to_owned())
            .collect()
    }

    /// The authentication device service reports Ana's answer to a
    /// request: `approve`, vouching for `assurance`, or `deny`.
    async fn device_answers(
        &self,
        request: &str,
        action: &str,
        assurance: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut body = json!({ "user_id": self.ana });
        if let Some(assurance) = assurance {
            body["assurance"] = json!(assurance);
        }
        self.admin_as(
            &self.device,
            Method::POST,
            &format!("/backchannel-authentication-requests/{request}:{action}"),
            Some(body),
        )
        .await
    }

    /// Ana approves the request through the tenant's authentication device
    /// service, which vouches for multi-factor.
    async fn ana_approves(&self, request: &str) {
        let (status, answer) = self
            .device_answers(request, "approve", Some("multi_factor"))
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(answer["status"], "approved");
    }

    /// Ana, signed in with her password in a browser of her own, with the
    /// CSRF token of her session.
    async fn ana_signed_in(&self) -> Browser {
        let mut browser = Browser::new(&self.server);
        let (_, signed_in) = browser.sign_in("acme", ANA, PASSWORD).await;
        assert_eq!(signed_in["status"], "completed", "{signed_in}");
        let (status, _) = browser
            .send(Method::GET, "/t/acme/interaction/session", None)
            .await;
        assert_eq!(status, StatusCode::OK);
        browser
    }

    /// Ana enrolls an authentication application, the tenant keeping its
    /// secret; answers the secret's bytes.
    async fn enroll_application(&self) -> Vec<u8> {
        let units = Arc::new(self.database.app().clone());
        let root = Arc::new(SecretKeys::parse(&Secret::from(ROOT_KEY.to_owned())).expect("root"));
        let sealing = TenantSecretBox::new(
            units.clone(),
            Arc::new(PgKeyStore),
            Arc::new(LocalKeyProvider::new(root.clone())),
            Arc::new(PgSealingStateStore),
            Some(root),
            Arc::new(SystemClock),
        );
        let totp = TotpService::new(
            units,
            Arc::new(PgTotpStore),
            Arc::new(sealing),
            Arc::new(AwsLcHmacSha1),
            Arc::new(OsRandom),
            Arc::new(SystemClock),
        );
        let enrollment = totp
            .begin_enrollment(&self.context, self.ana, "acme", ANA)
            .await
            .expect("begin");
        let secret = base32(enrollment.secret());
        let code = totp_code_at(&AwsLcHmacSha1, &secret, SystemClock.now());
        totp.confirm_enrollment(
            &self.context,
            self.ana,
            &Secret::from(code),
            Caller::system(),
        )
        .await
        .expect("confirm");
        secret
    }

    async fn discovery(&self) -> Value {
        reqwest::get(format!(
            "{}/t/acme/.well-known/openid-configuration",
            self.server.base
        ))
        .await
        .expect("response")
        .json()
        .await
        .expect("JSON")
    }
}

fn payload(token: &str) -> Value {
    let part = token.split('.').nth(1).expect("claims");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).expect("base64url")).expect("JSON")
}

#[tokio::test]
async fn a_tenant_offers_it_only_once_it_turns_it_on() {
    let world = world().await;
    let policy = world
        .admin(Method::GET, "/backchannel-authentication", None)
        .await;
    assert_eq!(
        policy,
        json!({
            "enabled": false, "lifetime_seconds": 120, "interval_seconds": 5,
            "approval_assurance": "multi_factor", "email": false,
            "device_service_assurance": null,
        })
    );
    let desk = world.desk(json!({})).await;
    // Off: the endpoint does not exist, nor does the grant.
    let (status, _, _) = world
        .post(
            "bc-authorize",
            &desk,
            &[("scope", "openid"), ("login_hint", ANA)],
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, answer) = world.poll(&desk, &"a".repeat(43)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(answer["error"], "unsupported_grant_type");
    let document = world.discovery().await;
    assert!(
        document
            .get("backchannel_authentication_endpoint")
            .is_none()
    );
    assert!(
        !document["grant_types_supported"]
            .as_array()
            .expect("grants")
            .contains(&json!(CIBA))
    );

    // The bounds are kept.
    for (lifetime, interval) in [(9, 5), (601, 5), (120, 4), (120, 61)] {
        let (status, answer) = world
            .admin_answer(
                Method::PUT,
                "/backchannel-authentication",
                Some(json!({
                    "enabled": true, "lifetime_seconds": lifetime, "interval_seconds": interval,
                })),
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
        assert_eq!(answer["code"], "tenant.settings_invalid");
    }
    let (status, answer) = world
        .admin_answer(
            Method::PUT,
            "/backchannel-authentication",
            Some(json!({ "enabled": true })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(answer["code"], "request.body_invalid");

    // On: discovery names it.
    world.offer(true).await;
    let document = world.discovery().await;
    assert_eq!(
        document["backchannel_authentication_endpoint"],
        format!("{ISSUER}/oauth2/bc-authorize")
    );
    assert_eq!(
        document["backchannel_token_delivery_modes_supported"],
        json!(["poll"])
    );
    assert_eq!(
        document["backchannel_authentication_request_signing_alg_values_supported"],
        json!(["ES256", "RS256", "PS256"])
    );
    assert_eq!(document["backchannel_user_code_parameter_supported"], false);
    assert!(
        document["grant_types_supported"]
            .as_array()
            .expect("grants")
            .contains(&json!(CIBA))
    );
    world.ask(&desk, ANA).await;

    // A request waiting when the tenant turns it off can no longer be
    // polled.
    let waiting = world.ask(&desk, ANA).await;
    world.offer(false).await;
    let (_, answer) = world.poll(&desk, &waiting).await;
    assert_eq!(answer["error"], "unsupported_grant_type");
}

#[tokio::test]
async fn a_client_gets_the_tokens_once_the_person_approved_and_only_once() {
    let world = world().await;
    world.offer(true).await;
    let desk = world.desk(json!({})).await;
    let (status, headers, answer) = world
        .post(
            "bc-authorize",
            &desk,
            &[
                ("scope", "openid offline_access"),
                ("login_hint", ANA),
                ("binding_message", "Order 4711"),
                ("requested_expiry", "60"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["expires_in"], 60);
    assert_eq!(answer["interval"], 5);
    assert_eq!(
        headers.get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let auth_req_id = answer["auth_req_id"].as_str().expect("an id").to_owned();
    assert_eq!(auth_req_id.len(), 43);

    // Only its hash is kept.
    let everything: String = sqlx::query_scalar(
        "SELECT string_agg(to_jsonb(t)::text, '') FROM oauth.backchannel_authentication_request t",
    )
    .fetch_one(world.database.owner())
    .await
    .expect("rows");
    assert!(!everything.contains(&auth_req_id));
    assert!(everything.contains("Order 4711"));

    let (status, pending) = world.poll(&desk, &auth_req_id).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(pending["error"], "authorization_pending");
    let (_, fast) = world.poll(&desk, &auth_req_id).await;
    assert_eq!(fast["error"], "slow_down", "polled before the interval");

    let waiting = world.waiting_for_ana().await;
    assert_eq!(waiting.len(), 1);
    world.ana_approves(&waiting[0]).await;
    world.interval_passes().await;
    let (status, tokens) = world.poll(&desk, &auth_req_id).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert_eq!(tokens["token_type"], "Bearer");
    assert!(tokens["refresh_token"].is_string());
    let id_token = payload(tokens["id_token"].as_str().expect("an ID token"));
    assert_eq!(id_token["sub"], world.ana.to_string());
    assert_eq!(id_token["aud"], desk.id);
    assert_eq!(id_token["iss"], ISSUER);
    assert!(id_token.get("nonce").is_none());

    world.interval_passes().await;
    let (status, again) = world.poll(&desk, &auth_req_id).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(again["error"], "invalid_grant", "the tokens are given once");
}

#[tokio::test]
async fn two_hints_or_none_are_refused() {
    let world = world().await;
    world.offer(true).await;
    let desk = world.desk(json!({})).await;
    for pairs in [
        vec![("scope", "openid")],
        vec![
            ("scope", "openid"),
            ("login_hint", ANA),
            ("id_token_hint", "a.b.c"),
        ],
        vec![
            ("scope", "openid"),
            ("login_hint", ANA),
            ("login_hint_token", "a.b.c"),
        ],
    ] {
        let (status, _, answer) = world.post("bc-authorize", &desk, &pairs).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{pairs:?}");
        assert_eq!(answer["error"], "invalid_request", "{pairs:?}");
    }
    assert!(world.waiting_for_ana().await.is_empty());
}

#[tokio::test]
async fn an_unknown_person_and_one_who_may_not_sign_in_get_the_same_answer() {
    let world = world().await;
    world.offer(true).await;
    let desk = world.desk(json!({})).await;
    let mut answers = Vec::new();
    for hint in ["nobody@example.com", BEA, CARL] {
        let (status, _, answer) = world
            .post(
                "bc-authorize",
                &desk,
                &[("scope", "openid"), ("login_hint", hint)],
            )
            .await;
        answers.push((status, answer));
    }
    assert_eq!(answers[0].0, StatusCode::BAD_REQUEST);
    assert_eq!(answers[0].1["error"], "unknown_user_id");
    assert_eq!(answers[1], answers[0], "a suspended person");
    assert_eq!(answers[2], answers[0], "a deactivated person");
    let kept: i64 =
        sqlx::query_scalar("SELECT count(*) FROM oauth.backchannel_authentication_request")
            .fetch_one(world.database.owner())
            .await
            .expect("count");
    assert_eq!(kept, 0, "nothing is kept for them");
}

#[tokio::test]
async fn an_auth_req_id_of_another_client_is_refused() {
    let world = world().await;
    world.offer(true).await;
    let desk = world.desk(json!({})).await;
    let other = world.desk(json!({})).await;
    let auth_req_id = world.ask(&desk, ANA).await;
    world.ana_approves(&world.waiting_for_ana().await[0]).await;
    let (status, answer) = world.poll(&other, &auth_req_id).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(answer["error"], "invalid_grant");
    // It is untouched, and still the first client's.
    let (status, tokens) = world.poll(&desk, &auth_req_id).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
}

#[tokio::test]
async fn only_a_confidential_client_not_held_to_fapi_2_0_has_the_grant() {
    let world = world().await;
    let path = format!("/applications/{}/clients", world.application);
    let made = world
        .admin(
            Method::POST,
            &path,
            Some(json!({
                "name": "Call centre desk",
                "type": "confidential",
                "grant_types": [CIBA],
                "allowed_scopes": ["openid"],
                "backchannel_authentication_request_signing_alg": "PS256",
            })),
        )
        .await;
    assert_eq!(made["backchannel_token_delivery_mode"], "poll");
    assert_eq!(
        made["backchannel_authentication_request_signing_alg"],
        "PS256"
    );
    assert_eq!(made["response_types"], json!([]));
    let client = made["id"].as_str().expect("id").to_owned();

    for (body, code) in [
        (
            json!({ "name": "Kiosk", "type": "public", "grant_types": [CIBA] }),
            "oauth.client_backchannel_authentication_invalid",
        ),
        (
            json!({
                "name": "Desk", "type": "confidential", "grant_types": [CIBA],
                "backchannel_token_delivery_mode": "ping",
            }),
            "oauth.client_backchannel_authentication_invalid",
        ),
        (
            json!({
                "name": "Desk", "type": "confidential", "grant_types": ["authorization_code"],
                "redirect_uris": ["https://desk.example.com/callback"],
                "backchannel_authentication_request_signing_alg": "ES256",
            }),
            "oauth.client_backchannel_authentication_invalid",
        ),
        (
            json!({
                "name": "Bank desk", "type": "confidential", "grant_types": [CIBA],
                "authentication_method": "private_key_jwt",
                "security_profile": "fapi2_security",
            }),
            "oauth.client_security_profile_unkept",
        ),
        (
            json!({
                "name": "Bank desk", "type": "confidential", "grant_types": [CIBA],
                "authentication_method": "private_key_jwt",
                "security_profile": "fapi1_advanced",
            }),
            "oauth.client_security_profile_unkept",
        ),
    ] {
        let (status, answer) = world
            .admin_answer(Method::POST, &path, Some(body.clone()))
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body} {answer}");
        assert_eq!(answer["code"], code, "{body}");
    }

    // Taking the grant away drops the mode and the algorithm; giving it
    // back gives `poll`.
    let changed = world
        .admin(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(json!({ "grant_types": ["client_credentials"] })),
        )
        .await;
    assert_eq!(changed["backchannel_token_delivery_mode"], Value::Null);
    assert_eq!(
        changed["backchannel_authentication_request_signing_alg"],
        Value::Null
    );
    let changed = world
        .admin(
            Method::PATCH,
            &format!("/clients/{client}"),
            Some(json!({ "grant_types": [CIBA] })),
        )
        .await;
    assert_eq!(changed["backchannel_token_delivery_mode"], "poll");
}

#[tokio::test]
async fn a_client_registers_itself_for_backchannel_authentication() {
    let world = world().await;
    let partners = world
        .admin(
            Method::POST,
            "/applications",
            Some(json!({ "name": "Partners", "first_party": false })),
        )
        .await;
    world
        .admin(
            Method::PUT,
            "/client-registration",
            Some(json!({
                "enabled": true,
                "application_id": partners["id"],
                "ways": ["open"],
                "policy": { "grant_types": ["authorization_code", CIBA] },
            })),
        )
        .await;
    let register = |body: Value| {
        let url = format!("{}/t/acme/oauth2/register", world.server.base);
        async move {
            let response = Client::new()
                .post(url)
                .json(&body)
                .send()
                .await
                .expect("response");
            let status = response.status();
            (status, response.json::<Value>().await.expect("JSON"))
        }
    };
    let (status, registered) = register(json!({
        "grant_types": [CIBA],
        "client_name": "Call centre",
        "scope": "openid",
        "backchannel_authentication_request_signing_alg": "ES256",
        "backchannel_user_code_parameter": false,
    }))
    .await;
    assert_eq!(status, StatusCode::CREATED, "{registered}");
    assert_eq!(registered["grant_types"], json!([CIBA]));
    assert_eq!(registered["backchannel_token_delivery_mode"], "poll");
    assert_eq!(
        registered["backchannel_authentication_request_signing_alg"],
        "ES256"
    );
    assert_eq!(registered["backchannel_user_code_parameter"], false);

    for (member, value) in [
        ("backchannel_token_delivery_mode", json!("push")),
        ("backchannel_user_code_parameter", json!(true)),
    ] {
        let mut body = json!({ "grant_types": [CIBA], "scope": "openid" });
        body[member] = value;
        let (status, refused) = register(body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{member}");
        assert_eq!(refused["error"], "invalid_client_metadata", "{member}");
    }
}

/// A code of Ana's application that has not been used: the next one,
/// which the window accepts.
fn next_code(secret: &[u8]) -> String {
    totp_code_at(
        &AwsLcHmacSha1,
        secret,
        SystemClock.now() + time::Duration::seconds(30),
    )
}

#[tokio::test]
async fn a_request_is_approved_on_the_account_page_only_after_a_sign_in_that_reaches_its_level() {
    let world = world().await;
    world.offer(true).await;
    let desk = world.desk(json!({})).await;
    let mut browser = world.ana_signed_in().await;
    let secret = world.enroll_application().await;
    let (status, _, asked) = world
        .post(
            "bc-authorize",
            &desk,
            &[
                ("scope", "openid offline_access"),
                ("login_hint", ANA),
                ("binding_message", "Order 4711"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{asked}");
    let auth_req_id = asked["auth_req_id"].as_str().expect("an id").to_owned();

    // The account page lists it, with what it asks.
    let (status, listed) = browser
        .send(
            Method::GET,
            "/t/acme/interaction/backchannel-requests",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let requests = listed["requests"].as_array().expect("requests");
    assert_eq!(requests.len(), 1, "{listed}");
    let request = &requests[0];
    assert_eq!(request["application"], "Call centre");
    assert_eq!(request["binding_message"], "Order 4711");
    assert_eq!(
        request["scopes"],
        json!([{ "scope": "openid", "kind": "openid" }])
    );
    assert_eq!(request["offline_access"], true);
    let id = request["id"].as_str().expect("id").to_owned();
    let answer = format!("/t/acme/interaction/backchannel-requests/{id}");

    // A password is not the tenant's level for backchannel authentication,
    // multi-factor unless it says otherwise: the session is stepped up.
    let (status, stepped) = browser
        .send(Method::POST, &answer, Some(json!({ "decision": "allow" })))
        .await;
    assert_eq!(status, StatusCode::OK, "{stepped}");
    assert_eq!(
        stepped,
        json!({ "status": "step_up", "continue": "/t/acme/account/sign-in?continue=account" })
    );
    let (_, pending) = world.poll(&desk, &auth_req_id).await;
    assert_eq!(
        pending["error"], "authorization_pending",
        "not approved yet"
    );

    // The sign-in page finds the step-up and asks only for the code.
    let (status, waiting) = browser
        .send(Method::GET, "/t/acme/interaction/sign-in", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{waiting}");
    assert_eq!(waiting["step"], "totp", "{waiting}");
    let (status, done) = browser
        .send(
            Method::POST,
            "/t/acme/interaction/sign-in/steps/totp",
            Some(json!({ "code": next_code(&secret) })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(done["status"], "completed", "{done}");
    // The raised session has a new token, and so a new CSRF token, which
    // the account page reads again when it opens.
    let (status, _) = browser
        .send(Method::GET, "/t/acme/interaction/session", None)
        .await;
    assert_eq!(status, StatusCode::OK);

    // Back on the account page, the request still waits; now approved.
    let (status, approved) = browser
        .send(Method::POST, &answer, Some(json!({ "decision": "allow" })))
        .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(approved, json!({ "status": "approved" }));
    let (status, again) = browser
        .send(Method::POST, &answer, Some(json!({ "decision": "deny" })))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "answered once");
    assert_eq!(again["code"], "oauth.backchannel_request_not_waiting");

    world.interval_passes().await;
    let (status, tokens) = world.poll(&desk, &auth_req_id).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let id_token = payload(tokens["id_token"].as_str().expect("an ID token"));
    assert_eq!(id_token["acr"], "urn:hodor:acr:mfa");
    assert_eq!(id_token["amr"], json!(["pwd", "otp", "mfa"]));
    assert!(id_token["sid"].is_string());

    // Recorded once, as the account page's answer, with Ana as the actor.
    let recorded: Vec<(Value, Value)> = sqlx::query_as(
        "SELECT payload, actor FROM platform.outbox
         WHERE event_type = 'oauth.backchannel_authentication_approved'",
    )
    .fetch_all(world.database.owner())
    .await
    .expect("events");
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].0["through"], "account_page");
    assert!(recorded[0].1.to_string().contains(&world.ana.to_string()));
}

#[tokio::test]
async fn a_person_who_cannot_reach_the_level_can_only_deny() {
    let world = world().await;
    world
        .policy(json!({
            "enabled": true, "lifetime_seconds": 120, "interval_seconds": 5,
            "approval_assurance": "phishing_resistant",
        }))
        .await;
    let desk = world.desk(json!({})).await;
    let mut browser = world.ana_signed_in().await;
    // An application is not phishing-resistant.
    world.enroll_application().await;
    let auth_req_id = world.ask(&desk, ANA).await;
    let id = world.waiting_for_ana().await.remove(0);
    let answer = format!("/t/acme/interaction/backchannel-requests/{id}");
    let (status, refused) = browser
        .send(Method::POST, &answer, Some(json!({ "decision": "allow" })))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["code"], "oauth.backchannel_assurance_unreachable");
    assert_eq!(
        world.waiting_for_ana().await,
        vec![id.clone()],
        "it still waits"
    );

    // Without the CSRF token of the session, nothing is answered.
    let token = browser.csrf_token.take();
    let (status, _) = browser
        .send(Method::POST, &answer, Some(json!({ "decision": "deny" })))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    browser.csrf_token = token;
    let (status, denied) = browser
        .send(Method::POST, &answer, Some(json!({ "decision": "deny" })))
        .await;
    assert_eq!(status, StatusCode::OK, "{denied}");
    assert_eq!(denied, json!({ "status": "denied" }));
    let (_, polled) = world.poll(&desk, &auth_req_id).await;
    assert_eq!(polled["error"], "access_denied");

    // Without a session, nothing is listed.
    let (status, _) = Browser::new(&world.server)
        .send(
            Method::GET,
            "/t/acme/interaction/backchannel-requests",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_authentication_device_service_answers_within_the_tenants_bound() {
    let world = world().await;
    world
        .policy(json!({ "enabled": true, "lifetime_seconds": 120, "interval_seconds": 5 }))
        .await;
    let desk = world.desk(json!({})).await;
    let first = world.ask(&desk, ANA).await;
    let waiting = world.waiting_for_ana().await;
    assert_eq!(waiting.len(), 1);
    let listed = world
        .admin_as(
            &world.device,
            Method::GET,
            &format!("/users/{}/backchannel-authentication-requests", world.ana),
            None,
        )
        .await
        .1;
    let item = &listed["items"][0];
    assert_eq!(item["client_id"], desk.id);
    assert_eq!(item["application"], "Call centre");
    assert_eq!(item["user_id"], world.ana.to_string());
    assert_eq!(item["status"], "pending");
    assert!(!listed.to_string().contains(ANA), "never the hint");
    assert!(!listed.to_string().contains(&first), "never auth_req_id");

    // The tenant lets no service vouch until it says so.
    let (status, refused) = world
        .device_answers(&waiting[0], "approve", Some("single_factor"))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{refused}");
    assert_eq!(refused["code"], "oauth.backchannel_assurance_not_allowed");
    world
        .policy(json!({
            "enabled": true, "lifetime_seconds": 120, "interval_seconds": 5,
            "device_service_assurance": "multi_factor",
        }))
        .await;
    for (claimed, code) in [
        (
            "phishing_resistant",
            "oauth.backchannel_assurance_not_allowed",
        ),
        ("single_factor", "oauth.backchannel_assurance_unmet"),
    ] {
        let (status, refused) = world
            .device_answers(&waiting[0], "approve", Some(claimed))
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{claimed}");
        assert_eq!(refused["code"], code, "{claimed}");
    }
    // A request names one person: another is told it is not waiting.
    let (status, refused) = world
        .admin_as(
            &world.device,
            Method::POST,
            &format!(
                "/backchannel-authentication-requests/{}:approve",
                waiting[0]
            ),
            Some(json!({ "user_id": world.root, "assurance": "multi_factor" })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(refused["code"], "oauth.backchannel_request_not_waiting");
    // The service's key does nothing else.
    let (status, _) = world
        .admin_as(&world.device, Method::GET, "/users", None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, approved) = world
        .device_answers(&waiting[0], "approve", Some("multi_factor"))
        .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(approved["status"], "approved");
    let (status, tokens) = world.poll(&desk, &first).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    let id_token = payload(tokens["id_token"].as_str().expect("an ID token"));
    assert_eq!(id_token["acr"], "urn:hodor:acr:mfa");
    assert!(id_token.get("amr").is_none(), "no method Hodor saw");

    // Denying is allowed whatever the bound.
    let second = world.ask(&desk, ANA).await;
    let waiting = world.waiting_for_ana().await;
    let (status, denied) = world.device_answers(&waiting[0], "deny", None).await;
    assert_eq!(status, StatusCode::OK, "{denied}");
    assert_eq!(denied["status"], "denied");
    let (_, polled) = world.poll(&desk, &second).await;
    assert_eq!(polled["error"], "access_denied");
    let through: Vec<Value> = sqlx::query_scalar(
        "SELECT payload -> 'through' FROM platform.outbox
         WHERE event_type LIKE 'oauth.backchannel_authentication_%ed'
           AND event_type <> 'oauth.backchannel_authentication_requested'",
    )
    .fetch_all(world.database.owner())
    .await
    .expect("events");
    assert_eq!(
        through,
        vec![json!("device_service"), json!("device_service")]
    );
}

#[tokio::test]
async fn the_email_and_the_event_never_carry_the_hint() {
    let world = world().await;
    world.offer(true).await;
    let desk = world.desk(json!({})).await;
    world.ask(&desk, ANA).await;
    let messages = || async {
        sqlx::query_as::<_, (String, Value)>(
            "SELECT recipient, variables FROM notification.message
             WHERE template = 'backchannel_authentication_request'",
        )
        .fetch_all(world.database.owner())
        .await
        .expect("messages")
    };
    assert!(
        messages().await.is_empty(),
        "no message unless the tenant sends one"
    );

    world
        .policy(json!({
            "enabled": true, "lifetime_seconds": 120, "interval_seconds": 5, "email": true,
        }))
        .await;
    let (status, _, answer) = world
        .post(
            "bc-authorize",
            &desk,
            &[
                ("scope", "openid"),
                ("login_hint", ANA),
                ("binding_message", "Order 4711"),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let auth_req_id = answer["auth_req_id"].as_str().expect("an id");
    let sent = messages().await;
    assert_eq!(sent.len(), 1);
    let (recipient, variables) = &sent[0];
    // To the person's own verified address, which the hint happened to be.
    assert_eq!(recipient, ANA);
    assert_eq!(variables["application_name"], "Call centre");
    assert_eq!(variables["tenant_name"], "Acme");
    assert!(
        variables["link"]
            .as_str()
            .expect("link")
            .ends_with("/t/acme/account"),
        "{variables}"
    );
    let written = variables.to_string();
    assert!(!written.contains(ANA), "never the hint: {written}");
    assert!(!written.contains("Order 4711"), "never the binding message");
    assert!(!written.contains(auth_req_id), "never auth_req_id");

    let events: Vec<Value> = sqlx::query_scalar(
        "SELECT payload FROM platform.outbox
         WHERE event_type = 'oauth.backchannel_authentication_requested'",
    )
    .fetch_all(world.database.owner())
    .await
    .expect("events");
    assert_eq!(events.len(), 2);
    for event in &events {
        let written = event.to_string();
        assert!(!written.contains(ANA), "never the hint: {written}");
        assert!(!written.contains("Order 4711"), "never the binding message");
        assert_eq!(event["user_id"], world.ana.to_string());
    }
    // And the event is offered to webhooks.
    let types = world.admin(Method::GET, "/webhook-event-types", None).await;
    assert!(
        types
            .to_string()
            .contains("oauth.backchannel_authentication_requested"),
        "{types}"
    );
}

#[tokio::test]
async fn at_most_five_requests_of_a_client_wait_for_a_person() {
    let world = world().await;
    world.offer(true).await;
    let desk = world.desk(json!({})).await;
    for _ in 0..5 {
        world.ask(&desk, ANA).await;
    }
    let (status, _, refused) = world
        .post(
            "bc-authorize",
            &desk,
            &[("scope", "openid"), ("login_hint", ANA)],
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["error"], "access_denied");
    assert_eq!(
        world.waiting_for_ana().await.len(),
        5,
        "the sixth is not kept"
    );
    // Another client may still ask, and one answered makes room.
    let other = world.desk(json!({})).await;
    world.ask(&other, ANA).await;
    let waiting = world.waiting_for_ana().await;
    world.device_answers(&waiting[1], "deny", None).await;
    world.ask(&desk, ANA).await;
}
