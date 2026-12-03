//! Client-initiated backchannel authentication against the real server
//! binary and a real database: the tenant's policy, which hides the
//! endpoint and the grant while it is off; a client that asks for a
//! person's sign-in and polls until the person approved, and gets its
//! tokens once; exactly one hint; a person who cannot be asked answered as
//! nobody; another client's `auth_req_id`; the clients that may have the
//! grant, through the administration interface and dynamic registration.
//!
//! The person's answer is Issue-155's: here the tests give it through the
//! use case directly, as `docs/architecture/contexts/oauth.md`,
//! "Approving and denying", says.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Client-initiated
//! backchannel authentication", and Decision 0095.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hodor_adapters_crypto::{OsRandom, Sha256Digest};
use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    PgAccessTokenStore, PgBackchannelRequestStore, PgRoleAssignmentStore, PgTenantDirectory,
    PgTenantRepository, PgUserRepository,
};
use hodor_authorization::api::{AuthorizationService, Role};
use hodor_credential::api::AccessTokenService;
use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
use hodor_kernel::{Caller, Clock as _, SystemClock, TenantContext, UserId};
use hodor_oauth::api::{
    BackchannelAnswerPorts, BackchannelAnswers, BackchannelRequestId, SignedInPerson,
};
use hodor_session::api::SessionId;
use hodor_tenant::api::{CreateTenant, TenantService};
use reqwest::header::HeaderMap;
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use std::sync::Arc;

mod support;
use support::{Server, start_server_with};

/// A root key for tests only, written here in the clear.
const ROOT_KEY: &str = "test:gV8TjmTiZoYOlhsN4OdTTiWMwWa1t/o5RPNGCdbBNro=";
const CIBA: &str = "urn:openid:params:grant-type:ciba";
const ANA: &str = "ana@example.com";
const BEA: &str = "bea@example.com";
const CARL: &str = "carl@example.com";
const ISSUER: &str = "http://localhost:8080/t/acme";

struct World {
    server: Server,
    database: TestDatabase,
    context: TenantContext,
    /// The administrator's access token of the credential context.
    administrator: String,
    /// Ana, who may sign in.
    ana: UserId,
    /// The application the clients belong to.
    application: String,
}

/// A tenant `acme` with an administrator, Ana, who may sign in, Bea, who
/// is suspended, Carl, who was deactivated, and a signing key.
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
        people.push(created.id());
    }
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
        ana: people[1],
        application: String::new(),
    };
    world.admin(Method::POST, "/keys/sig:rotate", None).await;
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
        let url = format!("{}/t/acme/api/v1/admin{path}", self.server.base);
        let mut request = Client::new()
            .request(method, url)
            .bearer_auth(&self.administrator);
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

    /// Turns the tenant's backchannel authentication on, or off.
    async fn offer(&self, enabled: bool) {
        self.admin(
            Method::PUT,
            "/backchannel-authentication",
            Some(json!({ "enabled": enabled, "lifetime_seconds": 120, "interval_seconds": 5 })),
        )
        .await;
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

    fn answers(&self) -> BackchannelAnswers {
        BackchannelAnswers::new(BackchannelAnswerPorts {
            units_of_work: Arc::new(self.database.app().clone()),
            requests: Arc::new(PgBackchannelRequestStore),
            clock: Arc::new(SystemClock),
        })
    }

    /// The request waiting for Ana, newest first.
    async fn waiting_for_ana(&self) -> Vec<BackchannelRequestId> {
        self.answers()
            .waiting_for(&self.context, self.ana)
            .await
            .expect("waiting")
            .iter()
            .map(hodor_oauth::api::BackchannelRequest::id)
            .collect()
    }

    /// Ana approves the request, as Issue-155's account page will let
    /// her.
    async fn ana_approves(&self, request: BackchannelRequestId) {
        self.answers()
            .approve(
                &self.context,
                request,
                &SignedInPerson {
                    user_id: self.ana,
                    session_id: SessionId::generate(),
                    signed_in_at: SystemClock.now(),
                    methods: vec!["pwd".to_owned()],
                    acr: None,
                },
                Caller::system(),
            )
            .await
            .expect("approved");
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
        json!({ "enabled": false, "lifetime_seconds": 120, "interval_seconds": 5 })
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
    world.ana_approves(waiting[0]).await;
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
    world.ana_approves(world.waiting_for_ana().await[0]).await;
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
