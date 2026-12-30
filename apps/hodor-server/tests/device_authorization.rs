//! The device authorization grant against the real server binary and a
//! real database: a device that asks for codes and polls while a person,
//! signed in on the device page, allows it; its tokens given once; every
//! answer of the poll, `authorization_pending`, `slow_down`,
//! `access_denied`, `expired_token` and another client's device code; a
//! user code used once; the grant enabled per client; discovery; and the
//! limit per address on the codes typed.
//!
//! Every answer goes through the server's own routes: the device endpoint
//! and the token endpoint the device calls, and the interaction interface
//! the device page calls.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "The device
//! authorization grant", and Decision 0128.

use hodor_adapters_crypto::{
    Argon2Parameters, Argon2idHasher, HashingLimits, OsRandom, Sha256Digest,
};
use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    PgAccessTokenStore, PgPasswordStore, PgRoleAssignmentStore, PgTenantDirectory,
    PgTenantRepository, PgUserRepository,
};
use hodor_authorization::api::{AuthorizationService, Role};
use hodor_credential::api::{AccessTokenService, CredentialService, NewPassword, PasswordRules};
use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
use hodor_kernel::{Caller, Secret, SystemClock, TenantContext, UserId};
use hodor_tenant::api::{CreateTenant, TenantService};
use reqwest::header::HeaderMap;
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod support;
use support::{Browser, MEMORY_KIBIBYTES, PASSES, Server, start_server_with};

/// A root key for tests only, written here in the clear.
const ROOT_KEY: &str = "test:gV8TjmTiZoYOlhsN4OdTTiWMwWa1t/o5RPNGCdbBNro=";
const DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";
const ANA: &str = "ana@example.com";
const BEA: &str = "bea@example.com";
const PASSWORD: &str = "correct horse battery staple";
/// The alphabet of user codes: capital consonants without look-alikes.
const ALPHABET: &str = "BCDFGHJKLMNPQRSTVWXZ";

struct World {
    server: Server,
    database: TestDatabase,
    /// The administrator's access token of the credential context.
    administrator: String,
    /// Ana, who may sign in, with a password.
    ana: UserId,
    /// Bea, who may sign in too, and is suspended by one test.
    bea: UserId,
    /// The application the clients belong to.
    application: String,
}

/// A tenant `acme` with an administrator, Ana and Bea, who may sign in
/// with a password, a signing key and an application.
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
    for email in ["root@example.com", ANA, BEA] {
        let created = identity
            .create(
                &context,
                CreateUser {
                    kind: UserKind::Human,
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
    let credentials = CredentialService::new(
        units(),
        Arc::new(PgPasswordStore),
        Arc::new(hasher),
        clock.clone(),
    );
    for person in [people[1], people[2]] {
        credentials
            .set_password(
                &context,
                person,
                NewPassword {
                    password: &Secret::from(PASSWORD.to_owned()),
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
    }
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
        "Devices",
        time::Duration::minutes(30),
        Caller::system(),
    )
    .await
    .expect("token");
    let server = start_server_with(&database, &[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let mut world = World {
        server,
        database,
        administrator: secret.expose().to_owned(),
        ana: people[1],
        bea: people[2],
        application: String::new(),
    };
    world.admin(Method::POST, "/keys/sig:rotate", None).await;
    let application = world
        .admin(
            Method::POST,
            "/applications",
            Some(json!({ "name": "Films", "first_party": true })),
        )
        .await;
    world.application = application["id"].as_str().expect("id").to_owned();
    world
}

impl World {
    async fn admin_answer(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let url = format!(
            "{}/tenants/acme/api/v1/administration{path}",
            self.server.base
        );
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

    /// A new public client of the application with `grants`: its
    /// identifier.
    async fn television(&self, grants: &[&str]) -> String {
        let made = self
            .admin(
                Method::POST,
                &format!("/applications/{}/clients", self.application),
                Some(json!({
                    "name": "Living-room television",
                    "type": "public",
                    "grant_types": grants,
                    "allowed_scopes": ["openid", "offline_access"],
                })),
            )
            .await;
        made["id"].as_str().expect("id").to_owned()
    }

    /// Posts a form to an endpoint of the tenant as the public client
    /// `client_id`.
    async fn post(
        &self,
        endpoint: &str,
        client_id: &str,
        pairs: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap, Value) {
        let response = Client::new()
            .post(format!(
                "{}/tenants/acme/oauth2/{endpoint}",
                self.server.base
            ))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(
                form_urlencoded::Serializer::new(String::new())
                    .append_pair("client_id", client_id)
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

    /// Asks for codes as `client_id`: the whole answer, which must be one.
    async fn ask(&self, client_id: &str) -> Value {
        let (status, headers, answer) = self
            .post(
                "device-authorization",
                client_id,
                &[("scope", "openid offline_access")],
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(headers["cache-control"], "no-store");
        answer
    }

    /// Polls the token endpoint as `client_id` for `device_code`.
    async fn poll(&self, client_id: &str, device_code: &str) -> (StatusCode, Value) {
        let (status, _, answer) = self
            .post(
                "token",
                client_id,
                &[("grant_type", DEVICE_CODE), ("device_code", device_code)],
            )
            .await;
        (status, answer)
    }

    /// Lets a device poll again at once, as if its interval had passed.
    async fn interval_passes(&self) {
        sqlx::query(
            "UPDATE oauth.device_authorization
             SET last_polled_at = last_polled_at - interval '2 minutes'
             WHERE last_polled_at IS NOT NULL",
        )
        .execute(self.database.owner())
        .await
        .expect("the interval passes");
    }

    /// `email`, signed in with a password in a browser of their own, with
    /// the CSRF token of the session.
    async fn signed_in(&self, email: &str) -> Browser {
        let mut browser = Browser::new(&self.server);
        let (_, signed_in) = browser.sign_in("acme", email, PASSWORD).await;
        assert_eq!(signed_in["status"], "completed", "{signed_in}");
        let (status, _) = browser
            .send(Method::GET, "/tenants/acme/interaction/session", None)
            .await;
        assert_eq!(status, StatusCode::OK);
        browser
    }

    /// The events recorded for device requests, oldest first.
    async fn events(&self) -> Vec<(String, Value)> {
        sqlx::query_as::<_, (String, Value)>(
            "SELECT event_type, payload FROM platform.outbox
             WHERE event_type LIKE 'oauth.device_authorization_%'
             ORDER BY occurred_at, id",
        )
        .fetch_all(self.database.owner())
        .await
        .expect("events")
    }
}

async fn look_up(browser: &mut Browser, user_code: &str) -> (StatusCode, Value) {
    browser
        .send(
            Method::POST,
            "/tenants/acme/interaction/device",
            Some(json!({ "user_code": user_code })),
        )
        .await
}

async fn answer(browser: &mut Browser, user_code: &str, decision: &str) -> (StatusCode, Value) {
    browser
        .send(
            Method::POST,
            "/tenants/acme/interaction/device/answer",
            Some(json!({ "user_code": user_code, "decision": decision })),
        )
        .await
}

fn is_user_code(code: &str) -> bool {
    let groups: Vec<&str> = code.split('-').collect();
    groups.len() == 2
        && groups
            .iter()
            .all(|group| group.len() == 4 && group.chars().all(|letter| ALPHABET.contains(letter)))
}

#[tokio::test]
async fn a_device_gets_its_tokens_once_after_the_person_allows_it_on_the_device_page() {
    let world = world().await;
    let television = world.television(&[DEVICE_CODE, "refresh_token"]).await;

    let asked = world.ask(&television).await;
    let user_code = asked["user_code"].as_str().expect("a user code").to_owned();
    let device_code = asked["device_code"].as_str().expect("a device code");
    assert!(is_user_code(&user_code), "{user_code}");
    assert_eq!(device_code.len(), 43);
    assert_eq!(
        asked["verification_uri"],
        "http://localhost:8080/tenants/acme/account/device"
    );
    assert_eq!(
        asked["verification_uri_complete"],
        format!("http://localhost:8080/tenants/acme/account/device?user_code={user_code}")
    );
    assert_eq!(asked["expires_in"], 600);
    assert_eq!(asked["interval"], 5);

    // The device polls: pending, then too soon.
    let (status, pending) = world.poll(&television, device_code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(pending["error"], "authorization_pending");
    let (status, soon) = world.poll(&television, device_code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(soon["error"], "slow_down");

    // Ana types the code as she reads it, and sees what it is for.
    let mut browser = world.signed_in(ANA).await;
    let typed = user_code.to_lowercase().replace('-', " ");
    let (status, waiting) = look_up(&mut browser, &typed).await;
    assert_eq!(status, StatusCode::OK, "{waiting}");
    assert_eq!(waiting["user_code"], user_code.as_str());
    assert_eq!(waiting["application"], "Films");
    assert_eq!(waiting["offline_access"], true);
    assert_eq!(
        waiting["scopes"],
        json!([{ "scope": "openid", "kind": "openid" }])
    );
    // Looking does not answer.
    world.interval_passes().await;
    let (_, still) = world.poll(&television, device_code).await;
    assert_eq!(still["error"], "authorization_pending");

    let (status, answered) = answer(&mut browser, &typed, "allow").await;
    assert_eq!(status, StatusCode::OK, "{answered}");
    assert_eq!(answered["status"], "approved");

    world.interval_passes().await;
    let (status, tokens) = world.poll(&television, device_code).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
    assert!(tokens["access_token"].is_string());
    assert!(tokens["id_token"].is_string());
    assert!(tokens["refresh_token"].is_string());

    // Given once: the next poll, and the code typed again, find nothing.
    world.interval_passes().await;
    let (status, again) = world.poll(&television, device_code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(again["error"], "invalid_grant");
    let (status, used) = look_up(&mut browser, &user_code).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{used}");
    assert_eq!(used["code"], "oauth.user_code_unknown");
    let (status, used) = answer(&mut browser, &user_code, "allow").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{used}");

    // Recorded: asked by nobody known, allowed by Ana; never a code.
    let events = world.events().await;
    let kinds: Vec<&str> = events.iter().map(|(kind, _)| kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "oauth.device_authorization_requested",
            "oauth.device_authorization_approved"
        ]
    );
    for (_, payload) in &events {
        let text = payload.to_string();
        assert!(!text.contains(&user_code), "{text}");
        assert!(!text.contains(device_code), "{text}");
    }
    assert_eq!(events[1].1["user_id"], world.ana.to_string());
}

#[tokio::test]
async fn discovery_names_the_endpoint_and_the_grant() {
    let world = world().await;
    let document: Value = reqwest::get(format!(
        "{}/tenants/acme/.well-known/openid-configuration",
        world.server.base
    ))
    .await
    .expect("response")
    .json()
    .await
    .expect("JSON");
    assert_eq!(
        document["device_authorization_endpoint"],
        "http://localhost:8080/tenants/acme/oauth2/device-authorization"
    );
    let grants = document["grant_types_supported"]
        .as_array()
        .expect("grants");
    assert!(grants.contains(&json!(DEVICE_CODE)), "{grants:?}");
}

#[tokio::test]
async fn a_denied_device_is_told_access_denied_and_the_code_is_used() {
    let world = world().await;
    let television = world.television(&[DEVICE_CODE]).await;
    let asked = world.ask(&television).await;
    let user_code = asked["user_code"].as_str().expect("a user code");
    let device_code = asked["device_code"].as_str().expect("a device code");

    let mut browser = world.signed_in(ANA).await;
    let (status, answered) = answer(&mut browser, user_code, "deny").await;
    assert_eq!(status, StatusCode::OK, "{answered}");
    assert_eq!(answered["status"], "denied");
    let (status, denied) = world.poll(&television, device_code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(denied["error"], "access_denied");
    let (status, _) = answer(&mut browser, user_code, "allow").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "answered once");
}

#[tokio::test]
async fn another_client_s_device_code_is_refused_and_the_request_left_as_it_was() {
    let world = world().await;
    let television = world.television(&[DEVICE_CODE]).await;
    let console = world.television(&[DEVICE_CODE]).await;
    let asked = world.ask(&television).await;
    let user_code = asked["user_code"].as_str().expect("a user code");
    let device_code = asked["device_code"].as_str().expect("a device code");

    let (status, refused) = world.poll(&console, device_code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(refused["error"], "invalid_grant");

    // Approved, the request still goes to its own client alone.
    let mut browser = world.signed_in(ANA).await;
    let (status, _) = answer(&mut browser, user_code, "allow").await;
    assert_eq!(status, StatusCode::OK);
    let (_, refused) = world.poll(&console, device_code).await;
    assert_eq!(refused["error"], "invalid_grant");
    let (status, tokens) = world.poll(&television, device_code).await;
    assert_eq!(status, StatusCode::OK, "{tokens}");
}

#[tokio::test]
async fn an_expired_request_is_told_expired_token_and_its_code_names_nothing() {
    let world = world().await;
    let television = world.television(&[DEVICE_CODE]).await;
    let asked = world.ask(&television).await;
    let user_code = asked["user_code"].as_str().expect("a user code");
    let device_code = asked["device_code"].as_str().expect("a device code");
    sqlx::query(
        "UPDATE oauth.device_authorization
         SET received_at = received_at - interval '11 minutes',
             expires_at = expires_at - interval '11 minutes'",
    )
    .execute(world.database.owner())
    .await
    .expect("expired");

    let (status, expired) = world.poll(&television, device_code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(expired["error"], "expired_token");
    let mut browser = world.signed_in(ANA).await;
    let (status, unknown) = look_up(&mut browser, user_code).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{unknown}");
    assert_eq!(unknown["code"], "oauth.user_code_unknown");
}

#[tokio::test]
async fn the_grant_is_given_per_client() {
    let world = world().await;
    let (status, made) = world
        .admin_answer(
            Method::POST,
            &format!("/applications/{}/clients", world.application),
            Some(json!({
                "name": "Web films",
                "type": "public",
                "grant_types": ["authorization_code"],
                "redirect_uris": ["https://films.example.com/callback"],
                "allowed_scopes": ["openid"],
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let web = made["id"].as_str().expect("id");
    let (status, _, refused) = world
        .post("device-authorization", web, &[("scope", "openid")])
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["error"], "unauthorized_client");
    let (status, refused) = world.poll(web, &"A".repeat(43)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["error"], "unauthorized_client");

    // A device code that is not one, or unknown, is `invalid_grant`.
    let television = world.television(&[DEVICE_CODE]).await;
    for code in ["", "short", &"A".repeat(43)] {
        let (status, refused) = world.poll(&television, code).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{code}: {refused}");
        assert_eq!(refused["error"], "invalid_grant", "{code}");
    }
    // Without one, the request is not one.
    let (status, _, refused) = world
        .post("token", &television, &[("grant_type", DEVICE_CODE)])
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["error"], "invalid_request");
}

#[tokio::test]
async fn a_person_barred_after_allowing_gives_the_device_nothing() {
    let world = world().await;
    let television = world.television(&[DEVICE_CODE]).await;
    let asked = world.ask(&television).await;
    let user_code = asked["user_code"].as_str().expect("a user code");
    let device_code = asked["device_code"].as_str().expect("a device code");
    let mut browser = world.signed_in(BEA).await;
    let (status, _) = answer(&mut browser, user_code, "allow").await;
    assert_eq!(status, StatusCode::OK);
    world
        .admin(
            Method::POST,
            &format!("/users/{}:suspend", world.bea),
            Some(json!({ "reason": "a test" })),
        )
        .await;
    let (status, refused) = world.poll(&television, device_code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["error"], "access_denied");
}

#[tokio::test]
async fn the_device_page_needs_a_session_its_token_and_a_body_it_reads() {
    let world = world().await;
    let television = world.television(&[DEVICE_CODE]).await;
    let asked = world.ask(&television).await;
    let user_code = asked["user_code"].as_str().expect("a user code");

    let mut nobody = Browser::new(&world.server);
    let (status, refused) = look_up(&mut nobody, user_code).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{refused}");
    assert_eq!(refused["code"], "session.not_authenticated");
    let (status, _) = answer(&mut nobody, user_code, "allow").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let mut browser = world.signed_in(ANA).await;
    let token = browser.csrf_token.take();
    let (status, refused) = answer(&mut browser, user_code, "allow").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["code"], "request.csrf_token_invalid");
    browser.csrf_token = token;
    for body in [
        json!({ "user_code": user_code, "decision": "maybe" }),
        json!({ "user_code": user_code }),
        json!({ "decision": "allow" }),
    ] {
        let (status, refused) = browser
            .send(
                Method::POST,
                "/tenants/acme/interaction/device/answer",
                Some(body.clone()),
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(refused["code"], "request.body_invalid");
    }
    // A code that cannot be one names nothing, as an unknown one does.
    for typed in ["AEIO-UAEI", "BCDF", &"B".repeat(80), "BCDF-GHJK"] {
        let (status, refused) = look_up(&mut browser, typed).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{typed}: {refused}");
        assert_eq!(refused["code"], "oauth.user_code_unknown");
    }
    // Nothing was answered.
    let (_, pending) = world
        .poll(
            &television,
            asked["device_code"].as_str().expect("a device code"),
        )
        .await;
    assert_eq!(pending["error"], "authorization_pending");
}

/// Waits, if the minute is about to end, for the next one: the counts of
/// a test then all fall in one window.
async fn within_one_window() {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    if seconds % 60 > 45 {
        tokio::time::sleep(Duration::from_secs(61 - seconds % 60)).await;
    }
}

#[tokio::test]
async fn codes_typed_from_one_address_are_limited_to_twenty_a_minute() {
    let world = world().await;
    let mut browser = world.signed_in(ANA).await;
    within_one_window().await;
    for attempt in 0..20 {
        let (status, refused) = look_up(&mut browser, "BCDF-GHJK").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{attempt}: {refused}");
    }
    let (status, refused) = look_up(&mut browser, "BCDF-GHJK").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{refused}");
    assert_eq!(refused["code"], "request.too_many_requests");
    let (status, _) = answer(&mut browser, "BCDF-GHJK", "allow").await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "the answer counts with the look-up"
    );
    // The rest of the interaction interface is counted apart.
    let (status, _) = browser
        .send(Method::GET, "/tenants/acme/interaction/session", None)
        .await;
    assert_eq!(status, StatusCode::OK);
}
