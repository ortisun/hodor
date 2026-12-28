//! Session management (OpenID Connect Session Management 1.0) against the
//! real server binary and a real database: off unless the tenant turns it
//! on through the administration interface; then `session_state` in every
//! answer to a request of OpenID Connect, made from the browser state the
//! answer keeps, sets or forgets; the browser state forgotten at every
//! sign-in and sign-out, the end-session endpoint among them; discovery's
//! `check_session_iframe`; the iframe's page and the answer that says
//! whether an origin is the client's.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Session
//! management", and Decision 0088.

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
use hodor_kernel::{Caller, Secret, SystemClock, TenantContext};
use hodor_oauth::api::{s256_challenge, session_state_with};
use hodor_protocol_http::{BROWSER_STATE_COOKIE, CHECK_SESSION_CONTENT_SECURITY_POLICY};
use hodor_tenant::api::{CreateTenant, TenantService};
use reqwest::{Client, Method, StatusCode};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;

mod support;
use support::{Browser, MEMORY_KIBIBYTES, PASSES, Server, start_server_with};

/// A root key for tests only, written here in the clear.
const ROOT_KEY: &str = "test:gV8TjmTiZoYOlhsN4OdTTiWMwWa1t/o5RPNGCdbBNro=";
const PASSWORD: &str = "correct horse battery staple";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const SHOP: &str = "https://api.shop.example";
/// The public address the server builds its addresses from, by default.
const PUBLIC_URL: &str = "http://localhost:8080";
const REDIRECT: &str = "https://shop.example.com:8443/callback";
const ORIGIN: &str = "https://shop.example.com:8443";
const OUT: &str = "https://shop.example.com:8443/signed-out";

struct World {
    server: Server,
    /// Kept alive for as long as the server runs.
    _database: TestDatabase,
    /// The administrator's access token of the credential context.
    administrator: String,
    /// The public client of the shop.
    client: String,
}

/// A tenant `acme` with an administrator who has a password, a signing
/// key, the application Shop with its resource server and a public client.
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
    let tenant = TenantContext::assume(tenant.id());
    let root = IdentityService::new(units(), Arc::new(PgUserRepository), clock.clone())
        .create(
            &tenant,
            CreateUser {
                kind: UserKind::Human,
                identifiers: vec![(IdentifierKind::Email, "root@example.com".to_owned())],
                profile: Profile::default(),
                confirmed: true,
            },
            Caller::system(),
        )
        .await
        .expect("a person");
    AuthorizationService::new(units(), Arc::new(PgRoleAssignmentStore), clock.clone())
        .assign(
            &tenant,
            root.id(),
            Role::TenantAdministrator,
            Caller::system(),
        )
        .await
        .expect("role");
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
        &tenant,
        root.id(),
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
    let (_, secret) = AccessTokenService::new(
        units(),
        Arc::new(PgAccessTokenStore),
        Arc::new(Sha256Digest),
        Arc::new(OsRandom),
        clock,
    )
    .issue(
        &tenant,
        root.id(),
        "Session management",
        time::Duration::minutes(30),
        Caller::system(),
    )
    .await
    .expect("token");
    let server = start_server_with(&database, &[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    let mut world = World {
        server,
        _database: database,
        administrator: secret.expose().to_owned(),
        client: String::new(),
    };
    world.admin(Method::POST, "/keys/sig:rotate", None).await;
    let application = world
        .admin(
            Method::POST,
            "/applications",
            Some(json!({ "name": "Shop", "first_party": true })),
        )
        .await;
    let application = application["id"].as_str().expect("id").to_owned();
    world
        .admin(
            Method::POST,
            "/resource-servers",
            Some(json!({
                "application_id": application, "audience": SHOP, "name": "Shop",
                "scopes": [{ "name": "read", "description": "Read" }],
            })),
        )
        .await;
    let client = world
        .admin(
            Method::POST,
            &format!("/applications/{application}/clients"),
            Some(json!({
                "name": "Shop app",
                "type": "public",
                "grant_types": ["authorization_code"],
                "redirect_uris": [REDIRECT],
                "post_logout_redirect_uris": [OUT],
                "allowed_scopes": ["openid", "read"],
            })),
        )
        .await;
    world.client = client["id"].as_str().expect("id").to_owned();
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

    async fn get(&self, path: &str) -> reqwest::Response {
        Client::new()
            .get(format!("{}/tenants/acme{path}", self.server.base))
            .send()
            .await
            .expect("response")
    }

    /// Whether `origin` is the client `client`'s, as the iframe asks.
    async fn registered(&self, client: &str, origin: &str) -> Value {
        let query = form_urlencoded::Serializer::new(String::new())
            .extend_pairs([("client_id", client), ("origin", origin)])
            .finish();
        let answer = self
            .get(&format!("/oauth2/check-session/origin?{query}"))
            .await;
        assert_eq!(answer.status(), StatusCode::OK);
        assert!(
            answer
                .headers()
                .get("access-control-allow-origin")
                .is_none(),
            "only Hodor's own page can read it"
        );
        answer.json().await.expect("JSON")
    }
}

/// The query of an authorization request of the shop's client.
fn request(scope: &str, more: &[(&str, &str)], client: &str) -> String {
    let challenge = s256_challenge(VERIFIER, &Sha256Digest);
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("response_type", "code"),
            ("client_id", client),
            ("redirect_uri", REDIRECT),
            ("scope", scope),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ])
        .extend_pairs(more)
        .finish()
}

/// The parameters the browser is sent back with for this request.
async fn answered(browser: &mut Browser, query: &str) -> BTreeMap<String, String> {
    let (status, location, body) = browser
        .navigate(
            Method::GET,
            &format!("/tenants/acme/oauth2/authorize?{query}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FOUND, "{body}");
    let location = location.expect("a redirect");
    let (address, query) = location.split_once('?').expect("a query");
    assert_eq!(address, REDIRECT);
    form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect()
}

/// Whether `session_state` is what the iframe computes for the shop's
/// client at its origin from `browser_state`.
fn matches(client: &str, session_state: &str, browser_state: &str) -> bool {
    let (_, salt) = session_state.rsplit_once('.').expect("a salt");
    session_state_with(&Sha256Digest, client, ORIGIN, browser_state, salt) == session_state
}

#[tokio::test]
async fn a_tenant_that_does_not_turn_it_on_says_nothing_of_session_management() {
    let world = world().await;
    assert_eq!(
        world.admin(Method::GET, "/session-management", None).await,
        json!({ "enabled": false })
    );
    let discovery: Value = world
        .get("/.well-known/openid-configuration")
        .await
        .json()
        .await
        .expect("JSON");
    assert!(discovery.get("check_session_iframe").is_none());
    assert_eq!(
        world.get("/oauth2/check-session").await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        world
            .get(&format!(
                "/oauth2/check-session/origin?client_id={}&origin=x",
                world.client
            ))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );

    let mut browser = Browser::not_following(&world.server);
    let (status, answer) = browser.sign_in("acme", "root@example.com", PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let answer = answered(&mut browser, &request("openid", &[], &world.client)).await;
    assert!(answer.contains_key("code"));
    assert!(!answer.contains_key("session_state"), "{answer:?}");
    assert!(!browser.cookies.contains_key(BROWSER_STATE_COOKIE));
}

#[tokio::test]
async fn the_browser_state_follows_the_session_and_session_state_follows_the_browser_state() {
    let world = world().await;
    let (status, _) = world
        .admin_answer(
            Method::PUT,
            "/session-management",
            Some(json!({ "enabled": "yes" })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        world
            .admin(
                Method::PUT,
                "/session-management",
                Some(json!({ "enabled": true }))
            )
            .await,
        json!({ "enabled": true })
    );
    let discovery: Value = world
        .get("/.well-known/openid-configuration")
        .await
        .json()
        .await
        .expect("JSON");
    assert_eq!(
        discovery["check_session_iframe"],
        format!("{PUBLIC_URL}/tenants/acme/oauth2/check-session")
    );
    let client = world.client.clone();

    // Nobody is signed in: `prompt=none` is refused with a `session_state`
    // made from no browser state, and none is written.
    let mut browser = Browser::not_following(&world.server);
    let refused = answered(
        &mut browser,
        &request("openid", &[("prompt", "none"), ("state", "s1")], &client),
    )
    .await;
    assert_eq!(refused["error"], "login_required");
    let signed_out = refused["session_state"].clone();
    assert!(matches(&client, &signed_out, ""), "{signed_out}");
    assert!(!browser.cookies.contains_key(BROWSER_STATE_COOKIE));

    // Signed in: the answer makes a browser state, and its `session_state`
    // is made from it; the iframe would now answer `changed` to the value
    // of the refusal.
    let (status, answer) = browser.sign_in("acme", "root@example.com", PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let first = answered(&mut browser, &request("openid", &[], &client)).await;
    let state = browser.cookies[BROWSER_STATE_COOKIE].clone();
    assert_eq!(state.len(), 43);
    assert!(matches(&client, &first["session_state"], &state));
    assert!(!matches(&client, &signed_out, &state), "changed");
    assert_ne!(first["session_state"], first["code"]);

    // The same session keeps it; each answer has a salt of its own.
    let second = answered(&mut browser, &request("openid", &[], &client)).await;
    assert_eq!(browser.cookies[BROWSER_STATE_COOKIE], state);
    assert_ne!(second["session_state"], first["session_state"]);
    assert!(matches(&client, &second["session_state"], &state));
    assert!(
        matches(&client, &first["session_state"], &state),
        "unchanged"
    );

    // A request that does not ask for `openid` gets none.
    let plain = answered(
        &mut browser,
        &request("read", &[("resource", SHOP)], &client),
    )
    .await;
    assert!(plain.contains_key("code"));
    assert!(!plain.contains_key("session_state"), "{plain:?}");

    // The page of `form_post` carries it too.
    let (status, _, page) = browser
        .navigate(
            Method::GET,
            &format!(
                "/tenants/acme/oauth2/authorize?{}",
                request("openid", &[("response_mode", "form_post")], &client)
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        page.contains("<input type=\"hidden\" name=\"session_state\" value=\""),
        "{page}"
    );

    // Signing out forgets it: the iframe answers `changed`.
    let (status, _) = browser
        .send(Method::GET, "/tenants/acme/interaction/session", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = browser
        .send(Method::DELETE, "/tenants/acme/interaction/session", None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(!browser.cookies.contains_key(BROWSER_STATE_COOKIE));
    assert!(!matches(&client, &first["session_state"], ""), "changed");

    // A new sign-in makes another.
    let (_, answer) = browser.sign_in("acme", "root@example.com", PASSWORD).await;
    assert_eq!(answer["status"], "completed");
    let again = answered(&mut browser, &request("openid", &[], &client)).await;
    let renewed = browser.cookies[BROWSER_STATE_COOKIE].clone();
    assert_ne!(renewed, state);
    assert!(matches(&client, &again["session_state"], &renewed));

    // A sign-in forgets the one the browser holds, even of a live session.
    let (_, answer) = browser.sign_in("acme", "root@example.com", PASSWORD).await;
    assert_eq!(answer["status"], "completed");
    assert!(!browser.cookies.contains_key(BROWSER_STATE_COOKIE));
    answered(&mut browser, &request("openid", &[], &client)).await;
    assert_ne!(browser.cookies[BROWSER_STATE_COOKIE], renewed);

    // A browser state without a session is forgotten at the next request,
    // and one that is not a browser state is replaced.
    let mut stale = Browser::not_following(&world.server);
    stale
        .cookies
        .insert(BROWSER_STATE_COOKIE.to_owned(), state.clone());
    let refused = answered(
        &mut stale,
        &request("openid", &[("prompt", "none")], &client),
    )
    .await;
    assert!(matches(&client, &refused["session_state"], ""));
    assert!(!stale.cookies.contains_key(BROWSER_STATE_COOKIE));
    let (_, answer) = stale.sign_in("acme", "root@example.com", PASSWORD).await;
    assert_eq!(answer["status"], "completed");
    stale.cookies.insert(
        BROWSER_STATE_COOKIE.to_owned(),
        "not-a-browser-state".to_owned(),
    );
    let made = answered(&mut stale, &request("openid", &[], &client)).await;
    let replaced = stale.cookies[BROWSER_STATE_COOKIE].clone();
    assert_eq!(replaced.len(), 43);
    assert!(matches(&client, &made["session_state"], &replaced));
}

#[tokio::test]
async fn the_cookie_is_readable_by_script_and_ends_with_the_session() {
    let world = world().await;
    world
        .admin(
            Method::PUT,
            "/session-management",
            Some(json!({ "enabled": true })),
        )
        .await;
    let mut browser = Browser::not_following(&world.server);
    let (_, answer) = browser.sign_in("acme", "root@example.com", PASSWORD).await;
    assert_eq!(answer["status"], "completed");
    let cookies = browser
        .cookies
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("; ");
    let answer = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client")
        .get(format!(
            "{}/tenants/acme/oauth2/authorize?{}",
            world.server.base,
            request("openid", &[], &world.client)
        ))
        .header("cookie", cookies)
        .send()
        .await
        .expect("response");
    assert_eq!(answer.status(), StatusCode::FOUND);
    let written = answer
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|value| value.to_str().expect("ascii").to_owned())
        .find(|value| value.starts_with(BROWSER_STATE_COOKIE))
        .expect("the browser state");
    let attributes: Vec<&str> = written.split("; ").skip(1).collect();
    assert!(attributes.contains(&"Path=/tenants/acme"), "{written}");
    assert!(attributes.contains(&"Secure"), "{written}");
    assert!(attributes.contains(&"SameSite=None"), "{written}");
    assert!(!attributes.contains(&"HttpOnly"), "{written}");
    let life: i64 = attributes
        .iter()
        .find_map(|attribute| attribute.strip_prefix("Max-Age="))
        .expect("a life")
        .parse()
        .expect("seconds");
    assert!(
        (12 * 3600 - 60..=12 * 3600).contains(&life),
        "up to the session's absolute end, 12 hours by default: {life}"
    );
}

#[tokio::test]
async fn the_end_session_endpoint_forgets_the_browser_state() {
    let world = world().await;
    world
        .admin(
            Method::PUT,
            "/session-management",
            Some(json!({ "enabled": true })),
        )
        .await;
    let client = world.client.clone();
    let mut browser = Browser::not_following(&world.server);
    let (_, answer) = browser.sign_in("acme", "root@example.com", PASSWORD).await;
    assert_eq!(answer["status"], "completed");
    let answer = answered(&mut browser, &request("openid", &[], &client)).await;
    let state = browser.cookies[BROWSER_STATE_COOKIE].clone();
    assert!(matches(&client, &answer["session_state"], &state));
    let tokens: Value = Client::new()
        .post(format!("{}/tenants/acme/oauth2/token", world.server.base))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("grant_type", "authorization_code"),
                    ("code", answer["code"].as_str()),
                    ("redirect_uri", REDIRECT),
                    ("code_verifier", VERIFIER),
                    ("client_id", client.as_str()),
                ])
                .finish(),
        )
        .send()
        .await
        .expect("response")
        .json()
        .await
        .expect("JSON");
    let hint = tokens["id_token"].as_str().expect("an ID token");

    // The hint proves the session: it ends at once.
    let (status, location, _) = browser
        .navigate(
            Method::GET,
            &format!(
                "/tenants/acme/oauth2/logout?{}",
                form_urlencoded::Serializer::new(String::new())
                    .extend_pairs([("id_token_hint", hint), ("post_logout_redirect_uri", OUT)])
                    .finish()
            ),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(location.as_deref(), Some(OUT));
    assert!(!browser.cookies.contains_key("__Secure-hodor_session"));
    assert!(!browser.cookies.contains_key(BROWSER_STATE_COOKIE));
    assert!(!matches(&client, &answer["session_state"], ""), "changed");
}

#[tokio::test]
async fn the_iframe_may_be_framed_and_answers_only_the_origins_of_the_client() {
    let world = world().await;
    world
        .admin(
            Method::PUT,
            "/session-management",
            Some(json!({ "enabled": true })),
        )
        .await;
    let page = world.get("/oauth2/check-session").await;
    assert_eq!(page.status(), StatusCode::OK);
    let headers = page.headers().clone();
    assert_eq!(
        headers["content-security-policy"],
        CHECK_SESSION_CONTENT_SECURITY_POLICY
    );
    assert!(
        headers.get("x-frame-options").is_none(),
        "relying parties frame it"
    );
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(headers["x-content-type-options"], "nosniff");
    let body = page.text().await.expect("body");
    assert_eq!(body.matches("<script").count(), 1);

    // Every other page still refuses to be framed.
    let discovery = world.get("/.well-known/openid-configuration").await;
    assert_eq!(discovery.headers()["x-frame-options"], "DENY");

    assert_eq!(
        world.registered(&world.client, ORIGIN).await,
        json!({ "registered": true })
    );
    for origin in [
        "https://shop.example.com",
        "https://shop.example.com:8443/",
        "http://shop.example.com:8443",
        "https://evil.example.com",
        "null",
    ] {
        assert_eq!(
            world.registered(&world.client, origin).await,
            json!({ "registered": false }),
            "{origin}"
        );
    }
    assert_eq!(
        world
            .registered("00000000-0000-7000-8000-000000000000", ORIGIN)
            .await,
        json!({ "registered": false })
    );
    assert_eq!(
        world.registered("not a client", ORIGIN).await,
        json!({ "registered": false })
    );
    for query in [
        String::new(),
        format!("client_id={}", world.client),
        format!("client_id={}&origin=a&origin=b", world.client),
    ] {
        let answer = world
            .get(&format!("/oauth2/check-session/origin?{query}"))
            .await;
        assert_eq!(answer.status(), StatusCode::BAD_REQUEST, "{query}");
        let problem: Value = answer.json().await.expect("JSON");
        assert_eq!(problem["code"], "oauth.check_session_request_invalid");
    }

    // A disabled client is not answered for.
    world
        .admin(
            Method::POST,
            &format!("/clients/{}:disable", world.client),
            None,
        )
        .await;
    assert_eq!(
        world.registered(&world.client, ORIGIN).await,
        json!({ "registered": false })
    );
}
