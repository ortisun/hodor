//! Calls from a browser on another origin, against the real server binary
//! and a real database: the token endpoint, the revocation endpoint and
//! UserInfo answer the origins an enabled client of the tenant lists, with
//! a preflight answered before any handler, never with credentials; any
//! other origin, or the origin of a disabled client, gets no cross-origin
//! header; discovery and the key set stay open to any origin; endpoints
//! called by servers send none.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Calls from a
//! browser on another origin", and Decision 0106.

use hodor_adapters_crypto::{OsRandom, Sha256Digest};
use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    PgAccessTokenStore, PgRoleAssignmentStore, PgTenantDirectory, PgTenantRepository,
    PgUserRepository,
};
use hodor_authorization::api::{AuthorizationService, Role};
use hodor_credential::api::AccessTokenService;
use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
use hodor_kernel::{Caller, SystemClock, TenantContext};
use hodor_tenant::api::{CreateTenant, TenantService};
use reqwest::{Client, Method, Response, StatusCode};
use serde_json::{Value, json};
use std::sync::Arc;

mod support;
use support::{Server, start_server_with};

/// A root key for tests only, written here in the clear.
const ROOT_KEY: &str = "test:gV8TjmTiZoYOlhsN4OdTTiWMwWa1t/o5RPNGCdbBNro=";
const APP: &str = "https://app.shop.example";
const DEVELOPMENT: &str = "http://127.0.0.1:5173";
const ELSEWHERE: &str = "https://evil.example";

struct World {
    server: Server,
    /// Kept alive for as long as the server runs.
    _database: TestDatabase,
    /// The administrator's access token of the credential context.
    administrator: String,
    /// The public client of the single-page application.
    client: String,
}

/// A tenant `acme` with an administrator, a signing key, and the
/// application Shop with a public client that lists two origins.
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
        "Cross-origin calls",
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
    let client = world
        .admin(
            Method::POST,
            &format!("/applications/{application}/clients"),
            Some(json!({
                "name": "Shop in the browser",
                "type": "public",
                "grant_types": ["authorization_code", "refresh_token"],
                "redirect_uris": [format!("{APP}/callback")],
                "allowed_scopes": ["openid"],
                "allowed_origins": [APP, DEVELOPMENT],
            })),
        )
        .await;
    world.client = client["id"].as_str().expect("id").to_owned();
    world
}

impl World {
    /// A request to the administration interface, which must succeed.
    async fn admin(&self, method: Method, path: &str, body: Option<Value>) -> Value {
        let url = format!(
            "{}/tenants/acme/api/v1/administration{path}",
            self.server.base
        );
        let mut request = Client::new()
            .request(method.clone(), url)
            .bearer_auth(&self.administrator);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("response");
        let status = response.status();
        let answer = response.json().await.unwrap_or(Value::Null);
        assert!(status.is_success(), "{method} {path}: {status} {answer}");
        answer
    }

    fn address(&self, path: &str) -> String {
        format!("{}/tenants/acme{path}", self.server.base)
    }

    /// A token request that names the client and fails, from `origin`.
    async fn token(&self, origin: Option<&str>) -> Response {
        let mut request = Client::new()
            .post(self.address("/oauth2/token"))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(form(&[
                ("grant_type", "authorization_code"),
                ("client_id", self.client.as_str()),
                ("code", "not-a-code"),
                ("redirect_uri", &format!("{APP}/callback")),
                ("code_verifier", &"v".repeat(43)),
            ]));
        if let Some(origin) = origin {
            request = request.header("Origin", origin);
        }
        request.send().await.expect("response")
    }

    /// A preflight of `path` from `origin`.
    async fn preflight(&self, path: &str, origin: &str, method: &str) -> Response {
        Client::new()
            .request(Method::OPTIONS, self.address(path))
            .header("Origin", origin)
            .header("Access-Control-Request-Method", method)
            .header("Access-Control-Request-Headers", "authorization, dpop")
            .send()
            .await
            .expect("response")
    }
}

/// A form body.
fn form(pairs: &[(&str, &str)]) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

fn header<'a>(response: &'a Response, name: &str) -> Option<&'a str> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
}

fn vary_on_origin(response: &Response) -> bool {
    response
        .headers()
        .get_all("vary")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("origin"))
        })
}

/// Asserts that `response` lets a page on `origin` read it, and nothing
/// more.
fn readable_from(response: &Response, origin: &str) {
    assert_eq!(
        header(response, "access-control-allow-origin"),
        Some(origin)
    );
    assert_eq!(
        header(response, "access-control-expose-headers"),
        Some("WWW-Authenticate, DPoP-Nonce")
    );
    assert!(vary_on_origin(response));
    assert_eq!(header(response, "access-control-allow-credentials"), None);
}

/// Asserts that `response` carries no cross-origin header.
fn not_readable(response: &Response) {
    for name in [
        "access-control-allow-origin",
        "access-control-allow-methods",
        "access-control-allow-headers",
        "access-control-expose-headers",
        "access-control-allow-credentials",
        "access-control-max-age",
    ] {
        assert_eq!(header(response, name), None, "{name}");
    }
}

#[tokio::test]
async fn a_registered_origin_reads_the_token_endpoint_revocation_and_userinfo() {
    let world = world().await;

    // A refusal is readable too, so that the page learns why.
    let refused = world.token(Some(APP)).await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    readable_from(&refused, APP);
    assert_eq!(header(&refused, "cache-control"), Some("no-store"));
    let answer: Value = refused.json().await.expect("JSON");
    assert_eq!(answer["error"], "invalid_grant");
    let development = world.token(Some(DEVELOPMENT)).await;
    readable_from(&development, DEVELOPMENT);

    let revoked = Client::new()
        .post(world.address("/oauth2/revoke"))
        .header("Origin", APP)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(form(&[
            ("client_id", world.client.as_str()),
            ("token", "unknown"),
        ]))
        .send()
        .await
        .expect("response");
    assert_eq!(revoked.status(), StatusCode::OK);
    readable_from(&revoked, APP);

    // UserInfo without a token: the page reads the challenge.
    let userinfo = Client::new()
        .get(world.address("/oauth2/userinfo"))
        .header("Origin", APP)
        .send()
        .await
        .expect("response");
    assert_eq!(userinfo.status(), StatusCode::UNAUTHORIZED);
    readable_from(&userinfo, APP);
    assert!(header(&userinfo, "www-authenticate").is_some());

    // A request without `Origin`, as a server sends, is answered as before.
    let from_a_server = world.token(None).await;
    assert_eq!(from_a_server.status(), StatusCode::BAD_REQUEST);
    not_readable(&from_a_server);
}

#[tokio::test]
async fn a_preflight_is_answered_for_a_registered_origin_alone() {
    let world = world().await;
    for (path, methods) in [
        ("/oauth2/token", "POST"),
        ("/oauth2/revoke", "POST"),
        ("/oauth2/userinfo", "GET, POST"),
    ] {
        let allowed = world.preflight(path, APP, "POST").await;
        assert_eq!(allowed.status(), StatusCode::NO_CONTENT, "{path}");
        assert_eq!(header(&allowed, "access-control-allow-origin"), Some(APP));
        assert_eq!(
            header(&allowed, "access-control-allow-methods"),
            Some(methods)
        );
        assert_eq!(
            header(&allowed, "access-control-allow-headers"),
            Some("Authorization, Content-Type, DPoP")
        );
        assert_eq!(header(&allowed, "access-control-max-age"), Some("600"));
        assert_eq!(header(&allowed, "access-control-allow-credentials"), None);
        assert!(vary_on_origin(&allowed));

        let other = world.preflight(path, ELSEWHERE, "POST").await;
        assert_eq!(other.status(), StatusCode::NO_CONTENT, "{path}");
        not_readable(&other);
        assert!(vary_on_origin(&other));
    }
}

#[tokio::test]
async fn another_origin_gets_no_cross_origin_header() {
    let world = world().await;
    for origin in [
        ELSEWHERE,
        "null",
        // Written otherwise than a browser writes it, or another port.
        "https://APP.shop.example",
        "https://app.shop.example:443",
        "https://app.shop.example:8443",
        "http://app.shop.example",
        "http://localhost:5173",
    ] {
        let answer = world.token(Some(origin)).await;
        assert_eq!(answer.status(), StatusCode::BAD_REQUEST, "{origin}");
        not_readable(&answer);
        assert!(vary_on_origin(&answer), "{origin}");
    }
}

#[tokio::test]
async fn a_disabled_client_s_origins_stop_counting_at_once() {
    let world = world().await;
    readable_from(&world.token(Some(APP)).await, APP);
    world
        .admin(
            Method::POST,
            &format!("/clients/{}:disable", world.client),
            None,
        )
        .await;
    not_readable(&world.token(Some(APP)).await);
    not_readable(&world.preflight("/oauth2/userinfo", APP, "GET").await);
    world
        .admin(
            Method::POST,
            &format!("/clients/{}:enable", world.client),
            None,
        )
        .await;
    readable_from(&world.token(Some(APP)).await, APP);
    // An origin taken off the list stops counting too.
    world
        .admin(
            Method::PATCH,
            &format!("/clients/{}", world.client),
            Some(json!({ "allowed_origins": [DEVELOPMENT] })),
        )
        .await;
    not_readable(&world.token(Some(APP)).await);
    readable_from(&world.token(Some(DEVELOPMENT)).await, DEVELOPMENT);
}

#[tokio::test]
async fn discovery_and_the_key_set_stay_open_and_servers_endpoints_send_nothing() {
    let world = world().await;
    for path in ["/.well-known/openid-configuration", "/oauth2/jwks"] {
        let answer = Client::new()
            .get(world.address(path))
            .header("Origin", ELSEWHERE)
            .send()
            .await
            .expect("response");
        assert_eq!(answer.status(), StatusCode::OK, "{path}");
        assert_eq!(
            header(&answer, "access-control-allow-origin"),
            Some("*"),
            "{path}"
        );
    }
    // Endpoints that servers call answer a registered origin with nothing.
    for path in ["/oauth2/introspect", "/oauth2/par"] {
        let answer = Client::new()
            .post(world.address(path))
            .header("Origin", APP)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(form(&[
                ("client_id", world.client.as_str()),
                ("token", "x"),
            ]))
            .send()
            .await
            .expect("response");
        not_readable(&answer);
        let preflight = world.preflight(path, APP, "POST").await;
        assert_ne!(preflight.status(), StatusCode::NO_CONTENT, "{path}");
        not_readable(&preflight);
    }
}
