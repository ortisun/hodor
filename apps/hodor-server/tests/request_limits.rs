//! Limits on requests at the real server binary, against a real database:
//! a client that keeps asking with a wrong secret is answered `429` past
//! its bound, another tenant is still answered, a tenant's own bound
//! applies, a bad setting stops the server, and two servers of one
//! installation count together. See `docs/architecture/contexts/tenant.md`,
//! "Limits on requests".

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{PgTenantDirectory, PgTenantRepository};
use hodor_kernel::{Caller, SystemClock, TenantContext};
use hodor_tenant::api::{
    Bound, CreateTenant, LimitedEndpoint, RequestLimit, RequestLimitPolicy, TenantService,
};
use reqwest::StatusCode;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod support;
use support::{Server, start_server_with};

/// A root key for tests only, written here in the clear: without keys, the
/// token endpoint is not served.
const ROOT_KEY: &str = "test:gV8TjmTiZoYOlhsN4OdTTiWMwWa1t/o5RPNGCdbBNro=";

fn tenants(database: &TestDatabase) -> TenantService {
    TenantService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgTenantRepository),
        Arc::new(PgTenantDirectory::new(database.app().clone())),
        Arc::new(SystemClock),
    )
}

async fn tenant(database: &TestDatabase, slug: &str) -> TenantContext {
    let created = tenants(database)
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
    TenantContext::assume(created.id())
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

/// Asks for a token with a secret that is wrong, as a client that guesses
/// does.
async fn guess(server: &Server, slug: &str) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{}/tenants/{slug}/oauth2/token", server.base))
        .basic_auth("guessed-client", Some("wrong secret"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body("grant_type=client_credentials")
        .send()
        .await
        .expect("answer")
}

fn header(response: &reqwest::Response, name: &str) -> Option<String> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

#[tokio::test]
async fn a_client_that_keeps_guessing_is_answered_429_and_another_tenant_is_not() {
    let database = TestDatabase::start().await;
    tenant(&database, "acme").await;
    tenant(&database, "globex").await;
    let server = start_server_with(
        &database,
        &[
            ("HODOR_SECRET_KEYS", ROOT_KEY),
            ("HODOR_REQUEST_LIMITS", "token.client=3"),
        ],
    )
    .await;
    within_one_window().await;

    for left in (0..3).rev() {
        let response = guess(&server, "acme").await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let limit = header(&response, "ratelimit").expect("RateLimit");
        assert!(
            limit.starts_with(&format!("\"client\";r={left};t=")),
            "{limit}"
        );
    }
    let refused = guess(&server, "acme").await;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry_after: u32 = header(&refused, "retry-after")
        .expect("Retry-After")
        .parse()
        .expect("seconds");
    assert!((1..=60).contains(&retry_after));
    assert_eq!(
        header(&refused, "ratelimit-policy").as_deref(),
        Some("\"address\";q=600;w=60, \"client\";q=3;w=60")
    );
    assert_eq!(
        header(&refused, "ratelimit"),
        Some(format!("\"client\";r=0;t={retry_after}"))
    );
    let body: serde_json::Value = refused.json().await.expect("JSON");
    assert_eq!(body["error"], "temporarily_unavailable");

    // The same client name in another tenant is another client.
    let response = guess(&server, "globex").await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // The first refusal was recorded, in Acme only.
    let recorded: Vec<(String,)> = sqlx::query_as(
        "SELECT t.slug FROM platform.outbox o JOIN tenant.tenant t ON t.id = o.tenant_id
          WHERE o.event_type = 'tenant.request_limit_reached'",
    )
    .fetch_all(database.owner())
    .await
    .expect("events");
    assert_eq!(recorded, [("acme".to_owned(),)]);
}

#[tokio::test]
async fn a_tenant_s_own_bound_applies_below_the_ceiling() {
    let database = TestDatabase::start().await;
    let acme = tenant(&database, "acme").await;
    let service = tenants(&database);
    let found = service.get(&acme).await.expect("tenant");
    let mut settings = found.snapshot().settings.clone();
    settings.request_limits = RequestLimitPolicy::new(vec![RequestLimit {
        endpoint: LimitedEndpoint::Token,
        bound: Bound::Address,
        per_minute: 2,
    }]);
    service
        .change_settings(&acme, settings, Caller::system())
        .await
        .expect("changed");
    let server = start_server_with(&database, &[("HODOR_SECRET_KEYS", ROOT_KEY)]).await;
    within_one_window().await;

    for _ in 0..2 {
        assert_eq!(
            guess(&server, "acme").await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let refused = guess(&server, "acme").await;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(
        header(&refused, "ratelimit").is_some_and(|value| value.starts_with("\"address\";r=0;"))
    );
}

#[tokio::test]
async fn two_servers_of_one_installation_count_together() {
    let database = TestDatabase::start().await;
    tenant(&database, "acme").await;
    let settings = [
        ("HODOR_SECRET_KEYS", ROOT_KEY),
        ("HODOR_REQUEST_LIMITS", "token.client=4"),
    ];
    let first = start_server_with(&database, &settings).await;
    let second = start_server_with(&database, &settings).await;
    within_one_window().await;

    for server in [&first, &second, &first, &second] {
        assert_eq!(
            guess(server, "acme").await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    for server in [&first, &second] {
        assert_eq!(
            guess(server, "acme").await.status(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }
}

#[tokio::test]
async fn a_ceiling_that_cannot_be_read_stops_the_server() {
    let database = TestDatabase::start().await;
    let output = Command::new(env!("CARGO_BIN_EXE_hodor-server"))
        .env("HODOR_DATABASE_URL", database.app_url())
        .env("HODOR_LISTEN_ADDR", "127.0.0.1:0")
        .env("HODOR_OPS_ADDR", "127.0.0.1:0")
        .env("HODOR_REQUEST_LIMITS", "userinfo.address=10")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("the server ran");
    assert!(!output.status.success());
    let written = String::from_utf8_lossy(&output.stderr);
    assert!(
        written.contains("request-limits") && written.contains("not a limited endpoint"),
        "{written}"
    );
}
