//! Limits on requests, through the router: a request past a bound is
//! answered `429` before any handler runs, in the endpoint's kind of
//! error, with `Retry-After` and the `RateLimit` headers; one tenant's
//! requests never count against another's. See
//! `docs/architecture/contexts/tenant.md`, "Limits on requests".

use axum::body::{Body, Bytes};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hodor_adapters_crypto::Sha256Digest;
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;
use hodor_kernel::{Actor, CorrelationId, DomainError, TenantContext, TenantId, Timestamp};
use hodor_protocol_http::{
    Limits, RequestLimiting, ResolvedTenant, TenantResolver, TenantStatus, TrustedProxies,
    public_router_limited,
};
use hodor_tenant::api::{Caller, CreateTenant, RequestLimitCeilings, RequestLimits, TenantService};
use hodor_tenant::testing::{InMemoryRequestLimiter, InMemoryTenants};
use http_body_util::BodyExt as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tower::ServiceExt as _;

/// Resolves `acme` and `globex`, and `ghost`, a tenant the limits do not
/// know, so that counting it fails.
struct Tenants {
    acme: TenantId,
    globex: TenantId,
}

#[async_trait::async_trait]
impl TenantResolver for Tenants {
    async fn resolve(&self, slug: &str) -> Result<Option<ResolvedTenant>, DomainError> {
        let tenant = match slug {
            "acme" => self.acme,
            "globex" => self.globex,
            "ghost" => TenantId::generate(),
            _ => return Ok(None),
        };
        Ok(Some(ResolvedTenant {
            context: TenantContext::assume(tenant),
            status: TenantStatus::Active,
        }))
    }
}

struct App {
    router: Router,
    /// How many requests reached a handler.
    handled: Arc<AtomicUsize>,
}

async fn create(tenants: &TenantService, slug: &str) -> TenantId {
    tenants
        .create(
            CreateTenant {
                slug: slug.to_owned(),
                display_name: slug.to_owned(),
                open_registration: false,
                system: false,
            },
            Caller {
                actor: Actor::System,
                correlation_id: CorrelationId::generate(),
            },
        )
        .await
        .expect("tenant")
        .id()
}

async fn app(ceilings: &str) -> App {
    let units = InMemoryUnitOfWorkFactory::default();
    let stored = InMemoryTenants::default();
    // Twenty seconds into a minute.
    let clock = Arc::new(FixedClock::at(
        Timestamp::from_unix_timestamp(1_800_000_020).expect("moment"),
    ));
    let tenants = TenantService::new(
        Arc::new(units.clone()),
        Arc::new(stored.clone()),
        Arc::new(stored.clone()),
        clock.clone(),
    );
    let acme = create(&tenants, "acme").await;
    let globex = create(&tenants, "globex").await;
    let limiting = RequestLimiting {
        limits: RequestLimits::new(
            Arc::new(units),
            Arc::new(stored),
            Arc::new(InMemoryRequestLimiter::default()),
            RequestLimitCeilings::parse(ceilings).expect("ceilings"),
            clock,
        ),
        digest: Arc::new(Sha256Digest),
    };
    let handled = Arc::new(AtomicUsize::new(0));
    let counted = handled.clone();
    // Each handler counts, and answers the body it was given, so that a
    // body read to find the client is seen to reach it whole.
    let handler = move |Extension(_): Extension<TenantContext>, body: Bytes| {
        let counted = counted.clone();
        async move {
            counted.fetch_add(1, Ordering::SeqCst);
            body
        }
    };
    let tenant_routes = Router::new()
        .route("/oauth2/token", post(handler.clone()))
        .route("/oauth2/authorize", get(handler.clone()))
        .route("/oauth2/userinfo", get(handler.clone()))
        .route("/interaction/sign-in", post(handler.clone()))
        .route(
            "/interaction/sign-in/providers/{alias}",
            post(handler.clone()),
        )
        .route("/api/v1/authorization/evaluate", post(handler));
    let router = public_router_limited(
        Arc::new(Tenants { acme, globex }),
        tenant_routes,
        Router::new(),
        Limits::default(),
        TrustedProxies::none(),
        limiting,
    );
    App { router, handled }
}

fn from(address: &str, request: axum::http::request::Builder, body: Body) -> Request<Body> {
    let mut request = request.body(body).expect("request");
    let peer = SocketAddr::new(address.parse().expect("address"), 4000);
    request.extensions_mut().insert(ConnectInfo(peer));
    request
}

fn token_request(slug: &str, address: &str, form: &'static str) -> Request<Body> {
    from(
        address,
        Request::post(format!("/tenants/{slug}/oauth2/token"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded"),
        Body::from(form),
    )
}

async fn send(app: &App, request: Request<Body>) -> Response {
    app.router.clone().oneshot(request).await.expect("answer")
}

fn header_of<'a>(response: &'a Response, name: &str) -> Option<&'a str> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
}

async fn json(response: Response) -> serde_json::Value {
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("json")
}

#[tokio::test]
async fn a_request_past_a_bound_is_answered_429_and_reaches_no_handler() {
    let app = app("token.address=3").await;
    for left in [2, 1, 0] {
        let response = send(&app, token_request("acme", "203.0.113.1", "client_id=app")).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            header_of(&response, "ratelimit"),
            Some(format!("\"address\";r={left};t=40").as_str())
        );
        assert_eq!(
            header_of(&response, "ratelimit-policy"),
            Some("\"address\";q=3;w=60, \"client\";q=3000;w=60, \"tenant\";q=30000;w=60")
        );
    }
    let response = send(&app, token_request("acme", "203.0.113.1", "client_id=app")).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(header_of(&response, "retry-after"), Some("40"));
    assert_eq!(
        header_of(&response, "ratelimit"),
        Some("\"address\";r=0;t=40")
    );
    assert_eq!(
        header_of(&response, "ratelimit-policy"),
        Some("\"address\";q=3;w=60")
    );
    assert_eq!(header_of(&response, "cache-control"), Some("no-store"));
    let body = json(response).await;
    assert_eq!(body["error"], "temporarily_unavailable");
    assert_eq!(
        app.handled.load(Ordering::SeqCst),
        3,
        "the fourth did nothing"
    );

    // Another address is still answered.
    let response = send(&app, token_request("acme", "203.0.113.2", "client_id=app")).await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn one_tenant_s_requests_never_count_against_another() {
    let app = app("token.tenant=2").await;
    for _ in 0..2 {
        let response = send(&app, token_request("acme", "203.0.113.1", "client_id=app")).await;
        assert_eq!(response.status(), StatusCode::OK);
    }
    let refused = send(
        &app,
        token_request("acme", "203.0.113.9", "client_id=other"),
    )
    .await;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        header_of(&refused, "ratelimit"),
        Some("\"tenant\";r=0;t=40")
    );

    // The same client and address in another tenant start from nothing.
    let response = send(
        &app,
        token_request("globex", "203.0.113.1", "client_id=app"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header_of(&response, "ratelimit"),
        Some("\"tenant\";r=1;t=40")
    );
}

#[tokio::test]
async fn the_client_is_the_one_the_request_names_and_its_body_reaches_the_handler() {
    let app = app("token.client=1").await;
    let basic = format!("Basic {}", STANDARD.encode("app:secret"));
    let first = from(
        "203.0.113.1",
        Request::post("/tenants/acme/oauth2/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::AUTHORIZATION, &basic),
        Body::from("grant_type=client_credentials"),
    );
    let response = send(&app, first).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    assert_eq!(&body[..], b"grant_type=client_credentials");

    // The same client named in the form, from elsewhere: past its bound.
    let refused = send(&app, token_request("acme", "203.0.113.7", "client_id=app")).await;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        header_of(&refused, "ratelimit"),
        Some("\"client\";r=0;t=40")
    );

    // Another client is not.
    let response = send(
        &app,
        token_request("acme", "203.0.113.7", "client_id=other"),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);

    // At the authorization endpoint, the client of the query.
    let app = app_with_authorization().await;
    for expected in [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS] {
        let response = send(
            &app,
            from(
                "198.51.100.4",
                Request::get("/tenants/acme/oauth2/authorize?client_id=web&response_type=code"),
                Body::empty(),
            ),
        )
        .await;
        assert_eq!(response.status(), expected);
        if expected == StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(
                header_of(&response, "content-type"),
                Some("application/problem+json")
            );
            let body = json(response).await;
            assert_eq!(body["code"], "request.too_many_requests");
        }
    }
}

async fn app_with_authorization() -> App {
    app("authorization.client=1").await
}

#[tokio::test]
async fn the_interaction_interface_and_its_providers_are_limited_per_address() {
    let app = app("interaction.address=1,identity_provider.address=1").await;
    let start = || {
        from(
            "2001:db8:1:2::10",
            Request::post("/tenants/acme/interaction/sign-in"),
            Body::empty(),
        )
    };
    assert_eq!(send(&app, start()).await.status(), StatusCode::OK);
    // Another address of the same IPv6 network of 64 bits is the same.
    let neighbour = from(
        "2001:db8:1:2::99",
        Request::post("/tenants/acme/interaction/sign-in"),
        Body::empty(),
    );
    let refused = send(&app, neighbour).await;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(json(refused).await["code"], "request.too_many_requests");

    // Choosing a provider is counted apart.
    let choose = || {
        from(
            "2001:db8:1:2::10",
            Request::post("/tenants/acme/interaction/sign-in/providers/github"),
            Body::empty(),
        )
    };
    assert_eq!(send(&app, choose()).await.status(), StatusCode::OK);
    assert_eq!(
        send(&app, choose()).await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn the_authorization_api_is_limited_per_address() {
    let app = app("authorization_api.address=1").await;
    let evaluate = || {
        from(
            "192.0.2.8",
            Request::post("/tenants/acme/api/v1/authorization/evaluate"),
            Body::empty(),
        )
    };
    assert_eq!(send(&app, evaluate()).await.status(), StatusCode::OK);
    let refused = send(&app, evaluate()).await;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(header_of(&refused, "retry-after"), Some("40"));
}

#[tokio::test]
async fn a_request_of_no_limited_endpoint_is_not_counted() {
    let app = app("").await;
    let response = send(
        &app,
        from(
            "192.0.2.8",
            Request::get("/tenants/acme/oauth2/userinfo"),
            Body::empty(),
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(header_of(&response, "ratelimit"), None);
    assert_eq!(header_of(&response, "ratelimit-policy"), None);
}

#[tokio::test]
async fn a_request_that_cannot_be_counted_goes_on() {
    let app = app("token.tenant=1").await;
    for _ in 0..3 {
        let response = send(&app, token_request("ghost", "203.0.113.1", "client_id=app")).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(header_of(&response, "ratelimit"), None);
    }
    assert_eq!(app.handled.load(Ordering::SeqCst), 3);
}
