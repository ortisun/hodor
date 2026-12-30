//! Assembly of the public router and the serving loop.

use crate::client_address::TrustedProxies;
use crate::problem::Problem;
use crate::request::request_context;
use crate::request_limits::{RequestLimiting, limit_requests};
use crate::tenant::{TenantResolver, resolve_tenant, route_by_host};
use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tower::Layer as _;
use tower_http::timeout::TimeoutLayer;

/// Limits applied to every request on the public listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Largest accepted request body, in bytes.
    pub max_body_bytes: usize,
    /// Largest accepted body of the one request that carries a SAML
    /// response, which a SAML identity provider posts to an assertion
    /// consumer address. Form encoding writes some characters of base64
    /// and its line breaks three times longer, so the body may be larger
    /// than the response it holds.
    pub max_saml_response_bytes: usize,
    /// Largest accepted body of a report an Open Policy Agent instance
    /// posts, its status or its decisions, which may name many bundles or
    /// hold many decisions.
    pub max_policy_agent_report_bytes: usize,
    /// Largest accepted body of a SCIM bulk request. Twice the bound the
    /// SCIM server answers itself, with its own error, so that a body a
    /// little past that bound is refused as SCIM says.
    pub max_scim_bulk_bytes: usize,
    /// Largest accepted body of a request that sets a logo, the tenant's
    /// or an organization's, whose body is the PNG file itself
    /// (Decision 0129).
    pub max_logo_bytes: usize,
    /// Longest time a request may take before it is answered with 408.
    pub request_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_body_bytes: 64 * 1024,
            max_saml_response_bytes: 2 * hodor_federation::api::MAX_SAML_POSTED_BYTES,
            max_policy_agent_report_bytes: 1024 * 1024,
            max_scim_bulk_bytes: 2 * hodor_provisioning::api::MAX_BULK_BYTES,
            max_logo_bytes: hodor_tenant::api::LARGEST_LOGO_BYTES,
            request_timeout: Duration::from_secs(30),
        }
    }
}

async fn route_not_found() -> impl IntoResponse {
    Problem::new(
        StatusCode::NOT_FOUND,
        "route.not_found",
        "the requested resource does not exist",
    )
}

/// Builds the router for the public listener.
///
/// `tenant_routes` are mounted under `/tenants/{slug}` and run with the resolved
/// tenant's `TenantContext` as a request extension. On a tenant's own host
/// they are answered at the root, without the prefix. `site_routes` are
/// mounted at the root and belong to no tenant: they must serve nothing
/// that differs from one tenant to another.
pub fn public_router(
    resolver: Arc<dyn TenantResolver>,
    tenant_routes: Router,
    site_routes: Router,
    limits: Limits,
) -> Router {
    public_router_behind(
        resolver,
        tenant_routes,
        site_routes,
        limits,
        TrustedProxies::none(),
    )
}

/// Builds the router for the public listener, as [`public_router`] does,
/// reading the client address that `proxies` forward.
pub fn public_router_behind(
    resolver: Arc<dyn TenantResolver>,
    tenant_routes: Router,
    site_routes: Router,
    limits: Limits,
    proxies: TrustedProxies,
) -> Router {
    assemble(resolver, tenant_routes, site_routes, limits, proxies, None)
}

/// Builds the router for the public listener, as [`public_router_behind`]
/// does, counting every request of a limited endpoint against the limits
/// on requests once its tenant is resolved and before any handler runs
/// (`docs/architecture/contexts/tenant.md`, "Limits on requests").
pub fn public_router_limited(
    resolver: Arc<dyn TenantResolver>,
    tenant_routes: Router,
    site_routes: Router,
    limits: Limits,
    proxies: TrustedProxies,
    limiting: RequestLimiting,
) -> Router {
    assemble(
        resolver,
        tenant_routes,
        site_routes,
        limits,
        proxies,
        Some(limiting),
    )
}

fn assemble(
    resolver: Arc<dyn TenantResolver>,
    tenant_routes: Router,
    site_routes: Router,
    limits: Limits,
    proxies: TrustedProxies,
    limiting: Option<RequestLimiting>,
) -> Router {
    let mut tenant_routes = tenant_routes.fallback(route_not_found);
    if let Some(limiting) = limiting {
        // Inside the tenant's resolution, which comes first.
        tenant_routes = tenant_routes.layer(middleware::from_fn_with_state(
            Arc::new(limiting),
            limit_requests,
        ));
    }
    let tenant_routes = tenant_routes.layer(middleware::from_fn_with_state(
        resolver.clone(),
        resolve_tenant,
    ));

    let routed = Router::new()
        .nest("/tenants/{tenant}", tenant_routes)
        .merge(site_routes)
        .fallback(route_not_found)
        .layer(DefaultBodyLimit::max(
            limits
                .max_body_bytes
                .max(limits.max_saml_response_bytes)
                .max(limits.max_policy_agent_report_bytes)
                .max(limits.max_scim_bulk_bytes)
                .max(limits.max_logo_bytes),
        ))
        .layer(middleware::from_fn_with_state(limits, limit_bodies));
    // Before routing: a request on a tenant's own host is given to the
    // router under the tenant's prefix, which a layer of the router itself
    // would be too late to do.
    let by_host = middleware::from_fn_with_state(resolver, route_by_host).layer(routed);

    Router::new()
        .fallback_service(by_host)
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            limits.request_timeout,
        ))
        // Outermost, so that every response, including those produced by
        // the layers above, carries the request identifier and security headers.
        .layer(middleware::from_fn_with_state(
            Arc::new(proxies),
            request_context,
        ))
}

/// Whether a request posts a SAML response to an assertion consumer
/// address: `POST /tenants/{slug}/interaction/sign-in/providers/{alias}/saml`.
fn posts_a_saml_response(request: &Request) -> bool {
    let path = request.uri().path();
    request.method() == Method::POST
        && path.starts_with("/tenants/")
        && path.ends_with("/saml")
        && path.contains("/interaction/sign-in/providers/")
}

/// Whether a request posts an Open Policy Agent instance's report:
/// `POST /opa/status` or `POST /opa/logs`.
fn posts_a_policy_agent_report(request: &Request) -> bool {
    let path = request.uri().path();
    request.method() == Method::POST && (path == "/opa/status" || path == "/opa/logs")
}

/// Whether a request posts a SCIM bulk request:
/// `POST /tenants/{slug}/scim/v2/Bulk`.
fn posts_a_scim_bulk_request(request: &Request) -> bool {
    let path = request.uri().path();
    request.method() == Method::POST
        && path.starts_with("/tenants/")
        && path.ends_with("/scim/v2/Bulk")
}

/// Refuses a body larger than the limit of its request, whether it says
/// its length or not: `max_body_bytes` for every request, the larger
/// `max_saml_response_bytes` for a posted SAML response only, and
/// `max_policy_agent_report_bytes` for an instance's report only, and
/// `max_logo_bytes` for a logo only.
async fn limit_bodies(State(limits): State<Limits>, request: Request, next: Next) -> Response {
    let largest = if posts_a_saml_response(&request) {
        limits.max_saml_response_bytes
    } else if posts_a_policy_agent_report(&request) {
        limits.max_policy_agent_report_bytes
    } else if posts_a_scim_bulk_request(&request) {
        limits.max_scim_bulk_bytes
    } else if sets_a_logo(&request) {
        limits.max_logo_bytes
    } else {
        limits.max_body_bytes
    };
    let declared = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok());
    if declared.is_some_and(|length| length > largest) {
        return Problem::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request.body_too_large",
            "the request body is larger than this server accepts",
        )
        .into_response();
    }
    let (parts, body) = request.into_parts();
    let body = Body::new(http_body_util::Limited::new(body, largest));
    next.run(Request::from_parts(parts, body)).await
}

/// Serves `router` until `shutdown` resolves, then stops accepting
/// connections and waits for in-flight requests to finish.
///
/// # Errors
///
/// Returns an error if the listener fails.
pub async fn serve<F>(listener: TcpListener, router: Router, shutdown: F) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    // The connection's address is made available to handlers, which use it
    // to record where a sign-in comes from and to limit attempts.
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
}

/// Whether a request sets a logo through the administration or the
/// console interface: `PUT /tenants/{slug}/api/v1/administration/branding/logo`,
/// `PUT /tenants/{slug}/api/v1/administration/organizations/{organization_id}/logo`, and
/// the same under `/tenants/{slug}/console/api`.
fn sets_a_logo(request: &Request) -> bool {
    let path = request.uri().path();
    let Some(within) = path
        .strip_prefix("/tenants/")
        .and_then(|rest| rest.split_once('/').map(|(_, within)| within))
    else {
        return false;
    };
    let Some(operation) = within
        .strip_prefix("api/v1/administration/")
        .or_else(|| within.strip_prefix("console/api/"))
    else {
        return false;
    };
    request.method() == Method::PUT
        && (operation == "branding/logo"
            || operation
                .strip_prefix("organizations/")
                .and_then(|rest| rest.strip_suffix("/logo"))
                .is_some_and(|organization| {
                    !organization.is_empty() && !organization.contains('/')
                }))
}
