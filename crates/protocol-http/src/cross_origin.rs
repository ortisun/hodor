//! Calls from a browser on another origin: the cross-origin headers of the
//! token endpoint, the revocation endpoint and UserInfo, for the origins
//! the tenant's clients list, and the preflights that come before them.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Calls from a
//! browser on another origin", and Decision 0106. Whether an origin is
//! answered is the OAuth context's to say; this layer reads the headers
//! and writes them.

use axum::Router;
use axum::extract::{Request, State};
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use hodor_kernel::TenantContext;
use hodor_oauth::api::ApplicationService;

/// How long a browser may keep the answer to a preflight, in seconds.
pub const PREFLIGHT_MAX_AGE_SECONDS: u32 = 600;

/// The request headers a page may send to these endpoints.
const ALLOWED_HEADERS: &str = "Authorization, Content-Type, DPoP";

/// The answer headers a page may read besides the simple ones.
const EXPOSED_HEADERS: &str = "WWW-Authenticate, DPoP-Nonce";

/// The endpoints that answer a registered origin, by the last part of
/// their path, and the methods each takes.
const ENDPOINTS: [(&str, &str); 3] = [
    ("/token", "POST"),
    ("/revoke", "POST"),
    ("/userinfo", "GET, POST"),
];

/// What the layer needs: the use case that says whether an origin is
/// registered in a tenant.
#[derive(Clone)]
struct CrossOrigin {
    applications: ApplicationService,
}

/// Answers browsers on the origins the tenant's clients list at the token
/// endpoint, the revocation endpoint and UserInfo of `routes`, the routes
/// mounted under a tenant at `/oauth2`. Every other route of `routes` is
/// left as it is.
pub fn with_cross_origin(routes: Router, applications: ApplicationService) -> Router {
    routes.layer(middleware::from_fn_with_state(
        CrossOrigin { applications },
        answer_origins,
    ))
}

/// The methods of the endpoint at `path`, if it is one that answers
/// registered origins. The path is read with the prefix of the tenant and
/// of `/oauth2` or without them.
fn methods_of(path: &str) -> Option<&'static str> {
    ENDPOINTS.iter().find_map(|(endpoint, methods)| {
        path.strip_suffix(endpoint)
            .filter(|before| before.is_empty() || before.ends_with("/oauth2"))
            .map(|_| *methods)
    })
}

/// The `Origin` the browser sent, once and as text.
fn origin_of(headers: &HeaderMap) -> Option<String> {
    let mut values = headers.get_all(header::ORIGIN).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    first.to_str().ok().map(str::to_owned)
}

/// Whether a request is a preflight: `OPTIONS` that names the method to
/// come.
fn is_preflight(method: &Method, headers: &HeaderMap) -> bool {
    method == Method::OPTIONS && headers.contains_key(header::ACCESS_CONTROL_REQUEST_METHOD)
}

fn vary_on_origin(headers: &mut HeaderMap) {
    headers.append(header::VARY, HeaderValue::from_static("Origin"));
}

/// The answer to a preflight: the methods and headers allowed when the
/// origin is registered, nothing of them otherwise.
fn preflight(origin: Option<HeaderValue>, methods: &'static str) -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    let headers = response.headers_mut();
    if let Some(origin) = origin {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static(methods),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static(ALLOWED_HEADERS),
        );
        headers.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from(PREFLIGHT_MAX_AGE_SECONDS),
        );
    }
    vary_on_origin(headers);
    response
}

/// Adds the headers of a registered origin to an answer.
fn allow(response: &mut Response, origin: Option<HeaderValue>) {
    let headers = response.headers_mut();
    if let Some(origin) = origin {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        headers.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static(EXPOSED_HEADERS),
        );
    }
    vary_on_origin(headers);
}

async fn answer_origins(
    State(state): State<CrossOrigin>,
    request: Request,
    next: Next,
) -> Response {
    let Some(methods) = methods_of(request.uri().path()) else {
        return next.run(request).await;
    };
    // A request without `Origin`, as a server sends, is answered as it
    // always was, and costs nothing more.
    if !request.headers().contains_key(header::ORIGIN) {
        return next.run(request).await;
    }
    let registered = match (
        origin_of(request.headers()),
        request.extensions().get::<TenantContext>(),
    ) {
        (Some(origin), Some(tenant)) => {
            match state.applications.is_allowed_origin(tenant, &origin).await {
                Ok(true) => HeaderValue::from_str(&origin).ok(),
                Ok(false) => None,
                Err(error) => {
                    tracing::error!(%error, "whether an origin is registered could not be read");
                    None
                }
            }
        }
        _ => None,
    };
    if is_preflight(request.method(), request.headers()) {
        return preflight(registered, methods);
    }
    let mut response = next.run(request).await;
    allow(&mut response, registered);
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_three_endpoints_answer_origins() {
        assert_eq!(methods_of("/token"), Some("POST"));
        assert_eq!(methods_of("/revoke"), Some("POST"));
        assert_eq!(methods_of("/userinfo"), Some("GET, POST"));
        assert_eq!(methods_of("/tenants/acme/oauth2/token"), Some("POST"));
        assert_eq!(
            methods_of("/tenants/acme/oauth2/userinfo"),
            Some("GET, POST")
        );
        for other in [
            "/introspect",
            "/par",
            "/bc-authorize",
            "/register",
            "/authorize",
            "/tenants/acme/oauth2/introspect",
            "/tenants/acme/oauth2/jwks",
            "/register/token",
            "/tenants/acme/oauth2/token/x",
            "/tokens",
            "/xtoken",
        ] {
            assert_eq!(methods_of(other), None, "{other}");
        }
    }

    #[test]
    fn an_origin_sent_twice_is_no_origin() {
        let mut headers = HeaderMap::new();
        assert_eq!(origin_of(&headers), None);
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://app.example.com"),
        );
        assert_eq!(
            origin_of(&headers).as_deref(),
            Some("https://app.example.com")
        );
        headers.append(
            header::ORIGIN,
            HeaderValue::from_static("https://other.example.com"),
        );
        assert_eq!(origin_of(&headers), None);
    }

    #[test]
    fn a_preflight_of_a_registered_origin_names_the_methods_and_headers() {
        let response = preflight(
            Some(HeaderValue::from_static("https://app.example.com")),
            "GET, POST",
        );
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let headers = response.headers();
        assert_eq!(
            headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            "https://app.example.com"
        );
        assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_METHODS], "GET, POST");
        assert_eq!(
            headers[header::ACCESS_CONTROL_ALLOW_HEADERS],
            "Authorization, Content-Type, DPoP"
        );
        assert_eq!(headers[header::ACCESS_CONTROL_MAX_AGE], "600");
        assert_eq!(headers[header::VARY], "Origin");
        assert!(!headers.contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS));
    }

    #[test]
    fn a_preflight_of_another_origin_allows_nothing() {
        let response = preflight(None, "POST");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let headers = response.headers();
        for name in [
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            header::ACCESS_CONTROL_ALLOW_METHODS,
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            header::ACCESS_CONTROL_MAX_AGE,
        ] {
            assert!(!headers.contains_key(&name), "{name}");
        }
        assert_eq!(headers[header::VARY], "Origin");
    }

    #[test]
    fn an_answer_to_a_registered_origin_exposes_the_challenge_and_the_nonce() {
        let mut response = StatusCode::UNAUTHORIZED.into_response();
        response
            .headers_mut()
            .insert(header::VARY, HeaderValue::from_static("Accept"));
        allow(
            &mut response,
            Some(HeaderValue::from_static("https://app.example.com")),
        );
        let headers = response.headers();
        assert_eq!(
            headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            "https://app.example.com"
        );
        assert_eq!(
            headers[header::ACCESS_CONTROL_EXPOSE_HEADERS],
            "WWW-Authenticate, DPoP-Nonce"
        );
        let vary: Vec<_> = headers.get_all(header::VARY).iter().collect();
        assert_eq!(
            vary,
            ["Accept", "Origin"],
            "the answer's own `Vary` is kept"
        );
        assert!(!headers.contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS));

        let mut other = StatusCode::OK.into_response();
        allow(&mut other, None);
        assert!(
            !other
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        );
        assert_eq!(other.headers()[header::VARY], "Origin");
    }
}
