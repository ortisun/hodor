//! Limits on requests: which limited endpoint a request is for, what it
//! names, and the answer when it is past a bound.
//!
//! Specified in `docs/architecture/contexts/tenant.md`, "Limits on
//! requests", and Decision 0105. The tenant context counts; this layer
//! runs before any handler, so that a refused request does nothing.

use crate::problem::Problem;
use crate::request::ClientAddress;
use axum::body::{Body, Bytes};
use axum::extract::{OriginalUri, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hodor_kernel::{CorrelationId, Digest, TenantContext};
use hodor_tenant::api::{
    Admission, LimitedEndpoint, LimitedRequest, RequestLimits, WINDOW_SECONDS,
};
use opentelemetry::KeyValue;
use opentelemetry::metrics::Counter;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

/// What the layer needs: the use case that counts, and a digest for the
/// keys.
#[derive(Clone)]
pub struct RequestLimiting {
    /// Counts a request against the bounds in force.
    pub limits: RequestLimits,
    /// Makes the keys of the counters: SHA-256 of the client's identifier
    /// and of the address.
    pub digest: Arc<dyn Digest>,
}

impl std::fmt::Debug for RequestLimiting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestLimiting").finish_non_exhaustive()
    }
}

const RATE_LIMIT: &str = "ratelimit";
const RATE_LIMIT_POLICY: &str = "ratelimit-policy";
const TOO_MANY: &str = "too many requests; try again after the seconds Retry-After gives";

/// Counts the requests refused, by limited endpoint and bound.
fn refused_requests() -> &'static Counter<u64> {
    static COUNTER: OnceLock<Counter<u64>> = OnceLock::new();
    COUNTER.get_or_init(|| {
        opentelemetry::global::meter("hodor.server")
            .u64_counter("hodor.http.request_limit.refused")
            .with_description("Requests refused by a limit on requests, by endpoint and bound")
            .build()
    })
}

/// Counts the requests let through because they could not be counted.
fn uncounted_requests() -> &'static Counter<u64> {
    static COUNTER: OnceLock<Counter<u64>> = OnceLock::new();
    COUNTER.get_or_init(|| {
        opentelemetry::global::meter("hodor.server")
            .u64_counter("hodor.http.request_limit.unavailable")
            .with_description(
                "Requests let through because the counters of limits on requests could not be \
                 reached, by endpoint",
            )
            .build()
    })
}

/// The path of a request inside its tenant: `/oauth2/token` for
/// `/t/acme/oauth2/token`.
fn path_in_tenant(request: &Request) -> String {
    let path = request
        .extensions()
        .get::<OriginalUri>()
        .map_or_else(|| request.uri().path(), |original| original.0.path());
    let mut segments = path.splitn(4, '/');
    match (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) {
        (Some(""), Some("t"), Some(_), Some(rest)) => format!("/{rest}"),
        (Some(""), Some("t"), Some(_), None) => "/".to_owned(),
        _ => path.to_owned(),
    }
}

/// The limited endpoint of a request, from its method and its path inside
/// the tenant.
pub(crate) fn endpoint_of(method: &Method, path: &str) -> Option<LimitedEndpoint> {
    let post = method == Method::POST;
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match segments.as_slice() {
        ["oauth2", "token"] if post => Some(LimitedEndpoint::Token),
        ["oauth2", "par"] if post => Some(LimitedEndpoint::PushedRequest),
        ["oauth2", "bc-authorize"] if post => Some(LimitedEndpoint::BackchannelAuthentication),
        ["oauth2", "device-authorization"] if post => Some(LimitedEndpoint::DeviceAuthorization),
        ["oauth2", "revoke"] if post => Some(LimitedEndpoint::Revocation),
        ["oauth2", "introspect"] if post => Some(LimitedEndpoint::Introspection),
        ["oauth2", "authorize"] if post || method == Method::GET => {
            Some(LimitedEndpoint::Authorization)
        }
        ["oauth2", "register"] | ["oauth2", "register", _] => Some(LimitedEndpoint::Registration),
        ["api", "v1", "authorization", ..] => Some(LimitedEndpoint::AuthorizationApi),
        ["interaction", "sign-in", "providers", _] if post => {
            Some(LimitedEndpoint::IdentityProvider)
        }
        ["interaction", "device"] | ["interaction", "device", "answer"] if post => {
            Some(LimitedEndpoint::DeviceVerification)
        }
        ["interaction", ..] => Some(LimitedEndpoint::Interaction),
        _ => None,
    }
}

/// Whether the endpoint answers the JSON of OAuth rather than a problem
/// document.
const fn answers_oauth_errors(endpoint: LimitedEndpoint) -> bool {
    matches!(
        endpoint,
        LimitedEndpoint::Token
            | LimitedEndpoint::PushedRequest
            | LimitedEndpoint::BackchannelAuthentication
            | LimitedEndpoint::DeviceAuthorization
            | LimitedEndpoint::Revocation
            | LimitedEndpoint::Introspection
            | LimitedEndpoint::Registration
    )
}

/// The address counted: an IPv4 address as it is, an IPv6 one by its
/// network of 64 bits, which one host usually holds whole.
pub(crate) fn counted_address(address: IpAddr) -> String {
    match address.to_canonical() {
        IpAddr::V4(address) => address.to_string(),
        IpAddr::V6(address) => {
            let segments = address.segments();
            format!(
                "{:x}:{:x}:{:x}:{:x}::/64",
                segments[0], segments[1], segments[2], segments[3]
            )
        }
    }
}

/// Undoes the form encoding of a value: `+` is a space and `%XX` a byte.
fn form_decoded(part: &str) -> Option<String> {
    form_urlencoded::parse(format!("v={part}").as_bytes())
        .next()
        .map(|(_, value)| value.into_owned())
}

/// The user of `Authorization: Basic`, if the request carries one.
fn basic_user(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, encoded) = value.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let pair = String::from_utf8(STANDARD.decode(encoded.trim()).ok()?).ok()?;
    let (user, _) = pair.split_once(':')?;
    form_decoded(user)
}

/// The `sub` of a client assertion, read without checking anything: it is
/// only counted.
fn assertion_subject(assertion: &str) -> Option<String> {
    let payload = assertion.split('.').nth(1)?;
    let claims: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    claims.get("sub")?.as_str().map(str::to_owned)
}

/// The client a form or a query names: `client_id`, else the `sub` of a
/// `client_assertion`.
fn client_of_form(form: &[u8]) -> Option<String> {
    let mut assertion = None;
    for (name, value) in form_urlencoded::parse(form) {
        match name.as_ref() {
            "client_id" => return Some(value.into_owned()),
            "client_assertion" if assertion.is_none() => assertion = Some(value.into_owned()),
            _ => {}
        }
    }
    assertion.as_deref().and_then(assertion_subject)
}

fn is_form(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|kind| {
            kind.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
}

/// The client a request names, and the request to pass on, its body read
/// back in when it had to be read.
async fn client_named(
    endpoint: LimitedEndpoint,
    path: &str,
    request: Request,
) -> Result<(Option<String>, Request), Box<Response>> {
    if !endpoint.counts_clients() {
        return Ok((None, request));
    }
    if endpoint == LimitedEndpoint::Registration {
        let client = path
            .strip_prefix("/oauth2/register/")
            .filter(|client| !client.is_empty())
            .and_then(form_decoded);
        return Ok((client, request));
    }
    if let Some(user) = basic_user(request.headers()) {
        return Ok((Some(user), request));
    }
    if let Some(query) = request.uri().query()
        && let Some(client) = client_of_form(query.as_bytes())
    {
        return Ok((Some(client), request));
    }
    if request.method() != Method::POST || !is_form(request.headers()) {
        return Ok((None, request));
    }
    // The body is already bounded by the server's limit of bodies.
    let (parts, body) = request.into_parts();
    let bytes: Bytes = match axum::body::to_bytes(body, usize::MAX).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return Err(Box::new(
                Problem::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request.body_too_large",
                    "the request body is larger than this server accepts",
                )
                .into_response(),
            ));
        }
    };
    let client = client_of_form(&bytes);
    Ok((client, Request::from_parts(parts, Body::from(bytes))))
}

/// `RateLimit-Policy`: every bound counted.
fn policy_header(admission: &Admission) -> Option<HeaderValue> {
    let policies: Vec<String> = admission
        .counted
        .iter()
        .map(|counted| {
            format!(
                "\"{}\";q={};w={WINDOW_SECONDS}",
                counted.bound, counted.per_minute
            )
        })
        .collect();
    HeaderValue::from_str(&policies.join(", ")).ok()
}

/// `RateLimit`: the bound that refused, or the one with the fewest left.
fn limit_header(admission: &Admission) -> Option<HeaderValue> {
    let tightest = admission.tightest()?;
    HeaderValue::from_str(&format!(
        "\"{}\";r={};t={}",
        tightest.bound,
        tightest.left(),
        admission.seconds_left
    ))
    .ok()
}

fn with_headers(mut response: Response, admission: &Admission) -> Response {
    let headers = response.headers_mut();
    if let Some(value) = policy_header(admission) {
        headers.insert(RATE_LIMIT_POLICY, value);
    }
    if let Some(value) = limit_header(admission) {
        headers.insert(RATE_LIMIT, value);
    }
    response
}

#[derive(serde::Serialize)]
struct OauthError {
    error: &'static str,
    error_description: &'static str,
}

/// The answer to a request past a bound, in the endpoint's kind of error.
fn refusal(endpoint: LimitedEndpoint, admission: &Admission) -> Response {
    let mut response = if answers_oauth_errors(endpoint) {
        let mut response = (
            StatusCode::TOO_MANY_REQUESTS,
            axum::Json(OauthError {
                error: "temporarily_unavailable",
                error_description: TOO_MANY,
            }),
        )
            .into_response();
        let headers = response.headers_mut();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
        response
    } else {
        Problem::new(
            StatusCode::TOO_MANY_REQUESTS,
            "request.too_many_requests",
            TOO_MANY,
        )
        .into_response()
    };
    response.headers_mut().insert(
        header::RETRY_AFTER,
        HeaderValue::from(admission.seconds_left),
    );
    with_headers(response, admission)
}

/// The layer of every route under `/t/{slug}`: counts a request of a
/// limited endpoint, after the tenant is resolved and before any handler.
pub(crate) async fn limit_requests(
    State(limiting): State<Arc<RequestLimiting>>,
    request: Request,
    next: Next,
) -> Response {
    let path = path_in_tenant(&request);
    let Some(endpoint) = endpoint_of(request.method(), &path) else {
        return next.run(request).await;
    };
    let Some(tenant) = request.extensions().get::<TenantContext>().cloned() else {
        return next.run(request).await;
    };
    let correlation_id = request
        .extensions()
        .get::<CorrelationId>()
        .copied()
        .unwrap_or_else(CorrelationId::generate);
    let address_key = request
        .extensions()
        .get::<ClientAddress>()
        .and_then(|ClientAddress(address)| *address)
        .map(|address| limiting.digest.sha256(counted_address(address).as_bytes()));
    let (client_id, request) = match client_named(endpoint, &path, request).await {
        Ok(named) => named,
        Err(refused) => return *refused,
    };
    let counted = LimitedRequest {
        endpoint,
        client_id: client_id.as_deref(),
        client_key: client_id
            .as_deref()
            .map(|client| limiting.digest.sha256(client.as_bytes())),
        address_key,
        correlation_id,
    };
    match limiting.limits.admit(&tenant, &counted).await {
        Ok(admission) => {
            if let Some(refused_by) = admission.refused_by() {
                refused_requests().add(
                    1,
                    &[
                        KeyValue::new("endpoint", endpoint.as_str()),
                        KeyValue::new("bound", refused_by.bound.as_str()),
                    ],
                );
                tracing::info!(
                    endpoint = endpoint.as_str(),
                    bound = refused_by.bound.as_str(),
                    "a request past a limit on requests was refused"
                );
                return refusal(endpoint, &admission);
            }
            with_headers(next.run(request).await, &admission)
        }
        Err(error) => {
            uncounted_requests().add(1, &[KeyValue::new("endpoint", endpoint.as_str())]);
            tracing::error!(
                %error,
                endpoint = endpoint.as_str(),
                "a request could not be counted against the limits on requests; it goes on"
            );
            next.run(request).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_limited_endpoint_is_found_by_its_method_and_path() {
        let post = Method::POST;
        let get = Method::GET;
        for (method, path, expected) in [
            (&post, "/oauth2/token", Some(LimitedEndpoint::Token)),
            (&get, "/oauth2/token", None),
            (&post, "/oauth2/par", Some(LimitedEndpoint::PushedRequest)),
            (
                &post,
                "/oauth2/bc-authorize",
                Some(LimitedEndpoint::BackchannelAuthentication),
            ),
            (
                &post,
                "/oauth2/device-authorization",
                Some(LimitedEndpoint::DeviceAuthorization),
            ),
            (&get, "/oauth2/device-authorization", None),
            (
                &post,
                "/interaction/device",
                Some(LimitedEndpoint::DeviceVerification),
            ),
            (
                &post,
                "/interaction/device/answer",
                Some(LimitedEndpoint::DeviceVerification),
            ),
            (&post, "/oauth2/revoke", Some(LimitedEndpoint::Revocation)),
            (
                &post,
                "/oauth2/introspect",
                Some(LimitedEndpoint::Introspection),
            ),
            (
                &get,
                "/oauth2/authorize",
                Some(LimitedEndpoint::Authorization),
            ),
            (
                &post,
                "/oauth2/authorize",
                Some(LimitedEndpoint::Authorization),
            ),
            (&get, "/oauth2/authorize/resume", None),
            (
                &post,
                "/oauth2/register",
                Some(LimitedEndpoint::Registration),
            ),
            (
                &Method::PUT,
                "/oauth2/register/abc",
                Some(LimitedEndpoint::Registration),
            ),
            (&get, "/oauth2/userinfo", None),
            (
                &post,
                "/api/v1/authorization/evaluate",
                Some(LimitedEndpoint::AuthorizationApi),
            ),
            (&post, "/api/v1/admin/users", None),
            (
                &post,
                "/interaction/sign-in/providers/github",
                Some(LimitedEndpoint::IdentityProvider),
            ),
            (
                &get,
                "/interaction/sign-in/providers/github/callback",
                Some(LimitedEndpoint::Interaction),
            ),
            (
                &get,
                "/interaction/sign-in/providers",
                Some(LimitedEndpoint::Interaction),
            ),
            (
                &post,
                "/interaction/sign-in",
                Some(LimitedEndpoint::Interaction),
            ),
            (&get, "/.well-known/openid-configuration", None),
            (&get, "/console/api/session", None),
        ] {
            assert_eq!(endpoint_of(method, path), expected, "{method} {path}");
        }
    }

    #[test]
    fn an_address_is_counted_whole_and_an_ipv6_one_by_its_network() {
        let v4: IpAddr = "203.0.113.7".parse().expect("address");
        assert_eq!(counted_address(v4), "203.0.113.7");
        let mapped: IpAddr = "::ffff:203.0.113.7".parse().expect("address");
        assert_eq!(counted_address(mapped), "203.0.113.7");
        let one: IpAddr = "2001:db8:1:2:aaaa::1".parse().expect("address");
        let other: IpAddr = "2001:db8:1:2:bbbb::9".parse().expect("address");
        assert_eq!(counted_address(one), "2001:db8:1:2::/64");
        assert_eq!(counted_address(one), counted_address(other));
    }

    #[test]
    fn the_client_is_the_one_a_request_names() {
        assert_eq!(
            client_of_form(b"grant_type=x&client_id=app%201"),
            Some("app 1".to_owned())
        );
        let claims = URL_SAFE_NO_PAD.encode(br#"{"sub":"signed-app","iss":"signed-app"}"#);
        let form = format!("client_assertion=eyJhbGciOiJFUzI1NiJ9.{claims}.c2ln");
        assert_eq!(
            client_of_form(form.as_bytes()),
            Some("signed-app".to_owned())
        );
        assert_eq!(client_of_form(b"client_assertion=not-a-token"), None);
        assert_eq!(client_of_form(b"grant_type=x"), None);

        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {}", STANDARD.encode("my%3Aapp:secret")))
                .expect("header"),
        );
        assert_eq!(basic_user(&headers), Some("my:app".to_owned()));
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer x"));
        assert_eq!(basic_user(&headers), None);
    }

    #[test]
    fn the_path_inside_the_tenant_is_read_from_the_original_address() {
        let request = Request::builder()
            .uri("/t/acme/oauth2/token")
            .body(Body::empty())
            .expect("request");
        assert_eq!(path_in_tenant(&request), "/oauth2/token");
    }
}
