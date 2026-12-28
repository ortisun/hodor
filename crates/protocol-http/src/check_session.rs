//! Session management through the browser (OpenID Connect Session
//! Management 1.0): the cookie of the browser state, the
//! `check_session_iframe` a relying party's page loads in a hidden frame,
//! and the answer that tells the iframe whether a caller's origin is one of
//! a client's.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Session
//! management", and Decision 0088. The browser state itself, and
//! `session_state`, are the OAuth context's.

use crate::address::RequestAddress;
use crate::authorize::AuthorizationState;
use crate::interaction::{cookie, set_cookie};
use crate::problem::Problem;
use crate::request::MayBeFramed;
use axum::extract::{RawQuery, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use hodor_kernel::TenantContext;
use serde::Serialize;

/// The cookie that holds the browser state: readable by script, sent in
/// frames of other sites, one per tenant by its path.
pub const BROWSER_STATE_COOKIE: &str = "__Secure-hodor_browser_state";

/// The one script of the `check_session_iframe`.
pub(crate) const CHECK_SESSION_SCRIPT: &str = include_str!("check_session.js");

/// The content security policy of the `check_session_iframe`. Only the
/// script whose SHA-256 is named runs; it reaches Hodor's own address and
/// nothing else; any page served over HTTPS may frame it, which is what it
/// is for.
pub const CHECK_SESSION_CONTENT_SECURITY_POLICY: &str = "default-src 'none'; \
     script-src 'sha256-sJHwfCbBsZiBcU3SKnxzf2fqQDO4gH9icdOqkEBlGqw='; \
     connect-src 'self'; \
     base-uri 'none'; \
     form-action 'none'; \
     frame-ancestors https:; \
     require-trusted-types-for 'script'; \
     trusted-types 'none'";

/// The cookie that gives the browser `value` as its browser state, living
/// `max_age` seconds, or tells it to forget its own with an empty value and
/// no life.
pub(crate) fn browser_state_cookie(here: &RequestAddress, value: &str, max_age: i64) -> String {
    format!(
        "{}={value}; Path={}; Max-Age={max_age}; Secure; SameSite=None",
        here.cookie_name(BROWSER_STATE_COOKIE),
        here.cookie_path("")
    )
}

/// Tells the browser to forget its browser state, when the request carried
/// one: at every sign-in and every sign-out. A tenant that never turned
/// session management on never set one, so nothing is written there.
pub(crate) fn forget_browser_state(
    response: &mut Response,
    headers: &HeaderMap,
    here: &RequestAddress,
) {
    if cookie(headers, BROWSER_STATE_COOKIE).is_some() {
        set_cookie(response, &browser_state_cookie(here, "", 0));
    }
}

/// Whether the tenant turns session management on.
pub(crate) async fn session_management_on(
    state: &AuthorizationState,
    tenant: &TenantContext,
) -> Result<bool, Box<Response>> {
    state
        .tenants
        .get(tenant)
        .await
        .map(|found| found.snapshot().settings.session_management.enabled)
        .map_err(|error| Box::new(Problem::from(error).into_response()))
}

/// As an address that does not exist, while the tenant does not turn
/// session management on.
fn not_found() -> Response {
    Problem::new(
        StatusCode::NOT_FOUND,
        "route.not_found",
        "the requested resource does not exist",
    )
    .into_response()
}

/// The page of the `check_session_iframe`, with its headers: status
/// `200`, its content security policy, `Cache-Control: no-store`,
/// `Referrer-Policy: no-referrer`, and no `X-Frame-Options`.
pub(crate) fn check_session_page() -> Response {
    let body = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <title>Session</title>\n</head>\n<body>\n<script>{CHECK_SESSION_SCRIPT}</script>\n\
         </body>\n</html>\n"
    );
    let mut response = (StatusCode::OK, body).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CHECK_SESSION_CONTENT_SECURITY_POLICY),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response.extensions_mut().insert(MayBeFramed);
    response
}

/// `GET /oauth2/check-session`: the iframe, while the tenant turns session
/// management on.
pub(crate) async fn check_session(
    State(state): State<AuthorizationState>,
    Extension(tenant): Extension<TenantContext>,
) -> Response {
    match session_management_on(&state, &tenant).await {
        Ok(true) => check_session_page(),
        Ok(false) => not_found(),
        Err(response) => *response,
    }
}

#[derive(Debug, Serialize)]
struct OriginAnswer {
    registered: bool,
}

/// The value of `name`, when the query gives it exactly once.
fn once<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let mut found = pairs.iter().filter(|(key, _)| key == name);
    match (found.next(), found.next()) {
        (Some((_, value)), None) => Some(value),
        _ => None,
    }
}

/// `GET /oauth2/check-session/origin?client_id=…&origin=…`: whether
/// `origin` is the origin of one of the client's redirect addresses. The
/// answer carries no header that lets another site read it.
pub(crate) async fn check_session_origin(
    State(state): State<AuthorizationState>,
    Extension(tenant): Extension<TenantContext>,
    RawQuery(query): RawQuery,
) -> Response {
    match session_management_on(&state, &tenant).await {
        Ok(true) => {}
        Ok(false) => return not_found(),
        Err(response) => return *response,
    }
    let pairs: Vec<(String, String)> = form_urlencoded::parse(query.unwrap_or_default().as_bytes())
        .into_owned()
        .collect();
    let (Some(client_id), Some(origin)) = (once(&pairs, "client_id"), once(&pairs, "origin"))
    else {
        return Problem::new(
            StatusCode::BAD_REQUEST,
            "oauth.check_session_request_invalid",
            "client_id and origin must each be given once",
        )
        .into_response();
    };
    match state
        .authorization
        .is_client_origin(&tenant, client_id, origin)
        .await
    {
        Ok(registered) => Json(OriginAnswer { registered }).into_response(),
        Err(error) => Problem::from(error).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use hodor_kernel::Digest as _;
    use http_body_util::BodyExt as _;

    #[test]
    fn the_policy_names_the_hash_of_the_script_and_lets_https_pages_frame_it() {
        let digest = hodor_adapters_crypto::Sha256Digest.sha256(CHECK_SESSION_SCRIPT.as_bytes());
        let named = format!("script-src 'sha256-{}';", STANDARD.encode(digest));
        assert!(
            CHECK_SESSION_CONTENT_SECURITY_POLICY.contains(&named),
            "{named}"
        );
        let policy = CHECK_SESSION_CONTENT_SECURITY_POLICY;
        assert!(policy.starts_with("default-src 'none';"));
        assert!(policy.contains("connect-src 'self';"));
        assert!(policy.contains("frame-ancestors https:;"));
        assert!(!policy.contains("frame-ancestors 'none'"));
        for loose in ["'unsafe-inline'", "'unsafe-eval'", "http:", "*"] {
            assert!(!policy.contains(loose), "{loose}");
        }
    }

    #[test]
    fn the_script_reads_the_browser_state_cookie_by_its_name_at_each_address() {
        let named = format!("\"{BROWSER_STATE_COOKIE}=\"");
        assert!(CHECK_SESSION_SCRIPT.contains(&named));
        let on_a_host =
            RequestAddress::tenant_host("acme", "login.acme.test", "https://login.acme.test");
        let named = format!("\"{}=\"", on_a_host.cookie_name(BROWSER_STATE_COOKIE));
        assert!(CHECK_SESSION_SCRIPT.contains(&named), "{named}");
        assert!(
            CHECK_SESSION_SCRIPT.contains(".substring(named.length)"),
            "the value starts after the name and `=`"
        );
    }

    #[tokio::test]
    async fn the_page_holds_one_script_loads_nothing_and_may_be_framed() {
        let response = check_session_page();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.extensions().get::<MayBeFramed>().is_some());
        let headers = response.headers().clone();
        assert_eq!(headers[header::CONTENT_TYPE], "text/html; charset=utf-8");
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(
            headers[header::CONTENT_SECURITY_POLICY],
            CHECK_SESSION_CONTENT_SECURITY_POLICY
        );
        assert!(headers.get(header::X_FRAME_OPTIONS).is_none());
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let body = String::from_utf8(bytes.to_vec()).expect("text");
        assert_eq!(body.matches("<script").count(), 1);
        assert!(body.contains(&format!("<script>{CHECK_SESSION_SCRIPT}</script>")));
        for loading in [
            "src=", "href=", "<link", "<img", "<iframe", "<style", "<form",
        ] {
            assert!(!body.contains(loading), "{loading}");
        }
    }

    #[test]
    fn the_cookie_is_readable_by_script_and_sent_in_frames_of_other_sites() {
        assert_eq!(
            browser_state_cookie(&RequestAddress::installation("acme"), "value", 60),
            "__Secure-hodor_browser_state=value; Path=/tenants/acme; Max-Age=60; Secure; SameSite=None"
        );
        assert!(
            !browser_state_cookie(&RequestAddress::installation("acme"), "value", 60)
                .contains("HttpOnly")
        );
    }

    #[test]
    fn a_sign_in_or_out_forgets_the_browser_state_only_when_the_browser_has_one() {
        let mut response = StatusCode::NO_CONTENT.into_response();
        forget_browser_state(
            &mut response,
            &HeaderMap::new(),
            &RequestAddress::installation("acme"),
        );
        assert!(response.headers().get(header::SET_COOKIE).is_none());
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("__Secure-hodor_browser_state=abc"),
        );
        forget_browser_state(
            &mut response,
            &headers,
            &RequestAddress::installation("acme"),
        );
        assert_eq!(
            response.headers()[header::SET_COOKIE],
            "__Secure-hodor_browser_state=; Path=/tenants/acme; Max-Age=0; Secure; SameSite=None"
        );
    }

    #[test]
    fn a_parameter_counts_only_when_given_once() {
        let pairs = vec![
            ("client_id".to_owned(), "a".to_owned()),
            ("origin".to_owned(), "b".to_owned()),
            ("origin".to_owned(), "c".to_owned()),
        ];
        assert_eq!(once(&pairs, "client_id"), Some("a"));
        assert_eq!(once(&pairs, "origin"), None);
        assert_eq!(once(&pairs, "other"), None);
    }
}
