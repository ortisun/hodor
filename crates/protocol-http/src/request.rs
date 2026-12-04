//! Per-request context: identifier, tracing span and security headers.

use crate::client_address::TrustedProxies;
use crate::forwarded_identity::{IdentityHeader, Read};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use hodor_kernel::CorrelationId;
use opentelemetry::KeyValue;
use opentelemetry::metrics::Counter;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use tracing::Instrument as _;

tokio::task_local! {
    static REQUEST_ID: CorrelationId;
}

const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// Headers added to every response that does not set them itself. The
/// defaults suit JSON APIs; HTML routes override the content security
/// policy.
const SECURITY_HEADERS: &[(HeaderName, &str)] = &[
    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (header::X_FRAME_OPTIONS, "DENY"),
    (header::REFERRER_POLICY, "no-referrer"),
    (
        header::CONTENT_SECURITY_POLICY,
        "default-src 'none'; frame-ancestors 'none'",
    ),
    (header::CACHE_CONTROL, "no-store"),
    (
        header::STRICT_TRANSPORT_SECURITY,
        "max-age=63072000; includeSubDomains",
    ),
];

/// Marks a response that may be framed by other sites: it is sent
/// without `X-Frame-Options`, and its own content security policy says who
/// may frame it. Only the `check_session_iframe` is.
#[derive(Debug, Clone, Copy)]
pub(crate) struct MayBeFramed;

/// The network address a request came from.
///
/// This is the address of the connection, or the address a trusted proxy
/// forwarded when the connection comes from one: see
/// [`TrustedProxies::resolve`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientAddress(pub Option<IpAddr>);

/// Counts the forwarded headers of trusted proxies that could not be read.
fn unreadable_forwarded_addresses() -> &'static Counter<u64> {
    static COUNTER: OnceLock<Counter<u64>> = OnceLock::new();
    COUNTER.get_or_init(|| {
        opentelemetry::global::meter("hodor.server")
            .u64_counter("hodor.http.forwarded_address.unreadable")
            .with_description(
                "Forwarded headers of trusted proxies that could not be read, by reason",
            )
            .build()
    })
}

/// Counts the forwarded headers of trusted proxies that were there and not
/// read, because the caller is not one of the ingress gateways.
fn ignored_forwarded_addresses() -> &'static Counter<u64> {
    static COUNTER: OnceLock<Counter<u64>> = OnceLock::new();
    COUNTER.get_or_init(|| {
        opentelemetry::global::meter("hodor.server")
            .u64_counter("hodor.http.forwarded_address.ignored")
            .with_description(
                "Forwarded headers of trusted proxies not read because the caller is not an \
                 ingress gateway, by reason",
            )
            .build()
    })
}

/// Counts the headers of the caller's identity that trusted proxies sent
/// and that could not be read.
fn unreadable_forwarded_identities() -> &'static Counter<u64> {
    static COUNTER: OnceLock<Counter<u64>> = OnceLock::new();
    COUNTER.get_or_init(|| {
        opentelemetry::global::meter("hodor.server")
            .u64_counter("hodor.http.forwarded_identity.unreadable")
            .with_description(
                "Headers of the caller's identity from trusted proxies that could not be read, \
                 by header",
            )
            .build()
    })
}

/// The identifier of the request being handled, if any.
pub(crate) fn current_request_id() -> Option<CorrelationId> {
    REQUEST_ID.try_with(|id| *id).ok()
}

/// Outermost middleware: gives the request an identifier and a span, and
/// stamps the response with the identifier and the security headers.
///
/// The identifier is always generated here. Identifiers sent by the client
/// are ignored, so they cannot be used to forge log correlation. Only the
/// path is recorded, never the query string, which may carry codes or
/// tokens.
///
/// The client address is set here too, once, before anything reads it,
/// and the caller's identity a trusted proxy forwarded, as a
/// `ForwardedIdentity` extension, when it holds one. The identity is read
/// first: when the operator names ingress gateways, it decides whether the
/// forwarded address is read.
pub(crate) async fn request_context(
    State(proxies): State<Arc<TrustedProxies>>,
    mut request: Request,
    next: Next,
) -> Response {
    let request_id = CorrelationId::generate();
    let span = tracing::info_span!(
        "http.request",
        http.method = %request.method(),
        http.path = %request.uri().path(),
        http.status = tracing::field::Empty,
        request_id = %request_id,
        tenant_id = tracing::field::Empty,
    );
    request.extensions_mut().insert(request_id);
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|connection| connection.0.ip());
    let caller = proxies.forwarded_identity(peer, request.headers());
    let resolved = proxies.resolve_with(peer, request.headers(), &caller);
    if let Some(ignored) = resolved.ignored {
        ignored_forwarded_addresses().add(1, &[KeyValue::new("reason", ignored.as_str())]);
        tracing::debug!(
            reason = ignored.as_str(),
            "the forwarded header of a trusted proxy was not read: the caller is not an ingress \
             gateway; the connection's address is used"
        );
    }
    if let Some(unreadable) = resolved.unreadable {
        unreadable_forwarded_addresses().add(1, &[KeyValue::new("reason", unreadable.as_str())]);
        tracing::debug!(
            reason = unreadable.as_str(),
            "the forwarded header of a trusted proxy could not be read; the connection's address is used"
        );
    }
    let address = resolved.address;
    request.extensions_mut().insert(ClientAddress(address));
    match caller {
        Read::Identity(identity) => {
            request.extensions_mut().insert(identity);
        }
        Read::Unreadable => {
            let header = proxies.identity_header().map_or("", IdentityHeader::as_str);
            unreadable_forwarded_identities().add(1, &[KeyValue::new("header", header)]);
            tracing::debug!(
                header,
                "the header of the caller's identity from a trusted proxy could not be read; \
                 no identity is forwarded"
            );
        }
        Read::Absent => {}
    }

    // Every event the request causes carries the address it came from,
    // for the audit log: docs/architecture/contexts/audit.md, "The client
    // and the address".
    let mut response = REQUEST_ID
        .scope(
            request_id,
            hodor_kernel::origin::with_address(address, next.run(request)),
        )
        .instrument(span.clone())
        .await;
    span.record("http.status", response.status().as_u16());

    let may_be_framed = response.extensions().get::<MayBeFramed>().is_some();
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(&request_id.to_string()) {
        headers.insert(X_REQUEST_ID, value);
    }
    for (name, value) in SECURITY_HEADERS {
        if may_be_framed && name == header::X_FRAME_OPTIONS {
            continue;
        }
        if !headers.contains_key(name) {
            headers.insert(name.clone(), HeaderValue::from_static(value));
        }
    }
    response
}

const X_FAPI_INTERACTION_ID: HeaderName = HeaderName::from_static("x-fapi-interaction-id");

/// The interaction identifier of a protected resource of FAPI: the
/// client's `x-fapi-interaction-id` when it is one UUID, written in its
/// usual form, and otherwise the request's own identifier. FAPI 1.0,
/// Part 1, section 6.2.1, clause 11. Anything else the client sends under
/// that name is never written back.
fn interaction_id(
    sent: &axum::http::HeaderMap,
    request_id: Option<CorrelationId>,
) -> Option<String> {
    let mut values = sent.get_all(X_FAPI_INTERACTION_ID).iter();
    let sent = match (values.next(), values.next()) {
        (Some(value), None) => value
            .to_str()
            .ok()
            .filter(|text| text.len() == 36)
            .and_then(|text| text.parse::<CorrelationId>().ok()),
        _ => None,
    };
    sent.or(request_id).map(|id| id.to_string())
}

/// Middleware of the protected resources a FAPI client calls, UserInfo and
/// the Authorization API: answers `x-fapi-interaction-id`, as
/// [`interaction_id`] says, on every answer.
pub(crate) async fn fapi_interaction_id(request: Request, next: Next) -> Response {
    let id = interaction_id(request.headers(), current_request_id());
    let mut response = next.run(request).await;
    if let Some(value) = id.and_then(|id| HeaderValue::from_str(&id).ok()) {
        response.headers_mut().insert(X_FAPI_INTERACTION_ID, value);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;

    fn sent(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(
                X_FAPI_INTERACTION_ID,
                HeaderValue::from_str(value).expect("a header value"),
            );
        }
        headers
    }

    #[test]
    fn the_interaction_identifier_a_client_sends_is_answered_back() {
        let own = CorrelationId::generate();
        assert_eq!(
            interaction_id(&sent(&["c770aef3-6784-41f7-8e0e-ff5f97bddb3a"]), Some(own)),
            Some("c770aef3-6784-41f7-8e0e-ff5f97bddb3a".to_owned())
        );
        assert_eq!(
            interaction_id(&sent(&["C770AEF3-6784-41F7-8E0E-FF5F97BDDB3A"]), Some(own)),
            Some("c770aef3-6784-41f7-8e0e-ff5f97bddb3a".to_owned()),
            "written in its usual form"
        );
    }

    #[test]
    fn without_one_uuid_from_the_client_the_request_s_own_identifier_is_answered() {
        let own = CorrelationId::generate();
        for values in [
            &[][..],
            &["not a uuid"][..],
            &["c770aef3678441f78e0eff5f97bddb3a"][..],
            &["urn:uuid:c770aef3-6784-41f7-8e0e-ff5f97bddb3a"][..],
            &["{c770aef3-6784-41f7-8e0e-ff5f97bddb3}"][..],
            &[
                "c770aef3-6784-41f7-8e0e-ff5f97bddb3a",
                "1f0e2b8c-3a4d-4e5f-8a9b-0c1d2e3f4a5b",
            ][..],
        ] {
            assert_eq!(
                interaction_id(&sent(values), Some(own)),
                Some(own.to_string()),
                "{values:?}"
            );
        }
    }
}
