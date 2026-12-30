//! The token endpoint of OAuth 2.x, where a client proves who it is and
//! exchanges a grant for tokens, and the revocation and introspection
//! endpoints, where it ends a token or asks about one.
//!
//! Specified in `docs/architecture/contexts/oauth.md`, "Token endpoint and
//! client authentication", "Revocation, introspection and metadata" and
//! "Client-initiated backchannel authentication" and "The device
//! authorization grant", whose endpoints are here.
//! These handlers translate between HTTP and the OAuth context; the rules
//! are the context's.

use crate::address::RequestAddress;
use crate::bearer::{dpop_proof, with_dpop_nonce};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hodor_kernel::{CorrelationId, Secret, TenantContext};
use hodor_oauth::api::{
    BackchannelAnswer, BackchannelBounds, BackchannelForm, BasicCredentials,
    DeviceAuthorizationAnswer, DeviceAuthorizationForm, ForwardedIdentity, GrantRequest,
    IntrospectionAnswer, IssuedTokens, Issuer, PushedAnswer, PushedRequest, PushedRequestPolicy,
    SIGNED_INTROSPECTION_MEDIA_TYPE, TokenError, TokenQuery, TokenRequest, TokenService,
    asks_for_signed_answer,
};
use hodor_tenant::api::{TenantService, TenantSettings};
use serde::Serialize;

/// What the token endpoint needs.
#[derive(Clone)]
pub struct TokenState {
    /// The use cases of the endpoint.
    pub tokens: TokenService,
    /// The tenant's settings: how long a pushed request lives.
    pub tenants: TenantService,
    /// The address people reach this installation at, without a path. The
    /// issuer of a tenant is this address followed by `/tenants/{slug}`.
    pub public_url: String,
}

impl std::fmt::Debug for TokenState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenState").finish_non_exhaustive()
    }
}

/// The routes of the token, revocation, introspection and pushed request
/// endpoints, to be mounted under a tenant at `/oauth2`.
pub fn token_routes(state: TokenState) -> Router {
    Router::new()
        .route("/token", post(token))
        .route("/par", post(push))
        .route("/bc-authorize", post(backchannel_authenticate))
        .route("/device-authorization", post(device_authorize))
        .route("/revoke", post(revoke))
        .route("/introspect", post(introspect))
        .with_state(state)
}

#[derive(Serialize)]
struct TokenAnswer<'a> {
    access_token: &'a str,
    token_type: &'static str,
    expires_in: i64,
    #[serde(skip_serializing_if = "str::is_empty")]
    scope: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id_token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issued_token_type: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization_details: Option<serde_json::Value>,
}

#[derive(Serialize)]
struct DeviceAuthorizationBody<'a> {
    device_code: &'a str,
    user_code: &'a str,
    verification_uri: &'a str,
    verification_uri_complete: &'a str,
    expires_in: i64,
    interval: i64,
}

#[derive(Serialize)]
struct BackchannelAuthenticationAnswer<'a> {
    auth_req_id: &'a str,
    expires_in: i64,
    /// Omitted for a client of the push mode, which does not poll.
    #[serde(skip_serializing_if = "Option::is_none")]
    interval: Option<i64>,
}

#[derive(Serialize)]
struct PushedRequestAnswer<'a> {
    request_uri: &'a str,
    expires_in: i64,
}

/// The tenant's pushed authorization request policy, as the OAuth context
/// reads it.
pub(crate) fn pushed_policy(settings: &TenantSettings) -> PushedRequestPolicy {
    PushedRequestPolicy {
        lifetime: settings.pushed_requests.lifetime(),
        required: settings.pushed_requests.required,
    }
}

/// The tenant's backchannel authentication policy, as the OAuth context
/// reads it, while the tenant offers it; `None` while it is off.
pub(crate) fn backchannel_bounds(settings: &TenantSettings) -> Option<BackchannelBounds> {
    let policy = &settings.backchannel_authentication;
    policy.enabled.then(|| BackchannelBounds {
        lifetime: time::Duration::seconds(i64::from(policy.lifetime_seconds)),
        interval: time::Duration::seconds(i64::from(policy.interval_seconds)),
        email: policy.email,
    })
}

#[derive(Serialize)]
struct ErrorAnswer {
    error: &'static str,
    error_description: std::borrow::Cow<'static, str>,
}

/// No answer of the token endpoint may be kept by a cache (RFC 6749,
/// section 5.1).
fn not_cached(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

fn refused(error: TokenError, used_basic: bool, issuer: &str) -> Response {
    let status = if error.is_invalid_client() {
        StatusCode::UNAUTHORIZED
    } else if error.is_server_error() {
        StatusCode::INTERNAL_SERVER_ERROR
    } else {
        StatusCode::BAD_REQUEST
    };
    tracing::info!(
        error = error.error,
        reason = error.reason,
        "OAuth request refused"
    );
    let mut response = (
        status,
        Json(ErrorAnswer {
            error: error.error,
            error_description: error.description.clone(),
        }),
    )
        .into_response();
    if error.is_invalid_client()
        && used_basic
        && let Ok(challenge) = HeaderValue::from_str(&format!("Basic realm=\"{issuer}\""))
    {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, challenge);
    }
    not_cached(response)
}

/// The refusal of a request the use case answered: with the current
/// nonce in the `DPoP-Nonce` header when its proof carried none in force.
async fn refused_by(
    state: &TokenState,
    tenant: &TenantContext,
    error: TokenError,
    used_basic: bool,
    issuer: &str,
) -> Response {
    let nonce_asked = error.is_use_dpop_nonce();
    let response = refused(error, used_basic, issuer);
    if !nonce_asked {
        return response;
    }
    match state.tokens.dpop_nonce(tenant).await {
        Ok(nonce) => with_dpop_nonce(response, nonce),
        Err(error) => {
            tracing::error!(%error, "the current DPoP nonce could not be made");
            response
        }
    }
}

fn answered(tokens: &IssuedTokens) -> Response {
    not_cached(
        Json(TokenAnswer {
            access_token: tokens.access_token.expose(),
            token_type: tokens.token_type,
            expires_in: tokens.expires_in,
            scope: &tokens.scope,
            refresh_token: tokens
                .refresh_token
                .as_ref()
                .map(|token| token.expose().as_str()),
            id_token: tokens
                .id_token
                .as_ref()
                .map(|token| token.expose().as_str()),
            issued_token_type: tokens.issued_token_type,
            authorization_details: tokens.authorization_details.to_optional_value(),
        })
        .into_response(),
    )
}

/// Undoes the form encoding of one part of `Basic` credentials (RFC 6749,
/// appendix B): `+` is a space and `%XX` a byte.
fn form_decoded(part: &str) -> Option<String> {
    let bytes = part.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => decoded.push(b' '),
            b'%' => {
                let pair = bytes.get(index + 1..index + 3)?;
                let text = std::str::from_utf8(pair).ok()?;
                decoded.push(u8::from_str_radix(text, 16).ok()?);
                index += 2;
            }
            byte => decoded.push(byte),
        }
        index += 1;
    }
    String::from_utf8(decoded).ok()
}

/// The client identifier and secret of an `Authorization: Basic` header.
fn basic_credentials(value: &str) -> Option<BasicCredentials> {
    let (scheme, encoded) = value.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let pair = String::from_utf8(STANDARD.decode(encoded.trim()).ok()?).ok()?;
    let (client_id, secret) = pair.split_once(':')?;
    Some(BasicCredentials {
        client_id: form_decoded(client_id)?,
        secret: Secret::from(form_decoded(secret)?),
    })
}

enum Authorization {
    None,
    Basic(BasicCredentials),
    Malformed,
    OtherScheme,
}

fn authorization(headers: &HeaderMap) -> Authorization {
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Authorization::None;
    };
    let Ok(value) = value.to_str() else {
        return Authorization::Malformed;
    };
    let is_basic = value
        .trim_start()
        .get(..6)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("basic "));
    if !is_basic {
        return Authorization::OtherScheme;
    }
    basic_credentials(value).map_or(Authorization::Malformed, Authorization::Basic)
}

/// What every one of these endpoints reads first: that the body is a form,
/// and the `Basic` credentials if any.
struct FormRequest {
    basic: Option<BasicCredentials>,
    used_basic: bool,
}

/// The form request, or the refusal to answer with and whether `Basic` was
/// used.
fn read_form(headers: &HeaderMap) -> Result<FormRequest, (TokenError, bool)> {
    let is_form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|kind| {
            kind.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !is_form {
        return Err((TokenError::invalid_request("the body is not a form"), false));
    }
    match authorization(headers) {
        Authorization::None => Ok(FormRequest {
            basic: None,
            used_basic: false,
        }),
        Authorization::Basic(credentials) => Ok(FormRequest {
            basic: Some(credentials),
            used_basic: true,
        }),
        Authorization::Malformed => Err((
            TokenError::invalid_client("the Authorization header is malformed"),
            true,
        )),
        Authorization::OtherScheme => Err((
            TokenError::invalid_request("the Authorization header is not Basic"),
            false,
        )),
    }
}

async fn token(
    documents: Option<Extension<crate::ClientDocuments>>,
    State(state): State<TokenState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(address): Extension<RequestAddress>,
    forwarded: Option<Extension<ForwardedIdentity>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let issuer = address.issuer(&state.public_url);
    let token_endpoint = format!("{issuer}/oauth2/token");
    let FormRequest { basic, used_basic } = match read_form(&headers) {
        Ok(form) => form,
        Err((error, used_basic)) => return refused(error, used_basic, &issuer),
    };
    let Ok(proof) = dpop_proof(&headers) else {
        return refused(
            TokenError::invalid_dpop_proof("the DPoP header is repeated, too large or not text"),
            used_basic,
            &issuer,
        );
    };
    if used_basic
        && form_urlencoded::parse(&body)
            .any(|(name, value)| name == "client_id" && value.starts_with("https://"))
    {
        return refused(
            TokenError::invalid_client("public client expected"),
            true,
            &issuer,
        );
    }
    let Some(pairs) =
        crate::client_documents::resolve(documents, &tenant, &issuer, &body, true).await
    else {
        return refused(
            TokenError::invalid_client("the client is unknown"),
            used_basic,
            &issuer,
        );
    };
    let request = match TokenRequest::parse(basic, pairs) {
        Ok(request) => request
            .with_forwarded(forwarded.map(|Extension(found)| found))
            .with_proof(proof.map(str::to_owned)),
        Err(error) => return refused(error, used_basic, &issuer),
    };
    // A tenant that does not offer backchannel authentication does not
    // know its grant, before the client proves who it is.
    if matches!(request.grant, GrantRequest::Backchannel { .. }) {
        match state.tenants.get(&tenant).await {
            Ok(found) if backchannel_bounds(&found.snapshot().settings).is_some() => {}
            Ok(_) => {
                return refused(
                    TokenError::unsupported_grant_type(
                        "the tenant does not offer backchannel authentication",
                    ),
                    used_basic,
                    &issuer,
                );
            }
            Err(error) => {
                tracing::error!(%error, "the token endpoint could not read the tenant");
                return refused(
                    TokenError::server_error("the tenant could not be read"),
                    used_basic,
                    &issuer,
                );
            }
        }
    }
    let correlation_id = CorrelationId::generate();
    let answer = state
        .tokens
        .token(
            &tenant,
            Issuer {
                issuer: &issuer,
                token_endpoint: &token_endpoint,
            },
            request,
            correlation_id,
        )
        .await;
    match answer {
        Ok(Ok(tokens)) => answered(&tokens),
        Ok(Err(error)) => refused_by(&state, &tenant, error, used_basic, &issuer).await,
        Err(error) => {
            tracing::error!(%error, "the token endpoint could not answer");
            refused(
                TokenError::server_error("storage or signing failed"),
                used_basic,
                &issuer,
            )
        }
    }
}

fn pushed(answer: &PushedAnswer) -> Response {
    not_cached(
        (
            StatusCode::CREATED,
            Json(PushedRequestAnswer {
                request_uri: answer.reference.expose(),
                expires_in: answer.expires_in,
            }),
        )
            .into_response(),
    )
}

async fn push(
    State(state): State<TokenState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(address): Extension<RequestAddress>,
    forwarded: Option<Extension<ForwardedIdentity>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let issuer = address.issuer(&state.public_url);
    let token_endpoint = format!("{issuer}/oauth2/token");
    let endpoint = format!("{issuer}/oauth2/par");
    let FormRequest { basic, used_basic } = match read_form(&headers) {
        Ok(form) => form,
        Err((error, used_basic)) => return refused(error, used_basic, &issuer),
    };
    let Ok(proof) = dpop_proof(&headers) else {
        return refused(
            TokenError::invalid_dpop_proof("the DPoP header is repeated, too large or not text"),
            used_basic,
            &issuer,
        );
    };
    let mut request = match PushedRequest::parse(basic, form_urlencoded::parse(&body).into_owned())
    {
        Ok(request) => request,
        Err(error) => return refused(error, used_basic, &issuer),
    };
    request.proof = proof.map(str::to_owned);
    request.client = request
        .client
        .with_forwarded(forwarded.map(|Extension(found)| found));
    let policy = match state.tenants.get(&tenant).await {
        Ok(found) => pushed_policy(&found.snapshot().settings),
        Err(error) => {
            tracing::error!(%error, "the pushed request endpoint could not read the tenant");
            return refused(
                TokenError::server_error("the tenant could not be read"),
                used_basic,
                &issuer,
            );
        }
    };
    let answer = state
        .tokens
        .push(
            &tenant,
            Issuer {
                issuer: &issuer,
                token_endpoint: &token_endpoint,
            },
            &endpoint,
            request,
            &policy,
        )
        .await;
    match answer {
        Ok(Ok(answer)) => pushed(&answer),
        Ok(Err(error)) => refused_by(&state, &tenant, error, used_basic, &issuer).await,
        Err(error) => {
            tracing::error!(%error, "the pushed request endpoint could not answer");
            refused(
                TokenError::server_error("storage failed"),
                used_basic,
                &issuer,
            )
        }
    }
}

fn backchannel_answered(answer: &BackchannelAnswer) -> Response {
    not_cached(
        Json(BackchannelAuthenticationAnswer {
            auth_req_id: answer.auth_req_id.expose(),
            expires_in: answer.expires_in,
            interval: answer.interval,
        })
        .into_response(),
    )
}

/// The backchannel authentication endpoint of Client-Initiated Backchannel
/// Authentication: `404` while the tenant does not offer it.
async fn backchannel_authenticate(
    State(state): State<TokenState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(address): Extension<RequestAddress>,
    forwarded: Option<Extension<ForwardedIdentity>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let issuer = address.issuer(&state.public_url);
    let bounds = match state.tenants.get(&tenant).await {
        Ok(found) => backchannel_bounds(&found.snapshot().settings),
        Err(error) => {
            tracing::error!(%error, "the backchannel authentication endpoint could not read the tenant");
            return refused(
                TokenError::server_error("the tenant could not be read"),
                false,
                &issuer,
            );
        }
    };
    let Some(bounds) = bounds else {
        return crate::problem::Problem::new(
            StatusCode::NOT_FOUND,
            "route.not_found",
            "the requested resource does not exist",
        )
        .into_response();
    };
    let token_endpoint = format!("{issuer}/oauth2/token");
    let endpoint = format!("{issuer}/oauth2/bc-authorize");
    let FormRequest { basic, used_basic } = match read_form(&headers) {
        Ok(form) => form,
        Err((error, used_basic)) => return refused(error, used_basic, &issuer),
    };
    let mut form = match BackchannelForm::parse(basic, form_urlencoded::parse(&body).into_owned()) {
        Ok(form) => form,
        Err(error) => return refused(error, used_basic, &issuer),
    };
    form.client = form
        .client
        .with_forwarded(forwarded.map(|Extension(found)| found));
    let answer = state
        .tokens
        .backchannel_authenticate(
            &tenant,
            Issuer {
                issuer: &issuer,
                token_endpoint: &token_endpoint,
            },
            &endpoint,
            form,
            bounds,
            CorrelationId::generate(),
        )
        .await;
    match answer {
        Ok(Ok(answer)) => backchannel_answered(&answer),
        // At this endpoint, unlike at the token endpoint, `access_denied`
        // is answered `403` (OpenID Connect Client-Initiated Backchannel
        // Authentication Flow - Core 1.0, section 13).
        Ok(Err(error)) if error.error == "access_denied" => {
            let mut response = refused(error, used_basic, &issuer);
            *response.status_mut() = StatusCode::FORBIDDEN;
            response
        }
        Ok(Err(error)) => refused(error, used_basic, &issuer),
        Err(error) => {
            tracing::error!(%error, "the backchannel authentication endpoint could not answer");
            refused(
                TokenError::server_error("storage failed"),
                used_basic,
                &issuer,
            )
        }
    }
}

fn device_answered(answer: &DeviceAuthorizationAnswer) -> Response {
    not_cached(
        Json(DeviceAuthorizationBody {
            device_code: answer.device_code.expose(),
            user_code: &answer.user_code,
            verification_uri: &answer.verification_uri,
            verification_uri_complete: &answer.verification_uri_complete,
            expires_in: answer.expires_in,
            interval: answer.interval,
        })
        .into_response(),
    )
}

/// The device authorization endpoint (RFC 8628, section 3.1): a device
/// asks for a device code and a user code.
async fn device_authorize(
    State(state): State<TokenState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(address): Extension<RequestAddress>,
    forwarded: Option<Extension<ForwardedIdentity>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let issuer = address.issuer(&state.public_url);
    let token_endpoint = format!("{issuer}/oauth2/token");
    let endpoint = format!("{issuer}/oauth2/device-authorization");
    let FormRequest { basic, used_basic } = match read_form(&headers) {
        Ok(form) => form,
        Err((error, used_basic)) => return refused(error, used_basic, &issuer),
    };
    let mut form =
        match DeviceAuthorizationForm::parse(basic, form_urlencoded::parse(&body).into_owned()) {
            Ok(form) => form,
            Err(error) => return refused(error, used_basic, &issuer),
        };
    form.client = form
        .client
        .with_forwarded(forwarded.map(|Extension(found)| found));
    let answer = state
        .tokens
        .device_authorize(
            &tenant,
            Issuer {
                issuer: &issuer,
                token_endpoint: &token_endpoint,
            },
            &endpoint,
            form,
            CorrelationId::generate(),
        )
        .await;
    match answer {
        Ok(Ok(answer)) => device_answered(&answer),
        Ok(Err(error)) => refused(error, used_basic, &issuer),
        Err(error) => {
            tracing::error!(%error, "the device authorization endpoint could not answer");
            refused(
                TokenError::server_error("storage failed"),
                used_basic,
                &issuer,
            )
        }
    }
}

async fn revoke(
    State(state): State<TokenState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(address): Extension<RequestAddress>,
    forwarded: Option<Extension<ForwardedIdentity>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let issuer = address.issuer(&state.public_url);
    let token_endpoint = format!("{issuer}/oauth2/token");
    let endpoint = format!("{issuer}/oauth2/revoke");
    let FormRequest { basic, used_basic } = match read_form(&headers) {
        Ok(form) => form,
        Err((error, used_basic)) => return refused(error, used_basic, &issuer),
    };
    let mut query = match TokenQuery::parse(basic, form_urlencoded::parse(&body).into_owned()) {
        Ok(query) => query,
        Err(error) => return refused(error, used_basic, &issuer),
    };
    query.client = query
        .client
        .with_forwarded(forwarded.map(|Extension(found)| found));
    let answer = state
        .tokens
        .revoke(
            &tenant,
            Issuer {
                issuer: &issuer,
                token_endpoint: &token_endpoint,
            },
            &endpoint,
            query,
            CorrelationId::generate(),
        )
        .await;
    match answer {
        // Whatever the token was, a client that proved who it is is
        // answered the same (RFC 7009, section 2.2).
        Ok(Ok(())) => not_cached(StatusCode::OK.into_response()),
        Ok(Err(error)) => refused(error, used_basic, &issuer),
        Err(error) => {
            tracing::error!(%error, "the revocation endpoint could not answer");
            refused(
                TokenError::server_error("storage failed"),
                used_basic,
                &issuer,
            )
        }
    }
}

async fn introspect(
    State(state): State<TokenState>,
    Extension(tenant): Extension<TenantContext>,
    Extension(address): Extension<RequestAddress>,
    forwarded: Option<Extension<ForwardedIdentity>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let issuer = address.issuer(&state.public_url);
    let token_endpoint = format!("{issuer}/oauth2/token");
    let endpoint = format!("{issuer}/oauth2/introspect");
    let FormRequest { basic, used_basic } = match read_form(&headers) {
        Ok(form) => form,
        Err((error, used_basic)) => return refused(error, used_basic, &issuer),
    };
    let mut query = match TokenQuery::parse(basic, form_urlencoded::parse(&body).into_owned()) {
        Ok(query) => query,
        Err(error) => return refused(error, used_basic, &issuer),
    };
    query.client = query
        .client
        .with_forwarded(forwarded.map(|Extension(found)| found));
    let signed = asks_for_signed_answer(accept_of(&headers).as_deref());
    let answer = state
        .tokens
        .introspect_answer(
            &tenant,
            Issuer {
                issuer: &issuer,
                token_endpoint: &token_endpoint,
            },
            &endpoint,
            query,
            signed,
        )
        .await;
    match answer {
        Ok(Ok(IntrospectionAnswer::Json(answer))) => not_cached(Json(answer).into_response()),
        Ok(Ok(IntrospectionAnswer::Signed(token))) => not_cached(
            (
                [(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static(SIGNED_INTROSPECTION_MEDIA_TYPE),
                )],
                token,
            )
                .into_response(),
        ),
        Ok(Err(error)) => refused(error, used_basic, &issuer),
        Err(error) => {
            tracing::error!(%error, "the introspection endpoint could not answer");
            refused(
                TokenError::server_error("storage or the keys failed"),
                used_basic,
                &issuer,
            )
        }
    }
}

/// Every `Accept` header of the request, joined as one list, as RFC 9110
/// says a list given in several fields is read; a value that is not text is
/// left out.
fn accept_of(headers: &HeaderMap) -> Option<String> {
    let values: Vec<&str> = headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    (!values.is_empty()).then(|| values.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_accept_header_is_read_as_one_list() {
        let mut headers = HeaderMap::new();
        assert_eq!(accept_of(&headers), None);
        headers.append(header::ACCEPT, HeaderValue::from_static("application/json"));
        headers.append(
            header::ACCEPT,
            HeaderValue::from_static("application/token-introspection+jwt"),
        );
        let joined = accept_of(&headers).expect("both");
        assert!(asks_for_signed_answer(Some(&joined)));
    }

    #[test]
    fn basic_credentials_are_form_decoded() {
        let encoded = STANDARD.encode("a%20client:p%40ss+word%3A");
        let credentials = basic_credentials(&format!("Basic {encoded}")).expect("read");
        assert_eq!(credentials.client_id, "a client");
        assert_eq!(credentials.secret.expose(), "p@ss word:");
        let lower = basic_credentials(&format!("basic {encoded}")).expect("any case");
        assert_eq!(lower.client_id, "a client");
    }

    #[test]
    fn malformed_basic_credentials_are_refused() {
        for value in [
            "Basic".to_owned(),
            "Basic ***".to_owned(),
            format!("Basic {}", STANDARD.encode("no colon")),
            format!("Basic {}", STANDARD.encode("bad%zz:secret")),
            format!("Basic {}", STANDARD.encode("cut%2:secret")),
            format!("Bearer {}", STANDARD.encode("a:b")),
        ] {
            assert!(basic_credentials(&value).is_none(), "{value}");
        }
    }
}
