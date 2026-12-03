//! The rules of FAPI 1.0 Advanced, in its final version: those of the
//! client, checked when it is saved and at every request, and those of
//! each request, checked at the authorization and pushed request
//! endpoints. See `docs/architecture/contexts/oauth.md`, "FAPI 1.0
//! Advanced", and Decision 0099.

use time::Duration;

use super::RequestShape;
use super::SecurityProfile;
use crate::domain::client::{
    AuthenticationMethod, ClientSettings, ClientType, GrantType, RequestObjectAlgorithm,
};
use crate::domain::response::ResponseType;

/// The longest a request object of a client held to FAPI 1.0 Advanced may
/// be written for: its `exp` at most this after its `nbf`, and its `nbf` at
/// most this before now (section 5.2.2, clauses 13 and 17).
pub const LONGEST_REQUEST_OBJECT_SPAN: Duration = Duration::minutes(60);

/// The rules of the client, in the order of the table of Decision 0099.
pub(super) fn breach(client_type: ClientType, settings: &ClientSettings) -> Option<&'static str> {
    if client_type != ClientType::Confidential {
        return Some("a client held to FAPI 1.0 Advanced is confidential");
    }
    if !matches!(
        settings.authentication_method,
        AuthenticationMethod::PrivateKeyJwt
            | AuthenticationMethod::TlsClientAuth
            | AuthenticationMethod::SelfSignedTlsClientAuth
    ) {
        return Some(
            "a client held to FAPI 1.0 Advanced proves who it is with `private_key_jwt`, \
             `tls_client_auth` or `self_signed_tls_client_auth`",
        );
    }
    if settings.grant_types.iter().any(|grant| {
        !matches!(
            grant,
            GrantType::AuthorizationCode | GrantType::RefreshToken | GrantType::ClientCredentials
        )
    }) {
        return Some(
            "a client held to FAPI 1.0 Advanced has only `authorization_code`, `refresh_token` \
             and `client_credentials`",
        );
    }
    if settings
        .response_types
        .iter()
        .any(|kind| !matches!(kind, ResponseType::Code | ResponseType::CodeIdToken))
    {
        return Some(
            "a client held to FAPI 1.0 Advanced is answered with `code id_token` or `code` only",
        );
    }
    if !settings.certificate_bound_access_tokens {
        return Some("a client held to FAPI 1.0 Advanced binds its tokens to its certificate");
    }
    let profile = SecurityProfile::Fapi1Advanced;
    if !profile.accepts_answer_signature(settings.id_token_algorithm)
        || settings
            .userinfo_algorithm
            .is_some_and(|algorithm| !profile.accepts_answer_signature(algorithm))
        || !profile.accepts_answer_signature(settings.authorization_algorithm)
        || !profile.accepts_answer_signature(settings.introspection_algorithm)
    {
        return Some("Hodor signs for a client held to FAPI 1.0 Advanced with `PS256` or `ES256`");
    }
    if settings.request_object_algorithm.is_some_and(|algorithm| {
        !matches!(
            algorithm,
            RequestObjectAlgorithm::Ps256 | RequestObjectAlgorithm::Es256
        )
    }) {
        return Some(
            "a client held to FAPI 1.0 Advanced signs its request objects with `PS256` or `ES256`",
        );
    }
    if settings.browser_access_tokens.is_some() {
        return Some(
            "a client held to FAPI 1.0 Advanced is never marked for access tokens through the \
             browser",
        );
    }
    None
}

/// The rules of each request, in the order of the table of Decision 0099,
/// once the request object and every other check of the request passed.
pub(super) fn request_breach(request: &RequestShape) -> Option<(&'static str, &'static str)> {
    // Section 5.2.2, clause 2: `code id_token`, or `code` with JARM.
    if request.response_type == ResponseType::Code && !request.response_mode.is_signed() {
        return Some((
            "unsupported_response_type",
            "a client held to FAPI 1.0 Advanced is answered with `code` only in a mode of JARM",
        ));
    }
    // Clause 18.
    if request.pushed && !request.code_challenge {
        return Some((
            "invalid_request",
            "a pushed request of a client held to FAPI 1.0 Advanced carries a code challenge",
        ));
    }
    // The baseline, Part 1, section 5.2.2, clauses 2 and 3 of its
    // subsections for clients that ask for `openid` and those that do not.
    if request.openid && !request.nonce {
        return Some((
            "invalid_request",
            "a client held to FAPI 1.0 Advanced sends nonce with the scope openid",
        ));
    }
    if !request.openid && !request.state {
        return Some((
            "invalid_request",
            "a client held to FAPI 1.0 Advanced sends state without the scope openid",
        ));
    }
    None
}
