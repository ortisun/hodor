//! The rules of FAPI-CIBA, in its first implementer's draft: those of the
//! client, checked when it is saved and at every request. Its rules of
//! each request are those of a signed backchannel authentication request,
//! checked with it. See `docs/architecture/contexts/oauth.md`, "FAPI-CIBA",
//! and Decision 0104.

use super::SecurityProfile;
use crate::domain::client::{
    AuthenticationMethod, BackchannelSigningAlgorithm, ClientSettings, ClientType, GrantType,
};

/// The rules of the client, in the order of the table of Decision 0104.
/// Push, refused for every profile, is checked before them.
pub(super) fn breach(client_type: ClientType, settings: &ClientSettings) -> Option<&'static str> {
    if client_type != ClientType::Confidential {
        return Some("a client held to FAPI-CIBA is confidential");
    }
    if !matches!(
        settings.authentication_method,
        AuthenticationMethod::PrivateKeyJwt
            | AuthenticationMethod::TlsClientAuth
            | AuthenticationMethod::SelfSignedTlsClientAuth
    ) {
        return Some(
            "a client held to FAPI-CIBA proves who it is with `private_key_jwt`, \
             `tls_client_auth` or `self_signed_tls_client_auth`",
        );
    }
    if !settings.grant_types.contains(&GrantType::Ciba)
        || settings
            .grant_types
            .iter()
            .any(|grant| !matches!(grant, GrantType::Ciba | GrantType::RefreshToken))
    {
        return Some(
            "a client held to FAPI-CIBA has the grant `urn:openid:params:grant-type:ciba`, and \
             besides it only `refresh_token`",
        );
    }
    if !matches!(
        settings.backchannel_signing_algorithm,
        Some(BackchannelSigningAlgorithm::Ps256 | BackchannelSigningAlgorithm::Es256)
    ) {
        return Some(
            "a client held to FAPI-CIBA signs its backchannel authentication requests with \
             `PS256` or `ES256`",
        );
    }
    if !settings.certificate_bound_access_tokens {
        return Some("a client held to FAPI-CIBA binds its tokens to its certificate");
    }
    let profile = SecurityProfile::FapiCiba;
    if !profile.accepts_answer_signature(settings.id_token_algorithm)
        || settings
            .userinfo_algorithm
            .is_some_and(|algorithm| !profile.accepts_answer_signature(algorithm))
        || !profile.accepts_answer_signature(settings.authorization_algorithm)
        || !profile.accepts_answer_signature(settings.introspection_algorithm)
    {
        return Some("Hodor signs for a client held to FAPI-CIBA with `PS256` or `ES256`");
    }
    None
}
