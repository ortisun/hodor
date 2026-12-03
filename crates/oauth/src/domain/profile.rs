//! Security profiles a client may be held to: the rules of a specification
//! of the OpenID Foundation that the client keeps, checked when it is saved
//! and again at every request. See `docs/architecture/contexts/oauth.md`,
//! "Security profiles", and Decision 0092.

use hodor_kernel::{DomainError, SignatureAlgorithm};
use time::Duration;

use super::client::{
    AuthenticationMethod, ClientSettings, ClientType, GrantType, IdTokenAlgorithm,
    RequestObjectAlgorithm,
};
use super::response::ResponseType;

/// The longest a pushed request of a client held to the FAPI 2.0 Security
/// Profile lives: the profile asks for less than 600 seconds.
pub const LONGEST_PROFILE_PUSHED_LIFETIME: Duration = Duration::seconds(599);

/// A profile a client may be held to. Only the FAPI 2.0 Security Profile is
/// built; FAPI 1.0 Advanced and FAPI 2.0 Message Signing come later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityProfile {
    /// The FAPI 2.0 Security Profile.
    Fapi2Security,
}

impl SecurityProfile {
    /// Every profile a client may be held to.
    pub const ALL: [Self; 1] = [Self::Fapi2Security];

    /// The stored name, which the administration interface uses too.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fapi2Security => "fapi2_security",
        }
    }

    /// Reads a stored or given name.
    ///
    /// # Errors
    ///
    /// Returns `oauth.client_security_profile_invalid` for a name of no
    /// profile Hodor holds clients to.
    pub fn parse(value: &str) -> Result<Self, DomainError> {
        Self::ALL
            .into_iter()
            .find(|profile| profile.as_str() == value)
            .ok_or_else(|| {
                DomainError::invalid(
                    "oauth.client_security_profile_invalid",
                    "the security profile is `fapi2_security`, or none",
                )
            })
    }

    /// The first rule of the profile that a client of `client_type` with
    /// `settings` breaks, as a sentence naming it; `None` when it keeps
    /// them all. The same check is made when the client is saved and when
    /// it is used.
    #[must_use]
    pub fn breach(
        self,
        client_type: ClientType,
        settings: &ClientSettings,
    ) -> Option<&'static str> {
        match self {
            Self::Fapi2Security => fapi2_security_breach(client_type, settings),
        }
    }

    /// Whether a signature the client made, of a client assertion or a
    /// request object, may use `algorithm`.
    #[must_use]
    pub const fn accepts_client_signature(self, algorithm: SignatureAlgorithm) -> bool {
        match self {
            Self::Fapi2Security => matches!(
                algorithm,
                SignatureAlgorithm::Ps256 | SignatureAlgorithm::Es256 | SignatureAlgorithm::EdDsa
            ),
        }
    }

    /// Whether the authorization endpoint's signed answers to the client,
    /// in the modes of JWT Secured Authorization Response Mode, may be
    /// signed with `algorithm`. Checked when the client is saved, at every
    /// request with the other rules, and again when an answer is signed:
    /// an answer the profile does not accept is never sent.
    ///
    /// Each profile answers here for itself. FAPI 1.0 Advanced and FAPI 2.0
    /// Message Signing, when Issues 150 and 151 add them, accept `PS256` and
    /// `ES256` alone; the match below makes adding a profile without its
    /// answer a compiler error. See Decision 0093.
    #[must_use]
    pub const fn accepts_answer_signature(self, algorithm: IdTokenAlgorithm) -> bool {
        match self {
            // The algorithms of the FAPI 2.0 Security Profile, for every
            // signature Hodor makes for the client.
            Self::Fapi2Security => matches!(
                algorithm,
                IdTokenAlgorithm::Ps256 | IdTokenAlgorithm::Es256 | IdTokenAlgorithm::EdDsa
            ),
        }
    }

    /// The longest a pushed request of the client may live, given the
    /// tenant's `lifetime`.
    #[must_use]
    pub fn pushed_lifetime(self, lifetime: Duration) -> Duration {
        match self {
            Self::Fapi2Security => lifetime.min(LONGEST_PROFILE_PUSHED_LIFETIME),
        }
    }
}

/// The error of a client that would break a rule of its profile, the rule
/// named in its detail.
#[must_use]
pub fn profile_unkept(rule: &'static str) -> DomainError {
    DomainError::invalid("oauth.client_security_profile_unkept", rule)
}

/// The rules of the FAPI 2.0 Security Profile, in the order of the table of
/// Decision 0092.
fn fapi2_security_breach(
    client_type: ClientType,
    settings: &ClientSettings,
) -> Option<&'static str> {
    if client_type != ClientType::Confidential {
        return Some("a client held to the FAPI 2.0 Security Profile is confidential");
    }
    if !matches!(
        settings.authentication_method,
        AuthenticationMethod::PrivateKeyJwt
            | AuthenticationMethod::TlsClientAuth
            | AuthenticationMethod::SelfSignedTlsClientAuth
    ) {
        return Some(
            "a client held to the FAPI 2.0 Security Profile proves who it is with \
             `private_key_jwt`, `tls_client_auth` or `self_signed_tls_client_auth`",
        );
    }
    if settings.grant_types.iter().any(|grant| {
        !matches!(
            grant,
            GrantType::AuthorizationCode | GrantType::RefreshToken | GrantType::ClientCredentials
        )
    }) {
        return Some(
            "a client held to the FAPI 2.0 Security Profile has only `authorization_code`, \
             `refresh_token` and `client_credentials`",
        );
    }
    let has_code = settings.grant_types.contains(&GrantType::AuthorizationCode);
    if settings
        .response_types
        .iter()
        .any(|kind| *kind != ResponseType::Code)
    {
        return Some("a client held to the FAPI 2.0 Security Profile is answered with `code` only");
    }
    if settings.browser_access_tokens.is_some() {
        return Some(
            "a client held to the FAPI 2.0 Security Profile is never marked for access tokens \
             through the browser",
        );
    }
    if has_code && !settings.require_pkce {
        return Some("a client held to the FAPI 2.0 Security Profile uses PKCE");
    }
    if has_code && !settings.require_pushed_requests {
        return Some("a client held to the FAPI 2.0 Security Profile pushes its requests");
    }
    if !settings.dpop_bound_access_tokens && !settings.certificate_bound_access_tokens {
        return Some(
            "a client held to the FAPI 2.0 Security Profile binds its tokens with DPoP or its \
             certificate",
        );
    }
    if settings.id_token_algorithm == IdTokenAlgorithm::Rs256
        || settings.userinfo_algorithm == Some(IdTokenAlgorithm::Rs256)
        || !SecurityProfile::Fapi2Security
            .accepts_answer_signature(settings.authorization_algorithm)
        || !SecurityProfile::Fapi2Security
            .accepts_answer_signature(settings.introspection_algorithm)
    {
        return Some(
            "Hodor signs for a client held to the FAPI 2.0 Security Profile with `PS256`, \
             `ES256` or `EdDSA`",
        );
    }
    if matches!(
        settings.request_object_algorithm,
        Some(RequestObjectAlgorithm::Rs256 | RequestObjectAlgorithm::None)
    ) {
        return Some(
            "a client held to the FAPI 2.0 Security Profile signs its request objects with \
             `PS256` or `ES256`",
        );
    }
    None
}

#[cfg(test)]
mod tests;
