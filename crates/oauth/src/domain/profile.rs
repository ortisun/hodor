//! Security profiles a client may be held to: the rules of a specification
//! of the OpenID Foundation that the client keeps, checked when it is saved
//! and again at every request. See `docs/architecture/contexts/oauth.md`,
//! "Security profiles", and Decisions 0092, 0098, 0099 and 0104.

use hodor_kernel::{DomainError, SignatureAlgorithm};
use time::Duration;

use super::client::{
    AuthenticationMethod, BackchannelDeliveryMode, ClientSettings, ClientType, GrantType,
    IdTokenAlgorithm, RequestObjectAlgorithm,
};
use super::response::{ResponseMode, ResponseType};

mod fapi1;
mod fapi_ciba;

/// The longest a request object of a client held to FAPI 1.0 Advanced or
/// FAPI 2.0 Message Signing may be written for: its `exp` at most this
/// after its `nbf`, and its `nbf` at most this before now (FAPI 1.0
/// Advanced, section 5.2.2, clauses 13 and 17, and FAPI 2.0 Message
/// Signing; Decisions 0098 and 0099).
pub const LONGEST_REQUEST_OBJECT_SPAN: Duration = Duration::minutes(60);

/// The longest a pushed request of a client held to the FAPI 2.0 Security
/// Profile lives: the profile asks for less than 600 seconds.
pub const LONGEST_PROFILE_PUSHED_LIFETIME: Duration = Duration::seconds(599);

/// A profile a client may be held to: the FAPI 2.0 Security Profile, FAPI
/// 2.0 Message Signing, FAPI 1.0 Advanced and FAPI-CIBA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityProfile {
    /// The FAPI 2.0 Security Profile.
    Fapi2Security,
    /// FAPI 2.0 Message Signing: every rule of the Security Profile, and
    /// each request a signed request object (Decision 0098).
    Fapi2MessageSigning,
    /// FAPI 1.0 Advanced, in its final version (Decision 0099).
    Fapi1Advanced,
    /// FAPI-CIBA, in its first implementer's draft: the profile of
    /// backchannel authentication (Decision 0104).
    FapiCiba,
}

/// What the authorization endpoint knows of a checked request when the
/// rules of the client's profile that are about each request are read:
/// how it came, how it is answered, and what it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestShape {
    /// It was pushed, at the pushed request endpoint.
    pub pushed: bool,
    /// What it asks to be answered with.
    pub response_type: ResponseType,
    /// The mode it is answered in, `jwt` already read as the default of
    /// the type.
    pub response_mode: ResponseMode,
    /// It carries a code challenge.
    pub code_challenge: bool,
    /// It asks for the scope `openid`.
    pub openid: bool,
    /// It carries `nonce`.
    pub nonce: bool,
    /// It carries `state`.
    pub state: bool,
}

impl SecurityProfile {
    /// Every profile a client may be held to.
    pub const ALL: [Self; 4] = [
        Self::Fapi2Security,
        Self::Fapi2MessageSigning,
        Self::Fapi1Advanced,
        Self::FapiCiba,
    ];

    /// The stored name, which the administration interface uses too.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fapi2Security => "fapi2_security",
            Self::Fapi2MessageSigning => "fapi2_message_signing",
            Self::Fapi1Advanced => "fapi1_advanced",
            Self::FapiCiba => "fapi_ciba",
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
                    "the security profile is `fapi2_security`, `fapi2_message_signing`, \
                     `fapi1_advanced` or `fapi_ciba`, or none",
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
        // Every profile, FAPI-CIBA among them, refuses tokens sent to an
        // address: checked before the grants, so that it holds for a
        // profile that allows the backchannel authentication grant.
        if settings.backchannel_delivery_mode == Some(BackchannelDeliveryMode::Push) {
            return Some(
                "a client held to a security profile never has the push mode of backchannel \
                 authentication",
            );
        }
        match self {
            // Message Signing keeps every rule of the Security Profile, with
            // its algorithms (Decision 0098).
            Self::Fapi2Security | Self::Fapi2MessageSigning => {
                fapi2_security_breach(self, client_type, settings)
            }
            Self::Fapi1Advanced => fapi1::breach(client_type, settings),
            Self::FapiCiba => fapi_ciba::breach(client_type, settings),
        }
    }

    /// The first rule of the profile about each request that `request`
    /// breaks, as the `error` to answer with and its description; `None`
    /// when it keeps them all. Read once every other check of the request
    /// has passed.
    #[must_use]
    pub fn request_breach(self, request: &RequestShape) -> Option<(&'static str, &'static str)> {
        match self {
            // Its rules about the request are rules of the client: `code`
            // only, PKCE and pushing are checked with its settings. Message
            // Signing adds the request object, checked with it.
            Self::Fapi2Security | Self::Fapi2MessageSigning => None,
            Self::Fapi1Advanced => fapi1::request_breach(request),
            // Its client never reaches the authorization endpoint: it has
            // neither the code grant nor a response type.
            Self::FapiCiba => None,
        }
    }

    /// Whether every request of its client must be a signed request
    /// object, by value or pushed, with `exp`, `nbf` and `aud` within the
    /// bounds of [`LONGEST_REQUEST_OBJECT_SPAN`].
    #[must_use]
    pub const fn requires_request_objects(self) -> bool {
        match self {
            // FAPI-CIBA's client never reaches the authorization endpoint;
            // its backchannel requests are signed, as
            // `signs_backchannel_requests` says.
            Self::Fapi2Security | Self::FapiCiba => false,
            Self::Fapi2MessageSigning | Self::Fapi1Advanced => true,
        }
    }

    /// Whether every backchannel authentication request of its client must
    /// be signed, with `exp` at most [`LONGEST_REQUEST_OBJECT_SPAN`] after
    /// `nbf` and `nbf` at most that before now, whatever the client's
    /// settings say in storage. True of every profile, as Decision 0054
    /// asks, though only a client of FAPI-CIBA may have the grant
    /// (Decision 0104).
    #[must_use]
    pub const fn signs_backchannel_requests(self) -> bool {
        match self {
            Self::Fapi2Security
            | Self::Fapi2MessageSigning
            | Self::Fapi1Advanced
            | Self::FapiCiba => true,
        }
    }

    /// Whether its client must push every request.
    #[must_use]
    pub const fn requires_pushed_requests(self) -> bool {
        match self {
            Self::Fapi2Security | Self::Fapi2MessageSigning => true,
            Self::Fapi1Advanced | Self::FapiCiba => false,
        }
    }

    /// Whether a client assertion of its client must name the issuer
    /// alone, as a string, in `aud`.
    #[must_use]
    pub const fn issuer_audience_only(self) -> bool {
        match self {
            Self::Fapi2Security | Self::Fapi2MessageSigning => true,
            // As FAPI 1.0, which FAPI-CIBA builds on: the plan names the
            // token endpoint.
            Self::Fapi1Advanced | Self::FapiCiba => false,
        }
    }

    /// Whether a refresh token family of its client is bound to its key or
    /// certificate from its start and kept, a refresh answering the same
    /// token, rather than rotated.
    #[must_use]
    pub const fn keeps_refresh_tokens(self) -> bool {
        match self {
            Self::Fapi2Security | Self::Fapi2MessageSigning => true,
            Self::Fapi1Advanced | Self::FapiCiba => false,
        }
    }

    /// Whether a signature the client made, of a client assertion or a
    /// request object, may use `algorithm`.
    #[must_use]
    pub const fn accepts_client_signature(self, algorithm: SignatureAlgorithm) -> bool {
        match self {
            Self::Fapi2Security | Self::Fapi2MessageSigning => matches!(
                algorithm,
                SignatureAlgorithm::Ps256 | SignatureAlgorithm::Es256 | SignatureAlgorithm::EdDsa
            ),
            Self::Fapi1Advanced | Self::FapiCiba => {
                matches!(
                    algorithm,
                    SignatureAlgorithm::Ps256 | SignatureAlgorithm::Es256
                )
            }
        }
    }

    /// Whether the authorization endpoint's signed answers to the client,
    /// in the modes of JWT Secured Authorization Response Mode, may be
    /// signed with `algorithm`. Checked when the client is saved, at every
    /// request with the other rules, and again when an answer is signed:
    /// an answer the profile does not accept is never sent.
    ///
    /// Each profile answers here for itself. FAPI 1.0 Advanced and
    /// FAPI-CIBA accept `PS256` and `ES256` alone; FAPI 2.0 Message Signing takes the
    /// Security Profile's algorithms (Decision 0098). The match below makes
    /// adding a profile without its answer a compiler error. See Decision
    /// 0093.
    #[must_use]
    pub const fn accepts_answer_signature(self, algorithm: IdTokenAlgorithm) -> bool {
        match self {
            // The algorithms of the FAPI 2.0 Security Profile, for every
            // signature Hodor makes for the client.
            Self::Fapi2Security | Self::Fapi2MessageSigning => matches!(
                algorithm,
                IdTokenAlgorithm::Ps256 | IdTokenAlgorithm::Es256 | IdTokenAlgorithm::EdDsa
            ),
            // FAPI 1.0 Advanced, section 8.6: `PS256` or `ES256`, which
            // FAPI-CIBA keeps.
            Self::Fapi1Advanced | Self::FapiCiba => {
                matches!(algorithm, IdTokenAlgorithm::Ps256 | IdTokenAlgorithm::Es256)
            }
        }
    }

    /// The longest a pushed request of the client may live, given the
    /// tenant's `lifetime`.
    #[must_use]
    pub fn pushed_lifetime(self, lifetime: Duration) -> Duration {
        match self {
            Self::Fapi2Security | Self::Fapi2MessageSigning => {
                lifetime.min(LONGEST_PROFILE_PUSHED_LIFETIME)
            }
            Self::Fapi1Advanced | Self::FapiCiba => lifetime,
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
/// Decision 0092, for `profile`, which is that profile or FAPI 2.0 Message
/// Signing: the algorithms of Hodor's signatures are read from it.
fn fapi2_security_breach(
    profile: SecurityProfile,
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
        || !profile.accepts_answer_signature(settings.authorization_algorithm)
        || !profile.accepts_answer_signature(settings.introspection_algorithm)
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

#[cfg(test)]
mod fapi1_tests;

#[cfg(test)]
mod fapi_ciba_tests;
