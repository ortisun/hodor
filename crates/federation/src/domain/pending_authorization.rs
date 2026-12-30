//! The pending authorization of one sign-in to a provider and back.

use crate::domain::link::Subject;
use crate::domain::provider::ProviderId;
use hodor_authentication::api::TransactionId;
use hodor_kernel::{SealedSecret, Timestamp, UserId};

/// What Hodor remembers while a person is away at a provider. It belongs
/// to one sign-in in progress, or to one session for a link begun from the
/// account page, and is used once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAuthorization {
    /// The sign-in the pending authorization belongs to; for a link, the
    /// session's identifier in its place.
    pub transaction_id: TransactionId,
    /// For a link, the person it is for; `None` for a sign-in.
    pub link_user_id: Option<UserId>,
    /// The provider the answer will be checked against.
    pub provider_id: ProviderId,
    /// The SHA-256 hash of the state sent to the provider.
    pub state_hash: [u8; 32],
    /// The nonce the provider must put in its token.
    pub nonce: String,
    /// The PKCE verifier, sealed.
    pub code_verifier: SealedSecret,
    /// The address the provider sends the person back to.
    pub redirect_uri: String,
    /// The tenant's host the person left from, `None` for the
    /// installation's address. An answer posted at the other address is
    /// not checked.
    pub host: Option<String>,
    /// When the pending authorization can no longer be finished.
    pub expires_at: Timestamp,
    /// What the answer a provider posted by a form said, a SAML identity
    /// provider's response or Apple's, checked when it arrived. Kept once;
    /// `None` until then, and for every other kind. What was posted is
    /// never kept.
    pub kept_answer: Option<KeptAnswer>,
    /// The SHA-256 of the receipt given to the browser that posted the
    /// answer that claimed this pending authorization: only that browser
    /// can finish with it.
    pub receipt_hash: Option<[u8; 32]>,
}

/// What an answer posted by a form said, a SAML response or Apple's, once
/// it was checked on arrival.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeptAnswer {
    /// It passed every check: who the person is.
    Verified {
        /// The `NameID`, or the subject of Apple's ID token.
        subject: Subject,
        /// The address, if the identity provider gave one.
        email: Option<String>,
        /// Whether the provider vouched for the address. A SAML response
        /// never says.
        email_verified: bool,
        /// The name, if the identity provider gave one.
        name: Option<String>,
        /// The standard claims the provider's claim attributes gave, by the
        /// claim's name, as given.
        claims: std::collections::BTreeMap<String, String>,
        /// The attributes the provider's group mappings name, each with
        /// every value it carried.
        groups: crate::domain::lifecycle::GroupClaims,
    },
    /// It was refused, for this reason.
    Refused {
        /// The fixed name of the reason, such as `signature`.
        reason: &'static str,
    },
}

/// Reasons an answer is refused for that are not the checks of
/// `hodor-saml`: of a SAML response, and of Apple's answer, whose ID token
/// failed a check or whose code could not be exchanged.
const OTHER_REFUSALS: [&str; 5] = [
    "another_kind",
    "certificate_unusable",
    "subject",
    "answer_refused",
    "provider_unavailable",
];

impl KeptAnswer {
    /// The reason of a refusal read from storage, as its fixed name.
    #[must_use]
    pub fn refusal_named(name: &str) -> Option<&'static str> {
        hodor_saml::Reason::from_name(name)
            .map(hodor_saml::Reason::as_str)
            .or_else(|| OTHER_REFUSALS.into_iter().find(|other| *other == name))
    }
}
