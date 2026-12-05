//! The federation context.
//!
//! Lets a person sign in to a tenant with an identity they already have
//! somewhere else. It knows the identity providers a tenant trusts and
//! which external identity belongs to which user.
//!
//! The specification of what is built is
//! `docs/architecture/contexts/federation.md`; this crate follows it.

mod application;
mod domain;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

/// What other crates may use from this context.
pub mod api {
    pub use crate::application::apple::{MAX_POSTED_USER_BYTES, form_post_address};
    pub use crate::application::facebook::{FACEBOOK_GRAPH_VERSION, FacebookClient};
    pub use crate::application::github::GitHubClient;
    pub use crate::application::openid::{AuthorizationRequest, OpenIdClient, VerifiedIdentity};
    pub use crate::application::ports::{
        DirectoryAnswer, DirectoryClient, DirectoryEntry, DirectoryQuery, HeldKeys, HmacSha256,
        LinkStore, LockoutPolicy, PendingAuthorizationStore, ProviderStore,
    };
    pub use crate::application::saml::{
        MAX_SAML_POSTED_BYTES, SamlClient, saml_assertion_consumer_address, saml_metadata_address,
        saml_service_provider,
    };
    pub use crate::application::service::{
        CLIENT_SECRET as CLIENT_SECRET_PURPOSE, ChangeProvider, CreateProvider, FederationService,
        LINKED_AT_SIGN_IN, THROUGH_ACCOUNT_PAGE,
    };
    pub use crate::application::sign_in::CODE_VERIFIER as CODE_VERIFIER_PURPOSE;
    pub use crate::application::sign_in::{
        EXTERNAL_STEP, ExternalIdentityAuthenticator, ExternalSignIn, LINK_MARK, LinkAnswer,
        ListedLink, OfferedProvider, callback_address,
    };
    pub use crate::domain::event::FederationEvent;
    pub use crate::domain::link::{ExternalIdentity, LinkId, LinkingSession, Subject};
    pub use crate::domain::lists::{
        PROVIDER_KINDS, PROVIDER_STATUSES, PROVIDERS, provider_matches, provider_named,
        provider_value,
    };
    pub use crate::domain::pending_authorization::{KeptAnswer, PendingAuthorization};
    pub use crate::domain::provider::{
        Alias, AppleSettings, ClaimAttributes, CustomAttributes, DirectorySettings, HeldKey,
        HeldKeyId, IdentityProvider, LONGEST_CLAIM_VALUE, MAX_ALLOWED_TENANTS,
        MAX_CUSTOM_ATTRIBUTES, MicrosoftSettings, PERSONAL_ACCOUNTS_TENANT, ProviderId,
        ProviderKind, ProviderSettings, ProviderSnapshot, ProviderStatus, SamlSettings,
        claims_from, custom_values_from, directory_host, is_tenant_identifier,
    };
}
