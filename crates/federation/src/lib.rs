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
    pub use crate::application::address::{
        HostAddress, SignInAddress, callback_address_under, form_post_address_under,
        saml_assertion_consumer_address_under,
    };
    pub use crate::application::apple::{MAX_POSTED_USER_BYTES, form_post_address};
    pub use crate::application::facebook::{FACEBOOK_GRAPH_VERSION, FacebookClient};
    pub use crate::application::github::GitHubClient;
    pub use crate::application::openid::{AuthorizationRequest, OpenIdClient, VerifiedIdentity};
    pub use crate::application::ports::{
        DirectoryAnswer, DirectoryClient, DirectoryEntry, DirectoryQuery, HeldKeys, HmacSha256,
        HostOrigins, LinkStore, LockoutPolicy, MappedMembership, MappedMembershipStore,
        PendingAuthorizationStore, PendingLinkStore, PersonSessions, ProviderStore,
        RoutingRuleStore, VerifiedDomains,
    };
    pub use crate::application::routing::{
        Given, NamedRoutingRule, Route, RouteQuestion, RoutingPorts, RoutingService,
    };
    pub use crate::application::saml::{
        MAX_SAML_POSTED_BYTES, SamlClient, SamlDecryption, saml_assertion_consumer_address,
        saml_metadata_address, saml_service_provider,
    };
    pub use crate::application::service::{
        CLIENT_SECRET as CLIENT_SECRET_PURPOSE, ChangeProvider, CreateProvider, FederationService,
        GROUPS_AT_MAPPING_CHANGED, GROUPS_AT_SIGN_IN, GROUPS_AT_UNLINK, LINKED_AT_SIGN_IN,
        PROOF_ADMINISTRATOR, PROOF_ANOTHER_PROVIDER, PROOF_NEW_PERSON, PROOF_PASSKEY,
        PROOF_PASSWORD, PROOF_RECENT_SIGN_IN, PROOF_TRUSTED_DOMAIN, PROVIDER_DISABLED,
        PolicyProgress, THROUGH_ACCOUNT_PAGE,
    };
    pub use crate::application::sign_in::CODE_VERIFIER as CODE_VERIFIER_PURPOSE;
    pub use crate::application::sign_in::logout::{
        SAML_SESSION_PURPOSE, SamlAssociation, SamlSessionStore, Upstream, UpstreamSession,
    };
    pub use crate::application::sign_in::{
        EXTERNAL_STEP, ExternalIdentityAuthenticator, ExternalSignIn, LINK_MARK, LinkAnswer,
        ListedLink, OfferedProvider, callback_address,
    };
    pub use crate::domain::event::FederationEvent;
    pub use crate::domain::lifecycle::{
        CUSTOM_ATTRIBUTE_FIELD, DisablePolicy, GroupClaim, GroupClaims, GroupMapping,
        LONGEST_MAPPED_VALUE, MAX_GROUP_MAPPINGS, MAX_PRECEDENCE_FIELDS, MOST_CLAIM_VALUES,
        PEOPLE_PER_BATCH, PolicyRun, Precedence, Precedences, maps_groups, precedences_from,
    };
    pub use crate::domain::link::{ExternalIdentity, LinkId, LinkingSession, Subject};
    pub use crate::domain::lists::{
        PROVIDER_KINDS, PROVIDER_STATUSES, PROVIDERS, provider_matches, provider_named,
        provider_value,
    };
    pub use crate::domain::pending_authorization::{KeptAnswer, PendingAuthorization};
    pub use crate::domain::pending_link::{PENDING_LINK_LIFETIME, PendingLink, proof_of_account};
    pub use crate::domain::provider::{
        Alias, AppleSettings, ClaimAttributes, CustomAttributes, DirectorySettings, HeldKey,
        HeldKeyId, IdentityProvider, LONGEST_CLAIM_VALUE, MAX_ALLOWED_TENANTS,
        MAX_AUTOMATIC_LINKING_DOMAINS, MAX_CUSTOM_ATTRIBUTES, MicrosoftSettings,
        PERSONAL_ACCOUNTS_TENANT, ProviderId, ProviderKind, ProviderSettings, ProviderSnapshot,
        ProviderStatus, SETTING_NAMES, SamlSettings, claims_from, custom_values_from,
        directory_host, is_tenant_identifier, signing_keys,
    };
    pub use crate::domain::routing::{
        CheckedRuleInput, DEFAULT_PRIORITY, LONGEST_RULE_NAME, MOST_ROUTING_RULES,
        MOST_RULE_DOMAINS, MOST_RULE_NETWORKS, MOST_RULE_PROVIDERS, NetworkRange, PRIORITIES,
        RoutedDomain, RoutingRule, RoutingRuleId, RoutingRuleInput, RoutingRuleParts,
        RoutingRuleSnapshot, SignInFacts, deciding_rule, domain_given, domain_is_named,
        domain_of_address, routes_by_address, routing_rule_invalid,
        routing_rule_modified_concurrently, routing_rule_not_found, too_many_routing_rules,
        tried_for, unknown_provider,
    };
    pub use hodor_saml::{
        BrowserRequest as SamlBrowserRequest, EncryptedElement as SamlEncryptedElement,
        EncryptionKey as SamlEncryptionKey, LoginRequest as SamlLoginRequest,
        LoginResponse as SamlLoginResponse, LogoutRedirect as SamlLogoutRedirect,
        LogoutRequest as SamlLogoutRequest, NameIdFormat as SamlNameIdFormat, RsaKey as SamlRsaKey,
        identity_provider_metadata, login_request, read_service_provider,
        read_service_provider_with_pins, request_id as saml_request_id,
    };
}
