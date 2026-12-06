//! What happens to providers and links, as other contexts hear about it.
//!
//! No event carries a secret, and none carries a subject: a subject
//! identifies a person at another organization, and events are kept for
//! a long time and read by many.

use crate::domain::provider::ProviderId;
use crate::domain::routing::RoutingRuleId;
use hodor_kernel::{DomainEvent, GroupId, UserId};
use serde::Serialize;

/// An event of the federation context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum FederationEvent {
    /// A provider was added.
    ProviderCreated {
        /// The provider.
        provider_id: ProviderId,
        /// Its name in addresses.
        alias: String,
        /// How Hodor talks to it.
        kind: &'static str,
    },
    /// A provider's settings were changed.
    ProviderChanged {
        /// The provider.
        provider_id: ProviderId,
        /// Its name in addresses.
        alias: String,
        /// The names of the settings that changed, never their values.
        settings: Vec<&'static str>,
    },
    /// A provider's secret was replaced.
    ProviderSecretChanged {
        /// The provider.
        provider_id: ProviderId,
        /// Its name in addresses.
        alias: String,
    },
    /// A provider stopped signing people in, or was disabled again with
    /// another policy.
    ProviderDisabled {
        /// The provider.
        provider_id: ProviderId,
        /// Its name in addresses.
        alias: String,
        /// The disable policy of this time: `keep`, `end_sessions` or
        /// `unlink`.
        policy: &'static str,
    },
    /// A run of a disable policy reached its last person, or was stopped
    /// by enabling the provider.
    ProviderPolicyApplied {
        /// The provider.
        provider_id: ProviderId,
        /// Its name in addresses.
        alias: String,
        /// `end_sessions` or `unlink`.
        policy: &'static str,
        /// How many people it reached.
        people: u32,
        /// `false` when enabling the provider stopped it.
        complete: bool,
    },
    /// A provider signs people in again.
    ProviderEnabled {
        /// The provider.
        provider_id: ProviderId,
        /// Its name in addresses.
        alias: String,
    },
    /// An external identity was linked to a user.
    IdentityLinked {
        /// The provider.
        provider_id: ProviderId,
        /// The user.
        user_id: UserId,
        /// Where: `sign_in`, or `account_page` when the person linked it
        /// there.
        through: &'static str,
        /// How the account was proved: `new_person`, `password`,
        /// `passkey`, `another_provider`, `trusted_domain` or
        /// `recent_sign_in`.
        proof: &'static str,
    },
    /// Linking from the account page, or a link waiting at a sign-in, was
    /// refused. The person is told only that it did not work, or that the
    /// identity is linked already; this is where the reason is kept.
    LinkRefused {
        /// The provider, if the tenant has it.
        provider_id: Option<ProviderId>,
        /// The person of the session, or of the sign-in, that tried.
        user_id: UserId,
        /// Why, as a fixed name.
        reason: &'static str,
        /// What the check of the provider's answer said, if that is why.
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    /// A sign-in through a provider was refused. The person is told only
    /// that it did not work; this is where the reason is kept.
    SignInRefused {
        /// The provider named, if the tenant has it.
        provider_id: Option<ProviderId>,
        /// Why, as a fixed name.
        reason: &'static str,
        /// What the check of the provider's answer said, if that is why.
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    /// A link was removed.
    IdentityUnlinked {
        /// The provider.
        provider_id: ProviderId,
        /// The user.
        user_id: UserId,
        /// Where: `account_page`, or `provider_disabled` for a link the
        /// `unlink` policy removed.
        through: &'static str,
        /// How it was decided: `recent_sign_in` on the account page,
        /// `administrator` for a policy.
        proof: &'static str,
    },
    /// A sign-in after the first changed a field of the person, or left
    /// out a value that breaks its rule, as the provider's precedence
    /// says. Never a name or a value.
    ProfileSynchronized {
        /// The provider.
        provider_id: ProviderId,
        /// The person.
        user_id: UserId,
        /// How many fields changed.
        changed: u32,
        /// How many values were left out.
        left_out: u32,
    },
    /// A sign-in, an unlink, a policy or a changed mapping gave or took
    /// away a mapped group.
    GroupsSynchronized {
        /// The provider.
        provider_id: ProviderId,
        /// The person.
        user_id: UserId,
        /// The groups given.
        added: Vec<GroupId>,
        /// The groups taken away.
        removed: Vec<GroupId>,
        /// How many claims the mappings name could not be read.
        unknown_claims: u32,
        /// `sign_in`, `unlink` or `mapping_changed`.
        through: &'static str,
    },
    /// A routing rule was added.
    RoutingRuleCreated {
        /// The rule.
        rule_id: RoutingRuleId,
        /// What administrators read.
        name: String,
    },
    /// A routing rule was replaced.
    RoutingRuleChanged {
        /// The rule.
        rule_id: RoutingRuleId,
        /// What administrators read.
        name: String,
    },
    /// A routing rule was removed.
    RoutingRuleRemoved {
        /// The rule.
        rule_id: RoutingRuleId,
        /// What administrators read.
        name: String,
    },
}

impl DomainEvent for FederationEvent {
    fn event_type(&self) -> &'static str {
        match self {
            Self::ProviderCreated { .. } => "federation.provider_created",
            Self::ProviderChanged { .. } => "federation.provider_changed",
            Self::ProviderSecretChanged { .. } => "federation.provider_secret_changed",
            Self::ProviderDisabled { .. } => "federation.provider_disabled",
            Self::ProviderEnabled { .. } => "federation.provider_enabled",
            Self::ProviderPolicyApplied { .. } => "federation.provider_policy_applied",
            Self::ProfileSynchronized { .. } => "federation.profile_synchronized",
            Self::GroupsSynchronized { .. } => "federation.groups_synchronized",
            Self::IdentityLinked { .. } => "federation.identity_linked",
            Self::IdentityUnlinked { .. } => "federation.identity_unlinked",
            Self::SignInRefused { .. } => "federation.sign_in_refused",
            Self::LinkRefused { .. } => "federation.link_refused",
            Self::RoutingRuleCreated { .. } => "federation.routing_rule_created",
            Self::RoutingRuleChanged { .. } => "federation.routing_rule_changed",
            Self::RoutingRuleRemoved { .. } => "federation.routing_rule_removed",
        }
    }
}
