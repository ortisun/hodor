//! What the federation context needs from storage.

use crate::domain::link::{ExternalIdentity, LinkId, Subject};
use crate::domain::pending_authorization::{KeptAnswer, PendingAuthorization};
use crate::domain::pending_link::PendingLink;
use crate::domain::provider::{Alias, HeldKey, IdentityProvider, ProviderId};
use crate::domain::routing::{RoutingRule, RoutingRuleId};
use hodor_authentication::api::{LockoutRules, TransactionId};
use hodor_kernel::{Caller, DomainError, GroupId, Timestamp, UnitOfWork, UserId};
use hodor_kernel::{Secret, TenantContext};

/// Stores identity providers. Every method works inside the tenant the
/// unit of work is bound to.
#[async_trait::async_trait]
pub trait ProviderStore: Send + Sync {
    /// Stores a new provider.
    ///
    /// # Errors
    ///
    /// Returns `federation.alias_taken` if the tenant already has a
    /// provider with this alias.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        provider: &IdentityProvider,
    ) -> Result<(), DomainError>;

    /// Stores a changed provider, if nobody changed it since it was read:
    /// its stored version must be the one it was read with. The stored
    /// version becomes one more.
    ///
    /// # Errors
    ///
    /// Returns `federation.provider_modified_concurrently` otherwise.
    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        provider: &IdentityProvider,
    ) -> Result<(), DomainError>;

    /// The provider with this identifier, if the tenant has it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: ProviderId,
    ) -> Result<Option<IdentityProvider>, DomainError>;

    /// The provider with this alias, if the tenant has it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn find_by_alias(
        &self,
        uow: &mut dyn UnitOfWork,
        alias: &Alias,
    ) -> Result<Option<IdentityProvider>, DomainError>;

    /// The tenant's providers, ordered by alias.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<IdentityProvider>, DomainError>;

    /// The provider with this identifier, locked for the worker that
    /// applies its disable policy until the unit of work ends: `None` when
    /// the tenant has none, or another worker holds it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn take_for_run(
        &self,
        uow: &mut dyn UnitOfWork,
        id: ProviderId,
    ) -> Result<Option<IdentityProvider>, DomainError>;

    /// The page of the tenant's providers `query` asks for: those that
    /// match its filters and its search, in its order, after its cursor,
    /// as `ListQuery::select` reads them.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        query: &hodor_kernel::list::ListQuery,
    ) -> Result<hodor_kernel::Page<IdentityProvider>, DomainError>;
}

/// Stores links between external identities and users. Every method
/// works inside the tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait LinkStore: Send + Sync {
    /// Stores a new link. Returns `false`, storing nothing, if the
    /// provider's subject already belongs to a user.
    ///
    /// # Errors
    ///
    /// Returns `federation.provider_not_found` if the tenant has no such
    /// provider.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        link: &ExternalIdentity,
    ) -> Result<bool, DomainError>;

    /// The link of a provider's subject, if there is one. Found by these
    /// two and by nothing else.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        subject: &Subject,
    ) -> Result<Option<ExternalIdentity>, DomainError>;

    /// Records when a link last signed its user in. Returns whether there
    /// was such a link.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn mark_used(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        subject: &Subject,
        now: Timestamp,
    ) -> Result<bool, DomainError>;

    /// The link with this identifier, if the tenant has it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: LinkId,
    ) -> Result<Option<ExternalIdentity>, DomainError>;

    /// The external identities of a user, oldest link first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn list_for_user(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
    ) -> Result<Vec<ExternalIdentity>, DomainError>;

    /// Removes a link. Returns the user it belonged to, if there was one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        subject: &Subject,
    ) -> Result<Option<UserId>, DomainError>;

    /// The people linked to a provider, each once, by identifier, after
    /// `after`, at most `limit`.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn people_of(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        after: Option<UserId>,
        limit: u32,
    ) -> Result<Vec<UserId>, DomainError>;

    /// Removes every link of a person to a provider. Returns how many
    /// there were.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove_of_person(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        user_id: UserId,
    ) -> Result<u32, DomainError>;
}

/// A group a provider gave a person through its group mappings: the
/// record that lets the provider take away only what it gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MappedMembership {
    /// The provider that gave it.
    pub provider_id: ProviderId,
    /// The person.
    pub user_id: UserId,
    /// The group.
    pub group_id: GroupId,
    /// When the provider gave it.
    pub given_at: Timestamp,
}

/// Stores which groups a provider gave which person. Every method works
/// inside the tenant the unit of work is bound to. See
/// `docs/architecture/contexts/federation.md`, "Giving and taking away".
#[async_trait::async_trait]
pub trait MappedMembershipStore: Send + Sync {
    /// Records that a provider gave a person a group. Recording it again
    /// changes nothing.
    ///
    /// # Errors
    ///
    /// Returns `federation.provider_not_found` if the tenant has no such
    /// provider.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        membership: &MappedMembership,
    ) -> Result<(), DomainError>;

    /// Every group any provider gave a person, by provider then group.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn of_person(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
    ) -> Result<Vec<MappedMembership>, DomainError>;

    /// Removes the record that a provider gave a person a group. Returns
    /// whether there was one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        user_id: UserId,
        group_id: GroupId,
    ) -> Result<bool, DomainError>;

    /// The records whose group none of their provider's mappings gives any
    /// more, by provider, person and group, at most `limit`.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn unbacked(
        &self,
        uow: &mut dyn UnitOfWork,
        limit: u32,
    ) -> Result<Vec<MappedMembership>, DomainError>;
}

/// Ends every session of a person and revokes every grant, with the
/// refresh token families and access tokens issued from them, for the
/// disable policies of providers. The composition roots fill it with the
/// object that answers the identity context's `PersonAccess`: the
/// federation context depends on neither the session nor the OAuth
/// context.
#[async_trait::async_trait]
pub trait PersonSessions: Send + Sync {
    /// Ends what `person` holds, with `reason`, in the caller's unit of
    /// work.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails. After an error the unit of work
    /// must be abandoned.
    async fn end(
        &self,
        uow: &mut dyn UnitOfWork,
        person: UserId,
        reason: &'static str,
        caller: Caller,
    ) -> Result<(), DomainError>;
}

/// Stores the pending authorization of a sign-in in progress. Every method works inside
/// the tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait PendingAuthorizationStore: Send + Sync {
    /// Stores the pending authorization of a sign-in, replacing the one it had.
    ///
    /// # Errors
    ///
    /// Returns `federation.provider_not_found` if the tenant has no such
    /// provider.
    async fn put(
        &self,
        uow: &mut dyn UnitOfWork,
        pending: &PendingAuthorization,
    ) -> Result<(), DomainError>;

    /// Takes the pending authorization of a sign-in away and returns it, if it had one.
    /// Of several callers at the same moment, one gets it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn take(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction_id: TransactionId,
    ) -> Result<Option<PendingAuthorization>, DomainError>;

    /// Claims, for one SAML response, the pending authorization of this
    /// provider whose state hashes to `state_hash`, if it has not expired at
    /// `now` and no response claimed it before: in one step, the hash of the
    /// receipt given to the browser that posted the response is kept there,
    /// and the pending authorization is returned. Of several responses at
    /// once, one claims it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn claim(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        state_hash: [u8; 32],
        receipt_hash: [u8; 32],
        now: Timestamp,
    ) -> Result<Option<PendingAuthorization>, DomainError>;

    /// Keeps the answer to the SAML response that claimed the pending
    /// authorization with this receipt, if it has none yet. Returns whether
    /// it was kept.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn answer(
        &self,
        uow: &mut dyn UnitOfWork,
        provider_id: ProviderId,
        state_hash: [u8; 32],
        receipt_hash: [u8; 32],
        answer: &KeptAnswer,
    ) -> Result<bool, DomainError>;

    /// Removes up to `limit` pending authorizations of the tenant that had
    /// expired at `now`, and says how many. Nobody can finish one of them
    /// any more.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove_expired(
        &self,
        uow: &mut dyn UnitOfWork,
        now: Timestamp,
        limit: u32,
    ) -> Result<u64, DomainError>;
}

/// Stores the link waiting at a sign-in for the person to prove the
/// account it is for. Every method works inside the tenant the unit of
/// work is bound to.
#[async_trait::async_trait]
pub trait PendingLinkStore: Send + Sync {
    /// Stores the pending link of a sign-in, replacing the one it had.
    ///
    /// # Errors
    ///
    /// Returns `federation.provider_not_found` if the tenant has no such
    /// provider.
    async fn put(&self, uow: &mut dyn UnitOfWork, pending: &PendingLink)
    -> Result<(), DomainError>;

    /// The pending link of a sign-in, if it has one, left in place.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction_id: TransactionId,
    ) -> Result<Option<PendingLink>, DomainError>;

    /// Takes the pending link of a sign-in away and returns it, if it had
    /// one. Of several callers at the same moment, one gets it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn take(
        &self,
        uow: &mut dyn UnitOfWork,
        transaction_id: TransactionId,
    ) -> Result<Option<PendingLink>, DomainError>;
}

/// What to ask a directory about one person.
#[derive(Debug)]
pub struct DirectoryQuery {
    /// The directory's address, such as `ldaps://ldap.example.com`.
    pub address: String,
    /// The name Hodor binds with to search.
    pub bind_name: String,
    /// The password of that name.
    pub bind_password: Secret<String>,
    /// Where people are searched for.
    pub base: String,
    /// The filter, with what the person typed already escaped and in
    /// its place.
    pub filter: String,
    /// The attributes to read from the entry that is found.
    pub attributes: Vec<String>,
}

/// One entry of a directory, as far as it was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryEntry {
    /// The entry's own name in the directory.
    pub name: String,
    /// Attribute names and their values. A value is bytes: not every
    /// directory's every attribute is text.
    pub attributes: Vec<(String, Vec<Vec<u8>>)>,
}

impl DirectoryEntry {
    /// The first value of an attribute, by its name in any case.
    #[must_use]
    pub fn first(&self, attribute: &str) -> Option<&[u8]> {
        self.attributes
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(attribute))
            .and_then(|(_, values)| values.first())
            .map(Vec::as_slice)
    }

    /// Every value of an attribute, by its name in any case.
    #[must_use]
    pub fn values(&self, attribute: &str) -> Vec<&[u8]> {
        self.attributes
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(attribute))
            .flat_map(|(_, values)| values.iter().map(Vec::as_slice))
            .collect()
    }
}

/// What a directory said about a person and a password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectoryAnswer {
    /// Exactly one entry was found, and the directory accepted the
    /// password for it.
    Verified(DirectoryEntry),
    /// Nobody is signed in. The reason is a fixed name, for the record:
    /// `not_found`, `ambiguous` or `wrong_password`.
    Refused(&'static str),
}

/// Asks a directory. Implemented by `hodor-adapters-ldap`.
#[async_trait::async_trait]
pub trait DirectoryClient: Send + Sync {
    /// Binds as Hodor, searches for the one entry the query's filter
    /// matches, and binds as that entry with `password`. The caller has
    /// already refused an empty password; an implementation refuses one
    /// as well.
    ///
    /// # Errors
    ///
    /// Returns `federation.provider_unavailable` if the directory cannot
    /// be reached or refuses Hodor's own name.
    async fn verify(
        &self,
        query: &DirectoryQuery,
        password: &Secret<String>,
    ) -> Result<DirectoryAnswer, DomainError>;
}

/// Keys the key provider holds for providers, such as Apple's: handed to
/// it once and used through it. Filled by the composition root with the
/// keys context's imported keys.
#[async_trait::async_trait]
pub trait HeldKeys: Send + Sync {
    /// Hands a private key, one PEM block of a PKCS#8 document on P-256,
    /// to the key provider that makes signing keys, and answers what Hodor
    /// keeps of it. The document is not kept.
    ///
    /// # Errors
    ///
    /// Returns `federation.client_secret_invalid` if the document is not
    /// such a key, and what the key provider answers otherwise.
    async fn hold(
        &self,
        tenant: &TenantContext,
        private_key: &Secret<String>,
    ) -> Result<HeldKey, DomainError>;

    /// Signs `message` with a held key, with ES256, in the JOSE encoding.
    ///
    /// # Errors
    ///
    /// Returns an error if the key provider cannot or will not sign.
    async fn sign(
        &self,
        tenant: &TenantContext,
        key: &HeldKey,
        message: &[u8],
    ) -> Result<Vec<u8>, DomainError>;
}

/// HMAC-SHA256, for the proof that goes with every call to Facebook's
/// Graph interface. Implemented by `hodor-adapters-crypto`: Hodor
/// implements no cryptography of its own.
pub trait HmacSha256: Send + Sync {
    /// The HMAC-SHA256 of `message` under `key`.
    fn mac(&self, key: &[u8], message: &[u8]) -> [u8; 32];
}

/// The tenant's rules for counting attempts. They belong to the tenant
/// context, which the composition root asks.
#[async_trait::async_trait]
pub trait LockoutPolicy: Send + Sync {
    /// The rules of this tenant.
    ///
    /// # Errors
    ///
    /// Returns an error if they cannot be read.
    async fn rules(&self, tenant: &TenantContext) -> Result<LockoutRules, DomainError>;
}

/// Stores routing rules. Every method works inside the tenant the unit of
/// work is bound to.
#[async_trait::async_trait]
pub trait RoutingRuleStore: Send + Sync {
    /// Stores a new rule.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn insert(&self, uow: &mut dyn UnitOfWork, rule: &RoutingRule)
    -> Result<(), DomainError>;

    /// Stores a replaced rule, if nobody changed it since it was read: its
    /// stored version must be the one it was read with. The stored version
    /// becomes one more.
    ///
    /// # Errors
    ///
    /// Returns `federation.routing_rule_modified_concurrently` otherwise.
    async fn update(&self, uow: &mut dyn UnitOfWork, rule: &RoutingRule)
    -> Result<(), DomainError>;

    /// Removes a rule. Returns whether the tenant had it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        id: RoutingRuleId,
    ) -> Result<bool, DomainError>;

    /// The rule with this identifier, if the tenant has it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: RoutingRuleId,
    ) -> Result<Option<RoutingRule>, DomainError>;

    /// Every rule of the tenant, by priority, lowest first, then oldest
    /// first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<RoutingRule>, DomainError>;
}

/// Whether the tenant holds a domain verified, `verified` or `failing`.
/// The domains belong to the tenant context; an implementation reads
/// `platform.verified_domain` under the tenant's own identifier, so that a
/// domain another tenant holds is answered as one nobody holds.
#[async_trait::async_trait]
pub trait VerifiedDomains: Send + Sync {
    /// Whether the tenant of the unit of work holds `name`, written as
    /// verified domains are, verified.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn holds(&self, uow: &mut dyn UnitOfWork, name: &str) -> Result<bool, DomainError>;
}

/// The origin of the tenant's own host, `https://` and its name with a port
/// that is not 443, or `None` when the tenant has no host. The hosts belong
/// to the tenant context.
#[async_trait::async_trait]
pub trait HostOrigins: Send + Sync {
    /// The origin of the host of `tenant`, if it has one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn origin_of(&self, tenant: &TenantContext) -> Result<Option<String>, DomainError>;
}
