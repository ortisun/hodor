//! What the tenant context needs from storage.

use crate::domain::domains::{DomainName, TenantDomain, TenantDomainId, TxtAnswer};
use crate::domain::host::{TenantHost, TenantHostId};
use crate::domain::logo::{Logo, LogoOwner};
use crate::domain::posture::{PostureAcceptance, PostureAcceptanceId, PostureCheck, PostureDay};
use crate::domain::purge::{AuditChainEnd, TenantPurge};
use crate::domain::slug::Slug;
use crate::domain::support::{SupportGrant, SupportGrantId};
use crate::domain::tenant::{Tenant, TenantStatus};
use hodor_kernel::{DomainError, PublicKey, TenantContext, TenantId, Timestamp, UnitOfWork};

/// Stores and loads the tenant aggregate. Every method works inside the
/// tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait TenantRepository: Send + Sync {
    /// Stores a new tenant.
    ///
    /// # Errors
    ///
    /// Returns a `Conflict` error with code `tenant.slug_taken` if another
    /// tenant already has the slug.
    async fn insert(&self, uow: &mut dyn UnitOfWork, tenant: &Tenant) -> Result<(), DomainError>;

    /// Loads the tenant the unit of work is bound to, if it exists.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn get(&self, uow: &mut dyn UnitOfWork) -> Result<Option<Tenant>, DomainError>;

    /// Stores changes to a tenant loaded earlier.
    ///
    /// The tenant's version must be the one that was loaded. On success the
    /// stored version is one higher.
    ///
    /// # Errors
    ///
    /// Returns a `Conflict` error with code `tenant.modified_concurrently`
    /// if the stored version differs, and `NotFound` if the tenant does not
    /// exist.
    async fn update(&self, uow: &mut dyn UnitOfWork, tenant: &Tenant) -> Result<(), DomainError>;
}

/// What the directory knows about a tenant: enough to route a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryEntry {
    /// The tenant's slug.
    pub slug: Slug,
    /// The tenant's identifier.
    pub tenant_id: TenantId,
    /// The tenant's status.
    pub status: TenantStatus,
}

/// Finds tenants across the installation. This is the one port of the
/// context that is not bound to a tenant, because it is how a tenant is
/// found in the first place.
#[async_trait::async_trait]
pub trait TenantDirectory: Send + Sync {
    /// Returns the entry for a slug, if a tenant has it.
    ///
    /// # Errors
    ///
    /// Returns an error if the lookup fails.
    async fn find_by_slug(&self, slug: &str) -> Result<Option<DirectoryEntry>, DomainError>;

    /// Returns every tenant, ordered by slug.
    ///
    /// # Errors
    ///
    /// Returns an error if the lookup fails.
    async fn list(&self) -> Result<Vec<DirectoryEntry>, DomainError>;
}

/// What the purge of deleted tenants needs from storage. Finding work and
/// reading a tenant's audit chain and keys cross tenants; keeping the
/// purge's record and removing rows are done in the system tenant's unit
/// of work, so that rows removed and rows counted are one transaction.
#[async_trait::async_trait]
pub trait TenantPurgeStore: Send + Sync {
    /// Tenants pending deletion whose deletion date is at or before `now`,
    /// and deleted tenants whose purge has not finished; never the system
    /// tenant. At most `limit`.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn due(&self, now: Timestamp, limit: u32) -> Result<Vec<TenantId>, DomainError>;

    /// Every tenant table, in the order the purge empties them: a table
    /// comes after every table whose foreign key refers to it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn tables(&self) -> Result<Vec<String>, DomainError>;

    /// The tenant's last audit record, if it has any.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn audit_chain_end(&self, tenant: TenantId)
    -> Result<Option<AuditChainEnd>, DomainError>;

    /// The names of the tenant's keys held where Hodor cannot delete them.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn keys_held_elsewhere(&self, tenant: TenantId) -> Result<Vec<String>, DomainError>;

    /// The record of a tenant's purge, read in the system tenant.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        tenant: TenantId,
    ) -> Result<Option<TenantPurge>, DomainError>;

    /// Stores a new record in the system tenant.
    ///
    /// # Errors
    ///
    /// Returns a `Conflict` error if the tenant has one already.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        purge: &TenantPurge,
    ) -> Result<(), DomainError>;

    /// Stores the changes to a record read earlier, if it still has the
    /// version it was read at.
    ///
    /// # Errors
    ///
    /// Returns a `Conflict` error if it changed since.
    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        purge: &TenantPurge,
    ) -> Result<(), DomainError>;

    /// Removes every row of `tenant` from `table`, and answers how many.
    ///
    /// # Errors
    ///
    /// Returns an error if the tenant is not deleted, the table is not a
    /// tenant table, or storage fails.
    async fn remove_rows(
        &self,
        uow: &mut dyn UnitOfWork,
        tenant: TenantId,
        table: &str,
    ) -> Result<u64, DomainError>;
}

/// Signs the reports of purges with the system tenant's key, and gives the
/// public key that checks one.
#[async_trait::async_trait]
pub trait ReportSigner: Send + Sync {
    /// Signs `payload` with the system tenant's ES256 key, made first if it
    /// has none, and answers the report in compact form (see
    /// `crate::domain::purge::signing_input`).
    ///
    /// # Errors
    ///
    /// Returns an error if no key can sign.
    async fn sign(&self, system: &TenantContext, payload: &[u8]) -> Result<String, DomainError>;

    /// The public key of the system tenant's key version `key_id`, in any
    /// state, if it exists.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn public_key(
        &self,
        system: &TenantContext,
        key_id: &str,
    ) -> Result<Option<PublicKey>, DomainError>;
}

/// Stores the support grants asked of a tenant. Every method works inside
/// the tenant the unit of work is bound to, the tenant the grants reach.
#[async_trait::async_trait]
pub trait SupportGrantStore: Send + Sync {
    /// Stores a new grant.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        grant: &SupportGrant,
    ) -> Result<(), DomainError>;

    /// Stores changes to a grant loaded earlier. The grant's version must
    /// be the one that was loaded; on success the stored version is one
    /// higher.
    ///
    /// # Errors
    ///
    /// Returns `Conflict` with `tenant.support_grant_modified_concurrently`
    /// if the stored version differs, and `NotFound` with
    /// `tenant.support_grant_not_found` if the tenant has no such grant.
    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        grant: &SupportGrant,
    ) -> Result<(), DomainError>;

    /// Loads a grant of the tenant, if it has one with the identifier.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: SupportGrantId,
    ) -> Result<Option<SupportGrant>, DomainError>;

    /// The `limit` grants of the tenant asked most recently, newest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
        limit: usize,
    ) -> Result<Vec<SupportGrant>, DomainError>;
}

/// Stores the acceptances of a tenant's findings and the score of each of
/// its days. Every method works inside the tenant the unit of work is
/// bound to.
#[async_trait::async_trait]
pub trait PostureStore: Send + Sync {
    /// Stores a new acceptance.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails, and `Conflict` with
    /// `tenant.posture_acceptance_exists` when the finding already has one.
    async fn insert_acceptance(
        &self,
        uow: &mut dyn UnitOfWork,
        acceptance: &PostureAcceptance,
    ) -> Result<(), DomainError>;

    /// Loads an acceptance of the tenant, if it has one with the
    /// identifier.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn acceptance(
        &self,
        uow: &mut dyn UnitOfWork,
        id: PostureAcceptanceId,
    ) -> Result<Option<PostureAcceptance>, DomainError>;

    /// The acceptance of the finding of `check` about `object_id`, if it
    /// has one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn acceptance_of(
        &self,
        uow: &mut dyn UnitOfWork,
        check: PostureCheck,
        object_id: &str,
    ) -> Result<Option<PostureAcceptance>, DomainError>;

    /// Every acceptance of the tenant, the newest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn acceptances(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Vec<PostureAcceptance>, DomainError>;

    /// Removes an acceptance; says whether the tenant had it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove_acceptance(
        &self,
        uow: &mut dyn UnitOfWork,
        id: PostureAcceptanceId,
    ) -> Result<bool, DomainError>;

    /// Removes the acceptances that ended at or before `before`; says how
    /// many.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove_acceptances_ended(
        &self,
        uow: &mut dyn UnitOfWork,
        before: Timestamp,
    ) -> Result<u64, DomainError>;

    /// Holds the tenant's posture until the unit of work ends, so that two
    /// computations that keep a day compare and keep one after the other.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn lock_posture(&self, uow: &mut dyn UnitOfWork) -> Result<(), DomainError>;

    /// The row of the latest day on or before `day`, if any.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn latest_day(
        &self,
        uow: &mut dyn UnitOfWork,
        day: time::Date,
    ) -> Result<Option<PostureDay>, DomainError>;

    /// Keeps the score of a day, replacing the row of that day, and
    /// removes the rows of the days before `oldest`.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn keep_day(
        &self,
        uow: &mut dyn UnitOfWork,
        day: &PostureDay,
        oldest: time::Date,
    ) -> Result<(), DomainError>;

    /// The rows of the days from `from`, included, to `until`, excluded,
    /// the oldest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn days(
        &self,
        uow: &mut dyn UnitOfWork,
        from: time::Date,
        until: time::Date,
    ) -> Result<Vec<PostureDay>, DomainError>;
}

/// Stores a tenant's domains. Every method works inside the tenant the
/// unit of work is bound to.
#[async_trait::async_trait]
pub trait DomainStore: Send + Sync {
    /// Stores a new domain.
    ///
    /// # Errors
    ///
    /// `Conflict` with `tenant.domain_already_claimed` when the tenant has
    /// a domain of that name.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        domain: &TenantDomain,
    ) -> Result<(), DomainError>;

    /// Loads one domain, if the tenant has it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TenantDomainId,
    ) -> Result<Option<TenantDomain>, DomainError>;

    /// Loads the tenant's domain of a name, if it has one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn find_by_name(
        &self,
        uow: &mut dyn UnitOfWork,
        name: &DomainName,
    ) -> Result<Option<TenantDomain>, DomainError>;

    /// Every domain of the tenant, ordered by name.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<TenantDomain>, DomainError>;

    /// How many domains the tenant has, holding a lock of the tenant's
    /// domains until the unit of work ends, so that two claims at once
    /// are counted one after the other.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn count(&self, uow: &mut dyn UnitOfWork) -> Result<usize, DomainError>;

    /// Stores changes to a domain loaded earlier. Its version must be the
    /// one that was loaded; the stored version is then one higher.
    ///
    /// # Errors
    ///
    /// `NotFound` with `tenant.domain_not_found`; `Conflict` with
    /// `tenant.domain_changed` for another version, and with
    /// `tenant.domain_taken` when it becomes held while another tenant
    /// holds its name.
    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        domain: &TenantDomain,
    ) -> Result<(), DomainError>;

    /// Removes a domain of the version `version`. Answers whether it was
    /// removed.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TenantDomainId,
        version: u32,
    ) -> Result<bool, DomainError>;

    /// Loads a domain for a check and holds it until the unit of work
    /// ends; `None` when another unit of work holds it, or it does not
    /// exist.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn take(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TenantDomainId,
    ) -> Result<Option<TenantDomain>, DomainError>;

    /// Loads a domain and holds it until the unit of work ends, waiting for
    /// another unit of work that holds it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn lock(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TenantDomainId,
    ) -> Result<Option<TenantDomain>, DomainError>;
}

/// Stores the tenant's host: one at most. Every method works inside the
/// tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait HostStore: Send + Sync {
    /// The tenant's host, if it has one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn find(&self, uow: &mut dyn UnitOfWork) -> Result<Option<TenantHost>, DomainError>;

    /// The tenant's host, if it has one, held until the unit of work ends.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn lock(&self, uow: &mut dyn UnitOfWork) -> Result<Option<TenantHost>, DomainError>;

    /// Stores a new host. The tenant has none when it is called.
    ///
    /// # Errors
    ///
    /// `Conflict` with `tenant.host_changed` when the tenant has a host,
    /// and with `tenant.host_domain_not_verified` when its domain is not
    /// held.
    async fn insert(&self, uow: &mut dyn UnitOfWork, host: &TenantHost) -> Result<(), DomainError>;

    /// Removes the host `id` of the version `version`. Answers whether it
    /// was removed.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TenantHostId,
        version: u32,
    ) -> Result<bool, DomainError>;
}

/// A host of the installation, as the web server in front asks about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedHost {
    /// The host's name.
    pub name: DomainName,
    /// Its tenant, with the tenant's slug and status.
    pub tenant: DirectoryEntry,
}

/// Finds the tenant of a host, across tenants: the read that resolves a
/// request by its host, before any tenant is known. A host counts only
/// while its tenant still holds its domain.
#[async_trait::async_trait]
pub trait HostDirectory: Send + Sync {
    /// The tenant whose host `name` is, while it holds the domain.
    ///
    /// # Errors
    ///
    /// Returns an error if the lookup fails.
    async fn tenant_of(&self, name: &str) -> Result<Option<DirectoryEntry>, DomainError>;

    /// Every host whose tenant holds its domain, ordered by name.
    ///
    /// # Errors
    ///
    /// Returns an error if the lookup fails.
    async fn list(&self) -> Result<Vec<ListedHost>, DomainError>;
}

/// Says which tenant holds a name: the one whose domain of that name is
/// verified or failing. Across tenants, since a name is held once in the
/// installation.
#[async_trait::async_trait]
pub trait DomainHolders: Send + Sync {
    /// The tenant that holds `name`, if one does.
    ///
    /// # Errors
    ///
    /// Returns an error if the lookup fails.
    async fn holder(&self, name: &DomainName) -> Result<Option<TenantId>, DomainError>;
}

/// Finds the domains whose check is due, across tenants.
#[async_trait::async_trait]
pub trait DueDomainChecks: Send + Sync {
    /// Up to `limit` domains held and due at `now`, not leased, of
    /// tenants that are not deleted, the most overdue first.
    ///
    /// # Errors
    ///
    /// Returns an error if the lookup fails.
    async fn due(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> Result<Vec<(TenantId, TenantDomainId)>, DomainError>;
}

/// Looks up the TXT records of a name, through the resolver the operator
/// named. Never told which server to ask.
#[async_trait::async_trait]
pub trait DomainResolver: Send + Sync {
    /// The TXT records of `name`, a fully qualified name without its final
    /// dot. Fails as [`TxtAnswer::Failed`], never as an error, within
    /// [`crate::api::LOOKUP_TIME_LIMIT`].
    async fn txt(&self, name: &str) -> TxtAnswer;
}

/// Stores the logos of a tenant and of its organizations: one at most for
/// each owner. Every method works inside the tenant the unit of work is
/// bound to.
#[async_trait::async_trait]
pub trait LogoStore: Send + Sync {
    /// Stores a logo, replacing its owner's logo if it had one.
    ///
    /// # Errors
    ///
    /// `NotFound` with `identity.organization_not_found` when the owner is
    /// an organization the tenant does not have.
    async fn put(&self, uow: &mut dyn UnitOfWork, logo: &Logo) -> Result<(), DomainError>;

    /// The logo of an owner, if it has one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        owner: LogoOwner,
    ) -> Result<Option<Logo>, DomainError>;

    /// A logo of the tenant or of one of its organizations, by the SHA-256
    /// of its PNG.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or holds data that cannot be read.
    async fn find_by_sha256(
        &self,
        uow: &mut dyn UnitOfWork,
        sha256: &str,
    ) -> Result<Option<Logo>, DomainError>;

    /// Removes the logo of an owner, and returns it, if it had one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        owner: LogoOwner,
    ) -> Result<Option<Logo>, DomainError>;
}
