//! In-memory ports and the contract every implementation of them passes.
//!
//! The contract is a set of plain async functions. The in-memory fake and
//! the PostgreSQL adapter both run it, which is what makes the fake a
//! faithful stand-in in the use case tests.

use crate::api::{
    AcceptFinding, PostureAcceptance, PostureAcceptanceId, PostureCheck, PostureDay, PostureStore,
};
use crate::api::{
    AuditChainEnd, Bound, ClaimId, Counter, DirectoryEntry, Fingerprint, IdempotencyKey,
    IdempotencyStore, LimitedEndpoint, LockHolderId, NewClaim, ReportSigner, RequestLimiter,
    ResourceLocks, Slug, StoredClaim, StoredKey, Tenant, TenantDirectory, TenantPurge,
    TenantPurgeStore, TenantRepository, TenantStatus, Window, compact_report, report_signing_input,
};
use crate::api::{
    EndedBy, SupportGrant, SupportGrantId, SupportGrantStore, SupportRequest,
    support_grant_not_found,
};
use hodor_kernel::{
    Actor, DomainError, PublicKey, SealedSecret, SignatureAlgorithm, SignatureVerifier,
    TenantContext, TenantId, Timestamp, UnitOfWork, UnitOfWorkFactory, UserId,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

mod logos;
pub use logos::{
    InMemoryLogos, LogoStorePorts, in_memory_branding, png_file, png_file_of_noise,
    png_file_with_text, run_logo_contract, sample_logo,
};

mod domains;
pub use domains::{
    DomainStorePorts, FakeResolver, InMemoryDomains, claimed_domain, in_memory_domains,
    run_domain_contract,
};

mod hosts;
pub use hosts::{HostStorePorts, InMemoryHostDirectory, in_memory_hosts, run_host_contract};

/// Tenants kept in memory, implementing both ports. A tenant whose row is
/// purged stays in the directory as deleted, as the directory of
/// PostgreSQL keeps it.
#[derive(Debug, Clone, Default)]
pub struct InMemoryTenants {
    rows: Arc<Mutex<BTreeMap<TenantId, Tenant>>>,
    purged: Arc<Mutex<BTreeMap<TenantId, DirectoryEntry>>>,
}

impl InMemoryTenants {
    fn rows(&self) -> std::sync::MutexGuard<'_, BTreeMap<TenantId, Tenant>> {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn purged(&self) -> std::sync::MutexGuard<'_, BTreeMap<TenantId, DirectoryEntry>> {
        self.purged.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Removes a tenant's row, keeping its directory entry as deleted.
    fn purge_row(&self, tenant_id: TenantId) -> u64 {
        let Some(tenant) = self.rows().remove(&tenant_id) else {
            return 0;
        };
        self.purged().insert(tenant_id, entry(&tenant));
        1
    }

    /// The status the directory gives a tenant, if it knows it.
    fn status_of(&self, tenant_id: TenantId) -> Option<TenantStatus> {
        self.rows()
            .get(&tenant_id)
            .map(Tenant::status)
            .or_else(|| self.purged().get(&tenant_id).map(|entry| entry.status))
    }
}

fn with_version(tenant: &Tenant, version: u32) -> Tenant {
    let mut state = tenant.snapshot().clone();
    state.version = version;
    Tenant::from_snapshot(state)
}

#[async_trait::async_trait]
impl TenantRepository for InMemoryTenants {
    async fn insert(&self, uow: &mut dyn UnitOfWork, tenant: &Tenant) -> Result<(), DomainError> {
        let mut rows = self.rows();
        if uow.tenant().tenant_id() != tenant.id() {
            return Err(DomainError::internal(
                "tenant.context_mismatch",
                "the operation could not be completed",
            ));
        }
        let slug = &tenant.snapshot().slug;
        if rows.values().any(|other| &other.snapshot().slug == slug)
            || self.purged().values().any(|other| &other.slug == slug)
        {
            return Err(DomainError::conflict(
                "tenant.slug_taken",
                "another tenant already has this slug",
            ));
        }
        rows.insert(tenant.id(), tenant.clone());
        Ok(())
    }

    async fn get(&self, uow: &mut dyn UnitOfWork) -> Result<Option<Tenant>, DomainError> {
        Ok(self.rows().get(&uow.tenant().tenant_id()).cloned())
    }

    async fn update(&self, uow: &mut dyn UnitOfWork, tenant: &Tenant) -> Result<(), DomainError> {
        let mut rows = self.rows();
        let stored = rows
            .get(&uow.tenant().tenant_id())
            .filter(|stored| stored.id() == tenant.id())
            .ok_or_else(|| {
                DomainError::not_found("tenant.not_found", "the tenant does not exist")
            })?;
        if stored.snapshot().version != tenant.snapshot().version {
            return Err(DomainError::conflict(
                "tenant.modified_concurrently",
                "the tenant was changed by someone else; reload and try again",
            ));
        }
        rows.insert(
            tenant.id(),
            with_version(tenant, tenant.snapshot().version + 1),
        );
        Ok(())
    }
}

#[async_trait::async_trait]
impl TenantDirectory for InMemoryTenants {
    async fn find_by_slug(&self, slug: &str) -> Result<Option<DirectoryEntry>, DomainError> {
        let live = self
            .rows()
            .values()
            .find(|tenant| tenant.snapshot().slug.as_str() == slug)
            .map(entry);
        Ok(live.or_else(|| {
            self.purged()
                .values()
                .find(|entry| entry.slug.as_str() == slug)
                .cloned()
        }))
    }

    async fn list(&self) -> Result<Vec<DirectoryEntry>, DomainError> {
        let mut entries: Vec<DirectoryEntry> = self.rows().values().map(entry).collect();
        entries.extend(self.purged().values().cloned());
        entries.sort_by(|a, b| a.slug.as_str().cmp(b.slug.as_str()));
        Ok(entries)
    }
}

fn entry(tenant: &Tenant) -> DirectoryEntry {
    DirectoryEntry {
        slug: tenant.snapshot().slug.clone(),
        tenant_id: tenant.id(),
        status: tenant.status(),
    }
}

/// The ports under test.
#[derive(Clone)]
pub struct Ports<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The repository under test.
    pub tenants: &'a dyn TenantRepository,
    /// The directory under test.
    pub directory: &'a dyn TenantDirectory,
}

impl std::fmt::Debug for Ports<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ports").finish_non_exhaustive()
    }
}

/// A fixed, whole-second moment, so that stored timestamps compare equal
/// after a round trip through any storage.
const MOMENT: Timestamp = Timestamp::UNIX_EPOCH;

fn new_tenant(slug: &str) -> Tenant {
    let (mut tenant, _) = Tenant::create(Slug::parse(slug).expect("valid slug"), "Example", MOMENT)
        .expect("valid tenant");
    tenant.activate(MOMENT).expect("activation");
    tenant
}

async fn store(ports: &Ports<'_>, tenant: &Tenant) -> Result<(), DomainError> {
    let context = TenantContext::assume(tenant.id());
    let mut uow = ports.units_of_work.begin(&context).await?;
    ports.tenants.insert(uow.as_mut(), tenant).await?;
    uow.commit().await
}

async fn load(ports: &Ports<'_>, tenant_id: TenantId) -> Option<Tenant> {
    let context = TenantContext::assume(tenant_id);
    let mut uow = ports.units_of_work.begin(&context).await.expect("begin");
    ports.tenants.get(uow.as_mut()).await.expect("get")
}

/// Runs the whole contract. `prefix` keeps slugs apart when several runs
/// share one database.
///
/// # Panics
///
/// Panics when the implementation breaks the contract.
pub async fn run_contract(ports: Ports<'_>, prefix: &str) {
    a_stored_tenant_is_loaded_unchanged(&ports, prefix).await;
    a_slug_can_be_taken_only_once(&ports, prefix).await;
    a_tenant_is_invisible_from_another_tenant(&ports, prefix).await;
    an_update_is_stored_and_raises_the_version(&ports, prefix).await;
    a_stale_update_is_rejected(&ports, prefix).await;
    an_update_cannot_reach_another_tenant(&ports, prefix).await;
    the_directory_follows_the_tenants(&ports, prefix).await;
}

async fn a_stored_tenant_is_loaded_unchanged(ports: &Ports<'_>, prefix: &str) {
    let tenant = new_tenant(&format!("{prefix}-roundtrip"));
    store(ports, &tenant).await.expect("insert");
    assert_eq!(load(ports, tenant.id()).await, Some(tenant));
}

async fn a_slug_can_be_taken_only_once(ports: &Ports<'_>, prefix: &str) {
    let slug = format!("{prefix}-taken");
    store(ports, &new_tenant(&slug))
        .await
        .expect("first insert");
    let error = store(ports, &new_tenant(&slug))
        .await
        .expect_err("second insert");
    assert_eq!(error.code(), "tenant.slug_taken");
}

async fn a_tenant_is_invisible_from_another_tenant(ports: &Ports<'_>, prefix: &str) {
    let tenant = new_tenant(&format!("{prefix}-hidden"));
    store(ports, &tenant).await.expect("insert");
    assert_eq!(load(ports, TenantId::generate()).await, None);
}

async fn an_update_is_stored_and_raises_the_version(ports: &Ports<'_>, prefix: &str) {
    let tenant = new_tenant(&format!("{prefix}-update"));
    store(ports, &tenant).await.expect("insert");

    let context = TenantContext::assume(tenant.id());
    let mut uow = ports.units_of_work.begin(&context).await.expect("begin");
    let mut loaded = ports
        .tenants
        .get(uow.as_mut())
        .await
        .expect("get")
        .expect("exists");
    loaded.suspend("contract test", MOMENT).expect("suspend");
    ports
        .tenants
        .update(uow.as_mut(), &loaded)
        .await
        .expect("update");
    uow.commit().await.expect("commit");

    let stored = load(ports, tenant.id()).await.expect("exists");
    assert_eq!(stored.status(), loaded.status());
    assert_eq!(
        stored.snapshot().status_reason.as_deref(),
        Some("contract test")
    );
    assert_eq!(stored.snapshot().version, tenant.snapshot().version + 1);
}

async fn a_stale_update_is_rejected(ports: &Ports<'_>, prefix: &str) {
    let tenant = new_tenant(&format!("{prefix}-stale"));
    store(ports, &tenant).await.expect("insert");
    let context = TenantContext::assume(tenant.id());

    // Two readers load the same version; the first to write wins.
    let mut first = load(ports, tenant.id()).await.expect("exists");
    let mut second = first.clone();
    first.suspend("first", MOMENT).expect("suspend");
    second.suspend("second", MOMENT).expect("suspend");

    let mut uow = ports.units_of_work.begin(&context).await.expect("begin");
    ports
        .tenants
        .update(uow.as_mut(), &first)
        .await
        .expect("first update");
    uow.commit().await.expect("commit");

    let mut uow = ports.units_of_work.begin(&context).await.expect("begin");
    let error = ports
        .tenants
        .update(uow.as_mut(), &second)
        .await
        .expect_err("stale update");
    assert_eq!(error.code(), "tenant.modified_concurrently");

    let stored = load(ports, tenant.id()).await.expect("exists");
    assert_eq!(stored.snapshot().status_reason.as_deref(), Some("first"));
}

async fn an_update_cannot_reach_another_tenant(ports: &Ports<'_>, prefix: &str) {
    let victim = new_tenant(&format!("{prefix}-victim"));
    store(ports, &victim).await.expect("insert");
    let mut tampered = victim.clone();
    tampered.suspend("tampering", MOMENT).expect("suspend");

    // A unit of work of some other tenant tries to update the victim.
    let other = TenantContext::assume(TenantId::generate());
    let mut uow = ports.units_of_work.begin(&other).await.expect("begin");
    let error = ports
        .tenants
        .update(uow.as_mut(), &tampered)
        .await
        .expect_err("cross-tenant update");
    assert_eq!(error.code(), "tenant.not_found");

    assert_eq!(load(ports, victim.id()).await, Some(victim));
}

async fn the_directory_follows_the_tenants(ports: &Ports<'_>, prefix: &str) {
    let slug = format!("{prefix}-listed");
    assert_eq!(
        ports.directory.find_by_slug(&slug).await.expect("find"),
        None
    );

    let tenant = new_tenant(&slug);
    store(ports, &tenant).await.expect("insert");
    let found = ports
        .directory
        .find_by_slug(&slug)
        .await
        .expect("find")
        .expect("listed");
    assert_eq!(found.tenant_id, tenant.id());
    assert_eq!(found.status, tenant.status());

    // A status change shows up in the directory.
    let context = TenantContext::assume(tenant.id());
    let mut uow = ports.units_of_work.begin(&context).await.expect("begin");
    let mut loaded = ports
        .tenants
        .get(uow.as_mut())
        .await
        .expect("get")
        .expect("exists");
    loaded.suspend("contract test", MOMENT).expect("suspend");
    ports
        .tenants
        .update(uow.as_mut(), &loaded)
        .await
        .expect("update");
    uow.commit().await.expect("commit");
    let found = ports
        .directory
        .find_by_slug(&slug)
        .await
        .expect("find")
        .expect("listed");
    assert_eq!(found.status, loaded.status());

    let listed = ports.directory.list().await.expect("list");
    assert!(listed.iter().any(|entry| entry.slug.as_str() == slug));
    assert!(
        listed
            .windows(2)
            .all(|pair| pair[0].slug.as_str() <= pair[1].slug.as_str()),
        "the list is ordered by slug"
    );
}

/// Counters of [`RequestLimiter`] kept in memory, for the tests of the
/// use case. Like the other fakes, it counts at once, whether the unit of
/// work commits or not.
#[derive(Debug, Clone, Default)]
pub struct InMemoryRequestLimiter {
    counts: Arc<Mutex<CounterRows>>,
}

type CounterRows = BTreeMap<(TenantId, LimitedEndpoint, Bound, Vec<u8>, Timestamp), u32>;

#[async_trait::async_trait]
impl RequestLimiter for InMemoryRequestLimiter {
    async fn count(
        &self,
        uow: &mut dyn UnitOfWork,
        counter: &Counter<'_>,
    ) -> Result<u32, DomainError> {
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let count = counts
            .entry((
                uow.tenant().tenant_id(),
                counter.endpoint,
                counter.bound,
                counter.key.to_vec(),
                counter.window.start,
            ))
            .or_insert(0);
        *count += 1;
        Ok(*count)
    }
}

async fn count_once(
    units_of_work: &dyn UnitOfWorkFactory,
    limiter: &dyn RequestLimiter,
    tenant: &TenantContext,
    counter: &Counter<'_>,
) -> u32 {
    let mut uow = units_of_work.begin(tenant).await.expect("begin");
    let count = limiter.count(uow.as_mut(), counter).await.expect("count");
    uow.commit().await.expect("commit");
    count
}

/// Runs the contract of [`RequestLimiter`]: each counter counts from one,
/// apart from every other endpoint, bound, key, window and tenant.
///
/// # Panics
///
/// Panics when the implementation breaks the contract.
pub async fn run_limiter_contract(
    units_of_work: &dyn UnitOfWorkFactory,
    limiter: &dyn RequestLimiter,
) {
    let tenant = TenantContext::assume(TenantId::generate());
    let other = TenantContext::assume(TenantId::generate());
    let window = Window::containing(MOMENT);
    let address = [7_u8; 32];
    let another_address = [8_u8; 32];
    let counter = Counter {
        endpoint: LimitedEndpoint::Token,
        bound: Bound::Address,
        key: &address,
        window,
    };
    let whole = Counter {
        bound: Bound::Tenant,
        key: &[],
        ..counter
    };

    assert_eq!(
        count_once(units_of_work, limiter, &tenant, &counter).await,
        1,
        "a new counter"
    );
    assert_eq!(
        count_once(units_of_work, limiter, &tenant, &counter).await,
        2,
        "the same counter"
    );
    assert_eq!(
        count_once(units_of_work, limiter, &other, &counter).await,
        1,
        "another tenant's counter is its own"
    );
    let later = Counter {
        window: Window::containing(window.end),
        ..counter
    };
    assert_eq!(
        count_once(units_of_work, limiter, &tenant, &later).await,
        1,
        "the next window"
    );
    let elsewhere = Counter {
        key: &another_address,
        ..counter
    };
    assert_eq!(
        count_once(units_of_work, limiter, &tenant, &elsewhere).await,
        1,
        "another address"
    );
    let per_client = Counter {
        bound: Bound::Client,
        ..counter
    };
    assert_eq!(
        count_once(units_of_work, limiter, &tenant, &per_client).await,
        1,
        "another bound"
    );
    let revocation = Counter {
        endpoint: LimitedEndpoint::Revocation,
        ..counter
    };
    assert_eq!(
        count_once(units_of_work, limiter, &tenant, &revocation).await,
        1,
        "another endpoint"
    );
    assert_eq!(
        count_once(units_of_work, limiter, &tenant, &whole).await,
        1,
        "the tenant's own"
    );
    assert_eq!(
        count_once(units_of_work, limiter, &tenant, &whole).await,
        2,
        "the tenant's own again"
    );
    assert_eq!(
        count_once(units_of_work, limiter, &other, &whole).await,
        1,
        "another tenant's own"
    );
    assert_eq!(
        count_once(units_of_work, limiter, &tenant, &counter).await,
        3,
        "the first counter kept its count"
    );
}

/// One idempotency key kept in memory.
#[derive(Debug, Clone)]
struct KeyRow {
    id: ClaimId,
    fingerprint: Fingerprint,
    status: Option<u16>,
    sealed_answer: Option<SealedSecret>,
    claimed_until: Timestamp,
    expires_at: Timestamp,
}

type KeyRows = BTreeMap<(TenantId, UserId, IdempotencyKey), KeyRow>;

type LockRows = BTreeMap<(TenantId, String), (LockHolderId, Timestamp)>;

/// Idempotency keys of [`IdempotencyStore`] kept in memory. Like the other
/// fakes, it writes at once, whether the unit of work commits or not.
#[derive(Debug, Clone, Default)]
pub struct InMemoryIdempotencyKeys {
    rows: Arc<Mutex<KeyRows>>,
}

impl InMemoryIdempotencyKeys {
    fn rows(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<(TenantId, UserId, IdempotencyKey), KeyRow>> {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// How many keys every tenant has, for tests.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows().len()
    }

    /// Whether no tenant has a key.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows().is_empty()
    }
}

#[async_trait::async_trait]
impl IdempotencyStore for InMemoryIdempotencyKeys {
    async fn claim(
        &self,
        uow: &mut dyn UnitOfWork,
        claim: &NewClaim<'_>,
    ) -> Result<StoredClaim, DomainError> {
        let mut rows = self.rows();
        let place = (uow.tenant().tenant_id(), claim.caller, claim.key.clone());
        if let Some(row) = rows.get(&place) {
            let free = row.expires_at <= claim.now
                || (row.status.is_none() && row.claimed_until <= claim.now);
            if !free {
                return Ok(StoredClaim::Held(StoredKey {
                    fingerprint: row.fingerprint,
                    status: row.status,
                    sealed_answer: row.sealed_answer.clone(),
                }));
            }
        }
        rows.insert(
            place,
            KeyRow {
                id: claim.id,
                fingerprint: claim.fingerprint,
                status: None,
                sealed_answer: None,
                claimed_until: claim.claimed_until,
                expires_at: claim.expires_at,
            },
        );
        Ok(StoredClaim::Claimed)
    }

    async fn answer(
        &self,
        uow: &mut dyn UnitOfWork,
        claim: ClaimId,
        status: u16,
        sealed_answer: Option<&SealedSecret>,
        _at: Timestamp,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        for ((owner, _, _), row) in self.rows().iter_mut() {
            if *owner == tenant && row.id == claim {
                row.status = Some(status);
                row.sealed_answer = sealed_answer.cloned();
            }
        }
        Ok(())
    }

    async fn release(&self, uow: &mut dyn UnitOfWork, claim: ClaimId) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        self.rows()
            .retain(|(owner, _, _), row| !(*owner == tenant && row.id == claim));
        Ok(())
    }
}

/// Locks of [`ResourceLocks`] kept in memory.
#[derive(Debug, Clone, Default)]
pub struct InMemoryResourceLocks {
    rows: Arc<Mutex<LockRows>>,
}

impl InMemoryResourceLocks {
    /// How many locks are held, in every tenant, for tests.
    #[must_use]
    pub fn held(&self) -> usize {
        self.rows.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

#[async_trait::async_trait]
impl ResourceLocks for InMemoryResourceLocks {
    async fn take(
        &self,
        uow: &mut dyn UnitOfWork,
        resource: &str,
        holder: LockHolderId,
        now: Timestamp,
        until: Timestamp,
    ) -> Result<bool, DomainError> {
        let mut rows = self.rows.lock().unwrap_or_else(|e| e.into_inner());
        let place = (uow.tenant().tenant_id(), resource.to_owned());
        if rows
            .get(&place)
            .is_some_and(|(_, expires_at)| *expires_at > now)
        {
            return Ok(false);
        }
        rows.insert(place, (holder, until));
        Ok(true)
    }

    async fn give_back(
        &self,
        uow: &mut dyn UnitOfWork,
        resource: &str,
        holder: LockHolderId,
    ) -> Result<(), DomainError> {
        let mut rows = self.rows.lock().unwrap_or_else(|e| e.into_inner());
        let place = (uow.tenant().tenant_id(), resource.to_owned());
        if rows
            .get(&place)
            .is_some_and(|(held_by, _)| *held_by == holder)
        {
            rows.remove(&place);
        }
        Ok(())
    }
}

fn contract_moment(seconds: i64) -> Timestamp {
    Timestamp::from_unix_timestamp(1_800_000_000 + seconds).expect("moment")
}

async fn claim_once(
    units_of_work: &dyn UnitOfWorkFactory,
    keys: &dyn IdempotencyStore,
    tenant: &TenantContext,
    claim: &NewClaim<'_>,
) -> StoredClaim {
    let mut uow = units_of_work.begin(tenant).await.expect("begin");
    let stored = keys.claim(uow.as_mut(), claim).await.expect("claim");
    uow.commit().await.expect("commit");
    stored
}

/// Runs the contract of [`IdempotencyStore`]: a key is claimed once per
/// tenant and caller, held with its answer until its day passes, given
/// back, and taken over when its claim passed without an answer.
///
/// # Panics
///
/// Panics when the implementation breaks the contract.
pub async fn run_idempotency_contract(
    units_of_work: &dyn UnitOfWorkFactory,
    keys: &dyn IdempotencyStore,
) {
    let tenant = TenantContext::assume(TenantId::generate());
    let other = TenantContext::assume(TenantId::generate());
    let caller = UserId::generate();
    let someone_else = UserId::generate();
    let key = IdempotencyKey::parse("contract-key").expect("key");
    let fingerprint = Fingerprint::from_bytes([1; 32]);
    let new = |id: ClaimId, caller: UserId, now: i64| NewClaim {
        id,
        caller,
        key: &key,
        fingerprint,
        now: contract_moment(now),
        claimed_until: contract_moment(now + 60),
        expires_at: contract_moment(now + 86_400),
    };

    let first = ClaimId::generate();
    assert_eq!(
        claim_once(units_of_work, keys, &tenant, &new(first, caller, 0)).await,
        StoredClaim::Claimed,
        "a new key"
    );
    let held = StoredClaim::Held(StoredKey {
        fingerprint,
        status: None,
        sealed_answer: None,
    });
    assert_eq!(
        claim_once(
            units_of_work,
            keys,
            &tenant,
            &new(ClaimId::generate(), caller, 1)
        )
        .await,
        held,
        "a key claimed and not answered"
    );
    assert_eq!(
        claim_once(
            units_of_work,
            keys,
            &tenant,
            &new(ClaimId::generate(), someone_else, 1)
        )
        .await,
        StoredClaim::Claimed,
        "another caller's key of the same value"
    );
    assert_eq!(
        claim_once(
            units_of_work,
            keys,
            &other,
            &new(ClaimId::generate(), caller, 1)
        )
        .await,
        StoredClaim::Claimed,
        "another tenant's key of the same caller and value"
    );

    // Answered, it is held with its answer until its day passes, even
    // after its claim passed; another tenant's answer is not touched.
    let sealed = SealedSecret::from_stored(vec![7, 7, 7]);
    let mut uow = units_of_work.begin(&other).await.expect("begin");
    keys.answer(uow.as_mut(), first, 201, Some(&sealed), contract_moment(2))
        .await
        .expect("answer from another tenant");
    uow.commit().await.expect("commit");
    assert_eq!(
        claim_once(
            units_of_work,
            keys,
            &tenant,
            &new(ClaimId::generate(), caller, 3)
        )
        .await,
        held,
        "another tenant cannot answer a key"
    );
    let mut uow = units_of_work.begin(&tenant).await.expect("begin");
    keys.answer(uow.as_mut(), first, 201, Some(&sealed), contract_moment(2))
        .await
        .expect("answer");
    uow.commit().await.expect("commit");
    let answered = StoredClaim::Held(StoredKey {
        fingerprint,
        status: Some(201),
        sealed_answer: Some(sealed),
    });
    assert_eq!(
        claim_once(
            units_of_work,
            keys,
            &tenant,
            &new(ClaimId::generate(), caller, 120)
        )
        .await,
        answered,
        "an answered key after its claim passed"
    );
    assert_eq!(
        claim_once(
            units_of_work,
            keys,
            &tenant,
            &new(ClaimId::generate(), caller, 86_399)
        )
        .await,
        answered,
        "an answered key within its day"
    );
    assert_eq!(
        claim_once(
            units_of_work,
            keys,
            &tenant,
            &new(ClaimId::generate(), caller, 86_400)
        )
        .await,
        StoredClaim::Claimed,
        "a key whose day passed is claimed again"
    );

    // A claim that passed without an answer is taken over; one given back
    // is free at once.
    let stale = IdempotencyKey::parse("stale").expect("key");
    let claim = |id: ClaimId, now: i64| NewClaim {
        id,
        caller,
        key: &stale,
        fingerprint,
        now: contract_moment(now),
        claimed_until: contract_moment(now + 60),
        expires_at: contract_moment(now + 86_400),
    };
    let abandoned = ClaimId::generate();
    assert_eq!(
        claim_once(units_of_work, keys, &tenant, &claim(abandoned, 0)).await,
        StoredClaim::Claimed
    );
    let taker = ClaimId::generate();
    assert_eq!(
        claim_once(units_of_work, keys, &tenant, &claim(taker, 60)).await,
        StoredClaim::Claimed,
        "a claim past its 60 seconds without an answer"
    );
    // The abandoned claim no longer holds the key: giving it back does
    // nothing, and its answer is not kept.
    let mut uow = units_of_work.begin(&tenant).await.expect("begin");
    keys.release(uow.as_mut(), abandoned)
        .await
        .expect("release");
    keys.answer(uow.as_mut(), abandoned, 200, None, contract_moment(61))
        .await
        .expect("late answer");
    uow.commit().await.expect("commit");
    assert!(
        matches!(
            claim_once(
                units_of_work,
                keys,
                &tenant,
                &claim(ClaimId::generate(), 62)
            )
            .await,
            StoredClaim::Held(StoredKey { status: None, .. })
        ),
        "the taker still holds it, unanswered"
    );
    let mut uow = units_of_work.begin(&tenant).await.expect("begin");
    keys.release(uow.as_mut(), taker).await.expect("release");
    uow.commit().await.expect("commit");
    assert_eq!(
        claim_once(
            units_of_work,
            keys,
            &tenant,
            &claim(ClaimId::generate(), 63)
        )
        .await,
        StoredClaim::Claimed,
        "a key given back"
    );
}

async fn take_once(
    units_of_work: &dyn UnitOfWorkFactory,
    locks: &dyn ResourceLocks,
    tenant: &TenantContext,
    resource: &str,
    holder: LockHolderId,
    now: i64,
) -> bool {
    let mut uow = units_of_work.begin(tenant).await.expect("begin");
    let taken = locks
        .take(
            uow.as_mut(),
            resource,
            holder,
            contract_moment(now),
            contract_moment(now + 30),
        )
        .await
        .expect("take");
    uow.commit().await.expect("commit");
    taken
}

/// Runs the contract of [`ResourceLocks`]: a lock is held by one holder
/// per tenant and resource until it is given back or its time passes.
///
/// # Panics
///
/// Panics when the implementation breaks the contract.
pub async fn run_lock_contract(units_of_work: &dyn UnitOfWorkFactory, locks: &dyn ResourceLocks) {
    let tenant = TenantContext::assume(TenantId::generate());
    let other = TenantContext::assume(TenantId::generate());
    let (first, second) = (LockHolderId::generate(), LockHolderId::generate());
    let resource = "/clients/0193f1c2-0000-7000-8000-000000000000";

    assert!(take_once(units_of_work, locks, &tenant, resource, first, 0).await);
    assert!(
        !take_once(units_of_work, locks, &tenant, resource, second, 1).await,
        "held"
    );
    assert!(
        take_once(units_of_work, locks, &tenant, "/groups/1", second, 1).await,
        "another resource"
    );
    assert!(
        take_once(units_of_work, locks, &other, resource, second, 1).await,
        "another tenant's resource of the same path"
    );

    // Only its holder gives it back.
    let mut uow = units_of_work.begin(&tenant).await.expect("begin");
    locks
        .give_back(uow.as_mut(), resource, second)
        .await
        .expect("not the holder");
    uow.commit().await.expect("commit");
    assert!(
        !take_once(units_of_work, locks, &tenant, resource, second, 2).await,
        "still held"
    );
    let mut uow = units_of_work.begin(&tenant).await.expect("begin");
    locks
        .give_back(uow.as_mut(), resource, first)
        .await
        .expect("give back");
    uow.commit().await.expect("commit");
    assert!(
        take_once(units_of_work, locks, &tenant, resource, second, 3).await,
        "given back"
    );

    // A lock whose time passed is taken over.
    assert!(
        !take_once(units_of_work, locks, &tenant, resource, first, 32).await,
        "within its time"
    );
    assert!(
        take_once(units_of_work, locks, &tenant, resource, first, 33).await,
        "past its time"
    );
}

/// What the in-memory purge store holds.
#[derive(Debug, Default)]
struct PurgeState {
    tables: Vec<String>,
    rows: BTreeMap<(String, TenantId), u64>,
    records: BTreeMap<(TenantId, TenantId), TenantPurge>,
    chains: BTreeMap<TenantId, AuditChainEnd>,
    keys: BTreeMap<TenantId, Vec<String>>,
    removals_before_failure: Option<usize>,
}

/// The purge's storage in memory: tables of row counts per tenant, beside
/// [`InMemoryTenants`], whose rows are the table `tenant.tenant`.
#[derive(Debug, Clone)]
pub struct InMemoryPurgeStore {
    tenants: InMemoryTenants,
    state: Arc<Mutex<PurgeState>>,
}

/// The table the tenants themselves are in.
const TENANT_TABLE: &str = "tenant.tenant";

impl InMemoryPurgeStore {
    /// A store of `tables`, in purge order, beside `tenants`. Include
    /// `tenant.tenant` to have the tenants' own rows purged.
    #[must_use]
    pub fn new(tenants: InMemoryTenants, tables: &[&str]) -> Self {
        Self {
            tenants,
            state: Arc::new(Mutex::new(PurgeState {
                tables: tables.iter().map(|table| (*table).to_owned()).collect(),
                ..PurgeState::default()
            })),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, PurgeState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Puts `rows` rows of `tenant` in `table`.
    pub fn put_rows(&self, table: &str, tenant: TenantId, rows: u64) {
        *self
            .state()
            .rows
            .entry((table.to_owned(), tenant))
            .or_insert(0) += rows;
    }

    /// The rows of `tenant` left in every table, its own row included.
    #[must_use]
    pub fn rows_of(&self, tenant: TenantId) -> u64 {
        let in_tables: u64 = self
            .state()
            .rows
            .iter()
            .filter(|((_, owner), _)| *owner == tenant)
            .map(|(_, rows)| *rows)
            .sum();
        in_tables + u64::from(self.tenants.rows().contains_key(&tenant))
    }

    /// Gives `tenant` an audit chain that ends at `end`.
    pub fn set_audit_chain_end(&self, tenant: TenantId, end: AuditChainEnd) {
        self.state().chains.insert(tenant, end);
    }

    /// Gives `tenant` keys held elsewhere.
    pub fn set_keys_held_elsewhere(&self, tenant: TenantId, keys: &[&str]) {
        self.state()
            .keys
            .insert(tenant, keys.iter().map(|key| (*key).to_owned()).collect());
    }

    /// Lets `removals` more removals of rows succeed, then fails every
    /// one, as a worker killed in the middle of a purge would.
    pub fn fail_after(&self, removals: usize) {
        self.state().removals_before_failure = Some(removals);
    }

    /// Lets every removal succeed again.
    pub fn stop_failing(&self) {
        self.state().removals_before_failure = None;
    }

    fn system_of(uow: &dyn UnitOfWork, tenants: &InMemoryTenants) -> Result<TenantId, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let is_system = tenants
            .rows()
            .get(&tenant)
            .is_some_and(|row| row.snapshot().slug.is_system());
        if is_system {
            Ok(tenant)
        } else {
            Err(DomainError::internal(
                "tenant.purge_outside_system",
                "a tenant is purged only from inside the system tenant",
            ))
        }
    }
}

#[async_trait::async_trait]
impl TenantPurgeStore for InMemoryPurgeStore {
    async fn due(&self, now: Timestamp, limit: u32) -> Result<Vec<TenantId>, DomainError> {
        let finished: Vec<TenantId> = self
            .state()
            .records
            .values()
            .filter(|record| record.is_finished())
            .map(|record| record.tenant_id)
            .collect();
        let mut due: Vec<TenantId> = self
            .tenants
            .rows()
            .values()
            .filter(|tenant| !tenant.is_system())
            .filter(|tenant| match tenant.status() {
                TenantStatus::PendingDeletion => tenant
                    .snapshot()
                    .deletion_scheduled_for
                    .is_some_and(|date| date <= now),
                TenantStatus::Deleted => !finished.contains(&tenant.id()),
                _ => false,
            })
            .map(Tenant::id)
            .collect();
        due.extend(
            self.tenants
                .purged()
                .keys()
                .filter(|tenant| !finished.contains(tenant))
                .copied(),
        );
        due.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        Ok(due)
    }

    async fn tables(&self) -> Result<Vec<String>, DomainError> {
        Ok(self.state().tables.clone())
    }

    async fn audit_chain_end(
        &self,
        tenant: TenantId,
    ) -> Result<Option<AuditChainEnd>, DomainError> {
        Ok(self.state().chains.get(&tenant).copied())
    }

    async fn keys_held_elsewhere(&self, tenant: TenantId) -> Result<Vec<String>, DomainError> {
        Ok(self.state().keys.get(&tenant).cloned().unwrap_or_default())
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        tenant: TenantId,
    ) -> Result<Option<TenantPurge>, DomainError> {
        let system = uow.tenant().tenant_id();
        Ok(self.state().records.get(&(system, tenant)).cloned())
    }

    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        purge: &TenantPurge,
    ) -> Result<(), DomainError> {
        let system = Self::system_of(uow, &self.tenants)?;
        let mut state = self.state();
        if state.records.contains_key(&(system, purge.tenant_id)) {
            return Err(DomainError::conflict(
                "tenant.purge_started",
                "the purge of this tenant has started already",
            ));
        }
        state
            .records
            .insert((system, purge.tenant_id), purge.clone());
        Ok(())
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        purge: &TenantPurge,
    ) -> Result<(), DomainError> {
        let system = Self::system_of(uow, &self.tenants)?;
        let mut state = self.state();
        let stored = state
            .records
            .get_mut(&(system, purge.tenant_id))
            .filter(|stored| stored.version == purge.version)
            .ok_or_else(|| {
                DomainError::conflict(
                    "tenant.purge_modified_concurrently",
                    "the purge's record was changed by someone else",
                )
            })?;
        *stored = TenantPurge {
            version: purge.version + 1,
            ..purge.clone()
        };
        Ok(())
    }

    async fn remove_rows(
        &self,
        uow: &mut dyn UnitOfWork,
        tenant: TenantId,
        table: &str,
    ) -> Result<u64, DomainError> {
        Self::system_of(uow, &self.tenants)?;
        if self.tenants.status_of(tenant) != Some(TenantStatus::Deleted) {
            return Err(DomainError::internal(
                "tenant.purge_of_a_live_tenant",
                "only a deleted tenant is purged",
            ));
        }
        {
            let mut state = self.state();
            if !state.tables.iter().any(|known| known == table) {
                return Err(DomainError::internal(
                    "tenant.purge_table_unknown",
                    "not a tenant table",
                ));
            }
            if let Some(left) = state.removals_before_failure.as_mut() {
                if *left == 0 {
                    return Err(DomainError::internal(
                        "storage.unavailable",
                        "the worker stopped",
                    ));
                }
                *left -= 1;
            }
        }
        if table == TENANT_TABLE {
            return Ok(self.tenants.purge_row(tenant));
        }
        Ok(self
            .state()
            .rows
            .remove(&(table.to_owned(), tenant))
            .unwrap_or(0))
    }
}

/// The public key every report of [`ReversingSigner`] is checked with.
#[must_use]
pub fn reversing_key() -> PublicKey {
    PublicKey::P256 {
        x: vec![1; 32],
        y: vec![2; 32],
    }
}

/// Signs a report with its signing input reversed, under the key version
/// `reversing`: enough to see what is signed, and that a changed report
/// does not verify with [`ReversingVerifier`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ReversingSigner;

#[async_trait::async_trait]
impl ReportSigner for ReversingSigner {
    async fn sign(&self, _system: &TenantContext, payload: &[u8]) -> Result<String, DomainError> {
        let input = report_signing_input("reversing", payload);
        let signature: Vec<u8> = input.as_bytes().iter().rev().copied().collect();
        Ok(compact_report(&input, &signature))
    }

    async fn public_key(
        &self,
        _system: &TenantContext,
        key_id: &str,
    ) -> Result<Option<PublicKey>, DomainError> {
        Ok((key_id == "reversing").then(reversing_key))
    }
}

/// Checks the signatures of [`ReversingSigner`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ReversingVerifier;

impl SignatureVerifier for ReversingVerifier {
    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        key: &PublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> bool {
        algorithm == SignatureAlgorithm::Es256
            && *key == reversing_key()
            && message.iter().rev().copied().collect::<Vec<u8>>() == signature
    }
}

/// A purge service over `tenants`, with no table but `tenant.tenant`, the
/// reversing signer and verifier, and a fake digest: enough for the
/// interfaces that schedule deletions and read reports.
#[must_use]
pub fn in_memory_purge(
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    tenants: InMemoryTenants,
    clock: Arc<dyn hodor_kernel::Clock>,
) -> crate::api::TenantPurgeService {
    crate::api::TenantPurgeService::new(crate::api::PurgePorts {
        units_of_work,
        tenants: Arc::new(tenants.clone()),
        directory: Arc::new(tenants.clone()),
        store: Arc::new(InMemoryPurgeStore::new(tenants, &[TENANT_TABLE])),
        signer: Arc::new(ReversingSigner),
        verifier: Arc::new(ReversingVerifier),
        digest: Arc::new(hodor_kernel::random::testing::FakeDigest),
        clock,
    })
}

/// Support grants kept in memory, each under the tenant it reaches.
#[derive(Debug, Clone)]
pub struct InMemorySupportGrants {
    rows: Arc<Mutex<BTreeMap<(TenantId, SupportGrantId), SupportGrant>>>,
    /// How many more calls succeed; `usize::MAX` for all of them.
    calls_left: Arc<std::sync::atomic::AtomicUsize>,
}

impl Default for InMemorySupportGrants {
    fn default() -> Self {
        Self {
            rows: Arc::default(),
            calls_left: Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX)),
        }
    }
}

impl InMemorySupportGrants {
    fn rows(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<(TenantId, SupportGrantId), SupportGrant>> {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Makes every later call fail, as storage that is down does, until
    /// [`InMemorySupportGrants::recover`].
    pub fn fail(&self) {
        self.fail_after(0);
    }

    /// Lets `calls` more calls succeed, then fails every later one.
    pub fn fail_after(&self, calls: usize) {
        self.calls_left
            .store(calls, std::sync::atomic::Ordering::SeqCst);
    }

    /// Ends what [`InMemorySupportGrants::fail`] started.
    pub fn recover(&self) {
        self.calls_left
            .store(usize::MAX, std::sync::atomic::Ordering::SeqCst);
    }

    fn check(&self) -> Result<(), DomainError> {
        use std::sync::atomic::Ordering;
        let taken =
            self.calls_left
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| match left {
                    usize::MAX => Some(left),
                    0 => None,
                    _ => Some(left - 1),
                });
        if taken.is_err() {
            return Err(DomainError::new(
                hodor_kernel::ErrorKind::Unavailable,
                "storage.unavailable",
                "storage is unavailable",
            ));
        }
        Ok(())
    }
}

fn grant_with_version(grant: &SupportGrant, version: u32) -> SupportGrant {
    let mut snapshot = grant.snapshot().clone();
    snapshot.version = version;
    SupportGrant::from_snapshot(snapshot)
}

#[async_trait::async_trait]
impl SupportGrantStore for InMemorySupportGrants {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        grant: &SupportGrant,
    ) -> Result<(), DomainError> {
        self.check()?;
        self.rows()
            .insert((uow.tenant().tenant_id(), grant.id()), grant.clone());
        Ok(())
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        grant: &SupportGrant,
    ) -> Result<(), DomainError> {
        self.check()?;
        let key = (uow.tenant().tenant_id(), grant.id());
        let mut rows = self.rows();
        let stored = rows.get(&key).ok_or_else(support_grant_not_found)?;
        if stored.snapshot().version != grant.snapshot().version {
            return Err(DomainError::conflict(
                "tenant.support_grant_modified_concurrently",
                "the support grant was changed by someone else; reload and try again",
            ));
        }
        rows.insert(key, grant_with_version(grant, grant.snapshot().version + 1));
        Ok(())
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: SupportGrantId,
    ) -> Result<Option<SupportGrant>, DomainError> {
        self.check()?;
        Ok(self.rows().get(&(uow.tenant().tenant_id(), id)).cloned())
    }

    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
        limit: usize,
    ) -> Result<Vec<SupportGrant>, DomainError> {
        self.check()?;
        let tenant = uow.tenant().tenant_id();
        let mut grants: Vec<SupportGrant> = self
            .rows()
            .iter()
            .filter(|((owner, _), _)| *owner == tenant)
            .map(|(_, grant)| grant.clone())
            .collect();
        grants.sort_by_key(|grant| std::cmp::Reverse((grant.snapshot().requested_at, grant.id())));
        grants.truncate(limit);
        Ok(grants)
    }
}

/// The ports under test for support grants.
#[derive(Clone)]
pub struct SupportGrantPorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The store under test.
    pub grants: &'a dyn SupportGrantStore,
}

impl std::fmt::Debug for SupportGrantPorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SupportGrantPorts").finish_non_exhaustive()
    }
}

impl SupportGrantPorts<'_> {
    async fn insert(&self, tenant: &TenantContext, grant: &SupportGrant) {
        let mut uow = self.units_of_work.begin(tenant).await.expect("begin");
        self.grants
            .insert(uow.as_mut(), grant)
            .await
            .expect("insert");
        uow.commit().await.expect("commit");
    }

    async fn update(
        &self,
        tenant: &TenantContext,
        grant: &SupportGrant,
    ) -> Result<(), DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.grants.update(uow.as_mut(), grant).await?;
        uow.commit().await
    }

    async fn get(&self, tenant: &TenantContext, id: SupportGrantId) -> Option<SupportGrant> {
        let mut uow = self.units_of_work.begin(tenant).await.expect("begin");
        self.grants.get(uow.as_mut(), id).await.expect("get")
    }

    async fn list(&self, tenant: &TenantContext, limit: usize) -> Vec<SupportGrant> {
        let mut uow = self.units_of_work.begin(tenant).await.expect("begin");
        self.grants.list(uow.as_mut(), limit).await.expect("list")
    }
}

/// A grant asked at `at`, as a platform administrator asks it.
#[must_use]
pub fn support_grant(at: Timestamp) -> SupportGrant {
    SupportGrant::request(
        SupportRequest {
            requested_by: UserId::generate(),
            requester: "support@hodor.example".to_owned(),
            reason: "Ticket 4512: ana cannot sign in; é".to_owned(),
            scope: vec!["users:read".to_owned(), "audit:read".to_owned()],
            minutes: 60,
        },
        at,
    )
    .expect("a valid request")
    .0
}

/// Runs the contract of the stores of support grants. Each case uses
/// tenants of its own, so runs can share one database.
///
/// # Panics
///
/// Panics when the implementation breaks the contract.
pub async fn run_support_grant_contract(ports: SupportGrantPorts<'_>) {
    a_grant_is_stored_and_loaded_unchanged(&ports).await;
    an_answered_and_ended_grant_is_stored_with_a_higher_version(&ports).await;
    a_stale_change_of_a_grant_is_refused(&ports).await;
    grants_are_listed_newest_first_up_to_the_limit(&ports).await;
    a_grant_stays_in_the_tenant_it_reaches(&ports).await;
}

async fn a_grant_is_stored_and_loaded_unchanged(ports: &SupportGrantPorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let grant = support_grant(MOMENT);
    ports.insert(&tenant, &grant).await;
    assert_eq!(ports.get(&tenant, grant.id()).await, Some(grant));
    assert_eq!(ports.get(&tenant, SupportGrantId::generate()).await, None);
}

async fn an_answered_and_ended_grant_is_stored_with_a_higher_version(
    ports: &SupportGrantPorts<'_>,
) {
    let tenant = TenantContext::assume(TenantId::generate());
    let mut grant = support_grant(MOMENT);
    ports.insert(&tenant, &grant).await;
    let answered_at = MOMENT + time::Duration::minutes(5);
    grant
        .approve(Actor::User(UserId::generate()), answered_at)
        .expect("approved");
    ports.update(&tenant, &grant).await.expect("update");
    let stored = ports.get(&tenant, grant.id()).await.expect("stored");
    assert_eq!(stored, grant_with_version(&grant, 1));

    let mut ended = stored;
    ended
        .end(Actor::System, EndedBy::Tenant, answered_at)
        .expect("ended");
    ports.update(&tenant, &ended).await.expect("update");
    assert_eq!(
        ports.get(&tenant, grant.id()).await,
        Some(grant_with_version(&ended, 2))
    );
}

async fn a_stale_change_of_a_grant_is_refused(ports: &SupportGrantPorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let grant = support_grant(MOMENT);
    ports.insert(&tenant, &grant).await;
    let mut first = grant.clone();
    first.deny(Actor::System, MOMENT).expect("denied");
    ports.update(&tenant, &first).await.expect("first");
    let mut second = grant;
    second.approve(Actor::System, MOMENT).expect("approved");
    let error = ports.update(&tenant, &second).await.expect_err("stale");
    assert_eq!(error.code(), "tenant.support_grant_modified_concurrently");
    let missing = ports
        .update(&tenant, &support_grant(MOMENT))
        .await
        .expect_err("no such grant");
    assert_eq!(missing.code(), "tenant.support_grant_not_found");
}

async fn grants_are_listed_newest_first_up_to_the_limit(ports: &SupportGrantPorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let grants: Vec<SupportGrant> = (0..3)
        .map(|hours| support_grant(MOMENT + time::Duration::hours(hours)))
        .collect();
    for grant in &grants {
        ports.insert(&tenant, grant).await;
    }
    assert_eq!(
        ports.list(&tenant, 10).await,
        vec![grants[2].clone(), grants[1].clone(), grants[0].clone()]
    );
    assert_eq!(
        ports.list(&tenant, 2).await,
        vec![grants[2].clone(), grants[1].clone()]
    );
}

async fn a_grant_stays_in_the_tenant_it_reaches(ports: &SupportGrantPorts<'_>) {
    let acme = TenantContext::assume(TenantId::generate());
    let globex = TenantContext::assume(TenantId::generate());
    let grant = support_grant(MOMENT);
    ports.insert(&acme, &grant).await;
    assert_eq!(ports.get(&globex, grant.id()).await, None);
    assert!(ports.list(&globex, 10).await.is_empty());
    let mut approved = grant.clone();
    approved.approve(Actor::System, MOMENT).expect("approved");
    let error = ports
        .update(&globex, &approved)
        .await
        .expect_err("acme's grant");
    assert_eq!(error.code(), "tenant.support_grant_not_found");
    assert_eq!(ports.get(&acme, grant.id()).await, Some(grant));
}

/// The use cases of support grants over in-memory ports.
#[must_use]
pub fn in_memory_support_grants(
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    grants: InMemorySupportGrants,
    tenants: InMemoryTenants,
    clock: Arc<dyn hodor_kernel::Clock>,
) -> crate::api::SupportGrantService {
    crate::api::SupportGrantService::new(units_of_work, Arc::new(grants), Arc::new(tenants), clock)
}

/// The acceptances and the days of tenants' postures, kept in memory.
#[derive(Debug, Clone, Default)]
pub struct InMemoryPosture {
    acceptances: Arc<Mutex<BTreeMap<(TenantId, PostureAcceptanceId), PostureAcceptance>>>,
    days: Arc<Mutex<BTreeMap<(TenantId, time::Date), PostureDay>>>,
}

impl InMemoryPosture {
    fn acceptance_rows(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<(TenantId, PostureAcceptanceId), PostureAcceptance>>
    {
        self.acceptances.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn day_rows(&self) -> std::sync::MutexGuard<'_, BTreeMap<(TenantId, time::Date), PostureDay>> {
        self.days.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait::async_trait]
impl PostureStore for InMemoryPosture {
    async fn insert_acceptance(
        &self,
        uow: &mut dyn UnitOfWork,
        acceptance: &PostureAcceptance,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.acceptance_rows();
        if rows.iter().any(|((owner, _), stored)| {
            *owner == tenant && stored.names(acceptance.check(), acceptance.object_id())
        }) {
            return Err(DomainError::conflict(
                "tenant.posture_acceptance_exists",
                "the finding already has an acceptance",
            ));
        }
        rows.insert((tenant, acceptance.id()), acceptance.clone());
        Ok(())
    }

    async fn acceptance(
        &self,
        uow: &mut dyn UnitOfWork,
        id: PostureAcceptanceId,
    ) -> Result<Option<PostureAcceptance>, DomainError> {
        Ok(self
            .acceptance_rows()
            .get(&(uow.tenant().tenant_id(), id))
            .cloned())
    }

    async fn acceptance_of(
        &self,
        uow: &mut dyn UnitOfWork,
        check: PostureCheck,
        object_id: &str,
    ) -> Result<Option<PostureAcceptance>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .acceptance_rows()
            .iter()
            .find(|((owner, _), stored)| *owner == tenant && stored.names(check, object_id))
            .map(|(_, stored)| stored.clone()))
    }

    async fn acceptances(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Vec<PostureAcceptance>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut listed: Vec<PostureAcceptance> = self
            .acceptance_rows()
            .iter()
            .filter(|((owner, _), _)| *owner == tenant)
            .map(|(_, stored)| stored.clone())
            .collect();
        listed.sort_by_key(|acceptance| {
            std::cmp::Reverse((acceptance.snapshot().accepted_at, acceptance.id()))
        });
        Ok(listed)
    }

    async fn remove_acceptance(
        &self,
        uow: &mut dyn UnitOfWork,
        id: PostureAcceptanceId,
    ) -> Result<bool, DomainError> {
        Ok(self
            .acceptance_rows()
            .remove(&(uow.tenant().tenant_id(), id))
            .is_some())
    }

    async fn remove_acceptances_ended(
        &self,
        uow: &mut dyn UnitOfWork,
        before: Timestamp,
    ) -> Result<u64, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.acceptance_rows();
        let before_count = rows.len();
        rows.retain(|(owner, _), stored| *owner != tenant || stored.snapshot().expires_at > before);
        Ok((before_count - rows.len()) as u64)
    }

    async fn lock_posture(&self, _uow: &mut dyn UnitOfWork) -> Result<(), DomainError> {
        // In memory, every change applies at once: nothing to hold.
        Ok(())
    }

    async fn latest_day(
        &self,
        uow: &mut dyn UnitOfWork,
        day: time::Date,
    ) -> Result<Option<PostureDay>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .day_rows()
            .iter()
            .filter(|((owner, date), _)| *owner == tenant && *date <= day)
            .map(|(_, kept)| kept.clone())
            .next_back())
    }

    async fn keep_day(
        &self,
        uow: &mut dyn UnitOfWork,
        day: &PostureDay,
        oldest: time::Date,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.day_rows();
        rows.insert((tenant, day.day), day.clone());
        rows.retain(|(owner, date), _| *owner != tenant || *date >= oldest);
        Ok(())
    }

    async fn days(
        &self,
        uow: &mut dyn UnitOfWork,
        from: time::Date,
        until: time::Date,
    ) -> Result<Vec<PostureDay>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .day_rows()
            .iter()
            .filter(|((owner, date), _)| *owner == tenant && *date >= from && *date < until)
            .map(|(_, day)| day.clone())
            .collect())
    }
}

/// The ports under test for the posture.
#[derive(Clone)]
pub struct PosturePorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The store under test.
    pub store: &'a dyn PostureStore,
}

impl std::fmt::Debug for PosturePorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PosturePorts").finish_non_exhaustive()
    }
}

/// An acceptance of the finding of `check` about `object_id`, given at
/// `at` for `days`.
#[must_use]
pub fn posture_acceptance(
    check: PostureCheck,
    object_id: &str,
    at: Timestamp,
    days: u32,
) -> PostureAcceptance {
    PostureAcceptance::accept(
        AcceptFinding {
            check: check.name().to_owned(),
            object_id: object_id.to_owned(),
            reason: "Retired in January; é".to_owned(),
            days,
        },
        Actor::User(UserId::generate()),
        at,
    )
    .expect("a valid acceptance")
    .0
}

/// A day's row of a posture with two failing checks, computed at `at`.
#[must_use]
pub fn posture_day(at: Timestamp, score: u8) -> PostureDay {
    PostureDay {
        day: at.date(),
        score,
        high: 2,
        medium: 1,
        low: 0,
        accepted: 3,
        failing: vec![
            PostureCheck::AdministratorWithoutPhishingResistantFactor,
            PostureCheck::ClientWeakenedSetting,
        ],
        computed_at: at,
    }
}

/// Runs the contract of the stores of the posture. Each case uses tenants
/// of its own, so runs can share one database.
///
/// # Panics
///
/// Panics when the implementation breaks the contract.
pub async fn run_posture_contract(ports: PosturePorts<'_>) {
    an_acceptance_is_stored_found_and_removed(&ports).await;
    a_finding_has_one_acceptance_at_most(&ports).await;
    acceptances_that_ended_are_removed_from_a_moment(&ports).await;
    a_day_is_kept_replaced_and_the_oldest_removed(&ports).await;
    the_latest_day_on_or_before_a_day_is_found(&ports).await;
    acceptances_and_days_stay_in_their_tenant(&ports).await;
}

async fn an_acceptance_is_stored_found_and_removed(ports: &PosturePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let first = posture_acceptance(PostureCheck::BindingFailsOpen, "https://api", MOMENT, 7);
    let second = posture_acceptance(
        PostureCheck::ClientSecretExpiring,
        "0193f1d0-5b6a-7c2d-9e1f-3b5a6c7d8e9f",
        MOMENT + time::Duration::hours(1),
        90,
    );
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    for acceptance in [&first, &second] {
        ports
            .store
            .insert_acceptance(uow.as_mut(), acceptance)
            .await
            .expect("insert");
    }
    uow.commit().await.expect("commit");

    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    assert_eq!(
        ports
            .store
            .acceptance(uow.as_mut(), first.id())
            .await
            .expect("get"),
        Some(first.clone())
    );
    assert_eq!(
        ports
            .store
            .acceptance_of(uow.as_mut(), PostureCheck::BindingFailsOpen, "https://api")
            .await
            .expect("of"),
        Some(first.clone())
    );
    assert_eq!(
        ports
            .store
            .acceptance_of(
                uow.as_mut(),
                PostureCheck::ClientSecretExpiring,
                "https://api"
            )
            .await
            .expect("of"),
        None
    );
    assert_eq!(
        ports.store.acceptances(uow.as_mut()).await.expect("list"),
        vec![second.clone(), first.clone()]
    );
    assert!(
        ports
            .store
            .remove_acceptance(uow.as_mut(), first.id())
            .await
            .expect("remove")
    );
    assert!(
        !ports
            .store
            .remove_acceptance(uow.as_mut(), first.id())
            .await
            .expect("remove again")
    );
    uow.commit().await.expect("commit");
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    assert_eq!(
        ports.store.acceptances(uow.as_mut()).await.expect("list"),
        vec![second]
    );
}

async fn a_finding_has_one_acceptance_at_most(ports: &PosturePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let first = posture_acceptance(PostureCheck::BindingFailsOpen, "https://api", MOMENT, 7);
    let again = posture_acceptance(PostureCheck::BindingFailsOpen, "https://api", MOMENT, 30);
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    ports
        .store
        .insert_acceptance(uow.as_mut(), &first)
        .await
        .expect("insert");
    uow.commit().await.expect("commit");
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    let error = ports
        .store
        .insert_acceptance(uow.as_mut(), &again)
        .await
        .expect_err("a second acceptance of one finding");
    assert_eq!(error.code(), "tenant.posture_acceptance_exists");
}

async fn acceptances_that_ended_are_removed_from_a_moment(ports: &PosturePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let short = posture_acceptance(PostureCheck::BindingFailsOpen, "a", MOMENT, 1);
    let long = posture_acceptance(PostureCheck::BindingFailsOpen, "b", MOMENT, 2);
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    for acceptance in [&short, &long] {
        ports
            .store
            .insert_acceptance(uow.as_mut(), acceptance)
            .await
            .expect("insert");
    }
    let removed = ports
        .store
        .remove_acceptances_ended(uow.as_mut(), MOMENT + time::Duration::days(1))
        .await
        .expect("remove");
    assert_eq!(removed, 1);
    uow.commit().await.expect("commit");
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    assert_eq!(
        ports.store.acceptances(uow.as_mut()).await.expect("list"),
        vec![long]
    );
}

async fn a_day_is_kept_replaced_and_the_oldest_removed(ports: &PosturePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let first = posture_day(MOMENT + time::Duration::hours(1), 60);
    let later_that_day = posture_day(MOMENT + time::Duration::hours(5), 70);
    let next_day = posture_day(MOMENT + time::Duration::days(1), 80);
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    for day in [&first, &later_that_day, &next_day] {
        ports
            .store
            .keep_day(uow.as_mut(), day, first.day)
            .await
            .expect("keep");
    }
    uow.commit().await.expect("commit");
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    let from = first.day;
    let until = next_day.day + time::Duration::days(1);
    assert_eq!(
        ports
            .store
            .days(uow.as_mut(), from, until)
            .await
            .expect("days"),
        vec![later_that_day.clone(), next_day.clone()]
    );
    assert_eq!(
        ports
            .store
            .days(uow.as_mut(), from, next_day.day)
            .await
            .expect("days"),
        vec![later_that_day]
    );
    let much_later = posture_day(MOMENT + time::Duration::days(40), 90);
    ports
        .store
        .keep_day(
            uow.as_mut(),
            &much_later,
            next_day.day + time::Duration::days(1),
        )
        .await
        .expect("keep");
    uow.commit().await.expect("commit");
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    assert_eq!(
        ports
            .store
            .days(uow.as_mut(), from, much_later.day + time::Duration::days(1))
            .await
            .expect("days"),
        vec![much_later]
    );
}

async fn the_latest_day_on_or_before_a_day_is_found(ports: &PosturePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let first = posture_day(MOMENT + time::Duration::hours(1), 60);
    let third = posture_day(MOMENT + time::Duration::days(2), 80);
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    ports.store.lock_posture(uow.as_mut()).await.expect("lock");
    assert_eq!(
        ports
            .store
            .latest_day(uow.as_mut(), first.day)
            .await
            .expect("latest"),
        None
    );
    for day in [&first, &third] {
        ports
            .store
            .keep_day(uow.as_mut(), day, first.day)
            .await
            .expect("keep");
    }
    uow.commit().await.expect("commit");
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    assert_eq!(
        ports
            .store
            .latest_day(uow.as_mut(), first.day)
            .await
            .expect("latest"),
        Some(first.clone())
    );
    let second_day = first.day + time::Duration::days(1);
    assert_eq!(
        ports
            .store
            .latest_day(uow.as_mut(), second_day)
            .await
            .expect("latest"),
        Some(first.clone())
    );
    assert_eq!(
        ports
            .store
            .latest_day(uow.as_mut(), third.day + time::Duration::days(9))
            .await
            .expect("latest"),
        Some(third)
    );
    let other = TenantContext::assume(TenantId::generate());
    let mut uow = ports.units_of_work.begin(&other).await.expect("begin");
    assert_eq!(
        ports
            .store
            .latest_day(uow.as_mut(), second_day)
            .await
            .expect("latest"),
        None,
        "another tenant's days are not found"
    );
}

async fn acceptances_and_days_stay_in_their_tenant(ports: &PosturePorts<'_>) {
    let acme = TenantContext::assume(TenantId::generate());
    let globex = TenantContext::assume(TenantId::generate());
    let acceptance = posture_acceptance(PostureCheck::BindingFailsOpen, "https://api", MOMENT, 7);
    let day = posture_day(MOMENT, 40);
    let mut uow = ports.units_of_work.begin(&acme).await.expect("begin");
    ports
        .store
        .insert_acceptance(uow.as_mut(), &acceptance)
        .await
        .expect("insert");
    ports
        .store
        .keep_day(uow.as_mut(), &day, day.day)
        .await
        .expect("keep");
    uow.commit().await.expect("commit");

    let mut uow = ports.units_of_work.begin(&globex).await.expect("begin");
    assert_eq!(
        ports
            .store
            .acceptance(uow.as_mut(), acceptance.id())
            .await
            .expect("get"),
        None
    );
    assert_eq!(
        ports
            .store
            .acceptance_of(uow.as_mut(), PostureCheck::BindingFailsOpen, "https://api")
            .await
            .expect("of"),
        None
    );
    assert!(
        ports
            .store
            .acceptances(uow.as_mut())
            .await
            .expect("list")
            .is_empty()
    );
    assert!(
        !ports
            .store
            .remove_acceptance(uow.as_mut(), acceptance.id())
            .await
            .expect("remove")
    );
    assert_eq!(
        ports
            .store
            .remove_acceptances_ended(uow.as_mut(), MOMENT + time::Duration::days(365))
            .await
            .expect("remove ended"),
        0
    );
    assert!(
        ports
            .store
            .days(uow.as_mut(), day.day, day.day + time::Duration::days(1))
            .await
            .expect("days")
            .is_empty()
    );
    let other = posture_acceptance(PostureCheck::BindingFailsOpen, "https://api", MOMENT, 7);
    ports
        .store
        .insert_acceptance(uow.as_mut(), &other)
        .await
        .expect("the same finding in another tenant");
    uow.commit().await.expect("commit");

    let mut uow = ports.units_of_work.begin(&acme).await.expect("begin");
    assert_eq!(
        ports.store.acceptances(uow.as_mut()).await.expect("list"),
        vec![acceptance]
    );
    assert_eq!(
        ports
            .store
            .days(uow.as_mut(), day.day, day.day + time::Duration::days(1))
            .await
            .expect("days"),
        vec![day]
    );
}

/// The posture's service over the in-memory ports.
#[must_use]
pub fn in_memory_posture(
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    store: InMemoryPosture,
    tenants: InMemoryTenants,
    clock: Arc<dyn hodor_kernel::Clock>,
) -> crate::api::PostureService {
    crate::api::PostureService::new(units_of_work, Arc::new(store), Arc::new(tenants), clock)
}
