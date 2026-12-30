//! Verified domains in memory, a resolver that answers what a test tells
//! it, and the contract of the stores of domains.

use crate::api::{
    CheckOutcome, DomainHolders, DomainName, DomainResolver, DomainStatus, DomainStore,
    DueDomainChecks, TenantDomain, TenantDomainId, TxtAnswer, VerificationToken, domain_changed,
    domain_not_found, domain_taken,
};
use hodor_kernel::{
    Actor, DomainError, TenantContext, TenantId, Timestamp, UnitOfWork, UnitOfWorkFactory,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

const MOMENT: Timestamp = Timestamp::UNIX_EPOCH;

/// Every tenant's domains, kept in memory in one place, so that a name is
/// held once across tenants as `platform.verified_domain` holds it. The
/// tenants' hosts are kept with them, so that a domain under a host is
/// neither removed nor unverified, as the database refuses it.
#[derive(Debug, Clone, Default)]
pub struct InMemoryDomains {
    rows: Arc<Mutex<BTreeMap<(TenantId, TenantDomainId), TenantDomain>>>,
    pub(super) hosts: Arc<Mutex<BTreeMap<TenantId, crate::api::TenantHost>>>,
}

/// The refusal of the database to unverify or remove a domain a host is
/// on, which the use cases never meet: they remove the host first.
pub(super) fn domain_holds_a_host() -> DomainError {
    DomainError::internal(
        "tenant.domain_holds_a_host",
        "a domain a host is on is neither removed nor unverified",
    )
}

impl InMemoryDomains {
    pub(super) fn has_host_on(&self, tenant: TenantId, id: TenantDomainId) -> bool {
        self.hosts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&tenant)
            .is_some_and(|host| host.domain_id() == id)
    }

    pub(super) fn domain_rows(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<(TenantId, TenantDomainId), TenantDomain>> {
        self.rows()
    }

    fn rows(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<(TenantId, TenantDomainId), TenantDomain>> {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Changes a stored domain as `change` says, as another writer would,
    /// raising its version.
    ///
    /// # Panics
    ///
    /// Panics when the domain is not stored.
    pub fn change(
        &self,
        tenant: TenantId,
        id: TenantDomainId,
        change: impl FnOnce(&mut TenantDomain),
    ) {
        let mut rows = self.rows();
        let domain = rows.get_mut(&(tenant, id)).expect("a stored domain");
        change(domain);
        *domain = with_version(domain, domain.version() + 1);
    }

    /// The domain as stored, in any tenant.
    #[must_use]
    pub fn stored(&self, tenant: TenantId, id: TenantDomainId) -> Option<TenantDomain> {
        self.rows().get(&(tenant, id)).cloned()
    }
}

fn with_version(domain: &TenantDomain, version: u32) -> TenantDomain {
    let mut snapshot = domain.snapshot().clone();
    snapshot.version = version;
    TenantDomain::from_snapshot(snapshot)
}

#[async_trait::async_trait]
impl DomainStore for InMemoryDomains {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        domain: &TenantDomain,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.rows();
        if rows
            .iter()
            .any(|((owner, _), stored)| *owner == tenant && stored.name() == domain.name())
        {
            return Err(crate::api::domain_already_claimed());
        }
        rows.insert((tenant, domain.id()), domain.clone());
        Ok(())
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TenantDomainId,
    ) -> Result<Option<TenantDomain>, DomainError> {
        Ok(self.rows().get(&(uow.tenant().tenant_id(), id)).cloned())
    }

    async fn find_by_name(
        &self,
        uow: &mut dyn UnitOfWork,
        name: &DomainName,
    ) -> Result<Option<TenantDomain>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .rows()
            .iter()
            .find(|((owner, _), domain)| *owner == tenant && domain.name() == name)
            .map(|(_, domain)| domain.clone()))
    }

    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<TenantDomain>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut domains: Vec<TenantDomain> = self
            .rows()
            .iter()
            .filter(|((owner, _), _)| *owner == tenant)
            .map(|(_, domain)| domain.clone())
            .collect();
        domains.sort_by(|left, right| left.name().cmp(right.name()));
        Ok(domains)
    }

    async fn count(&self, uow: &mut dyn UnitOfWork) -> Result<usize, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(self
            .rows()
            .keys()
            .filter(|(owner, _)| *owner == tenant)
            .count())
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        domain: &TenantDomain,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.rows();
        let stored = rows
            .get(&(tenant, domain.id()))
            .ok_or_else(domain_not_found)?;
        if stored.version() != domain.version() {
            return Err(domain_changed());
        }
        let held_elsewhere = rows.iter().any(|((owner, _), other)| {
            *owner != tenant && other.name() == domain.name() && other.status().is_held()
        });
        if domain.status().is_held() && held_elsewhere {
            return Err(domain_taken());
        }
        if !domain.status().is_held() && self.has_host_on(tenant, domain.id()) {
            return Err(domain_holds_a_host());
        }
        rows.insert(
            (tenant, domain.id()),
            with_version(domain, domain.version() + 1),
        );
        Ok(())
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TenantDomainId,
        version: u32,
    ) -> Result<bool, DomainError> {
        let key = (uow.tenant().tenant_id(), id);
        if self.has_host_on(key.0, id) {
            return Err(domain_holds_a_host());
        }
        let mut rows = self.rows();
        if rows
            .get(&key)
            .is_some_and(|stored| stored.version() == version)
        {
            rows.remove(&key);
            return Ok(true);
        }
        Ok(false)
    }

    async fn take(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TenantDomainId,
    ) -> Result<Option<TenantDomain>, DomainError> {
        self.get(uow, id).await
    }

    async fn lock(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TenantDomainId,
    ) -> Result<Option<TenantDomain>, DomainError> {
        self.get(uow, id).await
    }
}

#[async_trait::async_trait]
impl DomainHolders for InMemoryDomains {
    async fn holder(&self, name: &DomainName) -> Result<Option<TenantId>, DomainError> {
        Ok(self
            .rows()
            .iter()
            .find(|(_, domain)| domain.name() == name && domain.status().is_held())
            .map(|((owner, _), _)| *owner))
    }
}

#[async_trait::async_trait]
impl DueDomainChecks for InMemoryDomains {
    async fn due(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> Result<Vec<(TenantId, TenantDomainId)>, DomainError> {
        let mut due: Vec<(Timestamp, TenantId, TenantDomainId)> = self
            .rows()
            .iter()
            .filter(|(_, domain)| domain.is_due(now))
            .filter_map(|((owner, id), domain)| {
                domain.snapshot().next_check_at.map(|at| (at, *owner, *id))
            })
            .collect();
        due.sort();
        Ok(due
            .into_iter()
            .take(limit as usize)
            .map(|(_, owner, id)| (owner, id))
            .collect())
    }
}

/// A resolver that answers what a test tells it, and never asks the
/// network. A name it was told nothing of has no records.
#[derive(Debug, Clone, Default)]
pub struct FakeResolver {
    answers: Arc<Mutex<BTreeMap<String, TxtAnswer>>>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl FakeResolver {
    /// Answers `answer` for `name` from now on.
    pub fn answer(&self, name: &str, answer: TxtAnswer) {
        self.answers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name.to_owned(), answer);
    }

    /// Publishes `domain`'s record, alone at its name.
    pub fn publish(&self, domain: &TenantDomain) {
        self.answer(
            &domain.record_name(),
            TxtAnswer::Records(vec![domain.record_value()]),
        );
    }

    /// The names asked, in order.
    #[must_use]
    pub fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[async_trait::async_trait]
impl DomainResolver for FakeResolver {
    async fn txt(&self, name: &str) -> TxtAnswer {
        self.asked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(name.to_owned());
        self.answers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned()
            .unwrap_or(TxtAnswer::NoRecords)
    }
}

/// The ports under test for domains.
#[derive(Clone)]
pub struct DomainStorePorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The store under test.
    pub store: &'a dyn DomainStore,
    /// Which tenant holds a name.
    pub holders: &'a dyn DomainHolders,
    /// The domains whose check is due.
    pub due: &'a dyn DueDomainChecks,
}

impl std::fmt::Debug for DomainStorePorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DomainStorePorts").finish_non_exhaustive()
    }
}

impl DomainStorePorts<'_> {
    async fn insert(
        &self,
        tenant: &TenantContext,
        domain: &TenantDomain,
    ) -> Result<(), DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.store.insert(uow.as_mut(), domain).await?;
        uow.commit().await
    }

    async fn update(
        &self,
        tenant: &TenantContext,
        domain: &TenantDomain,
    ) -> Result<(), DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.store.update(uow.as_mut(), domain).await?;
        uow.commit().await
    }

    async fn remove(&self, tenant: &TenantContext, id: TenantDomainId, version: u32) -> bool {
        let mut uow = self.units_of_work.begin(tenant).await.expect("begin");
        let removed = self
            .store
            .remove(uow.as_mut(), id, version)
            .await
            .expect("remove");
        uow.commit().await.expect("commit");
        removed
    }

    async fn get(&self, tenant: &TenantContext, id: TenantDomainId) -> Option<TenantDomain> {
        let mut uow = self.units_of_work.begin(tenant).await.expect("begin");
        self.store.get(uow.as_mut(), id).await.expect("get")
    }

    async fn find(&self, tenant: &TenantContext, name: &str) -> Option<TenantDomain> {
        let mut uow = self.units_of_work.begin(tenant).await.expect("begin");
        let name = DomainName::parse(name).expect("a name");
        self.store
            .find_by_name(uow.as_mut(), &name)
            .await
            .expect("find")
    }

    async fn list(&self, tenant: &TenantContext) -> Vec<TenantDomain> {
        let mut uow = self.units_of_work.begin(tenant).await.expect("begin");
        self.store.list(uow.as_mut()).await.expect("list")
    }

    async fn count(&self, tenant: &TenantContext) -> usize {
        let mut uow = self.units_of_work.begin(tenant).await.expect("begin");
        self.store.count(uow.as_mut()).await.expect("count")
    }

    /// The domains of `tenant` due at `now`, in the order they come.
    async fn due_of(&self, tenant: &TenantContext, now: Timestamp) -> Vec<TenantDomainId> {
        self.due
            .due(now, 10_000)
            .await
            .expect("due")
            .into_iter()
            .filter(|(owner, _)| *owner == tenant.tenant_id())
            .map(|(_, id)| id)
            .collect()
    }

    async fn holder(&self, name: &str) -> Option<TenantId> {
        self.holders
            .holder(&DomainName::parse(name).expect("a name"))
            .await
            .expect("holder")
    }
}

/// A domain of `name` claimed at `at`, with a token of its own.
///
/// # Panics
///
/// Panics when `name` is not a domain name.
#[must_use]
pub fn claimed_domain(name: &str, at: Timestamp) -> TenantDomain {
    let mut bytes = [0_u8; 32];
    bytes[..16].copy_from_slice(TenantDomainId::generate().as_uuid().as_bytes());
    let token = VerificationToken::generate(&Fill(bytes));
    TenantDomain::claim(
        DomainName::parse(name).expect("a name"),
        token,
        Actor::System,
        at,
    )
    .0
}

struct Fill([u8; 32]);

impl hodor_kernel::RandomSource for Fill {
    fn fill(&self, buffer: &mut [u8]) {
        buffer.copy_from_slice(&self.0[..buffer.len()]);
    }
}

/// `domain` with a check that found `outcome` at `at`, as it is stored
/// after the update.
fn checked(domain: &TenantDomain, outcome: CheckOutcome, at: Timestamp) -> TenantDomain {
    let mut changed = domain.clone();
    changed.record_check(outcome, at);
    changed
}

/// A name no other case uses, so runs can share one database.
fn fresh_name(label: &str) -> String {
    format!(
        "{label}-{}.example.com",
        TenantDomainId::generate().as_uuid().simple()
    )
}

/// Runs the contract of the stores of domains. Each case uses tenants and
/// names of its own, so runs can share one database.
///
/// # Panics
///
/// Panics when the implementation breaks the contract.
pub async fn run_domain_contract(ports: DomainStorePorts<'_>) {
    a_domain_is_stored_and_loaded_unchanged(&ports).await;
    a_tenant_claims_a_name_once(&ports).await;
    a_change_is_stored_with_a_higher_version_and_a_stale_one_refused(&ports).await;
    a_removal_needs_the_version_loaded(&ports).await;
    only_one_tenant_holds_a_name(&ports).await;
    the_due_domains_are_the_held_ones_whose_time_came(&ports).await;
    a_domain_stays_in_its_tenant(&ports).await;
}

async fn a_domain_is_stored_and_loaded_unchanged(ports: &DomainStorePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let second = claimed_domain(&format!("b{}", fresh_name("x")), MOMENT);
    let first = claimed_domain(&format!("a{}", fresh_name("x")), MOMENT);
    ports.insert(&tenant, &second).await.expect("insert");
    ports.insert(&tenant, &first).await.expect("insert");
    assert_eq!(ports.get(&tenant, first.id()).await, Some(first.clone()));
    assert_eq!(
        ports.find(&tenant, first.name().as_str()).await,
        Some(first.clone())
    );
    assert_eq!(ports.find(&tenant, "nothing.example.com").await, None);
    assert_eq!(ports.get(&tenant, TenantDomainId::generate()).await, None);
    assert_eq!(ports.list(&tenant).await, vec![first, second]);
    assert_eq!(ports.count(&tenant).await, 2);
}

async fn a_tenant_claims_a_name_once(ports: &DomainStorePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let name = fresh_name("once");
    ports
        .insert(&tenant, &claimed_domain(&name, MOMENT))
        .await
        .expect("insert");
    let again = ports
        .insert(&tenant, &claimed_domain(&name, MOMENT))
        .await
        .expect_err("claimed already");
    assert_eq!(again.code(), "tenant.domain_already_claimed");
    // Another tenant claims it all the same: a claim blocks nobody.
    let other = TenantContext::assume(TenantId::generate());
    ports
        .insert(&other, &claimed_domain(&name, MOMENT))
        .await
        .expect("a claim of another tenant");
    assert_eq!(ports.holder(&name).await, None);
}

async fn a_change_is_stored_with_a_higher_version_and_a_stale_one_refused(
    ports: &DomainStorePorts<'_>,
) {
    let tenant = TenantContext::assume(TenantId::generate());
    let domain = claimed_domain(&fresh_name("change"), MOMENT);
    ports.insert(&tenant, &domain).await.expect("insert");
    let verified = checked(&domain, CheckOutcome::Found, MOMENT);
    ports.update(&tenant, &verified).await.expect("update");
    let stored = ports.get(&tenant, domain.id()).await.expect("stored");
    assert_eq!(stored, with_version(&verified, 1));
    assert_eq!(stored.status(), DomainStatus::Verified);
    assert_eq!(
        ports.holder(domain.name().as_str()).await,
        Some(tenant.tenant_id())
    );

    let stale = checked(&domain, CheckOutcome::RecordMissing, MOMENT);
    let error = ports.update(&tenant, &stale).await.expect_err("stale");
    assert_eq!(error.code(), "tenant.domain_changed");
    let missing = ports
        .update(&tenant, &claimed_domain(&fresh_name("none"), MOMENT))
        .await
        .expect_err("no such domain");
    assert_eq!(missing.code(), "tenant.domain_not_found");

    // Failing is still held, its lookups failing too; lost is not.
    let failing = checked(
        &stored,
        CheckOutcome::RecordMismatch,
        MOMENT + crate::api::CHECK_INTERVAL,
    );
    ports.update(&tenant, &failing).await.expect("failing");
    let stored = ports.get(&tenant, domain.id()).await.expect("stored");
    let unanswered = checked(
        &stored,
        CheckOutcome::LookupFailed,
        MOMENT + crate::api::CHECK_INTERVAL + crate::api::RETRY_INTERVAL,
    );
    ports
        .update(&tenant, &unanswered)
        .await
        .expect("unanswered");
    let stored = ports.get(&tenant, domain.id()).await.expect("stored");
    assert_eq!(
        stored.snapshot().lookup_failing_since,
        Some(MOMENT + crate::api::CHECK_INTERVAL + crate::api::RETRY_INTERVAL)
    );
    assert_eq!(stored.status(), crate::api::DomainStatus::Failing);
    assert_eq!(
        ports.holder(domain.name().as_str()).await,
        Some(tenant.tenant_id())
    );
    let lost = checked(
        &stored,
        CheckOutcome::RecordMissing,
        MOMENT + crate::api::CHECK_INTERVAL + crate::api::GRACE,
    );
    assert_eq!(lost.status(), DomainStatus::Unverified);
    ports.update(&tenant, &lost).await.expect("lost");
    assert_eq!(ports.holder(domain.name().as_str()).await, None);
    assert_eq!(
        ports.get(&tenant, domain.id()).await,
        Some(with_version(&lost, 4))
    );
}

async fn a_removal_needs_the_version_loaded(ports: &DomainStorePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let domain = claimed_domain(&fresh_name("remove"), MOMENT);
    ports.insert(&tenant, &domain).await.expect("insert");
    ports
        .update(&tenant, &checked(&domain, CheckOutcome::Found, MOMENT))
        .await
        .expect("verified");
    assert!(!ports.remove(&tenant, domain.id(), 0).await);
    assert_eq!(
        ports.holder(domain.name().as_str()).await,
        Some(tenant.tenant_id())
    );
    assert!(ports.remove(&tenant, domain.id(), 1).await);
    assert_eq!(ports.get(&tenant, domain.id()).await, None);
    assert_eq!(ports.holder(domain.name().as_str()).await, None);
    assert!(!ports.remove(&tenant, domain.id(), 1).await);
}

async fn only_one_tenant_holds_a_name(ports: &DomainStorePorts<'_>) {
    let acme = TenantContext::assume(TenantId::generate());
    let globex = TenantContext::assume(TenantId::generate());
    let name = fresh_name("held");
    let acme_domain = claimed_domain(&name, MOMENT);
    let globex_domain = claimed_domain(&name, MOMENT);
    ports
        .insert(&acme, &acme_domain)
        .await
        .expect("acme claims");
    ports
        .insert(&globex, &globex_domain)
        .await
        .expect("globex claims");
    ports
        .update(&acme, &checked(&acme_domain, CheckOutcome::Found, MOMENT))
        .await
        .expect("acme proves it");
    let refused = ports
        .update(
            &globex,
            &checked(&globex_domain, CheckOutcome::Found, MOMENT),
        )
        .await
        .expect_err("acme holds it");
    assert_eq!(refused.code(), "tenant.domain_taken");
    assert!(!refused.message().contains(&acme.tenant_id().to_string()));
    // A check that does not verify is still stored.
    ports
        .update(
            &globex,
            &checked(&globex_domain, CheckOutcome::RecordMismatch, MOMENT),
        )
        .await
        .expect("an unverified check");
    assert_eq!(ports.holder(&name).await, Some(acme.tenant_id()));

    // Once acme lets it go, globex proves it.
    assert!(ports.remove(&acme, acme_domain.id(), 1).await);
    let globex_now = ports
        .get(&globex, globex_domain.id())
        .await
        .expect("stored");
    ports
        .update(&globex, &checked(&globex_now, CheckOutcome::Found, MOMENT))
        .await
        .expect("globex proves it");
    assert_eq!(ports.holder(&name).await, Some(globex.tenant_id()));
}

async fn the_due_domains_are_the_held_ones_whose_time_came(ports: &DomainStorePorts<'_>) {
    // Far in the future of every other case, so they are not due here.
    let start = MOMENT + time::Duration::days(365 * 30);
    let tenant = TenantContext::assume(TenantId::generate());
    let claimed = claimed_domain(&fresh_name("claimed"), start);
    ports.insert(&tenant, &claimed).await.expect("insert");
    let mut verified = Vec::new();
    for hours in [3, 1, 2] {
        let domain = claimed_domain(&fresh_name("due"), start);
        ports.insert(&tenant, &domain).await.expect("insert");
        let proved = checked(
            &domain,
            CheckOutcome::Found,
            start + time::Duration::hours(hours),
        );
        ports.update(&tenant, &proved).await.expect("verified");
        verified.push(with_version(&proved, 1));
    }
    let now = start + crate::api::CHECK_INTERVAL + time::Duration::hours(3);
    assert_eq!(
        ports.due_of(&tenant, now).await,
        vec![verified[1].id(), verified[2].id(), verified[0].id()]
    );
    let early = start + crate::api::CHECK_INTERVAL + time::Duration::minutes(90);
    assert_eq!(ports.due_of(&tenant, early).await, vec![verified[1].id()]);

    // A leased domain is not due until its lease runs out.
    let mut leased = verified[1].clone();
    leased
        .lease(now, now + time::Duration::seconds(30))
        .expect("leased");
    ports.update(&tenant, &leased).await.expect("lease");
    assert_eq!(
        ports.due_of(&tenant, now).await,
        vec![verified[2].id(), verified[0].id()]
    );
    let later = now + time::Duration::seconds(30);
    assert_eq!(ports.due_of(&tenant, later).await.len(), 3);
}

async fn a_domain_stays_in_its_tenant(ports: &DomainStorePorts<'_>) {
    let acme = TenantContext::assume(TenantId::generate());
    let globex = TenantContext::assume(TenantId::generate());
    let domain = claimed_domain(&fresh_name("apart"), MOMENT);
    ports.insert(&acme, &domain).await.expect("insert");
    assert_eq!(ports.get(&globex, domain.id()).await, None);
    assert_eq!(ports.find(&globex, domain.name().as_str()).await, None);
    assert!(ports.list(&globex).await.is_empty());
    assert_eq!(ports.count(&globex).await, 0);
    let error = ports
        .update(&globex, &checked(&domain, CheckOutcome::Found, MOMENT))
        .await
        .expect_err("acme's domain");
    assert_eq!(error.code(), "tenant.domain_not_found");
    assert!(!ports.remove(&globex, domain.id(), 0).await);
    assert_eq!(ports.get(&acme, domain.id()).await, Some(domain));
}

/// The use cases of domains over in-memory ports and `resolver`.
#[must_use]
pub fn in_memory_domains(
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    store: InMemoryDomains,
    resolver: FakeResolver,
    clock: Arc<dyn hodor_kernel::Clock>,
) -> crate::api::DomainService {
    crate::api::DomainService::new(crate::api::DomainPorts {
        units_of_work,
        store: Arc::new(store.clone()),
        holders: Arc::new(store.clone()),
        hosts: Arc::new(store),
        resolver: Arc::new(resolver),
        random: Arc::new(hodor_kernel::random::testing::CountingRandom::default()),
        clock,
    })
}
