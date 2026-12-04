//! The use cases of verified domains: claiming, verifying, releasing, and
//! the worker's checks.
//!
//! Specified in `docs/architecture/contexts/tenant.md`, "Verified
//! domains", and Decision 0123. A lookup is made outside any transaction,
//! and its result recorded only if the domain is still as it was read.

use crate::application::ports::{DomainHolders, DomainResolver, DomainStore, DueDomainChecks};
use crate::domain::domains::{
    CheckOutcome, DomainName, LOOKUP_TIME_LIMIT, MOST_DOMAINS, TenantDomain, TenantDomainEvent,
    TenantDomainId, VerificationToken, domain_already_claimed, domain_changed, domain_not_found,
    domain_taken, too_many_domains,
};
use hodor_kernel::{
    Caller, Clock, DomainError, EventEnvelope, EventMetadata, RandomSource, TenantContext,
    TenantId, Timestamp, UnitOfWork, UnitOfWorkFactory,
};
use std::sync::Arc;

/// What the use cases of domains need.
#[derive(Clone)]
pub struct DomainPorts {
    /// Starts units of work.
    pub units_of_work: Arc<dyn UnitOfWorkFactory>,
    /// The tenants' domains.
    pub store: Arc<dyn DomainStore>,
    /// Which tenant holds a name.
    pub holders: Arc<dyn DomainHolders>,
    /// Looks records up.
    pub resolver: Arc<dyn DomainResolver>,
    /// Makes tokens.
    pub random: Arc<dyn RandomSource>,
    /// Tells the time.
    pub clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for DomainPorts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DomainPorts").finish_non_exhaustive()
    }
}

/// Claims, lists, reads, verifies and releases a tenant's domains.
#[derive(Clone)]
pub struct DomainService {
    ports: DomainPorts,
}

impl std::fmt::Debug for DomainService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DomainService").finish_non_exhaustive()
    }
}

impl DomainService {
    /// Wires the use cases to their ports.
    #[must_use]
    pub const fn new(ports: DomainPorts) -> Self {
        Self { ports }
    }

    /// The time now, as these use cases see it.
    #[must_use]
    pub fn now(&self) -> Timestamp {
        self.ports.clock.now()
    }

    /// Refuses `name` when a tenant other than `tenant` holds it.
    async fn refuse_if_held_elsewhere(
        &self,
        tenant: &TenantContext,
        name: &DomainName,
    ) -> Result<(), DomainError> {
        match self.ports.holders.holder(name).await? {
            Some(holder) if holder != tenant.tenant_id() => Err(domain_taken()),
            _ => Ok(()),
        }
    }

    /// Claims the domain `name` for `tenant`, as `caller`.
    ///
    /// # Errors
    ///
    /// `Invalid` with `tenant.domain_name_invalid`; `Conflict` with
    /// `tenant.domain_taken`, `tenant.domain_already_claimed` or
    /// `tenant.too_many_domains`.
    pub async fn claim(
        &self,
        tenant: &TenantContext,
        name: &str,
        caller: Caller,
    ) -> Result<TenantDomain, DomainError> {
        let name = DomainName::parse(name)?;
        self.refuse_if_held_elsewhere(tenant, &name).await?;
        let ports = &self.ports;
        let mut uow = ports.units_of_work.begin(tenant).await?;
        if ports.store.count(uow.as_mut()).await? >= MOST_DOMAINS {
            return Err(too_many_domains());
        }
        if ports
            .store
            .find_by_name(uow.as_mut(), &name)
            .await?
            .is_some()
        {
            return Err(domain_already_claimed());
        }
        let token = VerificationToken::generate(ports.random.as_ref());
        let (domain, event) = TenantDomain::claim(name, token, caller.actor, ports.clock.now());
        ports.store.insert(uow.as_mut(), &domain).await?;
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await?;
        Ok(domain)
    }

    /// Every domain of `tenant`, ordered by name.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn list(&self, tenant: &TenantContext) -> Result<Vec<TenantDomain>, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        self.ports.store.list(uow.as_mut()).await
    }

    /// One domain of `tenant`.
    ///
    /// # Errors
    ///
    /// `NotFound` with `tenant.domain_not_found`.
    pub async fn get(
        &self,
        tenant: &TenantContext,
        id: TenantDomainId,
    ) -> Result<TenantDomain, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        self.ports
            .store
            .get(uow.as_mut(), id)
            .await?
            .ok_or_else(domain_not_found)
    }

    /// The domain of `tenant` named `name`.
    ///
    /// # Errors
    ///
    /// `NotFound` with `tenant.domain_not_found`, also for a name that is
    /// not a domain name.
    pub async fn find(
        &self,
        tenant: &TenantContext,
        name: &str,
    ) -> Result<TenantDomain, DomainError> {
        let name = DomainName::parse(name).map_err(|_| domain_not_found())?;
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        self.ports
            .store
            .find_by_name(uow.as_mut(), &name)
            .await?
            .ok_or_else(domain_not_found)
    }

    /// Looks the record of the domain `id` up now, and records the check,
    /// as `caller`. Answers the domain as the check left it.
    ///
    /// # Errors
    ///
    /// `NotFound` with `tenant.domain_not_found`; `Conflict` with
    /// `tenant.domain_taken` when another tenant holds the name, and with
    /// `tenant.domain_changed` when the domain changed during the lookup.
    pub async fn verify(
        &self,
        tenant: &TenantContext,
        id: TenantDomainId,
        caller: Caller,
    ) -> Result<TenantDomain, DomainError> {
        let read = self.get(tenant, id).await?;
        self.refuse_if_held_elsewhere(tenant, read.name()).await?;
        let answer = self.ports.resolver.txt(&read.record_name()).await;

        let ports = &self.ports;
        let mut uow = ports.units_of_work.begin(tenant).await?;
        let mut domain = ports
            .store
            .lock(uow.as_mut(), id)
            .await?
            .ok_or_else(domain_not_found)?;
        if domain.version() != read.version() {
            return Err(domain_changed());
        }
        let outcome = domain.outcome_of(&answer);
        let event = domain.record_check(outcome, ports.clock.now());
        ports.store.update(uow.as_mut(), &domain).await?;
        if let Some(event) = &event {
            self.record(uow.as_mut(), caller, event)?;
        }
        uow.commit().await?;
        Ok(with_next_version(&domain))
    }

    /// Releases the domain `id` of `tenant`, in any state, as `caller`.
    ///
    /// # Errors
    ///
    /// `NotFound` with `tenant.domain_not_found`; `Conflict` with
    /// `tenant.domain_changed` when it changed while it was released.
    pub async fn release(
        &self,
        tenant: &TenantContext,
        id: TenantDomainId,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let ports = &self.ports;
        let mut uow = ports.units_of_work.begin(tenant).await?;
        let domain = ports
            .store
            .get(uow.as_mut(), id)
            .await?
            .ok_or_else(domain_not_found)?;
        if !ports
            .store
            .remove(uow.as_mut(), id, domain.version())
            .await?
        {
            return Err(domain_changed());
        }
        self.record(uow.as_mut(), caller, &domain.released())?;
        uow.commit().await
    }

    fn record(
        &self,
        uow: &mut dyn UnitOfWork,
        caller: Caller,
        event: &TenantDomainEvent,
    ) -> Result<(), DomainError> {
        let metadata = EventMetadata::new(
            uow.tenant().tenant_id(),
            caller.actor,
            caller.correlation_id,
            self.ports.clock.as_ref(),
        );
        uow.record_event(EventEnvelope::new(metadata, event)?);
        Ok(())
    }
}

fn with_next_version(domain: &TenantDomain) -> TenantDomain {
    let mut snapshot = domain.snapshot().clone();
    snapshot.version += 1;
    TenantDomain::from_snapshot(snapshot)
}

/// A domain leased to this worker for a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainCheckLease {
    /// Its tenant.
    pub tenant: TenantId,
    /// The domain.
    pub id: TenantDomainId,
    /// The name its record is published under.
    pub record_name: String,
    /// Its version once leased; the check is recorded only on this one.
    pub version: u32,
}

/// How much longer than a lookup a lease lasts, for recording the check.
const LEASE_MARGIN: time::Duration = time::Duration::seconds(20);

/// Checks again, for the worker, the domains that are due.
#[derive(Clone)]
pub struct DomainChecker {
    service: DomainService,
    due: Arc<dyn DueDomainChecks>,
}

impl std::fmt::Debug for DomainChecker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DomainChecker").finish_non_exhaustive()
    }
}

/// What a check by the worker did: the outcome's name, or `skipped` when
/// the domain changed or went while it was looked up.
pub const CHECK_SKIPPED: &str = "skipped";

impl DomainChecker {
    /// How many domains one worker checks at once.
    pub const CONCURRENCY: u32 = 8;

    /// How long a lease lasts: the time limit of a lookup, and a margin.
    #[must_use]
    pub fn lease_length() -> time::Duration {
        time::Duration::try_from(LOOKUP_TIME_LIMIT).unwrap_or(time::Duration::ZERO) + LEASE_MARGIN
    }

    /// Checks through the ports of `service`, finding what is due with
    /// `due`.
    #[must_use]
    pub fn new(service: DomainService, due: Arc<dyn DueDomainChecks>) -> Self {
        Self { service, due }
    }

    /// Leases up to `limit` domains whose check is due.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn lease_due(&self, limit: u32) -> Result<Vec<DomainCheckLease>, DomainError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let ports = &self.service.ports;
        let now = ports.clock.now();
        let candidates = self.due.due(now, limit.saturating_mul(4)).await?;
        let mut leases = Vec::new();
        for (tenant_id, id) in candidates {
            if leases.len() >= limit as usize {
                break;
            }
            // The worker's job loader is one of the places allowed to
            // establish a tenant context: the tenant comes from the stored
            // domain, not from any request.
            let tenant = TenantContext::assume(tenant_id);
            let mut uow = ports.units_of_work.begin(&tenant).await?;
            let Some(mut domain) = ports.store.take(uow.as_mut(), id).await? else {
                continue;
            };
            if domain.lease(now, now + Self::lease_length()).is_err() {
                continue;
            }
            ports.store.update(uow.as_mut(), &domain).await?;
            uow.commit().await?;
            leases.push(DomainCheckLease {
                tenant: tenant_id,
                id,
                record_name: domain.record_name(),
                version: domain.version() + 1,
            });
        }
        Ok(leases)
    }

    /// Looks a leased domain's record up, outside any transaction, and
    /// records the check if the domain is still as it was leased. Answers
    /// the outcome's name, or [`CHECK_SKIPPED`].
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn check(&self, lease: DomainCheckLease) -> Result<&'static str, DomainError> {
        let service = &self.service;
        let ports = &service.ports;
        let answer = ports.resolver.txt(&lease.record_name).await;

        let tenant = TenantContext::assume(lease.tenant);
        let mut uow = ports.units_of_work.begin(&tenant).await?;
        let Some(mut domain) = ports.store.lock(uow.as_mut(), lease.id).await? else {
            return Ok(CHECK_SKIPPED);
        };
        if domain.version() != lease.version {
            return Ok(CHECK_SKIPPED);
        }
        let outcome: CheckOutcome = domain.outcome_of(&answer);
        let event = domain.record_check(outcome, ports.clock.now());
        ports.store.update(uow.as_mut(), &domain).await?;
        if let Some(event) = &event {
            service.record(uow.as_mut(), Caller::system(), event)?;
        }
        uow.commit().await?;
        Ok(outcome.as_str())
    }
}
