//! The use cases of a tenant's host: reading, making and removing it, and
//! finding the tenant of a host across the installation.
//!
//! Specified in `docs/architecture/contexts/tenant.md`, "A tenant's host",
//! and Decision 0131.

use crate::application::ports::{
    DirectoryEntry, DomainStore, HostDirectory, HostStore, ListedHost, TenantDirectory,
};
use crate::domain::domains::{DomainName, TenantDomainId, domain_not_found};
use crate::domain::host::{
    HostOffer, HostRemoval, TenantHost, TenantHostEvent, host_changed, host_not_found,
};
use crate::domain::slug::Slug;
use crate::domain::tenant::{TenantStatus, system_tenant_protected};
use hodor_kernel::{
    Caller, Clock, DomainError, DomainEvent, EventEnvelope, EventMetadata, TenantContext,
    UnitOfWork, UnitOfWorkFactory,
};
use serde::Serialize;
use std::sync::Arc;

/// What the use cases of a host need.
#[derive(Clone)]
pub struct HostPorts {
    /// Starts units of work.
    pub units_of_work: Arc<dyn UnitOfWorkFactory>,
    /// The tenant's host.
    pub store: Arc<dyn HostStore>,
    /// The tenant's domains, a host is made on one.
    pub domains: Arc<dyn DomainStore>,
    /// The hosts of the installation.
    pub hosts: Arc<dyn HostDirectory>,
    /// The tenants, to know the system tenant.
    pub directory: Arc<dyn TenantDirectory>,
    /// Tells the time.
    pub clock: Arc<dyn Clock>,
    /// What the installation offers.
    pub offer: HostOffer,
}

impl std::fmt::Debug for HostPorts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostPorts")
            .field("offer", &self.offer)
            .finish_non_exhaustive()
    }
}

/// The tenant's host, as read, with what the installation offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRead {
    /// The host, when the tenant has one.
    pub host: Option<TenantHost>,
    /// Its issuer, when there is a host.
    pub issuer: Option<String>,
    /// The name to point a host at, when the installation offers hosts.
    pub target: Option<String>,
}

/// Reads, makes and removes a tenant's host.
#[derive(Clone)]
pub struct HostService {
    ports: HostPorts,
}

impl std::fmt::Debug for HostService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostService").finish_non_exhaustive()
    }
}

impl HostService {
    /// Wires the use cases to their ports.
    #[must_use]
    pub const fn new(ports: HostPorts) -> Self {
        Self { ports }
    }

    /// What the installation offers.
    #[must_use]
    pub const fn offer(&self) -> &HostOffer {
        &self.ports.offer
    }

    /// The issuer of `host`.
    #[must_use]
    pub fn issuer_of(&self, host: &TenantHost) -> String {
        self.ports.offer.origin_of(host.name().as_str())
    }

    fn read_of(&self, host: Option<TenantHost>) -> HostRead {
        HostRead {
            issuer: host.as_ref().map(|host| self.issuer_of(host)),
            target: self
                .ports
                .offer
                .target()
                .map(|target| target.as_str().to_owned()),
            host,
        }
    }

    /// The tenant's host, with what the installation offers.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn get(&self, tenant: &TenantContext) -> Result<HostRead, DomainError> {
        let mut uow = self.ports.units_of_work.begin(tenant).await?;
        let host = self.ports.store.find(uow.as_mut()).await?;
        Ok(self.read_of(host))
    }

    /// Makes the domain `domain_id` the tenant's host, replacing the host
    /// it had, as `caller`. Making the host it has again changes nothing.
    ///
    /// # Errors
    ///
    /// `NotFound` with `tenant.domain_not_found`; `Conflict` with
    /// `tenant.hosts_not_offered`, `tenant.system_tenant_protected`,
    /// `tenant.host_reserved`, `tenant.host_domain_not_verified` or
    /// `tenant.host_changed`.
    pub async fn set(
        &self,
        tenant: &TenantContext,
        domain_id: TenantDomainId,
        caller: Caller,
    ) -> Result<HostRead, DomainError> {
        let ports = &self.ports;
        if !ports.offer.is_offered() {
            return Err(crate::domain::host::hosts_not_offered());
        }
        if self.is_system(tenant).await? {
            return Err(system_tenant_protected());
        }
        let mut uow = ports.units_of_work.begin(tenant).await?;
        let domain = ports
            .domains
            .lock(uow.as_mut(), domain_id)
            .await?
            .ok_or_else(domain_not_found)?;
        let current = ports.store.lock(uow.as_mut()).await?;
        if let Some(current) = &current
            && current.domain_id() == domain_id
        {
            let read = self.read_of(Some(current.clone()));
            uow.commit().await?;
            return Ok(read);
        }
        let (host, event) = TenantHost::make(
            &domain,
            &ports.offer,
            current.as_ref(),
            caller.actor,
            ports.clock.now(),
        )?;
        if let Some(current) = &current
            && !ports
                .store
                .remove(uow.as_mut(), current.id(), current.version())
                .await?
        {
            return Err(host_changed());
        }
        ports.store.insert(uow.as_mut(), &host).await?;
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await?;
        Ok(self.read_of(Some(host)))
    }

    /// Makes the tenant's domain named `name` its host, as [`Self::set`]
    /// does.
    ///
    /// # Errors
    ///
    /// As [`Self::set`]; `NotFound` with `tenant.domain_not_found` also for
    /// a name that is not a domain name.
    pub async fn set_by_name(
        &self,
        tenant: &TenantContext,
        name: &str,
        caller: Caller,
    ) -> Result<HostRead, DomainError> {
        let name = DomainName::parse(name).map_err(|_| domain_not_found())?;
        let domain = {
            let mut uow = self.ports.units_of_work.begin(tenant).await?;
            self.ports
                .domains
                .find_by_name(uow.as_mut(), &name)
                .await?
                .ok_or_else(domain_not_found)?
        };
        self.set(tenant, domain.id(), caller).await
    }

    /// Removes the tenant's host, as `caller`.
    ///
    /// # Errors
    ///
    /// `NotFound` with `tenant.host_not_found`; `Conflict` with
    /// `tenant.host_changed`.
    pub async fn remove(&self, tenant: &TenantContext, caller: Caller) -> Result<(), DomainError> {
        let ports = &self.ports;
        let mut uow = ports.units_of_work.begin(tenant).await?;
        let host = ports
            .store
            .lock(uow.as_mut())
            .await?
            .ok_or_else(host_not_found)?;
        if !ports
            .store
            .remove(uow.as_mut(), host.id(), host.version())
            .await?
        {
            return Err(host_changed());
        }
        self.record(uow.as_mut(), caller, &host.removed(HostRemoval::Removed))?;
        uow.commit().await
    }

    /// The tenant whose host `name` is, while the installation offers
    /// hosts and the tenant holds the domain. Any tenant status: the
    /// caller answers a suspended tenant as it answers one by its slug.
    ///
    /// # Errors
    ///
    /// Returns an error if the lookup fails.
    pub async fn tenant_of(&self, name: &str) -> Result<Option<DirectoryEntry>, DomainError> {
        if !self.ports.offer.is_offered() {
            return Ok(None);
        }
        self.ports.hosts.tenant_of(name).await
    }

    /// Whether `name` is the host of an active tenant that holds its
    /// domain: the question the web server in front asks before it obtains
    /// a certificate.
    ///
    /// # Errors
    ///
    /// Returns an error if the lookup fails.
    pub async fn is_served(&self, name: &str) -> Result<bool, DomainError> {
        let Ok(name) = DomainName::parse(name) else {
            return Ok(false);
        };
        Ok(self
            .tenant_of(name.as_str())
            .await?
            .is_some_and(|entry| entry.status == TenantStatus::Active))
    }

    /// Every host of the installation whose tenant holds its domain,
    /// ordered by name.
    ///
    /// # Errors
    ///
    /// Returns an error if the lookup fails.
    pub async fn list(&self) -> Result<Vec<ListedHost>, DomainError> {
        self.ports.hosts.list().await
    }

    async fn is_system(&self, tenant: &TenantContext) -> Result<bool, DomainError> {
        Ok(self
            .ports
            .directory
            .find_by_slug(Slug::system().as_str())
            .await?
            .is_some_and(|entry| entry.tenant_id == tenant.tenant_id()))
    }

    fn record(
        &self,
        uow: &mut dyn UnitOfWork,
        caller: Caller,
        event: &TenantHostEvent,
    ) -> Result<(), DomainError> {
        record(uow, self.ports.clock.as_ref(), caller, event)
    }
}

/// Records `event` in the unit of work, as `caller`.
pub(crate) fn record<E: DomainEvent + Serialize>(
    uow: &mut dyn UnitOfWork,
    clock: &dyn Clock,
    caller: Caller,
    event: &E,
) -> Result<(), DomainError> {
    let metadata = EventMetadata::new(
        uow.tenant().tenant_id(),
        caller.actor,
        caller.correlation_id,
        clock,
    );
    uow.record_event(EventEnvelope::new(metadata, event)?);
    Ok(())
}

/// Removes the tenant's host when it is on the domain `domain_id`, for
/// `reason`, recording its removal: before the domain is released or
/// becomes unverified, in the same unit of work.
///
/// # Errors
///
/// `Conflict` with `tenant.host_changed`; an error if storage fails.
pub(crate) async fn remove_host_on(
    store: &dyn HostStore,
    uow: &mut dyn UnitOfWork,
    clock: &dyn Clock,
    domain_id: TenantDomainId,
    reason: HostRemoval,
    caller: Caller,
) -> Result<(), DomainError> {
    let Some(host) = store.lock(uow).await? else {
        return Ok(());
    };
    if host.domain_id() != domain_id {
        return Ok(());
    }
    if !store.remove(uow, host.id(), host.version()).await? {
        return Err(host_changed());
    }
    record(uow, clock, caller, &host.removed(reason))
}
