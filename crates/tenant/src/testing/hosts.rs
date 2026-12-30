//! Tenants' hosts in memory, kept with the domains they are on, and the
//! contract of the stores of hosts.

use super::InMemoryTenants;
use super::domains::{InMemoryDomains, claimed_domain};
use crate::api::{
    CheckOutcome, DirectoryEntry, DomainStore, HostDirectory, HostOffer, HostStore, ListedHost,
    Slug, Tenant, TenantDirectory, TenantDomain, TenantHost, TenantHostId, TenantRepository,
    TenantStatus,
};
use hodor_kernel::{
    Actor, DomainError, TenantContext, TenantId, Timestamp, UnitOfWork, UnitOfWorkFactory,
};

const MOMENT: Timestamp = Timestamp::UNIX_EPOCH;

#[async_trait::async_trait]
impl HostStore for InMemoryDomains {
    async fn find(&self, uow: &mut dyn UnitOfWork) -> Result<Option<TenantHost>, DomainError> {
        Ok(self
            .hosts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&uow.tenant().tenant_id())
            .cloned())
    }

    async fn lock(&self, uow: &mut dyn UnitOfWork) -> Result<Option<TenantHost>, DomainError> {
        self.find(uow).await
    }

    async fn insert(&self, uow: &mut dyn UnitOfWork, host: &TenantHost) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let held = self
            .domain_rows()
            .get(&(tenant, host.domain_id()))
            .is_some_and(|domain| domain.status().is_held());
        if !held {
            return Err(crate::api::host_domain_not_verified());
        }
        let mut hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
        if hosts.contains_key(&tenant) {
            return Err(crate::api::host_changed());
        }
        hosts.insert(tenant, host.clone());
        Ok(())
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TenantHostId,
        version: u32,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut hosts = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
        if hosts
            .get(&tenant)
            .is_some_and(|host| host.id() == id && host.version() == version)
        {
            hosts.remove(&tenant);
            return Ok(true);
        }
        Ok(false)
    }
}

/// The hosts of every tenant in memory, found as `platform.tenant_host`
/// joined with `platform.verified_domain` and the directory finds them.
#[derive(Debug, Clone)]
pub struct InMemoryHostDirectory {
    domains: InMemoryDomains,
    tenants: InMemoryTenants,
}

impl InMemoryHostDirectory {
    /// The hosts kept with `domains`, of the tenants of `tenants`.
    #[must_use]
    pub const fn new(domains: InMemoryDomains, tenants: InMemoryTenants) -> Self {
        Self { domains, tenants }
    }

    async fn held(&self) -> Result<Vec<ListedHost>, DomainError> {
        let hosts: Vec<(TenantId, TenantHost)> = self
            .domains
            .hosts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(tenant, host)| (*tenant, host.clone()))
            .collect();
        let entries = self.tenants.list().await?;
        let mut listed = Vec::new();
        for (tenant, host) in hosts {
            let held = self
                .domains
                .domain_rows()
                .get(&(tenant, host.domain_id()))
                .is_some_and(|domain| domain.status().is_held() && domain.name() == host.name());
            let entry = entries.iter().find(|entry| entry.tenant_id == tenant);
            if let (true, Some(entry)) = (held, entry) {
                listed.push(ListedHost {
                    name: host.name().clone(),
                    tenant: entry.clone(),
                });
            }
        }
        listed.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(listed)
    }
}

#[async_trait::async_trait]
impl HostDirectory for InMemoryHostDirectory {
    async fn tenant_of(&self, name: &str) -> Result<Option<DirectoryEntry>, DomainError> {
        Ok(self
            .held()
            .await?
            .into_iter()
            .find(|listed| listed.name.as_str() == name)
            .map(|listed| listed.tenant))
    }

    async fn list(&self) -> Result<Vec<ListedHost>, DomainError> {
        self.held().await
    }
}

/// The ports under test for hosts.
#[derive(Clone)]
pub struct HostStorePorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The store under test.
    pub store: &'a dyn HostStore,
    /// The domains the hosts are made on.
    pub domains: &'a dyn DomainStore,
    /// The hosts of the installation.
    pub directory: &'a dyn HostDirectory,
    /// The tenants, which a host's tenant must be in the directory of.
    pub tenants: &'a dyn TenantRepository,
}

impl std::fmt::Debug for HostStorePorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostStorePorts").finish_non_exhaustive()
    }
}

impl HostStorePorts<'_> {
    /// A tenant of its own, active, in the directory.
    async fn tenant(&self, label: &str) -> (TenantContext, Slug) {
        let slug = Slug::parse(&format!(
            "{label}-{}",
            &TenantId::generate().as_uuid().simple().to_string()[20..]
        ))
        .expect("a slug");
        let (mut tenant, _) = Tenant::create(slug.clone(), "Example", MOMENT).expect("a tenant");
        tenant.activate(MOMENT).expect("activated");
        let context = TenantContext::assume(tenant.id());
        let mut uow = self.units_of_work.begin(&context).await.expect("begin");
        self.tenants
            .insert(uow.as_mut(), &tenant)
            .await
            .expect("insert");
        uow.commit().await.expect("commit");
        (context, slug)
    }

    /// A domain of `tenant` named `name`, verified.
    async fn verified(&self, tenant: &TenantContext, name: &str) -> TenantDomain {
        let domain = claimed_domain(name, MOMENT);
        let mut verified = domain.clone();
        verified.record_check(CheckOutcome::Found, MOMENT);
        let mut uow = self.units_of_work.begin(tenant).await.expect("begin");
        self.domains
            .insert(uow.as_mut(), &domain)
            .await
            .expect("insert");
        self.domains
            .update(uow.as_mut(), &verified)
            .await
            .expect("verified");
        uow.commit().await.expect("commit");
        self.domain(tenant, &domain).await
    }

    async fn domain(&self, tenant: &TenantContext, domain: &TenantDomain) -> TenantDomain {
        let mut uow = self.units_of_work.begin(tenant).await.expect("begin");
        self.domains
            .get(uow.as_mut(), domain.id())
            .await
            .expect("get")
            .expect("stored")
    }

    async fn insert(&self, tenant: &TenantContext, host: &TenantHost) -> Result<(), DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.store.insert(uow.as_mut(), host).await?;
        uow.commit().await
    }

    async fn find(&self, tenant: &TenantContext) -> Option<TenantHost> {
        let mut uow = self.units_of_work.begin(tenant).await.expect("begin");
        self.store.find(uow.as_mut()).await.expect("find")
    }

    async fn remove(&self, tenant: &TenantContext, id: TenantHostId, version: u32) -> bool {
        let mut uow = self.units_of_work.begin(tenant).await.expect("begin");
        let removed = self
            .store
            .remove(uow.as_mut(), id, version)
            .await
            .expect("remove");
        uow.commit().await.expect("commit");
        removed
    }

    async fn change_domain(
        &self,
        tenant: &TenantContext,
        domain: &TenantDomain,
    ) -> Result<(), DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.domains.update(uow.as_mut(), domain).await?;
        uow.commit().await
    }

    async fn remove_domain(
        &self,
        tenant: &TenantContext,
        domain: &TenantDomain,
    ) -> Result<bool, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let removed = self
            .domains
            .remove(uow.as_mut(), domain.id(), domain.version())
            .await?;
        uow.commit().await?;
        Ok(removed)
    }
}

/// A name no other case uses, so runs can share one database.
fn fresh_name(label: &str) -> String {
    format!(
        "{label}-{}.example.com",
        TenantHostId::generate().as_uuid().simple()
    )
}

fn offer() -> HostOffer {
    HostOffer::new(
        Some(crate::api::DomainName::parse("tenants.hodor.example.net").expect("a name")),
        443,
        Vec::new(),
    )
}

fn host_on(domain: &TenantDomain) -> TenantHost {
    TenantHost::make(domain, &offer(), None, Actor::System, MOMENT)
        .expect("a host")
        .0
}

/// Runs the contract of the stores of hosts. Each case uses tenants and
/// names of its own, so runs can share one database.
///
/// # Panics
///
/// Panics when the implementation breaks the contract.
pub async fn run_host_contract(ports: HostStorePorts<'_>) {
    a_host_is_stored_found_and_removed_with_its_version(&ports).await;
    a_tenant_has_one_host(&ports).await;
    a_host_is_made_only_on_a_held_domain(&ports).await;
    a_domain_under_a_host_is_neither_removed_nor_unverified(&ports).await;
    the_directory_finds_a_host_while_its_domain_is_held(&ports).await;
    a_host_stays_in_its_tenant(&ports).await;
}

async fn a_host_is_stored_found_and_removed_with_its_version(ports: &HostStorePorts<'_>) {
    let (tenant, _) = ports.tenant("stored").await;
    assert_eq!(ports.find(&tenant).await, None);
    let domain = ports.verified(&tenant, &fresh_name("stored")).await;
    let host = host_on(&domain);
    ports.insert(&tenant, &host).await.expect("insert");
    assert_eq!(ports.find(&tenant).await, Some(host.clone()));
    assert!(!ports.remove(&tenant, host.id(), 1).await);
    assert!(!ports.remove(&tenant, TenantHostId::generate(), 0).await);
    assert!(ports.remove(&tenant, host.id(), 0).await);
    assert_eq!(ports.find(&tenant).await, None);
    assert!(!ports.remove(&tenant, host.id(), 0).await);
    // Its domain can go once the host is gone.
    let domain = ports.domain(&tenant, &domain).await;
    assert!(
        ports
            .remove_domain(&tenant, &domain)
            .await
            .expect("removed")
    );
}

async fn a_tenant_has_one_host(ports: &HostStorePorts<'_>) {
    let (tenant, _) = ports.tenant("one").await;
    let first = ports.verified(&tenant, &fresh_name("first")).await;
    let second = ports.verified(&tenant, &fresh_name("second")).await;
    ports
        .insert(&tenant, &host_on(&first))
        .await
        .expect("insert");
    let refused = ports
        .insert(&tenant, &host_on(&second))
        .await
        .expect_err("one host a tenant");
    assert_eq!(refused.code(), "tenant.host_changed");
}

async fn a_host_is_made_only_on_a_held_domain(ports: &HostStorePorts<'_>) {
    let (tenant, _) = ports.tenant("held").await;
    let domain = ports.verified(&tenant, &fresh_name("held")).await;
    let host = host_on(&domain);
    // The domain goes back to unverified before the host is stored.
    let mut failing = domain.clone();
    failing.record_check(CheckOutcome::RecordMissing, MOMENT);
    ports
        .change_domain(&tenant, &failing)
        .await
        .expect("failing");
    let failing = ports.domain(&tenant, &domain).await;
    let mut lost = failing.clone();
    lost.record_check(CheckOutcome::RecordMissing, MOMENT + crate::api::GRACE);
    ports.change_domain(&tenant, &lost).await.expect("lost");
    let refused = ports
        .insert(&tenant, &host)
        .await
        .expect_err("an unverified domain");
    assert_eq!(refused.code(), "tenant.host_domain_not_verified");
    assert_eq!(ports.find(&tenant).await, None);
}

async fn a_domain_under_a_host_is_neither_removed_nor_unverified(ports: &HostStorePorts<'_>) {
    let (tenant, _) = ports.tenant("under").await;
    let domain = ports.verified(&tenant, &fresh_name("under")).await;
    ports
        .insert(&tenant, &host_on(&domain))
        .await
        .expect("insert");
    assert!(
        ports.remove_domain(&tenant, &domain).await.is_err(),
        "a domain under a host is not removed"
    );
    // Failing keeps the host.
    let mut failing = domain.clone();
    failing.record_check(CheckOutcome::RecordMissing, MOMENT);
    ports
        .change_domain(&tenant, &failing)
        .await
        .expect("failing");
    let failing = ports.domain(&tenant, &domain).await;
    let mut lost = failing.clone();
    lost.record_check(CheckOutcome::RecordMissing, MOMENT + crate::api::GRACE);
    assert!(
        ports.change_domain(&tenant, &lost).await.is_err(),
        "a domain under a host is not unverified"
    );
    assert!(ports.find(&tenant).await.is_some());
}

async fn the_directory_finds_a_host_while_its_domain_is_held(ports: &HostStorePorts<'_>) {
    let (tenant, slug) = ports.tenant("found").await;
    let name = fresh_name("found");
    assert_eq!(ports.directory.tenant_of(&name).await.expect("read"), None);
    let domain = ports.verified(&tenant, &name).await;
    let host = host_on(&domain);
    ports.insert(&tenant, &host).await.expect("insert");
    let found = ports
        .directory
        .tenant_of(&name)
        .await
        .expect("read")
        .expect("found");
    assert_eq!(found.tenant_id, tenant.tenant_id());
    assert_eq!(found.slug, slug);
    assert_eq!(found.status, TenantStatus::Active);
    let listed = ports.directory.list().await.expect("list");
    assert!(
        listed
            .iter()
            .any(|listed| listed.name.as_str() == name && listed.tenant == found)
    );
    let names: Vec<&str> = listed.iter().map(|listed| listed.name.as_str()).collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(names, sorted, "ordered by name");

    // Failing still holds the domain, and so the host.
    let mut failing = domain.clone();
    failing.record_check(CheckOutcome::RecordMissing, MOMENT);
    ports
        .change_domain(&tenant, &failing)
        .await
        .expect("failing");
    assert!(
        ports
            .directory
            .tenant_of(&name)
            .await
            .expect("read")
            .is_some()
    );

    // Removed, it is found no more.
    assert!(ports.remove(&tenant, host.id(), 0).await);
    assert_eq!(ports.directory.tenant_of(&name).await.expect("read"), None);
    assert!(
        !ports
            .directory
            .list()
            .await
            .expect("list")
            .iter()
            .any(|listed| listed.name.as_str() == name)
    );
}

async fn a_host_stays_in_its_tenant(ports: &HostStorePorts<'_>) {
    let (acme, _) = ports.tenant("acme").await;
    let (globex, _) = ports.tenant("globex").await;
    let domain = ports.verified(&acme, &fresh_name("apart")).await;
    let host = host_on(&domain);
    ports.insert(&acme, &host).await.expect("insert");
    assert_eq!(ports.find(&globex).await, None);
    assert!(!ports.remove(&globex, host.id(), 0).await);
    // Globex cannot make a host on acme's domain.
    let refused = ports
        .insert(&globex, &host_on(&domain))
        .await
        .expect_err("acme's domain");
    assert_eq!(refused.code(), "tenant.host_domain_not_verified");
    assert_eq!(ports.find(&acme).await, Some(host));
}

/// The use cases of hosts over in-memory ports, offering `offer`.
#[must_use]
pub fn in_memory_hosts(
    units_of_work: std::sync::Arc<dyn UnitOfWorkFactory>,
    domains: InMemoryDomains,
    tenants: InMemoryTenants,
    clock: std::sync::Arc<dyn hodor_kernel::Clock>,
    offer: HostOffer,
) -> crate::api::HostService {
    crate::api::HostService::new(crate::api::HostPorts {
        units_of_work,
        store: std::sync::Arc::new(domains.clone()),
        domains: std::sync::Arc::new(domains.clone()),
        hosts: std::sync::Arc::new(InMemoryHostDirectory::new(domains, tenants.clone())),
        directory: std::sync::Arc::new(tenants),
        clock,
        offer,
    })
}
