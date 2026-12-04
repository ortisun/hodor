//! Routing rules and verified domains kept in memory, and the contract
//! every store of routing rules passes.

use crate::api::{
    NetworkRange, ProviderId, RoutedDomain, RoutingRule, RoutingRuleId, RoutingRuleParts,
    RoutingRuleSnapshot, RoutingRuleStore, VerifiedDomains, routing_rule_modified_concurrently,
};
use hodor_kernel::{
    DomainError, TenantContext, TenantId, Timestamp, UnitOfWork, UnitOfWorkFactory,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

type RuleRows = BTreeMap<(TenantId, RoutingRuleId), RoutingRuleSnapshot>;

/// Routing rules kept in memory.
#[derive(Debug, Clone, Default)]
pub struct InMemoryRoutingRules {
    rows: Arc<Mutex<RuleRows>>,
}

impl InMemoryRoutingRules {
    fn rows(&self) -> std::sync::MutexGuard<'_, RuleRows> {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait::async_trait]
impl RoutingRuleStore for InMemoryRoutingRules {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        rule: &RoutingRule,
    ) -> Result<(), DomainError> {
        self.rows().insert(
            (uow.tenant().tenant_id(), rule.id()),
            rule.snapshot().clone(),
        );
        Ok(())
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        rule: &RoutingRule,
    ) -> Result<(), DomainError> {
        let mut rows = self.rows();
        let stored = rows
            .get_mut(&(uow.tenant().tenant_id(), rule.id()))
            .filter(|stored| stored.version == rule.snapshot().version)
            .ok_or_else(routing_rule_modified_concurrently)?;
        *stored = RoutingRuleSnapshot {
            version: stored.version + 1,
            ..rule.snapshot().clone()
        };
        Ok(())
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        id: RoutingRuleId,
    ) -> Result<bool, DomainError> {
        Ok(self
            .rows()
            .remove(&(uow.tenant().tenant_id(), id))
            .is_some())
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: RoutingRuleId,
    ) -> Result<Option<RoutingRule>, DomainError> {
        Ok(self
            .rows()
            .get(&(uow.tenant().tenant_id(), id))
            .cloned()
            .map(RoutingRule::from_snapshot))
    }

    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<RoutingRule>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rules: Vec<RoutingRule> = self
            .rows()
            .iter()
            .filter(|((owner, _), _)| *owner == tenant)
            .map(|(_, row)| RoutingRule::from_snapshot(row.clone()))
            .collect();
        rules.sort_by(RoutingRule::listing_order);
        Ok(rules)
    }
}

/// Which tenant holds which domain verified, as a test sets it: what
/// `platform.verified_domain` holds, one tenant to a name.
#[derive(Debug, Clone, Default)]
pub struct InMemoryVerifiedDomains {
    held: Arc<Mutex<BTreeMap<String, TenantId>>>,
}

impl InMemoryVerifiedDomains {
    /// `tenant` holds `name` verified from now on, in place of any other.
    pub fn verify(&self, tenant: TenantId, name: &str) {
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name.to_owned(), tenant);
    }

    /// Nobody holds `name` from now on.
    pub fn release(&self, name: &str) {
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name);
    }
}

#[async_trait::async_trait]
impl VerifiedDomains for InMemoryVerifiedDomains {
    async fn holds(&self, uow: &mut dyn UnitOfWork, name: &str) -> Result<bool, DomainError> {
        Ok(self
            .held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .is_some_and(|holder| *holder == uow.tenant().tenant_id()))
    }
}

/// The ports a store of routing rules is tested with.
#[derive(Clone, Copy)]
pub struct RoutingStorePorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The store under test.
    pub rules: &'a dyn RoutingRuleStore,
}

impl std::fmt::Debug for RoutingStorePorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoutingStorePorts").finish_non_exhaustive()
    }
}

fn rule(name: &str, priority: u16, at: Timestamp) -> RoutingRule {
    RoutingRule::create(
        RoutingRuleParts {
            name: name.to_owned(),
            priority,
            application_id: None,
            domains: Vec::new(),
            networks: Vec::new(),
            providers: Vec::new(),
            own_ways: true,
        },
        at,
    )
    .0
}

async fn listed(ports: RoutingStorePorts<'_>, tenant: &TenantContext) -> Vec<RoutingRule> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports.rules.list(uow.as_mut()).await.expect("list")
}

async fn read(
    ports: RoutingStorePorts<'_>,
    tenant: &TenantContext,
    id: RoutingRuleId,
) -> Option<RoutingRule> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports.rules.get(uow.as_mut(), id).await.expect("get")
}

/// Runs every rule a store of routing rules must obey, the isolation of
/// tenants among them. Each run uses tenants of its own, so runs can share
/// one database.
///
/// # Panics
///
/// Panics if an implementation breaks a rule.
#[allow(clippy::too_many_lines, reason = "one story, told in order")]
pub async fn run_routing_contract(ports: RoutingStorePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let start = Timestamp::UNIX_EPOCH + time::Duration::days(20_000);
    let later = start + time::Duration::seconds(30);

    assert!(
        listed(ports, &tenant).await.is_empty(),
        "none to begin with"
    );

    // A rule with every part comes back exactly as it was stored.
    let application = Uuid::now_v7();
    let (full, _) = RoutingRule::create(
        RoutingRuleParts {
            name: "Example's people".to_owned(),
            priority: 10,
            application_id: Some(application),
            domains: vec![
                RoutedDomain::parse("example.com").expect("domain"),
                RoutedDomain::parse("xn--bcher-kva.example").expect("domain"),
            ],
            networks: vec![
                NetworkRange::parse("203.0.113.0/24").expect("range"),
                NetworkRange::parse("2001:db8::/32").expect("range"),
            ],
            providers: vec![ProviderId::generate(), ProviderId::generate()],
            own_ways: false,
        },
        start,
    );
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    ports
        .rules
        .insert(uow.as_mut(), &full)
        .await
        .expect("insert");
    uow.commit().await.expect("commit");
    assert_eq!(read(ports, &tenant, full.id()).await, Some(full.clone()));

    // The list is by priority, lowest first, then oldest first.
    let older = rule("older", 100, start);
    let newer = rule("newer", 100, later);
    let first = rule("first", 1, later);
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    for each in [&newer, &older, &first] {
        ports
            .rules
            .insert(uow.as_mut(), each)
            .await
            .expect("insert");
    }
    uow.commit().await.expect("commit");
    let names: Vec<String> = listed(ports, &tenant)
        .await
        .iter()
        .map(|rule| rule.parts().name.clone())
        .collect();
    assert_eq!(names, ["first", "Example's people", "older", "newer"]);

    // Another tenant reads, replaces and removes none of them.
    assert!(listed(ports, &elsewhere).await.is_empty());
    assert_eq!(read(ports, &elsewhere, full.id()).await, None);
    let mut uow = ports.units_of_work.begin(&elsewhere).await.expect("begin");
    let refused = ports
        .rules
        .update(uow.as_mut(), &full)
        .await
        .expect_err("not theirs");
    assert_eq!(
        refused.code(),
        "federation.routing_rule_modified_concurrently"
    );
    assert!(
        !ports
            .rules
            .remove(uow.as_mut(), full.id())
            .await
            .expect("remove")
    );
    uow.commit().await.expect("commit");
    assert_eq!(read(ports, &tenant, full.id()).await, Some(full.clone()));

    // A replacement is stored, and the stored version moves on.
    let mut replaced = full.clone();
    replaced.replace(
        RoutingRuleParts {
            name: "Renamed".to_owned(),
            priority: 20,
            application_id: None,
            domains: Vec::new(),
            networks: Vec::new(),
            providers: Vec::new(),
            own_ways: true,
        },
        later,
    );
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    ports
        .rules
        .update(uow.as_mut(), &replaced)
        .await
        .expect("update");
    uow.commit().await.expect("commit");
    let after = read(ports, &tenant, full.id()).await.expect("stored");
    assert_eq!(after.parts(), replaced.parts());
    assert_eq!(after.snapshot().created_at, start);
    assert_eq!(after.snapshot().updated_at, later);
    assert_eq!(after.snapshot().version, 1);

    // A replacement of what was read before that one is refused.
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    let stale = ports
        .rules
        .update(uow.as_mut(), &replaced)
        .await
        .expect_err("stale");
    assert_eq!(
        stale.code(),
        "federation.routing_rule_modified_concurrently"
    );
    drop(uow);

    // Removing removes it once.
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    assert!(
        ports
            .rules
            .remove(uow.as_mut(), full.id())
            .await
            .expect("remove")
    );
    assert!(
        !ports
            .rules
            .remove(uow.as_mut(), full.id())
            .await
            .expect("remove")
    );
    uow.commit().await.expect("commit");
    assert_eq!(read(ports, &tenant, full.id()).await, None);
    assert_eq!(listed(ports, &tenant).await.len(), 3);
}

/// The tenants that hold domains in [`run_verified_domains_contract`], and
/// how a test makes one hold a name: through the tenant context's own
/// verification, which only an installation's composition can reach.
#[async_trait::async_trait]
pub trait DomainHolding: Send + Sync {
    /// `tenant` holds `name` verified from now on.
    async fn verify(&self, tenant: &TenantContext, name: &str);
}

#[async_trait::async_trait]
impl DomainHolding for InMemoryVerifiedDomains {
    async fn verify(&self, tenant: &TenantContext, name: &str) {
        Self::verify(self, tenant.tenant_id(), name);
    }
}

/// Runs every rule an implementation of [`VerifiedDomains`] must obey: a
/// tenant holds the names it verified, and never another tenant's.
///
/// # Panics
///
/// Panics if an implementation breaks a rule.
pub async fn run_verified_domains_contract(
    units_of_work: &dyn UnitOfWorkFactory,
    verified: &dyn VerifiedDomains,
    holding: &dyn DomainHolding,
) {
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let ours = format!("ours-{}.example", Uuid::now_v7().simple());
    let theirs = format!("theirs-{}.example", Uuid::now_v7().simple());
    holding.verify(&tenant, &ours).await;
    holding.verify(&elsewhere, &theirs).await;
    let holds = |context: TenantContext, name: String| async move {
        let mut uow = units_of_work.begin(&context).await.expect("begin");
        verified.holds(uow.as_mut(), &name).await.expect("holds")
    };
    assert!(holds(tenant.clone(), ours.clone()).await);
    assert!(
        !holds(tenant.clone(), theirs.clone()).await,
        "another tenant's domain is answered as one nobody holds"
    );
    assert!(holds(elsewhere.clone(), theirs).await);
    assert!(!holds(elsewhere, ours).await);
    assert!(!holds(tenant, "nobody-holds.example".to_owned()).await);
}

#[cfg(test)]
mod tests {
    use super::*;
    use hodor_kernel::uow::testing::InMemoryUnitOfWorkFactory;

    #[tokio::test]
    async fn the_in_memory_stores_pass_their_contracts() {
        let units_of_work = InMemoryUnitOfWorkFactory::default();
        run_routing_contract(RoutingStorePorts {
            units_of_work: &units_of_work,
            rules: &InMemoryRoutingRules::default(),
        })
        .await;
        let verified = InMemoryVerifiedDomains::default();
        run_verified_domains_contract(&units_of_work, &verified, &verified).await;
    }
}
