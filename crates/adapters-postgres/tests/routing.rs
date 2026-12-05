//! Routing rules on PostgreSQL: the store's contract, and the tenant's own
//! verified domains read from `platform.verified_domain`, which the tenant
//! context's trigger writes when a domain is proved.

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    PgDomainHolders, PgDomainStore, PgRoutingRuleStore, PgVerifiedDomains,
};
use hodor_federation::testing::{
    DomainHolding, RoutingStorePorts, run_routing_contract, run_verified_domains_contract,
};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::random::testing::CountingRandom;
use hodor_kernel::{Caller, TenantContext, Timestamp};
use hodor_tenant::api::{DomainPorts, DomainService};
use hodor_tenant::testing::FakeResolver;
use std::sync::Arc;

#[tokio::test]
async fn the_postgres_store_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_routing_contract(RoutingStorePorts {
        units_of_work: database.app(),
        rules: &PgRoutingRuleStore,
    })
    .await;
}

/// Proves a domain through the tenant context, as an administrator would.
struct Proving {
    domains: DomainService,
    resolver: FakeResolver,
}

#[async_trait::async_trait]
impl DomainHolding for Proving {
    async fn verify(&self, tenant: &TenantContext, name: &str) {
        let domain = self
            .domains
            .claim(tenant, name, Caller::system())
            .await
            .expect("claimed");
        self.resolver.publish(&domain);
        self.domains
            .verify(tenant, domain.id(), Caller::system())
            .await
            .expect("verified");
    }
}

#[tokio::test]
async fn a_tenant_holds_the_domains_it_proved_and_never_another_tenants() {
    let database = TestDatabase::start().await;
    let resolver = FakeResolver::default();
    let domains = DomainService::new(DomainPorts {
        units_of_work: Arc::new(database.app().clone()),
        store: Arc::new(PgDomainStore),
        holders: Arc::new(PgDomainHolders::new(database.app().clone())),
        hosts: Arc::new(hodor_adapters_postgres::PgHostStore),
        resolver: Arc::new(resolver.clone()),
        random: Arc::new(CountingRandom::default()),
        clock: Arc::new(FixedClock::at(
            Timestamp::UNIX_EPOCH + time::Duration::days(20_000),
        )),
    });
    run_verified_domains_contract(
        database.app(),
        &PgVerifiedDomains,
        &Proving { domains, resolver },
    )
    .await;
}
