//! The issuers of software statements of tenants, kept in memory, and the
//! contract every store of them passes.

use super::lock;
use crate::api::{
    IssuerKeys, NewSoftwareStatementIssuer, SoftwareStatementIssuer, SoftwareStatementIssuerId,
    SoftwareStatementIssuerStore,
};
use hodor_kernel::{DomainError, TenantContext, TenantId, Timestamp, UnitOfWorkFactory};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use time::Duration;

type Rows = BTreeMap<(TenantId, SoftwareStatementIssuerId), SoftwareStatementIssuer>;

/// The issuers of software statements of every tenant, kept in memory.
#[derive(Debug, Clone, Default)]
pub struct InMemorySoftwareStatementIssuers {
    rows: Arc<Mutex<Rows>>,
}

#[async_trait::async_trait]
impl SoftwareStatementIssuerStore for InMemorySoftwareStatementIssuers {
    async fn insert(
        &self,
        uow: &mut dyn hodor_kernel::UnitOfWork,
        issuer: &SoftwareStatementIssuer,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = lock(&self.rows);
        if rows
            .iter()
            .any(|((owner, _), other)| *owner == tenant && other.issuer() == issuer.issuer())
        {
            return Err(crate::domain::software_statement::issuer_taken());
        }
        rows.insert((tenant, issuer.id()), issuer.clone());
        Ok(())
    }

    async fn get(
        &self,
        uow: &mut dyn hodor_kernel::UnitOfWork,
        id: SoftwareStatementIssuerId,
    ) -> Result<Option<SoftwareStatementIssuer>, DomainError> {
        Ok(lock(&self.rows)
            .get(&(uow.tenant().tenant_id(), id))
            .cloned())
    }

    async fn find(
        &self,
        uow: &mut dyn hodor_kernel::UnitOfWork,
        issuer: &str,
    ) -> Result<Option<SoftwareStatementIssuer>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(lock(&self.rows)
            .iter()
            .find(|((owner, _), kept)| *owner == tenant && kept.issuer() == issuer)
            .map(|(_, kept)| kept.clone()))
    }

    async fn list(
        &self,
        uow: &mut dyn hodor_kernel::UnitOfWork,
    ) -> Result<Vec<SoftwareStatementIssuer>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut found: Vec<SoftwareStatementIssuer> = lock(&self.rows)
            .iter()
            .filter(|((owner, _), _)| *owner == tenant)
            .map(|(_, issuer)| issuer.clone())
            .collect();
        found.sort_by_key(|issuer| std::cmp::Reverse((issuer.snapshot().created_at, issuer.id())));
        Ok(found)
    }

    async fn remove(
        &self,
        uow: &mut dyn hodor_kernel::UnitOfWork,
        id: SoftwareStatementIssuerId,
    ) -> Result<bool, DomainError> {
        Ok(lock(&self.rows)
            .remove(&(uow.tenant().tenant_id(), id))
            .is_some())
    }
}

fn moment() -> Timestamp {
    Timestamp::UNIX_EPOCH + Duration::days(20_000)
}

/// A public P-256 key with `kid`, as a JSON Web Key written as JSON.
fn jwk(kid: &str) -> String {
    serde_json::json!({
        "kty": "EC", "crv": "P-256", "kid": kid,
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
    })
    .to_string()
}

fn an_issuer(issuer: &str, at: Timestamp, address: bool) -> SoftwareStatementIssuer {
    SoftwareStatementIssuer::create(
        NewSoftwareStatementIssuer {
            issuer: issuer.to_owned(),
            name: "Ecosystem directory".to_owned(),
            keys: if address {
                Vec::new()
            } else {
                vec![jwk("one"), jwk("two")]
            },
            jwks_uri: address.then(|| "https://directory.ecosystem.example/jwks".to_owned()),
        },
        at,
    )
    .expect("valid")
    .0
}

async fn store(
    units: &dyn UnitOfWorkFactory,
    issuers: &dyn SoftwareStatementIssuerStore,
    tenant: &TenantContext,
    issuer: &SoftwareStatementIssuer,
) -> Result<(), DomainError> {
    let mut uow = units.begin(tenant).await.expect("begin");
    issuers.insert(uow.as_mut(), issuer).await?;
    uow.commit().await.expect("commit");
    Ok(())
}

/// Runs every rule a store of issuers of software statements must obey.
/// Each case uses tenants of its own, so runs can share one database.
///
/// # Panics
///
/// Panics when an implementation breaks a rule.
pub async fn run_software_statement_issuer_contract(
    units: &dyn UnitOfWorkFactory,
    issuers: &dyn SoftwareStatementIssuerStore,
) {
    an_issuer_is_stored_and_read_back_by_its_identifier_and_its_iss(units, issuers).await;
    an_iss_is_named_once_per_tenant(units, issuers).await;
    issuers_are_listed_newest_first_and_removed_once(units, issuers).await;
    another_tenant_sees_no_issuer(units, issuers).await;
}

async fn an_issuer_is_stored_and_read_back_by_its_identifier_and_its_iss(
    units: &dyn UnitOfWorkFactory,
    issuers: &dyn SoftwareStatementIssuerStore,
) {
    let tenant = TenantContext::assume(TenantId::generate());
    let with_keys = an_issuer("OpenBanking Ltd", moment(), false);
    let at_address = an_issuer("https://directory.ecosystem.example", moment(), true);
    for issuer in [&with_keys, &at_address] {
        store(units, issuers, &tenant, issuer)
            .await
            .expect("stored");
    }
    let mut uow = units.begin(&tenant).await.expect("begin");
    assert_eq!(
        issuers
            .get(uow.as_mut(), with_keys.id())
            .await
            .expect("get"),
        Some(with_keys.clone())
    );
    assert_eq!(
        issuers
            .find(uow.as_mut(), "OpenBanking Ltd")
            .await
            .expect("find"),
        Some(with_keys.clone())
    );
    let found = issuers
        .find(uow.as_mut(), "https://directory.ecosystem.example")
        .await
        .expect("find")
        .expect("at an address");
    assert_eq!(found, at_address);
    assert!(matches!(found.snapshot().keys, IssuerKeys::Address(_)));
    // Compared exactly: neither case nor a trailing slash is forgiven.
    for other in [
        "openbanking ltd",
        "OpenBanking Ltd ",
        "https://directory.ecosystem.example/",
    ] {
        assert_eq!(
            issuers.find(uow.as_mut(), other).await.expect("find"),
            None,
            "{other}"
        );
    }
}

async fn an_iss_is_named_once_per_tenant(
    units: &dyn UnitOfWorkFactory,
    issuers: &dyn SoftwareStatementIssuerStore,
) {
    let tenant = TenantContext::assume(TenantId::generate());
    store(
        units,
        issuers,
        &tenant,
        &an_issuer("Directory", moment(), false),
    )
    .await
    .expect("stored");
    let again = store(
        units,
        issuers,
        &tenant,
        &an_issuer("Directory", moment(), true),
    )
    .await
    .expect_err("named once");
    assert_eq!(again.code(), "oauth.software_statement_issuer_taken");
    // Another tenant names the same `iss` for itself.
    let other = TenantContext::assume(TenantId::generate());
    store(
        units,
        issuers,
        &other,
        &an_issuer("Directory", moment(), false),
    )
    .await
    .expect("its own");
}

async fn issuers_are_listed_newest_first_and_removed_once(
    units: &dyn UnitOfWorkFactory,
    issuers: &dyn SoftwareStatementIssuerStore,
) {
    let tenant = TenantContext::assume(TenantId::generate());
    let older = an_issuer("Older", moment(), false);
    let newer = an_issuer("Newer", moment() + Duration::hours(1), true);
    for issuer in [&older, &newer] {
        store(units, issuers, &tenant, issuer)
            .await
            .expect("stored");
    }
    let mut uow = units.begin(&tenant).await.expect("begin");
    assert_eq!(
        issuers.list(uow.as_mut()).await.expect("list"),
        vec![newer.clone(), older.clone()]
    );
    assert!(
        issuers
            .remove(uow.as_mut(), older.id())
            .await
            .expect("remove")
    );
    assert!(
        !issuers
            .remove(uow.as_mut(), older.id())
            .await
            .expect("once")
    );
    uow.commit().await.expect("commit");
    let mut uow = units.begin(&tenant).await.expect("begin");
    assert_eq!(issuers.list(uow.as_mut()).await.expect("list"), vec![newer]);
    assert_eq!(
        issuers.find(uow.as_mut(), "Older").await.expect("find"),
        None
    );
}

async fn another_tenant_sees_no_issuer(
    units: &dyn UnitOfWorkFactory,
    issuers: &dyn SoftwareStatementIssuerStore,
) {
    let acme = TenantContext::assume(TenantId::generate());
    let globex = TenantContext::assume(TenantId::generate());
    let issuer = an_issuer("Acme's directory", moment(), false);
    store(units, issuers, &acme, &issuer).await.expect("stored");
    let mut uow = units.begin(&globex).await.expect("begin");
    assert_eq!(
        issuers.get(uow.as_mut(), issuer.id()).await.expect("get"),
        None
    );
    assert_eq!(
        issuers
            .find(uow.as_mut(), "Acme's directory")
            .await
            .expect("find"),
        None
    );
    assert!(issuers.list(uow.as_mut()).await.expect("list").is_empty());
    assert!(
        !issuers
            .remove(uow.as_mut(), issuer.id())
            .await
            .expect("remove")
    );
    uow.commit().await.expect("commit");
    let mut uow = units.begin(&acme).await.expect("begin");
    assert_eq!(
        issuers.get(uow.as_mut(), issuer.id()).await.expect("get"),
        Some(issuer),
        "still named where it belongs"
    );
}
