//! The logos of tenants and organizations on PostgreSQL: the contract, the
//! rules of the table, an organization's logo removed with it, and each
//! tenant's logos out of another's reach under row-level security.

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    PgInvitationRepository, PgLogoStore, PgOrganizationRepository, PgUserRepository,
};
use hodor_identity::api::OrganizationService;
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::{Caller, OrganizationId, TenantContext, TenantId, Timestamp, UnitOfWorkFactory};
use hodor_tenant::api::{LogoOwner, LogoStore as _};
use hodor_tenant::testing::{LogoStorePorts, run_logo_contract, sample_logo};
use std::sync::Arc;

fn organizations(database: &TestDatabase) -> OrganizationService {
    OrganizationService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgOrganizationRepository),
        Arc::new(PgInvitationRepository),
        Arc::new(PgUserRepository),
        Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH)),
    )
}

async fn organization(
    database: &TestDatabase,
    tenant: &TenantContext,
    name: &str,
) -> OrganizationId {
    organizations(database)
        .create(tenant, name, None, Caller::system())
        .await
        .expect("an organization")
        .id()
}

#[tokio::test]
async fn the_postgres_store_passes_the_contract() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    let organization = organization(&database, &tenant, "Acme Corporation").await;
    run_logo_contract(LogoStorePorts {
        units_of_work: database.app(),
        store: &PgLogoStore,
        tenant,
        organization,
        other_tenant: TenantContext::assume(TenantId::generate()),
    })
    .await;
}

#[tokio::test]
async fn a_logo_of_an_organization_the_tenant_does_not_have_is_refused() {
    let database = TestDatabase::start().await;
    let acme = TenantContext::assume(TenantId::generate());
    let globex = TenantContext::assume(TenantId::generate());
    let of_globex = organization(&database, &globex, "Globex").await;

    for owner in [
        LogoOwner::Organization(OrganizationId::generate()),
        LogoOwner::Organization(of_globex),
    ] {
        let mut uow = UnitOfWorkFactory::begin(database.app(), &acme)
            .await
            .expect("begin");
        let error = PgLogoStore
            .put(uow.as_mut(), &sample_logo(owner, 1))
            .await
            .expect_err("no such organization in this tenant");
        assert_eq!(error.code(), "identity.organization_not_found");
    }
}

#[tokio::test]
async fn removing_an_organization_removes_its_logo_and_only_its_own() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    let acme = organization(&database, &tenant, "Acme").await;
    let initech = organization(&database, &tenant, "Initech").await;

    let mut uow = UnitOfWorkFactory::begin(database.app(), &tenant)
        .await
        .expect("begin");
    for logo in [
        sample_logo(LogoOwner::Tenant, 1),
        sample_logo(LogoOwner::Organization(acme), 2),
        sample_logo(LogoOwner::Organization(initech), 3),
    ] {
        PgLogoStore.put(uow.as_mut(), &logo).await.expect("put");
    }
    uow.commit().await.expect("commit");

    organizations(&database)
        .delete(&tenant, acme, Caller::system())
        .await
        .expect("deleted");

    let mut uow = UnitOfWorkFactory::begin(database.app(), &tenant)
        .await
        .expect("begin");
    assert!(
        PgLogoStore
            .find(uow.as_mut(), LogoOwner::Organization(acme))
            .await
            .expect("find")
            .is_none()
    );
    assert!(
        PgLogoStore
            .find(uow.as_mut(), LogoOwner::Organization(initech))
            .await
            .expect("find")
            .is_some()
    );
    assert!(
        PgLogoStore
            .find(uow.as_mut(), LogoOwner::Tenant)
            .await
            .expect("find")
            .is_some()
    );
}

#[tokio::test]
async fn the_table_refuses_what_hodor_would_never_write() {
    let database = TestDatabase::start().await;
    let tenant = TenantId::generate();
    let insert = |sha256: &'static str, png: &'static [u8], width: i32| {
        sqlx::query(
            "INSERT INTO tenant.logo
                 (tenant_id, id, organization_id, sha256, png, width, height, changed_by, changed_at)
             VALUES ($1, gen_random_uuid(), NULL, $2, $3, $4, 1, '\"system\"', now())",
        )
        .bind(tenant.as_uuid())
        .bind(sha256)
        .bind(png)
        .bind(width)
        .execute(database.owner())
    };
    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n rest";
    const NAME: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert!(insert("0123", PNG, 1).await.is_err(), "a name too short");
    assert!(
        insert(
            "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
            PNG,
            1
        )
        .await
        .is_err(),
        "a name in capitals"
    );
    assert!(insert(NAME, b"<svg/>", 1).await.is_err(), "not a PNG");
    assert!(insert(NAME, PNG, 1025).await.is_err(), "too wide");
    insert(NAME, PNG, 1).await.expect("a logo");
    assert!(
        insert(NAME, PNG, 2).await.is_err(),
        "a second logo of the tenant"
    );
}
