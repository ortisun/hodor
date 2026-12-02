//! DPoP on PostgreSQL: the contract of the record of proofs, and what only
//! a real database can show: the rules it keeps itself, row-level security
//! between tenants, and the cleanup of expired proofs.

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{ExpiredKind, ExpiredRowCleanup, PgDpopProofStore};
use hodor_kernel::{Clock as _, SystemClock, TenantContext, TenantId, UnitOfWorkFactory};
use hodor_oauth::api::{DpopProofStore as _, KeyThumbprint};
use hodor_oauth::testing::{DpopProofStorePorts, run_dpop_proof_contract};
use time::Duration;

#[tokio::test]
async fn the_postgres_record_of_proofs_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_dpop_proof_contract(DpopProofStorePorts {
        units_of_work: database.app(),
        proofs: &PgDpopProofStore,
    })
    .await;
}

#[tokio::test]
async fn a_tenant_sees_only_its_own_proofs() {
    let database = TestDatabase::start().await;
    let (home, other) = (
        TenantContext::assume(TenantId::generate()),
        TenantContext::assume(TenantId::generate()),
    );
    let key = KeyThumbprint::from_bytes([5; 32]);
    let expires = SystemClock.now() + Duration::seconds(60);
    let mut uow = UnitOfWorkFactory::begin(database.app(), &home)
        .await
        .expect("begin");
    assert!(
        PgDpopProofStore
            .remember(uow.as_mut(), &key, "proof", expires)
            .await
            .expect("remember")
    );
    uow.commit().await.expect("commit");

    let mut tx = database.app().begin(&other).await.expect("begin");
    let seen: (i64,) = sqlx::query_as("SELECT count(*) FROM oauth.dpop_proof")
        .fetch_one(tx.connection())
        .await
        .expect("count");
    assert_eq!(seen.0, 0, "another tenant sees none of them");
    let written = sqlx::query(
        "INSERT INTO oauth.dpop_proof (tenant_id, key_thumbprint, jti, expires_at)
         VALUES ($1, $2, 'proof', now())",
    )
    .bind(home.tenant_id().as_uuid())
    .bind(vec![5_u8; 32])
    .execute(tx.connection())
    .await;
    assert!(written.is_err(), "nor writes one for the first tenant");
}

#[tokio::test]
async fn the_database_keeps_the_shape_of_proofs_and_bound_clients() {
    let database = TestDatabase::start().await;
    let tenant = TenantId::generate();
    for (thumbprint, jti, constraint) in [
        (
            vec![1_u8; 31],
            "proof".to_owned(),
            "dpop_proof_key_thumbprint_shape",
        ),
        (vec![1_u8; 32], String::new(), "dpop_proof_jti_shape"),
        (vec![1_u8; 32], "x".repeat(65), "dpop_proof_jti_shape"),
    ] {
        let error = sqlx::query(
            "INSERT INTO oauth.dpop_proof (tenant_id, key_thumbprint, jti, expires_at)
             VALUES ($1, $2, $3, now())",
        )
        .bind(tenant.as_uuid())
        .bind(thumbprint)
        .bind(jti)
        .execute(database.owner())
        .await
        .expect_err(constraint);
        assert!(
            error.to_string().contains(constraint),
            "{constraint}: {error}"
        );
    }

    // A client made before the column requires no proof, and a client that
    // requires one is never marked for access tokens through the browser.
    let unbound: bool = sqlx::query_scalar(
        "SELECT column_default = 'false' FROM information_schema.columns
         WHERE table_schema = 'oauth' AND table_name = 'client'
           AND column_name = 'dpop_bound_access_tokens'",
    )
    .fetch_one(database.owner())
    .await
    .expect("column");
    assert!(unbound);
    let refusal: String = sqlx::query_scalar(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint
         WHERE conname = 'client_dpop_bound_no_browser_access_tokens'",
    )
    .fetch_one(database.owner())
    .await
    .expect("constraint");
    assert!(refusal.contains("dpop_bound_access_tokens"), "{refusal}");
    for constraint in [
        "refresh_token_family_dpop_key_thumbprint_shape",
        "authorization_code_dpop_key_thumbprint_shape",
    ] {
        let shape: String = sqlx::query_scalar(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = $1",
        )
        .bind(constraint)
        .fetch_one(database.owner())
        .await
        .expect("constraint");
        assert!(shape.contains("32"), "{constraint}: {shape}");
    }
}

#[tokio::test]
async fn expired_proofs_are_removed_at_the_next_pass_and_live_ones_stay() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    let now = SystemClock.now();
    for (seed, expires) in [
        (1_u8, now - Duration::minutes(10)),
        (2, now - Duration::seconds(1)),
        (3, now + Duration::seconds(30)),
    ] {
        sqlx::query(
            "INSERT INTO oauth.dpop_proof (tenant_id, key_thumbprint, jti, expires_at)
             VALUES ($1, $2, 'proof', $3)",
        )
        .bind(tenant.tenant_id().as_uuid())
        .bind(vec![seed; 32])
        .bind(expires)
        .execute(database.owner())
        .await
        .expect("proof");
    }
    let report = ExpiredRowCleanup::new(
        ExpiredKind::DpopProofs,
        ExpiredKind::DpopProofs.default_retention_days(),
        database.platform().clone(),
        database.app().clone(),
    )
    .run(now, 100)
    .await
    .expect("cleanup");
    assert_eq!(report.removed, 2);
    let left: (i64,) = sqlx::query_as("SELECT count(*) FROM oauth.dpop_proof")
        .fetch_one(database.owner())
        .await
        .expect("left");
    assert_eq!(left.0, 1, "the live proof stays");
    assert_eq!(ExpiredKind::DpopProofs.name(), "dpop_proofs");
    assert_eq!(ExpiredKind::DpopProofs.default_retention_days(), 0);
}
