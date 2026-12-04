//! The marks of break-glass accounts on PostgreSQL.

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{PgBreakGlassAccountStore, PgUserRepository};
use hodor_identity::api::{
    BreakGlassService, BreakGlassUse, CreateUser, IdentifierKind, IdentityService, Profile,
    UserKind,
};
use hodor_identity::testing::{BreakGlassPorts, run_break_glass_contract};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::{Caller, TenantContext, TenantId, Timestamp, UserId};
use std::sync::Arc;

#[tokio::test]
async fn the_postgres_store_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_break_glass_contract(BreakGlassPorts {
        units_of_work: database.app(),
        users: &PgUserRepository,
        accounts: &PgBreakGlassAccountStore,
    })
    .await;
}

#[tokio::test]
async fn a_use_is_counted_and_recorded_in_the_tenant_alone_and_the_mark_goes_with_the_person() {
    let database = TestDatabase::start().await;
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH));
    let identity = IdentityService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgUserRepository),
        clock.clone(),
    );
    let service = BreakGlassService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgBreakGlassAccountStore),
        Arc::new(PgUserRepository),
        clock,
    );
    let acme = TenantContext::assume(TenantId::generate());
    let globex = TenantContext::assume(TenantId::generate());
    let ana: UserId = identity
        .create(
            &acme,
            CreateUser {
                kind: UserKind::Human,
                identifiers: vec![(IdentifierKind::Email, "ana@example.com".to_owned())],
                profile: Profile {
                    display_name: Some("Ana".to_owned()),
                    locale: None,
                },
                confirmed: true,
            },
            Caller::system(),
        )
        .await
        .expect("user")
        .id();
    service
        .mark(&acme, ana, "In the safe", Caller::system())
        .await
        .expect("marked");
    assert!(
        service
            .record_use(&acme, ana, BreakGlassUse::SignIn, None, Caller::system())
            .await
            .expect("recorded")
    );
    assert!(
        !service
            .record_use(&globex, ana, BreakGlassUse::SignIn, None, Caller::system())
            .await
            .expect("nothing in globex")
    );
    let account = service.get(&acme, ana).await.expect("mark");
    assert_eq!(account.snapshot().uses, 1);

    let used: Vec<(sqlx::types::Uuid, serde_json::Value)> = sqlx::query_as(
        "SELECT tenant_id, actor FROM platform.outbox
         WHERE event_type = 'identity.break_glass_account_used'",
    )
    .fetch_all(database.owner())
    .await
    .expect("outbox");
    assert_eq!(
        used,
        vec![(
            acme.tenant_id().as_uuid(),
            serde_json::json!({ "kind": "user", "id": ana })
        )]
    );

    sqlx::query("DELETE FROM identity.\"user\"")
        .execute(database.owner())
        .await
        .expect("remove the person");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM identity.break_glass_account")
        .fetch_one(database.owner())
        .await
        .expect("count");
    assert_eq!(left, 0);
}
