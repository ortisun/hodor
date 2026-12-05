//! Support grants on PostgreSQL: each a row of the tenant it reaches,
//! asked from the system tenant through the directory, and invisible from
//! every other tenant under row-level security.

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{PgSupportGrantStore, PgTenantDirectory, PgTenantRepository};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::{Actor, Caller, TenantContext, Timestamp, UserId};
use hodor_tenant::api::{
    CreateTenant, SupportGrantId, SupportGrantService, SupportRead, SupportRequest, TenantService,
};
use hodor_tenant::testing::{SupportGrantPorts, run_support_grant_contract};
use std::sync::Arc;

#[tokio::test]
async fn the_postgres_store_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_support_grant_contract(SupportGrantPorts {
        units_of_work: database.app(),
        grants: &PgSupportGrantStore,
    })
    .await;
}

#[tokio::test]
async fn a_grant_lives_in_the_tenant_it_reaches_and_admits_only_there() {
    let database = TestDatabase::start().await;
    let clock = Arc::new(FixedClock::at(Timestamp::UNIX_EPOCH));
    let directory = Arc::new(PgTenantDirectory::new(database.app().clone()));
    let tenants = TenantService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgTenantRepository),
        directory.clone(),
        clock.clone(),
    );
    let mut contexts = Vec::new();
    for (slug, system) in [("system", true), ("acme", false), ("globex", false)] {
        let tenant = tenants
            .create(
                CreateTenant {
                    slug: slug.to_owned(),
                    display_name: slug.to_owned(),
                    open_registration: false,
                    system,
                },
                Caller::system(),
            )
            .await
            .expect("tenant");
        contexts.push(TenantContext::assume(tenant.id()));
    }
    let (system, acme, globex) = (&contexts[0], &contexts[1], &contexts[2]);
    let service = SupportGrantService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgSupportGrantStore),
        directory,
        clock,
    );
    assert_eq!(
        service.system().await.expect("system").tenant_id(),
        system.tenant_id()
    );

    let support = UserId::generate();
    let caller = Caller {
        actor: Actor::User(support),
        ..Caller::system()
    };
    let grant = service
        .ask(
            system,
            "acme",
            SupportRequest {
                requested_by: support,
                requester: "support@hodor.example".to_owned(),
                reason: "Ticket 4512".to_owned(),
                scope: vec!["users:read".to_owned()],
                minutes: 30,
            },
            caller,
        )
        .await
        .expect("asked");
    service
        .approve(acme, grant.id(), Caller::system())
        .await
        .expect("approved");
    let read = SupportRead {
        person: support,
        permission: "users:read",
        operation: "GET /users",
        path: "/users",
    };
    service
        .admit(acme, grant.id(), read, Caller::system())
        .await
        .expect("admitted");
    for tenant in [globex, system] {
        assert!(service.list(tenant).await.expect("list").is_empty());
        let refused = service
            .admit(tenant, grant.id(), read, Caller::system())
            .await
            .expect_err("unknown here");
        assert_eq!(refused.code(), "tenant.support_grant_not_in_force");
    }
    let refused = service
        .admit(acme, SupportGrantId::generate(), read, Caller::system())
        .await
        .expect_err("no such grant");
    assert_eq!(refused.code(), "tenant.support_grant_not_in_force");

    let rows: Vec<(sqlx::types::Uuid,)> =
        sqlx::query_as("SELECT tenant_id FROM tenant.support_grant")
            .fetch_all(database.owner())
            .await
            .expect("rows");
    assert_eq!(rows, vec![(acme.tenant_id().as_uuid(),)]);
    let events: Vec<(sqlx::types::Uuid, String, serde_json::Value)> = sqlx::query_as(
        "SELECT tenant_id, event_type, actor FROM platform.outbox
         WHERE event_type LIKE 'tenant.support_grant%' ORDER BY occurred_at, event_type",
    )
    .fetch_all(database.owner())
    .await
    .expect("outbox");
    let acme_id = acme.tenant_id().as_uuid();
    let person = serde_json::json!({ "kind": "user", "id": support });
    let system_actor = serde_json::json!({ "kind": "system" });
    assert_eq!(
        events,
        vec![
            (
                acme_id,
                "tenant.support_grant_approved".to_owned(),
                system_actor
            ),
            (
                acme_id,
                "tenant.support_grant_requested".to_owned(),
                person.clone()
            ),
            (acme_id, "tenant.support_grant_used".to_owned(), person),
        ]
    );
}
