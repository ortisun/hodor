//! A tenant's sign-in flow on PostgreSQL: the stores pass the contract,
//! a final version never changes whoever asks, and the records of
//! report-only go 30 days after their run ended. See
//! `docs/architecture/contexts/authentication.md`, "Storage".

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{ExpiredKind, ExpiredRowCleanup, PgFlowStore};
use hodor_authentication::testing::{FlowStorePorts, run_flow_contract};
use hodor_kernel::{TenantContext, TenantId, Timestamp};
use sqlx::types::Uuid;
use time::Duration;

fn now() -> Timestamp {
    Timestamp::UNIX_EPOCH + Duration::days(20_000)
}

#[tokio::test]
async fn the_postgres_stores_pass_the_contract() {
    let database = TestDatabase::start().await;
    run_flow_contract(FlowStorePorts {
        units_of_work: database.app(),
        flows: &PgFlowStore,
        reports: &PgFlowStore,
    })
    .await;
}

async fn version(database: &TestDatabase, tenant: &TenantContext, number: i32, state: &str) {
    let mut transaction = database.app().begin(tenant).await.expect("begin");
    sqlx::query(
        "INSERT INTO authentication.flow_version (tenant_id, number, state, document, digest,
             drafted_at, changed_at, final_at, version)
         VALUES ($1, $2, $3, '{}'::jsonb, sha256('x'), now(), now(),
             CASE WHEN $3 = 'final' THEN now() END, 1)",
    )
    .bind(tenant.tenant_id().as_uuid())
    .bind(number)
    .bind(state)
    .execute(transaction.connection())
    .await
    .expect("insert");
    transaction.commit().await.expect("commit");
}

async fn try_statement(
    database: &TestDatabase,
    tenant: &TenantContext,
    statement: &'static str,
) -> Result<u64, sqlx::Error> {
    let mut transaction = database.app().begin(tenant).await.expect("begin");
    let done = sqlx::query(statement)
        .bind(tenant.tenant_id().as_uuid())
        .execute(transaction.connection())
        .await?;
    transaction.commit().await.expect("commit");
    Ok(done.rows_affected())
}

#[tokio::test]
async fn a_final_version_is_never_changed_nor_removed_and_publications_never_change() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    version(&database, &tenant, 1, "final").await;
    version(&database, &tenant, 2, "draft").await;
    for statement in [
        "UPDATE authentication.flow_version SET changed_at = now() WHERE tenant_id = $1 AND number = 1",
        "DELETE FROM authentication.flow_version WHERE tenant_id = $1 AND number = 1",
    ] {
        assert!(
            try_statement(&database, &tenant, statement).await.is_err(),
            "{statement}"
        );
    }
    // A draft changes and goes.
    assert_eq!(
        try_statement(
            &database,
            &tenant,
            "UPDATE authentication.flow_version SET changed_at = now() WHERE tenant_id = $1 AND number = 2",
        )
        .await
        .expect("a draft changes"),
        1
    );
    assert_eq!(
        try_statement(
            &database,
            &tenant,
            "DELETE FROM authentication.flow_version WHERE tenant_id = $1 AND number = 2",
        )
        .await
        .expect("a draft goes"),
        1
    );
    try_statement(
        &database,
        &tenant,
        "INSERT INTO authentication.flow_publication (tenant_id, sequence, version, rollback,
             published_at) VALUES ($1, 1, 1, false, now())",
    )
    .await
    .expect("published");
    for statement in [
        "UPDATE authentication.flow_publication SET rollback = true WHERE tenant_id = $1",
        "DELETE FROM authentication.flow_publication WHERE tenant_id = $1",
    ] {
        assert!(
            try_statement(&database, &tenant, statement).await.is_err(),
            "{statement}"
        );
    }
}

/// The tenant's latest run started at `started` and ended at `until`.
async fn run(
    database: &TestDatabase,
    tenant: &TenantContext,
    started: Timestamp,
    until: Timestamp,
) {
    let mut transaction = database.app().begin(tenant).await.expect("begin");
    sqlx::query(
        "INSERT INTO authentication.flow (tenant_id, report_only_version, report_only_started_at,
             report_only_until, next_version, changed_at, version)
         VALUES ($1, 2, $2, $3, 3, $2, 1)",
    )
    .bind(tenant.tenant_id().as_uuid())
    .bind(started)
    .bind(until)
    .execute(transaction.connection())
    .await
    .expect("flow");
    transaction.commit().await.expect("commit");
}

async fn record(database: &TestDatabase, tenant: &TenantContext, version: i32, started: Timestamp) {
    let mut transaction = database.app().begin(tenant).await.expect("begin");
    sqlx::query(
        "INSERT INTO authentication.flow_report (tenant_id, id, report_only_version,
             report_only_started_at, transaction_id, user_id, step_up, ended, asked, would_ask,
             would_complete, comparison, recorded_at)
         VALUES ($1, $2, $3, $4, $2, $2, false, 'completed', '{password}', '{password}', true,
             'same', $4)",
    )
    .bind(tenant.tenant_id().as_uuid())
    .bind(Uuid::now_v7())
    .bind(version)
    .bind(started)
    .execute(transaction.connection())
    .await
    .expect("record");
    transaction.commit().await.expect("commit");
}

async fn records(database: &TestDatabase, tenant: &TenantContext) -> i64 {
    let mut transaction = database.app().begin(tenant).await.expect("begin");
    sqlx::query_scalar("SELECT count(*) FROM authentication.flow_report WHERE tenant_id = $1")
        .bind(tenant.tenant_id().as_uuid())
        .fetch_one(transaction.connection())
        .await
        .expect("count")
}

#[tokio::test]
async fn records_of_report_only_go_thirty_days_after_their_run_ended() {
    let database = TestDatabase::start().await;
    let now = now();
    let job = ExpiredRowCleanup::new(
        ExpiredKind::FlowReports,
        ExpiredKind::FlowReports.default_retention_days(),
        database.platform().clone(),
        database.app().clone(),
    );
    // A run that ended 31 days ago: its records go, and those of the run
    // before it.
    let ended = TenantContext::assume(TenantId::generate());
    let started = now - Duration::days(40);
    run(&database, &ended, started, now - Duration::days(31)).await;
    record(&database, &ended, 2, started).await;
    record(&database, &ended, 1, now - Duration::days(60)).await;
    // A run that ended 20 days ago keeps its records; one of a run before
    // it, which ended before the latest started 35 days ago, goes.
    let lately = TenantContext::assume(TenantId::generate());
    let started_lately = now - Duration::days(35);
    run(&database, &lately, started_lately, now - Duration::days(20)).await;
    record(&database, &lately, 2, started_lately).await;
    record(&database, &lately, 1, now - Duration::days(50)).await;
    // A run still running keeps its records.
    let running = TenantContext::assume(TenantId::generate());
    let started_running = now - Duration::days(3);
    run(
        &database,
        &running,
        started_running,
        now + Duration::days(4),
    )
    .await;
    record(&database, &running, 2, started_running).await;

    let report = job.run(now, 100).await.expect("cleanup");
    assert_eq!(report.removed, 3);
    assert_eq!(records(&database, &ended).await, 0);
    assert_eq!(records(&database, &lately).await, 1);
    assert_eq!(records(&database, &running).await, 1);
}

#[tokio::test]
async fn the_administrators_who_could_repair_the_flow_are_the_active_holders_of_a_role_that_edits_it()
 {
    use hodor_adapters_postgres::{
        PgFlowAdministrators, PgFlowApplications, PgRoleAssignmentStore, PgUserRepository,
    };
    use hodor_authentication::api::{Administrators as _, FlowApplications as _};
    use hodor_authorization::api::{AuthorizationService, Role};
    use hodor_identity::api::{CreateUser, IdentifierKind, IdentityService, Profile, UserKind};
    use hodor_kernel::Caller;
    use hodor_kernel::clock::testing::FixedClock;
    use std::sync::Arc;

    let database = TestDatabase::start().await;
    let clock = Arc::new(FixedClock::at(now()));
    let identity = IdentityService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgUserRepository),
        clock.clone(),
    );
    let roles = AuthorizationService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgRoleAssignmentStore),
        clock,
    );
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let mut people = Vec::new();
    for address in [
        "ana@example.com",
        "bea@example.com",
        "caio@example.com",
        "dora@example.com",
    ] {
        let person = identity
            .create(
                &tenant,
                CreateUser {
                    kind: UserKind::Human,
                    identifiers: vec![(IdentifierKind::Email, address.to_owned())],
                    profile: Profile::default(),
                    confirmed: true,
                },
                Caller::system(),
            )
            .await
            .expect("person")
            .id();
        people.push(person);
    }
    let (ana, bea, caio, dora) = (people[0], people[1], people[2], people[3]);
    roles
        .assign(&tenant, ana, Role::TenantAdministrator, Caller::system())
        .await
        .expect("ana");
    roles
        .assign(&tenant, bea, Role::TenantAuditor, Caller::system())
        .await
        .expect("bea");
    roles
        .assign(&tenant, caio, Role::TenantAdministrator, Caller::system())
        .await
        .expect("caio");
    identity
        .suspend(&tenant, caio, "on leave", Caller::system())
        .await
        .expect("suspended");
    let _ = dora;
    let administrators = PgFlowAdministrators::new(database.app().clone());
    assert_eq!(
        administrators
            .who_edit_flows(&tenant, 500)
            .await
            .expect("administrators"),
        vec![ana]
    );
    assert!(
        administrators
            .who_edit_flows(&elsewhere, 500)
            .await
            .expect("administrators")
            .is_empty()
    );

    let applications = PgFlowApplications::new(database.app().clone());
    assert!(
        applications
            .existing(&tenant, &[Uuid::now_v7()])
            .await
            .expect("applications")
            .is_empty()
    );
}
