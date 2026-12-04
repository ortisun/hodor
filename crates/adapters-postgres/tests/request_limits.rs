//! The counters of limits on requests on PostgreSQL: the port's contract,
//! row-level security, two servers counting together and the cleanup of
//! ended windows. See `docs/architecture/contexts/tenant.md`, "Limits on
//! requests".

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    Database, ExpiredKind, ExpiredRowCleanup, PgRequestLimiter, PgTenantRepository,
};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::{
    Actor, CorrelationId, Secret, TenantContext, TenantId, Timestamp, UnitOfWorkFactory,
};
use hodor_tenant::api::{
    Bound, Caller, Counter, CreateTenant, LimitedEndpoint, LimitedRequest, RequestLimitCeilings,
    RequestLimiter, RequestLimits, TenantService, Window,
};
use hodor_tenant::testing::run_limiter_contract;
use std::sync::Arc;
use time::Duration;

fn moment() -> Timestamp {
    Timestamp::from_unix_timestamp(1_800_000_005).expect("moment")
}

async fn count(database: &Database, tenant: &TenantContext, counter: &Counter<'_>) -> u32 {
    let mut uow = UnitOfWorkFactory::begin(database, tenant)
        .await
        .expect("begin");
    let count = PgRequestLimiter
        .count(uow.as_mut(), counter)
        .await
        .expect("count");
    uow.commit().await.expect("commit");
    count
}

fn counter(key: &[u8]) -> Counter<'_> {
    Counter {
        endpoint: LimitedEndpoint::Token,
        bound: Bound::Address,
        key,
        window: Window::containing(moment()),
    }
}

#[tokio::test]
async fn the_postgres_limiter_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_limiter_contract(database.app(), &PgRequestLimiter).await;
}

#[tokio::test]
async fn a_tenant_sees_and_counts_only_its_own_counters() {
    let database = TestDatabase::start().await;
    let acme = TenantContext::assume(TenantId::generate());
    let globex = TenantContext::assume(TenantId::generate());
    let key = [3_u8; 32];
    for _ in 0..3 {
        count(database.app(), &acme, &counter(&key)).await;
    }
    assert_eq!(count(database.app(), &globex, &counter(&key)).await, 1);

    // Under row-level security, the other tenant's rows are not there.
    let mut transaction = database.app().begin(&globex).await.expect("begin");
    let rows: Vec<(Vec<u8>, i32)> = sqlx::query_as("SELECT key, count FROM tenant.request_counter")
        .fetch_all(transaction.connection())
        .await
        .expect("rows");
    assert_eq!(rows, [(key.to_vec(), 1)]);

    // Nor can a row be written for another tenant from inside one.
    let written = sqlx::query(
        "INSERT INTO tenant.request_counter
             (tenant_id, endpoint, bound, key, window_start, window_end, count)
         VALUES ($1, 'token', 'tenant', '', $2, $3, 1)",
    )
    .bind(acme.tenant_id().as_uuid())
    .bind(Window::containing(moment()).start)
    .bind(Window::containing(moment()).end)
    .execute(transaction.connection())
    .await;
    assert!(written.is_err(), "another tenant's row is refused");
}

#[tokio::test]
async fn two_servers_against_one_database_count_together() {
    let database = TestDatabase::start().await;
    // Two pools of their own, as two servers of one installation have.
    let url = Secret::from(database.app_url().to_owned());
    let first = Database::connect(&url, 5).await.expect("first server");
    let second = Database::connect(&url, 5).await.expect("second server");
    let tenant = TenantContext::assume(TenantId::generate());
    let key = [5_u8; 32];

    let mut tasks = Vec::new();
    for round in 0..20 {
        let server = if round % 2 == 0 {
            first.clone()
        } else {
            second.clone()
        };
        let tenant = tenant.clone();
        tasks.push(tokio::spawn(async move {
            count(&server, &tenant, &counter(&key)).await
        }));
    }
    let mut counts = Vec::new();
    for task in tasks {
        counts.push(task.await.expect("counted"));
    }
    counts.sort_unstable();
    assert_eq!(
        counts,
        (1..=20).collect::<Vec<u32>>(),
        "each request is counted once, by whichever server"
    );
}

#[tokio::test]
async fn two_servers_admit_no_more_than_the_bound_together() {
    let database = TestDatabase::start().await;
    let url = Secret::from(database.app_url().to_owned());
    let clock = Arc::new(FixedClock::at(moment()));
    let tenants = TenantService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgTenantRepository),
        Arc::new(hodor_adapters_postgres::PgTenantDirectory::new(
            database.app().clone(),
        )),
        clock.clone(),
    );
    let acme = tenants
        .create(
            CreateTenant {
                slug: "acme".to_owned(),
                display_name: "Acme".to_owned(),
                open_registration: false,
                system: false,
            },
            Caller {
                actor: Actor::System,
                correlation_id: CorrelationId::generate(),
            },
        )
        .await
        .expect("tenant");
    let acme = TenantContext::assume(acme.id());
    let ceilings = RequestLimitCeilings::parse("introspection.tenant=7").expect("ceilings");
    let server = |database: Database| {
        RequestLimits::new(
            Arc::new(database),
            Arc::new(PgTenantRepository),
            Arc::new(PgRequestLimiter),
            ceilings.clone(),
            clock.clone(),
        )
    };
    let servers = [
        server(Database::connect(&url, 5).await.expect("first")),
        server(Database::connect(&url, 5).await.expect("second")),
    ];

    let mut tasks = Vec::new();
    for round in 0..16_u8 {
        let limits = servers[usize::from(round % 2)].clone();
        let acme = acme.clone();
        tasks.push(tokio::spawn(async move {
            let request = LimitedRequest {
                endpoint: LimitedEndpoint::Introspection,
                client_id: None,
                client_key: None,
                address_key: Some([round; 32]),
                correlation_id: CorrelationId::generate(),
            };
            limits
                .admit(&acme, &request)
                .await
                .expect("counted")
                .admitted()
        }));
    }
    let mut admitted = 0;
    for task in tasks {
        if task.await.expect("answered") {
            admitted += 1;
        }
    }
    assert_eq!(admitted, 7, "the tenant's bound, across both servers");

    // The first refusal of the window was recorded once, as an event.
    let mut transaction = database.app().begin(&acme).await.expect("begin");
    let recorded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM platform.outbox WHERE event_type = 'tenant.request_limit_reached'",
    )
    .fetch_one(transaction.connection())
    .await
    .expect("events");
    assert_eq!(recorded, 1);
}

#[tokio::test]
async fn ended_windows_are_removed_and_the_current_one_kept() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    let key = [9_u8; 32];
    let old = Counter {
        window: Window::containing(moment() - Duration::minutes(5)),
        ..counter(&key)
    };
    count(database.app(), &tenant, &old).await;
    count(database.app(), &tenant, &counter(&key)).await;

    let cleanup = ExpiredRowCleanup::new(
        ExpiredKind::RequestCounters,
        ExpiredKind::RequestCounters.default_retention_days(),
        database.platform().clone(),
        database.app().clone(),
    );
    let report = cleanup.run(moment(), 100).await.expect("cleanup");
    assert_eq!(report.removed, 1);
    assert_eq!(
        count(database.app(), &tenant, &counter(&key)).await,
        2,
        "the current window kept its count"
    );
}
