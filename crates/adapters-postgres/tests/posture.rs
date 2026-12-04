//! The security posture's acceptances and days on PostgreSQL: the
//! contract, the rules of the tables, and each tenant's rows out of
//! another's reach under row-level security.

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{PgPostureStore, PgTenantDirectory, PgTenantRepository};
use hodor_kernel::clock::testing::FixedClock;
use hodor_kernel::{Actor, Caller, CorrelationId, TenantContext, Timestamp, UserId};
use hodor_tenant::api::{
    AcceptFinding, CreateTenant, PostureCheck, PostureService, PostureSummary, TenantService,
};
use hodor_tenant::testing::{PosturePorts, run_posture_contract};
use std::sync::Arc;

#[tokio::test]
async fn the_postgres_store_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_posture_contract(PosturePorts {
        units_of_work: database.app(),
        store: &PgPostureStore,
    })
    .await;
}

#[tokio::test]
async fn acceptances_and_days_are_kept_by_their_tenant_and_recorded() {
    let database = TestDatabase::start().await;
    let clock = Arc::new(FixedClock::at(
        Timestamp::UNIX_EPOCH + time::Duration::days(20_000),
    ));
    let directory = Arc::new(PgTenantDirectory::new(database.app().clone()));
    let tenants = TenantService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgTenantRepository),
        directory.clone(),
        clock.clone(),
    );
    let mut contexts = Vec::new();
    for slug in ["acme", "globex"] {
        let tenant = tenants
            .create(
                CreateTenant {
                    slug: slug.to_owned(),
                    display_name: slug.to_owned(),
                    open_registration: false,
                    system: false,
                },
                Caller::system(),
            )
            .await
            .expect("tenant");
        contexts.push(TenantContext::assume(tenant.id()));
    }
    let (acme, globex) = (&contexts[0], &contexts[1]);
    let posture = PostureService::new(
        Arc::new(database.app().clone()),
        Arc::new(PgPostureStore),
        directory,
        clock.clone(),
    );
    let administrator = Caller {
        actor: Actor::User(UserId::generate()),
        correlation_id: CorrelationId::generate(),
    };
    let accepted = posture
        .accept(
            acme,
            AcceptFinding {
                check: PostureCheck::FewerThanTwoBreakGlassAccounts
                    .name()
                    .to_owned(),
                object_id: acme.tenant_id().to_string(),
                reason: "The second account is being sealed this week".to_owned(),
                days: 7,
            },
            administrator,
        )
        .await
        .expect("accepted");
    posture
        .accept(
            acme,
            AcceptFinding {
                check: PostureCheck::FewerThanTwoBreakGlassAccounts
                    .name()
                    .to_owned(),
                object_id: acme.tenant_id().to_string(),
                reason: "Again, for longer".to_owned(),
                days: 30,
            },
            administrator,
        )
        .await
        .expect("accepted again");
    let summary = PostureSummary::of([(PostureCheck::FewerThanTwoBreakGlassAccounts, true)]);
    posture
        .keep_day(acme, &summary, posture.now())
        .await
        .expect("kept");
    let listed = posture.acceptances(acme).await.expect("listed");
    assert_eq!(listed.len(), 1);
    assert_ne!(listed[0].id(), accepted.id());
    assert!(
        posture
            .acceptances(globex)
            .await
            .expect("listed")
            .is_empty()
    );
    let tomorrow = posture.now().date() + time::Duration::days(1);
    assert_eq!(posture.trend(acme, tomorrow).await.expect("trend").len(), 1);
    assert!(
        posture
            .trend(globex, tomorrow)
            .await
            .expect("trend")
            .is_empty()
    );
    assert_eq!(
        posture.tenants_without_a_day().await.expect("missing"),
        vec![globex.clone()]
    );

    let owners: Vec<(sqlx::types::Uuid,)> =
        sqlx::query_as("SELECT tenant_id FROM tenant.posture_acceptance")
            .fetch_all(database.owner())
            .await
            .expect("rows");
    assert_eq!(owners, vec![(acme.tenant_id().as_uuid(),)]);
    let recorded: Vec<(String,)> = sqlx::query_as(
        "SELECT event_type FROM platform.outbox
         WHERE event_type LIKE 'tenant.posture%' ORDER BY occurred_at, event_type",
    )
    .fetch_all(database.owner())
    .await
    .expect("events");
    assert_eq!(
        recorded,
        vec![
            ("tenant.posture_finding_accepted".to_owned(),),
            ("tenant.posture_finding_accepted".to_owned(),),
        ]
    );

    posture
        .withdraw(acme, listed[0].id(), administrator)
        .await
        .expect("withdrawn");
    assert!(posture.acceptances(acme).await.expect("listed").is_empty());
}

#[tokio::test]
async fn the_tables_refuse_what_breaks_their_rules() {
    let database = TestDatabase::start().await;
    let tenant = sqlx::types::Uuid::now_v7();
    let refused = |statement: &'static str| {
        let pool = database.owner().clone();
        async move {
            sqlx::query(statement)
                .bind(tenant)
                .execute(&pool)
                .await
                .expect_err(statement);
        }
    };
    refused(
        "INSERT INTO tenant.posture_acceptance VALUES ($1, gen_random_uuid(), 'binding_fails_open',
         'rs', 'why', '{\"kind\":\"system\"}', now(), now() + interval '91 days')",
    )
    .await;
    refused(
        "INSERT INTO tenant.posture_acceptance VALUES ($1, gen_random_uuid(), 'binding_fails_open',
         'rs', '', '{\"kind\":\"system\"}', now(), now() + interval '1 day')",
    )
    .await;
    refused(
        "INSERT INTO tenant.posture_score VALUES ($1, current_date, 101, 0, 0, 0, 0, '{}',
         now() AT TIME ZONE 'UTC')",
    )
    .await;
    refused(
        "INSERT INTO tenant.posture_score VALUES ($1, current_date - 2, 50, 0, 0, 0, 0, '{}', now())",
    )
    .await;
}
