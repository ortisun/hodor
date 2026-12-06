//! Backchannel authentication on PostgreSQL: the contract of the store of
//! requests, and what only a real database can show: the row lock that
//! lets a request be redeemed once, row-level security between tenants, the
//! rules the database keeps itself, and the cleanup of expired requests.

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    ExpiredKind, ExpiredRowCleanup, PgApplicationStore, PgBackchannelNotificationStore,
    PgBackchannelRequestStore, PgClientStore, PgDueBackchannelNotifications,
};
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::{Clock as _, SystemClock, TenantContext, TenantId, UnitOfWorkFactory, UserId};
use hodor_oauth::api::{
    AnswerChannel, Application, ApplicationSettings, ApplicationStore as _, Approval,
    BackchannelDeliveryMode, BackchannelRequest, BackchannelRequestStore as _,
    BackchannelSigningAlgorithm, BackchannelStatus, Client, ClientSecret, ClientSettings,
    ClientStore as _, ClientType, GrantType, NewBackchannelRequest, SignedInPerson,
};
use hodor_oauth::testing::{
    BackchannelNotificationStorePorts, BackchannelRequestStorePorts, DistinctRandom,
    run_backchannel_notification_contract, run_backchannel_request_contract,
};
use hodor_session::api::{Assurance, SessionId};
use time::Duration;

#[tokio::test]
async fn the_postgres_store_of_requests_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_backchannel_request_contract(BackchannelRequestStorePorts {
        units_of_work: database.app(),
        applications: &PgApplicationStore,
        clients: &PgClientStore,
        requests: &PgBackchannelRequestStore,
    })
    .await;
}

#[tokio::test]
async fn the_postgres_store_of_notifications_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_backchannel_notification_contract(BackchannelNotificationStorePorts {
        units_of_work: database.app(),
        applications: &PgApplicationStore,
        clients: &PgClientStore,
        requests: &PgBackchannelRequestStore,
        notifications: &PgBackchannelNotificationStore,
        due: &PgDueBackchannelNotifications::new(database.platform().clone()),
    })
    .await;
}

async fn a_client(database: &TestDatabase, tenant: &TenantContext) -> Client {
    let now = SystemClock.now();
    let application = Application::create(
        ApplicationSettings {
            name: "Call centre".to_owned(),
            first_party: true,
        },
        now,
    )
    .expect("application");
    let mut settings = ClientSettings::new(
        "Call centre",
        ClientType::Confidential,
        vec![GrantType::Ciba],
        Vec::new(),
    );
    settings.backchannel_signing_algorithm = Some(BackchannelSigningAlgorithm::Ps256);
    let client = Client::create(
        application.id(),
        ClientType::Confidential,
        settings,
        ClientSecret::DEFAULT_LIFETIME,
        now,
        &DistinctRandom,
        &FakeDigest,
    )
    .expect("client")
    .0;
    let mut uow = UnitOfWorkFactory::begin(database.app(), tenant)
        .await
        .expect("begin");
    PgApplicationStore
        .insert(uow.as_mut(), &application)
        .await
        .expect("application");
    PgClientStore
        .insert(uow.as_mut(), &client)
        .await
        .expect("client");
    // The mode and the algorithm read back as they were written.
    let read = PgClientStore
        .get(uow.as_mut(), client.id())
        .await
        .expect("read")
        .expect("the client");
    assert_eq!(
        read.snapshot().settings.backchannel_delivery_mode,
        Some(BackchannelDeliveryMode::Poll)
    );
    assert_eq!(read.snapshot().settings, client.snapshot().settings);
    uow.commit().await.expect("commit");
    client
}

async fn an_approved_request(
    database: &TestDatabase,
    tenant: &TenantContext,
) -> BackchannelRequest {
    let client = a_client(database, tenant).await;
    let now = SystemClock.now();
    let user = UserId::generate();
    let (mut request, _) = BackchannelRequest::receive(
        NewBackchannelRequest {
            authorization_details: hodor_oauth::api::AuthorizationDetails::none(),
            client_id: client.id(),
            user_id: user,
            scopes: vec!["openid".to_owned()],
            audiences: Vec::new(),
            acr_values: None,
            binding_message: None,
            lifetime: Duration::seconds(120),
            interval: Duration::seconds(5),
            delivery_mode: BackchannelDeliveryMode::Poll,
        },
        now,
        &DistinctRandom,
        &FakeDigest,
    );
    let mut uow = UnitOfWorkFactory::begin(database.app(), tenant)
        .await
        .expect("begin");
    PgBackchannelRequestStore
        .insert(uow.as_mut(), &request)
        .await
        .expect("insert");
    request
        .approve(
            Approval {
                person: &SignedInPerson {
                    user_id: user,
                    session_id: SessionId::generate(),
                    signed_in_at: now,
                    methods: vec!["pwd".to_owned()],
                    acr: None,
                },
                reached: Some(Assurance::SingleFactor),
                demanded: Assurance::SingleFactor,
                through: AnswerChannel::AccountPage,
            },
            now,
        )
        .expect("approved");
    PgBackchannelRequestStore
        .update(uow.as_mut(), &request)
        .await
        .expect("update");
    uow.commit().await.expect("commit");
    request
}

#[tokio::test]
async fn of_two_polls_at_once_the_second_waits_and_finds_the_request_redeemed() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    let request = an_approved_request(&database, &tenant).await;
    let hash = request.snapshot().hash;

    let mut first = UnitOfWorkFactory::begin(database.app(), &tenant)
        .await
        .expect("begin");
    let mut held = PgBackchannelRequestStore
        .find_for_update(first.as_mut(), &hash)
        .await
        .expect("find")
        .expect("found");

    let app = database.app().clone();
    let second_tenant = tenant.clone();
    let second = tokio::spawn(async move {
        let mut uow = UnitOfWorkFactory::begin(&app, &second_tenant)
            .await
            .expect("begin");
        let found = PgBackchannelRequestStore
            .find_for_update(uow.as_mut(), &hash)
            .await
            .expect("find")
            .expect("found");
        uow.commit().await.expect("commit");
        found
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!second.is_finished(), "the second poll waits for the lock");

    held.redeem(SystemClock.now()).expect("redeemed");
    PgBackchannelRequestStore
        .update(first.as_mut(), &held)
        .await
        .expect("update");
    first.commit().await.expect("commit");

    let seen = second.await.expect("second poll");
    assert_eq!(seen.status(), BackchannelStatus::Redeemed);
}

#[tokio::test]
async fn a_tenant_sees_only_its_own_requests() {
    let database = TestDatabase::start().await;
    let home = TenantContext::assume(TenantId::generate());
    let other = TenantContext::assume(TenantId::generate());
    let request = an_approved_request(&database, &home).await;

    let mut tx = database.app().begin(&other).await.expect("begin");
    let seen: (i64,) =
        sqlx::query_as("SELECT count(*) FROM oauth.backchannel_authentication_request")
            .fetch_one(tx.connection())
            .await
            .expect("count");
    assert_eq!(seen.0, 0, "another tenant sees none of them");
    let changed = sqlx::query(
        "UPDATE oauth.backchannel_authentication_request SET status = 'denied' WHERE id = $1",
    )
    .bind(request.id().as_uuid())
    .execute(tx.connection())
    .await
    .expect("update");
    assert_eq!(changed.rows_affected(), 0, "nor changes one");
}

#[tokio::test]
async fn the_database_keeps_the_rules_of_requests_and_clients() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    let request = an_approved_request(&database, &tenant).await;
    // Each change breaks one rule the database keeps itself.
    for (change, constraint) in [
        (
            "request_hash = '\\x00'::bytea",
            "backchannel_authentication_request_hash_shape",
        ),
        (
            "status = 'waiting', session_id = NULL, signed_in_at = NULL, methods = NULL",
            "backchannel_authentication_request_status_known",
        ),
        (
            "interval_seconds = 61",
            "backchannel_authentication_request_interval_shape",
        ),
        (
            "expires_at = received_at + interval '601 seconds'",
            "backchannel_authentication_request_life",
        ),
        (
            "binding_message = repeat('x', 65)",
            "backchannel_authentication_request_binding_message_shape",
        ),
        (
            "acr_values = ''",
            "backchannel_authentication_request_acr_values_shape",
        ),
        (
            "answered_at = NULL",
            "backchannel_authentication_request_answered",
        ),
        (
            "answered_through = NULL",
            "backchannel_authentication_request_answered_through",
        ),
        (
            "answered_through = 'telephone'",
            "backchannel_authentication_request_answered_through",
        ),
        (
            "session_id = NULL",
            "backchannel_authentication_request_sign_in",
        ),
        (
            "status = 'redeemed'",
            "backchannel_authentication_request_redeemed",
        ),
    ] {
        let error = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE oauth.backchannel_authentication_request SET {change} WHERE id = $1"
        )))
        .bind(request.id().as_uuid())
        .execute(database.owner())
        .await
        .expect_err(constraint);
        assert!(
            error.to_string().contains(constraint),
            "{constraint}: {error}"
        );
    }

    // A client keeps its mode and algorithm only with the grant.
    for (change, constraint) in [
        (
            "backchannel_token_delivery_mode = 'pull'",
            "client_backchannel_delivery_mode_known",
        ),
        (
            "backchannel_token_delivery_mode = NULL",
            "client_backchannel_needs_grant",
        ),
        (
            "backchannel_authentication_request_signing_alg = 'HS256'",
            "client_backchannel_signing_alg_known",
        ),
    ] {
        let error = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE oauth.client SET {change} WHERE id = $1"
        )))
        .bind(request.snapshot().client_id.as_uuid())
        .execute(database.owner())
        .await
        .expect_err(constraint);
        assert!(
            error.to_string().contains(constraint),
            "{constraint}: {error}"
        );
    }
}

#[tokio::test]
async fn expired_requests_are_removed_a_day_after_they_expired() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    let request = an_approved_request(&database, &tenant).await;
    let kind = ExpiredKind::BackchannelAuthenticationRequests;
    let cleanup = ExpiredRowCleanup::new(
        kind,
        kind.default_retention_days(),
        database.platform().clone(),
        database.app().clone(),
    );
    let expires_at = request.snapshot().expires_at;
    let report = cleanup
        .run(expires_at + Duration::hours(23), 100)
        .await
        .expect("cleanup");
    assert_eq!(report.removed, 0, "kept for a day after it expired");
    let report = cleanup
        .run(expires_at + Duration::hours(25), 100)
        .await
        .expect("cleanup");
    assert_eq!(report.removed, 1);
    assert_eq!(kind.name(), "backchannel_authentication_requests");
    assert_eq!(kind.default_retention_days(), 1);
}
