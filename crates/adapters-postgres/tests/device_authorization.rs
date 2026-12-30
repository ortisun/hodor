//! The device authorization grant on PostgreSQL: the contract of the store
//! of requests, and what only a real database can show: the row lock that
//! lets a request be redeemed once and answered once, row-level security
//! between tenants, the rules the database keeps itself, and the cleanup of
//! expired requests.

use hodor_adapters_postgres::testing::TestDatabase;
use hodor_adapters_postgres::{
    ExpiredKind, ExpiredRowCleanup, PgApplicationStore, PgClientStore, PgDeviceAuthorizationStore,
};
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::{Clock as _, SystemClock, TenantContext, TenantId, UnitOfWorkFactory, UserId};
use hodor_oauth::api::{
    Application, ApplicationSettings, ApplicationStore as _, Client, ClientSecret, ClientSettings,
    ClientStore as _, ClientType, DeviceAuthorization, DeviceAuthorizationStatus,
    DeviceAuthorizationStore as _, GrantType, NewDeviceAuthorization, SignedInPerson, UserCode,
};
use hodor_oauth::testing::{
    DeviceAuthorizationStorePorts, DistinctRandom, run_device_authorization_contract,
};
use hodor_session::api::SessionId;
use time::Duration;

#[tokio::test]
async fn the_postgres_store_of_requests_passes_the_contract() {
    let database = TestDatabase::start().await;
    run_device_authorization_contract(DeviceAuthorizationStorePorts {
        units_of_work: database.app(),
        applications: &PgApplicationStore,
        clients: &PgClientStore,
        requests: &PgDeviceAuthorizationStore,
    })
    .await;
}

async fn a_client(database: &TestDatabase, tenant: &TenantContext) -> Client {
    let now = SystemClock.now();
    let application = Application::create(
        ApplicationSettings {
            name: "Films".to_owned(),
            first_party: true,
        },
        now,
    )
    .expect("application");
    let client = Client::create(
        application.id(),
        ClientType::Public,
        ClientSettings::new(
            "Living-room television",
            ClientType::Public,
            vec![GrantType::DeviceCode, GrantType::RefreshToken],
            Vec::new(),
        ),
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
    // The grant reads back as it was written.
    let read = PgClientStore
        .get(uow.as_mut(), client.id())
        .await
        .expect("read")
        .expect("the client");
    assert_eq!(read.snapshot().settings, client.snapshot().settings);
    uow.commit().await.expect("commit");
    client
}

async fn a_pending_request(
    database: &TestDatabase,
    tenant: &TenantContext,
) -> (DeviceAuthorization, UserCode) {
    let client = a_client(database, tenant).await;
    let code = UserCode::draw(&DistinctRandom);
    let (request, _) = DeviceAuthorization::receive(
        NewDeviceAuthorization {
            authorization_details: hodor_oauth::api::AuthorizationDetails::none(),
            client_id: client.id(),
            scopes: vec!["openid".to_owned()],
            audiences: Vec::new(),
        },
        &code,
        SystemClock.now(),
        &DistinctRandom,
        &FakeDigest,
    );
    let mut uow = UnitOfWorkFactory::begin(database.app(), tenant)
        .await
        .expect("begin");
    PgDeviceAuthorizationStore
        .insert(uow.as_mut(), &request)
        .await
        .expect("insert");
    uow.commit().await.expect("commit");
    (request, code)
}

fn person() -> SignedInPerson {
    SignedInPerson {
        user_id: UserId::generate(),
        session_id: SessionId::generate(),
        signed_in_at: SystemClock.now(),
        methods: vec!["pwd".to_owned()],
        acr: None,
    }
}

async fn an_approved_request(
    database: &TestDatabase,
    tenant: &TenantContext,
) -> DeviceAuthorization {
    let (mut request, _) = a_pending_request(database, tenant).await;
    request
        .approve(&person(), SystemClock.now())
        .expect("approved");
    let mut uow = UnitOfWorkFactory::begin(database.app(), tenant)
        .await
        .expect("begin");
    PgDeviceAuthorizationStore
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
    let hash = request.snapshot().device_code_hash;

    let mut first = UnitOfWorkFactory::begin(database.app(), &tenant)
        .await
        .expect("begin");
    let mut held = PgDeviceAuthorizationStore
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
        let found = PgDeviceAuthorizationStore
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
    PgDeviceAuthorizationStore
        .update(first.as_mut(), &held)
        .await
        .expect("update");
    first.commit().await.expect("commit");

    let seen = second.await.expect("second poll");
    assert_eq!(seen.status(), DeviceAuthorizationStatus::Redeemed);
}

#[tokio::test]
async fn of_two_answers_at_once_the_second_finds_the_code_used() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    let (_, code) = a_pending_request(&database, &tenant).await;
    let hash = code.hash(&FakeDigest);

    let mut first = UnitOfWorkFactory::begin(database.app(), &tenant)
        .await
        .expect("begin");
    let mut held = PgDeviceAuthorizationStore
        .waiting_for_update(first.as_mut(), &hash, SystemClock.now())
        .await
        .expect("find")
        .expect("waiting");

    let app = database.app().clone();
    let second_tenant = tenant.clone();
    let second = tokio::spawn(async move {
        let mut uow = UnitOfWorkFactory::begin(&app, &second_tenant)
            .await
            .expect("begin");
        PgDeviceAuthorizationStore
            .waiting_for_update(uow.as_mut(), &hash, SystemClock.now())
            .await
            .expect("find")
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        !second.is_finished(),
        "the second answer waits for the lock"
    );

    held.deny(UserId::generate(), SystemClock.now())
        .expect("denied");
    PgDeviceAuthorizationStore
        .update(first.as_mut(), &held)
        .await
        .expect("update");
    first.commit().await.expect("commit");

    assert_eq!(
        second.await.expect("second answer"),
        None,
        "no longer waiting"
    );
}

#[tokio::test]
async fn a_tenant_sees_only_its_own_requests() {
    let database = TestDatabase::start().await;
    let home = TenantContext::assume(TenantId::generate());
    let other = TenantContext::assume(TenantId::generate());
    let request = an_approved_request(&database, &home).await;

    let mut tx = database.app().begin(&other).await.expect("begin");
    let seen: (i64,) = sqlx::query_as("SELECT count(*) FROM oauth.device_authorization")
        .fetch_one(tx.connection())
        .await
        .expect("count");
    assert_eq!(seen.0, 0, "another tenant sees none of them");
    let changed =
        sqlx::query("UPDATE oauth.device_authorization SET status = 'denied' WHERE id = $1")
            .bind(request.id().as_uuid())
            .execute(tx.connection())
            .await
            .expect("update");
    assert_eq!(changed.rows_affected(), 0, "nor changes one");
}

#[tokio::test]
async fn the_database_keeps_the_rules_of_requests() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    let request = an_approved_request(&database, &tenant).await;
    // Each change breaks one rule the database keeps itself.
    for (change, constraint) in [
        (
            "device_code_hash = '\\x00'::bytea",
            "device_authorization_hash_shape",
        ),
        (
            "user_code_hash = '\\x00'::bytea",
            "device_authorization_hash_shape",
        ),
        (
            "status = 'waiting', session_id = NULL, signed_in_at = NULL, methods = NULL",
            "device_authorization_status_known",
        ),
        (
            "interval_seconds = 4",
            "device_authorization_interval_shape",
        ),
        (
            "expires_at = received_at + interval '601 seconds'",
            "device_authorization_life",
        ),
        ("answered_at = NULL", "device_authorization_answered"),
        ("user_id = NULL", "device_authorization_answered"),
        (
            "status = 'pending', session_id = NULL, signed_in_at = NULL, methods = NULL",
            "device_authorization_answered",
        ),
        ("session_id = NULL", "device_authorization_sign_in"),
        ("status = 'redeemed'", "device_authorization_redeemed"),
    ] {
        let error = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE oauth.device_authorization SET {change} WHERE id = $1"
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
}

#[tokio::test]
async fn a_request_goes_with_its_client() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    let request = an_approved_request(&database, &tenant).await;
    sqlx::query("DELETE FROM oauth.client WHERE tenant_id = $1 AND id = $2")
        .bind(tenant.tenant_id().as_uuid())
        .bind(request.snapshot().client_id.as_uuid())
        .execute(database.owner())
        .await
        .expect("client removed");
    let left: (i64,) =
        sqlx::query_as("SELECT count(*) FROM oauth.device_authorization WHERE id = $1")
            .bind(request.id().as_uuid())
            .fetch_one(database.owner())
            .await
            .expect("count");
    assert_eq!(left.0, 0);
}

#[tokio::test]
async fn expired_requests_are_removed_a_day_after_they_expired() {
    let database = TestDatabase::start().await;
    let tenant = TenantContext::assume(TenantId::generate());
    let request = an_approved_request(&database, &tenant).await;
    let kind = ExpiredKind::DeviceAuthorizations;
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
    assert_eq!(kind.name(), "device_authorizations");
    assert_eq!(kind.default_retention_days(), 1);
}
