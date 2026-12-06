//! Device authorization requests kept in memory, and the contract every
//! store of them passes.

use super::{DistinctRandom, lock};
use crate::api::{
    Application, ApplicationSettings, ApplicationStore, Client, ClientSecret, ClientSettings,
    ClientStore, ClientType, DeviceAuthorization, DeviceAuthorizationId, DeviceAuthorizationStatus,
    DeviceAuthorizationStore, DeviceCodeHash, GrantType, NewDeviceAuthorization, SignedInPerson,
    UserCode, UserCodeHash, user_code_taken,
};
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::tenant::testing::RowHosts;
use hodor_kernel::{
    DomainError, TenantContext, TenantId, Timestamp, UnitOfWork, UnitOfWorkFactory, UserId,
};
use hodor_session::api::SessionId;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use time::Duration;

type RequestRows = BTreeMap<(TenantId, DeviceAuthorizationId), DeviceAuthorization>;

/// Requests kept in memory. Locks are not kept: a unit of work in memory
/// holds nothing.
#[derive(Debug, Clone, Default)]
pub struct InMemoryDeviceAuthorizations {
    rows: Arc<Mutex<RequestRows>>,
    /// The host each request was received at.
    hosts: RowHosts<(TenantId, DeviceAuthorizationId)>,
}

impl InMemoryDeviceAuthorizations {
    /// Every request kept, in every tenant.
    #[must_use]
    pub fn all(&self) -> Vec<DeviceAuthorization> {
        lock(&self.rows).values().cloned().collect()
    }
}

#[async_trait::async_trait]
impl DeviceAuthorizationStore for InMemoryDeviceAuthorizations {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        request: &DeviceAuthorization,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = lock(&self.rows);
        if rows.iter().any(|((owner, _), kept)| {
            *owner == tenant && kept.snapshot().user_code_hash == request.snapshot().user_code_hash
        }) {
            return Err(user_code_taken());
        }
        rows.insert((tenant, request.id()), request.clone());
        self.hosts.record((tenant, request.id()), uow.tenant());
        Ok(())
    }

    async fn find_for_update(
        &self,
        uow: &mut dyn UnitOfWork,
        hash: &DeviceCodeHash,
    ) -> Result<Option<DeviceAuthorization>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(lock(&self.rows)
            .iter()
            .find(|((owner, id), request)| {
                *owner == tenant
                    && request.snapshot().device_code_hash == *hash
                    && self.hosts.same(&(*owner, *id), uow.tenant())
            })
            .map(|(_, request)| request.clone()))
    }

    async fn waiting_for_update(
        &self,
        uow: &mut dyn UnitOfWork,
        hash: &UserCodeHash,
        now: Timestamp,
    ) -> Result<Option<DeviceAuthorization>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(lock(&self.rows)
            .iter()
            .find(|((owner, id), request)| {
                *owner == tenant
                    && request.snapshot().user_code_hash == *hash
                    && request.is_waiting(now)
                    && self.hosts.same(&(*owner, *id), uow.tenant())
            })
            .map(|(_, request)| request.clone()))
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        request: &DeviceAuthorization,
    ) -> Result<(), DomainError> {
        let key = (uow.tenant().tenant_id(), request.id());
        if let Some(stored) = lock(&self.rows).get_mut(&key) {
            *stored = request.clone();
        }
        Ok(())
    }
}

/// The ports of the store of device authorization requests contract.
#[derive(Clone, Copy)]
pub struct DeviceAuthorizationStorePorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// Where the applications of the clients are stored.
    pub applications: &'a dyn ApplicationStore,
    /// Where the clients the requests reference are stored.
    pub clients: &'a dyn ClientStore,
    /// The store under test.
    pub requests: &'a dyn DeviceAuthorizationStore,
}

impl std::fmt::Debug for DeviceAuthorizationStorePorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceAuthorizationStorePorts")
            .finish_non_exhaustive()
    }
}

fn moment() -> Timestamp {
    Timestamp::UNIX_EPOCH + Duration::days(20_000)
}

async fn a_client(ports: DeviceAuthorizationStorePorts<'_>, tenant: &TenantContext) -> Client {
    let application = Application::create(
        ApplicationSettings {
            name: "Films".to_owned(),
            first_party: true,
        },
        moment(),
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
        moment(),
        &DistinctRandom,
        &FakeDigest,
    )
    .expect("client")
    .0;
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .applications
        .insert(uow.as_mut(), &application)
        .await
        .expect("application");
    ports
        .clients
        .insert(uow.as_mut(), &client)
        .await
        .expect("client");
    uow.commit().await.expect("commit");
    client
}

fn received(client: &Client, code: &UserCode, at: Timestamp) -> DeviceAuthorization {
    DeviceAuthorization::receive(
        NewDeviceAuthorization {
            client_id: client.id(),
            scopes: vec!["openid".to_owned(), "offline_access".to_owned()],
            audiences: vec!["https://films.example.com".to_owned()],
            authorization_details: super::authorization_details::a_payment(),
        },
        code,
        at,
        &DistinctRandom,
        &FakeDigest,
    )
    .0
}

async fn store(
    ports: DeviceAuthorizationStorePorts<'_>,
    tenant: &TenantContext,
    request: &DeviceAuthorization,
) -> Result<(), DomainError> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports.requests.insert(uow.as_mut(), request).await?;
    uow.commit().await.expect("commit");
    Ok(())
}

async fn update(
    ports: DeviceAuthorizationStorePorts<'_>,
    tenant: &TenantContext,
    request: &DeviceAuthorization,
) {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .requests
        .update(uow.as_mut(), request)
        .await
        .expect("update");
    uow.commit().await.expect("commit");
}

async fn by_device_code(
    ports: DeviceAuthorizationStorePorts<'_>,
    tenant: &TenantContext,
    hash: &DeviceCodeHash,
) -> Option<DeviceAuthorization> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .requests
        .find_for_update(uow.as_mut(), hash)
        .await
        .expect("find")
}

async fn by_user_code(
    ports: DeviceAuthorizationStorePorts<'_>,
    tenant: &TenantContext,
    code: &UserCode,
    now: Timestamp,
) -> Option<DeviceAuthorization> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .requests
        .waiting_for_update(uow.as_mut(), &code.hash(&FakeDigest), now)
        .await
        .expect("find")
}

fn person() -> SignedInPerson {
    SignedInPerson {
        user_id: UserId::generate(),
        session_id: SessionId::generate(),
        signed_in_at: moment(),
        methods: vec!["pwd".to_owned(), "otp".to_owned()],
        acr: Some("multi_factor".to_owned()),
    }
}

/// Runs every rule a store of device authorization requests must obey.
/// Each case uses tenants of its own, so runs can share one database.
///
/// # Panics
///
/// Panics when an implementation breaks a rule.
pub async fn run_device_authorization_contract(ports: DeviceAuthorizationStorePorts<'_>) {
    a_request_reads_back_by_either_code(ports).await;
    every_state_reads_back_and_only_a_waiting_one_by_its_user_code(ports).await;
    a_request_is_found_only_in_its_tenant(ports).await;
    a_user_code_is_unique_in_its_tenant(ports).await;
    a_request_is_found_only_at_the_address_it_was_made_at(ports).await;
}

/// A request made at the tenant's host is unknown by either code at the
/// installation's address and at another host.
async fn a_request_is_found_only_at_the_address_it_was_made_at(
    ports: DeviceAuthorizationStorePorts<'_>,
) {
    let installation = TenantContext::assume(TenantId::generate());
    let host = installation
        .clone()
        .at_host(Some("login.example.com".to_owned()));
    let client = a_client(ports, &installation).await;
    let code = UserCode::draw(&DistinctRandom);
    let request = received(&client, &code, moment());
    store(ports, &host, &request).await.expect("stored");
    for elsewhere in [
        installation.clone(),
        installation
            .clone()
            .at_host(Some("id.example.com".to_owned())),
    ] {
        assert_eq!(
            by_device_code(ports, &elsewhere, &request.snapshot().device_code_hash).await,
            None,
            "not by its device code"
        );
        assert_eq!(
            by_user_code(ports, &elsewhere, &code, moment()).await,
            None,
            "nor by its user code"
        );
    }
    assert_eq!(
        by_device_code(ports, &host, &request.snapshot().device_code_hash).await,
        Some(request.clone())
    );
    assert_eq!(
        by_user_code(ports, &host, &code, moment()).await,
        Some(request)
    );
}

async fn a_request_reads_back_by_either_code(ports: DeviceAuthorizationStorePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let client = a_client(ports, &tenant).await;
    let code = UserCode::draw(&DistinctRandom);
    let request = received(&client, &code, moment());
    store(ports, &tenant, &request).await.expect("stored");
    assert_eq!(
        by_device_code(ports, &tenant, &request.snapshot().device_code_hash).await,
        Some(request.clone()),
        "found by the hash of its device code"
    );
    assert_eq!(
        by_user_code(ports, &tenant, &code, moment()).await,
        Some(request.clone()),
        "found by its user code while it waits"
    );
    assert_eq!(
        by_device_code(ports, &tenant, &DeviceCodeHash::from_stored([9; 32])).await,
        None,
        "another hash finds nothing"
    );
    assert_eq!(
        by_user_code(ports, &tenant, &UserCode::draw(&DistinctRandom), moment()).await,
        None,
        "another user code finds nothing"
    );
    assert_eq!(
        by_user_code(ports, &tenant, &code, moment() + Duration::seconds(600)).await,
        None,
        "an expired request is not found by its user code"
    );
}

async fn every_state_reads_back_and_only_a_waiting_one_by_its_user_code(
    ports: DeviceAuthorizationStorePorts<'_>,
) {
    let tenant = TenantContext::assume(TenantId::generate());
    let client = a_client(ports, &tenant).await;

    // Polled too fast: the interval and the poll are kept.
    let code = UserCode::draw(&DistinctRandom);
    let mut polled = received(&client, &code, moment());
    store(ports, &tenant, &polled).await.expect("stored");
    polled.poll(client.id(), moment());
    polled.poll(client.id(), moment() + Duration::seconds(1));
    update(ports, &tenant, &polled).await;
    let read = by_device_code(ports, &tenant, &polled.snapshot().device_code_hash).await;
    assert_eq!(read, Some(polled.clone()));
    assert_eq!(polled.snapshot().interval, Duration::seconds(10));
    assert_eq!(
        by_user_code(ports, &tenant, &code, moment()).await,
        Some(polled),
        "still waiting"
    );

    // Denied: its user code names nothing.
    let code = UserCode::draw(&DistinctRandom);
    let mut denied = received(&client, &code, moment());
    store(ports, &tenant, &denied).await.expect("stored");
    denied.deny(UserId::generate(), moment()).expect("denied");
    update(ports, &tenant, &denied).await;
    assert_eq!(
        by_device_code(ports, &tenant, &denied.snapshot().device_code_hash).await,
        Some(denied.clone())
    );
    assert_eq!(by_user_code(ports, &tenant, &code, moment()).await, None);

    // Approved with the sign-in, then redeemed with its grant.
    let code = UserCode::draw(&DistinctRandom);
    let mut approved = received(&client, &code, moment());
    store(ports, &tenant, &approved).await.expect("stored");
    approved.approve(&person(), moment()).expect("approved");
    update(ports, &tenant, &approved).await;
    assert_eq!(
        by_device_code(ports, &tenant, &approved.snapshot().device_code_hash).await,
        Some(approved.clone())
    );
    assert_eq!(by_user_code(ports, &tenant, &code, moment()).await, None);
    let grant = approved.redeem(moment()).expect("redeemed");
    update(ports, &tenant, &approved).await;
    let read = by_device_code(ports, &tenant, &approved.snapshot().device_code_hash)
        .await
        .expect("redeemed request");
    assert_eq!(read.status(), DeviceAuthorizationStatus::Redeemed);
    assert_eq!(read.snapshot().grant_id, Some(grant.id));
    assert_eq!(read, approved);
}

async fn a_request_is_found_only_in_its_tenant(ports: DeviceAuthorizationStorePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let client = a_client(ports, &tenant).await;
    let code = UserCode::draw(&DistinctRandom);
    let request = received(&client, &code, moment());
    store(ports, &tenant, &request).await.expect("stored");
    assert_eq!(
        by_device_code(ports, &elsewhere, &request.snapshot().device_code_hash).await,
        None,
        "another tenant does not find it by its device code"
    );
    assert_eq!(
        by_user_code(ports, &elsewhere, &code, moment()).await,
        None,
        "nor by its user code"
    );
}

async fn a_user_code_is_unique_in_its_tenant(ports: DeviceAuthorizationStorePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let client = a_client(ports, &tenant).await;
    let other_client = a_client(ports, &elsewhere).await;
    let code = UserCode::draw(&DistinctRandom);
    store(ports, &tenant, &received(&client, &code, moment()))
        .await
        .expect("stored");
    let again = received(&client, &code, moment());
    assert_eq!(
        store(ports, &tenant, &again)
            .await
            .expect_err("taken")
            .code(),
        "oauth.user_code_taken"
    );
    assert_eq!(
        by_device_code(ports, &tenant, &again.snapshot().device_code_hash).await,
        None,
        "nothing of the refused request is kept"
    );
    // Another tenant holds the same code apart.
    store(ports, &elsewhere, &received(&other_client, &code, moment()))
        .await
        .expect("another tenant's");
}
