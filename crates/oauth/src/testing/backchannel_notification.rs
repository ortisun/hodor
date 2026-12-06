//! Notifications of ping and push kept in memory, and the contract every
//! store of them passes, with what a store of requests keeps for them.

use super::{InMemoryClients, lock};
use crate::api::{
    Application, ApplicationSettings, ApplicationStore, BackchannelDeliveryMode,
    BackchannelNotification, BackchannelNotificationId, BackchannelNotificationStore,
    BackchannelRequest, BackchannelRequestId, BackchannelRequestStore, Client, ClientId,
    ClientSecret, ClientSettings, ClientStore, ClientType, DueBackchannelNotifications, GrantType,
    LogoutRetryPolicy, NewBackchannelRequest, NotificationSecrets, NotificationStatus,
};
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::{
    DomainError, SealedSecret, TenantContext, TenantId, Timestamp, UnitOfWork, UnitOfWorkFactory,
    UserId,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use time::Duration;

type NotificationRows = BTreeMap<(TenantId, BackchannelNotificationId), BackchannelNotification>;

/// Notifications kept in memory, across tenants. They know the clients
/// they are stored against, as the database knows its references.
#[derive(Debug, Clone)]
pub struct InMemoryBackchannelNotifications {
    clients: InMemoryClients,
    rows: Arc<Mutex<NotificationRows>>,
}

impl InMemoryBackchannelNotifications {
    /// Notifications to the clients in `clients`.
    #[must_use]
    pub fn new(clients: &InMemoryClients) -> Self {
        Self {
            clients: clients.clone(),
            rows: Arc::default(),
        }
    }

    /// Every notification of `tenant`, for tests that look behind the use
    /// cases.
    #[must_use]
    pub fn all(&self, tenant: TenantId) -> Vec<BackchannelNotification> {
        lock(&self.rows)
            .iter()
            .filter(|((owner, _), _)| *owner == tenant)
            .map(|(_, notification)| notification.clone())
            .collect()
    }

    fn read(
        &self,
        uow: &dyn UnitOfWork,
        id: BackchannelNotificationId,
    ) -> Option<BackchannelNotification> {
        lock(&self.rows)
            .get(&(uow.tenant().tenant_id(), id))
            .cloned()
    }
}

#[async_trait::async_trait]
impl BackchannelNotificationStore for InMemoryBackchannelNotifications {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        notification: &BackchannelNotification,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = notification.snapshot();
        if !self.clients.exists(tenant, state.client_id) {
            return Err(DomainError::not_found(
                "oauth.client_not_found",
                "there is no such client",
            ));
        }
        let mut rows = lock(&self.rows);
        let taken = rows.iter().any(|((owner, _), kept)| {
            *owner == tenant && kept.snapshot().request_id == state.request_id
        });
        if taken {
            return Ok(false);
        }
        rows.insert((tenant, notification.id()), notification.clone());
        Ok(true)
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: BackchannelNotificationId,
    ) -> Result<Option<BackchannelNotification>, DomainError> {
        Ok(self.read(uow, id))
    }

    async fn of_request(
        &self,
        uow: &mut dyn UnitOfWork,
        request: BackchannelRequestId,
    ) -> Result<Option<BackchannelNotification>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(lock(&self.rows)
            .iter()
            .find(|((owner, _), kept)| *owner == tenant && kept.snapshot().request_id == request)
            .map(|(_, notification)| notification.clone()))
    }

    async fn take(
        &self,
        uow: &mut dyn UnitOfWork,
        id: BackchannelNotificationId,
    ) -> Result<Option<BackchannelNotification>, DomainError> {
        Ok(self.read(uow, id))
    }

    async fn lock(
        &self,
        uow: &mut dyn UnitOfWork,
        id: BackchannelNotificationId,
    ) -> Result<Option<BackchannelNotification>, DomainError> {
        Ok(self.read(uow, id))
    }

    async fn hold_client(
        &self,
        uow: &mut dyn UnitOfWork,
        client: ClientId,
    ) -> Result<bool, DomainError> {
        Ok(self.clients.exists(uow.tenant().tenant_id(), client))
    }

    async fn leased(
        &self,
        uow: &mut dyn UnitOfWork,
        client: ClientId,
        now: Timestamp,
    ) -> Result<u32, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let count = lock(&self.rows)
            .iter()
            .filter(|((owner, _), notification)| {
                *owner == tenant
                    && notification.snapshot().client_id == client
                    && notification.is_leased(now)
            })
            .count();
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        notification: &BackchannelNotification,
    ) -> Result<(), DomainError> {
        let key = (uow.tenant().tenant_id(), notification.id());
        let mut rows = lock(&self.rows);
        let Some(kept) = rows.get_mut(&key) else {
            return Err(DomainError::not_found(
                "oauth.backchannel_notification_not_found",
                "there is no such notification",
            ));
        };
        *kept = notification.clone();
        Ok(())
    }
}

#[async_trait::async_trait]
impl DueBackchannelNotifications for InMemoryBackchannelNotifications {
    async fn due(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> Result<Vec<(TenantContext, BackchannelNotificationId)>, DomainError> {
        let mut due: Vec<(Timestamp, BackchannelNotificationId, TenantId)> = lock(&self.rows)
            .iter()
            .filter(|(_, notification)| notification.is_due(now))
            .map(|((tenant, id), notification)| {
                (notification.snapshot().next_attempt_at, *id, *tenant)
            })
            .collect();
        due.sort();
        Ok(due
            .into_iter()
            .take(limit as usize)
            .map(|(_, id, tenant)| (TenantContext::assume(tenant), id))
            .collect())
    }
}

/// The ports of the store of notifications contract.
#[derive(Clone, Copy)]
pub struct BackchannelNotificationStorePorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// Where the applications of the clients are stored.
    pub applications: &'a dyn ApplicationStore,
    /// Where the clients are stored.
    pub clients: &'a dyn ClientStore,
    /// Where the requests are stored, with what they keep for their
    /// notification.
    pub requests: &'a dyn BackchannelRequestStore,
    /// The store under test.
    pub notifications: &'a dyn BackchannelNotificationStore,
    /// The search for due notifications under test.
    pub due: &'a dyn DueBackchannelNotifications,
}

impl std::fmt::Debug for BackchannelNotificationStorePorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackchannelNotificationStorePorts")
            .finish_non_exhaustive()
    }
}

/// A moment whole to the microsecond, as PostgreSQL keeps it.
fn moment() -> Timestamp {
    Timestamp::UNIX_EPOCH + Duration::days(20_000)
}

fn tenant() -> TenantContext {
    TenantContext::assume(TenantId::generate())
}

async fn a_client(
    ports: BackchannelNotificationStorePorts<'_>,
    tenant: &TenantContext,
    mode: BackchannelDeliveryMode,
) -> Client {
    let application = Application::create(
        ApplicationSettings {
            name: "Call centre".to_owned(),
            first_party: true,
        },
        moment(),
    )
    .expect("application");
    let mut settings = ClientSettings::new(
        "Call centre",
        ClientType::Confidential,
        vec![GrantType::Ciba],
        Vec::new(),
    );
    settings.backchannel_delivery_mode = Some(mode);
    settings.backchannel_notification_endpoint =
        Some("https://desk.example.com/ciba/notify".to_owned());
    let client = Client::create(
        application.id(),
        ClientType::Confidential,
        settings,
        ClientSecret::DEFAULT_LIFETIME,
        moment(),
        &super::DistinctRandom,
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

/// A request of `client`, answered, kept with its sealed values.
async fn an_answered_request(
    ports: BackchannelNotificationStorePorts<'_>,
    tenant: &TenantContext,
    client: &Client,
) -> BackchannelRequest {
    let user = UserId::generate();
    let mode = client
        .snapshot()
        .settings
        .backchannel_delivery_mode
        .expect("a mode");
    let mut request = BackchannelRequest::receive(
        NewBackchannelRequest {
            client_id: client.id(),
            user_id: user,
            scopes: vec!["openid".to_owned()],
            audiences: Vec::new(),
            authorization_details: crate::api::AuthorizationDetails::none(),
            acr_values: None,
            binding_message: None,
            lifetime: Duration::seconds(120),
            interval: Duration::seconds(5),
            delivery_mode: mode,
        },
        moment(),
        &super::DistinctRandom,
        &FakeDigest,
    )
    .0;
    request
        .keep_for_notification(NotificationSecrets {
            token: SealedSecret::from_stored(vec![1, 2, 3, 4]),
            auth_req_id: SealedSecret::from_stored(vec![5, 6, 7, 8]),
        })
        .expect("a mode that notifies");
    // Stored as the endpoint stores it, then answered as the person does.
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .requests
        .insert(uow.as_mut(), &request)
        .await
        .expect("request");
    request
        .deny(
            user,
            crate::domain::backchannel_authentication::AnswerChannel::AccountPage,
            moment(),
        )
        .expect("denied");
    ports
        .requests
        .update(uow.as_mut(), &request)
        .await
        .expect("answered");
    uow.commit().await.expect("commit");
    request
}

async fn read_request(
    ports: BackchannelNotificationStorePorts<'_>,
    tenant: &TenantContext,
    id: BackchannelRequestId,
) -> Option<BackchannelRequest> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .requests
        .get_for_update(uow.as_mut(), id)
        .await
        .expect("get")
}

async fn insert(
    ports: BackchannelNotificationStorePorts<'_>,
    tenant: &TenantContext,
    notification: &BackchannelNotification,
) -> Result<bool, DomainError> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    let stored = ports
        .notifications
        .insert(uow.as_mut(), notification)
        .await?;
    uow.commit().await.expect("commit");
    Ok(stored)
}

async fn update(
    ports: BackchannelNotificationStorePorts<'_>,
    tenant: &TenantContext,
    notification: &BackchannelNotification,
) {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .notifications
        .update(uow.as_mut(), notification)
        .await
        .expect("update");
    uow.commit().await.expect("commit");
}

async fn read(
    ports: BackchannelNotificationStorePorts<'_>,
    tenant: &TenantContext,
    id: BackchannelNotificationId,
) -> Option<BackchannelNotification> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .notifications
        .get(uow.as_mut(), id)
        .await
        .expect("get")
}

fn notification_of(request: &BackchannelRequest, at: Timestamp) -> BackchannelNotification {
    let state = request.snapshot();
    BackchannelNotification::make(state.id, state.client_id, state.delivery_mode, at)
        .expect("a mode that notifies")
}

/// Runs every rule a store of notifications, and a store of requests for
/// what it keeps for them, must obey. Each case uses tenants of its own,
/// so runs can share one database.
///
/// # Panics
///
/// Panics when an implementation breaks a rule.
pub async fn run_backchannel_notification_contract(ports: BackchannelNotificationStorePorts<'_>) {
    a_request_keeps_its_mode_and_sealed_values_until_they_are_erased(ports).await;
    a_notification_is_stored_whole_once_per_request(ports).await;
    a_notification_is_found_only_in_its_tenant(ports).await;
    what_an_attempt_did_is_stored_and_leases_are_counted(ports).await;
    due_notifications_are_found_across_tenants_longest_waiting_first(ports).await;
}

async fn a_request_keeps_its_mode_and_sealed_values_until_they_are_erased(
    ports: BackchannelNotificationStorePorts<'_>,
) {
    let tenant = tenant();
    for mode in [BackchannelDeliveryMode::Ping, BackchannelDeliveryMode::Push] {
        let client = a_client(ports, &tenant, mode).await;
        let mut request = an_answered_request(ports, &tenant, &client).await;
        let read = read_request(ports, &tenant, request.id())
            .await
            .expect("kept");
        assert_eq!(read, request, "read back whole");
        assert_eq!(read.delivery_mode(), mode);
        assert!(read.notification_secrets().is_some());

        request.forget_notification();
        let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
        ports
            .requests
            .update(uow.as_mut(), &request)
            .await
            .expect("update");
        uow.commit().await.expect("commit");
        let read = read_request(ports, &tenant, request.id())
            .await
            .expect("kept");
        assert_eq!(read.notification_secrets(), None, "erased");
        assert_eq!(read, request);
    }
}

async fn a_notification_is_stored_whole_once_per_request(
    ports: BackchannelNotificationStorePorts<'_>,
) {
    let tenant = tenant();
    let client = a_client(ports, &tenant, BackchannelDeliveryMode::Push).await;
    let request = an_answered_request(ports, &tenant, &client).await;
    let notification = notification_of(&request, moment());
    assert!(insert(ports, &tenant, &notification).await.expect("stored"));
    assert_eq!(
        read(ports, &tenant, notification.id()).await,
        Some(notification.clone())
    );
    assert!(
        !insert(ports, &tenant, &notification_of(&request, moment()))
            .await
            .expect("not stored twice"),
        "one notification per request"
    );
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    assert_eq!(
        ports
            .notifications
            .of_request(uow.as_mut(), request.id())
            .await
            .expect("of request"),
        Some(notification)
    );
}

async fn a_notification_is_found_only_in_its_tenant(ports: BackchannelNotificationStorePorts<'_>) {
    let (tenant, elsewhere) = (tenant(), tenant());
    let client = a_client(ports, &tenant, BackchannelDeliveryMode::Ping).await;
    let request = an_answered_request(ports, &tenant, &client).await;
    let notification = notification_of(&request, moment());
    insert(ports, &tenant, &notification).await.expect("stored");
    assert_eq!(read(ports, &elsewhere, notification.id()).await, None);
    let mut uow = ports.units_of_work.begin(&elsewhere).await.expect("begin");
    assert!(
        !ports
            .notifications
            .hold_client(uow.as_mut(), client.id())
            .await
            .expect("hold"),
        "another tenant's client is not found"
    );
    drop(uow);
    // A notification naming a client the tenant does not have is refused.
    let stranger = notification_of(&request, moment());
    assert!(insert(ports, &elsewhere, &stranger).await.is_err());
}

async fn what_an_attempt_did_is_stored_and_leases_are_counted(
    ports: BackchannelNotificationStorePorts<'_>,
) {
    let tenant = tenant();
    let client = a_client(ports, &tenant, BackchannelDeliveryMode::Ping).await;
    let at = |seconds: i64| moment() + Duration::seconds(seconds);
    let mut made: Vec<BackchannelNotification> = Vec::new();
    for _ in 0..3 {
        let request = an_answered_request(ports, &tenant, &client).await;
        let notification = notification_of(&request, at(0));
        insert(ports, &tenant, &notification).await.expect("stored");
        made.push(notification);
    }
    made[0].lease(at(0), at(70)).expect("due");
    update(ports, &tenant, &made[0]).await;
    made[1].lease(at(0), at(70)).expect("due");
    made[1].record_failure(
        at(5),
        Some(503),
        "the client answered 503",
        &LogoutRetryPolicy::DEFAULT,
    );
    update(ports, &tenant, &made[1]).await;
    made[2].lease(at(0), at(10)).expect("due");
    made[2].record_success(at(6), 204);
    update(ports, &tenant, &made[2]).await;

    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    assert!(
        ports
            .notifications
            .hold_client(uow.as_mut(), client.id())
            .await
            .expect("hold")
    );
    assert_eq!(
        ports
            .notifications
            .leased(uow.as_mut(), client.id(), at(30))
            .await
            .expect("leased"),
        1
    );
    assert_eq!(
        ports
            .notifications
            .leased(uow.as_mut(), client.id(), at(70))
            .await
            .expect("leased"),
        0,
        "a lease that ran out counts no more"
    );
    drop(uow);
    for notification in &made {
        assert_eq!(
            read(ports, &tenant, notification.id()).await.as_ref(),
            Some(notification)
        );
    }
    let failed = read(ports, &tenant, made[1].id()).await.expect("kept");
    assert_eq!(failed.snapshot().last_response_status, Some(503));
    assert_eq!(failed.snapshot().attempts, 1);
    assert_eq!(failed.status(), NotificationStatus::Pending);
    let delivered = read(ports, &tenant, made[2].id()).await.expect("kept");
    assert_eq!(delivered.status(), NotificationStatus::Delivered);
    assert_eq!(delivered.snapshot().finished_at, Some(at(6)));
}

async fn due_notifications_are_found_across_tenants_longest_waiting_first(
    ports: BackchannelNotificationStorePorts<'_>,
) {
    // Far from every other case's moments, so that only these are due.
    let base = moment() - Duration::days(3_650);
    let (first, second) = (tenant(), tenant());
    let a = a_client(ports, &first, BackchannelDeliveryMode::Ping).await;
    let b = a_client(ports, &second, BackchannelDeliveryMode::Push).await;
    let mut made = Vec::new();
    for (tenant, client, at) in [
        (&first, &a, base),
        (&second, &b, base + Duration::seconds(5)),
        (&first, &a, base),
        (&second, &b, base),
    ] {
        let request = an_answered_request(ports, tenant, client).await;
        let notification = notification_of(&request, at);
        insert(ports, tenant, &notification).await.expect("stored");
        made.push(notification);
    }
    let [oldest, newer, mut leased, mut set_aside] =
        <[BackchannelNotification; 4]>::try_from(made).expect("four");
    leased
        .lease(base, base + Duration::seconds(60))
        .expect("due");
    update(ports, &first, &leased).await;
    set_aside.set_aside(base, "the request has expired");
    update(ports, &second, &set_aside).await;

    let now = base + Duration::seconds(10);
    let mut expected = vec![(first.clone(), oldest.id()), (second.clone(), newer.id())];
    assert_eq!(ports.due.due(now, 100).await.expect("due"), expected);
    expected.truncate(1);
    assert_eq!(ports.due.due(now, 1).await.expect("due"), expected);
    assert!(
        ports
            .due
            .due(base + Duration::seconds(60), 100)
            .await
            .expect("due")
            .contains(&(first.clone(), leased.id()))
    );
}
