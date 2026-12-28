//! Backchannel authentication requests kept in memory, persons a hint
//! names, and the contract every store of requests passes.

use super::{DistinctRandom, lock};
use crate::api::{
    AnswerChannel, Application, ApplicationSettings, ApplicationStore, Approval, AuthRequestHash,
    BackchannelDeliveryMode, BackchannelRequest, BackchannelRequestId, BackchannelRequestStore,
    BackchannelStatus, Client, ClientId, ClientSecret, ClientSettings, ClientStore, ClientType,
    GrantType, HintedPersons, NewBackchannelRequest, SignedInPerson, WaitingCount,
};
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::tenant::testing::RowHosts;
use hodor_kernel::{
    DomainError, TenantContext, TenantId, Timestamp, UnitOfWork, UnitOfWorkFactory, UserId,
};
use hodor_session::api::{Assurance, SessionId};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use time::Duration;

type RequestRows = BTreeMap<(TenantId, BackchannelRequestId), BackchannelRequest>;

/// Requests kept in memory. Locks are not kept: a unit of work in memory
/// holds nothing.
#[derive(Debug, Clone, Default)]
pub struct InMemoryBackchannelRequests {
    rows: Arc<Mutex<RequestRows>>,
    /// The host each request was received at.
    hosts: RowHosts<(TenantId, BackchannelRequestId)>,
}

impl InMemoryBackchannelRequests {
    /// How many requests are kept, in every tenant.
    #[must_use]
    pub fn len(&self) -> usize {
        lock(&self.rows).len()
    }

    /// Whether none is kept.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Every request kept, in every tenant.
    #[must_use]
    pub fn all(&self) -> Vec<BackchannelRequest> {
        lock(&self.rows).values().cloned().collect()
    }
}

#[async_trait::async_trait]
impl BackchannelRequestStore for InMemoryBackchannelRequests {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        request: &BackchannelRequest,
    ) -> Result<(), DomainError> {
        lock(&self.rows).insert((uow.tenant().tenant_id(), request.id()), request.clone());
        self.hosts
            .record((uow.tenant().tenant_id(), request.id()), uow.tenant());
        Ok(())
    }

    async fn find_for_update(
        &self,
        uow: &mut dyn UnitOfWork,
        hash: &AuthRequestHash,
    ) -> Result<Option<BackchannelRequest>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(lock(&self.rows)
            .iter()
            .find(|((owner, id), request)| {
                *owner == tenant
                    && request.snapshot().hash == *hash
                    && self.hosts.same(&(*owner, *id), uow.tenant())
            })
            .map(|(_, request)| request.clone()))
    }

    async fn get_for_update(
        &self,
        uow: &mut dyn UnitOfWork,
        id: BackchannelRequestId,
    ) -> Result<Option<BackchannelRequest>, DomainError> {
        Ok(lock(&self.rows)
            .get(&(uow.tenant().tenant_id(), id))
            .cloned())
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        request: &BackchannelRequest,
    ) -> Result<(), DomainError> {
        let key = (uow.tenant().tenant_id(), request.id());
        let mut rows = lock(&self.rows);
        if let Some(stored) = rows.get_mut(&key) {
            *stored = request.clone();
        }
        Ok(())
    }

    async fn waiting_for(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
        now: Timestamp,
    ) -> Result<Vec<BackchannelRequest>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut waiting: Vec<BackchannelRequest> = lock(&self.rows)
            .iter()
            .filter(|((owner, _), request)| {
                *owner == tenant
                    && request.snapshot().user_id == user
                    && request.status() == BackchannelStatus::Pending
                    && !request.has_expired(now)
            })
            .map(|(_, request)| request.clone())
            .collect();
        waiting.sort_by_key(|request| std::cmp::Reverse(request.snapshot().received_at));
        Ok(waiting)
    }

    async fn count_waiting(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
        client: ClientId,
        now: Timestamp,
    ) -> Result<WaitingCount, DomainError> {
        let waiting = self.waiting_for(uow, user, now).await?;
        Ok(WaitingCount {
            of_client: waiting
                .iter()
                .filter(|request| request.snapshot().client_id == client)
                .count(),
            in_all: waiting.len(),
        })
    }
}

/// Persons a hint names, by their identifier, in every tenant: those added
/// may sign in, and no other.
#[derive(Debug, Clone, Default)]
pub struct HintedPersonsOf {
    persons: Arc<Mutex<BTreeMap<(TenantId, String), UserId>>>,
}

impl HintedPersonsOf {
    /// `identifier` names `user`, a person of `tenant` who may sign in.
    pub fn add(&self, tenant: TenantId, identifier: &str, user: UserId) {
        lock(&self.persons).insert((tenant, identifier.to_lowercase()), user);
    }
}

#[async_trait::async_trait]
impl HintedPersons for HintedPersonsOf {
    async fn person_named(
        &self,
        tenant: &TenantContext,
        identifier: &str,
    ) -> Result<Option<UserId>, DomainError> {
        Ok(lock(&self.persons)
            .get(&(tenant.tenant_id(), identifier.to_lowercase()))
            .copied())
    }
}

/// The ports of the store of requests contract.
#[derive(Clone, Copy)]
pub struct BackchannelRequestStorePorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// Where the applications of the clients are stored.
    pub applications: &'a dyn ApplicationStore,
    /// Where the clients the requests reference are stored.
    pub clients: &'a dyn ClientStore,
    /// The store under test.
    pub requests: &'a dyn BackchannelRequestStore,
}

impl std::fmt::Debug for BackchannelRequestStorePorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackchannelRequestStorePorts")
            .finish_non_exhaustive()
    }
}

fn moment() -> Timestamp {
    Timestamp::UNIX_EPOCH + Duration::days(20_000)
}

async fn a_client(ports: BackchannelRequestStorePorts<'_>, tenant: &TenantContext) -> Client {
    let application = Application::create(
        ApplicationSettings {
            name: "Call centre".to_owned(),
            first_party: true,
        },
        moment(),
    )
    .expect("application");
    let client = Client::create(
        application.id(),
        ClientType::Confidential,
        ClientSettings::new(
            "Call centre",
            ClientType::Confidential,
            vec![GrantType::Ciba, GrantType::RefreshToken],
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

fn received(client: &Client, user: UserId, at: Timestamp) -> BackchannelRequest {
    BackchannelRequest::receive(
        NewBackchannelRequest {
            client_id: client.id(),
            user_id: user,
            scopes: vec!["openid".to_owned(), "email".to_owned()],
            audiences: vec!["https://api.payroll.example.com".to_owned()],
            authorization_details: super::authorization_details::a_payment(),
            acr_values: Some("multi_factor".to_owned()),
            binding_message: Some("Order 4711".to_owned()),
            lifetime: Duration::seconds(120),
            interval: Duration::seconds(5),
            delivery_mode: BackchannelDeliveryMode::Poll,
        },
        at,
        &DistinctRandom,
        &FakeDigest,
    )
    .0
}

async fn store(
    ports: BackchannelRequestStorePorts<'_>,
    tenant: &TenantContext,
    request: &BackchannelRequest,
) {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .requests
        .insert(uow.as_mut(), request)
        .await
        .expect("insert");
    uow.commit().await.expect("commit");
}

async fn update(
    ports: BackchannelRequestStorePorts<'_>,
    tenant: &TenantContext,
    request: &BackchannelRequest,
) {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .requests
        .update(uow.as_mut(), request)
        .await
        .expect("update");
    uow.commit().await.expect("commit");
}

async fn by_hash(
    ports: BackchannelRequestStorePorts<'_>,
    tenant: &TenantContext,
    hash: &AuthRequestHash,
) -> Option<BackchannelRequest> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .requests
        .find_for_update(uow.as_mut(), hash)
        .await
        .expect("find")
}

async fn by_id(
    ports: BackchannelRequestStorePorts<'_>,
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

async fn waiting(
    ports: BackchannelRequestStorePorts<'_>,
    tenant: &TenantContext,
    user: UserId,
    now: Timestamp,
) -> Vec<BackchannelRequestId> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .requests
        .waiting_for(uow.as_mut(), user, now)
        .await
        .expect("waiting")
        .iter()
        .map(BackchannelRequest::id)
        .collect()
}

/// Runs every rule a store of backchannel authentication requests must
/// obey. Each case uses tenants of its own, so runs can share one database.
///
/// # Panics
///
/// Panics when an implementation breaks a rule.
pub async fn run_backchannel_request_contract(ports: BackchannelRequestStorePorts<'_>) {
    a_request_reads_back_as_it_was_stored(ports).await;
    every_state_reads_back(ports).await;
    a_request_is_found_only_in_its_tenant(ports).await;
    the_requests_waiting_for_a_person(ports).await;
    the_requests_waiting_are_counted_per_client_and_in_all(ports).await;
    a_request_is_found_by_its_hash_only_at_the_address_it_was_made_at(ports).await;
}

/// A request made at the tenant's host is unknown by its hash at the
/// installation's address and at another host; the person's pages and the
/// worker still find it by its identifier, wherever they are.
async fn a_request_is_found_by_its_hash_only_at_the_address_it_was_made_at(
    ports: BackchannelRequestStorePorts<'_>,
) {
    let installation = TenantContext::assume(TenantId::generate());
    let host = installation
        .clone()
        .at_host(Some("login.example.com".to_owned()));
    let client = a_client(ports, &installation).await;
    let request = received(&client, UserId::generate(), moment());
    store(ports, &host, &request).await;
    for elsewhere in [
        installation.clone(),
        installation
            .clone()
            .at_host(Some("id.example.com".to_owned())),
    ] {
        assert_eq!(
            by_hash(ports, &elsewhere, &request.snapshot().hash).await,
            None,
            "not by its hash"
        );
    }
    assert_eq!(
        by_hash(ports, &host, &request.snapshot().hash).await,
        Some(request.clone())
    );
    assert_eq!(
        by_id(ports, &installation, request.id()).await,
        Some(request)
    );
}

async fn counted(
    ports: BackchannelRequestStorePorts<'_>,
    tenant: &TenantContext,
    user: UserId,
    client: &Client,
    now: Timestamp,
) -> WaitingCount {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .requests
        .count_waiting(uow.as_mut(), user, client.id(), now)
        .await
        .expect("count")
}

async fn the_requests_waiting_are_counted_per_client_and_in_all(
    ports: BackchannelRequestStorePorts<'_>,
) {
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let first = a_client(ports, &tenant).await;
    let second = a_client(ports, &tenant).await;
    let user = UserId::generate();
    let now = moment() + Duration::seconds(60);
    assert_eq!(
        counted(ports, &tenant, user, &first, now).await,
        WaitingCount::default()
    );
    let mut denied = received(&first, user, moment());
    for request in [
        &received(&first, user, moment()),
        &received(&first, user, moment() + Duration::seconds(30)),
        &received(&second, user, moment()),
        &received(&first, UserId::generate(), moment()),
        &denied,
    ] {
        store(ports, &tenant, request).await;
    }
    denied
        .deny(user, AnswerChannel::DeviceService, moment())
        .expect("denied");
    update(ports, &tenant, &denied).await;
    assert_eq!(
        counted(ports, &tenant, user, &first, now).await,
        WaitingCount {
            of_client: 2,
            in_all: 3
        },
        "pending and not expired: not the denied one, nor another person's"
    );
    assert_eq!(
        counted(ports, &tenant, user, &second, now).await,
        WaitingCount {
            of_client: 1,
            in_all: 3
        }
    );
    assert_eq!(
        counted(
            ports,
            &tenant,
            user,
            &first,
            moment() + Duration::seconds(130)
        )
        .await,
        WaitingCount {
            of_client: 1,
            in_all: 1
        },
        "the older ones expired"
    );
    assert_eq!(
        counted(ports, &elsewhere, user, &first, now).await,
        WaitingCount::default(),
        "another tenant counts none"
    );
}

async fn a_request_reads_back_as_it_was_stored(ports: BackchannelRequestStorePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let client = a_client(ports, &tenant).await;
    let request = received(&client, UserId::generate(), moment());
    store(ports, &tenant, &request).await;
    assert_eq!(
        by_hash(ports, &tenant, &request.snapshot().hash).await,
        Some(request.clone()),
        "found by the hash of its identifier"
    );
    assert_eq!(
        by_id(ports, &tenant, request.id()).await,
        Some(request.clone()),
        "found by its identifier"
    );
    assert_eq!(
        by_hash(ports, &tenant, &AuthRequestHash::from_stored([9; 32])).await,
        None,
        "another hash finds nothing"
    );
    assert_eq!(
        by_id(ports, &tenant, BackchannelRequestId::generate()).await,
        None
    );
}

async fn every_state_reads_back(ports: BackchannelRequestStorePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let client = a_client(ports, &tenant).await;
    let user = UserId::generate();

    // Polled too fast: the interval and the poll are kept.
    let mut polled = received(&client, user, moment());
    store(ports, &tenant, &polled).await;
    polled.poll(client.id(), moment());
    polled.poll(client.id(), moment() + Duration::seconds(1));
    update(ports, &tenant, &polled).await;
    assert_eq!(
        by_id(ports, &tenant, polled.id()).await,
        Some(polled.clone())
    );
    assert_eq!(
        polled.snapshot().interval,
        Duration::seconds(10),
        "the longer interval"
    );

    // Denied.
    let mut denied = received(&client, user, moment());
    store(ports, &tenant, &denied).await;
    denied
        .deny(user, AnswerChannel::AccountPage, moment())
        .expect("denied");
    update(ports, &tenant, &denied).await;
    assert_eq!(
        by_id(ports, &tenant, denied.id()).await,
        Some(denied.clone())
    );

    // Approved, with the sign-in, then redeemed with its grant.
    let mut approved = received(&client, user, moment());
    store(ports, &tenant, &approved).await;
    approved
        .approve(
            Approval {
                person: &SignedInPerson {
                    user_id: user,
                    session_id: SessionId::generate(),
                    signed_in_at: moment(),
                    methods: vec!["pwd".to_owned(), "otp".to_owned()],
                    acr: Some("multi_factor".to_owned()),
                },
                reached: Some(Assurance::MultiFactor),
                demanded: Assurance::MultiFactor,
                through: AnswerChannel::DeviceService,
            },
            moment(),
        )
        .expect("approved");
    update(ports, &tenant, &approved).await;
    assert_eq!(
        by_id(ports, &tenant, approved.id()).await,
        Some(approved.clone())
    );
    let grant = approved.redeem(moment()).expect("redeemed");
    assert!(approved.snapshot().grant_id == Some(grant.id));
    update(ports, &tenant, &approved).await;
    let read = by_id(ports, &tenant, approved.id())
        .await
        .expect("redeemed request");
    assert_eq!(read.status(), BackchannelStatus::Redeemed);
    assert_eq!(
        read.snapshot().answered_through,
        Some(AnswerChannel::DeviceService),
        "where the answer came from"
    );
    assert_eq!(read, approved);
}

async fn a_request_is_found_only_in_its_tenant(ports: BackchannelRequestStorePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let elsewhere = TenantContext::assume(TenantId::generate());
    let client = a_client(ports, &tenant).await;
    let request = received(&client, UserId::generate(), moment());
    store(ports, &tenant, &request).await;
    assert_eq!(
        by_hash(ports, &elsewhere, &request.snapshot().hash).await,
        None,
        "another tenant does not find it by its hash"
    );
    assert_eq!(by_id(ports, &elsewhere, request.id()).await, None);
    assert!(
        waiting(ports, &elsewhere, request.snapshot().user_id, moment())
            .await
            .is_empty()
    );
}

async fn the_requests_waiting_for_a_person(ports: BackchannelRequestStorePorts<'_>) {
    let tenant = TenantContext::assume(TenantId::generate());
    let client = a_client(ports, &tenant).await;
    let user = UserId::generate();
    let older = received(&client, user, moment());
    let newer = received(&client, user, moment() + Duration::seconds(30));
    let someone_else = received(&client, UserId::generate(), moment());
    let mut denied = received(&client, user, moment());
    for request in [&older, &newer, &someone_else, &denied] {
        store(ports, &tenant, request).await;
    }
    denied
        .deny(user, AnswerChannel::AccountPage, moment())
        .expect("denied");
    update(ports, &tenant, &denied).await;
    assert_eq!(
        waiting(ports, &tenant, user, moment() + Duration::seconds(60)).await,
        vec![newer.id(), older.id()],
        "pending and not expired, newest first"
    );
    assert_eq!(
        waiting(ports, &tenant, user, moment() + Duration::seconds(130)).await,
        vec![newer.id()],
        "the older one expired"
    );
}
