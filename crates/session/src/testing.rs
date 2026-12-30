//! In-memory store and the contract every session store passes.

use crate::api::{
    AdministratorSession, AdministratorSessionId, AdministratorSessionSnapshot,
    AdministratorSessionStore, Assurance, ClientInfo, Session, SessionId, SessionStore,
    SessionTimeouts, SessionToken, TokenHash,
};
use hodor_kernel::random::testing::FakeDigest;
use hodor_kernel::{
    DomainError, RandomSource, TenantContext, TenantId, Timestamp, UnitOfWork, UnitOfWorkFactory,
    UserId,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use time::Duration;

/// Sessions kept in memory.
#[derive(Debug, Clone, Default)]
pub struct InMemorySessions {
    devices: Arc<Mutex<Vec<(TenantId, crate::api::Device)>>>,
    rows: Arc<Mutex<BTreeMap<(TenantId, SessionId), Session>>>,
    history: Arc<Mutex<Vec<(TenantId, UserId, crate::api::SignInRecord)>>>,
}

impl InMemorySessions {
    fn rows(&self) -> std::sync::MutexGuard<'_, BTreeMap<(TenantId, SessionId), Session>> {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait::async_trait]
impl SessionStore for InMemorySessions {
    async fn lock_devices(
        &self,
        _work: &mut dyn UnitOfWork,
        _user: UserId,
    ) -> Result<(), DomainError> {
        Ok(())
    }
    async fn devices(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
    ) -> Result<Vec<crate::api::Device>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut devices: Vec<_> = self
            .devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(t, d)| *t == tenant && d.user_id == user)
            .map(|(_, d)| d.clone())
            .collect();
        devices.sort_by_key(|d| std::cmp::Reverse((d.last_seen, d.id)));
        Ok(devices)
    }

    async fn remember_device(
        &self,
        uow: &mut dyn UnitOfWork,
        device: &crate::api::Device,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.devices.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, row)) = rows
            .iter_mut()
            .find(|(t, d)| *t == tenant && d.user_id == device.user_id && d.id == device.id)
        {
            row.last_seen = device.last_seen;
            row.description.clone_from(&device.description);
        } else {
            let mut row = device.clone();
            row.trusted_until = None;
            rows.push((tenant, row));
        }
        Ok(())
    }

    async fn trust_device(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
        id: crate::api::DeviceId,
        until: Timestamp,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.devices.lock().unwrap_or_else(|e| e.into_inner());
        let (_, d) = rows
            .iter_mut()
            .find(|(t, d)| *t == tenant && d.user_id == user && d.id == id)
            .ok_or_else(|| DomainError::not_found("session.device_not_found", "unknown device"))?;
        d.trusted_until = Some(until);
        Ok(())
    }

    async fn forget_devices(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
        id: Option<crate::api::DeviceId>,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut rows = self.devices.lock().unwrap_or_else(|e| e.into_inner());
        let before = rows.len();
        rows.retain(|(t, d)| *t != tenant || d.user_id != user || id.is_some_and(|i| i != d.id));
        Ok(before != rows.len())
    }

    async fn record_sign_in(
        &self,
        uow: &mut dyn UnitOfWork,
        person: UserId,
        entry: &crate::api::SignInRecord,
    ) -> Result<(), DomainError> {
        self.history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((uow.tenant().tenant_id(), person, entry.clone()));
        Ok(())
    }

    async fn sign_ins(
        &self,
        uow: &mut dyn UnitOfWork,
        person: UserId,
        limit: Option<u32>,
        only_completed: bool,
    ) -> Result<Vec<crate::api::SignInRecord>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut entries: Vec<_> = self
            .history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .rev()
            .filter(|(t, u, r)| {
                *t == tenant && *u == person && (!only_completed || r.outcome == "signed_in")
            })
            .map(|(_, _, r)| r.clone())
            .collect();
        entries.sort_by_key(|entry| std::cmp::Reverse(entry.recorded_at));
        if let Some(maximum) = limit {
            entries.truncate(maximum as usize);
        }
        Ok(entries)
    }

    async fn admit(
        &self,
        uow: &mut dyn UnitOfWork,
        session: &Session,
        previous: Option<&TokenHash>,
        limit: crate::api::SessionLimit,
    ) -> Result<Vec<crate::api::SessionEvent>, DomainError> {
        let mut rows = self.rows();
        let tenant = uow.tenant().tenant_id();
        let now = session.snapshot().started_at;
        let previous = previous.and_then(|hash| {
            rows.iter()
                .find(|((owner, _), row)| {
                    *owner == tenant
                        && row.snapshot().host.as_deref() == uow.tenant().host()
                        && row.snapshot().token_hash == *hash
                        && row.state_at(now) == crate::api::SessionState::Active
                })
                .map(|(_, row)| row.id())
        });
        let mut events = Vec::new();
        if !matches!(limit, crate::api::SessionLimit::Unlimited) {
            let candidates = rows
                .iter()
                .filter(|((owner, _), row)| {
                    *owner == tenant
                        && row.user_id() == session.user_id()
                        && Some(row.id()) != previous
                })
                .map(|(_, row)| row.clone())
                .collect();
            for mut old in limit.evictions(candidates, now)? {
                if let Some(event) = old.revoke("session_limit", now) {
                    rows.insert((tenant, old.id()), old);
                    events.push(event);
                }
            }
        }
        if let Some(id) = previous
            && let Some(old) = rows.get_mut(&(tenant, id))
            && let Some(event) = old.revoke("signed_in_again", now)
        {
            events.push(event);
        }
        rows.insert((tenant, session.id()), session.clone());
        Ok(events)
    }

    async fn insert(&self, uow: &mut dyn UnitOfWork, session: &Session) -> Result<(), DomainError> {
        self.rows()
            .insert((uow.tenant().tenant_id(), session.id()), session.clone());
        Ok(())
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: SessionId,
    ) -> Result<Option<Session>, DomainError> {
        Ok(self.rows().get(&(uow.tenant().tenant_id(), id)).cloned())
    }

    async fn find_by_token_hash(
        &self,
        uow: &mut dyn UnitOfWork,
        hash: &TokenHash,
    ) -> Result<Option<Session>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let host = uow.tenant().host();
        Ok(self
            .rows()
            .iter()
            .find(|((owner, _), session)| {
                *owner == tenant
                    && &session.snapshot().token_hash == hash
                    && session.snapshot().host.as_deref() == host
            })
            .map(|(_, session)| session.clone()))
    }

    async fn update(&self, uow: &mut dyn UnitOfWork, session: &Session) -> Result<(), DomainError> {
        let key = (uow.tenant().tenant_id(), session.id());
        let mut rows = self.rows();
        if !rows.contains_key(&key) {
            return Err(DomainError::not_found(
                "session.not_found",
                "the session does not exist",
            ));
        }
        rows.insert(key, session.clone());
        Ok(())
    }

    async fn list_for_user(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
        now: Timestamp,
    ) -> Result<Vec<Session>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut found: Vec<Session> = self
            .rows()
            .iter()
            .filter(|((owner, _), session)| {
                let state = session.snapshot();
                *owner == tenant
                    && state.user_id == user_id
                    && state.revoked_at.is_none()
                    && state.absolute_expires_at > now
            })
            .map(|(_, session)| session.clone())
            .collect();
        found.sort_by(|a, b| {
            (b.snapshot().started_at, b.id()).cmp(&(a.snapshot().started_at, a.id()))
        });
        Ok(found)
    }

    async fn list_kept_for_user(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
    ) -> Result<Vec<Session>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let mut found: Vec<Session> = self
            .rows()
            .iter()
            .filter(|((owner, _), session)| {
                *owner == tenant && session.snapshot().user_id == user_id
            })
            .map(|(_, session)| session.clone())
            .collect();
        found.sort_by(|a, b| {
            (b.snapshot().started_at, b.id()).cmp(&(a.snapshot().started_at, a.id()))
        });
        Ok(found)
    }
}

/// Administrator sessions kept in memory, beside the sessions they belong
/// to.
#[derive(Debug, Clone, Default)]
pub struct InMemoryAdministratorSessions {
    sessions: InMemorySessions,
    rows: Arc<Mutex<BTreeMap<(TenantId, SessionId), AdministratorSession>>>,
}

impl InMemoryAdministratorSessions {
    /// Administrator sessions of the sessions kept in `sessions`.
    #[must_use]
    pub fn new(sessions: InMemorySessions) -> Self {
        Self {
            sessions,
            rows: Arc::default(),
        }
    }

    fn rows(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<(TenantId, SessionId), AdministratorSession>> {
        self.rows.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait::async_trait]
impl AdministratorSessionStore for InMemoryAdministratorSessions {
    async fn find_for_session(
        &self,
        uow: &mut dyn UnitOfWork,
        session_id: SessionId,
    ) -> Result<Option<AdministratorSession>, DomainError> {
        Ok(self
            .rows()
            .get(&(uow.tenant().tenant_id(), session_id))
            .cloned())
    }

    async fn put(
        &self,
        uow: &mut dyn UnitOfWork,
        administrator: &AdministratorSession,
    ) -> Result<(), DomainError> {
        let key = (uow.tenant().tenant_id(), administrator.session_id());
        if !self.sessions.rows().contains_key(&key) {
            return Err(DomainError::not_found(
                "session.not_found",
                "the session does not exist",
            ));
        }
        self.rows().insert(key, administrator.clone());
        Ok(())
    }
}

/// A random source for tests that never repeats: tokens made with it are
/// all different, and predictable. Never use outside tests.
#[derive(Debug)]
pub struct SequentialRandom(AtomicU64);

impl Default for SequentialRandom {
    /// Starts at a value whose hexadecimal form has letters, so that tokens
    /// made from it are affected by letter case, as real ones are.
    fn default() -> Self {
        Self(AtomicU64::new(0x0a1b_2c3d_4e5f_6a7b))
    }
}

impl RandomSource for SequentialRandom {
    fn fill(&self, buffer: &mut [u8]) {
        let value = self.0.fetch_add(1, Ordering::SeqCst).to_be_bytes();
        for (byte, source) in buffer.iter_mut().zip(value.iter().cycle()) {
            *byte = *source;
        }
    }
}

/// The ports under test.
#[derive(Clone)]
pub struct Ports<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// The store under test.
    pub sessions: &'a dyn SessionStore,
}

impl std::fmt::Debug for Ports<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ports").finish_non_exhaustive()
    }
}

/// A fixed, whole-second moment, so that stored timestamps compare equal
/// after a round trip through any storage.
const MOMENT: Timestamp = Timestamp::UNIX_EPOCH;
const TIMEOUTS: SessionTimeouts = SessionTimeouts {
    idle: Duration::minutes(30),
    absolute: Duration::hours(12),
};

fn tenant() -> TenantContext {
    TenantContext::assume(TenantId::generate())
}

fn new_session(
    random: &SequentialRandom,
    user_id: UserId,
    at: Timestamp,
) -> (Session, SessionToken) {
    let client = ClientInfo {
        address: Some("203.0.113.9".to_owned()),
        description: Some("Example Browser 1.0".to_owned()),
    };
    let (session, token, _) = Session::start(
        user_id,
        Assurance::SingleFactor,
        vec!["password".to_owned()],
        TIMEOUTS,
        client,
        at,
        random,
        &FakeDigest,
    )
    .expect("valid session");
    (session, token)
}

async fn insert(ports: &Ports<'_>, tenant: &TenantContext, session: &Session) {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .sessions
        .insert(uow.as_mut(), session)
        .await
        .expect("insert");
    uow.commit().await.expect("commit");
}

async fn update(
    ports: &Ports<'_>,
    tenant: &TenantContext,
    session: &Session,
) -> Result<(), DomainError> {
    let mut uow = ports.units_of_work.begin(tenant).await?;
    ports.sessions.update(uow.as_mut(), session).await?;
    uow.commit().await
}

async fn get(ports: &Ports<'_>, tenant: &TenantContext, id: SessionId) -> Option<Session> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports.sessions.get(uow.as_mut(), id).await.expect("get")
}

async fn find(ports: &Ports<'_>, tenant: &TenantContext, token: &SessionToken) -> Option<Session> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .sessions
        .find_by_token_hash(uow.as_mut(), &token.hash(&FakeDigest))
        .await
        .expect("find")
}

async fn list(
    ports: &Ports<'_>,
    tenant: &TenantContext,
    user_id: UserId,
    now: Timestamp,
) -> Vec<SessionId> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .sessions
        .list_for_user(uow.as_mut(), user_id, now)
        .await
        .expect("list")
        .iter()
        .map(Session::id)
        .collect()
}

/// Runs the whole contract. Each case uses tenants of its own, so runs can
/// share one database.
///
/// # Panics
///
/// Panics when the implementation breaks the contract.
pub async fn run_contract(ports: Ports<'_>) {
    let random = SequentialRandom::default();
    a_stored_session_is_loaded_unchanged(&ports, &random).await;
    a_session_is_found_by_its_token_within_its_tenant_only(&ports, &random).await;
    changes_are_stored(&ports, &random).await;
    an_update_cannot_reach_another_tenant(&ports, &random).await;
    a_users_sessions_are_listed_newest_first_without_ended_ones(&ports, &random).await;
    a_raised_session_is_stored_with_its_methods_and_their_times(&ports, &random).await;
    a_session_is_found_by_its_token_only_at_the_address_it_was_made_at(&ports, &random).await;
}

async fn a_session_is_found_by_its_token_only_at_the_address_it_was_made_at(
    ports: &Ports<'_>,
    random: &SequentialRandom,
) {
    let installation = tenant();
    let host = installation
        .clone()
        .at_host(Some("login.example.com".to_owned()));
    let other_host = installation
        .clone()
        .at_host(Some("id.example.com".to_owned()));
    let (made_there, there) = new_session(random, UserId::generate(), MOMENT);
    let made_there = made_there.at_host(Some("login.example.com".to_owned()));
    insert(ports, &host, &made_there).await;
    let (made_here, here) = new_session(random, UserId::generate(), MOMENT);
    insert(ports, &installation, &made_here).await;

    assert_eq!(
        find(ports, &host, &there).await.map(|s| s.id()),
        Some(made_there.id())
    );
    assert_eq!(find(ports, &installation, &there).await, None);
    assert_eq!(find(ports, &other_host, &there).await, None);
    assert_eq!(find(ports, &host, &here).await, None);
    assert_eq!(
        find(ports, &installation, &here).await.map(|s| s.id()),
        Some(made_here.id())
    );
    // Read by its identifier, as a person's list of sessions reads it, it
    // says where it was made, at either address.
    let read = get(ports, &installation, made_there.id())
        .await
        .expect("exists");
    assert_eq!(read.snapshot().host.as_deref(), Some("login.example.com"));
    assert_eq!(get(ports, &host, made_here.id()).await, Some(made_here));
}

async fn a_raised_session_is_stored_with_its_methods_and_their_times(
    ports: &Ports<'_>,
    random: &SequentialRandom,
) {
    let tenant = tenant();
    let (session, old_token) = new_session(random, UserId::generate(), MOMENT);
    insert(ports, &tenant, &session).await;

    let mut raised = get(ports, &tenant, session.id()).await.expect("exists");
    let later = MOMENT + Duration::minutes(5);
    let (token, _) = raised
        .raise(
            &["webauthn".to_owned()],
            crate::domain::session::Assurance::PhishingResistant,
            later,
            random,
            &FakeDigest,
        )
        .expect("raise");
    update(ports, &tenant, &raised).await.expect("update");

    let stored = get(ports, &tenant, session.id()).await.expect("exists");
    assert_eq!(stored, raised);
    assert_eq!(
        stored.proofs(),
        vec![("password", MOMENT), ("webauthn", later)]
    );
    assert_eq!(
        stored.snapshot().assurance,
        crate::domain::session::Assurance::PhishingResistant
    );
    assert_eq!(stored.snapshot().signed_in_at, later);
    assert_eq!(find(ports, &tenant, &old_token).await, None);
    assert_eq!(
        find(ports, &tenant, &token).await.map(|s| s.id()),
        Some(session.id())
    );
}

async fn a_stored_session_is_loaded_unchanged(ports: &Ports<'_>, random: &SequentialRandom) {
    let tenant = tenant();
    let (session, _) = new_session(random, UserId::generate(), MOMENT);
    insert(ports, &tenant, &session).await;
    assert_eq!(get(ports, &tenant, session.id()).await, Some(session));
    assert_eq!(get(ports, &tenant, SessionId::generate()).await, None);
}

async fn a_session_is_found_by_its_token_within_its_tenant_only(
    ports: &Ports<'_>,
    random: &SequentialRandom,
) {
    let (home, elsewhere) = (tenant(), tenant());
    let (session, token) = new_session(random, UserId::generate(), MOMENT);
    let (_, unknown) = new_session(random, UserId::generate(), MOMENT);
    insert(ports, &home, &session).await;

    assert_eq!(
        find(ports, &home, &token).await.map(|s| s.id()),
        Some(session.id())
    );
    assert_eq!(find(ports, &home, &unknown).await, None);
    assert_eq!(find(ports, &elsewhere, &token).await, None);
    assert_eq!(get(ports, &elsewhere, session.id()).await, None);
}

async fn changes_are_stored(ports: &Ports<'_>, random: &SequentialRandom) {
    let tenant = tenant();
    let (session, old_token) = new_session(random, UserId::generate(), MOMENT);
    insert(ports, &tenant, &session).await;

    let mut loaded = get(ports, &tenant, session.id()).await.expect("exists");
    let later = MOMENT + Duration::minutes(5);
    assert!(loaded.record_activity(later));
    let new_token = loaded
        .replace_token(later, random, &FakeDigest)
        .expect("replace");
    update(ports, &tenant, &loaded).await.expect("update");

    let stored = get(ports, &tenant, session.id()).await.expect("exists");
    assert_eq!(stored, loaded);
    assert_eq!(stored.snapshot().last_activity_at, later);
    assert_eq!(
        find(ports, &tenant, &old_token).await,
        None,
        "the old token is useless"
    );
    assert_eq!(
        find(ports, &tenant, &new_token).await.map(|s| s.id()),
        Some(session.id())
    );

    let mut ending = stored;
    ending.revoke("signed out", later);
    update(ports, &tenant, &ending).await.expect("update");
    let ended = get(ports, &tenant, session.id())
        .await
        .expect("the row remains");
    assert_eq!(ended.snapshot().revoked_at, Some(later));
    assert_eq!(
        ended.snapshot().revocation_reason.as_deref(),
        Some("signed out")
    );
}

async fn an_update_cannot_reach_another_tenant(ports: &Ports<'_>, random: &SequentialRandom) {
    let (home, elsewhere) = (tenant(), tenant());
    let (session, _) = new_session(random, UserId::generate(), MOMENT);
    insert(ports, &home, &session).await;

    let mut tampered = session.clone();
    tampered.revoke("tampering", MOMENT);
    let error = update(ports, &elsewhere, &tampered)
        .await
        .expect_err("cross-tenant");
    assert_eq!(error.code(), "session.not_found");
    assert_eq!(get(ports, &home, session.id()).await, Some(session));
}

async fn a_users_sessions_are_listed_newest_first_without_ended_ones(
    ports: &Ports<'_>,
    random: &SequentialRandom,
) {
    let tenant = tenant();
    let (user, other_user) = (UserId::generate(), UserId::generate());
    let (first, _) = new_session(random, user, MOMENT);
    let (second, _) = new_session(random, user, MOMENT + Duration::hours(1));
    let (mut revoked, _) = new_session(random, user, MOMENT + Duration::hours(2));
    revoked.revoke("signed out", MOMENT + Duration::hours(2));
    let (theirs, _) = new_session(random, other_user, MOMENT);
    for session in [&first, &second, &revoked, &theirs] {
        insert(ports, &tenant, session).await;
    }

    // Soon after: both live sessions, newest first; never the revoked one
    // or another user's.
    let soon = MOMENT + Duration::hours(3);
    assert_eq!(
        list(ports, &tenant, user, soon).await,
        [second.id(), first.id()]
    );
    // After the first one's absolute expiry, only the second.
    let later = MOMENT + Duration::hours(12) + Duration::minutes(1);
    assert_eq!(list(ports, &tenant, user, later).await, [second.id()]);
    // In another tenant the user has none.
    assert!(list(ports, &self::tenant(), user, soon).await.is_empty());

    // Every kept one, ended or not, newest first, of this user only.
    let mut uow = ports.units_of_work.begin(&tenant).await.expect("begin");
    let kept: Vec<_> = ports
        .sessions
        .list_kept_for_user(uow.as_mut(), user)
        .await
        .expect("kept")
        .iter()
        .map(Session::id)
        .collect();
    assert_eq!(kept, [revoked.id(), second.id(), first.id()]);
    let mut uow = ports
        .units_of_work
        .begin(&self::tenant())
        .await
        .expect("begin");
    assert!(
        ports
            .sessions
            .list_kept_for_user(uow.as_mut(), user)
            .await
            .expect("kept")
            .is_empty()
    );
}

/// The ports under test for administrator sessions: the sessions they
/// belong to are stored through `sessions`.
#[derive(Clone)]
pub struct AdministratorPorts<'a> {
    /// Starts units of work.
    pub units_of_work: &'a dyn UnitOfWorkFactory,
    /// Where the sessions are stored.
    pub sessions: &'a dyn SessionStore,
    /// The store under test.
    pub administrators: &'a dyn AdministratorSessionStore,
}

impl std::fmt::Debug for AdministratorPorts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdministratorPorts").finish_non_exhaustive()
    }
}

impl<'a> AdministratorPorts<'a> {
    fn sessions(&self) -> Ports<'a> {
        Ports {
            units_of_work: self.units_of_work,
            sessions: self.sessions,
        }
    }
}

fn administrator_of(session: &Session, started_at: Timestamp) -> AdministratorSession {
    AdministratorSession::from_snapshot(AdministratorSessionSnapshot {
        id: AdministratorSessionId::generate(),
        session_id: session.id(),
        user_id: session.user_id(),
        started_at,
        last_activity_at: started_at + Duration::seconds(45),
        absolute_expires_at: started_at + AdministratorSession::ABSOLUTE,
        assurance: Assurance::MultiFactor,
    })
}

async fn put(
    ports: &AdministratorPorts<'_>,
    tenant: &TenantContext,
    administrator: &AdministratorSession,
) -> Result<(), DomainError> {
    let mut uow = ports.units_of_work.begin(tenant).await?;
    ports
        .administrators
        .put(uow.as_mut(), administrator)
        .await?;
    uow.commit().await
}

async fn find_administrator(
    ports: &AdministratorPorts<'_>,
    tenant: &TenantContext,
    session_id: SessionId,
) -> Option<AdministratorSession> {
    let mut uow = ports.units_of_work.begin(tenant).await.expect("begin");
    ports
        .administrators
        .find_for_session(uow.as_mut(), session_id)
        .await
        .expect("find")
}

/// Runs the contract of administrator session stores. Each case uses
/// tenants of its own, so runs can share one database.
///
/// # Panics
///
/// Panics when the implementation breaks the contract.
pub async fn run_administrator_contract(ports: AdministratorPorts<'_>) {
    let random = SequentialRandom::default();
    an_administrator_session_is_stored_and_found_by_its_session(&ports, &random).await;
    a_new_administrator_session_replaces_the_one_before(&ports, &random).await;
    an_administrator_session_stays_in_its_tenant(&ports, &random).await;
}

async fn an_administrator_session_is_stored_and_found_by_its_session(
    ports: &AdministratorPorts<'_>,
    random: &SequentialRandom,
) {
    let tenant = tenant();
    let (session, _) = new_session(random, UserId::generate(), MOMENT);
    let (other, _) = new_session(random, UserId::generate(), MOMENT);
    insert(&ports.sessions(), &tenant, &session).await;
    insert(&ports.sessions(), &tenant, &other).await;
    assert_eq!(find_administrator(ports, &tenant, session.id()).await, None);

    let administrator = administrator_of(&session, MOMENT);
    put(ports, &tenant, &administrator).await.expect("put");
    assert_eq!(
        find_administrator(ports, &tenant, session.id()).await,
        Some(administrator)
    );
    assert_eq!(find_administrator(ports, &tenant, other.id()).await, None);

    let (unknown, _) = new_session(random, UserId::generate(), MOMENT);
    let error = put(ports, &tenant, &administrator_of(&unknown, MOMENT))
        .await
        .expect_err("no such session");
    assert_eq!(error.code(), "session.not_found");
}

async fn a_new_administrator_session_replaces_the_one_before(
    ports: &AdministratorPorts<'_>,
    random: &SequentialRandom,
) {
    let tenant = tenant();
    let (session, _) = new_session(random, UserId::generate(), MOMENT);
    insert(&ports.sessions(), &tenant, &session).await;
    let first = administrator_of(&session, MOMENT);
    put(ports, &tenant, &first).await.expect("put");
    let second = administrator_of(&session, MOMENT + Duration::hours(1));
    put(ports, &tenant, &second).await.expect("put again");

    let stored = find_administrator(ports, &tenant, session.id())
        .await
        .expect("stored");
    assert_eq!(stored, second);
    assert_ne!(stored.id(), first.id());
}

async fn an_administrator_session_stays_in_its_tenant(
    ports: &AdministratorPorts<'_>,
    random: &SequentialRandom,
) {
    let (home, elsewhere) = (tenant(), tenant());
    let (session, _) = new_session(random, UserId::generate(), MOMENT);
    insert(&ports.sessions(), &home, &session).await;
    let administrator = administrator_of(&session, MOMENT);
    put(ports, &home, &administrator).await.expect("put");

    assert_eq!(
        find_administrator(ports, &elsewhere, session.id()).await,
        None
    );
    let tampered = administrator_of(&session, MOMENT + Duration::hours(1));
    let error = put(ports, &elsewhere, &tampered)
        .await
        .expect_err("cross-tenant");
    assert_eq!(error.code(), "session.not_found");
    assert_eq!(
        find_administrator(ports, &home, session.id()).await,
        Some(administrator)
    );
}
