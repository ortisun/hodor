//! The use cases of the session context.

use crate::api::{Device, DeviceId};
use crate::application::ports::SessionStore;
use crate::domain::event::SessionEvent;
use crate::domain::session::{
    Assurance, ClientInfo, Session, SessionId, SessionState, SessionTimeouts, SessionToken,
    TokenHash,
};
use hodor_kernel::{
    Caller, Clock, Digest, DomainError, EventEnvelope, EventMetadata, RandomSource, TenantContext,
    Timestamp, UnitOfWork, UnitOfWorkFactory, UserId,
};
use std::sync::Arc;

/// What is needed to start a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartSession {
    /// Whose session it is.
    pub user_id: UserId,
    /// How strongly the user proved who they are.
    pub assurance: Assurance,
    /// By which methods.
    pub methods: Vec<String>,
    /// The tenant's timeouts.
    pub timeouts: SessionTimeouts,
    /// Where the request came from.
    pub client: ClientInfo,
}

/// The use cases of the session context.
#[derive(Clone)]
pub struct SessionService {
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    sessions: Arc<dyn SessionStore>,
    digest: Arc<dyn Digest>,
    random: Arc<dyn RandomSource>,
    clock: Arc<dyn Clock>,
    previous: fn() -> Option<TokenHash>,
    device_cookie: Option<fn() -> Option<TokenHash>>,
    geolocation: Option<Arc<dyn crate::api::Geolocation>>,
}

impl std::fmt::Debug for SessionService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionService").finish_non_exhaustive()
    }
}

impl SessionService {
    /// Wires the use cases to their ports.
    #[must_use]
    pub fn new(
        units_of_work: Arc<dyn UnitOfWorkFactory>,
        sessions: Arc<dyn SessionStore>,
        digest: Arc<dyn Digest>,
        random: Arc<dyn RandomSource>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            units_of_work,
            sessions,
            digest,
            random,
            clock,
            previous: || None,
            device_cookie: None,
            geolocation: None,
        }
    }

    /// Attach a local source of approximate places.
    #[must_use]
    pub fn with_geolocation(mut self, database: Arc<dyn crate::api::Geolocation>) -> Self {
        self.geolocation = Some(database);
        self
    }

    /// Determine the approximate place without a network call.
    #[must_use]
    pub fn locate(&self, address: std::net::IpAddr) -> Option<crate::api::Place> {
        self.geolocation.as_ref()?.locate(address)
    }

    /// Read the hash of the session presented with this sign-in, if any.
    /// Storage checks its tenant, host and activity before replacing it.
    #[must_use]
    pub fn with_previous_session(mut self, previous: fn() -> Option<TokenHash>) -> Self {
        self.previous = previous;
        self
    }

    /// Use the separate device cookie in the context of an HTTP request.
    #[must_use]
    pub fn with_device_cookie(mut self, read: fn() -> Option<TokenHash>) -> Self {
        self.device_cookie = Some(read);
        self
    }

    /// Recognized browsers for this person, newest first. Excludes expired records.
    ///
    /// # Errors
    /// Returns an error when the database cannot be read.
    pub async fn devices(
        &self,
        tenant: &TenantContext,
        user: UserId,
    ) -> Result<Vec<Device>, DomainError> {
        let mut work = self.units_of_work.begin(tenant).await?;
        let mut devices = self.sessions.devices(work.as_mut(), user).await?;
        let oldest = self.clock.now() - time::Duration::days(90);
        devices.retain(|d| d.last_seen > oldest);
        Ok(devices)
    }

    /// Whether the current browser presented this device's separate secret for this tenant host.
    #[must_use]
    pub fn on_device(&self, tenant: &TenantContext, device: &Device) -> bool {
        device.host.as_deref() == tenant.host()
            && self.device_cookie.and_then(|read| read()) == Some(device.secret_hash)
    }

    /// Recognition and current trust, evaluated against a fresh reading.
    ///
    /// # Errors
    /// Fails if device storage cannot be read.
    pub async fn device_signals(
        &self,
        tenant: &TenantContext,
        user: UserId,
    ) -> Result<(bool, bool), DomainError> {
        if self.device_cookie.and_then(|read| read()).is_none() {
            return Ok((true, false));
        }
        let now = self.clock.now();
        let current = self
            .devices(tenant, user)
            .await?
            .into_iter()
            .find(|d| self.on_device(tenant, d));
        Ok((
            current.is_none(),
            current
                .and_then(|d| d.trusted_until)
                .is_some_and(|end| end > now),
        ))
    }

    async fn for_browser(
        &self,
        uow: &mut dyn UnitOfWork,
        session: &Session,
        token: &mut SessionToken,
    ) -> Result<Option<Device>, DomainError> {
        if self.device_cookie.is_none() {
            return Ok(None);
        }
        let user = session.user_id();
        let now = session.snapshot().started_at;
        self.sessions.lock_devices(uow, user).await?;
        let devices = self.sessions.devices(uow, user).await?;
        let old = devices.iter().find(|d| {
            self.on_device(uow.tenant(), d) && d.last_seen > now - time::Duration::days(90)
        });
        let mut device = if let Some(d) = old {
            d.clone()
        } else {
            let secret = SessionToken::generate(self.random.as_ref());
            let hash = secret.hash(self.digest.as_ref());
            token.set_device_cookie(secret);
            Device {
                id: DeviceId::generate(),
                user_id: user,
                secret_hash: hash,
                host: session.snapshot().host.clone(),
                first_seen: now,
                last_seen: now,
                description: None,
                trusted_until: None,
            }
        };
        device
            .description
            .clone_from(&session.snapshot().client.description);
        device.last_seen = now;
        Ok(Some(device))
    }

    /// Explicitly trust the signed-in browser after a recent multifactor proof.
    ///
    /// # Errors
    /// Requires the matching device secret, an active session and fresh proof.
    pub async fn trust_browser(
        &self,
        tenant: &TenantContext,
        session: &Session,
        caller: Caller,
    ) -> Result<Timestamp, DomainError> {
        let user = session.user_id();
        let now = self.clock.now();
        let mut work = self.units_of_work.begin(tenant).await?;
        self.sessions.lock_devices(work.as_mut(), user).await?;
        let denied = || {
            DomainError::invalid(
                "session.device_proof_required",
                "a recent multi-factor sign-in on this browser is required",
            )
        };
        let current = self
            .sessions
            .get(work.as_mut(), session.id())
            .await?
            .filter(|s| s.user_id() == user && s.state_at(now) == SessionState::Active)
            .ok_or_else(denied)?;
        let state = current.snapshot();
        let cutoff = now - time::Duration::minutes(5);
        if state.assurance < Assurance::MultiFactor
            || state.method_proven_at.is_empty()
            || state
                .method_proven_at
                .iter()
                .any(|t| *t < cutoff || *t > now)
        {
            return Err(denied());
        }
        let devices = self.sessions.devices(work.as_mut(), user).await?;
        let id = state.device_id.ok_or_else(denied)?;
        if !devices
            .iter()
            .any(|d| d.id == id && self.on_device(tenant, d))
        {
            return Err(denied());
        }
        let until = hodor_kernel::clock::to_the_microsecond(now + time::Duration::days(30));
        for older in devices
            .iter()
            .filter(|d| d.id != id && d.trusted_until.is_some_and(|end| end > now))
            .skip(9)
        {
            self.sessions
                .trust_device(work.as_mut(), user, older.id, now)
                .await?;
        }
        self.sessions
            .trust_device(work.as_mut(), user, id, until)
            .await?;
        self.record(
            work.as_mut(),
            caller,
            &SessionEvent::DeviceTrusted {
                user_id: user,
                device_id: id,
                trusted_until: until.unix_timestamp(),
            },
        )?;
        work.commit().await?;
        Ok(until)
    }

    /// Remove a device immediately, including its trust.
    ///
    /// # Errors
    /// Unknown devices and devices of another person have the same response.
    pub async fn forget_device(
        &self,
        tenant: &TenantContext,
        user: UserId,
        device_id: DeviceId,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let mut work = self.units_of_work.begin(tenant).await?;
        self.sessions.lock_devices(work.as_mut(), user).await?;
        if !self
            .sessions
            .forget_devices(work.as_mut(), user, Some(device_id))
            .await?
        {
            return Err(DomainError::not_found(
                "session.device_not_found",
                "unknown device",
            ));
        }
        self.record(
            work.as_mut(),
            caller,
            &SessionEvent::DeviceForgotten {
                user_id: user,
                device_id,
            },
        )?;
        work.commit().await
    }

    /// Starts a session and returns it with its token. The token is not
    /// available again.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` if the timeouts or methods are not acceptable.
    pub async fn start(
        &self,
        tenant: &TenantContext,
        command: StartSession,
        caller: Caller,
    ) -> Result<(Session, SessionToken), DomainError> {
        self.start_limited(tenant, command, caller, crate::api::SessionLimit::Unlimited)
            .await
    }

    /// Admits a fully authenticated person under the tenant's session limit.
    ///
    /// # Errors
    ///
    /// A full tenant policy can refuse the session before a token is returned.
    pub async fn start_limited(
        &self,
        tenant: &TenantContext,
        command: StartSession,
        caller: Caller,
        limit: crate::api::SessionLimit,
    ) -> Result<(Session, SessionToken), DomainError> {
        let (session, mut token, event) = Session::start(
            command.user_id,
            command.assurance,
            command.methods,
            command.timeouts,
            command.client,
            self.clock.now(),
            self.random.as_ref(),
            self.digest.as_ref(),
        )?;
        // Made at the address the sign-in reached, and good only there.
        let place = session
            .snapshot()
            .client
            .address
            .as_deref()
            .and_then(|ip| ip.parse().ok())
            .and_then(|ip| self.locate(ip));
        let session = session
            .at_host(tenant.host().map(str::to_owned))
            .at_location(place);
        let mut uow = self.units_of_work.begin(tenant).await?;
        let device = self.for_browser(uow.as_mut(), &session, &mut token).await?;
        let session = if let Some(d) = &device {
            session.on_device(d.id)
        } else {
            session
        };
        match self
            .sessions
            .admit(uow.as_mut(), &session, (self.previous)().as_ref(), limit)
            .await
        {
            Ok(events) => {
                if let Some(d) = device {
                    self.sessions.remember_device(uow.as_mut(), &d).await?;
                    for old in self
                        .sessions
                        .devices(uow.as_mut(), session.user_id())
                        .await?
                        .into_iter()
                        .skip(50)
                    {
                        self.sessions
                            .forget_devices(uow.as_mut(), session.user_id(), Some(old.id))
                            .await?;
                    }
                }
                for revoked in events {
                    self.record(uow.as_mut(), caller, &revoked)?;
                }
            }
            Err(error) if error.code() == "session.limit_reached" => {
                if let crate::api::SessionLimit::RefuseNew(maximum) = limit {
                    self.record(
                        uow.as_mut(),
                        caller,
                        &SessionEvent::RefusedByLimit {
                            user_id: session.user_id(),
                            maximum,
                            methods: session.snapshot().methods.clone(),
                        },
                    )?;
                    self.sessions
                        .record_sign_in(
                            uow.as_mut(),
                            session.user_id(),
                            &crate::api::SignInRecord::from_session(
                                &session,
                                "refused_by_limit",
                                session.snapshot().started_at,
                            ),
                        )
                        .await?;
                    uow.commit().await?;
                }
                return Err(error);
            }
            Err(error) => return Err(error),
        }
        self.sessions
            .record_sign_in(
                uow.as_mut(),
                session.user_id(),
                &crate::api::SignInRecord::from_session(
                    &session,
                    "signed_in",
                    session.snapshot().started_at,
                ),
            )
            .await?;
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await?;
        Ok((session, token))
    }

    /// Returns the active session a presented token belongs to, and
    /// records the activity.
    ///
    /// A token that is malformed, unknown, expired or revoked finds
    /// nothing; the four are not told apart.
    ///
    /// # Errors
    ///
    /// Returns an error only if storage fails.
    pub async fn find_by_token(
        &self,
        tenant: &TenantContext,
        presented: &str,
    ) -> Result<Option<Session>, DomainError> {
        let Some(hash) = TokenHash::of_presented(presented, self.digest.as_ref()) else {
            return Ok(None);
        };
        let now = self.clock.now();
        let mut uow = self.units_of_work.begin(tenant).await?;
        let Some(mut session) = self
            .sessions
            .find_by_token_hash(uow.as_mut(), &hash)
            .await?
        else {
            return Ok(None);
        };
        if session.state_at(now) != SessionState::Active {
            return Ok(None);
        }
        if session.record_activity(now) {
            self.sessions.update(uow.as_mut(), &session).await?;
            uow.commit().await?;
        }
        Ok(Some(session))
    }

    /// Returns a user's active sessions, newest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn list_for_user(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
    ) -> Result<Vec<Session>, DomainError> {
        let now = self.clock.now();
        let mut uow = self.units_of_work.begin(tenant).await?;
        let sessions = self
            .sessions
            .list_for_user(uow.as_mut(), user_id, now)
            .await?;
        Ok(sessions
            .into_iter()
            .filter(|session| session.state_at(now) == SessionState::Active)
            .collect())
    }

    /// Returns every session of a user the tenant still keeps, active or
    /// ended, newest first: for the export of the person's data.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn kept_for_user(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
    ) -> Result<Vec<Session>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.sessions
            .list_kept_for_user(uow.as_mut(), user_id)
            .await
    }

    /// Ends one session. Ending a session that is already revoked changes
    /// nothing.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` if the tenant has no such session.
    pub async fn revoke(
        &self,
        tenant: &TenantContext,
        id: SessionId,
        reason: &str,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let mut session = self.sessions.get(uow.as_mut(), id).await?.ok_or_else(|| {
            DomainError::not_found("session.not_found", "the session does not exist")
        })?;
        if let Some(event) = session.revoke(reason, self.clock.now()) {
            self.sessions.update(uow.as_mut(), &session).await?;
            self.record(uow.as_mut(), caller, &event)?;
            uow.commit().await?;
        }
        Ok(())
    }

    /// Ends a session only if it belongs to the given user and is active.
    /// This is what a person uses on their own sessions.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` if the tenant has no such session, if it is
    /// another user's, or if it has already ended. The three are not told
    /// apart, so that one person cannot learn about another's sessions.
    pub async fn revoke_for_user(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
        id: SessionId,
        reason: &str,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let not_found =
            || DomainError::not_found("session.not_found", "the session does not exist");
        let now = self.clock.now();
        let mut uow = self.units_of_work.begin(tenant).await?;
        let mut session = self
            .sessions
            .get(uow.as_mut(), id)
            .await?
            .filter(|session| {
                session.user_id() == user_id && session.state_at(now) == SessionState::Active
            })
            .ok_or_else(not_found)?;
        let event = session.revoke(reason, now).ok_or_else(not_found)?;
        self.sessions.update(uow.as_mut(), &session).await?;
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await
    }

    /// Ends all of a user's active sessions, optionally keeping one.
    /// Returns how many were ended.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn revoke_all_for_user(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
        keep: Option<SessionId>,
        reason: &str,
        caller: Caller,
    ) -> Result<usize, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let ended = self
            .revoke_all_for_user_in(uow.as_mut(), user_id, keep, reason, caller)
            .await?;
        if ended > 0 {
            uow.commit().await?;
        }
        Ok(ended)
    }

    /// As [`SessionService::revoke_all_for_user`], in the caller's unit of
    /// work, so that the sessions end together with whatever else the
    /// caller is doing, or not at all.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails. After an error the unit of work
    /// must be abandoned.
    pub async fn revoke_all_for_user_in(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
        keep: Option<SessionId>,
        reason: &str,
        caller: Caller,
    ) -> Result<usize, DomainError> {
        let now = self.clock.now();
        if keep.is_none() {
            self.sessions.lock_devices(uow, user_id).await?;
            self.sessions.forget_devices(uow, user_id, None).await?;
        }
        let sessions = self.sessions.list_for_user(uow, user_id, now).await?;
        let mut ended = 0;
        for mut session in sessions {
            if Some(session.id()) == keep {
                continue;
            }
            if let Some(event) = session.revoke(reason, now) {
                self.sessions.update(uow, &session).await?;
                self.record(uow, caller, &event)?;
                ended += 1;
            }
        }
        Ok(ended)
    }

    /// Gives a session a new token; the old one stops working at once.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` if the tenant has no such session, and `Conflict`
    /// if it is no longer active.
    pub async fn replace_token(
        &self,
        tenant: &TenantContext,
        id: SessionId,
    ) -> Result<SessionToken, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let mut session = self.sessions.get(uow.as_mut(), id).await?.ok_or_else(|| {
            DomainError::not_found("session.not_found", "the session does not exist")
        })?;
        let token =
            session.replace_token(self.clock.now(), self.random.as_ref(), self.digest.as_ref())?;
        self.sessions.update(uow.as_mut(), &session).await?;
        uow.commit().await?;
        Ok(token)
    }

    /// Raises a session after a step-up, as the specification says: only
    /// an active session of `user_id` is raised. Returns the session and its
    /// new token; the old token stops working at once.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` if the tenant has no such session, if it is
    /// another user's or no longer active, and `Invalid` if no method was
    /// proven.
    pub async fn raise(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
        id: SessionId,
        proven: &[String],
        assurance: Assurance,
        caller: Caller,
    ) -> Result<(Session, SessionToken), DomainError> {
        let now = self.clock.now();
        let mut uow = self.units_of_work.begin(tenant).await?;
        let mut session = self
            .sessions
            .get(uow.as_mut(), id)
            .await?
            .filter(|session| {
                session.user_id() == user_id && session.state_at(now) == SessionState::Active
            })
            .ok_or_else(|| {
                DomainError::not_found("session.not_found", "the session does not exist")
            })?;
        let (token, event) = session.raise(
            proven,
            assurance,
            now,
            self.random.as_ref(),
            self.digest.as_ref(),
        )?;
        self.sessions.update(uow.as_mut(), &session).await?;
        self.sessions
            .record_sign_in(
                uow.as_mut(),
                user_id,
                &crate::api::SignInRecord::from_session(&session, "stepped_up", now),
            )
            .await?;
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await?;
        Ok((session, token))
    }

    /// The latest 100 sign-ins for display, or all retained entries for a personal export.
    ///
    /// # Errors
    /// Returns an error if storage fails.
    pub async fn sign_ins(
        &self,
        tenant: &TenantContext,
        person: UserId,
        export: bool,
    ) -> Result<Vec<crate::api::SignInRecord>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.sessions
            .sign_ins(uow.as_mut(), person, (!export).then_some(100), false)
            .await
    }

    /// Recent completed sign-ins, excluding step-ups and refusals.
    ///
    /// # Errors
    /// Returns an error if storage fails.
    pub async fn completed_sign_ins(
        &self,
        tenant: &TenantContext,
        user: UserId,
    ) -> Result<Vec<crate::api::SignInRecord>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.sessions
            .sign_ins(uow.as_mut(), user, Some(100), true)
            .await
    }

    fn record(
        &self,
        uow: &mut dyn UnitOfWork,
        caller: Caller,
        event: &SessionEvent,
    ) -> Result<(), DomainError> {
        let metadata = EventMetadata::new(
            uow.tenant().tenant_id(),
            caller.actor,
            caller.correlation_id,
            self.clock.as_ref(),
        );
        uow.record_event(EventEnvelope::new(metadata, event)?);
        Ok(())
    }
}
