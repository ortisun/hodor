//! What the session context needs from storage.

use crate::domain::administrator::AdministratorSession;
use crate::domain::session::{Session, SessionId, TokenHash};
use hodor_kernel::{DomainError, Timestamp, UnitOfWork, UserId};

/// Admission rule applied only after a successful sign-in, never to a step-up.
#[derive(Debug, Clone, Copy)]
pub enum SessionLimit {
    /// Preserve existing sessions.
    Unlimited,
    /// Reject a new session if the maximum is already reached.
    RefuseNew(u8),
    /// Revoke enough existing sessions to admit this one.
    EndOldest(u8),
}

impl SessionLimit {
    /// Decide atomically over one person's sessions in one tenant. Expired
    /// sessions do not count. The identifier makes ties deterministic.
    ///
    /// # Errors
    ///
    /// Returns a conflict when no slot is available under refuse-new.
    pub fn evictions(
        self,
        mut rows: Vec<Session>,
        now: Timestamp,
    ) -> Result<Vec<Session>, DomainError> {
        let maximum = match self {
            Self::Unlimited => return Ok(Vec::new()),
            Self::RefuseNew(n) | Self::EndOldest(n) => usize::from(n),
        };
        if !(1..=100).contains(&maximum) {
            return Err(DomainError::invalid(
                "session.invalid_limit",
                "maximum must be 1 to 100",
            ));
        }
        rows.retain(|s| s.state_at(now) == crate::api::SessionState::Active);
        if rows.len() < maximum {
            return Ok(Vec::new());
        }
        if matches!(self, Self::RefuseNew(_)) {
            return Err(DomainError::conflict(
                "session.limit_reached",
                "the maximum number of active sessions has been reached",
            ));
        }
        rows.sort_unstable_by_key(|s| (s.snapshot().started_at, s.id()));
        rows.truncate(rows.len() + 1 - maximum);
        Ok(rows)
    }
}

/// Stores and loads sessions. Every method works inside the tenant the
/// unit of work is bound to.
#[async_trait::async_trait]
pub trait SessionStore: Send + Sync {
    /// Serialize recognition, trust and removal for this account until commit.
    ///
    /// # Errors
    /// Fails when the account lock cannot be acquired.
    async fn lock_devices(
        &self,
        work: &mut dyn UnitOfWork,
        user: UserId,
    ) -> Result<(), DomainError>;

    /// Read this person's remembered browsers.
    ///
    /// # Errors
    /// Fails on storage errors.
    async fn devices(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
    ) -> Result<Vec<crate::api::Device>, DomainError>;

    /// Record a successful sign-in without changing any existing trust.
    ///
    /// # Errors
    /// Fails on storage errors.
    async fn remember_device(
        &self,
        uow: &mut dyn UnitOfWork,
        device: &crate::api::Device,
    ) -> Result<(), DomainError>;

    /// Change the trust expiry of a device with a matching owner and identifier.
    ///
    /// # Errors
    /// Fails if the device is gone or storage is unavailable.
    async fn trust_device(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
        id: crate::api::DeviceId,
        until: Timestamp,
    ) -> Result<(), DomainError>;

    /// Erase one or all browsers for this person.
    ///
    /// # Errors
    /// Fails on storage errors.
    async fn forget_devices(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
        id: Option<crate::api::DeviceId>,
    ) -> Result<bool, DomainError>;

    /// Append the outcome in the transaction deciding admission or step-up.
    ///
    /// # Errors
    /// Returns an error if storage fails.
    async fn record_sign_in(
        &self,
        uow: &mut dyn UnitOfWork,
        person: UserId,
        entry: &crate::api::SignInRecord,
    ) -> Result<(), DomainError>;

    /// Read one person's history, newest first. Export requests all retained entries.
    ///
    /// # Errors
    /// Returns an error if storage fails.
    async fn sign_ins(
        &self,
        uow: &mut dyn UnitOfWork,
        person: UserId,
        limit: Option<u32>,
        only_completed: bool,
    ) -> Result<Vec<crate::api::SignInRecord>, DomainError>;

    /// Serializes the limit check, revocations and insertion per tenant and person.
    /// Returns events for revoked sessions so the caller can record them in the same transaction.
    ///
    /// # Errors
    ///
    /// Returns an error on refusal or storage failure.
    async fn admit(
        &self,
        uow: &mut dyn UnitOfWork,
        session: &Session,
        previous: Option<&TokenHash>,
        limit: SessionLimit,
    ) -> Result<Vec<crate::api::SessionEvent>, DomainError>;

    /// Stores a new session.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn insert(&self, uow: &mut dyn UnitOfWork, session: &Session) -> Result<(), DomainError>;

    /// Loads a session of the tenant by identifier.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: SessionId,
    ) -> Result<Option<Session>, DomainError>;

    /// Loads the session of the tenant whose token has the given hash.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn find_by_token_hash(
        &self,
        uow: &mut dyn UnitOfWork,
        hash: &TokenHash,
    ) -> Result<Option<Session>, DomainError>;

    /// Stores what can change in a session: its token hash, its last
    /// activity and its revocation.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` if the tenant has no such session.
    async fn update(&self, uow: &mut dyn UnitOfWork, session: &Session) -> Result<(), DomainError>;

    /// Returns a user's sessions that are not revoked and whose absolute
    /// expiry is after `now`, newest first. The caller filters out those
    /// that are idle for too long.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn list_for_user(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
        now: Timestamp,
    ) -> Result<Vec<Session>, DomainError>;

    /// Returns every session of a user the tenant still keeps, active or
    /// ended, newest first: for the export of the person's data.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn list_kept_for_user(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
    ) -> Result<Vec<Session>, DomainError>;
}

/// Stores and loads administrator sessions, at most one per session.
/// Every method works inside the tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait AdministratorSessionStore: Send + Sync {
    /// Loads the administrator session stored for a session of the
    /// tenant, in force or not.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn find_for_session(
        &self,
        uow: &mut dyn UnitOfWork,
        session_id: SessionId,
    ) -> Result<Option<AdministratorSession>, DomainError>;

    /// Stores an administrator session, replacing the one stored before
    /// for the same session, if any.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` if the tenant has no such session, or an error if
    /// storage fails.
    async fn put(
        &self,
        uow: &mut dyn UnitOfWork,
        administrator: &AdministratorSession,
    ) -> Result<(), DomainError>;
}
