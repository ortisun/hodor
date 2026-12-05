//! The use cases of break-glass accounts.
//!
//! Specified in `docs/architecture/contexts/identity.md`, "Break-glass
//! accounts", and Decision 0117.

use crate::application::ports::{BreakGlassAccountStore, UserRepository};
use crate::domain::break_glass::{
    BreakGlassAccount, BreakGlassEvent, BreakGlassUse, MAX_BREAK_GLASS_ACCOUNTS,
};
use hodor_kernel::{
    Actor, Caller, Clock, DomainError, EventEnvelope, EventMetadata, TenantContext, UnitOfWork,
    UnitOfWorkFactory, UserId,
};
use std::sync::Arc;

/// Marks break-glass accounts, takes the marks away, and records their
/// uses.
#[derive(Clone)]
pub struct BreakGlassService {
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    accounts: Arc<dyn BreakGlassAccountStore>,
    users: Arc<dyn UserRepository>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for BreakGlassService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BreakGlassService").finish_non_exhaustive()
    }
}

fn not_marked() -> DomainError {
    DomainError::not_found(
        "identity.break_glass_account_not_found",
        "the person is not a break-glass account",
    )
}

fn user_not_found() -> DomainError {
    DomainError::not_found("identity.user_not_found", "the user does not exist")
}

impl BreakGlassService {
    /// Wires the use cases to their ports.
    #[must_use]
    pub fn new(
        units_of_work: Arc<dyn UnitOfWorkFactory>,
        accounts: Arc<dyn BreakGlassAccountStore>,
        users: Arc<dyn UserRepository>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            units_of_work,
            accounts,
            users,
            clock,
        }
    }

    /// Marks a person as a break-glass account, or marks them again: the
    /// reason is replaced and the count of uses starts again from nothing.
    ///
    /// # Errors
    ///
    /// `NotFound` with `identity.user_not_found` when no user of the tenant
    /// has the identifier; `Invalid` with
    /// `identity.break_glass_account_not_a_person` or
    /// `identity.break_glass_reason_invalid`; `Conflict` with
    /// `identity.break_glass_accounts_too_many` when the tenant already
    /// marks ten others.
    pub async fn mark(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
        reason: &str,
        caller: Caller,
    ) -> Result<BreakGlassAccount, DomainError> {
        let now = self.clock.now();
        let mut uow = self.units_of_work.begin(tenant).await?;
        let user = self
            .users
            .get(uow.as_mut(), user_id)
            .await?
            .ok_or_else(user_not_found)?;
        let (account, event) = BreakGlassAccount::mark(&user, reason, caller.actor, now)?;
        let marked = self.accounts.list(uow.as_mut()).await?;
        let others = marked
            .iter()
            .filter(|account| account.user_id() != user_id)
            .count();
        if others >= MAX_BREAK_GLASS_ACCOUNTS {
            return Err(DomainError::conflict(
                "identity.break_glass_accounts_too_many",
                "a tenant marks at most ten break-glass accounts",
            ));
        }
        self.accounts.put(uow.as_mut(), &account).await?;
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await?;
        Ok(account)
    }

    /// Takes a person's mark away.
    ///
    /// # Errors
    ///
    /// `NotFound` with `identity.user_not_found` when no user of the tenant
    /// has the identifier, and `identity.break_glass_account_not_found`
    /// when the person is not marked.
    pub async fn unmark(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let Some(account) = self.accounts.get(uow.as_mut(), user_id).await? else {
            return Err(self.absent(uow.as_mut(), user_id).await);
        };
        self.accounts.remove(uow.as_mut(), user_id).await?;
        self.record(uow.as_mut(), caller, &account.unmarked())?;
        uow.commit().await
    }

    /// The mark of a person.
    ///
    /// # Errors
    ///
    /// As [`BreakGlassService::unmark`].
    pub async fn get(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
    ) -> Result<BreakGlassAccount, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        match self.accounts.get(uow.as_mut(), user_id).await? {
            Some(account) => Ok(account),
            None => Err(self.absent(uow.as_mut(), user_id).await),
        }
    }

    /// Every mark of the tenant, oldest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn list(
        &self,
        tenant: &TenantContext,
    ) -> Result<Vec<BreakGlassAccount>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.accounts.list(uow.as_mut()).await
    }

    /// Records a use of a person who may be a break-glass account: counts
    /// it and records `identity.break_glass_account_used`, with the person
    /// as the actor, when they are marked, and does nothing otherwise.
    /// Answers whether they are marked.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails: the caller must then refuse what
    /// it was doing, so that a use is never silent.
    pub async fn record_use(
        &self,
        tenant: &TenantContext,
        user_id: UserId,
        how: BreakGlassUse,
        session_id: Option<String>,
        caller: Caller,
    ) -> Result<bool, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let Some(account) = self.accounts.get(uow.as_mut(), user_id).await? else {
            return Ok(false);
        };
        let (account, event) = account.used(how, session_id, self.clock.now());
        self.accounts.put(uow.as_mut(), &account).await?;
        let caller = Caller {
            actor: Actor::User(user_id),
            correlation_id: caller.correlation_id,
        };
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await?;
        Ok(true)
    }

    /// Why a person has no mark: they are no user of the tenant, or they
    /// are not marked.
    async fn absent(&self, uow: &mut dyn UnitOfWork, user_id: UserId) -> DomainError {
        match self.users.get(uow, user_id).await {
            Ok(Some(_)) => not_marked(),
            Ok(None) => user_not_found(),
            Err(error) => error,
        }
    }

    fn record(
        &self,
        uow: &mut dyn UnitOfWork,
        caller: Caller,
        event: &BreakGlassEvent,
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
