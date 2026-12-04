//! The use cases of the security posture this context keeps: accepting a
//! finding, withdrawing an acceptance, listing them, and keeping the score
//! of each day.
//!
//! Specified in `docs/architecture/contexts/tenant.md`, "The security
//! posture", Decision 0116, and, for the posture getting worse, Decision
//! 0121.

use crate::application::ports::{PostureStore, TenantDirectory};
use crate::domain::posture::{
    AcceptFinding, ENDED_ACCEPTANCE_KEPT, MOST_ACCEPTANCES, PostureAcceptance, PostureAcceptanceId,
    PostureDay, PostureEvent, PostureSummary, TREND_DAYS, posture_acceptance_not_found,
};
use crate::domain::tenant::TenantStatus;
use hodor_kernel::{
    Caller, Clock, DomainError, EventEnvelope, EventMetadata, TenantContext, Timestamp, UnitOfWork,
    UnitOfWorkFactory,
};
use std::sync::Arc;
use time::{Date, Duration};

/// How often the server computes each active tenant's posture.
pub(crate) const COMPUTED_EVERY: Duration = Duration::hours(1);

/// Accepts findings, withdraws acceptances, and keeps the score of each
/// day of a tenant's posture.
#[derive(Clone)]
pub struct PostureService {
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    store: Arc<dyn PostureStore>,
    directory: Arc<dyn TenantDirectory>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for PostureService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostureService").finish_non_exhaustive()
    }
}

fn too_many() -> DomainError {
    DomainError::invalid(
        "tenant.posture_acceptances_too_many",
        "a tenant keeps at most 500 acceptances; withdraw some first",
    )
}

impl PostureService {
    /// Wires the use cases to their ports.
    #[must_use]
    pub fn new(
        units_of_work: Arc<dyn UnitOfWorkFactory>,
        store: Arc<dyn PostureStore>,
        directory: Arc<dyn TenantDirectory>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            units_of_work,
            store,
            directory,
            clock,
        }
    }

    /// The moment the posture is computed at.
    #[must_use]
    pub fn now(&self) -> Timestamp {
        self.clock.now()
    }

    /// Accepts a finding as a known risk, as `caller`. The interface checks
    /// first that the finding is in the posture. An acceptance the finding
    /// had is replaced, and those that ended 90 days or more before are
    /// removed.
    ///
    /// # Errors
    ///
    /// `Invalid` with `tenant.posture_acceptance_invalid` for a finding
    /// that breaks a rule, and with `tenant.posture_acceptances_too_many`
    /// past 500 acceptances.
    pub async fn accept(
        &self,
        tenant: &TenantContext,
        finding: AcceptFinding,
        caller: Caller,
    ) -> Result<PostureAcceptance, DomainError> {
        let now = self.clock.now();
        let (acceptance, event) = PostureAcceptance::accept(finding, caller.actor, now)?;
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.store
            .remove_acceptances_ended(uow.as_mut(), now - ENDED_ACCEPTANCE_KEPT)
            .await?;
        if let Some(earlier) = self
            .store
            .acceptance_of(uow.as_mut(), acceptance.check(), acceptance.object_id())
            .await?
        {
            self.store
                .remove_acceptance(uow.as_mut(), earlier.id())
                .await?;
        }
        if self.store.acceptances(uow.as_mut()).await?.len() >= MOST_ACCEPTANCES {
            return Err(too_many());
        }
        self.store
            .insert_acceptance(uow.as_mut(), &acceptance)
            .await?;
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await?;
        Ok(acceptance)
    }

    /// Withdraws an acceptance, as `caller`: its finding counts again.
    ///
    /// # Errors
    ///
    /// `NotFound` with `tenant.posture_acceptance_not_found` for one the
    /// tenant does not have.
    pub async fn withdraw(
        &self,
        tenant: &TenantContext,
        id: PostureAcceptanceId,
        caller: Caller,
    ) -> Result<(), DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let acceptance = self
            .store
            .acceptance(uow.as_mut(), id)
            .await?
            .ok_or_else(posture_acceptance_not_found)?;
        if !self.store.remove_acceptance(uow.as_mut(), id).await? {
            return Err(posture_acceptance_not_found());
        }
        self.record(uow.as_mut(), caller, &acceptance.withdrawn())?;
        uow.commit().await
    }

    /// The tenant's acceptances in force and those that ended in the last
    /// 90 days, the newest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn acceptances(
        &self,
        tenant: &TenantContext,
    ) -> Result<Vec<PostureAcceptance>, DomainError> {
        let now = self.clock.now();
        let mut uow = self.units_of_work.begin(tenant).await?;
        let mut listed: Vec<PostureAcceptance> = self
            .store
            .acceptances(uow.as_mut())
            .await?
            .into_iter()
            .filter(|acceptance| !acceptance.forgotten_at(now))
            .collect();
        listed.sort_by_key(|acceptance| {
            std::cmp::Reverse((acceptance.snapshot().accepted_at, acceptance.id()))
        });
        Ok(listed)
    }

    /// Keeps `summary`, computed at `at`, as the score of its day, and
    /// removes the days older than the trend. When a check fails that did
    /// not in the latest day kept before, records `tenant.posture_worsened`
    /// in the same transaction. The tenant's posture is held meanwhile, so
    /// two computations at once compare one after the other and record the
    /// event once.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn keep_day(
        &self,
        tenant: &TenantContext,
        summary: &PostureSummary,
        at: Timestamp,
    ) -> Result<PostureDay, DomainError> {
        let day = summary.day(at);
        let oldest = day.day - Duration::days(TREND_DAYS);
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.store.lock_posture(uow.as_mut()).await?;
        let previous = self.store.latest_day(uow.as_mut(), day.day).await?;
        let worsened = day.worsened_since(previous.as_ref());
        self.store.keep_day(uow.as_mut(), &day, oldest).await?;
        if let Some(event) = worsened {
            self.record(uow.as_mut(), Caller::system(), &event)?;
        }
        uow.commit().await?;
        Ok(day)
    }

    /// The scores of the 30 days before `today`, the oldest first, those
    /// that have one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn trend(
        &self,
        tenant: &TenantContext,
        today: Date,
    ) -> Result<Vec<PostureDay>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.store
            .days(uow.as_mut(), today - Duration::days(TREND_DAYS), today)
            .await
    }

    /// The active tenants whose posture was not computed in the last hour,
    /// which the server computes once an hour, so that a posture that gets
    /// worse is noticed within the hour.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory or storage fails.
    pub async fn tenants_due(&self) -> Result<Vec<TenantContext>, DomainError> {
        let now = self.clock.now();
        let mut due = Vec::new();
        for entry in self.directory.list().await? {
            if entry.status != TenantStatus::Active {
                continue;
            }
            // Each tenant comes from the directory, which lists every
            // tenant of the installation; its rows are read in its own
            // unit of work.
            let tenant = TenantContext::assume(entry.tenant_id);
            let mut uow = self.units_of_work.begin(&tenant).await?;
            let latest = self.store.latest_day(uow.as_mut(), now.date()).await?;
            if latest.is_none_or(|day| day.computed_at <= now - COMPUTED_EVERY) {
                due.push(tenant);
            }
        }
        Ok(due)
    }

    fn record(
        &self,
        uow: &mut dyn UnitOfWork,
        caller: Caller,
        event: &PostureEvent,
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
