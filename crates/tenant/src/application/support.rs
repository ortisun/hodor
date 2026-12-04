//! The use cases of support grants.
//!
//! Specified in `docs/architecture/contexts/tenant.md`, "Support grants",
//! and Decision 0117. The platform's side works from inside the system
//! tenant and reaches the other tenant through the directory, as the
//! deletion of a tenant does; the tenant's side works in its own unit of
//! work.

use crate::application::ports::{SupportGrantStore, TenantDirectory};
use crate::domain::slug::Slug;
use crate::domain::support::{
    EndedBy, SupportGrant, SupportGrantEvent, SupportGrantId, SupportGrantState, SupportRequest,
    not_in_force, support_grant_not_found,
};
use crate::domain::tenant::TenantStatus;
use hodor_kernel::{
    Actor, Caller, Clock, DomainError, EventEnvelope, EventMetadata, TenantContext, UnitOfWork,
    UnitOfWorkFactory, UserId,
};
use std::sync::Arc;

/// How many grants a listing gives, the most recent.
pub const LISTED_SUPPORT_GRANTS: usize = 100;

/// Asks for, answers, ends and admits reads through support grants.
#[derive(Clone)]
pub struct SupportGrantService {
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    grants: Arc<dyn SupportGrantStore>,
    directory: Arc<dyn TenantDirectory>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for SupportGrantService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SupportGrantService")
            .finish_non_exhaustive()
    }
}

fn tenant_not_found() -> DomainError {
    DomainError::not_found("tenant.not_found", "the tenant does not exist")
}

/// A read admitted through a grant, as the interface describes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SupportRead<'a> {
    /// The platform administrator reading, by their identifier in the
    /// system tenant.
    pub person: UserId,
    /// The permission of the operation.
    pub permission: &'a str,
    /// The operation, a method and a path with its parameters named.
    pub operation: &'a str,
    /// The path read.
    pub path: &'a str,
}

impl SupportGrantService {
    /// Wires the use cases to their ports.
    #[must_use]
    pub fn new(
        units_of_work: Arc<dyn UnitOfWorkFactory>,
        grants: Arc<dyn SupportGrantStore>,
        directory: Arc<dyn TenantDirectory>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            units_of_work,
            grants,
            directory,
            clock,
        }
    }

    /// The system tenant, found in the directory, never in a request: where
    /// a platform administrator's token is checked.
    ///
    /// # Errors
    ///
    /// `NotFound` with `tenant.not_found` when the installation has no
    /// system tenant, or an error if the lookup fails.
    pub async fn system(&self) -> Result<TenantContext, DomainError> {
        let entry = self
            .directory
            .find_by_slug(Slug::system().as_str())
            .await?
            .ok_or_else(tenant_not_found)?;
        // The system tenant's identifier comes from the directory, which is
        // how the platform's side is found at all.
        Ok(TenantContext::assume(entry.tenant_id))
    }

    /// The tenant `slug` names, reached from `from`, which must be the
    /// system tenant.
    async fn reach(&self, from: &TenantContext, slug: &str) -> Result<Reached, DomainError> {
        let system = self.system().await?;
        if system.tenant_id() != from.tenant_id() {
            return Err(tenant_not_found());
        }
        let entry = self
            .directory
            .find_by_slug(slug)
            .await?
            .ok_or_else(tenant_not_found)?;
        if entry.tenant_id == system.tenant_id() {
            return Err(DomainError::conflict(
                "tenant.system_tenant_protected",
                "the system tenant is never reached through a support grant",
            ));
        }
        // The one crossing of this context: the tenant comes from the
        // directory, and the request from inside the system tenant.
        Ok(Reached {
            context: TenantContext::assume(entry.tenant_id),
            status: entry.status,
        })
    }

    /// Asks the tenant `slug` names for a grant, from `from`, the system
    /// tenant, as `caller`, a platform administrator.
    ///
    /// # Errors
    ///
    /// `NotFound` with `tenant.not_found` when `from` is not the system
    /// tenant or no tenant has the slug; `Conflict` with
    /// `tenant.system_tenant_protected` for the system tenant and
    /// `tenant.not_active` for a tenant that is not active; `Invalid` for
    /// a request that breaks a rule.
    pub async fn ask(
        &self,
        from: &TenantContext,
        slug: &str,
        request: SupportRequest,
        caller: Caller,
    ) -> Result<SupportGrant, DomainError> {
        let reached = self.reach(from, slug).await?;
        if reached.status != TenantStatus::Active {
            return Err(DomainError::conflict(
                "tenant.not_active",
                "the tenant is not active",
            ));
        }
        let (grant, event) = SupportGrant::request(request, self.clock.now())?;
        let mut uow = self.units_of_work.begin(&reached.context).await?;
        self.grants.insert(uow.as_mut(), &grant).await?;
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await?;
        Ok(grant)
    }

    /// The grants asked of the tenant `slug` names, newest first, read
    /// from `from`, the system tenant.
    ///
    /// # Errors
    ///
    /// As [`SupportGrantService::ask`], but for a tenant that is not
    /// active, whose grants are still read.
    pub async fn asked(
        &self,
        from: &TenantContext,
        slug: &str,
    ) -> Result<Vec<SupportGrant>, DomainError> {
        let reached = self.reach(from, slug).await?;
        self.list(&reached.context).await
    }

    /// One grant asked of the tenant `slug` names, read from `from`.
    ///
    /// # Errors
    ///
    /// As [`SupportGrantService::asked`], and `NotFound` with
    /// `tenant.support_grant_not_found`.
    pub async fn asked_one(
        &self,
        from: &TenantContext,
        slug: &str,
        id: SupportGrantId,
    ) -> Result<SupportGrant, DomainError> {
        let reached = self.reach(from, slug).await?;
        self.get(&reached.context, id).await
    }

    /// Withdraws a grant asked of the tenant `slug` names, from `from`, as
    /// `caller`, a platform administrator: ends it at once.
    ///
    /// # Errors
    ///
    /// As [`SupportGrantService::asked_one`], and `Conflict` with
    /// `tenant.support_grant_invalid_transition` for a grant that is
    /// neither waiting nor in force.
    pub async fn withdraw(
        &self,
        from: &TenantContext,
        slug: &str,
        id: SupportGrantId,
        caller: Caller,
    ) -> Result<SupportGrant, DomainError> {
        let reached = self.reach(from, slug).await?;
        self.change(&reached.context, id, caller, |grant, actor, now| {
            grant.end(actor, EndedBy::Platform, now)
        })
        .await
    }

    /// The tenant's grants, the 100 asked most recently, newest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn list(&self, tenant: &TenantContext) -> Result<Vec<SupportGrant>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.grants.list(uow.as_mut(), LISTED_SUPPORT_GRANTS).await
    }

    /// One of the tenant's grants.
    ///
    /// # Errors
    ///
    /// `NotFound` with `tenant.support_grant_not_found`.
    pub async fn get(
        &self,
        tenant: &TenantContext,
        id: SupportGrantId,
    ) -> Result<SupportGrant, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.grants
            .get(uow.as_mut(), id)
            .await?
            .ok_or_else(support_grant_not_found)
    }

    /// Approves a grant waiting for the tenant's answer.
    ///
    /// # Errors
    ///
    /// `NotFound` with `tenant.support_grant_not_found`, and `Conflict`
    /// with `tenant.support_grant_invalid_transition` unless it waits.
    pub async fn approve(
        &self,
        tenant: &TenantContext,
        id: SupportGrantId,
        caller: Caller,
    ) -> Result<SupportGrant, DomainError> {
        self.change(tenant, id, caller, SupportGrant::approve).await
    }

    /// Denies a grant waiting for the tenant's answer.
    ///
    /// # Errors
    ///
    /// As [`SupportGrantService::approve`].
    pub async fn deny(
        &self,
        tenant: &TenantContext,
        id: SupportGrantId,
        caller: Caller,
    ) -> Result<SupportGrant, DomainError> {
        self.change(tenant, id, caller, SupportGrant::deny).await
    }

    /// Ends a grant waiting or in force, for the tenant.
    ///
    /// # Errors
    ///
    /// `NotFound` with `tenant.support_grant_not_found`, and `Conflict`
    /// with `tenant.support_grant_invalid_transition` for a grant that is
    /// neither waiting nor in force.
    pub async fn end(
        &self,
        tenant: &TenantContext,
        id: SupportGrantId,
        caller: Caller,
    ) -> Result<SupportGrant, DomainError> {
        self.change(tenant, id, caller, |grant, actor, now| {
            grant.end(actor, EndedBy::Tenant, now)
        })
        .await
    }

    /// Where `grant` is now.
    #[must_use]
    pub fn state_of(&self, grant: &SupportGrant) -> SupportGrantState {
        grant.state_at(self.clock.now())
    }

    /// The grant `id` of `tenant`, if it is in force now and was asked by
    /// `person`. Records nothing.
    ///
    /// # Errors
    ///
    /// `Forbidden` with `tenant.support_grant_not_in_force` when the tenant
    /// has no such grant, or it is another person's, or not in force.
    pub async fn in_force(
        &self,
        tenant: &TenantContext,
        id: SupportGrantId,
        person: UserId,
    ) -> Result<SupportGrant, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let grant = self
            .grants
            .get(uow.as_mut(), id)
            .await?
            .filter(|grant| {
                grant.snapshot().requested_by == person
                    && grant.state_at(self.clock.now()) == SupportGrantState::Active
            })
            .ok_or_else(not_in_force)?;
        Ok(grant)
    }

    /// Admits a read through the grant `id` of `tenant`, and records it in
    /// the tenant's audit log, with the person as the actor, before it is
    /// answered.
    ///
    /// # Errors
    ///
    /// `Forbidden` with `tenant.support_grant_not_in_force` when the tenant
    /// has no such grant, or it is another person's, or not in force;
    /// `Forbidden` with `tenant.support_grant_outside_scope` when it does
    /// not hold the permission; any other error when the read could not be
    /// recorded, in which case the read must not be answered.
    pub async fn admit(
        &self,
        tenant: &TenantContext,
        id: SupportGrantId,
        read: SupportRead<'_>,
        caller: Caller,
    ) -> Result<SupportGrant, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let grant = self
            .grants
            .get(uow.as_mut(), id)
            .await?
            .ok_or_else(not_in_force)?;
        grant.admit(read.person, read.permission, self.clock.now())?;
        let event = SupportGrantEvent::Used {
            grant_id: id,
            operation: read.operation.to_owned(),
            path: read.path.to_owned(),
        };
        let caller = Caller {
            actor: Actor::User(read.person),
            correlation_id: caller.correlation_id,
        };
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await?;
        Ok(grant)
    }

    async fn change(
        &self,
        tenant: &TenantContext,
        id: SupportGrantId,
        caller: Caller,
        transition: impl FnOnce(
            &mut SupportGrant,
            Actor,
            hodor_kernel::Timestamp,
        ) -> Result<SupportGrantEvent, DomainError>,
    ) -> Result<SupportGrant, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let mut grant = self
            .grants
            .get(uow.as_mut(), id)
            .await?
            .ok_or_else(support_grant_not_found)?;
        let event = transition(&mut grant, caller.actor, self.clock.now())?;
        self.grants.update(uow.as_mut(), &grant).await?;
        self.record(uow.as_mut(), caller, &event)?;
        uow.commit().await?;
        let mut snapshot = grant.snapshot().clone();
        snapshot.version += 1;
        Ok(SupportGrant::from_snapshot(snapshot))
    }

    fn record(
        &self,
        uow: &mut dyn UnitOfWork,
        caller: Caller,
        event: &SupportGrantEvent,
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

/// A tenant reached from the system tenant.
struct Reached {
    context: TenantContext,
    status: TenantStatus,
}
