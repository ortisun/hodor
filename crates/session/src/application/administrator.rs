//! The use case of the admin console's administrator sessions.
//!
//! Specified in `docs/architecture/admin-console.md`, "Administrator
//! sessions", and Decision 0115.

use crate::application::ports::AdministratorSessionStore;
use crate::domain::administrator::{AdministratorRequirement, AdministratorSession, Admission};
use crate::domain::session::Session;
use hodor_kernel::{
    Caller, Clock, DomainError, EventEnvelope, EventMetadata, TenantContext, UnitOfWorkFactory,
};
use std::sync::Arc;

/// Finds, extends and starts administrator sessions.
#[derive(Clone)]
pub struct AdministratorSessionService {
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    administrators: Arc<dyn AdministratorSessionStore>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for AdministratorSessionService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdministratorSessionService")
            .finish_non_exhaustive()
    }
}

impl AdministratorSessionService {
    /// Wires the use case to its ports.
    #[must_use]
    pub fn new(
        units_of_work: Arc<dyn UnitOfWorkFactory>,
        administrators: Arc<dyn AdministratorSessionStore>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            units_of_work,
            administrators,
            clock,
        }
    }

    /// Admits a request of the console for `session`, which the console
    /// interface has just recognized: returns the administrator session
    /// in force, after recording the activity, or a new one started now;
    /// `None` when the person must prove who they are again.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn admit(
        &self,
        tenant: &TenantContext,
        session: &Session,
        requirement: AdministratorRequirement,
        caller: Caller,
    ) -> Result<Option<AdministratorSession>, DomainError> {
        let now = self.clock.now();
        let mut uow = self.units_of_work.begin(tenant).await?;
        let previous = self
            .administrators
            .find_for_session(uow.as_mut(), session.id())
            .await?;
        match AdministratorSession::admit(previous, session, requirement, now) {
            Admission::Continued {
                administrator,
                changed,
            } => {
                if changed {
                    self.administrators
                        .put(uow.as_mut(), &administrator)
                        .await?;
                    uow.commit().await?;
                }
                Ok(Some(administrator))
            }
            Admission::Started {
                administrator,
                event,
            } => {
                self.administrators
                    .put(uow.as_mut(), &administrator)
                    .await?;
                let metadata = EventMetadata::new(
                    tenant.tenant_id(),
                    caller.actor,
                    caller.correlation_id,
                    self.clock.as_ref(),
                );
                uow.record_event(EventEnvelope::new(metadata, &event)?);
                uow.commit().await?;
                Ok(Some(administrator))
            }
            Admission::ReauthenticationRequired => Ok(None),
        }
    }
}
