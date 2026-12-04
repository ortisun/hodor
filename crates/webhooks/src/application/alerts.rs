//! Alerts: the tenant's choices, and the outbox handler that raises an
//! alert once per event. See `docs/architecture/contexts/webhooks.md`,
//! "Alerts".

use crate::application::ports::{AlertMailbox, AlertNotice, AlertSettingsStore};
use crate::domain::alert::{Alert, AlertSettings};
use hodor_kernel::{
    Caller, Clock, DomainError, EventEnvelope, EventHandler, EventMetadata, TenantContext,
    UnitOfWork, UnitOfWorkFactory, to_the_microsecond,
};
use std::sync::Arc;

/// Reads and replaces a tenant's choices of alerts.
#[derive(Clone)]
pub struct AlertService {
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    store: Arc<dyn AlertSettingsStore>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for AlertService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlertService").finish_non_exhaustive()
    }
}

impl AlertService {
    /// Wires the use cases to their ports.
    #[must_use]
    pub fn new(
        units_of_work: Arc<dyn UnitOfWorkFactory>,
        store: Arc<dyn AlertSettingsStore>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            units_of_work,
            store,
            clock,
        }
    }

    /// The tenant's choices: a new tenant's when it never changed them.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn settings(&self, tenant: &TenantContext) -> Result<AlertSettings, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        Ok(self.store.get(uow.as_mut()).await?.unwrap_or_default())
    }

    /// Replaces the security contacts and the alerts turned off, as
    /// `caller`, and records `webhooks.alert_settings_changed`.
    ///
    /// # Errors
    ///
    /// Returns `webhooks.security_contacts_invalid` or
    /// `webhooks.alert_unknown`.
    pub async fn replace<S: AsRef<str> + Sync, T: AsRef<str> + Sync>(
        &self,
        tenant: &TenantContext,
        security_contacts: &[S],
        turned_off: &[T],
        caller: Caller,
    ) -> Result<AlertSettings, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let mut settings = self.store.lock(uow.as_mut()).await?.unwrap_or_default();
        let event = settings.replace(
            security_contacts,
            turned_off,
            to_the_microsecond(self.clock.now()),
        )?;
        self.store.save(uow.as_mut(), &settings).await?;
        let metadata = EventMetadata::new(
            uow.tenant().tenant_id(),
            caller.actor,
            caller.correlation_id,
            self.clock.as_ref(),
        );
        uow.record_event(EventEnvelope::new(metadata, &event)?);
        uow.commit().await?;
        settings.version += 1;
        Ok(settings)
    }
}

/// The outbox handler `alerts`: for an event that raises an alert the
/// tenant has on, records `webhooks.alert_raised` and enqueues an email for
/// each security contact, inside the transaction in which the dispatcher
/// marks the event dispatched, so an event raises its alert exactly once.
#[derive(Clone)]
pub struct AlertRaiser {
    store: Arc<dyn AlertSettingsStore>,
    mailbox: Arc<dyn AlertMailbox>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for AlertRaiser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlertRaiser").finish_non_exhaustive()
    }
}

impl AlertRaiser {
    /// Wires the handler to its ports.
    #[must_use]
    pub fn new(
        store: Arc<dyn AlertSettingsStore>,
        mailbox: Arc<dyn AlertMailbox>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            store,
            mailbox,
            clock,
        }
    }
}

#[async_trait::async_trait]
impl EventHandler for AlertRaiser {
    fn name(&self) -> &'static str {
        "alerts"
    }

    fn handles(&self, event_type: &str) -> bool {
        Alert::raised_by(event_type).is_some()
    }

    async fn handle(
        &self,
        uow: &mut dyn UnitOfWork,
        event: &EventEnvelope,
    ) -> Result<(), DomainError> {
        // The unit of work is the event's tenant: only its choices are
        // read, whatever the event says.
        if event.metadata.tenant_id != uow.tenant().tenant_id() {
            return Err(DomainError::internal(
                "webhooks.tenant_mismatch",
                "an event was handed over in another tenant",
            ));
        }
        let Some(alert) = Alert::raised_by(&event.event_type) else {
            return Ok(());
        };
        let settings = self.store.get(uow).await?.unwrap_or_default();
        if !settings.is_on(alert) {
            return Ok(());
        }
        let caller = Caller::system();
        let metadata = EventMetadata::new(
            uow.tenant().tenant_id(),
            caller.actor,
            caller.correlation_id,
            self.clock.as_ref(),
        );
        let raised = EventEnvelope::new(metadata, &alert.raised(event))?;
        let notice = AlertNotice {
            alert,
            alert_id: raised.metadata.event_id,
            occurred_at: event.metadata.occurred_at,
            raised_at: raised.metadata.occurred_at,
        };
        uow.record_event(raised);
        if !settings.security_contacts.is_empty() {
            self.mailbox
                .enqueue(uow, &settings.security_contacts, &notice)
                .await?;
        }
        Ok(())
    }
}
