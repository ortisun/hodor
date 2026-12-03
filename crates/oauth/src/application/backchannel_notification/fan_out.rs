//! The outbox handler: one notification for every answered request of a
//! client of the ping or push mode.

use crate::application::backchannel_authentication::BackchannelRequestStore;
use crate::application::backchannel_notification::ports::BackchannelNotificationStore;
use crate::domain::backchannel_authentication::BackchannelRequestId;
use crate::domain::backchannel_notification::BackchannelNotification;
use hodor_kernel::{Clock, DomainError, EventEnvelope, EventHandler, UnitOfWork};
use std::sync::Arc;

/// The event of a request the person approved.
pub const BACKCHANNEL_APPROVED: &str = "oauth.backchannel_authentication_approved";

/// The event of a request the person denied.
pub const BACKCHANNEL_DENIED: &str = "oauth.backchannel_authentication_denied";

/// Makes the notification of an answered request, inside the transaction
/// in which the outbox dispatcher marks the answer dispatched: an answer
/// leads to its notification exactly once. Nothing leaves the database
/// here; the worker's loop sends it.
#[derive(Clone)]
pub struct BackchannelNotificationFanOut {
    requests: Arc<dyn BackchannelRequestStore>,
    notifications: Arc<dyn BackchannelNotificationStore>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for BackchannelNotificationFanOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackchannelNotificationFanOut")
            .finish_non_exhaustive()
    }
}

fn unreadable() -> DomainError {
    DomainError::internal(
        "oauth.backchannel_event_unreadable",
        "an answer to a backchannel authentication request could not be read",
    )
    .with_detail("request_id")
}

impl BackchannelNotificationFanOut {
    /// Wires the handler to its ports.
    #[must_use]
    pub fn new(
        requests: Arc<dyn BackchannelRequestStore>,
        notifications: Arc<dyn BackchannelNotificationStore>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            requests,
            notifications,
            clock,
        }
    }
}

#[async_trait::async_trait]
impl EventHandler for BackchannelNotificationFanOut {
    fn name(&self) -> &'static str {
        "oauth_backchannel_notification"
    }

    fn handles(&self, event_type: &str) -> bool {
        event_type == BACKCHANNEL_APPROVED || event_type == BACKCHANNEL_DENIED
    }

    async fn handle(
        &self,
        uow: &mut dyn UnitOfWork,
        event: &EventEnvelope,
    ) -> Result<(), DomainError> {
        // The unit of work is the event's tenant: only its requests are
        // found, whatever the event says.
        if event.metadata.tenant_id != uow.tenant().tenant_id() {
            return Err(DomainError::internal(
                "oauth.tenant_mismatch",
                "an event was handed over in another tenant",
            ));
        }
        let id: BackchannelRequestId = event
            .payload
            .get("request_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(unreadable)?
            .parse()
            .map_err(|_| unreadable())?;
        // Everything else is read from the request, in its tenant: its
        // client and the mode it was made in.
        let Some(request) = self.requests.get_for_update(uow, id).await? else {
            return Ok(());
        };
        let state = request.snapshot();
        let Some(notification) = BackchannelNotification::make(
            id,
            state.client_id,
            state.delivery_mode,
            self.clock.now(),
        ) else {
            return Ok(());
        };
        // Handled again after a failure, the event finds its notification
        // made and makes none twice.
        self.notifications.insert(uow, &notification).await?;
        Ok(())
    }
}
