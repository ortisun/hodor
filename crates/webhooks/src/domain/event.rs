//! What happens to endpoints, deliveries, alerts and audit streams, as the
//! audit log hears it.
//!
//! Events carry identifiers and event types. They never carry an address,
//! which can hold a token of the receiver's in its query, an email address,
//! nor a secret. None of them is in the catalog but `webhooks.alert_raised`:
//! a webhook never announces a change to webhooks.

use crate::domain::catalog::EventType;
use crate::domain::delivery::DeliveryId;
use crate::domain::endpoint::EndpointId;
use crate::domain::stream::AuditStreamId;
use hodor_kernel::{Actor, DomainEvent, EventId, Timestamp};
use serde::Serialize;

/// The event that raised an alert, as the alert carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AlertSource {
    /// The event's identifier, which names its record in the audit log.
    pub event_id: EventId,
    /// Its type.
    #[serde(rename = "type")]
    pub event_type: String,
    /// When it happened.
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: Timestamp,
    /// Who caused it.
    pub actor: Actor,
}

/// An event of the webhooks context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum WebhookEvent {
    /// An endpoint was registered.
    EndpointRegistered {
        /// The endpoint.
        endpoint_id: EndpointId,
        /// The event types it receives.
        event_types: Vec<EventType>,
    },
    /// Its subscriptions were replaced.
    SubscriptionsChanged {
        /// The endpoint.
        endpoint_id: EndpointId,
        /// The event types it receives now.
        event_types: Vec<EventType>,
    },
    /// Its secret was rotated.
    SecretRotated {
        /// The endpoint.
        endpoint_id: EndpointId,
        /// When the secret it replaced stops signing.
        #[serde(with = "time::serde::rfc3339::option")]
        previous_expires_at: Option<Timestamp>,
    },
    /// It was removed, with its secrets and deliveries.
    EndpointRemoved {
        /// The endpoint.
        endpoint_id: EndpointId,
    },
    /// A delivery was set aside.
    DeliverySetAside {
        /// The delivery.
        delivery_id: DeliveryId,
        /// Where it was going.
        endpoint_id: EndpointId,
        /// The event it carries.
        event_id: EventId,
        /// How many attempts were made.
        attempts: u32,
    },
    /// A set-aside delivery was asked for again.
    RedeliveryRequested {
        /// The delivery.
        delivery_id: DeliveryId,
        /// Where it goes.
        endpoint_id: EndpointId,
        /// The event it carries.
        event_id: EventId,
    },
    /// The security contacts or the alerts turned off were replaced.
    AlertSettingsChanged {
        /// How many security contacts there are now.
        contacts: u32,
        /// The alerts turned off, by name.
        turned_off: Vec<&'static str>,
    },
    /// An event raised an alert. The one event of the context in the
    /// catalog.
    AlertRaised {
        /// The alert's name.
        alert: &'static str,
        /// Its severity.
        severity: &'static str,
        /// The event that raised it.
        source: AlertSource,
        /// The source event's own fields, as the outbox holds them.
        data: serde_json::Value,
    },
    /// An audit stream was made.
    AuditStreamCreated {
        /// The stream.
        audit_stream_id: AuditStreamId,
        /// `syslog` or `json_lines`.
        format: &'static str,
        /// The sequence it starts after: the chain head.
        place: u64,
    },
    /// The secret of an audit stream was rotated.
    AuditStreamSecretRotated {
        /// The stream.
        audit_stream_id: AuditStreamId,
        /// When the secret it replaced stops signing.
        #[serde(with = "time::serde::rfc3339::option")]
        previous_expires_at: Option<Timestamp>,
    },
    /// An audit stream was removed, with its secrets.
    AuditStreamRemoved {
        /// The stream.
        audit_stream_id: AuditStreamId,
    },
    /// An attempt at once was asked for.
    AuditStreamRetryRequested {
        /// The stream.
        audit_stream_id: AuditStreamId,
    },
    /// A stream's attempts failed as many times in a row as they may.
    AuditStreamFailing {
        /// The stream.
        audit_stream_id: AuditStreamId,
        /// Its failed attempts in a row.
        attempts: u32,
        /// The sequence of the last record it delivered.
        place: u64,
    },
    /// A failing stream delivered again.
    AuditStreamRecovered {
        /// The stream.
        audit_stream_id: AuditStreamId,
        /// The sequence of the last record it delivered now.
        place: u64,
    },
}

impl DomainEvent for WebhookEvent {
    fn event_type(&self) -> &'static str {
        match self {
            Self::EndpointRegistered { .. } => "webhooks.endpoint_registered",
            Self::SubscriptionsChanged { .. } => "webhooks.subscriptions_changed",
            Self::SecretRotated { .. } => "webhooks.secret_rotated",
            Self::EndpointRemoved { .. } => "webhooks.endpoint_removed",
            Self::DeliverySetAside { .. } => "webhooks.delivery_set_aside",
            Self::RedeliveryRequested { .. } => "webhooks.redelivery_requested",
            Self::AlertSettingsChanged { .. } => "webhooks.alert_settings_changed",
            Self::AlertRaised { .. } => "webhooks.alert_raised",
            Self::AuditStreamCreated { .. } => "webhooks.audit_stream_created",
            Self::AuditStreamSecretRotated { .. } => "webhooks.audit_stream_secret_rotated",
            Self::AuditStreamRemoved { .. } => "webhooks.audit_stream_removed",
            Self::AuditStreamRetryRequested { .. } => "webhooks.audit_stream_retry_requested",
            Self::AuditStreamFailing { .. } => "webhooks.audit_stream_failing",
            Self::AuditStreamRecovered { .. } => "webhooks.audit_stream_recovered",
        }
    }
}
