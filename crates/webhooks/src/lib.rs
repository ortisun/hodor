//! The webhooks context.
//!
//! Tells other systems and people what happened in a tenant, three ways.
//! A tenant registers endpoints and subscribes each to types of event;
//! when such an event is dispatched from the outbox, one delivery is made
//! for each subscribed endpoint, and the worker sends it, signed as
//! Standard Webhooks says, with growing waits between attempts, until it
//! is delivered or set aside. Five kinds of administrative activity raise
//! an alert, once per event, to the endpoints and the tenant's security
//! contacts. An audit stream sends the tenant's audit log, in order, to a
//! security event management system.
//!
//! The specification is `docs/architecture/contexts/webhooks.md`; this
//! crate follows it. Why it is a context of its own is Decision 0032;
//! alerts and streams are Decision 0121.

mod application;
mod domain;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

/// What other crates may use from this context.
pub mod api {
    pub use crate::application::alerts::{AlertRaiser, AlertService};
    pub use crate::application::delivery::{
        AttemptOutcome, DeliverySettings, Lease, SenderPorts, WebhookSender,
    };
    pub use crate::application::fan_out::WebhookFanOut;
    pub use crate::application::ports::{
        AlertMailbox, AlertNotice, AlertSettingsStore, AuditStreamStore, DeliveryQuery,
        DeliveryStore, DueAuditStreams, DueDeliveries, EndpointStore, HmacSha256, StreamRecords,
        SyslogSender,
    };
    pub use crate::application::service::{
        EndpointDetails, RegisterEndpoint, SecretInForce, WebhookService,
    };
    pub use crate::application::streams::{
        AuditStreamDetails, AuditStreamPorts, AuditStreamSender, AuditStreamService,
        CreateAuditStream, StreamLease, StreamOutcome, StreamSenderPorts, StreamSettings,
    };
    pub use crate::domain::alert::{
        ALERT_EMAIL_LIFETIME, Alert, AlertSettings, AlertSeverity, MAX_SECURITY_CONTACTS,
        SECURITY_CONTACT_LENGTH,
    };
    pub use crate::domain::catalog::{CATALOG, EventType, is_published};
    pub use crate::domain::delivery::{
        Delivery, DeliveryId, DeliverySnapshot, DeliveryStatus, MAX_ERROR_LENGTH,
        MAX_PAYLOAD_BYTES, RetryPolicy,
    };
    pub use crate::domain::endpoint::{
        Endpoint, EndpointId, EndpointSnapshot, MAX_DESCRIPTION_LENGTH, MAX_ENDPOINTS,
        MAX_URL_LENGTH, event_types,
    };
    pub use crate::domain::event::{AlertSource, WebhookEvent};
    pub use crate::domain::secret::{
        DEFAULT_OVERLAP_HOURS, MAX_OVERLAP_HOURS, SECRET_BYTES, SECRET_PREFIX,
        SIGNING_SECRET_PURPOSE, SigningSecret, SigningSecretId,
    };
    pub use crate::domain::signature::{envelope, signature_header, signed_content};
    pub use crate::domain::stream::{
        AuditStream, AuditStreamId, AuditStreamSecret, AuditStreamSecretId, AuditStreamSnapshot,
        MAX_AUDIT_STREAMS, MAX_CERTIFICATE_AUTHORITY_CERTIFICATES,
        MAX_CERTIFICATE_AUTHORITY_LENGTH, MAX_STREAM_ADDRESS_LENGTH, MAX_STREAM_BODY_BYTES,
        SYSLOG_STRUCTURED_DATA_ID, StreamFormat, StreamRecord, StreamStatus, batch_id,
        json_lines_batch, json_lines_body, syslog_frame,
    };
}
