//! What the webhooks context needs from storage, from cryptography, from
//! the audit log and the notification queue, and from syslog over TLS.
//! Outbound HTTP, the check of an address and the secret box are ports of
//! the kernel.

use crate::domain::alert::{Alert, AlertSettings};
use crate::domain::delivery::{Delivery, DeliveryId, DeliveryStatus};
use crate::domain::endpoint::{Endpoint, EndpointId};
use crate::domain::secret::{SigningSecret, SigningSecretId};
use crate::domain::stream::{
    AuditStream, AuditStreamId, AuditStreamSecret, AuditStreamSecretId, StreamRecord,
};
use hodor_kernel::{DomainError, EventId, TenantId, Timestamp, UnitOfWork};

/// Stores the endpoints of a tenant, their subscriptions and their sealed
/// secrets. Every method works inside the tenant the unit of work is bound
/// to.
#[async_trait::async_trait]
pub trait EndpointStore: Send + Sync {
    /// Stores a new endpoint with its subscriptions.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        endpoint: &Endpoint,
    ) -> Result<(), DomainError>;

    /// Reads an endpoint of the tenant.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: EndpointId,
    ) -> Result<Option<Endpoint>, DomainError>;

    /// Reads an endpoint and holds it until the unit of work ends, so that
    /// whatever else holds it waits: rotations of its secret, and the
    /// counting of its leased deliveries.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn lock(
        &self,
        uow: &mut dyn UnitOfWork,
        id: EndpointId,
    ) -> Result<Option<Endpoint>, DomainError>;

    /// Up to `limit` endpoints of the tenant whose identifier comes after
    /// `after`, in the order of their identifiers.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
        after: Option<EndpointId>,
        limit: u32,
    ) -> Result<Vec<Endpoint>, DomainError>;

    /// How many endpoints the tenant has. Until the unit of work ends, a
    /// second count of the same tenant waits, so that two registrations
    /// count one after the other.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn count(&self, uow: &mut dyn UnitOfWork) -> Result<u32, DomainError>;

    /// Stores a changed endpoint and replaces its subscriptions, if it
    /// still has the version it was read at.
    ///
    /// # Errors
    ///
    /// Returns `webhooks.endpoint_changed` if it changed meanwhile, and
    /// `webhooks.endpoint_not_found` if the tenant has no such endpoint.
    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        endpoint: &Endpoint,
    ) -> Result<(), DomainError>;

    /// Removes an endpoint with its subscriptions, secrets and deliveries.
    /// Answers whether there was one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove(&self, uow: &mut dyn UnitOfWork, id: EndpointId) -> Result<bool, DomainError>;

    /// The endpoints of the tenant that were subscribed to `event_type`
    /// when an event of it happened, at `happened_at`: a subscription that
    /// began later is left out.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn subscribed_to(
        &self,
        uow: &mut dyn UnitOfWork,
        event_type: &str,
        happened_at: Timestamp,
    ) -> Result<Vec<EndpointId>, DomainError>;

    /// Stores a new secret of an endpoint.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails, or if the tenant has no such
    /// endpoint.
    async fn add_secret(
        &self,
        uow: &mut dyn UnitOfWork,
        secret: &SigningSecret,
    ) -> Result<(), DomainError>;

    /// Every stored secret of an endpoint, newest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn secrets(
        &self,
        uow: &mut dyn UnitOfWork,
        endpoint: EndpointId,
    ) -> Result<Vec<SigningSecret>, DomainError>;

    /// Sets when a secret stops signing.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn end_secret(
        &self,
        uow: &mut dyn UnitOfWork,
        id: SigningSecretId,
        expires_at: Timestamp,
    ) -> Result<(), DomainError>;

    /// Removes the secrets of an endpoint that stopped signing at `now`.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove_ended_secrets(
        &self,
        uow: &mut dyn UnitOfWork,
        endpoint: EndpointId,
        now: Timestamp,
    ) -> Result<u64, DomainError>;
}

/// Which deliveries to list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeliveryQuery {
    /// Only those of this endpoint.
    pub endpoint: Option<EndpointId>,
    /// Only those in this status.
    pub status: Option<DeliveryStatus>,
}

/// Stores the deliveries of a tenant. Every method works inside the tenant
/// the unit of work is bound to.
#[async_trait::async_trait]
pub trait DeliveryStore: Send + Sync {
    /// Stores a new delivery, unless the endpoint already has one of the
    /// same event. Answers whether it was stored.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails, or if the tenant has no such
    /// endpoint.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        delivery: &Delivery,
    ) -> Result<bool, DomainError>;

    /// Reads a delivery of the tenant.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: DeliveryId,
    ) -> Result<Option<Delivery>, DomainError>;

    /// Takes a delivery for a lease: holds it until the unit of work ends.
    /// Finds nothing if another unit of work holds it: it is skipped, not
    /// waited for.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn take(
        &self,
        uow: &mut dyn UnitOfWork,
        id: DeliveryId,
    ) -> Result<Option<Delivery>, DomainError>;

    /// Reads a delivery and holds it until the unit of work ends, waiting
    /// for whoever holds it now.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn lock(
        &self,
        uow: &mut dyn UnitOfWork,
        id: DeliveryId,
    ) -> Result<Option<Delivery>, DomainError>;

    /// How many deliveries of an endpoint are pending and leased past
    /// `now`.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn leased(
        &self,
        uow: &mut dyn UnitOfWork,
        endpoint: EndpointId,
        now: Timestamp,
    ) -> Result<u32, DomainError>;

    /// Stores what happened to a delivery.
    ///
    /// # Errors
    ///
    /// Returns `webhooks.delivery_not_found` if the tenant has no such
    /// delivery.
    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        delivery: &Delivery,
    ) -> Result<(), DomainError>;

    /// Up to `limit` deliveries of the tenant that match `query`, newest
    /// first, starting after `after`.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
        query: DeliveryQuery,
        after: Option<DeliveryId>,
        limit: u32,
    ) -> Result<Vec<Delivery>, DomainError>;
}

/// Finds deliveries that are due, across tenants. The one port of this
/// context that is not bound to a tenant; only the worker is given it.
#[async_trait::async_trait]
pub trait DueDeliveries: Send + Sync {
    /// Up to `limit` pending deliveries due at `now` and not leased past
    /// it, the longest waiting first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn due(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> Result<Vec<(TenantId, DeliveryId)>, DomainError>;
}

/// HMAC-SHA256.
pub trait HmacSha256: Send + Sync {
    /// The HMAC-SHA256 of `message` under `key`.
    fn mac(&self, key: &[u8], message: &[u8]) -> [u8; 32];
}

/// Stores a tenant's choices of alerts. Every method works inside the
/// tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait AlertSettingsStore: Send + Sync {
    /// The tenant's choices, or `None` when it never changed them.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn get(&self, uow: &mut dyn UnitOfWork) -> Result<Option<AlertSettings>, DomainError>;

    /// The tenant's choices, holding them until the unit of work ends, so
    /// that two changes of one tenant happen one after the other.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn lock(&self, uow: &mut dyn UnitOfWork) -> Result<Option<AlertSettings>, DomainError>;

    /// Stores the tenant's choices, one more version than `settings` says.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn save(
        &self,
        uow: &mut dyn UnitOfWork,
        settings: &AlertSettings,
    ) -> Result<(), DomainError>;
}

/// What the email of an alert says. Never the source event's data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertNotice {
    /// The alert.
    pub alert: Alert,
    /// The identifier of the alert's own event.
    pub alert_id: EventId,
    /// When the event that raised it occurred.
    pub occurred_at: Timestamp,
    /// When the alert was raised; the email expires a day after.
    pub raised_at: Timestamp,
}

/// Enqueues the email of an alert to a tenant's security contacts, inside
/// the unit of work of the handler that raises it: the emails exist if and
/// only if the alert does.
#[async_trait::async_trait]
pub trait AlertMailbox: Send + Sync {
    /// Enqueues one email for each of `recipients`.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails or a message is refused.
    async fn enqueue(
        &self,
        uow: &mut dyn UnitOfWork,
        recipients: &[String],
        notice: &AlertNotice,
    ) -> Result<(), DomainError>;
}

/// Stores a tenant's audit streams and their sealed secrets. Every method
/// works inside the tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait AuditStreamStore: Send + Sync {
    /// Stores a new stream.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        stream: &AuditStream,
    ) -> Result<(), DomainError>;

    /// Reads a stream of the tenant.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AuditStreamId,
    ) -> Result<Option<AuditStream>, DomainError>;

    /// Reads a stream and holds it until the unit of work ends, waiting for
    /// whoever holds it now.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn lock(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AuditStreamId,
    ) -> Result<Option<AuditStream>, DomainError>;

    /// Takes a stream for a lease: holds it until the unit of work ends.
    /// Finds nothing if another unit of work holds it: it is skipped, not
    /// waited for.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn take(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AuditStreamId,
    ) -> Result<Option<AuditStream>, DomainError>;

    /// Every stream of the tenant, the oldest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<AuditStream>, DomainError>;

    /// How many streams the tenant has. Until the unit of work ends, a
    /// second count of the same tenant waits, so that two creations count
    /// one after the other.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn count(&self, uow: &mut dyn UnitOfWork) -> Result<u32, DomainError>;

    /// Stores a changed stream.
    ///
    /// # Errors
    ///
    /// Returns `webhooks.audit_stream_not_found` if the tenant has no such
    /// stream.
    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        stream: &AuditStream,
    ) -> Result<(), DomainError>;

    /// Removes a stream with its secrets. Answers whether there was one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AuditStreamId,
    ) -> Result<bool, DomainError>;

    /// Stores a new secret of a stream.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails, or if the tenant has no such
    /// stream.
    async fn add_secret(
        &self,
        uow: &mut dyn UnitOfWork,
        secret: &AuditStreamSecret,
    ) -> Result<(), DomainError>;

    /// Every stored secret of a stream, newest first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn secrets(
        &self,
        uow: &mut dyn UnitOfWork,
        stream: AuditStreamId,
    ) -> Result<Vec<AuditStreamSecret>, DomainError>;

    /// Sets when a secret stops signing.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn end_secret(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AuditStreamSecretId,
        expires_at: Timestamp,
    ) -> Result<(), DomainError>;

    /// Removes the secrets of a stream that stopped signing at `now`.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn remove_ended_secrets(
        &self,
        uow: &mut dyn UnitOfWork,
        stream: AuditStreamId,
        now: Timestamp,
    ) -> Result<u64, DomainError>;
}

/// Finds the streams that are due, across tenants. Only the worker is
/// given it.
#[async_trait::async_trait]
pub trait DueAuditStreams: Send + Sync {
    /// Up to `limit` streams due at `now`, not leased past it, whose
    /// tenant has records after their place, the longest waiting first.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn due(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> Result<Vec<(TenantId, AuditStreamId)>, DomainError>;
}

/// Reads a tenant's audit log as streams send it. Every method works
/// inside the tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait StreamRecords: Send + Sync {
    /// The sequence of the tenant's last record; 0 when it has none.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn head(&self, uow: &mut dyn UnitOfWork) -> Result<u64, DomainError>;

    /// Up to `limit` of the tenant's records after `place`, in order.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn after(
        &self,
        uow: &mut dyn UnitOfWork,
        place: u64,
        limit: u32,
    ) -> Result<Vec<StreamRecord>, DomainError>;
}

/// Writes syslog messages to a receiver over TLS.
#[async_trait::async_trait]
pub trait SyslogSender: Send + Sync {
    /// Whether `address`, `host:port`, could be connected to now, and
    /// `certificate_authority` read as certificates, without connecting:
    /// the rules of outbound HTTP.
    ///
    /// # Errors
    ///
    /// Returns `http.url_invalid`, `http.destination_forbidden`,
    /// `http.unreachable`, or
    /// `webhooks.audit_stream_certificate_authority_invalid`.
    async fn check(
        &self,
        address: &str,
        certificate_authority: Option<&str>,
    ) -> Result<(), DomainError>;

    /// Connects to `address` with TLS, the receiver's certificate checked
    /// against `certificate_authority` when given, writes every frame in
    /// order and closes the connection cleanly, all within `time_limit`.
    ///
    /// # Errors
    ///
    /// Returns an error of the outbound client if the address may not be
    /// called, the connection fails, or the time limit passes.
    async fn send(
        &self,
        address: &str,
        certificate_authority: Option<&str>,
        frames: &[Vec<u8>],
        time_limit: std::time::Duration,
    ) -> Result<(), DomainError>;
}
