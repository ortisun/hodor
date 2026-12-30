//! What notifications of ping and push need from storage. Outbound HTTP
//! and sealing are ports of the kernel; the tokens of a push are the token
//! service's, through `PushedTokens`.

use crate::domain::backchannel_authentication::BackchannelRequestId;
use crate::domain::backchannel_notification::{BackchannelNotification, BackchannelNotificationId};
use crate::domain::client::ClientId;
use hodor_kernel::{DomainError, TenantContext, Timestamp, UnitOfWork};

/// Stores the notifications of a tenant. Every method works inside the
/// tenant the unit of work is bound to.
#[async_trait::async_trait]
pub trait BackchannelNotificationStore: Send + Sync {
    /// Stores a new notification, unless its request has one already.
    /// Answers whether it was stored.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        notification: &BackchannelNotification,
    ) -> Result<bool, DomainError>;

    /// Reads a notification of the tenant.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: BackchannelNotificationId,
    ) -> Result<Option<BackchannelNotification>, DomainError>;

    /// The notification of a request, if it has one.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn of_request(
        &self,
        uow: &mut dyn UnitOfWork,
        request: BackchannelRequestId,
    ) -> Result<Option<BackchannelNotification>, DomainError>;

    /// Takes a notification for a lease: holds it until the unit of work
    /// ends. Finds nothing if another unit of work holds it: it is
    /// skipped, not waited for.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn take(
        &self,
        uow: &mut dyn UnitOfWork,
        id: BackchannelNotificationId,
    ) -> Result<Option<BackchannelNotification>, DomainError>;

    /// Reads a notification and holds it until the unit of work ends,
    /// waiting for whoever holds it now.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn lock(
        &self,
        uow: &mut dyn UnitOfWork,
        id: BackchannelNotificationId,
    ) -> Result<Option<BackchannelNotification>, DomainError>;

    /// Holds a client until the unit of work ends, so that whoever else
    /// counts its leased notifications waits. Answers whether the tenant
    /// has the client.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn hold_client(
        &self,
        uow: &mut dyn UnitOfWork,
        client: ClientId,
    ) -> Result<bool, DomainError>;

    /// How many notifications of a client are pending and leased past
    /// `now`.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn leased(
        &self,
        uow: &mut dyn UnitOfWork,
        client: ClientId,
        now: Timestamp,
    ) -> Result<u32, DomainError>;

    /// Stores what happened to a notification.
    ///
    /// # Errors
    ///
    /// Returns `oauth.backchannel_notification_not_found` if the tenant has
    /// no such notification.
    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        notification: &BackchannelNotification,
    ) -> Result<(), DomainError>;
}

/// Finds notifications that are due, across tenants. Not bound to a
/// tenant; only the worker is given it.
#[async_trait::async_trait]
pub trait DueBackchannelNotifications: Send + Sync {
    /// Up to `limit` pending notifications due at `now` and not leased
    /// past it, the longest waiting first, each with the context of its
    /// tenant at the host its request was received at, whose issuer the
    /// notification names.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn due(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> Result<Vec<(TenantContext, BackchannelNotificationId)>, DomainError>;
}
