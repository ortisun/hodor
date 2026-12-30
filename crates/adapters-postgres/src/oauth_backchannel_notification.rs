//! PostgreSQL storage for the notifications of ping and push, each removed
//! with its request.
//!
//! See `docs/architecture/contexts/oauth.md`, "Ping and push".

use crate::uow::{connection, database_error};
use hodor_kernel::{DomainError, TenantContext, TenantId, Timestamp, UnitOfWork};
use hodor_oauth::api::{
    BackchannelDeliveryMode, BackchannelNotification, BackchannelNotificationId,
    BackchannelNotificationSnapshot, BackchannelNotificationStore, BackchannelRequestId, ClientId,
    DueBackchannelNotifications, NotificationStatus,
};
use sqlx::PgPool;
use sqlx::types::Uuid;

/// [`BackchannelNotificationStore`] on `oauth.backchannel_notification`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgBackchannelNotificationStore;

fn corrupted(what: &str) -> DomainError {
    DomainError::internal(
        "oauth.stored_data_invalid",
        "stored OAuth data could not be read",
    )
    .with_detail(what.to_owned())
}

type NotificationRow = (
    Uuid,
    Uuid,
    Uuid,
    String,
    String,
    i32,
    Timestamp,
    Option<Timestamp>,
    Option<i32>,
    Option<String>,
    Timestamp,
    Option<Timestamp>,
);

/// A statement that reads notifications, written whole from literals.
macro_rules! select_notifications {
    ($rest:literal) => {
        concat!(
            "SELECT id, request_id, client_id, mode, status, attempts, next_attempt_at,
                    leased_until, last_response_status, last_error, created_at, finished_at
             FROM oauth.backchannel_notification ",
            $rest
        )
    };
}

fn notification_from(row: NotificationRow) -> Result<BackchannelNotification, DomainError> {
    let (
        id,
        request_id,
        client_id,
        mode,
        status,
        attempts,
        next_attempt_at,
        leased_until,
        last_response_status,
        last_error,
        created_at,
        finished_at,
    ) = row;
    Ok(BackchannelNotification::from_snapshot(
        BackchannelNotificationSnapshot {
            id: BackchannelNotificationId::from_uuid(id),
            request_id: BackchannelRequestId::from_uuid(request_id),
            client_id: ClientId::from_uuid(client_id),
            mode: BackchannelDeliveryMode::parse(&mode)
                .map_err(|_| corrupted("unknown notification mode"))?,
            status: NotificationStatus::from_name(&status)
                .ok_or_else(|| corrupted("unknown notification status"))?,
            attempts: u32::try_from(attempts).map_err(|_| corrupted("negative attempts"))?,
            next_attempt_at,
            leased_until,
            last_response_status: last_response_status
                .map(u16::try_from)
                .transpose()
                .map_err(|_| corrupted("status out of range"))?,
            last_error,
            created_at,
            finished_at,
        },
    ))
}

/// Whether a read holds the row, and how.
#[derive(Clone, Copy)]
enum Hold {
    No,
    Wait,
    Skip,
}

async fn read_notification(
    uow: &mut dyn UnitOfWork,
    id: BackchannelNotificationId,
    hold: Hold,
) -> Result<Option<BackchannelNotification>, DomainError> {
    let tenant = uow.tenant().tenant_id();
    let statement = match hold {
        Hold::No => select_notifications!("WHERE tenant_id = $1 AND id = $2"),
        Hold::Wait => select_notifications!("WHERE tenant_id = $1 AND id = $2 FOR UPDATE"),
        Hold::Skip => {
            select_notifications!("WHERE tenant_id = $1 AND id = $2 FOR UPDATE SKIP LOCKED")
        }
    };
    let row: Option<NotificationRow> = sqlx::query_as(statement)
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
    row.map(notification_from).transpose()
}

#[async_trait::async_trait]
impl BackchannelNotificationStore for PgBackchannelNotificationStore {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        notification: &BackchannelNotification,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = notification.snapshot();
        let inserted = sqlx::query(
            "INSERT INTO oauth.backchannel_notification
                 (tenant_id, id, request_id, client_id, mode, status, attempts,
                  next_attempt_at, leased_until, last_response_status, last_error, created_at,
                  finished_at, host)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
                     -- The host of the request, whose issuer the client was
                     -- given.
                     (SELECT host FROM oauth.backchannel_authentication_request
                      WHERE tenant_id = $1 AND id = $3))
             ON CONFLICT ON CONSTRAINT backchannel_notification_once_per_request DO NOTHING",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.request_id.as_uuid())
        .bind(state.client_id.as_uuid())
        .bind(state.mode.as_str())
        .bind(state.status.as_str())
        .bind(i32::try_from(state.attempts).unwrap_or(i32::MAX))
        .bind(state.next_attempt_at)
        .bind(state.leased_until)
        .bind(state.last_response_status.map(i32::from))
        .bind(state.last_error.as_deref())
        .bind(state.created_at)
        .bind(state.finished_at)
        .execute(connection(uow)?)
        .await;
        match inserted {
            Ok(done) => Ok(done.rows_affected() > 0),
            Err(sqlx::Error::Database(error)) if error.is_foreign_key_violation() => {
                Err(DomainError::not_found(
                    "oauth.client_not_found",
                    "there is no such client or request",
                ))
            }
            Err(error) => Err(database_error(&error)),
        }
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: BackchannelNotificationId,
    ) -> Result<Option<BackchannelNotification>, DomainError> {
        read_notification(uow, id, Hold::No).await
    }

    async fn of_request(
        &self,
        uow: &mut dyn UnitOfWork,
        request: BackchannelRequestId,
    ) -> Result<Option<BackchannelNotification>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row: Option<NotificationRow> = sqlx::query_as(select_notifications!(
            "WHERE tenant_id = $1 AND request_id = $2"
        ))
        .bind(tenant.as_uuid())
        .bind(request.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        row.map(notification_from).transpose()
    }

    async fn take(
        &self,
        uow: &mut dyn UnitOfWork,
        id: BackchannelNotificationId,
    ) -> Result<Option<BackchannelNotification>, DomainError> {
        // A notification another worker holds is skipped, not waited for.
        read_notification(uow, id, Hold::Skip).await
    }

    async fn lock(
        &self,
        uow: &mut dyn UnitOfWork,
        id: BackchannelNotificationId,
    ) -> Result<Option<BackchannelNotification>, DomainError> {
        read_notification(uow, id, Hold::Wait).await
    }

    async fn hold_client(
        &self,
        uow: &mut dyn UnitOfWork,
        client: ClientId,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // `NO KEY UPDATE`: another worker counting the same client waits,
        // while a notification being made for the client, which only takes
        // a share of its key, does not.
        let held: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM oauth.client WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE",
        )
        .bind(tenant.as_uuid())
        .bind(client.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(held.is_some())
    }

    async fn leased(
        &self,
        uow: &mut dyn UnitOfWork,
        client: ClientId,
        now: Timestamp,
    ) -> Result<u32, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let (count,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM oauth.backchannel_notification
             WHERE tenant_id = $1 AND client_id = $2 AND status = 'pending'
               AND leased_until IS NOT NULL AND leased_until > $3",
        )
        .bind(tenant.as_uuid())
        .bind(client.as_uuid())
        .bind(now)
        .fetch_one(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        notification: &BackchannelNotification,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = notification.snapshot();
        let updated = sqlx::query(
            "UPDATE oauth.backchannel_notification
             SET status = $3, attempts = $4, next_attempt_at = $5, leased_until = $6,
                 last_response_status = $7, last_error = $8, finished_at = $9
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.status.as_str())
        .bind(i32::try_from(state.attempts).unwrap_or(i32::MAX))
        .bind(state.next_attempt_at)
        .bind(state.leased_until)
        .bind(state.last_response_status.map(i32::from))
        .bind(state.last_error.as_deref())
        .bind(state.finished_at)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        if updated.rows_affected() == 0 {
            return Err(DomainError::not_found(
                "oauth.backchannel_notification_not_found",
                "there is no such notification",
            ));
        }
        Ok(())
    }
}

/// [`DueBackchannelNotifications`] on `oauth.backchannel_notification`,
/// across tenants.
#[derive(Debug, Clone)]
pub struct PgDueBackchannelNotifications {
    platform: PgPool,
}

impl PgDueBackchannelNotifications {
    /// `platform` must connect as a member of `hodor_platform`; it is used
    /// only to find the notifications that are due. Each is then leased
    /// and recorded through the application role, bound to its tenant.
    #[must_use]
    pub const fn new(platform: PgPool) -> Self {
        Self { platform }
    }
}

#[async_trait::async_trait]
impl DueBackchannelNotifications for PgDueBackchannelNotifications {
    async fn due(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> Result<Vec<(TenantContext, BackchannelNotificationId)>, DomainError> {
        let rows: Vec<(Uuid, Uuid, Option<String>)> = sqlx::query_as(
            "SELECT tenant_id, id, host
             FROM oauth.backchannel_notification
             WHERE status = 'pending' AND next_attempt_at <= $1
               AND (leased_until IS NULL OR leased_until <= $1)
             ORDER BY next_attempt_at, id
             LIMIT $2",
        )
        .bind(now)
        .bind(i64::from(limit))
        .fetch_all(&self.platform)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(rows
            .into_iter()
            .map(|(tenant, id, host)| {
                (
                    TenantContext::assume(TenantId::from_uuid(tenant)).at_host(host),
                    BackchannelNotificationId::from_uuid(id),
                )
            })
            .collect())
    }
}
