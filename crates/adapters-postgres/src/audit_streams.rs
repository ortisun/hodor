//! PostgreSQL storage for alerts and audit streams: a tenant's choices of
//! alerts, the emails of an alert, its audit streams and their secrets,
//! and the audit log as a stream reads it.
//!
//! See `docs/architecture/contexts/webhooks.md`, "Alerts", "Audit streams"
//! and "Storage", and Decision 0121.

use crate::audit::PgAuditLog;
use crate::notification::PgMessageQueue;
use crate::uow::{connection, database_error};
use hodor_audit::api::{AuditLog, record_line};
use hodor_kernel::{DomainError, SealedSecret, TenantId, Timestamp, UnitOfWork};
use hodor_notification::api::{Locale, Message, MessageQueue, Template};
use hodor_webhooks::api::{
    ALERT_EMAIL_LIFETIME, Alert, AlertMailbox, AlertNotice, AlertSettings, AlertSettingsStore,
    AuditStream, AuditStreamId, AuditStreamSecret, AuditStreamSecretId, AuditStreamSnapshot,
    AuditStreamStore, DueAuditStreams, StreamFormat, StreamRecord, StreamRecords, StreamStatus,
};
use sqlx::PgPool;
use sqlx::types::Uuid;
use std::collections::{BTreeMap, BTreeSet};

/// [`AlertSettingsStore`] on `webhooks.alert_settings`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgAlertSettingsStore;

/// [`AlertMailbox`] on the notification queue, `notification.message`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgAlertMailbox;

/// [`AuditStreamStore`] on `webhooks.audit_stream` and
/// `webhooks.audit_stream_secret`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgAuditStreamStore;

/// [`StreamRecords`] on `audit.record` and `audit.chain_head`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgStreamRecords;

fn corrupted(what: &str) -> DomainError {
    DomainError::internal(
        "webhooks.stored_data_invalid",
        "an alert or an audit stream could not be loaded",
    )
    .with_detail(what.to_owned())
}

fn stream_not_found() -> DomainError {
    DomainError::not_found(
        "webhooks.audit_stream_not_found",
        "there is no such audit stream",
    )
}

fn stored_count(value: u32) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

fn count(value: i32, what: &str) -> Result<u32, DomainError> {
    u32::try_from(value).map_err(|_| corrupted(what))
}

fn stored_place(value: u64) -> Result<i64, DomainError> {
    i64::try_from(value).map_err(|_| corrupted("a place out of range"))
}

fn place(value: i64) -> Result<u64, DomainError> {
    u64::try_from(value).map_err(|_| corrupted("a negative place"))
}

type SettingsRow = (Vec<String>, Vec<String>, Timestamp, i32);

fn settings_from(row: SettingsRow) -> Result<AlertSettings, DomainError> {
    let (security_contacts, turned_off, updated_at, version) = row;
    let turned_off = turned_off
        .iter()
        .map(|name| Alert::from_name(name).ok_or_else(|| corrupted("unknown alert")))
        .collect::<Result<BTreeSet<_>, _>>()?;
    Ok(AlertSettings {
        security_contacts,
        turned_off,
        updated_at: Some(updated_at),
        version: count(version, "a negative version")?,
    })
}

async fn read_settings(
    uow: &mut dyn UnitOfWork,
    lock: bool,
) -> Result<Option<AlertSettings>, DomainError> {
    let tenant = uow.tenant().tenant_id();
    let statement = if lock {
        "SELECT security_contacts, turned_off, updated_at, version
         FROM webhooks.alert_settings WHERE tenant_id = $1 FOR UPDATE"
    } else {
        "SELECT security_contacts, turned_off, updated_at, version
         FROM webhooks.alert_settings WHERE tenant_id = $1"
    };
    let row: Option<SettingsRow> = sqlx::query_as(statement)
        .bind(tenant.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
    row.map(settings_from).transpose()
}

#[async_trait::async_trait]
impl AlertSettingsStore for PgAlertSettingsStore {
    async fn get(&self, uow: &mut dyn UnitOfWork) -> Result<Option<AlertSettings>, DomainError> {
        read_settings(uow, false).await
    }

    async fn lock(&self, uow: &mut dyn UnitOfWork) -> Result<Option<AlertSettings>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // A tenant that never changed its choices has no row to hold: two
        // first changes still happen one after the other.
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended('webhooks.alerts:' || $1::text, 0))",
        )
        .bind(tenant.as_uuid())
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        read_settings(uow, true).await
    }

    async fn save(
        &self,
        uow: &mut dyn UnitOfWork,
        settings: &AlertSettings,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let turned_off: Vec<&str> = settings.turned_off.iter().map(|a| a.name()).collect();
        let updated_at = settings
            .updated_at
            .ok_or_else(|| corrupted("choices stored without a time"))?;
        sqlx::query(
            "INSERT INTO webhooks.alert_settings
                 (tenant_id, security_contacts, turned_off, updated_at, version)
             VALUES ($1, $2, $3, $4, $5 + 1)
             ON CONFLICT (tenant_id) DO UPDATE
             SET security_contacts = EXCLUDED.security_contacts,
                 turned_off = EXCLUDED.turned_off,
                 updated_at = EXCLUDED.updated_at,
                 version = EXCLUDED.version",
        )
        .bind(tenant.as_uuid())
        .bind(&settings.security_contacts)
        .bind(&turned_off)
        .bind(updated_at)
        .bind(stored_count(settings.version))
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }
}

/// `2026-12-04 14:03 UTC`.
fn email_moment(at: Timestamp) -> String {
    let at = at.to_offset(time::UtcOffset::UTC);
    format!("{} {:02}:{:02} UTC", at.date(), at.hour(), at.minute())
}

#[async_trait::async_trait]
impl AlertMailbox for PgAlertMailbox {
    async fn enqueue(
        &self,
        uow: &mut dyn UnitOfWork,
        recipients: &[String],
        notice: &AlertNotice,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let (tenant_name,): (String,) = sqlx::query_as(
            "SELECT display_name FROM tenant.tenant WHERE tenant_id = $1 AND id = $1",
        )
        .bind(tenant.as_uuid())
        .fetch_one(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        let variables = BTreeMap::from([
            ("tenant_name".to_owned(), tenant_name),
            ("alert".to_owned(), notice.alert.sentence().to_owned()),
            (
                "severity".to_owned(),
                notice.alert.severity().as_str().to_owned(),
            ),
            ("occurred_at".to_owned(), email_moment(notice.occurred_at)),
            ("alert_id".to_owned(), notice.alert_id.to_string()),
        ]);
        let english = Locale::parse("en")?;
        for recipient in recipients {
            let message = Message::enqueue(
                recipient,
                Template::SecurityAlert,
                english.clone(),
                variables.clone(),
                notice.raised_at + ALERT_EMAIL_LIFETIME,
                notice.raised_at,
            )?;
            PgMessageQueue.insert(uow, &message).await?;
        }
        Ok(())
    }
}

type StreamRow = (
    Uuid,
    String,
    String,
    Option<String>,
    Option<String>,
    String,
    i64,
    i32,
    Timestamp,
    Option<Timestamp>,
    Option<String>,
    Option<Timestamp>,
    Option<Timestamp>,
    Timestamp,
    Timestamp,
    i32,
);

/// A statement that reads streams, written whole from literals.
macro_rules! select_streams {
    ($rest:literal) => {
        concat!(
            "SELECT id, format, address, description, certificate_authority, status, place,
                    attempts, next_attempt_at, leased_until, last_error, failing_since,
                    last_delivered_at, created_at, updated_at, version
             FROM webhooks.audit_stream ",
            $rest
        )
    };
}

fn stream_from(row: StreamRow) -> Result<AuditStream, DomainError> {
    let (
        id,
        format,
        address,
        description,
        certificate_authority,
        status,
        stored,
        attempts,
        next_attempt_at,
        leased_until,
        last_error,
        failing_since,
        last_delivered_at,
        created_at,
        updated_at,
        version,
    ) = row;
    Ok(AuditStream::from_snapshot(AuditStreamSnapshot {
        id: AuditStreamId::from_uuid(id),
        format: StreamFormat::from_name(&format).ok_or_else(|| corrupted("unknown format"))?,
        address,
        description,
        certificate_authority,
        status: StreamStatus::from_name(&status).ok_or_else(|| corrupted("unknown status"))?,
        place: place(stored)?,
        attempts: count(attempts, "negative attempts")?,
        next_attempt_at,
        leased_until,
        last_error,
        failing_since,
        last_delivered_at,
        created_at,
        updated_at,
        version: count(version, "a negative version")?,
    }))
}

/// How a stream is read: without holding it, holding it, or holding it
/// unless another unit of work does.
#[derive(Clone, Copy)]
enum Hold {
    None,
    Wait,
    Skip,
}

async fn read_stream(
    uow: &mut dyn UnitOfWork,
    id: AuditStreamId,
    hold: Hold,
) -> Result<Option<AuditStream>, DomainError> {
    let tenant = uow.tenant().tenant_id();
    let statement = match hold {
        Hold::None => select_streams!("WHERE tenant_id = $1 AND id = $2"),
        Hold::Wait => select_streams!("WHERE tenant_id = $1 AND id = $2 FOR UPDATE"),
        Hold::Skip => select_streams!("WHERE tenant_id = $1 AND id = $2 FOR UPDATE SKIP LOCKED"),
    };
    let row: Option<StreamRow> = sqlx::query_as(statement)
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
    row.map(stream_from).transpose()
}

type SecretRow = (Uuid, Uuid, Vec<u8>, Timestamp, Option<Timestamp>);

fn secret_from(row: SecretRow) -> AuditStreamSecret {
    let (id, audit_stream_id, sealed, created_at, expires_at) = row;
    AuditStreamSecret {
        id: AuditStreamSecretId::from_uuid(id),
        audit_stream_id: AuditStreamId::from_uuid(audit_stream_id),
        sealed: SealedSecret::from_stored(sealed),
        created_at,
        expires_at,
    }
}

#[async_trait::async_trait]
impl AuditStreamStore for PgAuditStreamStore {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        stream: &AuditStream,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = stream.snapshot();
        sqlx::query(
            "INSERT INTO webhooks.audit_stream
                 (tenant_id, id, format, address, description, certificate_authority, status,
                  place, attempts, next_attempt_at, leased_until, last_error, failing_since,
                  last_delivered_at, created_at, updated_at, version)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.format.as_str())
        .bind(&state.address)
        .bind(state.description.as_deref())
        .bind(state.certificate_authority.as_deref())
        .bind(state.status.as_str())
        .bind(stored_place(state.place)?)
        .bind(stored_count(state.attempts))
        .bind(state.next_attempt_at)
        .bind(state.leased_until)
        .bind(state.last_error.as_deref())
        .bind(state.failing_since)
        .bind(state.last_delivered_at)
        .bind(state.created_at)
        .bind(state.updated_at)
        .bind(stored_count(state.version))
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AuditStreamId,
    ) -> Result<Option<AuditStream>, DomainError> {
        read_stream(uow, id, Hold::None).await
    }

    async fn lock(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AuditStreamId,
    ) -> Result<Option<AuditStream>, DomainError> {
        read_stream(uow, id, Hold::Wait).await
    }

    async fn take(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AuditStreamId,
    ) -> Result<Option<AuditStream>, DomainError> {
        read_stream(uow, id, Hold::Skip).await
    }

    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<AuditStream>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let rows: Vec<StreamRow> = sqlx::query_as(select_streams!(
            "WHERE tenant_id = $1 ORDER BY created_at, id"
        ))
        .bind(tenant.as_uuid())
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        rows.into_iter().map(stream_from).collect()
    }

    async fn count(&self, uow: &mut dyn UnitOfWork) -> Result<u32, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // Two creations in one tenant count one after the other.
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended('webhooks.audit_streams:' || $1::text, 0))",
        )
        .bind(tenant.as_uuid())
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        let (count,): (i64,) =
            sqlx::query_as("SELECT count(*) FROM webhooks.audit_stream WHERE tenant_id = $1")
                .bind(tenant.as_uuid())
                .fetch_one(connection(uow)?)
                .await
                .map_err(|e| database_error(&e))?;
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        stream: &AuditStream,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = stream.snapshot();
        let changed = sqlx::query(
            "UPDATE webhooks.audit_stream
             SET status = $3, place = $4, attempts = $5, next_attempt_at = $6,
                 leased_until = $7, last_error = $8, failing_since = $9,
                 last_delivered_at = $10, updated_at = $11, version = version + 1
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.status.as_str())
        .bind(stored_place(state.place)?)
        .bind(stored_count(state.attempts))
        .bind(state.next_attempt_at)
        .bind(state.leased_until)
        .bind(state.last_error.as_deref())
        .bind(state.failing_since)
        .bind(state.last_delivered_at)
        .bind(state.updated_at)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        if changed.rows_affected() == 0 {
            return Err(stream_not_found());
        }
        Ok(())
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AuditStreamId,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let removed =
            sqlx::query("DELETE FROM webhooks.audit_stream WHERE tenant_id = $1 AND id = $2")
                .bind(tenant.as_uuid())
                .bind(id.as_uuid())
                .execute(connection(uow)?)
                .await
                .map_err(|e| database_error(&e))?;
        Ok(removed.rows_affected() > 0)
    }

    async fn add_secret(
        &self,
        uow: &mut dyn UnitOfWork,
        secret: &AuditStreamSecret,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "INSERT INTO webhooks.audit_stream_secret
                 (tenant_id, id, audit_stream_id, sealed_secret, created_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(tenant.as_uuid())
        .bind(secret.id.as_uuid())
        .bind(secret.audit_stream_id.as_uuid())
        .bind(secret.sealed.as_bytes())
        .bind(secret.created_at)
        .bind(secret.expires_at)
        .execute(connection(uow)?)
        .await
        .map_err(|e| {
            if let sqlx::Error::Database(database) = &e
                && database.is_foreign_key_violation()
            {
                return stream_not_found();
            }
            database_error(&e)
        })?;
        Ok(())
    }

    async fn secrets(
        &self,
        uow: &mut dyn UnitOfWork,
        stream: AuditStreamId,
    ) -> Result<Vec<AuditStreamSecret>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let rows: Vec<SecretRow> = sqlx::query_as(
            "SELECT id, audit_stream_id, sealed_secret, created_at, expires_at
             FROM webhooks.audit_stream_secret
             WHERE tenant_id = $1 AND audit_stream_id = $2
             ORDER BY created_at DESC, id DESC",
        )
        .bind(tenant.as_uuid())
        .bind(stream.as_uuid())
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(rows.into_iter().map(secret_from).collect())
    }

    async fn end_secret(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AuditStreamSecretId,
        expires_at: Timestamp,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "UPDATE webhooks.audit_stream_secret SET expires_at = $3
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .bind(expires_at)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn remove_ended_secrets(
        &self,
        uow: &mut dyn UnitOfWork,
        stream: AuditStreamId,
        now: Timestamp,
    ) -> Result<u64, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let removed = sqlx::query(
            "DELETE FROM webhooks.audit_stream_secret
             WHERE tenant_id = $1 AND audit_stream_id = $2 AND expires_at <= $3",
        )
        .bind(tenant.as_uuid())
        .bind(stream.as_uuid())
        .bind(now)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(removed.rows_affected())
    }
}

/// [`DueAuditStreams`] across tenants, for the worker.
#[derive(Debug, Clone)]
pub struct PgDueAuditStreams {
    platform: PgPool,
}

impl PgDueAuditStreams {
    /// `platform` must connect as a member of `hodor_platform`; it is used
    /// only to find the streams that are due. Each is then taken, read and
    /// recorded through the application role, bound to its tenant.
    #[must_use]
    pub const fn new(platform: PgPool) -> Self {
        Self { platform }
    }
}

#[async_trait::async_trait]
impl DueAuditStreams for PgDueAuditStreams {
    async fn due(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> Result<Vec<(TenantId, AuditStreamId)>, DomainError> {
        let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
            "SELECT s.tenant_id, s.id
             FROM webhooks.audit_stream s
             JOIN audit.chain_head h ON h.tenant_id = s.tenant_id
             WHERE s.next_attempt_at <= $1
               AND (s.leased_until IS NULL OR s.leased_until <= $1)
               AND h.sequence > s.place
             ORDER BY s.next_attempt_at, s.id
             LIMIT $2",
        )
        .bind(now)
        .bind(i64::from(limit))
        .fetch_all(&self.platform)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(rows
            .into_iter()
            .map(|(tenant, id)| (TenantId::from_uuid(tenant), AuditStreamId::from_uuid(id)))
            .collect())
    }
}

#[async_trait::async_trait]
impl StreamRecords for PgStreamRecords {
    async fn head(&self, uow: &mut dyn UnitOfWork) -> Result<u64, DomainError> {
        Ok(PgAuditLog.head(uow).await?.sequence)
    }

    async fn after(
        &self,
        uow: &mut dyn UnitOfWork,
        place: u64,
        limit: u32,
    ) -> Result<Vec<StreamRecord>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let records = PgAuditLog.list(uow, place, limit).await?;
        Ok(records
            .iter()
            .map(|record| {
                // The line of an export, with the tenant's identifier
                // first: a receiver that takes several tenants tells
                // them apart.
                let line = record_line(record);
                StreamRecord {
                    sequence: record.sequence,
                    occurred_at: record.occurred_at,
                    line: format!("{{\"tenant_id\":\"{tenant}\",{}", &line[1..]),
                }
            })
            .collect())
    }
}
