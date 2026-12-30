//! PostgreSQL storage for the session context.
//!
//! See `docs/architecture/contexts/session.md`, "Storage".

use crate::uow::{connection, database_error};
use hodor_kernel::{DomainError, Timestamp, UnitOfWork, UserId};
use hodor_session::api::{
    AdministratorSession, AdministratorSessionId, AdministratorSessionSnapshot,
    AdministratorSessionStore, Assurance, ClientInfo, Session, SessionId, SessionSnapshot,
    SessionStore, TokenHash,
};
use sqlx::types::Uuid;
use time::Duration;

/// [`SessionStore`] on `session.session`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgSessionStore;

const COLUMNS: &str = "id, user_id, token_hash, signed_in_at, assurance, methods, started_at,
     last_activity_at, idle_timeout_seconds, absolute_expires_at, client_address AS address,
     client_description AS description, revoked_at, revocation_reason, method_proven_at, host, location,device_id";

#[derive(sqlx::FromRow)]
struct Row {
    device_id: Option<Uuid>,
    id: Uuid,
    user_id: Uuid,
    token_hash: Vec<u8>,
    signed_in_at: Timestamp,
    assurance: String,
    methods: Vec<String>,
    started_at: Timestamp,
    last_activity_at: Timestamp,
    idle_timeout_seconds: i32,
    absolute_expires_at: Timestamp,
    address: Option<String>,
    description: Option<String>,
    revoked_at: Option<Timestamp>,
    revocation_reason: Option<String>,
    method_proven_at: Option<Vec<Timestamp>>,
    host: Option<String>,
    location: Option<sqlx::types::Json<hodor_session::api::Place>>,
}

fn corrupted(what: &str) -> DomainError {
    DomainError::internal(
        "session.stored_data_invalid",
        "the session could not be loaded",
    )
    .with_detail(what.to_owned())
}

fn to_session(row: Row) -> Result<Session, DomainError> {
    let Row {
        device_id,
        id,
        user_id,
        token_hash,
        signed_in_at,
        assurance,
        methods,
        started_at,
        last_activity_at,
        idle_timeout_seconds,
        absolute_expires_at,
        address,
        description,
        revoked_at,
        revocation_reason,
        method_proven_at,
        host,
        location,
    } = row;
    let hash: [u8; 32] = token_hash
        .try_into()
        .map_err(|_| corrupted("token hash is not 32 bytes"))?;
    Ok(Session::from_snapshot(SessionSnapshot {
        device_id: device_id.map(hodor_session::api::DeviceId::from_uuid),
        id: SessionId::from_uuid(id),
        user_id: UserId::from_uuid(user_id),
        token_hash: TokenHash::from_stored(hash),
        signed_in_at,
        assurance: Assurance::from_stored(&assurance)?,
        // Rows stored before the times were kept read every method as
        // proven when the person signed in.
        method_proven_at: method_proven_at.unwrap_or_else(|| vec![signed_in_at; methods.len()]),
        methods,
        started_at,
        last_activity_at,
        idle_timeout: Duration::seconds(i64::from(idle_timeout_seconds)),
        absolute_expires_at,
        client: ClientInfo {
            address,
            description,
        },
        revoked_at,
        revocation_reason,
        host,
        location: location.map(|data| data.0),
    }))
}

#[async_trait::async_trait]
impl SessionStore for PgSessionStore {
    async fn lock_devices(
        &self,
        work: &mut dyn UnitOfWork,
        user: UserId,
    ) -> Result<(), DomainError> {
        let tenant = work.tenant().tenant_id();
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!("session-admission/{tenant}/{user}"))
            .execute(connection(work)?)
            .await
            .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn devices(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
    ) -> Result<Vec<hodor_session::api::Device>, DomainError> {
        type StoredDevice = (
            Uuid,
            Vec<u8>,
            Option<String>,
            Timestamp,
            Timestamp,
            Option<String>,
            Option<Timestamp>,
        );
        let rows: Vec<StoredDevice> = sqlx::query_as(
            "SELECT id, secret_hash, host, first_seen, last_seen, description, trusted_until
             FROM session.known_device
             WHERE tenant_id = $1 AND user_id = $2
             ORDER BY last_seen DESC, id DESC",
        )
        .bind(uow.tenant().tenant_id().as_uuid())
        .bind(user.as_uuid())
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        rows.into_iter()
            .map(
                |(id, hash, host, first_seen, last_seen, description, trusted_until)| {
                    Ok(hodor_session::api::Device {
                        id: hodor_session::api::DeviceId::from_uuid(id),
                        user_id: user,
                        secret_hash: TokenHash::from_stored(
                            hash.try_into()
                                .map_err(|_| corrupted("device secret hash"))?,
                        ),
                        host,
                        first_seen,
                        last_seen,
                        description,
                        trusted_until,
                    })
                },
            )
            .collect()
    }

    async fn remember_device(
        &self,
        uow: &mut dyn UnitOfWork,
        d: &hodor_session::api::Device,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO session.known_device (tenant_id, id, user_id, secret_hash, host,
                 first_seen, last_seen, description)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (tenant_id, id)
             DO UPDATE SET last_seen = EXCLUDED.last_seen, description = EXCLUDED.description
             WHERE known_device.user_id = EXCLUDED.user_id AND known_device.secret_hash =
                 EXCLUDED.secret_hash",
        )
        .bind(uow.tenant().tenant_id().as_uuid())
        .bind(d.id.as_uuid())
        .bind(d.user_id.as_uuid())
        .bind(d.secret_hash.as_bytes().as_slice())
        .bind(&d.host)
        .bind(d.first_seen)
        .bind(d.last_seen)
        .bind(&d.description)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn trust_device(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
        id: hodor_session::api::DeviceId,
        until: Timestamp,
    ) -> Result<(), DomainError> {
        let result = sqlx::query(
            "UPDATE session.known_device SET trusted_until = $4
             WHERE tenant_id = $1 AND user_id = $2 AND id = $3",
        )
        .bind(uow.tenant().tenant_id().as_uuid())
        .bind(user.as_uuid())
        .bind(id.as_uuid())
        .bind(until)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        if result.rows_affected() == 0 {
            return Err(DomainError::not_found(
                "session.device_not_found",
                "unknown device",
            ));
        }
        Ok(())
    }

    async fn forget_devices(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
        id: Option<hodor_session::api::DeviceId>,
    ) -> Result<bool, DomainError> {
        let result = sqlx::query(
            "DELETE FROM session.known_device
             WHERE tenant_id = $1 AND user_id = $2 AND ($3::uuid IS NULL OR id = $3)",
        )
        .bind(uow.tenant().tenant_id().as_uuid())
        .bind(user.as_uuid())
        .bind(id.map(|v| v.as_uuid()))
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(result.rows_affected() > 0)
    }

    async fn record_sign_in(
        &self,
        uow: &mut dyn UnitOfWork,
        person: UserId,
        entry: &hodor_session::api::SignInRecord,
    ) -> Result<(), DomainError> {
        sqlx::query(
            "INSERT INTO session.sign_in_history (tenant_id, user_id, recorded_at, outcome,
                 session_id, assurance, methods, client_address, client_description, host, location)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(uow.tenant().tenant_id().as_uuid())
        .bind(person.as_uuid())
        .bind(entry.recorded_at)
        .bind(&entry.outcome)
        .bind(entry.session_id.map(|id| id.as_uuid()))
        .bind(entry.assurance.as_str())
        .bind(&entry.methods)
        .bind(&entry.client.address)
        .bind(&entry.client.description)
        .bind(&entry.host)
        .bind(entry.location.as_ref().map(sqlx::types::Json))
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn sign_ins(
        &self,
        uow: &mut dyn UnitOfWork,
        person: UserId,
        limit: Option<u32>,
        only_completed: bool,
    ) -> Result<Vec<hodor_session::api::SignInRecord>, DomainError> {
        type HistoryRow = (
            Timestamp,
            String,
            Option<Uuid>,
            String,
            Vec<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<sqlx::types::Json<hodor_session::api::Place>>,
        );
        let rows: Vec<HistoryRow> = sqlx::query_as(
            "SELECT recorded_at, outcome, session_id, assurance, methods, client_address,
                 client_description, host, location
             FROM session.sign_in_history
             WHERE tenant_id = $1 AND user_id = $2 AND (NOT $4 OR outcome = 'signed_in')
             ORDER BY recorded_at DESC, id DESC
             LIMIT $3",
        )
        .bind(uow.tenant().tenant_id().as_uuid())
        .bind(person.as_uuid())
        .bind(limit.map(i64::from))
        .bind(only_completed)
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        rows.into_iter()
            .map(
                |(
                    recorded_at,
                    outcome,
                    id,
                    level,
                    methods,
                    address,
                    description,
                    host,
                    location,
                )| {
                    Ok(hodor_session::api::SignInRecord {
                        recorded_at,
                        outcome,
                        session_id: id.map(SessionId::from_uuid),
                        assurance: Assurance::from_stored(&level)?,
                        methods,
                        client: ClientInfo {
                            address,
                            description,
                        },
                        host,
                        location: location.map(|data| data.0),
                    })
                },
            )
            .collect()
    }

    async fn admit(
        &self,
        uow: &mut dyn UnitOfWork,
        session: &Session,
        previous: Option<&TokenHash>,
        limit: hodor_session::api::SessionLimit,
    ) -> Result<Vec<hodor_session::api::SessionEvent>, DomainError> {
        let mut events = Vec::new();
        let now = session.snapshot().started_at;
        let tenant = uow.tenant().tenant_id();
        let user = session.user_id();
        let limited = !matches!(limit, hodor_session::api::SessionLimit::Unlimited);
        if limited {
            // The first sign-in has no row to lock. Acquire the advisory lock
            // before the SELECT so READ COMMITTED sees the previous admission.
            self.lock_devices(uow, user).await?;
        }
        // Read and lock the matching session only at the tenant and host of this request.
        let mut previous = if let Some(hash) = previous {
            let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "SELECT {COLUMNS} FROM session.session WHERE tenant_id=$1 AND token_hash=$2 AND host IS NOT DISTINCT FROM $3 FOR UPDATE"
            ))).bind(tenant.as_uuid()).bind(hash.as_bytes().as_slice()).bind(uow.tenant().host().map(str::to_owned))
              .fetch_optional(connection(uow)?).await.map_err(|e|database_error(&e))?;
            row.map(to_session)
                .transpose()?
                .filter(|s| s.state_at(now) == hodor_session::api::SessionState::Active)
        } else {
            None
        };
        if limited {
            let mut candidates = self.list_for_user(uow, user, now).await?;
            candidates.retain(|s| Some(s.id()) != previous.as_ref().map(Session::id));
            for mut old in limit.evictions(candidates, now)? {
                if let Some(event) = old.revoke("session_limit", now) {
                    self.update(uow, &old).await?;
                    events.push(event);
                }
            }
        }
        if let Some(old) = previous.as_mut()
            && let Some(event) = old.revoke("signed_in_again", now)
        {
            self.update(uow, old).await?;
            events.push(event);
        }
        self.insert(uow, session).await?;
        Ok(events)
    }

    async fn insert(&self, uow: &mut dyn UnitOfWork, session: &Session) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = session.snapshot();
        let idle = i32::try_from(state.idle_timeout.whole_seconds())
            .map_err(|_| corrupted("idle timeout out of range"))?;
        sqlx::query(
            "INSERT INTO session.session
                 (tenant_id, id, user_id, token_hash, signed_in_at, assurance, methods, started_at,
                  last_activity_at, idle_timeout_seconds, absolute_expires_at, client_address,
                  client_description, revoked_at, revocation_reason, method_proven_at, host,location,device_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
                     $17,$18,$19)",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.user_id.as_uuid())
        .bind(state.token_hash.as_bytes().as_slice())
        .bind(state.signed_in_at)
        .bind(state.assurance.as_str())
        .bind(&state.methods)
        .bind(state.started_at)
        .bind(state.last_activity_at)
        .bind(idle)
        .bind(state.absolute_expires_at)
        .bind(&state.client.address)
        .bind(&state.client.description)
        .bind(state.revoked_at)
        .bind(&state.revocation_reason)
        .bind(&state.method_proven_at)
        .bind(state.host.as_deref())
        .bind(state.location.as_ref().map(sqlx::types::Json)).bind(state.device_id.map(|id|id.as_uuid()))
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: SessionId,
    ) -> Result<Option<Session>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM session.session WHERE tenant_id = $1 AND id = $2"
        )))
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        row.map(to_session).transpose()
    }

    async fn find_by_token_hash(
        &self,
        uow: &mut dyn UnitOfWork,
        hash: &TokenHash,
    ) -> Result<Option<Session>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM session.session
             WHERE tenant_id = $1 AND token_hash = $2 AND host IS NOT DISTINCT FROM $3"
        )))
        .bind(tenant.as_uuid())
        .bind(hash.as_bytes().as_slice())
        // A token made at the other address is no session here.
        .bind(uow.tenant().host().map(str::to_owned))
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        row.map(to_session).transpose()
    }

    async fn update(&self, uow: &mut dyn UnitOfWork, session: &Session) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = session.snapshot();
        let updated = sqlx::query(
            "UPDATE session.session
             SET token_hash = $3, last_activity_at = $4, revoked_at = $5, revocation_reason = $6,
                 signed_in_at = $7, assurance = $8, methods = $9, method_proven_at = $10
             WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.token_hash.as_bytes().as_slice())
        .bind(state.last_activity_at)
        .bind(state.revoked_at)
        .bind(&state.revocation_reason)
        .bind(state.signed_in_at)
        .bind(state.assurance.as_str())
        .bind(&state.methods)
        .bind(&state.method_proven_at)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .rows_affected();
        if updated == 0 {
            return Err(DomainError::not_found(
                "session.not_found",
                "the session does not exist",
            ));
        }
        Ok(())
    }

    async fn list_for_user(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
        now: Timestamp,
    ) -> Result<Vec<Session>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM session.session
             WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL AND absolute_expires_at > $3
             ORDER BY started_at DESC, id DESC"
        )))
        .bind(tenant.as_uuid())
        .bind(user_id.as_uuid())
        .bind(now)
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        rows.into_iter().map(to_session).collect()
    }

    async fn list_kept_for_user(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
    ) -> Result<Vec<Session>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM session.session
             WHERE tenant_id = $1 AND user_id = $2
             ORDER BY started_at DESC, id DESC"
        )))
        .bind(tenant.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        rows.into_iter().map(to_session).collect()
    }
}

/// [`AdministratorSessionStore`] on `session.administrator_session`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgAdministratorSessionStore;

type AdministratorRow = (Uuid, Uuid, Timestamp, Timestamp, Timestamp, String);

#[async_trait::async_trait]
impl AdministratorSessionStore for PgAdministratorSessionStore {
    async fn find_for_session(
        &self,
        uow: &mut dyn UnitOfWork,
        session_id: SessionId,
    ) -> Result<Option<AdministratorSession>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row: Option<AdministratorRow> = sqlx::query_as(
            "SELECT id, user_id, started_at, last_activity_at, absolute_expires_at, assurance
             FROM session.administrator_session WHERE tenant_id = $1 AND session_id = $2",
        )
        .bind(tenant.as_uuid())
        .bind(session_id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        row.map(
            |(id, user_id, started_at, last_activity_at, absolute_expires_at, assurance)| {
                Ok(AdministratorSession::from_snapshot(
                    AdministratorSessionSnapshot {
                        id: AdministratorSessionId::from_uuid(id),
                        session_id,
                        user_id: UserId::from_uuid(user_id),
                        started_at,
                        last_activity_at,
                        absolute_expires_at,
                        assurance: Assurance::from_stored(&assurance)?,
                    },
                ))
            },
        )
        .transpose()
    }

    async fn put(
        &self,
        uow: &mut dyn UnitOfWork,
        administrator: &AdministratorSession,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = administrator.snapshot();
        // Written only beside a session of the tenant, so that a session
        // of another tenant, or none, is told apart from a failure without
        // breaking the transaction on the foreign key.
        let written = sqlx::query(
            "INSERT INTO session.administrator_session
                 (tenant_id, session_id, id, user_id, started_at, last_activity_at,
                  absolute_expires_at, assurance)
             SELECT $1, $2, $3, $4, $5, $6, $7, $8
             WHERE EXISTS (SELECT 1 FROM session.session WHERE tenant_id = $1 AND id = $2)
             ON CONFLICT (tenant_id, session_id) DO UPDATE
             SET id = EXCLUDED.id, user_id = EXCLUDED.user_id, started_at = EXCLUDED.started_at,
                 last_activity_at = EXCLUDED.last_activity_at,
                 absolute_expires_at = EXCLUDED.absolute_expires_at,
                 assurance = EXCLUDED.assurance",
        )
        .bind(tenant.as_uuid())
        .bind(state.session_id.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.user_id.as_uuid())
        .bind(state.started_at)
        .bind(state.last_activity_at)
        .bind(state.absolute_expires_at)
        .bind(state.assurance.as_str())
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .rows_affected();
        if written == 0 {
            return Err(DomainError::not_found(
                "session.not_found",
                "the session does not exist",
            ));
        }
        Ok(())
    }
}
