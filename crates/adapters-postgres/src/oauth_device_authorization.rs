//! PostgreSQL storage for the device authorization grant: the requests,
//! each kept until the cleanup worker removes it a day after it expired.
//!
//! See `docs/architecture/contexts/oauth.md`, "The device authorization
//! grant", and Decision 0128.

use crate::uow::{connection, database_error};
use hodor_kernel::{DomainError, Timestamp, UnitOfWork, UserId};
use hodor_oauth::api::{
    ApprovingSignIn, AuthorizationDetails, ClientId, DeviceAuthorization, DeviceAuthorizationId,
    DeviceAuthorizationSnapshot, DeviceAuthorizationStatus, DeviceAuthorizationStore,
    DeviceCodeHash, GrantId, UserCodeHash, user_code_taken,
};
use hodor_session::api::SessionId;
use sqlx::Row as _;
use sqlx::postgres::PgRow;
use sqlx::types::Uuid;
use time::Duration;

const CLIENT_CONSTRAINT: &str = "device_authorization_client";
const USER_CODE_CONSTRAINT: &str = "device_authorization_user_code_unique";

const COLUMNS: &str = "id, device_code_hash, user_code_hash, client_id, scopes, audiences, \
     status, interval_seconds, last_polled_at, received_at, expires_at, user_id, answered_at, \
     session_id, signed_in_at, methods, acr, grant_id, redeemed_at, authorization_details";

fn corrupted(what: &str) -> DomainError {
    DomainError::internal(
        "oauth.stored_data_invalid",
        "stored OAuth data could not be read",
    )
    .with_detail(what.to_owned())
}

fn get(error: sqlx::Error) -> DomainError {
    database_error(&error)
}

fn hash_of(row: &PgRow, column: &str) -> Result<[u8; 32], DomainError> {
    let hash: Vec<u8> = row.try_get(column).map_err(get)?;
    hash.try_into()
        .map_err(|_| corrupted("a device authorization hash is not 32 bytes"))
}

fn request_from(row: &PgRow) -> Result<DeviceAuthorization, DomainError> {
    let status: String = row.try_get("status").map_err(get)?;
    let status = DeviceAuthorizationStatus::parse(&status)
        .ok_or_else(|| corrupted("a device authorization has an unknown status"))?;
    let interval: i32 = row.try_get("interval_seconds").map_err(get)?;
    let session: Option<Uuid> = row.try_get("session_id").map_err(get)?;
    let signed_in_at: Option<Timestamp> = row.try_get("signed_in_at").map_err(get)?;
    let methods: Option<Vec<String>> = row.try_get("methods").map_err(get)?;
    let sign_in = match (session, signed_in_at, methods) {
        (Some(session), Some(signed_in_at), Some(methods)) => Some(ApprovingSignIn {
            session_id: SessionId::from_uuid(session),
            signed_in_at,
            methods,
            acr: row.try_get("acr").map_err(get)?,
        }),
        _ => None,
    };
    Ok(DeviceAuthorization::from_snapshot(
        DeviceAuthorizationSnapshot {
            id: DeviceAuthorizationId::from_uuid(row.try_get("id").map_err(get)?),
            device_code_hash: DeviceCodeHash::from_stored(hash_of(row, "device_code_hash")?),
            user_code_hash: UserCodeHash::from_stored(hash_of(row, "user_code_hash")?),
            client_id: ClientId::from_uuid(row.try_get("client_id").map_err(get)?),
            scopes: row.try_get("scopes").map_err(get)?,
            audiences: row.try_get("audiences").map_err(get)?,
            authorization_details: AuthorizationDetails::from_optional_value(
                row.try_get("authorization_details").map_err(get)?,
            ),
            status,
            interval: Duration::seconds(i64::from(interval)),
            last_polled_at: row.try_get("last_polled_at").map_err(get)?,
            received_at: row.try_get("received_at").map_err(get)?,
            expires_at: row.try_get("expires_at").map_err(get)?,
            user_id: row
                .try_get::<Option<Uuid>, _>("user_id")
                .map_err(get)?
                .map(UserId::from_uuid),
            answered_at: row.try_get("answered_at").map_err(get)?,
            sign_in,
            grant_id: row
                .try_get::<Option<Uuid>, _>("grant_id")
                .map_err(get)?
                .map(GrantId::from_uuid),
            redeemed_at: row.try_get("redeemed_at").map_err(get)?,
        },
    ))
}

fn interval_of(request: &DeviceAuthorization) -> Result<i32, DomainError> {
    i32::try_from(request.snapshot().interval.whole_seconds())
        .map_err(|_| corrupted("an interval does not fit"))
}

/// [`DeviceAuthorizationStore`] on `oauth.device_authorization`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgDeviceAuthorizationStore;

#[async_trait::async_trait]
impl DeviceAuthorizationStore for PgDeviceAuthorizationStore {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        request: &DeviceAuthorization,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = request.snapshot();
        sqlx::query(
            "INSERT INTO oauth.device_authorization
                 (tenant_id, id, device_code_hash, user_code_hash, client_id, scopes, audiences,
                  status, interval_seconds, received_at, expires_at, host, authorization_details)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.device_code_hash.as_bytes().as_slice())
        .bind(state.user_code_hash.as_bytes().as_slice())
        .bind(state.client_id.as_uuid())
        .bind(&state.scopes)
        .bind(&state.audiences)
        .bind(state.status.as_str())
        .bind(interval_of(request)?)
        .bind(state.received_at)
        .bind(state.expires_at)
        .bind(uow.tenant().host().map(str::to_owned))
        .bind(state.authorization_details.to_optional_value())
        .execute(connection(uow)?)
        .await
        .map_err(|error| match &error {
            sqlx::Error::Database(database) if database.constraint() == Some(CLIENT_CONSTRAINT) => {
                DomainError::not_found("oauth.client_not_found", "there is no such client")
            }
            sqlx::Error::Database(database)
                if database.constraint() == Some(USER_CODE_CONSTRAINT) =>
            {
                user_code_taken()
            }
            _ => database_error(&error),
        })?;
        Ok(())
    }

    async fn find_for_update(
        &self,
        uow: &mut dyn UnitOfWork,
        hash: &DeviceCodeHash,
    ) -> Result<Option<DeviceAuthorization>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // The row stays locked until the unit of work ends: of two polls
        // at the same moment, the second waits and finds it redeemed.
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM oauth.device_authorization
             WHERE tenant_id = $1 AND device_code_hash = $2
               AND host IS NOT DISTINCT FROM $3
             FOR UPDATE"
        )))
        .bind(tenant.as_uuid())
        .bind(hash.as_bytes().as_slice())
        .bind(uow.tenant().host().map(str::to_owned))
        .fetch_optional(connection(uow)?)
        .await
        .map_err(get)?;
        row.as_ref().map(request_from).transpose()
    }

    async fn waiting_for_update(
        &self,
        uow: &mut dyn UnitOfWork,
        hash: &UserCodeHash,
        now: Timestamp,
    ) -> Result<Option<DeviceAuthorization>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // Of two answers at the same moment, the second waits, then finds
        // the request answered and no longer waiting.
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM oauth.device_authorization
             WHERE tenant_id = $1 AND user_code_hash = $2
               AND status = 'pending' AND expires_at > $3
               AND host IS NOT DISTINCT FROM $4
             FOR UPDATE"
        )))
        .bind(tenant.as_uuid())
        .bind(hash.as_bytes().as_slice())
        .bind(now)
        .bind(uow.tenant().host().map(str::to_owned))
        .fetch_optional(connection(uow)?)
        .await
        .map_err(get)?;
        row.as_ref().map(request_from).transpose()
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        request: &DeviceAuthorization,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = request.snapshot();
        let sign_in = state.sign_in.as_ref();
        sqlx::query(
            "UPDATE oauth.device_authorization
             SET status = $3, interval_seconds = $4, last_polled_at = $5, user_id = $6,
                 answered_at = $7, session_id = $8, signed_in_at = $9, methods = $10,
                 acr = $11, grant_id = $12, redeemed_at = $13
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.status.as_str())
        .bind(interval_of(request)?)
        .bind(state.last_polled_at)
        .bind(state.user_id.map(|user| user.as_uuid()))
        .bind(state.answered_at)
        .bind(sign_in.map(|sign_in| sign_in.session_id.as_uuid()))
        .bind(sign_in.map(|sign_in| sign_in.signed_in_at))
        .bind(sign_in.map(|sign_in| sign_in.methods.clone()))
        .bind(sign_in.and_then(|sign_in| sign_in.acr.as_deref()))
        .bind(state.grant_id.map(|grant| grant.as_uuid()))
        .bind(state.redeemed_at)
        .execute(connection(uow)?)
        .await
        .map_err(get)?;
        Ok(())
    }
}
