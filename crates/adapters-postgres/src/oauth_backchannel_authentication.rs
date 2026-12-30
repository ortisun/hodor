//! PostgreSQL storage for client-initiated backchannel authentication: the
//! requests, each kept until the cleanup worker removes it a day after it
//! expired.
//!
//! See `docs/architecture/contexts/oauth.md`, "Client-initiated
//! backchannel authentication", and Decisions 0095 and 0100.

use crate::uow::{connection, database_error};
use hodor_kernel::{DomainError, SealedSecret, Timestamp, UnitOfWork, UserId};
use hodor_oauth::api::{
    AnswerChannel, ApprovingSignIn, AuthRequestHash, AuthorizationDetails, BackchannelDeliveryMode,
    BackchannelRequest, BackchannelRequestId, BackchannelRequestSnapshot, BackchannelRequestStore,
    BackchannelStatus, ClientId, GrantId, NotificationSecrets, WaitingCount,
};
use hodor_session::api::SessionId;
use sqlx::Row as _;
use sqlx::postgres::PgRow;
use sqlx::types::Uuid;
use time::Duration;

const CLIENT_CONSTRAINT: &str = "backchannel_authentication_request_client";

const COLUMNS: &str = "id, request_hash, client_id, user_id, scopes, audiences, acr_values, \
     binding_message, status, interval_seconds, last_polled_at, received_at, expires_at, \
     answered_at, answered_through, session_id, signed_in_at, methods, acr, grant_id, \
     redeemed_at, delivery_mode, \
     sealed_notification_token, sealed_auth_req_id, authorization_details";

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

fn request_from(row: &PgRow) -> Result<BackchannelRequest, DomainError> {
    let hash: Vec<u8> = row.try_get("request_hash").map_err(get)?;
    let hash: [u8; 32] = hash
        .try_into()
        .map_err(|_| corrupted("a request hash is not 32 bytes"))?;
    let status: String = row.try_get("status").map_err(get)?;
    let status = BackchannelStatus::parse(&status)
        .ok_or_else(|| corrupted("a backchannel request has an unknown status"))?;
    let interval: i32 = row.try_get("interval_seconds").map_err(get)?;
    let session: Option<Uuid> = row.try_get("session_id").map_err(get)?;
    let signed_in_at: Option<Timestamp> = row.try_get("signed_in_at").map_err(get)?;
    let methods: Option<Vec<String>> = row.try_get("methods").map_err(get)?;
    let answered_through = row
        .try_get::<Option<String>, _>("answered_through")
        .map_err(get)?
        .map(|through| {
            AnswerChannel::parse(&through).ok_or_else(|| {
                corrupted("a backchannel request was answered through an unknown way")
            })
        })
        .transpose()?;
    let sign_in = match (session, signed_in_at, methods) {
        (Some(session), Some(signed_in_at), Some(methods)) => Some(ApprovingSignIn {
            session_id: SessionId::from_uuid(session),
            signed_in_at,
            methods,
            acr: row.try_get("acr").map_err(get)?,
        }),
        _ => None,
    };
    let mode: String = row.try_get("delivery_mode").map_err(get)?;
    let delivery_mode = BackchannelDeliveryMode::parse(&mode)
        .map_err(|_| corrupted("a backchannel request has an unknown delivery mode"))?;
    let token: Option<Vec<u8>> = row.try_get("sealed_notification_token").map_err(get)?;
    let auth_req_id: Option<Vec<u8>> = row.try_get("sealed_auth_req_id").map_err(get)?;
    let notification = match (token, auth_req_id) {
        (Some(token), Some(auth_req_id)) => Some(NotificationSecrets {
            token: SealedSecret::from_stored(token),
            auth_req_id: SealedSecret::from_stored(auth_req_id),
        }),
        _ => None,
    };
    Ok(BackchannelRequest::from_snapshot(
        BackchannelRequestSnapshot {
            id: BackchannelRequestId::from_uuid(row.try_get("id").map_err(get)?),
            hash: AuthRequestHash::from_stored(hash),
            client_id: ClientId::from_uuid(row.try_get("client_id").map_err(get)?),
            user_id: UserId::from_uuid(row.try_get("user_id").map_err(get)?),
            scopes: row.try_get("scopes").map_err(get)?,
            audiences: row.try_get("audiences").map_err(get)?,
            authorization_details: AuthorizationDetails::from_optional_value(
                row.try_get("authorization_details").map_err(get)?,
            ),
            acr_values: row.try_get("acr_values").map_err(get)?,
            binding_message: row.try_get("binding_message").map_err(get)?,
            status,
            interval: Duration::seconds(i64::from(interval)),
            last_polled_at: row.try_get("last_polled_at").map_err(get)?,
            received_at: row.try_get("received_at").map_err(get)?,
            expires_at: row.try_get("expires_at").map_err(get)?,
            answered_at: row.try_get("answered_at").map_err(get)?,
            answered_through,
            sign_in,
            grant_id: row
                .try_get::<Option<Uuid>, _>("grant_id")
                .map_err(get)?
                .map(GrantId::from_uuid),
            redeemed_at: row.try_get("redeemed_at").map_err(get)?,
            delivery_mode,
            notification,
        },
    ))
}

fn sealed_token(state: &BackchannelRequestSnapshot) -> Option<&[u8]> {
    state
        .notification
        .as_ref()
        .map(|sealed| sealed.token.as_bytes())
}

fn sealed_auth_req_id(state: &BackchannelRequestSnapshot) -> Option<&[u8]> {
    state
        .notification
        .as_ref()
        .map(|sealed| sealed.auth_req_id.as_bytes())
}

fn interval_of(request: &BackchannelRequest) -> Result<i32, DomainError> {
    i32::try_from(request.snapshot().interval.whole_seconds())
        .map_err(|_| corrupted("an interval does not fit"))
}

/// [`BackchannelRequestStore`] on `oauth.backchannel_authentication_request`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgBackchannelRequestStore;

#[async_trait::async_trait]
impl BackchannelRequestStore for PgBackchannelRequestStore {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        request: &BackchannelRequest,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = request.snapshot();
        sqlx::query(
            "INSERT INTO oauth.backchannel_authentication_request
                 (tenant_id, id, request_hash, client_id, user_id, scopes, audiences,
                  acr_values, binding_message, status, interval_seconds, received_at,
                  expires_at, delivery_mode, sealed_notification_token, sealed_auth_req_id, host,
                  authorization_details)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
                     $17, $18)",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.hash.as_bytes().as_slice())
        .bind(state.client_id.as_uuid())
        .bind(state.user_id.as_uuid())
        .bind(&state.scopes)
        .bind(&state.audiences)
        .bind(state.acr_values.as_deref())
        .bind(state.binding_message.as_deref())
        .bind(state.status.as_str())
        .bind(interval_of(request)?)
        .bind(state.received_at)
        .bind(state.expires_at)
        .bind(state.delivery_mode.as_str())
        .bind(sealed_token(state))
        .bind(sealed_auth_req_id(state))
        .bind(uow.tenant().host().map(str::to_owned))
        .bind(state.authorization_details.to_optional_value())
        .execute(connection(uow)?)
        .await
        .map_err(|error| match &error {
            sqlx::Error::Database(database) if database.constraint() == Some(CLIENT_CONSTRAINT) => {
                DomainError::not_found("oauth.client_not_found", "there is no such client")
            }
            _ => database_error(&error),
        })?;
        Ok(())
    }

    async fn find_for_update(
        &self,
        uow: &mut dyn UnitOfWork,
        hash: &AuthRequestHash,
    ) -> Result<Option<BackchannelRequest>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // The row stays locked until the unit of work ends: of two polls
        // at the same moment, the second waits and finds it redeemed.
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM oauth.backchannel_authentication_request
             WHERE tenant_id = $1 AND request_hash = $2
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

    async fn get_for_update(
        &self,
        uow: &mut dyn UnitOfWork,
        id: BackchannelRequestId,
    ) -> Result<Option<BackchannelRequest>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM oauth.backchannel_authentication_request
             WHERE tenant_id = $1 AND id = $2
             FOR UPDATE"
        )))
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(get)?;
        row.as_ref().map(request_from).transpose()
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        request: &BackchannelRequest,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = request.snapshot();
        let sign_in = state.sign_in.as_ref();
        sqlx::query(
            "UPDATE oauth.backchannel_authentication_request
             SET status = $3, interval_seconds = $4, last_polled_at = $5, answered_at = $6,
                 session_id = $7, signed_in_at = $8, methods = $9, acr = $10,
                 grant_id = $11, redeemed_at = $12, answered_through = $13,
                 sealed_notification_token = $14, sealed_auth_req_id = $15
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.status.as_str())
        .bind(interval_of(request)?)
        .bind(state.last_polled_at)
        .bind(state.answered_at)
        .bind(sign_in.map(|sign_in| sign_in.session_id.as_uuid()))
        .bind(sign_in.map(|sign_in| sign_in.signed_in_at))
        .bind(sign_in.map(|sign_in| sign_in.methods.clone()))
        .bind(sign_in.and_then(|sign_in| sign_in.acr.as_deref()))
        .bind(state.grant_id.map(|grant| grant.as_uuid()))
        .bind(state.redeemed_at)
        .bind(state.answered_through.map(AnswerChannel::as_str))
        .bind(sealed_token(state))
        .bind(sealed_auth_req_id(state))
        .execute(connection(uow)?)
        .await
        .map_err(get)?;
        Ok(())
    }

    async fn waiting_for(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
        now: Timestamp,
    ) -> Result<Vec<BackchannelRequest>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM oauth.backchannel_authentication_request
             WHERE tenant_id = $1 AND user_id = $2 AND status = 'pending' AND expires_at > $3
             ORDER BY received_at DESC, id"
        )))
        .bind(tenant.as_uuid())
        .bind(user.as_uuid())
        .bind(now)
        .fetch_all(connection(uow)?)
        .await
        .map_err(get)?;
        rows.iter().map(request_from).collect()
    }

    async fn count_waiting(
        &self,
        uow: &mut dyn UnitOfWork,
        user: UserId,
        client: ClientId,
        now: Timestamp,
    ) -> Result<WaitingCount, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // Through the index of waiting requests: at most twenty rows of one
        // person are pending and not expired, unless the limits were
        // passed by requests made at the same moment.
        let row = sqlx::query(
            "SELECT count(*) FILTER (WHERE client_id = $3) AS of_client, count(*) AS in_all
             FROM oauth.backchannel_authentication_request
             WHERE tenant_id = $1 AND user_id = $2 AND status = 'pending' AND expires_at > $4",
        )
        .bind(tenant.as_uuid())
        .bind(user.as_uuid())
        .bind(client.as_uuid())
        .bind(now)
        .fetch_one(connection(uow)?)
        .await
        .map_err(get)?;
        let count = |column: &str| -> Result<usize, DomainError> {
            let counted: i64 = row.try_get(column).map_err(get)?;
            usize::try_from(counted).map_err(|_| corrupted("a count does not fit"))
        };
        Ok(WaitingCount {
            of_client: count("of_client")?,
            in_all: count("in_all")?,
        })
    }
}
