//! PostgreSQL storage of support grants, each a row of the tenant it
//! reaches.
//!
//! See `docs/architecture/contexts/tenant.md`, "Support grants".

use crate::uow::{connection, database_error};
use hodor_kernel::{Actor, DomainError, Timestamp, UnitOfWork, UserId};
use hodor_tenant::api::{
    SupportGrant, SupportGrantId, SupportGrantSnapshot, SupportGrantStatus, SupportGrantStore,
    support_grant_not_found,
};
use sqlx::types::{Json, Uuid};

/// [`SupportGrantStore`] on `tenant.support_grant`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgSupportGrantStore;

type Row = (
    Uuid,
    Uuid,
    String,
    String,
    Vec<String>,
    i32,
    Timestamp,
    String,
    Option<Json<Actor>>,
    Option<Timestamp>,
    Timestamp,
    Option<Json<Actor>>,
    Option<Timestamp>,
    i32,
);

fn corrupted(what: &str) -> DomainError {
    DomainError::internal(
        "tenant.stored_data_invalid",
        "the support grant could not be loaded",
    )
    .with_detail(what.to_owned())
}

fn to_grant(row: Row) -> Result<SupportGrant, DomainError> {
    let (
        id,
        requested_by,
        requester,
        reason,
        scope,
        minutes,
        requested_at,
        status,
        answered_by,
        answered_at,
        expires_at,
        ended_by,
        ended_at,
        version,
    ) = row;
    Ok(SupportGrant::from_snapshot(SupportGrantSnapshot {
        id: SupportGrantId::from_uuid(id),
        requested_by: UserId::from_uuid(requested_by),
        requester,
        reason,
        scope,
        minutes: u32::try_from(minutes).map_err(|_| corrupted("negative minutes"))?,
        requested_at,
        status: SupportGrantStatus::from_name(&status)?,
        answered_by: answered_by.map(|actor| actor.0),
        answered_at,
        expires_at,
        ended_by: ended_by.map(|actor| actor.0),
        ended_at,
        version: u32::try_from(version).map_err(|_| corrupted("negative version"))?,
    }))
}

fn stored(value: u32, what: &str) -> Result<i32, DomainError> {
    i32::try_from(value).map_err(|_| corrupted(what))
}

#[async_trait::async_trait]
impl SupportGrantStore for PgSupportGrantStore {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        grant: &SupportGrant,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = grant.snapshot();
        sqlx::query("INSERT INTO tenant.support_grant (tenant_id, id, requested_by, requester, reason, scope, minutes, requested_at,
                    status, answered_by, answered_at, expires_at, ended_by, ended_at, version)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)")
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.requested_by.as_uuid())
        .bind(&state.requester)
        .bind(&state.reason)
        .bind(&state.scope)
        .bind(stored(state.minutes, "minutes out of range")?)
        .bind(state.requested_at)
        .bind(state.status.as_str())
        .bind(state.answered_by.map(Json))
        .bind(state.answered_at)
        .bind(state.expires_at)
        .bind(state.ended_by.map(Json))
        .bind(state.ended_at)
        .bind(stored(state.version, "version out of range")?)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        grant: &SupportGrant,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = grant.snapshot();
        let version = stored(state.version, "version out of range")?;
        let updated = sqlx::query(
            "UPDATE tenant.support_grant
             SET status = $3, answered_by = $4, answered_at = $5, expires_at = $6,
                 ended_by = $7, ended_at = $8, version = version + 1
             WHERE tenant_id = $1 AND id = $2 AND version = $9",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.status.as_str())
        .bind(state.answered_by.map(Json))
        .bind(state.answered_at)
        .bind(state.expires_at)
        .bind(state.ended_by.map(Json))
        .bind(state.ended_at)
        .bind(version)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .rows_affected();
        if updated == 1 {
            return Ok(());
        }
        let exists: Option<(i32,)> = sqlx::query_as(
            "SELECT version FROM tenant.support_grant WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Err(match exists {
            Some(_) => DomainError::conflict(
                "tenant.support_grant_modified_concurrently",
                "the support grant was changed by someone else; reload and try again",
            ),
            None => support_grant_not_found(),
        })
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: SupportGrantId,
    ) -> Result<Option<SupportGrant>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row: Option<Row> = sqlx::query_as("SELECT id, requested_by, requester, reason, scope, minutes, requested_at,
                    status, answered_by, answered_at, expires_at, ended_by, ended_at, version FROM tenant.support_grant WHERE tenant_id = $1 AND id = $2")
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        row.map(to_grant).transpose()
    }

    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
        limit: usize,
    ) -> Result<Vec<SupportGrant>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let rows: Vec<Row> = sqlx::query_as("SELECT id, requested_by, requester, reason, scope, minutes, requested_at,
                    status, answered_by, answered_at, expires_at, ended_by, ended_at, version FROM tenant.support_grant WHERE tenant_id = $1
             ORDER BY requested_at DESC, id DESC LIMIT $2")
        .bind(tenant.as_uuid())
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        rows.into_iter().map(to_grant).collect()
    }
}
