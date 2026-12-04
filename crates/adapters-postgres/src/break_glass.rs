//! PostgreSQL storage of the marks of break-glass accounts.
//!
//! See `docs/architecture/contexts/identity.md`, "Break-glass accounts".

use crate::uow::{connection, database_error};
use hodor_identity::api::{BreakGlassAccount, BreakGlassAccountSnapshot, BreakGlassAccountStore};
use hodor_kernel::{Actor, DomainError, Timestamp, UnitOfWork, UserId};
use sqlx::types::{Json, Uuid};

/// [`BreakGlassAccountStore`] on `identity.break_glass_account`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgBreakGlassAccountStore;

type Row = (
    Uuid,
    String,
    Timestamp,
    Json<Actor>,
    i32,
    Option<Timestamp>,
    Option<Timestamp>,
);

fn to_account(row: Row) -> Result<BreakGlassAccount, DomainError> {
    let (user_id, reason, marked_at, marked_by, uses, first_used_at, last_used_at) = row;
    Ok(BreakGlassAccount::from_snapshot(
        BreakGlassAccountSnapshot {
            user_id: UserId::from_uuid(user_id),
            reason,
            marked_at,
            marked_by: marked_by.0,
            uses: u32::try_from(uses).map_err(|_| {
                DomainError::internal(
                    "identity.stored_data_invalid",
                    "the break-glass account could not be loaded",
                )
                .with_detail("negative count of uses")
            })?,
            first_used_at,
            last_used_at,
        },
    ))
}

#[async_trait::async_trait]
impl BreakGlassAccountStore for PgBreakGlassAccountStore {
    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        user_id: UserId,
    ) -> Result<Option<BreakGlassAccount>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row: Option<Row> = sqlx::query_as("SELECT user_id, reason, marked_at, marked_by, uses, first_used_at, last_used_at FROM identity.break_glass_account
             WHERE tenant_id = $1 AND user_id = $2")
        .bind(tenant.as_uuid())
        .bind(user_id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        row.map(to_account).transpose()
    }

    async fn put(
        &self,
        uow: &mut dyn UnitOfWork,
        account: &BreakGlassAccount,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = account.snapshot();
        let uses = i32::try_from(state.uses).unwrap_or(i32::MAX);
        // Written only beside a user of the tenant, so that a user of
        // another tenant, or none, is told apart without breaking the
        // transaction on the foreign key.
        let written = sqlx::query(
            "INSERT INTO identity.break_glass_account
                 (tenant_id, user_id, reason, marked_at, marked_by, uses, first_used_at,
                  last_used_at)
             SELECT $1, $2, $3, $4, $5, $6, $7, $8
             WHERE EXISTS (SELECT 1 FROM identity.\"user\" WHERE tenant_id = $1 AND id = $2)
             ON CONFLICT (tenant_id, user_id) DO UPDATE
             SET reason = EXCLUDED.reason, marked_at = EXCLUDED.marked_at,
                 marked_by = EXCLUDED.marked_by, uses = EXCLUDED.uses,
                 first_used_at = EXCLUDED.first_used_at, last_used_at = EXCLUDED.last_used_at",
        )
        .bind(tenant.as_uuid())
        .bind(state.user_id.as_uuid())
        .bind(&state.reason)
        .bind(state.marked_at)
        .bind(Json(state.marked_by))
        .bind(uses)
        .bind(state.first_used_at)
        .bind(state.last_used_at)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .rows_affected();
        if written == 0 {
            return Err(DomainError::not_found(
                "identity.user_not_found",
                "the user does not exist",
            ));
        }
        Ok(())
    }

    async fn remove(&self, uow: &mut dyn UnitOfWork, user_id: UserId) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let removed = sqlx::query(
            "DELETE FROM identity.break_glass_account WHERE tenant_id = $1 AND user_id = $2",
        )
        .bind(tenant.as_uuid())
        .bind(user_id.as_uuid())
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .rows_affected();
        Ok(removed > 0)
    }

    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<BreakGlassAccount>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let rows: Vec<Row> = sqlx::query_as("SELECT user_id, reason, marked_at, marked_by, uses, first_used_at, last_used_at FROM identity.break_glass_account
             WHERE tenant_id = $1 ORDER BY marked_at, user_id")
        .bind(tenant.as_uuid())
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        rows.into_iter().map(to_account).collect()
    }
}
