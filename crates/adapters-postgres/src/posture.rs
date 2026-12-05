//! PostgreSQL storage of a tenant's security posture: the acceptances of
//! its findings and the score of each of its days.
//!
//! See `docs/architecture/contexts/tenant.md`, "The security posture".

use crate::uow::{connection, database_error};
use hodor_kernel::{Actor, DomainError, Timestamp, UnitOfWork};
use hodor_tenant::api::{
    PostureAcceptance, PostureAcceptanceId, PostureAcceptanceSnapshot, PostureCheck, PostureDay,
    PostureStore,
};
use sqlx::types::{Json, Uuid};
use time::Date;

/// [`PostureStore`] on `tenant.posture_acceptance` and
/// `tenant.posture_score`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgPostureStore;

/// The constraint that keeps one acceptance per finding.
const ONE_PER_FINDING: &str = "posture_acceptance_one_per_finding";

/// One acceptance by its identifier.
const ACCEPTANCE_BY_ID: &str =
    "SELECT id, check_name, object_id, reason, accepted_by, accepted_at, expires_at
     FROM tenant.posture_acceptance
     WHERE tenant_id = $1 AND id = $2";

/// The acceptance of one finding.
const ACCEPTANCE_OF_FINDING: &str =
    "SELECT id, check_name, object_id, reason, accepted_by, accepted_at, expires_at
     FROM tenant.posture_acceptance
     WHERE tenant_id = $1 AND check_name = $2 AND object_id = $3";

/// Every acceptance of the tenant, the newest first.
const ACCEPTANCES: &str =
    "SELECT id, check_name, object_id, reason, accepted_by, accepted_at, expires_at
     FROM tenant.posture_acceptance
     WHERE tenant_id = $1
     ORDER BY accepted_at DESC, id DESC";

type AcceptanceRow = (
    Uuid,
    String,
    String,
    String,
    Json<Actor>,
    Timestamp,
    Timestamp,
);

type DayRow = (Date, i16, i32, i32, i32, i32, Vec<String>, Timestamp);

fn corrupted(what: String) -> DomainError {
    DomainError::internal(
        "tenant.stored_data_invalid",
        "the security posture could not be loaded",
    )
    .with_detail(what)
}

fn check_of(name: &str) -> Result<PostureCheck, DomainError> {
    PostureCheck::from_name(name).ok_or_else(|| corrupted(format!("unknown check `{name}`")))
}

fn to_acceptance(row: AcceptanceRow) -> Result<PostureAcceptance, DomainError> {
    let (id, check, object_id, reason, accepted_by, accepted_at, expires_at) = row;
    Ok(PostureAcceptance::from_snapshot(
        PostureAcceptanceSnapshot {
            id: PostureAcceptanceId::from_uuid(id),
            check: check_of(&check)?,
            object_id,
            reason,
            accepted_by: accepted_by.0,
            accepted_at,
            expires_at,
        },
    ))
}

fn count(value: i32) -> Result<u32, DomainError> {
    u32::try_from(value).map_err(|_| corrupted("a negative count".to_owned()))
}

fn stored_count(value: u32) -> Result<i32, DomainError> {
    i32::try_from(value).map_err(|_| corrupted("a count out of range".to_owned()))
}

fn to_day(row: DayRow) -> Result<PostureDay, DomainError> {
    let (day, score, high, medium, low, accepted, failing, computed_at) = row;
    Ok(PostureDay {
        day,
        score: u8::try_from(score).map_err(|_| corrupted("a score out of range".to_owned()))?,
        high: count(high)?,
        medium: count(medium)?,
        low: count(low)?,
        accepted: count(accepted)?,
        failing: failing
            .iter()
            .map(|name| check_of(name))
            .collect::<Result<_, _>>()?,
        computed_at,
    })
}

#[async_trait::async_trait]
impl PostureStore for PgPostureStore {
    async fn insert_acceptance(
        &self,
        uow: &mut dyn UnitOfWork,
        acceptance: &PostureAcceptance,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = acceptance.snapshot();
        sqlx::query(
            "INSERT INTO tenant.posture_acceptance
                 (tenant_id, id, check_name, object_id, reason, accepted_by, accepted_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.check.name())
        .bind(&state.object_id)
        .bind(&state.reason)
        .bind(Json(state.accepted_by))
        .bind(state.accepted_at)
        .bind(state.expires_at)
        .execute(connection(uow)?)
        .await
        .map_err(|error| match &error {
            sqlx::Error::Database(database) if database.constraint() == Some(ONE_PER_FINDING) => {
                DomainError::conflict(
                    "tenant.posture_acceptance_exists",
                    "the finding already has an acceptance",
                )
            }
            other => database_error(other),
        })?;
        Ok(())
    }

    async fn acceptance(
        &self,
        uow: &mut dyn UnitOfWork,
        id: PostureAcceptanceId,
    ) -> Result<Option<PostureAcceptance>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row: Option<AcceptanceRow> = sqlx::query_as(ACCEPTANCE_BY_ID)
            .bind(tenant.as_uuid())
            .bind(id.as_uuid())
            .fetch_optional(connection(uow)?)
            .await
            .map_err(|e| database_error(&e))?;
        row.map(to_acceptance).transpose()
    }

    async fn acceptance_of(
        &self,
        uow: &mut dyn UnitOfWork,
        check: PostureCheck,
        object_id: &str,
    ) -> Result<Option<PostureAcceptance>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row: Option<AcceptanceRow> = sqlx::query_as(ACCEPTANCE_OF_FINDING)
            .bind(tenant.as_uuid())
            .bind(check.name())
            .bind(object_id)
            .fetch_optional(connection(uow)?)
            .await
            .map_err(|e| database_error(&e))?;
        row.map(to_acceptance).transpose()
    }

    async fn acceptances(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Vec<PostureAcceptance>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let rows: Vec<AcceptanceRow> = sqlx::query_as(ACCEPTANCES)
            .bind(tenant.as_uuid())
            .fetch_all(connection(uow)?)
            .await
            .map_err(|e| database_error(&e))?;
        rows.into_iter().map(to_acceptance).collect()
    }

    async fn remove_acceptance(
        &self,
        uow: &mut dyn UnitOfWork,
        id: PostureAcceptanceId,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let removed =
            sqlx::query("DELETE FROM tenant.posture_acceptance WHERE tenant_id = $1 AND id = $2")
                .bind(tenant.as_uuid())
                .bind(id.as_uuid())
                .execute(connection(uow)?)
                .await
                .map_err(|e| database_error(&e))?
                .rows_affected();
        Ok(removed == 1)
    }

    async fn remove_acceptances_ended(
        &self,
        uow: &mut dyn UnitOfWork,
        before: Timestamp,
    ) -> Result<u64, DomainError> {
        let tenant = uow.tenant().tenant_id();
        Ok(sqlx::query(
            "DELETE FROM tenant.posture_acceptance WHERE tenant_id = $1 AND expires_at <= $2",
        )
        .bind(tenant.as_uuid())
        .bind(before)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .rows_affected())
    }

    async fn lock_posture(&self, uow: &mut dyn UnitOfWork) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        // Two computations of one tenant compare and keep one after the
        // other: the second sees what the first kept.
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended('tenant.posture:' || $1::text, 0))",
        )
        .bind(tenant.as_uuid())
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn latest_day(
        &self,
        uow: &mut dyn UnitOfWork,
        day: Date,
    ) -> Result<Option<PostureDay>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row: Option<DayRow> = sqlx::query_as(
            "SELECT day, score, high, medium, low, accepted, failing, computed_at
             FROM tenant.posture_score
             WHERE tenant_id = $1 AND day <= $2
             ORDER BY day DESC
             LIMIT 1",
        )
        .bind(tenant.as_uuid())
        .bind(day)
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        row.map(to_day).transpose()
    }

    async fn keep_day(
        &self,
        uow: &mut dyn UnitOfWork,
        day: &PostureDay,
        oldest: Date,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let failing: Vec<&str> = day.failing.iter().map(|check| check.name()).collect();
        sqlx::query(
            "INSERT INTO tenant.posture_score
                 (tenant_id, day, score, high, medium, low, accepted, failing, computed_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT (tenant_id, day) DO UPDATE
             SET score = EXCLUDED.score, high = EXCLUDED.high, medium = EXCLUDED.medium,
                 low = EXCLUDED.low, accepted = EXCLUDED.accepted,
                 failing = EXCLUDED.failing, computed_at = EXCLUDED.computed_at",
        )
        .bind(tenant.as_uuid())
        .bind(day.day)
        .bind(i16::from(day.score))
        .bind(stored_count(day.high)?)
        .bind(stored_count(day.medium)?)
        .bind(stored_count(day.low)?)
        .bind(stored_count(day.accepted)?)
        .bind(&failing)
        .bind(day.computed_at)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        sqlx::query("DELETE FROM tenant.posture_score WHERE tenant_id = $1 AND day < $2")
            .bind(tenant.as_uuid())
            .bind(oldest)
            .execute(connection(uow)?)
            .await
            .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn days(
        &self,
        uow: &mut dyn UnitOfWork,
        from: Date,
        until: Date,
    ) -> Result<Vec<PostureDay>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let rows: Vec<DayRow> = sqlx::query_as(
            "SELECT day, score, high, medium, low, accepted, failing, computed_at
             FROM tenant.posture_score
             WHERE tenant_id = $1 AND day >= $2 AND day < $3
             ORDER BY day",
        )
        .bind(tenant.as_uuid())
        .bind(from)
        .bind(until)
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        rows.into_iter().map(to_day).collect()
    }
}
