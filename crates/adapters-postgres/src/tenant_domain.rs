//! PostgreSQL storage of the domains tenants claim and prove, and of which
//! tenant holds each verified name.
//!
//! See `docs/architecture/contexts/tenant.md`, "Verified domains", and
//! Decision 0123.

use crate::Database;
use crate::uow::{connection, database_error};
use hodor_kernel::{Actor, DomainError, TenantId, Timestamp, UnitOfWork};
use hodor_tenant::api::{
    CheckOutcome, DomainHolders, DomainName, DomainStatus, DomainStore, DueDomainChecks,
    TenantDomain, TenantDomainId, TenantDomainSnapshot, VerificationToken, domain_already_claimed,
    domain_changed, domain_not_found, domain_taken,
};
use sqlx::PgPool;
use sqlx::types::{Json, Uuid};

/// The constraint of a name claimed twice by one tenant.
const NAME_UNIQUE: &str = "domain_name_unique";

/// The name under which the trigger refuses a name another tenant holds.
const TAKEN: &str = "verified_domain_taken";

/// The primary key of `platform.verified_domain`, in case two tenants
/// insert the same name at the same moment.
const HELD_KEY: &str = "verified_domain_pkey";

const COLUMNS: &str = "id, name, token, status, claimed_by, claimed_at, verified_at, checked_at, \
     check_outcome, failing_since, lookup_failing_since, lost_at, next_check_at, leased_until, \
     version";

/// [`DomainStore`] on `tenant.domain`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgDomainStore;

type Row = (
    Uuid,
    String,
    String,
    String,
    Json<Actor>,
    Timestamp,
    Option<Timestamp>,
    Option<Timestamp>,
    Option<String>,
    Option<Timestamp>,
    Option<Timestamp>,
    Option<Timestamp>,
    Option<Timestamp>,
    Option<Timestamp>,
    i32,
);

fn corrupted(what: &str) -> DomainError {
    DomainError::internal(
        "tenant.stored_data_invalid",
        "the domain could not be loaded",
    )
    .with_detail(what.to_owned())
}

fn to_domain(row: Row) -> Result<TenantDomain, DomainError> {
    let (
        id,
        name,
        token,
        status,
        claimed_by,
        claimed_at,
        verified_at,
        checked_at,
        check_outcome,
        failing_since,
        lookup_failing_since,
        lost_at,
        next_check_at,
        leased_until,
        version,
    ) = row;
    Ok(TenantDomain::from_snapshot(TenantDomainSnapshot {
        id: TenantDomainId::from_uuid(id),
        name: DomainName::from_stored(&name)?,
        token: VerificationToken::from_stored(&token)?,
        status: DomainStatus::from_name(&status)?,
        claimed_by: claimed_by.0,
        claimed_at,
        verified_at,
        checked_at,
        check_outcome: check_outcome
            .as_deref()
            .map(CheckOutcome::from_name)
            .transpose()?,
        failing_since,
        lookup_failing_since,
        lost_at,
        next_check_at,
        leased_until,
        version: u32::try_from(version).map_err(|_| corrupted("negative version"))?,
    }))
}

fn stored_version(domain: &TenantDomain) -> Result<i32, DomainError> {
    i32::try_from(domain.version()).map_err(|_| corrupted("version out of range"))
}

/// What a refusal of the database says of a domain.
fn refused(error: &sqlx::Error) -> DomainError {
    if let sqlx::Error::Database(database) = error {
        match database.constraint() {
            Some(NAME_UNIQUE) => return domain_already_claimed(),
            Some(TAKEN | HELD_KEY) => return domain_taken(),
            _ => {}
        }
    }
    database_error(error)
}

/// Whether a load waits for, skips or ignores a lock another transaction
/// holds.
#[derive(Clone, Copy)]
enum Hold {
    Not,
    Wait,
    Skip,
}

async fn load(
    uow: &mut dyn UnitOfWork,
    id: TenantDomainId,
    hold: Hold,
) -> Result<Option<TenantDomain>, DomainError> {
    let tenant = uow.tenant().tenant_id();
    let suffix = match hold {
        Hold::Not => "",
        Hold::Wait => " FOR UPDATE",
        Hold::Skip => " FOR UPDATE SKIP LOCKED",
    };
    let statement =
        format!("SELECT {COLUMNS} FROM tenant.domain WHERE tenant_id = $1 AND id = $2{suffix}");
    let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(statement))
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
    row.map(to_domain).transpose()
}

#[async_trait::async_trait]
impl DomainStore for PgDomainStore {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        domain: &TenantDomain,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = domain.snapshot();
        sqlx::query(
            "INSERT INTO tenant.domain (tenant_id, id, name, token, status, claimed_by, claimed_at,
                 verified_at, checked_at, check_outcome, failing_since, lookup_failing_since, lost_at,
                 next_check_at, leased_until, version)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.name.as_str())
        .bind(state.token.as_str())
        .bind(state.status.as_str())
        .bind(Json(state.claimed_by))
        .bind(state.claimed_at)
        .bind(state.verified_at)
        .bind(state.checked_at)
        .bind(state.check_outcome.map(CheckOutcome::as_str))
        .bind(state.failing_since)
        .bind(state.lookup_failing_since)
        .bind(state.lost_at)
        .bind(state.next_check_at)
        .bind(state.leased_until)
        .bind(stored_version(domain)?)
        .execute(connection(uow)?)
        .await
        .map_err(|e| refused(&e))?;
        Ok(())
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TenantDomainId,
    ) -> Result<Option<TenantDomain>, DomainError> {
        load(uow, id, Hold::Not).await
    }

    async fn find_by_name(
        &self,
        uow: &mut dyn UnitOfWork,
        name: &DomainName,
    ) -> Result<Option<TenantDomain>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let statement =
            format!("SELECT {COLUMNS} FROM tenant.domain WHERE tenant_id = $1 AND name = $2");
        let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(statement))
            .bind(tenant.as_uuid())
            .bind(name.as_str())
            .fetch_optional(connection(uow)?)
            .await
            .map_err(|e| database_error(&e))?;
        row.map(to_domain).transpose()
    }

    async fn list(&self, uow: &mut dyn UnitOfWork) -> Result<Vec<TenantDomain>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let statement =
            format!("SELECT {COLUMNS} FROM tenant.domain WHERE tenant_id = $1 ORDER BY name");
        let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(statement))
            .bind(tenant.as_uuid())
            .fetch_all(connection(uow)?)
            .await
            .map_err(|e| database_error(&e))?;
        rows.into_iter().map(to_domain).collect()
    }

    async fn count(&self, uow: &mut dyn UnitOfWork) -> Result<usize, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // Two claims at once are counted one after the other: the lock is
        // of the tenant's domains as a whole, and ends with the
        // transaction.
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended('tenant.domain:' || $1::text, 0))",
        )
        .bind(tenant.as_uuid())
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        let (count,): (i64,) =
            sqlx::query_as("SELECT count(*) FROM tenant.domain WHERE tenant_id = $1")
                .bind(tenant.as_uuid())
                .fetch_one(connection(uow)?)
                .await
                .map_err(|e| database_error(&e))?;
        usize::try_from(count).map_err(|_| corrupted("negative count"))
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        domain: &TenantDomain,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = domain.snapshot();
        let updated = sqlx::query(
            "UPDATE tenant.domain
             SET status = $3, verified_at = $4, checked_at = $5, check_outcome = $6,
                 failing_since = $7, lookup_failing_since = $8, lost_at = $9, next_check_at = $10,
                 leased_until = $11, version = version + 1
             WHERE tenant_id = $1 AND id = $2 AND version = $12",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.status.as_str())
        .bind(state.verified_at)
        .bind(state.checked_at)
        .bind(state.check_outcome.map(CheckOutcome::as_str))
        .bind(state.failing_since)
        .bind(state.lookup_failing_since)
        .bind(state.lost_at)
        .bind(state.next_check_at)
        .bind(state.leased_until)
        .bind(stored_version(domain)?)
        .execute(connection(uow)?)
        .await
        .map_err(|e| refused(&e))?
        .rows_affected();
        if updated == 1 {
            return Ok(());
        }
        let exists: Option<(i32,)> =
            sqlx::query_as("SELECT version FROM tenant.domain WHERE tenant_id = $1 AND id = $2")
                .bind(tenant.as_uuid())
                .bind(state.id.as_uuid())
                .fetch_optional(connection(uow)?)
                .await
                .map_err(|e| database_error(&e))?;
        Err(match exists {
            Some(_) => domain_changed(),
            None => domain_not_found(),
        })
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TenantDomainId,
        version: u32,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let version = i32::try_from(version).map_err(|_| corrupted("version out of range"))?;
        let removed = sqlx::query(
            "DELETE FROM tenant.domain WHERE tenant_id = $1 AND id = $2 AND version = $3",
        )
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .bind(version)
        .execute(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?
        .rows_affected();
        Ok(removed == 1)
    }

    async fn take(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TenantDomainId,
    ) -> Result<Option<TenantDomain>, DomainError> {
        load(uow, id, Hold::Skip).await
    }

    async fn lock(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TenantDomainId,
    ) -> Result<Option<TenantDomain>, DomainError> {
        load(uow, id, Hold::Wait).await
    }
}

/// [`DomainHolders`] on `platform.verified_domain`, which the application
/// role reads.
#[derive(Debug, Clone)]
pub struct PgDomainHolders {
    database: Database,
}

impl PgDomainHolders {
    /// Reads `platform.verified_domain` through the application role's
    /// connection, outside any tenant.
    #[must_use]
    pub const fn new(database: Database) -> Self {
        Self { database }
    }
}

#[async_trait::async_trait]
impl DomainHolders for PgDomainHolders {
    async fn holder(&self, name: &DomainName) -> Result<Option<TenantId>, DomainError> {
        let row: Option<(Uuid,)> =
            sqlx::query_as("SELECT tenant_id FROM platform.verified_domain WHERE name = $1")
                .bind(name.as_str())
                .fetch_optional(self.database.pool())
                .await
                .map_err(|e| database_error(&e))?;
        Ok(row.map(|(tenant,)| TenantId::from_uuid(tenant)))
    }
}

/// [`DueDomainChecks`] across tenants, through the platform connection.
#[derive(Debug, Clone)]
pub struct PgDueDomainChecks {
    platform: PgPool,
}

impl PgDueDomainChecks {
    /// `platform` must connect as a member of `hodor_platform`; it is used
    /// only to find the domains whose check is due. Each is then leased
    /// and recorded through the application role, bound to its tenant.
    #[must_use]
    pub const fn new(platform: PgPool) -> Self {
        Self { platform }
    }
}

#[async_trait::async_trait]
impl DueDomainChecks for PgDueDomainChecks {
    async fn due(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> Result<Vec<(TenantId, TenantDomainId)>, DomainError> {
        let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
            "SELECT domain.tenant_id, domain.id
             FROM tenant.domain AS domain
             LEFT JOIN platform.tenant_directory AS directory
               ON directory.tenant_id = domain.tenant_id
             WHERE domain.next_check_at <= $1
               AND domain.status IN ('verified', 'failing')
               AND (domain.leased_until IS NULL OR domain.leased_until <= $1)
               AND directory.status IS DISTINCT FROM 'deleted'
             ORDER BY domain.next_check_at, domain.id
             LIMIT $2",
        )
        .bind(now)
        .bind(i64::from(limit))
        .fetch_all(&self.platform)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(rows
            .into_iter()
            .map(|(tenant, id)| (TenantId::from_uuid(tenant), TenantDomainId::from_uuid(id)))
            .collect())
    }
}
