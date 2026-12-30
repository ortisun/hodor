//! PostgreSQL storage of a tenant's host, and of which tenant each host
//! belongs to, read before any tenant is known.
//!
//! See `docs/architecture/contexts/tenant.md`, "A tenant's host", and
//! Decision 0131.

use crate::Database;
use crate::uow::{connection, database_error};
use hodor_kernel::{Actor, DomainError, TenantId, Timestamp, UnitOfWork};
use hodor_tenant::api::{
    DirectoryEntry, DomainName, HostDirectory, HostStore, ListedHost, Slug, TenantDomainId,
    TenantHost, TenantHostId, TenantHostSnapshot, TenantStatus, host_changed,
    host_domain_not_verified,
};
use sqlx::types::{Json, Uuid};

/// The constraint of one host a tenant.
const ONE_A_TENANT: &str = "host_one_a_tenant";

/// The name under which the triggers refuse a host on a domain that is not
/// held.
const DOMAIN_HELD: &str = "host_domain_held";

/// [`HostStore`] on `tenant.host`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgHostStore;

type Row = (Uuid, Uuid, String, Json<Actor>, Timestamp, i32);

fn corrupted(what: &str) -> DomainError {
    DomainError::internal("tenant.stored_data_invalid", "the host could not be loaded")
        .with_detail(what.to_owned())
}

fn to_host(row: Row) -> Result<TenantHost, DomainError> {
    let (id, domain_id, name, made_by, made_at, version) = row;
    Ok(TenantHost::from_snapshot(TenantHostSnapshot {
        id: TenantHostId::from_uuid(id),
        domain_id: TenantDomainId::from_uuid(domain_id),
        name: DomainName::from_stored(&name)?,
        made_by: made_by.0,
        made_at,
        version: u32::try_from(version).map_err(|_| corrupted("negative version"))?,
    }))
}

fn refused(error: &sqlx::Error) -> DomainError {
    if let sqlx::Error::Database(database) = error {
        match database.constraint() {
            Some(ONE_A_TENANT) => return host_changed(),
            Some(DOMAIN_HELD) => return host_domain_not_verified(),
            _ => {}
        }
    }
    database_error(error)
}

async fn load(uow: &mut dyn UnitOfWork, lock: bool) -> Result<Option<TenantHost>, DomainError> {
    let tenant = uow.tenant().tenant_id();
    let statement = format!(
        "SELECT id, domain_id, name, made_by, made_at, version FROM tenant.host
         WHERE tenant_id = $1{}",
        if lock { " FOR UPDATE" } else { "" }
    );
    let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(statement))
        .bind(tenant.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
    row.map(to_host).transpose()
}

#[async_trait::async_trait]
impl HostStore for PgHostStore {
    async fn find(&self, uow: &mut dyn UnitOfWork) -> Result<Option<TenantHost>, DomainError> {
        load(uow, false).await
    }

    async fn lock(&self, uow: &mut dyn UnitOfWork) -> Result<Option<TenantHost>, DomainError> {
        load(uow, true).await
    }

    async fn insert(&self, uow: &mut dyn UnitOfWork, host: &TenantHost) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = host.snapshot();
        let version =
            i32::try_from(state.version).map_err(|_| corrupted("version out of range"))?;
        sqlx::query(
            "INSERT INTO tenant.host (tenant_id, id, domain_id, name, made_by, made_at, version)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.domain_id.as_uuid())
        .bind(state.name.as_str())
        .bind(Json(state.made_by))
        .bind(state.made_at)
        .bind(version)
        .execute(connection(uow)?)
        .await
        .map_err(|e| refused(&e))?;
        Ok(())
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        id: TenantHostId,
        version: u32,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let version = i32::try_from(version).map_err(|_| corrupted("version out of range"))?;
        let removed = sqlx::query(
            "DELETE FROM tenant.host WHERE tenant_id = $1 AND id = $2 AND version = $3",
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
}

/// [`HostDirectory`] on `platform.tenant_host`, joined with
/// `platform.verified_domain` and the directory, which the application role
/// reads.
#[derive(Debug, Clone)]
pub struct PgHostDirectory {
    database: Database,
}

impl PgHostDirectory {
    /// Reads the platform tables through the application role's
    /// connection, outside any tenant.
    #[must_use]
    pub const fn new(database: Database) -> Self {
        Self { database }
    }
}

/// A host whose tenant holds its domain: the same tenant in
/// `platform.tenant_host` and `platform.verified_domain` for the name.
const HELD_HOSTS: &str = "SELECT host.name, directory.slug, directory.tenant_id, directory.status
     FROM platform.tenant_host AS host
     JOIN platform.verified_domain AS domain
       ON domain.name = host.name AND domain.tenant_id = host.tenant_id
     JOIN platform.tenant_directory AS directory
       ON directory.tenant_id = host.tenant_id";

type ListedRow = (String, String, Uuid, String);

fn to_listed(row: ListedRow) -> Result<ListedHost, DomainError> {
    let (name, slug, tenant_id, status) = row;
    Ok(ListedHost {
        name: DomainName::from_stored(&name)?,
        tenant: DirectoryEntry {
            slug: Slug::from_stored(&slug)?,
            tenant_id: TenantId::from_uuid(tenant_id),
            status: TenantStatus::from_stored(&status)?,
        },
    })
}

#[async_trait::async_trait]
impl HostDirectory for PgHostDirectory {
    async fn tenant_of(&self, name: &str) -> Result<Option<DirectoryEntry>, DomainError> {
        let statement = format!("{HELD_HOSTS} WHERE host.name = $1");
        let row: Option<ListedRow> = sqlx::query_as(sqlx::AssertSqlSafe(statement))
            .bind(name)
            .fetch_optional(self.database.pool())
            .await
            .map_err(|e| database_error(&e))?;
        Ok(row.map(to_listed).transpose()?.map(|listed| listed.tenant))
    }

    async fn list(&self) -> Result<Vec<ListedHost>, DomainError> {
        let statement = format!("{HELD_HOSTS} ORDER BY host.name");
        let rows: Vec<ListedRow> = sqlx::query_as(sqlx::AssertSqlSafe(statement))
            .fetch_all(self.database.pool())
            .await
            .map_err(|e| database_error(&e))?;
        rows.into_iter().map(to_listed).collect()
    }
}
