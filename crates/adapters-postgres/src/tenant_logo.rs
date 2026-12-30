//! PostgreSQL storage of the logos of a tenant and of its organizations.
//!
//! See `docs/architecture/contexts/tenant.md`, "Logos", and Decision 0129.

use crate::uow::{connection, database_error};
use hodor_kernel::{Actor, DomainError, OrganizationId, Timestamp, UnitOfWork};
use hodor_tenant::api::{Logo, LogoId, LogoOwner, LogoStore};
use sqlx::types::{Json, Uuid};

/// The foreign key to the organization whose logo it is.
const ORGANIZATION_EXISTS: &str = "logo_organization_exists";

const COLUMNS: &str = "id, organization_id, sha256, png, width, height, changed_by, changed_at";

/// [`LogoStore`] on `tenant.logo`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgLogoStore;

type Row = (
    Uuid,
    Option<Uuid>,
    String,
    Vec<u8>,
    i32,
    i32,
    Json<Actor>,
    Timestamp,
);

fn to_logo(row: Row) -> Result<Logo, DomainError> {
    let (id, organization_id, sha256, png, width, height, changed_by, changed_at) = row;
    let side = |value: i32| {
        u32::try_from(value).map_err(|_| {
            DomainError::internal("tenant.stored_data_invalid", "the logo could not be loaded")
                .with_detail(format!("a stored side of {value} pixels"))
        })
    };
    Ok(Logo {
        id: LogoId::from_uuid(id),
        owner: organization_id.map_or(LogoOwner::Tenant, |organization| {
            LogoOwner::Organization(OrganizationId::from_uuid(organization))
        }),
        sha256,
        png,
        width: side(width)?,
        height: side(height)?,
        changed_by: changed_by.0,
        changed_at,
    })
}

fn stored_side(value: u32) -> Result<i32, DomainError> {
    i32::try_from(value).map_err(|_| {
        DomainError::internal("tenant.logo_unwritable", "the logo could not be stored")
            .with_detail(format!("a side of {value} pixels"))
    })
}

fn owner_uuid(owner: LogoOwner) -> Option<Uuid> {
    owner
        .organization()
        .map(|organization| organization.as_uuid())
}

#[async_trait::async_trait]
impl LogoStore for PgLogoStore {
    async fn put(&self, uow: &mut dyn UnitOfWork, logo: &Logo) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "INSERT INTO tenant.logo
                 (tenant_id, id, organization_id, sha256, png, width, height, changed_by, changed_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT ON CONSTRAINT logo_owner_unique DO UPDATE SET
                 id = EXCLUDED.id, sha256 = EXCLUDED.sha256, png = EXCLUDED.png,
                 width = EXCLUDED.width, height = EXCLUDED.height,
                 changed_by = EXCLUDED.changed_by, changed_at = EXCLUDED.changed_at",
        )
        .bind(tenant.as_uuid())
        .bind(logo.id.as_uuid())
        .bind(owner_uuid(logo.owner))
        .bind(&logo.sha256)
        .bind(&logo.png)
        .bind(stored_side(logo.width)?)
        .bind(stored_side(logo.height)?)
        .bind(Json(logo.changed_by))
        .bind(logo.changed_at)
        .execute(connection(uow)?)
        .await
        .map_err(|error| match &error {
            sqlx::Error::Database(database)
                if database.constraint() == Some(ORGANIZATION_EXISTS) =>
            {
                DomainError::not_found(
                    "identity.organization_not_found",
                    "the organization does not exist",
                )
            }
            _ => database_error(&error),
        })?;
        Ok(())
    }

    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        owner: LogoOwner,
    ) -> Result<Option<Logo>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let statement = format!(
            "SELECT {COLUMNS} FROM tenant.logo
             WHERE tenant_id = $1 AND organization_id IS NOT DISTINCT FROM $2"
        );
        let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(statement))
            .bind(tenant.as_uuid())
            .bind(owner_uuid(owner))
            .fetch_optional(connection(uow)?)
            .await
            .map_err(|error| database_error(&error))?;
        row.map(to_logo).transpose()
    }

    async fn find_by_sha256(
        &self,
        uow: &mut dyn UnitOfWork,
        sha256: &str,
    ) -> Result<Option<Logo>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let statement = format!(
            "SELECT {COLUMNS} FROM tenant.logo WHERE tenant_id = $1 AND sha256 = $2 LIMIT 1"
        );
        let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(statement))
            .bind(tenant.as_uuid())
            .bind(sha256)
            .fetch_optional(connection(uow)?)
            .await
            .map_err(|error| database_error(&error))?;
        row.map(to_logo).transpose()
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        owner: LogoOwner,
    ) -> Result<Option<Logo>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let statement = format!(
            "DELETE FROM tenant.logo
             WHERE tenant_id = $1 AND organization_id IS NOT DISTINCT FROM $2
             RETURNING {COLUMNS}"
        );
        let row: Option<Row> = sqlx::query_as(sqlx::AssertSqlSafe(statement))
            .bind(tenant.as_uuid())
            .bind(owner_uuid(owner))
            .fetch_optional(connection(uow)?)
            .await
            .map_err(|error| database_error(&error))?;
        row.map(to_logo).transpose()
    }
}
