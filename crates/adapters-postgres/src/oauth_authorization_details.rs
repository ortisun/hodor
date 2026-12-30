//! PostgreSQL storage for the types of authorization details of a tenant's
//! resource servers, in `oauth.authorization_details_type`, and their
//! removal from the types each client of `oauth.client` may ask for.
//!
//! See `docs/architecture/contexts/oauth.md`, "Rich authorization
//! requests".

use crate::uow::{connection, database_error};
use hodor_kernel::{DomainError, UnitOfWork};
use hodor_oauth::api::{
    AuthorizationDetailsType, AuthorizationDetailsTypeId, AuthorizationDetailsTypeSettings,
    AuthorizationDetailsTypeSnapshot, AuthorizationDetailsTypeStore, ResourceServerId, TypeDisplay,
    authorization_details_type_taken,
};
use sqlx::Row as _;
use sqlx::postgres::PgRow;

const UNIQUE_TYPE: &str = "authorization_details_type_unique";
const RESOURCE_SERVER_CONSTRAINT: &str = "authorization_details_type_resource_server_fk";
/// What PostgreSQL answers for text it cannot keep in `jsonb`, such as
/// `\u0000`.
const UNTRANSLATABLE: &str = "22P05";
const COLUMNS: &str =
    "id, resource_server_id, type, display, schema, created_at, updated_at, version";

fn get(error: sqlx::Error) -> DomainError {
    database_error(&error)
}

fn corrupted(what: &str) -> DomainError {
    DomainError::internal(
        "oauth.stored_data_invalid",
        "stored OAuth data could not be read",
    )
    .with_detail(what.to_owned())
}

fn modified() -> DomainError {
    DomainError::conflict(
        "oauth.authorization_details_type_modified_concurrently",
        "it was changed by someone else; read it again",
    )
}

fn version_of(version: u32) -> Result<i32, DomainError> {
    i32::try_from(version).map_err(|_| corrupted("version out of range"))
}

/// The error of a write of a type's columns, in the OAuth context's words.
fn written(error: &sqlx::Error) -> DomainError {
    match error {
        sqlx::Error::Database(database) => match database.constraint() {
            Some(UNIQUE_TYPE) => authorization_details_type_taken(),
            Some(RESOURCE_SERVER_CONSTRAINT) => DomainError::not_found(
                "oauth.resource_server_not_found",
                "there is no such resource server",
            ),
            _ if database.code().as_deref() == Some(UNTRANSLATABLE) => DomainError::invalid(
                "oauth.authorization_details_schema_invalid",
                "a schema holds text that cannot be kept, such as the character \\u0000",
            ),
            _ => database_error(error),
        },
        _ => database_error(error),
    }
}

fn display_of(kind: &AuthorizationDetailsType) -> Result<serde_json::Value, DomainError> {
    serde_json::to_value(kind.display()).map_err(|_| corrupted("a display that is not JSON"))
}

fn type_from(row: &PgRow) -> Result<AuthorizationDetailsType, DomainError> {
    let display: serde_json::Value = row.try_get("display").map_err(get)?;
    let display: TypeDisplay =
        serde_json::from_value(display).map_err(|_| corrupted("a type's display"))?;
    let version: i32 = row.try_get("version").map_err(get)?;
    Ok(AuthorizationDetailsType::from_snapshot(
        AuthorizationDetailsTypeSnapshot {
            id: AuthorizationDetailsTypeId::from_uuid(row.try_get("id").map_err(get)?),
            resource_server_id: ResourceServerId::from_uuid(
                row.try_get("resource_server_id").map_err(get)?,
            ),
            type_name: row.try_get("type").map_err(get)?,
            settings: AuthorizationDetailsTypeSettings {
                display,
                schema: row.try_get("schema").map_err(get)?,
            },
            created_at: row.try_get("created_at").map_err(get)?,
            updated_at: row.try_get("updated_at").map_err(get)?,
            version: u32::try_from(version).map_err(|_| corrupted("negative version"))?,
        },
    ))
}

/// [`AuthorizationDetailsTypeStore`] on `oauth.authorization_details_type`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgAuthorizationDetailsTypeStore;

#[async_trait::async_trait]
impl AuthorizationDetailsTypeStore for PgAuthorizationDetailsTypeStore {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        kind: &AuthorizationDetailsType,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = kind.snapshot();
        sqlx::query(
            "INSERT INTO oauth.authorization_details_type
                 (tenant_id, id, resource_server_id, type, display, schema, created_at,
                  updated_at, version)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 0)",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(state.resource_server_id.as_uuid())
        .bind(&state.type_name)
        .bind(display_of(kind)?)
        .bind(&state.settings.schema)
        .bind(state.created_at)
        .bind(state.updated_at)
        .execute(connection(uow)?)
        .await
        .map_err(|error| written(&error))?;
        Ok(())
    }

    async fn update(
        &self,
        uow: &mut dyn UnitOfWork,
        kind: &AuthorizationDetailsType,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = kind.snapshot();
        // Its type and its resource server never change.
        let updated = sqlx::query(
            "UPDATE oauth.authorization_details_type
             SET display = $3, schema = $4, updated_at = $5, version = version + 1
             WHERE tenant_id = $1 AND id = $2 AND version = $6",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(display_of(kind)?)
        .bind(&state.settings.schema)
        .bind(state.updated_at)
        .bind(version_of(state.version)?)
        .execute(connection(uow)?)
        .await
        .map_err(|error| written(&error))?;
        if updated.rows_affected() != 1 {
            return Err(modified());
        }
        Ok(())
    }

    async fn delete(
        &self,
        uow: &mut dyn UnitOfWork,
        kind: &AuthorizationDetailsType,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = kind.snapshot();
        let removed: Option<String> = sqlx::query_scalar(
            "DELETE FROM oauth.authorization_details_type
             WHERE tenant_id = $1 AND id = $2 AND version = $3
             RETURNING type",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(version_of(state.version)?)
        .fetch_optional(connection(uow)?)
        .await
        .map_err(get)?;
        let Some(removed) = removed else {
            return Ok(false);
        };
        // In the same transaction, every client of the tenant that may ask
        // for it no longer may, and is a client of a new version.
        sqlx::query(
            "UPDATE oauth.client
             SET authorization_details_types = array_remove(authorization_details_types, $2),
                 version = version + 1
             WHERE tenant_id = $1 AND $2 = ANY (authorization_details_types)",
        )
        .bind(tenant.as_uuid())
        .bind(&removed)
        .execute(connection(uow)?)
        .await
        .map_err(get)?;
        Ok(true)
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: AuthorizationDetailsTypeId,
    ) -> Result<Option<AuthorizationDetailsType>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM oauth.authorization_details_type
             WHERE tenant_id = $1 AND id = $2"
        )))
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(get)?;
        row.as_ref().map(type_from).transpose()
    }

    async fn list_for(
        &self,
        uow: &mut dyn UnitOfWork,
        resource_server: ResourceServerId,
    ) -> Result<Vec<AuthorizationDetailsType>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // On `authorization_details_type_resource_server_idx`; the column's
        // collation orders it byte for byte.
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM oauth.authorization_details_type
             WHERE tenant_id = $1 AND resource_server_id = $2
             ORDER BY type"
        )))
        .bind(tenant.as_uuid())
        .bind(resource_server.as_uuid())
        .fetch_all(connection(uow)?)
        .await
        .map_err(get)?;
        rows.iter().map(type_from).collect()
    }

    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Vec<AuthorizationDetailsType>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM oauth.authorization_details_type
             WHERE tenant_id = $1
             ORDER BY type"
        )))
        .bind(tenant.as_uuid())
        .fetch_all(connection(uow)?)
        .await
        .map_err(get)?;
        rows.iter().map(type_from).collect()
    }
}
