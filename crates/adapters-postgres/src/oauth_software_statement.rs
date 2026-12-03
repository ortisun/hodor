//! PostgreSQL storage for the issuers of software statements a tenant
//! trusts.
//!
//! See `docs/architecture/contexts/oauth.md`, "Software statements".

use crate::uow::{connection, database_error};
use hodor_kernel::{DomainError, UnitOfWork};
use hodor_oauth::api::{
    ClientKey, IssuerKeys, SoftwareStatementIssuer, SoftwareStatementIssuerId,
    SoftwareStatementIssuerSnapshot, SoftwareStatementIssuerStore,
};
use sqlx::Row as _;
use sqlx::postgres::PgRow;

const UNIQUE_ISSUER: &str = "software_statement_issuer_unique";
const COLUMNS: &str = "id, issuer, name, keys, jwks_uri, created_at";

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

fn issuer_from(row: &PgRow) -> Result<SoftwareStatementIssuer, DomainError> {
    let created_at = row.try_get("created_at").map_err(get)?;
    let jwks_uri: Option<String> = row.try_get("jwks_uri").map_err(get)?;
    let keys: serde_json::Value = row.try_get("keys").map_err(get)?;
    let keys = match jwks_uri {
        Some(address) => IssuerKeys::Address(address),
        None => IssuerKeys::Kept(
            keys.as_array()
                .ok_or_else(|| corrupted("an issuer's keys are not a list"))?
                .iter()
                .map(|jwk| {
                    ClientKey::parse(&jwk.to_string(), created_at)
                        .map_err(|_| corrupted("a key of an issuer that does not read"))
                })
                .collect::<Result<_, _>>()?,
        ),
    };
    let id: sqlx::types::Uuid = row.try_get("id").map_err(get)?;
    Ok(SoftwareStatementIssuer::from_snapshot(
        SoftwareStatementIssuerSnapshot {
            id: SoftwareStatementIssuerId::from_uuid(id),
            issuer: row.try_get("issuer").map_err(get)?,
            name: row.try_get("name").map_err(get)?,
            keys,
            created_at,
        },
    ))
}

/// The keys of an issuer as they are stored: a list of JSON Web Keys.
fn keys_of(issuer: &SoftwareStatementIssuer) -> Result<serde_json::Value, DomainError> {
    match &issuer.snapshot().keys {
        IssuerKeys::Address(_) => Ok(serde_json::Value::Array(Vec::new())),
        IssuerKeys::Kept(keys) => keys
            .iter()
            .map(|key| {
                serde_json::from_str(&key.jwk)
                    .map_err(|_| corrupted("a key of an issuer that is not JSON"))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(serde_json::Value::Array),
    }
}

/// The issuers of software statements, in `oauth.software_statement_issuer`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgSoftwareStatementIssuerStore;

#[async_trait::async_trait]
impl SoftwareStatementIssuerStore for PgSoftwareStatementIssuerStore {
    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        issuer: &SoftwareStatementIssuer,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let state = issuer.snapshot();
        sqlx::query(
            "INSERT INTO oauth.software_statement_issuer
                 (tenant_id, id, issuer, name, keys, jwks_uri, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(tenant.as_uuid())
        .bind(state.id.as_uuid())
        .bind(&state.issuer)
        .bind(&state.name)
        .bind(keys_of(issuer)?)
        .bind(issuer.jwks_uri())
        .bind(state.created_at)
        .execute(connection(uow)?)
        .await
        .map_err(|error| match &error {
            sqlx::Error::Database(database) if database.constraint() == Some(UNIQUE_ISSUER) => {
                DomainError::conflict(
                    "oauth.software_statement_issuer_taken",
                    "this tenant already trusts an issuer of software statements with this \
                     `iss`",
                )
            }
            _ => database_error(&error),
        })?;
        Ok(())
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: SoftwareStatementIssuerId,
    ) -> Result<Option<SoftwareStatementIssuer>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM oauth.software_statement_issuer
             WHERE tenant_id = $1 AND id = $2"
        )))
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(get)?
        .as_ref()
        .map(issuer_from)
        .transpose()
    }

    async fn find(
        &self,
        uow: &mut dyn UnitOfWork,
        issuer: &str,
    ) -> Result<Option<SoftwareStatementIssuer>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM oauth.software_statement_issuer
             WHERE tenant_id = $1 AND issuer = $2"
        )))
        .bind(tenant.as_uuid())
        .bind(issuer)
        .fetch_optional(connection(uow)?)
        .await
        .map_err(get)?
        .as_ref()
        .map(issuer_from)
        .transpose()
    }

    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Vec<SoftwareStatementIssuer>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM oauth.software_statement_issuer
             WHERE tenant_id = $1
             ORDER BY created_at DESC, id DESC"
        )))
        .bind(tenant.as_uuid())
        .fetch_all(connection(uow)?)
        .await
        .map_err(get)?
        .iter()
        .map(issuer_from)
        .collect()
    }

    async fn remove(
        &self,
        uow: &mut dyn UnitOfWork,
        id: SoftwareStatementIssuerId,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let removed = sqlx::query(
            "DELETE FROM oauth.software_statement_issuer WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .execute(connection(uow)?)
        .await
        .map_err(get)?
        .rows_affected();
        Ok(removed > 0)
    }
}
