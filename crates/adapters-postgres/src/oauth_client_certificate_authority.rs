//! PostgreSQL storage for a tenant's authorities for client certificates.
//!
//! See `docs/architecture/contexts/oauth.md`, "Authorities for client
//! certificates".

use crate::uow::{connection, database_error};
use hodor_kernel::{DomainError, UnitOfWork};
use hodor_oauth::api::{
    AuthorityCertificate, ClientCertificateAuthority, ClientCertificateAuthorityId,
    ClientCertificateAuthorityStore,
};
use sqlx::Row as _;
use sqlx::postgres::PgRow;

const ONCE_CONSTRAINT: &str = "client_certificate_authority_once";

const COLUMNS: &str =
    "id, name, certificate, fingerprint, subject, issuer, not_before, not_after, added_at";

fn get(error: sqlx::Error) -> DomainError {
    database_error(&error)
}

fn authority_from(row: &PgRow) -> Result<ClientCertificateAuthority, DomainError> {
    Ok(ClientCertificateAuthority {
        id: ClientCertificateAuthorityId::from_uuid(row.try_get("id").map_err(get)?),
        name: row.try_get("name").map_err(get)?,
        certificate: AuthorityCertificate {
            der: row.try_get("certificate").map_err(get)?,
            subject: row.try_get("subject").map_err(get)?,
            issuer: row.try_get("issuer").map_err(get)?,
            not_before: row.try_get("not_before").map_err(get)?,
            not_after: row.try_get("not_after").map_err(get)?,
            fingerprint: row.try_get("fingerprint").map_err(get)?,
        },
        added_at: row.try_get("added_at").map_err(get)?,
    })
}

/// [`ClientCertificateAuthorityStore`] on `oauth.client_certificate_authority`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgClientCertificateAuthorityStore;

#[async_trait::async_trait]
impl ClientCertificateAuthorityStore for PgClientCertificateAuthorityStore {
    async fn lock(&self, uow: &mut dyn UnitOfWork) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "SELECT pg_advisory_xact_lock(
                 hashtextextended('oauth.client_certificate_authority:' || $1::text, 0))",
        )
        .bind(tenant.as_uuid())
        .execute(connection(uow)?)
        .await
        .map_err(get)?;
        Ok(())
    }

    async fn insert(
        &self,
        uow: &mut dyn UnitOfWork,
        authority: &ClientCertificateAuthority,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let certificate = &authority.certificate;
        sqlx::query(
            "INSERT INTO oauth.client_certificate_authority
                 (tenant_id, id, name, certificate, fingerprint, subject, issuer, not_before,
                  not_after, added_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(tenant.as_uuid())
        .bind(authority.id.as_uuid())
        .bind(&authority.name)
        .bind(&certificate.der)
        .bind(&certificate.fingerprint)
        .bind(&certificate.subject)
        .bind(&certificate.issuer)
        .bind(certificate.not_before)
        .bind(certificate.not_after)
        .bind(authority.added_at)
        .execute(connection(uow)?)
        .await
        .map_err(|error| match &error {
            sqlx::Error::Database(database) if database.constraint() == Some(ONCE_CONSTRAINT) => {
                DomainError::conflict(
                    "oauth.client_certificate_authority_taken",
                    "the tenant has this authority already",
                )
            }
            _ => database_error(&error),
        })?;
        Ok(())
    }

    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
    ) -> Result<Vec<ClientCertificateAuthority>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM oauth.client_certificate_authority
             WHERE tenant_id = $1
             ORDER BY added_at, id"
        )))
        .bind(tenant.as_uuid())
        .fetch_all(connection(uow)?)
        .await
        .map_err(get)?
        .iter()
        .map(authority_from)
        .collect()
    }

    async fn get(
        &self,
        uow: &mut dyn UnitOfWork,
        id: ClientCertificateAuthorityId,
    ) -> Result<Option<ClientCertificateAuthority>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM oauth.client_certificate_authority
             WHERE tenant_id = $1 AND id = $2"
        )))
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(get)?
        .as_ref()
        .map(authority_from)
        .transpose()
    }

    async fn delete(
        &self,
        uow: &mut dyn UnitOfWork,
        id: ClientCertificateAuthorityId,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let deleted = sqlx::query(
            "DELETE FROM oauth.client_certificate_authority WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant.as_uuid())
        .bind(id.as_uuid())
        .execute(connection(uow)?)
        .await
        .map_err(get)?
        .rows_affected();
        Ok(deleted > 0)
    }
}
