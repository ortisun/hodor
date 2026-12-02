//! PostgreSQL storage for DPoP: the proofs that passed, so that each is
//! used once.
//!
//! See `docs/architecture/contexts/oauth.md`, "DPoP".

use crate::uow::{connection, database_error};
use hodor_kernel::{DomainError, Timestamp, UnitOfWork};
use hodor_oauth::api::{DpopProofStore, KeyThumbprint};

/// [`DpopProofStore`] on `oauth.dpop_proof`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgDpopProofStore;

#[async_trait::async_trait]
impl DpopProofStore for PgDpopProofStore {
    async fn remember(
        &self,
        uow: &mut dyn UnitOfWork,
        key: &KeyThumbprint,
        proof_id: &str,
        expires_at: Timestamp,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // Of two requests with the same proof at the same moment, the
        // primary key lets one insert and the other find nothing to do.
        let inserted = sqlx::query(
            "INSERT INTO oauth.dpop_proof (tenant_id, key_thumbprint, jti, expires_at)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (tenant_id, key_thumbprint, jti) DO NOTHING",
        )
        .bind(tenant.as_uuid())
        .bind(key.as_bytes().as_slice())
        .bind(proof_id)
        .bind(expires_at)
        .execute(connection(uow)?)
        .await
        .map_err(|error| database_error(&error))?;
        Ok(inserted.rows_affected() == 1)
    }
}
