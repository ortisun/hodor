//! PostgreSQL storage for the guards of the administration interface: its
//! idempotency keys and the locks of the resources it is changing, shared
//! by every server of an installation.
//!
//! See `docs/architecture/contexts/tenant.md`, "Guards of the
//! administration interface", and Decision 0109.

use crate::uow::{connection, database_error};
use hodor_kernel::{DomainError, SealedSecret, Timestamp, UnitOfWork};
use hodor_tenant::api::{
    ClaimId, Fingerprint, IdempotencyStore, LockHolderId, NewClaim, ResourceLocks, StoredClaim,
    StoredKey,
};

/// [`IdempotencyStore`] on `tenant.idempotency_key`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgIdempotencyStore;

fn unreadable() -> DomainError {
    DomainError::internal(
        "tenant.stored_data_invalid",
        "an idempotency key could not be read",
    )
}

#[async_trait::async_trait]
impl IdempotencyStore for PgIdempotencyStore {
    async fn claim(
        &self,
        uow: &mut dyn UnitOfWork,
        claim: &NewClaim<'_>,
    ) -> Result<StoredClaim, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // One statement makes the key or takes it over when its day, or
        // its claim without an answer, passed; of two servers claiming one
        // key at the same moment, the second waits for the first's row and
        // finds it held.
        let claimed: Option<sqlx::types::Uuid> = sqlx::query_scalar(
            "INSERT INTO tenant.idempotency_key
                 (tenant_id, id, caller_id, key, fingerprint, claimed_until, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (tenant_id, caller_id, key) DO UPDATE SET
                 id = EXCLUDED.id,
                 fingerprint = EXCLUDED.fingerprint,
                 status = NULL,
                 sealed_answer = NULL,
                 claimed_until = EXCLUDED.claimed_until,
                 answered_at = NULL,
                 expires_at = EXCLUDED.expires_at
             WHERE idempotency_key.expires_at <= $8
                OR (idempotency_key.answered_at IS NULL AND idempotency_key.claimed_until <= $8)
             RETURNING id",
        )
        .bind(tenant.as_uuid())
        .bind(claim.id.as_uuid())
        .bind(claim.caller.as_uuid())
        .bind(claim.key.as_str())
        .bind(claim.fingerprint.as_bytes().as_slice())
        .bind(claim.claimed_until)
        .bind(claim.expires_at)
        .bind(claim.now)
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|error| database_error(&error))?;
        if claimed.is_some() {
            return Ok(StoredClaim::Claimed);
        }
        let (fingerprint, status, sealed): (Vec<u8>, Option<i32>, Option<Vec<u8>>) =
            sqlx::query_as(
                "SELECT fingerprint, status, sealed_answer FROM tenant.idempotency_key
                 WHERE tenant_id = $1 AND caller_id = $2 AND key = $3",
            )
            .bind(tenant.as_uuid())
            .bind(claim.caller.as_uuid())
            .bind(claim.key.as_str())
            .fetch_one(connection(uow)?)
            .await
            .map_err(|error| database_error(&error))?;
        let fingerprint: [u8; 32] = fingerprint.try_into().map_err(|_| unreadable())?;
        let status = status
            .map(|status| u16::try_from(status).map_err(|_| unreadable()))
            .transpose()?;
        Ok(StoredClaim::Held(StoredKey {
            fingerprint: Fingerprint::from_bytes(fingerprint),
            status,
            sealed_answer: sealed.map(SealedSecret::from_stored),
        }))
    }

    async fn answer(
        &self,
        uow: &mut dyn UnitOfWork,
        claim: ClaimId,
        status: u16,
        sealed_answer: Option<&SealedSecret>,
        at: Timestamp,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "UPDATE tenant.idempotency_key
             SET status = $3, sealed_answer = $4, answered_at = $5
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant.as_uuid())
        .bind(claim.as_uuid())
        .bind(i32::from(status))
        .bind(sealed_answer.map(SealedSecret::as_bytes))
        .bind(at)
        .execute(connection(uow)?)
        .await
        .map_err(|error| database_error(&error))?;
        Ok(())
    }

    async fn release(&self, uow: &mut dyn UnitOfWork, claim: ClaimId) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query("DELETE FROM tenant.idempotency_key WHERE tenant_id = $1 AND id = $2")
            .bind(tenant.as_uuid())
            .bind(claim.as_uuid())
            .execute(connection(uow)?)
            .await
            .map_err(|error| database_error(&error))?;
        Ok(())
    }
}

/// [`ResourceLocks`] on `tenant.resource_lock`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgResourceLocks;

#[async_trait::async_trait]
impl ResourceLocks for PgResourceLocks {
    async fn take(
        &self,
        uow: &mut dyn UnitOfWork,
        resource: &str,
        holder: LockHolderId,
        now: Timestamp,
        until: Timestamp,
    ) -> Result<bool, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let taken: Option<sqlx::types::Uuid> = sqlx::query_scalar(
            "INSERT INTO tenant.resource_lock (tenant_id, resource, holder, expires_at)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (tenant_id, resource) DO UPDATE SET
                 holder = EXCLUDED.holder,
                 expires_at = EXCLUDED.expires_at
             WHERE resource_lock.expires_at <= $5
             RETURNING holder",
        )
        .bind(tenant.as_uuid())
        .bind(resource)
        .bind(holder.as_uuid())
        .bind(until)
        .bind(now)
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|error| database_error(&error))?;
        Ok(taken.is_some())
    }

    async fn give_back(
        &self,
        uow: &mut dyn UnitOfWork,
        resource: &str,
        holder: LockHolderId,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        sqlx::query(
            "DELETE FROM tenant.resource_lock
             WHERE tenant_id = $1 AND resource = $2 AND holder = $3",
        )
        .bind(tenant.as_uuid())
        .bind(resource)
        .bind(holder.as_uuid())
        .execute(connection(uow)?)
        .await
        .map_err(|error| database_error(&error))?;
        Ok(())
    }
}
