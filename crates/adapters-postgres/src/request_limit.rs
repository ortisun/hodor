//! PostgreSQL storage for limits on requests: the counters of each window,
//! shared by every server of an installation.
//!
//! See `docs/architecture/contexts/tenant.md`, "Limits on requests", and
//! Decision 0105.

use crate::uow::{connection, database_error};
use hodor_kernel::{DomainError, UnitOfWork};
use hodor_tenant::api::{Counter, RequestLimiter};

/// [`RequestLimiter`] on `tenant.request_counter`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgRequestLimiter;

#[async_trait::async_trait]
impl RequestLimiter for PgRequestLimiter {
    async fn count(
        &self,
        uow: &mut dyn UnitOfWork,
        counter: &Counter<'_>,
    ) -> Result<u32, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // One statement makes the row or adds one to it, so two servers
        // counting at the same moment never lose a request: the second
        // waits for the first's row and adds to what it wrote.
        let count: i32 = sqlx::query_scalar(
            "INSERT INTO tenant.request_counter
                 (tenant_id, endpoint, bound, key, window_start, window_end, count)
             VALUES ($1, $2, $3, $4, $5, $6, 1)
             ON CONFLICT (tenant_id, endpoint, bound, key, window_start)
             DO UPDATE SET count = request_counter.count + 1
             RETURNING count",
        )
        .bind(tenant.as_uuid())
        .bind(counter.endpoint.as_str())
        .bind(counter.bound.as_str())
        .bind(counter.key)
        .bind(counter.window.start)
        .bind(counter.window.end)
        .fetch_one(connection(uow)?)
        .await
        .map_err(|error| database_error(&error))?;
        u32::try_from(count).map_err(|_| {
            DomainError::internal(
                "tenant.stored_data_invalid",
                "a counter of requests could not be read",
            )
        })
    }
}
