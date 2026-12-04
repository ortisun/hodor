//! What the audit context needs from storage.

use crate::domain::query::AuditQuery;
use crate::domain::record::{AuditRecord, ChainAnchor, ChainHead};
use crate::domain::signal::SignalCount;
use hodor_kernel::{DomainError, Timestamp, UnitOfWork};

/// Stores a tenant's audit records. Every method works inside the tenant
/// the unit of work is bound to.
#[async_trait::async_trait]
pub trait AuditLog: Send + Sync {
    /// Returns the head of the tenant's chain and keeps it locked until
    /// the unit of work ends, so that nobody else can append meanwhile.
    /// A tenant with no records has the empty head.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn lock_head(&self, uow: &mut dyn UnitOfWork) -> Result<ChainHead, DomainError>;

    /// Appends a record and makes it the head. The record must follow the
    /// head returned by [`Self::lock_head`] in the same unit of work.
    ///
    /// # Errors
    ///
    /// Returns `Conflict` if the event was already recorded or the
    /// sequence is taken.
    async fn append(
        &self,
        uow: &mut dyn UnitOfWork,
        record: &AuditRecord,
    ) -> Result<(), DomainError>;

    /// Returns the head of the tenant's chain without locking it.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn head(&self, uow: &mut dyn UnitOfWork) -> Result<ChainHead, DomainError>;

    /// Returns up to `limit` records of the tenant whose sequence is
    /// greater than `after`, in order.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
        after: u64,
        limit: u32,
    ) -> Result<Vec<AuditRecord>, DomainError>;

    /// Returns up to `query.limit` records of the tenant that the query's
    /// filters keep and that lie past its cursor, in its order.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn search(
        &self,
        uow: &mut dyn UnitOfWork,
        query: &AuditQuery,
    ) -> Result<Vec<AuditRecord>, DomainError>;

    /// Counts the tenant's records of each signal that occurred at or
    /// after `from` and before `until`, by the hour they started in. An
    /// hour without records of a signal is left out.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn count_signals(
        &self,
        uow: &mut dyn UnitOfWork,
        from: Timestamp,
        until: Timestamp,
    ) -> Result<Vec<SignalCount>, DomainError>;

    /// Returns the anchor of the last cut of the tenant's chain, if it was
    /// ever cut.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    async fn anchor(&self, uow: &mut dyn UnitOfWork) -> Result<Option<ChainAnchor>, DomainError>;

    /// Removes the longest run of records from the start of the tenant's
    /// chain that were all recorded before `before`, at most `most` of
    /// them, records the anchor of the cut and returns it; `None` when
    /// nothing was removed. On PostgreSQL, `before` is moved back to the
    /// tenant's own retention, and a tenant that keeps its records forever
    /// or for less than 30 days is refused.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` with `audit.retention_not_set` when the storage
    /// refuses to cut, and an error if storage fails.
    async fn cut(
        &self,
        uow: &mut dyn UnitOfWork,
        before: Timestamp,
        most: u32,
    ) -> Result<Option<ChainAnchor>, DomainError>;
}
