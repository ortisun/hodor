//! PostgreSQL storage for the audit context.
//!
//! See `docs/architecture/contexts/audit.md`, "Storage".

use crate::uow::{connection, database_error};
use hodor_audit::api::{
    ActionFilter, AuditLog, AuditQuery, AuditRecord, AuditService, ChainAnchor, ChainHead,
    KeptHash, SELF_SERVICE_CONTEXTS, Signal, SignalCount, self_service_actions,
};
use hodor_kernel::{
    Actor, CorrelationId, DomainError, EventId, TenantContext, TenantId, Timestamp, UnitOfWork,
};
use sqlx::PgPool;
use sqlx::types::{Json, Uuid};

/// The most tenants one pass of [`AuditRetention`] or one read of
/// [`AuditChainHeads`] looks at.
const TENANTS_PER_PASS: i64 = 1_000;

/// A search, oldest first. Every filter is a parameter that may be null,
/// so the query is written whole: `$2` the actor, `$3` an event type, `$4`
/// the start of the event types of a context, `$5` a target, `$6` a
/// client, `$7` a network, `$8` and `$9` the times, `$10` the cursor and
/// `$11` the limit.
const SEARCH_OLDEST_FIRST: &str = "SELECT sequence, event_id, action, occurred_at, recorded_at,
            actor, correlation_id, details, previous_hash, hash, address
     FROM audit.record
     WHERE tenant_id = $1
       AND ($2::jsonb IS NULL OR actor = $2::jsonb)
       AND ($3::text IS NULL OR action = $3)
       AND ($4::text IS NULL OR left(action, length($4)) = $4)
       AND ($5::text IS NULL OR targets @> ARRAY[$5::text])
       AND ($6::text IS NULL OR client_id = $6)
       AND ($7::inet IS NULL OR (address IS NOT NULL AND address::inet <<= $7::inet))
       AND ($8::timestamptz IS NULL OR occurred_at >= $8)
       AND ($9::timestamptz IS NULL OR occurred_at < $9)
       AND ($10::bigint IS NULL OR sequence > $10)
       AND ($12::boolean IS NOT TRUE OR (actor->>'kind' = 'user'
            AND split_part(action, '.', 1) <> ALL($13::text[])
            AND action <> ALL($14::text[])))
     ORDER BY sequence
     LIMIT $11";

/// The same search, newest first.
const SEARCH_NEWEST_FIRST: &str = "SELECT sequence, event_id, action, occurred_at, recorded_at,
            actor, correlation_id, details, previous_hash, hash, address
     FROM audit.record
     WHERE tenant_id = $1
       AND ($2::jsonb IS NULL OR actor = $2::jsonb)
       AND ($3::text IS NULL OR action = $3)
       AND ($4::text IS NULL OR left(action, length($4)) = $4)
       AND ($5::text IS NULL OR targets @> ARRAY[$5::text])
       AND ($6::text IS NULL OR client_id = $6)
       AND ($7::inet IS NULL OR (address IS NOT NULL AND address::inet <<= $7::inet))
       AND ($8::timestamptz IS NULL OR occurred_at >= $8)
       AND ($9::timestamptz IS NULL OR occurred_at < $9)
       AND ($10::bigint IS NULL OR sequence < $10)
       AND ($12::boolean IS NOT TRUE OR (actor->>'kind' = 'user'
            AND split_part(action, '.', 1) <> ALL($13::text[])
            AND action <> ALL($14::text[])))
     ORDER BY sequence DESC
     LIMIT $11";

/// [`AuditLog`] on `audit.record` and `audit.chain_head`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgAuditLog;

type Row = (
    i64,
    Uuid,
    String,
    Timestamp,
    Timestamp,
    Json<Actor>,
    Uuid,
    Json<serde_json::Value>,
    Vec<u8>,
    Vec<u8>,
    Option<String>,
);

fn corrupted(what: &str) -> DomainError {
    DomainError::internal(
        "audit.stored_data_invalid",
        "the audit record could not be loaded",
    )
    .with_detail(what.to_owned())
}

fn hash_of(bytes: Vec<u8>) -> Result<[u8; 32], DomainError> {
    bytes
        .try_into()
        .map_err(|_| corrupted("hash is not 32 bytes"))
}

fn sequence_of(stored: i64) -> Result<u64, DomainError> {
    u64::try_from(stored).map_err(|_| corrupted("negative sequence"))
}

fn stored(sequence: u64) -> Result<i64, DomainError> {
    i64::try_from(sequence).map_err(|_| corrupted("sequence out of range"))
}

fn to_head(row: Option<(i64, Vec<u8>)>) -> Result<ChainHead, DomainError> {
    row.map_or(Ok(ChainHead::EMPTY), |(sequence, hash)| {
        Ok(ChainHead {
            sequence: sequence_of(sequence)?,
            hash: hash_of(hash)?,
        })
    })
}

fn to_record(row: Row) -> Result<AuditRecord, DomainError> {
    let (
        sequence,
        event_id,
        action,
        occurred_at,
        recorded_at,
        actor,
        correlation_id,
        details,
        previous_hash,
        hash,
        address,
    ) = row;
    let address = address
        .map(|address| {
            address
                .parse()
                .map_err(|_| corrupted("address is not an address"))
        })
        .transpose()?;
    Ok(AuditRecord {
        sequence: sequence_of(sequence)?,
        event_id: EventId::from_uuid(event_id),
        action,
        occurred_at,
        recorded_at,
        actor: actor.0,
        correlation_id: CorrelationId::from_uuid(correlation_id),
        address,
        details: details.0,
        previous_hash: hash_of(previous_hash)?,
        hash: hash_of(hash)?,
    })
}

fn append_error(error: &sqlx::Error) -> DomainError {
    match error {
        sqlx::Error::Database(database) if database.is_unique_violation() => {
            DomainError::conflict("audit.already_recorded", "the event was already recorded")
        }
        other => database_error(other),
    }
}

#[async_trait::async_trait]
impl AuditLog for PgAuditLog {
    async fn lock_head(&self, uow: &mut dyn UnitOfWork) -> Result<ChainHead, DomainError> {
        let tenant = uow.tenant().tenant_id();
        // One statement creates the head if the tenant has none, locks it
        // and returns it. The update that changes nothing is what takes
        // the lock when the row exists; a second transaction appending
        // for the same tenant waits here until this one ends.
        let row: (i64, Vec<u8>) = sqlx::query_as(
            "INSERT INTO audit.chain_head AS head (tenant_id, sequence, hash)
             VALUES ($1, 0, $2)
             ON CONFLICT (tenant_id) DO UPDATE SET sequence = head.sequence
             RETURNING sequence, hash",
        )
        .bind(tenant.as_uuid())
        .bind(ChainHead::EMPTY.hash.as_slice())
        .fetch_one(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        to_head(Some(row))
    }

    async fn append(
        &self,
        uow: &mut dyn UnitOfWork,
        record: &AuditRecord,
    ) -> Result<(), DomainError> {
        let tenant = uow.tenant().tenant_id();
        let sequence = stored(record.sequence)?;
        let connection = connection(uow)?;
        sqlx::query(
            "INSERT INTO audit.record
                 (tenant_id, sequence, event_id, action, occurred_at, recorded_at, actor,
                  correlation_id, details, previous_hash, hash, address)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(tenant.as_uuid())
        .bind(sequence)
        .bind(record.event_id.as_uuid())
        .bind(&record.action)
        .bind(record.occurred_at)
        .bind(record.recorded_at)
        .bind(Json(record.actor))
        .bind(record.correlation_id.as_uuid())
        .bind(Json(&record.details))
        .bind(record.previous_hash.as_slice())
        .bind(record.hash.as_slice())
        .bind(record.address.map(|address| address.to_string()))
        .execute(&mut *connection)
        .await
        .map_err(|e| append_error(&e))?;

        sqlx::query(
            "INSERT INTO audit.chain_head AS head (tenant_id, sequence, hash)
             VALUES ($1, $2, $3)
             ON CONFLICT (tenant_id) DO UPDATE SET sequence = $2, hash = $3",
        )
        .bind(tenant.as_uuid())
        .bind(sequence)
        .bind(record.hash.as_slice())
        .execute(&mut *connection)
        .await
        .map_err(|e| database_error(&e))?;
        Ok(())
    }

    async fn head(&self, uow: &mut dyn UnitOfWork) -> Result<ChainHead, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row: Option<(i64, Vec<u8>)> =
            sqlx::query_as("SELECT sequence, hash FROM audit.chain_head WHERE tenant_id = $1")
                .bind(tenant.as_uuid())
                .fetch_optional(connection(uow)?)
                .await
                .map_err(|e| database_error(&e))?;
        to_head(row)
    }

    async fn list(
        &self,
        uow: &mut dyn UnitOfWork,
        after: u64,
        limit: u32,
    ) -> Result<Vec<AuditRecord>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT sequence, event_id, action, occurred_at, recorded_at, actor, correlation_id,
                    details, previous_hash, hash, address
             FROM audit.record
             WHERE tenant_id = $1 AND sequence > $2
             ORDER BY sequence
             LIMIT $3",
        )
        .bind(tenant.as_uuid())
        .bind(stored(after)?)
        .bind(i64::from(limit))
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        rows.into_iter().map(to_record).collect()
    }

    async fn search(
        &self,
        uow: &mut dyn UnitOfWork,
        query: &AuditQuery,
    ) -> Result<Vec<AuditRecord>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let (exact, context) = match &query.action {
            Some(ActionFilter::Exact(action)) => (Some(action.clone()), None),
            Some(ActionFilter::Context(context)) => (None, Some(format!("{context}."))),
            None => (None, None),
        };
        let statement = if query.newest_first {
            SEARCH_NEWEST_FIRST
        } else {
            SEARCH_OLDEST_FIRST
        };
        let rows: Vec<Row> = sqlx::query_as(statement)
            .bind(tenant.as_uuid())
            .bind(query.actor.map(Json))
            .bind(exact)
            .bind(context)
            .bind(query.target.as_deref())
            .bind(query.client.as_deref())
            .bind(query.address.map(|network| network.to_string()))
            .bind(query.since)
            .bind(query.until)
            .bind(query.after.map(stored).transpose()?)
            .bind(i64::from(query.limit))
            .bind(query.administrative)
            .bind(&SELF_SERVICE_CONTEXTS[..])
            .bind(self_service_actions())
            .fetch_all(connection(uow)?)
            .await
            .map_err(|e| database_error(&e))?;
        rows.into_iter().map(to_record).collect()
    }

    async fn count_signals(
        &self,
        uow: &mut dyn UnitOfWork,
        from: Timestamp,
        until: Timestamp,
    ) -> Result<Vec<SignalCount>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let actions: Vec<&str> = Signal::ALL.into_iter().map(Signal::action).collect();
        // Hours are counted from 1970 in UTC, whatever the time zone of the
        // connection.
        let rows: Vec<(String, Option<String>, i64, i64)> = sqlx::query_as(
            "SELECT action, details->>'reason', floor(extract(epoch FROM occurred_at) / 3600)::bigint,
                    count(*)
             FROM audit.record
             WHERE tenant_id = $1 AND occurred_at >= $2 AND occurred_at < $3
               AND action = ANY($4::text[])
             GROUP BY 1, 2, 3",
        )
        .bind(tenant.as_uuid())
        .bind(from)
        .bind(until)
        .bind(&actions)
        .fetch_all(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        let mut counts: Vec<SignalCount> = Vec::new();
        for (action, reason, hour, count) in rows {
            let Some(signal) = Signal::of_action(&action, reason.as_deref()) else {
                continue;
            };
            let hour = Timestamp::from_unix_timestamp(hour * 3600).map_err(|_| {
                DomainError::internal(
                    "audit.stored_data_invalid",
                    "the audit log could not be read",
                )
            })?;
            let count = u64::try_from(count).unwrap_or_default();
            match counts
                .iter_mut()
                .find(|kept| kept.signal == signal && kept.hour == hour)
            {
                Some(kept) => kept.count += count,
                None => counts.push(SignalCount {
                    signal,
                    hour,
                    count,
                }),
            }
        }
        Ok(counts)
    }

    async fn anchor(&self, uow: &mut dyn UnitOfWork) -> Result<Option<ChainAnchor>, DomainError> {
        let tenant = uow.tenant().tenant_id();
        let row: Option<(i64, Vec<u8>, i64, Timestamp)> = sqlx::query_as(
            "SELECT sequence, hash, removed, cut_at FROM audit.chain_anchor
             WHERE tenant_id = $1
             ORDER BY sequence DESC
             LIMIT 1",
        )
        .bind(tenant.as_uuid())
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|e| database_error(&e))?;
        row.map(to_anchor).transpose()
    }

    async fn cut(
        &self,
        uow: &mut dyn UnitOfWork,
        before: Timestamp,
        most: u32,
    ) -> Result<Option<ChainAnchor>, DomainError> {
        let most = i32::try_from(most).unwrap_or(i32::MAX);
        let row: Option<(i64, Vec<u8>, i64, Timestamp)> = sqlx::query_as(
            "SELECT through_sequence, through_hash, removed, cut_at
             FROM audit.cut_chain($1, $2)",
        )
        .bind(before)
        .bind(most)
        .fetch_optional(connection(uow)?)
        .await
        .map_err(|error| match &error {
            sqlx::Error::Database(database) if database.code().as_deref() == Some("42501") => {
                DomainError::invalid(
                    "audit.retention_not_set",
                    "the tenant does not keep its audit records for a time of 30 days or more",
                )
            }
            other => database_error(other),
        })?;
        row.map(to_anchor).transpose()
    }
}

fn to_anchor(row: (i64, Vec<u8>, i64, Timestamp)) -> Result<ChainAnchor, DomainError> {
    let (sequence, hash, removed, cut_at) = row;
    Ok(ChainAnchor {
        through: ChainHead {
            sequence: sequence_of(sequence)?,
            hash: hash_of(hash)?,
        },
        removed: u64::try_from(removed).map_err(|_| corrupted("negative count"))?,
        cut_at,
    })
}

/// What one pass of [`AuditRetention`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RetentionReport {
    /// Tenants whose chain was cut.
    pub tenants: u64,
    /// Records removed.
    pub removed: u64,
    /// Tenants whose cut the database refused, such as one whose
    /// retention changed to forever during the pass.
    pub refused: u64,
}

/// Applies each tenant's retention of audit records: the cleanup job
/// `audit_records`. `docs/architecture/contexts/audit.md`, "Retention and
/// the anchor".
#[derive(Clone)]
pub struct AuditRetention {
    platform: PgPool,
    audit: AuditService,
}

impl std::fmt::Debug for AuditRetention {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuditRetention")
            .finish_non_exhaustive()
    }
}

impl AuditRetention {
    /// `platform` must connect as a member of `hodor_platform`; it is used
    /// only to find the tenants that set a retention and have records
    /// older than it. Their chains are cut through `audit`, in each
    /// tenant, as the application role.
    #[must_use]
    pub const fn new(platform: PgPool, audit: AuditService) -> Self {
        Self { platform, audit }
    }

    /// Cuts, in each tenant that has records older than its retention, up
    /// to `batch` of them from the start of its chain.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be reached. A tenant whose
    /// cut is refused is counted in the report and passed over.
    pub async fn run(&self, now: Timestamp, batch: u32) -> Result<RetentionReport, DomainError> {
        let tenants: Vec<(Uuid, i32)> = sqlx::query_as(
            "SELECT t.id, (t.settings -> 'retention' ->> 'audit_records_days')::integer
             FROM tenant.tenant AS t
             WHERE (t.settings -> 'retention' ->> 'audit_records_days') IS NOT NULL
               AND EXISTS (
                   SELECT 1 FROM audit.record AS r
                   WHERE r.tenant_id = t.id
                     AND r.recorded_at < $1 - make_interval(days =>
                         (t.settings -> 'retention' ->> 'audit_records_days')::integer))
             ORDER BY t.id
             LIMIT $2",
        )
        .bind(now)
        .bind(TENANTS_PER_PASS)
        .fetch_all(&self.platform)
        .await
        .map_err(|e| database_error(&e))?;

        let mut report = RetentionReport::default();
        for (tenant_id, days) in tenants {
            // The tenant comes from a stored row, not from any request: the
            // worker's jobs are among the places allowed to establish a
            // tenant context.
            let tenant = TenantContext::assume(TenantId::from_uuid(tenant_id));
            let Ok(days) = u32::try_from(days) else {
                continue;
            };
            match self.audit.apply_retention(&tenant, days, batch).await {
                Ok(Some(anchor)) => {
                    report.tenants += 1;
                    report.removed += anchor.removed;
                }
                Ok(None) => {}
                Err(error) if error.code().starts_with("audit.retention") => {
                    report.refused += 1;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(report)
    }
}

/// Reads the end of every tenant's chain, for the hashes kept outside the
/// database: `docs/operations/deployment.md`, "The hashes of the audit log
/// kept outside".
#[derive(Debug, Clone)]
pub struct AuditChainHeads {
    platform: PgPool,
}

impl AuditChainHeads {
    /// `platform` must connect as a member of `hodor_platform`.
    #[must_use]
    pub const fn new(platform: PgPool) -> Self {
        Self { platform }
    }

    /// The end of the chain of every tenant that has a record, with its
    /// slug, as a hash kept outside written at `now`, in the order of the
    /// tenants' identifiers, from after `after` on: at most 1,000.
    ///
    /// # Errors
    ///
    /// Returns an error if the database cannot be reached or holds a head
    /// that does not read.
    pub async fn read(
        &self,
        now: Timestamp,
        after: Option<TenantId>,
    ) -> Result<Vec<KeptHash>, DomainError> {
        let rows: Vec<(Uuid, String, i64, Vec<u8>)> = sqlx::query_as(
            "SELECT head.tenant_id, directory.slug, head.sequence, head.hash
             FROM audit.chain_head AS head
             JOIN platform.tenant_directory AS directory ON directory.tenant_id = head.tenant_id
             WHERE head.sequence > 0 AND ($1::uuid IS NULL OR head.tenant_id > $1)
             ORDER BY head.tenant_id
             LIMIT $2",
        )
        .bind(after.map(|tenant| tenant.as_uuid()))
        .bind(TENANTS_PER_PASS)
        .fetch_all(&self.platform)
        .await
        .map_err(|e| database_error(&e))?;
        rows.into_iter()
            .map(|(tenant_id, slug, sequence, hash)| {
                Ok(KeptHash {
                    tenant_id: TenantId::from_uuid(tenant_id),
                    slug,
                    head: ChainHead {
                        sequence: sequence_of(sequence)?,
                        hash: hash_of(hash)?,
                    },
                    written_at: now,
                })
            })
            .collect()
    }
}
