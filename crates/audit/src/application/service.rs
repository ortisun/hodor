//! The use cases of the audit context.

use crate::application::ports::AuditLog;
use crate::domain::about::{MOST_RECORDS_ABOUT_A_PERSON, RecordsAbout};
use crate::domain::export::{EXPORT_LIMIT, ExportStart, end_line, hex, record_line, start_line};
use crate::domain::query::AuditQuery;
use crate::domain::record::{AuditRecord, ChainAnchor, ChainHead, Verification, Verifier};
use crate::domain::signal::SignalCount;
use hodor_kernel::{
    Actor, Caller, Clock, CorrelationId, Cursor, Digest, DomainError, EventEnvelope, EventHandler,
    EventMetadata, Page, PageRequest, TenantContext, Timestamp, UnitOfWork, UnitOfWorkFactory,
    UserId,
};
use std::collections::BTreeMap;
use std::sync::Arc;

/// How many records are read at a time when a chain is verified or
/// exported.
const VERIFY_PAGE: u32 = 500;
/// The most records one request for a list may return.
const MAX_PAGE: u32 = 200;
/// The fewest days a tenant keeps its audit records, whatever is asked.
const SHORTEST_RETENTION_DAYS: u32 = 30;

/// The event the audit context records when retention cut a chain.
pub const CHAIN_CUT: &str = "audit.chain_cut";

/// The event the audit context records for every export, with who asked.
pub const EXPORTED: &str = "audit.exported";

/// A run of a tenant's chain, ready to be written as an export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditExport {
    /// What the first line says.
    pub start: ExportStart,
    /// The records, in order, without gaps.
    pub records: Vec<AuditRecord>,
    /// The last record, or the start when there is none.
    pub last: ChainHead,
    /// Where the next part starts, when the run asked for was longer than
    /// one export holds.
    pub next: Option<u64>,
}

impl AuditExport {
    /// The export as NDJSON: the first line, one line per record and the
    /// last line, each ended by a line feed.
    #[must_use]
    pub fn to_ndjson(&self) -> String {
        let mut text = start_line(&self.start);
        text.push('\n');
        for record in &self.records {
            text.push_str(&record_line(record));
            text.push('\n');
        }
        text.push_str(&end_line(self.records.len() as u64, self.last, self.next));
        text.push('\n');
        text
    }
}

/// The use cases of the audit context.
#[derive(Clone)]
pub struct AuditService {
    units_of_work: Arc<dyn UnitOfWorkFactory>,
    log: Arc<dyn AuditLog>,
    digest: Arc<dyn Digest>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for AuditService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditService").finish_non_exhaustive()
    }
}

impl AuditService {
    /// Wires the use cases to their ports.
    #[must_use]
    pub fn new(
        units_of_work: Arc<dyn UnitOfWorkFactory>,
        log: Arc<dyn AuditLog>,
        digest: Arc<dyn Digest>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            units_of_work,
            log,
            digest,
            clock,
        }
    }

    /// Appends a record for an event to the chain of the unit of work's
    /// tenant, inside that unit of work: the record exists if and only if
    /// whatever else the unit of work does is committed.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` if the event belongs to another tenant, and
    /// `Conflict` if it was already recorded.
    pub async fn record(
        &self,
        uow: &mut dyn UnitOfWork,
        event: &EventEnvelope,
    ) -> Result<AuditRecord, DomainError> {
        let tenant = uow.tenant().tenant_id();
        if event.metadata.tenant_id != tenant {
            return Err(DomainError::invalid(
                "audit.foreign_event",
                "an event can only be recorded in its own tenant",
            ));
        }
        let head = self.log.lock_head(uow).await?;
        let record =
            AuditRecord::next(tenant, &head, event, self.clock.now(), self.digest.as_ref());
        self.log.append(uow, &record).await?;
        Ok(record)
    }

    /// Returns up to `limit` records of the tenant that come after the
    /// given sequence, in order. At most 200 are returned at a time.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn list(
        &self,
        tenant: &TenantContext,
        after: u64,
        limit: u32,
    ) -> Result<Vec<AuditRecord>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.log
            .list(uow.as_mut(), after, limit.clamp(1, MAX_PAGE))
            .await
    }

    /// Returns the tenant's records in order, a page at a time. The cursor
    /// is the sequence of the last record of the page before.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` with code `request.cursor_invalid` if the cursor
    /// is not one this use case gave out.
    pub async fn page(
        &self,
        tenant: &TenantContext,
        page: &PageRequest,
    ) -> Result<Page<AuditRecord>, DomainError> {
        let cursor = page.cursor().map(Cursor::as_str);
        let query = AuditQuery::read(cursor.map(|cursor| ("cursor", cursor)))?;
        self.search(
            tenant,
            &AuditQuery {
                limit: page.limit(),
                ..query
            },
        )
        .await
    }

    /// Returns a page of the tenant's records that the query's filters
    /// keep, in its order, from its cursor on.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn search(
        &self,
        tenant: &TenantContext,
        query: &AuditQuery,
    ) -> Result<Page<AuditRecord>, DomainError> {
        let limit = query.limit.clamp(1, MAX_PAGE);
        let mut uow = self.units_of_work.begin(tenant).await?;
        // One more than asked for, to know whether there is a next page.
        let mut items = self
            .log
            .search(
                uow.as_mut(),
                &AuditQuery {
                    limit: limit + 1,
                    ..query.clone()
                },
            )
            .await?;
        let more = items.len() > limit as usize;
        items.truncate(limit as usize);
        let next_cursor = more
            .then(|| {
                items
                    .last()
                    .map(|record| Cursor::new(query.cursor_after(record.sequence)))
            })
            .flatten();
        Ok(Page { items, next_cursor })
    }

    /// The records about `person`: those they caused and those whose
    /// details name them, newest first, at most
    /// [`MOST_RECORDS_ABOUT_A_PERSON`]. See
    /// `docs/architecture/contexts/audit.md`, "Records about a person".
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn records_about(
        &self,
        tenant: &TenantContext,
        person: UserId,
    ) -> Result<RecordsAbout, DomainError> {
        let most = MOST_RECORDS_ABOUT_A_PERSON;
        let limit = u32::try_from(most + 1).unwrap_or(u32::MAX);
        let mut uow = self.units_of_work.begin(tenant).await?;
        let caused = self
            .log
            .search(
                uow.as_mut(),
                &AuditQuery {
                    actor: Some(Actor::User(person)),
                    newest_first: true,
                    limit,
                    ..AuditQuery::default()
                },
            )
            .await?;
        let named = self
            .log
            .search(
                uow.as_mut(),
                &AuditQuery {
                    target: Some(person.to_string()),
                    newest_first: true,
                    limit,
                    ..AuditQuery::default()
                },
            )
            .await?;
        let mut records: BTreeMap<u64, AuditRecord> = BTreeMap::new();
        for record in caused.into_iter().chain(named) {
            records.entry(record.sequence).or_insert(record);
        }
        let more = records.len() > most;
        Ok(RecordsAbout {
            records: records.into_values().rev().take(most).collect(),
            more,
        })
    }

    /// Counts the tenant's records of each signal of the posture between
    /// `from` and `until`, by hour.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn count_signals(
        &self,
        tenant: &TenantContext,
        from: Timestamp,
        until: Timestamp,
    ) -> Result<Vec<SignalCount>, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        self.log.count_signals(uow.as_mut(), from, until).await
    }

    /// Returns the head of the tenant's chain and the anchor of its last
    /// cut, if it was ever cut.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn chain(
        &self,
        tenant: &TenantContext,
    ) -> Result<(ChainHead, Option<ChainAnchor>), DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let head = self.log.head(uow.as_mut()).await?;
        let anchor = self.log.anchor(uow.as_mut()).await?;
        Ok((head, anchor))
    }

    /// Returns a run of the tenant's chain without gaps, from `from` to
    /// `to`, both kept within the records the tenant has, and at most
    /// [`EXPORT_LIMIT`] records of it, and records `audit.exported` with
    /// `caller` as the actor in the same unit of work: the run's first and
    /// last sequence and how many records it holds, never what they say.
    /// No export is returned whose record was not committed; the record
    /// joins the chain after the run, so the run never holds it.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` with `request.query_invalid` when `from` comes
    /// after `to`, and an error if storage fails.
    pub async fn export(
        &self,
        tenant: &TenantContext,
        slug: &str,
        from: Option<u64>,
        to: Option<u64>,
        caller: Caller,
    ) -> Result<AuditExport, DomainError> {
        if let (Some(from), Some(to)) = (from, to)
            && from > to
        {
            return Err(DomainError::invalid(
                "request.query_invalid",
                "from comes after to",
            ));
        }
        let mut uow = self.units_of_work.begin(tenant).await?;
        let head = self.log.head(uow.as_mut()).await?;
        let anchor = self.log.anchor(uow.as_mut()).await?;
        let first_kept = anchor.map_or(1, |anchor| anchor.through.sequence + 1);
        let from = from.unwrap_or(first_kept).max(first_kept);
        let to = to.unwrap_or(head.sequence).min(head.sequence);
        let after = match from - 1 {
            0 => ChainHead::EMPTY,
            before if anchor.is_some_and(|anchor| anchor.through.sequence == before) => {
                anchor.map_or(ChainHead::EMPTY, |anchor| anchor.through)
            }
            before => self
                .log
                .list(uow.as_mut(), before - 1, 1)
                .await?
                .first()
                .filter(|record| record.sequence == before)
                .map_or(ChainHead::EMPTY, AuditRecord::as_head),
        };
        let through = to.min(from.saturating_add(u64::from(EXPORT_LIMIT)) - 1);
        let next = (to > through).then_some(through + 1);
        let mut records = Vec::new();
        let mut position = from - 1;
        while position < through {
            let page = self.log.list(uow.as_mut(), position, VERIFY_PAGE).await?;
            let Some(last) = page.last().map(|record| record.sequence) else {
                break;
            };
            records.extend(page.into_iter().filter(|record| record.sequence <= through));
            position = last;
        }
        let last = records.last().map_or(after, AuditRecord::as_head);
        let metadata = EventMetadata::new(
            tenant.tenant_id(),
            caller.actor,
            caller.correlation_id,
            self.clock.as_ref(),
        );
        uow.record_event(EventEnvelope {
            metadata,
            event_type: EXPORTED.to_owned(),
            payload: serde_json::json!({
                "first_sequence": records.first().map(|record| record.sequence),
                "last_sequence": records.last().map(|record| record.sequence),
                "records": records.len(),
                "next_sequence": next,
            }),
        });
        uow.commit().await?;
        Ok(AuditExport {
            start: ExportStart {
                tenant_id: tenant.tenant_id(),
                slug: slug.to_owned(),
                exported_at: self.clock.now(),
                after,
            },
            records,
            last,
            next,
        })
    }

    /// Cuts the start of the tenant's chain: removes up to `most` of its
    /// oldest records recorded more than `days` ago, and records
    /// `audit.chain_cut` with the anchor of the cut, in the same unit of
    /// work. Returns the anchor, or `None` when nothing was old enough.
    ///
    /// # Errors
    ///
    /// Returns `Invalid` with `audit.retention_too_short` for fewer than
    /// 30 days, and an error if storage fails or refuses.
    pub async fn apply_retention(
        &self,
        tenant: &TenantContext,
        days: u32,
        most: u32,
    ) -> Result<Option<ChainAnchor>, DomainError> {
        if days < SHORTEST_RETENTION_DAYS {
            return Err(DomainError::invalid(
                "audit.retention_too_short",
                "audit records are kept at least 30 days",
            ));
        }
        let now = self.clock.now();
        let before = now - time::Duration::days(i64::from(days));
        let mut uow = self.units_of_work.begin(tenant).await?;
        let Some(anchor) = self.log.cut(uow.as_mut(), before, most).await? else {
            return Ok(None);
        };
        let metadata = EventMetadata::new(
            tenant.tenant_id(),
            Actor::System,
            CorrelationId::generate(),
            self.clock.as_ref(),
        );
        uow.record_event(EventEnvelope {
            metadata,
            event_type: CHAIN_CUT.to_owned(),
            payload: serde_json::json!({
                "through_sequence": anchor.through.sequence,
                "through_hash": hex(&anchor.through.hash),
                "removed": anchor.removed,
            }),
        });
        uow.commit().await?;
        Ok(Some(anchor))
    }

    /// Checks the tenant's whole chain and reports the first break.
    ///
    /// The check starts from the anchor of the last cut of retention, or
    /// from the beginning. Every record the tenant has is read, not only
    /// those up to the chain head, and the head must then agree with the
    /// last one. A head moved back to hide the newest records is found
    /// that way, as is a head pointing past them.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails. A broken chain is not an error:
    /// it is the answer.
    pub async fn verify(&self, tenant: &TenantContext) -> Result<Verification, DomainError> {
        self.verify_against(tenant, BTreeMap::new()).await
    }

    /// Checks the tenant's whole chain as [`Self::verify`] does, and
    /// compares it with hashes kept outside the database, by sequence: a
    /// record whose hash differs, or a chain that ends before a kept
    /// sequence, is a break.
    ///
    /// # Errors
    ///
    /// Returns an error if storage fails.
    pub async fn verify_against(
        &self,
        tenant: &TenantContext,
        kept: BTreeMap<u64, [u8; 32]>,
    ) -> Result<Verification, DomainError> {
        let mut uow = self.units_of_work.begin(tenant).await?;
        let start = self
            .log
            .anchor(uow.as_mut())
            .await?
            .map_or(ChainHead::EMPTY, |anchor| anchor.through);
        let mut verifier =
            Verifier::after(tenant.tenant_id(), self.digest.as_ref(), start).with_kept(kept);
        // Set once the head was seen ahead of the last record read.
        let mut expecting_more = false;
        loop {
            let before = verifier.checked();
            // Read on until there are no more records or one does not fit.
            while !verifier.is_broken() {
                let page = self
                    .log
                    .list(uow.as_mut(), verifier.checked(), VERIFY_PAGE)
                    .await?;
                if page.is_empty() {
                    break;
                }
                for record in &page {
                    verifier.check(record);
                }
            }
            let head = self.log.head(uow.as_mut()).await?;
            let read_something = verifier.checked() > before;
            // A head ahead of the last record read means one of two
            // things. Records were appended while this ran: reading on
            // finds them. Or the head points at records that are not
            // there: reading on finds nothing, and the head is reported
            // as not agreeing with the last record.
            let head_is_ahead = head.sequence > verifier.checked();
            let told_of_more_and_found_none = expecting_more && !read_something;
            if verifier.is_broken() || !head_is_ahead || told_of_more_and_found_none {
                return Ok(verifier.finish(&head));
            }
            expecting_more = true;
        }
    }
}

/// Turns every event into an audit record. Registered with the outbox
/// dispatcher, which runs it in the transaction that marks the event
/// delivered: an event is recorded once, never zero times and never twice.
#[derive(Debug, Clone)]
pub struct AuditHandler {
    service: AuditService,
}

impl AuditHandler {
    /// Makes the handler.
    #[must_use]
    pub const fn new(service: AuditService) -> Self {
        Self { service }
    }
}

#[async_trait::async_trait]
impl EventHandler for AuditHandler {
    fn name(&self) -> &'static str {
        "audit"
    }

    /// Every event is recorded. The handler does not choose.
    fn handles(&self, _event_type: &str) -> bool {
        true
    }

    async fn handle(
        &self,
        uow: &mut dyn UnitOfWork,
        event: &EventEnvelope,
    ) -> Result<(), DomainError> {
        self.service.record(uow, event).await.map(|_| ())
    }
}
