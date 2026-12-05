# audit/src/application

## Overview

The use cases of the audit context and the one storage port they need
(`mod.rs`: "Use cases of the audit context and the port they need").
`AuditService` appends one record per event to the tenant's hash chain,
searches and pages records, reads the records about a person, exports a run of the chain, cuts its start to the
tenant's retention, and verifies the chain from its anchor and against
hashes kept outside; `AuditHandler` connects the
service to the outbox dispatcher. Both modules are `pub(crate)`; the public
names reach other crates only through `hodor_audit::api` in `../lib.rs`.

## Interface

### Port trait (`ports.rs`)

`AuditLog` (`ports.rs:AuditLog`), implemented outside this crate by
`PgAuditLog` in `crates/adapters-postgres/src/audit.rs` and, for tests, by
`InMemoryAuditLog` in `../testing.rs`. Every method works inside the tenant
the unit of work is bound to.

- `lock_head(uow) -> ChainHead`: returns the head of the tenant's chain and
  keeps it locked until the unit of work ends; a tenant with no records has
  the empty head.
- `append(uow, record)`: appends a record and makes it the head; the record
  must follow the head returned by `lock_head` in the same unit of work.
- `head(uow) -> ChainHead`: returns the head without locking it.
- `list(uow, after, limit) -> Vec<AuditRecord>`: returns up to `limit`
  records whose sequence is greater than `after`, in order.
- `search(uow, query) -> Vec<AuditRecord>`: up to `query.limit` records the
  query keeps, past its cursor, in its order.
- `count_signals(uow, from, until) -> Vec<SignalCount>`: the records of each
  `Signal` of the security posture that occurred in `[from, until)`, by the
  UTC hour they started in; an hour without any is left out.
- `anchor(uow) -> Option<ChainAnchor>`: the anchor of the last cut.
- `cut(uow, before, most) -> Option<ChainAnchor>`: removes the longest run
  from the start of the chain recorded before `before`, at most `most`,
  records the anchor and returns it; on PostgreSQL `before` is moved back to
  the tenant's retention and a tenant without one of 30 days or more is
  refused with `audit.retention_not_set`.

### Service entry points (`service.rs`)

- `AuditService` (`service.rs:AuditService`), `Clone`.
  - `new(units_of_work, log, digest, clock)`.
  - `record(uow, event: &EventEnvelope) -> AuditRecord`: appends a record for
    an event inside the caller's unit of work.
  - `list(tenant, after, limit) -> Vec<AuditRecord>`.
  - `page(tenant, page: &PageRequest) -> Page<AuditRecord>`: the cursor is the
    decimal sequence of the last record on the previous page.
  - `search(tenant, query) -> Page<AuditRecord>`: reads one more than the
    limit to know whether there is a next page; the cursor is
    `query.cursor_after` of the last record.
  - `records_about(tenant, person) -> RecordsAbout`: the records the person
    caused (`actor` is the person) and those that name them as a target
    (`target`), each searched newest first in one unit of work, merged by
    sequence without duplicates, and cut to the newest
    `MOST_RECORDS_ABOUT_A_PERSON`; `more` says whether older ones were left
    out.
  - `count_signals(tenant, from, until) -> Vec<SignalCount>`: the live
    signals of the security posture (Decision 0116).
  - `chain(tenant) -> (ChainHead, Option<ChainAnchor>)`.
  - `export(tenant, slug, from, to, caller) -> AuditExport`: a run without
    gaps, kept within the records the tenant has, at most `EXPORT_LIMIT`;
    `AuditExport::to_ndjson()` writes it. Records `audit.exported`
    (`EXPORTED`) with `caller` as the actor and `first_sequence`,
    `last_sequence` (`null` for an empty run), `records` and
    `next_sequence`, never a record's content, and commits before it
    answers: no export is answered whose record was not committed.
  - `apply_retention(tenant, days, most) -> Option<ChainAnchor>`: refuses
    fewer than 30 days with `audit.retention_too_short`, cuts through the
    port, and records `audit.chain_cut` (`CHAIN_CUT`) with
    `through_sequence`, `through_hash` and `removed` in the same unit of work.
  - `verify(tenant) -> Verification` and `verify_against(tenant, kept)`:
    check the whole chain from its anchor, and against hashes kept outside.
- `AuditHandler` (`service.rs:AuditHandler`), `Clone`: `new(service)`;
  implements `hodor_kernel::EventHandler` with `name()` `"audit"`,
  `handles(_)` always `true`, and `handle(uow, event)` calling
  `AuditService::record`.

## Invariants

- `AuditLog::append` must return `Conflict` if the event was already
  recorded or the sequence is taken (`ports.rs:AuditLog::append`).
- `record` returns `Invalid` code `audit.foreign_event` when the event's
  tenant is not the unit of work's tenant; it then calls `lock_head`, builds
  the record with `AuditRecord::next` from that head, and calls `append` in
  the same unit of work, so the record exists if and only if the unit of
  work commits (`service.rs:AuditService::record`).
- `AuditHandler` runs in the transaction that marks the event delivered, so
  an event is recorded once, never zero times and never twice
  (`service.rs:AuditHandler` comment).
- `list` clamps `limit` to the range 1 to `MAX_PAGE` (200)
  (`service.rs:MAX_PAGE`, `service.rs:AuditService::list`).
- `page` returns `Invalid` code `request.cursor_invalid` for a cursor that is
  not a decimal sequence (`service.rs:AuditService::page`).
- `export` refuses `from` after `to` with `request.query_invalid`; the run
  starts after the record before `from`, or after the anchor when `from` is
  the first record kept.
- `verify` reads records in pages of `VERIFY_PAGE` (500), reads every record
  the tenant has rather than only those up to the head, and repeats while the
  head moves ahead; a broken chain is an `Ok` result, and only storage
  failures are errors (`service.rs:VERIFY_PAGE`, `service.rs:AuditService::verify`).

## Side Effects

- `record` calls `AuditLog::lock_head` and `AuditLog::append` on the caller's
  unit of work, reads `hodor_kernel::Clock::now` for `recorded_at`, and
  hashes through `hodor_kernel::Digest` (`service.rs:AuditService::record`).
- `list`, `page` and `verify` each open a unit of work through
  `UnitOfWorkFactory::begin` and call `AuditLog::list` (and, for `verify`,
  `AuditLog::head`) (`service.rs:AuditService`).

## Verification

- Run: `cargo test -p hodor-audit`
