# audit/src/domain

## Overview

The domain model of the audit context (`mod.rs`): the audit record, the head
of a tenant's hash chain, the anchor where retention cut it, the verifier
that walks a chain and reports the first break, the query of a search
(`query.rs`), the records about a person as the export of the person's
data writes them (`about.rs`), and the format of an export and of the hashes kept outside the
database (`export.rs`). The code is pure: hashing goes through the
`hodor_kernel::Digest` it is given, and times arrive as parameters. The
modules are `pub(crate)`; their public names reach other crates through
`hodor_audit::api`. The event `audit.chain_cut` is made by the service, not
here.

## Interface

- `ChainHead { sequence, hash }` (`record.rs:ChainHead`); `ChainHead::EMPTY`
  has sequence 0 and an all-zero hash.
- `ChainAnchor { through: ChainHead, removed, cut_at }`
  (`record.rs:ChainAnchor`): the last record a cut removed.
- `AuditRecord` (`record.rs:AuditRecord`): `sequence` (from 1), `event_id`,
  `action` (the event type), `occurred_at`, `recorded_at`, `actor`,
  `correlation_id`, `address` (`Option<IpAddr>`, from the event's metadata),
  `details` (the event payload as `serde_json::Value`), `previous_hash`,
  `hash`.
  - `client()`: the details' `client_id` when it is text, otherwise the
    actor's identifier when the actor is a client.
  - `targets()`: the text values of the top-level fields of the details whose
    names end in `_id`, in the order of their names.
  - `next(tenant, head, event, recorded_at, digest)`: the record that follows
    `head`.
  - `computed_hash(tenant, digest)`: the hash the contents give, whatever
    hash the record carries.
  - `as_head()`.
- `ChainBreak` (`record.rs:ChainBreak`): `SequenceOutOfOrder`,
  `PreviousHashMismatch`, `ContentsChanged`, `HeadMismatch`,
  `DiffersFromKeptHash`, `EndsBeforeKeptHash`, `ExportIncomplete`;
  `description()` gives text for an operator.
- `Verification { start, last, kept_agreed, broken: Option<(u64, ChainBreak)> }`
  (`record.rs:Verification`); `records()` is `last - start`; `is_intact()`.
- `Verifier<'a>` (`record.rs:Verifier`): `new(tenant, digest)`,
  `after(tenant, digest, start)`, `with_kept(map of sequence to hash)`,
  `check(record)`, `checked()`, `last()`, `is_broken()`,
  `finish(head) -> Verification`, `finish_run()`, `finish_broken(sequence, break)`.
- `AuditQuery` (`query.rs:AuditQuery`): `actor`, `action`
  (`ActionFilter::Exact` or `ActionFilter::Context`), `target`, `client`,
  `address` (`Network`), `since`, `until`, `newest_first`, `administrative`
  (not a filter of the query string: only the administrative changes, which
  the security posture asks for), `after`, `limit`.
  `read(pairs)` reads the query of `GET /audit-records`; `matches(record)`,
  `is_past_cursor(sequence)`, `cursor_after(sequence)`. `FILTERS` names the
  filters; `parse_actor` reads `user:<id>`, `client:<id>`, `system`,
  `anonymous`.
- `signal.rs` (Decision 0116): `SELF_SERVICE_CONTEXTS` (`authentication`,
  `session`) and `SELF_SERVICE_ACTIONS`, the actions a sign-in, a token or a
  person's own account writes (`identity.deletion_requested`,
  `identity.deletion_cancelled` and `identity.personal_data_exported` among
  them), with the uses and limits recorded while
  something else happens; `is_self_service(action)`,
  `self_service_actions()` and `is_administrative(record)`: a person's
  record whose action is none of those. `Signal` (`SignInsSucceeded`,
  `SignInsFailed`, `Lockouts`, `StepUps`, `RefreshTokenReuse`; `ALL`,
  `name()`, `action()`, `reason()`, `of(record)`, `of_action(action,
  reason)`), `SignalCount { signal, hour, count }` and `hour_of(moment)`.
- `about.rs` (`docs/architecture/contexts/audit.md`, "Records about a
  person"): `MOST_RECORDS_ABOUT_A_PERSON` (10,000); `RecordsAbout { records,
  more }`, newest first, with `candidates(person)`, every user identifier the
  records may name besides the person (the actors and any text in the
  details, at any depth, that reads as one); `RecordAboutPerson { sequence,
  action, occurred_at, actor, client, address, details, names_another_user }`;
  and `about_person(record, person, others)`, which writes one record, where
  `others` are the users of the tenant among the candidates.
- `export.rs`: `EXPORT_FORMAT` (`"hodor.audit.v1"`), `EXPORT_LIMIT` (100,000),
  `ExportStart`, `start_line`, `record_line`, `end_line`, `hex`,
  `hash_from_hex`, `verify_export(contents, kept, digest) -> ExportVerification`,
  and `KeptHash { tenant_id, slug, head, written_at }` with `line()`,
  `read_all(contents)` and `of_tenant(kept, tenant)`.

## Invariants

- Every hash starts with the domain separator `DOMAIN = b"hodor.audit.v1"`
  (`record.rs:DOMAIN`).
- `computed_hash` covers, in order: the separator, the tenant identifier,
  sequence, event identifier, action, `occurred_at` in microseconds, actor
  text (`user:<id>`, `client:<id>`, `system` or `anonymous`), correlation identifier, the
  canonical JSON of `details`, `previous_hash`, and the address as text only
  when the record has one; each field is preceded by its length, so a record
  without an address hashes as records did before addresses existed. It does not cover `recorded_at` or the record's own hash. The
  tenant is hashed but not stored in the record
  (`record.rs:AuditRecord::computed_hash`, `record.rs:actor_text`).
- Canonical JSON sorts object keys at every level and writes no whitespace
  (`record.rs:write_canonical`).
- `next` truncates `occurred_at` and `recorded_at` to the microsecond and sets
  `sequence = head.sequence + 1` and `previous_hash = head.hash`
  (`record.rs:AuditRecord::next`, `record.rs:to_the_microsecond`).
- `Verifier::check` tests the sequence, then the previous hash, then the
  contents; after the first break nothing more is checked and that break is
  kept (`record.rs:Verifier::check`). `finish` reports `HeadMismatch` at the
  head's sequence when the stored head does not match the last record
  (`record.rs:Verifier::finish`). A verifier made with `after` expects the
  first record to follow that head, the anchor of the last cut. A kept hash
  whose sequence is checked and differs is `DiffersFromKeptHash`; a kept
  sequence past the last record is `EndsBeforeKeptHash`; kept hashes before
  the start are not checked.
- `AuditQuery::read` refuses with `request.query_invalid` an unknown
  parameter, `search`, a filter given twice, a value that does not read, or a
  limit outside 1 to 200; and with `request.cursor_invalid` a cursor that is
  not a sequence of the query's order (`-` before it when newest first).
- `verify_export` refuses with `audit.export_unreadable` a file whose first
  or last line is missing or does not read, and its message says why after
  `the export cannot be read: `: the file is empty, or line N is not JSON,
  is not a JSON object, does not name the format, lacks a field, has a field
  of the wrong kind, or follows the last line. `KeptHash::read_all` refuses
  with `audit.kept_hashes_unreadable` the first line that does not read,
  saying why after `the file of hashes kept outside cannot be read: `, from
  the same reasons but for the empty file, which holds no hashes, the
  format and the last line. Both readers share the line helpers, which give
  the reason as text (`Why`), and wrap it in their own code. A reason names
  lines and fields, never a value. `export_unreadable(why)` and
  `kept_hashes_unreadable(why)` build the same errors for the caller that
  reads the files.
- `about_person` never names another person: the actor is written as
  `person`, `another_user`, `client:<id>`, `system` or `anonymous`; the
  address is kept only when the person caused the record; and the details
  are left out, with `names_another_user` set, when any text in them, at any
  depth, is the identifier of another user of the tenant.

## Side Effects

- Hashing with `Digest::sha256` from the `hodor_kernel::Digest` passed in
  (`record.rs:AuditRecord::computed_hash`).
- No storage, network or clock access.

## Verification

- Run: `cargo test -p hodor-audit`
