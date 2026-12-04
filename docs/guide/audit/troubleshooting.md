# Troubleshooting the audit log

The problems of searching, exporting, verifying and keeping the audit log. Look first at what `hodor-cli audit verify` says, then at the worker's log.

### A search is refused with `request.query_invalid`

**Cause.** A filter the audit log does not have, a value it cannot read, or `search`. An actor must be written `user:<identifier>`, `client:<identifier>`, `system` or `anonymous`; a time in RFC 3339, such as `2026-11-20T00:00:00Z`, sent encoded since `+` and `:` are special in an address.

**Solution.** Send the filters of [the audit log](../../api/admin-api.md#the-audit-log), with `curl --data-urlencode` for each.

### A record has no address or no client

**Cause.** The event knew none: it was caused by the worker, `hodor-cli` or an event handler, or the record was written before Milestone 21. An event about no client has no client.

**Solution.** Nothing to do. Search by `filter[actor]` or `filter[target]` instead.

### `verify` says `audit.export_unreadable` or `audit.kept_hashes_unreadable`

**Cause.** The export given to `--file`, or the file of hashes kept outside given to `--anchors`, cannot be read. What follows `cannot be read:` says why: the file was not found, permission to read it was denied, or line N is not JSON, lacks a field or has a field of the wrong kind. The full list, and which reasons apply to which file, is in [the audit log's exports](../../architecture/contexts/audit.md#exporting).

**Solution.** For a file not found or a permission denied with `hodor-cli` in a container, check the path inside the container and that the image's user can read the file and every folder above it: a folder made by `mktemp -d` is its owner's alone. For a line of an export that does not read, export again: an export is never edited by hand, and an edited one is not evidence. For a line of the kept hashes, compare it with the copy where the worker writes them, `HODOR_AUDIT_ANCHOR_URL`.

### `verify` says a record "was changed", or "its previous hash is not the hash of the record before it"

**Cause.** Someone changed or replaced a record in the database, or the export file was edited.

**Solution.** Treat it as an incident: compare with an earlier export of the same records and with the hashes kept outside, and find who could write to the database.

### `verify --anchors` says "its hash is not the one kept outside"

**Cause.** The chain was rewritten after the worker wrote that hash, with hashes recomputed so that it verifies on its own.

**Solution.** Treat it as an incident. The records from that sequence on are not the ones that were written.

### `verify --anchors` says "the chain ends before a hash kept outside"

**Cause.** Records were removed from the end of the chain, or the database was restored from a backup older than the hash.

**Solution.** After a restore, it is expected: the records since the backup are gone. Otherwise treat it as an incident.

### Old records are not removed

**Cause.** The tenant keeps its records forever, the default; or the worker is not running; or the records are younger than the retention.

**Solution.** Read `GET /retention`, and the worker's log for the job `audit_records`. Records go a batch at a time, `HODOR_CLEANUP_BATCH_SIZE`, at each pass.

### The worker says the hashes cannot be written

**Cause.** `HODOR_AUDIT_ANCHOR_URL` names a file the worker cannot write, or a service that does not answer with a status from 200 to 299 within 10 seconds.

**Solution.** Fix the file's permissions or the service. The worker tries again at the next interval with every head not yet written; `hodor.audit.anchor.writes` with `outcome` `error` counts the failures.
