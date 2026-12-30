# The audit context

The `audit` context keeps the record of what happened: who did what, in which tenant, from which address and through which client, and when. Every event that any context announces becomes one audit record. The record is written once and never changed, and the records of a tenant are chained so that changing or removing one of them can be noticed.

No context depends on `audit`, and `audit` knows nothing about the others. It hears their events, which is all it needs.

This page specifies recording, the chain and verifying it, built in Milestone 1; and searching, retention, export and the hashes kept outside the database, built in Milestone 21 ([Decision 0112](../../decisions/0112-the-audit-log-searched-kept-and-exported.md)). The records about a person, for the export of their data, and what the log keeps once a person is erased, are built in Milestone 23 ([Decision 0122](../../decisions/0122-a-persons-data-exported-and-erased.md)). Delivery to a security event management system is the [audit streams](webhooks.md#audit-streams) of the webhooks context, built in Issue-172 ([Decision 0121](../../decisions/0121-alerts-and-audit-streams.md)): they read the records after a sequence, in the tenant's unit of work, and write each as the export writes it.

## How a record comes to exist

![How an audit record comes to exist, inside Hodor: any context writes an event to the outbox, hodor-worker takes it from the outbox, and the worker appends a record to the audit log](../../images/diagrams/audit-recording.svg)

1. A context stores its change and an event about it in the outbox, in the same transaction.
2. `hodor-worker` takes the next event from the outbox.
3. The worker appends a record for the event to the audit log. Appending the record and marking the event delivered are one transaction.

- **Nothing happens without an event, and no event is lost.** A context stores a change and its event together ([Decision 0003](../../decisions/0003-context-communication.md)). The worker turns each event into a record in the same transaction that marks the event delivered, so an event is recorded once: never zero times, never twice.
- **A record appears shortly after the change, not in the same instant.** The delay is the worker's, normally well under a second. While the worker is stopped, events wait and nothing is lost.
- **Every event is recorded.** The audit handler does not choose. An event type added by any context tomorrow is recorded without a change here.

## What a record is

| Field | Meaning |
|---|---|
| Sequence | The record's position in its tenant's chain: 1, 2, 3 and so on, with no gaps |
| Event | The identifier of the event the record was made from |
| Action | The event's type, for example `authentication.succeeded` |
| Occurred at | When the change happened |
| Recorded at | When the record was appended |
| Actor | Who caused it: a user; a client of OAuth acting for itself, as a [SCIM client](provisioning.md#who-may-call) does; Hodor itself; or someone not signed in. Written `{ "kind": "user", "id": "…" }`, `{ "kind": "client", "id": "…" }`, `{ "kind": "system" }` or `{ "kind": "anonymous" }` |
| Correlation | The request or job that caused it, shared by every event of one request |
| Client | The client of OAuth the record is about or that acted, when there is one: see [the client and the address](#the-client-and-the-address) |
| Address | The address the request that caused it came from, when a request caused it |
| Details | What the event carried |
| Previous hash | The hash of the record before it; 32 zero bytes for the first |
| Hash | The hash of this record |

### The client and the address

- **The address** is the one the server resolved for the request, through the proxies the operator trusts ([the client address](../../api/api-spec.md#the-client-address)). Every event made while the server answers a request carries it in its metadata: the request's middleware puts it in scope for the request's task, and the kernel's `EventMetadata::new` reads it, so no context has to pass it on. Events made by the worker, by `hodor-cli` or by an event handler have none, and neither do records written before Milestone 21.
- **The client** is the event's own `client_id`, when the event carries one as text; otherwise the actor's identifier, when the actor is a client acting for itself. It is computed from what the record already holds.
- **The targets** are the identifiers the details name: the value of every field at the top of the details whose name ends in `_id` and whose value is text, such as `user_id`, `session_id` or `client_id`. They are what a search by target looks in; a record does not show them as a field of its own.

The client and the targets are columns that PostgreSQL computes from the details and the actor, so they never disagree with what the hash covers.

### No secrets, by construction

A record's details are the event's contents and nothing else. Events never carry a password, a token, a link, a typed identifier or an email address: that is a rule of every context, stated on each context's page and checked by its tests. The audit context adds nothing to an event but the address of the request, so it cannot add a secret either.

A test signs a person up, in and out with a password and tokens it knows, and searches every record for them.

## The chain

Each record's hash covers the record itself and the hash of the record before it:

![The chain of audit records: record 1 has a previous hash of zeros; record 2 has the hash of record 1 as its previous hash; record 3 has the hash of record 2](../../images/diagrams/audit-hash-chain.svg)

The hash is the SHA-256 of these fields, each preceded by its length, eight bytes, so that no two different records can produce the same bytes:

1. The text `hodor.audit.v1`
2. The tenant's identifier
3. The sequence
4. The event's identifier
5. The action
6. When it occurred, in microseconds since 1970, which is as fine as the database keeps time
7. The actor, as `user:<identifier>`, `client:<identifier>`, `system` or `anonymous`
8. The correlation identifier
9. The details, as JSON with the keys of every object in alphabetical order
10. The previous hash
11. The address, as text, such as `203.0.113.7` or `2001:db8::1`, **only when the record has one**

"Recorded at" is not covered: it says when the worker ran, not what happened. The client and the targets are not fields of their own: they come from the details and the actor, which are covered.

A record without an address hashes exactly as records did before the address existed, so every chain written before Milestone 21 still verifies. A record with an address cannot be made to look like one without it: the input has an eleventh field, which changes its length and its hash.

What the chain shows:

- **A changed record is noticed**: its hash no longer matches its contents.
- **A removed or inserted record is noticed**: the sequence has a gap or a repeat, and the next record's previous hash no longer matches.
- **Records cannot be reordered**: the sequence is covered by the hash.

What it does not show on its own:

- **Records removed from the end.** A chain cut short is still a valid chain.
- **A chain rewritten whole by someone who can write to the table and recompute every hash.**

Both are found with [the hashes kept outside](#hashes-kept-outside) the database.

The chain is per tenant. One tenant's records say nothing about another's, and a tenant's chain can be verified, exported or removed on its own.

### Appending

To append, the worker locks the tenant's chain head, which holds the last sequence and hash, computes the new record from it, inserts the record and moves the head. Two workers appending for the same tenant take turns; workers appending for different tenants do not wait for each other.

### Verifying

Verifying reads a tenant's records in order and recomputes every hash, starting from [the anchor](#retention-and-the-anchor) of the last cut, or from the beginning when the chain was never cut. It reports how many records were checked and, if the chain is broken, the sequence of the first record that does not fit and why:

| Break | What it means |
|---|---|
| Its contents do not match its hash | The record was changed |
| Its previous hash is not the hash of the record before it | A record before it was replaced, or the first record kept does not follow the anchor |
| Its sequence is not the next one | A record was removed, inserted or repeated |
| The chain head does not agree with the last record | The head was moved back to hide the newest records, or points past them |
| Its hash is not the one kept outside the database | The chain was rewritten after that hash was written out |
| The chain ends before a hash kept outside the database | Records were removed from its end |

It reads every record the tenant has, not only those up to the chain head, and then checks that the head agrees with the last one.

```
hodor-cli audit verify --tenant acme
hodor-cli audit verify --tenant acme --anchors /var/lib/hodor/audit-anchors.ndjson
hodor-cli audit verify --file acme-audit.ndjson --anchors /var/lib/hodor/audit-anchors.ndjson
```

The first two need `HODOR_DATABASE_URL`, like the tenant commands; the third reads [an export](#exporting) and needs no database. Each prints `intact: 42 records`, with the first and last sequence when the chain was cut or the export is a part, and how many kept hashes were compared; or says at which record the chain is broken and how, and exits with a non-zero status.

## Searching

A tenant's records are read in the order of the chain, oldest first or newest first, narrowed by filters. Each filter keeps the records that match it, and several filters keep the records that match each.

| Filter | Keeps the records |
|---|---|
| Actor | Of this actor, written as the hash writes it: `user:<identifier>`, `client:<identifier>`, `system` or `anonymous` |
| Action | Of this event type, such as `identity.user_suspended`, or of every event type of a context, written `identity.*` |
| Target | Whose details name this identifier, in any field whose name ends in `_id` |
| Client | Whose client is this one |
| Address | From this address, or from an address of this network, such as `203.0.113.0/24` or `2001:db8::/32` |
| Since, until | That occurred at or after the first moment, and before the second |

A search runs in the tenant's unit of work, under row-level security, like every read: it never reaches another tenant's record. The administration interface takes these filters in [its grammar for lists](../../api/admin-api.md#the-audit-log).

A search may also keep only the **administrative changes**, which the [security posture](../../api/admin-api.md#the-security-posture) asks for.

### Administrative changes

An administrative change is a record whose actor is a person or a workload, `user:<identifier>`, and whose action is not one of those a sign-in, a token or a person's own account writes. Those are kept in one list of the context, `SELF_SERVICE`, and are:

| Written by | Actions |
|---|---|
| Signing in and sessions | Every action of the authentication and session contexts |
| Codes and tokens | `oauth.authorization_code_issued`, `oauth.access_token_issued`, `oauth.id_token_issued`, `oauth.browser_access_token_issued`, `oauth.client_access_token_issued`, `oauth.refresh_token_family_started`, `oauth.refresh_token_rotated`, `oauth.refresh_token_family_revoked`, `oauth.access_token_revoked`, `oauth.token_exchanged`, `oauth.initial_access_token_used`, `oauth.jwt_bearer_token_issued`, `oauth.jwt_bearer_assertion_refused` |
| A person's answers | `oauth.consent_given`, `oauth.consent_refused`, `oauth.backchannel_authentication_requested`, `oauth.backchannel_authentication_approved`, `oauth.backchannel_authentication_denied`, `oauth.device_authorization_requested`, `oauth.device_authorization_approved`, `oauth.device_authorization_denied` |
| A person's own account | `credential.password_changed`, `credential.totp_enrolled`, `credential.webauthn_registered`, `credential.recovery_codes_generated`, `credential.breach_check_unavailable`, `federation.identity_linked`, `identity.deletion_requested`, `identity.deletion_cancelled`, `identity.personal_data_exported` |
| Uses and limits | `identity.break_glass_account_used`, `tenant.support_grant_used`, `tenant.request_limit_reached` |

Everything else a person or a workload is the actor of is administrative: what they change of the tenant through the console, the administration interface or SCIM. A new event a person writes about themself is added to the list with the event.

### Counting signals

The posture's [live signals](../../api/admin-api.md#live-signals-and-recent-changes) count records of the last hours, hour by hour: `authentication.succeeded`, `authentication.failed`, `authentication.locked_out`, `session.raised`, and `oauth.refresh_token_family_revoked` whose `reason` is `refresh_token_reused`. The count runs in the tenant's unit of work and keeps nothing.

## Records about a person

[The export of a person's data](identity.md#the-export) holds the audit records about the person: those whose actor is `user:<the person>`, and those whose [targets](#the-client-and-the-address) hold the person's identifier. They are read with two searches, by the actor and by the target, in the tenant's unit of work, merged newest first, at most 10,000; `more` says when there are older ones, which a search of the log finds.

A record about a person may name others: the administrator who suspended them, from the administrator's address, or another person the record is also about. Each record is written for the export by these rules, which take the person's identifier and the identifiers the identity context says are other users of the tenant:

| Field | Written |
|---|---|
| `sequence`, `action`, `occurred_at` | As recorded |
| `actor` | `person` when the person caused it; `another_user` for any other user, never with the identifier; `client:<identifier>`, `system` or `anonymous` as recorded |
| `client` | As recorded: a client is not a person |
| `address` | Only when the person caused it; `null` otherwise |
| `details` | As recorded, unless a value in them, at any depth, is the identifier of another user of the tenant; then `null`, and `names_another_user` is `true` |

The hashes, the event's and the correlation's identifiers are left out: the export is the person's, not a part of the chain to verify.

## A person erased

When a person is [erased](identity.md#erasure), their audit records are kept as they are: the chain covers every field of every record, and the log is [append-only](#append-only) for every role. What the records keep of the person:

- **Their identifier**, as the actor and in the details. Once erased, it points at a row that says only that someone existed and was deleted. No event carries a name, an address, a value of a claim or an attribute, or what was typed: that is [a rule of every context](#no-secrets-by-construction).
- **The address of each request they made**, on the records it caused. The [tenant's retention](tenant.md#retention-policy) removes it with the record; a tenant that must not keep addresses past a time sets its retention to that time, from 30 days.

The log also shows the deletion itself: `identity.deletion_requested` and `identity.deletion_cancelled` with the person as the actor, then `identity.user_deactivated` and `identity.user_deleted` with the administrator who removed them, or `system` when the worker carried out the deletion they asked for. An [export of the log](#exporting) made before the erasure is a copy outside Hodor, which the tenant handles as it handles the log.

## Retention and the anchor

A tenant decides how long its audit records are kept: forever, the default, or from 30 to 3650 days after they were recorded ([the retention policy](tenant.md#retention-policy)). When it sets a retention, the worker removes the oldest records, from the start of the chain, once they are older than it.

![A tenant's chain after retention removed records 1 to 99: the anchor keeps sequence 99 and the hash of record 99, record 100 has that hash as its previous hash, and record 101 follows record 100](../../images/diagrams/audit-chain-anchor.svg)

- **Only from the start, and only whole runs.** A cut removes the longest run of records from the first kept that were all recorded before the retention's limit, up to a batch at a time. A record younger than the retention is never removed, and neither is any record after it.
- **The anchor.** The cut records the sequence and hash of the last record it removed, in `audit.chain_anchor`. Verifying starts from the latest anchor: the first record kept must have the next sequence and the anchor's hash as its previous hash.
- **The cut is in the chain.** After a cut, the audit context records `audit.chain_cut`, with the anchor's sequence and hash and how many records were removed. It becomes a record of the tenant's own chain, covered by the hashes that follow.
- **Never less than 30 days.** A shorter log would hide what an investigation needs.

### How a record is removed

Removing records is what [append-only](#append-only) refuses, so it goes through one function, `audit.cut_chain`, owned by the schema's owner, which the application role may call:

1. The application asks it to remove up to a number of records recorded before a moment.
2. It moves that moment back to the tenant's own retention, read from the tenant's settings in the database: whatever the application asks, nothing younger than the tenant's retention is removed. It refuses when the tenant keeps its records forever or for less than 30 days.
3. It finds the run of records to remove, records the anchor, and names the cut, the tenant and the last sequence, in a setting of its own transaction, `hodor.audit_cut`.
4. It removes the records. The trigger that refuses every removal lets through the removal of a record of that tenant up to that sequence, and nothing else.
5. It answers the anchor and the number of records removed.

The application's roles still have no right to remove a record or an anchor, so the setting means nothing outside the function.

The worker runs it as a cleanup job, `audit_records` ([cleanup](../../operations/deployment.md#cleanup)): it finds the tenants with a retention whose first record is older than it, and cuts up to `HODOR_CLEANUP_BATCH_SIZE` records in each, as the application role, in the tenant's unit of work.

## Exporting

An export is a run of a tenant's chain without gaps, written as NDJSON: one JSON object per line. It holds every field the hashes cover, so it is verified on any machine with `hodor-cli audit verify --file`, without the database.

An export is never a search. A search leaves records out, and a run with gaps cannot show that nothing was removed between two records. An export is asked for by the sequences it starts and ends at, and holds every record between them.

```
{"export":"hodor.audit.v1","tenant_id":"0193f0a1-…","tenant":"acme","exported_at":"2026-12-03T10:00:00Z","after":{"sequence":99,"hash":"5d1c…"}}
{"sequence":100,"event_id":"0193f1c2-…","action":"identity.user_suspended","occurred_at":"2026-11-20T14:03:11.482913Z","recorded_at":"2026-11-20T14:03:11.731002Z","actor":{"kind":"user","id":"0193f1c2-…"},"correlation_id":"0193f1d0-…","client":null,"address":"203.0.113.7","details":{"user_id":"0193f1c4-…","reason":"left the company"},"previous_hash":"5d1c…","hash":"c07e…"}
{"end":true,"records":1,"last":{"sequence":100,"hash":"c07e…"},"next":null}
```

| Line | Holds |
|---|---|
| First | `export`, the format; the tenant's identifier, which every hash covers, and its slug; when it was made; and `after`, the sequence and hash the run follows: the record before the first one, the anchor of the last cut, or sequence 0 and zeros |
| Each record | Every field of the record, the hashes in hexadecimal and the times in RFC 3339 to the microsecond |
| Last | `end`; how many records; the last record's sequence and hash; and `next`, the sequence the next part starts at when the run asked for was longer than one export holds, or `null` |

**Every export is recorded.** In the transaction that reads the run, the audit context records `audit.exported` with who asked, an administrator through the administration interface or the console, or the system for `hodor-cli audit export`; the first and last sequence of the run, `null` for an export of no record; how many records it holds; and where the next part starts. It records nothing of what the records hold. The record joins the tenant's chain after the run, so an export never holds its own record, and the next export does. An export whose record cannot be written is not answered. Personal data that leaves Hodor in a file is thus in the log, where a security event management system reads it through a [stream](webhooks.md#audit-streams), as every other record.

One export holds at most 100,000 records. An [audit stream](webhooks.md#audit-streams) writes each record as this line, with the tenant's identifier first, so that a security event management system can recompute the hashes of what it received. Verifying it checks that the first record follows `after`, every record follows the one before it and gives its own hash, and the last line agrees with the last record, so a file cut short is found.

A file that is not an export is refused with `audit.export_unreadable`, and the message says why, after `the export cannot be read:`. A file of [hashes kept outside](#hashes-kept-outside) given to `--anchors` that does not read is refused the same way, with `audit.kept_hashes_unreadable` and `the file of hashes kept outside cannot be read:`. Either names the line and the field, never what a record or a hash holds, so it can be pasted into a ticket.

| Reason | Means | Export | Kept hashes |
|---|---|---|---|
| `the file was not found` | No file at the path given to `--file` or `--anchors`; in a container, the path inside it | Yes | Yes |
| `permission to read the file was denied` | The user `hodor-cli` runs as cannot read the file or a folder above it; in a container, that user is the image's, not yours | Yes | Yes |
| `the file is not UTF-8 text` | The bytes are not text, such as a compressed file | Yes | Yes |
| `the file is empty` | No line other than blank ones. A file of kept hashes with no line holds no hashes, and is not refused | Yes | No |
| `line N is not JSON` | The line does not parse, such as a line cut in two | Yes | Yes |
| `line N is not a JSON object` | The line parses but is a list, a string or a number | Yes | Yes |
| `line N does not name the format hodor.audit.v1` | The first line is not the first line of an export | Yes | No |
| `line N lacks the field x` | A field the format requires is missing | Yes | Yes |
| `line N has a field x that is not …` | A field holds the wrong kind of value, such as a hash that is not 32 bytes in hexadecimal | Yes | Yes |
| `line N follows the last line` | Something was added after the line with `end` | Yes | No |

A file that reads but whose records do not chain is not refused: the command answers where the chain breaks, as in [Verifying](#verifying).

## Hashes kept outside

![How the latest hash of each chain leaves the database and is checked: inside Hodor, the audit log, hodor-worker and hodor-server; outside the database, the hashes kept outside, an export and hodor-cli audit verify](../../images/diagrams/audit-kept-hashes.svg)

1. `hodor-worker` reads the chain head of every tenant.
2. It writes, for each tenant whose chain moved since its last write, the sequence and hash of the head outside the database, to the address the operator names.
3. An administrator exports a run of the chain from `hodor-server`.
4. `hodor-cli audit verify --file` checks the export on its own.
5. With `--anchors`, it also checks the export, or the chain in the database, against the hashes kept outside.

The worker writes every `HODOR_AUDIT_ANCHOR_INTERVAL_SECONDS` to `HODOR_AUDIT_ANCHOR_URL` ([the worker](../../operations/deployment.md#the-hashes-of-the-audit-log-kept-outside)). Each line is one tenant's head at one moment:

```
{"tenant_id":"0193f0a1-…","tenant":"acme","sequence":4210,"hash":"9a41…","written_at":"2026-12-03T10:00:00Z"}
```

Checking against them:

- **A record whose hash is not the one kept for its sequence** means the chain was rewritten after that hash was written out.
- **A chain that ends before a kept sequence** means records were removed from its end.
- **A kept hash of a record removed by retention is not checked**, unless it is the anchor's own sequence, whose hash the anchor keeps.

The hashes protect only as long as whoever can write to the database cannot write to where they are kept. The newest records, written since the last write, are protected only by the database.

## Append-only

Three independent things keep a record from being changed:

1. **The application's database roles may only insert and read.** `hodor_app` and `hodor_platform` have no permission to update or delete a record, or an anchor.
2. **A trigger refuses every update and delete** of a record and of an anchor, whoever asks, so that a mistake in a migration or by an operator fails loudly instead of quietly rewriting history. `TRUNCATE` is refused too.
3. **The chain** shows what the first two did not prevent.

Two functions owned by the schema's owner remove records, each for one tenant and through a setting of its own transaction that the trigger reads; the application's roles still have no right to delete a record, so the settings mean nothing to them, and `TRUNCATE` is refused whoever asks:

- **[The cut of retention](#how-a-record-is-removed)**, `audit.cut_chain`, for a tenant in use: it names the tenant and the last sequence it removes in `hodor.audit_cut`, and the trigger lets through that tenant's records up to that sequence and no anchor (migration 0157).
- **[The purge](tenant.md#deletion-and-the-purge)** of a deleted tenant, `platform.purge_tenant_rows`: it names the tenant in `hodor.purged_tenant`, and the trigger lets through the deletion of a record or an anchor of that tenant and of no other (migration 0153, kept by 0157). The end of the tenant's chain, its last sequence and hash, is kept in the purge's report, and `tenant.deleted` and `tenant.purged` are recorded in the system tenant's own chain ([Decision 0110](../../decisions/0110-deleting-a-tenant.md)).

## Operations

| Use case | What it does |
|---|---|
| Record event | Appends a record for an event. Run by the worker for every event |
| Search records | Returns a tenant's records that match the filters, in the order of the chain, a page at a time. Served to administrators by [the administration interface](../../api/admin-api.md#the-audit-log) |
| Records about a person | Returns the [records about a person](#records-about-a-person), newest first, at most a number, and whether there are more; a rule of the domain writes each for an export |
| Count signals | Counts the records of each [signal](#counting-signals) of a tenant, hour by hour, between two moments |
| Read the chain | Returns the chain head and the latest anchor |
| Export | Returns a run of the chain without gaps, with what precedes it and what follows it, and records `audit.exported` in the same transaction |
| Verify chain | Checks a tenant's chain from its latest anchor, and against hashes kept outside when given, and reports the first break |
| Apply retention | Cuts the oldest records past the tenant's retention, through the cut function, and records `audit.chain_cut` |

### Ports

| Port | Purpose |
|---|---|
| `AuditLog` | Lock a tenant's chain head; append a record and move the head; read records in order; search them; count the records of each signal by hour; read the latest anchor; cut the start of the chain |

### Events

| Event | When | Data |
|---|---|---|
| `audit.chain_cut` | Retention removed records from the start of the tenant's chain | `through_sequence` and `through_hash`, the anchor; `removed`, how many records |
| `audit.exported` | A run of the chain was exported; the actor is who asked | `first_sequence` and `last_sequence`, the run, both `null` when it holds no record; `records`, how many; `next_sequence`, where the next part starts, or `null`. Never a record's content |

## Storage

### `audit.record`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `sequence` | `uuid`, `bigint` | Primary key |
| `event_id` | `uuid` | Unique within the tenant: an event is recorded once |
| `action` | `text` | The event's type |
| `occurred_at`, `recorded_at` | `timestamptz` | |
| `actor` | `jsonb` | |
| `correlation_id` | `uuid` | |
| `details` | `jsonb` | |
| `address` | `text` | The address of the request; `NULL` when none caused it |
| `client_id` | `text` | Computed from the details and the actor |
| `targets` | `text[]` | Computed from the details |
| `previous_hash`, `hash` | `bytea` | 32 bytes each |

Indexes: the tenant with each of the actor, the action, the client, the address, the time it occurred and the time it was recorded, and an index of the targets.

### `audit.chain_head`

| Column | Type | Notes |
|---|---|---|
| `tenant_id` | `uuid` | Primary key |
| `sequence` | `bigint` | The last record's sequence; 0 before the first |
| `hash` | `bytea` | The last record's hash; zeros before the first |

### `audit.chain_anchor`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `sequence` | `uuid`, `bigint` | Primary key. The last record a cut removed |
| `hash` | `bytea` | That record's hash |
| `removed` | `bigint` | How many records the cut removed |
| `cut_at` | `timestamptz` | |

All three are tenant tables under row-level security. `audit.record` and `audit.chain_anchor` are append-only as described above; `audit.chain_head` is updated with every record. `platform.outbox.address` keeps an event's address until the worker records it.

## Not built yet

| Item | Planned in |
|---|---|
| Partitioning records by month | When the volume calls for it |
