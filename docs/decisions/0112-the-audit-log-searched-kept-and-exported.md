# Decision 0112: The audit log is searched with the interface's grammar, cut by retention only through one function that records an anchor, exported as NDJSON that verifies without the database, and its latest hashes are written outside the database

Status: Proposed. It builds Issue-166 of [Milestone 21](../product/epics.md#milestone-21-the-administration-interface-completed), the second part of 0.7.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)).

## Context

Requirement-Audit-03 asks for search, filtering, retention and export of the audit log, and Requirement-Privacy-02 for a retention per tenant of audit records, sessions and the record of decisions. Until now a tenant's [audit log](../architecture/contexts/audit.md) was read a page at a time from the first record, kept forever, verified only inside the database, and its chain head lived in the same database as the records, so a chain cut short or rewritten whole by someone who can write to the tables was not found.

Issue-166 names what to build: filters by actor, event type, target, client, address and time; the client and the address on every record whose event carries them; retention per tenant, the chain kept verifiable from an anchor recorded where it is cut; an export in NDJSON with the hashes that verify it offline; and the latest hash of each chain written regularly outside the database, to an address the operator names. Building it raised these questions:

- **Where the address comes from.** No event carries the address of the request that caused it, and every context makes its events' metadata itself, from the actor and the request's identifier, in some sixty places.
- **What a target and a client are**, for records of every context, when the audit context knows nothing about the others.
- **How a record gains fields without breaking the chains already written.** Every record's hash covers a fixed list of fields.
- **How records are removed.** A trigger refuses every change and removal of a record, whoever asks, and the application's roles have no right to remove one. [Decision 0110](0110-deleting-a-tenant.md), deleting a tenant, opens one path for a deleted tenant's records; retention needs another for a tenant that is still in use, and it must not let the application remove recent records.
- **What an export holds** so that it can be verified on another machine, and whether a search's filters apply to it.
- **Where the latest hashes go**, how often, and how they are checked.

## Decision

### The address and the client of a record

- **Every event made while the server answers a request carries the address the request came from**, the one the server resolved through its trusted proxies ([the client address](../api/api-spec.md#the-client-address)), as `address` in its metadata. The request's middleware puts the address in scope for the request's task, and `EventMetadata::new` of the kernel reads it, so no context changes. The scope is a small wrapper of the request's future in the kernel, written with the standard library, since the kernel takes no runtime. Events made by the worker, by `hodor-cli` or by an event handler carry no address. The outbox keeps it (`platform.outbox.address`), and the audit record takes it.
- **The client of a record is the event's own `client_id`** when the event carries one as text, and otherwise the actor's identifier when the actor is a client of OAuth. It is read from what the record already holds, so it needs nothing from the other contexts.
- **The targets of a record are the identifiers its details name**: the value of every field at the top of the details whose name ends in `_id` and whose value is text, such as `user_id`, `session_id` or `client_id`. A search by target finds every record that names an identifier, whatever the context called it.
- **The client and the targets are columns computed by PostgreSQL** from the details and the actor (generated columns), so they can never disagree with what the hash covers, and the records already written gain them without being changed.
- **The address is covered by the hash as an eleventh field, written only when the record has an address.** Every field is preceded by its length, so a record with an address and one without can never give the same bytes, and every record written before, which has none, hashes exactly as it did: every chain already written still verifies.

### Searching

- **`GET /audit-records` takes the grammar of lists of [Decision 0109](0109-the-conventions-of-the-administration-interface.md)**: `filter[actor]`, `filter[action]`, `filter[target]`, `filter[client]`, `filter[address]`, `filter[since]` and `filter[until]`, combined with "and"; `sort=sequence` or `sort=-sequence`; `limit` and `cursor`. An actor is written as the hash writes it, `user:<identifier>`, `client:<identifier>`, `system` or `anonymous`; an action is an event type, or the events of a context with `<context>.*`; an address is an address or a network, such as `203.0.113.0/24`; the times are RFC 3339. The audit log has no names, so it takes no `search`.
- **A search runs in the tenant's unit of work under row-level security**, so it never reaches another tenant's record. The indexes are the tenant and each of the actor, the action, the client, the address and the time, and an index of the targets.

### Retention

- **A tenant's retention is a policy of the tenant**, `retention`, read and set with `GET` and `PUT /retention` and `hodor-cli tenant retention`: the days audit records are kept, 30 to 3650 or forever, the default; and the days ended sessions are kept, 0 to 3650, or the installation's retention of `sessions`, the default. The record of decisions already has a retention of its own per tenant, 1 to 400 days ([the record of decisions](../architecture/contexts/authorization.md#the-tenants-settings)); it stays where it is. A record of audit is never kept less than 30 days: a shorter log hides what an investigation needs.
- **The cleanup of sessions reads the tenant's retention** when it has one, and the installation's otherwise, in the same query.
- **Audit records are cut only from the start of the chain, and only through one function**, `audit.cut_chain`, owned by the schema's owner. The application asks it to remove up to a number of records recorded before a moment; the function moves that moment back to the tenant's own retention, read from the tenant's settings in the database, refuses when the tenant keeps its records forever or for less than 30 days, removes the longest run of records from the first that were all recorded before it, and records an **anchor**: the sequence and hash of the last record it removed, in `audit.chain_anchor`. It names the cut in a setting of its own transaction, and the trigger lets through the removal of that tenant's records up to that sequence and nothing else; the application's roles still have no right to remove a record or an anchor. It is the same narrow kind of path as the purge of a deleted tenant (migration 0153 of [Decision 0110](0110-deleting-a-tenant.md)), beside it in the same trigger.
- **The cut is in the chain itself**: the audit context records `audit.chain_cut` with the anchor's sequence and hash and how many records were removed, which becomes the next record of the tenant's chain.
- **A chain is verified from its latest anchor**: the first record kept must follow the anchor, with the next sequence and the anchor's hash as its previous hash. A chain cut by retention verifies; a chain cut by anyone else, outside the function, does not.
- **The worker applies retention** as a job of the cleanup, `audit_records`, a batch per tenant and pass. Its retention is the tenant's, so `HODOR_CLEANUP_RETENTION_DAYS` does not name it.

### Exporting

- **An export is a run of the chain without gaps**, from a sequence to another, never a search: a search leaves records out, and a run with gaps cannot show that nothing was removed between two records. `GET /audit-records/export?from=<sequence>&to=<sequence>` and `hodor-cli audit export` answer NDJSON: a first line that names the tenant, its identifier, which every hash covers, and the sequence and hash the run starts after; one line per record, with every field its hash covers and its hash; and a last line with the number of records and the last sequence and hash, so a file cut short is found. One answer holds at most 100,000 records, and its last line says where the next part starts.
- **`hodor-cli audit verify --file <export>` verifies it without the database**: it recomputes every hash, checks that each record follows the one before it from the first line's start, and that the last line agrees.

### The hashes kept outside

- **The worker writes the latest hash of each tenant's chain outside the database**, every `HODOR_AUDIT_ANCHOR_INTERVAL_SECONDS` (one hour by default), to `HODOR_AUDIT_ANCHOR_URL`: a `file://` path, to which it adds one JSON line per tenant whose chain moved since its last write, or an `https://` address, to which it sends those lines in one `POST`. Plain HTTP is accepted only to this machine, for development. Without the setting, nothing is written and the worker says so once. A write that fails is tried again at the next interval with everything not yet written.
- **The operator keeps that file or that service where the database's users cannot write.** Hodor cannot enforce it; the threat model says what it protects only when it is kept so.
- **`hodor-cli audit verify --anchors <file>` checks a chain, in the database or in an export, against the hashes kept outside**: a record whose hash is not the one kept for its sequence means the chain was rewritten after the hash was written, and a chain that ends before a kept sequence means records were removed from its end. A kept hash of a record removed by retention is not checked, unless it is the anchor's.

## Consequences

- An administrator finds what one person, one client or one address did, or everything done to one user, without reading the whole log; a search never reaches another tenant.
- Records carry the address and the client wherever the event knew them; records written before this version keep none of the address, and their client and targets are found from what they hold.
- A tenant keeps its audit records as long as it chooses, from 30 days, and its ended sessions as long as it chooses; its chain still verifies after a cut, from an anchor that the cut itself recorded.
- An export can be handed to an auditor who has no access to Hodor and checked there.
- A chain cut short or rewritten whole is found, as long as the hashes kept outside are out of the reach of whoever rewrote it. Between two writes, by default an hour, the newest records are protected only by the database.
- Ambient state carries the address into events: a task the request spawns does not inherit it, and its events carry none. Every event of the request's own task does.
- `audit.refuse_change` holds both clauses: migration 0157 replaces 0153's version of it and keeps the purge's clause. A later change of the trigger keeps both.
