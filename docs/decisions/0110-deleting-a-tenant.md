# Decision 0110: A deleted tenant is purged by the worker, table by table from the catalog, with its audit log; the system tenant keeps a signed report and the tombstone, and the slug is never given again

Status: Proposed. It builds Issue-167 of [Milestone 21](../product/epics.md#milestone-21-the-administration-interface-completed), the second part of 0.7.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)).

## Context

Requirement-Tenancy-01 asks that tenants can be deleted, and that deletion be asynchronous and verifiable. Until now a tenant could be scheduled for deletion and the deletion cancelled, but nothing ever removed its data: [the tenant context](../architecture/contexts/tenant.md#lifecycle) said the purge "does not exist yet", and Threat-Tenancy-10, data that remains after deletion, had a mitigation on paper only.

The epics ask for a purge job that removes every row of the tenant from every tenant table, its key versions, its sealed secrets and the last row of its deleted users; that can be resumed after a crash; that writes a report of what was removed, signed by the installation's key and readable by the platform's administrators; and that never deletes the system tenant. Building it raised six questions:

- **How the purge knows the tables.** More than a hundred tenant tables exist, and every milestone adds some. A list kept by hand would be forgotten the day a table is added.
- **What happens to the tenant's audit log.** Its records are tenant rows like any other, but they are append-only: the application's roles may not delete them and a trigger refuses it. [The audit context](../architecture/contexts/audit.md#append-only) foresaw that "removing a tenant's records when the tenant is deleted" would be done "by the owner of the schema, deliberately". Retention per tenant, with an anchor where a chain is cut, is Issue-166's, and nothing yet says how long a deleted tenant's records are kept.
- **Who may remove rows a tenant can no longer use.** Some tables refuse deletion to the application role on purpose: key versions, the sealing state, intermediates, policy bundles, the history of consents.
- **What "the installation's key" is.** The one key of the installation today signs Open Policy Agent's bundles, and only `hodor-cli` holds its private part; the worker, which purges, does not.
- **Where the report lives, and who reads it.** The tenant's rows are gone after the purge, so the report cannot be one of them.
- **What becomes of the slug.** Addresses and issuer names are built from it.

## Decision

### The purge is driven by the catalog

- **The tables come from PostgreSQL's catalog, not from a list.** The purge takes every table that carries the `tenant_isolation` policy and a `tenant_id` column, which is exactly what [the schema rules](../architecture/multi-tenancy.md#validation) require of every table that is not on the short platform list. A table added tomorrow is purged without a change to the purge.
- **A test holds the two together.** It compares the tables the purge would visit with the tables the schema rules check, and fails when one is missing. Another test adds a tenant table of its own, puts a row in it and sees the purge remove it.
- **Children before parents.** The purge orders the tables by their foreign keys, so a table is emptied only after every table that refers to it. A test fails if the foreign keys between tenant tables ever form a cycle other than a table referring to itself.
- **One table at a time, one transaction for each.** Each transaction removes every row of the tenant from one table and adds the count to the purge's record. A purge that stops, for any reason, loses nothing: what is removed is counted, and what is counted is removed. The next pass of the worker goes on from where it was.
- **A purge ends with a pass that removes nothing.** An event still waiting in the tenant's outbox can become an audit record while the purge runs; the purge passes over the tables again until a whole pass finds no row of the tenant, at most three passes each time the worker runs.

### What may remove a tenant's rows

- **One function, owned by the schema's owner, removes the rows of one table**, `platform.purge_tenant_rows`. The application role may call it, and nothing else may remove rows that the role may not. The function refuses unless all of these hold:
  1. it is called inside the system tenant;
  2. the tenant it purges is `deleted` in the directory, and is not the system tenant;
  3. the table it is given carries the `tenant_isolation` policy and a `tenant_id` column.
- **The tenant is marked deleted only by the purge job**, after its deletion date, by the rule the tenant's lifecycle already had. No route and no command marks a tenant deleted.

### The audit log goes with the tenant

- **A deleted tenant's audit records are removed with every other row.** Requirement-Tenancy-01 and the epics ask for every row of every tenant table, and the records of a tenant tell what happened to its people: keeping them would keep personal data that the deletion promised to remove. Retention per tenant (Issue-166) keeps records of a tenant that exists; deletion ends it.
- **The audit trigger lets the purge function through, and nothing else.** The function names the tenant it purges in a setting of its own transaction, and the trigger accepts a delete of a record of that tenant only. The application's roles still have no right to delete a record, so the setting means nothing to them. `TRUNCATE` is still refused.
- **The end of the chain is kept.** The purge's record keeps the sequence and the hash of the tenant's last audit record when the purge began, and the report carries them. Whoever exported the tenant's records before the deletion (Issue-166) can show that the export ends where the chain ended.
- **The system tenant's log keeps the tombstone.** `tenant.deleted` is recorded in the system tenant's audit log when the purge begins, and `tenant.purged` when it ends, both with the tenant's identifier and slug, so the platform's own chain shows when each tenant went and who asked.
- **Who asked is kept.** Scheduling a deletion records its actor on the tenant, `deletion_requested_by`, and the purge copies it into its record, its report and `tenant.deleted`. The tenant's own record of the request goes with its log.
- **To keep a tenant's records longer, export them before the deletion date.** The grace period, 30 days unless the caller gives another, is the time to do it.

### The report

- **The report is a JSON document signed as a JSON Web Signature** (RFC 7515) in compact form, with the system tenant's ES256 key: `alg` `ES256`, `kid` the key version, `typ` `hodor-tenant-purge-report`. The system tenant's keys are the installation's own: the worker holds them as it holds every tenant's, they rotate on the same schedule, and a version is never removed, so a report signed years ago still names a key that can check it.
- **It says what was removed**: the tenant's identifier and slug, who asked, when it was marked deleted, when the purge began and ended, every tenant table with the rows removed from it (zero included, so the report shows that each table was visited), the total, the end of the audit chain, and the names of the tenant's keys held in OpenBao.
- **It lives in the system tenant**, in `tenant.purge`, a tenant table whose rows belong to the system tenant, one per purged tenant. The application role may not delete a row of it.
- **The platform's administrators read it**: the administrators of the system tenant, through `GET /tenants/{slug}/purge-report` of the administration interface, routed only in the system tenant, and through `hodor-cli tenant purge-report`, which checks the signature with the key version the report names and says whether it holds.

### Keys and secrets

- **Key versions and sealed secrets are rows, and go with the rest.** A version of the local provider holds its key wrapped under the root keys, so removing the row destroys the key; a secret sealed under the tenant's data keys cannot be opened once the data keys' rows are gone.
- **Keys in OpenBao are named, not destroyed.** Hodor's policy in OpenBao refuses deleting a key, on purpose ([keys in OpenBao](../operations/keys-in-openbao.md)). The report lists the names of the tenant's keys there, signing keys and the key of its certificate authority, for the operator to delete.
- **Backups still hold the tenant until they expire.** The purge removes the tenant from the database, not from its backups; how long a backup is kept is the operator's choice, and the [deployment page](../operations/deployment.md#backup-and-disaster-recovery) says so.

### The system tenant and the slug

- **The system tenant cannot be scheduled for deletion**: `tenant.system_tenant_protected`. The purge and the function refuse it too.
- **A deleted tenant's slug is never given again.** The directory keeps its row, with the status `deleted`, after every other row is gone: that row is the record that the tenant existed. A new tenant with the same slug is refused with `tenant.slug_taken`. Relying parties that trusted `https://host/tenants/acme` as an issuer must never trust a tenant made later under the same address.

## Consequences

- A deleted tenant leaves nothing of its own in the database but its directory row; the catalog check, which counts the tenant's rows in every tenant table, finds none after the purge.
- A tenant table added later is purged without a change, and a table that escaped the catalog breaks a test, not the promise.
- The application role can remove rows it otherwise may not, through one function, only of a tenant marked deleted, and only from inside the system tenant. [The threat model](../security/threat-model.md#multi-tenancy) lists what this opens.
- A deleted tenant's audit records are gone for good; the report and the system tenant's log keep that it existed, who asked, and where its chain ended. An operator who must keep records longer exports them within the grace period.
- The worker purges only with `HODOR_SECRET_KEYS`, since it signs the report; without it, tenants past their deletion date wait.
- A table is emptied of one tenant in one transaction. A tenant with millions of rows in one table, audit records most likely, makes one long transaction of that table; it locks only that tenant's rows.

## Alternatives considered

- **A list of tables in the code, in purge order.** Clear to read. Set aside: it is the list that is forgotten. The catalog is what the schema rules already trust.
- **`ON DELETE CASCADE` from every table to `tenant.tenant`.** One delete would purge everything. Set aside: every table would need a foreign key to the tenant, the counts of the report would be lost, and the purge could not be resumed in parts.
- **Keeping the deleted tenant's audit records, as a retention of their own.** Shows everything that happened until the end. Set aside: it keeps the personal data the deletion removes, and Requirement-Tenancy-01 asks for every row. The end of the chain and an export made beforehand give the proof without the data.
- **Disabling the audit trigger for the purge**, as the audit context foresaw. Set aside: disabling a trigger needs the table's owner and holds a lock on the whole table; a trigger that recognises the purge keeps every other tenant's records refused while one is purged.
- **Signing the report with the installation's key for bundles.** Set aside: only `hodor-cli` holds it, and the purge runs in the worker.
- **A platform table for the reports**, outside row-level security. Set aside: the system tenant is where the platform's administrators already are, and a tenant table keeps the schema rules whole.
- **Freeing the slug after the purge.** Lets a name be used again. Set aside: an issuer that comes back under a new owner is what Threat-Tenancy-12 is about.
