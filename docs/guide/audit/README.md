# The audit log

The audit log is the record of everything that happens in a tenant: who signed in, who changed what, which client asked, from which address, and when. Hodor writes it for every event of every part of the tenant, chains its records with SHA-256 so that a changed or removed record is found, and lets the tenant's administrators search it, keep it for the time they choose and export it for an auditor who has no access to Hodor. This guide is for the administrators of a tenant, the auditors who read the log, and the operators who protect it.

![How the latest hash of each chain leaves the database and is checked: inside Hodor, the audit log, hodor-worker and hodor-server; outside the database, the hashes kept outside, an export and hodor-cli audit verify](../../images/diagrams/audit-kept-hashes.svg)

1. `hodor-worker` reads the end of every tenant's chain.
2. It writes the latest hash of each outside the database, where the operator chose.
3. An administrator exports a part of the tenant's log from the administration interface.
4. `hodor-cli audit verify` checks the export on any machine, without the database.
5. It also checks the export, or the log in the database, against the hashes written outside, which shows a log cut short or rewritten whole.

**Topics**

- [How the audit log works](how-it-works.md)
- [Search the audit log](search-the-audit-log.md)
- [Export and verify the audit log](export-and-verify-the-audit-log.md)
- [Keep records for a time](keep-records-for-a-time.md)
- [Stream the audit log](stream-the-audit-log.md)
- [Troubleshooting](troubleshooting.md)

This guide has no page of concepts, getting started, security, quotas or monitoring of its own yet: the terms are defined in [how it works](how-it-works.md), the limits and the threats in [the audit context](../../architecture/contexts/audit.md) and [the threat model](../../security/threat-model.md#general-stride), and the worker's metrics in [the hashes kept outside](../../operations/deployment.md#the-hashes-of-the-audit-log-kept-outside).

## Features of the audit log

**Every event, recorded once**
:   Every change and every sign-in of every part of Hodor becomes one record, in the transaction that delivers its event: never lost, never twice. [How a record comes to exist](../../architecture/contexts/audit.md#how-a-record-comes-to-exist)

**Tampering shows**
:   Each record carries the hash of the one before it, so a changed, removed, inserted or reordered record breaks the chain. [The chain](../../architecture/contexts/audit.md#the-chain)

**Search**
:   By actor, event type, target, client, address and time, a page at a time, never reaching another tenant. [Search the audit log](search-the-audit-log.md)

**Export that verifies anywhere**
:   A part of the log as NDJSON, with every hash, checked with `hodor-cli audit verify --file` on a machine with no access to Hodor. [Export and verify](export-and-verify-the-audit-log.md)

**Kept for the tenant's time**
:   The tenant chooses how long its records and its ended sessions are kept; the log still verifies after its oldest records are removed. [Keep records for a time](keep-records-for-a-time.md)

**Streamed to a security event management system**
:   Every record, as it is written and in order, as syslog over TLS or JSON lines over HTTPS; a receiver that fails gets everything it missed when it recovers. [Stream the audit log](stream-the-audit-log.md)

**Hashes kept outside the database**
:   The worker writes the latest hash of every chain to a file or a service the operator names, so a log cut short or rewritten whole is found. [Hashes kept outside](../../architecture/contexts/audit.md#hashes-kept-outside)

## Common uses

- Find everything one administrator did last week, or everything done to one person.
- See which addresses a client's tokens were asked from.
- Hand an auditor a month of the log, and let them check it on their own machine.
- Keep a year of records and remove the rest, as the tenant's privacy policy says.

## How to start

1. Get an administrator's access token or sign in to the console, as the [quick-start](../../operations/quick-start.md) shows.
2. [Search the audit log](search-the-audit-log.md) for what you did.
3. [Export a part of it and verify it](export-and-verify-the-audit-log.md).

## Related

- [The audit context](../../architecture/contexts/audit.md): what a record is, the chain, retention and the export, exactly
- [The administration interface](../../api/admin-api.md#the-audit-log)
- [Decision 0112](../../decisions/0112-the-audit-log-searched-kept-and-exported.md)
