# The audit log

The audit log records security and administrative events in a tenant. Each record names the actor, action, target, client, address and time, with event-specific details. Records are hash-chained so that alteration, removal, insertion or reordering can be detected.

This guide is for tenant administrators, auditors, incident responders and platform operators.

![The worker anchors the current audit-chain hash outside the database, while exports can be verified independently](../../images/diagrams/audit-kept-hashes.svg)

The integrity model has two layers.

1. Every record carries the previous record's hash, which detects a change inside an exported or stored chain.
2. The worker can keep the current chain head outside PostgreSQL, which helps detect truncation or a replacement of the complete database history.

## Start an investigation

1. Define the time window and the user, client, action, target or address you are investigating.
2. [Search the audit log](search-the-audit-log.md) with the narrowest filters available.
3. Open the full records and preserve their sequence numbers and hashes.
4. [Export the relevant continuous range](export-and-verify-the-audit-log.md).
5. Verify the export on a separate machine and compare it with the externally kept chain head when available.
6. Preserve the export, verification output and incident notes according to your evidence policy.

Searches and exports do not change the audit records. Access to them is itself authorized and relevant administrative activity is recorded.

## Task guides

- [How the audit log works](how-it-works.md)
- [Search the audit log](search-the-audit-log.md)
- [Export and verify the audit log](export-and-verify-the-audit-log.md)
- [Keep records for a time](keep-records-for-a-time.md)
- [Stream the audit log](stream-the-audit-log.md)
- [Troubleshooting](troubleshooting.md)

## Features of the audit log

**Transactional event capture**
:   Domain changes and their events commit together. The worker turns each event into one audit record through the outbox, with retry-safe handling.

**Per-tenant chain**
:   Each tenant has its own monotonically ordered sequence and hash chain. One tenant cannot read another tenant's records.

**Focused search**
:   Administrators can filter by actor, event type, target, client, address and time, and can order records from newest or oldest.

**Portable export**
:   An NDJSON export carries the record data and hashes. `hodor-cli audit verify --file` can verify it without database access.

**Retention with a verifiable cut**
:   A tenant chooses how long records remain. Removing the oldest eligible records leaves an anchor so the retained chain still verifies from its new beginning.

**External streams**
:   Records can be delivered in order as syslog over TLS or signed JSON lines over HTTPS. A failed destination resumes from its last confirmed place.

**External chain heads**
:   The worker can periodically write the latest hash outside the database. Operators should protect that destination separately from PostgreSQL.

## Retention and evidence

Set retention from legal, privacy, contractual and incident-response requirements. Longer retention increases investigative history and data exposure. Shorter retention reduces available evidence.

Before lowering retention, confirm whether an export, external stream or legal hold is required. The cleanup worker removes eligible records after the configured period. A later increase cannot recover records already removed.

The audit chain proves consistency of the records it covers. It does not make a compromised runtime trustworthy by itself. Independent storage of chain heads and streamed records strengthens the evidence.

## Operational checklist

- Restrict `audit:read` and export access to the people who need it.
- Synchronize system time on Hodor, PostgreSQL and external receivers.
- Configure external chain-head storage in a separate trust boundary.
- Alert when the audit worker, anchor destination or stream remains unhealthy.
- Test verification and receiver recovery before an incident.
- Protect exports as sensitive data. They may contain identifiers, addresses and administrative details.
- Keep a documented retention decision per tenant.
- Verify the database chain and representative exports on a schedule.

## Common uses

- Reconstruct an administrator's actions during an incident.
- Find sign-ins or token activity from an address or client.
- Give an auditor a bounded export that can be checked offline.
- Forward records to a security information and event management system.
- Demonstrate that retained records still form the chain Hodor produced.

## Related

- [Audit context](../../architecture/contexts/audit.md)
- [Audit log in the administration interface](../../api/admin-api.md#the-audit-log)
- [Deployment controls for external chain heads](../../operations/deployment.md#the-hashes-of-the-audit-log-kept-outside)
- [Threat model](../../security/threat-model.md)
