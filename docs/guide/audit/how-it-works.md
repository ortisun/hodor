# How the audit log works

A record is written for every event, chained to the record before it, kept until the tenant's retention removes it from the start of the chain, and checked against hashes kept outside the database. This page follows a record through its life and defines the words the other pages use.

## A record is written

1. A part of Hodor changes something, such as suspending a person, and stores an event about it in the same transaction.
2. `hodor-worker` takes the event and appends a **record** to the tenant's chain: its **sequence**, the next number after the last record; the **action**, the event's type; the **actor**, who caused it; the **client**, when the event was about a client or a client acted; the **address** the request came from, when a request caused it; the **details**, what the event carried; and the **hash** of all of it together with the hash of the record before.

The record appears shortly after the change, normally well under a second. Events never carry a password, a token, a link or an email address, so records never do either.

## The chain shows tampering

Each record's hash covers the record and the hash of the record before it. Change one record, and its hash no longer matches; remove one, and the sequence has a gap. **Verifying** recomputes every hash in order and names the first record that does not fit.

![The chain of audit records: record 1 has a previous hash of zeros; record 2 has the hash of record 1 as its previous hash; record 3 has the hash of record 2](../../images/diagrams/audit-hash-chain.svg)

## Old records are removed from the start

A tenant that sets a **retention** of audit records, from 30 days, has its oldest records removed by the worker once they are older than it. Records are only ever removed from the start of the chain, in one run, and the worker keeps the sequence and hash of the last one it removed: the **anchor**. The first record kept follows the anchor, so the chain still verifies from there.

![A tenant's chain after retention removed records 1 to 99: the anchor keeps sequence 99 and the hash of record 99, record 100 has that hash as its previous hash, and record 101 follows record 100](../../images/diagrams/audit-chain-anchor.svg)

The cut is itself recorded, as `audit.chain_cut`, in the tenant's chain.

## Hashes leave the database

A chain cut short, or rewritten whole with new hashes by someone who can write to the database, would still verify on its own. So the worker regularly writes the latest hash of every chain outside the database, to a file or a service the operator names: the **hashes kept outside**. `hodor-cli audit verify --anchors` compares a chain, or an export, with them.

![How the latest hash of each chain leaves the database and is checked: inside Hodor, the audit log, hodor-worker and hodor-server; outside the database, the hashes kept outside, an export and hodor-cli audit verify](../../images/diagrams/audit-kept-hashes.svg)

1. `hodor-worker` reads the end of every tenant's chain.
2. It writes the latest hash of each outside the database.
3. An administrator exports a part of the log.
4. `hodor-cli audit verify --file` checks the export without the database.
5. With `--anchors`, it also checks it against the hashes kept outside.

## Related

- [The audit context](../../architecture/contexts/audit.md)
- [Search the audit log](search-the-audit-log.md)
- [Export and verify the audit log](export-and-verify-the-audit-log.md)
