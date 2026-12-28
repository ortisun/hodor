# Export and verify the audit log

Write a part of the tenant's audit log to a file, and check it on any machine, without access to Hodor. Export when an auditor asks for the log, or before the tenant's retention removes records you want to keep.

## Before you begin

- For the console, the permission `audit:read` and a sign-in of the last five minutes: the console asks you to prove who you are again otherwise. For the administration interface, an access token with the permission `audit:read`. For `hodor-cli audit export`, `HODOR_DATABASE_URL`, as for the other commands.
- `hodor-cli` on the machine that verifies. Verifying a file needs no database and no network.
- To check against the hashes kept outside, the file the worker writes them to, `HODOR_AUDIT_ANCHOR_URL` ([the hashes kept outside](../../operations/deployment.md#the-hashes-of-the-audit-log-kept-outside)), or a copy of it.

## To export the audit log

An export is a run of the chain without gaps, given by the sequences it starts and ends at. It takes no filter: a search leaves records out, and a run with gaps could not show that nothing was removed.

#### With the administration console

1. Under **Audit**, choose **Audit records**. The card **The chain** shows its head, the last sequence and its hash, and the anchor of the last cut.
2. Choose **Export**. Give **From sequence** and **To sequence**, or leave them empty for the whole chain.
3. Type the tenant's slug to confirm, and choose **Export records**. The browser saves the file the server names, such as `audit-acme-1-500.ndjson`.

When the run is longer than 100,000 records, the screen says where the next part starts: export again from there.

#### With the administration interface

```bash
curl -s "http://localhost:8080/tenants/acme/api/v1/administration/audit-records/export?from=1&to=500" \
  -H "Authorization: Bearer <the token>" -o acme-audit.ndjson
```

Leave out `from` to start at the first record kept, and `to` to end at the last. One answer holds at most 100,000 records; when the run is longer, the last line's `next` is where to start the next part.

#### With hodor-cli

```bash
hodor-cli audit export --tenant acme --from 1 --to 500 > acme-audit.ndjson
```

## To verify an export

```bash
hodor-cli audit verify --file acme-audit.ndjson
```

```
intact: 500 records, 1 to 500
```

With the hashes kept outside:

```bash
hodor-cli audit verify --file acme-audit.ndjson --anchors audit-anchors.ndjson
```

```
intact: 500 records, 1 to 500; 3 hashes kept outside agree
```

A changed, removed or inserted record, or a file cut short, makes the command say where and why, and exit with a non-zero status:

```
the audit export of acme is broken at record 217: its contents do not match its hash: it was changed; 216 records before it are in order
```

## To verify the log in the database

```bash
hodor-cli audit verify --tenant acme --anchors audit-anchors.ndjson
```

This checks the whole chain from its anchor, and finds a chain cut short or rewritten whole when its hashes differ from those kept outside.

## What changes

The export is recorded in the tenant's audit log as `audit.exported`: who exported, the first and last sequence of the run, and how many records it holds, never what they say. The next export holds that record. Nothing else changes. The export is a file of personal data, as the log is: keep it as carefully.

## Related

- [Exporting](../../architecture/contexts/audit.md#exporting): every line of the format
- [Verifying](../../architecture/contexts/audit.md#verifying): every break and what it means
- [Troubleshooting](troubleshooting.md)
