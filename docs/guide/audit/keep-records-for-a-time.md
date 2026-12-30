# Keep records for a time

Choose how long the tenant keeps its audit records and its ended sessions. By default audit records are kept forever, and ended sessions as long as the installation keeps them, seven days unless the operator changed it. Set a retention when the tenant's privacy policy says how long it keeps personal data.

## Before you begin

- An administrator with the permission `audit:write`, which the role `tenant_administrator` holds, or `hodor-cli` with `HODOR_DATABASE_URL`. In the console, a sign-in of the last five minutes.
- If the records you are about to remove matter, [export them](export-and-verify-the-audit-log.md) first. Removed records cannot be brought back.

## To set the retention

#### With the administration console

1. Under **Settings**, choose **Tenant settings**.
2. On the card **Retention**, choose **Change**.
3. Set **Keep audit records**, forever or a number of days from 30 to 3650, and **Keep ended sessions**, as the installation keeps them or a number of days from 0 to 3650.
4. Type the tenant's slug to confirm, and choose **Save retention**.

#### With hodor-cli

```bash
hodor-cli tenant retention --slug acme --audit-records 365 --sessions 30
```

```
acme retention audit-records 365 sessions 30
```

`--audit-records forever` and `--sessions installation` go back to the defaults. Without either option the command prints the policy in force.

#### With the administration interface

```bash
curl -s -X PUT http://localhost:8080/tenants/acme/api/v1/administration/retention \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"audit_records_days": 365, "sessions_days": 30}'
```

```json
{ "audit_records_days": 365, "sessions_days": 30 }
```

| Setting | Allowed | Default |
|---|---|---|
| `audit_records_days` | 30 to 3650, or `null` for forever | `null` |
| `sessions_days` | 0 to 3650, or `null` for the installation's | `null` |

The record of decisions keeps its own retention, 1 to 400 days, in [its settings](../../api/admin-api.md#the-record-of-decisions).

## What changes

- The change is recorded as `tenant.settings_changed`.
- At its next pass, a minute later by default, the worker removes the oldest audit records past the retention, from the start of the chain, a batch at a time, and records `audit.chain_cut` with the anchor of the cut. `GET /audit-chain` shows the anchor.
- The chain still verifies: `hodor-cli audit verify --tenant acme` starts from the anchor.
- Ended sessions older than the retention are removed by the cleanup of `sessions`.

## Related

- [The retention policy](../../architecture/contexts/tenant.md#retention-policy)
- [Retention and the anchor](../../architecture/contexts/audit.md#retention-and-the-anchor)
- [Cleanup](../../operations/deployment.md#cleanup)
