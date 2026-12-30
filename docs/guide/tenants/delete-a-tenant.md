# Delete a tenant

Deleting a tenant removes everything it holds: its people, applications, sessions, keys, secrets and audit log. It happens in two steps: you schedule the deletion, the tenant stops serving at once, and after a grace period the worker purges it and writes a signed report of what it removed.

## Before you begin

- The tenant is active or suspended. The system tenant can never be deleted.
- To use `hodor-cli`: `HODOR_DATABASE_URL`, as for every tenant command ([local setup](../../development/local-setup.md#hodor-cli)).
- To use the administration interface: an access token of an administrator of the **system tenant**, who holds `tenants:write` to delete and `tenants:read` to read the report ([the first administrator](../../api/admin-api.md#the-first-administrator) of the system tenant is made with `hodor-cli admin bootstrap --tenant system`).
- A worker running with `HODOR_SECRET_KEYS`: the worker purges, and signs the report with the system tenant's key ([the worker](../../operations/deployment.md#the-worker)).
- If the tenant's audit records must be kept, export them before the deletion date. The purge removes them for good.

## To schedule the deletion

#### With hodor-cli

```bash
hodor-cli tenant delete --slug acme --grace-days 30
```

```text
acme pending_deletion 2027-01-02T09:30:00Z
```

`--grace-days`, from 1 to 3650, is the time before the purge; it is 30 when left out.

#### With the administration interface

```bash
curl -X DELETE "https://id.example.com/tenants/system/api/v1/administration/tenants/acme?grace_days=30" \
  -H "Authorization: Bearer $SYSTEM_ADMINISTRATOR_TOKEN"
```

```json
{
  "tenant_id": "0193b2c4-8c1e-7d2a-9f4e-2b6a1c3d5e7f",
  "slug": "acme",
  "status": "pending_deletion",
  "deletion_date": "2027-01-02T09:30:00Z"
}
```

From now on every request to `https://id.example.com/tenants/acme` is refused with `403` and `tenant.suspended`: nobody signs in, no token is issued, no application is answered.

## To cancel the deletion

Before the deletion date:

```bash
hodor-cli tenant cancel-deletion --slug acme
```

```text
acme suspended
```

The tenant is suspended, not active: reactivate it with `hodor-cli tenant reactivate --slug acme` once you have decided to.

## What the purge does

![How a deleted tenant is purged: hodor-worker marks the tenant's directory row deleted, opens the purge's record in the system tenant, removes the rows of every tenant table of the deleted tenant, signs the report with the system tenant's signing key and records it in the system tenant's audit log; the platform administrators read the purge's record](../../images/diagrams/tenant-purge.svg)

1. After the deletion date, the worker marks the tenant Deleted. Its address now answers `404`, as if it had never existed.
2. It opens the purge's record in the system tenant, and records `tenant.deleted` in the system tenant's audit log.
3. It removes the tenant's rows from every tenant table, one table at a time.
4. When nothing of the tenant is left, it signs the report with the system tenant's key.
5. It stores the report and records `tenant.purged` in the system tenant's audit log.
6. You read the report.

A purge that stops, because the worker was stopped or the database went away, goes on where it was at the worker's next pass. [Deletion and the purge](../../architecture/contexts/tenant.md#deletion-and-the-purge) gives every rule.

## To read the report

#### With hodor-cli

```bash
hodor-cli tenant purge-report --slug acme
```

It prints the report, then checks its signature with the system tenant's key that signed it:

```text
{"tenant_id":"0193b2c4-…","slug":"acme","deletion_requested_by":{"kind":"system"},"deleted_at":"2027-01-02T09:31:12Z", … ,"rows":61872, … }
signature verified with key 0193c1d2-…
```

#### With the administration interface

```bash
curl "https://id.example.com/tenants/system/api/v1/administration/tenants/acme/purge-report" \
  -H "Authorization: Bearer $SYSTEM_ADMINISTRATOR_TOKEN"
```

The answer holds the report and `signed_report`, a JSON Web Signature you can check yourself with the system tenant's key set, `https://id.example.com/tenants/system/.well-known/jwks.json` ([tenants](../../api/admin-api.md#tenants)).

Until the purge has finished, both answer `tenant.purge_report_not_found`.

> [!IMPORTANT]
> If the tenant's signing keys were made in OpenBao, the report lists them under `keys_held_elsewhere`. Hodor cannot delete a key there: delete each one in OpenBao ([when a tenant is deleted](../../operations/keys-in-openbao.md#when-a-tenant-is-deleted)).

## What changes

- The tenant's address answers `404`, and its slug can never be given to another tenant.
- Nothing of the tenant is left in the database but its row in the directory, which says it was deleted. The database's backups still hold it until they expire.
- The system tenant's audit log holds `tenant.deleted` and `tenant.purged`, with the tenant's identifier and slug.

## Related

- [Deletion and the purge](../../architecture/contexts/tenant.md#deletion-and-the-purge), the rules
- [Decision 0110](../../decisions/0110-deleting-a-tenant.md), why it works this way
- [The administration interface: tenants](../../api/admin-api.md#tenants)
