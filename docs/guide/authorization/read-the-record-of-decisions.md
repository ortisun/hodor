# Read the record of decisions

Find the decisions Hodor made for your applications: who asked to do what to which resource, whether it was allowed, why, and which engine and policy decided. Read the record when someone was refused and should not have been, or allowed and should not have been, and set what the record keeps and for how long.

## Before you begin

- An administrator whose role holds `decisions:read`, which `tenant_administrator` and `tenant_auditor` hold, to read; and `decision-log:write`, which `tenant_administrator` holds, to change the settings.
- For the administration interface, an access token of the administration interface. A change of the settings sends `If-Match` with the tag of their read ([changing what someone else changed](../../api/admin-conventions.md#changing-what-someone-else-changed)).
- For `hodor-cli`, a machine that reaches the tenant's database, with `HODOR_DATABASE_URL` set.

## To search the record

Records are listed newest first, a page at a time. Every filter is optional.

| Filter | Keeps |
|---|---|
| Effect | `allow`, `deny` or `indeterminate` |
| Resource server | Decisions about one resource server |
| Subject | Decisions about one user or one client |
| From and until | Decisions made from the first time, included, to the second, excluded |

#### With the administration console

1. Under **Authorization**, choose **Decisions**.
2. Choose the **Effect**: **All**, **Allowed**, **Denied** or **Indeterminate**.
3. Choose the **Resource server**, or leave **All**.
4. To find one subject's decisions, choose the **Subject kind**, **User** or **Client**, and type the **Subject identifier**.
5. Type **From** and **Until** to keep a span of time.
6. Choose **Filter**. Each record shows **When**, **Effect**, **Reason** and what was **Asked**. Choose **Load more** for the next page.

#### With hodor-cli

```bash
hodor-cli authorization decisions --tenant acme --effect deny \
  --subject user:0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a \
  --since 2026-11-28T00:00:00Z --until 2026-11-29T00:00:00Z
```

```text
2026-11-28T10:52:19.204117Z 0193f2a0-8e1b-7c4d-9a2f-5b6c7d8e9f01 deny no_matching_role user:0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a approve invoice/42 https://api.example.com
```

Each line is the time, the decision, the effect, the reason, the subject, the action, the resource and the resource server. `--namespace` keeps one resource server; `--limit` sets the page, 50 by default and at most 200; the last line, `next <cursor>`, goes to `--cursor` for the next page.

#### With the administration interface

```bash
curl -s -G http://localhost:8080/tenants/acme/api/v1/administration/decisions \
  -H "Authorization: Bearer <the token>" \
  --data-urlencode "effect=deny" \
  --data-urlencode "subject_kind=user" \
  --data-urlencode "subject_id=0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a" \
  --data-urlencode "from=2026-11-28T00:00:00Z" \
  --data-urlencode "to=2026-11-29T00:00:00Z" \
  --data-urlencode "limit=50"
```

```json
{
  "items": [
    {
      "decision_id": "0193f2a0-8e1b-7c4d-9a2f-5b6c7d8e9f01",
      "namespace": "https://api.example.com",
      "subject": { "kind": "user", "id": "0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a" },
      "action": "approve",
      "resource": { "type": "invoice", "id": "42" },
      "effect": "deny",
      "reason": "no_matching_role",
      "engine": "native",
      "policy_version": "17",
      "decided_at": "2026-11-28T10:52:19.204117Z",
      "duration_microseconds": 388,
      "input": { "subject": { "attributes": { "status": "active" } }, "resource": { "attributes": { "amount": 25000 } } },
      "masked": ["subject.attributes.email"]
    }
  ]
}
```

`namespace` keeps one resource server. When the answer has a `next_cursor`, send the same query with `cursor` set to it for the next page.

## To read one record whole

#### With the administration console

On the **Decisions** screen, choose **View decision** beside a record. The panel shows the **Decision**, the **Resource server**, the **Subject**, the **Action**, the **Resource**, the **Effect** and **Reason**, the **Engine** and **Policy version**, when it was **Decided** and its **Duration**, the **Input** the engine was given, and the **Masked** paths, which name what was erased, never what it held.

#### With hodor-cli

The command prints one line a record and no input; read the input with the administration interface.

#### With the administration interface

Each item of `GET /decisions` is the whole record, input included.

> [!TIP]
> A deny with `no_matching_role` means no role or entry gave the permission: [give a role](give-a-role.md) or [grant an entry](grant-access-to-one-resource.md). An `indeterminate` with `condition_failed` means a condition of a role could not run, often because it reads an attribute the request lacks: guard it with `has(...)`.

## To change what the record keeps

| Setting | Values | Default |
|---|---|---|
| Mode | `full`: every decision. `sampled`: every refusal and indeterminate decision, and a share of the allows. `deny_only`: refusals and indeterminate decisions. `off`: nothing | `full` |
| Share of allows kept | 1 to 99 percent, with `sampled` only | none |
| Masks | Up to 32 paths erased from the input before a record is stored: `subject.attributes.<name>`, `asserted.<name>`, `resource.attributes.<name>` or `context.attributes.<name>`, with `*` alone as the last segment for every member | none |
| Retention | 1 to 400 days | 30 days |

The identifiers of the subject and the resource are never masked: records are found by them. A person's custom attribute is never recorded, whatever the masks say.

#### With the administration console

1. On the **Decisions** screen, choose **Change the settings**. The form reads the settings when it opens.
2. Choose the **Mode**: **Every decision**, **Every refusal and a share of the allows**, **Refusals only** or **Off**.
3. With **Every refusal and a share of the allows**, type the **Share of allows kept, in percent**.
4. Under **Masks**, write one path a line, such as `subject.attributes.email`.
5. Type the **Days kept**.
6. Choose **Save the settings**.
7. Type the tenant's slug, such as `acme`, where the dialog asks **Type acme to confirm**, and confirm with **Save the settings**.
8. If you signed in more than five minutes ago, the console asks you to **Prove who you are**; sign in again and the settings are saved.

#### With hodor-cli

```bash
hodor-cli authorization decision-log set --tenant acme --mode sampled \
  --allow-sample-percent 10 --mask subject.attributes.email \
  --mask 'resource.attributes.*' --retention-days 90
```

```text
mode sampled
allow_sample_percent 10
mask subject.attributes.email
mask resource.attributes.*
retention_days 90
```

`hodor-cli authorization decision-log show --tenant acme` prints the settings in force.

#### With the administration interface

Read the settings and keep their `ETag`:

```bash
curl -s -i http://localhost:8080/tenants/acme/api/v1/administration/decision-log \
  -H "Authorization: Bearer <the token>"
```

Then replace them all, with that tag:

```bash
curl -s -X PUT http://localhost:8080/tenants/acme/api/v1/administration/decision-log \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -H 'If-Match: "<the tag read>"' \
  -d '{"mode": "sampled", "allow_sample_percent": 10,
       "masks": ["subject.attributes.email", "resource.attributes.*"],
       "retention_days": 90}'
```

```json
{
  "mode": "sampled",
  "allow_sample_percent": 10,
  "masks": ["subject.attributes.email", "resource.attributes.*"],
  "retention_days": 90
}
```

A share outside 1 to 99, a share without `sampled`, more than 32 masks, a path the record does not accept or a retention outside 1 to 400 days answers `422` with `authorization.decision_log_invalid`.

> [!IMPORTANT]
> A shorter retention deletes the records past it on the worker's next pass, and `off` keeps nothing from then on. Neither can be undone: read what an open investigation needs before you change them.

## What changes

Reading changes nothing, and never shows a record of another tenant. New settings apply to decisions made after them; the audit log records `authorization.decision_log_changed` with the mode, the share, the number of masks and the retention, never the paths, and you as the actor.

## Related

- [The record of decisions](../../architecture/contexts/authorization.md#the-record-of-decisions): what a record holds, the settings and storage
- [The record of decisions in the administration interface](../../api/admin-api.md#the-record-of-decisions)
- [Search the audit log](../audit/search-the-audit-log.md): what administrators changed, rather than what applications asked
