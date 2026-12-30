# Grant support access

The people who run your installation, the administrators of its system tenant, read nothing of your tenant on their own. When they need to, to help with a person who cannot sign in for instance, they ask you for a **support grant**: a reason, the permissions they need, which only ever read, and how long. You approve it or deny it, end it whenever you choose, and find every read they made in your audit log ([support grants](../../architecture/admin-console.md#support-grants), [Decision 0117](../../decisions/0117-break-glass-accounts-and-support-grants.md)).

![How a platform administrator reads tenant acme through a support grant: asked from the system tenant, approved by acme's administrator, each read at acme's interface recorded in acme's audit log, then ended by acme's administrator](../../images/diagrams/support-grant.svg)

1. A platform administrator asks for a grant from the system tenant.
2. The grant is written in your tenant, and the asking recorded in your audit log.
3. You approve it.
4. The platform administrator reads at your tenant's administration interface, naming the grant.
5. Hodor records the read in your audit log, then answers.
6. You end the grant, or its time runs out.

## Before you begin

- To answer and end grants, a token whose role holds `support-grants:write` in your tenant, such as `tenant_administrator`; to see them, `support-grants:read`, which `tenant_auditor` holds too.
- To ask for and read through a grant, a person of the system tenant who holds `support-grants:write` there, and their access token of the system tenant ([the first administrator](../../api/admin-api.md#the-first-administrator) of the system tenant is made with `hodor-cli admin bootstrap --tenant system`).
- In the console, approving needs a sign-in of the last five minutes: the console asks you to prove who you are again otherwise.

## To ask for a grant, as a platform administrator

```bash
curl -s -X POST http://localhost:8080/tenants/system/api/v1/administration/tenants/acme/support-grants \
  -H "Authorization: Bearer <your token of the system tenant>" -H 'Content-Type: application/json' \
  -d '{"reason": "Ticket 4512: ana@example.com cannot sign in since Tuesday", "scope": ["users:read", "audit:read"], "minutes": 60}'
```

The answer is the grant, in the state `requested`, with its `id`. The scope holds permissions that only read, those of the `tenant_auditor` role but `tenants:read` and `support-grants:read`; the minutes are from 15 to 480, counted from the approval. Tell the tenant's administrators the grant's identifier: they see it waiting, and it expires after 24 hours without an answer. `GET /tenants/system/api/v1/administration/tenants/acme/support-grants/{grant_id}` says when it is approved.

## To answer a grant, as the tenant's administrator

#### With the administration console

1. Under **Security**, choose **Support grants**. A grant that waits for your answer is at the top.
2. Choose the grant. Read who asks, the reason, each permission, and the minutes it would last once approved.
3. Choose **Approve**, type your tenant's slug to confirm, and choose **Approve grant**; or choose **Deny**, then **Deny grant**.

The grant's state and when it ends show in the table.

#### With the administration interface

List the grants asked of your tenant, newest first:

```bash
curl -s http://localhost:8080/tenants/acme/api/v1/administration/support-grants \
  -H "Authorization: Bearer <the token>"
```

Read who asked, `requested_by`, why, `reason`, which permissions, `scope`, and for how long, `minutes`. Then approve it as asked:

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/support-grants/<grant id>:approve \
  -H "Authorization: Bearer <the token>"
```

or deny it, with `:deny`. An approved grant is `active` from now for its minutes; its `expires_at` says until when.

## To read through a grant, as a platform administrator

Ask the tenant's own administration interface, at its address, with your token of the system tenant and the grant's identifier:

```bash
curl -s http://localhost:8080/tenants/acme/api/v1/administration/users?search=ana \
  -H "Authorization: Bearer <your token of the system tenant>" \
  -H "Hodor-Support-Grant: <grant id>"
```

The answer is what the tenant's own administrator would see. Only you, who asked, may use the grant, only for a `GET` whose permission it holds, and never to export the audit log. A request it does not allow is `403`: `admin.support_grant_not_in_force` when the grant is not in force here, `admin.forbidden` when it does not hold the permission. Each read is recorded in the tenant's audit log as `tenant.support_grant_used`, with the path read, before it is answered.

When you are done, end the grant yourself:

```bash
curl -s -X POST http://localhost:8080/tenants/system/api/v1/administration/tenants/acme/support-grants/<grant id>:withdraw \
  -H "Authorization: Bearer <your token of the system tenant>"
```

## To end a grant, as the tenant's administrator

#### With the administration console

On **Support grants**, choose the grant, then **End**, and **End grant** in the dialog.

#### With the administration interface

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/support-grants/<grant id>:end \
  -H "Authorization: Bearer <the token>"
```

The next read through it is refused. An operator of the installation can do the same without any token, as Hodor itself:

```bash
hodor-cli tenant end-support-grant --slug acme --grant <grant id>
```

```text
0193f3a0-5b6c-7d8e-9f0a-1b2c3d4e5f6a ended
```

`hodor-cli tenant support-grants --slug acme` lists the tenant's grants with their states.

## To see what was read

Every grant tells its whole story in your audit log: `tenant.support_grant_requested`, `tenant.support_grant_approved` or `tenant.support_grant_denied`, one `tenant.support_grant_used` per read with its path, and `tenant.support_grant_ended`. Filter them by the grant:

```bash
curl -s "http://localhost:8080/tenants/acme/api/v1/administration/audit-records?filter[target]=<grant id>" \
  -H "Authorization: Bearer <the token>"
```

Their actor is the platform administrator, by their identifier in the system tenant; `tenant.support_grant_requested` carries their address.

## Related

- [Support grants](../../architecture/admin-console.md#support-grants), in the console's specification
- [The administration interface](../../api/admin-api.md#support-grants), for every answer and refusal
- [Search the audit log](../audit/search-the-audit-log.md)
- [Troubleshooting the console](troubleshooting.md)
