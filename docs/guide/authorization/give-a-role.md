# Give a role

Give a role to a user, a client or a group, so that they may do what the role allows, for the whole tenant, one application or one organization, and optionally only between two times. Take it away when they should no longer hold it.

## Before you begin

- The role, [defined](define-roles-and-permissions.md#to-define-or-change-a-role) on a resource server, and the resource server bound to the native engine.
- The principal's identifier: a user's, a client's or a group's. A service account and an agent are users. A role given to a group is held by everyone in the group, directly or through another group, for as long as they are in it.
- An administrator whose role holds `roles:write`, which `tenant_administrator` holds.
- For the administration interface, an access token of the administration interface. A `POST` takes an `Idempotency-Key` ([repeating a request safely](../../api/admin-conventions.md#repeating-a-request-safely)).
- For `hodor-cli`, a machine that reaches the tenant's database, with `HODOR_DATABASE_URL` set.

The examples give the role `approver` of `https://api.example.com` to the user `0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a` for the application `0193f0aa-1d2e-7f3a-9b4c-5d6e7f8a9b0c`, in December.

## To give a role

| Scope | Applies to |
|---|---|
| The whole tenant | Every request about the role's resource server |
| One application | Only requests made for that application |
| One organization | Only requests made in that organization, and only while the user is a member of it |

Giving the same role to the same principal with the same scope again replaces its start and end.

#### With the administration console

1. Under **Authorization**, choose **Roles and permissions**, then **Give a role**. On the page of a user, a client or a group, choose **Give a role** under **Roles** instead: the principal is filled in.
2. Choose the **Kind**: **User**, **Client** or **Group**, and type the **Identifier**.
3. Choose the **Role** among the tenant's roles, each shown with its resource server.
4. Under **Where**, choose **The whole tenant**, **One application** and then the **Application**, or **One organization** and then type the **Organization identifier**.
5. To limit when the role counts, type **From** and **Until**. Leave them empty for always.
6. Read what the form says: whoever holds the role may do what it allows from the next decision.
7. Choose **Give the role**.
8. Type the role's name, such as `approver`, where the dialog asks **Type approver to confirm**, and confirm with **Give the role**.
9. If you signed in more than five minutes ago, the console asks you to **Prove who you are**; sign in again and the role is given.

> [!IMPORTANT]
> A role of the resource server `hodor:admin`, such as `tenant_administrator`, makes whoever holds it an administrator of the tenant. The form says so when you choose one. Built-in roles are given by [the bootstrap command](../../api/admin-api.md#the-first-administrator), not by this form.

#### With hodor-cli

```bash
hodor-cli authorization assign --tenant acme \
  --user 0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a \
  --role 'https://api.example.com#approver' \
  --application 0193f0aa-1d2e-7f3a-9b4c-5d6e7f8a9b0c \
  --from 2026-12-01T00:00:00Z --until 2027-01-01T00:00:00Z
```

```text
assigned https://api.example.com#approver to user:0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a
```

Name the principal with one of `--user`, `--client` or `--group`, and the scope with `--application` or `--organization`, or neither for the whole tenant.

#### With the administration interface

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/role-assignments \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -H "Idempotency-Key: $(uuidgen)" \
  -d '{
        "principal": { "kind": "user", "id": "0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a" },
        "role": { "namespace": "https://api.example.com", "name": "approver" },
        "application_id": "0193f0aa-1d2e-7f3a-9b4c-5d6e7f8a9b0c",
        "valid_from": "2026-12-01T00:00:00Z",
        "valid_until": "2027-01-01T00:00:00Z"
      }'
```

```json
{
  "principal": { "kind": "user", "id": "0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a" },
  "role": { "namespace": "https://api.example.com", "name": "approver" },
  "application_id": "0193f0aa-1d2e-7f3a-9b4c-5d6e7f8a9b0c",
  "valid_from": "2026-12-01T00:00:00Z",
  "valid_until": "2027-01-01T00:00:00Z",
  "assigned_at": "2026-11-28T10:14:52Z"
}
```

`principal.kind` is `user`, `client` or `group`. Send `organization_id` in place of `application_id` for an organization, and neither for the whole tenant.

| Refused with | When |
|---|---|
| `authorization.role_not_found` | No such role |
| `authorization.scope_invalid` | Both an application and an organization |
| `identity.user_not_found`, `oauth.client_not_found`, `identity.group_not_found` | The principal is not of the tenant |

## To see the roles someone holds

#### With the administration console

Open the page of the user, the client or the group. **Roles** lists each role they hold, **Where** it applies, and **Until** when.

#### With the administration interface

```bash
curl -s http://localhost:8080/tenants/acme/api/v1/administration/users/0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a/role-assignments \
  -H "Authorization: Bearer <the token>"
```

`/clients/{client_id}/role-assignments` and `/groups/{group_id}/role-assignments` answer the same for a client and a group. A role held through a group shows on the group's page, not on the user's.

## To take a role away

#### With the administration console

1. On the page of the user, the client or the group, under **Roles**, choose **Take the role away** beside the role.
2. Type the role's name, such as `approver`, where the dialog asks **Type approver to confirm**.
3. Choose **Take the role away**, and sign in again if the console asks you to **Prove who you are**.

#### With hodor-cli

```bash
hodor-cli authorization revoke --tenant acme \
  --user 0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a \
  --role 'https://api.example.com#approver' \
  --application 0193f0aa-1d2e-7f3a-9b4c-5d6e7f8a9b0c
```

```text
revoked
```

Name the scope the role was given for. The command prints `not held` when the principal did not hold it there.

#### With the administration interface

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST \
  "http://localhost:8080/tenants/acme/api/v1/administration/role-assignments:revoke" \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -H "Idempotency-Key: $(uuidgen)" \
  -d '{
        "principal": { "kind": "user", "id": "0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a" },
        "role": { "namespace": "https://api.example.com", "name": "approver" },
        "application_id": "0193f0aa-1d2e-7f3a-9b4c-5d6e7f8a9b0c"
      }'
```

```text
204
```

A role that was not held there answers `404` with `authorization.assignment_not_found`.

## What changes

The principal may do what the role allows from the next decision, on every instance of Hodor, and is refused it from the next decision once it is taken away. The audit log records `authorization.principal_role_assigned` or `authorization.principal_role_revoked`, with the principal, the role and the scope, and you as the actor.

## Related

- [Define roles and permissions](define-roles-and-permissions.md)
- [Assignments](../../architecture/contexts/authorization.md#assignments): scopes, starts and ends
- [Grant access to one resource](grant-access-to-one-resource.md), when a role is too wide
- [Roles and their permissions in the administration interface](../../api/admin-api.md#roles-and-their-permissions)
