# Grant access to one resource

Let a user, a client or a group do what one permission says to one resource, such as reading the document `d-42`, without giving them a role over every document. Use an entry of an access control list when your application shares single resources, and a [role](give-a-role.md) when a principal should act on every resource of a kind.

## Before you begin

- A resource server bound to the native engine: an engine of Open Policy Agent never reads entries.
- The permission, [declared](define-roles-and-permissions.md#to-declare-a-permission) on the resource server, such as `document:read`. Its first half is the kind of the resource.
- The resource's identifier, as your application names it in a request, of 1 to 255 characters.
- The principal's identifier: a user's, a client's or a group's. A service account and an agent are users.
- An administrator whose role holds `access-entries:write`, which `tenant_administrator` holds, or `access-entries:read` only to list.
- For the administration interface, an access token of the administration interface. A `POST` takes an `Idempotency-Key` ([repeating a request safely](../../api/admin-conventions.md#repeating-a-request-safely)).
- For `hodor-cli`, a machine that reaches the tenant's database, with `HODOR_DATABASE_URL` set.

The examples let the group `0193f2a0-5b3c-7e1d-8a4f-2c6d8e0f1a3b` read the document `d-42` of `https://api.example.com`.

## To grant an entry

An entry only allows. It has no scope, no start and no end: it holds until it is removed. Granting the same principal the same permission on the same resource again answers the entry that exists and changes nothing.

#### With the administration console

1. Under **Authorization**, choose **Roles and permissions**, then the resource server's audience.
2. Under **Access control list**, choose **Grant access**.
3. Choose the **Permission** among those the resource server declares, such as `document:read`.
4. Type the **Resource identifier**, such as `d-42`.
5. Choose the **Kind** of principal, **User**, **Client** or **Group**, and type its **Identifier**.
6. Choose **Grant access**.

#### With hodor-cli

```bash
hodor-cli authorization access-entry grant --tenant acme \
  --namespace https://api.example.com --permission document:read \
  --resource d-42 --group 0193f2a0-5b3c-7e1d-8a4f-2c6d8e0f1a3b
```

```text
granted 0193f3a1-7c2d-7e4f-8a1b-3c5d7e9f1a2b
```

#### With the administration interface

```bash
curl -s -X POST \
  "http://localhost:8080/tenants/acme/api/v1/administration/resource-servers/0193f0b2-4c1d-7a8e-9f20-3b4c5d6e7f80/access-entries" \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -H "Idempotency-Key: $(uuidgen)" \
  -d '{"permission": "document:read", "resource_id": "d-42",
       "principal": {"kind": "group", "id": "0193f2a0-5b3c-7e1d-8a4f-2c6d8e0f1a3b"}}'
```

```json
{
  "id": "0193f3a1-7c2d-7e4f-8a1b-3c5d7e9f1a2b",
  "namespace": "https://api.example.com",
  "permission": "document:read",
  "resource_kind": "document",
  "resource_id": "d-42",
  "principal": { "kind": "group", "id": "0193f2a0-5b3c-7e1d-8a4f-2c6d8e0f1a3b" },
  "granted_at": "2026-11-28T10:20:03Z"
}
```

The answer is `201` for a new entry and `200` for the one that already existed.

| Refused with | When |
|---|---|
| `authorization.permission_not_declared` | The resource server does not declare the permission |
| `authorization.resource_invalid` | The resource identifier is empty, longer than 255 characters or holds a control character |
| `identity.user_not_found`, `oauth.client_not_found`, `identity.group_not_found` | The principal is not of the tenant |

## To list the entries

#### With the administration console

1. On the resource server's page, go to **Access control list**. Entries are listed oldest first, a page at a time, each with its **Permission**, **Resource** and **Principal**.
2. To narrow the list, type a **Resource identifier**, or choose a principal's **Kind** and type its **Identifier**, then choose **Filter**.
3. Choose **Load more** for the next page.

#### With hodor-cli

```bash
hodor-cli authorization access-entry list --tenant acme \
  --namespace https://api.example.com --resource d-42
```

```text
0193f3a1-7c2d-7e4f-8a1b-3c5d7e9f1a2b	document:read	d-42	group:0193f2a0-5b3c-7e1d-8a4f-2c6d8e0f1a3b
```

`--resource-kind`, and one of `--user`, `--client` or `--group`, narrow it further.

#### With the administration interface

```bash
curl -s -G \
  "http://localhost:8080/tenants/acme/api/v1/administration/resource-servers/0193f0b2-4c1d-7a8e-9f20-3b4c5d6e7f80/access-entries" \
  -H "Authorization: Bearer <the token>" \
  --data-urlencode "resource_id=d-42" \
  --data-urlencode "limit=50"
```

```json
{
  "items": [
    {
      "id": "0193f3a1-7c2d-7e4f-8a1b-3c5d7e9f1a2b",
      "namespace": "https://api.example.com",
      "permission": "document:read",
      "resource_kind": "document",
      "resource_id": "d-42",
      "principal": { "kind": "group", "id": "0193f2a0-5b3c-7e1d-8a4f-2c6d8e0f1a3b" },
      "granted_at": "2026-11-28T10:20:03Z"
    }
  ],
  "next_cursor": null
}
```

The query may also hold `resource_kind`, and `principal_kind` with `principal_id`. To read the next page, send the same query with `cursor` set to `next_cursor`.

## To remove an entry

#### With the administration console

1. In the resource server's **Access control list**, choose **Remove** beside the entry.
2. The dialog names the permission, the resource and the principal. Choose **Remove the entry**.

#### With hodor-cli

```bash
hodor-cli authorization access-entry remove --tenant acme --id 0193f3a1-7c2d-7e4f-8a1b-3c5d7e9f1a2b
```

```text
removed
```

The command prints `no such entry` when there was none.

#### With the administration interface

Read the entry, keep its `ETag`, and send it back:

```bash
curl -s -i http://localhost:8080/tenants/acme/api/v1/administration/access-entries/0193f3a1-7c2d-7e4f-8a1b-3c5d7e9f1a2b \
  -H "Authorization: Bearer <the token>"
```

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X DELETE \
  http://localhost:8080/tenants/acme/api/v1/administration/access-entries/0193f3a1-7c2d-7e4f-8a1b-3c5d7e9f1a2b \
  -H "Authorization: Bearer <the token>" \
  -H 'If-Match: "<the tag read>"'
```

```text
204
```

## What changes

A new entry allows, and a removed one stops allowing, from the next decision that names the resource, on every instance of Hodor. A request that names no resource is decided by roles alone. The audit log records `authorization.access_entry_granted` or `authorization.access_entry_removed`, with the permission, the resource and the principal, and you as the actor. Removing the permission removes every entry that names it.

## Related

- [Access control lists](../../architecture/contexts/authorization.md#access-control-lists): how entries decide
- [Give a role](give-a-role.md)
- [Access control lists in the administration interface](../../api/admin-api.md#access-control-lists)
- [Decision 0035: access control lists](../../decisions/0035-access-control-lists.md)
