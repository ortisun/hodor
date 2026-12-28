# Define roles and permissions

Declare what a resource server lets people do, as permissions, group those permissions into roles, and bind the resource server to the engine that answers for it. Do this before you give anyone a role, and again whenever your interface gains an action.

## Before you begin

- A resource server registered for one of the tenant's applications, and its identifier, from the application's page in the console or `GET /resource-servers` of [the administration interface](../../api/admin-api.md#roles-and-their-permissions). Its audience, such as `https://api.example.com`, names its permissions and roles; `hodor-cli` names a resource server by its audience.
- An administrator whose role holds `roles:write` for permissions and roles, and `bindings:write` for the binding. The role `tenant_administrator` holds both.
- For the administration interface, an access token of the administration interface. A change of a role or a binding sends `If-Match` with the tag of its read ([changing what someone else changed](../../api/admin-conventions.md#changing-what-someone-else-changed)).
- For `hodor-cli`, a machine that reaches the tenant's database, with `HODOR_DATABASE_URL` set.

The examples use the tenant `acme`, the resource server `0193f0b2-4c1d-7a8e-9f20-3b4c5d6e7f80` and its audience `https://api.example.com`.

## To declare a permission

A permission is written `resource:action`, such as `invoice:approve`: the kind of the resource, then the action. Declaring it again changes its description.

#### With the administration console

1. Under **Authorization**, choose **Roles and permissions**, then the resource server's audience.
2. Under **Permissions**, choose **Declare a permission**.
3. Type the **Permission**, such as `invoice:approve`, and its **Description**.
4. Choose **Declare**.

#### With hodor-cli

```bash
hodor-cli authorization permission declare --tenant acme \
  --namespace https://api.example.com --name invoice:approve \
  --description "Approve an invoice"
```

```text
declared https://api.example.com#invoice:approve
```

#### With the administration interface

```bash
curl -s -X PUT "http://localhost:8080/tenants/acme/api/v1/administration/resource-servers/0193f0b2-4c1d-7a8e-9f20-3b4c5d6e7f80/permissions/invoice:approve" \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"description": "Approve an invoice"}'
```

```json
{ "namespace": "https://api.example.com", "name": "invoice:approve", "description": "Approve an invoice" }
```

A permission takes no `If-Match`: declaring it again only describes it again.

## To remove a permission

Removing a permission removes it from every role that holds it and removes every entry of the access control list that names it. Whoever held it through a role or an entry is refused it from the next decision.

#### With the administration console

1. On the resource server's page, under **Permissions**, choose **Remove** beside the permission.
2. Type the permission, such as `invoice:approve`, where the dialog asks **Type invoice:approve to confirm**.
3. Choose **Remove the permission**.
4. If you signed in more than five minutes ago, the console asks you to **Prove who you are**; sign in again and the removal goes on.

#### With hodor-cli

```bash
hodor-cli authorization permission remove --tenant acme \
  --namespace https://api.example.com --name invoice:approve
```

```text
removed
```

The command prints `not declared` when there was no such permission.

#### With the administration interface

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X DELETE \
  "http://localhost:8080/tenants/acme/api/v1/administration/resource-servers/0193f0b2-4c1d-7a8e-9f20-3b4c5d6e7f80/permissions/invoice:approve" \
  -H "Authorization: Bearer <the token>"
```

```text
204
```

## To define or change a role

A role holds permissions of its own resource server, each optionally with a condition in [Common Expression Language](../../architecture/contexts/authorization.md#conditions), and may include other roles: a role of the same resource server makes a hierarchy, a role of another makes a composite role. Saving a role replaces it whole.

#### With the administration console

1. On the resource server's page, under **Roles**, choose **Define a role**, or **Change** beside a role that exists. The form reads the role when it opens.
2. Type the **Name**, such as `approver`. A role that exists keeps its name.
3. Type its **Description**.
4. Under **Permissions**, write one permission a line. To hold a permission only when a condition holds, follow it with `if` and the condition:

    ```text
    invoice:read
    invoice:approve if resource.attributes.amount <= 10000
    ```

5. Under **Included roles**, write one role a line, as `<audience>#<role>`, such as `https://api.example.com#reader`.
6. Choose **Save the role**.

Hodor checks every condition when the role is saved. If one does not compile or costs too much, the form stays open and names the permission and what is wrong.

#### With hodor-cli

```bash
hodor-cli authorization role define --tenant acme \
  --namespace https://api.example.com --name approver \
  --description "Approves invoices up to 10000" \
  --permission invoice:read --permission invoice:approve \
  --condition 'invoice:approve=resource.attributes.amount <= 10000' \
  --include 'https://api.example.com#reader'
```

```text
defined https://api.example.com#approver
```

A condition is written `<permission>=<expression>`, for a permission the role holds.

#### With the administration interface

Read the role first, if it exists, and keep its `ETag`:

```bash
curl -s -i "http://localhost:8080/tenants/acme/api/v1/administration/resource-servers/0193f0b2-4c1d-7a8e-9f20-3b4c5d6e7f80/roles/approver" \
  -H "Authorization: Bearer <the token>"
```

```text
HTTP/1.1 200 OK
etag: "k7Qw2mZ9pL0xR4tV8yB1cN6dF3gH5jS2aE0uI9oP7qW"
...
```

Then send the whole role with that tag:

```bash
curl -s -X PUT "http://localhost:8080/tenants/acme/api/v1/administration/resource-servers/0193f0b2-4c1d-7a8e-9f20-3b4c5d6e7f80/roles/approver" \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -H 'If-Match: "k7Qw2mZ9pL0xR4tV8yB1cN6dF3gH5jS2aE0uI9oP7qW"' \
  -d '{
        "description": "Approves invoices up to 10000",
        "permissions": [
          { "name": "invoice:read" },
          { "name": "invoice:approve", "condition": "resource.attributes.amount <= 10000" }
        ],
        "includes": [{ "namespace": "https://api.example.com", "name": "reader" }]
      }'
```

```json
{
  "namespace": "https://api.example.com",
  "name": "approver",
  "description": "Approves invoices up to 10000",
  "permissions": [
    { "name": "invoice:read" },
    { "name": "invoice:approve", "condition": "resource.attributes.amount <= 10000" }
  ],
  "includes": [{ "namespace": "https://api.example.com", "name": "reader" }]
}
```

| Refused with | When |
|---|---|
| `authorization.permission_not_declared` | The role holds a permission its resource server does not declare |
| `authorization.condition_invalid`, `authorization.condition_too_costly` | A condition does not compile, or is too costly; the detail names the permission |
| `authorization.role_cycle` | An included role leads back to this one |
| `request.precondition_failed` (`412`) | Someone changed the role since you read it. Read it again, and decide again |

> [!NOTE]
> When the console gets `412`, the form stays open and says that someone changed the role since it was opened. **Show the latest** shows the role as it is now. The console never sends your change again by itself.

## To remove a role

Removing a role takes it away from everyone who holds it. A role that another role includes cannot be removed: remove it from that role first.

#### With the administration console

1. On the resource server's page, under **Roles**, choose **Remove** beside the role.
2. Type the role's name, such as `approver`, where the dialog asks **Type approver to confirm**.
3. Choose **Remove the role**, and sign in again if the console asks you to **Prove who you are**.

#### With hodor-cli

```bash
hodor-cli authorization role remove --tenant acme --role 'https://api.example.com#approver'
```

```text
removed
```

#### With the administration interface

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X DELETE \
  "http://localhost:8080/tenants/acme/api/v1/administration/resource-servers/0193f0b2-4c1d-7a8e-9f20-3b4c5d6e7f80/roles/approver" \
  -H "Authorization: Bearer <the token>" \
  -H 'If-Match: "k7Qw2mZ9pL0xR4tV8yB1cN6dF3gH5jS2aE0uI9oP7qW"'
```

```text
204
```

A role another role includes answers `409` with `authorization.role_in_use`.

## To bind a resource server to an engine

A resource server without a binding is denied everything. The binding names the engine that answers for it, the **native** engine, which decides from roles and access control lists, or **Open Policy Agent**, which decides from [the tenant's policy](draft-and-test-a-policy.md), and what happens when the engine fails.

| Setting | Means |
|---|---|
| Engine | `native` or `open_policy_agent` |
| Time limit | How long the engine may take, 1 to 5000 milliseconds, 200 by default |
| Sensitive | No action may ever be allowed when the engine fails |
| Trust asserted attributes | The engine receives what the calling application says about the subject |
| Actions that fail open | Actions allowed when the engine fails, at most 50; none when the resource server is sensitive |

#### With the administration console

1. On the resource server's page, under **Engine**, choose **Bind to an engine**, or **Change** when it is bound. The form reads the binding when it opens.
2. Choose the **Engine**: **Native** or **Open Policy Agent**.
3. Type the **Time limit, in milliseconds**.
4. Select **Sensitive** if no action may ever be allowed when the engine fails.
5. Select **Trust asserted attributes** only if the engine should read what the calling application says about the subject.
6. Under **Actions that fail open**, write one action a line, such as `read`. The form warns that each is allowed while the engine fails, and that each such decision is recorded.
7. Choose **Save the binding**.

#### With hodor-cli

```bash
hodor-cli authorization bind --tenant acme --namespace https://api.example.com \
  --engine native --time-limit-milliseconds 200 --fail-open read
```

```text
bound https://api.example.com to native
```

The engine is `native` or `open-policy-agent`. Repeat `--fail-open` for each action; add `--sensitive` or `--trust-asserted` to set them. `hodor-cli authorization bindings --tenant acme` prints every binding.

#### With the administration interface

Read the binding, if there is one, and send its tag back:

```bash
curl -s -i "http://localhost:8080/tenants/acme/api/v1/administration/resource-servers/0193f0b2-4c1d-7a8e-9f20-3b4c5d6e7f80/binding" \
  -H "Authorization: Bearer <the token>"
```

```bash
curl -s -X PUT "http://localhost:8080/tenants/acme/api/v1/administration/resource-servers/0193f0b2-4c1d-7a8e-9f20-3b4c5d6e7f80/binding" \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -H 'If-Match: "<the tag read>"' \
  -d '{"engine": "native", "time_limit_milliseconds": 200, "sensitive": false,
       "fail_open_actions": ["read"], "trust_asserted": false}'
```

```json
{
  "engine": "native",
  "time_limit_milliseconds": 200,
  "sensitive": false,
  "fail_open_actions": ["read"],
  "trust_asserted": false
}
```

An unknown engine answers `422` with `authorization.unknown_engine`.

> [!WARNING]
> An action that fails open is allowed for everyone while the engine fails. Keep it to actions whose wrongful allow costs little, such as reading public documents, and never set it on a resource server that holds money or personal data: mark that one **Sensitive**.

## To remove a binding

Without a binding, the resource server is denied everything, with the reason `no_engine_bound`, from the next decision.

#### With the administration console

1. On the resource server's page, under **Engine**, choose **Remove the binding**.
2. Type the resource server's audience, such as `https://api.example.com`, where the dialog asks **Type https://api.example.com to confirm**.
3. Choose **Remove the binding**, and sign in again if the console asks you to **Prove who you are**.

#### With hodor-cli

```bash
hodor-cli authorization unbind --tenant acme --namespace https://api.example.com
```

```text
unbound
```

#### With the administration interface

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X DELETE \
  "http://localhost:8080/tenants/acme/api/v1/administration/resource-servers/0193f0b2-4c1d-7a8e-9f20-3b4c5d6e7f80/binding" \
  -H "Authorization: Bearer <the token>" \
  -H 'If-Match: "<the tag read>"'
```

```text
204
```

## What changes

Every change counts from the next decision, on every instance of Hodor. The audit log records it with you as the actor:

| Task | Event |
|---|---|
| Declare or describe a permission | `authorization.permission_declared` |
| Remove a permission | `authorization.permission_removed` |
| Define or change a role | `authorization.role_defined` |
| Remove a role | `authorization.role_removed` |
| Bind or change a binding | `authorization.engine_bound` |
| Remove a binding | `authorization.engine_unbound` |

## Related

- [Give a role](give-a-role.md)
- [Native role-based access control](../../architecture/contexts/authorization.md#native-role-based-access-control): roles, conditions and how the native engine decides
- [Bindings](../../architecture/contexts/authorization.md#bindings)
- [Roles and their permissions in the administration interface](../../api/admin-api.md#roles-and-their-permissions)
