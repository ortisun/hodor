# Manage a person

Suspend a person who must not sign in for now, let them back in, change their name or username, or remove them for good. Removing and suspending end the person's sessions and tokens at once.

## Before you begin

- The permission `users:write`, which the role `tenant_administrator` holds.
- In the console, a sign-in of the last five minutes to suspend or remove a person: the console asks you to prove who you are again otherwise.
- Through the administration interface, the person's identifier, from `GET /users` ([listing users](../../api/admin-api.md#listing-users)), and a token of an administrator. To avoid overwriting another administrator's change, read the person first and send their `ETag` back in `If-Match` ([the conventions of the interface](../../api/admin-conventions.md#changing-what-someone-else-changed)); the console does this for you.

## To suspend a person

#### With the administration console

1. Under **Directory**, choose **Users**. Search by name, email or identifier and optionally select a status. Both filters apply to the users already loaded. Choose **Load more** to include the next page, then select the person.
2. Choose **Suspend**, type the reason, and type the person's address to confirm.
3. Choose **Suspend user**.

#### With the administration interface

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/users/0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a:suspend \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"reason": "on leave until March"}'
```

The answer is the person, with `"status": "suspended"` and the reason. Every session of theirs has ended, and every token issued to an application on their behalf stopped working: a refresh is refused, introspection says the token is not active, UserInfo refuses it.

## To let a person back in

#### With the administration console

1. On the person's page, choose **Reactivate**. It is offered for a suspended or deactivated person.
2. Choose **Reactivate user** in the dialog.

#### With the administration interface

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/users/0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a:reactivate \
  -H "Authorization: Bearer <the token>"
```

The answer is the person, `"status": "active"`. Reactivating works for a suspended person and for one a SCIM client deactivated. The person signs in again: nothing that the suspension ended comes back.

## To change a person's name, language or username

#### With the administration console

1. On the person's page, choose **Change**.
2. Change **Display name**, **Language**, a tag such as `pt-BR`, or **Username**. Leave a field empty to remove it.
3. Choose **Save**. When another administrator changed the person since you opened the page, the form says so; choose **Show the latest** and make your change again.

#### With the administration interface

```bash
curl -s -X PATCH http://localhost:8080/tenants/acme/api/v1/administration/users/0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -H 'If-Match: "q1ZfVb4pZ0n0b3X8Gk1R0c3rQm9oWJqk2yS7l1x4eHc"' \
  -d '{"display_name": "Ana Souza", "username": "ana.souza"}'
```

Only what you send changes; `null` removes the name, the language or the username. A new username replaces the old one at once, and the person signs in with it from then on. The email address has [its own task](change-an-email-address.md).

## To remove a person

#### With the administration console

1. On the person's page, choose **Remove**.
2. Read what is erased, type the person's address to confirm, and choose **Remove user**.

#### With the administration interface

```bash
curl -s -X DELETE http://localhost:8080/tenants/acme/api/v1/administration/users/0193f1c2-6c1e-7d4a-9a3b-1f2e3d4c5b6a \
  -H "Authorization: Bearer <the token>"
```

The answer is `204`. The person's address, username, name, claims and attributes are erased, they leave every group and organization, and their sessions and tokens end. Everything else Hodor keeps of them is erased too: their password and factors, sessions, agreements, linked identities, and the messages and links sent to them ([erasure](../../architecture/contexts/identity.md#erasure)). Only their identifier is kept, so that the audit log still reads. This is how you delete a person who asked to be forgotten: see [answer a request about a person's data](answer-a-request-about-a-persons-data.md).

> [!IMPORTANT]
> Removing cannot be undone. Suspend a person who may come back.

A service account or an agent is not removed here: delete it with `DELETE /service-accounts/{id}` or `DELETE /agents/{id}`, which also revokes its API keys.

## What changes

| Task | The audit log records, with you as the actor |
|---|---|
| Suspend | `identity.user_suspended`, `session.revoked` for each session, `oauth.grant_revoked` for each grant |
| Reactivate | `identity.user_reactivated`, or `identity.user_restored` for a deactivated person |
| Change | `identity.profile_changed`, `identity.identifier_added` and `identity.identifier_removed` |
| Remove | `identity.user_deactivated`, `identity.user_deleted`, the groups and organizations left, and what ended |
| Export a person's data | `identity.personal_data_exported` |

## Related

- [A user's life](../../api/admin-api.md#a-users-life) in the administration interface
- [Removing and suspending a person](../../architecture/contexts/identity.md#removing-and-suspending-a-person)
- [Troubleshooting](troubleshooting.md)
