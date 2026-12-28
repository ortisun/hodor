# Keep break-glass accounts

A break-glass account is a person of your tenant kept for the day every other way in has failed: the identity provider is down, every administrator lost their security key, or the person who knew the password left. Its password and second factor are sealed away, and nobody uses it on an ordinary day. Hodor records every use of an account you mark as one, and the security posture reports it until you mark the account again ([break-glass accounts](../../architecture/admin-console.md#break-glass-accounts), [Decision 0117](../../decisions/0117-break-glass-accounts-and-support-grants.md)).

## Before you begin

- Two persons of the tenant that hold the `tenant_administrator` role, each with a password and a second factor that you can seal away, for instance written down and kept in two safes. A security key kept in the safe with the password is the strongest.
- The permission `users:write`, which the role `tenant_administrator` holds, for the console and the administration interface; or `hodor-cli` on a machine that reaches the tenant's database.
- In the console, marking and taking a mark away need a sign-in of the last five minutes.

## To mark an account

#### With the administration console

1. Under **Security**, choose **Break-glass accounts**, then **Mark a person**.
2. In **Person**, type the start of the person's name or address, and choose them in the list.
3. Type the **Reason** the tenant keeps the account, such as where its credentials are sealed.
4. Type the person's name to confirm, and choose **Mark account**.

The person's own page, under **Directory**, **Users**, offers the same with **Mark as break-glass account**.

#### With hodor-cli

```bash
hodor-cli user break-glass --tenant acme --user emergency-1@example.com \
  --reason "Sealed in the safe of the security office"
```

```text
break-glass 0193f1c2-7a4b-7c2d-9e1f-3b5a6c7d8e9f marked 2026-12-04T10:00:00Z
```

#### With the administration interface

```bash
curl -s -X PUT http://localhost:8080/tenants/acme/api/v1/administration/users/0193f1c2-7a4b-7c2d-9e1f-3b5a6c7d8e9f/break-glass \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"reason": "Sealed in the safe of the security office"}'
```

The answer is the mark, with `uses` at zero. A tenant marks at most ten persons; a service account or an agent cannot be marked.

## To see your break-glass accounts and their uses

In the console, **Security**, **Break-glass accounts** lists each with its reason, who marked it and when, and how many times it was used since, with the first and the last use. With `hodor-cli`:

```bash
hodor-cli user break-glass-accounts --tenant acme
```

```text
0193f1c2-7a4b-7c2d-9e1f-3b5a6c7d8e9f emergency-1@example.com uses 0 marked 2026-12-04T10:00:00Z
0193f1c3-1d2e-7f3a-8b4c-5d6e7f8a9b0c emergency-2@example.com uses 1 marked 2026-12-04T10:01:00Z last-used 2026-12-09T02:14:31Z
```

Through the administration interface, `GET /break-glass-accounts` answers the same, with the first and last use of each.

## What happens when one is used

Every sign-in of a marked account, wherever it starts, every step-up of it, and every token `hodor-cli admin bootstrap` issues for it is a use. Each:

- is recorded in the audit log as `identity.break_glass_account_used`, with how, `sign_in`, `step_up` or `access_token`, and the session, before the sign-in answers. If it cannot be recorded, the sign-in fails;
- adds one to the account's `uses`;
- makes the security posture report the account, with the check `break_glass_account_used`, of severity `high`:

```bash
curl -s http://localhost:8080/tenants/acme/api/v1/administration/posture/findings \
  -H "Authorization: Bearer <the token>"
```

Every use also raises the alert `break_glass_account_used`, by email to your security contacts and to the endpoints subscribed to `webhooks.alert_raised`: [receive security alerts](receive-security-alerts.md).

## To seal an account again after a use

1. Find out who used it and why, from the audit log: `GET /audit-records?filter[action]=identity.break_glass_account_used`.
2. Change its password, and its second factor if it was taken out of the safe, then seal them away again.
3. Mark it again: in the console, choose the account on **Break-glass accounts**, then **Mark again**, with the reason; or with the same command or `PUT` as above. Its `uses` goes back to zero, and the finding is gone from the next answer of the posture.

## To take the mark away

In the console, choose the account on **Break-glass accounts**, then **Take the mark away**, and type the person's name to confirm. With `hodor-cli`:

```bash
hodor-cli user break-glass --tenant acme --user emergency-1@example.com --remove
```

```text
break-glass 0193f1c2-7a4b-7c2d-9e1f-3b5a6c7d8e9f removed
```

Through the administration interface, `DELETE /users/{user_id}/break-glass`. From then on, the person's sign-ins are ordinary ones: nothing reports them. Taking the mark away is recorded as `identity.break_glass_account_unmarked`.

## Related

- [Break-glass accounts](../../architecture/admin-console.md#break-glass-accounts), in the console's specification
- [The administration interface](../../api/admin-api.md#break-glass-accounts), for every answer and refusal
- [The first administrator](../../api/admin-api.md#the-first-administrator), the operator's way back in when no account is left
- [Troubleshooting the console](troubleshooting.md)
