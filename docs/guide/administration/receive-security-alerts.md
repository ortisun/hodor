# Receive security alerts

Hodor raises an alert when someone gives an administrator role, revokes a key, publishes a policy, uses a break-glass account, or when a check of the security posture starts failing. Each alert goes by email to your tenant's security contacts and to the webhook endpoints you subscribed to alerts, once per event ([alerts](../../architecture/contexts/webhooks.md#alerts), [Decision 0121](../../decisions/0121-alerts-and-audit-streams.md)).

## Before you begin

- An address your security team reads, such as a shared mailbox. The worker must have a mail server, `HODOR_SMTP_URL`.
- The permission `webhooks:write`, which the role `tenant_administrator` holds, for the console and the administration interface; or `hodor-cli` on a machine that reaches the tenant's database.
- In the console, changing the alerts needs a sign-in of the last five minutes.

## To name your security contacts

#### With the administration console

1. Under **Audit**, choose **Security alerts**. The screen shows your contacts and each alert, with its severity and whether it is on.
2. Choose **Change**.
3. In **Security contacts**, type one address a line, at most ten.
4. Leave on the alerts you want, and turn off the others.
5. Type the tenant's slug to confirm, and choose **Save alerts**.

#### With hodor-cli

```bash
hodor-cli webhook set-alerts --tenant acme --contact security@acme.example --contact oncall@acme.example
```

```text
contact security@acme.example
contact oncall@acme.example
administrator_role_given high on
key_revoked high on
policy_published medium on
break_glass_account_used high on
posture_worsened medium on
```

#### With the administration interface

```bash
curl -s -X PUT http://localhost:8080/tenants/acme/api/v1/administration/alerts \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"security_contacts": ["security@acme.example"], "turned_off": []}'
```

A tenant names at most ten contacts. Every alert is on unless you turn it off: add `--off policy_published`, or name it in `turned_off`, for a tenant whose policies change every day.

## To receive alerts by webhook

Subscribe an endpoint to `webhooks.alert_raised`:

```bash
hodor-cli webhook add --tenant acme --url https://hooks.acme.example/alerts --event webhooks.alert_raised
```

Each alert arrives signed, as every webhook does, with the alert, its severity, the event that raised it, and that event's data. A receiver that recognizes repeats by `webhook-id` sees each alert once.

## To see the alerts already raised

Every alert is in the audit log, as `webhooks.alert_raised`:

```bash
curl -s -G http://localhost:8080/tenants/acme/api/v1/administration/audit-records \
  -H "Authorization: Bearer <the token>" \
  --data-urlencode "filter[action]=webhooks.alert_raised"
```

`data.source.event_id` names the record of what raised it.

## What each alert asks of you

| Alert | Look at |
|---|---|
| `administrator_role_given` | Who gave the role, to whom, and whether they should hold it: the record names both |
| `key_revoked` | Why the key was revoked; clients that cached it fetch the key set again |
| `policy_published` | Which version was published and by whom, with `hodor-cli policy status` |
| `break_glass_account_used` | Who used it, then [seal it again](keep-break-glass-accounts.md#to-seal-an-account-again-after-a-use) |
| `posture_worsened` | Which checks now fail: [read the security posture](read-the-security-posture.md) |

## Related

- [Alerts](../../architecture/contexts/webhooks.md#alerts), every rule
- [The administration interface](../../api/admin-api.md#alerts), every answer and refusal
- [Stream the audit log](../audit/stream-the-audit-log.md) to a security event management system, which receives every alert too
