# Set the tenant's policies for people

Five settings of a tenant apply to all of its people: how long and how new passwords must be, how long sessions last, how many sessions may be active, whether every sign-in needs a second factor, and whether anyone may register. Set them in the console, through the administration interface or with `hodor-cli`.

## Before you begin

- The permission `users:write`, which the role `tenant_administrator` holds, for the console and the administration interface; or `hodor-cli` on a machine that reaches the tenant's database.
- In the console, a sign-in of the last five minutes: the console asks you to prove who you are again otherwise. Each of these forms also asks you to type the tenant's slug.
- Through the administration interface, read the document first and send its `ETag` in `If-Match`, so that you do not undo a change another administrator just made. The console does this for you.

#### With the administration console

Each policy is a card of **Settings**, **Tenant settings**:

1. On the card of the policy, choose **Change**.
2. Change the form: **Password policy**, the fewest and the most characters and how many previous passwords cannot be used again; **Session policy**, the minutes of inactivity and the hours after which a session ends; **Second factor**, whether every sign-in must prove one; **Registration**, whether anyone may register.
3. Type the tenant's slug to confirm, and choose the form's button, such as **Save password policy**.

The same screen holds the tenant's other settings: breached passwords, email sign-in, administrators' sessions, assurance levels, SCIM deprovisioning, the limits on requests and the retention ([the admin console](../../architecture/admin-console.md#the-tenants-settings)).

## To set the password policy

#### With hodor-cli

```bash
hodor-cli tenant password-policy --slug acme --min-length 15 --history-depth 10
```

```text
acme password-policy min-length 15 max-length 128 history-depth 10
```

#### With the administration interface

```bash
curl -s -X PUT http://localhost:8080/tenants/acme/api/v1/administration/password-policy \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -H 'If-Match: "<the tag read>"' \
  -d '{"min_length": 15, "max_length": 128, "history_depth": 10}'
```

Passwords already set are not judged again; the policy applies to every password given afterwards. Breached passwords have their own setting, `hodor-cli tenant breached-passwords` or `/breached-passwords`.

## Limit active sessions per person

In **Settings**, open **Session limit**, enable the limit, enter a number from 1 to 100 and choose whether to refuse a new sign-in. By default the oldest sessions end to make room. The change applies at the next sign-in. The same setting is available with the command-line tool.

```bash
hodor-cli tenant session-limit --slug acme --maximum 3 --when-reached end-oldest
hodor-cli tenant session-limit --slug acme
```

Open **Recent sign-ins** on your sessions page to review successful sign-ins, additional verification and attempts refused at the limit. Administrators with `sessions:read` can open the same history on a person's page. The list shows the latest 100 decisions.

In **Settings**, change retention to keep sign-in history for 1 to 3650 days. The installation defaults to 90 days. Reducing this period makes older records eligible for deletion on the next cleanup pass. These commands set 30 days and then restore the installation policy.

```bash
hodor-cli tenant retention --slug acme --sign-in-history 30
hodor-cli tenant retention --slug acme --sign-in-history installation
```

Use `--when-reached refuse-new` to preserve existing sessions. A person at the limit can sign out on a different device or ask an administrator to end a session. Emergency accounts can always sign in by ending their oldest sessions. Set `--maximum none` to remove the limit. Signing in again in the same browser replaces its current session.

## To set how long sessions last

```bash
hodor-cli tenant session-policy --slug acme --idle-seconds 900 --absolute-seconds 28800
```

```text
acme session-policy idle-seconds 900 absolute-seconds 28800
```

The administration interface's document is `/session-policy`, `{ "idle_timeout_seconds": 900, "absolute_timeout_seconds": 28800 }`. Sessions that already started keep the timeouts they started with.

## To require a second factor

```bash
hodor-cli tenant second-factor --slug acme --policy required
```

The administration interface's document is `/second-factor-policy`, `{ "second_factor": "required" }`. A person who has none sets one up at their next sign-in, right after their password.

## To open or close registration

```bash
hodor-cli tenant registration --slug acme --policy open
```

```text
acme registration open
```

The administration interface's document is `/registration-policy`, `{ "registration": "open" }`.

## What changes

Each change is recorded as `tenant.settings_changed`, with you as the actor, or the system for `hodor-cli`. A value out of its bounds is refused with `tenant.settings_invalid`, whose message names the bound.

## Related

- [The tenant's policies for people](../../api/admin-api.md#the-tenants-policies-for-people)
- [The tenant's settings](../../architecture/contexts/tenant.md#settings)
