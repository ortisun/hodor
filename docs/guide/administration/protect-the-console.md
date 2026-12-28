# Protect the console

The admin console protects itself in three ways ([Decision 0115](../../decisions/0115-administrators-sessions.md)): an administrator session of its own that ends when nobody uses it, a recent sign-in before every action of level 2 and above, and, when the tenant asks, a security key or a passkey for every administrator. The first two are always on; you choose how quickly an idle console locks and whether the third applies.

## Before you begin

- The permission `users:write`, which the role `tenant_administrator` holds, for the console and the administration interface; or `hodor-cli` on a machine that reaches the tenant's database.
- In the console, a sign-in of the last five minutes: the change is one of the operations that need one.
- Before you require security keys or passkeys, check that every administrator has one (below), or they will reach only the page that sends them to add one.

## To set how long an idle console stays open

#### With the administration console

1. Under **Settings**, choose **Tenant settings**.
2. On the card **Administrators' sessions**, choose **Change**.
3. Set **Minutes without activity**, from 5 to 15, and, if you choose, **Administrators sign in with a security key or a passkey**.
4. Type the tenant's slug to confirm, and choose **Save administrators' sessions**. It applies from the next request of the console, yours included.

#### With hodor-cli

```bash
hodor-cli tenant administrator-sessions --slug acme --idle-minutes 10
```

```text
acme administrator-sessions idle-minutes 10 phishing-resistant off
```

#### With the administration interface

```bash
curl -s http://localhost:8080/tenants/acme/api/v1/administration/administrator-sessions \
  -H "Authorization: Bearer <the token>" -i
```

Then send the document back with the tag you read:

```bash
curl -s -X PUT http://localhost:8080/tenants/acme/api/v1/administration/administrator-sessions \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -H 'If-Match: "<the tag read>"' \
  -d '{"idle_minutes": 10, "phishing_resistant_required": false}'
```

The limit is from 5 to 15 minutes, 15 unless you set less. It applies from the next request of the console, to administrators already working too. The 12 hours after which an administrator session ends whatever happens cannot be changed; the tenant's [session policy](../people/set-the-policies-for-people.md#to-set-how-long-sessions-last) may end the person's session sooner, and the console's with it.

## To see which administrators have no security key or passkey

```bash
curl -s http://localhost:8080/tenants/acme/api/v1/administration/posture/findings \
  -H "Authorization: Bearer <the token>"
```

Each administrator who may sign in and has neither is a finding of the check `administrator_without_phishing_resistant_factor`, of severity `high`, named by their address, with their roles and since when they hold one ([the security posture](../../api/admin-api.md#the-security-posture)). An administrator adds a security key or a passkey on their account's security page, `/tenants/acme/account/security`; the finding is gone from the next answer.

## To require a security key or a passkey of administrators

```bash
hodor-cli tenant administrator-sessions --slug acme --phishing-resistant on
```

```text
acme administrator-sessions idle-minutes 10 phishing-resistant on
```

Through the administration interface, set `"phishing_resistant_required": true` in the same document. From the next request of the console:

- An administrator who signed in with their security key or passkey goes on working.
- One who has a security key or a passkey and signed in with a password is asked for the key in the console's sign-in dialog, after the password.
- One who has neither sees only a page that says the tenant requires one, with a link to the account's security page. After adding one, they come back to the console and prove who they are with it.

An administrator is a person who holds a role in the tenant. The rule does not apply to the account pages or to applications: an administrator still signs in to them as the tenant's policies say.

## What administrators see

- The scope bar says until when the console session lasts, and two minutes before the idle limit a banner offers "Stay signed in".
- After the idle limit, or before an action of level 2 and above more than five minutes after they signed in, a dialog asks for their password and their second factor, then the console does what they asked. "Cancel" leaves it undone.
- Their account pages, and the applications they signed in to, are not interrupted by any of it.

## Related

- [Administrator sessions](../../architecture/admin-console.md#administrator-sessions) and [recent authentication](../../architecture/admin-console.md#recent-authentication), in the console's specification
- [The console interface](../../api/console-interface.md#who-may-call-it), for what each refusal says
- [The administrator session policy](../../architecture/contexts/tenant.md#administrator-session-policy)
- [Troubleshooting the console](troubleshooting.md)
