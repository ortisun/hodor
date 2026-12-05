# Serve a tenant on its own host

A tenant can be answered on a host of its own, such as `login.example.com`, instead of the installation's address followed by `/t/acme`. Its people sign in on a page whose address is their organization's, its cookies and passkeys belong to that host alone, and its applications use the issuer `https://login.example.com`. The installation's address keeps working as before, so applications move to the host one at a time ([a tenant's host](../../architecture/contexts/tenant.md#a-tenants-host), [Decision 0131](../../decisions/0131-a-tenants-own-host.md)).

> [!NOTE]
> Specified, not built yet: Issue-186 builds what this page describes. The routes, commands and console screens below are not served until then.

![How a tenant is answered on its own host: Acme's administrator makes a verified domain the host at hodor-server and points it at the installation at Acme's DNS provider; the person's browser reaches the web server in the operator's network, which asks Hodor's operations listener whether the name is a host, obtains a certificate from a certificate authority on the internet, and passes the request to hodor-server, which finds the tenant among the hosts and domains](../../images/diagrams/tenant-host.svg)

1. You make `login.example.com`, a domain your tenant verified, its host.
2. You point `login.example.com` at the name the operator gives you, with a `CNAME` record at your DNS provider.
3. A person's browser opens `https://login.example.com/account/sign-in`, which reaches the operator's web server.
4. The web server has no certificate for the name yet, so it asks Hodor whether `login.example.com` is a tenant's host.
5. Told that it is, the web server obtains a certificate for it, once.
6. The web server passes the request to Hodor, with the host.
7. Hodor finds your tenant by the host and answers as your tenant, with the issuer `https://login.example.com`.

## Before you begin

- The host is a [verified domain](verify-a-domain.md) of your tenant, with that exact name: a verified domain covers its own name alone, so to use `login.example.com`, claim and verify `login.example.com`, not only `example.com`.
- A token whose role holds `domains:write` in your tenant, such as `tenant_administrator`; through the console, a sign-in of the last five minutes.
- An installation that offers hosts: its operator set `HODOR_TENANT_HOST_TARGET` and lets its web server obtain certificates for hosts ([installing with Docker](../../operations/install-with-docker.md#tenants-own-hosts), [installing on Kubernetes](../../operations/install-on-kubernetes.md#tenants-own-hosts)). `GET /host` answers the name to point at as `target`, or `null` when the installation offers none.
- The system tenant has no host: it is reached at the installation's address alone.

> [!IMPORTANT]
> A security key or a passkey is made for one host. Those your people registered at the installation's address keep working there and are not offered on your host: each person registers them again once they sign in on the host. Tell them before you move the applications whose people sign in with a passkey.

## To make the host

### With the administration console

1. Open **Domains**, then `login.example.com`.
2. Choose **Make it the tenant's host**, read what the dialog says about the second issuer and passkeys, and confirm.
3. Copy the name under **Point it at**: it is the target of the `CNAME` record of the next step.

### With hodor-cli

An operator does the same, as Hodor itself:

```bash
hodor-cli tenant host --slug acme --domain login.example.com
```

```text
acme host login.example.com issuer https://login.example.com
```

### With the administration interface

```bash
curl -s -X PUT https://hodor.example.net/t/acme/api/v1/admin/host \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"domain_id": "<the domain id>"}'
```

```json
{
  "host": {
    "id": "0193f6c2-…",
    "name": "login.example.com",
    "domain_id": "0193f4b0-…",
    "issuer": "https://login.example.com",
    "discovery": "https://login.example.com/.well-known/openid-configuration",
    "made_by": { "kind": "user", "id": "0193f0aa-…" },
    "made_at": "2026-12-06T10:00:00Z"
  },
  "target": "tenants.hodor.example.net"
}
```

The tenant's audit log records `tenant.host_set`. A tenant has one host: making another replaces it, and the old name stops being answered at once.

## To point the host at the installation

At your DNS provider, in the zone of `example.com`, add a `CNAME` record named `login` whose value is the `target` of the answer, `tenants.hodor.example.net`. Keep the `TXT` record `_hodor-challenge.login` where it is: it is what keeps the domain verified, and the host with it.

```bash
dig +short CNAME login.example.com
```

```text
tenants.hodor.example.net.
```

## To check the host

Read the tenant's discovery document on the host. The first request may take some seconds, while the operator's web server obtains the certificate:

```bash
curl -s https://login.example.com/.well-known/openid-configuration
```

```json
{
  "issuer": "https://login.example.com",
  "authorization_endpoint": "https://login.example.com/oauth2/authorize",
  "token_endpoint": "https://login.example.com/oauth2/token",
  "jwks_uri": "https://login.example.com/oauth2/jwks",
  "…": "…"
}
```

Every address of the tenant is on the host without `/t/acme`: the sign-in page is `https://login.example.com/account/sign-in`, the console `https://login.example.com/console`, the administration interface `https://login.example.com/api/v1/admin`. A path that starts with `/t/` is not found there, for any tenant.

## To move an application to the host

1. In the application's configuration, replace the issuer `https://hodor.example.net/t/acme` with `https://login.example.com`. An application that reads discovery finds every endpoint from it.
2. Leave the application's redirect addresses as they are: they are the application's own, and do not change.
3. For each identity provider the tenant signs people in through, register the host's address at the provider beside the installation's: `host_callback_address` of the provider in the administration interface ([identity providers](../../api/admin-api.md#identity-providers)). A SAML identity provider needs nothing: Hodor's metadata names an assertion consumer on the host.
4. Tell the resource servers that check the application's tokens to accept the issuer `https://login.example.com`. The key set is the same.

What an application held from the installation's address stays good there and only there: its people's sessions, codes and refresh tokens. Once it uses the host, its people sign in once more, on the host. A token issued on one issuer is refused by Hodor on the other.

## What changes for people

- **They sign in on the host's page**, with the tenant's name and logo, and the browser shows `login.example.com`. Their cookies are `__Host-` cookies of that host alone.
- **They sign in again**: a session at the installation's address is not a session on the host.
- **They register their security keys and passkeys again** on the host. Their browser offers there only the passkeys made for `login.example.com`, never one of another tenant.
- **Links in messages** they ask for on the host lead to the host, and invitations lead to the host.

## To remove the host

```bash
curl -s -X DELETE https://hodor.example.net/t/acme/api/v1/admin/host \
  -H "Authorization: Bearer <the token>"
```

The answer is `204`, and `tenant.host_removed` is recorded with the reason `removed`. The host stops being answered at once; applications that use its issuer stop working until they go back to the installation's issuer. `hodor-cli tenant host --slug acme --remove` does the same. Releasing the domain removes the host too, and so does the domain [losing its verification](verify-a-domain.md#if-a-verified-domain-starts-failing) after three days of its record missing: keep the `TXT` record published.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `409` `tenant.hosts_not_offered` | The installation's operator has not set `HODOR_TENANT_HOST_TARGET` | Ask the operator to offer hosts |
| `409` `tenant.host_domain_not_verified` | The domain is `unverified`, or `failing` | [Verify the domain](verify-a-domain.md#to-verify-the-domain), then make the host |
| `404` `tenant.domain_not_found` | No domain of that identifier in your tenant: you claimed `example.com` and not `login.example.com`, or used another tenant's identifier | Claim and verify the host's exact name, and use its `id` |
| `409` `tenant.host_reserved` | The name is the installation's own address, its address for mutual TLS, or the target | Choose a name of your own domain |
| The browser says the connection is not private, or cannot connect | The `CNAME` record is missing or not published yet, or the operator's web server could not obtain a certificate | Check the record with `dig`; if it is right, ask the operator, giving the name and the time |
| `404` `route.not_found` on the host for an address that starts with `/t/` | On a host, the addresses have no `/t/{slug}` | Remove `/t/acme` from the address |
| A person's passkey is not offered on the host | It was made at the installation's address, for another relying party | The person signs in another way and registers the passkey again on the host |
| An application is refused `invalid_grant` with a refresh token, or its ID token is said to have the wrong issuer | The application changed its issuer, and presents what it was given at the other address | Have its people sign in again on the host |
| The host stopped answering, and the audit log has `tenant.host_removed` with `domain_lost` | The domain's `TXT` record was missing for 72 hours | Publish the record again, verify the domain, and make the host again |

## Related

- [The tenant context: a tenant's host](../../architecture/contexts/tenant.md#a-tenants-host)
- [The administration interface: the host](../../api/admin-api.md#the-host)
- [Verify a domain](verify-a-domain.md)
- [Brand a tenant](brand-a-tenant.md)
- [Decision 0131](../../decisions/0131-a-tenants-own-host.md)
