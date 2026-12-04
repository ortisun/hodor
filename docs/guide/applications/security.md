# Security of applications

This page says what protects applications, their clients and their tokens, who may manage them, what is recorded, and what an administrator should do. The threats behind each protection are the OAuth and OpenID Connect entries of [the threat model](../../security/threat-model.md#oauth-2x).

## Data protection

- **Secrets are kept as hashes.** A client secret is 32 random bytes made by Hodor, shown once, and stored only as its SHA-256 hash. A presented secret is compared in constant time with each secret of the client that has not expired.
- **Codes and refresh tokens are kept as hashes.** Each next refresh token is derived from the one before and a secret of its family, which is kept encrypted under the tenant's data key ([secrets at rest](../../security/secrets-at-rest.md)).
- **Access tokens are not stored.** Hodor keeps a record of each one, by its `jti`, to know whether it is still in force.
- **A client's keys are public keys.** A key with a private part is refused, so that a private key pasted by mistake is never kept.
- **No token leaves through a cache or a query.** Every answer of the authorization endpoint and of the token endpoint carries `Cache-Control: no-store`, and no access token or ID token is ever put in the query of a redirect address.
- **No record holds a secret.** The audit events of applications carry identifiers, never a secret, a token or their hashes.

## Who can do what

| Action | Permission | Roles that have it |
|---|---|---|
| See applications, clients and resource servers, without any secret | `applications:read` | `tenant_administrator`, `tenant_auditor` |
| Register and change applications, clients and resource servers; give clients secrets and keys; enable and disable them | `applications:write` | `tenant_administrator` |
| Withdraw a person's consent for a client | `users:write` | `tenant_administrator` |

`hodor-cli` needs no permission: it is for an operator who can already read and change the database, and what it does is recorded with Hodor itself as the actor. The roles are in [the authorization context](../../architecture/contexts/authorization.md#roles).

## Logging and audit

| Event | When it is recorded | What it holds |
|---|---|---|
| `oauth.application_created`, `oauth.application_changed`, `oauth.application_enabled`, `oauth.application_disabled` | An application is registered, changed, enabled or disabled | The application and its name |
| `oauth.client_created`, `oauth.client_changed`, `oauth.client_enabled`, `oauth.client_disabled` | A client is created, changed, enabled or disabled | The client, its application, its type |
| `oauth.client_secret_issued`, `oauth.client_secret_revoked` | A secret is made, or ended by a rotation or by hand | The client, the secret's identifier and its expiry |
| `oauth.client_key_added`, `oauth.client_key_removed` | A public key is added to a client or removed | The client and the `kid` |
| `oauth.authorization_code_issued` | A code is issued | The client, the grant and the person |
| `oauth.access_token_issued`, `oauth.client_access_token_issued` | An access token is issued for a person, or with client credentials | The client, the token's `jti` and its expiry |
| `oauth.refresh_token_family_started`, `oauth.refresh_token_rotated`, `oauth.refresh_token_family_revoked` | A family of refresh tokens starts, moves, or ends, with the reason `refresh_token_reused` or `other_client` | The family, the client and the person |
| `oauth.access_token_revoked` | A client revokes an access token, or its workload is disabled or deleted | The client, the token's `jti` and the reason |
| `oauth.consent_given`, `oauth.consent_refused`, `oauth.consent_withdrawn` | A person agrees, refuses, or a consent is withdrawn | The client, the person, and the scopes when the person agrees |

Every event of the OAuth context is listed in [the OAuth context](../../architecture/contexts/oauth.md#events). An administrator reads them in the audit log ([the administration interface](../../api/admin-api.md#the-audit-log)).

## Isolation between tenants

A client, a code, a token and a secret belong to one tenant. A client is looked up only in the tenant the address of the request names, so a client of another tenant is unknown there. Each tenant signs with its own keys under its own issuer, so a token of one tenant fails the signature and issuer checks of another. The [demonstration of Milestone 3](../../operations/quick-start.md#the-demonstration-of-milestone-3) shows a client, a code, an access token and a secret of one tenant refused by another. The threats are Threat-Tenancy-02 and Threat-Tenancy-03 of [the threat model](../../security/threat-model.md#multi-tenancy).

## Limits on requests

Every endpoint an application calls is limited per address, per client and per tenant, across every server of the installation, before any secret is hashed or any request read: a flood of guesses or of load is refused with `429` and costs Hodor no work ([requests a minute](quotas.md#requests-a-minute), Threat-OpenID-83). A tenant's counters are its own, so another tenant's traffic never spends its bounds. The client counted is the one a request names before it proves anything, so someone who knows a client's identifier can spend that client's bound from many addresses (Threat-OpenID-84); the first refusal of each minute is in the audit log as `tenant.request_limit_reached`.

## What an administrator should do

- [ ] Register each redirect address exactly, over HTTPS. Hodor compares them character for character, and a code sent to a wrong address is handed to whoever is there.
- [ ] Give each client only the grants and scopes it uses. Give `refresh_token` and `offline_access` only to a client that must act while the person is away.
- [ ] Keep PKCE on for confidential clients. It is on unless turned off, and always on for public clients.
- [ ] Prefer `private_key_jwt` or mutual TLS to a secret for a confidential client, as Threat-OAuth-08 does: Hodor keeps only the public key, and nothing the client sends can be replayed as its credential.
- [ ] Rotate each secret before it expires, and end the previous one once the application uses the new one ([rotate a client's secret](rotate-a-client-secret.md)).
- [ ] List only the origins an application's pages really run on among its client's allowed origins, and never a site you do not control: the origins of every enabled client of the tenant are answered at the token endpoint, the revocation endpoint and UserInfo (Threat-OpenID-86 and Threat-OpenID-87 of [the threat model](../../security/threat-model.md#openid-certification-profiles)).
- [ ] Make an application first party only when the tenant runs it: people are not asked for consent for it.
- [ ] Keep access token lifetimes short, and let a resource server that must see a revocation at once use introspection.
- [ ] Disable clients and applications that are no longer used.
- [ ] Set the tenant's own bounds on requests below the installation's when its applications need less, with `PUT /request-limits` ([the administration interface](../../api/admin-api.md#request-limits)), and watch the audit log for `tenant.request_limit_reached`.
- [ ] Read the security posture, `GET /posture/findings` ([the administration interface](../../api/admin-api.md#the-security-posture)): it names every client marked for access tokens through the browser.

## Related

- [Threat model: OAuth 2.x](../../security/threat-model.md#oauth-2x), Threat-OAuth-01 to Threat-OAuth-16
- [Threat model: OpenID Connect](../../security/threat-model.md#openid-connect)
- [Concepts](concepts.md)
