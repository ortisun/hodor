# Quotas and limits of applications

These are the limits on applications, clients and the requests that use them. The counts and sizes are fixed: no tenant or operator can raise them. Some lifetimes can be changed, within the range shown. Each is specified in [the OAuth context](../../architecture/contexts/oauth.md).

## Applications and clients

| What | Limit |
|---|---|
| Applications in a tenant | 100 |
| Clients of an application | 20 |
| Resource servers of an application | 1 |
| Scopes a resource server defines | 100, each with a description of up to 200 characters |
| Audience of a resource server | 255 characters |
| Redirect addresses of a client | 10 |
| Post-logout redirect addresses of a client | 10 |
| Length of any address of a client | 2000 characters |
| Scopes a client may ask for | 50 |
| Public keys a client keeps | 5 |
| Request object addresses of a client | 10 |
| Allowed origins of a client | 10 |
| Exchange rules of a client with the token exchange grant | 20 |
| Authorities for client certificates in a tenant | 20 |
| Secrets of a client that work at the same time | 2: the newest, and the one before it for at most 30 days |

## Lifetimes

| What | Default | Range |
|---|---|---|
| A client secret | 365 days | 1 to 730 days |
| How long the previous secret keeps working after a rotation | 7 days | 0 to 30 days |
| An authorization code | 60 seconds | Fixed |
| A pending authorization request, while the person signs in | 10 minutes | Fixed |
| An access token | 5 minutes | 1 minute to 1 hour |
| An ID token | 5 minutes | 1 minute to 1 hour |
| A family of refresh tokens | 30 days | 1 hour to 365 days |
| A family of refresh tokens without use | 7 days | 1 hour to the family's lifetime |
| A consent | 365 days | 1 to 730 days |
| The retry window of a refresh token | 10 seconds | 0 to 60 seconds, set by the operator with `HODOR_REFRESH_RETRY_SECONDS` |

The lifetimes of tokens and consent are set for each client ([token policy](../../architecture/contexts/oauth.md#token-policy)).

## Requests

| What | Limit |
|---|---|
| The `claims` parameter | 4096 bytes, and 64 claims |
| A client assertion of `private_key_jwt` | 8 kibibytes |

## Requests a minute

The endpoints an application calls are limited in the number of requests they take in a minute: from one address, naming one client, and to the whole tenant. Every server of an installation counts together. These are the ceilings of an installation; the operator may change them with `HODOR_REQUEST_LIMITS`, and a tenant may set lower bounds of its own, never higher ones ([limits on requests](../../architecture/contexts/tenant.md#limits-on-requests)).

| Endpoint | Per address | Per client | Per tenant |
|---|---|---|---|
| Token, `POST /oauth2/token` | 600 | 3,000 | 30,000 |
| Authorization, `/oauth2/authorize` | 600 | 3,000 | 30,000 |
| Introspection, `POST /oauth2/introspect` | 3,000 | 6,000 | 60,000 |
| Revocation, `POST /oauth2/revoke` | 120 | 600 | 6,000 |
| Pushed requests, `POST /oauth2/par` | 120 | 600 | 6,000 |
| Backchannel authentication, `POST /oauth2/bc-authorize` | 120 | 600 | 6,000 |
| Registration, `/oauth2/register` and the management of a registration | 30 | 60 | 600 |
| The Authorization API | 30,000 | — | 120,000 |
| The sign-in pages' interface, `/interaction` | 1,200 | — | 60,000 |
| Choosing an identity provider at sign-in | 60 | — | 6,000 |

The client counted is the one the request names, before it proves who it is. A request past a bound is answered `429` with `Retry-After`, and does nothing. Every answer of these endpoints carries the headers `RateLimit-Policy`, the bounds counted, and `RateLimit`, what is left of the tightest, so that an application can slow down before it is refused. The registration endpoint also takes at most 10 registrations a minute from one address.

To read or set the tenant's own bounds, use `GET` and `PUT /request-limits` of [the administration interface](../../api/admin-api.md#request-limits), or `hodor-cli tenant request-limits`.

## When a limit is reached

The administration interface refuses the change, and nothing is stored:

| Situation | Status | Code |
|---|---|---|
| The tenant already has 100 applications, or the application 20 clients | `409` | `oauth.too_many_applications`, `oauth.too_many_clients` |
| The application already has a resource server | `409` | `oauth.application_has_resource_server` |
| A sixth key | `409` | `oauth.client_too_many_keys` |
| A list longer than its limit, or an address too long | `422` | The code of the rule broken, such as `oauth.client_redirect_uri_invalid` or `oauth.client_scope_invalid` |
| A twenty-first authority for client certificates | `409` | `oauth.client_certificate_authority_too_many` |
| A bound of the tenant's own outside 1 to 1,000,000 a minute, given twice, or per client where the endpoint has no such bound | `422` | `tenant.settings_invalid` |

Every code is in [the administration interface](../../api/admin-api.md#applications-clients-and-resource-servers).

## Related

- [Concepts](concepts.md)
- [Troubleshooting](troubleshooting.md)
