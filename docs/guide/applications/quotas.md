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

No limit on the number of requests is built for the token, revocation and introspection endpoints, per client or per address. It comes with Issue-159 ([Milestone 20](../../product/epics.md#milestone-20-limits-origins-and-breached-passwords)). Codes, secrets and refresh tokens are 256 bits, so such a limit would stop load, not guesses ([limits](../../architecture/contexts/oauth.md#limits)).

## When a limit is reached

The administration interface refuses the change, and nothing is stored:

| Situation | Status | Code |
|---|---|---|
| The tenant already has 100 applications, or the application 20 clients | `409` | `oauth.too_many_applications`, `oauth.too_many_clients` |
| The application already has a resource server | `409` | `oauth.application_has_resource_server` |
| A sixth key | `409` | `oauth.client_too_many_keys` |
| A list longer than its limit, or an address too long | `422` | The code of the rule broken, such as `oauth.client_redirect_uri_invalid` or `oauth.client_scope_invalid` |
| A twenty-first authority for client certificates | `409` | `oauth.client_certificate_authority_too_many` |

Every code is in [the administration interface](../../api/admin-api.md#applications-clients-and-resource-servers).

## Related

- [Concepts](concepts.md)
- [Troubleshooting](troubleshooting.md)
