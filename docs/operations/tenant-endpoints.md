# Migrate tenant endpoints

This is a breaking change for installations that previously served tenants under `/t/{slug}`. A tenant is an isolated organization identified by its slug. The new base is `/tenants/{slug}`. The administration surface also changes from `/api/v1/admin` to `/api/v1/administration`. The previous paths have no redirect or compatibility alias.

| Purpose | Example for the tenant `acme` |
| --- | --- |
| OAuth issuer | `https://login.example.com/tenants/acme` |
| OpenID discovery | `/tenants/acme/.well-known/openid-configuration` |
| Access token | `/tenants/acme/oauth2/token` |
| Public signing keys | `/tenants/acme/oauth2/jwks` |
| Administration | `/tenants/acme/api/v1/administration/users` |
| Policy evaluation | `/tenants/acme/api/v1/authorization/evaluate` |
| [Model Context Protocol](mcp.md) | `/tenants/acme/mcp` |
| Provisioning | `/tenants/acme/scim/v2` |
| Console | `/tenants/acme/console` |

A [verified tenant host](../guide/tenants/serve-a-tenant-on-its-own-host.md) still serves paths without the tenant prefix. Its issuer remains the host origin. Use `/api/v1/administration` for administration on either origin. The platform's health and operations listeners are unchanged.

## Cut over safely

1. Inventory configured issuer URLs, allowed redirects, federation callbacks, provisioning clients, bookmarks, cookies, gateway routes, mesh JWT validation, JWKS sources and DPoP proof targets. Include external identity providers and outstanding invitation links. Update application configuration, stored values and explicit Helm overrides. The upgrade does not rewrite customer data.
2. Prepare matching server, worker, hosted pages, console, authorization adapter and certificate issuer images. Roll them out together behind a traffic switch or in a maintenance window. Avoid serving both issuers from a mixed set of replicas.
3. Update discovery consumers and allowlists before routing production traffic. Access tokens issued under the retired issuer cannot be used with the new one. Have people sign in again and have workloads obtain fresh tokens. Reissue links that contain a retired path. Clear stale session cookies and refresh cached discovery documents.
4. Verify the issuer and signing keys. Test one permitted and one denied operation through each gateway. Verify that a token from another tenant is rejected and that old paths return 404.
5. For rollback, restore the previous images, routes and issuer configuration together, then refresh credentials again. Never disable issuer or audience checks during the migration.
