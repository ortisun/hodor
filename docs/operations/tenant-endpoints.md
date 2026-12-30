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

## Prepare the database

For the upgrade from 0.7.0 to 0.8.0, reserve a maintenance window. Check that you can [restore the database](deployment.md#backup-and-disaster-recovery) and have the matching root keys available. Keep a copy of the old settings and routes. The upgrade changes the name of the flow in pending sign-ins. A rolling upgrade could send a request to a server that expects the old flow name or issuer.

Before the maintenance window, [inventory clients and keys and register SPIFFE identities](service-mesh.md#moving-existing-workloads-to-spiffe) for service accounts and agents. Migration 0209 revokes all active API keys and outstanding workload access tokens, including exchanged tokens. Plan for offline JWT verifiers to accept old tokens until expiry.

## Cut over safely

1. Inventory configured issuer URLs, allowed redirects, federation callbacks, provisioning clients, bookmarks, cookies, gateway routes, mesh JWT validation, JWKS sources and DPoP proof targets. Include external identity providers and outstanding invitation links. Update application configuration, stored values and explicit Helm overrides. The upgrade leaves customer-configured URLs unchanged.
2. Prepare matching server, worker, hosted pages, console, authorization adapter and certificate issuer images. Pause traffic, stop the old servers and workers and take a final backup. Run the installation's migration job before starting the new services. From 0.7.0 it applies 35 migrations through 0218.
3. Update discovery consumers and allowlists before routing production traffic. Access tokens issued under the retired issuer cannot be used with the new one. Have people sign in again. Update affected client bindings with their verified SPIFFE IDs and have workloads obtain fresh tokens. Reissue links that contain a retired path. Clear stale session cookies and refresh cached discovery documents.
4. Verify the issuer and signing keys. Test one permitted and one denied operation through each gateway. Verify that a token from another tenant is rejected and that old paths return 404.
5. Reopen traffic only after these checks pass. If they fail, keep traffic paused. Stop the new services, restore the pre-upgrade database to a separate instance and switch the old services, routes and issuer settings back together. Repeat the checks with the old paths before reopening. If writes have resumed, reconcile changes including account deletions and revocations before switching databases. Keep issuer and audience checks enabled.
