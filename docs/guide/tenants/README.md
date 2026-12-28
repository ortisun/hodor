# Tenants

A tenant is the security and administration boundary for one customer, product or environment. It owns its people, applications, providers, policies, keys, hosted pages and audit records. The database enforces tenant separation for every tenant-scoped transaction.

Platform operators create, suspend, reactivate and delete tenants. Tenant administrators configure everything inside their tenant.

## Tenant addresses

A tenant created with the slug `acme` uses these addresses under the installation's public origin.

| Address | Purpose |
|---|---|
| `/tenants/acme` | Issuer and base of the tenant's protocols |
| `/tenants/acme/.well-known/openid-configuration` | OpenID Connect discovery |
| `/tenants/acme/account` | Hosted sign-in and account pages |
| `/tenants/acme/console` | Administration console |
| `/tenants/acme/api/v1/administration` | Administration interface |

The slug is immutable. It is part of token issuers, redirect addresses, cookies and public links.

A tenant may also use one verified domain as a custom host. The custom host becomes another issuer and origin, so applications, passkeys and certificates must be prepared for it. Read [serve a tenant on its own host](serve-a-tenant-on-its-own-host.md) before enabling one.

## Create and hand over a tenant

1. A platform operator creates the tenant with `hodor-cli tenant create`.
2. The operator bootstraps the first administrator with `hodor-cli admin bootstrap`.
3. The administrator recovers a password on the hosted pages and signs in to the console.
4. The administrator reviews policies, registers applications, configures identity providers and names security contacts.
5. The operator verifies that signing keys exist and that mail, metrics, traces and backups are healthy.

The [first tenant and administrator](../../examples/first-tenant-and-administrator.md) shows the complete initial workflow.

## Task guides

- [Verify a domain](verify-a-domain.md)
- [Route people to their organization's provider](route-people-to-their-provider.md)
- [Brand a tenant](brand-a-tenant.md)
- [Serve a tenant on its own host](serve-a-tenant-on-its-own-host.md)
- [Write a tenant's messages](write-a-tenants-messages.md)
- [Delete a tenant](delete-a-tenant.md)

Tenant creation, suspension and reactivation are specified in [the tenant lifecycle](../../architecture/contexts/tenant.md#lifecycle).

## Features of tenants

**Isolation at every layer**
:   The path or host resolves the tenant before credentials are read. Database row-level security limits every transaction to that tenant. Keys, sessions and audit chains are separate.

**Lifecycle controls**
:   Suspension stops the tenant without erasing it. Reactivation restores service. Deletion has a grace period and can be cancelled before the purge.

**Verifiable deletion**
:   The worker purges the tenant after the grace period and leaves a signed report that can be read without restoring the deleted data.

**Verified domains**
:   A tenant proves control with a DNS `TXT` record. Hodor rechecks the record and prevents the same domain from belonging to two tenants.

**Home-realm routing**
:   Ordered rules route people by verified email domain, application or network to selected identity providers. A rule can also allow or suppress Hodor's local sign-in methods.

**Tenant branding**
:   Hosted pages can show the tenant's name, logo, accent colors, message and default language. Hodor validates the accepted image and color constraints.

**Tenant policies**
:   Passwords, sessions, registration, second factors, account deletion, administrator sessions, audit retention and OAuth behavior are tenant settings with explicit defaults.

**Messages of its own**
:   Each tenant writes its messages in the languages its people read, sent as HTML with a text alternative in its colors, from an address on its own verified domain. [Write a tenant's messages](write-a-tenants-messages.md)

## Operational checklist

- Treat the slug as permanent and choose it before registering applications.
- Bootstrap more than one administrator, then establish and test break-glass accounts.
- Review the default tenant policies before inviting people or opening registration.
- Verify domains before using domain-based routing or a custom host.
- Test a routing rule with representative users before suppressing local sign-in.
- Register every issuer and redirect-address change with applications before enabling a custom host.
- Suspend a tenant before a risky investigation. Schedule deletion only after required exports and legal retention have been handled.
- Keep the signed deletion report outside the database when deletion evidence is required.

## Common uses

- Give each customer an isolated identity boundary in one installation.
- Keep production, staging and development identities separate.
- Apply a customer's brand and custom sign-in host.
- Route employees of a verified domain to their enterprise identity provider.
- Suspend service during a commercial or security incident and restore it later.
- Remove an ended customer relationship with a grace period and signed purge report.

## Related

- [How Hodor works](../how-hodor-works.md)
- [People and their accounts](../people/README.md)
- [Applications](../applications/README.md)
- [Tenant context](../../architecture/contexts/tenant.md)
- [Multi-tenancy](../../architecture/multi-tenancy.md)
