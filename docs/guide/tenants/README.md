# Tenants

A tenant is one customer, product or environment of a Hodor installation: its own address, issuer, people, applications, keys and audit log, kept apart from every other tenant by the database itself. Operators create, suspend and delete tenants; the people who run a tenant configure it from inside. This guide is for operators, for the platform's administrators, the administrators of the system tenant, and for the administrators of a tenant who prove its domains, route its people, brand its pages, serve it on its own host and write its messages.

**Topics**

- [Verify a domain](verify-a-domain.md)
- [Route people to their organization's provider](route-people-to-their-provider.md)
- [Brand a tenant](brand-a-tenant.md)
- [Serve a tenant on its own host](serve-a-tenant-on-its-own-host.md)
- [Write a tenant's messages](write-a-tenants-messages.md)
- [Delete a tenant](delete-a-tenant.md)

The other pages of this guide, how tenants work, their concepts, getting started, creating and suspending a tenant, their settings, security, limits and troubleshooting, are not written yet. Until they are, [the tenant context](../../architecture/contexts/tenant.md) specifies all of it, and [your first tenant and administrator](../../examples/first-tenant-and-administrator.md) creates one.

## Features of tenants

**Tenants kept apart**
:   Every tenant has its own address, `https://host/t/{slug}`, its own issuer and keys, and rows the database shows to no other tenant. [Multi-tenancy](../../architecture/multi-tenancy.md)

**A lifecycle with a grace period**
:   A tenant is suspended and reactivated, and its deletion is scheduled with a grace period during which it can be cancelled. [Lifecycle](../../architecture/contexts/tenant.md#lifecycle)

**Deletion that can be proved**
:   After the grace period the worker removes every row of the tenant, its audit log and keys included, and leaves a report signed with the system tenant's key. [Delete a tenant](delete-a-tenant.md)

**Domains it proves**
:   A tenant proves it controls a domain with a DNS `TXT` record, which Hodor checks again every day; one tenant holds a domain at a time. [Verify a domain](verify-a-domain.md)

**People sent to their own provider**
:   Routing rules send the people of a verified domain, of one application or of a network to their organization's identity provider, and can keep them from passwords. [Route people to their provider](route-people-to-their-provider.md)

**A brand of its own**
:   Each tenant's pages show its name, logo, accent colors, a message on the sign-in page and its default language, with colors checked for contrast and a logo Hodor serves itself. [Brand a tenant](brand-a-tenant.md)

**A host of its own**
:   A tenant makes one of its verified domains its host, where every address is answered under the issuer `https://{host}`, with cookies and passkeys of that host alone; the installation's address keeps working. [Serve a tenant on its own host](serve-a-tenant-on-its-own-host.md)

**Messages of its own**
:   Each tenant writes its messages in the languages its people read, sent as HTML with a text alternative in its colors, from an address on its own verified domain. Specified, not built yet. [Write a tenant's messages](write-a-tenants-messages.md)

**Policies of its own**
:   Each tenant sets its password, session, second factor, registration and other policies. [Settings](../../architecture/contexts/tenant.md#settings)

## Common uses

- Give each of your customers a tenant of its own, with its own sign-in page and people.
- Keep a test environment in a tenant beside production, on the same installation.
- Stop a customer who did not pay by suspending their tenant, and bring them back by reactivating it.
- Show each customer's sign-in page with its own name, logo and colors.
- Answer each customer on `login.<their domain>`, with an issuer of their own.
- Send each customer's people their verification and recovery messages in the customer's words, from the customer's own address.
- Prove that a customer's tenant controls `example.com`, so that its people can be sent to its own identity provider.
- Remove a customer who left, with a signed report that their data is gone.

## Related

- [Applications](../applications/README.md)
- [The tenant context](../../architecture/contexts/tenant.md)
