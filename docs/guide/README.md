# What is Hodor

Hodor is a multi-tenant identity, authentication and authorization service. One installation can serve many customers, products or environments. Each tenant keeps its own people, applications, sign-in experience, policies, keys and audit records.

This guide is for tenant administrators, application developers and security teams. Platform operators should also use the [deployment guide](../operations/deployment.md) for production controls.

![The context of Hodor with people and programs on the left, Hodor in the middle, and external providers and services on the right](../images/diagrams/system-context.svg)

Hodor has three main responsibilities.

1. It authenticates people on hosted pages with passwords, passkeys, emailed codes and links, second factors, or external identity providers.
2. It issues OAuth 2.0 and OpenID Connect tokens to applications, services and agents.
3. It answers authorization questions with roles and access control lists, or with policies evaluated by Open Policy Agent.

The [architecture overview](../architecture/overview.md#c4-level-1-context) shows every external boundary and protocol.

## Start here

Choose the path that matches your work.

| Goal | Read first | Then do |
|---|---|---|
| Understand the model | [How Hodor works](how-hodor-works.md) | Follow the links for tenants, people, applications, sessions, tokens, keys and policies |
| Try Hodor locally | [Quick-start](../operations/quick-start.md) | Create the first tenant and sign a person in |
| Connect an application | [Applications](applications/README.md) | [Register a web application and complete a sign-in](applications/getting-started.md) |
| Manage people | [People and their accounts](people/README.md) | [Manage a person](people/manage-a-person.md) and set the tenant's policies |
| Add enterprise or social sign-in | [Identity providers](identity-providers/README.md) | Add a provider and test account linking |
| Define access rules | [Authorization](authorization/README.md) | Define permissions, roles and an engine binding |
| Operate a tenant safely | [Administration](administration/README.md) | Protect the console and review the security posture |
| Investigate activity | [The audit log](audit/README.md) | Search, export and verify the chain |
| Respond to key incidents | [Keys and certificates](keys/README.md) | Rotate or revoke the affected key |

## Guides by capability

- [Applications](applications/README.md) covers OAuth 2.0, OpenID Connect, clients, resource servers, tokens, claims, device authorization, token exchange and dynamic registration.
- [Authorization](authorization/README.md) covers permissions, roles, assignments, access control lists, Open Policy Agent and the decision log.
- [Tenants](tenants/README.md) covers verified domains, identity-provider routing, branding, custom hosts and deletion.
- [People and their accounts](people/README.md) covers a person's lifecycle, credentials, policies, attributes, consents, data export and account self-service.
- [Identity providers](identity-providers/README.md) covers social providers, Microsoft organizations, OpenID Connect, SAML, LDAP, account linking and synchronization.
- [The audit log](audit/README.md) covers search, retention, export, verification and external streams.
- [Administration](administration/README.md) covers console protection, break-glass accounts, support grants, security posture and alerts.
- [Keys and certificates](keys/README.md) covers rotation, emergency revocation, trust domains and a tenant certificate authority.

## How Hodor keeps a tenant separate

The tenant appears in every public path as `/tenants/{slug}` or uses a verified custom host. Hodor resolves it before processing credentials. Database row-level security also binds every transaction to one tenant, and each tenant has separate signing keys, sessions, policies and audit chains.

Tenant administrators work only inside their tenant. Installation-wide operations such as creating a tenant, applying database migrations and configuring the key provider belong to platform operators and `hodor-cli`.

Read [multi-tenancy](../architecture/multi-tenancy.md) for the enforced boundaries.

## Ways to work with Hodor

| Surface | Intended user | Typical work |
|---|---|---|
| Hosted account pages | A person | Register, sign in, manage credentials, sessions, consents and linked identities |
| Administration console | A tenant administrator | Manage people, applications, providers, authorization, keys and audit records |
| Administration interface | An authorized program | Automate the same tenant operations with stable HTTP resources |
| `hodor-cli` | A platform operator | Apply migrations, create tenants, bootstrap administrators and perform operations that require local keys or database access |
| OAuth and OpenID Connect endpoints | An application or workload | Start authorization, exchange grants, refresh or revoke tokens and read UserInfo |
| Authorization API | A protected application | Ask whether a subject may perform an action on a resource |

The [administration interface](../api/admin-api.md) and [API specification](../api/api-spec.md) are the reference documents for programs.

## Security expectations

- Use HTTPS at the public boundary. Cookies, redirect addresses, issuers and passkeys depend on the public origin.
- Give every client only the grants, redirect addresses, origins, scopes and authentication method it needs.
- Validate access tokens at the resource server. Check the signature, issuer, audience, expiry and required scopes.
- Require multi-factor or phishing-resistant authentication where the tenant's risk warrants it.
- Keep at least two sealed break-glass accounts and review every use.
- Review the security posture and audit log regularly. Export or stream records when an independent copy is required.
- Rotate credentials before they expire and revoke compromised material immediately.

The detailed controls are in the [threat model](../security/threat-model.md) and in the security pages linked from each guide.

## Related documentation

- [Documentation map](../README.md)
- [Architecture overview](../architecture/overview.md)
- [Quick-start](../operations/quick-start.md) and [deployment](../operations/deployment.md)
- [Product progress](../product/progress.md)
