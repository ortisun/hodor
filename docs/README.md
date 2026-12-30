# Hodor documentation

This directory is the source of truth for Hodor's product, user guidance, architecture, security, interfaces and operations. It describes the implementation in the current 0.7+ line as well as work designed for later releases. Use the [progress report](product/progress.md) to tell implemented behavior from planned behavior, and the [changelog](https://github.com/ortisun/hodor/blob/develop/CHANGELOG.md) to see what each release contains.

Hodor is a multi-tenant identity, authentication and authorization server written in Rust. A company runs one installation and gives each customer, product or environment an isolated tenant with its own people, applications, providers, keys, policies and audit log.

## Start with your goal

| Goal | Start here |
|---|---|
| Learn what Hodor does | [What is Hodor](guide/README.md), then [how Hodor works](guide/how-hodor-works.md) |
| Run a development environment | [Quick-start](operations/quick-start.md) |
| Install on one machine | [Install with Docker](operations/install-with-docker.md) |
| Install on Kubernetes | [Install with Helm](operations/install-on-kubernetes.md) |
| Connect an application | [Applications guide](guide/applications/README.md) |
| Configure authorization | [Authorization guide](guide/authorization/README.md) |
| Operate a tenant | [Tenant](guide/tenants/README.md), [administration](guide/administration/README.md) and [audit](guide/audit/README.md) guides |
| Understand the architecture and security model | [Architecture overview](architecture/overview.md) and [threat model](security/threat-model.md) |
| Contribute code or documentation | [Local setup](development/local-setup.md) and [working conventions](development/conventions.md) |
| Check what is built | [Progress](product/progress.md) and the [roadmap](product/roadmap.md) |

The [critical architecture review](architecture/critical-review.md) records where Hodor's design departs from the original specification and why.

## User guide

The user guide explains Hodor to the people who use it, one capability at a time. It starts with [what Hodor is](guide/README.md) and [how Hodor works](guide/how-hodor-works.md).

| Guide | Pages |
|---|---|
| [Applications](guide/applications/README.md): applications that sign people in with OAuth 2.0 and OpenID Connect | [How it works](guide/applications/how-it-works.md), [concepts](guide/applications/concepts.md), [getting started](guide/applications/getting-started.md), [register a client](guide/applications/register-a-client.md), [rotate a client's secret](guide/applications/rotate-a-client-secret.md), [configure a client](guide/applications/configure-a-client.md), [add claims to a client's tokens](guide/applications/add-claims-to-tokens.md), [sign in on a device](guide/applications/sign-in-on-a-device.md), [trade an assertion for a token](guide/applications/trade-an-assertion-for-a-token.md), [ask for authorization details](guide/applications/ask-for-authorization-details.md), [let clients register themselves](guide/applications/let-clients-register-themselves.md), [set the tenant's OAuth settings](guide/applications/set-the-oauth-settings.md), [trust authorities for client certificates](guide/applications/trust-authorities-for-client-certificates.md), [security](guide/applications/security.md), [quotas](guide/applications/quotas.md), [troubleshooting](guide/applications/troubleshooting.md) |
| [Authorization](guide/authorization/README.md): roles, permissions, access control lists and policies that decide what people and clients may do in an application's interface | [Define roles and permissions](guide/authorization/define-roles-and-permissions.md), [give a role](guide/authorization/give-a-role.md), [grant access to one resource](guide/authorization/grant-access-to-one-resource.md), [draft and test a policy](guide/authorization/draft-and-test-a-policy.md), [read the record of decisions](guide/authorization/read-the-record-of-decisions.md) |
| [Tenants](guide/tenants/README.md): the tenants of an installation, their domains, routing people to their organization's provider, their brand, their own host, their messages, and deleting one | [Verify a domain](guide/tenants/verify-a-domain.md), [route people to their provider](guide/tenants/route-people-to-their-provider.md), [brand a tenant](guide/tenants/brand-a-tenant.md), [serve a tenant on its own host](guide/tenants/serve-a-tenant-on-its-own-host.md), [write a tenant's messages](guide/tenants/write-a-tenants-messages.md), [delete a tenant](guide/tenants/delete-a-tenant.md) |
| [People and their accounts](guide/people/README.md): an administrator manages the people of a tenant, and people manage their own accounts | [Manage a person](guide/people/manage-a-person.md), [withdraw a person's consent](guide/people/withdraw-a-consent.md), [change an email address](guide/people/change-an-email-address.md), [give a temporary password](guide/people/give-a-temporary-password.md), [set the policies for people](guide/people/set-the-policies-for-people.md), [give people custom attributes](guide/people/give-people-custom-attributes.md), [offer codes by text message and HOTP tokens](guide/people/offer-codes-by-text-message-and-hotp-tokens.md), [answer a data request](guide/people/answer-a-request-about-a-persons-data.md), [manage your own account](guide/people/manage-your-own-account.md), [security](guide/people/security.md), [troubleshooting](guide/people/troubleshooting.md), [edit the sign-in flow](guide/people/edit-the-sign-in-flow.md) |
| [Identity providers](guide/identity-providers/README.md): people sign in through Apple, Microsoft, Google, GitHub, Facebook, GitLab, LinkedIn, a directory or a SAML identity provider | [Add Sign in with Apple](guide/identity-providers/add-sign-in-with-apple.md), [add Microsoft accounts of any organization](guide/identity-providers/add-microsoft-accounts.md), [add Facebook](guide/identity-providers/add-facebook.md), [add GitLab](guide/identity-providers/add-gitlab.md), [add LinkedIn](guide/identity-providers/add-linkedin.md), [link existing accounts](guide/identity-providers/link-existing-accounts.md), [keep people up to date](guide/identity-providers/keep-people-up-to-date.md), [disable a provider](guide/identity-providers/disable-a-provider.md) |
| [The audit log](guide/audit/README.md): searched, kept for the tenant's time, exported and streamed | [How it works](guide/audit/how-it-works.md), [search the audit log](guide/audit/search-the-audit-log.md), [export and verify the audit log](guide/audit/export-and-verify-the-audit-log.md), [keep records for a time](guide/audit/keep-records-for-a-time.md), [stream the audit log](guide/audit/stream-the-audit-log.md), [troubleshooting](guide/audit/troubleshooting.md) |
| [Administration](guide/administration/README.md): how the admin console protects itself, administrators' sessions, recent sign-ins and security keys, break-glass accounts, support grants, the security posture and alerts | [Protect the console](guide/administration/protect-the-console.md), [keep break-glass accounts](guide/administration/keep-break-glass-accounts.md), [grant support access](guide/administration/grant-support-access.md), [read the security posture](guide/administration/read-the-security-posture.md), [receive security alerts](guide/administration/receive-security-alerts.md), [troubleshooting](guide/administration/troubleshooting.md) |
| [Keys and certificates](guide/keys/README.md): the tenant's signing and encryption keys, and its certificate authority | [Rotate and revoke signing keys](guide/keys/rotate-and-revoke-signing-keys.md), [run the tenant's certificate authority](guide/keys/run-a-certificate-authority.md) |

## Complete documentation map

The numbered rows preserve the original product specification's deliverables. The additional rows cover material added as Hodor grew from its design into the 0.7+ implementation.

| # | Deliverable | Document |
|---|---|---|
| 1 | Product requirements | [product/product-requirements.md](product/product-requirements.md) |
| 2 | Functional Requirements | [product/requirements.md](product/requirements.md#functional-requirements) |
| 3 | Non-functional Requirements | [product/requirements.md](product/requirements.md#non-functional-requirements) |
| 4 | Domain Model | [architecture/domain-model.md](architecture/domain-model.md) |
| — | Context specifications, one page per bounded context, written before the context is built | [tenant](architecture/contexts/tenant.md), [identity](architecture/contexts/identity.md), [credential](architecture/contexts/credential.md), [session](architecture/contexts/session.md), [keys](architecture/contexts/keys.md), [oauth](architecture/contexts/oauth.md), [authentication](architecture/contexts/authentication.md), [notification](architecture/contexts/notification.md), [audit](architecture/contexts/audit.md), [authorization](architecture/contexts/authorization.md), [federation](architecture/contexts/federation.md), [provisioning](architecture/contexts/provisioning.md), [webhooks](architecture/contexts/webhooks.md) |
| 5 | Bounded Context Map | [architecture/domain-model.md](architecture/domain-model.md#bounded-context-map) |
| 6 | C4 Context Diagram | [architecture/overview.md](architecture/overview.md#c4-level-1-context) |
| 7 | C4 Container Diagram | [architecture/overview.md](architecture/overview.md#c4-level-2-containers) |
| 8 | Component Diagrams | [architecture/overview.md](architecture/overview.md#c4-level-3-components) |
| 9 | Crate Dependency Graph | [architecture/crates.md](architecture/crates.md) |
| 10 | Authentication Sequence Diagrams | [protocols/sequences.md](protocols/sequences.md#1-local-authentication-with-conditional-multi-factor-authentication) |
| 11 | OAuth2 + PKCE Sequence | [protocols/sequences.md](protocols/sequences.md#2-oauth-20-authorization-code-with-pkce) |
| 12 | OpenID Connect Provider Sequence | [protocols/sequences.md](protocols/sequences.md#3-openid-provider) |
| 13 | OpenID Connect Social Login Sequence | [protocols/sequences.md](protocols/sequences.md#4-social-login-over-openid-connect) |
| 14 | Identity Linking Sequence | [protocols/sequences.md](protocols/sequences.md#5-identity-linking) |
| 15 | Token Lifecycle | [protocols/sequences.md](protocols/sequences.md#6-token-lifecycle) |
| 16 | Session Lifecycle | [protocols/sequences.md](protocols/sequences.md#7-session-lifecycle) |
| 17 | Authorization Evaluation Sequence | [architecture/authorization.md](architecture/authorization.md#evaluation-sequence) |
| 18 | Open Policy Agent Integration Architecture | [architecture/authorization.md](architecture/authorization.md#open-policy-agent-integration) |
| 19 | Rego Policy Lifecycle | [architecture/authorization.md](architecture/authorization.md#rego-policy-lifecycle) |
| 20 | Multi-tenant Isolation Strategy | [architecture/multi-tenancy.md](architecture/multi-tenancy.md) |
| 21 | Threat Model | [security/threat-model.md](security/threat-model.md) |
| — | Outbound HTTP: the one guarded way out to addresses other people chose | [security/outbound-http.md](security/outbound-http.md) |
| — | Reviewing SAML in both roles | [security/saml-review.md](security/saml-review.md) |
| — | The SAML attack corpus for incoming and issued responses | [security/saml-attack-corpus.md](security/saml-attack-corpus.md) |
| — | Secrets at rest: how the secrets Hodor must read back are kept encrypted, and how keys are changed | [security/secrets-at-rest.md](security/secrets-at-rest.md) |
| — | Supply chain: what Hodor is built from, and how crates, npm packages and actions are checked | [security/supply-chain.md](security/supply-chain.md) |
| 22 | Database Model | [architecture/database.md](architecture/database.md) |
| 23 | API Specifications | [api/api-spec.md](api/api-spec.md) |
| — | The interaction interface: how a browser signs in | [api/interaction-api.md](api/interaction-api.md) |
| — | The administration interface: users, sessions and the audit log for the people who run a tenant | [api/admin-api.md](api/admin-api.md) |
| — | The conventions of the administration interface: versions of a resource with `ETag` and `If-Match`, repeating a request safely with `Idempotency-Key`, and lists | [api/admin-conventions.md](api/admin-conventions.md) |
| — | The hosted pages: what a person sees when they register, sign in or recover a password, and how the pages are served and tested | [architecture/hosted-pages.md](architecture/hosted-pages.md) |
| 24 | Plugin Architecture | [architecture/plugins.md](architecture/plugins.md) |
| 25 | Testing Strategy | [architecture/testing.md](architecture/testing.md) |
| 26 | Deployment Architecture | [operations/deployment.md](operations/deployment.md) |
| — | Installing with Docker: Hodor on one machine, with passwords of your own, PostgreSQL and HTTPS | [operations/install-with-docker.md](operations/install-with-docker.md) |
| — | Installing on Kubernetes: the Helm chart, what it creates and what it expects to find | [operations/install-on-kubernetes.md](operations/install-on-kubernetes.md) |
| — | Keys in OpenBao: the tenants' signing keys made and used in OpenBao, how to prepare it, and what that means | [operations/keys-in-openbao.md](operations/keys-in-openbao.md) |
| — | Tenant endpoint migration | [operations/tenant-endpoints.md](operations/tenant-endpoints.md) |
| — | MCP access for people, systems and agents | [operations/mcp.md](operations/mcp.md) |
| — | Service meshes: Istio, Linkerd, Consul, Kuma and Envoy Gateway checking Hodor's tokens, asking its decisions, giving workloads their identity at Hodor and running Hodor inside, with what was tried and what was not | [operations/service-mesh.md](operations/service-mesh.md) |
| — | Envoy's external authorization: `hodor-ext-authz`, which lets a service mesh's proxies ask Hodor's decisions | [operations/hodor-ext-authz.md](operations/hodor-ext-authz.md) |
| — | cert-manager's issuer: `hodor-cert-manager-issuer`, which keeps the meshes' intermediates signed by the tenant's certificate authority | [operations/hodor-cert-manager-issuer.md](operations/hodor-cert-manager-issuer.md) |
| — | Quick-start: from a clean checkout to a tenant people sign in to, and the demonstration of Milestone 1 | [operations/quick-start.md](operations/quick-start.md) |
| — | OpenID conformance: the OpenID Foundation's suite run against Hodor on every pull request, and the results it is expected to give | [operations/conformance.md](operations/conformance.md) |
| — | How certification is obtained: what the OpenID Foundation asks, what it costs, and what only the owner can do | [operations/certification.md](operations/certification.md) |
| — | The certification deployment: the runbook of `deploy/certification/`, from the deployment to retiring what was made | [operations/certification-deployment.md](operations/certification-deployment.md) |
| — | The Certification of Conformance, drafted for 0.5.0 and 0.6.0: the fields of each profile, for the owner to complete and sign | [operations/certification-of-conformance.md](operations/certification-of-conformance.md) |
| — | Examples: a tenant and its first administrator, signing in through identity providers, calling the administration interface | [examples/](examples/README.md) |
| 27 | Decision records | [decisions/](decisions/README.md) |
| 28 | Product Roadmap | [product/roadmap.md](product/roadmap.md) |
| 29 | Epics and Development Issues | [product/epics.md](product/epics.md) |
| — | Design system: Astryx, the Hodor theme and the security interaction patterns | [design/design-system.md](design/design-system.md) |
| — | The control plane: admin console information architecture and self-protection | [design/control-plane.md](design/control-plane.md) |
| — | The admin console: what is built of the control plane, and how | [architecture/admin-console.md](architecture/admin-console.md) |
| — | The console interface: what the admin console calls | [api/console-interface.md](api/console-interface.md) |
| — | Competitive analysis: features and consoles compared with comparable products | [product/competitive-analysis.md](product/competitive-analysis.md) |
| — | Critical architecture review | [architecture/critical-review.md](architecture/critical-review.md) |
| — | First milestone | [product/epics.md](product/epics.md#milestone-1-walking-skeleton) |

## Working on Hodor

Use these pages before changing the repository. The local setup includes the configuration reference and the checks continuous integration runs.

| Page | What it answers |
|---|---|
| [development/conventions.md](development/conventions.md) | The rules: documentation first, how docs are written and organized, commits, branches, pull requests, definition of done |
| [development/local-setup.md](development/local-setup.md) | How to build, run the checks and start Hodor locally; configuration reference |
| [development/test-environments.md](development/test-environments.md) | Two seeded test environments on one machine: the stack in Docker, and Hodor installed by its chart on a Kubernetes cluster in Docker |
| [development/documentation-site.md](development/documentation-site.md) | How these pages become the site at <https://ortisun.github.io/hodor/>, how to see it locally, how it is published, and how the diagrams are drawn |
| [product/progress.md](product/progress.md) | What has been built so far, known gaps, and where the implementation departs from the design |

## Conventions

- Documentation comes first. A behavior change starts in the page that specifies it and the code follows. See the [working conventions](development/conventions.md).
- Diagrams are drawn with D2 from a source versioned next to the text. See [the documentation site](development/documentation-site.md#diagrams).
- Requirements, threats and issues have stable identifiers made of whole words (`Requirement-Tenancy-01`, `Threat-OAuth-02`, `Issue-07`), referenced by epics and tests.
- Words are written in full: no letter codes and no abbreviations. See the [working conventions](development/conventions.md#3-words-not-abbreviations).
- Every decision that constrains the design becomes a decision record in `docs/decisions/`.

## Building the documentation site

These pages are published at <https://ortisun.github.io/hodor/>. [The documentation site](development/documentation-site.md) explains the pinned MkDocs environment, local preview, strict link and anchor checks, D2 diagrams and publication from `develop`. Add every new page to this map and to `site/mkdocs.yml` in the same change.
