<p align="center">
  <img src="docs/images/logo/hodor.png" alt="The Hodor logo: someone braced against a heavy wooden door, holding it shut" width="260">
</p>

# Hodor

**Identity, authentication and authorization for many tenants, written in Rust.**

**Documentation: [ortisun.github.io/hodor](https://ortisun.github.io/hodor/)**, the pages of [`docs/`](docs/README.md) published as a site, with search.

Hodor is one server that knows who people and programs are, lets them sign in, and tells applications who they are and what they may do. A company runs it once and gives each customer, product or environment a **tenant** of its own: its own people, applications, keys, sign-in pages, identity providers and audit log, and nothing shared with any other tenant.

People sign in on the tenant's hosted pages, with a password, a passkey, or a code or a link sent by email, or through another identity provider. Applications sign them in through OAuth 2.0 and OpenID Connect and ask Hodor what they may do. Services and agents get identities of their own. The [user guide](docs/guide/README.md) explains each of these; every fact on this page comes from a page in [`docs/`](docs/README.md), and when the two disagree, `docs/` is right.

<p align="center">
  <img src="docs/images/sign-in.png" alt="The hosted sign-in page of the tenant acme: an email address or username, then a choice of the development identity provider or the company directory" width="380">
</p>
<p align="center"><sub>The sign-in page of the tenant <code>acme</code> on the development stack, offering a password, an OpenID Connect provider and a directory.</sub></p>

## Contents

- [Hodor at a glance](#hodor-at-a-glance)
- [Where it stands](#where-it-stands)
- [Try it](#try-it)
- [Repository layout](#repository-layout)
- [Documentation map](#documentation-map)
- [Development](#development)
- [Contributing](#contributing)

## Hodor at a glance

![The context of Hodor: on the left, who uses it (a person, a tenant administrator, a platform operator) and what asks it (applications, workloads and agents, SCIM clients); in the middle, Hodor, the identity provider, authorization server and policy decision point; on the right, what it calls (social and enterprise identity providers and directories, Open Policy Agent, key management services, email and text messages, webhooks and security event systems)](docs/images/diagrams/system-context.svg)

1. People use Hodor directly: a person on the tenant's hosted pages, a tenant administrator in the admin console or through the administration interface, a platform operator with `hodor-cli`.
2. Programs ask Hodor: applications sign people in and get tokens through OAuth 2.0 and OpenID Connect and ask for decisions through the Authorization API, workloads and agents get tokens of their own, and SCIM clients create and remove people.
3. Hodor calls out: to other identity providers and directories when people sign in there, to Open Policy Agent for decisions, to a key management service when the operator chooses one, to a mail server, and to the endpoints of webhooks.

[How Hodor works](docs/guide/how-hodor-works.md) explains the ideas behind it, and the [architecture overview](docs/architecture/overview.md) how it is built.

## Where it stands

The latest release is **0.7.0**, a pre-release of 2026-12-05. It holds the four milestones that [Decision 0097](docs/decisions/0097-what-0.7.0-to-1.0.0-hold.md) set for real accounts: limits on the number of requests, the origins of a client and breached passwords, the administration interface completed, the console protecting itself, and the consoles and the account pages completed. It also holds verified domains, Sign in with Apple, Microsoft accounts of any organization and routing by the domain of a person's address, work of 0.8.0 built by then, besides FAPI and client-initiated backchannel authentication from 0.6.0 and every OpenID Connect and logout profile from 0.5.0, whose conformance plans pass in continuous integration. Hodor is not certified yet; asking for it is the owner's ([certification](docs/operations/certification.md)).

**0.7.0 is still a pre-release.** [Its section of the changelog](CHANGELOG.md) says what still stands between it and real accounts, and general availability: among them, no connector tried against the real provider, SAML not yet reviewed from outside the project, and the service meshes tried on kind alone. 0.8.0, 0.9.0 and 1.0.0 hold the rest of the [roadmap](docs/product/roadmap.md), up to general availability. The [changelog](CHANGELOG.md) says what each release holds and what it is not ready for, and [progress](docs/product/progress.md) tracks every issue and every known gap.

| Capability | Status |
|---|---|
| Tenants, each with its own address, issuer, keys and data, kept apart in the database by row-level security | Built |
| Sign-in on hosted pages with a password, a passkey, or a code or link sent by email; registration and password recovery | Built |
| Multi-factor authentication, and step-up when an application asks for a stronger sign-in | Built |
| Sign-in through an OpenID Connect provider, GitHub, Apple, Microsoft accounts of any organization, a SAML identity provider or an LDAP directory | Built. SAML needs a review from outside the project before production ([Decision 0019](docs/decisions/0019-saml-signature-verification.md)) |
| OAuth 2.0 authorization server and OpenID Provider: the authorization code with PKCE, refresh tokens, client credentials, token exchange, every response type and response mode, request objects and pushed requests, clients that register themselves, front-channel and back-channel logout, session management | Built. Every OpenID Connect and logout plan of the conformance suite passes in continuous integration |
| FAPI 2.0 Security Profile and Message Signing, FAPI 1.0 Advanced, DPoP, mutual TLS for clients, JSON Web Encryption | Built. Every FAPI 2.0 and FAPI 1.0 Advanced plan of the conformance suite passes in continuous integration |
| Client-initiated backchannel authentication, in poll, ping and push modes, and FAPI-CIBA | Built. Every FAPI-CIBA plan of the conformance suite passes in continuous integration |
| Authorization decisions from roles, permissions and access control lists, or from Open Policy Agent, through the Authorization API | Built |
| Groups, organizations, and provisioning through SCIM | Built |
| Service accounts and agents, and signed webhooks | Built |
| Workloads that prove who they are with their service mesh's certificates, Istio and Linkerd checking Hodor's tokens, and an optional certificate authority per tenant | Built. The meshes were tried on kind alone |
| Signing keys per tenant that rotate, optionally kept in OpenBao, and an audit log chained with SHA-256 so that a changed record is found | Built |
| The admin console, the administration interface with its OpenAPI document, and `hodor-cli` | Built. The console has a form or a read for every operation of the administration interface but the platform's operations on another tenant |
| Administrators' sessions and recent sign-ins in the console, break-glass accounts, support grants, the security posture with its score, alerts, and the audit log streamed to a security event management system | Built ([administration](docs/guide/administration/README.md)) |
| The account pages: sessions and their applications, linked identities, and a person's data exported and erased | Built ([manage your own account](docs/guide/people/manage-your-own-account.md)) |
| Domains a tenant proves it holds through DNS, and people sent to their organization's provider by the domain of their address | Built ([verify a domain](docs/guide/tenants/verify-a-domain.md), [route people to their provider](docs/guide/tenants/route-people-to-their-provider.md)) |
| Limits on the number of requests, per address, per client and per tenant, counted in PostgreSQL and set by the operator and each tenant | Built ([limits on requests](docs/architecture/contexts/tenant.md#limits-on-requests)) |
| The origins a client lists, from which an application in a browser may call the token endpoint, the revocation endpoint and UserInfo | Built ([calls from a browser on another origin](docs/architecture/contexts/oauth.md#calls-from-a-browser-on-another-origin)) |
| New passwords refused when they are found in a list of breached passwords, as the tenant chooses | Built ([passwords found in breach lists](docs/architecture/contexts/credential.md#passwords-found-in-breach-lists)) |
| Installation with Docker Compose, or on Kubernetes with a Helm chart | Built |

<p align="center">
  <img src="docs/images/admin-console.png" alt="The admin console of the tenant acme: the users screen, listing five users with their status, email addresses and whether each address is verified">
</p>
<p align="center"><sub>The admin console: a tenant administrator's view of the tenant's users. It has no sign-in of its own; it recognizes the session from the hosted pages.</sub></p>

## Try it

The [quick-start](docs/operations/quick-start.md) goes from a clean checkout to a tenant people sign in to, with Docker and nothing else. It starts with:

```bash
docker compose -f deploy/docker/compose.yaml up --build --wait
```

which starts Hodor with PostgreSQL and the development services it talks to: a mail server that delivers nothing, identity providers for OpenID Connect and SAML, a directory, OpenBao, VictoriaMetrics and VictoriaTraces. The quick-start then creates a tenant, signs a person in and makes an administrator, and has the demonstrations of the milestones, which continuous integration runs too.

This is a development stack: its passwords are in the repository and it speaks plain HTTP. The quick-start lists [what must change before anything real](docs/operations/quick-start.md#before-anything-real). To install Hodor, read [installing with Docker](docs/operations/install-with-docker.md) or [installing on Kubernetes](docs/operations/install-on-kubernetes.md).

## Repository layout

| Path | Contents |
|---|---|
| `apps/` | The binaries: `hodor-server`, `hodor-worker` and `hodor-cli`, and for service meshes `hodor-ext-authz` and `hodor-cert-manager-issuer` |
| `crates/` | One crate per bounded context, `protocol-http`, the `kernel`, and the adapters |
| `frontend/` | `auth-ui`, the hosted pages; `admin-console`; and the showcase of the design system. React, built on Astryx with the Hodor theme |
| `migrations/` | The database schema |
| `deploy/` | The container image, the development stack and its development services, the demonstrations, the conformance suite's stack, the certification deployment, and the two installation packages: Docker Compose and a Helm chart |
| `docs/` | The user guide, product, architecture, protocols, interfaces, security, operations and the decision records. The design lives there |

## Documentation map

Start with the [index](docs/README.md). The pages most readers want first:

| To learn | Read |
|---|---|
| What Hodor does and how to use it | [User guide](docs/guide/README.md), [how Hodor works](docs/guide/how-hodor-works.md), [applications](docs/guide/applications/README.md) |
| Why Hodor exists and what it must do | [Product requirements](docs/product/product-requirements.md), [requirements](docs/product/requirements.md) |
| What is built and what is not | [Progress](docs/product/progress.md), [roadmap](docs/product/roadmap.md), [changelog](CHANGELOG.md) |
| How it is structured | [Architecture overview](docs/architecture/overview.md), [domain model](docs/architecture/domain-model.md), [crates](docs/architecture/crates.md), [database](docs/architecture/database.md), [multi-tenancy](docs/architecture/multi-tenancy.md) |
| The rules of each part | [tenant](docs/architecture/contexts/tenant.md), [identity](docs/architecture/contexts/identity.md), [credential](docs/architecture/contexts/credential.md), [session](docs/architecture/contexts/session.md), [authentication](docs/architecture/contexts/authentication.md), [federation](docs/architecture/contexts/federation.md), [OAuth](docs/architecture/contexts/oauth.md), [keys](docs/architecture/contexts/keys.md), [authorization](docs/architecture/contexts/authorization.md), [provisioning](docs/architecture/contexts/provisioning.md), [webhooks](docs/architecture/contexts/webhooks.md), [notification](docs/architecture/contexts/notification.md), [audit](docs/architecture/contexts/audit.md) |
| The HTTP interfaces | [Conventions](docs/api/api-spec.md), [interaction interface](docs/api/interaction-api.md), [administration interface](docs/api/admin-api.md), [console interface](docs/api/console-interface.md) |
| What could go wrong and what stops it | [Threat model](docs/security/threat-model.md), [SAML attack corpus](docs/security/saml-attack-corpus.md) |
| Why it was built this way | [Decision records](docs/decisions/README.md) |
| How it looks | [Design system](docs/design/design-system.md), [hosted pages](docs/architecture/hosted-pages.md), [admin console](docs/architecture/admin-console.md) |
| How to run it | [Quick-start](docs/operations/quick-start.md), [installing with Docker](docs/operations/install-with-docker.md), [installing on Kubernetes](docs/operations/install-on-kubernetes.md), [deployment](docs/operations/deployment.md), [service meshes](docs/operations/service-mesh.md), [conformance](docs/operations/conformance.md) |

## Development

[Local setup](docs/development/local-setup.md) says how to build Hodor, run its checks and work on it; the [conventions](docs/development/conventions.md) say how changes are made. A change is done when, among other things, its documentation was updated **before** the code, and these pass:

```bash
cargo fmt --check && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace
```

## Contributing

- The documentation comes first: a change to behavior starts with the page in `docs/` that specifies it.
- Commits follow [Conventional Commits](https://www.conventionalcommits.org/), with no co-author trailers.
- Branching follows Gitflow: feature branches are cut from `develop` and merged back through pull requests; `main` holds releases.
- A pull request is merged only when continuous integration is green.
- Contributions are offered under the project's license.

## License

Hodor is licensed under the [MIT License](LICENSE): anyone may use, change, distribute and sell it, keeping the copyright notice and the license text. What it bundles, the crates and packages it depends on and the fonts of its pages, keeps its own license ([Decision 0038](docs/decisions/0038-the-license.md)).
