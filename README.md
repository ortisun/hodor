<p align="center">
  <img src="docs/images/logo/hodor.png" alt="The Hodor logo, showing someone holding a heavy wooden door shut" width="260">
</p>

# Hodor

Hodor is a multi-tenant identity, authentication and authorization platform written in Rust. One installation serves many customers, products or environments while keeping each tenant's people, applications, credentials, policies, sessions, keys and audit records isolated.

People sign in through Hodor's hosted pages. Applications use OAuth 2.0 and OpenID Connect. Services and agents receive identities of their own. Applications can ask Hodor whether a person or workload may perform an action, using native roles and access-control lists or policies evaluated by Open Policy Agent.

[Read the documentation site](https://ortisun.github.io/hodor/), start with the [user guide](docs/guide/README.md), or use the [documentation index](docs/README.md).

> [!WARNING]
> Hodor 0.8.0 is a pre-release. **Upgrading from 0.7.0 changes tenant URLs and OAuth issuers.** Follow the [migration guide](docs/operations/tenant-endpoints.md) and [prepare SPIFFE identities](docs/operations/service-mesh.md#moving-existing-workloads-to-spiffe) before upgrading. Migration 0209 revokes active API keys and outstanding workload access tokens. Review the [release notes](CHANGELOG.md#080---2026-12-30), [implementation progress](docs/product/progress.md) and [threat model](docs/security/threat-model.md) before real accounts depend on it.

## Hodor at a glance

![The context of Hodor, showing its human and programmatic users, the identity and authorization platform, and the external systems it calls](docs/images/diagrams/system-context.svg)

Hodor has three groups of callers and dependencies.

1. People use the hosted account pages. Tenant administrators use the console or administration interface. Platform operators use `hodor-cli`.
2. Applications sign people in and receive tokens. Resource servers ask for authorization decisions. Workloads and agents authenticate as programmatic identities. SCIM clients provision people and groups.
3. Hodor calls identity providers, directories, Open Policy Agent, key providers, a mail server, webhook endpoints and audit-stream destinations.

[How Hodor works](docs/guide/how-hodor-works.md) explains the product's concepts in one pass. The [architecture overview](docs/architecture/overview.md) describes the runtime containers, bounded contexts and trust boundaries.

## Capabilities

The table describes the 0.8.0 workspace. See [Unreleased](CHANGELOG.md#unreleased) for later changes.

| Area | Available capabilities |
|---|---|
| Tenancy | Verified domains, tenant hosts, branding, message templates, separate issuers and keys, PostgreSQL row-level security and cross-tenant tests |
| Sign-in | Passwords, passkeys, email codes and links, registration, recovery, sessions and account management |
| Strong authentication | Authenticator applications, HOTP, text messages, recovery codes, WebAuthn, step-up, editable flows, risk signals and trusted browsers |
| Federation | OpenID Connect providers, GitHub, Apple, Microsoft, Facebook, GitLab, LinkedIn, LDAP and SAML, with verified-domain routing and account linking |
| OAuth and OpenID Connect | Authorization Code with PKCE, Client Credentials, device authorization, JWT bearer grants, rich authorization requests, refresh-token rotation, token exchange, revocation, introspection, request objects, pushed requests, UserInfo, consent and logout |
| Financial-grade profiles | FAPI 2.0 Security Profile and Message Signing, FAPI 1.0 Advanced, DPoP, mutual TLS and JSON Web Encryption |
| Backchannel authentication | Client-initiated backchannel authentication in poll, ping and push modes, including FAPI-CIBA |
| Authorization | Permissions, roles, conditions, access-control lists, the Authorization API, Open Policy Agent policies and decision records |
| Identity administration | People, groups, organizations, service accounts, agents and SCIM provisioning |
| Operations | Admin and account consoles, OpenAPI documents, `hodor-cli`, audit streams, signed webhooks, limits and security alerts |
| Keys and certificates | Per-tenant rotating signing keys, optional OpenBao storage and an optional certificate authority per tenant |
| Deployment | Container images, Docker Compose and a Helm chart for Kubernetes |

The [progress report](docs/product/progress.md) records status and known gaps issue by issue. The [changelog](CHANGELOG.md) records the exact contents and limitations of each release. OpenID Connect, logout, FAPI and FAPI-CIBA conformance are described in the [conformance guide](docs/operations/conformance.md).

<p align="center">
  <img src="docs/images/admin-console.png" alt="The Hodor admin console showing the users of the tenant acme">
</p>
<p align="center"><sub>A tenant administrator manages people, applications, authorization and security from the admin console.</sub></p>

## How authorization works

An application registers a resource server with an audience and permissions. The client presents an access token for that audience. The protected application uses its own credential with `authz:evaluate` to ask the Authorization API about the subject, resource and action.

![An authorization request moving through the API, engine selection, policy evaluation and decision recording](docs/images/diagrams/authorization-evaluation.svg)

Each resource server is bound to an authorization engine.

- The native engine evaluates roles, role hierarchy, conditions and access-control lists stored by Hodor.
- The Open Policy Agent engine sends tenant-scoped input to the configured instance's Data API. Policy bundles are signed, versioned and published through Hodor's policy lifecycle.
- Engine failures produce an `INDETERMINATE` decision. A binding may explicitly define the narrow actions that fail open. All other failures refuse access.
- Decision records can be kept in full, sampled or for denials only, with selected input paths masked.

Start with the [authorization guide](docs/guide/authorization/README.md). The [authorization context](docs/architecture/contexts/authorization.md) specifies engine selection, requests, decisions, Open Policy Agent integration and the policy lifecycle.

## Components

| Component | Responsibility |
|---|---|
| `hodor-server` | Hosted account pages, admin console, interaction, OAuth, OpenID Connect, administration, provisioning and authorization interfaces |
| `hodor-worker` | Transactional outbox, audit records, email, webhooks, audit streams, cleanup, policy checks and key rotation |
| `hodor-cli` | Database migrations and operational management of tenants, identities, applications, policies, keys and mesh policy files |
| `hodor-ext-authz` | Envoy external authorization over gRPC, with token validation and calls to Hodor's Authorization API |
| `hodor-cert-manager-issuer` | cert-manager issuer that asks a tenant's optional certificate authority to sign approved intermediate requests |

All persistent state is stored in PostgreSQL. The server and worker use separate database roles. Only `hodor-cli migrate`, running as the schema owner, applies migrations.

## Try Hodor locally

The development stack builds this checkout and starts Hodor with PostgreSQL, development identity providers, an LDAP directory, a mail viewer, OpenBao, VictoriaMetrics and VictoriaTraces.

### Requirements

- Git
- Docker with Compose
- Chromium, Chrome, Edge or Firefox
- Python 3 for the executable demonstrations

The stack contains development credentials and uses plain HTTP. Keep it on a development machine.

### 1. Start the stack

Run from the repository root.

```bash
docker compose -f deploy/docker/compose.yaml up --build --wait
```

The first build can take several minutes. The main endpoints are shown below.

| Service | Address |
|---|---|
| Hodor | <http://localhost:8080> |
| Development mail viewer | <http://localhost:8025> |
| VictoriaMetrics | <http://localhost:8428/vmui> |
| VictoriaTraces | <http://localhost:10428/select/vmui> |

### 2. Create a tenant

```bash
docker compose -f deploy/docker/compose.yaml run --rm --no-deps \
  --entrypoint /usr/local/bin/hodor-cli \
  -e HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor \
  server tenant create --slug acme --name "Acme" --open-registration
```

Open <http://localhost:8080/tenants/acme/account/register>, register an address and follow the verification link in the mail viewer. The tenant's account pages are under `/tenants/acme/account`.

### 3. Bootstrap an administrator

Use the address registered in the previous step.

```bash
docker compose -f deploy/docker/compose.yaml run --rm --no-deps \
  --entrypoint /usr/local/bin/hodor-cli \
  -e HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor \
  server admin bootstrap --tenant acme --email ana@example.com
```

The command prints an administration access token once. The browser session can open the console at <http://localhost:8080/tenants/acme/console>.

### 4. Run an executable demonstration

```bash
python3 deploy/demo/demo.py
```

The script creates isolated tenants, registers and signs in a person, checks cross-tenant refusals, reads the audit log and verifies telemetry. It stops at the first unexpected response. The [quick start](docs/operations/quick-start.md) documents this demonstration and the demonstrations for later milestones.

### 5. Stop the stack

```bash
docker compose -f deploy/docker/compose.yaml down
```

This preserves the named volumes. Add `-v` only to delete the local database and other development volumes.

## Install Hodor

| Target | Guide | Operator-provided dependencies |
|---|---|---|
| One machine | [Install with Docker](docs/operations/install-with-docker.md) | Secrets, SMTP and HTTPS, with the bundled or an external PostgreSQL database |
| Kubernetes | [Install on Kubernetes](docs/operations/install-on-kubernetes.md) | Kubernetes 1.27 or newer, Helm, PostgreSQL 16 or newer, a Secret, SMTP and HTTPS ingress |

The [Helm chart](deploy/install/helm/hodor) creates the migration Job, server and worker Deployments, Service, ServiceAccounts and disruption budgets. Optional resources include Ingress, autoscaling, NetworkPolicy, `hodor-ext-authz` and `hodor-cert-manager-issuer`. Read [deployment architecture](docs/operations/deployment.md), [secrets at rest](docs/security/secrets-at-rest.md), [outbound HTTP controls](docs/security/outbound-http.md) and [supply-chain security](docs/security/supply-chain.md) before preparing an installation.

## Tenant endpoints

Use `/tenants/acme` for the organization with slug `acme`. The administration API is under `/tenants/acme/api/v1/administration`. Read the [breaking route and issuer migration](docs/operations/tenant-endpoints.md) before upgrading existing installations.

## MCP access

Connect an MCP client to `/tenants/{tenant}/mcp` to identify the caller and check its access to an application resource. People use OAuth with PKCE. Systems and agents can use client credentials bound to a service account or agent. Enable the endpoint and register its audience using the [MCP setup guide](docs/operations/mcp.md).

## Service meshes

Hodor integrates with a mesh in three places. Workloads can authenticate with their mesh identity, proxies can enforce Hodor decisions, and Hodor's own pods can join a mesh. See the [chart values](deploy/install/helm/hodor/values.yaml) for the providers supported by this checkout.

![A proxy sending an external authorization check to hodor-ext-authz, which validates the token and asks Hodor for a decision](docs/images/diagrams/ext-authz-check.svg)

`hodor-ext-authz` implements Envoy's external authorization gRPC interface. With bearer validation enabled it checks the signature, issuer and audience before requesting a decision. A workload can also authenticate through its mesh identity. It maps the destination and route to the protected application, resource and action. Only an explicit `ALLOW` from Hodor admits a request. Keep fail-open actions empty on sensitive resource servers.

| Integration | Enforcement path | Project evidence |
|---|---|---|
| Istio with sidecars | `RequestAuthentication` and `AuthorizationPolicy` with action `CUSTOM` | End-to-end on kind in continuous integration |
| Linkerd | Envoy Gateway external authorization or Linkerd policies generated by `hodor-cli mesh linkerd-policy` | End-to-end on kind in continuous integration |
| Envoy Gateway | JWT and external authorization `SecurityPolicy` resources | End-to-end in front of Linkerd in continuous integration |
| Consul | Intentions and the built-in external authorization extension | See the [Consul configuration](docs/operations/service-mesh.md#consul) and verify on your cluster |
| Kuma | Inbound HTTP external authorization through a `MeshProxyPatch` | Check the [Helm profile](deploy/install/helm/hodor) against your proxy configuration before rollout |
| Istio ambient mode | JWT and external authorization at a waypoint | Design and limitations documented. No end-to-end project run |

The [service-mesh guide](docs/operations/service-mesh.md) provides the configuration and states the evidence for every example. The [`hodor-ext-authz` guide](docs/operations/hodor-ext-authz.md) covers token validation, application mapping, failure behavior and latency.

## Security boundaries

- The `/tenants/{slug}` prefix or the [verified host of a tenant](docs/guide/tenants/serve-a-tenant-on-its-own-host.md) selects the tenant before credentials are read.
- PostgreSQL row-level security is enabled and forced for tenant data. Each tenant transaction binds one tenant context.
- Passwords, session tokens, access credentials and verification secrets are stored as hashes when recovery is unnecessary.
- Recoverable secrets are encrypted at rest. Signing keys can be held by OpenBao.
- State changes and their domain events commit in one transaction. Workers consume the transactional outbox.
- Audit records form an append-only SHA-256 chain per tenant.
- Outbound HTTP passes through a guarded client with address, redirect, size and time controls.
- The Rust workspace forbids unsafe code and tests its allowed crate dependencies.

Read the [threat model](docs/security/threat-model.md) for assets, trust boundaries and tracked threats. Read [multi-tenancy](docs/architecture/multi-tenancy.md) for tenant resolution, database enforcement and the cross-tenant test suite.

## Repository layout

| Path | Contents |
|---|---|
| `apps/` | The five Rust binaries and their composition roots |
| `crates/` | Bounded contexts, ports, the HTTP protocol layer and infrastructure adapters |
| `frontend/` | Hosted account pages, admin console and the design-system showcase |
| `migrations/` | PostgreSQL schemas, roles, row-level security and data migrations |
| `deploy/` | Container, Compose, Helm, demonstrations, conformance and certification environments |
| `docs/` | User guides, product requirements, architecture, APIs, security, operations and decisions |
| `tests/` | Workspace-level architecture tests and container test support |
| `site/` | Documentation-site application |

Hodor is a modular monolith. Domain and application crates define bounded contexts and ports. Adapter crates connect those ports to PostgreSQL, cryptography, HTTP, LDAP, SMTP and telemetry. The [crate map](docs/architecture/crates.md) records the allowed dependencies. Architectural decisions live in [docs/decisions](docs/decisions/README.md).

## Development

The repository pins its Rust toolchain in [rust-toolchain.toml](rust-toolchain.toml). Integration tests require Docker. Frontend development requires Node.js 24 or newer with npm.

Run the core checks used by continuous integration.

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check
cargo machete
```

Install `cargo-deny` and `cargo-machete` before running the final two commands. Frontend packages have their own locked dependencies and scripts. Follow [local setup](docs/development/local-setup.md) for browser tests, development services, ports and configuration.

## Documentation map

| Question | Start here |
|---|---|
| What does Hodor do? | [User guide](docs/guide/README.md) and [how Hodor works](docs/guide/how-hodor-works.md) |
| What is implemented? | [Progress](docs/product/progress.md), [roadmap](docs/product/roadmap.md) and [changelog](CHANGELOG.md) |
| How is the system structured? | [Architecture overview](docs/architecture/overview.md), [domain model](docs/architecture/domain-model.md) and [crate map](docs/architecture/crates.md) |
| How do clients call Hodor? | [API conventions](docs/api/api-spec.md), [interaction interface](docs/api/interaction-api.md) and [administration interface](docs/api/admin-api.md) |
| How does authorization work? | [Authorization guide](docs/guide/authorization/README.md) and [authorization context](docs/architecture/contexts/authorization.md) |
| How do I integrate a service mesh? | [Service-mesh guide](docs/operations/service-mesh.md) and [`hodor-ext-authz`](docs/operations/hodor-ext-authz.md) |
| How are tenants isolated? | [Multi-tenancy](docs/architecture/multi-tenancy.md) |
| How do I operate Hodor? | [Quick start](docs/operations/quick-start.md), [Docker installation](docs/operations/install-with-docker.md), [Kubernetes installation](docs/operations/install-on-kubernetes.md) and [deployment](docs/operations/deployment.md) |
| How do I contribute? | [Local setup](docs/development/local-setup.md) and [development conventions](docs/development/conventions.md) |

## Contributing

Documentation is part of the implementation contract. A change to behavior starts with the page in `docs/` that specifies it. Follow the [development conventions](docs/development/conventions.md), use Conventional Commits and run the checks above before opening a pull request against `develop`.

## License

Hodor is available under the [MIT License](LICENSE).
