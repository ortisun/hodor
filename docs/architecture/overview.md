# Architecture overview

Hodor is a **modular monolith**: a Rust workspace in which each bounded context is a crate with its own domain and use cases, and infrastructure enters through ports (traits) implemented in adapter crates. Three binaries share the same crates: `hodor-server` (HTTP), `hodor-worker` (background jobs) and `hodor-cli` (operations).

## Architectural style

Each context crate has three modules and nothing else:

| Module | Contains | May depend on |
|---|---|---|
| `domain` | Aggregates, value objects, events, rules | `kernel` |
| `application` | Use cases, outbound ports (traits), command and query data transfer objects | `domain`, `kernel`, the public API of upstream contexts |
| `api` (re-export) | Public facade: the use cases and types other crates may use | — |

Rules:

1. The domain does not know Axum, SQLx, Redis or Tokio, and does not use `serde_json::Value` as a rule type.
2. A context sees another only through its `api` facade; each crate's `domain` module is `pub(crate)`.
3. Dependencies between contexts form a fixed acyclic graph, described in [crates.md](crates.md) and checked in continuous integration.
4. There is no generic mapper layer: the Postgres adapter turns rows into aggregates directly; `protocol-http` turns HTTP data transfer objects into commands.
5. Every port method that touches tenant data takes a `TenantContext`. There is no "global" repository for tenant data.
6. Side effects across contexts go through domain events written to an outbox in the same transaction.

## C4 Level 1: Context

![The context of Hodor: on the left, who uses it (a person, a tenant administrator, a platform operator) and what asks it (applications, workloads and agents, SCIM clients); in the middle, Hodor, the identity provider, authorization server and policy decision point; on the right, what it calls (social and enterprise identity providers and directories, Open Policy Agent, key management services, email and text messages, webhooks and security event systems)](../images/diagrams/system-context.svg)

1. People use Hodor directly: a person signs in, uses multi-factor authentication and manages the account; a tenant administrator configures the tenant; a platform operator runs and upgrades Hodor.
2. Programs ask Hodor: applications through OAuth, OpenID Connect, SAML and the Authorization API (web, single-page, mobile and backend applications); workloads and artificial intelligence agents through client credentials and token exchange; SCIM clients, such as human resources systems and upstream identity providers, through SCIM 2.0.
3. Hodor calls out: social identity providers (Google, Microsoft, GitHub, Apple, GitLab, LinkedIn, Facebook) through OpenID Connect and OAuth 2.0; enterprise identity providers and directories (Entra ID, Okta, Active Directory Federation Services, LDAP and Active Directory) through OpenID Connect, SAML and LDAP over TLS; Open Policy Agent for decisions, bundles and logs; an external key management service (Amazon Web Services, Google Cloud, Azure, Vault) to sign and wrap keys; email and text message providers through SMTP and their interfaces; webhooks and security event management systems with audit events.

## C4 Level 2: Containers

![The containers of Hodor, as a deployment. At the top, the browser holds auth-ui (the hosted pages), admin-console and account-console, which is planned. The browser asks hodor-server, inside Hodor, for pages and interfaces. Hodor holds hodor-server and hodor-worker. Both read and write the data stores: PostgreSQL, for state, the outbox and audit, and Redis, optional, for caches, rate limits and replay protection. hodor-server and Open Policy Agent, a sidecar or a remote service, exchange decisions, bundles and logs. Hodor sends telemetry to the OpenTelemetry collector and calls identity providers, key management, email and security event systems. On the right, the platform operator uses hodor-cli, which works on PostgreSQL](../images/diagrams/containers.svg)

- **Browser**: the three frontends run in the browser. `auth-ui` is the hosted pages. `account-console` is planned ([the roadmap](../product/roadmap.md#console-delivery)).
- **Hodor**: `hodor-server` (Axum) serves the protocols, the interfaces and the consoles' backend-for-frontend. `hodor-worker` runs the background jobs: the outbox, webhooks, cleanup, key rotation, LDAP synchronization and the building of Open Policy Agent bundles.
- **Data stores**: PostgreSQL keeps the state, the outbox, audit and the counters of [limits on requests](contexts/tenant.md#limits-on-requests). Redis, optional, keeps caches and replay protection.
- **What Hodor calls**: Open Policy Agent, as a sidecar or a remote service; the OpenTelemetry collector; identity providers, a key management service, SMTP and security event management systems. Both `hodor-server` and `hodor-worker` send telemetry and call the outside services; only `hodor-server` talks to Open Policy Agent.
- **The operator** runs `hodor-cli` for migrations, bootstrap and operations; it works directly on PostgreSQL.

Decisions embedded in the diagram:

- `hodor-server` serves the three frontends as static assets on the tenant's own origin. `auth-ui` never receives tokens: it talks to a cookie-protected *interaction API*.
- `admin-console` and `account-console` are OpenID Connect clients of Hodor itself through a backend-for-frontend inside `hodor-server` (session cookie, no token in the browser). See [Decision 0011](../decisions/0011-frontends-bff.md).
- Open Policy Agent **pulls** bundles from Hodor and **pushes** decision logs and status to it: Hodor implements the service APIs Open Policy Agent expects.
- Redis is optional. Without it, caches are per-node in memory, and limits on requests and replay protection use PostgreSQL, so that every node counts together.

## C4 Level 3: Components

### `hodor-server`

![How hodor-server answers a request. A browser or an application sends the request to the middleware of protocol-http: tenant resolver, request identifier, rate limit, CSRF protection, security headers and authentication. The middleware passes it to one group of protocol-http routes: OAuth and OpenID Connect, the interaction interface for sign-in, multi-factor authentication and consent, the administration interface, the account interface, the Authorization API, the Open Policy Agent service for bundles, logs and status, SCIM and SAML. The routes call the contexts: tenant, identity, credential, session, authentication, federation, oauth, provisioning, keys, authorization, audit, notification and webhooks. The contexts reach the adapters through ports: adapters-postgres, adapters-redis, adapters-crypto, adapters-kms, adapters-http, authorization-native and authorization-opa](../images/diagrams/server-request-pipeline.svg)

1. A browser or an application sends a request to `hodor-server`.
2. The middleware of `protocol-http` resolves the tenant, gives the request an identifier, counts the request against [the limits on requests](contexts/tenant.md#limits-on-requests), applies CSRF protection and the security headers, and authenticates the caller. It then passes the request to one group of routes.
3. The routes call the use cases of the contexts, as the table below says.
4. The contexts reach the adapters only through ports.

| Routes | Contexts they call |
|---|---|
| OAuth and OpenID Connect | `oauth` |
| Interaction interface: sign-in, multi-factor authentication, consent | `authentication`, `federation`, `oauth` |
| Administration interface | `tenant`, `identity`, `oauth`, `federation`, `authorization`, `audit`, `keys`, `webhooks` |
| Account interface | `identity`, `credential`, `session`, `oauth` |
| Authorization API | `authorization` |
| Open Policy Agent service: bundles, logs, status | `authorization` |
| SCIM | `provisioning`, `oauth` |
| SAML | — |

The composition root (`apps/hodor-server/src/main.rs`) is the only place that knows concrete adapter types. It builds an `AppState` holding one `Arc<dyn Port>` per port and hands it to `protocol-http`.

### `authentication` context

![The parts of the authentication context. StartAuthentication starts the FlowEngine, which interprets the flow graph. The FlowEngine keeps the AuthTransaction, the flow state with a short time to live; asks the AttemptGuard about lockout and rate limits; asks the AuthenticatorRegistry, which holds the authenticators: PasswordAuthenticator, TotpAuthenticator, WebAuthnAuthenticator, ExternalIdpAuthenticator implemented in federation, and WasmActionAuthenticator in plugin-runtime; asks the RiskEvaluator; and ends with CompleteAuthentication, which creates or elevates the session](../images/diagrams/authentication-flow-engine.svg)

1. `StartAuthentication` hands the sign-in to the `FlowEngine`, which interprets the flow graph.
2. The engine keeps the flow's state in an `AuthTransaction`, which has a short time to live.
3. The `AttemptGuard` applies lockout and the rate limit.
4. The engine asks the `AuthenticatorRegistry` for the authenticator of the current step.
5. The authenticator checks the proof: `PasswordAuthenticator`, `TotpAuthenticator`, `WebAuthnAuthenticator`, `ExternalIdpAuthenticator` (implemented in `federation`) or `WasmActionAuthenticator` (in `plugin-runtime`).
6. The `RiskEvaluator` weighs the attempt's risk.
7. `CompleteAuthentication` creates the session, or elevates the one that exists.

`Authenticator` is the context's service provider interface: `federation` and `plugin-runtime` implement it, which keeps `authentication` free of dependencies on them.

### `oauth` context

An authorization request:

![How the oauth context answers an authorization request. AuthorizeRequest validates the client, the redirect, PKCE and pushed authorization requests. If the session does not satisfy acr, max_age and prompt, the answer is an interaction for sign-in or step-up. If it does, and the consent does not cover the scopes, the answer is an interaction for consent. If both are enough, the context issues an authorization code](../images/diagrams/oauth-authorization-request.svg)

A token request:

![How the oauth context answers a token request. The TokenRequest goes to the ClientAuthenticator, then to the GrantHandler of its grant_type, then to the TokenIssuer, which applies the claims mappers and signs through the keys context, and finally to the Grant and the RefreshTokenFamily](../images/diagrams/oauth-token-request.svg)

### `authorization` context

See [authorization.md](authorization.md).

## Cross-cutting concerns

| Concern | Where it lives | How |
|---|---|---|
| Tenant identification | `protocol-http` (middleware) | Host or `/tenants/{slug}` prefix → `TenantContext` in request extensions. The lookup goes through the `TenantResolver` trait, implemented by the composition root, so `protocol-http` depends on no adapter |
| Transactions | `kernel` + adapters | `UnitOfWork` port in `kernel`: the use case begins it, passes it to repositories, records events on it and commits. It is a trait object; an adapter downcasts it to reach its own transaction, which is bound to the tenant with a transaction-local `app.tenant_id` |
| Domain events | `kernel` + `adapters-postgres` | `DomainEvent` written to `outbox` in the transaction; `hodor-worker` dispatches |
| Errors | `kernel` | Typed `DomainError` per context; `protocol-http` translates to RFC 9457 or an OAuth error |
| Time and randomness | `kernel` | `Clock` and `RandomSource` ports, replaceable in tests |
| Secrets in memory | `kernel` | `Secret<T>`: redacted `Debug`, zeroized on drop, no `Serialize` |
| Configuration | `apps/*` | Typed struct, validated at startup, injected |
| Observability | `observability` | OpenTelemetry bootstrap; spans created in `protocol-http` and in use cases |
