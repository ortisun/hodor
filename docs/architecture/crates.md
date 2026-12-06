# Workspace and dependency graph

## Consolidated structure

The specification proposes 26 crates. This design has 24: four merges and two additions, justified in [Decision 0002](../decisions/0002-crate-consolidation.md). Later additions are in the table below, each with its reason.

| Specification | Here | Reason |
|---|---|---|
| `kernel` + `shared` | `kernel` | Two "common" crates become a dumping ground; one small, reviewed crate instead |
| `oauth2` + `oidc` | `oauth` | OpenID Connect is a layer over the same endpoints; splitting forces shared types and a circular dependency |
| `federation` + `social-login` | `federation` | Social connectors are configuration plus small quirks over the same relying party mechanism |
| `consent` | module of `oauth` | Small aggregate with no other consumer |
| — | `keys` (new) | Rotation and JWKS are domain rules; `adapters-kms` only implements the port |
| — | `adapters-http` (new) | The single SSRF-protected outbound HTTP client, used by federation, Open Policy Agent, webhooks and JWKS fetching |
| — | `adapters-policy-check` (new) | Runs the `opa` binary for the policy lifecycle ([Decision 0026](../decisions/0026-policy-checks-in-a-sandbox.md)). A separate crate so that starting processes stays out of the Open Policy Agent engine, which is a context extension |
| — | `adapters-smtp` (new) | Delivers email for the notification context. A separate crate so that the mail library and its dependencies stay out of every binary that sends no mail |
| — | `adapters-sms` (new) | Hands text messages to Twilio or to an operator's relay for the notification context ([Decision 0134](../decisions/0134-hotp-text-messages-and-phone-numbers.md)). A separate crate so that what text messages need stays out of every binary that sends none |
| — | `adapters-geolocation` (new) | Places an address from the operator's database in the MaxMind DB format, held in memory and reloaded when the file changes, for the authentication context's risk signals ([Decision 0137](../decisions/0137-risk-signals-and-trusted-devices.md)). A separate crate so that the reader of the format stays out of every binary that places nothing. Issue-192, not built yet |
| — | `adapters-dns` (new) | Looks up the DNS records that prove a tenant's domains ([Decision 0123](../decisions/0123-verified-domains.md)). A separate crate so that the resolver library stays out of what does not resolve, and out of the guarded HTTP client, whose names are resolved by the operating system |
| — | `webhooks` (new) | Endpoints, subscriptions and deliveries of webhooks. A base context of its own rather than part of `notification`, which writes messages to people ([Decision 0032](../decisions/0032-webhooks.md)) |
| — | `tests/containers` (new) | How the integration tests start containers and reach their ports, in one place ([containers in tests](testing.md#containers-in-tests)). Test support, in no layer |

```text
hodor/
├── Cargo.toml                  # workspace, centralized dependencies and lints
├── rust-toolchain.toml
├── deny.toml                   # cargo-deny: licenses, advisories, sources
├── apps/
│   ├── hodor-server/          # HTTP composition root
│   ├── hodor-worker/          # jobs composition root
│   ├── hodor-cli/
│   ├── hodor-ext-authz/       # Milestone 11: Envoy's external authorization, over the Authorization API; no context crate
│   └── hodor-cert-manager-issuer/  # Milestone 12, optional: cert-manager's outside issuer; no context crate
├── crates/
│   ├── kernel/
│   ├── tenant/
│   ├── identity/
│   ├── credential/
│   ├── session/
│   ├── keys/
│   ├── authentication/
│   ├── federation/
│   ├── oauth/
│   ├── saml/                   # Milestone 2: checks SAML responses
│   ├── provisioning/           # Milestone 7: the SCIM server; later LDAP sync
│   ├── authorization/
│   ├── authorization-native/
│   ├── authorization-opa/
│   ├── audit/
│   ├── notification/
│   ├── webhooks/               # Milestone 8: webhooks
│   ├── plugin-runtime/         # Phase 8
│   ├── protocol-http/
│   ├── adapters-postgres/
│   ├── adapters-redis/
│   ├── adapters-crypto/
│   ├── adapters-kms/           # Milestone 12: OpenBao; Phase 9: the cloud's key management services
│   ├── adapters-http/          # Phase 3
│   ├── adapters-dns/           # Milestone 24: the records of verified domains
│   ├── adapters-geolocation/   # Milestone 26: places of addresses, from the operator's database
│   ├── adapters-ldap/          # Milestone 2: directories over LDAP
│   ├── adapters-policy-check/  # Milestone 5: the opa binary, for the policy lifecycle
│   ├── adapters-smtp/
│   ├── adapters-sms/           # Milestone 26: text messages, through Twilio or a relay
│   └── observability/
├── frontend/{admin-console,account-console,auth-ui}/
├── migrations/
├── deploy/{docker,kubernetes,helm}/
├── docs/
└── tests/{architecture,containers,integration,security,conformance,performance}/
```

A crate is created only when the phase that uses it starts. Milestone 1 creates `kernel`, `tenant`, `identity`, `credential`, `session`, `authentication`, `authorization`, `audit`, `notification`, `protocol-http`, `adapters-postgres`, `adapters-crypto`, `adapters-smtp`, `observability` and the three apps.

## Dependency graph

Arrows point from the dependent crate to the crate it uses.

![How the context crates depend on each other, in four layers. Layer 3, the context extensions: federation uses saml, authentication and identity; plugin-runtime uses authentication and oauth; authorization-native and authorization-opa use authorization. Layer 2, the orchestrating contexts: authentication uses credential, notification, identity, session and tenant; oauth uses identity, session, tenant and keys; provisioning uses identity; saml uses only kernel. Layer 1, the base contexts: credential, notification, identity, session, tenant, keys, authorization, audit and webhooks. Layer 0: kernel, which every crate above uses](../images/diagrams/context-crate-dependencies.svg)

Every crate of layers 1 to 3 also uses `kernel`; the picture draws those arrows as one.

The adapters and the apps use the crates of the lower layers. This table is the allow-list that the architecture test checks. Each adapter may also use `kernel`.

| Crate | Uses |
|---|---|
| `adapters-postgres` | `tenant`, `identity`, `credential`, `session`, `keys`, `authentication`, `federation`, `oauth`, `provisioning`, `authorization`, `authorization-opa`, `audit`, `notification`, `webhooks` |
| `adapters-redis` | `session`, `authentication`, `oauth`, `authorization` |
| `adapters-crypto` | `credential`, `keys`, `oauth`, `authorization-opa`, `webhooks`, `federation`, whose port `HmacSha256` it implements for Facebook's proof ([Decision 0126](../decisions/0126-facebook-linkedin-and-gitlab.md)) |
| `adapters-kms` | `keys` |
| `adapters-http` | `webhooks`, whose port `SyslogSender` it implements ([Decision 0121](../decisions/0121-alerts-and-audit-streams.md)) |
| `adapters-dns` | `tenant` |
| `adapters-geolocation` | `authentication` |
| `adapters-ldap` | `federation` |
| `adapters-smtp` | `notification` |
| `adapters-sms` | `notification` |
| `adapters-policy-check` | `authorization-opa` |
| `observability` | `kernel` only |
| `protocol-http` | `tenant`, `identity`, `credential`, `session`, `authentication`, `federation`, `oauth`, `provisioning`, `authorization`, `authorization-opa`, `audit`, `keys`, `webhooks` |
| `hodor-server`, `hodor-worker`, `hodor-cli` | Any crate: they are the composition roots |
| `hodor-ext-authz`, `hodor-cert-manager-issuer` | `observability` only |

## Layers and allowed edges

| Layer | Crates | May depend on |
|---|---|---|
| 0 — Kernel | `kernel` | Base libraries only (`uuid`, `time`, `thiserror`, `serde`) |
| 1 — Base contexts | `tenant`, `identity`, `credential`, `session`, `keys`, `audit`, `notification`, `authorization`, `webhooks` | Layer 0 |
| 2 — Orchestrating contexts | `authentication`, `oauth`, `provisioning`, `saml` | Layers 0 and 1 (edges listed in the graph) |
| 3 — Context extensions | `federation`, `authorization-native`, `authorization-opa`, `plugin-runtime` | Layers 0 to 2 (edges listed) |
| 4 — Adapters | `adapters-*`, `protocol-http`, `observability` | Layers 0 to 3; **never** another adapter |
| 5 — Apps | `apps/*` | Everything, but `hodor-ext-authz` and `hodor-cert-manager-issuer`: `hodor-observability` alone |

The crates in `tests/` support tests and are in no layer. `hodor-architecture-tests` depends on no workspace crate. `hodor-test-containers`, which starts the containers of the integration tests, depends on none either; any crate may use it in its development dependencies, and an adapter only behind its `testing` feature, as `adapters-postgres` and `adapters-ldap` do for `TestDatabase` and `TestDirectory`.

Explicit prohibitions:

- No crate in layers 0 to 3 depends on `axum`, `sqlx`, `redis`, `reqwest` or the Tokio runtime.
- `oauth` does not depend on `authentication`, nor the reverse.
- `authorization` does not depend on `identity`.
- No context depends on `audit`.
- `protocol-http` does not depend on `adapters-*`.
- `hodor-ext-authz` depends on no crate of the workspace but `hodor-observability`. It asks Hodor over the Authorization API like any application, so it holds no decision of its own and is released, scaled and upgraded apart ([Decision 0058](../decisions/0058-hodor-ext-authz.md#what-hodor-ext-authz-does)). It checks the signature of a bearer token itself, with `aws-lc-rs` directly and a small reading of JSON Web Signatures of its own, not with the keys or OAuth contexts ([Decision 0082](../decisions/0082-ext-authz-checks-the-signature.md)).
- `hodor-cert-manager-issuer` depends on no crate of the workspace but `hodor-observability`. It reaches Hodor over its token endpoint and the signing operation of the administration interface, as any program of the tenant would, and is released and run apart, in the clusters of the meshes ([Decision 0074](../decisions/0074-hodor-cert-manager-issuer.md)).
- Only `saml` depends on an XML library. It holds what Hodor does with SAML as computation on text, with no input or output: reading and checking a response, writing a request and metadata. When Hodor becomes a SAML identity provider, in Phase 6, that side is added to it.

`federation`, `authorization-opa`, `webhooks` and `oauth` need outbound HTTP, the last to send logout tokens and backchannel notifications. They use the `HttpClient` port defined in `kernel`, and `webhooks` and `oauth` also its `DestinationCheck`; `adapters-http` is its only implementation and enforces SSRF protection, timeouts and response size limits in one place.

## Automated checks

| Rule | Tool |
|---|---|
| Allowed edges between crates | A test in `tests/architecture` that reads `cargo metadata` and compares it to the allow-list |
| Forbidden dependencies per layer | Same test, over direct dependencies |
| Domain not exposed | `domain` is `pub(crate)`; `unreachable_pub` lint |
| No `unsafe` | `#![forbid(unsafe_code)]` through `[workspace.lints]` |
| Licenses and advisories | `cargo deny check` |
| Unused dependencies | `cargo machete` |

The checks of npm packages and GitHub Actions are in [the supply chain](../security/supply-chain.md).

## Candidate external dependencies

Each one is evaluated (maintenance, audits, open advisories, license) before it enters; the cryptography choice is in [Decision 0008](../decisions/0008-cryptography.md). Versions and advisory status must be re-checked at adoption time.

| Need | Candidate | Note |
|---|---|---|
| HTTP | `axum`, `tower`, `tower-http` | — |
| Database | `sqlx` (Postgres, compile-time checks with offline mode) | — |
| Password hashing | `argon2` (RustCrypto) | — |
| JWS signing, authenticated encryption, TLS | `aws-lc-rs` through `rustls` | Avoids the pure-Rust RSA implementation; see Decision 0008 |
| JOSE | A thin in-house layer over the primitive, or `jsonwebtoken` | Decide by spike in Phase 2 |
| WebAuthn | `webauthn-rs` | Has an external audit |
| OpenAPI | `utoipa` | Generated from code |
| Observability | `tracing`, `opentelemetry`, `tracing-opentelemetry` | — |
| LDAP | `ldap3` | Phase 6 |
| SAML | `xml-sec`, behind a narrow profile of Hodor's own | [Decision 0019](../decisions/0019-saml-signature-verification.md). Only `hodor-saml` may depend on it, or on any other XML library |
| WebAssembly | `wasmtime` (component model) | Phase 8 |
| JSON Schema of authorization details | Hodor's own checker of a closed profile of draft 2020-12, with `regex` for `pattern` | [Decision 0136](../decisions/0136-rich-authorization-requests.md), Issue-197. In the `oauth` domain, with no input or output; `jsonschema` and `boon` were set aside |
| X.509 certificate paths | `rustls-webpki`, with `x509-parser` to read a certificate's names | [Decision 0056](../decisions/0056-forwarded-client-identity.md). Only `adapters-crypto` checks a path, behind the OAuth context's `CertificateCheck` port |
| gRPC, Envoy's external authorization | `tonic`, `prost`, and `envoy-types` for Envoy's generated types | [Decision 0058](../decisions/0058-hodor-ext-authz.md). `envoy-types` ships the types compiled from Envoy's `.proto` files under the Apache License 2.0, so no build needs `protoc` or the network. Only `hodor-ext-authz` depends on them, and the server's tests, which call it |
| Kubernetes | `kube` and `k8s-openapi`, the Kubernetes client for Rust, with its controller runtime | [Decision 0074](../decisions/0074-hodor-cert-manager-issuer.md). Only `hodor-cert-manager-issuer` depends on them. cert-manager's resources are read as JSON of its own types, with no generated code |
