# Epics and development issues

Epics map to roadmap phases. Issues are written in full only for Milestone 1; later epics list their issues at story level and are refined when their phase is planned.

## Epic index

| Epic | Title | Phase | Requirements |
|---|---|---|---|
| Epic 0 | Foundation | 0 | Requirement-Maintainability, Requirement-Observability, Requirement-Security-07/08 |
| Epic 1 | Tenancy | 1 | Requirement-Tenancy-01, 04, 07 |
| Epic 2 | Identity | 1 | Requirement-Identity-01 to 06 |
| Epic 3 | Password credential | 1 | Requirement-Credential-01, 02, 08 |
| Epic 4 | Authentication and session core | 1 | Requirement-Authentication-01 to 04, Requirement-Session-01, 02 |
| Epic 5 | Audit and notification | 1 | Requirement-Audit-01, 02, 05, Requirement-Notification-01 |
| Epic 6 | Admin API and administrative role-based access control | 1 | Requirement-Authorization-11 |
| Epic 7 | Keys | 2 | Requirement-Key-01, 02 |
| Epic 8 | Applications and clients | 2 | Requirement-OAuth-22 |
| Epic 9 | OAuth 2.x core | 2 | Requirement-OAuth-01 to 07, 17 |
| Epic 10 | OpenID Connect | 2 | Requirement-OAuth-08, 10, 11, 20, 25, 26, 33, Requirement-Authentication-10 |
| Epic 11 | Consent | 2 | Requirement-OAuth-09 |
| Epic 12 | Admin console v1 | 2 | Requirement-Console-01 to 11 |
| Epic 13 | Federation core | 3 | Requirement-Federation-01, 02, 04, 05, 08 |
| Epic 14 | Social connectors | 3 | Requirement-Federation-03 |
| Epic 15 | Identity linking and routing | 3 | Requirement-Federation-06, 07, 09, Requirement-Identity-07 |
| Epic 16 | Multi-factor authentication and passkeys | 4 | Requirement-Credential-03 to 05, Requirement-Authentication-05 |
| Epic 17 | Flow engine authoring, step-up, risk | 4 | Requirement-Authentication-06 to 09, 11 |
| Epic 18 | Advanced sessions and account console | 4 | Requirement-Session-05, 06, Requirement-Identity-10 |
| Epic 19 | OAuth extensions (pushed authorization requests, DPoP, device, dynamic client registration) | 4 | Requirement-OAuth-12, 13, 15, 19 |
| Epic 20 | Authorization core and native engine | 5 | Requirement-Authorization-01 to 06, 10 |
| Epic 21 | Open Policy Agent integration and policy lifecycle | 5 | Requirement-Authorization-07 to 09 |
| Epic 22 | Workload and agent identity | 5 | Requirement-Workload-01, 02, Requirement-OAuth-16, 18, Requirement-Credential-06 |
| Epic 23 | Webhooks and security event management system | 5 | Requirement-Audit-04 |
| Epic 24 | SAML | 6 | Requirement-SAML-01 |
| Epic 25 | LDAP and Active Directory | 6 | Requirement-LDAP-01 |
| Epic 26 | SCIM | 6 | Requirement-SCIM-01 |
| Epic 27 | Governance | 7 | Requirement-Tenancy-06, Requirement-Console-12 |
| Epic 28 | Plugin runtime | 8 | Requirement-Plugin-01 |
| Epic 29 | Software development kits, Terraform, developer portal | 8 | Requirement-Workload-03 |
| Epic 30 | Production readiness | 9 | Requirement-Key-03, 06, Requirement-Operations, Requirement-Performance |
| Epic 31 | Workload certificates and SPIFFE | 6 | Requirement-OAuth-14, 23, Requirement-Workload-04, 05 |
| Epic 32 | Service mesh integration | 8 | Requirement-Authorization-12, Requirement-Workload-06, Requirement-Operations-08 |
| Epic 33 | Certificate authority per tenant | 6 | Requirement-Key-04 |
| Epic 34 | Signed and encrypted requests and answers | 4 | Requirement-OAuth-24, 27, 28, 29, 30 |
| Epic 35 | FAPI security profiles | 4 | Requirement-OAuth-31, 34 |
| Epic 36 | Client-initiated backchannel authentication | 4 | Requirement-OAuth-32 |
| Epic 37 | OpenID certification | 9 | Requirement-Operations-09 |

## Milestone 1: Walking skeleton

**Goal**: a user registers, verifies an email, signs in with a password and gets a session in a tenant, with tenant isolation, audit and observability proven. It covers Phase 0 and the thinnest slice of Phase 1. No OAuth, no multi-factor authentication, no console beyond the login pages.

**Demo script**: create two tenants with the command-line tool; register a user in each with the same email; verify by email link; sign in; see the session; fail a login five times and get locked out; show that tenant A's session cookie and admin token are rejected at tenant B; show the audit trail and a trace for the login.

Each issue is small, has an acceptance test, and depends only on the issues named.

### Slice A — Foundation (Epic 0)

Issue-34 was added after planning, when wiring the worker turned out to be a piece of work of its own; it keeps its number out of sequence.

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-01 | Workspace skeleton: `Cargo.toml` with shared dependencies and lints, `rust-toolchain.toml`, `deny.toml`, empty `kernel`, three app stubs | `cargo build`, `clippy -D warnings`, `cargo deny check` pass | — |
| Issue-02 | Continuous integration pipeline: format, lint, deny, build, test; caching | A pull request runs all stages | Issue-01 |
| Issue-03 | Architecture test: allowed crate edges and forbidden dependencies from `cargo metadata` | Adding `sqlx` to a context crate fails the test | Issue-01 |
| Issue-04 | `kernel`: typed UUIDv7 identifiers, `TenantContext`, `Clock`, `RandomSource`, `Secret<T>`, `DomainError`, `DomainEvent`, pagination types | Unit tests; `Secret` does not appear in `Debug` output | Issue-01 |
| Issue-05 | `adapters-postgres` base: pool, `UnitOfWork` with `SET LOCAL app.tenant_id`, migration runner in `hodor-cli`, database roles, testcontainers harness | A transaction opened for tenant A cannot read a test row of tenant B; without the setting, zero rows | Issue-04 |
| Issue-06 | Schema lint test over the catalog (tenant column, forced row-level security, composite keys, allow-list) | A table created without row-level security fails the test | Issue-05 |
| Issue-07 | Outbox: table, write API inside `UnitOfWork`, worker dispatcher with `SKIP LOCKED`, idempotent handler registry | An event is delivered once per handler despite a killed worker; two workers do not double-process | Issue-05 |
| Issue-08 | `observability`: tracing, OTLP export, JSON logs, request identifier and tenant on spans | A request produces one trace with a database span | Issue-01 |
| Issue-09 | `protocol-http` base: Axum app, tenant resolver middleware (path prefix), error mapping to RFC 9457, security headers, body limits, health endpoints, graceful shutdown | Unknown tenant returns a uniform 404; problem documents validate; SIGTERM drains | Issue-04, Issue-08 |
| Issue-10 | Container image and Compose file: server, PostgreSQL, migrations, VictoriaMetrics | `docker compose up` gives a healthy server | Issue-09 |
| Issue-34 | Run the outbox dispatcher in `hodor-worker`: configuration, telemetry, polling loop, health endpoints, graceful stop; added to the Compose stack | An event written to the outbox is marked delivered by a running worker; SIGTERM stops it after the current batch with exit code 0 | Issue-07, Issue-09, Issue-10 |

### Slice B — Tenancy (Epic 1)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-11 | `tenant` domain: `Tenant`, slug rules, status transitions, typed `TenantSettings` with defaults | Unit and property tests for transitions and slug validation | Issue-04 |
| Issue-12 | Tenant persistence and platform directory (resolve by slug) | Contract suite on fake and Postgres | Issue-05, Issue-11 |
| Issue-13 | `hodor-cli tenant` commands (create, create-system, list, suspend, reactivate) and the server's tenant resolver over the directory | A created tenant answers on its path; a suspended tenant refuses requests with a distinct error | Issue-09, Issue-12 |

### Slice C — Identity (Epic 2)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-14 | `identity` domain: `User`, lifecycle, `Identifier` with normalization (email, username), invariants | Property tests: normalization idempotent, uniqueness after normalization | Issue-04 |
| Issue-15 | User repository (Postgres + fake) with the tenant-isolation contract cases | Same email registers in two tenants; duplicate in one tenant is rejected | Issue-05, Issue-14 |
| Issue-16 | Use cases: create user, add and verify identifier, suspend, reactivate; events to outbox | Each use case emits its event in the same transaction | Issue-07, Issue-15 |

Groups and organizations are Phase 1 but outside Milestone 1.

### Slice D — Password credential (Epic 3)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-17 | `credential` domain: `PasswordCredential`, policy check, history, `PasswordHasher` port | Unit tests with a fake hasher | Issue-04 |
| Issue-18 | `adapters-crypto`: Argon2id hasher with versioned parameters, bounded blocking pool and semaphore, dummy-hash verification | PHC round pending authorization; rehash on old parameters; saturation returns a typed overload error | Issue-17 |
| Issue-19 | Credential repository and use cases: set, verify, change password | Contract suite; change revokes history beyond depth | Issue-05, Issue-17 |

### Slice E — Authentication and session (Epic 4)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-20 | `session` domain and repository: `SsoSession`, idle and absolute timeouts, revoke; hashed identifier | Property test: no touch sequence passes absolute expiry | Issue-05 |
| Issue-21 | `authentication` domain: `AuthFlow` definition and validation, `AuthTransaction`, `Authenticator` service provider interface, flow interpreter with the built-in `identifier → password` flow | A flow with an unreachable completion fails validation; a transaction cannot skip a required step | Issue-04 |
| Issue-22 | `PasswordAuthenticator` and `AttemptGuard`: login attempts, per-account and per-IP limits, progressive lockout | Lockout after the configured failures; unknown user and wrong password are indistinguishable in response and within timing tolerance | Issue-16, Issue-19, Issue-21 |
| Issue-23 | Complete authentication: create session, rotate identifier, emit events | Session exists with `auth_time`, `acr`, `amr`; transaction consumed once under concurrency | Issue-20, Issue-22 |
| Issue-24 | Interaction API: start, get state, submit step, cancel; session cookie; CSRF token | End-to-end login over HTTP; missing CSRF token rejected; cookie flags asserted | Issue-09, Issue-23 |
| Issue-25 | Registration and email verification flow; password recovery flow; verification tokens | Token single use under concurrency; recovery answers identically for unknown email | Issue-24, Issue-27 |
| Issue-26 | Logout and session listing for the current user | Revoked session is rejected on the next request | Issue-24 |

### Slice F — Audit, notification, admin (Epic 5, Epic 6)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-27 | `notification`: email port, SMTP adapter, template rendering per locale, delivery through a worker job | Verification email captured by a test SMTP server | Issue-07 |
| Issue-28 | `audit`: record model, hash chain per tenant, handler subscribed to all events, append-only grants | Chain verifies; `UPDATE` by the app role fails; canary secret never appears | Issue-07 |
| Issue-29 | Minimal Admin API: users (create, get, list, suspend), sessions (list, revoke), audit (list), guarded by fixed admin roles on the native check | Every route rejects no token, wrong role and another tenant's token; cases generated from the OpenAPI document | Issue-16, Issue-20, Issue-28 |
| Issue-30 | Bootstrap admin: Command-line tool creates the first tenant administrator and issues a short-lived admin API token | Token works only in its tenant | Issue-13, Issue-29 |

The admin token in Issue-30 is a stopgap (an opaque, hashed API key with an admin role); it is replaced by OAuth access tokens in Phase 2.

### Slice G — Hosted user interface and acceptance

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-31 | `auth-ui` scaffold served by the server: login, registration, recovery pages driven by the Interaction API; Content Security Policy | Playwright: register, verify, login, logout; no Content Security Policy violations; keyboard-only pass | Issue-24, Issue-25 |
| Issue-32 | Cross-tenant security suite: request replay across tenants, cookie and token cross-use | Suite passes and runs in continuous integration | Issue-29, Issue-31 |
| Issue-33 | Milestone demo script and operator quick-start document | The demo runs from a clean checkout following the document | all |

### Order of work

![The order of work of Milestone 1: Slice A, Foundation, Issue-01 to Issue-10 and Issue-34, comes first. Slice B, Tenancy, Slice C, Identity, Slice D, Password credential, and the audit and notification half of Slice F follow Slice A. Slice E, Authentication and session, follows all four. The Admin API half of Slice F follows Slice E, and Slice G, Hosted user interface and acceptance, follows Slice E and the Admin API](../images/diagrams/milestone-1-order-of-work.svg)

Slices B, C, D and the first half of F are independent after A and can be done in parallel.

### Explicitly not in Milestone 1

OAuth and OpenID Connect, key management, groups and organizations, multi-factor authentication, federation, Redis, Open Policy Agent, admin and account consoles, custom domains, flow editing.

## Milestone 2: Signing in with external identities

**Goal**: a person signs in to a tenant with an account they already have somewhere else — a social login or any OpenID Connect provider, an LDAP directory, or a SAML identity provider — and ends with the same Hodor session as with a password. No account can be taken over by way of an external identity.

Built before Phase 2 at the project owner's request; [Decision 0017](../decisions/0017-external-identities-before-oauth.md) says what that pulls forward and what stays out.

**Demo script**: add an OpenID Connect provider to a tenant with the command-line tool; sign in through it and be created on first sign-in; sign in again and be recognized; show that an external identity with the email address of an existing local account is not let into that account; show that the provider of one tenant does nothing in another; sign in through an LDAP directory; sign in through a SAML identity provider; show a tampered SAML response refused.

### Slice H — What external identities stand on

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-35 | Secrets at rest: a `SecretBox` port in `kernel`; an authenticated-encryption adapter keyed from configuration, every ciphertext bound to its tenant and purpose and carrying the identifier of its key | A ciphertext opens only under its own tenant and purpose; a second configured key opens old ciphertexts while new ones use the first; a flipped bit is refused | — |
| Issue-36 | Outbound HTTP: an `HttpClient` port in `kernel` and `adapters-http`, the one guarded implementation: HTTPS only, the resolved address checked against private, loopback, link-local and metadata ranges and then used for the connection, no redirects, limits on size and time | Requests to each forbidden range are refused, including through a host name that resolves there and through a redirect; an oversized or slow answer is cut | — |
| Issue-37 | A sign-in completed by one external step: a flow may offer an alternative to its first steps; an authenticator may identify and prove in one step | The built-in flow still passes its suite; a flow with an external alternative completes with either path and never with half of each | — |

### Slice I — OpenID Connect and the social logins

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-38 | `federation` context: the identity provider with its encrypted secret, the link between a user and an external identity, storage under row-level security, contract suite | A secret is never read back; a link is found by provider and external subject only; tenant isolation cases pass | Issue-35 |
| Issue-39 | OpenID Connect relying party: discovery, key set with caching and refresh on an unknown key, ID token validation (signature, issuer, audience, authorized party, expiry, nonce), PKCE | Every invalid token of the test corpus is refused for the right reason, against a provider run by the test | Issue-36, Issue-38 |
| Issue-40 | Federated sign-in over HTTP: start and callback routes, the state of one pending authorization bound to the browser and the sign-in, creation on first sign-in, the rules against takeover | A whole sign-in against the test provider; a replayed or foreign callback is refused; an external identity never enters an existing account by its email address alone | Issue-37, Issue-39 |
| Issue-41 | Managing providers: administration interface and command-line tool | A provider is created, changed, disabled and listed; its secret is write-only | Issue-38 |
| Issue-42 | The pages: the providers a tenant offers on the sign-in page; the way back from a provider | Browser tests against a provider in the Compose stack, with the policy, accessibility and keyboard checks | Issue-40, Issue-41 |
| Issue-43 | Connectors: Google and Microsoft Entra ID for one organization (OpenID Connect, with a setting for a provider that does not say whether it vouches for an address), GitHub (its own kind, with the email interface). Apple moved out: it needs a private key Hodor signs with, which comes with the key domain of Phase 2 | Each connector's quirks are tested against answers shaped like the provider's; none is verified against the real provider in continuous integration | Issue-40 |

### Slice J — LDAP

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-44 | LDAP sign-in: a directory as an identity provider; search then bind over LDAPS, attribute mapping, creation on first sign-in, lockout as for passwords | Sign-in against a directory run by the test; a wrong password, an unknown person and an empty password are refused alike; a filter cannot be injected through the identifier | Issue-38, Issue-40 |
| Issue-45 | LDAP in the pages and in the administration interface | Browser test against a directory in the Compose stack | Issue-44 |

### Slice K — SAML service provider

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-46 | The spike of [Decision 0014](../decisions/0014-saml-deferred-with-spike.md): compare the ways to verify XML signatures, and decide | A decision record with the comparison and the choice | — |
| Issue-47 | The SAML attack corpus and the interoperability samples, before the feature code | The corpus exists as tests that fail for lack of an implementation | Issue-46 |
| Issue-48 | SAML service provider: metadata, the request, the assertion consumer, attribute mapping | The whole corpus is refused, each for the right reason; samples from common identity providers are accepted | Issue-40, Issue-47 |
| Issue-49 | SAML in the pages, the administration interface and the demonstration | Browser test against an identity provider in the Compose stack; the demonstration of the milestone passes | Issue-42, Issue-45, Issue-48 |

### Explicitly not in Milestone 2

Hodor as a SAML identity provider, synchronizing users and groups from LDAP, SCIM, routing by email domain, linking and unlinking from an account page, mapping external groups to roles, single logout, and everything of Phase 2.

## Milestone 3: Applications ask Hodor who someone is

**Goal**: an application registered in a tenant signs a person in through Hodor with the authorization code and PKCE, receives an ID token and an access token signed with the tenant's key, refreshes it, and can have it revoked; a service gets a token with its own credentials. Hodor passes the Basic OpenID Provider and Config OpenID Provider profiles of the OpenID conformance suite. Phase 2 of the roadmap, without pairwise subjects, claim mappers and back-channel logout ([Decision 0023](../decisions/0023-what-0.2.0-holds.md)).

**Demo script**: register an application and a client in a tenant with the command-line tool; sign in from an example application and see the consent page; read the ID token and call UserInfo; refresh, then present the old refresh token again and see the whole family revoked; get a token with client credentials; revoke an access token and see introspection say so; rotate the tenant's key and see the old key stay in the key set until its tokens expire; show a code, a token and a client of one tenant refused by another.

### Slice L — Keys (Epic 7)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-50 | `keys` context: key sets per tenant and use, versions with their states, the `KeyProvider` port and the local provider with envelope encryption; storage under row-level security and a contract suite | A version moves only along its states; one version is active per algorithm; a private key is never read back in the clear; tenant isolation cases pass | — |
| Issue-51 | Rotation and publication: a scheduled rotation in the worker under an advisory lock, the key set published with the overlap of retiring versions, revocation; the command-line tool and the administration interface | Two workers rotate once; a retiring version stays published until the longest token it signed has expired; a revoked version leaves at once | Issue-50 |
| Issue-52 | The secrets of Milestone 2 under managed keys: the `SecretBox` keyed from configuration gives way to the key domain, and existing ciphertexts are moved | Every provider secret opens after the move; a ciphertext of the old key is refused once the move is done | Issue-50 |

### Slice M — Applications and clients (Epic 8)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-53 | `oauth` context, its first part: applications, clients with their types, exact redirect addresses, allowed grants and authentication method, secrets shown once and kept as hashes with rotation and expiry, keys for `private_key_jwt`, resource servers with their scopes, the token policy | A public client has no secret and cannot be given one; a redirect address is matched by exact equality only; tenant isolation cases pass | — |
| Issue-54 | Managing applications: the administration interface, the command-line tool and the console pages for applications, clients and resource servers | A client is created, changed, its secret rotated and disabled; a secret is shown once and never again | Issue-53 |

### Slice N — OAuth 2.x core (Epic 9)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-55 | The authorization endpoint: the request checked before anything is shown, PKCE with S256 required, the hand-off to the sign-in and the return to the request, the authorization code kept as a hash and good for one use | Every malformed request of a test corpus is refused for its own reason, and only a request whose redirect address is registered is answered there; a second use of a code revokes the grant | Issue-53 |
| Issue-56 | The token endpoint: the four client authentication methods, the code redeemed with its verifier, JWT access tokens per RFC 9068 signed with the tenant's key, the audience restricted by resource indicators | A wrong verifier, a code of another client and a reused `private_key_jwt` assertion are refused; a token carries only the audiences asked for and allowed | Issue-51, Issue-55 |
| Issue-57 | Refresh tokens and client credentials: rotation on every use, the family revoked on reuse with a short window for a retried request, the client credentials grant | A rotated token presented again revokes the family; the same request retried inside the window gets the same answer | Issue-56 |
| Issue-58 | Revocation, introspection and metadata: RFC 7009 and RFC 7662 with the deny-list of `jti`, the authorization server metadata, limits on the endpoints | A revoked access token is reported inactive; a client cannot introspect or revoke another client's token; the metadata names only what is built | Issue-57 |

### Slice O — OpenID Connect (Epic 10)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-59 | The OpenID Provider: the ID token, claims by scope, UserInfo, `nonce`, `prompt`, `max_age`, `login_hint`, `ui_locales`, `acr` and `amr` from the session, Discovery | An ID token is checked by an independent library; `prompt=none` without a session answers `login_required` | Issue-56 |
| Issue-60 | Logout initiated by the relying party: the end-session endpoint with `id_token_hint` and registered addresses to return to | The session ends; an unregistered return address is refused | Issue-59 |
| Issue-61 | The OpenID conformance suite in continuous integration: Basic OpenID Provider and Config OpenID Provider | Both profiles pass against the image on every pull request | Issue-58, Issue-60 |

### Slice P — Consent and acceptance (Epic 11)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-62 | Consent: what a person agreed to per client and scope, with its history and expiry; revoking it revokes the grants; first-party clients skip it; the consent page in the hosted pages | A scope not agreed to is asked for; revoking a consent revokes its refresh tokens; browser tests with the policy, accessibility and keyboard checks | Issue-55, Issue-57 |
| Issue-63 | Acceptance: the cross-tenant suite extended to codes, tokens, clients and keys; the demonstration of the milestone with an example application | The suite and the demonstration pass in continuous integration against the image | all |

### Explicitly not in Milestone 3

Pairwise subject identifiers, claim mappers per client, back-channel and front-channel logout, opaque access tokens by default, pushed authorization requests, DPoP, the device grant, dynamic client registration, token exchange, Apple as an identity provider, signing in to the admin console with OpenID Connect.

## Milestone 4: Strong authentication

**Goal**: a person proves who they are with more than a password: a code from an authenticator application, a security key, or a passkey alone. A tenant can require a second factor, and an application can ask for a higher assurance in the middle of a session, which asks only for what is missing. Part of Phase 4 of the roadmap ([Decision 0023](../decisions/0023-what-0.2.0-holds.md)).

**Demo script**: enroll an authenticator application and get recovery codes; make the tenant require a second factor and sign in with the code; use a recovery code once and see it refused the second time; register a passkey and sign in with it alone; from the example application of Milestone 3, ask for a higher `acr` during a session and give only the second factor; show the `amr` of each token; show that an administrator can remove a person's factors and that it is in the audit log.

### Slice Q — Factors

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-64 | Conditional and optional steps in the flow engine; a tenant's policy that requires a second factor | The built-in flow still passes its suite; with the policy on, no sign-in completes with one factor, and with it off nothing changes | — |
| Issue-65 | TOTP: enrollment with its secret sealed at rest, verification with a window, a code used once refused again, attempts counted with the lockout | A code outside the window, a used code and a code of another person are refused; the secret is never read back | Issue-64 |
| Issue-66 | Recovery codes: generated at enrollment, kept as hashes, each good for one use, generated again on request | A used code is refused even when presented many times at once; generating again invalidates the old set | Issue-65 |
| Issue-67 | WebAuthn as a second factor: registration and assertion, the signature counter and the backup flags, no attestation required; a decision record on the library | A cloned authenticator is caught by its counter; an assertion for another origin or another challenge is refused | Issue-64 |
| Issue-68 | Passkeys: discoverable credentials as the first and only step, sign-in without typing an identifier | A person signs in with a passkey alone in a browser test with a virtual authenticator; a passkey of another tenant is not offered and not accepted | Issue-67 |

### Slice R — Step-up and the person's own factors

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-69 | Assurance levels: the tenant's `acr` values mapped to methods, the `amr` kept on the session; step-up from `acr_values` and `max_age`, which completes only the missing steps | A request for a higher `acr` asks for the second factor only; a token never claims an `acr` the session did not reach | Issue-59, Issue-65, Issue-67 |
| Issue-70 | Managing factors: the pages where a person adds and removes their authenticator application, passkeys and recovery codes after proving themselves again; an administrator removes a person's factors through the administration interface and the console | Removing the last factor under a policy that requires one is refused; every change is in the audit log | Issue-66, Issue-68 |
| Issue-71 | Acceptance: browser tests with a virtual authenticator, the cross-tenant suite extended to factors, the demonstration of the milestone | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 4

HOTP, magic links and one-time passwords by email or text message, risk signals, trusted devices, the flow editing interface with versions and simulation, session limits, the account console beyond factors, pushed authorization requests, DPoP, the device grant, dynamic client registration.

## Milestone 5: The authorization engine

**Goal**: an application asks Hodor whether a subject may do something to a resource and gets an answer it can trust: from Hodor's native engine with roles and conditions, or from Open Policy Agent with the tenant's policies, published, simulated and rolled back through Hodor. A failing engine never answers allow. Part of Phase 5 of the roadmap ([Decision 0023](../decisions/0023-what-0.2.0-holds.md)).

**Demo script**: define a resource server's permissions and roles, assign a role to a person and to a client; evaluate from the example application with a token and get allow and deny with their reasons; add a condition and see it change the answer; bind another resource server to Open Policy Agent, publish a policy, simulate a draft against past decisions, publish it, roll it back; stop Open Policy Agent and see deny with an indeterminate reason; read the decision log; show that a token of one tenant cannot evaluate in another.

### Slice S — The native engine

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-72 | The engine contract of [Decision 0009](../decisions/0009-authorization-engine-contract.md): the request and the decision, the engine registry and the bindings per resource server, the source of the subject's attributes, indeterminate treated as deny | A request names no tenant of its own; asserted attributes are kept apart from resolved ones; an unbound resource server answers deny | Issue-53 |
| Issue-73 | Native role-based access control: permissions per resource server, roles with hierarchy and composites, assignments to users and clients scoped to the tenant or an application, the closure cached and dropped on change | A role cycle is refused; a revoked assignment stops allowing on the next decision; the fixed roles of the administration interface move onto it unchanged | Issue-72 |
| Issue-74 | Attribute-based access control conditions in Common Expression Language: a spike to choose the interpreter, conditions compiled when published, bounded cost, no input or output | A condition over subject, resource and environment changes the answer; a condition that is too costly is refused when published | Issue-73 |
| Issue-75 | The Authorization API: `evaluate`, `batch` and `simulate`, called with access tokens holding `authz:evaluate` and `authz:simulate`; the explanation only with `authz:explain` | A batch returns one result per request; a caller without `authz:explain` gets the reason code only; a token of another tenant is refused | Issue-58, Issue-74 |
| Issue-76 | The decision log: one format for both engines, per tenant full, sampled or deny only, masking by path, retention | A masked attribute is never stored; a simulated decision is never logged as real | Issue-75 |

### Slice T — Open Policy Agent

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-77 | `authorization-opa`: the adapter over the Data API, the decision path from the tenant and the binding, bounded time and retries, a circuit breaker, fail closed by default and fail open only per action and recorded; the capabilities file | Every failure of Open Policy Agent, slow, down, wrong answer, is a deny with an indeterminate reason; the path cannot be steered from the request | Issue-72 |
| Issue-78 | Bundles: the builder and its signature, the bundle endpoint with a credential per instance, the status and decision log endpoints | An instance pulls only its own tenant's bundle; an unsigned or changed bundle is refused by Open Policy Agent | Issue-77 |
| Issue-79 | The policy lifecycle: policies and immutable versions, draft, validation and tests with the `opa` binary in a sandboxed worker job, simulation against recorded decisions, publication, tracking of what each instance runs, rollback | A policy that does not compile or fails its tests is not published; a rollback is what instances run after their next pull | Issue-78 |
| Issue-80 | Managing authorization and acceptance: the administration interface, the command-line tool and the console pages for permissions, roles, assignments, bindings, policies and instances; the cross-tenant suite extended; the demonstration of the milestone | The suite and the demonstration pass in continuous integration against the image, with Open Policy Agent in the stack | all |

### Explicitly not in Milestone 5

Per-resource access control lists, relationship-based access control, assigning roles to groups or organizations, Hodor starting Open Policy Agent instances for tenants, token exchange, service accounts, agents, API keys, webhooks.

### After Milestone 5

0.2.0 is released when Milestone 5 is done, following [the release rules](../development/conventions.md#releases).

## Milestone 6: Hodor runs behind a load balancer and cleans up after itself

**Goal**: Hodor is deployed behind a load balancer and every client still has a limit of its own. Expired rows of every kind are removed without anyone asking. The image and the chart of a release are published, built by actions pinned to a commit. The first part of 0.3.0 ([Decision 0027](../decisions/0027-what-0.3.0-holds.md)).

**Demo script**: put a web server in front of the development stack, trusted as a proxy, and send requests through it as two clients behind a load balancer would. Ask for registrations from one until it is limited, and see the other still answered. Write a false address at the start of the limited client's header and see it still limited. Start a second worker that keeps nothing, sign out, and see the ended session and the delivered messages removed, with the audit chain still intact. At the tag of 0.3.0, pull the published image, check its signature, and install the published chart on a kind cluster.

### Slice U — Behind a load balancer

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-81 | The forwarded client address: trusted proxies named by address ranges, the client address read from `Forwarded` or `X-Forwarded-For` only when the connection comes from one of them, taking the nearest address that is not a trusted proxy; used by the attempt guard, the audit log, sessions and every limit; both installation packages configured for the web server in front of Hodor | A forwarded header from an untrusted peer is ignored; behind a trusted proxy two clients have separate lockouts; a chain of trusted proxies yields the first untrusted address; an unreadable header falls back to the connection's address and is counted | — |
| Issue-82 | One cleanup job in the worker for every kind of expired row: sessions, verification tokens, messages, pending WebAuthn registrations, authorization requests, codes and revoked grants, refresh token families, remembered client assertions, access token records, withdrawn and expired consents; a retention per kind, in batches, the rows of a pass locked so that two workers skip each other's, with a metric per kind | A row past its retention is removed and one within it is kept; two workers remove each row once; no audit record and no history row of consents is removed; a tenant's rows are removed inside that tenant | — |

### Slice V — What is shipped

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-83 | Continuous integration actions pinned by commit, kept current by Dependabot; the licenses of the pages' dependencies checked against an allowed list, as `cargo deny` checks those of the crates (Threat-General-15) | Continuous integration fails on an action named by tag and on a page dependency under a license that is not allowed | — |
| Issue-84 | The image and the chart published with each release: the image to the GitHub container registry with its software bill of materials and a signature, the chart as an OCI artifact; the installation pages install from them | A release tag publishes both; installing from them on a kind cluster passes the demonstration; the signatures check against the identity of the release workflow | Issue-83 |
| Issue-85 | Acceptance: the demonstration of the milestone, through a web server in front of the development stack; the published image and chart tried by hand at the tag of 0.3.0 | The demonstration passes in continuous integration against the image; the published image's signature checks and the chart installs on kind | all |

### Explicitly not in Milestone 6

A limit on sign-ins started from one network (its cause was fixed where SAML responses arrive), the export of the audit chain's head, traces of database calls, high availability.

## Milestone 7: Groups, organizations and SCIM

**Goal**: people of a tenant are gathered in groups and organizations, and roles are given to a group or scoped to an organization. A token carries the organization a person signed in for. A directory of a business customer provisions users and groups through SCIM, and a person it removes can no longer get in. The second part of 0.3.0 ([Decision 0027](../decisions/0027-what-0.3.0-holds.md)).

**Demo script**: create a group inside another group and see a cycle refused. Create an organization with a department, invite a person by email and accept the invitation. Assign a role to the group and evaluate for a member, then remove the member and see the next decision deny. Sign in from the example application for the organization and read `org_id` in the token. Provision a user and a group from a SCIM client, change them with PATCH, deactivate the user and see their session and refresh tokens end. Show a group, an organization and a SCIM token of one tenant refused by another.

### Slice W — Groups and organizations (Epic 2)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-86 | Groups in the identity context: tenant-level groups whose members are users and other groups, nesting bounded by a tenant setting, cycles refused, the effective groups of a user worked out from what is stored; storage under row-level security and a contract suite; events | A cycle is refused however it is made; nesting past the bound is refused; removing a member changes the effective membership in the same transaction; tenant isolation cases pass | — |
| Issue-87 | Organizations: organizations with a tree of units, a unit of kind department, memberships of users with their units, invitations by email kept as hashes, good for one use and expiring; accepting signs in or registers the person and makes the membership | An invitation is accepted once even when presented many times at once; an expired or withdrawn invitation is refused; a person is a member of several organizations of one tenant and of none in another | Issue-86 |
| Issue-88 | Managing groups and organizations: the administration interface, the command-line tool and the console pages | Every operation in the OpenAPI document is refused without its permission and answered for an administrator; every change is in the audit log | Issue-87 |
| Issue-89 | Roles through groups and organizations: assignments to a group, held by its effective members; roles scoped to an organization, counting in requests made in it; the organization asked for by the client, carried in `org_id`; the `groups` claim by scope | Removing a person from a group stops allowing on the next decision; a token never carries an organization the person is not a member of; a role scoped to one organization does not allow in another | Issue-86, Issue-87 |

### Slice X — SCIM (Epic 26)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-90 | The SCIM server: Users and Groups with the core and enterprise schemas, the discovery endpoints, filters read by a bounded parser, sorting and pagination; called with an access token holding the `scim` scope | Every filter of a test corpus is answered or refused for its own reason; a filter past the bounds is refused; a token of another tenant is refused; a resource of another tenant is answered like one that does not exist | Issue-86 |
| Issue-91 | Changing through SCIM: PATCH, bulk with a bounded number of operations and references between them, versions with entity tags, the tenant's deprovisioning policy, deactivate or delete, which ends the person's sessions and grants | A PATCH on a stale version is refused; a bulk request past the bound is refused whole; a deactivated user's refresh tokens stop working at once | Issue-90 |
| Issue-92 | Acceptance: the cross-tenant suite extended to groups, organizations, invitations and SCIM; the demonstration of the milestone | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 7

Delegated administration per organization, synchronizing groups from LDAP, SCIM as a client that provisions into other systems, a domain per organization for routing sign-ins, assigning roles to organizations as a whole.

## Milestone 8: Workloads, agents and webhooks

**Goal**: a service or an agent has an identity of its own in a tenant, with clients and API keys, and holds roles like a person. An agent acts on a person's behalf through token exchange, and every token and audit record says who acted for whom. A tenant receives Hodor's events at its own endpoints, signed and retried. The third part of 0.3.0 ([Decision 0027](../decisions/0027-what-0.3.0-holds.md)).

**Demo script**: create a service account, give it a client and an API key, and assign it a role. Evaluate with its token and with its key. Create an agent, exchange a person's token for one the agent holds on their behalf, and read the `act` claim and the audit record. See an exchange for a wider scope refused. Register a webhook endpoint, sign in, and see the event arrive signed. Stop the endpoint, see the retries and the dead letter, and deliver it again. Show a key and a webhook of one tenant refused by another.

### Slice Y — Workloads and agents (Epic 22)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-93 | Service accounts and agents: principals of a tenant that are not people, with their lifecycle and owners, holding clients of the client credentials grant and assigned roles like users | A service account cannot sign in through the interaction interface; disabling one stops its tokens at once; tenant isolation cases pass | — |
| Issue-94 | API keys: an identifiable prefix, kept as hashes, with scopes, an expiry, rotation with an overlap, revocation and the time of last use; accepted by the Authorization API and the administration interface | A revoked or expired key is refused; a key is shown once and never again; a key found in a public repository is recognized by its prefix | Issue-93 |
| Issue-95 | Token exchange (RFC 8693): a subject token and an actor token, the `act` chain with a bounded depth, a policy per client of what may be exchanged for which audience, scopes that may only narrow; the chain in the audit log | An exchange for a wider scope or another audience than allowed is refused; a chain past the bound is refused; a token of another tenant is refused as subject and as actor | Issue-93 |

### Slice Z — Webhooks (Epic 23)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-96 | Webhooks: endpoints and subscriptions by event type, events taken from the outbox, signed with a secret shown once and rotated with an overlap, delivered by the worker through the guarded outbound client with growing waits, set aside after a bound and delivered again on request | An endpoint at a private address is refused; a delivery that keeps failing is set aside and the others keep flowing; the signature checks with an independent library | — |
| Issue-97 | Managing workloads and webhooks, and acceptance: the administration interface, the command-line tool and the console pages; the cross-tenant suite extended; the demonstration of the milestone | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 8

The JWT bearer grant, rich authorization requests, workload identity federation from a cloud provider, export to a security event management system, the authorization profile of the Model Context Protocol.

## Milestone 9: What 0.2.0 left out

**Goal**: the parts of Phases 2, 4 and 5 that [Decision 0023](../decisions/0023-what-0.2.0-holds.md) set aside are built. Applications of different sectors cannot tell they share a person. A client gets the claims it is configured for. Applications are told when a person signs out. A person signs in with a code or a link sent by email. A person who has no second factor yet sets one up while signing in. An application grants access to one resource at a time. The last part of 0.3.0 ([Decision 0027](../decisions/0027-what-0.3.0-holds.md)).

**Demo script**: sign in to two example applications of different sectors and compare their `sub`. Add a claim mapper that puts a group into the ID token and read it. Sign out at Hodor and see both applications receive a logout token. Sign in with a code sent by email, then with a link, and see each refused the second time. Turn on the second factor policy and sign in as a person who has none: set up an authenticator application from its QR code during the sign-in and finish. Share one document with a group through an access control list and evaluate for a member and for someone else.

From here on, slices are named rather than lettered.

### Slice OpenID Connect (Epic 10)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-98 | Pairwise subject identifiers: a client's subject type, the sector from its redirect addresses or its sector identifier address fetched through the guarded outbound client; UserInfo, introspection and token exchange answer with the same identifier | Two clients of different sectors get different identifiers for one person; two of one sector get the same; the pairwise profile of the OpenID conformance suite passes | — |
| Issue-99 | Claim mappers per client: claims from attributes, memberships, organizations and constants, checked when saved; names Hodor sets cannot be mapped; a bound on the size of a token | A mapper that names `sub`, `iss` or `acr` is refused; a token past the bound is refused when the mapper is saved, not when it is issued | Issue-89 |
| Issue-100 | Back-channel logout: `sid` in ID tokens, logout tokens signed with the tenant's key and delivered by the worker to the addresses clients register, with retries | Every client with a session receives a logout token when the person signs out; the back-channel logout profile of the OpenID conformance suite passes | — |

### Slice Email, access lists and enrollment (Epics 16, 17 and 20)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-101 | One-time passwords and magic links by email: authenticators of the flow, the code and the link kept as hashes, good for one use and expiring, tied to the browser that asked, counted with the lockout | A code or a link is accepted once even when presented many times at once; a link opened in another browser does not sign that browser in; asking does not tell whether an address belongs to someone | — |
| Issue-102 | Per-resource access control lists in the native engine: entries naming a user, a group, a client or a service account, a permission and one resource of a resource server, evaluated with roles; managed through the administration interface and the command-line tool | An entry allows only on its resource; removing a person from a group named by an entry stops allowing on the next decision; an entry of another tenant is never read | Issue-89 |
| Issue-103 | Enrolling a second factor during a sign-in: under a tenant that requires one, a person who has none sets up an authenticator application, a security key or a passkey after the first factor, gets recovery codes, and the sign-in completes at multi-factor assurance | Under the policy, a person without a factor completes a sign-in only by enrolling one; enrolling is offered only after the first factor was proved; the sign-in cannot be completed by abandoning the enrollment | — |
| Issue-104 | Acceptance: the conformance profiles extended, the cross-tenant suite extended to sectors, mappers, codes, entries and enrollment, the demonstration of the milestone | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 9

One-time passwords by text message, HOTP, front-channel logout, relationship-based access control, rich authorization requests, the JWT bearer grant.

### After Milestone 9

0.3.0 is released when Milestone 9 is done, following [the release rules](../development/conventions.md#releases).

## Milestone 10: Workloads prove who they are with their certificates

**Goal**: a service account proves who it is to Hodor with the identity its service mesh or SPIRE already gave it, and needs no secret: a JWT-SVID as its client assertion, the certificate its sidecar presented in mutual TLS as the proxy in front of Hodor forwards it, or the identity Linkerd's proxy asserts. A token can be bound to the certificate. Each tenant trusts only the trust domains it names. The first part of 0.4.0 ([Decision 0028](../decisions/0028-what-0.4.0-holds.md)); how each way works is [Decision 0029](../decisions/0029-hodor-in-a-service-mesh.md#a-workload-proves-who-it-is-in-one-of-three-ways).

**Demo script**: on a kind cluster with SPIRE and Istio, give a tenant the SPIRE trust domain by its bundle endpoint and Istio's trust domain as checked by the mesh. Bind a service account's clients to one SPIFFE identifier of each. Get a token with a JWT-SVID, then with no credential at all from a workload whose sidecar presents its certificate, and read the `cnf` of the bound token. Present the bound token without the certificate and see it refused. Present a JWT-SVID twice, one of another trust domain and one with another tenant's issuer as audience, and see all three refused. Send `X-Forwarded-Client-Cert` from outside the mesh and see it ignored.

### Slice Trust domains and SPIFFE (Epic 31)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-105 | Trust domains of a tenant: a name and a bundle uploaded by an administrator, fetched from a SPIFFE bundle endpoint (`https_web`) through the guarded outbound client and refreshed by the worker, or marked as checked by the mesh; every change audited | A bundle that does not read is refused and the previous one stays; a bundle endpoint at a private address is refused; one tenant's trust domain is never read for another, even under the same name | Issue-93 |
| Issue-106 | SPIFFE client authentication with a JWT-SVID (`spiffe_jwt`, draft-ietf-oauth-spiffe-client-auth-03): a client of a service account bound to one SPIFFE identifier; the assertion checked against its trust domain's bundle, `aud` exactly the tenant's issuer, remembered by its hash until it expires; at the token, introspection and revocation endpoints; advertised in the metadata | An assertion of another trust domain, for another identifier, with another tenant's issuer as audience, or presented a second time is refused; the version of the draft is named in the metadata page | Issue-105 |

### Slice Mutual TLS (Epic 31)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-107 | The caller's identity from the proxy in front of Hodor: the one header the operator names, `client-cert` (RFC 9440), `x-forwarded-client-cert` (Envoy) or `l5d-client-id` (Linkerd), read only from a trusted proxy and from its nearest element; the methods `tls_client_auth` (RFC 8705), `spiffe_x509` and `linkerd_identity`; the chain checked against the bundle when the certificate is forwarded, the proxy relied on only for a trust domain checked by the mesh | The header from an untrusted peer is ignored; an element a caller wrote before the proxy's own is never read; a certificate that does not chain to the trust domain's bundle is refused; no header is read when none is named | Issue-105 |
| Issue-108 | Certificate-bound access tokens (RFC 8705): `cnf` with `x5t#S256` for a client that asks for them, from the forwarded certificate or Envoy's `Hash`; checked by UserInfo, introspection, the Authorization API and the administration interface; returned by introspection; refresh tokens of public clients bound too | A bound token presented without its certificate, or with another, is refused everywhere Hodor checks tokens; introspection returns `cnf` | Issue-107 |
| Issue-109 | Managing trust domains and the clients bound to identities, and acceptance: the administration interface, the command-line tool and the console pages; the cross-tenant suite extended to trust domains, bundles, assertions, forwarded identities and bound tokens; the demonstration of the milestone with SPIRE and Istio on kind | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 10

Prefix matches of SPIFFE identifiers, Kubernetes service account tokens as client authentication, signing a person in with a client certificate (Requirement-Authentication-12), Hodor ending TLS itself, workload identity federation from a cloud provider.

## Milestone 11: Hodor in a service mesh

**Goal**: a service mesh's proxies check Hodor's tokens and ask Hodor's decisions. Istio, Consul and Envoy Gateway ask through `hodor-ext-authz`. Linkerd gets a gateway in front, policies written from Hodor's roles, and applications that ask for themselves. Hodor runs inside a mesh with every client still limited apart. The second part of 0.4.0 ([Decision 0029](../decisions/0029-hodor-in-a-service-mesh.md)).

**Demo script**: on a kind cluster with Istio, protect an application with `RequestAuthentication` for the tenant's issuer and an `AuthorizationPolicy` of action `CUSTOM` pointing at `hodor-ext-authz`. Call it as a person who holds the role and as one who does not, and read both decisions in Hodor's record. Stop Hodor and see the call denied. On a kind cluster with Linkerd, put Envoy Gateway in front and do the same; then write the Linkerd policies for the application, apply them, and see a workload whose service account holds no role refused by Linkerd itself. Run Hodor inside each mesh and fail passwords from two addresses through the gateway until one is locked out, and see the other still sign in. Send a forwarded address from a workload that is not the gateway and see it ignored.

### Slice External authorization (Epic 32)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-110 | `hodor-ext-authz`: a binary of the workspace serving Envoy's external authorization over gRPC; the subject from the checked token's `sub` or from the caller's identity resolved to its service account; the resource and the action from route rules or from context per route; one client per application chosen by the destination's identity; authenticated to Hodor by its own mesh identity; denied on every failure; no cache; its own image and chart values | Its decision equals the one `evaluate` gives; Hodor unreachable, a destination with no client or a route with no rule each answer denied; a token of another tenant is refused; latency at the 99th percentile is measured and published | Issue-107 |

### Slice Linkerd (Epic 32)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-111 | Linkerd policies from Hodor's roles: `hodor-cli mesh linkerd-policy` writes, for one application, the `MeshTLSAuthentication` and the `AuthorizationPolicy` naming the Linkerd identities of the service accounts that hold a role on its resource server; written, never applied; says what changed since the last run | The output is accepted by the cluster on a dry run; a service account without a role, or of another tenant, never appears; a role taken away disappears from the next run | Issue-107 |

### Slice Inside a mesh (Epic 32)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-112 | Hodor inside a mesh: the identities of the ingress gateways named by the operator; the forwarded address read from the local proxy only when the caller's identity is one of them; the chart's values for Istio and Linkerd, the probes, the egress to identity providers and webhooks, and the network policy beside the mesh's own | Behind a gateway two clients have separate lockouts; a forwarded address sent by any other workload is ignored; the forwarded address is ignored when the identity header is absent | Issue-107 |
| Issue-113 | The service mesh guide, `docs/operations/service-mesh.md`: for Istio (sidecars and ambient), Linkerd, Consul and Envoy Gateway, how to check Hodor's tokens, ask its decisions, give workloads their identity at Hodor, and run Hodor inside; what was tried and what was not | Every example for Istio and Linkerd runs in the demonstration; the others are marked as not tried | Issue-110, Issue-111, Issue-112 |
| Issue-114 | Acceptance: the demonstration of the milestone with Istio and with Linkerd on kind | It passes in continuous integration against the image | all |

### Explicitly not in Milestone 11

A controller that applies Linkerd policies as roles change, a cache of decisions in `hodor-ext-authz`, Hodor answering Envoy's external authorization inside `hodor-server`, meshes other than Istio and Linkerd tried in continuous integration, Kuma and Cilium.

## Milestone 12: An optional certificate authority per tenant

**Goal**: a tenant that turns it on has a certificate authority of its own, whose key OpenBao holds and never lets out. It signs the intermediate certificates of the tenant's meshes, only for the tenant's trust domains, by hand or through cert-manager. Every mesh of the tenant then trusts one root, and Hodor trusts what it signed. The third part of 0.4.0 ([Decision 0030](../decisions/0030-optional-certificate-authority.md)).

**Demo script**: on an installation with the authority off, see that no route and no metadata mention it. Try to create an authority on the local key provider and see it refused. Start OpenBao, point Hodor's key provider at it, turn the authority on, create a tenant's authority for two trust domains and read its name constraints. Install `hodor-cert-manager-issuer` on a kind cluster with Istio and another with Linkerd, and let cert-manager keep Istio's `cacerts` and Linkerd's identity issuer current through it. Call a workload of the Linkerd cluster from one of the Istio cluster over mutual TLS under the one root. Ask for an intermediate for another tenant's trust domain, for one that is not an authority and for one past the bound, and see all three refused. Withdraw an intermediate and see Hodor stop trusting its workloads at once. Read the audit record of each signature.

### Slice The key provider (Epic 30)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-115 | The OpenBao key provider in `hodor-adapters-kms`: ECDSA P-256 keys made in the Transit secrets engine, not exportable, signing in the DER and JOSE encodings; one key per tenant and version; Hodor signed in by Kubernetes authentication or an AppRole, with a policy that allows nothing but signing and reading public keys on its mount; usable for the tenants' token signing keys too; OpenBao in the development stack and in continuous integration | A key's private part is never readable through Hodor's policy; material of one tenant or version is refused for another; with OpenBao down, signing fails and nothing falls back to the local provider; the contract suite of the key provider passes against it as against the local one | — |

### Slice The authority (Epic 33)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-116 | The certificate authority of a tenant: off unless the installation and the tenant turn it on; refused on the local key provider outside development; a root generated in OpenBao, or an intermediate under the tenant's own root; name constraints for its trust domains; its bundle published as a SPIFFE bundle endpoint under the tenant's issuer and trusted by Hodor's own trust domains; its own permissions; every signature audited | With the authority off nothing of it is reachable; the key never leaves the key provider; a certificate under it for a name outside its trust domains fails verification; one tenant's authority is never used for another | Issue-105, Issue-115 |
| Issue-117 | Signing intermediates: a certificate signing request checked for path length zero, names within the trust domains, name constraints never widened, the key and the lifetime bound; through the administration interface and `hodor-cli authority sign`; withdrawal, removed from Hodor's trust at once | Each refused request names its reason; a withdrawn intermediate's workloads are refused on the next request; the signature checks with an independent library | Issue-116 |

### Slice Meshes on the authority (Epic 33)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-118 | `hodor-cert-manager-issuer`: an outside issuer for cert-manager, written with the Kubernetes client for Rust, that signs through Hodor only approved requests for an authority, authenticated by its own identity through a client holding only the signing scope; its image, chart and permissions in the cluster | An unapproved request, or one that is not for an authority, is never sent to Hodor; Linkerd's identity issuer and Istio's `cacerts` are renewed without anyone acting | Issue-117 |
| Issue-119 | Acceptance: the demonstration of the milestone, an Istio cluster and a Linkerd cluster under one tenant's root on kind; the cross-tenant suite extended to authorities, requests and bundles | It passes in continuous integration against the image | all |

### Explicitly not in Milestone 12

Workloads' own certificates, short-lived certificates in exchange for an access token (Requirement-Key-05), ACME, EST, CMP and SCEP, certificates for people, revocation lists and OCSP, Consul, the cloud's key management services (Phase 9), the root keys of secrets at rest in OpenBao.

### After Milestone 12

0.4.0 is released when Milestone 12 is done, following [the release rules](../development/conventions.md#releases). If Milestone 12 slips, the owner may release 0.4.0 with Milestones 10 and 11 ([Decision 0028](../decisions/0028-what-0.4.0-holds.md#decision)).

## Milestone 13: Requests that say what they need

**Goal**: a client says what it needs in a signed request, by value, by reference or pushed to Hodor first, and asks for exactly the claims it wants, in the ID token or at UserInfo. A person has the standard claims of OpenID Connect. Every parameter of a request that the Basic OpenID Provider plan sends is honored rather than ignored. The first part of 0.5.0 ([Decision 0044](../decisions/0044-what-0.5.0-and-0.6.0-hold.md)); how requests are kept is [Decision 0045](../decisions/0045-request-objects-and-pushed-requests.md), and what the `claims` parameter may ask for is [Decision 0047](../decisions/0047-claims-and-the-person-s-claims.md).

**Demo script**: give a person a given name, a family name, a telephone number and a postal address on the account page. Send a client's request as a request object signed with its key and read the claims it asked for through `claims` in the ID token. Push a request, follow the reference in the browser, then send the reference again and see it refused. Send a request object signed by another client's key, a reference pushed by another client, and a reference of another tenant, and see all three refused. Ask through `claims` for a claim of a scope the person did not consent to and see it left out. Ask for `acr` as essential and see the person stepped up. Send `prompt=none` with the ID token of another person as `id_token_hint` and see `login_required`. Run the Basic plan and see no test skipped but those of the unsigned ID token.

### Slice Request objects and pushed requests (Epics 19 and 34)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-120 | Request objects by value (OpenID Connect Core, section 6, and RFC 9101): signed with the client's keys in `ES256`, `RS256` or `PS256`, unsigned only for a client whose `request_object_signing_alg` is `none`; `iss`, `client_id`, `aud`, `exp` and `nbf` checked; the parameters inside win, and those repeated outside must match; every check of the authorization endpoint applied to what was inside; discovery says so | A request object signed by another client's key, by another tenant's client, or not signed for a client that names an algorithm is refused with `invalid_request_object`; the Basic plan's request object tests pass instead of being skipped | — |
| Issue-121 | Pushed authorization requests (RFC 9126): `/tenants/{slug}/oauth2/par`, the client authenticated as at the token endpoint, checked when pushed, kept as a pending authorization request by the hash of its reference, used once, living 60 seconds unless the tenant sets 10 to 600; `require_pushed_authorization_requests` per client and as the tenant's default; at most 5 pending per client | A reference used twice, past its life, by another client or at another tenant is refused with `invalid_request_uri`; a pushed request that fails a check is answered at once, never at the redirect address; a client that requires pushed requests is refused without one | Issue-120 |
| Issue-122 | Request objects by reference at a client's address: `request_uris` registered on the client, fetched through the guarded outbound client only when the reference starts with one of them, at most 16 kibibytes within 5 seconds, no redirect followed, the hash after `#` checked (no longer since Issue-137: the fragment is not read, [Decision 0091](../decisions/0091-registered-keys-without-a-kid-and-request-object-addresses-with-a-hash.md)) | An address the client did not register is never fetched; an address that resolves to a private network is refused; content whose hash differs from the fragment is refused | Issue-120 |

### Slice Claims and the parameters of a request (Epics 2 and 10)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-123 | The standard claims of a person (Requirement-Identity-04): names, nickname, picture, website, gender, birth date, time zone, telephone number with whether it is verified, and postal address, each optional and bounded; edited on the account page, through the administration interface and the command-line tool, mapped from identity providers and SCIM; the scopes `address` and `phone` offered; UserInfo answers them | The suite's tests of `profile`, `address`, `phone` and every scope at once pass without warning or skip; no event or log carries a value; the export of a person's data holds them | — |
| Issue-124 | The `claims` parameter: a claim given only when a consented scope covers it, in the ID token, at UserInfo or both as asked; `acr` as essential read as `acr_values`; a `sub` with a value honored; `claims_locales`; at most 4 kibibytes and 64 claims; `claims_parameter_supported` true | `oidcc-claims-essential` passes; a claim of a scope the person did not consent to is never given; an essential `acr` steps the person up; a claim that would cross the bound of the ID token is left out, never cut | Issue-123 |
| Issue-125 | The parameters of a request completed: `id_token_hint` at the authorization endpoint, a hint of another person answered `login_required` with `prompt=none` and a new sign-in otherwise; `display`; `prompt=create`, which opens registration (Initiating User Registration via OpenID Connect); `default_max_age`, `require_auth_time` and `default_acr_values` of a client; the access token read from a form body at UserInfo (RFC 6750, section 2.2) | `oidcc-userinfo-post-body` passes without warning; a hint signed by another tenant is refused; `prompt=create` on a tenant closed to registration is answered as the specification says | — |
| Issue-126 | Acceptance: the Basic and Config plans with nothing skipped but what the target names; the cross-tenant suite extended to request objects, pushed references, `request_uris` and claims; the demonstration of the milestone | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 13

Encrypted request objects (Milestone 18), request objects required by a security profile (Milestones 17 and 18), `verified_claims` of OpenID Connect for Identity Assurance, custom attributes of a person, a telephone number as a login identifier (Phase 4).

## Milestone 14: Answers through the browser

**Goal**: a client gets its answer in any response type and response mode of OpenID Connect: an ID token through the browser, alone or with a code, in the fragment or posted as a form; an access token through the browser only when an administrator marked the client for it. UserInfo answers signed when a client asks. The second part of 0.5.0; the rules are [Decision 0046](../decisions/0046-responses-through-the-browser.md).

**Demo script**: make a single-page application's client with the response type `id_token` and sign in: the ID token in the fragment holds the person's name, as no access token came with it. Make a client with `code id_token`, check `c_hash` against the code, and redeem the code. Ask for `id_token token` with a client that is not marked and see `unauthorized_client`; mark it, see the finding on the security posture, and get an access token that lives five minutes. Ask for `form_post` and see the page post the answer. Ask UserInfo for a signed answer and check it against the key set. Run the Implicit, Hybrid and three Form Post plans.

### Slice Response types and modes (Epic 10)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-127 | An ID token through the browser: the response types `id_token`, `code id_token` and `none`, registered per client (`response_types`); the `fragment` mode; `nonce` required where an ID token is returned; `c_hash`, `at_hash` and `s_hash`; the claims of the scopes in the ID token when no access token comes with it; `query` refused for a type that returns a token | A type the client did not register is `unauthorized_client`; an ID token through the browser without `nonce` is never issued; `c_hash` and `at_hash` check with an independent library | Issue-124 |
| Issue-128 | An access token through the browser for a marked client: `token`, `id_token token`, `code token`, `code id_token token`; the mark set by an administrator, recorded and shown as a finding of the security posture; the token living five minutes at most and carrying only the scopes the mark allows; never with a refresh token | An unmarked client is refused; a client of a security profile cannot be marked; a refresh token is never issued through the browser; the finding disappears when the mark is removed | Issue-127 |
| Issue-129 | The `form_post` response mode: a page of Hodor's own that posts the answer and does nothing else, with its content security policy, `Cache-Control: no-store`, `Referrer-Policy: no-referrer` and a button for a browser without script | The page loads no other script and no resource of another origin; the three Form Post plans pass | Issue-127 |

### Slice Signed answers (Epic 34)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-130 | Signed UserInfo answers (`userinfo_signed_response_alg`) and every signing algorithm for a client's ID token and UserInfo: `RS256`, `PS256`, `ES256`, and `EdDSA` with keys on Ed25519 made by the key provider; discovery names them | A signed answer checks against the tenant's key set with an independent library; a client that names an algorithm the tenant cannot sign with cannot be saved | — |
| Issue-131 | Acceptance: the Implicit and Hybrid plans in every response type, the three Form Post plans; the cross-tenant suite extended to response types, marks and signed answers; the demonstration of the milestone | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 14

JWT Secured Authorization Response Mode and encrypted answers (Milestone 18), an access token through the browser for a client of a security profile, refresh tokens issued through the browser.

## Milestone 15: Clients that register themselves

**Goal**: a tenant that chooses so lets clients register themselves, with an initial access token an administrator handed out, with a software statement signed by an issuer it trusts, or openly within bounds, and always under its registration policy. A registered client reads, changes and removes its registration, and keeps its keys at an address of its own. The third part of 0.5.0; the rules are [Decision 0049](../decisions/0049-dynamic-client-registration.md).

**Demo script**: see the registration endpoint answer `404` in a tenant that has not turned it on. Turn it on with an application for registered clients and a policy that allows only the authorization code, then make an initial access token good for one registration. Register a client with it, read the registration back, change its name, and remove it. Register again with the same token and see it refused. Register with a software statement of an issuer the tenant trusts, and with one of another issuer. Register a client whose keys are at `jwks_uri`, rotate its key there, and see its next assertion accepted. Ask for the grant `client_credentials` and see the policy refuse it. Run the Dynamic and 3rd Party-Init plans.

### Slice Registration (Epic 19)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-132 | Turning registration on per tenant, the application of registered clients, the registration policy, and initial access tokens: shown once, kept as hashes, expiring, good for a number of registrations; through the administration interface, the command-line tool and the console | With registration off nothing of it is reachable and discovery names no endpoint; a token past its count or its expiry is refused; a token of another tenant is unknown | — |
| Issue-133 | The registration endpoint (RFC 7591 and OpenID Connect Dynamic Client Registration): every member Hodor supports, checked as an administrator's change is, the addresses Hodor will call checked by the guarded outbound client; `logo_uri`, `policy_uri` and `tos_uri` shown on the consent page; a registered client never first party; at most 10 registrations per minute per tenant and address | A member the policy does not allow is refused with `invalid_client_metadata`; a redirect address with a fragment is refused with `invalid_redirect_uri`; a `sector_identifier_uri` that does not list the redirect addresses is refused; the registration tests of the Dynamic plan pass | Issue-132 |
| Issue-134 | Managing a registration (RFC 7592): read, change and remove with the registration access token, replaced at every change; `initiate_login_uri` kept, HTTPS only, and used by the account page's list of applications to start a sign-in at the client (third-party initiated login) | A registration access token reads only its own registration; an old token is refused after a change; an `initiate_login_uri` that is not HTTPS is refused; the 3rd Party-Init plan passes | Issue-133 |
| Issue-135 | Software statements: issuers a tenant trusts, by keys or by `jwks_uri`; a statement's claims win over the body's; the policy still applies | A statement of an issuer the tenant does not trust, expired, or signed with `none` is refused; a statement trusted by one tenant is refused by another | Issue-133 |

### Slice Keys at an address (Epic 8)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-136 | A client's keys at its `jwks_uri`, for any client: fetched through the guarded outbound client, kept for an hour at most, fetched again for an unknown `kid` at most once a minute per client, no redirect followed | A key removed from the address stops being accepted within the hour; a burst of unknown `kid` values causes one fetch a minute; `oidcc-refresh-token-rp-key-rotation` passes | Issue-133 |
| Issue-137 | Acceptance: the Dynamic plan with the response types of 0.5.0, the 3rd Party-Init plan, the pairwise registration tests (`oidcc-registration-sector-uri`, `oidcc-registration-sector-bad`), the rotation of Hodor's own signing key by `hodor-cli` during `oidcc-server-rotate-keys`; the cross-tenant suite extended to initial access tokens, registration access tokens, software statements and `jwks_uri`; the demonstration of the milestone | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 15

Open registration in a tenant that holds a client of a security profile, registering clients of the client credentials grant or token exchange, `client_secret_jwt`, the registration of FAPI ecosystems (open banking directories), a page where a developer registers by hand.

## Milestone 16: Sign-out and session state through the browser, and the OpenID Connect certification

**Goal**: applications are told through the browser that a session ended, by front-channel logout, and can watch the session with session management. Every OpenID Connect and logout plan runs in continuous integration as [Decision 0051](../decisions/0051-conformance-runs-and-certification.md) says, and everything the owner needs to certify 0.5.0 is ready. The last part of 0.5.0; the browser's logout is [Decision 0050](../decisions/0050-logout-and-session-state-in-the-browser.md).

**Demo script**: sign in to two example applications, one with a front-channel logout address and one with session management. Sign out at the second: Hodor's page loads the first application's address in a frame with `iss` and `sid`, and the second's iframe answers `changed`. End the session from the administration interface and see that only back-channel logout reaches anyone. Read the nightly run of every plan. Run the certification script against a disposable deployment, read the configuration it prints for the hosted suite, and see it disable the clients and revoke the keys afterwards.

### Slice Logout through the browser (Epic 10)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-138 | The RP-Initiated plan in continuous integration, for each response type of 0.5.0, and what it finds; the logout plans run with every response type as the Foundation asks | The RP-Initiated and Back-Channel plans pass for each response type; every page the suite asks a screenshot of is Hodor's own error page or question | Issue-131 |
| Issue-139 | Front-channel logout: `frontchannel_logout_uri` and `frontchannel_logout_session_required` on a client; the signed-out page that loads each client's address in a frame with `iss` and `sid` as that client knows them, for at most five seconds, before the finish; its content security policy | A session ended without the browser loads no frame; a pairwise client gets its pairwise `sid`; the page never takes the list of addresses from the browser; the Front-Channel plan passes | Issue-138 |
| Issue-140 | Session management: the browser state cookie per tenant, `session_state` in every authorization response, the `check_session_iframe`, off unless the tenant turns it on | The browser state is replaced when the session ends or its person changes; it never holds or reveals the session token; the Session plan passes | Issue-138 |

### Slice Certification (Epic 37)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-141 | Conformance runs as Decision 0051 says: a job per plan in a matrix against one image; the core set on every pull request; every plan on a label, every night and on pull requests into `main`; `expected.json` per plan and variant; an issue opened when the nightly run fails | The nightly run of every 0.5.0 plan is green; a deliberately broken plan fails its own job and opens an issue | — |
| Issue-142 | The certification deployment: `deploy/certification/` with the web server's settings, and a script that makes through `hodor-cli` the tenants, clients and person every plan needs, prints the configuration for the hosted suite, and on request disables the clients and revokes the keys; [how certification is obtained](../operations/certification.md) kept current | The script, run against a disposable deployment, makes everything each 0.5.0 plan needs, and afterwards nothing it made still works | Issue-141 |
| Issue-143 | Acceptance: every OpenID Connect and logout plan of 0.5.0 passing in continuous integration against the image; the cross-tenant suite extended to front-channel logout and browser states; the demonstration of the milestone; the Certification of Conformance drafted for each profile, for the owner to sign | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 16

Running the hosted suite and submitting, which are the owner's; logout when a session runs out by itself; a partitioned browser state.

### After Milestone 16

0.5.0 is released when Milestone 16 is done, following [the release rules](../development/conventions.md#releases). The owner then asks for certification of every OpenID Connect and logout profile in one batch ([how certification is obtained](../operations/certification.md)).

## Milestone 17: FAPI 2.0 Security Profile

**Goal**: a client can be held to the FAPI 2.0 Security Profile, for the authorization code or for client credentials: its requests are pushed, its tokens bound to its key by DPoP or to its certificate by mutual TLS, and it proves who it is with a signed assertion or its certificate. A client that is a company's server, not a workload of a mesh, authenticates with its certificate. The first part of 0.6.0 ([Decision 0044](../decisions/0044-what-0.5.0-and-0.6.0-hold.md)); the profiles are [Decision 0052](../decisions/0052-security-profiles.md), DPoP is [Decision 0053](../decisions/0053-dpop.md).

**Demo script**: make a client of the FAPI 2.0 Security Profile and try to give it a secret, then `RS256`: both refused. Send it to the authorization endpoint without pushing and see it refused. Push, sign in, redeem the code with a DPoP proof, read UserInfo with the bound token and a new proof, then present the token as `Bearer` and with a proof of another key: both refused. Replay a proof and see it refused. Refresh twice and see the same refresh token work. Upload a tenant's authority for client certificates, make a client of `tls_client_auth` with a subject name, and get a token bound to the certificate through the alias address. Run the FAPI 2.0 Security Profile plan in its variants.

### Slice DPoP (Epic 19)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-144 | DPoP (RFC 9449): proofs checked at the pushed request, token, UserInfo, introspection and revocation endpoints, the Authorization API and the administration interface; nonces derived from a secret of the tenant per five-minute window; `jti` remembered for two minutes in PostgreSQL or Redis; `cnf` with `jkt`; the refresh tokens of public clients bound; `dpop_jkt` and proofs at the pushed request binding the code; a client that requires DPoP | A proof replayed, for another method or address, too old, with a private key in its header or signed with `none` is refused; a bound token without a proof, as `Bearer` or with another key is refused everywhere Hodor checks tokens; the suite's resource tests of DPoP pass against UserInfo | — |

### Slice Security profiles (Epic 35)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-145 | Security profiles per client and the FAPI 2.0 Security Profile: the profile checked when the client is saved and at every request; pushed requests, `code` only, PKCE with `S256`, `iss` in the response, bound tokens, `private_key_jwt` or mutual TLS, `PS256`, `ES256` or `EdDSA`, the issuer alone as a client assertion's `aud`, references living under 600 seconds; refresh tokens not rotated; the profile for client credentials | A client that could not keep its profile cannot be saved, naming the rule; every rule refuses a request that breaks it; a refresh token of a FAPI 2.0 client is the same after a refresh, and is refused from another client or without its binding | Issue-121, Issue-144, Issue-108 |
| Issue-146 | Mutual TLS for clients that are not workloads: a tenant's authorities for client certificates; `tls_client_auth` with the subject name metadata of RFC 8705; `self_signed_tls_client_auth`; `mtls_endpoint_aliases` when the operator gives a second public address; the web server's TLS settings for FAPI in the installation pages and the conformance stack | A certificate that chains to another tenant's authority, or whose subject does not match, is refused; a self-signed certificate that is not one of the client's keys is refused; the token endpoint outside the aliases refuses a bound request without a certificate | Issue-107, Issue-108 |
| Issue-147 | Acceptance: the FAPI 2.0 Security Profile plan with `private_key_jwt` and mutual TLS, each with DPoP and with mutual TLS, with OpenID Connect, and for client credentials; the cross-tenant suite extended to proofs, nonces, profiles and client certificate authorities; the demonstration of the milestone | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 17

Grant management, rich authorization requests (Requirement-OAuth-18), the ecosystems' profiles, Hodor ending TLS itself, DPoP for the administration interface's own sessions.

## Milestone 18: FAPI 2.0 Message Signing and FAPI 1.0 Advanced

**Goal**: a client can be held to FAPI 2.0 Message Signing or to FAPI 1.0 Advanced: its requests are signed objects with bounded lifetimes, its answers come signed as JWT Secured Authorization Response Mode (JARM) or as a hybrid response with `s_hash`, and its resource servers can ask for signed introspection answers. Encryption of every answer and request comes last, and may slip. The second part of 0.6.0; encryption is [Decision 0048](../decisions/0048-encryption.md).

**Demo script**: make a client of FAPI 2.0 Message Signing, push a signed request object whose `exp` is 70 minutes after its `nbf` and see it refused, then a good one, and check the JARM answer against the key set. Introspect its token as a resource server that asks for a JWT and check the signature. Make a client of FAPI 1.0 Advanced, sign in with `code id_token`, and check `s_hash` and `c_hash`; ask for `code` alone without JARM and see it refused. Ask for an encrypted ID token and decrypt it with the client's key. Run the FAPI 1.0 Advanced plan in its eight variants and the Message Signing plan.

### Slice Message Signing (Epics 34 and 35)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-148 | JWT Secured Authorization Response Mode: `query.jwt`, `fragment.jwt`, `form_post.jwt` and `jwt`; `authorization_signed_response_alg`; signed errors; `iss`, `aud` and `exp` within ten minutes | The answer checks with an independent library; an error is signed too; a client of FAPI 1.0 or Message Signing that asks for JARM gets it with `PS256` or `ES256` only | Issue-129 |
| Issue-149 | JWT introspection responses (RFC 9701): `Accept: application/token-introspection+jwt`, signed with the tenant's key, `introspection_signed_response_alg` per client, the same members as today's answer under `token_introspection` | The answer checks with an independent library; a token the caller may not learn about is answered `active: false` in the signed answer as in the plain one | — |
| Issue-150 | The FAPI 2.0 Message Signing profile: pushed requests as signed request objects, `exp` and `nbf` required and bounded to 60 minutes, `aud` the issuer, JARM when asked | Each rule refuses a request that breaks it; the Message Signing plan passes with signed requests and with JARM | Issue-145, Issue-148 |

### Slice FAPI 1.0 Advanced (Epic 35)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-151 | The FAPI 1.0 Advanced profile: a signed request object always, by value or pushed, with the 60-minute bounds; `code id_token` with `s_hash` and `c_hash`, or `code` with JARM, never `code` alone; `PS256` or `ES256`; tokens bound to the client's certificate whatever its authentication; PKCE when pushed; discovery that does not require pushed requests for a tenant that also takes them by value | Each rule refuses a request that breaks it; a token issued to a client of `private_key_jwt` is still bound to its certificate | Issue-146, Issue-148 |

### Slice Encryption (Epic 34)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-152 | JSON Web Encryption (Requirement-OAuth-28, Optional): Hodor's own layer over `aws-lc-rs`; `RSA-OAEP`, `RSA-OAEP-256`, `ECDH-ES` and `ECDH-ES` with key wrap, `A128CBC-HS256`, `A256CBC-HS512`, `A128GCM`, `A256GCM`; encryption keys per tenant in its key set, rotated with an overlap; encrypted ID tokens, UserInfo answers, JARM and introspection answers; encrypted request objects decrypted | The examples of RFC 7520 pass; every malformed object of the corpus is refused with one error and no difference in time; what Hodor encrypts opens with an independent library; `RSA1_5`, `dir` and compression are refused | Issue-148 |
| Issue-153 | Acceptance: the FAPI 1.0 Advanced plan with `private_key_jwt` and mutual TLS, by value and pushed, plain and with JARM; the FAPI 2.0 Message Signing plan with signed requests and JARM; the cross-tenant suite extended to signed responses, introspection answers and encryption keys; the demonstration of the milestone | They pass in continuous integration against the image | Issues 148 to 151 |

### Explicitly not in Milestone 18

HTTP message signatures (RFC 9421), the ecosystems' profiles of FAPI 1.0, FAPI 1.0 Baseline, encryption with a shared secret or `RSA1_5`.

## Milestone 19: Client-initiated backchannel authentication

**Goal**: a client with no browser, a call centre or a shop's terminal, asks Hodor to have a person approve a sign-in on a device of theirs: Hodor's account page, an email, or the tenant's own application told through a webhook. The client gets the tokens by polling, by being pinged, or, outside FAPI, pushed. A client can be held to FAPI-CIBA. Everything the owner needs to certify 0.6.0 is ready. The last part of 0.6.0; the design is [Decision 0054](../decisions/0054-backchannel-authentication.md).

**Demo script**: from a terminal client, ask for a person by email address with a binding message and poll: `authorization_pending`. On the person's account page, read the binding message, approve with a passkey, and see the next poll answer the tokens and the one after refused. Ask again with a ping client and see the worker call its notification address. Subscribe a webhook to the request event, answer through the administration interface as the tenant's authentication device service would, and see the client get its tokens. Ask for a person of another tenant and see `unknown_user_id`. Let a request expire and see `expired_token`. Run the FAPI-CIBA plan in poll and ping.

### Slice Backchannel authentication (Epic 36)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-154 | The backchannel authentication endpoint and poll mode ("OpenID Connect Client-Initiated Backchannel Authentication Flow - Core 1.0"): one hint among `login_hint`, `id_token_hint` and `login_hint_token`; signed requests; `binding_message`; `requested_expiry` within the tenant's bound; `auth_req_id` kept as a hash; the CIBA grant at the token endpoint with `authorization_pending`, `slow_down`, `access_denied` and `expired_token` | Two hints or none are refused; an unknown person and one who may not sign in are answered alike; the tokens are given once; an `auth_req_id` of another client or tenant is refused | Issue-120 |
| Issue-155 | Reaching the person and approving: the requests waiting on the account page, approval demanding the sign-in the request asks for and the tenant's level for backchannel authentication; a message by email when the tenant turns it on; the event `oauth.backchannel_authentication_requested` offered to webhooks and the operation of the administration interface through which an authentication device service reports the answer; limits per client and person | A request is approved only after a sign-in that reaches its level; the email and the event never carry the hint; an authentication device service of another tenant cannot answer; the conformance stack's helper approves only through that operation | Issue-154 |
| Issue-156 | Ping and push: the worker calls `backchannel_client_notification_endpoint` with the client's `client_notification_token`, through the guarded outbound client, with the retries of a logout token; push sends the tokens there, for a client of no security profile | A notification address that resolves to a private network is refused; a client of a profile cannot register push; the suite's ping tests of a notification endpoint that answers an error pass | Issue-154 |
| Issue-157 | The FAPI-CIBA profile: signed requests with `exp`, `nbf`, `iat`, `jti` and `aud` and the 60-minute bound, poll or ping only, tokens bound to the client's certificate, `PS256` or `ES256`, `private_key_jwt` or mutual TLS | Each rule refuses a request that breaks it | Issue-146, Issue-154 |
| Issue-158 | Acceptance: the FAPI-CIBA plan in poll and ping with `private_key_jwt` and mutual TLS; the cross-tenant suite extended to backchannel requests, approvals and notifications; the demonstration of the milestone; the Certification of Conformance drafted for each FAPI and CIBA profile, for the owner to sign | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 19

A mobile application of Hodor's own, `user_code`, backchannel authentication for the ecosystems' profiles, push mode under any security profile.

### After Milestone 19

0.6.0 is released when Milestone 19 is done, following [the release rules](../development/conventions.md#releases). If Issue-152, encryption, slips, 0.6.0 is released without it ([Decision 0044](../decisions/0044-what-0.5.0-and-0.6.0-hold.md#what-is-in-and-what-is-out)). The owner then asks for certification of FAPI 1.0 Advanced, FAPI 2.0 and FAPI-CIBA in one batch ([how certification is obtained](../operations/certification.md)).

## Milestone 20: Limits, origins and breached passwords

**Goal**: every endpoint a stranger can reach is limited per tenant, client, address and account, as Requirement-Security-09 asks, across every server of an installation; an application running in a browser calls the token endpoint and UserInfo from the origins its client registered; a password found in a breach is refused. These are what [Milestone 3](#milestone-3-applications-ask-hodor-who-someone-is) left [before it is used anywhere real](progress.md#before-milestone-3-is-used-anywhere-real). The first part of 0.7.0 ([Decision 0097](../decisions/0097-what-0.7.0-to-1.0.0-hold.md)).

**Demo script**: call the token endpoint with a wrong secret in a loop and see `429` with `Retry-After` and the `RateLimit` headers after the tenant's bound, while another tenant's client is still answered; run the same loop against two servers of one installation and see one count. Push requests past the bound of a client. Ask a code by email past the bound of an address. Register a single-page application's client with its origin, sign in from that origin and call the token endpoint and UserInfo from the browser; call them from another origin and see no cross-origin header. Register with a password from a breach list and see it refused, then check in the log of the outbound client that only the first five characters of its hash left.

### Slice Limits (Epic 9)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-159 | Limits on requests (Requirement-Security-09): one limiter port with a fixed window counted in PostgreSQL, shared by every server; bounds per tenant, client, address and account, with the installation's ceilings and the tenant's settings within them, on the token, revocation, introspection, pushed request, authorization, registration and device endpoints, registration changes and refused registrations, the Authorization API, the interaction interface beyond the attempts of the password step, and the start of a sign-in through an identity provider; `429` with `Retry-After` and the `RateLimit` and `RateLimit-Policy` headers; a metric per limit with bounded labels | A request past a bound is answered `429` and does nothing; the bound of one tenant, client or address never counts another's; two servers of one installation count together; a refused request costs no hash of a password or a secret | — |
| Issue-160 | Origins of a client: `allowed_origins` on a client, each a scheme, host and port, through the administration interface, the command-line tool, the console and registration; cross-origin headers on the token, revocation and UserInfo endpoints for a registered origin only, without credentials; discovery and the key set readable from any origin; a preflight answered without touching the client's secrets | A browser on a registered origin reads the answers; one on another origin gets no cross-origin header; a wildcard or an origin with a path is refused when saved | — |

### Slice Breached passwords (Epic 3)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-161 | Breached passwords (Requirement-Credential-02): the tenant's `reject_breached` read at registration, change, recovery and by an administrator setting a password; a range query by the first five hexadecimal characters of the password's SHA-1 through the guarded outbound client, with padding, or a list file the operator gives for installations without outbound access; what happens when the service cannot be reached is the tenant's choice, refuse or allow, recorded | A password of the list is refused at each place; no request carries more than five characters of the hash; with the service unreachable the tenant's choice holds and the audit log says so; nothing of the password reaches a log | — |
| Issue-162 | Acceptance: the demonstration of the milestone; the cross-tenant suite extended to limits and origins; the counters of two servers against one database | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 20

Limits per tenant on what its webhooks and identity providers cause Hodor to send (the bounds of [webhooks](../architecture/contexts/webhooks.md#bounds) stay), Redis as the store of counters (Milestone 35), bot detection, quotas (Milestone 31).

## Milestone 21: The administration interface completed

**Goal**: two administrators changing the same thing never overwrite each other, a repeated creation never makes two, every list can be searched, and a tenant's people, settings, audit log and whole existence can be managed through the interface: a user changed, reactivated or removed, custom attributes under a schema, an audit log searched, kept for the tenant's time and exported, and a tenant deleted with a report that proves its data is gone. The second part of 0.7.0.

**Demo script**: read a client, change it, then send the first read's `ETag` with another change and see `412`. Create a user twice with one `Idempotency-Key` and see one user. Search users by the start of an address. Reactivate a suspended user, change their address and see the verification message, remove them. Give the tenant a schema with a `department` attribute, set it on a person and read it in an ID token through a claim mapper. Search the audit log by actor and event type, export it and verify the export offline with `hodor-cli audit verify`. Set the tenant's retention of audit records, let the cleanup remove the oldest and verify the chain from its anchor. Delete a tenant and read the purge report.

### Slice The interface (Epics 6 and 2)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-163 | The conventions of the interface (Requirement-Console-09): `ETag` on every resource that changes and `If-Match` on every change, `412` on a stale one and `428` on a missing one where the resource says so; `Idempotency-Key` on every creation, kept for a day per tenant and caller; filtering, sorting and searching of users, groups, organizations, clients, applications, workloads and providers; the OpenAPI document and the command-line tool follow | A change with a stale tag changes nothing; a creation repeated with one key answers the first result without making a second; a search never returns another tenant's row; every operation of the document is tried with and without the headers | — |
| Issue-164 | Managing people completed: reactivate, change and remove a user; a person's email address changed by the person on the account page and by an administrator, with verification of the new address before it is used; the mark of a temporary password acted on at sign-in; the tenant's settings (password, session, second factor and registration policies) through the interface and the command-line tool | A removed user's sessions and tokens stop working; an address is never a login identifier before it is verified; a temporary password leads to choosing a new one before any session; every change is in the audit log with its actor | Issue-163 |
| Issue-165 | Custom attributes (the rest of Requirement-Identity-04): a schema per tenant of typed, bounded attributes, each optional or required, editable by the person or by administrators only; set through the interface, the command-line tool, SCIM's enterprise extension and identity providers; read by claim mappers and by the conditions of the native engine | A value that breaks the schema is refused with the attribute named; an attribute the person may not edit is refused on the account page; the export of a person's data holds them; no event or log carries a value | Issue-163 |

### Slice Audit and the life of a tenant (Epics 5 and 1)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-166 | The audit log searched, kept and exported (Requirement-Audit-03, Requirement-Privacy-02): filters by actor, event type, target, client, address and time; the client and the address on every record whose event carries them; retention per tenant for audit records, sessions and the record of decisions, the chain kept verifiable from an anchor recorded where it is cut; an export in NDJSON with the hashes that verify it offline; the latest hash of each chain written regularly outside the database, to an address the operator names | An export verifies with `hodor-cli audit verify` without the database; a chain cut by retention verifies from its anchor; a chain rewritten whole is found from the hash kept outside; a search never returns another tenant's record | Issue-163 |
| Issue-167 | Deleting a tenant (Requirement-Tenancy-01): deletion asynchronous, a purge job that removes every row of the tenant from every tenant table, its key versions and sealed secrets, and the last row of its deleted users; resumable after a crash; a report of what was removed, signed by the installation's key, readable by the platform's administrators; the system tenant cannot be deleted | After the purge the catalog check finds no row of the tenant in any tenant table; a purge killed halfway finishes on the next run; another tenant is untouched; the report verifies | — |
| Issue-168 | Acceptance: the demonstration of the milestone; the cross-tenant suite extended to tags, idempotency keys, searches, custom attributes, exports and deletion | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 21

Opaque access tokens, a picture kept by Hodor, non-ASCII email addresses, partitioning audit records by month.

## Milestone 22: The console protects itself

**Goal**: the console is held to what [the control plane](../design/control-plane.md#5-how-the-console-protects-itself) promises: administrators' sessions of their own, recent authentication before sensitive actions, phishing-resistant sign-in a tenant can enforce, break-glass accounts, support grants for the platform's administrators, the security posture with its score and every check of its phase, and alerts on administrative activity, delivered by webhook, email and to a security event management system. The third part of 0.7.0.

**Demo script**: open the console, wait sixteen minutes and see it ask for a sign-in while the person's account pages still answer. Revoke a signing key and see the console ask for a passkey first. Turn on the tenant's rule that administrators sign in with a passkey and see an administrator with a password sent to enroll one. Mark two break-glass accounts, sign in with one and see the high-severity finding and the alert by email and in the syslog receiver. As a platform administrator, ask for a support grant, see the tenant's administrator approve it, read a user, and see the grant end and every read in the tenant's audit log. Open the posture screen, read the score, accept a finding with a reason for a week.

### Slice Administrators (Epic 12)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-169 | Administrators' sessions (Requirement-Console-01, 03 and 05): the console's own idle limit, 15 minutes unless the tenant sets less, and its 12 hours, apart from the tenant's sessions; recent authentication before every action of level 2 and above of [the dangerous action ladder](../architecture/admin-console.md#the-dangerous-action-ladder), `step_up_required` with a `max_age` of 5 minutes, completed inside the console; a tenant's rule that administrators sign in with a passkey, and the finding until each has one | An idle console session is refused while the person's own session still works; a sensitive action without a recent sign-in is refused by the server, not only by the console; with the rule on, an administrator without a passkey reaches only enrollment | Issue-163 |
| Issue-170 | Break-glass accounts and support grants (Requirement-Console-06 and 08): accounts marked break-glass, any use of which raises a finding of high severity and an alert; support grants through which a platform administrator of the system tenant reaches a tenant's data only for a time, a reason and a scope the tenant approves, visible to the tenant, ended by it at any moment, every read audited in the tenant's log | A platform administrator without a grant reads nothing of a tenant; a grant past its time or ended reads nothing; a grant of one tenant reads nothing of another; the use of a break-glass account is never silent | Issue-169 |
| Issue-171 | The security posture completed (Requirement-Console-07): `GET /posture` with the score from 0 to 100 and its trend over 30 days; every check of [the posture](../design/control-plane.md#security-posture) whose phase is built, and confidential clients registered without PKCE; accepting a finding as a known risk with a reason and an expiry; the posture screen with live signals and recent administrative changes | Each check finds the case it names and nothing else; an accepted finding returns when its acceptance expires; the score and findings are the same through the interface and the console | Issue-170 |

### Slice Alerts (Epic 23)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-172 | Alerts and delivery to a security event management system (Requirement-Console-11, the rest of Requirement-Audit-04): alerts on an administrator role given, a key revoked, a policy published, a break-glass account used and the posture getting worse, sent to webhooks and by email to the tenant's security contacts; the audit stream delivered as syslog (RFC 5424) over TLS and as JSON lines over HTTPS, with retries, a dead letter and the posture's check of a failing delivery | Every alert arrives once per event; a receiver that fails gets the records again in order after it recovers; no record carries a secret; a tenant's stream holds nothing of another | Issue-166, Issue-171 |
| Issue-173 | Acceptance: the demonstration of the milestone; the cross-tenant suite extended to administrators' sessions, support grants, acceptances and streams | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 22

Signing in to the console with OpenID Connect ([Decision 0020](../decisions/0020-console-on-the-hodor-session.md) holds), just-in-time elevation (Milestone 30), a second approver (Milestone 31), detections over the audit stream (Milestone 31).

## Milestone 23: The consoles completed

**Goal**: everything the administration interface does, the console does, with the screens of [the control plane](../design/control-plane.md#4-key-screens) for Phases 2 to 5; and a person manages their own account: their sessions and the applications signed in within each, their consents, their linked identities, their language, and their data, exported or erased. The last part of 0.7.0.

**Demo script**: from the console only, make a client of every kind with each setting the interface has, from response types to its security profile; give a role, bind a resource server, draft a policy version in the Rego editor and simulate it, then publish it with `hodor-cli policy publish` and see in the console that it is live; read the record of decisions. Rotate a signing key and see its versions; edit a person's standard claims and custom attributes; choose a group member by name. On the account page, see two sessions and the applications of each, sign one application out, end the other session, revoke a consent, link a second identity provider after proving both, and download the person's data. Ask for the account's deletion and see it done after the tenant's grace period.

### Slice The admin console (Epic 12)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-174 | Clients, applications and authorization in the console: every setting of a client the interface has (response types, the mark, algorithms, request objects, keys and their address, logout addresses, security profile, DPoP, pushed requests, origins, claim mappers, token lifetimes, defaults of a sign-in, a workload's binding and exchange rules); client registration, initial access tokens and the issuers of software statements; giving roles, binding resource servers, access control lists, drafting and simulating policy versions with a Rego editor, and the record of decisions. Publishing and rolling back a policy version stay with `hodor-cli`, which alone holds the key that signs bundles ([Decision 0118](../decisions/0118-the-console-catalog-of-operations.md)): the console shows the versions, what is published and whether every instance runs it | Every operation of the interface on these resources has a form, checked by a test that compares the OpenAPI document with the console's catalog of actions; each action has its level of the ladder; publishing and rolling back are not operations of the interface, and the console shows the command that publishes a tested version | Issue-169 |
| Issue-175 | Security, directory and tenant in the console: signing keys with their versions, rotation and provider; the certificate authority and its intermediates; authorities for client certificates; the tenant's settings; GitHub providers, directories and SAML providers; a person's standard claims and custom attributes; the tenant's break-glass accounts and its support grants, to approve, deny and end ([Decision 0117](../decisions/0117-break-glass-accounts-and-support-grants.md)); choosing a member, an owner or an assignee by name through search | Every operation of the interface on these resources has a form, by the same test; no screen shows a secret after it was given once | Issue-165, Issue-169 |

### Slice The account pages (Epics 18 and 2)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-176 | The account pages completed (Requirement-Session-03, 04 and 06 for the person): sessions with their device and last activity, the applications signed in within each and signing one out (its grant ended and back-channel and front-channel logout sent), ending a session; the history of consents and revoking one; linked identities, linking another after proving both and unlinking one that is not the last way in; a choice of language and a remembered theme; an email when a second factor is added; signed in at the end of registration and recovery | A person never sees or ends another's session, consent or link; signing one application out leaves the others; linking never happens on an email address alone | Issue-164 |
| Issue-177 | A person's data (Requirement-Identity-10): an export, by the person and by an administrator on the person's request, of their profile, claims, attributes, identifiers, factors without their secrets, sessions, consents, links and the audit records about them; deletion by the person after a grace period the tenant sets, cancelled by signing in, and by an administrator | The export holds nothing of another person and no secret; after deletion the person's personal data is gone from every context and their audit records keep only the identifier; a deletion is cancelled by the person's sign-in within the grace period | Issue-165, Issue-176 |
| Issue-178 | Acceptance: browser tests of the console against a running stack, the keyboard alone included; the demonstration of the milestone; the cross-tenant suite extended to the account pages and exports | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 23

The visual flow editor (Milestone 31), the screens of governance (Milestones 30 and 31), live activity on the posture screen beyond its tiles (Milestone 31).

### After Milestone 23

0.7.0 is released when Milestone 23 is done, following [the release rules](../development/conventions.md#releases), as a pre-release. If Issue-152, encryption, slipped from 0.6.0, it is done in 0.7.0 ([Decision 0097](../decisions/0097-what-0.7.0-to-1.0.0-hold.md#the-release-rules)).

## Milestone 24: Every provider, and the way to the right one

**Goal**: a person signs in with every connector Requirement-Federation-03 names, and is sent to their own organization's provider by the domain of their address; an external identity is linked to an existing account only after the person proves both; a tenant decides what happens to the people of a provider it disables, and keeps their profile, groups and attributes up to date from what the provider says. The first part of 0.8.0 ([Decision 0097](../decisions/0097-what-0.7.0-to-1.0.0-hold.md)).

**Demo script**: verify `example.com` for a tenant with a DNS TXT record. Type an address of `example.com` on the sign-in page and land at the company's provider; type another and see the password step. Sign in with Apple, Facebook, GitLab and LinkedIn against the development stack's shapes of them. Sign in through a provider with an address that a local account has, prove the local password, and see the identity linked. Turn on automatic linking for a provider trusted for its domain and see it link a verified address only. Map a provider's `groups` claim to the tenant's groups and sign in again to see the membership follow. Disable the provider with the rule that ends its people's sessions.

### Slice Domains and connectors (Epics 1 and 14)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-179 | Verified domains (Requirement-Tenancy-03): a tenant claims a domain, proves it with a DNS TXT record it is given, and the worker checks it again every day; a domain verified by one tenant can be verified by another only after the first lets it go; used for routing and as a host of the tenant (Milestone 25) | A record that does not match, or that disappears, leaves the domain unverified and says so; a domain of another tenant is refused; lookups go through a resolver the operator names, never the request | — |
| Issue-180 | Apple, and Microsoft accounts of any organization (the Blocker part of Requirement-Federation-03): Apple's client secret signed with a key the key provider holds, its answer posted by a form, the name given only at the first sign-in kept; Microsoft's `common` and `organizations` with the issuer checked against the tenants the provider allows | An Apple answer whose `state`, `nonce` or signature fails is refused; a Microsoft issuer of a tenant not allowed is refused; the secret is never written out | — |
| Issue-181 | Facebook, GitLab and LinkedIn (the Optional part of Requirement-Federation-03): Facebook's Graph interface asked who the person is, by its application-scoped identifier; GitLab, including a self-managed host, and LinkedIn as OpenID Connect providers with their quirks written down | Each is tried against answers shaped like its documentation in the development stack; an address a provider does not say is verified is never trusted | — |

### Slice Linking and routing (Epics 15 and 13)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-182 | Routing and home realm discovery (Requirement-Federation-07): rules per tenant and per application, by verified domain, by application and by a condition of the flow, choosing a provider or a list to offer; the sign-in page asks the address first when the tenant routes; `login_hint` and `domain_hint` read; managed through the interface, the command-line tool and the console, whose screen holds the tenant's verified domains too | An address of a routed domain never reaches the password step unless the rule allows it; a rule of one application never applies to another; a domain not verified routes nothing | Issue-179 |
| Issue-183 | Linking with proof of control (Requirement-Federation-06, Threat-Federation-02): at a collision the person proves the existing account, then the link is made; automatic linking only under the provider's explicit policy, for an address the provider verified and a provider trusted for that domain; protection against an account made in advance with someone else's address; unlinking never removes the last way in | No path links on an email address alone; an account made in advance cannot capture the provider's person; every link and unlink is audited with how it was proved | Issue-182 |
| Issue-184 | Providers' lifecycle and what they say (Requirement-Federation-04, 09 and 10): a policy for the people of a disabled provider, keep, end their sessions or unlink; the profile, standard claims and custom attributes brought up to date at each sign-in with a precedence per attribute; groups and attributes mapped from what a provider says, declaratively | A disabled provider's people lose their sessions when the policy says so; an attribute the precedence gives to the person is never overwritten; a mapped group is given and taken away with the claim | Issue-165, Issue-183 |
| Issue-185 | Acceptance: the demonstration of the milestone; the linking threat tests (Phase 3's exit criterion); the cross-tenant suite extended to domains, routing rules and links | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 24

Trying the connectors against the real providers (Issue-246, with the owner's registrations), a provider's sessions ended by the provider (the Shared Signals Framework), merging accounts (Milestone 29).

## Milestone 25: Tenants of their own

**Goal**: a tenant answers on its own host, with its issuer, cookies and passkeys bound to it, shows its own name, logo, colors and words on every page, and sends its messages from its own address in its own templates. The second part of 0.8.0.

**Demo script**: point `login.example.com` at the development stack, make it the tenant's host, and read discovery there with the issuer on that host. Sign in there, and see the `__Host-` cookie and a passkey registered for `login.example.com`. Give the tenant a logo, colors and a sentence on the sign-in page; try a color pair below the contrast of Web Content Accessibility Guidelines 2.2 level AA and see it refused. Turn registration off and see the link to register gone. Change the template of the verification message in Brazilian Portuguese and receive it in HTML from the tenant's own address.

### Slice A tenant's host and appearance (Epics 1 and 5)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-186 | A tenant's own host (the rest of Requirement-Tenancy-02): a verified domain made the tenant's host, its issuer there, every address of the tenant answered there and the path prefix kept for the installation's host; the `__Host-` cookies on the tenant's host; WebAuthn's relying party the tenant's domain, so a browser offers only that tenant's passkeys; the installation and Helm pages say how certificates are given | A request on a tenant's host never resolves another tenant; a token issued on one issuer is refused on the other; a passkey of one tenant is never offered on another's host | Issue-179 |
| Issue-187 | Branding and themes (Requirement-Tenancy-05, the custom themes of the hosted pages): name, logo, colors, copy and default language of a tenant; a public description that hides registration when the tenant is closed; the organization's name and logo on the consent page; a theme as design tokens checked for contrast, never style sheets or scripts, under the pages' Content Security Policy | A theme below level AA is refused with the pair named; nothing a tenant gives runs as script or style; a logo is served from Hodor, not fetched by the browser from elsewhere | — |
| Issue-188 | A tenant's messages: templates per tenant and language, HTML with a text alternative, previewed before they are saved; a sender address per tenant on a verified domain, with what the installation's mail relay needs written down | A template that refers to a value it may not see is refused; a link in a message is always Hodor's; a sender on a domain not verified is refused | Issue-179 |
| Issue-189 | Acceptance: the demonstration of the milestone; the cross-tenant suite extended to hosts, themes and templates; every OpenID conformance plan run again on a tenant's own host | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 25

Hodor ending TLS itself, certificates obtained by Hodor for a tenant's host, a style sheet of a tenant's own.

## Milestone 26: Adaptive authentication

**Goal**: a tenant edits its sign-in flows through the interface and the console, with versions, validation, simulation and a report-only mode; flows react to risk signals and trusted devices; a person can use counter-based codes and codes by text message, chooses among their second factors, and a tenant limits concurrent sessions. The rest of Phase 4. The third part of 0.8.0.

**Demo script**: draft a flow that asks a second factor only from a new device or a new country, validate it, simulate it for a person, run it in report-only mode for a day and read what it would have decided, then publish it. Sign in from a new browser and be asked the second factor; mark the device trusted and sign in again without it. Sign in from an address of another continent within an hour and see the impossible travel signal in the audit log. Register a phone number, verify it by text message through the development stack's provider, and sign in with a code by text message: the `acr` reached is the low one. Choose the authenticator application instead of the security key at the second step. Open a third session under a limit of two that ends the oldest.

### Slice Factors (Epic 16)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-190 | HOTP, text messages and phone numbers (Requirement-Credential-03, Requirement-Authentication-05, Requirement-Notification-02, Requirement-Identity-02): HOTP with a look-ahead window and resynchronization; a port for text messages with the adapter its decision chooses, and a development receiver in the stack; one-time codes by text message, of low assurance and never enough for a high `acr`; a phone number as a login identifier, verified by a code | A counter never goes back; a code by text message never reaches a level the tenant marks high; a phone number is not a login identifier before it is verified; limits per number and per address apply | Issue-159 |

### Slice Flows, risk and sessions (Epics 17 and 18)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-191 | Editing flows (Requirement-Authentication-06 and 11): the flows interface with versions, validation, simulation against a person and a context, a report-only mode that records what a draft would have decided on live sign-ins, publication and rollback; a choice among several second factors at one step; form-based editing in the console | A flow that cannot end, or that could sign someone in without a first factor, cannot be published; report-only never changes a sign-in; a rollback restores the version before | Issue-163 |
| Issue-192 | Risk signals and trusted devices (Requirement-Authentication-08 and 09): new address, new device and impossible travel from a geolocation database the operator gives; signals as conditions of flows and in the audit log; trusted devices with a cookie bound to the session's person and an expiry, listed and removed on the account page; an extension point for other signal sources | A signal never blocks by itself unless the flow says so; a trusted device cookie of one person or tenant is worth nothing to another; removing a device ends its trust at once | Issue-191 |
| Issue-193 | Session limits and devices (Requirement-Session-05 and 06): a limit on concurrent sessions per person, refusing the new one or ending the oldest; the device, address and approximate place of each session, and the history of sign-ins on the account page; the session a browser held ended when it signs in again | Under a limit the policy holds at the same moment from two browsers; the history shows nothing of another person | Issue-176 |
| Issue-194 | Acceptance: the demonstration of the milestone; a passkey-only sign-in and step-up by `acr_values` (Phase 4's exit criteria) run again with flows edited; the cross-tenant suite extended to flows, devices and numbers | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 26

The visual flow editor (Milestone 31), a bot detection service of Hodor's own (a risk signal source can be a plugin, Milestone 33), recognizing a person by behaviour.

## Milestone 27: Devices, assertions and detailed requests

**Goal**: a device without a keyboard signs a person in through a code typed on their phone; a client trades an assertion of an issuer the tenant trusts for an access token; a client asks for exactly what it needs with rich authorization requests, shown at consent and carried in its tokens. The last part of 0.8.0.

**Demo script**: from a television's client, ask for a device code, open the address on a phone, type the code, sign in and consent, and see the polling client get its tokens; poll too fast and see `slow_down`. Trade an assertion signed by a trusted issuer for an access token, then one of an issuer the tenant does not trust. Ask for a payment of 45 euros as `authorization_details`, see it on the consent page, and read it in the token and at introspection.

### Slice Grants (Epics 19 and 22)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-195 | The device authorization grant (Requirement-OAuth-15, RFC 8628): the device endpoint, user codes of 8 letters without look-alikes, the page where a person types it on the hosted pages, polling with `authorization_pending`, `slow_down`, `access_denied` and `expired_token`; discovery; the grant per client | A user code is used once, bound to its tenant, and limited per address; a device code of one client is refused to another; tokens are given once | Issue-159 |
| Issue-196 | The JWT bearer grant (Requirement-OAuth-16, RFC 7523, section 2.1): assertions of issuers the tenant trusts, by keys or a key set address, mapped to a user or a workload of the tenant by a rule; the actor recorded | An assertion of an issuer not trusted, expired, replayed or for another audience is refused; a subject the rule maps to nobody is refused | — |
| Issue-197 | Rich authorization requests (Requirement-OAuth-18, RFC 9396): types of `authorization_details` registered per resource server with a JSON Schema; at the authorization, pushed request, token and token exchange endpoints; on the consent page; in access tokens and introspection; narrowed, never widened, at a refresh | A detail of a type the resource server did not register is refused; a refresh cannot widen; the consent page shows each detail | — |
| Issue-198 | Acceptance: the demonstration of the milestone; the cross-tenant suite extended to device codes, assertions and details | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 27

Grant management under FAPI 2.0, the client ID metadata document for clients that are not of the Model Context Protocol (Milestone 34).

### After Milestone 27

0.8.0 is released when Milestone 27 is done, following [the release rules](../development/conventions.md#releases), as a pre-release.

## Milestone 28: The SAML identity provider

**Goal**: Hodor is a SAML 2.0 identity provider as well as a service provider, as Requirement-SAML-01 asks: it signs people in to a tenant's SAML applications, signs and encrypts its assertions, logs out across both protocols, and everything the external review of SAML needs is ready. The first part of 0.9.0 ([Decision 0097](../decisions/0097-what-0.7.0-to-1.0.0-hold.md)).

**Demo script**: register a SAML application in a tenant from its metadata, sign in to it from the application and from Hodor's list of applications, and read the signed assertion with the person's attributes. Encrypt the assertion to the application's key and see SimpleSAMLphp decrypt it. Sign out at the application and see Hodor end the session and tell the other SAML and OpenID Connect applications. Send an assertion with a wrapped signature and one replayed and see both refused. Run the attack corpus and the interoperability runs.

### Slice Identity provider (Epic 24)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-199 | The SAML identity provider: metadata per tenant; SAML applications registered as clients of an application, from their metadata or by hand; single sign-on started by the application (HTTP-Redirect and HTTP-POST) or by Hodor; responses and assertions signed with the tenant's key; persistent, transient and email name identifiers, persistent ones pairwise per application; attributes from claim mappers; consent as for OpenID Connect | An authentication request for an assertion consumer service the application did not register is refused; an assertion is bound to its application, audience and time; the attack corpus run against Hodor's own answers finds nothing | Issue-174 |
| Issue-200 | Single logout and what an application sends: single logout as identity provider and as service provider, front-channel through the browser, told to the other applications of the session in both protocols; signed authentication requests checked; several certificates of one application or provider during a change of keys | A logout request not signed by the application is refused; a session ended in SAML ends in OpenID Connect and the other way; during a change both certificates are accepted and then only the new | Issue-199 |
| Issue-201 | Encryption in SAML: assertions encrypted to an application's key with `AES-256-GCM` and `RSA-OAEP`; encrypted assertions, attributes and identifiers received as a service provider, decrypted before the checks of [Decision 0019](../decisions/0019-saml-signature-verification.md) | Every encrypted case of the corpus is refused or accepted as it says, with one error; `RSA1_5` and `AES-CBC` are refused; what Hodor encrypts opens in an independent library | Issue-199 |
| Issue-202 | The external review of SAML made ready: the scope, the attack corpus, fuzzing of `hodor-saml` and of `xml-sec` as Hodor uses it running every night, the threat model of SAML current, a reviewer's guide and a deployment to review. Commissioning and paying the review is the owner's ([Decision 0097](../decisions/0097-what-0.7.0-to-1.0.0-hold.md#what-only-the-owner-can-do)) | The fuzzing runs every night without a finding left open; the guide names every file, check and test the reviewer needs | Issue-201 |
| Issue-203 | Acceptance: interoperability with SimpleSAMLphp and Keycloak as service provider and identity provider; the attack corpus in both roles (Phase 6's exit criterion, the external review aside); the demonstration of the milestone; the cross-tenant suite extended to SAML applications, assertions and logouts | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 28

The external review itself, which the owner commissions; SAML artifact binding and the SOAP back-channel of single logout; WS-Federation.

## Milestone 29: Directories, and accounts that move

**Goal**: people and groups are kept in step with an LDAP directory or Active Directory, SCIM is complete, people come into a tenant in bulk with the hashes of their passwords, two accounts of one person become one, a tenant trusts another tenant as its identity provider with a fallback between equivalent providers, and a person or a program proves who they are with a certificate. The rest of Phase 6. The second part of 0.9.0.

**Demo script**: connect a Samba Active Directory over `ldaps://` with its own authority, synchronize its users and nested groups, disable a user there and see the account suspended at the next run. Import ten thousand users from NDJSON with bcrypt and PBKDF2 hashes, and sign one in: their hash becomes Argon2id. Merge two accounts of one person after they prove both. Make tenant `acme` sign in through tenant `group` without any outbound call. Sign a person in with a certificate of the tenant's authority forwarded by the proxy.

### Slice Directories and provisioning (Epics 25 and 26)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-204 | Directory synchronization and Active Directory (Requirement-LDAP-01): users and groups synchronized from a directory by the worker, in pages, with changes found by `modifyTimestamp` or `uSNChanged`; nested groups; attribute mapping; a policy for people removed or disabled in the directory; Active Directory's `objectGUID`, user principal names, `userAccountControl` and nested groups by `LDAP_MATCHING_RULE_IN_CHAIN`; a directory's own certificate authority; connections kept between sign-ins; tested against Samba Active Directory and OpenLDAP over `ldaps://` | A run killed halfway leaves nothing half-applied; a directory of one tenant never writes another's; a user disabled in the directory cannot sign in after the next run | Issue-184 |
| Issue-205 | SCIM completed: `attributes` and `excludedAttributes`, `POST /.search`, the core schema's photos, languages, title, roles and entitlements, several telephone numbers and addresses with their `type`, the enterprise extension written to custom attributes, one lock per group for its members | The SCIM tests of the provisioning context pass for each; two changes of one group's members at the same moment cannot both pass | Issue-165 |

### Slice Accounts that move (Epics 2 and 13)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-206 | Import and export of users (Requirement-Identity-09): NDJSON in and out through the command-line tool and an asynchronous job of the interface; password hashes in bcrypt, PBKDF2, scrypt and Argon2 and the export formats of Keycloak and Auth0, renewed to Argon2id at the next sign-in; identifiers, claims, attributes, groups and links | An imported hash signs its person in and is renewed; a malformed line is reported and the rest imported; an export imported into another tenant gives the same people; no hash reaches a log | Issue-165 |
| Issue-207 | Merging users (Requirement-Identity-08): with proof of control of both accounts, by the person or by an administrator with a reason; identifiers, links, factors, roles, groups, consents and grants moved; the merged account kept as a pointer for its identifiers' old tokens to fail | A merge without both proofs is refused; every object moved is in the audit log; the old account's sessions and tokens stop working | Issue-183 |
| Issue-208 | Tenant to tenant federation and failover (Requirement-Tenancy-08 and Requirement-Federation-11): a provider of the kind `tenant` that names another tenant of the installation, trusted only when both tenants' administrators agree, with no outbound call; an ordered list of equivalent providers, the next tried when one does not answer in time | A tenant never signs in through another without both agreements; a provider that is down sends the person to the next without a second consent; nothing of one tenant is read by the other but the claims released | Issue-182 |
| Issue-209 | Certificates for people and programs (Requirement-Authentication-12 and Requirement-Credential-07): a sign-in step that reads the certificate a trusted proxy forwards; certificates bound to a user or a service account by the tenant's authorities for client certificates and a subject rule; a binding removed at once | A certificate of another tenant's authority, or bound to nobody, is refused; the step reaches the level the tenant gives it; removing a binding refuses the certificate at the next request | — |
| Issue-210 | Acceptance: the demonstration of the milestone; the cross-tenant suite extended to synchronizations, imports, merges, tenant providers and certificates | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 29

Hodor as an LDAP server, SCIM as a client provisioning other systems, Kerberos, revocation lists and OCSP for people's certificates.

## Milestone 30: Delegated administration

**Goal**: a tenant builds administrative roles of its own from permissions, scoped to the tenant, an organization or an application; an organization's own administrators run their organization, its members and its single sign-on; roles that must not meet in one person never do; and a standing privilege becomes one activated for a time. The administration interface asks through the engine contract. The first half of Phase 7. The third part of 0.9.0.

**Demo script**: make a role "helpdesk" that may read users and end sessions in one organization, give it to a person, and see them do both there and nothing elsewhere. Make an organization's administrator set up its SAML connection and SCIM token on the self-service pages. Declare that "payments approver" and "payments operator" conflict, try to give both and see it refused; find an older conflict as a finding. Make a person eligible for "key administrator", activate it for an hour with a reason, rotate a key, and see the role gone after the hour.

### Slice Governance of administrators (Epic 27)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-211 | Fine-grained administrative permissions: administrative roles of a tenant's own from the catalog of permissions, scoped to the tenant, an organization or an application; the administration interface and the console asking through the engine contract of [Decision 0009](../decisions/0009-authorization-engine-contract.md), always on the native engine (Requirement-Authorization-11) | Every operation of the OpenAPI document is tried with a role that has its permission in another scope and refused; the fixed roles keep working as before | Issue-163 |
| Issue-212 | Delegated administration per organization, and its self-service pages: an organization's administrators manage its members, units, invitations, single sign-on connections (OpenID Connect and SAML) and SCIM tokens, through the interface and pages of their own; a tenant chooses what it delegates | An organization's administrator never reads or changes another organization or the tenant's settings; every change is in the tenant's audit log with the organization | Issue-199, Issue-211 |
| Issue-213 | Segregation of duty (Phase 7's exit criterion): pairs and sets of roles declared in conflict, refused when given and when activated, existing conflicts shown as findings of the posture, every refusal audited | A conflict is refused through every way a role is given, groups and organizations included; the finding names both roles and the person | Issue-211 |
| Issue-214 | Just-in-time elevation: eligibility for a role, activated by the person for a time within the eligibility's bound and with a reason, ended when the time is up; the posture's check of standing privilege counts eligible roles apart | An activation outlives its time by no request; an activation never breaks a segregation rule; every activation and end is audited | Issue-213 |
| Issue-215 | Acceptance: the demonstration of the milestone; the cross-tenant suite extended to custom roles, delegations, conflicts and eligibilities | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 30

A second approver (Milestone 31), administrators across tenants other than through support grants.

## Milestone 31: Reviews, approvals, quotas and monitoring

**Goal**: changes marked so wait for a second administrator, access is reviewed in campaigns and removed when nobody vouches for it, a tenant's use is bounded by quotas, Hodor watches its audit stream for attacks and shows them live, and flows are edited on a canvas. The rest of Phase 7. The fourth part of 0.9.0.

**Demo script**: mark key revocation as needing a second approver, revoke a key and see it pending until another administrator approves; try to approve it oneself. Start a campaign over the roles of an application, answer "keep" for one person and nothing for another, and see the second's role removed at the end. Set a quota of 100 clients and see the 101st refused. Run a password spray across fifty accounts from one address and see the detection, the alert and the live activity screen. Edit a flow on the canvas, see the difference with the published version and simulate it.

### Slice Approvals and reviews (Epic 27)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-216 | Approval workflows (Requirement-Console-12): actions a tenant marks for a second approver take effect only after a different administrator approves, within an expiry; activations of eligible roles that need approval; pending changes listed, approved, refused and withdrawn in the interface and the console, conflicts by `ETag` | A change is never applied without its approval; the person who asked can never approve; a pending change whose resource changed meanwhile is refused at approval | Issue-214 |
| Issue-217 | Access reviews and certification campaigns: campaigns over role assignments, group and organization memberships and the clients and consents of an application; reviewers named by rule (owners, managers, an administrator); decisions keep or remove, applied at the end; what happens to an unanswered item chosen by the campaign; reports exported; screens in the console | A removal of a campaign is applied through the same rules as any change, segregation included; a reviewer never reviews their own access unless the campaign allows it; a report verifies against the audit log | Issue-211 |
| Issue-218 | Quotas (Requirement-Tenancy-06): bounds per tenant on users, clients, applications, policies and requests a minute, set by the installation's administrators with defaults; usage shown to the tenant; refusals with their own code | A creation past a quota is refused and changes nothing; counting is right under creations at the same moment; one tenant's quota never limits another | Issue-159 |

### Slice Monitoring and the canvas (Epics 27 and 17)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-219 | Security monitoring: detections over the audit stream (password spraying, credential stuffing, refresh token reuse, mass changes by one administrator, impossible travel at scale), each a finding and an alert through the channels of Issue-172; live activity in the console with the tiles of the posture screen | Each detection fires on its case in a replayed stream and not on a recorded day of ordinary traffic; a detection of one tenant never names another's people | Issue-172, Issue-192 |
| Issue-220 | The visual flow editor: a canvas over the flows interface of Issue-191, with the difference from the published version, validation and simulation before publishing, usable with the keyboard alone | A flow edited on the canvas and through the interface are the same document; the editor publishes nothing the interface would refuse | Issue-191 |
| Issue-221 | Acceptance: the demonstration of the milestone; segregation of duty enforced and audited through approvals and campaigns (Phase 7's exit criterion); the cross-tenant suite extended to pending changes, campaigns, quotas and detections | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 31

Detections that learn a tenant's habits, approvals from outside Hodor (a ticketing system), reviews of access to systems that are not Hodor's.

## Milestone 32: Relationships

**Goal**: applications ask about relationships between their resources, "may Ana edit this document because she is in the team that owns its folder", through the same Authorization API, and decisions that cannot change within a request's life are kept. The Optional stretch of Phase 5. The last part of 0.9.0.

**Demo script**: write a model where a folder's editors may edit its documents, write the tuples for a team and a folder, and evaluate Ana's access to a document through the Authorization API; remove her from the team and see the next decision deny. Ask a check that would go deeper than the bound and see `INDETERMINATE`, never `ALLOW`. Change a role and see the Linkerd policies applied by the controller within a minute.

### Slice Relationships (Epic 20)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-222 | Relationship-based access control (Requirement-Authorization-06): a model of types and relations per tenant, relation tuples written through the interface and in batches, checks of bounded depth through the engine contract, listing the objects a subject reaches and the subjects of an object; the latency of Requirement-Performance-04 measured | A check past the bound is `INDETERMINATE`; a tuple of one tenant is never read by another; a removed tuple denies at the next check | — |
| Issue-223 | Decisions kept and policies applied: a cache of decisions for bindings that declare their policy deterministic, in Hodor and in `hodor-ext-authz`, ended by any change it depends on; a controller that applies the Linkerd policies as roles change | A change of role, tuple or policy is seen at the next request after its end; the controller never applies a policy wider than the roles in force | Issue-222 |
| Issue-224 | Acceptance: the demonstration of the milestone; the latency targets of Phase 5 measured with relationships and the cache; the cross-tenant suite extended to models and tuples | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 32

Compatibility with OpenFGA's or SpiceDB's interfaces, relationships between tenants.

### After Milestone 32

0.9.0 is released when Milestone 32 is done, following [the release rules](../development/conventions.md#releases), as a pre-release.

## Milestone 33: Plugins

**Goal**: a tenant runs code of its own at Hodor's extension points as WebAssembly, under limits of fuel, memory and time, with only the capabilities its manifest asks and an administrator approved; a plugin written outside the project runs (Phase 8's first exit criterion). The first part of 1.0.0 ([Decision 0097](../decisions/0097-what-0.7.0-to-1.0.0-hold.md)); the design is [the plugins page](../architecture/plugins.md) and [Decision 0012](../decisions/0012-extension-strategy.md).

**Demo script**: build the example claim mapper plugin from its own repository directory, sign it, upload it, approve it as the platform's administrator and turn it on in a tenant; sign in and read the claim it added. Upload one whose manifest asks for an outbound host that is not approved and see it refused. Run a plugin that loops forever and one that allocates without bound and see both stopped and the sign-in go on as the binding says. Turn a plugin on in one tenant and see it never run in another.

### Slice The runtime (Epic 28)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-225 | The plugin runtime: WIT worlds for each extension point; a Wasmtime host with fuel, memory and time bounds per call and an instance pool; no ambient capability; host functions for logging, a key-value store of the tenant's and outbound HTTP through the guarded client to the hosts the manifest names | A plugin past any bound is stopped and the call ends as its binding says, fail closed unless set otherwise; a plugin reaches nothing it was not given; the host survives a malicious module of the corpus | — |
| Issue-226 | The life of a plugin: a manifest with its capabilities, a signature checked against keys the installation trusts, approval by the platform's administrators and enabling per tenant, versions and rollback; through the interface, the command-line tool and the console; every step audited | An unsigned plugin, or one whose capabilities changed since approval, never runs; disabling stops it at the next call | Issue-225 |
| Issue-227 | Extension points and examples (Requirement-Plugin-01): bindings for the authenticator step, the claim mapper, the risk signal source, the password rule and the event hook; three example plugins with a guest crate for Rust, in a directory that builds apart from the workspace | Each example builds outside the workspace and runs under limits; each binding is tried with a plugin that fails, hangs and lies | Issue-226, Issue-192 |
| Issue-228 | Acceptance: a plugin written outside the project runs under limits (Phase 8's exit criterion); the demonstration of the milestone; the cross-tenant suite extended to plugins and their stores | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 33

Plugins in languages without a WebAssembly component toolchain, a marketplace of plugins, plugins that replace a protocol endpoint.

## Milestone 34: Building on Hodor

**Goal**: developers integrate with software development kits for four languages, operators manage a whole tenant with Terraform and every operation with the command-line tool, Model Context Protocol servers use Hodor as their authorization server with a scope per tool, and the developer portal holds what each of them reads. The rest of Phase 8. The second part of 1.0.0.

**Demo script**: create a tenant's applications, clients, roles, policies, providers, flows, webhooks and governance rules with one Terraform configuration, change one and see the plan touch only it, then import an existing tenant. Run the example applications of each software development kit: sign in, check a token with DPoP, ask the Authorization API. Connect a Model Context Protocol client to a server protected by Hodor: it finds Hodor by the server's metadata, registers by its client metadata document, and gets a token for one tool. Read the developer portal's quick start and follow it in under thirty minutes.

### Slice What developers and operators use (Epic 29)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-229 | Software development kits for Rust, TypeScript (Node.js and browsers), Go and Python: checking tokens with a kept key set, DPoP proofs, the Authorization API, checking webhook signatures, the client side of the device grant; each with its example application and tests against the image; ready to publish to its registry, publishing being the owner's | Each passes the same suite of cases against the image; none accepts a token the server would refuse | Issue-195 |
| Issue-230 | The Terraform provider over the administration interface: every resource of a tenant, with import, `ETag` and idempotency; acceptance tests against the image; ready to publish to the Terraform Registry, publishing being the owner's | Terraform manages a full tenant (Phase 8's exit criterion): created, changed, imported and destroyed with no difference left in the plan | Issue-163, Issue-221 |
| Issue-231 | The command-line tool completed: a command for every operation of the administration interface, checked by a test against the OpenAPI document; output in JSON; profiles of configuration; shell completions | The test finds no operation without a command | Issue-221 |
| Issue-232 | The Model Context Protocol authorization profile (Requirement-Workload-03): Hodor as the authorization server of Model Context Protocol servers as the protocol's authorization specification writes it, with protected resource metadata (RFC 9728), client ID metadata documents, registration, resource indicators, and a scope or `authorization_details` per tool; agents as clients | A token for one tool is refused by another; a client ID metadata document is fetched through the guarded outbound client and bounded; the cross-tenant suite covers it | Issue-197 |
| Issue-233 | The developer portal: quick starts per kit, the references of the administration interface and the protocol endpoints, examples per language, the guide to writing a plugin, and the provider's documentation; the site moved to Zensical if Material for MkDocs reached its end of life ([Decision 0021](../decisions/0021-documentation-site.md#consequences)) | The site builds in strict mode; every command and example of the portal is run in continuous integration | Issue-229, Issue-230 |
| Issue-234 | Acceptance: the demonstration of the milestone; time to the first OpenID Connect sign-in from a clean install measured under thirty minutes | They pass in continuous integration against the image | all |

### Explicitly not in Milestone 34

Software development kits for Java, .NET and mobile platforms; promoting configuration between tenants with a difference (Terraform does it by hand); a hosted portal apart from the documentation site.

## Milestone 35: Keys held elsewhere, and high availability

**Goal**: a tenant's keys live in a cloud's key management service or in HashiCorp Vault; Redis, when given, makes Hodor faster and its absence only slower; three nodes and a highly available PostgreSQL survive the loss of any one, upgrade without downtime and come back from a disaster within the targets; the Helm chart is generally available. The first half of Phase 9. The third part of 1.0.0.

**Demo script**: move a tenant's signing keys to Vault's Transit engine and to the emulated Amazon Web Services key management service, and sign tokens with each. Stop Redis under load and see the error rate stay at zero. Upgrade a three-node installation from the previous version while a load runs and count the failed requests. Destroy the database, restore it to five minutes before, and time the whole recovery. Install the published chart from the registry, check its signature and the image's, and run the chart's tests.

### Slice Keys (Epic 30)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-235 | Cloud key management services and Vault (Requirement-Key-03): providers for Amazon Web Services, Google Cloud, Azure Key Vault and HashiCorp Vault on the key provider port, passing its contract suite; the data keys and root keys of secrets at rest in a provider; showing which provider holds a version. Tested against Vault and an emulator in continuous integration, and against the real services every night with the owner's accounts | A key never leaves its provider; a provider that does not answer fails the request closed and is retried; the contract suite passes for each | — |
| Issue-236 | Redis (Requirement-Operations-06): an optional adapter for the counters of limits, the registers of DPoP proofs and client assertions, and the cache of providers' descriptions and keys; PostgreSQL used whenever Redis is missing or fails | With Redis stopped under load no request fails; with Redis no rule is weaker than without it | Issue-159 |

### Slice Running on (Epic 30)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-237 | High availability and upgrades (Requirement-Operations-01 and 03, Requirement-Performance-07): a reference installation of three nodes with a highly available PostgreSQL by an operator, written down and run on kind; a rolling upgrade from the previous version under load with migrations that keep the previous version working; no session affinity | Killing any node or the database's primary under load loses no session and fails fewer requests than the page states; the upgrade test passes between each pair of versions | — |
| Issue-238 | Disaster recovery (Requirement-Operations-02): backups with point-in-time recovery, a restore rehearsed by a script every week in continuous integration, the runbook, and what an operator must keep apart from the database (the secret keys, the key provider's access) | The rehearsal restores to within five minutes of the loss and serves again within thirty; the audit chains verify after the restore | Issue-237 |
| Issue-239 | The Helm chart generally available: a values schema, the chart's tests, upgrade guarantees and the Kubernetes versions supported, `hodor-ext-authz` and `hodor-cert-manager-issuer` as parts of it; the published image, signatures and chart pulled from the registry and installed on kind at each tag (what Issue-85 could not do before a release) | The chart installs and upgrades from the registry; an invalid value is refused before anything is applied; the signatures verify | Issue-237 |
| Issue-240 | Acceptance: the demonstration of the milestone | It passes in continuous integration against the image | all |

### Explicitly not in Milestone 35

Hodor running across regions with one database each, managed offerings of PostgreSQL tested one by one, hardware security modules reached directly rather than through a key management service.

## Milestone 36: Proven, and general availability

**Goal**: Hodor meets its non-functional targets and says so in public, survives what chaos does to it, has been reviewed against the OWASP Application Security Verification Standard and by an outside penetration test, every gap recorded in the project is closed or decided, and 1.0.0 is released as generally available. The rest of Phase 9. The last part of 1.0.0.

**Demo script**: read the published results of the load campaign beside each target of [the requirements](requirements.md#performance-and-scale). Read the report of the chaos campaign. Read the verification of the standard, control by control, with its evidence. Read the summary of the penetration test and the fix of each finding. Read the published conformance results of the release. Read [progress](progress.md) and find no "Not yet" without a decision.

### Slice Measured (Epic 30)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-241 | Load campaigns (Requirement-Performance-01 to 08): scenarios for each target, 10,000 tenants and 10 million users seeded, the memory of a server at rest, `hodor-ext-authz` on a real server with a sidecar on each side; run on the reference installation; the results published on the site for each release | Each target is met, or the release waits; the results can be run again from the repository | Issue-237 |
| Issue-242 | Chaos campaigns: nodes, the database's primary, Redis, Open Policy Agent, the mail relay and identity providers taken away, the network split, clocks skewed; what each should do written first, then checked | Nothing ever answers `ALLOW` or signs someone in because a part was missing; every case ends as written | Issue-237 |

### Slice Hardened (Epics 30 and 0)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-243 | The hardening review (Requirement-Security-02): the OWASP Application Security Verification Standard 5.0 at level 2 for the core and level 3 for authentication, sessions and cryptography, each control with its evidence or its fix; fuzzing of the parsers of JOSE, SCIM filters, conditions and request objects every night | Every control is met or has a decision; the fuzzing runs every night without a finding left open | — |
| Issue-244 | The known gaps closed: the guarded outbound client tested over TLS against a real certificate; RSA keys under 2048 bits presented and refused; registration and recovery answering in the same time; the browser tests in Firefox and WebKit over TLS; database calls in traces; the mail adapter tested with TLS and a password; SQL checked at compile time | Each gap of [progress](progress.md#known-gaps-in-what-is-done) is closed by a test or reworded as a decision | — |
| Issue-245 | Accessibility and languages (Requirement-Usability-01 and 02): the hosted pages and the console audited against Web Content Accessibility Guidelines 2.2 level AA with automated checks and by hand with screen readers; every text in English and Brazilian Portuguese; the design system's contrast checks, the dark mode looked at on real screens, and the smaller style sheet of the hosted pages | No violation of level AA is left; no text is missing in either language | — |

### Slice Shown to others (Epics 30, 37 and 14)

| Identifier | Issue | Acceptance | Depends on |
|---|---|---|---|
| Issue-246 | Interoperability with the real providers (Phase 3's exit criterion): a suite that signs in through Google, Microsoft Entra ID, GitHub, Apple, Facebook, GitLab, LinkedIn, a SAML identity provider of a cloud, and Active Directory, run on demand and before each release with registrations the owner holds as secrets of the repository | Each provider signs a person in, or the release notes name the one that did not | Issue-181, Issue-204 |
| Issue-247 | The external penetration test made ready, and its findings fixed: the scope, the rules of engagement, a deployment of the release candidate seeded with tenants, the threat model current, the credentials for the testers; each finding triaged, fixed and tested; a summary published. Commissioning and paying the test is the owner's | No finding of critical or high severity is left open; each fix has a test | Issue-243 |
| Issue-248 | Conformance published (Phase 9's "full conformance"): every certified profile's results of the release on the site, the nightly runs linked, the listings of the OpenID Foundation linked when they exist; the certification of 1.0.0 prepared with the script of Issue-142, asking for it being the owner's choice | Every plan of every profile Hodor claims passes against the release's image | — |
| Issue-249 | Acceptance: the sweep of what is not built (every "Not yet" of [progress](progress.md) and every "Not built yet" of the architecture pages that names a phase is done or reworded as a decision); the external review of SAML and the penetration test received and their findings closed; the targets met and published; 1.0.0 released as generally available | Phase 9's exit criteria are met, and [the release rules](../decisions/0097-what-0.7.0-to-1.0.0-hold.md#the-release-rules) are kept | all |

### Explicitly not in Milestone 36

Commissioning the external review of SAML and the penetration test, submitting certifications, making packages public and publishing to registries, which are the owner's ([Decision 0097](../decisions/0097-what-0.7.0-to-1.0.0-hold.md#what-only-the-owner-can-do)); audits of an operator's own deployment against a security standard, which are the operator's.

### After Milestone 36

Release candidates of 1.0.0 are cut when Milestone 35 is done, for the penetration test and the review to have a fixed target. 1.0.0 is released when Milestone 36 is done, following [the release rules](../development/conventions.md#releases) and [Decision 0097](../decisions/0097-what-0.7.0-to-1.0.0-hold.md#the-release-rules), and is not a pre-release.

## Later epics at story level

Every epic of the index is now built or planned in full: Milestones 1 to 19 hold what they say of Epics 0 to 26 and 31 to 37, and Milestones 20 to 36 plan the rest, as [Decision 0097](../decisions/0097-what-0.7.0-to-1.0.0-hold.md) says. What stays here is not planned for 1.0.0, for the reason that decision gives:

- **Epic 33** — short-lived certificates for workloads in exchange for an access token (Requirement-Key-05): Hodor is not a public key infrastructure.
- **Epic 9** — opaque access tokens chosen per client.
- **Epics 10 and 35** — what [Decision 0044](../decisions/0044-what-0.5.0-and-0.6.0-hold.md#what-is-in-and-what-is-out) left out: OpenID Connect for Identity Assurance, OpenID Federation, credentials for wallets, the Shared Signals Framework, AuthZEN, the ecosystems' profiles of FAPI, grant management, `client_secret_jwt`, HTTP message signatures.
- **Epics 17 and 18** — a bot detection service of Hodor's own and continuous evaluation of sessions across applications, which [the competitive analysis](competitive-analysis.md#gaps-to-decide-on) names as gaps to decide on.
- **Epic 29** — promoting configuration between tenants with a difference, beyond what Terraform does.
