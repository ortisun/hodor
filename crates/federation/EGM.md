# hodor-federation

## Overview

The `hodor-federation` crate, described in `Cargo.toml` as "The federation context: the identity providers a tenant trusts, and whose external identity is whose." Administrators use it to manage a tenant's identity providers. People use it to sign in through those providers: OpenID Connect, GitHub, SAML and LDAP directories. It records which external identity is linked to which user. The specification it follows is `docs/architecture/contexts/federation.md` (`src/lib.rs` doc comment).

## Interface

- [src](./src/EGM.md) exposes the public `hodor_federation::api` module and the `hodor_federation::testing` module.
  - Use cases: `FederationService`, `ExternalSignIn`, `ExternalIdentityAuthenticator` and `RoutingService`, the tenant's routing rules and the route of a sign-in, which also answers the authentication context's port `SignInRouting`.
  - Provider clients: `OpenIdClient`, `GitHubClient` and `SamlClient`.
  - Port traits: `ProviderStore`, `LinkStore`, `PendingAuthorizationStore`, `DirectoryClient`, `LockoutPolicy`, `RoutingRuleStore` and `VerifiedDomains`.
  - Domain types and the `FederationEvent` enum.
- Feature `testing` turns on `hodor-kernel/testing` and `hodor-saml/testing`. It compiles `hodor_federation::testing`, which holds the in-memory stores and the store contract suites `run_contract`, `run_routing_contract` and `run_verified_domains_contract` (`Cargo.toml` comment).
- Workspace dependencies:
  - `hodor-authentication` (`crates/authentication`): `TransactionId`, `LockoutRules`, `AttemptGuard`, the `Authenticator` trait and its step types, and the port `SignInRouting` with `RoutingQuestion`, which `RoutingService` implements.
  - `hodor-identity` (`crates/identity`): `IdentityService` and `CreateUser`, used to create a user on first sign-in, and `StandardClaims` and `ClaimField`, the standard claims a provider gives that user.
  - `hodor-kernel` (`crates/kernel`): units of work, the `DomainError` error type, secrets, and the clock, random source, digest, HTTP client and signature verifier ports.
  - `hodor-saml` ([saml](../saml/EGM.md)): response checking, requests and metadata.
- External dependencies: `async-trait`, `base64`, `form_urlencoded`, `serde`, `serde_json`, `time` and `uuid`, the last for the application a routing rule names, an identifier of the OAuth context this crate does not depend on.
- Depended on by `crates/adapters-crypto`, `crates/adapters-ldap`, `crates/adapters-postgres` and `crates/protocol-http` (their `Cargo.toml` files). Adapters implement its ports:
  - `crates/adapters-postgres/src/federation.rs`: `ProviderStore`, `LinkStore` and `PendingAuthorizationStore`.
  - `crates/adapters-postgres/src/routing.rs`: `RoutingRuleStore` and `VerifiedDomains`.
  - `crates/adapters-ldap/src/lib.rs`: `DirectoryClient`.
  - `apps/hodor-server/src/main.rs`: `LockoutPolicy`.

## Invariants

- The crate has no XML dependency. It works with SAML only through `hodor-saml`.
- Every store call is scoped to the tenant of its unit of work. Each event is recorded in the same unit of work as the write it describes.
- Sign-in never joins an external identity to an existing account because of an email address. See [src/application](./src/application/EGM.md#invariants).
- A route depends only on the domain given, the application, the address the sign-in comes from and the tenant's rules, never on whether anyone has the address; a domain routes only while this tenant holds it verified. See [src/application](./src/application/EGM.md#routing-routingrs).
- A provider gives a person's standard claims only when it creates that person, and a claim that breaks its rule is left out rather than refusing the sign-in. See [src/application](./src/application/EGM.md#signing-in-sign_inrs).

## Side Effects

- Every effect goes through ports, and no input or output library is a dependency:
  - network: `HttpClient` and `DirectoryClient`;
  - storage: the store traits, inside units of work;
  - secrets: `SecretBox`;
  - time and randomness: `Clock` and `RandomSource`.
- `OpenIdClient` keeps an in-memory cache of provider descriptions and keys, shared by its clones. Its field doc comment says each server instance keeps its own.

## Verification

- Run: `cargo test -p hodor-federation`
- The crate's own tests run with its `testing` feature turned on (`Cargo.toml` `[dev-dependencies]`, with `tokio` as the async runtime).
