# hodor-adapters-crypto

## Overview

The cryptography adapter crate (package `hodor-adapters-crypto`). Its manifest describes it as "password hashing, signatures, secrets at rest, the local key provider and the operating system's random source" (`Cargo.toml` `description`). It also provides SHA-256 digests, signature verification and JSON Web Encryption.

It implements these ports:

- Kernel ports (see [the kernel contract](../kernel/EGM.md)):
  - `impl Digest for Sha256Digest` (`src/digest.rs:10`)
  - `impl RandomSource for OsRandom` (`src/random.rs:10`)
  - `impl SignatureVerifier for AwsLcVerifier` (`src/signature.rs:14`)
  - `impl JsonWebEncryption for AwsLcEncryption` (`src/encryption.rs`). `tests/json_web_encryption.rs` opens the examples of RFC 7520, section 5, and RFC 7516, appendix A.1 (kept in `tests/vectors/mod.rs`), refuses those of algorithms Hodor does not offer, refuses a corpus of malformed objects with the same error, compares the time of the failures after the header, and checks that `josekit`, a dev-dependency, opens what Hodor encrypts and that Hodor opens what `josekit` encrypts; the unit tests of `src/encryption.rs` check the examples of RFC 7518, appendices B and C.
- Bundles of Open Policy Agent: `impl BundleSigner for BundleSigningKey` (`src/bundle_signing.rs`), the trait `hodor_authorization_opa::api::BundleSigner`.
- Keys context ports: `impl KeyProvider for LocalKeyProvider` (`src/keys.rs`) and `impl FirstFormatSecrets for SecretKeys` (`src/sealing.rs:253`), the traits `hodor_keys::api::KeyProvider` and `hodor_keys::api::FirstFormatSecrets` from `crates/keys`. Secrets at rest are sealed by `hodor_keys::api::TenantSecretBox`, not by this crate.
- Credential context ports: `impl PasswordHasher for Argon2idHasher` (`src/password.rs:228`), `impl HmacSha1 for AwsLcHmacSha1` (`src/hmac.rs`), and `impl BreachedPasswords` for `BreachedPasswordRange` and `BreachedPasswordFile` (`src/breached_passwords.rs`), the traits `hodor_credential::api::PasswordHasher`, `hodor_credential::api::HmacSha1` and `hodor_credential::api::BreachedPasswords` from `crates/credential`.
- Webhooks context port: `impl HmacSha256 for AwsLcHmacSha256` (`src/hmac.rs`), the trait `hodor_webhooks::api::HmacSha256` from `crates/webhooks`. `tests/webhook_signature.rs` checks the signatures it makes with the `standardwebhooks` crate, a dev-dependency.
- OAuth context port: `impl hodor_oauth::api::HmacSha256 for AwsLcHmacSha256` (`src/hmac.rs`), for pairwise subject identifiers; `hmac.rs` pins the identifier of one secret, tenant, sector and person, computed apart from Hodor.
- OAuth context port: `impl CertificateCheck for X509CertificateCheck` (`src/certificate.rs`), the trait `hodor_oauth::api::CertificateCheck`: reads a forwarded certificate's URIs and DNS names with `x509-parser`, and checks its path to the authorities of a trust domain's bundle through `check_path`, through no intermediate of a withdrawn key, with `rustls-webpki` and the signature algorithms of `aws-lc-rs` (Decision 0056), the URI constraints of the authority the path ends at read by Hodor (Decision 0062). `tests/certificate.rs` tries it with certificates `rcgen` makes.
- Test support only: `impl HttpClient for TestProvider` (`src/testing.rs:241`).

## Subdirectories & Boundaries

- `src`: [./src/EGM.md](./src/EGM.md) - `Sha256Digest`, `OsRandom`, `Argon2idHasher` with `Argon2Parameters` and `HashingLimits`, `SecretKeys`, `LocalKeyProvider`, `AwsLcEncryption` with `recover_with_rsa` and `recover_with_p256`, `X509Certificates` with `check_path`, `BundleSigningKey`, `AwsLcVerifier`, `AwsLcHmacSha1` and `AwsLcHmacSha256`, plus the `testing` module (`SigningKey`, `TestProvider`). Its side effects are operating system randomness and the `tokio` blocking thread pool; it does no network or file access.
- `tests`: integration tests (not documented here).

## Workspace Dependencies

From `Cargo.toml`:

- Hodor crates: `hodor-kernel`, `hodor-credential`, `hodor-keys`, `hodor-oauth`, `hodor-webhooks`, `hodor-authorization-opa`.
- Runtime: `argon2`, `async-trait`, `aws-lc-rs`, `base64`, `getrandom`, `rcgen`, `rustls-pki-types`, `rustls-webpki` (with `aws-lc-rs`), `serde`, `serde_json`, `sha2`, `time`, `tokio`, `x509-parser`, `zeroize`, and the optional `form_urlencoded` of the `testing` feature.
- Development only:
  - this crate itself with the `testing` feature;
  - `hodor-federation`;
  - `hodor-kernel` and `hodor-keys` with the `testing` feature;
  - `form_urlencoded` and `serde_json`;
  - `josekit`, the library written apart from Hodor that `tests/json_web_encryption.rs` checks against.

## Features

- `testing = ["dep:form_urlencoded"]`: compiles the public `testing` module, which offers a provider that signs real tokens, for tests of code that checks them, and authorities that sign workload certificates (`Cargo.toml` `[features]`; `#[cfg(any(test, feature = "testing"))]` in `src/lib.rs`).

## Verification

- Run: `cargo test -p hodor-adapters-crypto`
