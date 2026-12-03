# hodor-adapters-crypto source

## Overview

The cryptography adapter. Hodor implements no cryptography of its own: this crate connects the ports that contexts define to audited libraries (`argon2`, `aws-lc-rs`, `sha2`, `getrandom`), so replacing a library changes only this crate (`lib.rs` crate documentation, which points to `docs/decisions/0008-cryptography.md`). The modules `digest`, `encryption`, `keys`, `password`, `random`, `sealing` and `signature` are private. Their types are re-exported at the crate root (`lib.rs` `pub use` lines).

## Interface

### Ports implemented

| Implementation line | Trait | Type |
| --- | --- | --- |
| `impl Digest for Sha256Digest` (`digest.rs:10`) | `hodor_kernel::Digest` | `Sha256Digest` |
| `impl RandomSource for OsRandom` (`random.rs:10`) | `hodor_kernel::RandomSource` | `OsRandom` |
| `impl FirstFormatSecrets for SecretKeys` (`sealing.rs:253`) | `hodor_keys::api::FirstFormatSecrets` | `SecretKeys` |
| `impl SignatureVerifier for AwsLcVerifier` (`signature.rs:14`) | `hodor_kernel::SignatureVerifier` | `AwsLcVerifier` |
| `impl JsonWebEncryption for AwsLcEncryption` (`encryption.rs`) | `hodor_kernel::JsonWebEncryption` | `AwsLcEncryption` |
| `impl KeyProvider for LocalKeyProvider` (`keys.rs`) | `hodor_keys::api::KeyProvider` (keys context port) | `LocalKeyProvider` |
| `impl CertificateWriter for X509Certificates` (`certificates.rs`) | `hodor_keys::api::CertificateWriter` (keys context port) | `X509Certificates` |
| `impl PasswordHasher for Argon2idHasher` (`password.rs:228`) | `hodor_credential::api::PasswordHasher` (credential context port) | `Argon2idHasher` |
| `impl HmacSha1 for AwsLcHmacSha1` (`hmac.rs`) | `hodor_credential::api::HmacSha1` (credential context port) | `AwsLcHmacSha1` |
| `impl HmacSha256 for AwsLcHmacSha256` (`hmac.rs`) | `hodor_webhooks::api::HmacSha256` (webhooks context port) | `AwsLcHmacSha256` |
| `impl HmacSha256 for AwsLcHmacSha256` (`hmac.rs`) | `hodor_oauth::api::HmacSha256` (OAuth context port, pairwise subject identifiers) | `AwsLcHmacSha256` |
| `impl CertificateCheck for X509CertificateCheck` (`certificate.rs`) | `hodor_oauth::api::CertificateCheck` (OAuth context port, forwarded certificates) | `X509CertificateCheck` |
| `impl HttpClient for TestProvider` (`testing.rs:241`, test support only) | `hodor_kernel::HttpClient` | `testing::TestProvider` |

### Public items

- `Sha256Digest`: computes SHA-256 and SHA-512 with `sha2` (`digest.rs:Sha256Digest`).
- `OsRandom`: fills buffers through `getrandom::fill` (`random.rs:OsRandom`).
- `Argon2Parameters { memory_kibibytes, passes, lanes }`. `Default` gives 19 × 1024 kibibytes, 2 passes and 1 lane, which the documentation calls the OWASP baseline (`password.rs:Argon2Parameters`).
- `HashingLimits { concurrent, queued }` and `HashingLimits::for_this_machine()`, which takes `concurrent` from `std::thread::available_parallelism()` (1 if that fails) and sets `queued` to four times that (`password.rs:HashingLimits`).
- `Argon2idHasher::new(parameters, limits, random: Arc<dyn RandomSource>) -> Result<Self, DomainError>` (`password.rs:Argon2idHasher::new`). It implements `hash`, `verify` (returning `PasswordVerification` with `matches` and `needs_renewal`) and `verify_nothing` (`password.rs:Argon2idHasher`).
- `SecretKeys` holds the AES-256-GCM keys; the first key seals and every key opens (`sealing.rs:SecretKeys`). Its constructors:
  - `SecretKeys::none()` gives an empty key set.
  - `SecretKeys::parse(&Secret<String>)` reads the `HODOR_SECRET_KEYS` format: comma-separated `identifier:key` pairs, with each key in standard Base64.
  - `SecretKeys::generate(&dyn RandomSource) -> Secret<String>` makes a new 32-byte key in Base64.
- `AwsLcVerifier`: verifies signatures with `aws-lc-rs` (`signature.rs:AwsLcVerifier`).
- `AwsLcEncryption` (`encryption.rs`): JSON Web Encryption in the compact serialization over `aws-lc-rs`, the format written by Hodor and every primitive a call into the library. `encrypt` writes a header of `alg`, `enc`, and, when given, `kid`, `cty` and, for an agreement, `epk`, with a fresh content key and initialization vector for every object; `read` reads an object into an `EncryptedObject`; `open` opens it with what the key provider recovered. The agreements derive their key with the Concat KDF of RFC 7518, section 4.6.2, with SHA-256, and AES-CBC with HMAC is put together here as RFC 7518, section 5.2, writes it.
- `MAX_OBJECT_BYTES` (`encryption.rs`): the largest object read, 64 kibibytes.
- `recover_with_rsa(pkcs8, object)` and `recover_with_p256(key, object)` (`encryption.rs`): what a private key recovers from an object, the content key of RSA-OAEP or the shared secret of an agreement, `None` when it does not; the local key provider calls them.
- `X509CertificateCheck` (`certificate.rs`): `names` reads exactly one certificate of at most 16 kibibytes in DER and answers the URIs and DNS names of its subject alternative names, `None` when it does not read or has two such extensions; `chains_to(certificate, chain, authorities, withdrawn, now)` keeps, of the bundle's `x509-svid` elements, those whose one `x5c` certificate has the basic constraint `cA` and holds the element's key (the same curve and point, or the same modulus and exponent), keeps those that read as trust anchors, and verifies the certificate through `check_path` as an end entity for `clientAuth` through at most 10 forwarded certificates at `now`, with the ECDSA, RSA and Ed25519 algorithms of `webpki::aws_lc_rs` (`ALGORITHMS`, which `check_path` uses too), the URI constraints of the anchor the path ends at read by Hodor; anything that does not read is `false`.
- `X509Certificates` (`certificates.rs`): writes the part to be signed of a certificate authority's root certificate (`root_to_be_signed`: subject `O=Hodor, CN=<common name>`, 16 random bytes of serial, critical basic constraints with path length one, critical `keyCertSign` and `cRLSign`, and a critical name constraints extension written in DER here, since `rcgen` writes no URI subtree) and of its certificate signing request (`request_to_be_signed`, with the basic constraints written here too) through `rcgen` and a key that only remembers what it is asked to sign; `signed(tbs, signature)` puts an `ecdsa-with-SHA256` signature on it; `read(pem)` reads a certificate with `x509-parser` into `CertificateFacts`. It signs nothing: the key provider does. It also reads a mesh's certificate signing request (`read_request`: one PKCS#10 request in PEM of at most 16 kibibytes, its signature checked with its own key by `x509-parser` with `verify-aws`, a subject; its key's kind and size, its requested basic constraints, subject alternative names and name constraints, each refusal `keys.intermediate_request_invalid` with the reason) and writes the part to be signed of an intermediate's certificate in DER of its own (`intermediate_to_be_signed`: the authority's subject as issuer byte for byte, the request's subject, public key and subject alternative names as written, 16 random bytes of serial, `UTCTime` until 2049, critical basic constraints with a path length of zero, critical `keyCertSign` and `cRLSign`, a subject key identifier of the first 20 bytes of the SHA-256 of the subject public key info, the authority's key identifier, and critical name constraints of DNS names permitted and excluded and every address excluded, never a URI).
- `check_path(leaf, intermediates, anchors, withdrawn, at) -> usize` (`certificates.rs`): Hodor's own chain checking under authorities that constrain URIs, refusing a path through an intermediate whose subject public key info has a SHA-256 among `withdrawn` (a `verify_path` callback of `rustls-webpki`, which then looks for another path; the detail then says the key was withdrawn). `rustls-webpki` (`verify_for_usage`, every algorithm of `aws-lc-rs`, client authentication when the leaf names usages) checks the path to an anchor made by `trust_anchor(certificate)`, which leaves the anchor's URI subtrees out; `UriConstraints::allows` then checks every URI of the leaf and the path's intermediates against them (a subtree with a leading `.` allows subdomains, any other the host alone, a URI without a host none). Every refusal is `certificate.path_refused` with the reason as its detail.
- `LocalKeyProvider::new(root: Arc<SecretKeys>)`: the local key provider, named `local` (`keys.rs:LocalKeyProvider`). It makes P-256 keys for ES256 and for ECDH-ES, RSA keys of 2048 bits for RS256 and PS256 (one key per version, never shared between the two), RSA keys of 3072 bits for RSA-OAEP-256, Ed25519 keys for EdDSA (`Ed25519KeyPair`, kept as PKCS#8 version 1; a signature is the same 64 bytes in both encodings), and 32-byte data keys for AES-256-GCM, and keeps each as a PKCS#8 document or raw key sealed with `root` for the tenant and the purpose `keys.<algorithm in lowercase, its hyphens as underscores>.<version without hyphens>`. An ES256 signature is written in the JOSE encoding (`ECDSA_P256_SHA256_FIXED_SIGNING`) or in DER (`ECDSA_P256_SHA256_ASN1_SIGNING`), as asked. `recover` gives what an encryption key recovers from an object read by `AwsLcEncryption`, through `recover_with_rsa` or `recover_with_p256`. `tests/keys.rs` runs the keys context's `run_provider_contract` against it.
- `BundleSigningKey` (`bundle_signing.rs`): the installation key that signs bundles for Open Policy Agent. `from_pem(text, key_id)` reads an ECDSA P-256 private key in PKCS #8 PEM, anything else being `authorization.bundle_signing_key_invalid`; `generate()` returns a new private key and its public key, both in PEM; `public_key_pem()`; `sign` gives the 64-byte ES256 signature.
- `AwsLcHmacSha1`: HMAC-SHA-1 with `aws-lc-rs` (`HMAC_SHA1_FOR_LEGACY_USE_ONLY`), for the codes of authenticator applications. Tested against RFC 2202 and the SHA-1 cases of RFC 6238 (`hmac.rs`).
- `AwsLcHmacSha256`: HMAC-SHA256 with `aws-lc-rs` (`HMAC_SHA256`), for the signatures of webhooks and the pairwise subject identifiers of OAuth. Tested against RFC 4231 through both traits (`hmac.rs`), against a pairwise identifier computed with Python's `hmac` module, and, through `tests/webhook_signature.rs`, against the `standardwebhooks` crate.
- `testing` (public test-support module): compiled only under `#[cfg(any(test, feature = "testing"))]` (`lib.rs:12`). The Cargo feature `testing` pulls in the optional `form_urlencoded`, `rcgen` and `time`. It provides:
  - `certificates` (`testing/certificates.rs`): `TestAuthority::root(name)` and `intermediate(name)`, authorities on P-256 made with `rcgen`, with `der()`, `pem()`, `issue(&Leaf)` and `issue_pem(&Leaf)` for a workload's certificate (`Leaf { uris, dns_names, expired, authority, server_only }`, `Leaf::uri`, `Leaf::dns`), `sign_authority_request(request, permitted_dns_names)` for the certificate a root outside Hodor signs for a tenant's intermediate authority (path length one, the DNS names permitted, IPv4 excluded, no URI subtree, which `rcgen` cannot write), `bundle_element()` for the `x509-svid` element that trusts it and `element_with_key_of(other)` for one that names another key; `not_an_authority_element(name)` and `bundle(elements)`; `issue_under_authority(provider, tenant, authority, &Leaf)`, a workload certificate signed by a tenant's certificate authority's key through the provider that made it; `MeshIntermediate::new(&MeshRequest)`, a mesh's key (`MeshKey`: P-256, P-384, RSA of 2048 or 3072 bits, Ed25519) and its certificate signing request as `MeshRequest` asks (`MeshRequest::authority(common_name)`: an authority without a path length; names, an address, basic constraints, permitted and excluded DNS names, permitted URIs and addresses), with `request()` and `issue(&Leaf)` for a workload's certificate under the intermediate once signed;
  - the constants `CLIENT_ID` and `CLIENT_SECRET`;
  - `SigningKey`, with `rsa()`, `p256()`, `published(id)` (a JSON Web Key), `sign(algorithm, message)` and `token(header, claims)`;
  - `TestProvider`, an in-memory OpenID Connect provider that serves discovery, keys and token answers through `HttpClient::send` and records every request (`testing.rs`);
  - `webauthn::SoftwareAuthenticator` (`testing/webauthn.rs`), a security key in software with a real P-256 key: `new(origin)`, `passkey(origin)` (a passkey: it verifies the person and answers with the user handle it was registered for), `at_origin(origin)` (the same key on another site), `without_verification()` (the same key, not verifying the person), `credential_id()`, `set_counter(value)`, `register(options)` and `answer(options)`, which take the options of the interaction interface and give the bodies it takes.

## Invariants

- `LocalKeyProvider` opens material only for the tenant, version, algorithm and use it was made for, and only for versions whose provider is `local`; every failure to use a key gives the internal error `keys.unusable`, with the reason in `detail`, and a failure to make one gives `keys.provider_failed` (`keys.rs`). `sign` refuses an encryption key and a data key; `recover` refuses a key whose algorithm is not the object's `alg` and any key that is not an encryption key (`keys.rs:LocalKeyProvider::sign`, `keys.rs:LocalKeyProvider::recover`). The key in the clear lives only for one operation. A data-key ciphertext is a format byte `1`, a 12-byte nonce, and the AES-256-GCM ciphertext with its tag, the associated data authenticated and not stored (`keys.rs:LocalKeyProvider::encrypt`).
- JSON Web Encryption (`encryption.rs`):
  - `read` refuses, with the one error `encryption.undecryptable` and no reason, an object larger than `MAX_OBJECT_BYTES`, one not of five parts, a protected header larger than 4096 bytes decoded, a member named twice at any depth, any header member other than `alg`, `enc`, `kid`, `typ`, `cty`, `epk`, `apu` and `apv`, an algorithm `KeyManagement::from_name` or `ContentEncryption::from_name` does not read, a `kid` that is empty, longer than 128 characters or not printable ASCII, an `epk` that is missing for an agreement, present otherwise, holds `d` or is not a point of 32-byte coordinates on P-256, an `apu` or `apv` outside an agreement or longer than 256 bytes, and parts whose lengths do not fit the algorithms.
  - `open` always derives a content key of the right length, a random one when nothing usable was recovered, so every failure ends at the tag; AES-CBC with HMAC compares the tag in constant time before reading the padding.
  - `recover_with_p256` refuses an ephemeral key off the curve before any multiplication and makes an agreement with the base point in its place, so it takes as long as one on the curve.
  - `encrypt` gives `encryption.recipient_unusable` for a key not of the algorithm's kind, an RSA key shorter than 2048 bits, or a point not on P-256.
- Password hashes use Argon2id, version 19 (`Version::V0x13`), a 32-byte output and a fresh 16-byte salt from the injected `RandomSource` on every `hash` call (`password.rs:Argon2idHasher::new`, `password.rs:Argon2idHasher::hash`).
- `Argon2idHasher::new` rejects `limits.concurrent == 0` and parameters that `argon2::Params::new` refuses. Both become an internal error (`password.rs:Argon2idHasher::new`).
- Admission control (`password.rs:Argon2idHasher::run`, `password.rs:Admission`):
  - A request is refused at once with `Unavailable` and the code `credential.hashing_overloaded` when `concurrent + queued` requests are already admitted.
  - At most `concurrent` hashes run at a time, held by a `tokio` semaphore permit.
  - A `Drop` guard releases the admission place however the request ends.
- Hashing failures become `credential.hashing_failed`, and the library error text appears only in `detail` (`password.rs:internal`).
- `verify` rejects stored hashes that do not start with `$argon2id$`. A wrong password gives `matches = false`, not an error. `needs_renewal` is true when the stored hash's prefix differs from the current parameters (`password.rs:Argon2idHasher::verify_encoded`, `password.rs:Argon2idHasher::verify`, `password.rs:Argon2Parameters::encoded_prefix`).
- `verify_nothing` verifies against a decoy hash built at construction with the current parameters, so the work matches a real verification (`password.rs:Argon2idHasher::new`, `password.rs:Argon2idHasher::verify_nothing`).
- `OsRandom::fill` panics if `getrandom::fill` fails. It never continues with weak randomness (`random.rs:OsRandom::fill`).
- Sealing (`sealing.rs`). The root keys of `HODOR_SECRET_KEYS` wrap the material of key versions (through `LocalKeyProvider`) and open the secrets of the first format, the one 0.1.0 sealed directly with them; new secrets are sealed by `TenantSecretBox` in `crates/keys` under the tenant's data key. `seal`, `open` and `needs_resealing` are methods of `SecretKeys` itself, no longer the kernel's `SecretBox`:
  - Keys are AES-256-GCM `RandomizedNonceKey` values of exactly 32 bytes; the library generates the nonce (`SecretKeys::parse`, `SecretKeys::seal`).
  - The authenticated associated data is `hodor-secret-v1`, the tenant identifier and the purpose, so a sealed secret is bound to its tenant and purpose without storing them (`associated_data`).
  - The purpose must be 1 to 128 bytes of lowercase ASCII letters, digits, `.` or `_`; otherwise the result is `secret.purpose_invalid` (`check_purpose`).
  - A sealed secret is laid out as a format byte, the key identifier's length, the key identifier, the nonce, and the ciphertext with its tag (`SecretKeys::seal`).
  - `open` reports every failure through `hodor_kernel::sealing::unreadable`, which gives `secret.unreadable`, with the reason in `detail` (`SecretKeys::open`).
  - Sealing with no keys gives `secret.keys_missing`, and a library failure while sealing gives `secret.sealing_failed` (`SecretKeys::seal`).
  - `needs_resealing` is true when the secret was sealed with a key other than the first one configured (`SecretKeys::needs_resealing`).
- `SecretKeys::parse` returns `secret.keys_invalid` in five cases (`sealing.rs:SecretKeys::parse`, `sealing.rs:is_identifier`):
  - a pair without `:`;
  - an identifier that is not 1 to 32 bytes of lowercase ASCII letters, digits or hyphens;
  - a duplicate identifier;
  - a key that is not valid Base64;
  - a key that does not decode to 32 bytes.

  Error messages name the pair by its position, never by its contents.
- Decoded and generated key bytes are zeroized after use, and the ciphertext buffer is zeroized when sealing fails (`sealing.rs:SecretKeys::parse`, `sealing.rs:SecretKeys::generate`, `sealing.rs:SecretKeys::seal`).
- `AwsLcVerifier::verify` accepts four pairs: RS256 (PKCS #1 version 1.5) and PS256 (PSS) with RSA keys of 2048 to 8192 bits, ES256 with a P-256 key whose coordinates are 32 bytes each, and EdDSA with an Ed25519 key of 32 bytes (`ED25519`, over the message itself). Any other pairing returns `false` (`signature.rs:AwsLcVerifier::verify`).

## Side Effects

- Reads operating system randomness (`random.rs:OsRandom::fill`) and draws from the injected `RandomSource` for salts, the decoy hash and new keys (`password.rs:Argon2idHasher`, `sealing.rs:SecretKeys::generate`).
- Runs Argon2 work on the `tokio` blocking thread pool through `tokio::task::spawn_blocking` (`password.rs:Argon2idHasher::run`).
- Runs RSA signatures (RS256 and PS256, about a millisecond each) on the same blocking pool; ES256 and EdDSA signatures, about a thousand times faster, run in place (`keys.rs:LocalKeyProvider::sign`). The making of an RSA-OAEP-256 key of 3072 bits and the recovery of a content key with it run on the blocking pool too (`keys.rs:LocalKeyProvider::generate`, `keys.rs:LocalKeyProvider::recover`).
- Draws content keys, initialization vectors and ephemeral keys from the library's random source (`encryption.rs`).
- Queries the processor count through `std::thread::available_parallelism` (`password.rs:HashingLimits::for_this_machine`).
- No file or network access. `testing::TestProvider` answers in memory, behind an `Arc<Mutex<_>>`, and makes no network calls (`testing.rs:TestProvider`).

## Verification

- Run: `cargo test -p hodor-adapters-crypto`
