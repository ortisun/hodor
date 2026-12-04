# Decision 0096: JSON Web Encryption is built as Hodor's own layer over `aws-lc-rs`, refusing everything outside a short list with one error; a tenant's two encryption keys are made by the local provider, each decrypts its own algorithm and is published only while active

Status: Proposed (requested by the project owner, who asked for every OpenID certification profile). It builds [Decision 0048](0048-encryption.md). What it left for later, an `id_token_hint` encrypted to the tenant, is built as [Decision 0102](0102-finishing-dpop-security-profiles-and-encryption.md) says.

## Context

[Decision 0048](0048-encryption.md) chose JSON Web Encryption ([RFC 7516](https://www.rfc-editor.org/rfc/rfc7516)) written by Hodor over `aws-lc-rs`, a short list of algorithms, and encryption keys per tenant beside the signing keys. Issue-152 builds it. Building it raised questions that Decision 0048 does not answer:

- **Which of the five key management algorithms a tenant's keys decrypt.** Decision 0048 gives a tenant an `RSA-OAEP-256` key of 3072 bits and an `ECDH-ES` key on P-256, published with their `alg`. A client may encrypt with any of the five algorithms Hodor encrypts with, and the elliptic curve key could serve `ECDH-ES`, `ECDH-ES+A128KW` and `ECDH-ES+A256KW` alike.
- **Which provider makes the encryption keys.** [Decision 0030](0030-optional-certificate-authority.md#what-protects-the-key) gives OpenBao signing only: Hodor's policy there allows making keys and signing, never decrypting, and OpenBao's Transit engine has no agreement on an elliptic curve.
- **When a key is published.** A signing key is published while pending, so that those who check signatures know it before it signs, and while retiring, so that what it signed can still be checked. A key published for encryption is a key a client may encrypt to, at once.
- **What "one error and no difference in time" means.** A malformed header is found before any key is used; a bad tag only after the key is recovered and the content decrypted.
- **What the layer reads.** RFC 7516 has a compact and a JSON serialization, several recipients, unprotected headers, compression, and headers that name keys by address or carry them.
- **Which library checks the layer.** Decision 0048 asks for a library of another language; the tests of the workspace are Rust.
- **Which keys of a client receive.** A client's keys are kept today for signatures alone, and only for a client using `private_key_jwt`. A client that proves who it is with a secret may want its ID tokens encrypted.
- **JWT Secured Authorization Response Mode and JWT introspection answers.** Their encryption depends on Issues 148 and 149, built on branches of their own. JARM lets an encrypted answer travel in `query.jwt` even for a type that returns a token.

## Decision

### The layer

- **The kernel's port is `JsonWebEncryption`**, in `hodor_kernel::encryption`, implemented by `AwsLcEncryption` in `hodor-adapters-crypto`. It has three operations: *encrypt* to a public key, *read* an object and check its header, and *open* a read object with what the key provider recovered from it. Reading and opening are apart because the private key never leaves the key provider: the keys context reads the header to choose the key version, has the provider recover the content key (RSA-OAEP) or the shared secret (ECDH-ES), and gives it to the layer to finish.
- **Only the compact serialization is read and written**: five parts of base64url without padding, one recipient, a protected header only. The JSON serialization, several recipients and unprotected headers are refused.
- **The header holds `alg` and `enc`, and may hold `kid`, `typ`, `cty`, `epk`, `apu` and `apv`. Any other member refuses the object**: `zip` above all, `crit`, and every member that names or carries a key, `jku`, `jwk`, `x5u`, `x5c`, `x5t` and `x5t#S256`, so that no key an object brings is ever used.
- **Refused by name**: `RSA1_5`, `dir`, `A128KW`, `A192KW`, `A256KW`, the `AES-GCM` key wraps, the `PBES2` algorithms, `ECDH-ES+A192KW`, `A192CBC-HS384` and `A192GCM`, and every name not in the list below. Nothing reads a name case-insensitively.
- **The bounds** are checked before anything is decrypted: the object at most 64 kibibytes; the encrypted key empty for `ECDH-ES`, as long as the content key plus 8 bytes for a key wrap, as long as the modulus for RSA; the initialization vector 12 bytes for AES-GCM, 16 for AES-CBC; the tag 16 bytes, or 32 for `A256CBC-HS512`; `epk` a public `EC` key on `P-256` with coordinates of 32 bytes and no `d`; `apu` and `apv` at most 256 bytes each.
- **Decryption fails one way.** Every failure, from a header that does not read to a tag that does not match, is the same error, `encryption.undecryptable`, with no reason in the answer. Once the header has read, every failure takes the same steps: a content key the provider could not recover, an RSA-OAEP block that does not open, an elliptic curve point not on the curve, or a key wrap that does not unwrap, is replaced by random bytes of the length the algorithm needs, as RFC 7516, section 11.5, recommends, and the object then fails where any object with a wrong key fails, at the tag. For `A128CBC-HS256` and `A256CBC-HS512` the tag is compared, in constant time, before the content is decrypted, so a padding that does not read can only be reached with the key: there is no padding oracle. A malformed header fails sooner, and its time tells nothing secret: the header is not encrypted.
- **Encryption** draws the content key, the initialization vector and the ephemeral key from the operating system's random source through `aws-lc-rs`, writes `alg`, `enc`, `kid` when the recipient's key has one, `cty` when the content is a JSON Web Token, and `epk` for the elliptic curve algorithms, and nothing else.
- **The layer is checked** with the examples of [RFC 7520](https://www.rfc-editor.org/rfc/rfc7520) it covers, sections 5.2 and 5.5, and refuses those it must refuse, sections 5.1, 5.3, 5.6, 5.7, 5.8 and 5.9; with the vectors of [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518), appendices B.1, B.3 and C; with a corpus of malformed objects; and against `josekit`, a library written apart from Hodor, built on the RustCrypto implementations and not on `aws-lc-rs`, as a dependency of the tests alone: what Hodor encrypts opens with it, and what it encrypts opens with Hodor, for every pair of algorithms. A library of the same language checks the format as well as one of another would, and runs with every other test.

### The algorithms

| Step | Hodor encrypts to a client with | A tenant's keys decrypt |
|---|---|---|
| Key management | `RSA-OAEP`, `RSA-OAEP-256`, `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A256KW` | `RSA-OAEP-256` with its RSA key; `ECDH-ES` with its elliptic curve key |
| Content encryption | `A128CBC-HS256`, `A256CBC-HS512`, `A128GCM`, `A256GCM` | The same four |

**Each tenant key decrypts its own algorithm and no other**, as each signing algorithm has keys of its own: the RSA key never opens `RSA-OAEP`, with SHA-1, and the elliptic curve key never opens a key wrap. Discovery names `RSA-OAEP-256` and `ECDH-ES` for request objects, and the five for answers. A client that wants to encrypt its request objects with another algorithm cannot be saved naming it.

### A tenant's encryption keys

- **Made by the local provider, always**, as data keys are: `KeyProviders` hands every encryption algorithm to the provider of data keys, whatever `HODOR_KEY_PROVIDER` says. OpenBao refuses to make one with `keys.algorithm_unsupported`. The provider's new operation, *recover*, opens the key for one object and drops it after.
- **Made when first needed**, as a first signing key of an algorithm is, through `KeyService::ensure_active`: when the published key set is read, so that a client finds a key to encrypt to before it sends anything.
- **Published only while active**, with `use` `enc` and their `alg`. A pending key is never published, since a client could encrypt to it before it decrypts. A retiring key is no longer published, so that no client chooses it for something new, and still decrypts until its overlap ends, so that an object encrypted to the set a client kept for five minutes, or just before a rotation, still opens.
- **Rotated by the worker as the signing keys are**, with the same policy: made a publication time before the period ends, activated at its end, retired after the overlap. An encryption algorithm rotates only while it has an active version.
- **They decrypt only what is sent to Hodor and never sign.** A request object is the only such thing today.

### A client's encryption keys

- **A client's keys may say `use` `enc`.** A key of `use` `enc` is never used to check a signature, and a key of `use` `sig` never to encrypt; a key without `use` serves both, as RFC 7517 allows.
- **A confidential client of any method may have keys, or a key set address, for encryption.** A client using `private_key_jwt` or `self_signed_tls_client_auth` may have keys of either use or none; a client of another method may have only keys of `use` `enc`, and only those are read at its address. A public client has no keys, and so no encrypted answers.
- **The key an answer is encrypted to** is the client's first key, in the order kept or published, that is RSA of at least 2048 bits for `RSA-OAEP` and `RSA-OAEP-256`, or `EC` on `P-256` for the elliptic curve algorithms, whose `use` is `enc` or absent, and whose `alg`, when it has one, is the algorithm chosen; a key that says `use` `enc` comes before one without `use`. A client with no such key among its kept keys, and no key set address, cannot be saved asking for encryption. When its address answers no such key, the answer is not given, never given unencrypted instead.
- **`_enc` without `_alg` is refused, and `_alg` without `_enc` takes `A128CBC-HS256`**, as OpenID Connect Registration says.
- **The authorization endpoint's signed answers are encrypted as JARM says**, for a client that names `authorization_encrypted_response_alg`: the signed token nested in a JSON Web Encryption, `cty` `JWT`, still the one parameter `response`, an error included. One that cannot be encrypted is not sent, as one that cannot be signed is not. `query.jwt` stays refused for a type that returns a token even when the answer is encrypted: encryption keeps the token from being read, not from being kept in the browser's history or sent on in `Referer`, and `fragment.jwt` and `form_post.jwt` carry the same answer without that.
- **Signed introspection answers are encrypted as RFC 9701 says**, for a caller that names `introspection_encrypted_response_alg` and asks for a JSON Web Token: the signed answer nested in a JSON Web Encryption to the caller's key, `cty` `JWT`, still `application/token-introspection+jwt`. One that cannot be encrypted is `500`, never the signed answer or the JSON one. With both built, the registration endpoint refuses no member for want of support any more.
- **A client that names `request_object_encryption_alg` has its request objects refused unless they are encrypted with it**, and with its `request_object_encryption_enc`, as a client that names a signing algorithm has objects of any other refused. A client that names none may send its objects encrypted or not.

### What is left for later

- **An `id_token_hint` encrypted to the tenant**, which OpenID Connect RP-Initiated Logout lets a client send, is refused as a hint that does not read.

## Consequences

- A client can have its ID tokens, through the token endpoint and through the browser, and its UserInfo answers encrypted to a key of its own, signed first, and can send its request objects encrypted to the tenant, by value, pushed or at its address.
- The published key set of every tenant grows by two keys, and the first read of a tenant's set makes an RSA key of 3072 bits, which takes a moment once.
- A tenant whose signing keys are in OpenBao keeps its encryption keys in the local provider, under the root keys of `HODOR_SECRET_KEYS`: whoever holds the database and the server's configuration can decrypt the request objects sent to it. They hold the people's sessions already.
- `josekit` and the RustCrypto crates it uses enter the lock file as dependencies of the tests only.

## Alternatives considered

- **One elliptic curve key for the three agreements.** Fewer refusals for a client. Set aside: a key for one algorithm is the rule of the signing keys, and a client reads `alg` from the published key to choose.
- **Publishing a pending encryption key ahead, as a signing key is.** A client would learn the next key early. Set aside: a client encrypts to what it finds, and nothing it encrypted to a pending key would open.
- **The JSON serialization, for several recipients.** Set aside: no OpenID Connect or OAuth message uses it.
- **Encryption keys in OpenBao.** Set aside: the Transit engine decrypts RSA-OAEP but agrees on no curve, and Hodor's policy there gives it signing alone ([Decision 0030](0030-optional-certificate-authority.md#what-protects-the-key)).
- **A library of another language, run in a container, for the cross-check.** Set aside: it would run apart from `cargo test`, and `josekit` on RustCrypto shares no code with `aws-lc-rs`.
