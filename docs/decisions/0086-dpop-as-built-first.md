# Decision 0086: DPoP is built first without nonces; a binding the token carries is shown in full, and the `DPoP` scheme is for a key-bound token only

Status: Proposed (requested by the project owner, who asked for every OpenID certification profile). Nonces and proofs at the resource access use case, which this decision leaves for later, are built as [Decision 0090](0090-dpop-nonces-and-proofs-at-hodor-s-own-resource-servers.md) says.

## Context

[Decision 0053](0053-dpop.md) says what a DPoP proof must be, how nonces are made, how proofs are remembered and what they bind. Issue-144 builds it, and building it left questions that decision does not answer:

- Issue-144 covers the token, pushed request, UserInfo, introspection and revocation endpoints, the Authorization API, the administration interface and nonces. That is more than one change can carry and still be reviewed.
- [Decision 0057](0057-certificate-bound-access-tokens.md) binds a client's tokens to its certificate when it asks. Nothing says what a token is when the same request also carries a proof.
- RFC 9449 lets a resource server accept both `Bearer` and `DPoP`. It leaves open what to do with a token without `jkt` presented as `DPoP`.
- A code may be bound to a key by `dpop_jkt` and by a proof at the pushed request endpoint. RFC 9449 does not say what happens when both are present and disagree.
- An administrator may mark a client for [access tokens through the browser](0083-the-mark-for-access-tokens-through-the-browser.md). The authorization endpoint sees no proof.

## Decision

**The first part of Issue-144** builds these pieces:

- the proof and the thumbprint of its key;
- the record of proofs in PostgreSQL;
- tokens bound at the token endpoint, for every grant, and the refresh tokens of public clients;
- codes bound by `dpop_jkt` or by a proof at the pushed request endpoint;
- proofs at UserInfo;
- a client that requires DPoP;
- the discovery document's `dpop_signing_alg_values_supported`.

These wait for the next part, each refused safely until then:

- **Nonces:** Hodor gives none and asks for none. A proof's `nonce` is not read.
- **Proofs at the Authorization API, the SCIM server and the signing of an intermediate:** a token bound to a key is refused there, as a token bound in a way that cannot be checked already is.
- **Redis** as the record of proofs: PostgreSQL holds it.
- **The admin console's form:** the administration interface and `hodor-cli` set `dpop_bound_access_tokens`.

**Introspection and revocation take no proof.** Introspection answers `cnf` for the resource server to check against its own caller's proof. Only the client a token was issued to may revoke it, after proving who it is. This is how [Decision 0057](0057-certificate-bound-access-tokens.md) treats certificates at both endpoints.

**A binding the token carries is shown in full.** `cnf` may hold `x5t#S256`, `jkt` or both. A client bound to its certificate that sends a proof gets a token bound to both, and every member present must be shown where the token is presented: the certificate by the forwarded identity, the key by a proof. A `cnf` with neither member that reads is refused, as before.

**The `DPoP` scheme is for a token bound to a key, and only such a token uses it.** A token whose `cnf` holds `jkt` is accepted only as `Authorization: DPoP` with a proof of that key, never as `Bearer` and never from a form body. A token without `jkt` presented as `DPoP` is refused too: a proof must never stand for a binding the token does not have, and a resource server that saw a proof should be able to rely on it.

**The record of proofs is per key and tenant.** A proof's `jti` is remembered with its key's thumbprint until 60 seconds after its `iat`: the last moment the `iat` check accepts it. The record references no client: a proof at UserInfo is about the token's key, and the token is not read until the proof has passed.

**`htu` is compared exactly**, after removing its query and fragment, with the address Hodor builds from `HODOR_PUBLIC_URL`. No other normalization is applied: a client builds `htu` from the same address the discovery document gives it.

**A code bound to a key** is redeemed only with a proof of that key. A redemption without a proof, or with a proof of another key, is `invalid_grant`, as every refusal of a code is. A pushed request with both a proof and a `dpop_jkt` that name different keys is refused with `invalid_dpop_proof`. When they name the same key, or only one of them is given, that key binds the code.

**A client that requires DPoP is never marked for access tokens through the browser.** The authorization endpoint sees no proof and could not bind the token. The domain and a check constraint refuse the two together, as they refuse the mark with certificate-bound tokens.

## Consequences

- FAPI 2.0's plans that bind tokens with DPoP can run against the token endpoint and UserInfo. The nonce tests of the conformance suite wait for the next part.
- A DPoP-bound token cannot be used at the Authorization API or the SCIM server until the next part. A client that needs them asks for tokens without a proof meanwhile.
- A token bound to both a certificate and a key is accepted only where both can be shown. Today that is UserInfo, behind a proxy that forwards certificates.

## Alternatives considered

- **One change for the whole issue.** Set aside: it would touch every resource server of Hodor at once, and nonces need a tenant setting, a sealed secret and a new error, `use_dpop_nonce`, of their own.
- **Accepting a token without `jkt` as `DPoP`,** as some resource servers do for clients that send proofs to every server. Set aside: the proof would then be checked and mean nothing, and a client would believe its token protected when it is not.
- **Binding the token to the key alone when a certificate-bound client sends a proof.** Set aside: the client asked for certificate-bound tokens, and dropping that binding without asking it would weaken what it chose.
- **Answering `invalid_dpop_proof` when a code is redeemed with another key.** Set aside: every refusal of a code is `invalid_grant`, and a different error would tell whoever holds a stolen code that it is bound to a key.
