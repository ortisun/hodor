# Decision 0090: DPoP nonces are derived from the tenant's pairwise secret and asked for by a tenant setting; Hodor's own resource servers read proofs; `hodor-ext-authz` denies a token bound to a key

Status: Proposed (requested by the project owner, who asked for every OpenID certification profile). The third part, the console's form, is built and Redis is left to Issue-236, as [Decision 0102](0102-finishing-dpop-security-profiles-and-encryption.md) says.

## Context

[Decision 0086](0086-dpop-as-built-first.md) built the first part of Issue-144 and left four things for the next:

- **Nonces.** [Decision 0053](0053-dpop.md) says a nonce is the HMAC of the current five-minute window under "a secret of the tenant kept sealed as other secrets are", and that requiring one is the tenant's choice. Neither the secret nor the setting exists.
- **Proofs at the Authorization API, the SCIM server and the signing of an intermediate.** All three check tokens through the resource access use case, which refuses a token bound to a key.
- **Redis** as the record of proofs.
- **The admin console's form** for `dpop_bound_access_tokens`.

FAPI 2.0's plans in the [OpenID conformance suite](../operations/conformance.md) send proofs with nonces when the server asks, so nonces are what [Issue-145](../product/epics.md#milestone-17-fapi-20-security-profile) needs next.

Building the second part showed a gap the first left open. `hodor-ext-authz` checks a token's signature itself ([Decision 0082](0082-ext-authz-checks-the-signature.md)), but reads only `Authorization: Bearer` and never `cnf`. A token bound to a key and stolen without the key would be refused by every resource server of Hodor, yet accepted as `Bearer` by an application behind `hodor-ext-authz`.

## Decision

**The second part of Issue-144** builds nonces, proofs at the resource access use case, and the denial in `hodor-ext-authz`. Redis and the admin console's form wait for a third part; each is safe until then, as Decision 0086 says.

### Nonces

- **A tenant asks for nonces** with the new DPoP policy of its [settings](../architecture/contexts/tenant.md#dpop-policy), `nonces_required`, off by default. It is set with `PUT /dpop` of the administration interface or `hodor-cli tenant dpop`. A tenant that asks for none neither gives nor reads a nonce, as before.
- **A nonce is derived from the tenant's pairwise secret**, the one secret every tenant already has, sealed, made the first time it is needed and never replaced ([pairwise subject identifiers](../architecture/contexts/oauth.md#pairwise-subject-identifiers)). The nonce is the HMAC-SHA-256 under that secret of `hodor.dpop.nonce`, a zero byte, the tenant's identifier, a zero byte and the number of the five-minute window, eight bytes, big-endian. It is written in base64url, 43 characters. The secret already serves `sub` and `sid` the same way, each use with its own label first, so no message of one use is a message of another.
- **The current window and the one before are accepted.** A nonce therefore lives five to ten minutes. Every node derives the same nonces without storing or exchanging any.
- **A proof without a nonce, or with one that is neither of the two, is refused with `use_dpop_nonce`**, as RFC 9449, sections 8 and 9, says. The answer carries the current nonce in a `DPoP-Nonce` header. At the token and pushed request endpoints the refusal is `400` with `{"error": "use_dpop_nonce"}`. At a resource server it is `401` with `WWW-Authenticate: DPoP error="use_dpop_nonce"`. The proof is not remembered, so the client sends a new one with the nonce.
- **The nonce is checked after the signature, `htm`, `htu`, `iat`, `jti` and `ath`**, and before the proof is remembered. Nothing a proof says is read before its signature holds. A proof that fails another check is refused for that check, not asked for a nonce.
- **Only a refusal carries `DPoP-Nonce`.** A successful answer does not. A client learns the nonce the first time it is refused and keeps it for up to ten minutes. Sending one with every answer would cost a reading of the tenant's settings and secret on every request with a proof.

### Proofs at Hodor's own resource servers

- **The resource access use case checks a proof**, as UserInfo does, when the token comes with the `DPoP` scheme. `ath` is the token's hash, `htm` is the request's method, and `htu` is the address the request reached, built from `HODOR_PUBLIC_URL` and the request's path. A token bound to a key is then accepted with a proof of that key.
- **That covers the Authorization API, the SCIM server and the signing of an intermediate**, which all use it. The rules of [Decision 0086](0086-dpop-as-built-first.md) hold there as at UserInfo: a token bound to a key never as `Bearer`, and a token bound to none never as `DPoP`.
- **An API key of the Authorization API** is not an access token. It is still presented only as `Bearer`.

### `hodor-ext-authz`

- **A token whose `cnf` holds `jkt` is denied** with the same `403` as every other denial.
- **The service does not check proofs itself.** The proof would be made for the application's address, which `hodor-ext-authz` sees only as the proxy describes the request, and it would need a record of proofs shared by its replicas. Checking proofs there waits for a later issue. Until then, a client of an application behind `hodor-ext-authz` asks for tokens without a proof.

## Consequences

- FAPI 2.0's plans can run against a tenant that asks for nonces, as the suite expects of a server that offers them.
- A nonce costs no storage. Checking one costs a reading of the tenant's settings and an opening of its pairwise secret, on requests with a proof in a tenant that asks for nonces only.
- Anyone who learns a tenant's pairwise secret can compute its nonces ahead. They could already link every pairwise identifier of the tenant, a worse loss. A nonce only adds to the `iat` and `jti` checks, which still hold.
- A key-bound token is now usable at the Authorization API, the SCIM server and the signing of an intermediate, and refused everywhere it cannot be checked.

## Alternatives considered

- **A secret of its own for nonces**, as Decision 0053 first described: one more table, one more sealed column for `hodor-cli secrets reseal`, one more secret to make on first use. Set aside: the pairwise secret is already per tenant, sealed, made on first use and never replaced, and its uses are kept apart by their labels. A nonce needs nothing else of a secret.
- **A nonce with every answer.** Saves a client one refused request every ten minutes. Set aside for the cost above, and because RFC 9449 does not require it.
- **Nonces per client**, so that a client held to a [security profile](0052-security-profiles.md) gets them in a tenant that does not ask. Left to Issue-145, which builds security profiles: it can require nonces for such a client on top of the tenant's setting.
- **Checking proofs in `hodor-ext-authz`.** Set aside for the reasons above. Accepting a key-bound token there without a proof, as before, would let a stolen token through, which is what DPoP is meant to stop.
