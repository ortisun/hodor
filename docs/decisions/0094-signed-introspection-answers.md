# Decision 0094: Introspection answers a signed JSON Web Token when the caller asks for one in `Accept`, signed with the caller's algorithm, the plain answer kept whole under `token_introspection`, an inactive token included

Status: Proposed (requested by the project owner, who asked for every OpenID certification profile). It builds the JWT introspection responses that [Decision 0052](0052-security-profiles.md) names for FAPI 2.0 Message Signing, without encryption.

## Context

[RFC 9701](https://www.rfc-editor.org/rfc/rfc9701) lets a resource server ask the introspection endpoint for its answer as a JSON Web Token signed by the authorization server, so that the resource server can keep the answer as evidence of what it was told, and pass it on without the receiver having to trust the resource server. FAPI 2.0 Message Signing names it ([Decision 0052](0052-security-profiles.md)), and Issue-149 builds it. Hodor's introspection endpoint answers JSON today ([introspection](../architecture/contexts/oauth.md#introspection)).

Building it raised questions that RFC 9701 leaves to the server:

- **When the answer is signed.** RFC 9701 says the resource server asks with `Accept: application/token-introspection+jwt` (section 4), and also gives each client an `introspection_signed_response_alg` whose default is `RS256` (section 6). It does not say what a client that chose an algorithm and does not ask is answered, nor what an `Accept` that names several types is.
- **What `aud` holds.** RFC 9701 says it identifies the resource server that receives the answer. In Hodor the caller of introspection is a client; a client of an application with a resource server introspects the tokens meant for that resource server, and any confidential client introspects its own tokens.
- **The algorithm a client has before it chooses one.** RFC 9701's default is `RS256`. An administrator's client signs its ID tokens with `ES256` unless changed, and a registered client with `RS256`, the default of OpenID Connect Registration ([the registration endpoint](../architecture/contexts/oauth.md#the-registration-endpoint)).
- **Whether an inactive token, and an error, are answered signed.** RFC 9701 says an inactive token is answered with `active` false and nothing more inside `token_introspection`. It does not say whether a refused request is answered with a signed error.
- **What happens when Hodor cannot sign.** The key provider may be unreachable.
- **Which algorithms a security profile accepts.** The FAPI 2.0 Security Profile allows `PS256`, `ES256` and `EdDSA` for everything Hodor signs ([Decision 0092](0092-the-fapi-2-0-security-profile-as-built-first.md)).

## Decision

### Asked for in `Accept`, never by the client's setting alone

- **The answer is signed when the request's `Accept` names `application/token-introspection+jwt`** with a weight other than zero, whatever else it names, `application/json` included. Media types are compared without regard to case, and parameters other than the weight are ignored.
- **Every other request is answered JSON**, exactly as before: a request without `Accept`, with `*/*`, with `application/json`, or with a type Hodor does not offer. No request is refused for its `Accept`, as no request was before.
- **The client's algorithm chooses only how the answer is signed**, never whether. A resource server that relies on signed answers asks for them; one written for RFC 7662 keeps getting JSON, whatever an administrator chose for its client.

### The token

| Part | Value |
|---|---|
| `Content-Type` | `application/token-introspection+jwt` |
| Header | `typ` `token-introspection+jwt`, `alg` the caller's introspection algorithm, `kid` the key version that signed |
| `iss` | The tenant's issuer |
| `aud` | The caller's `client_id`, as a string: the client that proved who it is at the endpoint, and the one RFC 9701 calls the resource server |
| `iat` | When the answer was made, in seconds |
| `token_introspection` | The JSON answer, member for member: `{"active": false}` for a token that is not active or that the caller may not learn about, and every member of an active token otherwise |

- **No `exp`, no `sub` and no `jti` at the top**, as RFC 9701 recommends of the first two: the answer is evidence of a moment, which `iat` names, and a library that checks access tokens or ID tokens refuses it for lacking them. Everything about the token is inside `token_introspection`.
- **The members inside are the same as the JSON answer's**, made by the same code, so that a signed answer never tells more, or other, than the plain one: the rules of [what a caller may learn about](../architecture/contexts/oauth.md#introspection) are applied before the answer is signed, not after.

### The caller's algorithm

- **A client has an introspection algorithm, its `introspection_signed_response_alg`**: `ES256`, `RS256`, `PS256` or `EdDSA`, the four Hodor signs ID tokens with. `none` is never accepted: an unsigned answer is the JSON one.
- **`ES256` unless chosen for a client an administrator makes**, and for every client made before it existed, as its ID token algorithm; **`RS256` for a registered client that names none**, RFC 9701's default, as `id_token_signed_response_alg` takes the default of OpenID Connect Registration.
- **It is set through the administration interface, the console, the command-line tool and the registration endpoint**, and kept for every client, a public one included, though a public client may not introspect: one rule for every client is simpler than a rule that depends on the type.
- **It is one of *Hodor's signatures for it*** under the FAPI 2.0 Security Profile: a client held to it signs its introspection answers with `PS256`, `ES256` or `EdDSA`, checked when the client is saved and at every request.

### Inactive tokens are signed, errors are not

- **A token that is not active, or that the caller may not learn about, is answered signed**, with `token_introspection` holding `{"active": false}` alone, when the caller asked for a signed answer. A signed answer about an unknown token and about a token of another client, of another resource server or of another tenant are the same, as the plain answers are.
- **A refused request is answered as before**, JSON with `error` and `error_description`: `invalid_request`, `invalid_client`, `unauthorized_client`, `server_error`. An error tells nothing about a token, and RFC 6749 gives it its shape; a resource server whose request was refused reads it without the tenant's keys.

### Never unsigned in place of signed

- **When the answer cannot be signed**, because the key provider fails or the tenant has no key of the algorithm and none can be made, the answer is `500` with `server_error`, and Hodor's logs say why. No JSON answer is given in place of the signed one: a resource server that asked for a signature would otherwise have to tell a forgery from a fallback.
- **A tenant without a key of the algorithm gets one at once**, as for an ID token, and the key is in the tenant's key set.

### Not encrypted

`introspection_encrypted_response_alg` and `introspection_encrypted_response_enc` come with encryption, Issue-152 ([Decision 0048](0048-encryption.md)). Until then a registration that names either is refused, as for every member of encryption, and discovery names neither `introspection_encryption_alg_values_supported` nor `introspection_encryption_enc_values_supported`, which RFC 9701 asks only of a server that encrypts. Issue-152 built it after this decision: [Decision 0096](0096-json-web-encryption-as-built.md).

## Consequences

- A resource server can keep, or pass on, what Hodor told it about a token, and anyone with the tenant's key set can check it.
- Discovery names `introspection_signing_alg_values_supported`, the four algorithms.
- Every client gains a setting, stored as a column of `oauth.client` that is never null (migration 0134).
- Signing costs a call to the key provider per signed answer. Only callers that ask pay it.
- A resource server that keeps signed answers must check their age itself through `iat`: Hodor sets no `exp`, and a signed `"active": true` stays a true statement about a past moment after the token is revoked.

## Alternatives considered

- **Signing every answer of a client that chose an algorithm, whatever its `Accept`.** Section 6 can be read so. Set aside: the content type is the caller's to ask for, a client's setting would silently change the answers of a resource server written for RFC 7662, and a setting that defaults to `ES256` would sign for every client.
- **Refusing with `406` a request whose `Accept` names neither JSON nor a signed answer.** Stricter. Set aside: introspection never read `Accept` before, and a refusal would break callers that send a generic one.
- **The audience of the application's resource server as `aud`.** Closer to the words of RFC 9701. Set aside: a caller without a resource server, introspecting its own tokens, would have none, and the client is what proved who it is at the endpoint; a resource server knows its own `client_id`.
- **`RS256` unless chosen for every client**, RFC 9701's default. Set aside: Hodor signs with `ES256` unless told otherwise ([Decision 0004](0004-token-formats.md)), and a client held to the FAPI 2.0 Security Profile could not keep that default.
- **Signing errors too.** Set aside: RFC 9701 does not ask for it, an error is not about a token, and a caller that failed to prove who it is has no algorithm of its own to sign with.
- **Answering JSON when the key provider cannot sign.** Kinder to a caller that would accept either. Set aside: a caller that asked for a signature should never have to accept an answer without one.
