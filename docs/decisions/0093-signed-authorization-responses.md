# Decision 0093: An answer in a mode of JWT Secured Authorization Response Mode is one JSON Web Token signed with the client's algorithm, an error included, and never goes unsigned; each security profile names the algorithms it accepts for it

Status: Proposed (requested by the project owner, who asked for every OpenID certification profile). It builds the part of [Decision 0046](0046-responses-through-the-browser.md) that concerns JWT Secured Authorization Response Mode (JARM), without encryption.

## Context

[Decision 0046](0046-responses-through-the-browser.md) offers every response mode to every client, the four of [JWT Secured Authorization Response Mode for OAuth 2.0 (JARM)](https://openid.net/specs/oauth-v2-jarm.html) among them: `query.jwt`, `fragment.jwt`, `form_post.jwt` and `jwt`. It says the answer is one JSON Web Token, signed with the tenant's key of the client's `authorization_signed_response_alg` and encrypted when the client asks, with `iss`, `aud` the client and `exp` within ten minutes, and that errors are signed too. Issue-148 builds it. FAPI 1.0 Advanced answers `code` with JARM, and FAPI 2.0 Message Signing asks for JARM when the client wants it ([Decision 0052](0052-security-profiles.md)); both profiles come later, with Issues 150 and 151.

Building it raised questions that Decision 0046 does not answer:

- **What `jwt` means.** JARM calls it a shortcut for the default mode of the response type, `query.jwt` or `fragment.jwt`. Hodor chooses a request's mode once, when the request is checked, and keeps it ([response modes](../architecture/contexts/oauth.md#response-modes)).
- **`query.jwt` with a type that returns a token.** JARM says it must not be used unless the token is encrypted, since the query reaches the server's logs and the `Referer` of the next page. Encryption comes with Issue-152.
- **The algorithm a client has before it chooses one.** JARM's default is `RS256`. An administrator's client signs its ID tokens with `ES256` unless changed, and a registered client with `RS256`, the default of OpenID Connect Registration ([the registration endpoint](../architecture/contexts/oauth.md#the-registration-endpoint)).
- **How long the token lives.** JARM recommends ten minutes at most.
- **What happens when Hodor cannot sign.** A tenant may have no key of the algorithm yet, the client may be gone, or the client may be held to a profile that refuses its algorithm. Answering in the plain mode would hand the client an answer it is not waiting for, and one an attacker could forge.
- **Which algorithms each security profile accepts.** The FAPI 2.0 Security Profile allows `PS256`, `ES256` and `EdDSA` for everything Hodor signs ([Decision 0092](0092-the-fapi-2-0-security-profile-as-built-first.md)). Issue-148 asks that a client of FAPI 1.0 Advanced or of FAPI 2.0 Message Signing that asks for JARM get it with `PS256` or `ES256` only.

## Decision

### The modes

- **Four more modes, offered to every client**, as Decision 0046 says of every mode: none is registered. `query.jwt`, `fragment.jwt` and `form_post.jwt` carry the token in the query, in the fragment, or in the form of Hodor's page of `form_post`, as the parameter `response` and nothing else.
- **`jwt` is read as the default of the response type**, `query.jwt` for `code` and `none`, `fragment.jwt` for every other type, when the request is checked. The request is kept, and answered, in the mode it was read as.
- **`query.jwt` is refused for a type that returns a token**, an ID token or an access token, with `invalid_request` answered in `fragment.jwt`, as `query` is refused and answered in `fragment`. Once encryption is built (Issue-152), an encrypted `query.jwt` may be allowed.
- **An error comes in the mode the answer would have had**, as for every mode, and is signed as an answer is. `error`, `error_description` and `state` are claims of the token.

### The token

- **The header** holds `alg` and `kid`, and no `typ`: JARM names none.
- **The claims** are `iss`, the tenant's issuer; `aud`, the client's identifier as a string; `exp`, five minutes after the token is signed, within the ten JARM recommends; and every parameter of the answer, each a string as it would be in an address: `code`, `access_token`, `token_type`, `expires_in`, `scope`, `id_token` and `state`, or `error`, `error_description` and `state`. The answer's `iss` parameter is the claim `iss`, as RFC 9207 says of JARM.
- **It is signed with the tenant's active key of the client's algorithm**, which the tenant publishes in its key set as it does every key it signs with. A tenant without a key of that algorithm gets one at once, as for an ID token.

### The client's algorithm

- **A client has an authorization response algorithm, its `authorization_signed_response_alg`**: `ES256`, `RS256`, `PS256` or `EdDSA`, the four Hodor signs ID tokens with. `none` is never accepted, as JARM says.
- **`ES256` unless chosen for a client an administrator makes**, as its ID token algorithm; **`RS256` for a registered client that names none**, JARM's default, as `id_token_signed_response_alg` takes the default of OpenID Connect Registration.
- **It is set through the administration interface, the command-line tool and the registration endpoint**, and kept for every client, whether it ever asks for JARM or not.

### Never unsigned in place of signed

- **When Hodor cannot sign the answer**, because the tenant has no key and none can be made, the client is gone, the endpoint has no signer, or the client's security profile does not accept its algorithm, **nothing is sent to the client**: Hodor answers with its own page, `oauth.authorization_response_unsigned`, and its logs say why. The request is not answered in the plain mode.
- **An error the endpoint answers on its own page**, before the redirect address is trusted, is never sent, signed or not, as in every mode.

### Each security profile names the algorithms it accepts for the answer

- **A profile says which algorithms the answer may be signed with.** The check is one function of the profile, made when the client is saved, at every request with the other rules of the profile, and again when the answer is signed.
- **`fapi2_security` accepts `PS256`, `ES256` and `EdDSA`**, the algorithms of the FAPI 2.0 Security Profile, as it does for the ID token and UserInfo: its rule *Hodor's signatures for it* now names the authorization response algorithm too. A client held to it whose authorization response algorithm is `RS256` is refused when it is saved, with `oauth.client_security_profile_unkept`.
- **FAPI 1.0 Advanced and FAPI 2.0 Message Signing will accept `PS256` and `ES256` only**, as Issue-148 asks, when Issues 150 and 151 add them as profiles. Adding a profile means answering for it in that one function: the compiler refuses a profile that does not.

### Not yet

- **Encryption** of the answer, `authorization_encrypted_response_alg` and `authorization_encrypted_response_enc`, waits for Issue-152 ([Decision 0048](0048-encryption.md)). A registration that names either is still refused with `oauth.registration_member_not_supported`. Issue-152 built it after this decision: [Decision 0096](0096-json-web-encryption-as-built.md).

## Consequences

- A client can ask any request to be answered as a signed token, check it against the tenant's key set, and know the answer, an error included, came from the tenant and was meant for it. The plans of FAPI 1.0 Advanced and FAPI 2.0 Message Signing can run with JARM once their profiles exist.
- Discovery names the four modes in `response_modes_supported` and the four algorithms in `authorization_signing_alg_values_supported`.
- Every client gains one setting and one column, `ES256` for every client made before it existed.
- A tenant that cannot sign leaves the person on Hodor's page instead of returning them to the client. That is the safe failure: the client would refuse an unsigned answer, and an attacker could not tell it from one of Hodor's.

## Alternatives considered

- **Signing with the client's ID token algorithm, with no setting of its own.** One setting fewer. Set aside: JARM and OpenID Connect Registration define the member, and a client may want its ID tokens and its answers signed differently.
- **`RS256` as the default for every client, as JARM says.** Closer to the specification. Set aside: an administrator's client is signed with `ES256` everywhere else unless changed, and a registered client still gets `RS256`.
- **Answering in the plain mode when Hodor cannot sign.** The person would reach the client. Set aside: the client asked for a signed answer and would have to accept an unsigned one, which is what JARM exists to prevent.
- **Allowing `query.jwt` for every type, since the token is signed.** Simpler. Set aside: a signature does not keep a token out of logs and `Referer` headers; JARM asks for encryption first.
- **Ten minutes of life.** The most JARM recommends. Set aside: the answer is read the moment the browser arrives, and five minutes leave room for a slow clock without keeping a captured answer good for longer.
