# Decision 0103: What the FAPI plans asked of Hodor: a client of `tls_client_auth` keeps the keys it signs its requests with, `htu` is compared as RFC 3986 normalizes it, UserInfo and the Authorization API answer `x-fapi-interaction-id`, `code` without JARM is `invalid_request`, a request object of FAPI 1.0 Advanced names its scope, a refused reference or request object of such a client is answered in JARM, a reused reference is answered as its pushed request named, the address for mutual TLS names the backchannel authentication endpoint, and an answered backchannel request is never `slow_down`

Status: Proposed (requested by the project owner, who asked for every OpenID certification profile). It completes [Decision 0092](0092-the-fapi-2-0-security-profile-as-built-first.md) and amends [Decision 0099](0099-fapi-1-0-advanced-as-a-profile-of-a-client.md), from what the FAPI 2.0 Security Profile, FAPI 1.0 Advanced and FAPI-CIBA plans of the OpenID conformance suite found when Issues 147, 153 and 158 ran them.

## Context

Issues 147 and 153 run the FAPI 2.0 Security Profile plan and the FAPI 1.0 Advanced plan against Hodor, in the variants [the epics](../product/epics.md#milestone-17-fapi-20-security-profile) name ([conformance](../operations/conformance.md)). Running them, and the FAPI-CIBA plan of Issue-158, found eight things that the decisions they test did not settle, or settled otherwise than the plans and the specifications they check:

- **A client of `tls_client_auth` could keep no signing key.** Hodor let only a client of `private_key_jwt` or `self_signed_tls_client_auth` keep keys that check signatures; a client of any other method kept keys of `use` `enc` alone, refused otherwise with `oauth.client_key_not_allowed`, and only those were read at its key set address. Decision 0099 holds a client of FAPI 1.0 Advanced to a signed request object at every request, whatever the way it proves who it is, and its plan runs with `tls_client_auth`. Such a client could not be held to the profile at all: every request it made was `invalid_request_object`. The same holds for FAPI 2.0 Message Signing (Issue-150) and for signed backchannel authentication requests. [OpenID Connect Core, section 6.1](https://openid.net/specs/openid-connect-core-1_0.html#RequestObject) and [RFC 9101](https://www.rfc-editor.org/rfc/rfc9101) check a request object with the client's registered keys, whatever its method at the token endpoint.
- **`htu` written in capitals.** Hodor compared a DPoP proof's `htu` with the endpoint's address character for character, after its query and fragment. The plan's negative tests of DPoP send `htu` with the scheme and the host in capitals and expect it accepted: RFC 9449, section 4.3, compares `htu` by the syntax-based and scheme-based normalization of [RFC 3986, sections 6.2.2 and 6.2.3](https://www.rfc-editor.org/rfc/rfc3986#section-6.2.2).
- **No `x-fapi-interaction-id`.** [FAPI 1.0, Part 1, section 6.2.1, clause 11](https://openid.net/specs/openid-financial-api-part-1-1_0.html#protected-resources-provisions) asks a protected resource to answer `x-fapi-interaction-id`: the client's own, or a UUID of its own when the client sent none. The FAPI 1.0 Advanced plan calls UserInfo as its protected resource and checks it. Hodor answered `x-request-id` alone.
- **`code` without JARM.** Decision 0099 refused a request of a client of FAPI 1.0 Advanced for `code` in a mode that is not JARM with `unsupported_response_type`. The plan's `fapi1-advanced-final-ensure-response-mode-query` sends such a request and expects `invalid_request`, or `invalid_request_object`, at the pushed request endpoint ([JAR, section 6.2](https://www.rfc-editor.org/rfc/rfc9101#section-6.2)) and `invalid_request` at the client's redirect address ([OAuth 2.0 Multiple Response Type Encoding Practices, section 5](https://openid.net/specs/oauth-v2-multiple-response-types-1_0.html#Combinations)): the type is one Hodor offers, and what is wrong is the mode named beside it.
- **A request object without `scope`.** The plan's `fapi1-advanced-final-ensure-request-object-without-scope-fails` pushes a signed object without `scope` and expects `invalid_request_object` or `invalid_request` ([FAPI 1.0 Advanced, section 5.2.3, clause 8](https://openid.net/specs/openid-financial-api-part-2-1_0.html#confidential-client): every parameter is in the object). Hodor read the object and refused the request for having no scope, with `invalid_scope`.
- **A refused reference or request object of a client that is answered in JARM.** A pushed request's reference is used once. When a browser brings it again, Hodor cannot read the request, and answers `invalid_request_uri` at the redirect address outside in the mode named outside, or the default of the response type outside: `query` for `code`. The plan's `fapi1-advanced-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds`, for a client answered in JARM, reads the answer as JARM and fails without it. A request object sent by value and refused, for want of `exp` or with a bad signature, was answered the same way, from the parameters outside it, and the plan's tests of refused objects in its variant by value with JARM read that answer as JARM too. The FAPI 2.0 plans' `fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds`, for a client of Message Signing answered in JARM, reads the refusal of a reused reference in JARM too; such a client names nothing outside but `client_id` and `request_uri`, and Hodor, having removed the pushed request when it was first used, answered in plain `query`.
- **No alias for the backchannel authentication endpoint.** Discovery named, in `mtls_endpoint_aliases`, the token, pushed request, revocation, introspection and UserInfo endpoints at the address for mutual TLS. A client of FAPI-CIBA proves who it is at the backchannel authentication endpoint too, with its certificate when it is a client of mutual TLS, and the FAPI-CIBA plan sends its requests there to the alias, where the certificate is forwarded.
- **`slow_down` after the person answered.** A poll that came before the request's interval was `slow_down`, whatever the request's state. The FAPI-CIBA plan in ping mode asks for the tokens once, as it is told the person answered, a second after its last call, and was told `slow_down`. [CIBA Core, section 11](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#token_error_response) names `slow_down` a kind of `authorization_pending`: it says the request is still pending.

A refresh with a proof of a new DPoP key, which the FAPI 2.0 plan's test of refresh tokens makes, needs no decision here: [Decision 0098](0098-the-fapi-2-0-message-signing-profile.md) already binds the refresh tokens of a client of a FAPI 2.0 profile as any confidential client's, to no DPoP key.

## Decision

### A client of `tls_client_auth` keeps the keys it signs its requests with

- **A client of `tls_client_auth` keeps keys of any use**, as a client of `private_key_jwt` or `self_signed_tls_client_auth` does: given through the administration interface, at its registration, or at its key set address, whose keys of any use are read. The rules of a key are unchanged. The domain names the three methods `AuthenticationMethod::keeps_signing_keys`.
- **Those keys check what the client signs, and nothing else**: a request object, pushed or not, and a signed backchannel authentication request.
- **They never prove who the client is.** A client of `tls_client_auth` proves who it is with its certificate alone, at every endpoint where a client does; an assertion signed with one of its keys is `invalid_client`, as an assertion from any client that is not of `private_key_jwt` is. `AuthenticationMethod::uses_keys`, which says whose keys prove who a client is, still names `private_key_jwt` and `self_signed_tls_client_auth` alone.
- **A change of method keeps them only where they still fit**: to `private_key_jwt` or `self_signed_tls_client_auth`, every key, which then also proves who the client is; to a secret, its keys of `use` `enc` alone, as before.

### `htu` is compared as RFC 3986 normalizes it

- **Both addresses are normalized before they are compared**, after the query and the fragment are taken away: the scheme and the host in lower case, the scheme's default port left out, an empty path as `/`, percent-encoded unreserved characters decoded and every other percent-encoding in upper case.
- **Dot segments are not removed**: no address of Hodor has one, so an `htu` with one names another address. A path is compared with its case.

### UserInfo and the Authorization API answer `x-fapi-interaction-id`

- **Every answer of UserInfo and of the Authorization API carries `x-fapi-interaction-id`**, a refusal too: the client's own `x-fapi-interaction-id` when it sent one, and one only, that is a UUID of 36 characters, written back in lower case; otherwise the request's own identifier, the UUID of `x-request-id`.
- **Nothing else a client sends under that name is written back**, so that a header Hodor answers is never the client's text.

### `code` without JARM is `invalid_request`

- **A request of a client held to FAPI 1.0 Advanced for `code` in a mode that is not JARM** is refused with `invalid_request`, at the pushed request endpoint and at the authorization endpoint alike, in place of Decision 0099's `unsupported_response_type`. Where it is checked, and the description naming JARM, are unchanged.

### A request object of FAPI 1.0 Advanced names its scope

- **A request object of a client held to FAPI 1.0 Advanced must hold `scope`**, beside `exp`, `nbf` and `aud`, or it is `invalid_request_object`, `this client's security profile asks for scope in its request objects`, by value or pushed, before any check of the request it holds.

### A refused reference or request object of a client of FAPI 1.0 Advanced is answered in JARM

- **When a client held to FAPI 1.0 Advanced names `code` outside and no mode**, a reference that cannot be used, or a request object refused, is answered at its redirect address in `query.jwt`, signed as its other answers are: the profile never answers `code` in plain `query`. A mode named outside is kept, and `code id_token` keeps its fragment. A refused object answered at the redirect address it names itself, when none is given outside, is answered in the mode it names, read as before, with the same rule.
- **A reference used before is answered as its pushed request named.** Taking a reference marks its pushed request taken instead of removing it, and the request is kept, taken, until its life ends. A second use, while it is kept, is refused with `invalid_request_uri` at the pushed request's redirect address, with its `state`, in its response mode, JARM included: the browser's request names only `client_id` and `request_uri`, and a client of FAPI 2.0 Message Signing answered in JARM named its mode only in what it pushed. Nothing else of the pushed request is used, and it is never resumed.
- **The reference is still used once.** FAPI 2.0 recommends accepting it again until the person has signed in; Hodor does not, and the plans accept that with a warning ([expected results](../operations/conformance.md#expected-results)).

### The address for mutual TLS names the backchannel authentication endpoint

- **`mtls_endpoint_aliases` names `backchannel_authentication_endpoint` too**, when the tenant's discovery names the endpoint, at the same path under the second address ([RFC 8705, section 5](https://www.rfc-editor.org/rfc/rfc8705#section-5)). Nothing else changes: the endpoint answers at both addresses, and a client assertion may name it at either, as before.

### An answered backchannel request is never `slow_down`

- **`slow_down` is answered only for a request still pending**, polled before its interval; the interval still grows by 5 seconds each time. A request the person approved or denied is answered with its tokens or `access_denied` however soon after the last poll, in poll and ping mode alike. The poll is recorded either way.

## Consequences

- `oauth.authorization_request` gains `taken_at` (migration 0146): a pushed request stays, taken, for the rest of its life, at most ten minutes, and the cleanup job removes it as before.
- The FAPI 1.0 Advanced plan runs with mutual TLS, and the FAPI-CIBA plan with a client of mutual TLS; FAPI 2.0 Message Signing and FAPI-CIBA can hold a client of mutual TLS to their signed requests the same way.
- Whoever holds the private key a client of `tls_client_auth` signs with can sign request objects for the client, which ask only for what the client may ask for, and can take no token without the client's certificate (Threat-OpenID-78).
- The administration console's message for `oauth.client_key_not_allowed` names the three methods.

## Alternatives considered

- **A client of `tls_client_auth` keeping keys of `use` `sig` only.** Narrower. Set aside: a client that asks for encrypted answers already keeps keys of `use` `enc`, and a key without `use` does both for the other two methods; one rule for all three is simpler to say and to check.
- **Requiring `private_key_jwt` of every client of FAPI 1.0 Advanced.** Set aside: FAPI 1.0 Advanced names `tls_client_auth`, its plan runs it, and a bank's servers often prove who they are with a certificate of the bank's authority.
- **Comparing `htu` without its case altogether.** Simpler. Set aside: a path is case-sensitive in RFC 3986, and an address that differs from Hodor's in its path is another address.
- **Keeping `unsupported_response_type` and recording the test as an expected failure.** Set aside: the test is required for certification, and the plan's reading, that the mode is what is wrong, is as sound as Decision 0099's.
- **Writing back any `x-fapi-interaction-id` a client sends.** Set aside: the header would carry whatever a client wrote, into Hodor's answers and the logs of whatever reads them.
