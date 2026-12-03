# Decision 0098: A client held to FAPI 2.0 Message Signing keeps every rule of the FAPI 2.0 Security Profile, pushes each request as a signed request object that names the issuer and lives at most 60 minutes, and is answered with JARM when it asks; a refresh token of either FAPI 2.0 profile is bound as any confidential client's

Status: Proposed (requested by the project owner, who asked for every OpenID certification profile). It builds part of [Decision 0052](0052-security-profiles.md), on [Decision 0092](0092-the-fapi-2-0-security-profile-as-built-first.md) and [Decision 0093](0093-signed-authorization-responses.md), and amends what Decision 0092 bound a refresh token to.

## Context

[Decision 0052](0052-security-profiles.md) holds a client to a security profile, one of them [FAPI 2.0 Message Signing](https://openid.net/specs/fapi-message-signing-2_0-final.html). [Decision 0092](0092-the-fapi-2-0-security-profile-as-built-first.md) built the FAPI 2.0 Security Profile, `fapi2_security`, and refused the name `fapi2_message_signing` until Milestone 18. [Decision 0093](0093-signed-authorization-responses.md) built JWT Secured Authorization Response Mode (JARM) for every client. Issue-150 builds the Message Signing profile on both. Building it raised questions the decisions before do not answer:

- **Which rules are the Security Profile's, and which are new.** Message Signing is written as additions to the Security Profile: everything the Security Profile asks, and more.
- **What a pushed request must be.** The specification asks the server to support signed request objects at the pushed request endpoint, and its conformance plan sends the parameters without a request object and expects a refusal. It does not say with which error.
- **The bounds of a request object.** The specification requires `exp` and `nbf`, `exp` at most 60 minutes after `nbf`, and `nbf` at most 60 minutes in the past. It does not say whether the 60 seconds Hodor allows for clocks apply to these bounds.
- **The audience of a request object.** The specification asks for `aud` to be, or to be a list holding, the issuer. Today a request object without `aud` is accepted from any client. A client assertion of a client held to `fapi2_security` must name the issuer as a string alone ([Decision 0092](0092-the-fapi-2-0-security-profile-as-built-first.md)).
- **The algorithms of a JARM answer.** [Decision 0093](0093-signed-authorization-responses.md) said FAPI 2.0 Message Signing would accept `PS256` and `ES256` only. Message Signing does not name algorithms of its own: it holds every signature to the cryptography of the Security Profile, which allows `PS256`, `ES256` and `EdDSA` with Ed25519, as [Decision 0052](0052-security-profiles.md) wrote in its table.
- **JARM always, or when asked.** The specification asks the server to support JARM. A client asks for it with `response_mode`.
- **What a refresh token of the profile is bound to.** [Decision 0092](0092-the-fapi-2-0-security-profile-as-built-first.md) bound the family of a client held to the Security Profile to the client's DPoP key or certificate, and kept it only while bound. Running the conformance suite's plan showed the suite refreshing with a DPoP key it made for the refresh, and expecting new tokens: [RFC 9449, section 5](https://www.rfc-editor.org/rfc/rfc9449#section-5) binds a confidential client's refresh tokens by its authentication, not by its DPoP key, and every client of a profile is confidential.
- **What else Message Signing holds.** Signed introspection answers ([RFC 9701](https://www.rfc-editor.org/rfc/rfc9701)), which Issue-149 built for every client that asks ([Decision 0094](0094-signed-introspection-answers.md)), and HTTP message signatures ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)) between a client and a resource server.

## Decision

### A second profile: `fapi2_message_signing`

- **A client may be held to `fapi2_message_signing`**, beside `fapi2_security`, `fapi1_advanced` and none. Wherever `fapi2_security` can be set, this can: the administration interface's `security_profile`, its OpenAPI description, and `hodor-cli client add --security-profile`. The admin console has no field for a profile yet, and a client that registers itself is still never held to one ([Decision 0092](0092-the-fapi-2-0-security-profile-as-built-first.md)). The database's check constraint names it (migration 0141).
- **Every rule of `fapi2_security` holds for it**, in the same order and with the same answers: when the client is saved, at every request, the pushed reference of at most 599 seconds, the issuer alone as a client assertion's `aud`, `PS256` or `ES256` for a client assertion, refresh tokens kept and bound. The check of the client's settings is the same function, and a breach names the rule as the Security Profile's, since that is the rule broken.
- **No rule of the client's settings is added.** What Message Signing asks more is of each request, below. A client that keeps `fapi2_security` can be moved to `fapi2_message_signing` and back without changing anything else.

### A pushed request is a signed request object

At the pushed request endpoint, for a client held to `fapi2_message_signing`:

| What the request does | Answer |
|---|---|
| It has no `request`: the parameters are sent in the form, not inside a request object | `invalid_request`, as the conformance plan expects |
| Its request object is unsigned, `alg` `none` | `invalid_request_object` |
| Its request object has no `aud`, or one that is neither the issuer nor a list holding it | `invalid_request_object` |
| Its request object has no `exp`, or no `nbf` | `invalid_request_object` |
| Its `exp` is more than 60 minutes after its `nbf` | `invalid_request_object` |
| Its `nbf` is more than 60 minutes before now | `invalid_request_object` |

- **The 60 minutes are exact.** The 60 seconds Hodor allows for clocks widen the checks that a time has passed or has come, `exp` in the past and `nbf` in the future, and do not widen these bounds: an object that lives 60 minutes and one second is refused, whoever's clock is ahead.
- **A list holding the issuer is accepted as `aud`**, as the specification writes it and as every client's request object is read today. The stricter rule of a client assertion, the issuer as a string, is the Security Profile's for assertions and is not carried over to request objects.
- **The other checks of a request object are unchanged:** its algorithm `PS256` or `ES256` under the Security Profile, `iss` the client, its signature by one of the client's keys, `exp` not past and `nbf` not to come, allowing 60 seconds.
- **The checks are those FAPI 1.0 Advanced asks of its request objects** ([Decision 0099](0099-fapi-1-0-advanced-as-a-profile-of-a-client.md)), and are made by the same code: the profile answers that every request of its client is a signed request object, and the check of a request object then requires `exp`, `nbf` and `aud` within the same 60 minutes, so that a request object at the authorization endpoint would be held to them too. None arrives there: a client held to a profile must push its requests, and a request that was not pushed, a request object by value or at the client's address included, is refused with `invalid_request` before its object is read for anything but where to answer.

### JARM when the client asks, with the Security Profile's algorithms

- **A client asks for JARM with `response_mode`**, `query.jwt`, `fragment.jwt`, `form_post.jwt` or `jwt`, as any client does ([Decision 0093](0093-signed-authorization-responses.md)). A client held to the profile that asks for a plain mode is answered in it: the specification asks the server to support JARM, not every client to use it.
- **`fapi2_message_signing` accepts `PS256`, `ES256` and `EdDSA` for the answer**, as `fapi2_security` does. This amends [Decision 0093](0093-signed-authorization-responses.md), which expected `PS256` and `ES256` alone for Message Signing; FAPI 1.0 Advanced accepts those two alone, as its specification says ([Decision 0099](0099-fapi-1-0-advanced-as-a-profile-of-a-client.md)). The check is made when the client is saved, at every request with the other rules, and again when the answer is signed, as for every profile.

### A refresh token of a FAPI 2.0 profile is bound as any confidential client's

This amends [Decision 0092](0092-the-fapi-2-0-security-profile-as-built-first.md), for both FAPI 2.0 profiles: FAPI 1.0 Advanced rotates its refresh tokens and binds no family ([Decision 0099](0099-fapi-1-0-advanced-as-a-profile-of-a-client.md)).

- **A family is not bound to the DPoP key.** A client held to a profile is confidential, and its refresh tokens are bound by its authentication, `private_key_jwt` or its certificate, as every confidential client's are. A refresh may come with a proof of another key: the access token it gets is bound to the key of that proof, as at every token request.
- **A family is still bound to the certificate** of a client that asks for certificate-bound tokens, as Decision 0092 decided: the suite refreshes with the certificate it redeemed the code with.
- **A family is kept whenever its client is held to one of the two.** The answer carries the presented refresh token again, whether or not the family is bound to anything: the client's authentication protects it. A family that started before its client was held to the profile is kept from its next refresh too. A client taken out of the profile moves its families again.

### Signed introspection answers when asked

- **Signed introspection answers** belong to Message Signing, and [Decision 0094](0094-signed-introspection-answers.md) built them for every client: a caller asks for one with `Accept: application/token-introspection+jwt`, and it is signed with the caller's `introspection_signed_response_alg`.
- **A client held to `fapi2_message_signing` gets them when it asks, signed with `PS256`, `ES256` or `EdDSA`**: its introspection algorithm is one of *Hodor's signatures for it*, as under the Security Profile, checked when the client is saved and at every request. The profile does not sign an answer nobody asked for: whether it is signed stays the caller's choice, as Decision 0094 decided, so that a resource server written for RFC 7662 is not broken by its client's profile.

### Not yet

- **HTTP message signatures** between a client and a resource server are the client's and the resource server's to make and check. Hodor's own resource servers, UserInfo among them, neither sign their answers that way nor ask requests to be signed.

## Consequences

- A tenant can hold a client to FAPI 2.0 Message Signing, and the conformance suite's Message Signing plan can run against it, with signed requests and with JARM.
- A request of such a client can be attributed to it: every one was signed by one of its keys, for this issuer, within the last hour.
- The profile is one more value of one setting: nothing is stored that was not stored before, and every endpoint that reads the profile reads the new value the same way.
- A client of the profile cannot send a pushed request whose object is unsigned or open-ended, even when its settings name no request object algorithm.
- A client of either FAPI 2.0 profile can refresh with a new DPoP key, and its refresh token is never rotated: a copy of the token is of no use without the client's own key or certificate to authenticate with.

## Alternatives considered

- **Keeping a family bound to the DPoP key, as Decision 0092 decided.** One more check on a token that is not rotated. Set aside: RFC 9449 does not bind a confidential client's refresh tokens to its key, the conformance plan refreshes with a new key and fails otherwise, and the client's authentication is required at every refresh already.
- **Requiring `request_object_signing_alg` in the client's settings.** It would make the signing visible on the client. Set aside: the request object check already refuses `none` and `RS256` for the client, and the rule belongs to the request, which is what the specification describes.
- **`invalid_request_object` for a pushed request without an object.** One error for every rule. Set aside: there is no object to be invalid, and the conformance plan expects `invalid_request`.
- **Applying the 60 seconds for clocks to the 60-minute bounds.** Kinder to a client whose clock runs ahead. Set aside: the bound is a lifetime the client chose, measured on its own clock, which the allowance does not concern.
- **`PS256` and `ES256` alone for the answer**, as Decision 0093 expected. Set aside: Message Signing takes its algorithms from the Security Profile, and `EdDSA` is one of them.
- **Answering every request of the profile with JARM**, asked or not. Set aside: the specification does not ask it, and the conformance plan runs the profile both with and without JARM.
