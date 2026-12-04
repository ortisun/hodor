# Decision 0099: FAPI 1.0 Advanced is a second profile of a client: a signed request object with bounded lifetimes at every request, an answer the client can check, and tokens bound to its certificate; its refresh tokens are rotated and it need not push

Status: Proposed (requested by the project owner, who asked for every OpenID certification profile). It builds part of [Decision 0052](0052-security-profiles.md), beside the FAPI 2.0 Security Profile of [Decision 0092](0092-the-fapi-2-0-security-profile-as-built-first.md). Amended by [Decision 0103](0103-what-the-fapi-plans-asked-of-hodor.md): `code` without JARM is refused with `invalid_request`, not `unsupported_response_type`.

## Context

[Decision 0052](0052-security-profiles.md) names three profiles a client may be held to. [Decision 0092](0092-the-fapi-2-0-security-profile-as-built-first.md) built the FAPI 2.0 Security Profile as one check of a client's settings, made when the client is saved and again at every request. Issue-151 builds [FAPI 1.0 Advanced](https://openid.net/specs/openid-financial-api-part-2-1_0.html), in its final version, whose rules are mostly about each request rather than about the client:

- **A signed request object at every request** (section 5.2.2, clauses 1 and 10), given by value, at an address, or pushed (clause 11). Its `exp` at most 60 minutes after its `nbf` (clause 13), its `nbf` at most 60 minutes in the past (clause 17), and its `aud` the issuer (clause 15).
- **An answer the client can check** (clause 2): `code id_token`, whose ID token carries `c_hash` and `s_hash` (section 5.2.2.1), or `code` in a mode of JWT Secured Authorization Response Mode (JARM, section 5.2.2.2). Never `code` alone.
- **Tokens bound to the client's certificate** (clauses 5 and 6), whatever the way the client proves who it is: a client of `private_key_jwt` too.
- **PKCE with `S256` for a pushed request** (clause 18).
- **`PS256` or `ES256`** for every signature, the client's and the server's (section 8.6).
- **The baseline's rules** (Part 1, section 5.2.2), which Advanced keeps: `nonce` when the request asks for `openid`, `state` when it does not.

Decision 0052 leaves open, for this profile:

- **Which response type the client registers.** A client registers response types, while the response mode is chosen per request ([response modes](../architecture/contexts/oauth.md#response-modes)). `code` alone is forbidden, `code` with JARM is not.
- **Whether pushing is required.** The profile lets the server offer pushed requests; the FAPI 2.0 Security Profile, built first, made every client held to a profile push. The OpenID conformance suite runs the FAPI 1.0 Advanced plan both by value and pushed, and its by-value variant reads discovery: a tenant whose discovery says every request must be pushed fails it.
- **What a refusal at request time says.** The profile names no errors.
- **Refresh tokens and a client assertion's audience.** Decision 0052's table says refresh tokens are rotated, as today, and the audience may be the issuer or the token endpoint. What [Decision 0092](0092-the-fapi-2-0-security-profile-as-built-first.md) built for the FAPI 2.0 Security Profile applies to any client held to a profile today.
- **DPoP beside the certificate.** The profile knows only mutual TLS.

## Decision

### A client may be held to `fapi1_advanced`

- **`security_profile` takes `fapi1_advanced`** beside `fapi2_security`, through the administration interface and `hodor-cli client add --security-profile`. `fapi2_message_signing` stays unknown until Issue-150 builds it.
- **A client that registers itself is still never held to a profile**, and a tenant still has no default profile, as [Decision 0092](0092-the-fapi-2-0-security-profile-as-built-first.md) says.
- **Each profile answers for itself** every question a request asks of it: whether its client must push, whether a request object is required and bounded, which response types and modes it accepts, which algorithms, which audience an assertion names, and whether its refresh tokens are kept. No part of Hodor reads "held to some profile" as "held to the FAPI 2.0 Security Profile" any more.

### The rules, checked when the client is saved

A client held to `fapi1_advanced` keeps every rule below, or is refused with `oauth.client_security_profile_unkept`, whose detail names the rule:

| Rule | What the client must be |
|---|---|
| Confidential | Not a public client: clause 12 |
| How it proves who it is | `private_key_jwt`, `tls_client_auth` or `self_signed_tls_client_auth`: clause 14 |
| Grants | `authorization_code`, `refresh_token` and `client_credentials` only, as for the FAPI 2.0 Security Profile |
| Response types | `code id_token`, `code`, or both, with the `authorization_code` grant. `code` is registered because JARM answers it; whether a request for it comes in a mode of JARM is a rule of the request |
| Bound tokens | `tls_client_certificate_bound_access_tokens`, whatever the way it proves who it is. DPoP may be asked for beside it, and then a token needs both, as for every client that asks for both |
| Hodor's signatures for it | ID tokens, signed answers, signed introspection answers, and UserInfo answers when signed, with `PS256` or `ES256`: never `RS256`, and never `EdDSA`, which the profile does not name |
| Its request objects | When it names an algorithm, `PS256` or `ES256` |
| Access tokens through the browser | Never marked for them, which its response types forbid already |

PKCE and pushed requests are not rules of the client: PKCE is a rule of a pushed request, and pushing is the client's choice, or its own setting's, or its tenant's.

### The rules, checked at every request

The client's settings are checked again wherever it is used, as for every profile: `unauthorized_client`, with the rule in the logs. Besides, the authorization endpoint and the pushed request endpoint check the request:

| The request | Answer | Checked |
|---|---|---|
| Has no request object, by value, at an address or pushed | `invalid_request` | First, once the redirect address is trusted |
| Has an unsigned request object, even when the client named no algorithm | `invalid_request_object` | With the request object's algorithm |
| Has a request object signed with an algorithm other than `PS256` and `ES256` | `invalid_request_object` | With the request object's algorithm |
| Has a request object without `exp`, `nbf` or `aud` | `invalid_request_object` | With the request object's claims |
| Has a request object whose `exp` is more than 60 minutes after its `nbf`, or whose `nbf` is more than 60 minutes in the past | `invalid_request_object` | With the request object's claims |
| Asks for `code` in a mode that is not JARM | `unsupported_response_type` | Last, in this order, once every other check has passed |
| Was pushed without a code challenge | `invalid_request` | |
| Asks for `openid` without `nonce` | `invalid_request` | |
| Does not ask for `openid` and has no `state` | `invalid_request` | |

- **The bounds are exact.** The 60 minutes are not widened by the minute Hodor allows for clocks when it reads `exp` and `nbf`: the profile names them as the longest a request object may be written for, not as instants.
- **`unsupported_response_type` for `code` without JARM.** Hodor offers `code` and the client may have registered it; what the profile refuses is that way of answering, which RFC 6749 calls an unsupported way of obtaining a code.
- **A request object at a client's address** is a request object by value, as Hodor always reads it, and keeps the profile.
- **A pushed request is checked when it is pushed**, its request object included, and the reference is the request when the browser brings it, as for every client. The errors of the pushed request endpoint are its own JSON answers, with status `400`.

### What stays as for any client

- **Pushing is not required.** A client held to `fapi1_advanced` may send its request by value or push it; it must push only when its own `require_pushed_authorization_requests` or its tenant's policy says so. Discovery's `require_pushed_authorization_requests` is the tenant's alone, so a tenant whose clients of the profile send requests by value says `false`.
- **A pushed request lives the tenant's life.** The 599 seconds are the FAPI 2.0 Security Profile's.
- **A client assertion** may name the issuer, the token endpoint, the endpoint it was sent to, or that endpoint at the address for mutual TLS, as a string or in a list, as for every client: the FAPI 1.0 Advanced plan names the token endpoint. Its algorithm is `PS256` or `ES256`.
- **Refresh tokens are rotated**, as for every other confidential client, and its family is not bound to the certificate: each access token is bound to the certificate of its own request.

## Consequences

- A tenant can hold a client to FAPI 1.0 Advanced beside clients of the FAPI 2.0 Security Profile and ordinary ones, and the FAPI 1.0 Advanced plan can be run against it, in its variants of `private_key_jwt` and mutual TLS, by value and pushed, plain and with JARM, once the conformance stack has the address for mutual TLS (Issue-153).
- Every place that read "held to a profile" now asks the profile what it means: pushing, the audience of an assertion, and keeping refresh tokens. A profile added later answers each of these questions in its own place, and the compiler names every place it has not answered yet.
- A request of such a client costs nothing more than the checks of the fields it already reads.
- A client that loses the answer to a refresh loses its grant, as any other confidential client does. The profile does not ask otherwise.

## Alternatives considered

- **Requiring every client of a profile to push**, as the FAPI 2.0 Security Profile does. One rule. Set aside: FAPI 1.0 Advanced lets a request come by value, its plan runs by value, and a tenant whose discovery says every request is pushed fails the by-value plan.
- **Registering `code` only with a signed mode.** A response mode is not registered in Hodor, and making one registered for one profile would split how every client is read. The rule of the request says the same thing where the mode is known.
- **Answering `code` without JARM with `invalid_request` or `unauthorized_client`.** Both describe it less exactly: the request is well formed, and the client may use `code`.
- **Allowing the minute for clocks on the 60-minute bounds.** A client that writes `exp` 61 minutes after `nbf` would pass. Set aside: the profile's numbers are the longest, and a client that keeps them never needs the minute.
- **Keeping refresh tokens, as for the FAPI 2.0 Security Profile.** It would keep one behaviour for every profile. Set aside: FAPI 1.0 Advanced does not ask for it, Decision 0052 says they are rotated, and binding the family to one certificate would stop a client whose certificate is renewed.
