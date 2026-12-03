# Decision 0104: FAPI-CIBA is a third profile of a client: backchannel authentication alone, every request signed with `PS256` or `ES256` and written for an hour at most, poll or ping, and tokens bound to its certificate

Status: Proposed (requested by the project owner, who asked for every OpenID certification profile). It builds the last part of [Decision 0054](0054-backchannel-authentication.md), beside the profiles of [Decision 0092](0092-the-fapi-2-0-security-profile-as-built-first.md) and [Decision 0099](0099-fapi-1-0-advanced-as-a-profile-of-a-client.md).

## Context

[Decision 0054](0054-backchannel-authentication.md) offers client-initiated backchannel authentication, built by Decisions [0095](0095-backchannel-authentication-as-built-first.md), [0100](0100-approving-a-backchannel-authentication-request.md) and [0101](0101-ping-and-push-notifications-from-the-worker.md). [Decision 0095](0095-backchannel-authentication-as-built-first.md#security-profiles) refused the grant to a client held to the FAPI 2.0 Security Profile or to FAPI 1.0 Advanced, and left backchannel authentication under a profile to FAPI-CIBA, "a profile of its own with its own rules", Issue-157.

[FAPI-CIBA](https://openid.net/specs/openid-financial-api-ciba-ID1.html), in its first implementer's draft, which the OpenID conformance suite's `fapi-ciba-id1-test-plan` tests, is the profile of backchannel authentication for high-value data. Section 5.2.2 asks the authorization server for:

- confidential clients only;
- the rules of FAPI 1.0 Read and Write that are not about the authorization endpoint: `private_key_jwt`, `tls_client_auth` or `self_signed_tls_client_auth`; access tokens bound to the client's certificate; `PS256` or `ES256` for every signature;
- poll, which it must offer, and ping, which it may; never push;
- every request to the backchannel authentication endpoint signed, as section 7.1.1 of the core specification writes it, its `nbf` and `exp` limiting its life to 60 minutes at most;
- a unique authorization context in the request, or a `binding_message`;
- `acr` in the ID token when the client asked for one.

The plan, read from the suite at `release-v5.3.5`, runs poll and ping, each with `private_key_jwt` and with mutual TLS. Besides the flow, it refuses requests without `aud`, `iss`, `exp`, `iat`, `nbf` or `jti`, with a bad `aud` or `iss`, an expired `exp`, an `exp` 70 minutes ahead, an `nbf` 10 minutes ahead or 70 minutes past, `alg` `none`, `RS256` or an unknown algorithm, and a request signed by another client. Its token requests always present the client's certificate, the `private_key_jwt` variants too, and it checks that the token endpoint refuses a token request without it.

Building the profile raises questions none of those answers:

- **Which grants.** A FAPI-CIBA client that also had the authorization code grant would be used at the authorization endpoint under none of the FAPI rules there.
- **How "signed" is required.** A client may already name `backchannel_authentication_request_signing_alg`, which makes signing required for it, or name none and sign when it likes.
- **Which error.** A signed request at this endpoint is refused with `invalid_request`, since section 13 of the core specification has no `invalid_request_object`.
- **Whether `binding_message` is required.** The plan's main test sends none.
- **The bounds of 60 minutes**: exact, as for FAPI 1.0 Advanced, or widened by the minute Hodor allows for clocks.
- **Refresh tokens and a client assertion's audience**, which the profile does not name.

## Decision

### A client may be held to `fapi_ciba`

- **`security_profile` takes `fapi_ciba`** beside `fapi2_security`, `fapi1_advanced` and, with Issue-150, `fapi2_message_signing`, through the administration interface and `hodor-cli client add --security-profile`, and in `oauth.client`, whose check constraint takes every profile name (migration 0147).
- **A client that registers itself is still never held to a profile**, and a tenant has no default profile, as [Decision 0092](0092-the-fapi-2-0-security-profile-as-built-first.md) says.
- **The profile answers every question a request asks of it**, as [Decision 0099](0099-fapi-1-0-advanced-as-a-profile-of-a-client.md#a-client-may-be-held-to-fapi1_advanced) has each profile do.

### The rules, checked when the client is saved

A client held to `fapi_ciba` keeps every rule below, or is refused with `oauth.client_security_profile_unkept`, whose detail names the rule:

| Rule | What the client must be |
|---|---|
| Confidential | Not a public client |
| How it proves who it is | `private_key_jwt`, `tls_client_auth` or `self_signed_tls_client_auth` |
| Push | Never the push mode: the rule every profile shares, checked before the grants ([Decision 0101](0101-ping-and-push-notifications-from-the-worker.md#which-clients-may-push)) |
| Grants | The backchannel authentication grant, `urn:openid:params:grant-type:ciba`, and besides it `refresh_token` alone |
| Signed requests | `backchannel_authentication_request_signing_alg` `PS256` or `ES256`: named, so that every request of the client must be signed with it |
| Bound tokens | `tls_client_certificate_bound_access_tokens`, whatever the way it proves who it is. DPoP may be asked for beside it, and a token then needs both, as for every client that asks for both |
| Hodor's signatures for it | ID tokens, introspection answers and signed answers, and UserInfo answers when signed, with `PS256` or `ES256` |

Poll and ping are its modes; push is refused by the rule every profile shares. With only the backchannel grant and `refresh_token`, the client has no response type and no redirect address, so nothing of it reaches the authorization endpoint.

### The rules, checked at every request

The client's settings are checked again wherever it is used, as for every profile: `unauthorized_client`, with the rule in the logs. Besides, the backchannel authentication endpoint checks the signed request, each refusal `invalid_request`:

| The request | Checked |
|---|---|
| Is not signed. A client whose stored settings no longer name an algorithm breaks the profile and is refused before, with `unauthorized_client`; the endpoint still requires the signature whatever the settings say | Before any parameter is read |
| Is signed with an algorithm other than `PS256` and `ES256` | With the signed request's algorithm |
| Has an `exp` more than 60 minutes after its `nbf`, or an `nbf` more than 60 minutes in the past | With the signed request's claims, after `exp`, `iat` and `nbf` are read |

- **The bounds are exact**, as for FAPI 1.0 Advanced: the minute allowed for clocks widens neither. The other checks of a signed request are those of every client: `iss`, `aud` holding the issuer, `exp`, `iat`, `nbf` and `jti` required, `jti` remembered until `exp`, so that a request is accepted once.
- **`invalid_request`**, as for every signed request at this endpoint: the core specification names no other error for it.

### What stays as for any client

- **`binding_message` is not required.** Hodor shows each request on its own, with the client's name, the scopes, the binding message when there is one and when it expires, on the account page and to the tenant's authentication device service, which answers one request by its identifier: that is the unique authorization context the profile asks for when there is no binding message. A tenant's own service may ask for one of the clients it serves.
- **A client assertion** names in `aud` the issuer, the token endpoint, the endpoint it is sent to, or one of those at the address for mutual TLS, as a string or in a list, as for every client. Its algorithm is `PS256` or `ES256`, as the profile's signatures are.
- **Refresh tokens are rotated**, as for every other confidential client, and their family is not bound to the certificate: each access token is bound to the certificate of its own request, as for FAPI 1.0 Advanced.
- **The token endpoint** binds the tokens of a poll as for any grant: a poll without the certificate is refused with `invalid_request`, as for every client that asks for certificate-bound tokens.
- **`acr`** is in the ID token whenever the approving sign-in reached a level of the tenant, as for every backchannel request.
- **Discovery** is the tenant's: it names `poll`, `ping` and `push` for every client and the three algorithms of signed requests, of which a client of the profile uses two.

## Consequences

- A tenant can hold a client of backchannel authentication to FAPI-CIBA beside clients of the other profiles and ordinary ones, and the FAPI-CIBA plan can be run against it, in poll and ping, with `private_key_jwt` and with mutual TLS.
- Every plan run of FAPI-CIBA presents the client's certificate at the token endpoint, so none of them runs in the conformance stack until the stack has its address for mutual TLS, Issue-153; until then the plan's runs are written and wait for it, and the rules are held by tests against the real server.
- A request of such a client costs nothing more than the checks of the fields it already reads.
- A FAPI-CIBA client cannot also sign people in through the browser. A company that needs both registers two clients, each held to its own profile.

## Alternatives considered

- **Allowing the authorization code grant beside it.** One client for both flows. Set aside: FAPI-CIBA says nothing of the authorization endpoint, and such a client would sign people in through the browser with none of the rules of FAPI 1.0 Advanced; the profile that holds those is a second client's.
- **Allowing `client_credentials`.** FAPI 1.0 Advanced and the FAPI 2.0 Security Profile allow it. Set aside: FAPI-CIBA is about a person's approval, and a client that needs its own tokens has a client of its own.
- **Requiring signed requests at the endpoint without naming the algorithm on the client.** The client could sign with either of the two algorithms. Set aside: a named algorithm is the setting that already makes signing required, it is checked once when the client is saved, and the endpoint checks again that a request of the profile is signed whatever storage says.
- **Requiring `binding_message`.** Simpler to explain. Set aside: the profile asks for it only when the request has no unique authorization context, which Hodor's pages give, and the plan's main test sends none.
- **Allowing the minute for clocks on the 60-minute bounds.** Set aside, as for FAPI 1.0 Advanced: the profile's numbers are the longest a request is written for.
- **Keeping refresh tokens, as the FAPI 2.0 profiles do.** Set aside: FAPI-CIBA builds on FAPI 1.0, whose tokens are rotated.
