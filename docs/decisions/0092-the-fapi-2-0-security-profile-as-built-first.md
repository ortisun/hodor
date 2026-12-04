# Decision 0092: The FAPI 2.0 Security Profile is built first, as one check of a client's settings that is made again at every request; a refresh token of such a client is kept, and bound to the client's key or certificate

Status: Proposed (requested by the project owner, who asked for every OpenID certification profile). It builds part of [Decision 0052](0052-security-profiles.md). [Decision 0102](0102-finishing-dpop-security-profiles-and-encryption.md) keeps a registered client from any profile and stops open registration in a tenant that holds a client of one.

## Context

[Decision 0052](0052-security-profiles.md) holds a client to a security profile: FAPI 1.0 Advanced, the FAPI 2.0 Security Profile or FAPI 2.0 Message Signing. Each profile's rules are checked when the client is saved and at every request. Issue-145 builds the FAPI 2.0 Security Profile. Building it raised questions that Decision 0052 does not answer:

- **Which profiles now.** FAPI 1.0 Advanced and FAPI 2.0 Message Signing need signed responses (JARM), the 60-minute bounds of request objects and encryption, which [Milestone 18](../product/epics.md#milestone-18-fapi-20-message-signing-and-fapi-10-advanced) builds.
- **The tenant's default profile.** Decision 0052 lets a tenant name one for the clients made after it. The issue does not ask for it.
- **Which algorithms a client may sign with.** Decision 0052 names `PS256`, `ES256` and `EdDSA` for the client and for Hodor alike. Hodor reads no `EdDSA` signature from anyone else yet: a client's keys are RSA or P-256.
- **How long a reference lives.** The FAPI 2.0 Security Profile asks for references that live *less than* 600 seconds. A tenant may let a pushed request wait from 10 to 600 seconds ([pushed authorization requests](../architecture/contexts/oauth.md#pushed-authorization-requests)).
- **The audience of a client assertion.** The profile says the server accepts its issuer identifier "as a string" in `aud`. Decision 0052 says "the issuer only", and does not say whether a list holding only the issuer is accepted.
- **A refresh token that is not rotated.** Hodor stores only the hash of each refresh token and derives each next token from the one before. Decision 0052 does not say what a refresh answers when nothing moves. Today only a public client's family is bound to its certificate or key ([refresh tokens](../architecture/contexts/oauth.md#refresh-tokens)): a confidential client's family relies on the client's authentication.
- **DPoP nonces.** [Decision 0090](0090-dpop-nonces-and-proofs-at-hodor-s-own-resource-servers.md) lets a tenant ask for nonces. It leaves open whether a profile asks for them per client.
- **Mutual TLS.** `tls_client_auth` exists today for workloads. `self_signed_tls_client_auth`, and `tls_client_auth` with the subject names of RFC 8705, come with Issue-146.
- **What a request-time refusal says.** Decision 0052 says a request that breaks a rule is refused. It does not say with which error.

## Decision

### One profile is built: `fapi2_security`

- **A client may be held to `fapi2_security`, or to none.** The administration interface and the command-line tool set it, as `security_profile`. `fapi1_advanced` and `fapi2_message_signing` are refused as unknown until Milestone 18 builds them.
- **A tenant has no default profile yet.** Each client is held to its profile by an administrator. A default is left for when a tenant asks for it.
- **A client that registers itself is never held to a profile.** A registration has no member for it, and an administrator may hold a registered client to one afterwards, as any client.

### The rules, checked when the client is saved

A client held to `fapi2_security` keeps every rule below. A client that would break one is not saved: the answer is `oauth.client_security_profile_unkept`, whose detail names the rule.

| Rule | What the client must be |
|---|---|
| Confidential | Not a public client |
| How it proves who it is | `private_key_jwt` or `tls_client_auth`; `self_signed_tls_client_auth` as well once Issue-146 builds it. Never a secret, and never a method of a workload (`spiffe_jwt`, `spiffe_x509`, `linkerd_identity`) |
| Grants | `authorization_code`, `refresh_token` and `client_credentials` only: never token exchange |
| Response types | `code` only, with the `authorization_code` grant |
| PKCE | Required, with the `authorization_code` grant |
| Pushed requests | Required, with the `authorization_code` grant |
| Bound tokens | Its tokens are bound to a key by DPoP (`dpop_bound_access_tokens`) or to its certificate (`certificate_bound_access_tokens`), or both |
| Hodor's signatures for it | ID tokens, and UserInfo answers when signed, with `PS256`, `ES256` or `EdDSA`; never `RS256` |
| Its request objects | When it names an algorithm, `PS256` or `ES256`; never `RS256` and never `none` |
| Access tokens through the browser | Never marked for them |

The check is one function of the client's settings and its type. That function is what the request-time check calls too.

### The rules, checked at every request

- **The client's settings are checked again.** A client saved under an older rule, or changed in storage, is refused with `unauthorized_client`, whose reason in the logs names the rule. This is checked at the authorization endpoint, once the redirect address is trusted, and wherever the client proves who it is: the token, pushed request, revocation and introspection endpoints.
- **A request that was not pushed** is refused at the authorization endpoint, as for any client that requires pushed requests.
- **A pushed request lives under 600 seconds:** the tenant's lifetime, but at most 599 seconds. The answer's `expires_in` says so.
- **A client assertion's `aud` is the issuer, as a string.** The token endpoint's address, the endpoint's own address, and a list, even one holding only the issuer, are refused with `invalid_client`.
- **A client assertion is signed with `PS256` or `ES256`.** `RS256` is refused with `invalid_client`.
- **A request object is signed with `PS256` or `ES256`**, whether or not the client named an algorithm. `RS256` is refused with `invalid_request_object`.
- **PKCE with `S256`, `code`, and `iss` in the response** already hold for every client: Hodor offers no other code challenge method, the client registers `code` only, and every authorization response carries `iss`. A code lives 60 seconds, as every code does.
- **A token request comes with the binding the client registered:** a proof of a key for a DPoP-bound client, the certificate for a certificate-bound one. Hodor already checks this for any such client ([DPoP](../architecture/contexts/oauth.md#dpop), [certificate-bound access tokens](../architecture/contexts/oauth.md#certificate-bound-access-tokens)).

### A refresh token of a client held to the profile is kept

- **The family is bound to the client's key or certificate,** as a public client's family is, whatever the client's type. Every refresh must come with the same key or certificate, or it is refused with `invalid_grant` and nothing is revoked.
- **A refresh does not move the family.** The answer carries the same refresh token that was presented. The family records its last use, so its idle time starts again. No new token is derived and no generation is added, so a retry needs nothing of its own: the same token is answered again.
- **A token of an older generation is still reuse.** A family that moved before its client was held to the profile can still meet a token used before. That token is refused, and the family and its grant are revoked, as for any client.
- **Another client presenting the token** is refused, and the family is revoked, as for any client.
- **Whether to rotate is read from the client at each refresh.** A family is kept only when its client is held to the profile *and* the family is bound to a key or certificate. A client taken out of the profile rotates again from its next refresh. A family that started before its client was held to the profile is bound to nothing, since Hodor cannot bind it to a key or certificate the client did not show then. It goes on rotating, and the client's next code starts a family that is kept.

### DPoP nonces stay a tenant's choice

The profile does not ask for nonces per client. A tenant that holds clients to the FAPI 2.0 Security Profile and wants nonces turns them on for the tenant ([Decision 0090](0090-dpop-nonces-and-proofs-at-hodor-s-own-resource-servers.md)). The FAPI 2.0 Security Profile lets the server choose whether to use them, and one setting for the tenant is simpler to reason about than one per client.

## Consequences

- A tenant can hold a client to the FAPI 2.0 Security Profile beside ordinary clients, and the FAPI 2.0 plans of the conformance suite can be run against it with Issue-147.
- Every endpoint that reads a client reads its profile too. The rules are one function, tested once per rule, and called both when the client is saved and when it is used.
- A refresh token of a client held to the profile lives for its family's life. The binding protects it: a copy without the key or certificate gets nothing. Reuse detection still applies to tokens of an older generation.
- FAPI 1.0 Advanced, FAPI 2.0 Message Signing and a tenant's default profile wait for later issues. Until then a client can be held to `fapi2_security` only.

## Alternatives considered

- **Checking the profile only when the client is saved.** Simpler. Set aside: Decision 0052 asks for the check at every request, and a check of a few fields costs nothing beside the work of each request.
- **Refusing a tenant lifetime of 600 seconds when a client is held to the profile.** It would keep one number. Set aside: the profile belongs to the client, and a tenant would have to change its setting for one client. Capping the client's own requests changes nothing for the others.
- **Accepting a list holding only the issuer as an assertion's audience.** More lenient. Set aside: the profile says "as a string", and the conformance suite tests a list.
- **Rotating, as for every client, and binding only public clients' families.** One rule. Set aside: the FAPI 2.0 Security Profile asks servers not to rotate, and a client that loses an answer would lose its grant.
- **Answering a refresh of a kept family with a new token derived from the same one each time.** It would look like rotation to the client. Set aside: the derived token would have to be stored as the newest, and the presented one would become reuse at the next refresh, which is rotation by another name.
