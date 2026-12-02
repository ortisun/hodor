# Decision 0089: A tenant's registration policy may let a confidential client that registers itself go without PKCE; a public client never does

Status: Accepted

## Context

[Decision 0080](0080-the-registration-endpoint.md) made every client that registers itself use PKCE: no member of the registration specifications says whether a client uses it, and RFC 9700 recommends it for every client. It left one question to [Issue-137](../product/epics.md#milestone-15-clients-that-register-themselves): how the conformance tenant registers clients without PKCE.

The Dynamic plan of the OpenID conformance suite registers its own clients and then sends the browser to the authorization endpoint without a code challenge, in nearly every test. The plan has no setting that makes it send one. A client that must use PKCE is refused at the authorization endpoint with `invalid_request` for every request without a challenge, so the plan cannot run against a tenant whose registered clients must use PKCE. Certification needs the plan to run, against the [certification deployment](../operations/certification-deployment.md) as well as in continuous integration. No administrator is around when the suite registers a client, so nobody can turn PKCE off for each client afterwards.

An administrator's client already has this choice. `require_pkce` is on by default, a public client can never turn it off, and an administrator can turn it off for a confidential client ([what a client may be](../architecture/contexts/oauth.md#what-a-client-may-be)). A confidential client proves who it is at the token endpoint, so a code stolen from the redirect is of no use without the client's secret or key. PKCE adds protection against a code injected into the client's own session. It does not keep a stolen code from being redeemed by someone who lacks the client's credentials.

## Decision

### One member of the policy, off unless the administrator turns it on

The [registration policy](../architecture/contexts/oauth.md#the-registration-policy) gains `confidential_clients_without_pkce`, `true` or `false`, `false` unless given. When it is `true`, a confidential client that registers itself, one with a secret or keys, is made with `require_pkce` off. It may still send a code challenge, which Hodor checks like any other. When it is `false`, every client that registers itself uses PKCE, as before.

A public client always uses PKCE, whatever the policy says. It has no credentials at the token endpoint, and PKCE is what keeps its codes from being redeemed by others.

### Nothing of the registration itself says it

The member belongs to the tenant, not the client. No member a registration sends turns PKCE off: a `require_pkce` in the body is a member Hodor does not know, and it is ignored. A client that relies on going without PKCE is registered at a tenant that allows it, and at that tenant every confidential client registers that way. The member is read when a client registers, and only then. A change of the registration keeps the client's PKCE as it is, as it keeps everything else a registration never sets ([Decision 0084](0084-managing-a-registration.md)). Turning the member off therefore changes no client already registered, as changing any limit of the policy changes none. An administrator who wants those clients to use PKCE turns it on for each of them. An administrator can turn PKCE on or off for any registered confidential client through the administration interface, as for any other client.

### Where it is written and seen

The member is part of the policy everywhere the policy is written: the administration interface (`ClientRegistrationPolicy`, `ClientRegistrationPolicyInput`), `hodor-cli client-registration on --confidential-clients-without-pkce`, which shows it as `pkce public-clients-only` or `pkce every-client`, and the policy stored in the tenant's registration settings. A change of it is recorded with the settings, in `oauth.client_registration_changed`. Each client shows its own `require_pkce` to the administrator.

The [security posture](../api/admin-api.md#the-security-posture) does not report it yet. Every check of the posture names who set what it reports, and the tenant's registration settings keep no actor. A check of the registration settings is left to the posture's next checks ([Not built yet](../architecture/contexts/oauth.md#not-built-yet)).

### Where it is turned on

The tenant of the Dynamic plan in [the conformance stack](../operations/conformance.md), `conformance-dynamic`, and the tenant `certification-dynamic` of the [certification deployment](../operations/certification-deployment.md) turn it on. Neither allows a response type that returns an access token, which no policy allows ([Decision 0083](0083-the-mark-for-access-tokens-through-the-browser.md)). Nothing else turns it on, and the documentation tells no tenant that serves people to turn it on.

## Consequences

- The Dynamic plan runs against Hodor, in continuous integration and against the certification deployment, without any change to how Hodor checks a request from a client that uses PKCE.
- A tenant that turns the member on accepts, from every confidential client that registers itself, codes that are not bound to a challenge. A code injected into such a client's session is then accepted, and only the client's own `state` and `nonce` checks stand against it. The threat model records this as Threat-OpenID-42.
- The policy has seven members, and an older stored policy without the member reads as `false`. No migration is needed, because the policy is stored as JSON and a missing member takes its default.
- A public client registers with PKCE in every tenant, so a tenant that allows `none` among the authentication methods is not weakened by this member.

## Alternatives considered

- **Let the registration ask for it**, with a member such as `require_pkce` set to `false`. No specification defines such a member, so a client could not rely on it elsewhere. It would also let anyone who can register, in an open tenant anyone at all, decide how well that tenant's codes are protected.
- **Turn PKCE off for the conformance tenant's clients after each registration.** The suite registers a client and uses it within the same test, with no pause for an administrator.
- **Make every client of the tenant go without PKCE, those of administrators too.** This is wider than the need: administrators already choose for each of their clients, and the plan registers its own.
- **Keep PKCE for every registered client and accept the Dynamic plan's failures.** Most of the plan's tests would fail, and certification needs the plan to pass.
- **A setting of the server, rather than of the tenant.** It would apply to every tenant of a deployment, those that serve people among them, when only the tenants that run the suite need it.
