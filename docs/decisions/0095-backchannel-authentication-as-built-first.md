# Decision 0095: Backchannel authentication is built first in poll mode, with its requests in a table of their own, a policy that keeps it off until a tenant turns it on, and approval left to Issue-155

Status: Proposed (requested by the project owner, who asked for every OpenID certification profile). It builds part of [Decision 0054](0054-backchannel-authentication.md).

## Context

[Decision 0054](0054-backchannel-authentication.md) lets a client ask for a person's sign-in through [OpenID Connect Client-Initiated Backchannel Authentication Flow - Core 1.0](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html): the client posts a hint of the person to the backchannel authentication endpoint, the person approves on a device of theirs, and the client gets the tokens in poll, ping or push mode. Issue-154 builds the endpoint and poll mode; Issue-155 reaches the person and records their approval, Issue-156 the ping and push modes, Issue-157 FAPI-CIBA. Building the first part raised questions that Decision 0054 leaves open:

- **Where a request is kept.** Decision 0054 keeps it as a pending authorization request, as a pushed one is. A pending authorization request belongs to a browser and holds the parameters of the authorization endpoint; a backchannel request has no browser, names a person before anyone signs in, and is polled.
- **How a tenant offers it.** Decision 0054 bounds `requested_expiry` by the tenant, and names an interval the tenant may lengthen, but does not say whether a tenant offers backchannel authentication at all.
- **What approves a request before Issue-155.** The tests of Issue-154 need approved and denied requests, and nothing in Issue-154 reaches a person.
- **Which `login_hint_token` Hodor reads.** The specification leaves its format to the deployment.
- **Which signed requests.** Decision 0054 checks them as request objects. A request object is checked against the client's request object algorithm, which says nothing of backchannel requests, and FAPI-CIBA bounds them further.
- **Security profiles.** A client held to the FAPI 2.0 Security Profile or to FAPI 1.0 Advanced is held to its grants; FAPI-CIBA is a profile of its own.
- **Limits.** Decision 0054 limits requests per client and person.

## Decision

### A table of its own

- **A request is a row of `oauth.backchannel_authentication_request`**, not a pending authorization request. It holds the client, the person, the scopes and audiences, the binding message, the asked levels, its state, its interval and last poll, its life, and, once approved, the sign-in that approved it. A tenant table under row-level security, its client referenced with the tenant.
- **`auth_req_id` is kept as its SHA-256 only**, as a code is, and the request has an identifier of its own, a UUID, by which the person's answer names it. The identifier the client holds is never what the account page or an administration operation names.
- **Its states are the domain's**, `pending`, `approved`, `denied` and `redeemed`, with the transitions in one type, so that Issue-155's account page and operation use the transitions the tests use.

### Off until a tenant turns it on

- **A tenant's backchannel authentication policy** says whether it offers it, off by default; how long a request lives at most, 120 seconds by default, 10 to 600; and the interval, 5 seconds by default, 5 to 60. The life is the default and the bound at once: a `requested_expiry` above it is lowered to it, as the specification allows the provider to choose `expires_in`.
- **While it is off**, the endpoint answers `404`, as the registration endpoint does while registration is off; the token endpoint does not know the grant; discovery names neither. A client may still be given the grant, so that a tenant prepares its clients first.
- **Set** through the administration interface, `GET` and `PUT /backchannel-authentication`, and `hodor-cli tenant backchannel-authentication`.

### Approval is Issue-155's; the tests use the use case

- **The domain has both answers**, approve with the sign-in that approves and deny, each allowed once, for the person named, before the request expires.
- **The use case `BackchannelAnswers`** approves, denies and lists the waiting requests of a person. **In Issue-154 no address of Hodor and no command calls it**: the integration tests call it in the test process against the same database. The operation of the administration interface through which an authentication device service reports the answer needs a permission of its own, a bound on the assurance the service may claim, and the webhook that tells the service there is a request, which Decision 0054 ties together. It is left whole to Issue-155, rather than built here without its bound.

### The hints

- **`login_hint`** is read as the sign-in form reads an identifier. **`id_token_hint`** is checked as at the authorization endpoint, for this client only. **`login_hint_token`** is a JSON Web Token checked against the issuers the tenant trusts for software statements, with `aud` holding the issuer, `exp` required, and the person named by `sub_id` in the `email` format of RFC 9493: a person has no other identifier Hodor finds them by.
- **One answer for nobody**: an unknown person, one who may not sign in, a workload and a person of another tenant answer `unknown_user_id` alike, and the hint is read only after every other check.

### Signed requests

- **Checked as section 7.1.1 of the specification says**, by a check of their own: `ES256`, `RS256` or `PS256`, the client's `backchannel_authentication_request_signing_alg` when it has one, which then makes signing required; the client's keys as for a request object; `iss`, `aud`, `exp`, `iat`, `nbf` and `jti` required; `jti` remembered with the client's assertions, under a prefix of its own, until `exp`. A client's request object algorithm does not apply.
- **What FAPI-CIBA adds**, signing required for a client of a profile and the 60-minute bound between `nbf` and `exp`, is Issue-157's.

### Security profiles

- **A client held to the FAPI 2.0 Security Profile or to FAPI 1.0 Advanced may not have the grant.** Each profile's rule of grants already lists `authorization_code`, `refresh_token` and `client_credentials` only, and neither profile defines backchannel authentication; the rules are kept, and tests hold them. A tenant that wants backchannel authentication under a profile waits for FAPI-CIBA, Issue-157, a profile of its own with its own rules, rather than a client of another profile stretched to it.

### Tokens

- **The tokens are those of a code**, issued by the same code once the request is redeemed: an access token, an ID token without `nonce`, and a refresh token for a client allowed one, bound as a code's would be. The grant is made when the tokens are given, in the unit of work that locks the request and marks it redeemed, so a request redeemed twice at once gives tokens once.
- **`refresh_token` comes with the code grant or the backchannel authentication grant**, since both name a person.

### Limits

- **None per request**, as at the token endpoint: no limit on requests per client or per address is built there either. A request lives ten minutes at most and the cleanup removes it a day after; `slow_down` lengthens the interval of a client that polls too fast. The limits per client and per person that Decision 0054 names are Issue-155's, with the account page that a flood of requests would reach.

## Consequences

- A tenant can offer backchannel authentication in poll mode, and a client can be built and tested against it, before any person can approve; until Issue-155 a request waits and expires.
- Nothing a tenant has changes until it turns the policy on: discovery, the token endpoint and the clients stay as they were.
- Issue-155 builds on the domain's transitions and the use case, adding the account page, the operation and its permission, and the limits; Issue-156 adds modes to the client's delivery mode and the notification; Issue-157 adds a profile.
- A pairwise client cannot name a person by `id_token_hint`, since its `sub` names nobody Hodor can find without the client; it is answered `unknown_user_id`.

## Alternatives considered

- **Rows of the pending authorization request, as Decision 0054 says.** Fewer tables. Set aside: that table is keyed by a browser's secret and holds what the authorization endpoint reads; a backchannel request has neither, and its states, poll times and approving sign-in would be columns no other row uses.
- **Building the administration operation for the authentication device service here.** It would let the conformance helper approve. Set aside: it needs a permission, a bound on claimed assurance and the webhook, which Decision 0054 ties together; building it without them would ship an operation that approves sign-ins without the bound, for Issue-155 to tighten later.
- **On by default.** Simpler for a tenant that wants it. Set aside: a new endpoint that names people by hint is something a tenant chooses, as registration is.
- **`login_hint_token` signed by the client.** Some deployments do this. Set aside: the client already names the person with `login_hint`; a token is worth reading only when someone the tenant trusts vouches for it.
