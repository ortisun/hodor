# Decision 0133: A tenant names the issuers whose assertions it trusts, each with its keys or key set address, its algorithms, the clients that may present its assertions, the scopes it may give and one rule that maps `sub` to a person or a workload; a confidential client trades an assertion that is short-lived, for this tenant and used once, for an access token and nothing more

Status: Accepted (by the project owner's coordinator on 2026-12-05: the subject rule `user_id` stays, bounded by clients, scopes and lifetime; no person found by email address or username; `aud` a single value; `iat` and `jti` required; the client recorded as the actor, with no `act` claim; the grant named by discovery in every tenant; an issuer changed with `If-Match` under `applications:write`). It specifies Issue-196 of [Milestone 27](../product/epics.md#milestone-27-devices-assertions-and-detailed-requests), part of 0.8.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)), on the keys at an address of [Decision 0079](0079-keys-at-a-client-s-address-kept-in-memory.md), the issuers of software statements of [Decision 0085](0085-software-statements-and-the-issuers-a-tenant-trusts.md) and the limits on requests of [Decision 0105](0105-limits-on-requests.md).

## Context

Requirement-OAuth-16 asks for the JWT bearer grant of [RFC 7523, section 2.1](https://www.rfc-editor.org/rfc/rfc7523#section-2.1): a client sends the token endpoint `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` and an `assertion`, a JSON Web Token that some issuer signed to say that its subject, a person or a program, authorized access, and gets an access token for that subject. The authorization was given elsewhere, "through some out-of-band mechanism" ([RFC 7521, section 4.1](https://www.rfc-editor.org/rfc/rfc7521#section-4.1)): no person is in front of Hodor, and nobody signs in. Typical issuers are a partner's security token service, a tenant's own system that already knows its people, and a platform that gives its jobs a signed token of their identity, such as a continuous integration service.

The epics name what Issue-196 holds: assertions of issuers the tenant trusts, by keys or a key set address, mapped to a user or a workload of the tenant by a rule, the actor recorded. Its acceptance: an assertion of an issuer not trusted, expired, replayed or for another audience is refused; a subject the rule maps to nobody is refused.

Hodor already checks two kinds of JSON Web Token signed by someone else: the assertion a client of `private_key_jwt` proves who it is with, which is RFC 7523's section 2.2, and the software statement of [an issuer a tenant trusts](../architecture/contexts/oauth.md#the-issuers-a-tenant-trusts). It fetches keys at an address through the guarded outbound client and keeps them an hour ([keys at the client's address](../architecture/contexts/oauth.md#keys-at-the-clients-address)). RFC 7523 and RFC 7521 leave to the server everything that makes the grant safe ([RFC 7523, section 5](https://www.rfc-editor.org/rfc/rfc7523#section-5)):

- **which issuers**, with which keys and algorithms;
- **who `sub` names** in the tenant, since an issuer writes its own identifiers;
- **whether the client must prove who it is**, which section 3.1 leaves optional;
- **the audience** Hodor answers to;
- **how long an assertion may live, and whether it may be used twice**: `iat`, `jti` and replay protection are optional in section 3;
- **what the token may carry, and for how long**: RFC 7521 asks for scopes no wider than what was granted elsewhere, and for no token that outlives the assertion by much, "usually ... refresh tokens are not issued".

An issuer the tenant trusts for this grant speaks for the tenant's people: whoever holds its key gets tokens for whom it names. Every choice below narrows what it can say.

## Decision

### A grant of a confidential client, listed by the issuer

- **The grant is `urn:ietf:params:oauth:grant-type:jwt-bearer`**, given to a client as any grant is. A client without it is answered `unauthorized_client`.
- **Only a confidential client may have it, and it proves who it is** by its own method, whatever it is. RFC 7523 lets the client stay anonymous; Hodor does not, so that a stolen assertion is not enough and every token names the client that asked.
- **Not a client with a principal**, which is a workload's own credential; **not a client held to a security profile**, whose grants the profiles list without this one; **not at the registration endpoint**: the registration policy cannot allow it. `refresh_token` never comes with it.
- **The issuer names the clients that may present its assertions**, 1 to 20. A client that has the grant but is not among them is refused with `invalid_grant`, as RFC 6749 answers a grant "issued to another client". An assertion that carries a `client_id` claim must name the client presenting it.
- **No switch of the tenant.** Discovery names the grant in every tenant, as it names the device authorization grant; a tenant that names no issuer refuses every assertion.

### The issuers a tenant trusts for assertions

A tenant names **issuers of assertions**, at most 20, apart from the issuers of software statements: one says what a client may register as, the other speaks for people and workloads, and trusting one is no reason to trust the other.

| Property | Rule |
|---|---|
| Issuer | The text an assertion's `iss` must hold, compared exactly, as RFC 7523 says (simple string comparison): 1 to 2000 characters without control characters. Once per tenant. Never the tenant's own issuer. Never changed |
| Name | 1 to 100 characters, for administrators |
| Keys, or a key set address | 1 to 5 public keys checked as a client's keys are, or an HTTPS address checked as a client's `jwks_uri` is, its destination through the `DestinationCheck` port; never both |
| Algorithms | 1 to 3 of `ES256`, `RS256` and `PS256`; all three unless given. `RS256` is RFC 7523's algorithm every server implements, so it is allowed by default; an issuer that signs with one algorithm only should be given that one. `none`, the shared-secret algorithms and the rest are never accepted |
| Clients | 1 to 20 confidential clients of the tenant without a principal |
| Scopes | 1 to 50 scopes, none of OpenID Connect's: the most a token of its assertions may carry |
| Most lifetime | How long, at most, one of its assertions may live, from `iat` to `exp`: 60 to 3600 seconds, 300 unless given |
| Subject rule | How `sub` is mapped: `user_id`, `linked_identity` or `workload_bindings`, below |

Everything but the issuer may be changed, replaced as a whole with optimistic locking: an issuer that rotates its keys, or a tenant that adds a client, should not have to remove the issuer and lose its record. Removing an issuer refuses its assertions from the next request, and **its tokens stop being in force at once**: each token's record names the issuer, and goes with it.

### Keys at an issuer's address

The keys at an issuer's key set address are fetched and kept exactly as a client's are, and as an issuer of software statements' are, by the same `ClientKeySets` of the server, for the tenant, the issuer and the address together: through the guarded outbound client, which refuses an address that is not public on the resolution it connects with and follows no redirect; 5 seconds and 64 kibibytes at most; 20 keys at most read; kept an hour at most; fetched again for a `kid` the kept set lacks, at most once a minute per issuer; a failed fetch changes nothing kept. The keys are never stored. **No key comes from the assertion itself**: `jku`, `jwk`, `x5u` and `x5c` are never read, and an assertion with `crit` is refused.

### Who the assertion names

Each issuer has **one subject rule**, chosen by the administrator:

| Rule | `sub` holds | It names |
|---|---|---|
| `user_id` | A user identifier of the tenant, as Hodor writes it | That person. A service account or an agent is never found by this rule |
| `linked_identity`, with one identity provider of the tenant | The person's subject at that provider | The person that the [link](../architecture/contexts/federation.md#links) of that provider and that subject belongs to, while the provider is enabled |
| `workload_bindings`, with 1 to 100 bindings | One of the bindings' subjects, compared exactly | The service account or the agent that binding names |

- **A person is never found by an email address, a username or a name.** An address or a name can pass to someone else at the issuer; a user identifier, a link's subject and a bound subject cannot. This is the rule of links ([Threat-Federation-11](../security/threat-model.md#social-login-and-federation)), kept here.
- **A workload is reached only through bindings.** An issuer acts as the workloads it is bound to and no other, one subject each, such as `repo:acme/billing:ref:refs/heads/main` for a job of a continuous integration service; the identifier of a workload is a binding's subject like any other.
- **A subject the rule maps to nobody is refused**: an unknown identifier, a person of another tenant, a workload through `user_id`, a subject no link or binding holds, a link of a disabled provider. **So is one that may not act**: a person who may not sign in, and a workload that is not active. Both are `invalid_grant`.

### Checking an assertion

After the client proved who it is and was found to have the grant, the assertion is checked in this order, and the first rule broken is answered `invalid_grant`, with the same description whatever the rule, as RFC 7521 asks; the reason is in Hodor's logs:

1. **Its shape**: one `assertion`, a missing or repeated one being `invalid_request` as any missing parameter is, a compact JSON Web Signature of at most 16 kibibytes, the size of a software statement, whose header and claims are JSON objects and whose `iss` is text.
2. **Its issuer**: one this tenant names, and that lists the client.
3. **Its header**: `alg` among the issuer's algorithms; no `crit`; `typ` neither `at+jwt` nor `application/at+jwt`, so that no access token, Hodor's or the issuer's, is taken for an assertion.
4. **Its key and signature**, as a client's assertion: the key its `kid` names, or the only key that fits the algorithm; the signature over the first two parts as they arrived.
5. **Its audience**: `aud` is one value, a text or an array of one, and that value is the tenant's issuer or its token endpoint, `{issuer}/oauth2/token`, or the token endpoint at [the address for mutual TLS](../architecture/contexts/oauth.md#the-endpoints-for-mutual-tls) when the operator gives one.
6. **Its times**, each a whole number of seconds since 1970, with 60 seconds allowed for clocks: `exp` present and not passed; `iat` present and not in the future; `exp` minus `iat` at most the issuer's most lifetime; `nbf`, when present, not in the future.
7. **Its other claims**: `jti` present, text of 1 to 255 characters; `sub` present, text of 1 to 255 characters; `client_id`, when present, the client's identifier; `scope`, when present, text.
8. **Used once**: its `jti` is remembered for the tenant and the issuer until it can no longer be accepted, its `exp` plus the 60 seconds; a `jti` seen before is refused.
9. **Its subject**, mapped by the issuer's rule to a person or a workload that may act.

Then `scope` and `resource` are checked as below, `invalid_scope` and `invalid_target`, and a [DPoP](../architecture/contexts/oauth.md#dpop) proof or a [certificate](../architecture/contexts/oauth.md#certificate-bound-access-tokens) binds the token as for any grant.

**One audience, the tenant's.** RFC 7519 lets `aud` hold several values; an assertion for several audiences is a bearer credential good at each of them, and with the tenant's issuer in it, good in this tenant whatever else it names. Hodor accepts only an assertion made for it, as it accepts only a JWT-SVID made for it. The issuer and the token endpoint are both accepted, as for a client's assertion: RFC 7523 names the token endpoint, and the issuer is what OAuth 2.1 recommends.

**`iat` and `jti` are required**, although RFC 7523 makes them optional: without `iat` the age of an assertion cannot be bounded, and without `jti` a replay cannot be told apart from a new assertion. RFC 7523 leaves "one-time use restrictions" and "maximum JWT lifetime allowed" to the agreement between the issuer and the server: these are Hodor's side of it.

**Remembered before the subject is mapped**, as a client's assertion is remembered before anything else is done with the request: an assertion that was sent once may have been seen by someone else, whether its first use succeeded or not. The register is kept per tenant and per issuer's text, not per issuer's record, so that removing an issuer and naming it again forgets nothing.

### Scopes and resources

- **What the token may carry** is what all of these allow: the client's allowed scopes, the issuer's scopes, the scopes the tenant's resource servers define, and the assertion's own `scope`, when it has one, the authorization given elsewhere. RFC 7521 asks for no more than "the scope originally granted".
- **Without `scope`**, the token carries every scope that meets all four; **with it**, each scope asked must meet all four. None, or one that does not, is `invalid_scope`.
- **`resource`**, when given, names one resource server, and every scope must be one it defines, as for client credentials; otherwise `invalid_target`.
- **No scope of OpenID Connect**: an issuer cannot list one, so none is ever given. Nobody signed in, so there is no ID token to give.

### The access token, and nothing more

- **`sub` is the person**, as the client knows them: their user identifier, or the pairwise identifier of the client's sector for a [pairwise client](../architecture/contexts/oauth.md#pairwise-subject-identifiers); **or the workload**, with `principal_kind` `service_account` or `agent`, as the token of a client that acts as a workload says. `client_id` is the client.
- **It says nothing a sign-in would say**: no `auth_time`, `acr`, `amr`, `org_id` or `groups`, and no claim of a claim mapper, since nobody signed in at Hodor. **Nothing of the assertion is copied into it.** No `act` either: the token is the subject's, issued to the client, and `act` stays what token exchange writes, an agent acting for a person.
- **It lives the client's access token lifetime**, 5 minutes unless the client's token policy says otherwise, an hour at most, which is no longer than the assertions it may come from, as RFC 7521 asks.
- **No refresh token, no ID token, no grant and no consent.** A client that needs a new token sends a new assertion. The issuer's authorization stands in for the person's consent: no consent is asked or recorded.
- **Its record in [the register](../architecture/contexts/oauth.md#the-register-of-access-tokens)** names the client, the subject as its principal and the issuer. It is in force while the person may sign in or the workload is active, asked each time as for a workload's token, and while the issuer is still named.

### Records and events

- **`oauth.jwt_bearer_token_issued`** records each token, with **the client as the actor**: the client, the issuer by identifier and by text, the assertion's `jti`, the person or the workload, with its kind, the scopes, the audiences, the token's `jti` and when it expires. The person or workload is a target of the record, so it is in the export of their data. This is "the actor recorded": the client asked, the issuer vouched, the subject is who the token is about.
- **`oauth.jwt_bearer_assertion_refused`**, with the client as the actor, records an assertion refused after its signature verified, the only refusals that say something true about the issuer: `replayed`, `subject_unknown` and `subject_inactive`. It carries the client, the issuer, the assertion's `jti`, the reason, and the person or workload when one was found; never `sub`, which may be an issuer's identifier of a person. Earlier refusals are logged only: anything before the signature could be written by anyone with a client.
- **`oauth.assertion_issuer_added`, `oauth.assertion_issuer_changed` and `oauth.assertion_issuer_removed`** record the administrator's changes.
- The events are recorded in the audit log, and offered to no webhook.

### Limits on requests

- **The token endpoint's limits apply**, counted per address, client and tenant before the assertion is read ([Decision 0105](0105-limits-on-requests.md)); no limited endpoint is added. A client must prove who it is before any assertion is read, so a stranger reaches nothing of this grant.
- **One fetch a minute per issuer** of its key set address, whatever the assertions name.
- **Bounded records**: an assertion of 16 kibibytes at most, a `jti` of 255 characters kept at most an hour and a minute, 20 issuers a tenant, 5 keys, 20 clients, 50 scopes and 100 bindings an issuer.

### Discovery and conformance

- Discovery adds `urn:ietf:params:oauth:grant-type:jwt-bearer` to `grant_types_supported` in every tenant ([RFC 8414, section 2](https://www.rfc-editor.org/rfc/rfc8414#section-2)).
- No plan of the OpenID conformance suite tests the grant, and no profile certifies it. Hodor's own tests, the cross-tenant suite extended to assertions, and the demonstration of Issue-198 stand in.

### Storage

- **Migration 0196**: `oauth.assertion_issuer`, the issuers; `oauth.assertion_issuer_client`, the clients each names, referencing both the issuer and the client within the tenant so that a row goes with either; `oauth.assertion_issuer_binding`, the bindings of a `workload_bindings` rule; and the column `assertion_issuer_id` of `oauth.access_token`, a reference within the tenant removed with its issuer, so that the issuer's tokens stop being in force when it is removed.
- **Migration 0197**: `oauth.jwt_bearer_assertion`, the register of `jti` seen, by tenant, issuer's text and `jti`, removed by the cleanup kind `jwt_bearer_assertions` once expired.

All are tenant tables under row-level security.

## Consequences

- A tenant lets a partner's token service, its own systems or a platform of continuous integration get access tokens for its people and workloads, without a browser, one assertion at a time.
- An issuer of assertions is as strong as an administrator's trust in its key: it can obtain, for any person of the tenant under `user_id`, tokens with the scopes it is allowed. The tenant bounds it by the clients, the scopes, the most lifetime and the rule, and removes it to stop its tokens at once. The security posture may later count the issuers whose rule is `user_id`.
- The register of access tokens holds tokens about a person that come from no grant: revoking a person's grants does not reach them, and the person's standing, asked each time, does. A suspended or removed person's tokens stop being in force at once.
- `ClientKeySets` keeps a third kind of owner, the issuers of assertions, within its bound of 10,000 kept sets a server.
- The administration interface, `hodor-cli` and the OpenAPI document gain the issuers of assertions; the console offers the grant on a client's form, and the issuers stay out of it, listed among the operations not in the console, until the console's pages of clients come.
- The cross-tenant suite of Issue-198 checks that an issuer of one tenant is unknown to another, that an assertion for one tenant is refused by another, and that one `jti` is remembered for each tenant apart.

## Alternatives considered

- **Leaving the client anonymous**, as RFC 7523 allows. A stolen assertion would then be enough to get a token, and the record could not say who asked. Every client that can be given the grant can prove who it is.
- **Mapping a person by an email address or a username**, as many issuers write `sub`, and as RFC 7523's example does with `mailto:`. An address passes from person to person, at the issuer or at Hodor; a tenant whose issuer knows only addresses links the issuer as an identity provider, or tells the issuer the user identifiers.
- **One rule that finds people and workloads alike by their identifier.** An issuer trusted for its jobs would then also speak for every person. Workloads are reached through bindings only, one subject each.
- **Several audiences in `aud`**, as RFC 7519 allows. An assertion made for several servers is a credential good at each; refused, as for JWT-SVIDs.
- **`jti` remembered per client**, as for a client's assertion. An issuer's assertion is not the client's: two clients the issuer lists could each use it once. It is remembered per issuer.
- **A refresh token**, so that the client asks the issuer less often. RFC 7521 advises against it, and it would let a token family outlive the issuer's trust; the access token lives as long as the client's policy says, and the next assertion gets the next one.
- **An ID token** for an assertion about a person. It would say someone signed in, which nobody did.
- **The issuers of software statements, used for both.** A statement says what a client may register as; an assertion speaks for people. Trusting an ecosystem's directory with the first is no reason to let it impersonate the tenant's people.
- **A limited endpoint per issuer.** The token endpoint already counts per client and address, and every client that can present an issuer's assertions is one the issuer lists. A bound per issuer can be added when a tenant needs it.
- **The Identity Assertion JWT Authorization Grant** of the OAuth working group, an assertion typed `oauth-id-jag+jwt` from a person's enterprise identity provider. It is still a draft; its claims fit this grant's rules, and it can be added as a profile of an issuer when a tenant needs it.
