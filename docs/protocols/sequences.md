# Protocol sequences and lifecycles

Each diagram names its participants in full. A participant named after a bounded context (authentication, session, OAuth) is that context's crate, running inside `hodor-server`.

## 1. Local authentication with conditional multi-factor authentication

### The identifier and the password

![The identifier and the password, message by message, between the browser and hosted pages, hodor-server, authentication, credential and PostgreSQL: the sign-in starts and its transaction is stored; the person sends the identifier, then the password; credential verifies the password; in the group "Failed", the failed attempt is recorded and the browser gets a generic error. The numbers are those of the list below](../images/diagrams/sequence-local-sign-in-password.svg)

1. The browser, on the hosted pages (`auth-ui`), starts the sign-in: `POST /interaction/login` with `return_to`.
2. `hodor-server` asks `authentication` to start an authentication: `StartAuthentication(tenant, flow, required_acr)`.
3. `authentication` inserts the authentication transaction, `AuthTransaction`, into PostgreSQL, with a time to live of 10 minutes.
4. `hodor-server` answers `200 {transaction_id, step: identifier}`.
5. The browser sends the identifier: `POST /interaction/{id}/steps/identifier {identifier}`. `authentication` applies the routing rules (home realm discovery).
6. `hodor-server` answers `200 {step: password}`.
7. The browser sends the password: `POST /interaction/{id}/steps/password {password}`. `authentication` checks the attempt guard for the account and the IP address: `AttemptGuard.check(account, ip)`.
8. `authentication` asks `credential` to verify the password, `VerifyPassword`, against the user's hash or a dummy hash.
9. `credential` answers verified or failed.
10. When it failed, `authentication` inserts a failed `LoginAttempt` into PostgreSQL, and may lock the account.
11. `hodor-server` answers `401` with a generic error, in the same time as any other answer.

When the password is verified, the sign-in goes on below.

### A second factor and the session

First, `authentication` evaluates the risk from the IP address, the device and the history: `RiskEvaluator(ip, device, history)`.

![A second factor and the session, message by message, between the browser and hosted pages, hodor-server, authentication, credential, session and PostgreSQL: in the group "Multi-factor authentication required by policy, risk or the requested level", the browser is asked for a second factor and credential verifies the TOTP code; then session starts and stores the session, authentication deletes its transaction and queues the event, and the browser is signed in with the cookie. The numbers are those of the list below](../images/diagrams/sequence-local-sign-in-session.svg)

1. When multi-factor authentication is required by policy, by the risk or by the requested `acr`, `hodor-server` answers `200 {step: mfa, options: [webauthn, totp]}`.
2. The browser sends the code: `POST /interaction/{id}/steps/totp {code}`.
3. `authentication` asks `credential` to verify it: `VerifyTotp`.
4. `authentication` asks `session` to start a session: `StartSession(user, acr, amr, device)`.
5. `session` inserts the single sign-on session, `SsoSession`, into PostgreSQL.
6. `authentication` deletes the `AuthTransaction` and adds the event `AuthenticationSucceeded` to the outbox.
7. `hodor-server` answers `200 {redirect: return_to}` and sets the cookie `__Host-hodor_sid`.

Notes:

- When the account does not exist, `credential` verifies against a fixed dummy hash so that timing does not reveal existence (Requirement-Authentication-03).
- `return_to` is an opaque, server-stored reference, never a URL taken from the request.
- The session identifier is rotated on every privilege change (login, step-up).

## 2. OAuth 2.0 Authorization Code with PKCE

### The authorization request

The client first makes a `code_verifier`, its `code_challenge = S256(verifier)`, and a `state`.

![The authorization request, message by message, between the client, the browser, hodor-server, oauth and session: the client makes the code verifier, its challenge and the state, and sends the browser to the authorization endpoint; oauth checks the request, where an invalid client or redirect address gets an error page and never a redirect, and gets the session; in the group "No session, or acr, max_age or prompt not satisfied", the browser goes to the sign-in page and sequence 1 runs; in the group "Consent missing for the requested scopes", the browser goes to the consent screen and grants the scopes; oauth then creates the grant and the authorization code. The numbers are those of the list below](../images/diagrams/sequence-authorization-code-request.svg)

1. The client redirects the browser to `/authorize`.
2. The browser sends `GET /t/acme/oauth2/authorize?response_type=code&client_id&redirect_uri&scope&state&code_challenge&code_challenge_method=S256`.
3. `hodor-server` hands the `AuthorizeRequest` to `oauth`, which validates the client, the exact `redirect_uri`, PKCE, the scopes and the resource. An invalid client or `redirect_uri` gets an error page, never a redirect.
4. `oauth` gets the session from `session`, by the cookie: `GetSession(cookie)`.
5. When there is no session, or `acr`, `max_age` or `prompt` is not satisfied, `hodor-server` answers `302` to `/account/sign-in?continue=authorization`, with the cookie of the pending request. [Sequence 1](#1-local-authentication-with-conditional-multi-factor-authentication) runs; its answer says continue, and the browser goes to `/oauth2/authorize/resume`.
6. When consent is missing for the requested scopes, `hodor-server` answers `302` to the consent screen.
7. The browser posts the scopes granted: `POST /interaction/{id}/consent {granted_scopes}`.

`oauth` then creates the `Grant` and the `AuthorizationCode`. Only the code's hash is stored, and the code lives 60 seconds.

### The authorization response

The code goes back to the client in one of three ways, chosen by `response_mode`.

![The authorization response, message by message, between the client, the browser, hodor-server, oauth and keys, in three groups: "response_mode=form_post", where the browser gets a page that posts the code, state and iss to the client; "response_mode=jwt, query.jwt, fragment.jwt or form_post.jwt", where keys signs the response, the browser carries it to the client, and the client checks the signature, iss, aud and exp before reading the code and the state; and "The query, by default", where a 302 carries the code, state and iss to the client. In every case the client then verifies the state and iss. The numbers are those of the list below](../images/diagrams/sequence-authorization-code-response.svg)

1. With `response_mode=form_post`, `hodor-server` answers `200` with a page of Hodor's that posts `code`, `state` and `iss` to `redirect_uri`.
2. The browser posts `code`, `state` and `iss` to the client's `redirect_uri`.
3. With `response_mode=jwt`, `query.jwt`, `fragment.jwt` or `form_post.jwt`, `oauth` has `keys` sign `iss`, `aud = client_id`, `exp` in 5 minutes, `code` and `state`, with the client's `authorization_signed_response_alg`.
4. `hodor-server` sends the browser to `redirect_uri` with `response=` the JWT, in the query, the fragment or a posted form.
5. The browser brings `response` to the client. The client checks the signature against the key set, `iss`, `aud` and `exp`, then reads `code` and `state`.
6. Otherwise, in the query by default, `hodor-server` answers `302 redirect_uri?code&state&iss`.
7. The browser brings `code`, `state` and `iss` to the client.

In every mode, the client then verifies `state` and `iss`.

### Redeeming the code

![Redeeming the code, message by message, between the client, hodor-server, oauth and keys: the client redeems the code; oauth authenticates the client, loads the code by its hash and checks the PKCE verifier, the client and the redirect address; in the group "The code was already used", oauth revokes the grant and every token derived from it and the client gets 400 invalid_grant; in the group "Valid", keys signs the access token, oauth creates the refresh token family, storing its hash only, and the client gets the tokens. The numbers are those of the list below](../images/diagrams/sequence-authorization-code-token.svg)

1. The client sends `POST /t/acme/oauth2/token` with `grant_type=authorization_code`, `code`, `code_verifier`, `redirect_uri` and its client authentication.
2. `hodor-server` hands the `TokenRequest` to `oauth`, which authenticates the client, loads the code by its hash, and checks that `S256(code_verifier)` equals `code_challenge` and that the client and `redirect_uri` match.
3. When the code was already used, `oauth` revokes the grant and every token derived from it, and `hodor-server` answers `400 invalid_grant`.
4. When it is valid, `oauth` has `keys` sign the access token's claims.
5. `oauth` creates the `RefreshTokenFamily` and stores its hash only, and `hodor-server` answers `200 {access_token, refresh_token, expires_in, token_type}`.

Security properties enforced here: PKCE S256 only (`plain` rejected), exact redirect URI comparison, `iss` in the authorization response (RFC 9207), single-use codes, and no code or token ever written to logs.

## 3. OpenID Provider

Built by Issue-59, without `sid`, which comes with logout (Issue-60). `acr_values` and `max_age` are met by a step-up, built by Issue-69 and drawn below. [The OAuth context](../architecture/contexts/oauth.md#openid-provider) holds the details.

### Sign-in

![Signing in with OpenID Connect, message by message, between the relying party, the browser, hodor-server, oauth and keys: the relying party reads the discovery document and the key set, and sends the browser to the authorization endpoint; sequence 2 runs, with the session checked against max_age and acr_values, and the browser gets the code; the relying party redeems it; oauth takes the user identifier as the subject, keys signs the ID token, and the relying party gets the ID, access and refresh tokens and validates the ID token. The numbers are those of the list below](../images/diagrams/sequence-openid-sign-in.svg)

1. The relying party reads `GET /t/acme/.well-known/openid-configuration`.
2. `hodor-server` answers with the metadata: the issuer, the endpoints, the supported algorithms, the scopes and the claims.
3. The relying party reads `GET /t/acme/oauth2/jwks`.
4. `hodor-server` answers with the JWKS: the active and the retiring keys.
5. The relying party redirects the browser to `/authorize` with `scope=openid profile email`, `nonce`, `acr_values` and `max_age`.
6. The browser sends `GET /authorize`. [Sequence 2](#2-oauth-20-authorization-code-with-pkce) runs, with the session's facts checked against `max_age` and `acr_values`.
7. `hodor-server` answers `302 redirect_uri?code&state&iss`.
8. The relying party sends `POST /token`. `oauth` takes the user identifier as the subject (public subjects).
9. `oauth` has `keys` sign the ID token: `{iss, sub, aud, exp, iat, auth_time, nonce, acr, amr, at_hash}`.
10. `hodor-server` answers `{id_token, access_token, refresh_token}`. The relying party validates the signature, `iss`, `aud`, `exp` and `nonce`.

### UserInfo

![Reading UserInfo, message by message, between the relying party, hodor-server, oauth, identity and keys: the relying party calls UserInfo with the bearer token; oauth reads the published keys from keys and the person from identity; the relying party gets the claims of the token's scopes. The numbers are those of the list below](../images/diagrams/sequence-openid-userinfo.svg)

1. The relying party sends `GET /t/acme/oauth2/userinfo` with the bearer token.
2. `oauth` reads the published keys from `keys`, to check the access token.
3. `oauth` reads the person from `identity`, for the claims of the token's scopes.
4. `hodor-server` answers with the claims for the token's scopes.

### Logout

![Logout, message by message, between the relying party, the browser, hodor-server and oauth: the relying party sends the browser to the logout endpoint; oauth validates the hint and the address; hodor-server revokes the single sign-on session and queues the back-channel logout; in the group "A client of the session has a frontchannel_logout_uri", hodor-server keeps the frames, sends the browser to the signed-out page, the browser loads each front-channel address in a hidden frame and finishes the logout; the browser goes to the post-logout address, and the worker posts the logout token to the relying party. The numbers are those of the list below](../images/diagrams/sequence-openid-logout.svg)

1. The relying party redirects the browser to `/logout?id_token_hint&post_logout_redirect_uri&state`.
2. The browser sends `GET /t/acme/oauth2/logout`.
3. `hodor-server` has `oauth` validate the hint and the registered `post_logout_redirect_uri`. `hodor-server` then revokes the `SsoSession` and queues the back-channel logout.
4. When a client of the session has a `frontchannel_logout_uri`, `hodor-server` keeps the frames, each with `iss` and the `sid` that client knows, and answers `302 /t/acme/account/signed-out?continue=logout`.
5. The browser loads `GET frontchannel_logout_uri?iss&sid` of the relying party in a hidden frame.
6. The browser sends `GET /t/acme/oauth2/logout/finish` once the frames have loaded, or after five seconds.
7. `hodor-server` answers `302 post_logout_redirect_uri?state`.
8. The worker sends `POST backchannel_logout_uri {logout_token}` to the relying party.

### Step-up

A person signed in with a password, and an application asking for a multi-factor level ([assurance and step-up](../architecture/contexts/oauth.md#assurance-and-step-up)):

![Asking for the second factor, message by message, between the browser, hodor-server, oauth and authentication: the browser asks for multi-factor; oauth checks the request; authentication gives the session's assurance and starts a step-up; in the group "The person has no second factor", authentication answers that the level cannot be reached and the browser gets an error; in the group "Otherwise", authentication waits for the security key, oauth keeps the request pending, and the browser goes to the sign-in page. The numbers are those of the list below](../images/diagrams/sequence-step-up-request.svg)

1. The browser sends `GET /t/acme/oauth2/authorize?acr_values=urn:hodor:acr:mfa`, with the session cookie.
2. `hodor-server` has `oauth` check the request; the level asked for is `multi_factor`.
3. `hodor-server` asks `authentication` for the assurance of the session's methods: single factor.
4. `hodor-server` asks `authentication` to start a step-up of the session, carrying `password` and demanding `multi_factor`.
5. When the person has no second factor, `authentication` answers that the level cannot be reached.
6. `hodor-server` answers `302 redirect_uri?error=unmet_authentication_requirements`.
7. Otherwise, `authentication` answers that the step-up waits for the `webauthn` step.
8. `hodor-server` has `oauth` keep the request pending.
9. `hodor-server` answers `302` to the sign-in page, with the sign-in and authorization cookies.

The person then answers with the security key:

![Completing the step-up, message by message, between the browser, hodor-server, oauth, authentication and session: the browser sends the security key's answer; authentication raises the session; the browser is told to continue and resumes the request; oauth issues a multi-factor code, and the browser gets it. The numbers are those of the list below](../images/diagrams/sequence-step-up-completion.svg)

1. The browser sends the security key's answer, through the interaction interface.
2. `authentication` raises the session in `session`: `webauthn` added, `multi_factor`, a new token.
3. `hodor-server` answers that the step-up is completed: continue to `/oauth2/authorize/resume`.
4. The browser sends `GET /oauth2/authorize/resume`.
5. `hodor-server` has `oauth` issue a code with the `acr` `urn:hodor:acr:mfa`.
6. `hodor-server` answers `302 redirect_uri?code&state&iss`.

## 4. Social login over OpenID Connect

### To the provider and back

![Going to the external identity provider and back, message by message, between the browser and hosted pages, hodor-server, authentication, federation and the external identity provider: the browser chooses the provider; federation creates the pending authorization, bound to the transaction; the browser goes to the provider and comes back to Hodor's callback; federation takes the pending authorization, exchanges the code for the ID and access tokens, reads the provider's JWKS, validates the ID token and applies the claim mapping. The numbers are those of the list below](../images/diagrams/sequence-social-sign-in-provider.svg)

1. The browser, on the hosted pages (`auth-ui`), chooses a provider: `POST /interaction/{id}/steps/idp {provider_id}`.
2. `authentication` asks `federation` to begin: `ExternalIdpAuthenticator.begin(transaction, provider)`. `federation` creates a `PendingAuthorization {state, nonce, code_verifier}`, bound to the transaction.
3. `hodor-server` answers `200` with `redirect`: the identity provider's authorization address, with `state`, `nonce` and `code_challenge`.
4. The browser sends `GET` to the provider's authorization endpoint.
5. The provider answers `302 /t/acme/federation/callback/{provider}?code&state`.
6. The browser sends `GET` to the callback.
7. `hodor-server` asks `federation` to handle it: `HandleCallback(code, state, browser cookie)`. `federation` loads the `PendingAuthorization` by `state`, checks that it belongs to this browser, and consumes it.
8. `federation` sends `POST` to the provider's token endpoint with `code`, `code_verifier` and its client authentication.
9. The provider answers `{id_token, access_token}`.
10. `federation` reads the provider's JWKS, cached, through the SSRF-safe client. `federation` validates the signature, `iss`, `aud`, `exp` and `nonce`, and applies the claim mapping to an `ExternalIdentity`.

### The user and the session

![Finding the user and starting the session, message by message, between the browser and hosted pages, hodor-server, authentication, federation, identity and session: federation asks identity for the user of the outside identity; in the group "Already linked", identity answers with the user and federation synchronizes the profile; in the group "Not linked, just-in-time allowed, no identifier collision", federation creates the user and links the identity; in the group "Not linked, an existing user holds the same email", federation answers that linking is required, and sequence 5 runs; then federation answers that the step is satisfied, authentication continues the flow with the provider's multi-factor authentication policy and starts a session, and the browser is sent back with the cookie. The numbers are those of the list below](../images/diagrams/sequence-social-sign-in-user.svg)

1. `federation` asks `identity` for the user of this external identity: `FindUserByExternalIdentity(provider, subject)`.
2. When it is already linked, `identity` answers with the user.
3. `federation` has `identity` synchronize the profile, as the provider's policy says.
4. When it is not linked, just-in-time creation is allowed and no identifier collides, `federation` has `identity` run `CreateUser` and `LinkExternalIdentity`.
5. When it is not linked and an existing user holds the same email, `federation` answers `authentication` with `LinkingRequired`, and [sequence 5](#5-identity-linking) runs.
6. `federation` answers `authentication` that the step is satisfied, with the user and `amr`. `authentication` continues the flow, with the multi-factor authentication policy for this provider.
7. `authentication` asks `session` to start a session: `StartSession`.
8. `hodor-server` answers `302` to `return_to` and sets the cookie.

Connector-specific handling stays inside the connector: Apple returns user data once in a form post, GitHub needs a separate call for verified emails, Microsoft's multi-tenant issuer is templated by `tid`. For generic OAuth 2.0 providers there is no ID Token; identity comes from the configured UserInfo endpoint and its `subject` field mapping.

## 5. Identity linking

Two entry points: a signed-in user links a new provider from the account console, or a social login collides with an existing account.

### Proving control of both identities

![The two ways a link starts, message by message, between the browser, hodor-server, federation, authentication and the external identity provider. In the group "A. Linking from the account console", the browser asks to link a provider, authentication requires a recent authentication, federation begins the link and creates the link request and a pending authorization, the browser goes to the provider and back to the callback, and federation validates the tokens; the proof is an active session and a fresh sign-in at the provider. In the group "B. Collision during social login", federation creates a pending link request, the browser is asked to sign in to the existing account, and the person authenticates as the existing user; the proof is the provider's sign-in in this transaction and a local authentication. The numbers are those of the list below](../images/diagrams/sequence-identity-linking-proof.svg)

A. Linking from the account console:

1. The browser sends `POST /account/identities/link {provider_id}`.
2. `hodor-server` has `authentication` require a recent authentication: a step-up when `auth_time` is old.
3. `hodor-server` asks `federation` to begin the link: `BeginLink(user, provider)`. `federation` creates a `LinkRequest` and a `PendingAuthorization` with `purpose = link` and the user.
4. The browser goes to the external identity provider to authorize.
5. The provider sends the browser back to the callback, with a code.
6. The browser sends `GET` to the callback. `federation` validates the tokens and obtains the provider and the subject. The proof of control of both identities is the active session and a fresh sign-in at the identity provider.

B. Collision during social login:

7. `federation` creates a `LinkRequest`: pending, with the external identity and the candidate user. `hodor-server` prompts the person to sign in to the existing account to link it.
8. The browser authenticates as the existing user, with a password, a passkey or another linked identity provider. The proof of control is the identity provider's sign-in in this transaction and a local authentication.

### Linking

![Linking the identity, message by message, between the browser, hodor-server, federation, identity and notification: federation asks identity whether the outside identity is linked to another user; in the group "Linked elsewhere", the browser gets 409; in the group "Free", identity links it and queues the event ExternalIdentityLinked, notification tells the user by email, and the browser gets linked. The numbers are those of the list below](../images/diagrams/sequence-identity-linking-link.svg)

1. `federation` asks `identity` whether the provider and subject are linked to another user.
2. When they are, `hodor-server` answers `409`: identity already linked.
3. When they are free, `federation` has `identity` run `LinkExternalIdentity(user, provider, subject, method)`, and `identity` adds the event `ExternalIdentityLinked` to the outbox.
4. `hodor-server` has `notification` tell the user through the primary verified email.
5. `hodor-server` answers linked.

Automatic linking (no local authentication) happens only when all of these hold: an administrator named the address's domain among the provider's automatic linking domains, and the tenant holds that domain verified; the provider vouches for the address, by `email_verified = true` or because it is set to trust email; the local address is verified; and the account holds no link of a provider not trusted for that domain. Otherwise path B applies. Matching on email alone is never enough. What is built, and how path B completes when the sign-in does, is in [linking at a sign-in](../architecture/contexts/federation.md#linking-at-a-sign-in) and [automatic linking](../architecture/contexts/federation.md#automatic-linking) ([Decision 0127](../decisions/0127-linking-with-proof-of-control.md)).

## 6. Token lifecycle

![The lifecycle of an authorization code and its tokens: an approved authorization issues the code; a token request with a valid PKCE redeems it, after 60 seconds it expires, and a second redemption attempt revokes the grant; a redeemed code gives an access token and refresh token generation 1, and the tokens are Active; each refresh rotates to generation n+1; presenting an old refresh token (reuse), the revocation endpoint, a revoked consent, a revoked session or a disabled user revokes the grant; reaching the refresh token's absolute lifetime expires them; Grant revoked and Expired end the lifecycle](../images/diagrams/token-lifecycle-states.svg)

| Artifact | Format | Storage | Default lifetime | Revocation |
|---|---|---|---|---|
| Authorization code | Opaque, 256-bit random | SHA-256 hash | 60 s, single use | Consumed on use |
| Access token | JWT (RFC 9068) signed by the tenant key | Not stored; its `jti` is recorded with its client, grant and family ([the register of access tokens](../architecture/contexts/oauth.md#the-register-of-access-tokens)) | 5 min | Short lifetime; the revocation endpoint revokes its record; introspection and UserInfo refuse it once its record, grant or family is revoked |
| Refresh token | Opaque, 256 bits: random for the first of a family, derived from the one before and the family's sealed secret after it | SHA-256 hash, family and generation | 30 days absolute, 7 days idle, from the client's token policy | Rotation; reuse revokes the family and its grant |
| ID token | JWT | Not stored | 5 min | Not revocable; it is a login assertion, not a credential |
| Pushed authorization requests `request_uri` | Opaque reference | Row with time to live | 60 s, single use | Consumed on use |
| Device code | Opaque + short user code | Hash | 10 min | Consumed or expired |

Rules:

- Sessions, access tokens and refresh tokens have independent lifetimes. A refresh token issued with `offline_access` survives session end; one without it is revoked with the session.
- Rotation tolerates one benign retry: the immediately previous generation, presented again by the same client for the same scopes within the retry window (10 seconds by default), returns the same successor, so a client that lost the response does not set off reuse detection. See [refresh tokens](../architecture/contexts/oauth.md#refresh-tokens).
- Sender-constrained tokens (DPoP, mTLS) carry `cnf`; bearer refresh tokens for public clients are always rotated.
- Signing keys rotate on a schedule. A key leaves the JWKS only after every token it signed has expired.

## 7. Session lifecycle

![The lifecycle of a session: a started authentication transaction is Authenticating; a completed flow creates the session, which is Active, and an expired or failed transaction ends it; activity keeps it Active (touch, throttled); a step-up rotates the identifier and raises the assurance level, and the session is Elevated until the elevation window ends; an idle or absolute timeout makes it Expired; a logout, an administrator's revocation, a global logout, a password change or a disabled account makes an Active or Elevated session Revoked; Expired and Revoked end the lifecycle](../images/diagrams/session-lifecycle-states.svg)

| Aspect | Rule |
|---|---|
| Cookie | Opaque 256-bit value, `Secure; HttpOnly; SameSite=Lax`; only its hash is stored. On a tenant's own domain: `__Host-hodor_sid` with `Path=/`. On the shared host: `__Secure-hodor_sid` with `Path=/t/{slug}` (the `__Host-` prefix requires `Path=/`) |
| Scope | One single sign-on session per browser per tenant. The lookup is tenant-scoped, so a cookie presented to another tenant is not found. Path scoping is not a browser security boundary: tenants on the shared host share an origin, see [multi-tenancy](../architecture/multi-tenancy.md#shared-host-caveat) |
| Idle timeout | Default 30 min; `last_activity` is written at most once a minute |
| Absolute timeout | Default 12 h; never extended |
| Client sessions | Created when a client first receives a code in this session; each has a `sid` used in ID Tokens and logout tokens |
| Revocation effects | `SessionRevoked` event → revoke grants bound to the session (except `offline_access`) → enqueue back-channel logout per client session |
| Password change | Revokes all other sessions of the user |
| Concurrent limit | Evaluated at creation: deny, or revoke the oldest |
| Trusted device | A separate long-lived cookie naming the browser's [device](../architecture/contexts/session.md#devices); trusted by its person after a sign-in of two factors, it lets the flow pass a step over when a condition says so; never a factor, and never in place of the first factor (Issue-192) |
