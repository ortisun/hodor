# How applications work

This page explains the two ways an application gets tokens from Hodor: a person signs in, with the authorization code grant, or a service asks for itself, with the client credentials grant. After it, you can tell what each request carries, what Hodor keeps, and how long each thing lasts. The words it uses are defined in [concepts](concepts.md).

## Signing a person in

![How an application signs a person in with an authorization code: the person in a browser, the application, Hodor at the tenant's address with its authorization endpoint, its hosted sign-in pages and its token endpoint, and the application's interface](../../images/diagrams/authorization-code-flow.svg)

1. The person opens the application in a browser.
2. The application sends the browser to the tenant's authorization endpoint, `https://<host>/tenants/<slug>/oauth2/authorize`, with its `client_id`, its redirect address, the scopes it asks for, a `state`, a `nonce` and a PKCE code challenge.
3. Hodor checks the request and, unless the browser already has a session that is enough, sends the person to the tenant's hosted sign-in pages. For a third-party application, the person is then asked whether they agree.
4. Hodor sends the browser back to the application's redirect address with an authorization code, the `state` and the tenant's issuer as `iss`.
5. The application sends the code, its PKCE code verifier and its own credentials to the token endpoint, `https://<host>/tenants/<slug>/oauth2/token`, and gets an access token, an ID token when it asked for the scope `openid`, and a refresh token when it is allowed one.
6. The application calls its interface with the access token.

What to know about these steps:

- **The redirect address is checked first.** Until Hodor knows the client and its redirect address, it never sends anything to the address the request names: an unknown client or an unregistered redirect address is answered with Hodor's own error page. Every other error goes back to the redirect address, with `error`, `error_description`, the `state` and `iss`.
- **The request waits ten minutes for the person.** While the person signs in or answers the consent page, Hodor keeps the request, bound to that browser by a cookie, for ten minutes.
- **The code lives 60 seconds and is redeemed once.** It must be redeemed by the client it was issued to, with the same redirect address and the verifier of its challenge. A second redemption, by anyone, ends everything issued from the first one.
- **The answer to a refused redemption is always `invalid_grant`.** The reason is in Hodor's logs, not in the answer.
- **The ID token says who signed in.** It names the person by `sub`, the session by `sid`, when they signed in by `auth_time`, and how by `amr` and `acr`. The person's email address, name and other claims are read at UserInfo, `https://<host>/tenants/<slug>/oauth2/userinfo`, with the access token.
- **Every endpoint is in the discovery document**, at `https://<host>/tenants/<slug>/.well-known/openid-configuration`, and every token is checked against the keys at `https://<host>/tenants/<slug>/oauth2/jwks`.

> [!NOTE]
> A tenant may also be answered on [a host of its own](../tenants/serve-a-tenant-on-its-own-host.md), such as `login.example.com`, where every address above is the same without `/tenants/<slug>` and the issuer is `https://login.example.com`. An application uses one issuer: what it is given at one address, codes, refresh tokens and sessions, is refused at the other.

The order of every check, each parameter a request may carry and each answer are in [the authorization endpoint](../../architecture/contexts/oauth.md#authorization-endpoint) and [the token endpoint](../../architecture/contexts/oauth.md#token-endpoint-and-client-authentication).

### Keeping a person signed in

An access token lives five minutes unless an administrator changes it. To go on without sending the person back to Hodor, an application allowed the `refresh_token` grant redeems its refresh token at the token endpoint, with `grant_type=refresh_token`, and gets a new access token and the next refresh token.

- **Every refresh token is used once.** Each use gives the next one, and the one before stops being the newest. A refresh token presented again after its next one was issued means it was copied: Hodor ends the whole family of refresh tokens and the grant, with every token issued from them. A retry within ten seconds by default, the same request from the same client, is answered again instead, so that a lost answer does not end a family.
- **Without the scope `offline_access`, refresh tokens last as long as the person's session.** When the session ends, so does the family. With `offline_access`, the family outlives the session, and a third-party application asks the person every time it asks for it.
- **A family ends** at its absolute lifetime, 30 days unless changed, after its idle time without use, 7 days unless changed, or when the person may no longer sign in.

How a family moves, and everything that ends it, are in [refresh tokens](../../architecture/contexts/oauth.md#refresh-tokens).

## A service calling another service

![How one service calls another with a token it gets for itself: the calling service, Hodor at the tenant's address with its token endpoint, its published key set and its introspection endpoint, and the resource server](../../images/diagrams/client-credentials-flow.svg)

1. The calling service sends its own credentials and the scopes it needs to the token endpoint, with `grant_type=client_credentials`, and gets an access token. Nobody signs in.
2. The calling service calls the resource server with the token, in the header `Authorization: Bearer <token>`.
3. The resource server checks the token itself, with the tenant's published key set: the signature, the issuer, the expiry, and that its own audience is in `aud`. It then reads the subject and the scopes.
4. Instead, or as well, a resource server that must know whether the token was revoked asks the introspection endpoint, `https://<host>/tenants/<slug>/oauth2/introspect`, with the credentials of a client of its own application.

What to know about these steps:

- **Only a confidential client gets a token for itself**, and only with the `client_credentials` grant. A public client is answered `unauthorized_client`.
- **The token's subject is the client.** Its `sub` and its `client_id` are both the calling client. A client bound to a service account or an agent gets a token whose `sub` is that workload, with `principal_kind`.
- **The scopes are those of resource servers.** A request without `scope` gets every scope the client may ask for that a resource server defines; the scopes of OpenID Connect may not be asked for, since nobody signed in. `resource` names one resource server, by its audience, when the client wants a token for that one alone.
- **There is no refresh token.** The service asks again when its token expires: it can always prove who it is.
- **A token checked by its signature alone stays good until it expires**, even if it was revoked. Introspection answers `{"active": false}` for a revoked token at once. Hodor's own default lifetime of five minutes keeps that window short.
- **Introspection tells a client only about tokens meant for it**: those issued to it, and those whose audience is its application's resource server. Every other token is answered as not active.

The rules are in [client credentials](../../architecture/contexts/oauth.md#client-credentials), [the register of access tokens](../../architecture/contexts/oauth.md#the-register-of-access-tokens) and [introspection](../../architecture/contexts/oauth.md#introspection).

## Related

- [Concepts](concepts.md)
- [Getting started](getting-started.md), which runs the first flow on your machine
- [The OAuth 2.0 authorization code sequence](../../protocols/sequences.md#2-oauth-20-authorization-code-with-pkce)
- [Decision 0004: token formats](../../decisions/0004-token-formats.md)
