# Concepts of applications

This page defines the words of the applications guide: the application and its clients, what a client is registered with, and the tokens it gets. Each definition ends with where to do something with it and where it is specified in full.

![How the concepts of applications relate: an application has up to 20 clients and exposes at most one resource server; the resource server defines scopes; a client may ask for scopes, sends people back to redirect addresses, proves who it is with a secret, keys or another proof, and is allowed grant types; a grant type gives an access token, an ID token with openid, and may give a refresh token; the ID token carries claims](../../images/diagrams/applications-concepts.svg)

## Application

An application is what an administrator registers in a tenant for something people recognize: a web site, a mobile application, a service. Its name is shown to people, on the consent page among other places. An application is **first party** when it belongs to whoever runs the tenant: people signing in to it are not asked for consent. Otherwise it is **third party**, and a person is asked before its [clients](#client) get anything; what they agree to is remembered for 365 days unless an administrator changes it, and can be withdrawn by the person or an administrator.

An application is enabled or disabled: the clients of a disabled application get no tokens. A tenant has at most 100 applications.

See [register a client](register-a-client.md), [applications](../../architecture/contexts/oauth.md#applications) and [consent](../../architecture/contexts/oauth.md#consent).

## Client

A client is what talks to Hodor's endpoints on behalf of an [application](#application). Its identifier, made by Hodor, is the `client_id` it sends; it is not a secret. A client is registered with its [type](#client-types), how it [proves who it is](#client-authentication-methods), its [grant types](#grant-types), its [redirect addresses](#redirect-address), the [scopes](#scopes) it may ask for, and the lifetimes of its [tokens](#tokens-and-their-lifetimes). Every change to a client is checked against all its rules at once, and a change that breaks one changes nothing.

An application has at most 20 clients, for example one for its web site and one for its mobile application. A client is enabled or disabled; a disabled client gets no tokens.

See [register a client](register-a-client.md) and [clients](../../architecture/contexts/oauth.md#clients).

## Client types

A client is one of two types, chosen when it is made and never changed:

| Type | Runs | Proves who it is |
|---|---|---|
| `confidential` | Where it can keep a secret, such as a server | With a secret, a key or another credential |
| `public` | Where it cannot, such as a browser or a mobile application | It cannot: it sends its `client_id` alone, and always uses [PKCE](#pkce) |

Only a confidential client may get a token for itself with the client credentials grant, and only a confidential client may ask the introspection endpoint about a token.

See [what a client may be](../../architecture/contexts/oauth.md#what-a-client-may-be).

## Resource server

A resource server is an interface of yours that accepts Hodor's access tokens. It belongs to an [application](#application), which exposes at most one. It is named by its **audience**, an address such as `https://api.example.com` or `urn:example:invoices`, unique in the tenant and never changed, since tokens already issued name it. It defines the [scopes](#scopes) a client may ask for, each with a description that the consent page shows, at most 100.

An access token names the resource servers it is for in `aud`. A resource server refuses a token that does not name its own audience.

See [resource servers](../../architecture/contexts/oauth.md#resource-servers).

## Redirect address

A redirect address is where Hodor sends the person's browser back to, with the code or the error. A client with the authorization code grant has at least one and at most 10.

- **It is compared character for character.** The `redirect_uri` of a request must be exactly one of the client's addresses: no prefix, no pattern, not even another port.
- **It is HTTPS**, with a host and without a fragment. Plain HTTP is accepted only to a loopback address written as an address, `127.0.0.1` or `[::1]`, for an application on the person's own machine; the name `localhost` is refused.
- **A private-use scheme**, such as `com.example.app:/callback`, is accepted only for a [public client](#client-types).

Addresses where a person is sent after signing out are a list of their own, with the same rules.

See [redirect addresses](../../architecture/contexts/oauth.md#redirect-addresses).

## Allowed origin

An allowed origin is a site a program running in a browser calls Hodor from: a scheme, a host and a port, such as `https://billing.example.com`, with no path. A client lists at most 10. The token endpoint, the revocation endpoint and UserInfo let a page read their answers only when it runs on an origin a client of the tenant listed; discovery and the key set may be read from any origin.

See [calls from a browser on another origin](../../architecture/contexts/oauth.md#calls-from-a-browser-on-another-origin).

## Scopes

A scope names what a client asks for. A client may ask only for the scopes it is registered with, at most 50. These are the scopes it may be registered with:

| Scopes | Defined by | What they ask for |
|---|---|---|
| `openid`, `profile`, `email`, `address`, `phone` | OpenID Connect | `openid` asks for an ID token; the others for the person's [claims](#claims) of that name |
| `offline_access` | OpenID Connect | A refresh token that outlives the person's session |
| `groups` | Hodor | The identifiers of the person's groups |
| Your own, such as `invoices:read` | A [resource server](#resource-server) of the tenant | Access to that interface |

The access token carries the scopes that were granted, in `scope`. A resource server decides what each of its scopes opens.

See [scopes a client may ask for](../../architecture/contexts/oauth.md#scopes-a-client-may-ask-for).

## Claims

A claim is one piece of information in a token or in the answer of UserInfo, such as `sub`, the person's identifier as the client knows them, or `email`. Every ID token carries claims about the sign-in, among them `iss`, `sub`, `aud`, `auth_time` and `sid`, and `acr` and `amr` when they apply. The person's own claims, their name, email address, postal address and telephone number, come from UserInfo, each only with the [scope](#scopes) that covers it.

A client may also ask for single claims with the `claims` parameter, and an administrator may add claims to a client's tokens with a claim mapper.

See [the ID token](../../architecture/contexts/oauth.md#the-id-token), [UserInfo](../../architecture/contexts/oauth.md#userinfo) and [claim mappers](../../architecture/contexts/oauth.md#claim-mappers).

## Grant types

A grant type is a way of getting tokens. A client is allowed one or more:

| Grant type | Who gets a token | For |
|---|---|---|
| `authorization_code` | A client, for a person who signed in | Web, single-page and mobile applications ([signing a person in](how-it-works.md#signing-a-person-in)) |
| `refresh_token` | A client, again for the same person | Staying signed in. Only beside `authorization_code`, backchannel authentication or the device authorization grant |
| `client_credentials` | A confidential client, for itself | Services ([a service calling another](how-it-works.md#a-service-calling-another-service)) |
| `urn:ietf:params:oauth:grant-type:token-exchange` | An agent's client, on behalf of a person | An agent that acts for a person ([token exchange](../../architecture/contexts/oauth.md#token-exchange)) |
| `urn:openid:params:grant-type:ciba` | A confidential client, for a person who approves on a device of theirs | A client with no browser, such as a call centre ([backchannel authentication](../../architecture/contexts/oauth.md#client-initiated-backchannel-authentication)). The request and its polling are built; the person's approval comes with Issue-155 ([Milestone 19](../../product/epics.md#milestone-19-client-initiated-backchannel-authentication)) |
| `urn:ietf:params:oauth:grant-type:device_code` | A public or confidential client, for a person who types a code shown on the device | A television or a command-line tool without a browser or a keyboard ([sign a person in on a device](sign-in-on-a-device.md)) |
| `urn:ietf:params:oauth:grant-type:jwt-bearer` | A confidential client, for the person or workload an assertion of a trusted issuer names | A partner's token service, a tenant's own system or a job of continuous integration that vouches for someone without a browser ([trade an assertion for an access token](trade-an-assertion-for-a-token.md)). Specified for Issue-196, not built yet |

When Hodor issues tokens for a person, it records a **grant**: that this person let this client act for them, with these scopes. Revoking a grant ends every token issued from it.

See [what a client may be](../../architecture/contexts/oauth.md#what-a-client-may-be).

## Tokens and their lifetimes

| Token | What it is | Lifetime, unless an administrator changes it | Can be changed to |
|---|---|---|---|
| Authorization code | 32 random bytes, redeemed once | 60 seconds | Not changed |
| Access token | A JSON Web Token signed by the tenant, presented to resource servers | 5 minutes | 1 minute to 1 hour |
| ID token | A JSON Web Token signed by the tenant, for the client alone | 5 minutes | 1 minute to 1 hour |
| Refresh token | 32 random bytes, replaced at every use | 30 days at most, and 7 days unused | 1 hour to 365 days at most, and 1 hour to that unused |

Hodor keeps only the hash of a code and of a refresh token, never the value. An access token can be revoked before it expires; Hodor then refuses it at introspection and UserInfo, and a resource server that checks tokens by their signature alone accepts it until it expires. The lifetimes are set for each client, as its `token_policy`, through the administration interface; the console shows them.

See [token policy](../../architecture/contexts/oauth.md#token-policy) and [the access token](../../architecture/contexts/oauth.md#the-access-token).

## PKCE

PKCE, Proof Key for Code Exchange, binds an authorization code to the client that asked for it. The client makes a random **code verifier**, and sends its SHA-256 hash, the **code challenge**, with the authorization request, with `code_challenge_method=S256`. To redeem the code, it sends the verifier. Someone who intercepts the code cannot redeem it without the verifier.

PKCE is always required of a public client, and of a confidential client unless an administrator turns it off for that client. Hodor accepts `S256` only: `plain` is refused.

See [getting started](getting-started.md#step-3-send-the-person-to-sign-in), which makes a verifier and a challenge, and [checking the request](../../architecture/contexts/oauth.md#checking-the-request).

## Client authentication methods

A confidential client proves who it is at the token endpoint, and at the pushed request, revocation and introspection endpoints, in exactly the one way it is registered with:

| Method | The client sends |
|---|---|
| `client_secret_basic` | Its `client_id` and secret in the `Authorization: Basic` header. The default for a confidential client |
| `client_secret_post` | Its `client_id` and secret in the form |
| `private_key_jwt` | An assertion it signed with its own private key; Hodor keeps the public key, or reads it at the client's own address |
| `tls_client_auth`, `self_signed_tls_client_auth` | Its certificate, in mutual TLS through the proxy in front of Hodor. A client of `tls_client_auth` may keep keys too, which check only the request objects it signs and never prove who it is ([Decision 0103](../../decisions/0103-what-the-fapi-plans-asked-of-hodor.md)) |
| `spiffe_jwt`, `spiffe_x509`, `linkerd_identity` | The identity its service mesh or SPIRE gives a workload |
| `none` | Its `client_id` alone. The only method of a public client |

A **secret** is made by Hodor, starts with `hodor_cs_`, is shown once and kept only as a hash. It expires after 365 days unless an administrator chooses otherwise. See [rotate a client's secret](rotate-a-client-secret.md).

See [how a client proves who it is](../../architecture/contexts/oauth.md#how-a-client-proves-who-it-is).

## Related

- [How applications work](how-it-works.md)
- [The domain model](../../architecture/domain-model.md#ubiquitous-language)
