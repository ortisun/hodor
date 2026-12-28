# Applications

An application is a website, browser application, mobile application, service or device that uses Hodor. Hodor acts as its OAuth 2.0 authorization server and OpenID Provider. The application redirects people to Hodor for sign-in, obtains tokens, and presents access tokens to its own resource servers.

This guide is for developers who integrate an application and tenant administrators who register it.

![Applications send people to Hodor, receive tokens, and present access tokens to their resource servers](../../images/diagrams/applications-context.svg)

## Choose the right workflow

| You are building | Client type | Start with |
|---|---|---|
| Server-rendered web application | Confidential | Authorization code, PKCE and a client credential |
| Single-page application | Public | Authorization code and PKCE, with exact allowed origins |
| Native or mobile application | Public | Authorization code and PKCE, with an application redirect URI |
| Service-to-service caller | Confidential | Client credentials and a resource audience |
| Television, terminal or constrained device | Public or confidential | Device authorization |
| Broker or automation platform | Confidential | Token exchange with a trusted assertion issuer |

Read [concepts](concepts.md) when you need help choosing client type, grant, authentication method, redirect address or scope.

## First integration

1. [Register the application and complete a web sign-in](getting-started.md).
2. Publish or identify the resource server audience and scopes that the access token is for.
3. Configure the client with exact redirect addresses, grants, scopes and authentication method.
4. At every resource server, validate the token signature, issuer, audience, expiry and required scopes.
5. Test sign-in, refresh, revocation, logout and error paths before production.

The tenant's discovery document is at `https://<host>/tenants/<slug>/.well-known/openid-configuration`. Use it to discover endpoints and supported capabilities instead of constructing endpoint paths in application code.

## Task guides

- [How applications work](how-it-works.md)
- [Concepts of applications](concepts.md)
- [Getting started with a web application](getting-started.md)
- [Register a client](register-a-client.md)
- [Configure a client](configure-a-client.md)
- [Rotate a client's secret](rotate-a-client-secret.md)
- [Add claims to a client's tokens](add-claims-to-tokens.md)
- [Sign in on a device without a keyboard](sign-in-on-a-device.md)
- [Trade an assertion for an access token](trade-an-assertion-for-a-token.md)
- [Ask for exactly what an application needs](ask-for-authorization-details.md)
- [Let clients register themselves](let-clients-register-themselves.md)
- [Set the tenant's OAuth settings](set-the-oauth-settings.md)
- [Trust authorities for client certificates](trust-authorities-for-client-certificates.md)
- [Security of applications](security.md)
- [Quotas and limits](quotas.md)
- [Troubleshooting](troubleshooting.md)

## Features of applications

**Standards-based sign-in**
:   Authorization code with PKCE signs a person in. OpenID Connect provides an ID token, UserInfo, discovery and logout.

**Short-lived access and ID tokens**
:   The tenant signs JSON Web Tokens with its current keys. Resource servers verify them locally with the published key set.

**Rotating refresh tokens**
:   Every refresh replaces the token. Reuse ends the family, which limits the value of a stolen token.

**Workload tokens**
:   A confidential client can obtain an access token through client credentials. Hodor supports secrets, signed assertions, mutual TLS and forwarded workload identities as configured for the client.

**Resource-specific authorization**
:   A client names the intended resource. The resulting access token carries the audience and granted scopes for that resource server.

**Fine-grained requests**
:   Rich authorization requests describe a particular payment, file or tool in `authorization_details`. A registered type validates the detail before it reaches consent or a token.

**Token exchange**
:   A tenant can trust assertions from an external issuer and exchange a valid assertion for an access token under an explicit subject rule.

**Browser clients**
:   A client lists exact allowed origins before browser code can call the token, revocation or UserInfo endpoints.

**Client lifecycle controls**
:   Administrators can disable clients, rotate secrets with an overlap, manage keys and claim mappers, and constrain grants, scopes, redirect addresses and token lifetimes.

## Production checklist

- Register every redirect address exactly. Avoid broad patterns and development addresses in production.
- Use PKCE for every authorization code flow.
- Store confidential client credentials in a secret manager and rotate them with a bounded overlap.
- Keep access tokens out of URLs, logs and browser storage that application scripts can read.
- Check the `iss` and `aud` claims before accepting a token. A valid signature alone does not establish that the token belongs to your API.
- Cache the published key set with a refresh strategy that handles key rotation and an unknown `kid`.
- Use `state` to bind an authorization response to the browser request and `nonce` to bind an ID token to the sign-in.
- Handle OAuth errors explicitly and preserve no sensitive response in logs.

See [security of applications](security.md) for the complete threat-oriented guidance.

## What is not built yet

An administrator disables a client when it must stop. Deletion by an administrator is not implemented. A dynamically registered client may remove itself through its registration access token.

## Related

- [How Hodor works](../how-hodor-works.md)
- [Authorization](../authorization/README.md)
- [OAuth architecture](../../architecture/contexts/oauth.md)
- [Applications, clients and resource servers in the administration interface](../../api/admin-api.md#applications-clients-and-resource-servers)
