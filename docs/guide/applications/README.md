# Applications

An application is a web site, a single-page application, a mobile application or a service that asks Hodor who someone is. Hodor is its OAuth 2.0 authorization server and its OpenID Provider: it signs people in for the application, gives the application tokens, and lets the application's own interfaces check those tokens. This guide is for the developer who connects an application and the administrator who registers it in a tenant.

![What applications do with Hodor: on the left, your applications (web applications, single-page applications, mobile applications and services); in the middle, Hodor at the tenant's address, the authorization server and OpenID Provider; on the right, your interfaces, the resource servers](../../images/diagrams/applications-context.svg)

1. Your applications ask Hodor: they send people to sign in, get tokens, and read who the person is.
2. Your applications call your own interfaces with the access tokens Hodor gave them.
3. Your interfaces check those tokens with the tenant's published keys, or ask Hodor whether a token is still good.

**Topics**

- [How applications work](how-it-works.md)
- [Concepts](concepts.md)
- [Getting started: register a web application and sign a person in](getting-started.md)
- [Register a client](register-a-client.md)
- [Rotate a client's secret](rotate-a-client-secret.md)
- [Security of applications](security.md)
- [Quotas and limits](quotas.md)
- [Troubleshooting](troubleshooting.md)

This guide has no monitoring page yet: the audit events of applications are listed in [security](security.md#logging-and-audit).

## Features of applications

**Sign-in with the authorization code grant and PKCE**
:   A person signs in on the tenant's hosted pages, and the application gets a code it redeems for tokens, protected by PKCE. [How applications work](how-it-works.md#signing-a-person-in)

**OpenID Connect**
:   The application gets an ID token that says who signed in, reads the person's claims at UserInfo, and finds every endpoint in the tenant's discovery document. [Tokens and their lifetimes](concepts.md#tokens-and-their-lifetimes)

**Refresh tokens that move at every use**
:   An application stays signed in with a refresh token that is replaced at every use; a token used twice ends its whole family. [Refresh tokens](how-it-works.md#keeping-a-person-signed-in)

**Tokens for services**
:   A service gets an access token for itself with the client credentials grant, with nobody signed in. [How a service calls another](how-it-works.md#a-service-calling-another-service)

**Consent**
:   People are asked before a third-party application gets access to their account, and what they agreed to is remembered until it expires or is withdrawn. [Applications](concepts.md#application)

**Many ways for a client to prove who it is**
:   A secret, a key that signs an assertion, a certificate in mutual TLS, or the identity a service mesh gives a workload. [Client authentication methods](concepts.md#client-authentication-methods)

**Revocation and introspection**
:   An application ends a token before it expires, and a resource server asks whether a token is still good. [Checking a token](how-it-works.md#a-service-calling-another-service)

**Three ways to register**
:   The administration console, the administration interface and `hodor-cli` register applications and clients, and a tenant may let clients register themselves. [Register a client](register-a-client.md)

**Encrypted answers and request objects**
:   A client that holds an encryption key may ask for its ID tokens, UserInfo answers, authorization answers and introspection answers encrypted to that key, and may encrypt its request objects to the tenant. [Encrypted answers](../../architecture/contexts/oauth.md#encrypted-answers)

## Common uses

- Sign people in to a web site that runs on a server and keeps a secret.
- Sign people in to a single-page application or a mobile application, which cannot keep a secret and uses PKCE alone.
- Let a service call another service's interface with a token of its own.
- Let your interface accept only tokens that were issued for it, with the scopes it defines.
- Give a partner's application access to some of a person's data, once the person agrees.

## What is not built yet

- Limits on the number of requests to the token, revocation and introspection endpoints, per client and per address, come with Issue-159 ([Milestone 20](../../product/epics.md#milestone-20-limits-origins-and-breached-passwords)).
- Calling the token endpoint and UserInfo from a browser on another origin comes with the origins of a client, Issue-160 ([Milestone 20](../../product/epics.md#milestone-20-limits-origins-and-breached-passwords)).
- Every setting of a client in the administration console comes with Issue-174 ([Milestone 23](../../product/epics.md#milestone-23-the-consoles-completed)); until then, some settings are made through the administration interface or `hodor-cli`.
- The device authorization grant, for devices without a browser, comes with Issue-195 ([Milestone 27](../../product/epics.md#milestone-27-devices-assertions-and-detailed-requests)).
- Removing a client: an administrator disables it; only a client that registered itself removes itself. Not scheduled.

## How to start

Read [how applications work](how-it-works.md), then follow [getting started](getting-started.md).

## Related

- [How Hodor works](../how-hodor-works.md)
- [The OAuth context](../../architecture/contexts/oauth.md), which specifies everything this guide describes
- [The administration interface: applications, clients and resource servers](../../api/admin-api.md#applications-clients-and-resource-servers)
