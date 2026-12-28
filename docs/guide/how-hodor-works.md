# How Hodor works

This page explains, in one pass, the ideas every guide uses: tenants and their addresses, applications and clients, people and their accounts, sessions, tokens, keys and policies. After it, you can place any feature of Hodor among them. Each section ends with the page that specifies the subject in full.

![How Hodor's main concepts relate, all inside one tenant at https://<host>/tenants/<slug>: an application has clients and exposes a resource server; a person signs in and starts a session; a client asks for tokens, which the session lets it get and the signing keys sign; tokens are presented to the resource server; roles and policies decide for the resource server](../images/diagrams/hodor-concepts.svg)

Everything in the picture belongs to one tenant. Nothing of one tenant is anything in another: a client, a person, a session, a token and a key of one tenant are unknown to every other.

## Tenants and their addresses

A **tenant** is the boundary Hodor keeps things apart by. It has its own people, applications, settings, keys, audit log and sign-in pages. A company usually gives one tenant to each of its customers, products or environments.

A tenant is named by its **slug**, such as `acme`: 2 to 63 lowercase letters, digits and hyphens, chosen when the tenant is created and never changed. Every address of the tenant is built from it:

| Address | What is there |
|---|---|
| `https://<host>/tenants/<slug>` | The tenant's **issuer**: the name every token of the tenant carries, and the start of its OAuth and OpenID Connect endpoints |
| `https://<host>/tenants/<slug>/.well-known/openid-configuration` | The tenant's discovery document, which lists those endpoints |
| `https://<host>/tenants/<slug>/account` | The hosted pages where people register, sign in and manage their account |
| `https://<host>/tenants/<slug>/console` | The administration console |
| `https://<host>/tenants/<slug>/api/v1/administration` | The administration interface |

Since the slug is in every address, the tenant of a request is known before anything else is read. A token or a session cookie of one tenant presented at another tenant's address is refused.

See [the tenant context](../architecture/contexts/tenant.md) and [multi-tenancy](../architecture/multi-tenancy.md).

## Applications and clients

An **application** is something people recognize, such as a web site, a mobile application or a service, registered in a tenant by its administrator. It is **first party** when it belongs to whoever runs the tenant, and people are then not asked for consent; otherwise it is third party, and people are asked before it gets anything.

An application has one or more **clients**. A client is what talks to Hodor's endpoints: it has a `client_id`, and it proves who it is with a secret, a key or another credential, unless it is a public client that cannot keep one. One application can have a client for its web site and another for its mobile application.

An application may also expose one **resource server**: an interface of yours that accepts Hodor's access tokens, named by its audience, such as `https://api.example.com`, and defining the scopes a client may ask for.

See [the applications guide](applications/README.md) and [its concepts](applications/concepts.md).

## People and their accounts

A person's account in a tenant is a **user**. A user has an identifier that never changes, the email address, username or other identifiers they sign in with, their names and other standard claims, and the credentials they prove who they are with: a password, a passkey, an authenticator application, or an identity at another provider. A user belongs to exactly one tenant: the same person in two tenants is two users, with two passwords.

Users are also gathered in **groups**, and the people of a tenant's business customers in **organizations**. Programs have users of their own, **service accounts** and **agents**, which never share a person's credentials.

A person manages their own account on the hosted pages; an administrator manages users from the console or the administration interface.

See [the identity context](../architecture/contexts/identity.md) and [the credential context](../architecture/contexts/credential.md).

## Sessions

When a person signs in, Hodor starts a **session**: the browser's signed-in state in that tenant, kept in a cookie. A browser has one session per tenant. The session records when the person signed in, by which methods, and how strongly, single factor, multi-factor or phishing-resistant, so that an application that needs a stronger or a more recent sign-in can have the person prove more.

A session ends when the person signs out, when an administrator ends it, when it is unused for its idle timeout, 30 minutes by default, or at its absolute expiry, 12 hours by default. The tenant's session policy sets both. Hodor keeps only a hash of the session's secret.

While the session lasts, every application of the tenant that sends the person to Hodor gets an answer without the person signing in again: this is single sign-on.

See [the session context](../architecture/contexts/session.md).

## Tokens

A client gets **tokens** at the tenant's endpoints, for a person who signed in or for itself:

| Token | What it is for | How long it lives, unless an administrator changes it |
|---|---|---|
| Authorization code | Brought back by the browser and redeemed once for the tokens below | 60 seconds |
| Access token | Presented by the client to a resource server, which reads in it who the subject is, for which audience and with which scopes | 5 minutes, at most 1 hour |
| ID token | Tells the client who signed in, when and how | 5 minutes, at most 1 hour |
| Refresh token | Gets new access tokens without the person, and is replaced at every use | 30 days at most, 7 days unused |

Access tokens and ID tokens are JSON Web Tokens signed by the tenant, which anyone can check with the tenant's published keys. Codes and refresh tokens are random values, and Hodor keeps only their hashes.

The administration interface takes tokens of its own, made for administrators and programs that manage the tenant, not the tokens of the token endpoint.

See [how applications work](applications/how-it-works.md) and [token formats, Decision 0004](../decisions/0004-token-formats.md).

## Keys

Each tenant signs its tokens with **signing keys** of its own: access tokens with `ES256`, and a client's ID tokens with `ES256` unless an administrator chose `RS256`, `PS256` or `EdDSA` for that client. The tenant publishes the public part of each key at `https://<host>/tenants/<slug>/oauth2/jwks`, so that applications and resource servers can check every token it signs.

Keys **rotate** on their own: by default a key signs for 90 days, a new key is published a day before it starts signing, and an old key stays published for a day after it stops, so that no token is ever signed by a key a checker does not know. Keys are made and kept by a key provider: Hodor itself, or OpenBao when the operator chooses it, where the private part never leaves OpenBao.

Other keys of the tenant encrypt the secrets Hodor must read back, such as the client secrets of the identity providers it calls.

See [the keys context](../architecture/contexts/keys.md) and [secrets at rest](../security/secrets-at-rest.md).

## Policies

A tenant has two kinds of rules.

- **Settings**, which the tenant context calls its policies: how long passwords must be and whether one found in a breach list is refused, how long sessions last, how many failed attempts lock an address out, whether anyone may register, whether a second factor is required. Every tenant starts with defaults.
- **Authorization**: who may do what. Permissions name what can be done, such as `invoices:approve`, and roles gather permissions. Hodor's own administration is protected by built-in roles, such as `tenant_administrator`. A tenant defines roles for its own resource servers, gives them to people, groups and clients, and adds entries to access control lists for one resource at a time. An application asks the **Authorization API** whether someone may do something, and Hodor's native engine, or Open Policy Agent with policies written in Rego, answers.

See [the tenant's settings](../architecture/contexts/tenant.md#settings), [the authorization context](../architecture/contexts/authorization.md) and [authorization](../architecture/authorization.md).

## Related

- [What is Hodor](README.md)
- [The domain model](../architecture/domain-model.md#ubiquitous-language), which defines the same words for the people who build Hodor
- [The quick-start](../operations/quick-start.md), which shows a tenant, a person and a session on your machine
