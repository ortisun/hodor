# The federation context

The federation context lets a person sign in to a tenant with an identity they already have somewhere else. It knows two things: the **identity providers** a tenant trusts, and which **external identity** belongs to which user.

It is built in steps ([Milestone 2](../../product/epics.md#milestone-2-signing-in-with-external-identities)). This page describes what exists and is extended with every issue; the last section says what does not exist yet.

## Words

| Word | Meaning |
|---|---|
| Identity provider | Something outside Hodor that knows people and can vouch for them: an OpenID Connect provider such as a social login, a directory or a SAML identity provider |
| External identity | One person as one identity provider knows them: the provider and the provider's own, unchanging identifier for the person, its **subject** |
| Link | The record that an external identity belongs to a user of the tenant |
| Routing rule | A tenant's rule that chooses, for some sign-ins, which providers the sign-in page offers and whether Hodor's own ways are allowed. See [routing](#routing-and-home-realm-discovery) |
| Route | What the rules decide for one sign-in: the providers to offer, and whether Hodor's own ways are allowed |
| Hodor's own ways | Every way in that Hodor itself proves: a password, a passkey, and a code or a link by email. Not a provider |
| Home realm discovery | Finding a person's own provider from the domain of the address they type |
| Precedence | Which of the provider and the person wins a field of the person, at the sign-ins after the first: `provider`, `person` or `once`. See [keeping a person up to date](#keeping-a-person-up-to-date) |
| Group mapping | A provider's rule that a person whose claim holds an exact value is a member of a group of the tenant. See [groups from a provider](#groups-from-a-provider) |
| Disable policy | What happens to the people linked to a provider when it is disabled: `keep`, `end_sessions` or `unlink`. See [disabling a provider](#disabling-a-provider) |

## Identity providers

A tenant has its own identity providers. Nothing about a provider is shared between tenants: two tenants that both use the same social login each configure it, each with their own client registered there.

| Part | Rules |
|---|---|
| Identifier | Generated; never changes |
| Alias | The name of the provider in addresses, such as `google`. 2 to 32 lowercase letters, digits and hyphens, starting with a letter or digit. Unique in the tenant. **Never changes**: it is part of the address registered at the provider, where answers are sent back |
| Kind | `openid_connect`, `github`, `apple`, `microsoft`, `facebook`, `linkedin`, `ldap` or `saml`. Never changes |
| Display name | What a person reads on the sign-in page, such as "Google". 1 to 64 characters |
| Issuer | The address that identifies the provider, such as `https://accounts.google.com`. HTTPS, no query and no fragment, at most 512 characters. Plain HTTP is accepted only for a host and port on the installation's list of [development hosts](../../security/outbound-http.md#the-exception-for-development), which is empty anywhere real. Compared exactly, character by character, with what the provider says about itself. For `github`, `apple`, `microsoft`, `facebook` and `linkedin` it may be left out, and is then GitHub's, Apple's, Microsoft's `organizations`, Facebook's or LinkedIn's |
| Client identifier | Who Hodor is to the provider. 1 to 255 characters |
| Client secret | What Hodor proves that with. [Kept encrypted](../../security/secrets-at-rest.md), for the purpose `federation.client_secret`. Written, never read back: no operation, interface or event returns it. For Apple it is Apple's private key, which is [handed to the key provider](#apples-private-key) instead and kept nowhere as it was given |
| Scopes | What Hodor asks the provider for. At most 16. For `openid_connect`, `microsoft` and `linkedin`: always includes `openid`; `openid email profile` unless said otherwise. For `github`: `read:user user:email` unless said otherwise. For `apple`: only `name` and `email`, each at most once, possibly neither; `name email` unless said otherwise. For `facebook`: `public_profile email` unless said otherwise |
| Creates users | Whether a person nobody knows yet is created on their first sign-in through this provider. Yes unless said otherwise. Never for `facebook`, which [vouches for no address](#what-hodor-takes-from-facebook) |
| Trusts email | Whether every email address this provider gives is taken as vouched for, even when the provider does not say so. No unless said otherwise. Never for `facebook` and `linkedin`, where anybody registers any address. See [below](#when-a-provider-does-not-say-whether-it-vouches) |
| Automatic linking domains | The domains for which this provider links an identity to an existing account by itself, without asking the person to prove it. At most 20 domain names, each once, written as [the names of verified domains](tenant.md#names-of-domains) are. None unless said. Refused for a Microsoft provider that lets in any organization, and for `facebook` and `linkedin`, where anybody registers any address. See [automatic linking](#automatic-linking) |
| Custom attributes | Which claim or attribute of the provider gives which of the tenant's [custom attributes](identity.md#custom-attributes) to a person. None unless said. See [custom attributes from a provider](#custom-attributes-from-a-provider) |
| Precedence | For each field of a person the provider gives, whether a later sign-in brings it up to date: `provider`, `person` or `once`. `once` for every field unless said. See [keeping a person up to date](#keeping-a-person-up-to-date) |
| Group mappings | Which exact value of which claim makes a person a member of which group of the tenant. At most 50. None unless said. See [groups from a provider](#groups-from-a-provider) |
| Disable policy | `on_disable`: what happens to the people linked to the provider when it is disabled, `keep`, `end_sessions` or `unlink`. `keep` unless said. See [disabling a provider](#disabling-a-provider) |
| Status | Enabled or disabled. A disabled provider is not offered and signs nobody in; what happens to its people is its disable policy's |
| Run of a policy | While a disable policy is being applied: the policy, when it started, and how many people it has reached. None otherwise. Read only |

A tenant has at most 20 identity providers.

The issuer, the client identifier and the scopes are not secret, and an administrator reads them back. They are still not shown to people signing in.

### Why the alias never changes

Every provider gets its own address for answers, built from its alias. An answer that arrives at the address of one provider is only ever checked against that provider. If two providers shared an address, an answer made for one could be presented as coming from the other. A changed alias would also silently break the registration at the provider.

### Operations on providers

| Operation | What it does |
|---|---|
| Create | Adds a provider, enabled. The secret is sealed before anything is stored |
| Change | Changes the display name, the issuer, the client identifier, the scopes, whether users are created, whether it trusts email, its automatic linking domains, the custom attributes, the precedence, the group mappings, the disable policy, and the settings of its kind. Not the alias, not the kind, and not Apple's key identifier, which changes with its key. Group mappings are changed only by a caller who may also change groups (`groups:write`) |
| Change the secret | Replaces the client secret. For Apple, replaces its key and the key's identifier together |
| Disable | Disables it, with a policy for this time, its disable policy unless another is given, as [disabling a provider](#disabling-a-provider) says |
| Enable | Enables it, and stops a run of a policy in progress |
| Get, find by alias, list | Read providers, without their secrets |
| Find | A page of [the list](../../api/admin-conventions.md#lists) `PROVIDERS`, read with a `ListQuery`: its filters, its search and its order, without their secrets |

A change is refused if the provider was changed by someone else in the meantime (`federation.provider_modified_concurrently`).

There is no operation that deletes a provider. Deleting one would delete the only record of how its users were let in; disabling it is what stops it.

### Disabling a provider

Disabling a provider stops every new sign-in through it at once. What happens to the people already linked to it is its **disable policy**, `on_disable`, or the policy given to the disable operation for this time (Requirement-Federation-09, Issue-184, [Decision 0130](../../decisions/0130-providers-lifecycle-and-what-they-say.md)):

| Policy | Sessions and grants of its people | Its links | The groups it gave |
|---|---|---|---|
| `keep`, unless said otherwise | Kept | Kept | Kept |
| `end_sessions` | Every session of each person linked to it ends, and every grant is revoked, with the refresh token families and the access tokens issued from them, with the reason `provider_disabled` | Kept: enabled again, it signs them in again | Kept |
| `unlink` | As `end_sessions` | Removed | [Taken away](#what-takes-a-mapped-group-away) |

**"Its people" are the people linked to it, and every session of each one ends**, however it was proved. A session records that a provider proved it, `external`, and not which; a session started with a password can have been raised through the provider and used since. A person linked to the provider who also has a password signs in again with it; under `unlink`, a person who had no other way in keeps the account, and sets a password through recovery when the tenant offers it, or is given one by an administrator.

![Applying a provider's disable policy, between an administrator, Hodor's server and worker, and the tenant's provider, links, sessions and audit log: the administrator disables the provider with a policy; the server stores the status and the run of the policy; the worker finds the run, takes the next people linked to the provider, ends their sessions and grants, and records the end of the run](../../images/diagrams/federation-disable-policy.svg)

1. An administrator disables the provider, `POST /identity-providers/{provider_id}:disable`, with `{ "policy": "end_sessions" }`, or with no body for the provider's own disable policy.
2. In one unit of work the server sets the provider disabled, records on it the **run** of its policy, `end_sessions` or `unlink` with no person done yet, and records `federation.provider_disabled` with the policy. Nobody signs in through it from then on. Under `keep` there is no run.
3. `hodor-worker`'s job `provider_policies`, every ten seconds, finds the providers with a run through its connection as a member of `hodor_platform`, and works in each tenant as the application role, as the [cleanup jobs](../multi-tenancy.md#cross-tenant-operations) do. A run is taken with `FOR UPDATE SKIP LOCKED`, so two workers never apply the same batch.
4. It takes the next 100 people linked to the provider, by their identifier, after the last one done.
5. In one unit of work it ends their sessions and revokes their grants, through the port `PersonSessions`, with the reason `provider_disabled`; under `unlink` it also removes their links to the provider, each recorded as `federation.identity_unlinked` with `through` `provider_disabled` and `proof` `administrator`, and takes away the groups the provider gave them; then it moves the run past them.
6. When no person is left, the run is removed and `federation.provider_policy_applied` records the policy and how many people it reached.

| Rule | Why |
|---|---|
| The run is kept on the provider and moved in the unit of work of each batch | A worker stopped halfway leaves the run where its last batch put it; nobody's sessions are ended twice by one run |
| Not an outbox handler | An outbox handler handles one event in one unit of work, and a provider's people are unbounded |
| Enabling the provider stops a run, and `federation.provider_policy_applied` records how far it went, with `complete` `false` | What was ended stays ended and what was unlinked stays unlinked; the people not reached keep their sessions |
| Disabling a disabled provider again with `end_sessions` or `unlink` starts that run, replacing one in progress from its first person; with `keep`, or the policy of a run in progress, it changes nothing | An administrator who disabled with `keep` and learns the provider was compromised ends its people's sessions without enabling it first |
| The applications of each ended session are told, by [back-channel logout](oauth.md#back-channel-logout), as for any session that ends | An application that keeps its own session hears that Hodor's ended |

Until the worker reaches a person, they keep their sessions: ten seconds at most for the run to start, then 100 people a batch.

## Links

A link says that one external identity belongs to one user.

| Part | Rules |
|---|---|
| Identifier | Generated when the link is made; never changes. What the account pages name a link by, so that the subject never leaves the server |
| Provider | The identity provider, by its identifier |
| Subject | The provider's own identifier for the person. 1 to 255 characters, compared exactly: no trimming, no change of case |
| User | The user of this tenant it belongs to |
| Linked at, last used at | When the link was made, and when it last signed the user in |

- **An external identity belongs to at most one user.** The pair of provider and subject is unique in the tenant.
- **A user may have several external identities**, at the same provider or at different ones.
- **A link is found by provider and subject, and by nothing else.** Never by an email address, a name or anything else the provider says about the person. An email address can be given to somebody else at the provider; the subject cannot (Threat-Federation-11).

### Operations on links

| Operation | What it does |
|---|---|
| Find the user | Answers whose a provider's subject is, if anyone's |
| Link | Records that an external identity belongs to a user, with how it was proved. Refused if it already belongs to anyone (`federation.identity_already_linked`), the same user included |
| Mark as used | Records that the link just signed its user in |
| List | The external identities of a user, oldest first |
| Unlink one's own | For the person: removes their link by its identifier, unless it is their last way in, as [the next section](#linking-from-the-account-page) says. A link of someone else, or none, is `federation.link_not_found`. The groups the provider gave the person are [taken away](#what-takes-a-mapped-group-away) in the same unit of work. With the `unlink` policy of [disabling a provider](#disabling-a-provider) and [erasing the person](identity.md#erasure), the only ways a link is removed |

The federation context does not check that the user exists: users belong to the identity context, and whoever asks for a link has just read or created the user in the same unit of work.

### Linking from the account page

A person who is signed in links an identity of a provider to their account, on [the linked identities page](../hosted-pages.md#a-persons-linked-identities) of the account pages, after proving both: the account, by a recent sign-in, and the external identity, at the provider (Issue-176, [Decision 0119](../../decisions/0119-the-account-pages-completed.md)). Linking at a sign-in, when an identity arrives whose address an account of the tenant has, is [the section after it](#linking-at-a-sign-in).

![Linking an identity from the account page, between the person's browser, Hodor and the identity provider: the browser, signed in within five minutes, asks to link a provider; Hodor keeps a pending authorization for the session and the person, with a state that starts with link-, and answers the address at the provider; the browser goes there and the person signs in; the provider sends the browser back to Hodor's callback page with a code and the state; the page sees a link by the state and finishes it with the session's token; Hodor takes the pending authorization, once, checks the provider's answer as for a sign-in, finds the identity by its provider and subject, and links it to the person of the session; Hodor answers linked, or why not](../../images/diagrams/federation-linking.svg)

1. The browser asks to link a provider, `POST /interaction/links/{alias}`, with the session cookie and its CSRF token. The session must have proved who the person is at most five minutes before, as a change of factors asks ([proving oneself again](authentication.md#proving-oneself-again)).
2. Hodor keeps a [pending authorization](#the-pending-authorization) for the link: as for a sign-in, but belonging to the session instead of a sign-in in progress, and naming the person of the session. Its state starts with `link-`. A link begun again in the same session replaces it. Hodor answers the address at the provider.
3. The browser goes to the provider, where the person signs in.
4. The provider sends the browser back to `/account/providers/{alias}/callback`, the provider's one callback page, with the code and the state; a SAML identity provider posts its response to the assertion consumer, and Apple its answer to the form post address, which keep the answer on the pending authorization its state names and send the browser to the same page with the state and a receipt.
5. The page sees by the state that this answer is a link's, and presents it to `POST /interaction/links/{alias}/callback`, with the session cookie and its CSRF token.
6. Hodor takes the pending authorization of the session away before anything is checked, and checks the provider's answer [as it checks a sign-in's](#finishing): unexpired, the state, the provider, and the provider's own checks of the code, the ID token and its nonce, or the receipt and the kept answer of a SAML response or of Apple. It must also name the person of the session.
7. The external identity is found by its provider and subject, and by nothing else. One that belongs to anyone, this person included, is refused with `federation.identity_already_linked`. Otherwise it is linked to the person, in one unit of work with its event; the person's profile is not changed.
8. Hodor answers that the identity was linked, or why not: any other refusal is `federation.link_refused`, in the same words, and its reason is recorded in `federation.link_refused`.

| Rule | Why |
|---|---|
| Only the providers a person leaves for: OpenID Connect, GitHub, Apple, Microsoft, Facebook, LinkedIn and SAML. A directory is `federation.provider_not_found` | Nobody types a directory's password on the account page |
| The pending authorization belongs to one session and its person; the finish needs that session's cookie and token | A link begun in one browser is never finished in another, nor for another person (Threat-Federation-13) |
| The external identity is never found by an email address or a name | Threat-Federation-01 and 11: linking never happens on an address alone |
| An identity linked to anyone is refused, not moved | Moving one would take a way in from another account; merging accounts is Issue-207 |

**The last way in.** A person unlinks one of their links on the same page, also within five minutes of a sign-in. Unlinking is refused with `federation.last_way_in` when the person would be left with no way in: no password, no passkey and no other link. A security key, an authenticator application and recovery codes are second factors, which sign nobody in alone; a code or a link by email is not counted, since whether a tenant offers one can change. The person sets a password, through recovery, or links another identity first (Threat-Federation-14).

## Asking an OpenID Connect provider who somebody is

For a provider of the kind `openid_connect`, Hodor is a relying party: it sends the person to the provider and, when they come back, asks the provider who they are. This section is what Hodor does on its side of that exchange. Keeping track of the pending authorization in between, and signing the person in, are described with Issue-40.

Every request to a provider goes through [the guarded outbound client](../../security/outbound-http.md).

### What Hodor learns about the provider

Hodor reads the provider's own description of itself at `{issuer}/.well-known/openid-configuration`.

| Rule | Why |
|---|---|
| The `issuer` in the description must be the configured issuer, character for character; for a `microsoft` provider, its template, as [the issuer of each organization](#the-issuer-of-each-organization) says | A description served from the right address that names another issuer is a provider claiming to be someone else (Threat-Federation-04) |
| It must name where to send people, where to exchange a code, and where its keys are, each an HTTPS address, or a plain HTTP one at a development host | Nothing is guessed, and nothing is fetched in the clear outside a development stack |
| The description and the keys are kept in memory for an hour | A sign-in must not depend on two extra requests every time |
| When a token names a key Hodor does not have, the keys are fetched again, at most once a minute for one provider | Providers change keys; a flood of tokens naming keys that do not exist must not become a flood of requests |

### Sending the person to the provider

Hodor builds the address with the client identifier, the scopes, the address to come back to, and three values made for this one pending authorization:

| Value | What it is for |
|---|---|
| `state` | Returned by the provider untouched. Lets Hodor recognize the pending authorization it started, and refuse one it did not (Threat-Federation-03) |
| `nonce` | Put by the provider inside the token it issues. Ties the token to this request, so a token issued for another request, or for another client, cannot be used here (Threat-Federation-05) |
| PKCE code verifier | Kept by Hodor; only its SHA-256 hash is sent. The code that comes back can be exchanged only by whoever holds the verifier |

Each is 256 random bits. The method of the PKCE challenge is always `S256`.

### When the person comes back

The provider sends the person back with a code. Hodor exchanges it at the provider's token endpoint, proving who it is with the client secret, and gets an ID token: a statement signed by the provider about who the person is.

The client secret is sent in the `Authorization` header (`client_secret_basic`) unless the provider's description says it only accepts it in the body (`client_secret_post`).

**Everything about the ID token is checked before anything in it is believed:**

| Check | Refused when |
|---|---|
| Shape | It is not three parts of Base64 separated by dots, or is larger than 16 kibibytes |
| Algorithm | The header names anything but `RS256`, `PS256` or `ES256`. In particular `none` and the `HS` family, which would let anyone who knows a public value sign |
| Key | The header names a key the provider does not publish, or the key is not of the kind the algorithm needs, or is marked for something other than signatures. A token that names no key is accepted only if the provider publishes exactly one key that fits |
| Signature | It does not verify under that key. RSA keys shorter than 2048 bits are refused |
| Issuer | `iss` is not the configured issuer, character for character; for a `microsoft` provider, not the issuer of the token's own organization, which must be allowed |
| Audience | `aud` does not contain this client. With several audiences, or whenever `azp` is present, `azp` must be this client |
| Time | `exp` has passed, `iat` is in the future, or `nbf` has not come, allowing one minute for clocks that disagree. `exp` and `iat` must be there |
| Nonce | `nonce` is not the one made for this request |
| Subject | `sub` is missing or is not a usable subject |

A token refused by any check signs nobody in, and the reason is recorded for the audit log, never shown to the person: all they learn is that it did not work.

### What Hodor takes from the token

| From the token | Becomes |
|---|---|
| `sub` | The subject of the external identity. The only thing a link is found by |
| `email`, and `email_verified` when it is exactly `true` | An email address, and whether the provider vouches for it. Anything but the JSON value `true` means it does not |
| `name`, `locale` | Suggestions for the profile of a user created on first sign-in, and at later sign-ins as the provider's [precedence](#keeping-a-person-up-to-date) says |
| `given_name`, `family_name`, `middle_name`, `nickname`, `profile`, `picture`, `website`, `gender`, `birthdate`, `zoneinfo`, `phone_number`, `address` | The [standard claims](identity.md#standard-claims) of a user created on first sign-in, and at later sign-ins as the precedence says. Each is text, and `address` an object of text parts; any other type, or a value that breaks the claim's rule, is left out, and the others are kept |
| `phone_number_verified`, when it is exactly `true` | Whether the provider vouches for the telephone number. Anything else means it does not |
| The claims the provider's [custom attributes](#custom-attributes-from-a-provider) name | The tenant's custom attributes, as for the standard claims |
| The claims the provider's [group mappings](#groups-from-a-provider) name | The groups of the tenant the person is a member of through the provider |

Nothing else in the token is used. A claim gives a custom attribute or a group only when an administrator named it, and a group only for an exact value an administrator wrote; no role or permission is ever taken from a token (Threat-Federation-07).

### When a provider does not say whether it vouches

Some providers give an email address and never say whether they checked it. Microsoft Entra ID is one: its tokens carry no `email_verified`. By the rule above nobody could be created through such a provider.

**Trusts email** is the administrator's own statement that every address this provider gives belongs to the person. It is right for a provider whose addresses the organization itself hands out and takes away: its own Entra ID tenant, its own directory. It is wrong for any provider where a person can type in an address of their choice, and for a provider shared by many organizations.

It changes one thing: an address from this provider counts as vouched for. A person nobody knows is created with it; at a collision with an account that already exists, the person is still asked to [prove that account](#linking-at-a-sign-in), and the provider links by itself only for the domains an administrator named for [automatic linking](#automatic-linking).

It cannot be set for a provider of the kind `facebook` or `linkedin` (`federation.facebook_invalid`, `federation.linkedin_invalid`), nor for a `microsoft` provider that lets in any organization. On Facebook and LinkedIn anybody registers with any address, so no administrator can make that statement for them: an address either of them does not say it verified is never taken as the person's (Threat-Federation-19).

## Signing in through GitHub

GitHub is not an OpenID Connect provider: it issues no ID token. A provider of the kind `github` asks GitHub's own interface who the person is, with an access token that is used for that and then forgotten.

| Step | What Hodor does |
|---|---|
| Sending the person | To `{issuer}/login/oauth/authorize`, with the client identifier, the address to come back to, the scopes and the `state` |
| Exchanging the code | At `{issuer}/login/oauth/access_token`, with the client secret. GitHub answers `200` even when it refuses; the answer's `error` is what says so |
| Asking who it is | `GET /user`: the numeric `id` is the subject, and never the login name, which a person can change and another can take afterwards (Threat-Federation-11) |
| Asking for the address | `GET /user/emails`: the address marked both primary and verified, or none |
| The person's claims | From the answer of `GET /user`: `name` is the name, `avatar_url` the [standard claim](identity.md#standard-claims) `picture` and `blog` the claim `website`, each left out when it breaks the claim's rule. GitHub says nothing of the person's telephone number. The members of the same answer that the provider's [custom attributes](#custom-attributes-from-a-provider) name, such as `company`, give those |

The issuer is `https://github.com` unless another is given, for an installation of GitHub Enterprise Server. The interface is at `https://api.github.com` for the first and at `{issuer}/api/v3` for any other.

There is no nonce and no ID token to check: what stands in their place is that the answer comes from GitHub's interface over TLS, asked with a token GitHub issued for this code a moment ago. The state, the pending authorization and every rule about who the person is are the same as for OpenID Connect.

## Signing in with Facebook

A provider of the kind `facebook` is Facebook Login ([Decision 0126](../../decisions/0126-facebook-linkedin-and-gitlab.md)). Facebook is not an OpenID Connect provider for a site that sends a browser to it: it issues no ID token there. As for GitHub, Hodor asks Facebook's Graph interface who the person is, with an access token that is used for that and then forgotten.

A Facebook provider uses the parts of a provider this way:

| Part | For Facebook |
|---|---|
| Issuer | `https://www.facebook.com` unless another is given, which only a development stack does |
| Client identifier, client secret | The App ID and the App Secret of the application registered at Meta for Developers |
| Scopes | `public_profile email` unless said otherwise. Facebook's own names of permissions; at least one |
| Creates users | Never: `false`, and `true` is refused with `federation.facebook_invalid`. Facebook vouches for no address, and a person is created only with an address a provider vouches for |
| Trusts email | Never: refused with `federation.facebook_invalid` |
| Custom attributes | Each names a field of the Graph interface's user, such as `birthday`: a lowercase letter, then at most 63 lowercase letters, digits and underscores. Hodor asks for these fields as well |

![Signing in with Facebook, between the browser, Hodor, Facebook's login dialog and its Graph interface: the browser chooses Facebook and Hodor answers with the address of the login dialog; the person signs in and approves there; Facebook sends the browser back to Hodor's callback page with a code and the state; the page finishes with them; Hodor takes the pending authorization once, exchanges the code at the Graph interface for an access token, asks the Graph interface who the person is with the token and its proof, and finds the person by their application-scoped identifier](../../images/diagrams/federation-facebook-sign-in.svg)

1. The browser chooses the Facebook provider, and Hodor keeps a [pending authorization](#the-pending-authorization) for the sign-in and answers with the address of Facebook's login dialog: `https://www.facebook.com/v27.0/dialog/oauth`, with the client identifier, the address to come back to, `response_type=code`, the scopes separated by commas, and the `state`.
2. The person signs in at Facebook, and approves what the application asks for. They may refuse the address.
3. Facebook sends the browser back to the provider's callback page with `code` and `state`, or with `error` when the person cancelled.
4. The page finishes with them, from Hodor's own origin, as for any provider.
5. Hodor takes the pending authorization away, checks the state, and exchanges the code at `https://graph.facebook.com/v27.0/oauth/access_token`. It posts the client identifier, the client secret, the code and the address it came back to as a form: Facebook's guide writes the same parameters in the address of a `GET`, which would put the secret in an address. A refusal is an answer whose status is not `200`; its `error` object says why.
6. Hodor asks `GET https://graph.facebook.com/v27.0/me?fields=id,name,email&appsecret_proof={proof}` with the access token in the `Authorization` header, adding to `fields` the fields the custom attributes name. The proof is the HMAC-SHA256 of the access token under the client secret, in lowercase hexadecimal: Facebook refuses a call without it when the application turns on **Require App Secret**, which is recommended.
7. The person is found by the answer's `id`, and the sign-in finishes as for any provider.

For any other issuer, which only a development stack has, the login dialog is `{issuer}/v27.0/dialog/oauth` and the Graph interface is at `{issuer}`.

**The version of the Graph interface** is part of every address, and is Hodor's: `v27.0`, raised in a release of Hodor. Facebook keeps a version for at least two years after the next one comes out, and answers a call to a version that is no longer kept with the oldest one that is; the three fields Hodor reads have not changed between versions.

There is no ID token, no nonce and no PKCE: Facebook's guide for a site names none. What stands in their place is that the answer comes from Facebook's Graph interface over TLS, asked with a token Facebook issued a moment ago for this code and this client secret. The state, the pending authorization and every rule about who the person is are the same as for OpenID Connect. A code taken on its way back is the risk this leaves, as for GitHub (Threat-Federation-20).

### What Hodor takes from Facebook

| From the Graph interface's answer | Becomes |
|---|---|
| `id` | The subject of the external identity: the person's **application-scoped identifier**, digits only, at most 64. Facebook gives each application its own identifier for a person, so the same person has another identifier in another application. Anything else refuses the sign-in |
| `email` | The address, **never vouched for**. Facebook's answer has no `email_verified`, and its documentation does not say that the address was checked |
| `name` | A suggestion for the profile |
| The fields the custom attributes name | The tenant's custom attributes, as for any provider |

Nothing else of the answer is used.

Since no address is vouched for, a Facebook provider **creates nobody**. A person who is not linked yet and signs in with Facebook is refused, and the audit log records why. A person links Facebook to the account they already have, [from the account page](#linking-from-the-account-page), and signs in with it from then on. Linking at a sign-in, after the person proves the account their address names, is [Issue-183](../../product/epics.md#milestone-24-every-provider-and-the-way-to-the-right-one).

**The application is the scope of every identifier.** Changing the provider's client identifier to another Facebook application makes every linked person unknown to it: Facebook gives the new application other identifiers. A tenant keeps one Facebook application for as long as its people use it. Facebook can map the identifiers of several applications of one business, which Hodor does not use.

**Limited Login is not used.** It is a mode of Facebook Login for the software development kit of iOS and of Unity, which gives an application an OpenID Connect token inside the application; there is no page to send a browser to. Hodor sends browsers, so it uses the login dialog above. An application that holds such a token signs in with Hodor through Hodor's own pages, not by handing the token over.

## Signing in with Apple

A provider of the kind `apple` is Sign in with Apple ([Decision 0124](../../decisions/0124-apple-and-microsoft-accounts-of-any-organization.md)). Apple is an OpenID Connect provider with four differences: its client secret is a token Hodor signs, its answer is posted by a form, it says the person's name once, and it may give an address of its private relay instead of the person's.

An Apple provider uses the parts of a provider this way, and adds its own:

| Part | For Apple |
|---|---|
| Issuer | `https://appleid.apple.com` unless another is given, which only a development stack does |
| Client identifier | The Services ID registered at Apple, such as `com.example.signin` |
| Client secret | Apple's private key, the `.p8` file Apple gives once: a PKCS#8 document on P-256, in PEM. [Handed to the key provider](#apples-private-key) |
| Scopes | `name` and `email`, `name email` unless said otherwise. No other scope is accepted |
| Team identifier | `apple.team_id`: the identifier of the team at Apple that registered the Services ID and the key. 10 uppercase letters and digits |
| Key identifier | `apple.key_id`: the identifier Apple gave the key. 10 uppercase letters and digits. Changed only with the key, by changing the secret |

Hodor reads Apple's description at `{issuer}/.well-known/openid-configuration`, with every rule of [what Hodor learns about the provider](#what-hodor-learns-about-the-provider).

### Apple's private key

The `.p8` file is handed to [the key provider](keys.md#importing-a-key) when the provider is added, and again whenever the secret is changed, before anything is stored. Hodor keeps what the key provider answers: an identifier, the key provider's name, the material only that provider can use, and the public key. The document as it was given is stored nowhere, and no operation, interface, event or log returns or holds it.

- With the local provider the key is sealed under the root keys, as the tenant's signing keys are, and opened only for one signature at a time.
- With OpenBao the key is imported into OpenBao, not exportable; from then on OpenBao makes every signature and Hodor never holds the key again.

A document that is not a PKCS#8 private key on P-256 is refused with `federation.client_secret_invalid`. Changing the secret of an Apple provider takes the new key's identifier with it, so that the key and its identifier are always replaced together.

### The client secret

Apple's client secret is a JWT that Hodor makes for each exchange of a code and signs with the key, through the key provider:

| Part | Value |
|---|---|
| Header | `alg` `ES256`, `kid` the key identifier |
| `iss` | The team identifier |
| `sub` | The client identifier |
| `aud` | The issuer, `https://appleid.apple.com` |
| `iat`, `exp` | Now, and five minutes from now |

It is sent only to Apple's token endpoint, in the body (`client_secret_post`), and forgotten. It is never kept, never logged and never answered.

### Sending the person to Apple

As for any OpenID Connect provider, with the state and the nonce, and with `response_mode=form_post`, always: Apple sends the name and the address only that way. No PKCE challenge is sent, because Apple's documentation names none; the code is redeemed only with a client secret that only the key provider can sign, the state is claimed once, and the nonce ties the token to this request.

The address to come back to is the provider's **form post address**, `{public address}/tenants/{slug}/interaction/sign-in/providers/{alias}/form-post`, which is what is registered at Apple as the return address and what the administration interface shows as the provider's callback address.

### When Apple's answer arrives

Apple makes the person's browser post its answer to the form post address, from Apple's site, as a SAML identity provider posts a response, and the cookie that ties a sign-in to its browser is not sent. It is finished the same way: checked as it arrives, its answer kept, and finished by the browser that carried it.

![Signing in with Apple, between the browser, Hodor, the key provider and Apple: the browser chooses Apple and Hodor answers with the address at Apple; the person signs in there; Apple makes the browser post the code, the state and the name to Hodor's form post address; Hodor claims the pending authorization by the state, has the key provider sign a client secret, exchanges the code at Apple and checks the ID token; Hodor keeps the answer and sends the browser to the callback page with the state and a receipt; the page finishes with the state and the receipt, and Hodor signs the person in](../../images/diagrams/federation-apple-sign-in.svg)

1. The browser chooses the Apple provider, and Hodor keeps a [pending authorization](#the-pending-authorization) for the sign-in and answers with the address at Apple.
2. The person signs in at Apple, and approves sharing their name and address.
3. Apple makes the browser post `code`, `state` and, at the first authorization only, `user` to the form post address. A person who cancels is posted `error` and `state` instead.
4. The route makes a new random **receipt** of 256 bits, and claims the pending authorization of this provider whose state hashes to the posted `state`, if it has not expired and nothing claimed it before, in one step, as [for a SAML response](#when-the-response-arrives).
5. The key provider signs a [client secret](#the-client-secret).
6. Hodor exchanges the code at Apple's token endpoint with that secret, and checks the ID token Apple answers as [every ID token](#when-the-person-comes-back) is checked, against the nonce of that pending authorization.
7. Only the **answer** is kept on the pending authorization: who the person is, by subject, address, whether Apple vouches for it, and the name, or the reason the answer was refused. Whatever it found, the route answers `303 See Other` to `/tenants/{slug}/account/providers/{alias}/callback?binding=form_post&state={state}&receipt={receipt}`, or, when Apple posted `error`, to the same page with `error={a plain word}&state={state}`. An unknown state and a known one look the same.
8. The page finishes from Hodor's own origin, with the cookie and its token, presenting the state and the receipt.
9. Hodor takes the pending authorization once and, if the receipt is the one kept, uses the answer to sign the person in or to record why not.

The two rules of a SAML response hold for the same reasons: the answer must answer the request of this browser's sign-in, and the browser that finishes must be the one that carried it (Threat-Federation-03, Threat-Federation-15). The route accepts a form of at most the interaction interface's usual body size, and a `state` that is a plain token of at most 80 characters; anything else is not claimed and nothing is kept for it.

### What Hodor takes from Apple

| From | Becomes |
|---|---|
| The ID token's `sub` | The subject of the external identity |
| The ID token's `email`, and `email_verified` | The address, vouched for when `email_verified` is the JSON value `true` or the text `"true"`: Apple writes it either way |
| The posted `user`'s `name.firstName` and `name.lastName` | The display name, `given_name` and `family_name` of a person created at this sign-in |

Nothing else of the posted `user` is read. It is not signed: anyone holding the browser can write it, so it is only ever a suggestion for the name of a person created by this sign-in, which they could type on the account page anyway. Its `email` is never used: the address is the one in the signed token. The `user` field is read only as JSON of at most 1024 bytes, and each part of the name only when it is text of at most 100 characters.

**Apple says the name once.** Apple posts `user` at the first authorization of the person for this Services ID, and never again. It is kept with the answer until the sign-in finishes, and becomes the person's name only when that sign-in creates them. If the first sign-in creates nobody, because the address belongs to someone or the provider creates no users, or if the identity is linked from the account page, the name is not used and Apple will not send it again: the person types it on the account page.

### The private relay

A person may choose to hide their address from the tenant. Apple then gives an address of its **private relay**, such as `abc123@privaterelay.appleid.com`, with `is_private_email` true, which forwards to the person's own address.

- **It is the person's address.** Apple vouches for it, and a person is created with it as with any address. It is not marked.
- **It reaches the person only from senders the developer registered** with Apple's private email relay service. The tenant's administrator registers the installation's sender address, or its domain, at Apple, or the messages Hodor sends, such as a code by email, never arrive. [Add Sign in with Apple](../../guide/identity-providers/add-sign-in-with-apple.md) says how.
- **It is one per person and per team at Apple**, and differs from the person's own address. A person who registered with their own address and then signs in with Apple hiding it is a new person to the tenant; they link Apple from the account page instead.
- **It is never an organization's address.** `privaterelay.appleid.com` is Apple's, and a relay address is never matched against a domain the tenant verified: no [routing rule](#which-rule-decides) matches it (Issue-182).

## Microsoft accounts of any organization

A provider of the kind `microsoft` signs in people of several organizations through the Microsoft identity platform, with one application registered at Microsoft that accepts accounts of any organization ([Decision 0124](../../decisions/0124-apple-and-microsoft-accounts-of-any-organization.md)). A provider for one organization stays an `openid_connect` provider with that organization's own issuer, as [the recipes](#recipes) say.

At Microsoft every organization is a **tenant** with its own identifier, a UUID; this section calls it a Microsoft tenant, to tell it from a tenant of Hodor. Its issuer is `https://login.microsoftonline.com/{its identifier}/v2.0`, so a provider that accepts several organizations is accepting several issuers. Hodor accepts each one only because it is the issuer of the organization the token names, and that organization is one the provider lets in (Threat-Federation-06).

A Microsoft provider uses the parts of a provider this way, and adds its own:

| Part | For Microsoft |
|---|---|
| Issuer | `https://login.microsoftonline.com/organizations/v2.0`, work and school accounts of any organization, unless said otherwise; or `https://login.microsoftonline.com/common/v2.0`, which adds personal Microsoft accounts. The issuer must end in `/organizations/v2.0` or `/common/v2.0` |
| Client identifier, client secret | The application identifier and a client secret of the registration at Microsoft |
| Allowed tenants | `microsoft.allowed_tenants`: the Microsoft tenants whose people may sign in, by their identifiers, lowercase, 1 to 100 |
| Any tenant | `microsoft.any_tenant`: `true` to let in people of any organization. Exactly one of the two is given: a list, or `any_tenant`, never both and never neither |
| Trusts email | May be set only for a provider that lists its Microsoft tenants |

A provider of `organizations` never lists, and never accepts, the Microsoft tenant of personal accounts, `9188040d-6c67-4c5b-b112-36a304b66dad`.

### The issuer of each organization

| Check | Refused when |
|---|---|
| The description | Its `issuer` is not the configured issuer with `organizations` or `common` replaced by `{tenantid}`, character for character, such as `https://login.microsoftonline.com/{tenantid}/v2.0` |
| The organization | The ID token's `tid` is missing, is not a UUID in lowercase, is not one of the allowed tenants when they are listed, or is the tenant of personal accounts for a provider of `organizations` |
| The issuer | The ID token's `iss` is not that template with `{tenantid}` replaced by the token's own `tid`, character for character |

Every other check is [as for any ID token](#when-the-person-comes-back): the signature under a key of the provider's key set, the audience, the time and the nonce. An issuer is never accepted for looking like Microsoft's, nor because some allowed organization has it: only the issuer of the token's own organization, which must be allowed.

### What Hodor takes from Microsoft

| From the token | Becomes |
|---|---|
| `tid` and `sub` | The subject of the external identity, `{tid}/{sub}`. OpenID Connect makes `sub` unique for its issuer, and each organization is an issuer of its own |
| `email`, and whether it is vouched for | The address. It is vouched for when `email_verified` is exactly `true`, or `xms_edov` is exactly `true`: the optional claim by which Microsoft says that the organization owns the domain of the address, which the registration at Microsoft must ask for. Or when the provider [trusts email](#when-a-provider-does-not-say-whether-it-vouches), which it may only when it lists its Microsoft tenants |
| `name`, `locale`, the standard claims, the custom attributes | As for any ID token |

An organization at Microsoft can give its people any address, including one of a domain it does not own. With any organization let in, anyone can make an organization: an address is believed only when Microsoft says that its domain is the organization's.

## Signing in with LinkedIn

A provider of the kind `linkedin` is "Sign In with LinkedIn using OpenID Connect" ([Decision 0126](../../decisions/0126-facebook-linkedin-and-gitlab.md)). LinkedIn is an OpenID Connect provider, and Hodor treats it as one with every check of [asking an OpenID Connect provider who somebody is](#asking-an-openid-connect-provider-who-somebody-is), except where LinkedIn departs from the specification or from its own documentation. Each departure is a quirk of LinkedIn's, written down here, and the kind exists so that an `openid_connect` provider never has to accept any of them.

A LinkedIn provider uses the parts of a provider this way:

| Part | For LinkedIn |
|---|---|
| Issuer | `https://www.linkedin.com/oauth` unless another is given, which only a development stack does |
| Client identifier, client secret | The Client ID and the Primary Client Secret of the application registered at LinkedIn's Developer Portal, which has the product **Sign In with LinkedIn using OpenID Connect** |
| Scopes | `openid profile email` unless said otherwise; always includes `openid`. LinkedIn offers no other scope to this product |
| Trusts email | Never: refused with `federation.linkedin_invalid` |

### LinkedIn's quirks

| Quirk | What Hodor does |
|---|---|
| **The issuer.** LinkedIn's guide says that tokens are issued by `https://www.linkedin.com`, but its description, at `https://www.linkedin.com/oauth/.well-known/openid-configuration`, names `https://www.linkedin.com/oauth`, and so do its tokens | The issuer is `https://www.linkedin.com/oauth`, so that the description is at `{issuer}/.well-known/openid-configuration` as for any provider. The description's issuer and every token's `iss` are compared with it character for character; a token of `https://www.linkedin.com` is refused |
| **How the client proves who it is.** LinkedIn's description names no method, which by the specification means the `Authorization` header; its guide sends the client identifier and secret in the body of the request, and that is what it accepts | The client secret is always sent in the body (`client_secret_post`) |
| **PKCE.** LinkedIn offers PKCE only to native applications it has enabled for it; a site's code is redeemed with the client secret | No PKCE challenge is sent, and no verifier when the code is exchanged |
| **The nonce.** LinkedIn takes `nonce` and does not put it in the ID token | The nonce is still sent. A token that carries one must carry this request's; a token without one is accepted, for LinkedIn only. The token comes straight from LinkedIn's token endpoint over TLS, in exchange for a code redeemed with the client secret, and never through the browser |
| **The keys.** LinkedIn's key set says neither what a key is for (`use`) nor its algorithm (`alg`) | Accepted, as for any provider: a key that says neither may verify any algorithm its type allows, and LinkedIn signs with `RS256` |
| **The subject.** LinkedIn's `sub` is pairwise: each application is given its own identifier for a member | As for Facebook, changing the client identifier to another LinkedIn application makes every linked person unknown to it |
| **The address.** `email` and `email_verified` may both be missing | The address is vouched for only when `email_verified` is the JSON value `true`. Without one the person is not created, and signs in only through a link made from the account page |
| **The language.** LinkedIn's guide writes `locale` as text such as `en-US` | Taken as for any provider, and left out when it is not text |

Without PKCE and without the nonce in the token, a code taken on its way back could be finished in the sign-in of whoever took it, as for GitHub and Facebook; Threat-Federation-20 says what limits that.

LinkedIn's note on its product holds for Hodor too: signing in with LinkedIn says that a person holds a LinkedIn account, not who they are in the world.

## GitLab, an OpenID Connect provider

GitLab is an OpenID Connect provider with nothing Hodor must work around, so it is a provider of the kind `openid_connect`, with the rules every such provider has ([Decision 0126](../../decisions/0126-facebook-linkedin-and-gitlab.md)). This section writes down what is GitLab's own.

| Part | For GitLab |
|---|---|
| Issuer | `https://gitlab.com` for GitLab.com. For GitLab Self-Managed, the instance's external address exactly as its administrator configured it, with its path if it has one, such as `https://example.com/gitlab`, and no `/` at the end. For GitLab Dedicated, the instance's address. GitLab names this address as its issuer, and its description is at `{issuer}/.well-known/openid-configuration` |
| Client identifier, client secret | The Application ID and the Secret of an application registered at the instance, marked **Confidential**, with the scopes `openid`, `profile` and `email` |
| Scopes | `openid profile email` |

| What GitLab says | What Hodor does with it |
|---|---|
| `sub`: the person's numeric identifier at the instance, as text | The subject. It is the instance's own: the same number at another instance is another person, and each instance is a provider of its own with its own issuer. `sub_legacy`, the hash GitLab used before, is not read |
| `email`: with the scope `email`, the person's primary address | The address |
| `email_verified`: with the scope `email`, whether the primary address was confirmed at the instance | The address is vouched for only when it is the JSON value `true` |
| `name`, `nickname`, `preferred_username`, `given_name`, `family_name`, `website`, `profile`, `picture` | The name and the [standard claims](identity.md#standard-claims) of a person created by the first sign-in, as for any provider |
| `groups_direct` in the ID token, the groups the person belongs to directly; `groups` and `https://gitlab.org/claims/groups/owner`, `maintainer` and `developer`, only from GitLab's UserInfo endpoint | `groups_direct` gives groups only through the provider's [group mappings](#groups-from-a-provider), each naming a group's full path, such as `example/finance`: a path at GitLab.com belongs to whoever owns its top-level group, so a mapping never names a path its owner does not control. The other two are not read: Hodor does not call the UserInfo endpoint. No role or permission is taken from a provider (Threat-Federation-07) |

GitLab accepts PKCE with `S256`, puts the nonce in its tokens, signs them with `RS256`, and accepts the client secret in the header or in the body; Hodor uses the header.

**A self-managed instance vouches only as well as its administrators.** Its administrators can create accounts with any address, and can turn off the confirmation of addresses, in which case GitLab says that every address is confirmed. A tenant that adds a self-managed instance it does not run itself leaves **creates users** on only if it trusts that instance's administrators, and never sets **trusts email** for it (Threat-Federation-19). Whatever an instance says, its address never lets a person into an account that already exists.

**An instance on a private network is not reached.** Hodor reads the description, the keys and the token of an OpenID Connect provider through [the guarded outbound client](../../security/outbound-http.md), which calls only public addresses, over HTTPS: a self-managed instance needs a public address, and a certificate that chains to an authority Hodor trusts, which is [the system's, or those `SSL_CERT_FILE` names](../../security/outbound-http.md#the-authorities-it-trusts). Its sign-in page may stay on the private network: only the person's browser goes there.

## Signing in through a directory

A provider of the kind `ldap` is a directory: the organization's own list of people, reached over LDAP. Nobody leaves for anywhere. The person types what the directory knows them by and their password there, on Hodor's page, and Hodor asks the directory.

A directory uses the parts of a provider this way, and adds its own:

| Part | For a directory |
|---|---|
| Issuer | The directory's address: `ldaps://host` or `ldaps://host:port`. Nothing after the host. Plain `ldap://` only at a [development host](../../security/outbound-http.md#the-exception-for-development) |
| Client identifier | The name Hodor itself binds with to search: a distinguished name such as `cn=hodor,ou=services,dc=example,dc=com` |
| Client secret | The password of that name. Sealed for the purpose `federation.client_secret`, like every other |
| Scopes | None |
| Base | Where people are searched for, such as `ou=people,dc=example,dc=com` |
| Filter | How a person is found, with `{identifier}` where what they typed goes: `(uid={identifier})`, or `(sAMAccountName={identifier})` for Active Directory. It must contain `{identifier}` exactly once and be a filter in parentheses |
| Subject attribute | The attribute that never changes for a person: `entryUUID` unless said otherwise; `objectGUID` for Active Directory. A value that is not text is written in hexadecimal |
| Email attribute, name attribute | `mail` and `cn` unless said otherwise |
| Claim attributes | Which attribute gives which [standard claim](#claim-attributes) of a person the directory creates. None unless said |
| Custom attributes | Which attribute gives which [custom attribute](#custom-attributes-from-a-provider). None unless said |

### Which directories may be used

Directories live on private networks, so the rule that keeps [outbound HTTP](../../security/outbound-http.md) to public addresses cannot apply to them. Without another rule, an administrator of any tenant could make the server open connections to any host and port of the network it runs in.

The rule is a list kept by whoever operates the installation: `HODOR_DIRECTORY_HOSTS`, hosts with their ports, such as `ldap.example.com:636`. A directory provider can be added, and is only ever connected to, when its host and port are on the list. The list is empty unless set, and then no directory can be used.

### Asking the directory

1. **An empty password is refused before the directory is asked.** A directory treats a name with an empty password as an anonymous bind and answers that it succeeded. This is the oldest way into systems that use LDAP.
2. **The attempt is counted** against what the person typed and against their address, with the tenant's [lockout policy](authentication.md#protection-against-guessing), before the directory is asked. While a lockout is in force nothing is asked.
3. Hodor binds as itself and searches under the base with the filter. **What the person typed is escaped before it goes into the filter**, so that `*`, parentheses and backslashes are characters to look for and nothing else.
4. **Exactly one entry must be found.** None, or more than one, is a refusal.
5. Hodor binds as that entry with the password the person typed. The directory deciding that the password is right is the proof.
6. The entry's subject attribute is the subject of the external identity. From here on everything is [as for any provider](#who-the-person-is): the link is found by provider and subject, a person nobody knows is created if the provider creates users, and an existing account is never opened because of an email address.

An address from a directory counts as vouched for only if the provider is set to [trust email](#when-a-provider-does-not-say-whether-it-vouches): a directory does not say, and whether its `mail` attribute can be relied on is for the administrator to state.

Every refusal is answered in the same words: no such person, several, a wrong password, an empty one, an account the directory has disabled. The reason is recorded as `federation.sign_in_refused`.

The connection is made for one sign-in and closed. Its time is limited to ten seconds.

## Registering a SAML service provider

The application registry owns a separate set of SAML clients. The service provider's entity ID is compared exactly within the tenant. An application can only send assertions to a registered consumer. A request that supplies another URL must fail before the browser is directed anywhere. Disabling the parent application prevents use of its clients.

Metadata import is an administrative operation. Only `hodor-saml` reads XML, using the bounded parser profile for responses with external resources disabled. It reads direct children in the metadata namespace and rejects ambiguous entities, duplicate indices and unsupported consumers. The registry validates manual and imported values identically. It stores the chosen consumer, entity and identifiers, never the source XML. Audit events contain identifiers alone.

### Hodor as an identity provider

Sign-on requires an active browser session on the tenant host and an enabled application. `GET /saml/idp/metadata` under the tenant issuer publishes the IdP entity ID and RSA signing keys. Supply the published public key to applications through a trusted channel. The entity ID is the metadata URL. The sign-on address is `/saml/idp/sso` under the same issuer. It accepts a SAML 2.0 authentication request over HTTP-Redirect or HTTP-POST, with a unique request ID, recent issue time, exact destination and an explicit, registered HTTP-POST consumer. The default NameID is persistent and scoped to the application. A service provider can request a fresh transient identifier or, if the administrator enabled `email_name_id`, the verified primary email address. An unavailable email identifier stops the request. Only the [configured attributes](../../api/admin-api.md#saml-clients) are read for the assertion.

The consumer must match the registered address exactly. Hodor refuses a requested authentication context, an unrecognized NameID format or forced authentication. A tenant without a signing service exposes no IdP routes. The response and assertion are signed with the same tenant signing key. The audience, recipient and, for a solicited response, request ID are inside the assertion. It expires in at most two minutes and never outlives the session.

Applications without signing pins send unsigned requests. Configuring one or more pins requires a valid signature on every application request, including when the browser returns from consent. For Redirect, Hodor checks the original encoded `SAMLRequest`, optional `RelayState` and `SigAlg` in binding order. For POST, it checks one enveloped XML signature referencing the root request. The signature on a POST does not cover relay state. The tenant registration determines the only destination. The [registration API](../../api/admin-api.md#saml-clients) replaces a client's pins atomically.

### SAML encryption

As an identity provider, Hodor encrypts the entire assertion when an administrator pins an RSA `encryption_certificate` on a [SAML registration](../../api/admin-api.md#saml-clients). Hodor signs the assertion, encrypts it with a fresh content key and nonce, and signs the response containing the encrypted assertion. If encryption fails, issuance stops. The outer issuer, destination, request correlation and status remain visible. The identifier, session index and released attributes are inside the encrypted assertion.

As a service provider, Hodor publishes the tenant's active RSA encryption public key in its SP metadata as an `RSAKeyValue` with `use="encryption"`. The key service can also open messages for a retiring version during the tenant's overlap period. Configure the provider to send a single signature, as required by [Decision 0019](../../decisions/0019-saml-signature-verification.md). Receiving encrypted responses is optional. The same checks still apply to plaintext login responses.

The [XML Encryption 1.1](https://www.w3.org/TR/xmlenc-core1/) profile is deliberately narrow.

| Setting | Required value |
|---|---|
| Element content | AES-256-GCM, 12-byte nonce followed by ciphertext and a 16-byte tag |
| Content key | One inline `xenc:EncryptedKey` inside `ds:KeyInfo`, RSA-OAEP with explicit SHA-256 digest and MGF1-SHA256 |
| Ciphertext | Inline `CipherValue` for both key and content. No reference, retrieval, label or transform |
| Placement | One `EncryptedAssertion` directly under `Response`, or up to 16 encrypted fields in a single assertion. `EncryptedID` belongs in `Subject` and `EncryptedAttribute` in `AttributeStatement` |
| Plaintext | One self-contained element with its namespace bindings. It must be the expected `Assertion`, `NameID` or `Attribute`. Nested encryption is refused |

The two parsers check the wire document, each opened fragment and the resulting document with the same resource limits. The only replacements are complete elements at the byte ranges identified by the parser. The [signature checks](#checking-the-response) require exactly one signature on the assertion or the enclosing response. If the peer signed before encryption, verification uses the opened document. If the peer signed encrypted children, verification uses the original document and requires the same signed parent and coverage of the encrypted data. An encrypted response must still pass the usual request, issuer, time, subject and audience checks. The [corpus](../../security/saml-attack-corpus.md#encrypted-assertions) includes both signature placements and rejection cases.

### SAML single logout

The tenant accepts signed HTTP-Redirect `LogoutRequest` messages in the browser that owns the active session. The addresses below are relative to the tenant issuer.

| Who initiates logout | Where the browser goes | How to enable it |
|---|---|---|
| A service provider registered as an application | `GET /saml/idp/slo` | Set [`single_logout_service` and signing certificates](../../api/admin-api.md#saml-clients) on the registration. Hodor issues a fresh `SessionIndex` with each assertion and tracks the latest one per client and browser session. |
| An external identity provider | `GET /saml/sp/{alias}/slo` | Set `saml.single_logout_address` on the provider. Its verified assertion must include a `SessionIndex` and an explicit NameID format. The service provider metadata advertises the logout endpoint when configured. |

Use an authenticated channel to give both peers the tenant RSA signing key published at `/saml/idp/metadata`. The service provider metadata names the endpoints. Hodor signs logout messages in both roles with the active tenant RSA key. Its outgoing authentication requests as a service provider remain unsigned.

Hodor checks the Redirect signature against the current registration, the issue time, destination, issuer, NameID, format and single session index. An unsigned request or a mismatch leaves the browser session active. For an upstream login, Hodor seals the logout details alongside the pending answer and associates them with the user after receipt verification. Only completion of the authentication transaction, including any further factors, activates the association. The records in `federation.saml_session` and `oauth.saml_participant` are tenant-scoped and expire with the session's absolute lifetime. The active browser session is checked separately.

A valid request revokes the same session used by OpenID Connect. Hodor sends a signed `LogoutResponse` with the request identifier and any relay state to the registered address. If other participants need notification, a page loads their front-channel addresses in frames and continues to the response after five seconds. Otherwise the browser goes straight to the response. Signing out through OpenID Connect or the account page also sends signed requests to the SAML participants. SAML URLs in the temporary list of frames are sealed because they carry identifiers.

Delivery is best effort. A browser can block frames or third-party cookies. Hodor does not wait for or process replies to the frame notifications. The local session stays revoked even if another site cannot complete logout. This profile supports browser Redirect logout only.

### Launch and consent

Open `/saml/idp/launch?entity_id=urn%3Aexample%3Apayroll` under the tenant issuer to ask the person to sign in to Payroll. The only input is the registered entity ID. Hodor sends a persistent NameID to the stored consumer after confirmation. An unsolicited response has neither `InResponseTo` nor relay state. Enable this flow only at service providers that explicitly accept unsolicited responses.

A request started by a first-party application goes straight to issuance. For a third-party request or any launch, the page names the application, consumer, identifier type and configured attributes. A passive request that would require interaction is refused. Choosing **Allow once** permits one assertion. Choosing **Cancel** returns HTTP 403 locally. Neither choice creates an OAuth grant or a standing consent.

The browser returns the original inputs and a fresh random value in a form field to `POST /saml/idp/consent`. The server stores a digest bound to the session and application version alongside the tenant, client and request ID. On return it checks the session, enabled registration, request freshness and destination again. A decision expires after five minutes at most. The first valid decision consumes the digest atomically, keeping the replay marker for seven minutes from the initial request. The audit events `oauth.saml_consent_decided` and `oauth.saml_request_accepted` omit assertions, tickets and relay state.

### Testing SP-initiated sign-on

For a tenant with issuer `https://auth.example.org/tenants/acme`, [register](../../api/admin-api.md#saml-clients) the entity `urn:example:payroll` and HTTP-POST consumer `https://payroll.example.org/saml/acs` on an enabled first-party application. Configure the service provider with the public signing key from `https://auth.example.org/tenants/acme/saml/idp/metadata`. The metadata carries RSA key values. Service providers that require an X.509 certificate need a later profile.

Sign in to the tenant in the same browser. Have the service provider issue a request like this one, replacing the ID with a fresh XML identifier and the time with the current UTC instant.

```xml
<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
    ID="_request1" Version="2.0" IssueInstant="2026-12-29T16:00:00Z"
    Destination="https://auth.example.org/tenants/acme/saml/idp/sso"
    AssertionConsumerServiceURL="https://payroll.example.org/saml/acs"
    ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">
  <saml:Issuer>urn:example:payroll</saml:Issuer>
  <samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:transient"/>
</samlp:AuthnRequest>
```

For HTTP-Redirect, apply raw DEFLATE and base64, then URL-encode the result as `SAMLRequest`. For HTTP-POST, send the base64 XML directly as a form field. A cross-site POST can omit the tenant session cookie, so prefer Redirect for that case. An optional `RelayState` can contain up to 80 bytes. The response form posts to the registered consumer.

At the consumer, verify both signatures against the tenant's trusted key and check the issuer, audience, recipient, time window and `InResponseTo`. Repeating the request should return HTTP 400 without a response form. A missing browser session returns HTTP 401.

## Signing in through a SAML identity provider

> Built in steps. The checks of a response, the provider kind, the routes and the finishing exist. The pages, the administration interface and the command-line tool come with Issue-49.

A provider of the kind `saml` is an organization's SAML identity provider: Microsoft Entra ID, Okta, Active Directory Federation Services, Keycloak, Shibboleth. Hodor is the **service provider**: it sends the person there with a request, and receives a signed answer, a **response**, through the person's browser. How the signature is checked is [Decision 0019](../../decisions/0019-saml-signature-verification.md); what must be refused is the [attack corpus](../../security/saml-attack-corpus.md).

A SAML provider uses the parts of a provider this way, and adds its own:

| Part | For a SAML provider |
|---|---|
| Issuer | The identity provider's entity identifier, as its metadata gives it, such as `https://sts.windows.net/{tenant identifier}/` or `http://www.okta.com/{identifier}`. Any absolute address or `urn:` name, at most 512 characters. It names the provider and is never fetched, so plain `http:` is allowed here. Compared exactly with the `Issuer` of every response |
| Client identifier, client secret, scopes | None: the client identifier is empty, the secret is an empty one sealed |
| Single sign-on address | Where the person is sent with the request: the identity provider's `SingleSignOnService` for the HTTP-Redirect binding. HTTPS; plain HTTP only at a [development host](../../security/outbound-http.md#the-exception-for-development) |
| Single logout address | Optional HTTPS address for [signed browser logout](#saml-single-logout), without a query or fragment |
| Certificate | The identity provider's signing certificate, in PEM, from its metadata. During rotation, up to three additional signing keys can be pinned. Hodor checks one signature against the configured keys on one parsed document. An RSA key of 2048 bits at least, or an elliptic curve key on P-256. The certificate's dates and issuer are not checked: it is a way of writing down a key, as SAML uses it |
| Email attribute, name attribute | The names of the attributes that carry the person's address and name. `email` and `name` unless said otherwise; the [recipes](#recipes) give the names each identity provider uses |
| Claim attributes | Which attribute gives which [standard claim](#claim-attributes) of a person the provider creates. None unless said |

Hodor, for each SAML provider, has:

| What | Value |
|---|---|
| Entity identifier, which is also the address of the metadata | `{public address}/tenants/{slug}/interaction/sign-in/providers/{alias}/saml/metadata` |
| Assertion consumer address, where responses are received | `{public address}/tenants/{slug}/interaction/sign-in/providers/{alias}/saml`, HTTP-POST binding |
| Optional single logout address | `{public address}/tenants/{slug}/saml/sp/{alias}/slo`, HTTP-Redirect binding |

All provider-specific URLs are built from the alias, which never changes, so that a response made for one provider is never checked against another (Threat-Federation-04). The metadata is what an administrator gives the identity provider.

### Sending the person

When the person chooses a SAML provider, Hodor keeps a [pending authorization](#the-pending-authorization) as for any provider: the hash of a random state, and in place of the nonce the identifier of the request. There is no PKCE verifier. The address returned is the single sign-on address with:

- `SAMLRequest`: an `AuthnRequest` with that identifier, Hodor's entity identifier as its `Issuer`, the assertion consumer address and the HTTP-POST binding, compressed and encoded as the HTTP-Redirect binding says. It is not signed: nothing in it needs protecting, and identity providers do not require it;
- `RelayState`: the state. An opaque random value, never an address (Threat-SAML-08).

### When the response arrives

The identity provider makes the person's browser post the response to the assertion consumer address, from the identity provider's site. The cookie that ties a sign-in to its browser is not sent on such a request, so this is not where the sign-in is finished:

1. The assertion consumer address accepts `SAMLResponse` and `RelayState`, form-encoded, a body of at most 768 kibibytes holding a response of at most 384. It is the one route of the interaction interface that accepts a request started by another site.
2. It makes a **receipt**: a new random value of 256 bits.
3. It **claims** the pending authorization of that provider whose state hashes to the `RelayState`, if it has not expired and nobody claimed it before: in one step, it writes the hash of the receipt there and reads the request back. Of several responses posted at once for one pending authorization, one claims it; the others find nothing to claim, are not checked and change nothing. A response that is not base64, or that arrives for no pending authorization, is not checked at all.
4. The response that claimed it is **checked there and then**, against the request that pending authorization holds, as [below](#checking-the-response). Only the **answer** is kept: who the person is, by subject, address and name, or the reason the response was refused. The response itself is never stored.
5. Whatever it found, it answers `303 See Other` to `/tenants/{slug}/account/providers/{alias}/callback?binding=saml&state={RelayState}&receipt={receipt}`. It says nothing else: an unknown state and a known one look the same. A relay state that is not a plain token of at most 80 characters is not written into the address, and nothing is kept for it.

The page at that address finishes as it does for OpenID Connect, from Hodor's own origin with the cookie, presenting the state and the receipt: the pending authorization is taken once, and only then is its answer used, to sign the person in or to record why not. Checking on arrival lets nobody in by itself: only the browser that finishes does, and two things must hold, each of which stops one attack:

- **The response answers the request of this browser's sign-in.** A response obtained by someone else, posted with a victim's relay state, answers a request the victim's sign-in never made: it is checked against the victim's request, refused, and the victim's sign-in can only be refused too (Threat-Federation-03).
- **The browser that finishes is the one that carried the response.** Whoever starts a sign-in knows its relay state, and the address at the identity provider is a real address on the identity provider's own site. Without the receipt, an attacker could start a sign-in, send that address to a victim already signed in at the identity provider, and finish their own sign-in with the response the victim's browser posted: they would be signed in as the victim. The receipt goes only to the browser that posted the response, in the address it is sent to; the attacker never sees it, and a sign-in finished without it is refused.

Why check on arrival rather than when finishing: what a pending authorization holds is then a few hundred bytes whatever was posted, and only a response the identity provider signed for that very request leads to anything. Keeping the response itself until the sign-in finished let anyone who started a sign-in make Hodor store up to 384 kibibytes of anything for as long as the sign-in lasted.

### Checking the response

The checks are made by the crate `hodor-saml` when the response arrives, in this order. Each failed check is a refusal with its own reason, kept as the answer and recorded as `federation.sign_in_refused` when the sign-in is finished; the person is told only that it did not work. What is read before step 11 is only ever used to refuse, never to let anyone in.

| Order | Check | Reason |
|---|---|---|
| 1 | The response is valid base64 of UTF-8 text, at most 256 kibibytes | `size`, `malformed` |
| 2 | It is XML that both parsers of `xml-sec` read the same way, with no document type declaration, at most 64 elements deep, at most 4,096 nodes and at most 32 namespace prefixes in scope at once. Real responses have about a hundred nodes; without the last limit, the work of parsing grows with elements times prefixes and a response within the size costs seconds. Each representation is parsed once. The next step applies only to encrypted responses | `malformed`, `document_type`, `depth`, `size` |
| 2a | For [encrypted elements](#saml-encryption), check their positions and algorithms, open them with the tenant key service and require the expected element types. All failures from this point in an encrypted response share one reason | `encrypted` |
| 3 | No processing instruction and no comment anywhere | `processing_instruction`, `comment` |
| 4 | The root is a `Response` in the SAML protocol namespace, version 2.0; no encrypted wrapper remains and its status is `Success`. The status is read before the signature is checked, only ever to refuse | `structure`, `encrypted`, `status` |
| 5 | **Exactly one `Assertion` in the whole document**, and it is a child of the response. None at all is `structure` | `wrapping`, `structure` |
| 6 | **Exactly one `Signature` in the whole document**, a child of the assertion or of the response, holding only `SignedInfo`, `SignatureValue` and `KeyInfo` | `unsigned`, `wrapping` |
| 7 | The element signed carries an `ID` that is a plain name (a letter or an underscore, then letters, digits, underscores, hyphens and periods), so that it means the same to Hodor and to `xml-sec`, which decodes percent escapes in a reference. No other element carries that value as an identifier, whatever the spelling or the namespace of the attribute | `reference`, `duplicate_identifier` |
| 8 | The signature has exactly one reference, and its `URI` is `#` and that `ID` | `reference` |
| 9 | Its transforms are the enveloped signature and exclusive canonicalization, the second optional, and nothing else; canonicalization is exclusive, without comments | `transform` |
| 10 | Its digest is SHA-256; its algorithm is `rsa-sha256`, `rsa-pss-sha256` with SHA-256 throughout, or `ecdsa-sha256`, and matches the certificate's key | `algorithm` |
| 11 | `xml-sec` verifies the signature with the certificate's key, and never with a key the response carries. The evidence it returns must say that the element of step 7 is covered by the reference, which names that element alone by step 7 and 8, and, when the response is what was signed, that the assertion is inside what it covers | `signature`, `digest` |
| 12 | The assertion holds, in the SAML assertion namespace, one `Issuer`, one `Subject` with one `NameID`, one `Conditions` and an `AuthnStatement`, and besides them only attribute statements and the signature | `structure` |
| 13 | The response's `Destination` is the assertion consumer address; its `InResponseTo` is the request's identifier. A response without `InResponseTo`, which nobody asked for, is refused (Threat-SAML-09) | `destination`, `request`, `unsolicited` |
| 14 | The `Issuer` of the assertion, and of the response when it has one, is the provider's | `issuer` |
| 15 | A `SubjectConfirmation` with the bearer method, whose data names the assertion consumer address as `Recipient`, the request as `InResponseTo`, and a `NotOnOrAfter` that has not passed | `confirmation`, `recipient`, `request`, `time` |
| 16 | `NotBefore` and `NotOnOrAfter` of the conditions respected when present, and an `AudienceRestriction` naming Hodor's entity identifier; every audience restriction present must name it | `time`, `audience` |
| 17 | The `NameID` has a value, in a format other than `transient` | `subject` |

Times are compared with one minute of tolerance for clocks that differ.

Hodor reads the NameID, attributes and session index from the single assertion in step 5. Each value must be covered directly by the signature or come from an authenticated, encrypted element covered by it.

### What Hodor takes from the response

| From | Becomes |
|---|---|
| `NameID` | The subject of the external identity. An identity provider should be set to send a persistent identifier: an email address changes, a `transient` one changes every time |
| The email attribute | The address, taken as vouched for only if the provider is set to [trust email](#when-a-provider-does-not-say-whether-it-vouches): SAML has no way of saying |
| The name attribute | The name |
| The [claim attributes](#claim-attributes) | The standard claims of a person created on first sign-in |
| The attributes the provider's [custom attributes](#custom-attributes-from-a-provider) name | The tenant's custom attributes of a person created on first sign-in |

From there everything is [as for any provider](#who-the-person-is).

## Claim attributes

A directory and a SAML identity provider have no standard names for a person's [standard claims](identity.md#standard-claims). An administrator names, for each claim the provider should give, the attribute that carries it: the provider's **claim attributes**, a JSON object from a claim to an attribute name ([Decision 0065](../../decisions/0065-where-the-standard-claims-come-from.md)).

```json
"claim_attributes": {
  "given_name": "givenName",
  "family_name": "sn",
  "phone_number": "telephoneNumber",
  "address.street_address": "street",
  "address.locality": "l",
  "address.postal_code": "postalCode"
}
```

- **The claims it may name** are `given_name`, `family_name`, `middle_name`, `nickname`, `profile`, `picture`, `website`, `gender`, `birthdate`, `zoneinfo`, `phone_number`, and the parts of the address, `address.formatted`, `address.street_address`, `address.locality`, `address.region`, `address.postal_code` and `address.country`. Each once.
- **An attribute name** follows the rule of the provider's other attribute names: for a directory a letter followed by letters, digits and hyphens, at most 64; for a SAML provider 1 to 255 characters without spaces. Two claims may name the same attribute.
- **A claim is the attribute's first value**, read as text and trimmed. A value that is not text, or breaks the claim's rule, is left out and the others are kept.
- **A telephone number from them is never verified**: neither says whether anyone checked it.
- Anything else refuses the provider with `federation.directory_invalid` or `federation.saml_invalid`, naming the rule.

A directory is asked for the attributes the claim attributes name, beside its subject, email and name attributes. A SAML response's claims are read when the response is checked, and kept with its answer until the sign-in finishes.

A request is answered once. A pending authorization is claimed by one response only, and is taken once when the sign-in is finished; a response that answers another sign-in's request is refused against this one's (`request`). The same response presented again, in the same browser or another, finds no request to answer (Threat-SAML-03).

## Custom attributes from a provider

Every provider, of every kind, may give a person it creates some of the tenant's [custom attributes](identity.md#custom-attributes). An administrator names, for each attribute the provider should give, what carries it: the provider's **custom attributes**, a JSON object from a custom attribute's name to the provider's own name ([Decision 0113](../../decisions/0113-custom-attributes.md)).

```json
"custom_attributes": {
  "department": "departmentNumber",
  "employee_number": "employeeNumber"
}
```

| Kind | What the provider's name is | How the value is read |
|---|---|---|
| `openid_connect` | A claim of the ID token, at its top level, such as `dept` | A string is read as text by the attribute's type; a number or a boolean is taken as it is |
| `github` | A member of the answer of `GET /user`, such as `company` or `location` | As for an ID token |
| `ldap` | An attribute of the person's entry, by the rule of the directory's other attribute names | Its first value, as text |
| `saml` | An attribute of the assertion, by the rule of the provider's other attribute names | Its first value, as text |

- **At most 50**, each custom attribute once. A custom attribute's name follows [its rule](identity.md#the-schema); two may name the same claim.
- **Names are not checked against the tenant's schema** when the provider is saved: the schema can change after. One the schema does not have gives nothing.
- **Taken leniently, at the first sign-in**, with the standard claims: a value that breaks the attribute's definition, a claim that is missing, empty, an object or a list, is left out, and the others are kept. A required attribute the provider does not give is not asked for. A later sign-in changes them only as the provider's [precedence](#keeping-a-person-up-to-date) says.
- **Text of at most 1024 characters** is read from a provider: past it, no definition could hold it.
- Anything else refuses the provider with `federation.custom_attributes_invalid`, naming the rule.

A directory is asked for these attributes too. A SAML response's custom attributes are read when the response is checked, and kept with its claims until the sign-in finishes.

## Keeping a person up to date

A provider gives a person's fields at the first sign-in, which creates the person. Whether a later sign-in through it brings them up to date is the provider's **precedence**: for each field, who wins between the provider and the person (Requirement-Federation-10, Issue-184, [Decision 0130](../../decisions/0130-providers-lifecycle-and-what-they-say.md)).

```json
"precedence": {
  "given_name": "provider",
  "family_name": "provider",
  "nickname": "person",
  "custom_attributes.department": "provider"
}
```

| Precedence | At the first sign-in | At every later sign-in through this provider |
|---|---|---|
| `once`, for every field the precedence does not name | Set from what the provider gives | Nothing: what Hodor did before Issue-184 |
| `person` | Set | Set only when the person has no value of it. A value the person has, whoever set it, the person, an administrator, SCIM or another provider, is never replaced nor removed |
| `provider` | Set | Replaced by what the provider gives. A field the provider gives no value of is removed. A value that breaks the field's rule is left out, the person's value is kept, and the record counts it |

**The fields** a precedence may name are those the provider's kind can give:

| Kind | Fields |
|---|---|
| `openid_connect`, `microsoft`, `linkedin` | `name`, `locale`, and every [standard claim](identity.md#standard-claims) by its name |
| `github` | `name`, `picture` and `website` |
| `facebook` | `name` |
| `ldap`, `saml` | `name`, and the standard claims its [claim attributes](#claim-attributes) give; the parts of the address together as `address` |
| `apple` | None: Apple gives the name only at the first authorization, so a precedence would remove it at the second |
| Every kind but `apple` | `custom_attributes.<name>` for each of the provider's [custom attributes](#custom-attributes-from-a-provider) |

- **`address` is one field**, its parts together, and **`phone_number` carries whether the provider vouches for it**: a number the provider replaces is verified only on its word, as at the first sign-in.
- **The email address is never brought up to date.** It is a login identifier, which changes only through [its confirmation](identity.md#changing-a-persons-email-address). An address a provider gives at a later sign-in is not read.
- **A field the kind cannot give, a custom attribute that is not among the provider's, a value other than the three, or a name given twice**, is refused with `federation.precedence_invalid`, naming the field. The precedence is checked against the provider's settings as they are after the change, so a `PATCH` that removes a custom attribute removes it from the precedence too, or is refused.

![Keeping a person up to date at a sign-in, between the browser, Hodor's server, the identity provider and the tenant's link, person, mapped groups and audit log: the browser comes back from the provider; Hodor checks the provider's answer; it finds the link; it writes each field the precedence lets it; it gives and takes away the mapped groups; it records what changed](../../images/diagrams/federation-keeping-up-to-date.svg)

1. The browser comes back from the provider and [finishes](#finishing).
2. Hodor checks the provider's answer as for any sign-in: the code, the token, or the SAML response, or the directory's bind.
3. Hodor finds the link of the provider and the subject, to a person who may sign in.
4. In the unit of work that marks the link used, before the session is answered, it writes each field the precedence lets it, through the identity context's use cases, leniently. The identity context records `identity.profile_changed` and `identity.attributes_changed` when something changed.
5. In the same unit of work it gives and takes away the [mapped groups](#groups-from-a-provider).
6. `federation.profile_synchronized` records how many fields changed and how many values were left out, never a name or a value, when something changed; `federation.groups_synchronized` the groups given and taken away. The person is signed in.

| Rule | Why |
|---|---|
| A sign-in that creates the person sets every field the provider gives, whatever the precedence | There is nothing of the person's to win over |
| An [automatic link](#automatic-linking) brings the fields up to date, as a later sign-in does | The provider's answer is at hand, in the same unit of work |
| A link made on the account page, or at a sign-in after the person proves the account, changes no field; the next sign-in through the provider does | The answer of the provider is not kept with a pending link, and linking never changed the person's profile |
| Two providers of one person each apply their own precedence; between two that both say `provider` for a field, the last sign-in wins | Each provider's word is about what it knows |
| Under `provider`, a person who changes the field on the account page sees it replaced at their next sign-in | The tenant said the provider is the truth for it. The account page does not yet say which fields a provider keeps |

## Groups from a provider

A provider's **group mappings** make a person a member of a group of the tenant for as long as a claim of the provider holds an exact value (Requirement-Federation-04, Issue-184, [Decision 0130](../../decisions/0130-providers-lifecycle-and-what-they-say.md)). What the group is given, roles of the tenant's resource servers through [assignments](authorization.md#assignments), entries of access control lists, claims in tokens, follows from the membership as for any member.

```json
"group_mappings": [
  { "claim": "groups", "value": "5f0c1e5a-1d2b-4a8e-9a43-0c1d2e3f4a5b", "group_id": "0193f2a8-…" },
  { "claim": "memberOf", "value": "cn=finance,ou=groups,dc=example,dc=com", "group_id": "0193f2a9-…" }
]
```

| Part | Rules |
|---|---|
| Claim | Named as the provider's names of [custom attributes](#custom-attributes-from-a-provider) are, by the rule of its kind: a claim of the ID token at its top level for `openid_connect` and `microsoft`, an attribute of the person's entry for `ldap`, an attribute of the assertion for `saml` |
| Value | 1 to 1024 characters, compared exactly with each value of the claim: no trimming, no change of case. Entra ID's `groups` are the groups' object identifiers; a directory's `memberOf` is a distinguished name written as the directory answers it |
| Group | A group of the tenant, by its identifier. It must exist when the mappings are saved |

- **At most 50 mappings**, and a claim, a value and a group appear together once. Several values may give one group, and one value several groups.
- **Only providers that can vouch for a group map them**: `openid_connect`, `microsoft` when it lists its organizations, `ldap` and `saml`. GitHub, Facebook, LinkedIn and Apple give nothing an organization controls: every field they give is typed by the person. A Microsoft provider that lets in any organization takes none, since any organization at Microsoft assigns its own people any role of the application (Threat-Federation-23).
- **Changing them needs `groups:write`** beside `identity-providers:write`: a mapping gives groups, and an administrator who may not change a group's members must not change them through a provider. A `POST` or a `PATCH` that gives `group_mappings` without it is refused with `403`.
- Anything else refuses the provider with `federation.group_mappings_invalid`, naming the mapping by its place in the list and the rule.

**The values of a claim** are every value it carries: a text, or a list of texts, of an ID token, anything else in the list skipped; every value of a directory's attribute; every `AttributeValue` of a SAML attribute. A value longer than 1024 characters matches nothing. A directory is asked for the attributes the mappings name. A SAML response's are read when the response is checked, and kept with its claims until the sign-in finishes.

### Giving and taking away

At every sign-in through the provider, the first included, and at an automatic link, Hodor works out from the claims the mapped groups the person belongs in, then, in the unit of work that signs them in:

- **gives** each of those groups the person is not a direct member of, through the identity context's use case for members, and records that this provider gave it, in `federation.mapped_membership`;
- **takes away** each group this provider gave the person that they no longer belong in: the record is removed, and the membership too, unless another provider's record holds it.

| Rule | Why |
|---|---|
| A membership the provider did not give is never taken away by it. A person already a direct member when the claim first names the group, because an administrator or SCIM made them one, is not recorded, and stays a member when the claim goes | Two sources of one group never fight: each takes away only what it gave |
| A claim that is absent is a person in none of its values, and the groups it gave are taken away | That is how a group is taken away with the claim |
| A claim Hodor cannot read changes nothing: a token that says the claim is elsewhere, as Entra ID does with `_claim_names` when a person is in more groups than a token holds; more than 1000 values; a value that is neither a text nor a list. Its mappings neither give nor take away, and the record counts it as unknown | A provider that cannot send a large claim must not take away every group of the people it is large for |
| An administrator who takes out a member the provider gave sees them given it again at their next sign-in through it | A mapping is the provider's word. The way to take that group from that person is the claim at the provider, or the mapping |
| Only direct membership is given; the [rules of groups](identity.md#groups-inside-groups) hold, and a group the mapping gives may be inside others | A mapped group is a group like any |

### What takes a mapped group away

| What | When |
|---|---|
| A sign-in through the provider whose claim no longer holds the value | In its unit of work |
| The person unlinks the provider, on the account page | In the unit of work of the unlink |
| The `unlink` policy of [disabling the provider](#disabling-a-provider) | In the unit of work of each batch |
| A mapping removed or changed so that it no longer gives the group | Through `hodor-worker`'s job `mapped_groups`, every minute: it finds the records of each provider whose group none of the provider's mappings gives any more, and takes those memberships away, 100 people at a time in their tenant's unit of work, recording `federation.groups_synchronized` with `through` `mapping_changed` |
| The group is deleted | The identity context takes every member out; the records that named it are removed at the person's next sign-in through the provider, or by the job `mapped_groups` |
| The person is [erased](identity.md#erasure) | Their records are removed with them |

The policies `keep` and `end_sessions` leave the groups a disabled provider gave: its people are still linked to it, and the groups are worked out again at their next sign-in if it is enabled again.

## Recipes

What to enter for the providers people ask for first. None of these is checked against the real provider in continuous integration; each was built from the provider's documentation.

| Provider | Kind | Issuer | Notes |
|---|---|---|---|
| Google | `openid_connect` | `https://accounts.google.com` | Says whether it vouches for an address |
| Microsoft Entra ID, one organization | `openid_connect` | `https://login.microsoftonline.com/{tenant identifier}/v2.0` | Use the organization's own tenant identifier, never `common` or `organizations`, which an `openid_connect` provider refuses because the description names another issuer. Does not say whether it vouches; set **trusts email** if the organization hands out the addresses |
| Microsoft, accounts of several organizations | `microsoft` | leave empty, or `https://login.microsoftonline.com/common/v2.0` to add personal accounts | List the organizations in `microsoft.allowed_tenants`, or set `microsoft.any_tenant`. Add the optional claim `xms_edov` to the ID token at Microsoft, or no address is vouched for. [Add Microsoft accounts](../../guide/identity-providers/add-microsoft-accounts.md) |
| Apple | `apple` | leave empty | The client identifier is the Services ID, the secret the `.p8` key, with `apple.team_id` and `apple.key_id`. [Add Sign in with Apple](../../guide/identity-providers/add-sign-in-with-apple.md) |
| GitHub | `github` | leave empty | |
| Facebook | `facebook` | leave empty | The client identifier is the App ID, the secret the App Secret. Creates nobody: people link it from the account page. [Add Facebook](../../guide/identity-providers/add-facebook.md) |
| LinkedIn | `linkedin` | leave empty | The application needs the product **Sign In with LinkedIn using OpenID Connect**. [Add LinkedIn](../../guide/identity-providers/add-linkedin.md) |
| GitLab.com | `openid_connect` | `https://gitlab.com` | An application marked **Confidential** with the scopes `openid`, `profile` and `email`. [Add GitLab](../../guide/identity-providers/add-gitlab.md) |
| GitLab Self-Managed or Dedicated | `openid_connect` | The instance's external address, with its path if it has one | As for GitLab.com. The instance needs a public address; leave **trusts email** off |
| Keycloak, one realm | `openid_connect` | `https://{host}/realms/{realm}` | |
| OpenLDAP | `ldap` | `ldaps://{host}` | Filter `(uid={identifier})`, subject attribute `entryUUID` |
| Active Directory | `ldap` | `ldaps://{host}` | Filter `(sAMAccountName={identifier})`, subject attribute `objectGUID` |
| Microsoft Entra ID, SAML | `saml` | `https://sts.windows.net/{tenant identifier}/` | Email attribute `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`, name attribute `http://schemas.microsoft.com/identity/claims/displayname`. Set the name identifier to a persistent one, not the address |
| Okta, SAML | `saml` | `http://www.okta.com/{identifier}`, as Okta shows it | Add attribute statements named `email` and `name`. Okta signs both the response and the assertion unless told otherwise; set the response to unsigned, since Hodor accepts exactly one signature |
| Active Directory Federation Services | `saml` | `http://{host}/adfs/services/trust` | Email attribute `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`, name attribute `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name` |
| Keycloak, SAML | `saml` | `https://{host}/realms/{realm}` | Enable **Sign assertions** and **Include AuthnStatement**. Leave **Sign documents** off. Use persistent name identifiers and map `email` and `name`. See the [local Keycloak test](../../development/test-environments.md#saml-with-keycloak). |
| Shibboleth | `saml` | The identity provider's entity identifier | Email attribute `urn:oid:0.9.2342.19200300.100.1.3`, name attribute `urn:oid:2.16.840.1.113730.3.1.241` |

In each, the address to register at the provider is the provider's callback address, which the administration interface and the command-line tool show; for Apple it is the form post address, which they show in its place. For a SAML provider it is Hodor's metadata address instead, which carries the assertion consumer address.

## Signing in through a provider

Signing in through a provider is an [alternative](authentication.md#alternatives) of the tenant's sign-in flow, named `external`: one step that establishes who is signing in and proves it. It ends in the same Hodor session as a password does.

![Signing in through a provider, between the browser, Hodor and the identity provider: the browser starts a sign-in and chooses a provider; Hodor keeps a pending authorization for this sign-in only and answers with the address at the provider; the browser goes there and signs in; the provider sends the browser back to Hodor's page with a code and the state; the browser finishes with them; Hodor takes the pending authorization, once, exchanges the code at the provider for the ID token, checks the token and finds or creates the user; Hodor answers signed in, or that it did not work](../../images/diagrams/federation-sign-in.svg)

Choosing a provider, `POST /interaction/sign-in/providers/{alias}`, is the limited endpoint `identity_provider` of [limits on requests](tenant.md#limits-on-requests): per address and per tenant, counted before anything is kept or any address of the provider is built. Each sign-in started can make Hodor check one answer of a provider, a SAML response about two milliseconds for the largest, so the bound per address is low, 60 a minute by default. Coming back from the provider is part of the interaction interface, the limited endpoint `interaction`.

### The pending authorization

When a person chooses a provider, Hodor keeps one **pending authorization** for their sign-in: what it needs to recognize the answer when the person comes back.

| Part | Rules |
|---|---|
| The sign-in it belongs to | A pending authorization belongs to one sign-in in progress, which belongs to one browser. Choosing a provider again replaces the pending authorization. One [for a link](#linking-from-the-account-page) belongs instead to one session and names its person |
| The provider | The answer is only ever checked against the provider the pending authorization was made for |
| The state | Only its SHA-256 hash is kept |
| The nonce and the PKCE verifier | The verifier is [kept encrypted](../../security/secrets-at-rest.md), for the purpose `federation.code_verifier` |
| The address to come back to | `{public address}/tenants/{slug}/account/providers/{alias}/callback`: a page of Hodor, one per provider. This is the address to register at the provider. On a [tenant's host](tenant.md#a-tenants-host) it is the host's, and the pending authorization records which ([a provider's addresses on a tenant's host](#a-providers-addresses-on-a-tenants-host)) |
| Expiry | Ten minutes, like the sign-in |

**A pending authorization is used once.** Finishing takes the pending authorization away before anything is checked, so whatever the outcome, the same answer from a provider cannot be presented twice.

**One that is never finished is removed once it has expired.** A person who leaves for a provider and never comes back leaves a pending authorization behind. `hodor-worker` removes expired pending authorizations every minute, as [a cleanup job](../multi-tenancy.md#cross-tenant-operations): its connection as a member of `hodor_platform` only finds the tenants that have some, and each tenant's are then removed inside that tenant, as the application role, a batch at a time. An expired pending authorization can no longer be finished anyway, so removing it changes nothing a person can see.

The person comes back to a page, not to an interface: the cookie that ties a sign-in to its browser is not sent when another site sends the browser to Hodor, so the page that opens is what presents the code, from Hodor's own origin.

### A provider's addresses on a tenant's host

A tenant that has a [host](tenant.md#a-tenants-host) is signed in to at two addresses ([Decision 0131](../../decisions/0131-a-tenants-own-host.md)), and a provider is sent the addresses of the one the sign-in is on:

| Address | At the installation's address | On the tenant's host |
|---|---|---|
| The address to come back to | `{public address}/tenants/{slug}/account/providers/{alias}/callback` | `https://{host}/account/providers/{alias}/callback` |
| Apple's form post address | `{public address}/tenants/{slug}/interaction/sign-in/providers/{alias}/form-post` | `https://{host}/interaction/sign-in/providers/{alias}/form-post` |
| SAML's assertion consumer address | `{public address}/tenants/{slug}/interaction/sign-in/providers/{alias}/saml` | `https://{host}/interaction/sign-in/providers/{alias}/saml` |
| Hodor's SAML entity identifier and metadata | `{public address}/tenants/{slug}/interaction/sign-in/providers/{alias}/saml/metadata` | The same: one service provider for the identity provider, whose metadata names an assertion consumer at each address |

- **The pending authorization records the host** of the sign-in, or none for the installation's address (migration 0193), so that the code is exchanged with the redirect address it was sent with, and an answer that arrives at the other address finds no pending authorization.
- **The administrator registers both addresses at the provider**, or the host's alone when people sign in only there. The administration interface shows the host's as `host_callback_address` beside `callback_address` ([the administration interface](../../api/admin-api.md#identity-providers)).
- **A SAML response** must name, in its `Destination` and its subject confirmation's `Recipient`, the assertion consumer address of the sign-in's own address; its audience is the one entity identifier.

### Finishing

Finishing is refused, in the same words as a wrong password, when:

- there is no pending authorization for this sign-in, or it has expired;
- the state is not the one of the pending authorization. This is what stops an answer obtained by someone else from being finished in a victim's browser (Threat-Federation-03);
- the provider named is not the pending authorization's, or is disabled;
- the provider refuses the code, or the ID token fails [a check](#when-the-person-comes-back);
- the person cannot be let in, by the rules below.

A refusal counts against the sign-in like a rejected step, and leaves the sign-in waiting for the step it was waiting for. The person is told nothing of the reason. It is recorded as the event `federation.sign_in_refused`, which reaches the audit log, so that an administrator can see why somebody could not get in.

### Who the person is

The link is looked up by the provider and the token's subject, and by nothing else.

| Situation | What happens |
|---|---|
| The external identity is linked to a user who may sign in | That user is signed in, after the provider brings their fields up to date as its [precedence](#keeping-a-person-up-to-date) says and gives and takes away its [mapped groups](#groups-from-a-provider) |
| It is linked to a user who may not sign in: suspended, deactivated, pending | Refused |
| It is not linked, the provider vouches for an email address (or gives one and is set to trust email), and a user of the tenant has that address | **A collision.** The provider links the identity by itself only under [automatic linking](#automatic-linking); otherwise the step is refused and the person is asked to prove the account in the same sign-in, as [linking at a sign-in](#linking-at-a-sign-in) says. Whether or not the provider creates users |
| It is not linked, the provider creates users, and the provider vouches for an email address that no user of the tenant has (or gives one and the provider is set to trust email) | A user is created with that address, already verified, and the name, language, [standard claims](identity.md#standard-claims) and [custom attributes](#custom-attributes-from-a-provider) the provider gave, and the [mapped groups](#groups-from-a-provider) its claims name; the external identity is linked to it. All in one unit of work: a user without its link, or a link without its user, is never stored. A later sign-in changes them only as the provider's [precedence](#keeping-a-person-up-to-date) says |
| It is not linked, and the provider does not create users | Refused, unless it is a collision |
| It is not linked, and the provider gives no email address or does not vouch for it | Refused. A user needs a login identifier, and an address nobody vouches for is not one |

**The external identity is never let into an existing account because of an email address** (Threat-Federation-01). An email address at a provider proves control of a mailbox at best, at some time, according to that provider. Letting it into an account that already exists would make every provider a tenant adds a way into every account of the tenant. Connecting an external identity to an existing account needs proof of both: the person proves the account [at the sign-in](#linking-at-a-sign-in) or by being signed in [on the account page](#linking-from-the-account-page), or the tenant has named the provider authoritative for a domain it verified ([automatic linking](#automatic-linking)).

### Linking at a sign-in

When an identity arrives whose address an account of the tenant has, and the provider does not link it by itself, the person proves the account in the same sign-in, and the identity is linked when that sign-in completes (Issue-183, [Decision 0127](../../decisions/0127-linking-with-proof-of-control.md)).

![Linking at a sign-in, between the person's browser, Hodor and the identity provider: the browser comes back from the provider and finishes; Hodor finds no link, finds an account with the address the provider vouched for, keeps a pending link for the sign-in and refuses the step; the answer says a link waits; the person signs in to the account with its password or passkey, and its second factor; when the sign-in completes as that account, Hodor takes the pending link and links the identity, then answers signed in](../../images/diagrams/federation-linking-at-sign-in.svg)

1. The browser comes back from the provider and [finishes](#finishing): the provider's answer passes every check.
2. Hodor finds no link for the provider and the subject, and finds a user of the tenant with the address the provider vouched for.
3. Hodor keeps a **pending link** for this sign-in: the provider, the subject and that user, for ten minutes. The step is refused as any refusal is, counted against the sign-in, and recorded as `federation.sign_in_refused` with the reason `email_belongs_to_a_user`.
4. The answer says that a link waits, with the provider's alias and display name and nothing else: not the address, not the account. The sign-in page asks the person to sign in to their account.
5. The person signs in in the same sign-in, with the account's password or one of its passkeys, or through a provider already linked to it, and gives every step the account asks after it, its second factor included.
6. When the sign-in completes, before the session is answered, Hodor takes the pending link away and links the identity to the account, recording `federation.identity_linked` with `through` `sign_in` and `proof` `password`, `passkey` or `another_provider`.
7. The person is signed in. From then on the provider signs them in to that account.

| Rule | Why |
|---|---|
| The account is proved by its own way in: its password, a passkey, or a provider already linked to it. A code or a link by email does not count; a sign-in completed with it alone completes, and links nothing (`not_proved`) | The provider vouched for the mailbox already: a proof by email would be a link on the address alone (Threat-Federation-01) |
| The proof is the sign-in itself, with every step it asks | The account's second factor, its limits on guessing, its lockout and its [routing](#how-the-server-holds-the-route) hold as at any sign-in |
| The link is made only for the account of the pending link. A sign-in that completes as anyone else links nothing (`another_person`) | Nobody links an identity into an account other than the one whose address the provider vouched for |
| A pending link is taken once, when the sign-in completes; an expired one links nothing (`expired`), and the worker removes those never finished | The same answer of a provider cannot be linked twice |
| An identity linked to anyone meanwhile is not linked again (`already_linked`) | It belongs to one user |
| Every refusal of a link at a sign-in is recorded in `federation.link_refused`, with its reason, and the sign-in completes as it would have without it | The person signed in; only the link did not happen |

**A routing rule still holds.** A person whose domain a rule keeps from Hodor's own ways cannot prove the account with its password or passkey. They prove it through a provider already linked to it, or the tenant names its domain on the organization's provider for [automatic linking](#automatic-linking).

**What the answer tells.** A person who comes back from a provider with an address an account has learns that the tenant has an account with that address, which the provider vouched is theirs. A provider set to trust every address it gives, when anyone can type an address there, would tell anyone; the [security posture](tenant.md#the-security-posture) reports such a provider as `identity_provider_trusts_email`.

### Automatic linking

A provider links an identity to an existing account by itself, at a collision, only when an administrator named the domain of the address among the provider's **automatic linking domains**. Naming a domain is the tenant's statement that the provider is authoritative for that domain's addresses: its own Entra ID tenant for its own domain, for example. It is linked by itself when all of these hold, and the person is asked to [prove the account](#linking-at-a-sign-in) otherwise:

1. The domain of the address, after its last `@`, lowercased and without a final dot, is one of the provider's automatic linking domains.
2. The tenant holds that domain verified, `verified` or `failing` ([the states of a domain](tenant.md#the-states-of-a-domain)). A domain only claimed, or held by another tenant, links nothing.
3. The provider vouches for the address: `email_verified` exactly `true`, or the provider is set to trust email.
4. The account's address is verified: its owner proved the mailbox, by registering, recovering a password or confirming a change of address, or the provisioning client or the provider that gave the account vouched for it. An address an administrator typed when creating a person is not verified until its owner recovers a password.
5. The account may sign in.
6. Every link the account already has is to a provider whose automatic linking domains name the same domain.

The identity is then linked in the unit of work that signs the person in, and `federation.identity_linked` records `through` `sign_in` and `proof` `trusted_domain`. A Microsoft provider that lets in any organization cannot name automatic linking domains, since any organization at Microsoft gives its people any address, and neither can a provider of the kind `facebook` or `linkedin` (`federation.facebook_invalid`, `federation.linkedin_invalid`), where anybody registers with any address and which no tenant can call authoritative for its domain; an address of Apple's [private relay](#the-private-relay) never matches a domain the tenant verified.

### Accounts made in advance

Threat-Federation-02 is an account made with someone else's address before they arrive through a provider, so that their identity lands in an account its maker still holds. In Hodor nobody registers with an address they do not read: [registration](authentication.md#registration) creates the account only from the link in the mailbox, and a changed address is a login identifier only once it is confirmed. An account can still hold someone else's address when an administrator or a provisioning client typed it, or when a provider set to trust every address it gives created it.

- **Automatic linking never enters such an account.** An address an administrator typed is not verified (condition 4), and an account a provider created holds that provider's link, which is not trusted for the domain (condition 6).
- **Linking by proof needs the account's own way in.** The person the provider vouched for is asked to sign in to the account. Its maker holds its password or its link; the person does not, and nothing is linked. Proving the mailbox is never enough.

The person whose address it is can still recover the account's password through their mailbox, as for any account, and then link: the account's links and passkeys stay, and the account page lists every link, so the person sees and unlinks one they do not know.

### What is recorded

A sign-in through a provider is recorded in the session with the method `external`, and counts as one factor: Hodor does not know how the provider convinced itself. The audit log holds `authentication.succeeded` with that method, for a first sign-in `identity.user_created` and `federation.identity_linked` with the proof `new_person`, and for an [automatic link](#automatic-linking) `federation.identity_linked` with the proof `trusted_domain`.

## Routing and home realm discovery

A tenant's **routing rules** send each person to the right way in: the people of an organization to the organization's own provider, by the domain of their address; the people of one application to the providers that application offers; the people of a network to the provider that serves it. Finding a person's provider from their address is **home realm discovery** (Requirement-Federation-07, Issue-182, [Decision 0125](../../decisions/0125-routing-and-home-realm-discovery.md)). A domain routes only once the tenant has proved it controls it, as a [verified domain](tenant.md#verified-domains).

![Home realm discovery, between the sign-in page, Hodor and the organization's provider: the page asks for the route before an address and is answered; the page asks for the route of the address the person typed; Hodor tries the rules of the sign-in's application, then the tenant's, with the domains this tenant holds verified; it answers one provider and no password; the page chooses that provider and is answered its address; the browser goes to the organization's provider, where the person signs in](../../images/diagrams/home-realm-discovery.svg)

1. When the sign-in page opens, it asks for the route before any address, `GET /interaction/sign-in/route`.
2. Hodor answers what the page offers first: the providers, whether Hodor's own ways are allowed, and whether the tenant routes by the domain of an address.
3. The person types their address, and the page asks for its route, `POST /interaction/sign-in/route`, before it submits the identifier.
4. Hodor tries the rules of the sign-in's application, then the tenant's, and reads whether this tenant holds `example.com` verified.
5. A rule sends `example.com` to one provider and allows no password.
6. The page chooses that provider, as a person who pressed its button would, and is answered the address at the provider.
7. The browser goes to the organization's provider, where the person signs in. From there the sign-in is [any sign-in through a provider](#signing-in-through-a-provider).

### A routing rule

| Part | Rules |
|---|---|
| Identifier | Generated; never changes |
| Name | What administrators read, such as "Example's people". 1 to 64 characters |
| Priority | 1 to 1000; 100 unless given. Lower is tried first |
| Application | The application of the tenant whose sign-ins it applies to, by its identifier; none for a rule of the tenant, which applies to every sign-in. An identifier the tenant has no application of matches no sign-in |
| Domains | At most 20 domain names, each once, written as [the names of verified domains](tenant.md#names-of-domains) are: lowercased, without a final dot, an internationalized name in its `xn--` form. A domain covers its name alone, not its subdomains. None unless given |
| Networks | At most 20 ranges of IP addresses, IPv4 or IPv6, each once, written as CIDR, such as `203.0.113.0/24` or `2001:db8::/32`; an address alone is a range of one. The bits after the prefix must be zero. None unless given |
| Providers | At most 10 of the tenant's providers, by alias, each once, in the order the page offers them. A directory may be one: the page then shows its form. None unless given |
| Hodor's own ways | Whether a person this rule routes may sign in with a password, a passkey, or a code or a link by email. No unless given |

- **A rule offers something**: at least one provider, or Hodor's own ways.
- **A tenant has at most 50 rules.**
- A change replaces the whole rule, and is refused if someone else changed it meanwhile (`federation.routing_rule_modified_concurrently`). Removing a rule removes it; nothing else names it.

### Which rule decides

A rule **matches** a sign-in when each of its criteria holds. A criterion it leaves empty holds for every sign-in.

| Criterion | Holds when |
|---|---|
| Application | The sign-in is made for that application |
| Domains | An address was given, the domain after its last `@`, lowercased and without a final dot, is one of the rule's, and this tenant holds that domain verified: `verified` or `failing` ([the states of a domain](tenant.md#the-states-of-a-domain)). A domain that is unverified, claimed by this tenant and not proved, or held by another tenant, matches nothing. Never for an address of Apple's private relay, under `privaterelay.appleid.com`, which is Apple's and not an organization's ([the private relay](#the-private-relay)) |
| Networks | The [client address](../../api/api-spec.md#the-client-address) the sign-in comes from is in one of the ranges |

**The first rule that matches decides.** The rules of the sign-in's application are tried first, then the tenant's; within each, by priority, lowest first, then oldest first. A rule of one application is never tried for a sign-in of another.

**The application of a sign-in** is read on the server, never from the page: it is the application of the client whose [pending authorization request](oauth.md#signing-in-and-coming-back) the browser holds when the sign-in starts, kept with the sign-in. A sign-in started with no such request, on the account page, has none, and only the tenant's rules are tried for it.

**Before an address is given**, a rule with domains cannot match. A rule without domains can, which is how a rule of an application, or of a network, chooses what the page offers from the start.

### The route

What the first rule that matches decides is the **route** of the sign-in:

| | Providers offered | Hodor's own ways |
|---|---|---|
| No rule matches | Every enabled provider of the tenant, as the [list of providers](../../api/interaction-api.md#signing-in-through-an-identity-provider) answers | Allowed |
| A rule matches | The rule's providers that are enabled, in its order. A disabled one is left out | As the rule says |

A rule whose providers are all disabled, and which does not allow Hodor's own ways, offers nothing: the page says that the organization's provider cannot be reached, and nobody it routes signs in until an administrator enables one or changes the rule. It never falls back to a password.

### How the sign-in page follows the route

The page asks for the route when it opens and again with the address the person types, before it submits the identifier; [the hosted pages](../hosted-pages.md#being-sent-to-ones-organizations-provider) say what it shows. One provider and no Hodor's own ways sends the person to the provider at once. Several providers, or one with Hodor's own ways, shows those providers, and a way on to the password when the rule allows it. A route that allows Hodor's own ways and offers no provider goes on to the password as before.

An application may name the person or their organization in its request: `login_hint`, an address, and `domain_hint`, a domain, which the [authorization endpoint](oauth.md#what-a-request-may-ask-of-the-sign-in) keeps and passes to the page. The page asks for the route of the hint when it opens and follows it at once only to one provider without Hodor's own ways; otherwise it shows the form with the address filled in. A hint chooses nothing the person could not choose by typing it, since the server decides the route of what the hint says exactly as of what is typed.

### How the server holds the route

The page is never what keeps a rule. Every way in that reads an address, or finds a person, asks the route itself, with the sign-in's application and the address the request comes from:

| Way in | What the route decides | When Hodor's own ways are not allowed |
|---|---|---|
| The [identifier step](authentication.md#the-built-in-flow) | The route of what was typed: its domain when it is an address, none otherwise | Refused with `403` and `authentication.method_not_offered`; the sign-in does not move |
| The password, the passkey | The route of the person's own email address, found by the step, whatever was typed: a username or a passkey does not go around a rule of the person's domain | Rejected exactly as a wrong password or a wrong answer is, after the same work, and counted as one |
| Asking for a code or a link by email | The route of the address given | Refused with `403` and `authentication.method_not_offered`; nothing is sent |
| [Registration and password recovery](authentication.md#registration-and-password-recovery), asked for | The route of the address given, with no application | Refused with `403` and `authentication.method_not_offered`; nothing is sent |
| [Signed in at the end](authentication.md#signed-in-at-the-end) of a registration or a recovery | The route of the person's address, with no application | The person is not signed in; the sign-in answers `failed` |

**Choosing a provider is not limited by a rule.** Every enabled provider of the tenant can still be chosen, by its button when the page shows it or by its address; the person proves who they are at the provider. A rule chooses what the page offers, and whether Hodor's own ways are allowed.

**A session already open is not asked again.** A rule holds for the sign-ins it matches. A person who already has a session, made for another application or on the account page, signs in to an application with it as every session is used, whatever the application's rules say. A tenant that must keep the people of a domain from Hodor's own ways altogether writes the rule for the tenant, which every sign-in tries (Threat-Federation-18).

### What discovery tells

Discovery answers anyone who opens a tenant's sign-in page, so it is written to tell nothing that page did not already show (Threat-Federation-17):

- **Nothing about accounts.** A route depends only on the domain of the address, the application, the network and the tenant's rules. Two addresses of one domain have the same route whether anyone has them or not. When Hodor's own ways are allowed, the identifier step answers every identifier the same, as it always has; when they are not, it is refused for every address of the domain alike. A person a rule routes who types the right password is rejected as a wrong password is.
- **Nothing about other tenants.** A tenant reads only the domains it holds itself, from `platform.verified_domain` under its own identifier. An address of a domain another tenant holds is answered as an address of any domain no rule routes: the default route. No answer names a rule, a domain or a tenant.
- **Counted.** Every request to the route is a request of the interaction interface, the limited endpoint `interaction` of [limits on requests](tenant.md#limits-on-requests), per address and per tenant.

### Operations on routing rules

| Operation | What it does |
|---|---|
| Create | Adds a rule. Refused when it breaks a rule of its parts (`federation.routing_rule_invalid`), names a provider the tenant does not have (`federation.routing_rule_invalid`, naming the alias), or would be the fifty-first (`federation.too_many_routing_rules`) |
| Replace | Replaces every part of a rule but its identifier |
| Remove | Removes a rule |
| Get, list | Read the rules, the list ordered by priority, then oldest first |
| Route | The route of one sign-in, from its application, the address it comes from and the address or domain given, if any |

### Command-line tool

| Command | What it does | Prints |
|---|---|---|
| `hodor-cli routing list --tenant <slug>` | Lists the tenant's rules, by priority, then oldest first | One line per rule: `<id> <priority> <name>`, then `application <id or ->`, `domains <names separated by commas or ->`, `networks <ranges or ->`, `providers <aliases or ->` and `own-ways <on\|off>` |
| `hodor-cli routing add --tenant <slug> --name <name> [--priority <1 to 1000>] [--application <id>] [--domain <name>]… [--network <range>]… [--provider <alias>]… [--own-ways <on\|off>]` | Adds a rule; `--domain`, `--network` and `--provider` may each be given several times | The rule's line |
| `hodor-cli routing change --tenant <slug> --rule <id> --name <name> [the same options]` | Replaces a rule: what is not given is empty, or off | The rule's line |
| `hodor-cli routing remove --tenant <slug> --rule <id>` | Removes a rule | `<id> removed` |

The commands act as Hodor itself and record the same events as the administration interface.

## Events

| Event | When | Carries |
|---|---|---|
| `federation.provider_created` | A provider was added | Its identifier, alias and kind |
| `federation.provider_changed` | Its settings were changed | Its identifier and alias, and `settings`, the names of the settings changed, such as `group_mappings`, `precedence` or `on_disable`, never their values |
| `federation.provider_secret_changed` | Its secret was replaced | Its identifier and alias |
| `federation.provider_disabled` | It was disabled, or disabled again with another policy | Its identifier and alias, and `policy`, the [disable policy](#disabling-a-provider) of this time |
| `federation.provider_enabled` | It was enabled | Its identifier and alias |
| `federation.provider_policy_applied` | A run of `end_sessions` or `unlink` reached the last person, or was stopped by enabling the provider | Its identifier and alias, `policy`, `people`, how many people it reached, and `complete`, `false` when it was stopped |
| `federation.identity_linked` | A link was made | The provider, the user, `through`, where: `sign_in` or `account_page`, and `proof`, how the account was proved: `new_person` when the sign-in created the person, `password`, `passkey` or `another_provider` when the person proved it [at a sign-in](#linking-at-a-sign-in), `trusted_domain` for [automatic linking](#automatic-linking), `recent_sign_in` on the account page. Not the subject |
| `federation.identity_unlinked` | A link was removed | The provider, the user, `through`: `account_page`, with `proof` `recent_sign_in`, or `provider_disabled`, with `proof` `administrator`, for a link the `unlink` policy removed |
| `federation.profile_synchronized` | A sign-in after the first changed a field of the person, as the provider's [precedence](#keeping-a-person-up-to-date) says | The provider, the user, `changed` and `left_out`, how many fields changed and how many values were left out. Never a name or a value |
| `federation.groups_synchronized` | A sign-in, an unlink, a policy or a changed mapping gave or took away a [mapped group](#groups-from-a-provider) | The provider, the user, `added` and `removed`, group identifiers, `unknown_claims`, how many claims could not be read, and `through`: `sign_in`, `unlink` or `mapping_changed` |
| `federation.link_refused` | Linking from the account page, or a link waiting at a sign-in, was refused | The provider, the user who tried, and the reason as a fixed name such as `state_mismatch`, `another_person`, `already_linked`, `not_proved` or `expired` |
| `federation.sign_in_refused` | A sign-in through a provider was refused | The provider, the reason as a fixed name such as `state_mismatch` or `email_belongs_to_a_user`, and what the check of the provider's answer said when that is the reason |
| `federation.routing_rule_created`, `federation.routing_rule_changed`, `federation.routing_rule_removed` | A [routing rule](#a-routing-rule) was added, replaced or removed | Its identifier and name |

Sessions a disable policy ends record `session.revoked` with the reason `provider_disabled`, and the OAuth context records its revocations with the same reason. A mapped group given or taken away is also recorded by the identity context, as `identity.group_member_added` or `identity.group_member_removed`.

No event carries a secret. No event carries a subject either: it identifies a person at another organization, and events are kept for a long time and read by many.

## Errors

| Code | Kind | When |
|---|---|---|
| `federation.alias_invalid`, `federation.display_name_invalid`, `federation.issuer_invalid`, `federation.client_id_invalid`, `federation.client_secret_invalid`, `federation.scopes_invalid`, `federation.subject_invalid` | Invalid | A value breaks its rule above |
| `federation.alias_taken` | Conflict | The tenant already has a provider with this alias |
| `federation.too_many_providers` | Conflict | The tenant already has 20 |
| `federation.provider_not_found` | Not found | No provider has this identifier or alias in this tenant |
| `federation.provider_modified_concurrently` | Conflict | Someone else changed the provider first |
| `federation.identity_already_linked` | Conflict | The external identity already belongs to a user |
| `federation.link_not_found` | Not found | There is no such link, or not one of this person |
| `federation.automatic_linking_invalid` | Invalid | A provider's automatic linking domains break their rule, or are given for a Microsoft provider that lets in any organization |
| `federation.link_refused` | Invalid | Linking from the account page was refused: the pending authorization was missing, expired or another's, or the provider's answer did not pass a check. The reason is recorded, never answered |
| `federation.last_way_in` | Conflict | Unlinking would leave the person no way in |
| `federation.provider_unavailable` | Unavailable | The provider did not answer, or answered something that cannot be used: no description, a description for another issuer, no keys |
| `federation.directory_invalid` | Invalid | A directory's base, filter or attribute name breaks its rule |
| `federation.saml_invalid` | Invalid | Invalid SAML sign-on address, logout address, signing certificates or attribute name. The detail gives the certificate error when applicable, such as `key_too_short` |
| `federation.custom_attributes_invalid` | Invalid | A provider's [custom attributes](#custom-attributes-from-a-provider) break their rules |
| `federation.precedence_invalid` | Invalid | A provider's [precedence](#keeping-a-person-up-to-date) names a field its kind cannot give or a custom attribute it does not give, gives a value other than `provider`, `person` and `once`, or is given for Apple; the detail names the field |
| `federation.group_mappings_invalid` | Invalid | A provider's [group mappings](#groups-from-a-provider) break a rule, name a group the tenant does not have, or are given for a kind that cannot map groups; the detail names the mapping by its place and the rule |
| `federation.disable_policy_invalid` | Invalid | A disable policy, the provider's or the one given to disable it, is not `keep`, `end_sessions` or `unlink` |
| `federation.apple_invalid` | Invalid | An Apple provider's team identifier or key identifier breaks its rule, a key identifier is given without a key, or Apple's settings are given for another kind |
| `federation.facebook_invalid` | Invalid | A Facebook provider is set to create users or to trust email, or a custom attribute names something that is not a field of the Graph interface |
| `federation.linkedin_invalid` | Invalid | A LinkedIn provider is set to trust email |
| `federation.microsoft_invalid` | Invalid | A Microsoft provider's issuer does not end in `/organizations/v2.0` or `/common/v2.0`, its allowed tenants break their rule, it both lists them and lets in any, or neither, or it trusts email while letting in any organization; or Microsoft's settings are given for another kind |
| `federation.directory_not_allowed` | Forbidden | The directory's host and port are not on the installation's list |
| `federation.identity_not_verified` | Unauthenticated | The provider's answer does not establish who the person is: the code was refused, or the ID token failed a check |
| `federation.routing_rule_invalid` | Invalid | A [routing rule](#a-routing-rule) breaks a rule of its parts, or names a provider the tenant does not have; the detail names which |
| `federation.too_many_routing_rules` | Conflict | The tenant already has 50 routing rules |
| `federation.routing_rule_not_found` | Not found | No routing rule has this identifier in this tenant |
| `federation.routing_rule_modified_concurrently` | Conflict | Someone else changed the routing rule first |

## Ports

| Port | What it is for |
|---|---|
| `ProviderStore` | Stores identity providers, and finds a page of a list's query |
| `LinkStore` | Stores links |
| `PendingAuthorizationStore` | Stores the pending authorization of a sign-in in progress |
| `PendingLinkStore` | Stores the [pending link](#linking-at-a-sign-in) of a sign-in in progress, and takes it once |
| `SecretBox`, from the kernel | Seals and opens client secrets and PKCE verifiers |
| `HttpClient`, from the kernel | Every request to a provider |
| `HeldKeys` | Hands Apple's private key to the key provider, and has the key provider sign with it. Filled by the composition roots with the keys context's `ImportedKeys`; the federation context does not depend on the keys context |
| `SignatureVerifier`, from the kernel | Checks the signature of an ID token. Hodor implements no cryptography of its own |
| `DirectoryClient` | Searches a directory and binds to it. Implemented by `hodor-adapters-ldap` |
| `LockoutPolicy` | The tenant's rules for counting attempts, which belong to the tenant context |
| `RoutingRuleStore` | Stores routing rules |
| `PersonSessions` | Ends every session of a person and revokes every grant, with the refresh token families and access tokens issued from them, with a reason, in the caller's unit of work. Filled by the composition roots with the object that answers the identity context's `PersonAccess`; the federation context depends on neither the session nor the OAuth context |
| `MappedMembershipStore` | Stores which groups a provider gave which person, finds those of a person and those no mapping backs any more, and removes them |
| `VerifiedDomains` | Whether this tenant holds a domain verified, which belongs to the tenant context: read from `platform.verified_domain` under the tenant's own identifier |

The federation context answers the authentication context's port `SignInRouting`, through which every way in that reads an address [asks the route](#how-the-server-holds-the-route), and its port `SignInCompletion`, through which a sign-in that completes [makes the link](#linking-at-a-sign-in) that waited for it.

The checks of a SAML response are not behind a port: they are computation on text, with no input or output, in the crate `hodor-saml`, the only crate allowed to depend on an XML library.

Members are given and taken away through the identity context's use cases for groups, which the federation context already depends on for users, in the caller's unit of work.

Each store has an implementation in memory, behind the crate's `testing` feature, and one on PostgreSQL. Both pass the same contract suite, which includes the tenant isolation cases.

## Storage

All tables are under [forced row-level security](../multi-tenancy.md#isolation-by-layer).

### `federation.identity_provider`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `alias` | `text` | Unique with `tenant_id` |
| `kind` | `text` | `openid_connect`, `github`, `apple`, `microsoft`, `facebook`, `linkedin`, `ldap` or `saml`. `facebook` and `linkedin` added by migration 0183, which also holds that a `facebook` provider neither creates users nor trusts email, and a `linkedin` provider does not trust email |
| `display_name`, `issuer`, `client_id` | `text` | The client identifier is empty for `saml` |
| `client_secret` | `bytea` | The sealed secret |
| `scopes` | `text[]` | |
| `creates_users`, `trusts_email` | `boolean` | |
| `automatic_linking_domains` | `text[]` | At most 20 domain names, lowercased; empty when none. Added by migration 0184 |
| `status` | `text` | `enabled` or `disabled` |
| `created_at`, `updated_at` | `timestamptz` | |
| `version` | `integer` | For optimistic locking |
| `directory_base`, `directory_filter`, `directory_subject_attribute`, `directory_email_attribute`, `directory_name_attribute` | `text` | All present for `ldap`, all absent otherwise |
| `saml_additional_certificates` | `text[]` | Up to three additional pinned certificates during a key change |
| `saml_single_logout_address` | `text` | Optional HTTPS Redirect address of the upstream identity provider |
| `saml_single_sign_on_address`, `saml_certificate`, `saml_email_attribute`, `saml_name_attribute` | `text` | All present for `saml`, all absent otherwise. The certificate in PEM |
| `claim_attributes` | `jsonb` | The [claim attributes](#claim-attributes) of a directory or a SAML provider, an object of at most 17 members; an empty object for every other kind. Added by migration 0099 |
| `custom_attributes` | `jsonb` | The [custom attributes](#custom-attributes-from-a-provider) of a provider of any kind, an object of at most 50 members of text, `{}` when none. Added by migration 0159 |
| `apple_team_id`, `apple_key_id` | `text` | Both present for `apple`, both absent otherwise. Added by migration 0180 |
| `apple_key_version`, `apple_key_provider`, `apple_key_material`, `apple_key_public` | `uuid`, `text`, `bytea`, `jsonb` | [Apple's private key](#apples-private-key) as the key provider answered it: the identifier it was imported for, the provider's name, the material only that provider can use, and the public key as a JSON Web Key. All present for `apple`, all absent otherwise; the client secret of an Apple provider is an empty one sealed. Added by migration 0180 |
| `microsoft_allowed_tenants`, `microsoft_any_tenant` | `text[]`, `boolean` | Both present for `microsoft`, both absent otherwise: 1 to 100 lowercase UUIDs and `false`, or none and `true`. Added by migration 0180 |
| `on_disable` | `text` | `keep`, `end_sessions` or `unlink`; `keep` for every provider made before. Added by migration 0190 |
| `precedence` | `jsonb` | The [precedence](#keeping-a-person-up-to-date), an object of at most 64 members, each `provider`, `person` or `once`; `{}` when none. Added by migration 0190 |
| `group_mappings` | `jsonb` | The [group mappings](#groups-from-a-provider), an array of at most 50 objects of `claim`, `value` and `group_id`; `[]` when none, and always for `github`, `facebook`, `linkedin` and `apple`. Added by migration 0190 |
| `policy_run`, `policy_run_after`, `policy_run_people`, `policy_run_started_at` | `text`, `uuid`, `integer`, `timestamptz` | The run of a [disable policy](#disabling-a-provider) in progress: `end_sessions` or `unlink`, the last person done, or absent before the first batch, how many people were reached, and when it started. The policy, the count and the start all present or all absent, and present only while the provider is disabled. Added by migration 0190 |

### `federation.external_identity`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `provider_id`, `subject` | `uuid`, `uuid`, `text` | Primary key. The provider is a foreign key within the tenant |
| `id` | `uuid` | The link's identifier, unique in the tenant. Added by migration 0170, which gave each link made before one |
| `user_id` | `uuid` | A user of the identity context; deliberately not a foreign key, since contexts do not reference each other's tables |
| `linked_at`, `last_used_at` | `timestamptz` | |

### `federation.pending_authorization`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `transaction_id` | `uuid` | Primary key: one pending authorization per sign-in in progress, or, for a link, per session. The sign-in belongs to the authentication context and the session to the session context; deliberately not a foreign key |
| `link_user_id` | `uuid` | The person a link is for; absent for a sign-in. Added by migration 0170 |
| `provider_id` | `uuid` | Foreign key within the tenant |
| `state_hash` | `bytea` | SHA-256 of the state |
| `nonce`, `redirect_uri` | `text` | For SAML the nonce holds the identifier of the request. For Apple the address is the form post address |
| `code_verifier` | `bytea` | The sealed PKCE verifier. For SAML and Apple, which have none, an empty secret sealed |
| `expires_at` | `timestamptz` | |
| `answer_subject`, `answer_email`, `answer_name` | `text` | The answer of a SAML response, or of an answer Apple posted, that passed every check: who the person is. Set once. Named `saml_` until migration 0179 |
| `answer_email_verified` | `boolean` | Whether the provider vouched for that address: never for SAML, Apple's word for Apple. Set with the subject, absent otherwise. Added by migration 0179 |
| `answer_claims` | `jsonb` | The standard claims the answer gave: for SAML through the provider's claim attributes, and the custom attributes through its custom attributes, each under `custom_attributes.<name>`; for Apple the posted `given_name` and `family_name`. An object of members of text, but for the values of the attributes a SAML provider's [group mappings](#groups-from-a-provider) name, each a list of texts under `group_claims.<attribute>`, or `null` when it carried more than 1000 values. For participants in SAML logout, `saml.logout` holds the sealed association pending the receipt. Set with the subject, absent otherwise. Added by migration 0099 |
| `answer_refusal` | `text` | Or the reason the answer was refused, such as `signature`. Set once, in place of the five above |
| `receipt_hash` | `bytea` | SHA-256 of the receipt given to the browser that posted the response or the answer. Set when it claims the pending authorization; the answer follows once it is checked |

### `federation.pending_link`

Added by migration 0185.

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `transaction_id` | `uuid` | Primary key: one pending link per sign-in in progress. The sign-in belongs to the authentication context; deliberately not a foreign key |
| `provider_id` | `uuid` | Foreign key within the tenant |
| `subject` | `text` | The provider's subject for the person |
| `user_id` | `uuid` | The account the person is to prove. A user of the identity context; deliberately not a foreign key |
| `expires_at` | `timestamptz` | Ten minutes after it was kept. The worker's cleanup job `pending_links` removes it once passed |

### `federation.mapped_membership`

Added by migration 0191. One row for each group a provider [gave](#giving-and-taking-away) a person.

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `provider_id`, `user_id`, `group_id` | `uuid` | Primary key. The provider is a foreign key within the tenant. The user and the group belong to the identity context; deliberately not foreign keys |
| `given_at` | `timestamptz` | When the provider gave the group |

An index on `tenant_id`, `user_id` finds a person's rows when they sign in, unlink or are erased. The table is in the purge's catalog, and erasing a person removes their rows.

### `federation.routing_rule`

Added by migration 0181.

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `name` | `text` | 1 to 64 characters |
| `priority` | `integer` | 1 to 1000 |
| `application_id` | `uuid` | The application of a rule of an application, absent for a rule of the tenant. An application of the OAuth context; deliberately not a foreign key |
| `domains` | `text[]` | At most 20, lowercased |
| `networks` | `text[]` | At most 20 ranges, as written by Hodor: `203.0.113.0/24` |
| `provider_ids` | `uuid[]` | At most 10, in the order offered. Providers are never deleted, so every identifier stays one of the tenant's |
| `own_ways` | `boolean` | Whether Hodor's own ways are allowed |
| `created_at`, `updated_at` | `timestamptz` | |
| `version` | `integer` | For optimistic locking |

A check holds that a rule offers a provider or Hodor's own ways.

## Not built yet

| Item | Planned in |
|---|---|
| Apple's notifications to the server, when a person stops using Sign in with Apple, deletes their Apple account or changes their relay address's forwarding | When it is asked for |
| Trying Apple, Microsoft, Facebook, GitLab and LinkedIn themselves, with registrations of the owner's | Issue-246 |
| Creating a person through Facebook, once Hodor can confirm the address itself at that first sign-in, with a code sent to it | When it is asked for |
| Facebook's callbacks for a person who removes the application or asks for their data to be deleted. A tenant gives Facebook the address of the account page's data instead | When it is asked for |
| Facebook Limited Login, whose token an iOS application holds | Not planned: Hodor sends browsers ([Decision 0126](../../decisions/0126-facebook-linkedin-and-gitlab.md)) |
| Directories on the pages and in the administration interface | Issue-45 |
| A directory's own certificate authority. The connection trusts what the operating system trusts | When a directory with a private authority is to be used |
| Reusing connections to a directory between sign-ins | When the volume calls for it |
| Synchronizing people and groups from a directory | Phase 6 |
| SAML on the pages, in the administration interface and the command-line tool, in the demonstration | Issue-49 |
| Signing outgoing authentication requests and accepting unsolicited inbound responses | When an identity provider that needs them is to be supported |
| Signature algorithms beyond `RS256`, `PS256` and `ES256`; encrypted ID tokens; the UserInfo endpoint | When a provider that needs them is to be supported |
| A cache of provider descriptions and keys shared between server instances. Each instance keeps its own | With Redis, when instances are many |
| Routing conditions on the flow itself, such as the assurance an application asks for, beside the network | Flow editing, Milestone 26 |
| Limiting the providers a person may choose to those a rule offers | When it is asked for |
| Linking through a directory from the account page | When it is asked for |
| Telling the person, on the account page, which fields a provider keeps up to date under `provider`, and refusing their change of one | When it is asked for |
| Naming, for an OpenID Connect provider, the claim that gives a standard claim when the provider does not use the standard's name, as claim attributes do for a directory and a SAML provider | When a provider that needs it is to be supported |
| Mapping a group by a pattern or a prefix of a claim's value, and creating the group a mapping names | Not planned: exact values are an allow-list ([Decision 0130](../../decisions/0130-providers-lifecycle-and-what-they-say.md)) |
| Ending only the sessions a provider proved, rather than every session of its people | Not planned: sessions do not record the provider ([Decision 0130](../../decisions/0130-providers-lifecycle-and-what-they-say.md)) |
