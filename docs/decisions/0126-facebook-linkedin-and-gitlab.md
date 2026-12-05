# Decision 0126: Facebook and LinkedIn are two kinds of provider and GitLab is an OpenID Connect provider; Facebook's Graph interface is asked who a person is by their application-scoped identifier and never vouches for an address, so a Facebook provider creates nobody; LinkedIn's quirks are accepted for its kind only; neither can be told to trust email

Status: Accepted (requested by the project owner's coordinator on 2026-12-04). It builds Issue-181 of [Milestone 24](../product/epics.md#milestone-24-every-provider-and-the-way-to-the-right-one), part of 0.8.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)).

## Context

Requirement-Federation-03 names the connectors a tenant may use. Google, Microsoft and GitHub were built with Issue-43, Apple and Microsoft accounts of any organization with Issue-180 ([Decision 0124](0124-apple-and-microsoft-accounts-of-any-organization.md)). Issue-181 builds the Optional part: Facebook, GitLab and LinkedIn. Its acceptance: each is tried against answers shaped like its documentation in the development stack, and an address a provider does not say is verified is never trusted.

What each provider documents:

- **Facebook Login** for a site is OAuth 2.0 without an ID token: the login dialog at `https://www.facebook.com/{version}/dialog/oauth`, the code exchanged at `https://graph.facebook.com/{version}/oauth/access_token`, and the person read from the Graph interface, `/me?fields=id,name,email`. `id` is an **application-scoped identifier**: each application is given its own identifier for a person. The answer carries `email` when the person shares it, and nothing that says it was verified. Every address carries a version of the Graph interface, kept for at least two years after the next one. Facebook's OpenID Connect token, **Limited Login**, exists only inside the software development kits of iOS and Unity. A call made with a user's token may need `appsecret_proof`, an HMAC of the token under the application's secret, which the application's setting **Require App Secret** makes mandatory.
- **GitLab** is an OpenID Connect provider at GitLab.com and at any self-managed instance, whose issuer is the instance's external address, with its path. It takes PKCE and the nonce, signs with `RS256`, and says `email_verified`, true when the primary address was confirmed at the instance. Its ID token carries `groups_direct`.
- **LinkedIn**, "Sign In with LinkedIn using OpenID Connect", is an OpenID Connect provider whose description is at `https://www.linkedin.com/oauth/.well-known/openid-configuration`. It departs from the specification and from its own guide: its description names the issuer `https://www.linkedin.com/oauth`, while its guide says `https://www.linkedin.com`; its description names no way for a client to present its secret, which means the `Authorization` header, while it accepts the secret in the body; it does not put the nonce in its ID token; it offers PKCE only to native applications it enabled; its key set names no `use` and no `alg`; its subject is pairwise.

## Decision

### Two kinds, and GitLab as OpenID Connect

- **`facebook` and `linkedin` are two new kinds**, beside `openid_connect`, `github`, `apple`, `microsoft`, `ldap` and `saml`. Neither has settings of its own. Their issuers are Facebook's and LinkedIn's unless another is given, which a development stack uses to name a provider shaped like them. No operation of the administration interface is added.
- **GitLab is a provider of the kind `openid_connect`.** It needs nothing an OpenID Connect provider does not have, and a kind that only changed the default issuer would be a second name for the same thing. Its particulars, the issuer of a self-managed instance, the scopes, the claims and their meaning, are written down in [the federation context](../architecture/contexts/federation.md#gitlab-an-openid-connect-provider), its recipes and [Add GitLab](../guide/identity-providers/add-gitlab.md).
- **LinkedIn is a kind because of its quirks.** Accepting a token without the nonce, sending the secret against what the description says, and leaving PKCE out would weaken an `openid_connect` provider that had no need of it. They are accepted for `linkedin` only, and every other check of an ID token is made as for any provider.

### Facebook

- **The Graph interface is asked who the person is**, as GitHub's interface is: the code is exchanged for an access token, which asks `/me` once and is forgotten. The code is exchanged with a form posted to the token address, not with the `GET` Facebook's guide writes, so that the client secret is never part of an address. Every call to the Graph interface carries `appsecret_proof`, so that the application may require it.
- **The subject is `id`**, the application-scoped identifier, digits only. A tenant that changes the application changes every identifier; that is written down for the administrator.
- **The version of the Graph interface is Hodor's**, `v27.0`, and not a setting. Facebook answers a call to a version it no longer keeps with the oldest version it does, the three fields Hodor reads are the same in every version, and a release of Hodor raises it. A setting would be one more thing for every tenant to keep up to date, for nothing it changes.
- **A Facebook address is never vouched for**, and no setting makes it so: **trusts email** is refused for `facebook`. Facebook does not say that it verified the address it gives.
- **So a Facebook provider creates nobody**: **creates users** is `false`, and `true` is refused. A person nobody knows could only be refused at the end of the sign-in, for want of a vouched address; saying so on the provider is honest about what it does. A person links Facebook to the account they have, from the account page, and signs in with it from then on. Creating a person through Facebook, once Hodor confirms the address itself at that first sign-in, is left for when it is asked for.
- **Limited Login is not used.** Hodor sends a browser to its provider; Limited Login gives an OpenID Connect token to an application on a telephone, with no page to send a browser to.

### LinkedIn

- **The issuer is `https://www.linkedin.com/oauth`**, what its description and its tokens say, and both are compared with it character for character. LinkedIn's guide is wrong about it; the description is what LinkedIn serves.
- **The client secret is always sent in the body.**
- **No PKCE is sent.** **The nonce is sent, and a token without one is accepted**; a token that carries one must carry this request's.
- **Trusts email is refused for `linkedin`.** Anybody registers any address at LinkedIn; only its own `email_verified` vouches.

### What makes up for the missing checks

Without PKCE, and without a nonce in the answer, a code that is taken on its way back from Facebook or LinkedIn can be finished in the sign-in of whoever took it, as one from GitHub can. What limits it: the code goes only to the callback address registered at the provider, a page of Hodor that sends no referrer and finishes at once; the code is redeemed only with the client secret, from Hodor, once; the state ties the answer to the pending authorization of one browser. This is recorded as Threat-Federation-20 and as a residual risk.

## Consequences

- The administration interface, `hodor-cli provider add --kind facebook` and `--kind linkedin`, the console's form for providers and the store accept the two kinds; migration 0183 adds them to the store's list and holds the rules of creating users and trusting email in the database too.
- The development stack's provider answers as GitLab, LinkedIn and Facebook do, each at a path of its own, and the demonstration of external identities signs in through each.
- A tenant that wants people to sign up with Facebook cannot yet. They sign up another way and link Facebook.
- The real services are tried with registrations the owner holds, in the interoperability suite of Issue-246. If LinkedIn's tokens turn out to carry the issuer its guide names, the issuer of the kind changes in a release; a provider whose issuer was given explicitly is changed by its administrator.

## Alternatives considered

- **A kind `gitlab`.** It would give GitLab.com as a default issuer and a name in the list of kinds. Rejected: an `openid_connect` provider with the issuer `https://gitlab.com` is the same provider, and a self-managed instance needs its issuer typed in either way.
- **LinkedIn as `openid_connect` with options to leave out PKCE, to accept a token without the nonce and to send the secret in the body.** Rejected: each option would be a way to weaken any OpenID Connect provider, set by mistake or by someone who should not.
- **Taking Facebook's address as vouched for**, since Facebook asks people to confirm their address. Rejected: Facebook does not say so in its answer or its documentation, and the acceptance of the issue is that such an address is never trusted.
- **A setting for the version of the Graph interface.** Rejected, as above.
- **Limited Login, by accepting its token from an application.** Rejected: Hodor would be accepting a token presented by a client instead of sending the person, which is token exchange, not federation, and is not planned.
