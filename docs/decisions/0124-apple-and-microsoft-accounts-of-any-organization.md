# Decision 0124: Apple and Microsoft accounts of any organization are two kinds of provider; Apple's private key is handed to the key provider, which signs every client secret, and Apple's answer posted by a form is checked as it arrives and finished by the browser that carried it; a Microsoft provider names the organizations it lets in, or says that it lets in any, and each token's issuer is the one of its own organization

Status: Accepted (requested by the project owner's coordinator on 2026-12-04). It builds Issue-180 of [Milestone 24](../product/epics.md#milestone-24-every-provider-and-the-way-to-the-right-one), the first part of 0.8.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)).

## Context

Requirement-Federation-03 names the connectors a tenant may use. Google, Microsoft for one organization and GitHub were built with Issue-43; Apple was moved out, because its client secret is a token Hodor must sign with a private key, and Hodor had no keys of that kind then. Microsoft accounts of any organization were left out, because the `common` and `organizations` endpoints answer with an issuer that changes with the person's organization, and the relying party compares the issuer with one configured value. Issue-180 builds both, the Blocker part of the requirement:

- **Sign in with Apple.** Apple's client secret is a JWT signed with ES256 by a private key Apple gives once, as a `.p8` file. Apple answers by `form_post`: the person's browser posts the code, the state and, at the first authorization only, the person's name, to Hodor, from Apple's site. Apple says the name once and never again. Apple may give, instead of the person's address, an address of its private relay that forwards to it.
- **Microsoft accounts of any organization.** A registration of the Microsoft identity platform that accepts several organizations. Its description names the issuer `https://login.microsoftonline.com/{tenantid}/v2.0`, a template; each token names its organization in `tid` and the issuer of that organization in `iss`.

Its acceptance: an Apple answer whose `state`, `nonce` or signature fails is refused; a Microsoft issuer of an organization that is not allowed is refused; the secret is never written out.

Building it raised these questions:

- **Where Apple's private key is kept, and who signs with it.** Every key that signs for a tenant is made and used by [the key provider](../architecture/contexts/keys.md#the-key-provider), which hands back material only it can use. Apple's key is made by Apple, not by the key provider.
- **How an answer posted by another site is finished.** The cookie that ties a sign-in to its browser is not sent on a request another site posts, as for a SAML response.
- **What of the name is believed.** It is posted beside the code, by the browser, and not signed.
- **What the relay address is.** An address Apple vouches for, that reaches the person only through Apple's relay.
- **Which Microsoft issuers are accepted, and which addresses.** Any organization can create a tenant at Microsoft and give its people any address it likes.

## Decision

### Two kinds of provider

- **`apple` and `microsoft` are two new kinds**, beside `openid_connect`, `github`, `ldap` and `saml`. Each has settings of its own, refused for any other kind: `apple` its team identifier and key identifier, `microsoft` the organizations it lets in. Their issuers are Apple's and Microsoft's unless another is given, which a development stack uses to name a provider shaped like them.
- **No new operation of the administration interface.** A provider of either kind is added, read, changed, disabled and enabled with the operations every kind has; Apple's key is what its client secret is given as.

### Apple's key is the key provider's

- **The key provider gains an operation, `import`:** it takes a private key made elsewhere, for a version and an algorithm of a tenant, and answers its public key and material only it can use, as when it makes one. A provider that cannot import refuses with `keys.import_unsupported`.
- **The local provider** reads the key, a PKCS#8 document on P-256, and seals it under the root keys for that tenant, version and algorithm, as it seals the keys it makes. **The OpenBao provider** sends it into OpenBao's Transit engine with OpenBao's own import: wrapped under a key made for that one import, itself wrapped under OpenBao's wrapping key, so that the key crosses the network only wrapped, and is made not exportable and with no plaintext backup. From then on OpenBao makes every signature, and Hodor never holds the key again: not to sign, not to show. Hodor's policy in OpenBao gains reading the wrapping key and importing a key of the type `ecdsa-p256` with no parameter that would make it exportable, and nothing else.
- **An imported key goes to the provider that makes signing keys**, the one `HODOR_KEY_PROVIDER` names, and is used by the provider whose name it is stored with, as every version is.
- **An imported key is not a key version.** It is in no key set, never published, never rotated by the schedule and never signs a token. Hodor keeps it as the [certificate authority](../architecture/contexts/keys.md#the-certificate-authority-of-a-tenant) keeps its own: an identifier, the provider's name, the material and the public key, beside what uses it, here the Apple provider.
- **The federation context names what it needs as a port, `HeldKeys`:** hold a key, and sign with one. The composition roots fill it with the keys context's `ImportedKeys`, over the installation's key providers. The federation context does not depend on the keys context.
- **What an administrator gives as the client secret of an Apple provider is the `.p8` file**, in PEM. It is handed to the key provider when the provider is added or its key replaced, before anything is stored; the document as given is stored nowhere. Replacing it takes the new key's identifier in the same request, so that the key and its identifier never disagree.
- **Each client secret is made for one exchange**, signed by the key provider with ES256, valid five minutes, and sent only to Apple's token endpoint. It is never kept, never logged and never answered.

### Apple's answer, posted by a form

- **Hodor asks Apple for `response_mode=form_post`**, always, and registers as the address to come back to **the provider's form post address**, `{public address}/tenants/{slug}/interaction/sign-in/providers/{alias}/form-post`: the one route of the interaction interface besides the SAML assertion consumer that accepts a request started by another site.
- **The answer is checked as it arrives, as a SAML response is.** The route makes a receipt, claims the pending authorization of that provider whose state hashes to the posted state, once, exchanges the code with a client secret made then, checks the ID token, and keeps only the answer, who the person is or why not, on the pending authorization. It sends the browser to the provider's callback page with the state and the receipt. The page finishes with the cookie and the token, from Hodor's own origin; only the browser that carried the answer has the receipt. The same two attacks are stopped as for SAML: an answer obtained elsewhere is checked against the request it was not made for, and a sign-in started by someone else cannot be finished with what a victim's browser posted.
- **The ID token is checked as every OpenID Connect token is**: signature, issuer, audience, time and `nonce`, against Apple's description and keys. Two of Apple's ways are accepted: `email_verified` and `is_private_email` may be the text `"true"` as well as the JSON value. No PKCE is sent, because Apple's documentation names none: the code is redeemed only with a client secret only the key provider can sign, the state is claimed once, and the nonce ties the token to the request.
- **The posted name is believed as a suggestion only.** It is the `user` field's `name.firstName` and `name.lastName`, kept with the answer, and gives the display name, `given_name` and `family_name` of a person created at that sign-in. Nothing else of the `user` field is read: its `email` is not signed, and the address is the ID token's. A sign-in that creates nobody, or a link, uses no name.

### The relay address

- **An address of Apple's private relay is the person's address**, vouched for by Apple, and a person is created with it as with any. It is not marked: it is an address like any.
- **Apple's relay delivers only what comes from senders the developer registered**, so an administrator registers the installation's sender address, or its domain, with Apple. The guide says so.
- **A relay address is never an organization's**: it is never matched against a verified domain, which the routing of Issue-182 must keep.

### Microsoft accounts of any organization

- **The issuer of a `microsoft` provider ends in `/organizations/v2.0`, work and school accounts, or `/common/v2.0`, which adds personal Microsoft accounts.** The description read there must name, as its issuer, the same address with `{tenantid}` in place of that segment, character for character; anything else is a provider claiming to be someone else.
- **A provider lets in the organizations it lists**, by their tenant identifiers, at most 100, **or any organization, which it says with `any_tenant`**, never both and never neither. A token's `tid` must be a tenant identifier the provider lets in, and its `iss` exactly the template with that identifier in its place: an issuer is never accepted because it looks like Microsoft's, only because it is the issuer of the organization the token says, and that organization is allowed. A provider of `organizations` never accepts the organization of personal accounts, `9188040d-6c67-4c5b-b112-36a304b66dad`.
- **The subject of the external identity is the organization and the subject, `{tid}/{sub}`.** OpenID Connect makes a subject unique for its issuer, and each organization is an issuer of its own.
- **An address is vouched for only when the token says so**: `email_verified` exactly `true`, or Microsoft's `xms_edov` exactly `true`, which says that the organization owns the address's domain. **Trusts email may be set only for a provider that lists its organizations**: with any organization, anyone can make one and give its people any address (Threat-Federation-06).

## Consequences

- A tenant adds Sign in with Apple and Microsoft accounts of any organization from the administration interface and `hodor-cli`, with what Apple and Microsoft give it, and the guide says what to do on each side.
- A tenant's Apple key is as safe as its signing keys: sealed under the root keys with the local provider, inside OpenBao with OpenBao.
- Migration 0179 gives the pending authorization a kept answer for any provider, its columns renamed from `saml_` to `answer_`, and whether the address is vouched for. Migration 0180 gives the provider the settings of the two kinds and Apple's key as the key provider answered it.
- The name Apple sends once is lost if the first sign-in creates nobody: the person types it on the account page.
- None of this is tried against Apple or Microsoft themselves: the tests use providers shaped like them. Issue-246 tries the real ones with the owner's registrations.
- The console's form for providers offered the two kinds in a pull request of their own, after the administration interface and `hodor-cli` ([identity providers of every kind](../architecture/admin-console.md#identity-providers-of-every-kind)).

## Alternatives considered

- **Sealing the `.p8` file as a client secret, and signing in the federation context.** Hodor would hold the key in the clear at every exchange, whatever key provider the installation uses, and the federation context would do cryptography.
- **A key version of the tenant's signing key set.** It would be published in the tenant's key set, chosen by the rotation, and could sign the tenant's tokens.
- **Asking the operator to put the key into OpenBao, and adopting it by name.** Hodor would never see the key at all, but a key could be added only by someone who can write to OpenBao, and a name Hodor did not make could be given to it. Importing through the key provider keeps one way for every installation.
- **Finishing Apple's sign-in on the posted request.** The cookie is not sent on it, so the sign-in it finishes could not be told from another's.
- **Microsoft as `openid_connect` with a list of tenants.** A setting that only one provider uses, and a rule of the issuer that differs by provider, are clearer as a kind.
- **The `sub` alone as Microsoft's subject.** It is unique per application, but OpenID Connect promises that only for one issuer.
