# Identity providers

An identity provider is another system where a person proves who they are. A tenant can connect OpenID Connect, GitHub, GitLab, Apple, Microsoft, Facebook, LinkedIn, SAML and LDAP providers. Hodor completes the external protocol, maps the result to a person in the tenant and starts a Hodor session.

This guide is for tenant administrators who configure sign-in and account linking.

## Choose a provider

| Source | Provider kind | Typical use |
|---|---|---|
| Google, GitLab or another standards-based service | OpenID Connect | Social, developer or enterprise sign-in |
| Microsoft Entra ID | Microsoft | One organization or an explicit multi-organization policy |
| Sign in with Apple | Apple | Consumer sign-in with Apple's private relay and key requirements |
| GitHub | GitHub | GitHub accounts and organization-aware use cases |
| Facebook or LinkedIn | Dedicated social provider | Consumer or professional-network sign-in under each provider's claim limits |
| Enterprise federation service | SAML | Existing SAML 2.0 enterprise integration |
| Corporate directory | LDAP | Direct lookup and password verification against a directory |

The [federation recipes](../../architecture/contexts/federation.md#recipes) list the callback addresses, endpoints and fields required by every provider kind.

## Add a provider safely

1. Create the application or relying party at the external provider.
2. Register the exact callback or metadata address shown by Hodor.
3. Add the provider in **Access**, **Identity providers**.
4. Enter the provider's issuer or endpoints and client credential, certificate or directory settings.
5. Choose whether the provider may create people and which claims it fills or keeps synchronized.
6. Configure group mappings only after the provider's claim values are known.
7. Test with a new person, an existing person and a denied person.
8. Review the resulting linked identity and audit records before opening the provider broadly.

Provider secrets are shown only where the administration operation accepts them. Store the original credential in your secret manager and rotate it according to the provider's lifecycle.

## Task guides

- [Add Sign in with Apple](add-sign-in-with-apple.md)
- [Add Microsoft accounts of any organization](add-microsoft-accounts.md)
- [Add Facebook](add-facebook.md)
- [Add GitLab](add-gitlab.md)
- [Add LinkedIn](add-linkedin.md)
- [Link existing accounts](link-existing-accounts.md)
- [Keep profiles and groups up to date](keep-people-up-to-date.md)
- [Disable a provider](disable-a-provider.md)

The [identity-provider example](../../examples/signing-in-through-identity-providers.md) connects OpenID Connect, LDAP, SAML and GitHub to the development stack.

## Features of identity providers

**Explicit account linking**
:   Hodor identifies an external account by provider and stable provider subject. A matching email address alone does not take over an existing account.

**Proof before linking**
:   When the address already belongs to a tenant user, the person proves that existing account during the same sign-in. A tenant can authorize automatic linking for a verified domain and trusted provider.

**Controlled user creation**
:   Each provider says whether it may create a person. Hodor also applies the tenant's requirements for provider-verified identifiers and required fields.

**Profile synchronization**
:   Mappings can fill standard claims and custom attributes. Each field declares whether the provider or the person wins on later sign-ins.

**Group synchronization**
:   Exact values from a provider claim can add or remove the person from configured Hodor groups.

**Provider-specific validation**
:   Hodor validates the issuer, signature, audience, state, nonce and protocol response required for that provider kind. Microsoft organizations and provider verification claims receive provider-specific handling.

**Disable actions**
:   Disabling a provider stops new sign-ins immediately. The administrator chooses whether linked identities remain, are removed, or have sessions and tokens ended as part of the operation.

## Account-linking rules

The safest default is to require the person to prove both accounts.

- A provider subject that is already linked signs in to that user.
- A new provider subject may create a new user only when the provider and tenant allow it.
- A matching email address does not establish ownership of the existing user.
- A verified tenant domain can enable automatic linking for its trusted enterprise provider.
- Providers that do not assert email verification cannot be configured as though they had verified the address.

Read [link existing accounts](link-existing-accounts.md) before enabling automatic linking.

## Operational checklist

- Restrict accepted issuers, organizations, domains and network addresses to the intended provider deployment.
- Use HTTPS and validate the external provider's metadata and certificate chain.
- Keep client secrets and signing keys out of configuration files and logs.
- Test provider key rotation and an unavailable discovery or directory endpoint.
- Use a non-administrator test account for the first sign-in.
- Review every attribute and group mapping for privilege escalation.
- Keep another sign-in method and tested break-glass accounts before making an enterprise provider mandatory.
- Disable a compromised provider first, then choose the session and unlink behavior deliberately.

## Related

- [Federation context](../../architecture/contexts/federation.md)
- [Identity providers in the administration interface](../../api/admin-api.md#identity-providers)
- [Tenant routing](../tenants/route-people-to-their-provider.md)
- [Manage a person's linked identities](../people/manage-your-own-account.md)
