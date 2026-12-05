# Identity providers

An identity provider is somewhere else a person already has an account: Google, Microsoft, Apple, GitHub, GitLab, LinkedIn, Facebook, their organization's directory or its SAML identity provider. A tenant that trusts one lets its people sign in there instead of with a password, and Hodor finds or creates the person of the tenant who signed in. This guide is for the people who run a tenant.

**Topics**

- [Add Sign in with Apple](add-sign-in-with-apple.md)
- [Add Microsoft accounts of any organization](add-microsoft-accounts.md)
- [Add Facebook](add-facebook.md)
- [Add GitLab, on GitLab.com or your own instance](add-gitlab.md)
- [Add LinkedIn](add-linkedin.md)
- [Link people's existing accounts to a provider](link-existing-accounts.md)
- [Keep people's profiles and groups up to date from a provider](keep-people-up-to-date.md)
- [Disable a provider](disable-a-provider.md)

The other pages of this guide, how signing in through a provider works, its concepts, getting started, the other providers, security, limits and troubleshooting, are not written yet. Until they are, [the federation context](../../architecture/contexts/federation.md) specifies all of it, its [recipes](../../architecture/contexts/federation.md#recipes) say what to enter for each provider, and [signing in through identity providers](../../examples/signing-in-through-identity-providers.md) adds an OpenID Connect provider, a directory, a SAML identity provider and GitHub to the development stack.

## Features of identity providers

**Every kind a tenant asks for**
:   OpenID Connect providers such as Google and GitLab, GitHub, Apple, Microsoft accounts of one organization or of several, Facebook, LinkedIn, LDAP directories and SAML identity providers. [Identity providers](../../architecture/contexts/federation.md#identity-providers)

**An account is never taken by an address**
:   A person signs in to the account their identity at the provider is linked to, or a new one; never to an existing account because the provider gave its address. A person whose address has an account proves that account in the same sign-in, and the provider is linked to it. [Who the person is](../../architecture/contexts/federation.md#who-the-person-is), [link people's existing accounts](link-existing-accounts.md)

**Your own provider, trusted for your domains**
:   A provider you name for a domain your tenant verified links the existing accounts of that domain by itself, when their addresses were proved. [Automatic linking](../../architecture/contexts/federation.md#automatic-linking)

**Keys a tenant does not hold in the clear**
:   Apple's private key is handed to the installation's key provider, which signs every client secret; with OpenBao, Hodor never holds the key again. [Apple's private key](../../architecture/contexts/federation.md#apples-private-key)

**Organizations named, not guessed**
:   A Microsoft provider lets in the organizations it lists, or says that it lets in any, and believes each token's issuer only for the organization the token names. [Microsoft accounts of any organization](../../architecture/contexts/federation.md#microsoft-accounts-of-any-organization)

**An address is believed only when the provider vouches for it**
:   Facebook never says that it checked an address, so a Facebook provider creates nobody, and neither Facebook nor LinkedIn can be told to trust its addresses. [When a provider does not say whether it vouches](../../architecture/contexts/federation.md#when-a-provider-does-not-say-whether-it-vouches)

**Profiles and groups that follow the provider**
:   Each sign-in brings the fields you choose up to date, the provider's word or the person's winning as you say, and puts people in your groups, or takes them out, by the exact values of a claim. [Keep people up to date](keep-people-up-to-date.md)

**A provider you stop trusting takes its sessions with it**
:   Disabling a provider stops its sign-ins at once and, as you choose, ends its people's sessions and tokens or unlinks them. [Disable a provider](disable-a-provider.md)

## Common uses

- Offer "Continue with Apple" on the sign-in page of a consumer application.
- Let the employees of your customers sign in with their own organization's Microsoft accounts.
- Let your own staff sign in through your company's directory.
- Let developers sign in with the accounts of your GitLab instance.

## Related

- [The federation context](../../architecture/contexts/federation.md)
- [Identity providers in the administration interface](../../api/admin-api.md#identity-providers)
- [Manage your own account](../people/manage-your-own-account.md), where a person links and unlinks providers
