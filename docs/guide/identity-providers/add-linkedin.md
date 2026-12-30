# Add LinkedIn

Let people sign in to a tenant with their LinkedIn account, through "Sign In with LinkedIn using OpenID Connect". LinkedIn departs from OpenID Connect in a few places, and a provider of the kind `linkedin` accepts exactly those: [LinkedIn's quirks](../../architecture/contexts/federation.md#linkedins-quirks) lists them and what Hodor does about each.

## Before you begin

- An account at [LinkedIn's Developer Portal](https://www.linkedin.com/developers/apps) and a LinkedIn Page of your organization, which LinkedIn asks every application to belong to.
- A token of an administrator whose role holds `identity-providers:write` ([the first administrator](../../api/admin-api.md#the-first-administrator)), or `hodor-cli` with `HODOR_DATABASE_URL` and `HODOR_SECRET_KEYS`.
- The alias you will give the provider, such as `linkedin`, which is part of the address LinkedIn sends people back to and never changes.

## To set LinkedIn up

In LinkedIn's Developer Portal:

1. **Create an application**, and associate it with your organization's LinkedIn Page.
2. **The product.** Under **Products**, request **Sign In with LinkedIn using OpenID Connect**. It gives the scopes `openid`, `profile` and `email`.
3. **The address to come back to.** Under **Auth**, add to **Authorized redirect URLs for your app** the provider's callback address: `https://auth.example.com/tenants/<tenant>/account/providers/<alias>/callback`, with the tenant's slug and the alias you chose. Hodor also shows it once the provider is added.
4. **The client identifier and secret.** On the same tab, the **Client ID** and the **Primary Client Secret**.

## To add the provider

The issuer may be left out: it is `https://www.linkedin.com/oauth`, which is what LinkedIn's description and tokens say, though LinkedIn's guide writes `https://www.linkedin.com`.

#### With hodor-cli

The client secret is read from `HODOR_PROVIDER_CLIENT_SECRET`, never from an argument.

```bash
HODOR_PROVIDER_CLIENT_SECRET='<the Primary Client Secret>' \
hodor-cli provider add --tenant acme --alias linkedin --kind linkedin --name "LinkedIn" \
  --client-id 86abcdefghij12
```

```text
created linkedin enabled https://www.linkedin.com/oauth https://auth.example.com/tenants/acme/account/providers/linkedin/callback
register this address at the provider: https://auth.example.com/tenants/acme/account/providers/linkedin/callback
```

#### With the administration interface

```bash
curl -s -X POST https://auth.example.com/tenants/acme/api/v1/administration/identity-providers \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"alias": "linkedin", "kind": "linkedin", "display_name": "LinkedIn",
       "client_id": "86abcdefghij12", "client_secret": "<the Primary Client Secret>"}'
```

The answer is the provider, with `"kind": "linkedin"`, `"issuer": "https://www.linkedin.com/oauth"` and `"scopes": ["openid", "email", "profile"]`. `"trusts_email": true` is refused with `422` and `federation.linkedin_invalid`: anybody registers any address at LinkedIn, and only LinkedIn's own `email_verified` vouches for one.

## What changes

- The sign-in page offers "Continue with LinkedIn". A person nobody knows is created when LinkedIn vouches for their address and no person of the tenant has it; a person whose address LinkedIn does not vouch for, or who shares none, signs in only after linking LinkedIn from the account page.
- Each person is known by the identifier LinkedIn gives them in this application. **Keep the application**: a provider changed to another LinkedIn application finds none of the people linked before.
- The audit log records `federation.provider_created` and, for a change, `federation.provider_changed`.

## Related

- [Signing in with LinkedIn](../../architecture/contexts/federation.md#signing-in-with-linkedin), what Hodor checks
- [Identity providers in the administration interface](../../api/admin-api.md#identity-providers)
- [Decision 0126](../../decisions/0126-facebook-linkedin-and-gitlab.md)
