# Add Facebook

Let people sign in to a tenant with their Facebook account. A Facebook provider signs in the people who have linked Facebook to their account, and creates nobody: Facebook does not say whether it checked a person's address, and Hodor creates a person only with an address a provider vouches for. [Signing in with Facebook](../../architecture/contexts/federation.md#signing-in-with-facebook) says what Hodor asks Facebook and what it believes.

## Before you begin

- An account at [Meta for Developers](https://developers.facebook.com) that may create applications, and the business that will own the application.
- A token of an administrator whose role holds `identity-providers:write` ([the first administrator](../../api/admin-api.md#the-first-administrator)), or `hodor-cli` with `HODOR_DATABASE_URL` and `HODOR_SECRET_KEYS`.
- The alias you will give the provider, such as `facebook`, which is part of the address Facebook sends people back to and never changes.
- A way for people to have an account before they use Facebook: registration, an invitation or another provider. They link Facebook from the account page.

## To set Facebook up

At Meta for Developers, under **My Apps**:

1. **Create an application** whose use case is **Authenticate and request data from users with Facebook Login**.
2. **The address to come back to.** Under **Facebook Login**, **Settings**, turn on **Client OAuth login**, **Web OAuth login** and **Use Strict Mode for redirect URIs**, and add to **Valid OAuth Redirect URIs** the provider's callback address: `https://auth.example.com/tenants/<tenant>/account/providers/<alias>/callback`, with the tenant's slug and the alias you chose. Hodor also shows it once the provider is added.
3. **The client identifier and secret.** Under **App settings**, **Basic**, the **App ID** and the **App Secret**.
4. **The pages Facebook asks for.** On the same page, the **Privacy Policy URL**, and under **User data deletion** the **Data deletion instructions URL**: give the tenant's page where a person downloads and deletes their data, `https://auth.example.com/tenants/<tenant>/account/data`. Hodor does not answer Facebook's data deletion callback.
5. **Require the proof.** Under **App settings**, **Advanced**, turn on **Require App Secret**. Hodor proves every call to the Graph interface with the secret, and this stops anyone holding a person's token from asking in the application's name.
6. **Permissions.** `public_profile` and `email` are what Hodor asks for. Publish the application (**Live**) when it is ready: until then only the people with a role in the application can sign in.

## To add the provider

The issuer may be left out: it is `https://www.facebook.com`.

#### With hodor-cli

The client secret is read from `HODOR_PROVIDER_CLIENT_SECRET`, never from an argument.

```bash
HODOR_PROVIDER_CLIENT_SECRET='<the App Secret>' \
hodor-cli provider add --tenant acme --alias facebook --kind facebook --name "Facebook" \
  --client-id 1234567890123456
```

```text
created facebook enabled https://www.facebook.com https://auth.example.com/tenants/acme/account/providers/facebook/callback
register this address at the provider: https://auth.example.com/tenants/acme/account/providers/facebook/callback
```

A Facebook provider creates nobody, so it needs no `--no-create-users`; `--trust-email` is refused.

#### With the administration interface

```bash
curl -s -X POST https://auth.example.com/tenants/acme/api/v1/administration/identity-providers \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"alias": "facebook", "kind": "facebook", "display_name": "Facebook",
       "client_id": "1234567890123456", "client_secret": "<the App Secret>"}'
```

```json
{
  "id": "0193f1e5-8a21-7c3b-9d1e-2a3b4c5d6e7f",
  "alias": "facebook",
  "kind": "facebook",
  "display_name": "Facebook",
  "issuer": "https://www.facebook.com",
  "client_id": "1234567890123456",
  "scopes": ["public_profile", "email"],
  "creates_users": false,
  "trusts_email": false,
  "status": "enabled",
  "callback_address": "https://auth.example.com/tenants/acme/account/providers/facebook/callback",
  "directory": null,
  "saml": null,
  "apple": null,
  "microsoft": null,
  "metadata_address": null,
  "custom_attributes": {},
  "created_at": "2026-12-04T15:10:42Z",
  "updated_at": "2026-12-04T15:10:42Z"
}
```

`"creates_users": true` or `"trusts_email": true` is refused with `422` and `federation.facebook_invalid`.

## What changes

- The sign-in page offers "Continue with Facebook", and the account page lets a signed-in person link Facebook to their account.
- A person who linked Facebook signs in with it. Anyone else is refused, and the audit log records `federation.sign_in_refused` with the reason `not_linked`.
- Each person is known by the identifier Facebook gives them in this application. **Keep the application**: a provider changed to another Facebook application finds none of the people linked before.
- The audit log records `federation.provider_created` and, for a change, `federation.provider_changed`.

## Related

- [Signing in with Facebook](../../architecture/contexts/federation.md#signing-in-with-facebook), what Hodor asks and believes
- [Identity providers in the administration interface](../../api/admin-api.md#identity-providers)
- [Manage your own account](../people/manage-your-own-account.md), where a person links Facebook
- [Decision 0126](../../decisions/0126-facebook-linkedin-and-gitlab.md)
