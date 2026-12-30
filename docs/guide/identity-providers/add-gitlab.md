# Add GitLab, on GitLab.com or your own instance

Let people sign in to a tenant with their GitLab account, on GitLab.com, GitLab Dedicated or a self-managed instance. GitLab is an OpenID Connect provider with nothing Hodor must work around, so it is added as a provider of the kind `openid_connect`. [GitLab, an OpenID Connect provider](../../architecture/contexts/federation.md#gitlab-an-openid-connect-provider) says what Hodor reads from it.

## Before you begin

- An account at the GitLab instance that may add applications: your own user for an application of your user, an owner of a group for a group's, or an administrator of a self-managed instance for one of the instance.
- A token of an administrator whose role holds `identity-providers:write` ([the first administrator](../../api/admin-api.md#the-first-administrator)), or `hodor-cli` with `HODOR_DATABASE_URL` and `HODOR_SECRET_KEYS`.
- The alias you will give the provider, such as `gitlab`, which is part of the address GitLab sends people back to and never changes.
- **The instance's issuer.** `https://gitlab.com` for GitLab.com. For your own instance, its external address exactly as configured, with its path if it has one, such as `https://example.com/gitlab`, and no `/` at the end: open `<that address>/.well-known/openid-configuration` and copy its `issuer`.
- **For a self-managed instance, a public address.** Hodor reads the instance's description, keys and tokens only from a public address, over HTTPS, with a certificate it trusts ([calling addresses outside Hodor](../../security/outbound-http.md)).

## To set GitLab up

On the instance, under **User settings**, **Applications** (or the group's **Settings**, **Applications**, or **Admin**, **Applications** for the whole instance):

1. **Add an application.** Give it a name, and as **Redirect URI** the provider's callback address: `https://auth.example.com/tenants/<tenant>/account/providers/<alias>/callback`, with the tenant's slug and the alias you chose. Hodor also shows it once the provider is added.
2. **Keep it confidential.** Leave **Confidential** checked: Hodor keeps the secret on the server.
3. **The scopes.** Check `openid`, `profile` and `email`, and nothing else. Hodor needs no access to the person's projects.
4. **The client identifier and secret.** Save, and copy the **Application ID** and the **Secret**.

## To add the provider

#### With hodor-cli

The client secret is read from `HODOR_PROVIDER_CLIENT_SECRET`, never from an argument.

```bash
HODOR_PROVIDER_CLIENT_SECRET='<the Secret>' \
hodor-cli provider add --tenant acme --alias gitlab --name "GitLab" \
  --issuer https://gitlab.com \
  --client-id 3f1c0a7e2b9d4e6f8a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6071
```

```text
created gitlab enabled https://gitlab.com https://auth.example.com/tenants/acme/account/providers/gitlab/callback
register this address at the provider: https://auth.example.com/tenants/acme/account/providers/gitlab/callback
```

For your own instance, `--issuer` is its issuer, such as `https://example.com/gitlab`.

#### With the administration interface

```bash
curl -s -X POST https://auth.example.com/tenants/acme/api/v1/administration/identity-providers \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"alias": "gitlab", "display_name": "GitLab", "issuer": "https://gitlab.com",
       "client_id": "3f1c0a7e2b9d4e6f8a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6071",
       "client_secret": "<the Secret>"}'
```

The answer is the provider, with `"kind": "openid_connect"` and `"scopes": ["openid", "email", "profile"]`. An issuer that is not exactly the one the instance names is found out when a person first chooses the provider, which answers `503` with `federation.provider_unavailable`: copy the issuer from the instance's description.

> [!WARNING]
> A self-managed instance says that an address is confirmed only as well as its administrators keep it so: they can create accounts with any address, and turn the confirmation of addresses off. Leave **creates users** on only for an instance whose administrators you trust, and never set **trusts email** for an instance you do not run.

## What changes

- The sign-in page offers "Continue with GitLab". A person nobody knows is created when GitLab says their primary address is confirmed and no person of the tenant has it.
- Each person is known by their number at the instance. Another instance is another provider, with its own people.
- GitLab's groups are not read: no group, role or permission comes from a provider.
- The audit log records `federation.provider_created` and, for a change, `federation.provider_changed`.

## Related

- [GitLab, an OpenID Connect provider](../../architecture/contexts/federation.md#gitlab-an-openid-connect-provider)
- [Identity providers in the administration interface](../../api/admin-api.md#identity-providers)
- [Decision 0126](../../decisions/0126-facebook-linkedin-and-gitlab.md)
