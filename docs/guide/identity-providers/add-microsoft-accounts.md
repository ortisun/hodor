# Add Microsoft accounts of any organization

Let people of several organizations sign in with their work or school Microsoft accounts, and if you choose their personal Microsoft accounts too, through one registration at Microsoft. For the people of a single organization, add an `openid_connect` provider with that organization's own issuer instead, as [the recipes](../../architecture/contexts/federation.md#recipes) say.

## Before you begin

- An account that may register applications in a Microsoft Entra tenant of yours, at the [Microsoft Entra admin center](https://entra.microsoft.com).
- A token of an administrator whose role holds `identity-providers:write` ([the first administrator](../../api/admin-api.md#the-first-administrator)), or `hodor-cli` with `HODOR_DATABASE_URL` and `HODOR_SECRET_KEYS`.
- The alias you will give the provider, such as `microsoft`, which is part of the address Microsoft sends people back to and never changes.
- Which organizations may sign in: the tenant identifier of each, a UUID that the organization's administrator reads on the overview of their Microsoft Entra tenant; or the decision to let in any organization.

## To set Microsoft up

In the Microsoft Entra admin center, under **Identity**, **Applications**, **App registrations**:

1. **Register an application.** Choose **New registration**, give it a name, and under **Supported account types** choose **Accounts in any organizational directory** (multitenant) for work and school accounts, or **Accounts in any organizational directory and personal Microsoft accounts** to add personal accounts. Under **Redirect URI**, choose **Web** and enter the provider's callback address: `https://auth.example.com/tenants/<tenant>/account/providers/<alias>/callback`, with the tenant's slug and the alias you chose. Hodor also shows it once the provider is added.
2. **The client identifier.** On the application's **Overview**, the **Application (client) ID**.
3. **A client secret.** Under **Certificates & secrets**, add a client secret and copy its **Value** at once: Microsoft shows it only then.
4. **The address's owner.** Under **Token configuration**, add the optional claims `email` and `xms_edov` to the ID token. `xms_edov` is how Microsoft says that the organization owns the domain of the person's address. Without it Hodor vouches for no address of this provider, and creates nobody through it unless you list the organizations and trust their addresses.
5. **Organizations that sign in.** The first person of another organization to sign in is asked to consent to the application for themselves, or their administrator consents for the organization, as that organization's settings decide.

## To add the provider

The issuer says which accounts: `https://login.microsoftonline.com/organizations/v2.0`, the default, for work and school accounts; `https://login.microsoftonline.com/common/v2.0` to add personal accounts. Then either list the organizations that may sign in, or say that any may. Never both, never neither.

#### With the administration console

1. Under **Access**, choose **Identity providers**, then **Add provider**.
2. For **Kind of provider**, choose **Microsoft**.
3. Type the alias, the display name, the client identifier and the client secret. Leave the issuer empty for work and school accounts, or type `https://login.microsoftonline.com/common/v2.0` to add personal accounts.
4. Under **Organizations let in**, type the tenant identifier of each organization, one a line. Or turn on **Let in any organization**: the console then warns that anyone can create an organization at Microsoft and sign in, and turns off **Take every address it gives as verified**.
5. Choose **Add provider**.

To change the organizations later, choose **Change settings** on the provider's page; the console sends the whole new list.

#### With hodor-cli

The client secret is read from `HODOR_PROVIDER_CLIENT_SECRET`, never from an argument.

```bash
HODOR_PROVIDER_CLIENT_SECRET='<the client secret>' \
hodor-cli provider add --tenant acme --alias microsoft --kind microsoft --name "Microsoft" \
  --client-id 6731de76-14a6-49ae-97bc-6eba6914391e \
  --allowed-tenant 72f988bf-86f1-41af-91ab-2d7cd011db47 \
  --allowed-tenant 3c2d1e0f-5a4b-4c51-8d0e-2b7a0193f1e4
```

```text
created microsoft enabled https://login.microsoftonline.com/organizations/v2.0 https://auth.example.com/tenants/acme/account/providers/microsoft/callback
register this address at the provider: https://auth.example.com/tenants/acme/account/providers/microsoft/callback
```

`--any-tenant` in place of the `--allowed-tenant` options lets in any organization; `--issuer https://login.microsoftonline.com/common/v2.0` adds personal accounts.

#### With the administration interface

```bash
curl -s -X POST https://auth.example.com/tenants/acme/api/v1/administration/identity-providers \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"alias": "microsoft", "kind": "microsoft", "display_name": "Microsoft",
       "client_id": "6731de76-14a6-49ae-97bc-6eba6914391e", "client_secret": "<the client secret>",
       "microsoft": {"allowed_tenants": ["72f988bf-86f1-41af-91ab-2d7cd011db47", "3c2d1e0f-5a4b-4c51-8d0e-2b7a0193f1e4"]}}'
```

```json
{
  "id": "0193f1e5-7d4a-7a3b-9c1e-1f2e3d4c5b6a",
  "alias": "microsoft",
  "kind": "microsoft",
  "display_name": "Microsoft",
  "issuer": "https://login.microsoftonline.com/organizations/v2.0",
  "client_id": "6731de76-14a6-49ae-97bc-6eba6914391e",
  "scopes": ["openid", "email", "profile"],
  "creates_users": true,
  "trusts_email": false,
  "status": "enabled",
  "callback_address": "https://auth.example.com/tenants/acme/account/providers/microsoft/callback",
  "directory": null,
  "saml": null,
  "apple": null,
  "microsoft": {
    "allowed_tenants": ["3c2d1e0f-5a4b-4c51-8d0e-2b7a0193f1e4", "72f988bf-86f1-41af-91ab-2d7cd011db47"],
    "any_tenant": false
  },
  "metadata_address": null,
  "custom_attributes": {},
  "created_at": "2026-12-04T15:10:42Z",
  "updated_at": "2026-12-04T15:10:42Z"
}
```

`{"microsoft": {"any_tenant": true}}` lets in any organization. A change of the list is a `PATCH` of the provider with the whole new `microsoft`. Settings that break a rule are refused with `422` and `federation.microsoft_invalid`, which says which.

> [!WARNING]
> With any organization let in, anyone can create an organization at Microsoft and sign in. Give such a provider no role and no access that the tenant's other people do not get, and leave **trusts email** off: Hodor refuses it for such a provider.

## What changes

- The sign-in page offers "Continue with Microsoft". A person of an organization the provider lets in signs in; one of any other organization is refused, and the audit log records `federation.sign_in_refused` with the reason `answer_refused`, saying that the organization is not allowed.
- A person is created only when their address is vouched for: `xms_edov` says their organization owns its domain, or the provider lists its organizations and trusts their addresses. Each person is known by their organization and Microsoft's subject, so a person of two organizations is two people.
- The audit log records `federation.provider_created` and, for a change, `federation.provider_changed`.

## Related

- [Microsoft accounts of any organization](../../architecture/contexts/federation.md#microsoft-accounts-of-any-organization), what Hodor checks
- [Identity providers in the administration interface](../../api/admin-api.md#identity-providers)
- [Decision 0124](../../decisions/0124-apple-and-microsoft-accounts-of-any-organization.md)
