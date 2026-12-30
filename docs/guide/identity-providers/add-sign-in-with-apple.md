# Add Sign in with Apple

Let the people of a tenant sign in with their Apple Account. You register the tenant at Apple, give Hodor the private key Apple makes for it, and the sign-in page offers "Continue with Apple".

## Before you begin

- A membership of the Apple Developer Program, as the account holder or an administrator of the team.
- A token of an administrator whose role holds `identity-providers:write` ([the first administrator](../../api/admin-api.md#the-first-administrator)), or `hodor-cli` with `HODOR_DATABASE_URL` and `HODOR_SECRET_KEYS`.
- The tenant's address on a public host with HTTPS: Apple sends people back only to an HTTPS address on a domain, never to `localhost`.
- The alias you will give the provider, such as `apple`. It is part of the address Apple sends people back to, and never changes.

## To set Apple up

At [Apple's developer site](https://developer.apple.com/account/resources/identifiers/list), under Certificates, Identifiers and Profiles:

1. **An App ID.** Under Identifiers, add an App ID of the type App, with any description and bundle identifier, such as `com.example.app`, and turn on **Sign in with Apple**. A Services ID belongs to one.
2. **A Services ID.** Under Identifiers, add a Services ID, such as `com.example.signin`. This is the **client identifier** Hodor is given. Turn on **Sign in with Apple** for it, and under **Configure**:
    1. choose the App ID of step 1 as its primary App ID;
    2. under **Domains and Subdomains**, enter the host of the tenant's address, such as `auth.example.com`;
    3. under **Return URLs**, enter the provider's **form post address**: `https://auth.example.com/tenants/<tenant>/interaction/sign-in/providers/<alias>/form-post`, with the tenant's slug and the alias you chose. Hodor also shows it once the provider is added, as its `callback_address`.
3. **A key.** Under Keys, add a key with **Sign in with Apple** turned on, configured for the App ID of step 1. Download it: Apple gives the file, `AuthKey_<key identifier>.p8`, **once**. Note the **key identifier**, 10 letters and digits, shown beside it.
4. **The team identifier.** The 10 letters and digits shown at the top right of the page, under your name, or under Membership details.
5. **The private relay.** People may hide their address from you; Apple then gives an address of its private relay, which forwards only mail from senders you registered. Under Services, **Sign in with Apple for Email Communication**, register the address Hodor sends mail from, the installation's `HODOR_MAIL_FROM`, or its domain with the records Apple asks for. Without it, a person who hid their address never receives a code, a link or a message from the tenant.

## To add the provider

The private key is given as the client secret. Hodor hands it to the installation's key provider at once and keeps nowhere the file you gave: with the local key provider it is sealed under the root keys, with OpenBao it is imported into OpenBao and Hodor never holds it again ([Apple's private key](../../architecture/contexts/federation.md#apples-private-key)).

#### With the administration console

1. Under **Access**, choose **Identity providers**, then **Add provider**.
2. For **Kind of provider**, choose **Apple**.
3. Type the alias, the display name, the **Services ID**, the **Team identifier** and the **Key identifier**.
4. Under **Private key**, choose the `.p8` file. The console reads it and sends it once, with the rest; it never shows it, and the provider's page says only that the key provider holds it.
5. Choose **Add provider**. The provider's page shows the form post address to register at Apple.

#### With hodor-cli

The key is read from `HODOR_PROVIDER_CLIENT_SECRET`, never from an argument, so that it shows neither in the list of processes nor in the shell's history.

```bash
HODOR_PROVIDER_CLIENT_SECRET="$(cat AuthKey_KEY1234567.p8)" \
hodor-cli provider add --tenant acme --alias apple --kind apple --name "Apple" \
  --client-id com.example.signin --team-id A1B2C3D4E5 --key-id KEY1234567
```

```text
created apple enabled https://appleid.apple.com https://auth.example.com/tenants/acme/interaction/sign-in/providers/apple/form-post
register this address at the provider: https://auth.example.com/tenants/acme/interaction/sign-in/providers/apple/form-post
```

#### With the administration interface

```bash
curl -s -X POST https://auth.example.com/tenants/acme/api/v1/administration/identity-providers \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d "$(jq -n --rawfile key AuthKey_KEY1234567.p8 '{
        alias: "apple", kind: "apple", display_name: "Apple",
        client_id: "com.example.signin", client_secret: $key,
        apple: {team_id: "A1B2C3D4E5", key_id: "KEY1234567"}}')"
```

```json
{
  "id": "0193f1e4-2b7a-7c51-8d0e-5a4b3c2d1e0f",
  "alias": "apple",
  "kind": "apple",
  "display_name": "Apple",
  "issuer": "https://appleid.apple.com",
  "client_id": "com.example.signin",
  "scopes": ["name", "email"],
  "creates_users": true,
  "trusts_email": false,
  "status": "enabled",
  "callback_address": "https://auth.example.com/tenants/acme/interaction/sign-in/providers/apple/form-post",
  "directory": null,
  "saml": null,
  "apple": { "team_id": "A1B2C3D4E5", "key_id": "KEY1234567" },
  "microsoft": null,
  "metadata_address": null,
  "custom_attributes": {},
  "created_at": "2026-12-04T15:02:11Z",
  "updated_at": "2026-12-04T15:02:11Z"
}
```

There is no field for the key: it is never written out. A file that is not a private key on P-256 is refused with `422` and `federation.client_secret_invalid`; a team or key identifier that is not 10 uppercase letters and digits with `federation.apple_invalid`.

> [!IMPORTANT]
> The return address registered at Apple must be the `callback_address` exactly. Apple refuses to send anyone to any other.

## To replace the key

Apple lets a team revoke a key and make another. Replace it in Hodor with the new file and its identifier together, in one request: the key and its identifier are never replaced one without the other.

#### With the administration console

1. On the provider's page, choose **Replace the key**.
2. Type the new **Key identifier**, and under **New private key** choose the new `.p8` file.
3. Choose **Replace the key**.

#### With the administration interface

```bash
curl -s -X PUT https://auth.example.com/tenants/acme/api/v1/administration/identity-providers/0193f1e4-2b7a-7c51-8d0e-5a4b3c2d1e0f/client-secret \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d "$(jq -n --rawfile key AuthKey_NEWKEY7890.p8 '{client_secret: $key, key_id: "NEWKEY7890"}')"
```

The answer is `204`. Revoke the old key at Apple afterwards; until then it still works there, though Hodor no longer signs with it.

## What changes

- The sign-in page offers "Continue with Apple". A person who chooses it signs in at Apple, and Apple sends their browser back to the form post address, which checks Apple's answer and finishes the sign-in on the provider's callback page.
- At their first sign-in a person is created with the address Apple gives, which Apple vouches for, and the name Apple sends **only that once**. If that first sign-in creates nobody, the name is not kept and Apple will not send it again: the person types it on the account page.
- A person who hid their address is created with an address of Apple's private relay, which differs from their own: a person who already has an account with their own address links Apple from the account page instead of signing in with it.
- The audit log records `federation.provider_created`, and `federation.provider_secret_changed` when the key is replaced; neither carries the key. A sign-in through Apple is recorded as any sign-in through a provider, and a refused one as `federation.sign_in_refused` with its reason.

## Related

- [Signing in with Apple](../../architecture/contexts/federation.md#signing-in-with-apple), what Hodor does and checks
- [Importing a key](../../architecture/contexts/keys.md#importing-a-key) into the key provider
- [Identity providers in the administration interface](../../api/admin-api.md#identity-providers)
- [Decision 0124](../../decisions/0124-apple-and-microsoft-accounts-of-any-organization.md)
