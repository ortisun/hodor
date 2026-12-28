# Let clients register themselves

Client registration lets a developer register a client at the tenant's registration endpoint, `{issuer}/oauth2/register`, without an administrator ([RFC 7591](https://www.rfc-editor.org/rfc/rfc7591)). Turn it on when partners or tools register their own clients, and choose who may register and what their clients may become.

## Before you begin

- An application that every registered client belongs to: one of the tenant's, never first party, so that each person a registered client signs in is asked for consent ([register an application](register-a-client.md#to-register-an-application)).
- The permission `applications:write`, which the role `tenant_administrator` holds, for the console and the administration interface; or `hodor-cli` on a machine that reaches the tenant's database.
- In the console, a sign-in of the last five minutes for changing the settings: the console asks you to prove who you are again otherwise.

## How registration is allowed

| Way | What the registration carries | Use it for |
|---|---|---|
| Initial access token | A token an administrator made and handed to a developer | A partner you know, one registration at a time |
| Software statement | A JSON Web Token signed by an issuer the tenant trusts, such as the operator of an ecosystem | An ecosystem whose operator vouches for its members' software |
| Open | Nothing | A tenant that anyone may register with, such as one for testing. Refused while a client of the tenant is held to a security profile |

Every registration, whichever way allowed it, is held to the tenant's **registration policy**: the grants, response types, scopes, authentication methods and subject types it may name, and the hosts every address it names must have ([the registration policy](../../architecture/contexts/oauth.md#the-registration-policy)). A registered client never acts as a workload, is never first party and is never marked for access tokens through the browser.

## To turn client registration on

The settings are one document, replaced whole at each change.

#### With the administration console

1. Under **Access**, choose **Client registration**.
2. Under **Settings**, choose **Change**.
3. Select **Clients may register themselves**.
4. Choose the **Application of registered clients**. Only the tenant's applications that are not first party are offered.
5. Under **Ways a registration is allowed**, select **With an initial access token**, **With a software statement**, **Open to anyone**, or several.
6. Type **Most clients**, 1 to 1000: how many clients the application may hold.
7. Under **What a registration may name**, select the **Grants**, **Response types**, **Authentication methods** and **Subject types**, and type the **Scopes**, separated by spaces.
8. Type the **Hosts** every address must name, one per line, or leave it empty for any host.
9. Leave **Confidential clients may go without PKCE** cleared, unless the tenant runs the conformance suite's Dynamic plan.
10. Type the tenant's slug to confirm, and choose **Save client registration**.

> [!WARNING]
> **Open to anyone** lets anyone who can reach the tenant register a client, within the policy. Prefer initial access tokens or software statements for a tenant that serves real people.

#### With hodor-cli

```bash
hodor-cli client-registration on --tenant acme --application 01a23b90-41e7-7c4b-9f0e-6e1c5a2b8d17 --way initial_access_token --most-clients 50 --grant authorization_code --grant refresh_token --scope openid --scope profile --scope email --method private_key_jwt --host partner.example.com
```

```text
registration on
application 01a23b90-41e7-7c4b-9f0e-6e1c5a2b8d17
ways initial_access_token
most-clients 50
grants authorization_code,refresh_token
response-types code
scopes openid,profile,email
methods private_key_jwt
subject-types public
hosts partner.example.com
pkce every-client
```

A value left out takes its default. `hodor-cli client-registration show --tenant acme` prints the settings, and `hodor-cli client-registration off --tenant acme` turns registration off and keeps them.

#### With the administration interface

`PUT /client-registration` requires `If-Match` with the tag of the settings you read; without it the answer is `428` with `request.precondition_required`.

```bash
curl -si http://localhost:8080/tenants/acme/api/v1/administration/client-registration -H "Authorization: Bearer <the token>" | grep -i '^etag'
```

```text
etag: "c0Jk2mQe9yVb4XnHs7Lt1pRw6oZa3uFi8dGvNx5EqWc"
```

```bash
curl -s -X PUT http://localhost:8080/tenants/acme/api/v1/administration/client-registration -H "Authorization: Bearer <the token>" -H 'If-Match: "c0Jk2mQe9yVb4XnHs7Lt1pRw6oZa3uFi8dGvNx5EqWc"' -H 'Content-Type: application/json' -d '{"enabled": true, "application_id": "01a23b90-41e7-7c4b-9f0e-6e1c5a2b8d17", "ways": ["initial_access_token"], "max_clients": 50, "policy": {"grant_types": ["authorization_code", "refresh_token"], "token_endpoint_auth_methods": ["private_key_jwt"], "hosts": ["partner.example.com"]}}' | python3 -c 'import json, sys; settings = json.load(sys.stdin); print(settings["enabled"], settings["ways"], settings["policy"]["hosts"])'
```

```text
True ['initial_access_token'] ['partner.example.com']
```

A member left out, and a member of `policy` left out, takes its default. When the settings changed after you read them, the answer is `412` with `request.precondition_failed`, and nothing is changed.

> [!IMPORTANT]
> `{"enabled": false}` alone turns registration off and drops the policy that was set. To keep it for later, send the whole document with `"enabled": false`, as the console and `hodor-cli client-registration off` do.

## To give a developer an initial access token

The token is shown once. It lives 1 hour to 90 days, 7 days unless you choose, and allows 1 to 1000 registrations, 1 unless you choose. Registration must be on and allow initial access tokens.

#### With the administration console

1. Under **Access**, choose **Client registration**.
2. Under **Initial access tokens**, choose **Make initial access token**.
3. Type the **Name, for administrators**: whom it is handed to.
4. Type **Lifetime, in hours** and **Registrations it allows**.
5. Choose **Make token**.
6. Copy the token from **Keep this token now**, and hand it to the developer. It is shown this once.

#### With hodor-cli

```bash
hodor-cli client-registration token add --tenant acme --name "Partner portal team" --hours 168 --registrations 1
```

```text
token 01a23bb1-2e8f-7a40-b6c3-0d9e5f1a7b24
initial-access-token hodor_iat_5c0e8a1f3b7d29e64a0c8f1d3e5b7a92c4e6f8a0b2d4c6e8f0a1b3c5d7e9f1a3
expires 2026-12-11T10:20:05.441870Z
```

#### With the administration interface

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/client-registration/initial-access-tokens -H "Authorization: Bearer <the token>" -H "Idempotency-Key: $(uuidgen)" -H 'Content-Type: application/json' -d '{"name": "Partner portal team", "lifetime_hours": 168, "max_registrations": 1}' | python3 -c 'import json, sys; token = json.load(sys.stdin); print(token["initial_access_token"], token["status"], token["expires_at"])'
```

```text
hodor_iat_5c0e8a1f3b7d29e64a0c8f1d3e5b7a92c4e6f8a0b2d4c6e8f0a1b3c5d7e9f1a3 active 2026-12-11T10:20:05.441870Z
```

> [!IMPORTANT]
> The token is in this answer alone. Hodor keeps only its hash and its last four characters, which the list shows so that you can tell tokens apart.

The developer sends it as `Authorization: Bearer hodor_iat_…` with the registration. A token is never changed: one that should allow more registrations or live longer is replaced by a new one.

## To revoke an initial access token

Revoking ends the token at once. Clients it registered stay.

- **Console**: under **Initial access tokens**, choose **Revoke** beside the token, then **Revoke token**.
- **hodor-cli**: `hodor-cli client-registration token revoke --tenant acme --id <token-id>`, which prints `revoked <token-id>`. `hodor-cli client-registration token list --tenant acme` lists the tokens with their identifiers.
- **Administration interface**: `DELETE /client-registration/initial-access-tokens/{token_id}`, which answers `204`.

## To trust an issuer of software statements

An issuer is named with the `iss` its statements hold, compared exactly, a name, and either 1 to 5 public keys or the address where it publishes its keys. A tenant names at most 20. An issuer is never changed: one whose keys change is removed and named again, or named with its key set address.

#### With the administration console

1. Under **Access**, choose **Client registration**.
2. Under **Issuers of software statements**, choose **Name issuer**.
3. Type the **Issuer**, exactly as its statements write `iss`, and the **Name, for administrators**.
4. Under **Its keys**, choose **Public keys**, and paste them as a JSON array of JSON Web Keys, each with a `kid`; or choose **Key set address**, and type it.
5. Choose **Name issuer**.

#### With hodor-cli

```bash
hodor-cli client-registration issuer add --tenant acme --issuer https://directory.ecosystem.example --name "Ecosystem directory" --jwks-uri https://directory.ecosystem.example/jwks
```

```text
issuer 01a23bb7-90d2-7f15-a3e8-4b6c1d0e9f52
```

`--key` takes one public key as a JSON Web Key, given once per key, in place of `--jwks-uri`.

#### With the administration interface

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/client-registration/software-statement-issuers -H "Authorization: Bearer <the token>" -H "Idempotency-Key: $(uuidgen)" -H 'Content-Type: application/json' -d '{"issuer": "https://directory.ecosystem.example", "name": "Ecosystem directory", "jwks_uri": "https://directory.ecosystem.example/jwks"}' | python3 -m json.tool
```

```json
{
    "id": "01a23bb7-90d2-7f15-a3e8-4b6c1d0e9f52",
    "issuer": "https://directory.ecosystem.example",
    "name": "Ecosystem directory",
    "keys": [],
    "jwks_uri": "https://directory.ecosystem.example/jwks",
    "created_at": "2026-12-04T10:24:51.902336Z"
}
```

Statements are read only while registration is on and allows software statements; an issuer may be named before.

## To remove an issuer

Its statements are refused from then on. Clients registered with them stay.

- **Console**: under **Issuers of software statements**, choose **Remove** beside the issuer, then **Remove issuer**.
- **hodor-cli**: `hodor-cli client-registration issuer remove --tenant acme --id <issuer-id>`, which prints `removed <issuer-id>`.
- **Administration interface**: `DELETE /client-registration/software-statement-issuers/{issuer_id}`, which answers `204`.

## What changes

The discovery document names `registration_endpoint` while registration is on, and the endpoint answers `404` while it is off. Each change applies to registrations from then on; no client already registered changes. Hodor records `oauth.client_registration_changed`, `oauth.initial_access_token_issued`, `oauth.initial_access_token_revoked`, `oauth.software_statement_issuer_added` and `oauth.software_statement_issuer_removed` in the tenant's audit log, never a token or its hash.

## Related

- [Client registration](../../architecture/contexts/oauth.md#client-registration): every setting and rule
- [Software statements](../../architecture/contexts/oauth.md#software-statements)
- [The registration endpoint](../../architecture/contexts/oauth.md#the-registration-endpoint)
- [The administration interface: client registration](../../api/admin-api.md#client-registration)
