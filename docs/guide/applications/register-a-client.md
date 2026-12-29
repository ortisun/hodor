# Register a client

A client is how an application talks to Hodor: registering one gives it a `client_id` and, for a confidential client, a secret. Register an application first, then one client for each place it runs, such as its web site and its mobile application.

## Before you begin

- A tenant, and an administrator of it, or `hodor-cli` on a machine that reaches the tenant's database. On the development stack, the [quick-start](../../operations/quick-start.md) makes both: the tenant `acme` in step 2, and an administrator's access token in step 4; `hodor-cli` runs there through Docker Compose, as [getting started](getting-started.md#step-1-register-the-application) shows.
- The permission `applications:write`, which the role `tenant_administrator` holds, for the console and the administration interface.
- The redirect addresses of the application: where Hodor sends the person back after they sign in. They must follow [the rules of a redirect address](concepts.md#redirect-address).
- Which [type](concepts.md#client-types) the client is: `confidential` when it runs on a server, `public` when it runs in a browser or on a phone.

## To register an application

The application carries the name people see and decides whether they are asked for consent.

#### With the administration console

1. Open the console of the tenant, `https://<host>/tenants/<slug>/console`.
2. Under **Access**, choose **Applications**.
3. Choose **Register application**.
4. Type the **Name shown to people**.
5. Select **It belongs to whoever runs this tenant** if people should not be asked for consent.
6. Choose **Save application**.

#### With hodor-cli

```bash
hodor-cli application add --tenant acme --name "Billing" --first-party
```

```text
application 01a23b99-b1f7-7211-ba5c-f78b3e9aba09 Billing
```

Leave out `--first-party` for a third-party application, whose people are asked for consent.

#### With the administration interface

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/applications -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' -d '{"name": "Billing", "first_party": true}' | python3 -m json.tool
```

```json
{
    "id": "01a23b99-40db-73a4-8ac9-c09d00eea44d",
    "name": "Billing",
    "first_party": true,
    "status": "enabled",
    "created_at": "2026-12-03T11:10:29.083054178Z",
    "updated_at": "2026-12-03T11:10:29.083054178Z"
}
```

`first_party` is required.

## To register a client

#### With the administration console

1. Under **Access**, choose **Applications**, then the application.
2. Choose **Create client**.
3. Type the **Name, for administrators**.
4. Choose the **Type**: **Confidential** or **Public**. It never changes afterwards.
5. Choose **How it proves who it is**, and **What it may ask for**, such as **Authorization code: a person signs in**.
    - For a client with a secret, type **First secret lives, in days**, 1 to 730; 365 unless you change it.
    - For **Its own key, in a certificate** (`self_signed_tls_client_auth`), add the key on the client's page once it is created, as for **Its own key**.
    - For **A certificate forwarded by the proxy** (`tls_client_auth`), choose under **Identity the certificate names**: a **SPIFFE identifier** or a **Linkerd identity**, for the client of a workload, or **A subject value**, for any other client, with its **Subject member** and **Subject value**. A subject value is checked against the tenant's [authorities for client certificates](../../api/admin-api.md#authorities-for-client-certificates).
    - For a client that acts as a service account or an agent, choose SPIFFE authentication, enter the exact SPIFFE ID and type the workload's identifier in **Acts as** ([clients that act as a workload](../../architecture/contexts/oauth.md#clients-that-act-as-a-workload)).
6. Type the **Redirect addresses**, one a line, and the **Scopes it may ask for**, separated by spaces, such as `openid email`.
   For an application that runs in a browser and calls the token endpoint or UserInfo itself, type its **Allowed origins**, one a line, such as `https://billing.example.com`.
7. For a client that needs more protection, such as one of a bank, choose whether its **Tokens are bound to a key with DPoP**, whether it **Requires pushed requests**, and its **Security profile**. A client of a profile must keep every [rule of the profile](../../architecture/contexts/oauth.md#security-profiles); one that does not is refused, and the console says which rule. A client is not held to a profile while the tenant's client registration is on and open to anyone: limit registration to initial access tokens or software statements first.
8. Choose **Save client**.
9. For a client with a secret, copy the secret from **Keep this secret now**. It is shown this once.

The form creates the client with the settings of **General**. Every other setting, such as its response types, how its tokens are signed, its back-channel logout address, its token lifetimes and its claims, is changed afterwards in its section of the client's page ([configure a client](configure-a-client.md)).

To have the client's answers encrypted, add a key of `use` `enc` on the client's page first, then choose **Change settings** and, under **Encryption**, an algorithm for its ID tokens, its UserInfo answers, its signed authorization answers or its signed introspection answers. Hodor encrypts each to the client's key ([encrypted answers](../../architecture/contexts/oauth.md#encrypted-answers)).

#### With hodor-cli

A confidential client of a web site, which signs people in and stays signed in:

```bash
hodor-cli client add --tenant acme --application 01a23b99-b1f7-7211-ba5c-f78b3e9aba09 --name "Billing web site" --type confidential --grant authorization_code --grant refresh_token --redirect-uri https://billing.example.com/callback --scope openid --scope email
```

```text
client 01a23b99-b5d2-7328-995e-52160bf13aba
secret hodor_cs_4e1eddf8f4430e85d8cdcd2b1f3300ad2db81c796a2eabc77133a5db65f7215a
expires 2027-12-03T11:10:59.026925303Z
```

A public client of a single-page application, which has no secret and always uses PKCE:

```bash
hodor-cli client add --tenant acme --application 01a23b99-b1f7-7211-ba5c-f78b3e9aba09 --name "Billing in the browser" --type public --grant authorization_code --redirect-uri https://billing.example.com/callback --scope openid --scope profile
```

```text
client 01a23b99-bbbb-70c0-892b-08e91c525cd4
```

If the application's page calls the token endpoint and UserInfo itself, from its own origin, add that origin with `--allowed-origin https://billing.example.com`, as the next section says.

`--grant`, `--redirect-uri`, `--allowed-origin` and `--scope` are given once per value. `--method` chooses another [authentication method](concepts.md#client-authentication-methods), `--secret-days` the lifetime of the first secret, 365 days unless given. Every other option is in [the command-line tool of the OAuth context](../../architecture/contexts/oauth.md#the-command-line-tool), and `hodor-cli client add --help` describes them.

#### With the administration interface

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/applications/01a23b99-40db-73a4-8ac9-c09d00eea44d/clients -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' -d '{"name": "Billing web site", "type": "confidential", "grant_types": ["authorization_code", "refresh_token"], "redirect_uris": ["https://billing.example.com/callback"], "allowed_scopes": ["openid", "email"]}' | python3 -c 'import json, sys; client = json.load(sys.stdin); print(client["id"], client["authentication_method"], client["client_secret"])'
```

```text
01a23b99-41e9-748f-b300-29b770d3a878 client_secret_basic hodor_cs_af3b7e9fcdf89dbc8afcafadfc97b4570fb825a3d1a5d60f06a8b0b25a81f96c
```

The answer, `201`, is the whole client; `client_secret` is in this answer alone. `name`, `type` and `grant_types` are required. Every member a client may have is in [the administration interface](../../api/admin-api.md#applications-clients-and-resource-servers).

> [!TIP]
> A script that creates clients should send `Idempotency-Key` with a value of its own, such as a UUID, on every `POST`. If the answer is lost, the script sends the same request with the same key, and Hodor answers the first answer, with the same `client_secret`, instead of making a second client. The key is kept for a day ([repeating a request safely](../../api/admin-conventions.md#repeating-a-request-safely)).

> [!IMPORTANT]
> The secret is shown once, in the answer that makes the client. Hodor keeps only its hash. If it is lost, [give the client a new one](rotate-a-client-secret.md).

## Let a browser call Hodor from the application's origin

A single-page application redeems its code, refreshes its tokens and reads UserInfo from the person's browser, on its own origin. The browser lets its script read Hodor's answers only when the client lists that origin among its **allowed origins** ([calls from a browser on another origin](../../architecture/contexts/oauth.md#calls-from-a-browser-on-another-origin)).

- An origin is a scheme, a host and a port, and nothing else: `https://billing.example.com`, or `https://billing.example.com:8443`. No path, not even `/`, and no `*`.
- Plain HTTP is allowed only to `127.0.0.1` or `[::1]`, for development on your own machine. Open the application at `http://127.0.0.1:5173`, not `http://localhost:5173`: the browser sends the origin the address bar shows.
- At most 10 per client.

With the administration interface, give them when the client is made, or change them later; the list given replaces the one the client had:

```bash
curl -s -X PATCH http://localhost:8080/tenants/acme/api/v1/administration/clients/01a23b99-bbbb-70c0-892b-08e91c525cd4 -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' -d '{"allowed_origins": ["https://billing.example.com"]}' | python3 -c 'import json, sys; print(json.load(sys.stdin)["allowed_origins"])'
```

```text
['https://billing.example.com']
```

From then on, the token endpoint, the revocation endpoint and UserInfo answer a request from that origin with `Access-Control-Allow-Origin: https://billing.example.com`, and a preflight with the methods and headers the page may send, `Authorization`, `Content-Type` and `DPoP` among them. A request from any other origin gets no such header, and the browser keeps the answer from the page. Discovery and the key set are readable from any origin already.

## What changes

The client can now send people to the tenant's authorization endpoint with its `client_id`, and get tokens at the token endpoint. A request with any redirect address but those registered is refused before anything is sent to it.

Hodor records `oauth.application_created` and `oauth.client_created` in the tenant's audit log, and `oauth.client_secret_issued` for a first secret, never the secret itself. A change that breaks a rule of a client is refused whole, with a code such as `oauth.client_redirect_uri_invalid`, and nothing is stored.

## Related

- [Getting started](getting-started.md), which registers a client and signs a person in with it
- [Configure a client](configure-a-client.md): every other setting of a client
- [Add claims to a client's tokens](add-claims-to-tokens.md)
- [Concepts: client](concepts.md#client)
- [What a client may be](../../architecture/contexts/oauth.md#what-a-client-may-be): every rule a client is checked against
- [Troubleshooting](troubleshooting.md)
