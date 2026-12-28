# Configure a client

A client has more settings than the few it is registered with: what the authorization endpoint may answer it with, how its tokens and answers are signed, where its request objects and keys are kept, how long its tokens live, how it is told a person signed out, and how it gets tokens through backchannel authentication. This page changes each of them on a client that exists. Register the client first ([register a client](register-a-client.md)).

## Before you begin

- A client, and its `client_id`, which its page in the console shows under **Client identifier**.
- The permission `applications:write`, which the role `tenant_administrator` holds.
- For the administration interface, an access token of an administrator ([the first administrator](../../api/admin-api.md#the-first-administrator)).

`hodor-cli client add` sets every one of these settings when it creates a client, with the options this page names; it does not change a client that exists. To change one, use the console or the administration interface.

## How a change is made

The page of a client shows its settings in sections: **General**, **Sign-in**, **Signatures and request objects**, **Back-channel logout**, **Token lifetimes**, **Backchannel authentication** and **Token exchange**. A section that does not apply to the client is not shown: **Sign-in** and **Back-channel logout** need the authorization code grant, **Backchannel authentication** its grant, and **Token exchange** a client that acts as an agent with the token exchange grant.

- Each section's **Change** opens a form of that section alone, which sends only its settings. **General** opens with **Change settings**: it is the form that created the client.
- Hodor checks the whole client against every rule at each change. A change that breaks one is refused whole, nothing is stored, and the form says which rule, in words.
- The change is made only if nobody changed the client since the page read it. Otherwise the form says that someone changed it since it was opened, and **Show the latest** reads it again; make your change again on what you then see ([changing what someone else changed](../../architecture/admin-console.md#changing-what-someone-else-changed)).

With the administration interface, read the client first and keep its `ETag`, then send the change with `If-Match`:

```bash
curl -si http://localhost:8080/tenants/acme/api/v1/administration/clients/01a23b99-41e9-748f-b300-29b770d3a878 -H "Authorization: Bearer <the token>" | grep -i '^etag'
```

```text
etag: "q1ZfVb4pZ0n0b3X8Gk1R0c3rQm9oWJqk2yS7l1x4eHc"
```

`PATCH /clients/{client_id}` takes any of the client's members; what is left out stays as it is. Every example below sends one section's members with that tag. When the client changed after you read it, the answer is `412`, with the client's current `ETag`, and nothing is changed:

```json
{
    "type": "urn:hodor:error:request.precondition_failed",
    "title": "Precondition Failed",
    "status": 412,
    "detail": "the resource changed since the version If-Match names; read it again",
    "code": "request.precondition_failed"
}
```

Read the client again, check what changed, and send your change with the new tag. Every member, its rules and the code of each refusal are in [the administration interface](../../api/admin-api.md#applications-clients-and-resource-servers).

## To change how a person signs in to the client

The **Sign-in** section, for a client with the authorization code grant: the [response types](../../architecture/contexts/oauth.md#response-types-of-a-client) the authorization endpoint may answer it with, [the mark for access tokens through the browser](../../architecture/contexts/oauth.md#the-mark-for-access-tokens-through-the-browser), PKCE, the subject type with its sector, and the [defaults of a sign-in](../../architecture/contexts/oauth.md#defaults-for-a-sign-in).

#### With the administration console

1. Under **Access**, choose **Applications**, then the application, then the client.
2. Under **Sign-in**, choose **Change**.
3. Under **Response types**, select each type the client may ask for: `code`, `id_token`, `code id_token` or `none`. At least one is needed.
4. To let the client get an access token through the browser, select **Mark it for access tokens through the browser**, and type in **Scopes of the access token through the browser**, separated by spaces, the scopes it may carry beyond `openid`, `profile`, `email`, `address` and `phone`. The types that return an access token, `token`, `id_token token`, `code token` and `code id_token token`, are then offered under **Response types**.
5. Leave **Requires a code challenge (PKCE)** selected unless a confidential client cannot send one. A public client always uses PKCE.
6. Under **Subject type**, choose **Public: the same identifier for every client** or **Pairwise: an identifier of its sector alone**. For a pairwise client whose redirect addresses name several hosts, type its **Sector identifier address**.
7. Optionally type **Default max_age, in seconds** and **Default acr_values**, separated by spaces, which a request that names none takes, and select **Needs auth_time in its ID tokens**.
8. Choose **Save the sign-in settings**.

> [!WARNING]
> A client marked for access tokens through the browser is a finding of [the security posture](../../api/admin-api.md#the-security-posture) for as long as it is marked: an access token in the address bar can be read by anything that reads the browser's history. The mark is refused for a client whose tokens are bound to a certificate or to a key with DPoP.

> [!IMPORTANT]
> Changing the subject type, the sector identifier address, or the host of the redirect addresses of a pairwise client changes the identifier by which the client knows every person from then on. The client sees each person as someone new.

#### With hodor-cli

When the client is created: `--response-type`, once per type, `--browser-access-tokens` with `--browser-access-token-scope` once per scope, `--without-pkce`, `--subject-type pairwise` with `--sector-identifier-uri`. `hodor-cli client add --help` describes each.

#### With the administration interface

```bash
curl -s -X PATCH http://localhost:8080/tenants/acme/api/v1/administration/clients/01a23b99-41e9-748f-b300-29b770d3a878 -H "Authorization: Bearer <the token>" -H 'If-Match: "q1ZfVb4pZ0n0b3X8Gk1R0c3rQm9oWJqk2yS7l1x4eHc"' -H 'Content-Type: application/json' -d '{"response_types": ["code", "code id_token"], "require_pkce": true, "default_max_age": 3600, "default_acr_values": ["urn:hodor:acr:mfa"], "require_auth_time": true}' | python3 -c 'import json, sys; client = json.load(sys.stdin); print(client["response_types"], client["default_max_age"])'
```

```text
['code', 'code id_token'] 3600
```

`browser_access_tokens` is `{ "scopes": [ … ] }` to set the mark and `null` to remove it; removing it drops the response types that return an access token. `subject_type` is `public` or `pairwise`, and `sector_identifier_uri` is fetched when it is set, and must answer a JSON array that holds every redirect address of the client.

## To change how the client's tokens and request objects are signed

The **Signatures and request objects** section: how its [ID tokens](../../architecture/contexts/oauth.md#the-id-token), [UserInfo answers](../../architecture/contexts/oauth.md#signed-userinfo-answers) and [signed authorization answers](../../architecture/contexts/oauth.md#signed-answers) are signed, how its [request objects](../../architecture/contexts/oauth.md#request-objects) must be signed, the [addresses where it keeps request objects](../../architecture/contexts/oauth.md#request-object-addresses), and, for a confidential client, the [address of its key set](../../architecture/contexts/oauth.md#keys-at-the-clients-address).

#### With the administration console

1. Under **Signatures and request objects**, choose **Change**.
2. Choose **ID tokens signed with**: `ES256`, `RS256`, `PS256` or `EdDSA`.
3. Choose **UserInfo answers**: **Plain JSON**, or an algorithm to sign them with.
4. Choose **Signed authorization answers signed with**, used when a request asks for a mode of JWT Secured Authorization Response Mode.
5. Choose **Request objects**: **Signed with any of its keys**, one algorithm, which then is the only one accepted, or **Unsigned only**.
6. Type the **Request object addresses**, one per line, each an HTTPS address with a path.
7. For a confidential client that publishes its keys itself, type its **Key set address**. A client keeps its keys in one place: remove the keys added on its page first.
8. Choose **Save the signature settings**.

The algorithm of signed introspection answers is in **General**, beside the client's other protections.

#### With hodor-cli

When the client is created: `--id-token-algorithm`, `--userinfo-signed-response-alg`, `--authorization-signed-response-alg`, `--request-object-signing-alg`, `--request-uri` once per address, and `--jwks-uri`.

#### With the administration interface

```bash
curl -s -X PATCH http://localhost:8080/tenants/acme/api/v1/administration/clients/01a23b99-41e9-748f-b300-29b770d3a878 -H "Authorization: Bearer <the token>" -H 'If-Match: "q1ZfVb4pZ0n0b3X8Gk1R0c3rQm9oWJqk2yS7l1x4eHc"' -H 'Content-Type: application/json' -d '{"id_token_signed_response_alg": "PS256", "userinfo_signed_response_alg": "PS256", "request_object_signing_alg": "PS256", "request_uris": ["https://billing.example.com/requests/"]}' | python3 -c 'import json, sys; client = json.load(sys.stdin); print(client["id_token_signed_response_alg"], client["request_uris"])'
```

```text
PS256 ['https://billing.example.com/requests/']
```

`null` removes `userinfo_signed_response_alg`, which answers UserInfo in JSON again, and `request_object_signing_alg`, which accepts any of the three algorithms. A request object address or a key set address that leads to a private network is refused when it is set.

## To change how the client is told a person signed out

The **Back-channel logout** section, for a client with the authorization code grant: the address Hodor sends a [logout token](../../architecture/contexts/oauth.md#back-channel-logout) to when a session the client signed a person in with ends, whoever ends it. The front-channel logout address, which the person's browser loads, is in **General**.

#### With the administration console

1. Under **Back-channel logout**, choose **Change**.
2. Type the **Back-channel logout address**, an HTTPS address. Leave it empty to remove it.
3. Select **Requires sid in its logout tokens** if the client needs it. Every logout token carries `sid` either way.
4. Choose **Save the back-channel logout**.

#### With hodor-cli

When the client is created: `--backchannel-logout-uri` and `--backchannel-logout-session-required`.

#### With the administration interface

```bash
curl -s -X PATCH http://localhost:8080/tenants/acme/api/v1/administration/clients/01a23b99-41e9-748f-b300-29b770d3a878 -H "Authorization: Bearer <the token>" -H 'If-Match: "q1ZfVb4pZ0n0b3X8Gk1R0c3rQm9oWJqk2yS7l1x4eHc"' -H 'Content-Type: application/json' -d '{"backchannel_logout_uri": "https://billing.example.com/backchannel-logout"}' | python3 -c 'import json, sys; print(json.load(sys.stdin)["backchannel_logout_uri"])'
```

```text
https://billing.example.com/backchannel-logout
```

Hodor resolves the address when it is set: one that leads to a private network is refused with `oauth.client_backchannel_logout_uri_forbidden`.

## To change how long the client's tokens live

The **Token lifetimes** section: the [token policy](../../architecture/contexts/oauth.md#token-policy) of the client.

| Setting | Allowed | Default |
|---|---|---|
| Access token | 1 minute to 1 hour | 5 minutes |
| ID token | 1 minute to 1 hour | 5 minutes |
| Refresh token, at most | 1 hour to 365 days | 30 days |
| Refresh token, unused | 1 hour up to the refresh token's lifetime | 7 days |
| Consent | 1 to 730 days | 365 days |

#### With the administration console

1. Under **Token lifetimes**, choose **Change**.
2. Type **Access token, in seconds**, **ID token, in seconds**, **Refresh token at most, in seconds**, **Refresh token unused, in seconds** and **Consent, in seconds**.
3. Choose **Save the token lifetimes**.

A new lifetime applies to tokens issued from then on; a refresh token family keeps the lifetimes it started with.

#### With the administration interface

```bash
curl -s -X PATCH http://localhost:8080/tenants/acme/api/v1/administration/clients/01a23b99-41e9-748f-b300-29b770d3a878 -H "Authorization: Bearer <the token>" -H 'If-Match: "q1ZfVb4pZ0n0b3X8Gk1R0c3rQm9oWJqk2yS7l1x4eHc"' -H 'Content-Type: application/json' -d '{"token_policy": {"access_token_seconds": 600, "refresh_idle_seconds": 86400}}' | python3 -c 'import json, sys; print(json.load(sys.stdin)["token_policy"])'
```

```text
{'access_token_seconds': 600, 'id_token_seconds': 300, 'refresh_token_seconds': 2592000, 'refresh_idle_seconds': 86400, 'consent_seconds': 31536000}
```

`token_policy` takes any of its members; the others stay as they are. A lifetime outside its bounds is refused with `oauth.token_policy_invalid`.

## To change how the client gets tokens through backchannel authentication

The **Backchannel authentication** section, for a client with the grant `urn:openid:params:grant-type:ciba`: [how its tokens are delivered](../../architecture/contexts/oauth.md#which-clients), the endpoint Hodor notifies, and the algorithm its requests are signed with. The tenant must offer backchannel authentication ([set the tenant's OAuth settings](set-the-oauth-settings.md)).

#### With the administration console

1. Under **Backchannel authentication**, choose **Change**.
2. Choose **How it gets its tokens**: **Poll**, the client asks the token endpoint; **Ping**, Hodor tells the client when the person answered, and the client asks; or **Push**, Hodor sends the tokens themselves ([ping and push](../../architecture/contexts/oauth.md#ping-and-push)).
3. For **Ping** or **Push**, type the **Notification endpoint**, an HTTPS address.
4. Choose **Requests signed with**: **Any of its keys** or one algorithm, `ES256`, `RS256` or `PS256`.
5. Choose **Save the backchannel authentication**.

A client held to a security profile, or whose tokens are bound to a certificate or a key, cannot push.

#### With hodor-cli

When the client is created: `--backchannel-delivery-mode`, `--backchannel-notification-endpoint` and `--backchannel-signing-alg`.

#### With the administration interface

```bash
curl -s -X PATCH http://localhost:8080/tenants/acme/api/v1/administration/clients/01a23b99-41e9-748f-b300-29b770d3a878 -H "Authorization: Bearer <the token>" -H 'If-Match: "q1ZfVb4pZ0n0b3X8Gk1R0c3rQm9oWJqk2yS7l1x4eHc"' -H 'Content-Type: application/json' -d '{"backchannel_token_delivery_mode": "ping", "backchannel_client_notification_endpoint": "https://billing.example.com/backchannel"}' | python3 -c 'import json, sys; client = json.load(sys.stdin); print(client["backchannel_token_delivery_mode"], client["backchannel_client_notification_endpoint"])'
```

```text
ping https://billing.example.com/backchannel
```

## To make a client act as a workload, and give an agent's client its exchange rules

A confidential client may act as a service account or an agent of the tenant ([clients that act as a workload](../../architecture/contexts/oauth.md#clients-that-act-as-a-workload)): it then asks for client credentials, and the tokens it gets name the workload. The client of an agent may also exchange a token presented to it for one of another audience, under its [exchange rules](../../architecture/contexts/oauth.md#token-exchange).

#### With the administration console

1. Under **General**, choose **Change settings**.
2. Type the identifier of the service account or the agent in **Acts as**, copied from its page.
3. Under **What it may ask for**, keep **Client credentials: acts as itself**, and, for an agent, select **Token exchange: acts for someone else** if it exchanges tokens.
4. Choose **Save client**.
5. For an agent's client with token exchange, under **Token exchange**, choose **Change**.
6. Type the **Exchange rules**, one per line, written `<subject audience> => <audience>`: a token whose audience is the first may be exchanged for one of the second.
7. Choose **Save the exchange rules**.

#### With hodor-cli

When the client is created: `--principal` with the workload's identifier, and `--exchange-rule '<subject audience>=><audience>'` once per rule.

#### With the administration interface

```bash
curl -s -X PATCH http://localhost:8080/tenants/acme/api/v1/administration/clients/01a23b99-41e9-748f-b300-29b770d3a878 -H "Authorization: Bearer <the token>" -H 'If-Match: "q1ZfVb4pZ0n0b3X8Gk1R0c3rQm9oWJqk2yS7l1x4eHc"' -H 'Content-Type: application/json' -d '{"exchange_rules": [{"subject_audience": "https://billing.example.com", "audience": "https://payments.example.com"}]}' | python3 -c 'import json, sys; print(json.load(sys.stdin)["exchange_rules"])'
```

```text
[{'subject_audience': 'https://billing.example.com', 'audience': 'https://payments.example.com'}]
```

`principal` names the workload, and `null` removes it. A principal that is not a service account or an agent of the tenant, or a deleted one, is refused with `oauth.client_principal_invalid`.

## To have the client prove who it is with a certificate

Two methods of mutual TLS are for clients that are not a workload's ([the certificate of a client of mutual TLS](../../architecture/contexts/oauth.md#the-certificate-of-a-client-of-mutual-tls)):

- **`self_signed_tls_client_auth`**: the client's certificate holds one of its own keys, added on its page as for `private_key_jwt`.
- **`tls_client_auth` with a subject value**: the client's certificate is issued by one of the tenant's [authorities for client certificates](../../api/admin-api.md#authorities-for-client-certificates), and holds the value the client is registered with: its distinguished name, or one DNS name, URI, IP address or email address among its alternative names.

#### With the administration console

1. Under **General**, choose **Change settings**.
2. Under **How it proves who it is**, choose **Its own key, in a certificate** or **A certificate forwarded by the proxy**.
3. For a forwarded certificate, under **Identity the certificate names**, choose **A subject value**, then the **Subject member**, **Distinguished name**, **DNS name**, **URI**, **IP address** or **Email address**, and type the **Subject value**.
4. Choose **Save client**.
5. For **Its own key, in a certificate**, add the key under **Keys** with **Add key**.

Moving away from a secret method drops the client's secrets.

#### With hodor-cli

When the client is created: `--method self_signed_tls_client_auth`, or `--method tls_client_auth` with one of `--tls-client-auth-subject-dn`, `--tls-client-auth-san-dns`, `--tls-client-auth-san-uri`, `--tls-client-auth-san-ip` and `--tls-client-auth-san-email`.

#### With the administration interface

```bash
curl -s -X PATCH http://localhost:8080/tenants/acme/api/v1/administration/clients/01a23b99-41e9-748f-b300-29b770d3a878 -H "Authorization: Bearer <the token>" -H 'If-Match: "q1ZfVb4pZ0n0b3X8Gk1R0c3rQm9oWJqk2yS7l1x4eHc"' -H 'Content-Type: application/json' -d '{"authentication_method": "tls_client_auth", "tls_client_auth_san_dns": "billing.example.com"}' | python3 -c 'import json, sys; client = json.load(sys.stdin); print(client["authentication_method"], client["tls_client_auth_san_dns"])'
```

```text
tls_client_auth billing.example.com
```

A value that breaks its member's rule, two members, or a member beside a workload's identity is refused with `oauth.client_certificate_subject_invalid`.

## What changes

Each change applies to the requests and tokens of the client from the next request. Hodor records `oauth.client_changed` in the tenant's audit log, with the administrator who made it.

## Related

- [Register a client](register-a-client.md)
- [Add claims to a client's tokens](add-claims-to-tokens.md)
- [What a client may be](../../architecture/contexts/oauth.md#what-a-client-may-be): every rule a client is checked against
- [The admin console: the sections of a client](../../architecture/admin-console.md#the-sections-of-a-client)
- [Troubleshooting](troubleshooting.md)
