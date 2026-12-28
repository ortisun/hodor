# Set the tenant's OAuth settings

Four settings of a tenant apply to all of its clients at once: pushed authorization requests, DPoP nonces, session management and backchannel authentication. Set them when every client must push its requests or prove a fresh DPoP key, when clients' pages watch the session in a frame, or when the tenant lets people approve a sign-in on their own device.

## Before you begin

- The permission `applications:write`, which the role `tenant_administrator` holds, for the console and the administration interface; or `hodor-cli` on a machine that reaches the tenant's database.
- In the console, a sign-in of the last five minutes for pushed authorization requests, DPoP and backchannel authentication: the console asks you to prove who you are again otherwise. Their forms also ask you to type the tenant's slug.

| Setting | What it does | Default |
|---|---|---|
| Pushed authorization requests | How long a request a client [pushes](../../architecture/contexts/oauth.md#pushed-authorization-requests) waits for the person's browser, 10 to 600 seconds, and whether every client must push its requests | 60 seconds, not required |
| DPoP | Whether every [DPoP](../../architecture/contexts/oauth.md#dpop) proof sent to the tenant must carry a nonce Hodor gave | Not required |
| Session management | Whether the pages of clients get `session_state` and the frame that checks the session ([session management](../../architecture/contexts/oauth.md#session-management)) | Off |
| Backchannel authentication | Whether the tenant offers [client-initiated backchannel authentication](../../architecture/contexts/oauth.md#client-initiated-backchannel-authentication), the life of a request, 10 to 600 seconds, the interval between two polls, 5 to 60 seconds, the least an approval must reach, whether the person is sent a message by email, and the most an authentication device service may vouch for | Off, 120 seconds, 5 seconds, two kinds of factor, no message, no service |

Each change applies to requests that arrive after it. A client may also be held to pushed requests or to DPoP by its own settings ([configure a client](configure-a-client.md)); the tenant's setting adds to the client's, it never removes it.

## To change a setting

#### With the administration console

1. Under **Access**, choose **OAuth settings**.
2. On the card of the setting, choose **Change**.
3. Change the form:
    - **Pushed authorization requests**: **Life of a pushed request, in seconds**, and **Every client must push its requests**.
    - **DPoP**: **Every proof must carry a nonce Hodor gave**.
    - **Session management**: **Offer session management to clients' pages**.
    - **Backchannel authentication**: **Offer backchannel authentication**, **Life of a request, in seconds**, **Interval between two polls, in seconds**, **Least an approval must reach**, which is **One factor**, **Two kinds of factor** or **Two kinds of factor, one of them a passkey or security key**, **Send the person a message by email**, and **Most an authentication device service may vouch for**, which is **No service may approve** or one of the three requirements.
4. For pushed authorization requests, DPoP and backchannel authentication, type the tenant's slug to confirm.
5. Choose the form's button: **Save pushed requests**, **Save DPoP**, **Save session management** or **Save backchannel authentication**.

> [!WARNING]
> Turning off **Every client must push its requests** lets clients that are not held to it by their own setting send their requests through the browser again. Turning off **Every proof must carry a nonce Hodor gave** lets a proof made earlier be used again until it expires.

#### With hodor-cli

What is not given stays as it was, and each command prints the setting now in force:

```bash
hodor-cli tenant pushed-requests --slug acme --seconds 90 --required on
```

```text
acme pushed-requests seconds 90 required on
```

```bash
hodor-cli tenant dpop --slug acme --nonces on
```

```text
acme dpop nonces on
```

```bash
hodor-cli tenant session-management --slug acme --enabled on
```

```text
acme session-management enabled on
```

```bash
hodor-cli tenant backchannel-authentication --slug acme --enabled on --seconds 300 --interval 5 --approval-assurance multi-factor --email on --device-service-assurance none
```

```text
acme backchannel-authentication enabled on seconds 300 interval 5 approval-assurance multi-factor email on device-service-assurance none
```

#### With the administration interface

Each setting is one document: `GET` reads it with its `ETag`, and `PUT` replaces it. Send the tag in `If-Match`; when the setting changed after you read it, the answer is `412` with `request.precondition_failed`, and nothing is changed.

```bash
curl -si http://localhost:8080/tenants/acme/api/v1/administration/pushed-authorization-requests -H "Authorization: Bearer <the token>" | grep -i '^etag'
```

```text
etag: "Vx3Np7Qa1kTe9LmZr2Hc5uYw8oBf4sDg6jEi0nRt1Ka"
```

```bash
curl -s -X PUT http://localhost:8080/tenants/acme/api/v1/administration/pushed-authorization-requests -H "Authorization: Bearer <the token>" -H 'If-Match: "Vx3Np7Qa1kTe9LmZr2Hc5uYw8oBf4sDg6jEi0nRt1Ka"' -H 'Content-Type: application/json' -d '{"lifetime_seconds": 90, "required": true}'
```

```json
{"lifetime_seconds":90,"required":true}
```

The other documents, with every member they take:

| Setting | Address | Document |
|---|---|---|
| DPoP | `/dpop` | `{"nonces_required": true}` |
| Session management | `/session-management` | `{"enabled": true}` |
| Backchannel authentication | `/backchannel-authentication` | `{"enabled": true, "lifetime_seconds": 300, "interval_seconds": 5, "approval_assurance": "multi_factor", "email": true, "device_service_assurance": null}`. `approval_assurance`, `email` and `device_service_assurance` take their defaults when left out |

A value outside its bounds is refused with `422` and `tenant.settings_invalid`; a body that is not the document with `request.body_invalid`.

## What changes

- **Pushed authorization requests**: discovery says `require_pushed_authorization_requests`; a request that was not pushed is refused while pushing is required. A pushed request keeps the life it was given.
- **DPoP**: a proof without a nonce, or with one no longer in force, is refused with `use_dpop_nonce` and the current nonce.
- **Session management**: discovery names the `check_session_iframe`. Discovery may be kept by caches for five minutes, so a client may take that long to see it.
- **Backchannel authentication**: while it is off, the backchannel authentication endpoint answers `404` and discovery does not name it. A request keeps the life and interval it was given; turning it off stops every request from being polled.

Every change is recorded as `tenant.settings_changed` in the tenant's audit log.

## Related

- [The tenant context: pushed authorization request policy](../../architecture/contexts/tenant.md#pushed-authorization-request-policy), [DPoP policy](../../architecture/contexts/tenant.md#dpop-policy), [session management policy](../../architecture/contexts/tenant.md#session-management-policy) and [backchannel authentication policy](../../architecture/contexts/tenant.md#backchannel-authentication-policy)
- [Configure a client](configure-a-client.md)
- [The administration interface: pushed authorization requests](../../api/admin-api.md#pushed-authorization-requests)
