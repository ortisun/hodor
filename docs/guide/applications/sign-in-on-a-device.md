# Sign a person in on a device without a keyboard

A television, a game console or a command-line tool cannot show Hodor's sign-in page, or has no keyboard to type a password with. With the device authorization grant ([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628)), the device shows the person a short code and an address; the person opens the address on their phone or computer, signs in there, types the code and allows the device; the device, which has been asking Hodor all along, then gets its tokens. This page is for the developer of the device's application and the administrator who registers its client.

## Before you begin

- An application of the tenant ([register a client](register-a-client.md)), and the permission `applications:write`, or `hodor-cli` on a machine that reaches the tenant's database.
- The scopes the device will ask for, allowed to its client, and the resource servers that define the scopes of your own interfaces.
- A device that can make HTTPS requests and show a few lines of text, or a picture of a code a phone can read.

## How it works

![How a device signs a person in with a code: the television's client asks Hodor's device authorization endpoint for a device code and a user code, shows the person the user code and an address, and polls the token endpoint; the person opens the address in their phone's browser, signs in on the hosted pages, types the code, reads the application and its scopes, and allows it; the next poll gets the tokens](../../images/diagrams/oauth-device-authorization.svg)

1. The device's client posts to the device authorization endpoint, with its `client_id` and the scopes it wants.
2. Hodor answers a device code, a user code, the address of the device page and how long to wait between polls.
3. The device shows the person the user code and the address.
4. The device polls the token endpoint with the device code, and is answered `authorization_pending`, or `slow_down` when it polls too fast.
5. The person opens the address on their phone.
6. They sign in and type the user code.
7. The page asks Hodor what the code is for: the application and its scopes.
8. The page asks the person to go on only if the code is the one their device shows; they choose **Allow**.
9. The page sends the answer.
10. The device polls again once the interval has passed.
11. Hodor answers the tokens, once.

The rules behind each step are in [the device authorization grant](../../architecture/contexts/oauth.md#the-device-authorization-grant).

## To give a client the device authorization grant

The device's client is usually **public**: a device cannot keep a secret, and names itself with its `client_id` alone. A device that can keep a secret may be a confidential client, and then proves who it is at both endpoints as at the token endpoint.

#### With the administration console

1. Under **Access**, choose **Applications**, then the application.
2. Choose **Create client**.
3. Type the **Name, for administrators**, and choose the **Type**: **Public**, unless the device keeps a secret.
4. Under **What it may ask for**, clear **Authorization code: a person signs in**, then choose **Device authorization: a person types a code shown on the device**, and **Refresh token: stays signed in** if the device must stay signed in. Leave the **Redirect addresses** empty: a device is never redirected to.
5. Type the **Scopes it may ask for**, separated by spaces, such as `openid offline_access`.
6. Choose **Save client**, and give the developer the client's identifier.

#### With hodor-cli

```bash
hodor-cli client add --tenant acme --application 01a23b99-b1f7-7211-ba5c-f78b3e9aba09 --name "Living-room television" --type public --grant urn:ietf:params:oauth:grant-type:device_code --grant refresh_token --scope openid --scope offline_access
```

#### With the administration interface

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/applications/01a23b99-b1f7-7211-ba5c-f78b3e9aba09/clients -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' -d '{"name": "Living-room television", "type": "public", "grant_types": ["urn:ietf:params:oauth:grant-type:device_code", "refresh_token"], "allowed_scopes": ["openid", "offline_access"]}'
```

A client with a principal, a client held to a security profile and a client that registered itself cannot have the grant.

## To sign a person in from the device

1. **Ask for the codes.** Post a form to the device authorization endpoint, which the tenant's discovery document names as `device_authorization_endpoint`:

   ```bash
   curl -s -X POST http://localhost:8080/tenants/acme/oauth2/device-authorization -d client_id=0193f3a1-6d2c-7c4e-9a51-2f6b8d0e4c11 -d 'scope=openid offline_access'
   ```

   ```json
   {
     "device_code": "GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS",
     "user_code": "WDJB-MJHT",
     "verification_uri": "http://localhost:8080/tenants/acme/account/device",
     "verification_uri_complete": "http://localhost:8080/tenants/acme/account/device?user_code=WDJB-MJHT",
     "expires_in": 600,
     "interval": 5
   }
   ```

2. **Show the person the code and the address.** Show `user_code` and `verification_uri` as large as the screen allows. You may also show `verification_uri_complete` as a picture of a code a phone can read: it opens the page with the code filled in, and the person still confirms it. Keep `device_code` to yourself.
3. **Poll the token endpoint**, waiting at least `interval` seconds between two requests:

   ```bash
   curl -s -X POST http://localhost:8080/tenants/acme/oauth2/token -d grant_type=urn:ietf:params:oauth:grant-type:device_code -d client_id=0193f3a1-6d2c-7c4e-9a51-2f6b8d0e4c11 -d device_code=GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS
   ```

   | Answer | What to do |
   |---|---|
   | `400` `authorization_pending` | The person has not answered yet: wait the interval and poll again |
   | `400` `slow_down` | You polled too soon: add 5 seconds to your interval, for every later poll, and poll again |
   | `400` `access_denied` | The person chose **Deny**: stop, and say so on the screen |
   | `400` `expired_token` | Ten minutes passed: stop, and ask for new codes if the person still wants to sign in |
   | `400` `invalid_grant` | The code is not yours, or its tokens were given already: stop |
   | `200` with `access_token` | Signed in: keep the tokens, and stop polling |

4. **Use the tokens** as any client does: the ID token says who signed in when you asked for `openid`, and the refresh token keeps the device signed in when the client has `refresh_token`.

## What the person sees

On the address the device shows, the tenant's device page asks the person to sign in if they are not, then for the code. After **Continue** it names your application, lists what it asks for, and warns the person to go on only if the code is the one their own device shows and they started this themselves. **Allow** signs the device in; **Deny** refuses it. A code works once: typed again, it matches nothing.

The application's name on that page is the one the person knows it by, so give the application and the client names a person recognizes on their television.

## Limits

| What | Limit |
|---|---|
| How long the codes live | 600 seconds |
| The interval between polls | 5 seconds, 5 more after each `slow_down`, 60 at most |
| Requests to the device authorization endpoint | 120 a minute per address, 600 per client, 6,000 per tenant, unless the tenant sets lower [limits on requests](../../architecture/contexts/tenant.md#limits-on-requests) (`device_authorization`) |
| Codes typed on the device page | 20 a minute per address (`device_verification`) |

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `unauthorized_client` from the device authorization endpoint or the token endpoint | The client does not have the grant | Give it `urn:ietf:params:oauth:grant-type:device_code` |
| `invalid_scope` | A scope is not allowed to the client, or no resource server of the tenant defines it | Allow the scope to the client, or ask for fewer |
| The page says the code matches no device | The code was mistyped, has expired, was already used, or belongs to another tenant's address | Check the letters against the device, and that the address is the one the device shows; ask the device for new codes |
| `slow_down` at every poll | The device polls faster than its interval | Wait the interval, plus 5 seconds for each `slow_down` received |
| `429` on the device page | Too many codes were typed from the person's address in this minute | Wait the seconds `Retry-After` says |

## Security

- **The person confirms the application by name.** Someone can start a request and send a person the code, hoping they will type it; the page says to go on only for a code their own device shows ([Threat-OAuth-13](../../security/threat-model.md#oauth-2x)).
- **Guessing a code is bounded**: eight letters of twenty, ten minutes of life, 20 tries a minute per address, and one answer for every code that is not waiting ([Threat-OAuth-17](../../security/threat-model.md#oauth-2x)).
- **A device code is bound to its client** and gives its tokens once ([Threat-OAuth-18](../../security/threat-model.md#oauth-2x)); **a user code is bound to its tenant** ([Threat-OAuth-19](../../security/threat-model.md#oauth-2x)).

## Related topics

- [The device authorization grant](../../architecture/contexts/oauth.md#the-device-authorization-grant), the full rules
- [The device page](../../architecture/hosted-pages.md#the-device-page)
- [Decision 0128](../../decisions/0128-the-device-authorization-grant.md)
- [The demonstration of the device authorization grant](../../operations/quick-start.md#the-demonstration-of-the-device-authorization-grant)
