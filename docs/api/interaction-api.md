# The interaction interface

The interaction interface is how a browser signs in. It is what [the hosted pages](../architecture/hosted-pages.md) call; nothing else should. It exposes the [authentication context](../architecture/contexts/authentication.md) as a small state machine over HTTP: the pages ask which step comes next and submit what the person typed, and never decide anything themselves.

All paths are relative to the tenant: `https://{host}/t/{slug}`. Requests and responses are JSON. Errors are problem documents, as everywhere ([conventions](api-spec.md#conventions-for-the-json-apis)).

## The tenant's description

`GET /interaction/tenant` says what the pages need to show the tenant before anything else: its [brand](../architecture/contexts/tenant.md#the-brand) and whether it accepts registrations ([Decision 0129](../decisions/0129-a-tenants-brand.md)). It needs no cookie and answers anyone, as the pages themselves do:

```json
{
  "name": "Acme",
  "registration": "closed",
  "default_language": "pt-BR",
  "sign_in_message": {
    "en": "Use your Acme account.",
    "pt-BR": "Use a sua conta da Acme."
  },
  "logo": "/t/acme/branding/logos/4b1c…e09a.png",
  "theme": "/t/acme/branding/theme/9f2a61c0d4b7e318.css"
}
```

- `registration` is `open` or `closed`, the tenant's [registration policy](../architecture/contexts/tenant.md#registration-policy). The pages offer no registration when it is `closed`.
- `sign_in_message` holds a message only for the languages the tenant wrote one in, and is `{}` when there is none.
- `logo` and `theme` are paths of this host, or `null` when the tenant has no logo or uses Hodor's colors. Both are served by Hodor: [a logo](../architecture/contexts/tenant.md#logos) as `image/png`, [the theme](../architecture/contexts/tenant.md#the-theme) as `text/css`.

It is sent with `Cache-Control: no-cache`, so a changed brand is seen at the next page. It holds nothing else of the tenant: no policy, no limit, no domain and nothing about a person.

## Signing in

| Method and path | Purpose |
|---|---|
| `POST /interaction/sign-in` | Start a sign-in |
| `GET /interaction/sign-in` | Ask where the current sign-in stands, for example after the page was reloaded |
| `POST /interaction/sign-in/steps/identifier` | Submit the login identifier |
| `POST /interaction/sign-in/steps/password` | Submit the password |
| `POST /interaction/sign-in/steps/totp` | Submit a code of the person's authenticator application |
| `POST /interaction/sign-in/steps/hotp` | Submit a code of the person's HOTP token, or two codes in a row to resynchronize it. Issue-190 |
| `POST /interaction/sign-in/steps/text_message/send` | Ask for a code by text message to the person's number, at the `text_message` step. Issue-190 |
| `POST /interaction/sign-in/steps/text_message` | Submit the code texted at the `text_message` step. Issue-190 |
| `POST /interaction/sign-in/steps/webauthn/options` | Ask for the challenge of the WebAuthn step |
| `POST /interaction/sign-in/steps/webauthn` | Submit what the authenticator answered |
| `POST /interaction/sign-in/steps/recovery_code` | Submit one of the person's recovery codes, while the sign-in waits for the `webauthn`, the `totp`, the `hotp` or the `text_message` step |
| `POST /interaction/sign-in/steps/passkey/options` | Ask for the challenge of signing in with a passkey |
| `POST /interaction/sign-in/steps/passkey` | Submit what the passkey answered, in place of the identifier and the password |
| `GET /interaction/sign-in/alternatives` | The ways to sign in, other than the identifier and the password, that the tenant offers |
| `GET /interaction/sign-in/route` | The [route](#the-route-of-a-sign-in) of this sign-in before an address is given |
| `POST /interaction/sign-in/route` | The route of an address, or of a domain, in this sign-in |
| `POST /interaction/sign-in/steps/email_code/send` | Ask for a code by email, in place of the identifier and the password |
| `POST /interaction/sign-in/steps/email_code` | Submit the code |
| `POST /interaction/sign-in/steps/email_link/send` | Ask for a link by email, in place of the identifier and the password |
| `POST /interaction/sign-in/steps/email_link` | Submit the token of the link |
| `POST /interaction/sign-in/steps/text_message_code/send` | Ask for a code by text message, in place of the identifier and the password. Issue-190 |
| `POST /interaction/sign-in/steps/text_message_code` | Submit the code. Issue-190 |
| `GET /interaction/sign-in/steps/enrollment/kinds` | What a person may set up at the enrollment step in this installation |
| `POST /interaction/sign-in/steps/enrollment/options` | Begin setting up a second factor, at the enrollment step |
| `POST /interaction/sign-in/steps/enrollment` | Finish setting it up: the code of the application, or what the authenticator answered |
| `POST /interaction/sign-in/steps/new_password` | Choose a new password in place of a temporary one, at the end of a sign-in |
| `DELETE /interaction/sign-in` | Abandon the sign-in |
| `GET /interaction/session` | Say who is signed in |

Signing out and the person's sessions are under [the session](#routes-for-a-signed-in-person). Registration and password recovery have [their own section](#registering-and-recovering-a-password).

### What a sign-in response looks like

Every response about a sign-in has the same shape:

```json
{
  "status": "pending",
  "step": "password",
  "csrf_token": "9f2c…"
}
```

| Field | Present | Meaning |
|---|---|---|
| `status` | Always | `pending`, `rejected`, `failed` or `completed` |
| `step` | When `pending` or `rejected` | The step the pages should ask for next |
| `attempts_left` | When `rejected` | How many more rejections this sign-in tolerates |
| `csrf_token` | When `pending` or `rejected` | The value to send back in the `X-CSRF-Token` header |
| `continue` | When `completed`, and the browser holds a pending [authorization request](../architecture/contexts/oauth.md#signing-in-and-coming-back) of this tenant | The address of Hodor's own to go to next, `/t/{slug}/oauth2/authorize/resume`, instead of the account page |
| `recovery_codes` | When the answer satisfied the [enrollment step](#enrolling-a-second-factor-during-a-sign-in) and a new set of recovery codes was made with the factor | The codes, once: `["7K2M-QX9D-4HVN-R8TA", …]`. The pages show them before going on |
| `link` | When `rejected` by a provider whose identity is not linked and whose address an account of the tenant has, and in `GET /interaction/sign-in` while that link waits: [a link waits](#when-a-link-waits) | The provider, `{ "provider": "google", "display_name": "Google" }` |
| `trust_device` | When `completed`, the tenant has [trusted devices](../architecture/contexts/session.md#trusted-devices) on, the sign-in proved methods that reach multi-factor, and the person does not trust this browser's device yet. Issue-192 | `"offered"`: the pages ask whether to [trust this browser](#a-persons-devices) before they go on |

| Status | HTTP status | What the pages do |
|---|---|---|
| `pending` | `200`, or `201` when the sign-in was just started | Show the form for `step` |
| `rejected` | `200` | Show the same form again with a generic "that did not work" message |
| `failed` | `200` | The sign-in is over; offer to start again |
| `completed` | `200` | The person is signed in; the session cookie has been set. The pages go to `continue` when the answer has it, and to the account page otherwise |

A rejection is a normal answer, not an error: the request was understood and the sign-in simply did not advance. Nothing in it says why, and it is the same whether the password was wrong, the identifier belongs to nobody, or the user may not sign in. For the `totp` step it is the same whether the code was wrong, already used or not six digits.

The `totp` step comes after the password only for a person who has an authenticator application in use ([the built-in flow](../architecture/contexts/authentication.md#the-built-in-flow)). The answer to the password then names `totp` as the next step instead of completing.

The `hotp` and `text_message` steps come after the password in the same way, for a person who has an HOTP token in use or a verified phone number in a tenant that uses text messages as a second factor, and in that order after the authenticator application ([the HOTP step](../architecture/contexts/authentication.md#the-hotp-step), [codes by text message](../architecture/contexts/authentication.md#codes-by-text-message)). The rejection of an HOTP code is the same whether the code was wrong, of a counter already passed, or not of the right length.

While the sign-in waits for `webauthn`, `totp`, `hotp` or `text_message`, a recovery code can be submitted in its place: `recovery_code` is a [substitute](../architecture/contexts/authentication.md#substitutes) of each of these steps. The answer has the same shape. When the recovery code is rejected, `step` is still the step it stood in for; the rejection is the same whether the code was wrong, already used, from an earlier set or not a code at all.

### Request bodies

| Step | Body |
|---|---|
| `identifier` | `{ "identifier": "ana@example.com" }` |
| `password` | `{ "password": "…" }` |
| `totp` | `{ "code": "123456" }` |
| `hotp` | `{ "code": "123456" }`; or, to [resynchronize](../architecture/contexts/credential.md#resynchronizing) a token whose codes are no longer accepted, two codes the token showed one after the other: `{ "code": "123456", "next_code": "654321" }`. Issue-190 |
| `text_message` | `{ "code": "123456" }`, after asking for it. Issue-190 |
| `text_message_code` | `{ "code": "123456" }`. Issue-190 |
| `webauthn` | `{ "credential_id": "…", "client_data": "…", "authenticator_data": "…", "signature": "…", "user_handle": "…" }`, each the bytes the authenticator gave, in base64url without padding. `user_handle` may be left out or `null` |
| `recovery_code` | `{ "code": "7K2M-QX9D-4HVN-R8TA" }` |
| `passkey` | The same as `webauthn`, and `user_handle` is needed: an answer without it is a rejection |
| `email_code` | `{ "code": "123456" }` |
| `email_link` | `{ "token": "…" }`, the 64 hexadecimal characters after `#token=` in the link |
| `new_password` | `{ "password": "…" }` |
| `enrollment` | `{ "code": "123456" }` for an authenticator application; for a security key or a passkey, what `navigator.credentials.create` answered, as when [registering a WebAuthn credential](#registering-a-webauthn-credential): `{ "client_data": "…", "attestation_object": "…", "transports": ["usb"], "discoverable": true, "name": "Blue key" }` |

Submitting a step other than the one the sign-in is waiting for, or than one of its substitutes, is an error (`422`, `authentication.unexpected_step`), and changes nothing.

### The WebAuthn step

The `webauthn` step needs a challenge before it can be submitted, so the pages ask for one first. `POST /interaction/sign-in/steps/webauthn/options`, with the CSRF token and no body, answers `200`:

```json
{
  "public_key": {
    "challenge": "q3Fv…",
    "rpId": "id.example.com",
    "allowCredentials": [
      { "type": "public-key", "id": "AbC1…", "transports": ["usb", "nfc"] }
    ],
    "userVerification": "discouraged",
    "timeout": 300000
  }
}
```

`public_key` is the `PublicKeyCredentialRequestOptionsJSON` of the WebAuthn specification: every byte string in base64url without padding. The pages turn it into what `navigator.credentials.get` takes, and send the answer to `POST /interaction/sign-in/steps/webauthn`. Asking again replaces the challenge; submitting uses it up, whatever the answer.

| Situation | Status | Code |
|---|---|---|
| The sign-in is not waiting for the `webauthn` step | `422` | `authentication.unexpected_step` |

A wrong answer, a value that is not base64url, an answer to another challenge, from another credential or from another site is a rejection like a wrong password: `200` with `"status": "rejected"`.

### Signing in with a passkey

A passkey takes the place of the identifier and the password, as an [alternative](../architecture/contexts/authentication.md#the-passkey-alternative): only while the sign-in is waiting for the `identifier` step. `POST /interaction/sign-in/steps/passkey/options`, with the CSRF token and no body, answers `200` with options that name no credential and require user verification:

```json
{
  "public_key": {
    "challenge": "c0Fq…",
    "rpId": "id.example.com",
    "allowCredentials": [],
    "userVerification": "required",
    "timeout": 300000
  }
}
```

The pages pass them to `navigator.credentials.get`, either when the person presses "sign in with a passkey" or as a conditional request that lets the browser offer passkeys in the identifier field, and send the answer to `POST /interaction/sign-in/steps/passkey`. The answer to it is `completed` when the passkey is accepted, since a passkey is multi-factor and nothing more is asked. Asking again replaces the challenge; submitting the passkey or the identifier uses it up.

| Situation | Status | Code |
|---|---|---|
| The sign-in has gone past the `identifier` step | `422` | `authentication.unexpected_step` |
| Attempts from this address are being limited | `429`, with `Retry-After` | `authentication.too_many_attempts` |

A wrong answer, an answer without a user handle or without user verification, a passkey of another tenant or of a user who may not sign in is a rejection: `200` with `"status": "rejected"`, and the sign-in goes on waiting for the identifier.

### Signing in with a code or a link by email

A tenant may let people sign in with [a code or a link sent to their address](../architecture/contexts/authentication.md#signing-in-with-a-code-or-a-link-by-email), each turned on by [its policy](../architecture/contexts/tenant.md#email-sign-in-policy). Like a passkey, they take the place of the identifier and the password, only while the sign-in is waiting for the `identifier` step.

`GET /interaction/sign-in/alternatives` needs no sign-in and answers with the alternatives the tenant offers, in the order of the flow:

```json
{ "alternatives": ["passkey", "email_code", "email_link"] }
```

`email_code` and `email_link` are in the list only when the tenant turned them on; `passkey` always is; `external` is when the installation has identity providers, and [the list of providers](#signing-in-through-an-identity-provider) says which.

**Asking.** `POST /interaction/sign-in/steps/email_code/send`, or `/email_link/send`, with the sign-in cookie, the CSRF token and the address:

```json
{ "email": "ana@example.com", "locale": "pt-BR" }
```

`locale` is optional: the language of the message when the person has none of their own. The answer is `202` with `{ "status": "accepted" }`, the same whether the address has an account, has one that may not sign in, or is not an address at all. Asking again replaces what was sent before. Asking keeps nothing in the sign-in, so it is not refused because another request of the same sign-in, such as the page's request for the passkey challenge, changed it at the same moment: one request sends one message.

**A code.** The page asks for the code and sends it to `POST /interaction/sign-in/steps/email_code`. The answer has [the shape of every sign-in response](#what-a-sign-in-response-looks-like): `completed`, or `pending` with the next step when the person has a second factor, or `rejected`, which leaves the code good for another try.

**A link.** The link opens the page `/t/{slug}/account/sign-in-link#token={token}`. The page sends the token to `POST /interaction/sign-in/steps/email_link`, with the sign-in cookie and the CSRF token of the browser it opened in, which it reads first with `GET /interaction/sign-in`. Only the browser that asked has the sign-in the link belongs to: in any other, `GET /interaction/sign-in` answers `404` and nothing is sent, or the token is rejected by the other sign-in.

| Situation | Status | Code |
|---|---|---|
| The tenant has not turned the method on, or its [routing rules](#the-route-of-a-sign-in) do not allow Hodor's own ways for the address. Nothing is sent | `403` | `authentication.method_not_offered` |
| The sign-in has gone past the `identifier` step | `422` | `authentication.unexpected_step` |
| Too much was asked about this address or from this address, or attempts on it are being limited | `429`, with `Retry-After` | `authentication.too_many_attempts` |
| The same code or link was accepted for this sign-in by another request at the same moment | `409` | `authentication.transaction_modified_concurrently` |
| The body is not of the expected shape | `400`, `415` or `422` | — |

A wrong code, a code that was used, expired or replaced, a code for an address that belongs to nobody, a token for a code or a code for a link, and a code or a link presented before anything was asked for are all a rejection: `200` with `"status": "rejected"`, and the sign-in goes on waiting for the identifier. Five rejections end the sign-in.

### Signing in with a code by text message

A tenant may let people sign in with [a code texted to their verified phone number](../architecture/contexts/authentication.md#codes-by-text-message), turned on by its [text message policy](../architecture/contexts/tenant.md#text-message-policy). It takes the place of the identifier and the password, as a code by email does, only while the sign-in is waiting for the `identifier` step; `text_message_code` is then in the list of alternatives:

```json
{ "alternatives": ["passkey", "email_code", "email_link", "text_message_code"] }
```

**Asking.** `POST /interaction/sign-in/steps/text_message_code/send`, with the sign-in cookie, the CSRF token and the number:

```json
{ "phone_number": "+55 11 91234-5678", "locale": "pt-BR" }
```

The number is taken out of spaces, hyphens, dots and parentheses and must then be in E.164, of a country the tenant lists. `locale` is optional, as for a code by email. The answer is `202` with `{ "status": "accepted" }`, the same whether the number belongs to a person, to one who may not sign in, or to nobody: the text goes only to a verified number of a person who may sign in. Asking again replaces the code sent before.

**Using it.** The page sends the code to `POST /interaction/sign-in/steps/text_message_code`. The answer has [the shape of every sign-in response](#what-a-sign-in-response-looks-like): `completed`, or `pending` with the next step when the person has a security key, an authenticator application or an HOTP token, or `rejected`, which leaves the code good for another try. The `text_message` step is never asked after it: one phone counts once.

**At the `text_message` step.** When the sign-in waits for `text_message`, after a password, `POST /interaction/sign-in/steps/text_message/send`, with no body, texts a code to the person's number and answers `202` with the end of the number for the page to show:

```json
{ "status": "accepted", "number_hint": "••78" }
```

The code is then sent to `POST /interaction/sign-in/steps/text_message`, with the answer of every step.

| Situation | Status | Code |
|---|---|---|
| The tenant has not turned this use on, or its [routing rules](#the-route-of-a-sign-in) do not allow Hodor's own ways. Nothing is sent | `403` | `authentication.method_not_offered` |
| The number is not a phone number once spaces and signs are taken out | `422` | `identity.phone_number_invalid` |
| The number is of a country the tenant does not list | `422` | `identity.phone_number_country_not_allowed` |
| The sign-in is not at the step the route belongs to | `422` | `authentication.unexpected_step` |
| Too much was asked about this number or from this address, or the tenant's limit of texts a minute is reached | `429`, with `Retry-After` | `authentication.too_many_attempts` |
| The same code was accepted for this sign-in by another request at the same moment | `409` | `authentication.transaction_modified_concurrently` |
| The body is not of the expected shape | `400`, `415` or `422` | — |

A malformed number and a number of a country not listed are said because they tell nothing about anyone. A wrong code, a code that was used, expired or replaced, a code for a number that belongs to nobody, and a code presented before one was asked for are all a rejection. Five rejections end the sign-in.

### Enrolling a second factor during a sign-in

Under a tenant that requires a second factor, a person who has none is asked, after the first factor, to [set one up](../architecture/contexts/authentication.md#enrolling-a-second-factor-during-a-sign-in): the answer names the step `enrollment`. Every request below carries the sign-in cookie and, those that change something, the CSRF token, as for every step.

`GET /interaction/sign-in/steps/enrollment/kinds` needs no sign-in and answers with what can be set up here, in the order the pages offer it:

```json
{ "kinds": ["authenticator_application", "security_key", "passkey"] }
```

`authenticator_application` is in the list only where the installation can keep secrets (`HODOR_SECRET_KEYS`).

**Beginning.** `POST /interaction/sign-in/steps/enrollment/options` with the kind the person chose:

```json
{ "kind": "authenticator_application" }
```

answers `200`, once, with the secret, as the [security page's enrollment](#the-authenticator-application) does:

```json
{
  "kind": "authenticator_application",
  "secret": "JBSWY3DPEHPK3PXP…",
  "uri": "otpauth://totp/Acme:ana%40example.com?secret=JBSW…&issuer=Acme&algorithm=SHA1&digits=6&period=30"
}
```

With `{ "kind": "security_key" }` or `{ "kind": "passkey" }` it answers `200` with the options for `navigator.credentials.create`, as [registering a WebAuthn credential](#registering-a-webauthn-credential) does, without a `registration_id`: the sign-in keeps it.

```json
{ "kind": "security_key", "public_key": { "rp": { "id": "id.example.com", "name": "Hodor" }, "challenge": "Zm9v…", … } }
```

Beginning again replaces what was begun: a new secret, or a new registration. A page reloaded after beginning cannot have the secret again, and begins again.

**Finishing.** `POST /interaction/sign-in/steps/enrollment` with the code the application shows, `{ "code": "123456" }`, or with what the authenticator answered (see [request bodies](#request-bodies)). The answer has [the shape of every sign-in response](#what-a-sign-in-response-looks-like): `completed`, with the session cookie and, when a new set was made, `recovery_codes`; or `rejected`, with `step` still `enrollment`.

```json
{
  "status": "completed",
  "recovery_codes": ["7K2M-QX9D-4HVN-R8TA", "…"],
  "continue": "/t/acme/oauth2/authorize/resume"
}
```

| Situation | Status | Code |
|---|---|---|
| The sign-in is not waiting for the `enrollment` step, which it reaches only after the first factor | `422` | `authentication.unexpected_step` |
| The person has a second factor by now | `409` | `authentication.enrollment_not_needed` |
| The kind is not one of the three, or the installation offers no authenticator application | `422` or `404` | `request.invalid_body`, `credential.totp_unavailable` |
| The body is not of the expected shape | `400`, `415` or `422` | — |

A wrong code, an enrollment older than ten minutes or begun again by something else since, nothing begun, a body for the other kind, an answer that fails [the checks of a registration](../architecture/contexts/credential.md#registering-a-credential), and a person who may no longer sign in are all a rejection: `200` with `"status": "rejected"`. After a rejected code the same code can be typed again; after a rejected answer of a key, the page begins again. Five rejections end the sign-in. There is no request that passes over the step.

### Choosing a new password

A person who signed in with a [temporary password](../architecture/contexts/credential.md#temporary-passwords), given by an administrator, chooses a new one before the sign-in completes ([choosing a new password at a sign-in](../architecture/contexts/authentication.md#choosing-a-new-password-at-a-sign-in)). Once every step is satisfied, second factors included, the answer names the step `new_password` instead of completing:

```json
{ "status": "pending", "step": "new_password", "csrf_token": "9f2c…" }
```

`POST /interaction/sign-in/steps/new_password`, with the sign-in cookie, the CSRF token and `{ "password": "…" }`, sets the new password and answers as a completed sign-in does: `completed`, with the session cookie and `continue` when an application waits.

| Situation | Status | Code |
|---|---|---|
| The password is not acceptable, or is the temporary one; the sign-in still waits for `new_password`, and nothing is counted as a rejection | `422` | the credential context's code, such as `credential.password_too_short`, `credential.password_reused` or `credential.password_breached` |
| The list of breached passwords could not be read and the tenant refuses then | `503` | `credential.breach_check_unavailable` |
| The sign-in is not waiting for `new_password` | `422` | `authentication.unexpected_step` |
| The server is too busy to hash it | `503`, with `Retry-After` when known | `credential.hashing_overloaded` |

There is no request that passes over the step: the person can only abandon the sign-in. A person who may no longer sign in by then, suspended in the meantime, gets `failed`, as at every completion.

### Errors

| Situation | Status | Code |
|---|---|---|
| No sign-in in progress for this browser, or it expired, or it was already used | `404` | `authentication.transaction_not_found` |
| The sign-in has ended | `409` | `authentication.transaction_not_active` |
| Another request advanced the sign-in at the same moment | `409` | `authentication.transaction_modified_concurrently` |
| The wrong step was submitted | `422` | `authentication.unexpected_step` |
| Attempts are being limited, on the password or a code | `429`, with `Retry-After` | `authentication.too_many_attempts` |
| The tenant has not turned this way of signing in on; or, at the `identifier` step, the tenant's [routing rules](#the-route-of-a-sign-in) do not allow Hodor's own ways for what was typed. Nothing changes | `403` | `authentication.method_not_offered` |
| The person, at the enrollment step, has a second factor by now | `409` | `authentication.enrollment_not_needed` |
| The server is too busy to check a password | `503`, with `Retry-After` when known | `credential.hashing_overloaded` |
| The CSRF token is missing or wrong | `403` | `request.csrf_token_invalid` |
| The request comes from another site | `403` | `request.cross_origin` |
| The body is not JSON of the expected shape | `400`, `415` or `422` | — |

### Signing in through an identity provider

A tenant may offer [identity providers](../architecture/contexts/federation.md#signing-in-through-a-provider). A person who chooses one leaves for the provider and comes back to a page of Hodor, which finishes the sign-in.

| Method and path | Purpose |
|---|---|
| `GET /interaction/sign-in/providers` | The providers the tenant offers |
| `POST /interaction/sign-in/providers/{alias}` | Choose a provider for the current sign-in |
| `POST /interaction/sign-in/providers/{alias}/callback` | Finish, with what the provider sent back |
| `POST /interaction/sign-in/providers/{alias}/password` | Sign in through a directory, with an identifier and a password |
| `POST /interaction/sign-in/providers/{alias}/saml` | Where a SAML identity provider posts its response |
| `GET /interaction/sign-in/providers/{alias}/saml/metadata` | Hodor's metadata for a SAML identity provider |
| `POST /interaction/sign-in/providers/{alias}/form-post` | Where Apple posts its answer |

`GET /interaction/sign-in/providers` needs no sign-in and answers with what the sign-in page shows, enabled providers only:

```json
{ "providers": [ { "alias": "google", "display_name": "Google", "kind": "openid_connect" } ] }
```

`POST /interaction/sign-in/providers/{alias}` needs the sign-in cookie and the CSRF token. It answers `200` with the address to send the browser to:

```json
{ "redirect": "https://accounts.example.com/authorize?response_type=code&…" }
```

The provider sends the person back to `/t/{slug}/account/providers/{alias}/callback`, a page. The page sends what arrived in its address to `POST /interaction/sign-in/providers/{alias}/callback`, with the sign-in cookie and the CSRF token:

```json
{ "code": "…", "state": "…" }
```

The answer has [the shape of every sign-in response](#what-a-sign-in-response-looks-like): `completed` with the session cookie set, or `rejected`, in the same words whatever the reason, but one: when a link waits.

#### When a link waits

When the provider vouched for an address that an account of the tenant has, and does not [link it by itself](../architecture/contexts/federation.md#automatic-linking), the answer is `rejected` and holds `link`, the provider whose identity waits ([linking at a sign-in](../architecture/contexts/federation.md#linking-at-a-sign-in), [Decision 0127](../decisions/0127-linking-with-proof-of-control.md)):

```json
{
  "status": "rejected",
  "step": "identifier",
  "attempts_left": 4,
  "csrf_token": "9f2c…",
  "link": { "provider": "google", "display_name": "Google" }
}
```

It names neither the address nor the account. `GET /interaction/sign-in` holds the same `link` for as long as it waits, so that the sign-in page, opened afresh after the provider's callback page, can say so. The page asks the person to sign in to their account in the same sign-in: the identifier and the password, a passkey, or a provider already linked to it, then every step the account asks. When that sign-in completes as the account, the identity is linked before the answer `completed`; nothing in the answer says so, and the next sign-in through the provider signs the person in to the account. A sign-in that completes with a code or a link by email alone, or as another account, completes and links nothing. The directory's answer below holds `link` the same way.

A provider in the list carries its `kind`. For one of the kind `ldap`, a [directory](../architecture/contexts/federation.md#signing-in-through-a-directory), nobody leaves: the page asks for an identifier and a password and sends them to `POST /interaction/sign-in/providers/{alias}/password`, with the sign-in cookie and the CSRF token:

```json
{ "identifier": "ana", "password": "…" }
```

The answer has the shape of every sign-in response. Attempts are limited as for a password of Hodor's own (`429`, `authentication.too_many_attempts`).

#### SAML identity providers

For a provider of the kind `saml`, choosing it answers with the identity provider's single sign-on address carrying the request, as for any provider. The identity provider then makes the browser post its response, from its own site, to `POST /interaction/sign-in/providers/{alias}/saml`, form-encoded with `SAMLResponse` and `RelayState`. That route [is different](../architecture/contexts/federation.md#when-the-response-arrives):

- It is the one changing request that comes from another site: it needs no cookie, no CSRF token, and its `Origin` is not checked. It changes nothing but the pending authorization whose state hashes to `RelayState`, and only once: it claims that pending authorization with the hash of a new random **receipt**, if nobody claimed it before, [checks the response](../architecture/contexts/federation.md#checking-the-response) against its request, and keeps only the answer there (who the person is, or why the response was refused). Of several responses posted at once, only the one that claimed it is checked. The response itself is not stored. A body that is not base64, or a relay state no pending authorization has, is not checked at all.
- Its body is at most 768 kibibytes, form-encoded; the response in it at most 384.
- It answers `303 See Other` to `/t/{slug}/account/providers/{alias}/callback?binding=saml&state={RelayState}&receipt={receipt}`, whether or not a pending authorization was found, and without `state` and `receipt` when the relay state is not a plain token of at most 80 characters. An alias that is not an alias is `404`, as is any alias when the server has no keys to keep secrets with; a failure of storage is `500`.

The page then finishes as for any provider, with `POST /interaction/sign-in/providers/{alias}/callback`, the sign-in cookie and the CSRF token, and the state and the receipt from its address:

```json
{ "state": "…", "receipt": "…" }
```

Only then is the answer used: the person is signed in, or the reason it was refused is recorded. The receipt shows that the browser finishing is the one that carried the response: see [why](../architecture/contexts/federation.md#when-the-response-arrives).

`GET /interaction/sign-in/providers/{alias}/saml/metadata` needs no sign-in and answers with Hodor's metadata for that provider, `application/samlmetadata+xml`, for an administrator to give the identity provider. A provider of another kind, or none, is `404`.

#### Apple

For a provider of the kind `apple`, choosing it answers with the address at Apple, as for any provider, asking for `response_mode=form_post`. Apple then makes the browser post its answer, from Apple's site, to `POST /interaction/sign-in/providers/{alias}/form-post`, form-encoded with `code`, `state` and, at the person's first authorization, `user`; or with `error` and `state` when the person cancelled. That route [works as the SAML one does](../architecture/contexts/federation.md#when-apples-answer-arrives):

- It needs no cookie and no CSRF token, and its `Origin` is not checked. It changes nothing but the pending authorization of an Apple provider whose state hashes to `state`, and only once: it claims it with the hash of a new random receipt, exchanges the code at Apple, checks the ID token against that pending authorization's nonce, and keeps only the answer there. A `state` no pending authorization has is not checked at all, and nothing is asked of Apple for it.
- Its body is at most the interaction interface's usual size; `user` is read only when it is JSON of at most 1024 bytes.
- It answers `303 See Other` to `/t/{slug}/account/providers/{alias}/callback?binding=form_post&state={state}&receipt={receipt}`, whether or not a pending authorization was found, and without `state` and `receipt` when the state is not a plain token of at most 80 characters. When Apple posted `error`, the answer is `303` to the same page with `error`, a plain word of at most 64 characters, and `state`, and nothing is claimed. An alias that is not an alias is `404`, as is any alias when the server has no keys to keep secrets with; a failure of storage is `500`.

The page then finishes with `POST /interaction/sign-in/providers/{alias}/callback`, the state and the receipt, as for SAML.

| Situation | Status | Code |
|---|---|---|
| The tenant has no enabled provider with this alias | `404` | `federation.provider_not_found` |
| Finishing, when the sign-in has already had a step satisfied: a sign-in is completed by its steps or through a provider, never by part of each | `422` | `authentication.unexpected_step` |
| The provider cannot be reached or describes itself wrongly | `503` | `federation.provider_unavailable` |
| The server has no keys to keep secrets with (`HODOR_SECRET_KEYS`) | No provider is offered, and each of these routes answers `404` with `federation.provider_not_found` | |

### The route of a sign-in

A tenant's [routing rules](../architecture/contexts/federation.md#routing-and-home-realm-discovery) choose which providers the sign-in page offers and whether Hodor's own ways, a password, a passkey, a code or a link by email, are allowed. The page asks for the route of its sign-in; asking changes nothing.

`GET /interaction/sign-in/route` needs no sign-in and answers the route before an address is given, for the sign-in's application, read from the pending authorization request the browser holds, and the address the request comes from:

```json
{
  "routed": true,
  "providers": [ { "alias": "corporate", "display_name": "Example Corp", "kind": "openid_connect" } ],
  "own_ways": false,
  "by_address": true
}
```

| Field | Meaning |
|---|---|
| `routed` | Whether a rule decided. When it is `false`, `providers` is every enabled provider and `own_ways` is `true`, as without rules |
| `providers` | The providers to offer, in order, each as [the list of providers](#signing-in-through-an-identity-provider) writes one. May be empty |
| `own_ways` | Whether Hodor's own ways are allowed: the identifier and the password, a passkey, a code or a link by email |
| `by_address` | Whether a rule of the tenant, or of the sign-in's application, names a domain: the page then asks for the route of the address before it submits the identifier |

`POST /interaction/sign-in/route` needs the sign-in cookie and the CSRF token, and takes one of:

```json
{ "address": "ana@example.com" }
{ "domain": "example.com" }
```

`address` is what the person typed, at most 255 characters; its domain is what follows its last `@`. Something that is not an address has no domain, and is answered the route before an address. `domain` is a domain alone, as `domain_hint` gives it. The answer is `200` with the same fields. It is the same for every address of one domain whether or not anyone has it, and an address of a domain the tenant does not hold verified, another tenant's included, is answered as an address no rule routes.

| Situation | Status | Code |
|---|---|---|
| No sign-in in progress for this browser, for the `POST` | `404` | `authentication.transaction_not_found` |
| The CSRF token is missing or wrong | `403` | `request.csrf_token_invalid` |
| Both `address` and `domain`, neither, or a value longer than 255 characters | `422` | `request.body_invalid` |

The server holds the route itself at every way in, whatever the page shows: the `identifier` step, asking for a code or a link, registration and recovery are refused with `403` and `authentication.method_not_offered` for an address whose route does not allow Hodor's own ways, and a password or a passkey of a person whose own address has such a route is rejected as a wrong one ([how the server holds the route](../architecture/contexts/federation.md#how-the-server-holds-the-route)).

### A step-up

When an application asks for more than the session has, the [authorization endpoint](../architecture/contexts/oauth.md#assurance-and-step-up) starts a [step-up](../architecture/contexts/authentication.md#step-up) itself: it gives the browser the sign-in cookie of the step-up and sends it to the sign-in page. The page finds the step-up with `GET /interaction/sign-in`, as it finds any sign-in in progress, and shows the step it names: the WebAuthn step, the code of the application, or the password when only the identifier is still known. The steps are submitted to the same routes as any sign-in.

Allowing a [backchannel authentication request](#backchannel-authentication-requests) with a session that is not enough starts a step-up the same way, and sends the browser to `/account/sign-in?continue=account`. The console interface starts one too, with [`POST /step-up`](console-interface.md#starting-a-step-up), when an administrator must prove who they are again; the console then submits its steps to the routes above itself, without the sign-in page. Nothing else starts a step-up through this interface: `POST /interaction/sign-in` always starts a new sign-in, from the first step, and replaces the cookie of a step-up in progress. When a step-up completes, the answer is the answer of a completed sign-in: the session cookie carries the session's new token, and `continue` names the authorization endpoint's resume address when the browser holds a pending authorization request; otherwise the page goes to the account page.

## How a sign-in is tied to one browser

A sign-in belongs to the browser that started it. Nobody else can continue it, even knowing its identifier.

- Starting a sign-in creates a random secret of 256 bits. The server keeps only its SHA-256 hash, with the sign-in.
- The browser receives the sign-in's identifier and the secret together in a cookie. The cookie cannot be read by scripts, and is only sent back to the interaction paths of this tenant.
- Every later request about the sign-in must carry that cookie. A request without it, or with a secret that does not match, is answered exactly as if the sign-in did not exist.
- The identifier of a sign-in never appears in an address or in a response body.

### The sign-in cookie

| Attribute | Value | Why |
|---|---|---|
| Name | `__Secure-hodor_signin` | The prefix makes browsers refuse it over an insecure connection |
| Value | The sign-in's identifier and its secret | |
| `HttpOnly` | Yes | Scripts cannot read it |
| `Secure` | Yes | Never sent in clear text |
| `SameSite` | `Strict` | Not sent on requests that another site starts |
| `Path` | `/t/{slug}/interaction` | Sent to this tenant's interaction interface only |
| `Max-Age` | 600 seconds | A sign-in lasts ten minutes |

It is removed when the sign-in completes, fails or is abandoned.

## Protection against requests forged by another site

A page on another site must not be able to make a person's browser act on their sign-in. Three independent measures stand in the way; any one of them is enough.

1. **The cookie is `SameSite=Strict`**, so a browser does not attach it to a request another site starts.
2. **Every request that changes something must carry a CSRF token** in the `X-CSRF-Token` header. The token is derived from the sign-in's secret and returned in the response body, which only a page from this origin can read. A request without it, or with a wrong one, is refused with `403`.
3. **A request that names another origin is refused.** If the browser sends an `Origin` header and it is not this server's own, the answer is `403`.

Bodies must be JSON, which a plain cross-site form cannot send.

The route a SAML identity provider posts its response to, and the one Apple posts its answer to, are outside all three, because another site is the one that sends them. Each can do nothing but keep an answer, once, on the pending authorization its state names; the answer is used only when this origin's page finishes the sign-in with the cookie and the token ([above](#saml-identity-providers)).

Starting a sign-in is the one changing request that carries no CSRF token, since there is no sign-in yet to derive one from. It is covered by the origin check, and a forged start does no harm: it gives the browser a fresh sign-in that nobody has typed anything into.

## The session

When a sign-in completes, the response sets the session cookie and the browser is signed in to the tenant.

### The session cookie

| Attribute | Value | Why |
|---|---|---|
| Name | `__Secure-hodor_session` | |
| Value | The [session token](../architecture/contexts/session.md#the-token) | |
| `HttpOnly` | Yes | Scripts cannot read it |
| `Secure` | Yes | Never sent in clear text |
| `SameSite` | `Lax` | Sent when the person follows a link to the tenant, not on requests another site makes in the background |
| `Path` | `/t/{slug}` | Sent to this tenant only |
| `Max-Age` | The session's absolute timeout | The browser forgets it when the session can no longer be valid |

The cookie holds nothing but the token. Whether the session is still valid is decided on the server every time, never by the cookie's age.

**The browser state.** In a tenant that turns [session management](../architecture/contexts/oauth.md#session-management) on, the browser also keeps the cookie `__Secure-hodor_browser_state`, which the authorization endpoint writes and a script may read ([the browser state](../architecture/contexts/oauth.md#the-browser-state)). It is not the session and holds nothing of its token. A completed sign-in, `DELETE /interaction/session` and ending the current session from the list of sessions tell the browser to forget it, when the request carried it, so that the applications that watch the session see it change.

On a host that serves several tenants by path, cookies are separated by `Path`, which is a convenience and not a security boundary between tenants; see [multi-tenancy](../architecture/multi-tenancy.md#shared-host-caveat). On a tenant's [own host](../architecture/contexts/tenant.md#a-tenants-host) every cookie of this page is written with the stricter `__Host-` prefix in place of `__Secure-`, with `Path=/` and without `Domain`, such as `__Host-hodor_session`; a cookie with the `__Secure-` prefix is not read there.

### The device cookie

> [!NOTE]
> Specified for Issue-192 ([Decision 0137](../decisions/0137-risk-signals-and-trusted-devices.md)); not built yet.

A completed sign-in also sets the cookie that names the browser's [device](../architecture/contexts/session.md#devices), when the browser presented none of this tenant, or one the server did not recognize. Trusting the device sets it anew, with a new secret.

| Attribute | Value | Why |
|---|---|---|
| Name | `__Secure-hodor_device` | |
| Value | The device's identifier and a secret of 256 bits; the server keeps the secret's SHA-256 | |
| `HttpOnly` | Yes | Scripts cannot read it |
| `Secure` | Yes | Never sent in clear text |
| `SameSite` | `Lax` | Sent when an application sends the person to the authorization endpoint, so that a step-up started there knows the device |
| `Path` | `/t/{slug}` | Sent to this tenant only |
| `Max-Age` | 400 days | The longest a browser keeps a cookie. The server, not the cookie's age, decides whether its device is still known |

It is not a session and signs no one in: it only tells a sign-in which device it is on, which the [risk signals](../architecture/contexts/authentication.md#risk-signals) read. Signing out leaves it; the browser keeps being the same device. Nothing about the browser is read to recognize it but this cookie. On a tenant's own host it is `__Host-hodor_device` with `Path=/`, as every cookie of this page is.

### Routes for a signed-in person

| Method and path | Purpose |
|---|---|
| `GET /interaction/session` | Say who is signed in |
| `DELETE /interaction/session` | Sign out of this browser |
| `GET /interaction/sessions` | List the person's sessions |
| `DELETE /interaction/sessions/{session_id}` | End one of the person's sessions |
| `DELETE /interaction/sessions` | End all of the person's sessions except this one |
| `DELETE /interaction/sessions/{session_id}/applications/{client_id}` | Sign one application out of one of the person's sessions |
| `GET /interaction/devices` | List the person's devices. Issue-192 |
| `PUT /interaction/devices/current/trust` | Trust this browser's device. Issue-192 |
| `DELETE /interaction/devices/{device_id}` | Forget one of the person's devices, its trust with it. Issue-192 |
| `DELETE /interaction/devices` | Forget every device of the person but this browser's. Issue-192 |
| `POST /interaction/webauthn/registrations` | Begin registering a WebAuthn credential |
| `POST /interaction/webauthn/registrations/{registration_id}` | Finish registering it |
| `GET /interaction/factors` | List the person's factors |
| `POST /interaction/factors/authenticator-application` | Begin enrolling an authenticator application |
| `POST /interaction/factors/authenticator-application/confirmation` | Confirm it with a code |
| `DELETE /interaction/factors/authenticator-application` | Remove the authenticator application |
| `PATCH /interaction/factors/keys/{key_id}` | Rename a security key or a passkey |
| `DELETE /interaction/factors/keys/{key_id}` | Remove a security key or a passkey |
| `POST /interaction/factors/recovery-codes` | Generate a new set of recovery codes |
| `GET /interaction/profile` | Read the person's display name and standard claims |
| `PUT /interaction/profile` | Replace them |
| `PUT /interaction/password` | Change the person's own password |
| `POST /interaction/email` | Ask to change the person's email address: a link goes to the new one |
| `GET /interaction/attributes` | Read the tenant's custom attributes, with the person's values and which they may edit |
| `PUT /interaction/attributes` | Replace the values of those the person may edit |
| `GET /interaction/links` | The person's linked identities, and the providers they may link |
| `POST /interaction/links/{alias}` | Begin linking an identity of a provider |
| `POST /interaction/links/{alias}/callback` | Finish linking, with what the provider sent back |
| `DELETE /interaction/links/{link_id}` | Unlink one of the person's identities |
| `GET /interaction/data` | Download everything Hodor keeps about the person |
| `GET /interaction/deletion` | How long the tenant waits before deleting an account its person asked to delete |
| `POST /interaction/deletion` | Ask for the account's deletion |

Every one of them needs a valid session cookie. Without one the answer is `401` with `session.not_authenticated`, whatever the reason: no cookie, an unknown token, an expired or a revoked session.

### `GET /interaction/session`

Answers who is signed in:

```json
{
  "user_id": "0193f1c2-…",
  "session_id": "0193f1c9-…",
  "signed_in_at": "2026-11-20T14:03:11Z",
  "assurance": "single_factor",
  "methods": ["password"],
  "expires_at": "2026-11-20T14:33:11Z",
  "csrf_token": "5b1e…"
}
```

`assurance` is `single_factor`, `multi_factor` or `phishing_resistant` ([what a sign-in must reach](../architecture/contexts/authentication.md#what-a-sign-in-must-reach)); after a [step-up](#a-step-up) it is what the raised session reached. `expires_at` is the moment the session ends if it is not used again. `csrf_token` is the value to send back in the `X-CSRF-Token` header of the requests below that change something.

### Signing out

`DELETE /interaction/session` ends the session this browser holds and removes the session cookie. The answer is `204`.

When a client the person signed in to with the session has a [front-channel logout address](../architecture/contexts/oauth.md#front-channel-logout), the answer also sets the cookie `__Secure-hodor_signed_out`, which names the frames the server made and kept for the signed-out page; when none has, the answer tells the browser to forget that cookie. The pages then ask [`GET /interaction/signed-out`](#the-frames-of-a-sign-out) for the frames, and go to `/account/signed-out`, which loads them and goes on, only when there are some ([the hosted pages](../architecture/hosted-pages.md#the-pages)).

The session is ended on the server, not merely forgotten by the browser: a copy of the token made earlier stops working at the same moment. The next request with it gets `401`.

Signing out ends one session. The person's sessions in other browsers continue.

### The frames of a sign-out

`GET /interaction/signed-out` answers, for the signed-out page, the addresses it loads in its frames:

```json
{
  "frames": [
    "https://payroll.example.com/frontchannel-logout?iss=https%3A%2F%2Fid.example.com%2Ft%2Facme&sid=0193f1c9-…"
  ]
}
```

They are the ones the server kept when the session ended, read by the handle in the cookie `__Secure-hodor_signed_out` ([kept on the server](../architecture/contexts/oauth.md#kept-on-the-server)). The answer is `200` with an empty list when there is no cookie, or when its handle is unknown, expired, of another tenant or not a handle: the person has signed out by then, so this route needs no session and changes nothing. It carries `Cache-Control: no-store`. The browser never sends an address to it.

### Listing sessions

`GET /interaction/sessions` answers with the person's active sessions, newest first:

```json
{
  "sessions": [
    {
      "session_id": "0193f1c9-…",
      "current": true,
      "started_at": "2026-11-20T14:03:11Z",
      "last_activity_at": "2026-11-20T14:20:00Z",
      "expires_at": "2026-11-20T14:50:00Z",
      "address": "203.0.113.9",
      "description": "Mozilla/5.0 …",
      "host": null,
      "applications": [
        { "client_id": "0193f1d0-…", "application": "Billing" }
      ]
    }
  ]
}
```

`current` marks the session of the browser that asks. `host` is the tenant's [own host](../architecture/contexts/tenant.md#a-tenants-host) the session was made at, such as `"login.example.com"`, or `null` for the installation's address: a session is good only at the address it was made at, and the list shows the sessions of both. `address` and `description` are what was seen when the session started, so that the person can recognize their own devices and notice one that is not theirs; the page reads the device from the description. `applications` are the applications signed in with the session, by name, ordered by it: the clients with an active grant of the person made in the session whose scopes hold `openid` ([the applications of a session](../architecture/contexts/oauth.md#the-applications-of-a-session)); an empty list when there are none. A session's token never appears, in this list or anywhere else.

### Ending other sessions

`DELETE /interaction/sessions/{session_id}` ends one session of the person: `204`. A session that is not theirs, does not exist or has already ended is answered with `404` and `session.not_found`, all three in the same way, so that one person cannot learn about another's sessions. Ending the current session this way is the same as signing out: it removes the cookie and makes the frames of front-channel logout, as `DELETE /interaction/session` does. Ending another session makes none: that session's browser is not here to load them.

`DELETE /interaction/sessions` ends every session of the person except the current one: `200` with `{ "ended": 2 }`.

### Signing an application out

`DELETE /interaction/sessions/{session_id}/applications/{client_id}` signs one application out of one of the person's sessions: every active grant of the person for that client made in that session is revoked, and the client is told ([signing an application out of a session](../architecture/contexts/oauth.md#signing-an-application-out-of-a-session)). The answer is `204`. The session, and the other applications signed in with it, stay.

When the session is the current one and the client has a front-channel logout address, the answer also sets the cookie `__Secure-hodor_signed_out`, as [signing out](#signing-out) does, naming the one frame the server kept; otherwise it tells the browser to forget that cookie. The page then asks [`GET /interaction/signed-out`](#the-frames-of-a-sign-out), and goes to `/account/signed-out?continue=sessions` only when there is a frame.

| Situation | Status | Code |
|---|---|---|
| A session that is not the person's, has ended or does not exist, alike | `404` | `session.not_found` |
| A client with no active grant of the person in that session that holds `openid`, or not a client identifier | `404` | `oauth.application_not_signed_in` |

It needs the session's CSRF token and passes the origin check, as every change does.

### A person's devices

> [!NOTE]
> Specified for Issue-192 ([Decision 0137](../decisions/0137-risk-signals-and-trusted-devices.md)); not built yet.

These routes are what [the devices page](../architecture/hosted-pages.md#a-persons-devices) and the question at the end of a sign-in use. The rules behind them are in [the session context](../architecture/contexts/session.md#devices).

`GET /interaction/devices` answers with the devices the person is known on, last used first:

```json
{
  "trusted_devices": true,
  "devices": [
    {
      "device_id": "0193f2a0-…",
      "current": true,
      "description": "Mozilla/5.0 …",
      "host": null,
      "first_signed_in_at": "2026-09-02T08:10:00Z",
      "last_signed_in_at": "2026-12-06T09:00:00Z",
      "place": { "country": "BR", "region": "São Paulo" },
      "trusted_until": "2027-01-05T09:01:00Z"
    }
  ]
}
```

`current` marks the device of this browser's cookie. `place` is that of the person's latest completed sign-in on the device, `null` when it could not be placed; the page writes the country's name from its code. `trusted_until` is `null` when the person does not trust the device. `trusted_devices` says whether the tenant lets people trust devices at all. A device's secret never appears.

`PUT /interaction/devices/current/trust`, with no body, trusts this browser's device: `200` with the device as listed, and the device cookie set anew with a new secret. It needs the CSRF token.

| Situation | Status | Code |
|---|---|---|
| The tenant has trusted devices off | `409` | `session.trusted_devices_off` |
| No device cookie, one not recognized, or a device that is not the one the session was started on | `409` | `session.device_not_current` |
| The session's methods proven in the last five minutes do not reach multi-factor | `403` | `authentication.recent_multi_factor_required` |

The pages answer the last by sending the person to sign in again with both factors (`continue=devices`). Trusting a device already trusted gives it its full days again, from now.

`DELETE /interaction/devices/{device_id}` forgets one device of the person: `204`. Its trust ends at once, and the next sign-in on it is a new device. Forgetting this browser's own device leaves its cookie: the browser is still a device, new to the person. A device the person is not known on, or that does not exist, is `404` with `session.device_not_found`, alike. `DELETE /interaction/devices` forgets every device of the person but this browser's: `200` with `{ "forgotten": 3 }`. Neither needs a recent sign-in, since forgetting only asks more of the next sign-in; both need the CSRF token.

### Registering a WebAuthn credential

A signed-in person registers a security key or a platform authenticator in two requests. Both change something and carry the session's CSRF token.

`POST /interaction/webauthn/registrations`, with no body or with `{ "passkey": false }`, registers a security key, and with `{ "passkey": true }` a [passkey](../architecture/contexts/credential.md#passkeys). It needs [a recent sign-in](#a-recent-sign-in). It answers `201`:

```json
{
  "registration_id": "0193f1d0-…",
  "public_key": {
    "rp": { "id": "id.example.com", "name": "Hodor" },
    "user": { "id": "AZPx…", "name": "ana@example.com", "displayName": "Ana" },
    "challenge": "Zm9v…",
    "pubKeyCredParams": [
      { "type": "public-key", "alg": -7 },
      { "type": "public-key", "alg": -257 }
    ],
    "timeout": 300000,
    "excludeCredentials": [],
    "authenticatorSelection": { "residentKey": "preferred", "userVerification": "discouraged" },
    "attestation": "none",
    "extensions": { "credProps": true }
  }
}
```

`public_key` is the `PublicKeyCredentialCreationOptionsJSON` of the WebAuthn specification. The registration can be finished within five minutes, once. For a passkey, `authenticatorSelection` is `{ "residentKey": "required", "userVerification": "required" }`, and `displayName` is followed by the tenant's name in brackets.

`POST /interaction/webauthn/registrations/{registration_id}` with what `navigator.credentials.create` answered:

```json
{
  "client_data": "eyJ0…",
  "attestation_object": "o2Nm…",
  "transports": ["usb"],
  "discoverable": true,
  "name": "Blue key"
}
```

`client_data` and `attestation_object` are base64url without padding. `transports` is what `getTransports()` gave, `discoverable` what the `credProps` extension said, and either may be left out. `name` may be left out too, and is then `Security key`. The answer is `201` with the credential:

```json
{ "id": "0193f1d1-…", "name": "Blue key", "created_at": "2026-11-20T14:05:00Z" }
```

When this is the person's first second factor and they have no unused recovery code, the answer also holds a new set, once: `"recovery_codes": ["7K2M-QX9D-4HVN-R8TA", …]`. Otherwise `recovery_codes` is absent.

| Situation | Status | Code |
|---|---|---|
| The registration is unknown, another person's, already used or older than five minutes | `404` | `credential.webauthn_registration_not_found` |
| The answer fails a check of [registration](../architecture/contexts/credential.md#registering-a-credential) | `422` | `credential.webauthn_registration_refused` |
| The tenant already has this credential | `409` | `credential.webauthn_credential_exists` |

A registration that fails is used up anyway: the person asks again.

### Managing one's factors

These routes are what [the person's own pages](../architecture/hosted-pages.md#a-persons-own-factors) use. The rules behind them are in [the authentication context](../architecture/contexts/authentication.md#a-persons-own-factors).

#### A recent sign-in

Every request below that changes something, and beginning a WebAuthn registration, needs a session signed in to at most five minutes before. Confirming an authenticator application, an HOTP token or a phone number, and finishing a WebAuthn registration, do not: they finish what was begun with one. Without a recent sign-in the answer is:

| Situation | Status | Code |
|---|---|---|
| The session was signed in to more than five minutes ago | `403` | `authentication.recent_sign_in_required` |

The pages then send the person to sign in again and bring them back.

#### Listing them

`GET /interaction/factors` answers:

```json
{
  "authenticator_application": { "in_use": true },
  "hotp": { "in_use": false },
  "phone_number": { "hint": "••78", "second_factor": true },
  "phone_numbers": true,
  "keys": [
    {
      "id": "0193f1d1-…",
      "name": "Blue key",
      "passkey": false,
      "created_at": "2026-11-20T14:05:00Z",
      "last_used_at": "2026-11-21T09:12:40Z"
    }
  ],
  "recovery_codes": { "remaining": 8 },
  "second_factor_required": false,
  "recent_sign_in_until": "2026-11-21T09:17:40Z"
}
```

| Field | Meaning |
|---|---|
| `authenticator_application` | Whether an application is in use; `null` when the installation offers none, because it cannot keep secrets |
| `hotp` | Whether an HOTP token is in use; `null` when the installation offers none. Issue-190 |
| `phone_number` | The end of the person's verified number, and whether it counts as a second factor in this tenant; `null` when they have none or the tenant has not turned phone numbers on. Issue-190 |
| `phone_numbers` | Whether the tenant turned phone numbers on, so that the page offers to add one. Issue-190 |
| `keys` | Security keys and passkeys, oldest first. `passkey` is whether the credential is discoverable; `last_used_at` is `null` until it is used |
| `recovery_codes.remaining` | How many unused recovery codes the person has |
| `second_factor_required` | Whether the tenant requires a second factor, so that removing the last one is refused |
| `recent_sign_in_until` | Until when changes are allowed without signing in again; `null` when they are not allowed now |

#### The authenticator application

`POST /interaction/factors/authenticator-application`, with no body, begins enrolling one and answers `201`, once:

```json
{
  "secret": "JBSWY3DPEHPK3PXP…",
  "uri": "otpauth://totp/Acme:ana%40example.com?secret=JBSW…&issuer=Acme&algorithm=SHA1&digits=6&period=30"
}
```

The pages show `uri` as a QR code and `secret` as text, for an application that cannot scan. `POST /interaction/factors/authenticator-application/confirmation` with `{ "code": "123456" }` puts the application in use: `200` with `{}`, or with `recovery_codes` as for a first WebAuthn credential. `DELETE /interaction/factors/authenticator-application` removes it: `204`.

#### An HOTP token

`POST /interaction/factors/hotp`, with no body, begins enrolling a token in an application that counts presses, and answers `201`, once:

```json
{
  "secret": "JBSWY3DPEHPK3PXP…",
  "uri": "otpauth://hotp/Acme:ana%40example.com?secret=JBSW…&issuer=Acme&algorithm=SHA1&digits=6&counter=0"
}
```

`POST /interaction/factors/hotp/confirmation` with `{ "code": "123456" }`, the first code, puts it in use: `200` with `{}`, or with `recovery_codes` as for a first factor. `POST /interaction/factors/hotp/resynchronization` with `{ "code": "123456", "next_code": "654321" }` brings back a token pressed too often away from Hodor: `200` with `{}`. `DELETE /interaction/factors/hotp` removes it: `204`. A hardware token is imported by an operator with [`hodor-cli hotp import`](../architecture/contexts/credential.md#command-line-tool), not here.

#### Keys

`PATCH /interaction/factors/keys/{key_id}` with `{ "name": "Office key" }` answers `200` with the key, as listed. `DELETE /interaction/factors/keys/{key_id}` answers `204`.

#### Recovery codes

`POST /interaction/factors/recovery-codes`, with no body, makes a new set in place of the old one and answers `201`, once: `{ "recovery_codes": ["7K2M-QX9D-4HVN-R8TA", …] }`.

#### Errors

| Situation | Status | Code |
|---|---|---|
| The installation offers no authenticator application | `404` | `credential.totp_unavailable` |
| No enrollment waits to be confirmed, or it waited more than ten minutes | `404` | `credential.totp_enrollment_not_found` |
| The code is not the one the application shows | `422` | `credential.totp_code_wrong` |
| The key is not the person's, or does not exist | `404` | `credential.webauthn_credential_not_found` |
| The name is empty, longer than 64 characters or holds control characters | `422` | `credential.webauthn_name_invalid` |
| Removing the last second factor while the tenant requires one | `422` | `authentication.last_second_factor` |
| Generating recovery codes without a second factor | `422` | `authentication.second_factor_missing` |
| Another set of recovery codes was generated at the same moment | `409` | `credential.recovery_codes_conflict` |
| The installation offers no HOTP token. Issue-190 | `404` | `credential.hotp_unavailable` |
| No HOTP enrollment waits, or it waited more than ten minutes; or no token is in use to resynchronize or remove. Issue-190 | `404` | `credential.hotp_enrollment_not_found`, `credential.hotp_not_found` |
| The code, or the two codes, are not codes the token shows. Issue-190 | `422` | `credential.hotp_code_wrong` |
| Resynchronizing too often. Issue-190 | `429`, with `Retry-After` | `authentication.too_many_attempts` |

### One's phone number

These routes are what the security page uses to [add a phone number](../architecture/contexts/authentication.md#adding-a-phone-number), in a tenant that turned phone numbers on. Asking for a code and removing the number need a [recent sign-in](#a-recent-sign-in), as the factors do; typing the code back finishes what asking began, and needs the session and its CSRF token only, so a code that arrives late still makes the number the person's.

`POST /interaction/phone-number` with `{ "phone_number": "+55 11 91234-5678", "locale": "pt-BR" }` texts a code to the number and answers `202` with `{ "status": "accepted" }`, whoever holds the number. Asking again replaces the code.

`POST /interaction/phone-number/confirmation` with `{ "code": "123456" }` makes the number the person's login identifier, verified, in place of the one they had, and answers `200`:

```json
{ "phone_number": "+5511912345678", "second_factor": true, "recovery_codes": ["7K2M-QX9D-4HVN-R8TA", …] }
```

`recovery_codes` is there only when the number is the person's first second factor and a new set was made with it. A number another person of the tenant held is taken from them.

`DELETE /interaction/phone-number` removes the person's number: `204`. It is refused when it is their last second factor and the tenant requires one.

| Situation | Status | Code |
|---|---|---|
| The tenant has not turned phone numbers on | `403` | `authentication.method_not_offered` |
| The number is not a phone number once spaces and signs are taken out | `422` | `identity.phone_number_invalid` |
| The number is of a country the tenant does not list | `422` | `identity.phone_number_country_not_allowed` |
| The number is already the person's | `409` | `identity.identifier_duplicate` |
| Nothing was asked, or the code expired, was replaced or the number was given to another person meanwhile | `404` | `authentication.phone_verification_not_found` |
| The code is wrong. The fifth wrong code ends the verification | `422` | `authentication.phone_verification_code_wrong` |
| Too much was asked about this number or from this address | `429`, with `Retry-After` | `authentication.too_many_attempts` |
| The person has no number to remove | `404` | `identity.phone_number_not_found` |
| Removing the last second factor while the tenant requires one | `422` | `authentication.last_second_factor` |

### The person's profile

`GET /interaction/profile` answers what the [account page](../architecture/hosted-pages.md) shows of the person: their display name and their [standard claims](../architecture/contexts/identity.md#standard-claims), written as the administration interface writes [a user's `claims`](admin-api.md#a-user):

```json
{
  "display_name": "Ana Silva",
  "email": "ana@example.com",
  "claims": {
    "given_name": "Ana",
    "family_name": "Silva",
    "phone_number": "+5511912345678",
    "phone_number_verified": true,
    "address": { "locality": "São Paulo", "country": "BR" }
  }
}
```

`PUT /interaction/profile` with the same body replaces both: a claim left out, `null` or empty is removed. It needs no recent sign-in. The answer is `200` with the profile as it is kept.

- **`email` is the person's primary address, shown only.** A `PUT` may send it back and it is ignored; the address changes by [its own request](#changing-ones-email-address), which proves it first.
- **The person cannot vouch for their telephone number.** `phone_number_verified` in the body is ignored: the number stays verified when it is the same as before, and a new one is not verified ([who vouches](../architecture/contexts/identity.md#who-vouches-for-a-telephone-number)).
- **The locale is not changed here**; the pages follow the browser's language, and messages the one the person registered with.
- A display name or a claim that breaks its rule is `422` with `identity.display_name_invalid` or `identity.claim_invalid`, whose message names the claim and never the value. A change made at the same moment elsewhere is `409` with `identity.user_modified_concurrently`. A body of another shape, or with a member that is not a claim, is `422` with `request.invalid_body`.

The audit log records `identity.profile_changed`, with the person's identifier only.

### A person's address and password

A signed-in person changes their own password and email address on the [account page](../architecture/hosted-pages.md#a-persons-account), by the rules of [the authentication context](../architecture/contexts/authentication.md#a-persons-address-and-password).

#### Changing one's password

`PUT /interaction/password` with the current password and the new one:

```json
{ "current_password": "…", "new_password": "…" }
```

answers `204`. Every other session of the person ends; this one stays. A message tells the person, at their primary address, that their password was changed. No recent sign-in is needed: the current password is the proof, and a wrong one is counted against the person's lockout as a wrong password at sign-in is.

| Situation | Status | Code |
|---|---|---|
| The current password is wrong | `401` | `credential.current_password_wrong` |
| Too many wrong current passwords | `429`, with `Retry-After` | `authentication.too_many_attempts` |
| The new password is not acceptable | `422` | the credential context's code, such as `credential.password_too_short`, `credential.password_reused` or `credential.password_breached` |
| The list of breached passwords could not be read and the tenant refuses then | `503` | `credential.breach_check_unavailable` |
| The server is too busy to hash a password | `503` | `credential.hashing_overloaded` |
| A body of another shape | `422` | `request.body_invalid` |

The audit log records `credential.password_changed` and `authentication.password_changed`, with the person as the actor.

#### Changing one's email address

`POST /interaction/email` with the new address and, optionally, the language the page is shown in:

```json
{ "email": "ana.souza@example.com", "locale": "pt-BR" }
```

answers `202` with `{ "status": "accepted" }`, the same whether the address is free or another person's. A link is sent to a free address, which the person follows within 24 hours; an address another person has receives a note saying so, with no link. Nothing changes until the link is followed: the new address is not a login identifier, and the previous one keeps working. Asking needs a [recent sign-in](#a-recent-sign-in).

| Situation | Status | Code |
|---|---|---|
| The sign-in is not recent | `403` | `authentication.recent_sign_in_required` |
| Not an email address | `422` | `identity.email_invalid` |
| It is the person's own address already | `409` | `identity.identifier_duplicate` |
| Too many requests about this address or from this address | `429`, with `Retry-After` | `authentication.too_many_attempts` |
| A body of another shape | `422` | `request.body_invalid` |

**Following the link.** The link opens `/account/confirm-email#token=…`, which sends, signed in or not, `POST /interaction/email/confirm` with `{ "token": "…" }`. The answer is `200` with the new address, `{ "email": "ana.souza@example.com" }`: it is now the person's primary address, verified, and the previous one is removed and told. This request carries no session cookie and no CSRF token, like those of [recovery](#registering-and-recovering-a-password), and the origin check applies.

| Situation | Status | Code |
|---|---|---|
| The token is unknown, used, replaced or expired, the person was removed, or another person took the address meanwhile | `404` | `authentication.verification_token_invalid` |

The audit log records `authentication.email_change_requested` when a link is sent, and `authentication.email_changed` with the identity context's events when it is followed, never an address.

### The person's attributes

`GET /interaction/attributes` answers the tenant's [custom attributes](../architecture/contexts/identity.md#custom-attributes), in the order of the schema, each with its definition, whether the person may edit it, and the person's value or `null`:

```json
{
  "attributes": [
    { "name": "department", "display_name": "Department", "type": "text", "max_length": 100, "allowed_values": ["Sales", "Support"], "required": true, "editable": false, "value": "Sales" },
    { "name": "pronouns", "display_name": "Pronouns", "type": "text", "max_length": 40, "required": false, "editable": true, "value": null },
    { "name": "badge_number", "display_name": "Badge number", "type": "integer", "minimum": 1, "maximum": 99999, "required": false, "editable": true, "value": 4512 }
  ]
}
```

`max_length` and `allowed_values` are given for a `text`, `minimum` and `maximum` for an `integer` when the definition has them. `editable` is `true` for the attributes editable by `person`. The SCIM attribute of a definition is not shown.

`PUT /interaction/attributes` with `{ "attributes": { "pronouns": "she/her", "badge_number": null } }` replaces the values of the attributes the person may edit: one left out, `null` or an empty text is removed, and the attributes the person may not edit are kept. It needs no recent sign-in. The answer is `200` with the attributes as `GET` answers them.

| Situation | Status | Code |
|---|---|---|
| A value breaks its attribute; the message names the attribute, never the value | `422` | `identity.attribute_invalid` |
| An attribute the person may not edit is named, with any value | `422` | `identity.attribute_not_editable` |
| A name the schema does not have | `422` | `identity.attribute_unknown` |
| A required attribute the person may edit is left without a value | `422` | `identity.attribute_required` |
| A change made at the same moment elsewhere | `409` | `identity.user_modified_concurrently` |
| A body of another shape | `422` | `request.body_invalid` |

The detail of each refusal of an attribute begins with its name, so that the page marks the field. The audit log records `identity.attributes_changed`, with the person's identifier only.

### The person's data

What Hodor keeps about the person, and their account's deletion ([a person's data](../architecture/contexts/identity.md#a-persons-data), [Decision 0122](../decisions/0122-a-persons-data-exported-and-erased.md)).

`GET /interaction/data` answers the person's [export](../architecture/contexts/identity.md#the-export): `200`, `Content-Type: application/json`, `Content-Disposition: attachment; filename="hodor-<tenant>-data.json"` and `Cache-Control: no-store`. It needs a [recent sign-in](#a-recent-sign-in) and the CSRF token, as a change does, since it hands over everything at once; without a recent sign-in it is refused with `403` and `authentication.recent_sign_in_required`. Each answer records `identity.personal_data_exported`.

```json
{
  "export": "hodor.personal_data.v1",
  "tenant": "acme",
  "exported_at": "2026-12-04T12:00:00Z",
  "person": {
    "id": "0193f1c2-…", "kind": "human", "status": "active",
    "created_at": "2026-01-10T09:00:00Z", "updated_at": "2026-11-30T17:20:00Z",
    "display_name": "Ana Silva", "locale": "pt-BR",
    "identifiers": [
      { "kind": "email", "value": "ana@example.com", "verified": true, "primary": true, "added_at": "2026-01-10T09:00:00Z" }
    ],
    "claims": { "given_name": "Ana", "family_name": "Silva" },
    "attributes": { "department": "Sales" },
    "deletion_due_at": null
  },
  "groups": [{ "id": "0193f1d0-…", "name": "Sales" }],
  "organizations": [{ "id": "0193f1e0-…", "name": "Acme", "units": [{ "id": "0193f1e1-…", "name": "Engineering" }] }],
  "factors": {
    "authenticator_application": true,
    "keys": [{ "id": "0193f1f0-…", "name": "My key", "passkey": false, "created_at": "2026-02-01T10:00:00Z", "last_used_at": "2026-11-30T17:19:00Z" }],
    "recovery_codes_remaining": 9
  },
  "sessions": [
    { "id": "0193f200-…", "started_at": "2026-12-04T11:58:00Z", "last_activity_at": "2026-12-04T12:00:00Z",
      "expires_at": "2026-12-04T23:58:00Z", "ended_at": null, "end_reason": null,
      "address": "203.0.113.7", "description": "Mozilla/5.0 …", "methods": ["password", "totp"], "assurance": "multi_factor",
      "applications": [{ "client_id": "0193f210-…", "application": "Billing" }] }
  ],
  "consents": [{ "client_id": "0193f210-…", "application": "Billing", "scopes": ["openid", "profile"], "given_at": "2026-03-01T08:00:00Z", "expires_at": "2027-03-01T08:00:00Z" }],
  "consent_history": [{ "client_id": "0193f210-…", "application": "Billing", "action": "given", "scopes": ["openid", "profile"], "by": "person", "at": "2026-03-01T08:00:00Z" }],
  "linked_identities": [{ "id": "0193f220-…", "provider": "google", "display_name": "Google", "linked_at": "2026-05-02T12:00:00Z", "last_used_at": "2026-11-02T12:00:00Z" }],
  "audit_records": {
    "records": [
      { "sequence": 4210, "action": "authentication.succeeded", "occurred_at": "2026-12-04T11:58:00.120000Z",
        "actor": "person", "client": null, "address": "203.0.113.7",
        "details": { "user_id": "0193f1c2-…", "session_id": "0193f200-…", "methods": ["password", "totp"] } },
      { "sequence": 3002, "action": "identity.user_suspended", "occurred_at": "2026-10-01T09:00:00.000000Z",
        "actor": "another_user", "client": null, "address": null,
        "details": { "user_id": "0193f1c2-…", "reason": "a check of the account" } }
    ],
    "more": false
  }
}
```

The members are those [the export](../architecture/contexts/identity.md#the-export) lists, `devices` and `known_networks` among them once Issue-192 is built; `claims` holds the [standard claims](#the-persons-profile) the person has, as the profile writes them; `factors.authenticator_application` is `null` where the installation offers none; a record of `audit_records` whose details name another user has `"details": null` and `"names_another_user": true`.

`GET /interaction/deletion` answers how long the tenant waits, and needs a session only:

```json
{ "grace_days": 14 }
```

`POST /interaction/deletion` with `{ "confirmation": "delete" }` asks for [the account's deletion](../architecture/contexts/identity.md#deletion-asked-by-the-person). It needs a recent sign-in and the CSRF token. The answer is `202`, with when the deletion is due, and the session cookie forgotten: every session of the person has ended, this one included.

```json
{ "due_at": "2026-12-18T12:00:00Z" }
```

| Situation | Status | Code |
|---|---|---|
| No sign-in of the last five minutes | `403` | `authentication.recent_sign_in_required` |
| The confirmation is not `delete` | `422` | `identity.deletion_not_confirmed` |
| A deletion is due already, or the person is not Active | `409` | `identity.invalid_transition` |
| A body of another shape | `422` | `request.body_invalid` |

The person keeps the account by completing any sign-in before `due_at`. The audit log records `identity.deletion_requested`, then `identity.deletion_cancelled` or, when the moment passes, `identity.user_deactivated` and `identity.user_deleted` with `system` as the actor.

### Protection for these requests

The `DELETE`, `PATCH`, `POST` and `PUT` requests above change something, and `GET /interaction/data` hands over everything at once, so each must carry the CSRF token from `GET /interaction/session` in the `X-CSRF-Token` header. The token is derived from the session token, and only a page from this origin can read it. A request without it, or with a wrong one, is refused with `403` and `request.csrf_token_invalid`, and changes nothing. The origin check applies as everywhere.

The session cookie is `SameSite=Lax`, which already keeps a browser from attaching it to a `DELETE` another site starts. The token is a second, independent measure. The bodies are JSON, which a plain cross-site form cannot send.

## Consent

When a third-party application asks for access a person has not agreed to, the authorization endpoint keeps the request and sends the browser to the consent page ([the OAuth context](../architecture/contexts/oauth.md#consent)). These routes are what that page and the account page use.

| Method and path | Purpose |
|---|---|
| `GET /interaction/consent` | What the waiting request asks for, to show it |
| `POST /interaction/consent` | The person's answer |
| `GET /interaction/consents` | The person's consents that stand |
| `GET /interaction/consents/history` | The history of the person's consents |
| `DELETE /interaction/consents/{client_id}` | Withdraw one |

Each needs a valid session cookie, and is answered `401` with `session.not_authenticated` without one. The two that change something need the session's CSRF token in `X-CSRF-Token`, from `GET /interaction/session`, and pass the origin check, as [for a signed-in person](#protection-for-these-requests).

### What the request asks for

`GET /interaction/consent` reads the `__Secure-hodor_authorization` cookie. When it names a request that waits for consent, for this browser and for the session of this browser, the answer is:

```json
{
  "application": "Billing",
  "scopes": [
    { "scope": "openid", "kind": "openid" },
    { "scope": "email", "kind": "openid" },
    { "scope": "invoices:read", "kind": "resource", "description": "Read your invoices", "resource_server": "Invoices" }
  ],
  "offline_access": false,
  "registered": false,
  "organization": {
    "name": "Acme Corporation",
    "logo": "/t/acme/branding/logos/7d0e…41fb.png"
  },
  "csrf_token": "5b1e…"
}
```

- `kind` `openid` is a scope of OpenID Connect, which the page words in the person's language by its name;
- `kind` `resource` is a scope of a resource server, with the description and the resource server's name as the tenant's administrator wrote them;
- `offline_access` says the application asks to keep access when the person is not there. It is not repeated in `scopes`;
- `registered` says the client [registered itself](../architecture/contexts/oauth.md#a-registered-client). `application` is then the client's own `client_name`, which no administrator checked, and the answer carries what the client named of [the addresses a person is shown](../architecture/contexts/oauth.md#addresses-a-person-is-shown), `client_uri`, `logo_uri`, `policy_uri` and `tos_uri`, each left out when it has none. A client an administrator made carries none of them, and `application` is its application's name;
- `organization` is there when the request named [an organization](../architecture/contexts/oauth.md#the-organization-of-a-sign-in): its name, and the path of [its logo](../architecture/contexts/tenant.md#logos), or `null` when it has none. A request that names none carries no `organization`.

**Authorization details.** From Issue-197, a request with [rich authorization requests](../architecture/contexts/oauth.md#what-the-person-is-asked) also carries `authorization_details`, one entry per detail, in the order the client sent them:

```json
"authorization_details": [
  {
    "type": "payment_initiation",
    "resource_server": "Payments",
    "display": {
      "en": {
        "name": "Payment",
        "summary": [
          { "text": "Pay " }, { "value": "45.00" }, { "text": " " }, { "value": "EUR" },
          { "text": " to " }, { "value": "Merchant A" }
        ]
      },
      "pt-BR": {
        "name": "Pagamento",
        "summary": [
          { "text": "Pagar " }, { "value": "45.00" }, { "text": " " }, { "value": "EUR" },
          { "text": " a " }, { "value": "Merchant A" }
        ]
      }
    },
    "members": [
      { "pointer": "/instructedAmount/currency", "value": "EUR" },
      { "pointer": "/instructedAmount/amount", "value": "45.00" },
      { "pointer": "/creditorName", "value": "Merchant A" }
    ]
  }
]
```

- `display` holds each language of the type, English always; the page shows the one it speaks, otherwise English. `name` and every `text` part are the tenant administrator's words; every `value` part is the client's, a string, a number, a boolean or `null`, or a list of those, which the page shows as a value and never as markup. A placeholder whose member the detail does not hold is `{ "value": null, "missing": true }`, which the page words as "not given".
- `members` lists every scalar the client sent, by its JSON pointer, `type` apart, for the page to show folded.
- A request without details carries no `authorization_details`.

Without the cookie, with a request that does not wait for consent, that is another browser's, another session's or already answered, the answer is `404` with `oauth.consent_request_not_found`, in the same way for every reason.

### The answer

`POST /interaction/consent` with `{ "decision": "allow" }` or `{ "decision": "deny" }`. The request must be the one `GET` describes. The answer is recorded once; it is `200` with:

```json
{ "continue": "/t/acme/oauth2/authorize/resume" }
```

The page goes there, and the authorization endpoint answers the application: with a code after `allow`, with `access_denied` after `deny`. A request that was answered already, or none, is `404` with `oauth.consent_request_not_found`; a body that is not one of the two is `422` with `request.body_invalid`.

### The person's consents

`GET /interaction/consents` lists the consents of the person that stand and have not expired, the most recently given first, each `application` the application's name, or a registered client's own name:

```json
{
  "consents": [
    {
      "client_id": "0193f1d0-…",
      "application": "Billing",
      "scopes": ["openid", "email", "invoices:read"],
      "given_at": "2026-11-20T14:03:11Z",
      "expires_at": "2027-11-20T14:03:11Z"
    },
    {
      "client_id": "0193f1d0-7c2e-…",
      "application": "Partner portal",
      "scopes": ["openid", "profile"],
      "given_at": "2026-11-18T09:40:02Z",
      "expires_at": "2027-11-18T09:40:02Z",
      "sign_in_uri": "https://portal.partner.example/start?iss=https%3A%2F%2Fid.example.com%2Ft%2Facme"
    }
  ]
}
```

`sign_in_uri` is there only for a client that named a [login initiation address](../architecture/contexts/oauth.md#the-login-initiation-address): the address with `iss`, the tenant's issuer, added to its query, where the page links to start a sign-in at the client ([Decision 0084](../decisions/0084-managing-a-registration.md)). It is always an HTTPS address, and carries nothing of the person.

`GET /interaction/consents/history` answers the person's latest 100 entries of [the history of their consents](../architecture/contexts/oauth.md#the-history-a-person-reads), newest first:

```json
{
  "entries": [
    {
      "client_id": "0193f1d0-…",
      "application": "Billing",
      "action": "withdrawn",
      "scopes": ["openid", "email", "invoices:read"],
      "by": "person",
      "at": "2026-12-01T10:12:40Z"
    },
    {
      "client_id": "0193f1d0-…",
      "application": "Billing",
      "action": "given",
      "scopes": ["openid", "email", "invoices:read"],
      "by": "person",
      "at": "2026-11-20T14:03:11Z"
    }
  ]
}
```

`action` is `given`, `refused` or `withdrawn`; `by` is `person` or `administrator`; `application` is named as in the list of consents, and is empty for a client removed since. Only the person's own entries are read.

`DELETE /interaction/consents/{client_id}` withdraws the person's consent for that client and revokes the grants made under it: `204`. A consent the person does not have, of another person, or already withdrawn, is `404` with `oauth.consent_not_found`, all alike, so that a person learns nothing about another's.

## Linked identities

A person who is signed in sees the identities of other providers linked to their account, links another, and unlinks one, on [the linked identities page](../architecture/hosted-pages.md#a-persons-linked-identities), by the rules of [linking from the account page](../architecture/contexts/federation.md#linking-from-the-account-page). Issue-176.

| Method and path | Purpose |
|---|---|
| `GET /interaction/links` | The person's links, and the providers they may link |
| `POST /interaction/links/{alias}` | Begin linking an identity of a provider |
| `POST /interaction/links/{alias}/callback` | Finish linking, with what the provider sent back |
| `DELETE /interaction/links/{link_id}` | Unlink one |

Each needs a valid session cookie, and is answered `401` with `session.not_authenticated` without one. The three that change something need the session's CSRF token in `X-CSRF-Token` and pass the origin check, as [for a signed-in person](#protection-for-these-requests). Without keys to keep secrets with (`HODOR_SECRET_KEYS`), the server links nothing: the list of providers is empty, and beginning is `404` with `federation.provider_not_found`.

### The person's links

`GET /interaction/links` answers:

```json
{
  "links": [
    {
      "id": "0193f4a2-…",
      "provider": "google",
      "display_name": "Google",
      "linked_at": "2026-11-02T09:15:00Z",
      "last_used_at": "2026-12-03T18:40:12Z"
    }
  ],
  "providers": [
    { "alias": "google", "display_name": "Google", "kind": "openid_connect" },
    { "alias": "github", "display_name": "GitHub", "kind": "github" }
  ]
}
```

`links` are the person's own, oldest first, each by its identifier and its provider; the subject is never answered. A link of a provider disabled since is still listed, and so is one made [at a sign-in](#when-a-link-waits). `providers` are the tenant's enabled providers a person leaves for, OpenID Connect, GitHub and SAML; a directory is not among them.

### Linking an identity

`POST /interaction/links/{alias}` needs a session whose sign-in is [recent](#a-recent-sign-in): at most five minutes old. It keeps a pending authorization for the session and answers `200` with the address to send the browser to:

```json
{ "redirect": "https://accounts.example.com/authorize?response_type=code&…&state=link-…" }
```

The state of a link starts with `link-`, so that the page the provider sends the person back to, `/t/{slug}/account/providers/{alias}/callback`, tells it from a sign-in's. The page then sends what arrived in its address to `POST /interaction/links/{alias}/callback`, the code and the state, or for SAML the state and the receipt:

```json
{ "code": "…", "state": "link-…" }
```

The answer is `200` with `{ "status": "linked" }`, and the identity is the person's from then on: they can sign in through it.

| Situation | Status | Code |
|---|---|---|
| Beginning: the sign-in is older than five minutes | `403` | `authentication.recent_sign_in_required` |
| Beginning: the tenant has no enabled provider with this alias that a person leaves for | `404` | `federation.provider_not_found` |
| Beginning: the provider cannot be reached or describes itself wrongly | `503` | `federation.provider_unavailable` |
| Finishing: the identity is linked to an account already, this one included | `409` | `federation.identity_already_linked` |
| Finishing: anything else, no pending link for this session, expired, another state, another provider, an answer that fails a check, alike | `422` | `federation.link_refused` |

### Unlinking

`DELETE /interaction/links/{link_id}` needs a recent sign-in too, and removes the link: `204`.

| Situation | Status | Code |
|---|---|---|
| The sign-in is older than five minutes | `403` | `authentication.recent_sign_in_required` |
| A link that is not the person's, or none, alike | `404` | `federation.link_not_found` |
| The person would have no password, no passkey and no other link left | `409` | `federation.last_way_in` |

## Backchannel authentication requests

When an application asks, through the backchannel, for a person's approval of a sign-in, the request waits for the person ([approving and denying](../architecture/contexts/oauth.md#approving-and-denying)). These routes are what the account page uses to show the requests and answer them. Issue-155.

| Method and path | Purpose |
|---|---|
| `GET /interaction/backchannel-requests` | The requests waiting for the person signed in |
| `POST /interaction/backchannel-requests/{request_id}` | The person's answer to one |

Each needs a valid session cookie, and is answered `401` with `session.not_authenticated` without one. The answer needs the session's CSRF token in `X-CSRF-Token`, and passes the origin check, as [for a signed-in person](#protection-for-these-requests).

### The waiting requests

`GET /interaction/backchannel-requests` lists the requests that name the person signed in, pending and not expired, newest first:

```json
{
  "requests": [
    {
      "id": "0193f3a1-…",
      "application": "Call centre",
      "scopes": [
        { "scope": "openid", "kind": "openid" },
        { "scope": "invoices:read", "kind": "resource", "description": "Read your invoices", "resource_server": "Invoices" }
      ],
      "offline_access": false,
      "binding_message": "Call 4471",
      "expires_at": "2026-12-03T14:05:00Z"
    }
  ]
}
```

`application` and `scopes` are written as [the consent page's](#what-the-request-asks-for) are, `offline_access` apart, and so is `authorization_details` from Issue-197, left out when the request has none; `binding_message` is left out when the request has none. Only the person's own requests are listed, and only those of the tenant of the address.

### The answer

`POST /interaction/backchannel-requests/{request_id}` with `{ "decision": "allow" }` or `{ "decision": "deny" }`. The answer is `200`, with one of:

| Answer | When |
|---|---|
| `{ "status": "denied" }` | The person denied: the client's next poll gets `access_denied` |
| `{ "status": "approved" }` | The person allowed, and the session reaches [the level of the approval](../architecture/contexts/oauth.md#the-level-of-an-approval): the client's next poll gets the tokens |
| `{ "status": "step_up", "continue": "/t/acme/account/sign-in?continue=account" }` | The person allowed, and the session does not reach the level: a [step-up](#a-step-up) was started, and the answer sets its sign-in cookie. The page goes to `continue`, where the person gives what the session lacks, and comes back to the account page, where the request still waits to be allowed again |

| Situation | Status | Code |
|---|---|---|
| A request that is not pending, has expired, names another person, is of another tenant or does not exist, alike | `409` | `oauth.backchannel_request_not_waiting` |
| The person allowed, and cannot reach the level with the factors they have | `403` | `oauth.backchannel_assurance_unreachable` |
| A body that is not one of the two | `422` | `request.body_invalid` |

Nothing is answered for the person before a button is pressed, and an answer is recorded once: `oauth.backchannel_authentication_approved` or `…_denied`, with `through` `account_page` and the person as the actor.

## A device's code

When a device without a keyboard asks for a sign-in through [the device authorization grant](../architecture/contexts/oauth.md#the-device-authorization-grant), it shows the person a user code. These routes are what [the device page](../architecture/hosted-pages.md#the-device-page) uses to look the code up and answer it. Issue-195.

| Method and path | Purpose |
|---|---|
| `POST /interaction/device` | What the code is for |
| `POST /interaction/device/answer` | The person's answer to it |

Each needs a valid session cookie, and is answered `401` with `session.not_authenticated` without one; each passes the origin check, and the answer needs the session's CSRF token in `X-CSRF-Token`, as [for a signed-in person](#protection-for-these-requests). Both are counted as the limited endpoint `device_verification`, 20 requests a minute per address, and not as `interaction` ([limits on requests](#limits-on-requests)).

### What a code is for

`POST /interaction/device` with `{ "user_code": "wdjb mjht" }`, the code as the person typed it: any case, with or without the hyphen and spaces. The answer is `200`:

```json
{
  "user_code": "WDJB-MJHT",
  "application": "Living-room television",
  "scopes": [
    { "scope": "openid", "kind": "openid" },
    { "scope": "films:watch", "kind": "resource", "description": "Watch films", "resource_server": "Films" }
  ],
  "offline_access": true,
  "expires_at": "2026-12-05T14:10:00Z"
}
```

`user_code` is the code as the device shows it, for the page to show back; `application` and `scopes` are written as [the consent page's](#what-the-request-asks-for) are, `offline_access` apart, and so is `authorization_details` from Issue-197, left out when the request has none. Nothing is changed.

### The answer to a code

`POST /interaction/device/answer` with `{ "user_code": "WDJB-MJHT", "decision": "allow" }` or `"deny"`. The answer is `200`, `{ "status": "approved" }` or `{ "status": "denied" }`: the device's next poll gets the tokens, or `access_denied`. The approval carries the session's sign-in; the code is then used.

| Situation | Status | Code |
|---|---|---|
| A code that is not eight letters of the alphabet once read, unknown, expired, already answered or redeemed, or of another tenant, alike | `404` | `oauth.user_code_unknown` |
| A body that is not one of the two shapes above | `422` | `request.body_invalid` |
| Too many codes from this address in the current minute | `429`, with `Retry-After` | `request.too_many_requests` |

An answer is recorded once: `oauth.device_authorization_approved` or `…_denied`, with the person as the actor.

## Registering and recovering a password

These requests are made by a person who is not signed in and has no sign-in in progress. The rules behind them are in [the authentication context](../architecture/contexts/authentication.md#registration-and-password-recovery).

| Method and path | Body | Answer |
|---|---|---|
| `POST /interaction/registration` | `{ "email": "ana@example.com", "locale": "pt-BR" }` | `202`, always the same |
| `POST /interaction/registration/complete` | `{ "token": "…", "password": "…", "display_name": "Ana" }` | `200`, a sign-in answer |
| `POST /interaction/recovery` | `{ "email": "ana@example.com", "locale": "pt-BR" }` | `202`, always the same |
| `POST /interaction/recovery/complete` | `{ "token": "…", "password": "…" }` | `200`, a sign-in answer |

`locale` and `display_name` are optional.

A `202` means "if there is something to send, it was sent". Its body is `{ "status": "accepted" }` whether the address has an account, has none or is not an address at all. The pages show one message for every case: "check your mailbox".

| Situation | Status | Code |
|---|---|---|
| The tenant does not accept registrations | `403` | `authentication.registration_closed` |
| The tenant's [routing rules](#the-route-of-a-sign-in) send the address's domain to its organization's provider and do not allow Hodor's own ways. Nothing is sent. The answer depends on the domain alone | `403` | `authentication.method_not_offered` |
| Too many requests about this address or from this address | `429`, with `Retry-After` | `authentication.too_many_attempts` |
| The token is unknown, used, replaced or expired | `404` | `authentication.verification_token_invalid` |
| The password is not acceptable. The token stays good | `422` | the credential context's code, for example `credential.password_too_short` |
| The server is too busy to hash a password | `503` | `credential.hashing_overloaded` |

These requests carry no cookie and no CSRF token: there is nothing of the person's in the browser yet for another site to abuse. A request that names another origin is still refused, and bodies must be JSON. A forged request can do no more than cause a message to be sent to an address, which the limits above bound.

**Signed in at the end.** Each completion then [signs the person in](../architecture/contexts/authentication.md#signed-in-at-the-end), with the password just set, through what the sign-in still asks. The answer has [the shape of every sign-in response](#what-a-sign-in-response-looks-like):

| Answer | When | Cookie |
|---|---|---|
| `{ "status": "completed" }`, with `continue` when an authorization request of this browser waits | Nothing more is asked | The session cookie is set |
| `{ "status": "pending", "step": "totp", "csrf_token": "…" }` | The person's second factor, or under a policy that requires one the `enrollment` step, is asked next. The pages go to the sign-in page, which finds it | The sign-in cookie is set |
| `{ "status": "failed" }` | No sign-in could be started: the person cannot reach what the tenant requires, may no longer sign in, or is routed to their organization's provider without Hodor's own ways. The pages send them to sign in | None |

Recovery ends the person's other sessions before the new one starts.

## Accepting an invitation

These requests are made by whoever holds the link of an [invitation to an organization](../architecture/contexts/authentication.md#invitations-to-an-organization). The token is the one the link carries after `#`.

| Method and path | Body | Answer |
|---|---|---|
| `POST /interaction/invitations/describe` | `{ "token": "…" }` | `200` with what the invitation is for |
| `POST /interaction/invitations/accept` | `{ "token": "…", "password": "…", "display_name": "Ana" }` | `204` |

Describing answers:

```json
{ "organization_name": "Acme", "email": "ana@example.com", "has_account": true, "expires_at": "2026-12-01T12:00:00Z" }
```

Accepting has two forms. Without a session cookie, it creates an account for an address that has none, and `password` is required; `display_name` is optional. With the session cookie of the user who has the invited address, it carries the session's CSRF token and no password, and makes that user a member.

| Situation | Status | Code |
|---|---|---|
| The token is unknown, accepted, withdrawn or expired | `404` | `identity.invitation_invalid` |
| No session, and the address has an account | `409` | `authentication.invitation_needs_sign_in` |
| A session, but its user does not have the invited address | `403` | `authentication.invitation_for_someone_else` |
| No session, and no password given | `422` | `request.body_invalid` |
| The password is not acceptable. The invitation stays good | `422` | the credential context's code |
| The server is too busy to hash a password | `503` | `credential.hashing_overloaded` |

Neither form signs the person in.

## Where requests come from

The address recorded for a sign-in, and used to limit attempts, is the [client address](api-spec.md#the-client-address). It is the address of the connection, or the address a trusted proxy forwarded. Behind a load balancer that is not named as a trusted proxy, every person shares the load balancer's address and so one attempt limit.

## Limits on requests

Every request under `/interaction` is counted per address and per tenant, as the limited endpoint `interaction`; every asking for a text message, `POST /interaction/sign-in/steps/text_message_code/send`, `POST /interaction/sign-in/steps/text_message/send` and `POST /interaction/phone-number`, also as the limited endpoint `text_message` (Issue-190); and choosing an identity provider, `POST /interaction/sign-in/providers/{alias}`, as the limited endpoint `identity_provider`, and a device's code, `POST /interaction/device` and `POST /interaction/device/answer`, as the limited endpoint `device_verification`, 20 a minute per address, before anything else is done ([limits on requests](../architecture/contexts/tenant.md#limits-on-requests)). These bounds come before the attempt limits of the steps above, which stay.

| Situation | Status | Code |
|---|---|---|
| Too many requests from this address, or to this tenant, in the current minute | `429`, with `Retry-After`, `RateLimit-Policy` and `RateLimit` | `request.too_many_requests` |

Every answer of these paths carries `RateLimit-Policy` and `RateLimit`. People behind one address, such as a company's network, share its bound: 1,200 requests a minute by default, which the operator may raise.
