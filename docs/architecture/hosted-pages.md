# The hosted pages

The hosted pages are what a person sees when they register, sign in, sign out or recover a password. They are one React application, `auth-ui`, served by `hodor-server` on the same origin as [the interaction interface](../api/interaction-api.md), which is the only thing they talk to ([Decision 0011](../decisions/0011-frontends-bff.md)).

The pages decide nothing. They ask the server which step comes next, show the form for it and send back what the person typed. Every rule — who may sign in, how many attempts, which password is acceptable — lives on the server and is tested there.

## The pages

All paths are relative to the tenant: `https://{host}/t/{slug}` on the installation's address, and `https://{host}` on the tenant's [own host](contexts/tenant.md#a-tenants-host), where every path is the same without `/t/{slug}`. The pages call that prefix their **base**, and write every address they call or go to after it.

| Path | What the person does there | Requests it makes |
|---|---|---|
| `/account/sign-in` | Signs in, one step at a time | The [sign-in routes](../api/interaction-api.md#signing-in) |
| `/account/register` | Asks to register by giving an email address, in a tenant open to registration | `POST /interaction/registration` |
| `/account/complete-registration` | Arrives from the link in the message, chooses a password, and is signed in | [`POST /interaction/registration/complete`](../api/interaction-api.md#registering-and-recovering-a-password) |
| `/account/recover` | Asks for a link to choose a new password | `POST /interaction/recovery` |
| `/account/reset-password` | Arrives from the link in the message, chooses a new password, and is signed in | [`POST /interaction/recovery/complete`](../api/interaction-api.md#registering-and-recovering-a-password) |
| `/account` | Sees that they are signed in, approves or denies the sign-ins applications asked for through the backchannel, sees which applications they agreed to and the history of those agreements, withdraws an agreement, starts a sign-in at an application that offers one, goes to their sessions, their linked identities, their profile, their attributes, their factors or their data, and signs out | `GET` and `DELETE /interaction/session`, [`GET` and `POST /interaction/backchannel-requests`](../api/interaction-api.md#backchannel-authentication-requests), [`GET` and `DELETE /interaction/consents`, `GET /interaction/consents/history`](../api/interaction-api.md#the-persons-consents) |
| `/account/sessions` | Sees their sessions, each with its device, address and last activity and the applications signed in with it, and from Issue-193 its approximate place, whether its device is trusted, and their recent sign-ins; signs one application out of one session, ends another session, or ends every session but this one | [`GET` and `DELETE /interaction/sessions`, `DELETE /interaction/sessions/{session_id}` and `DELETE /interaction/sessions/{session_id}/applications/{client_id}`](../api/interaction-api.md#listing-sessions), and [`GET /interaction/sign-ins`](../api/interaction-api.md#the-history-of-sign-ins) |
| `/account/identities` | Sees the identities of other providers linked to their account, links another after proving it at the provider, and unlinks one that is not their last way in | [The link routes](../api/interaction-api.md#linked-identities) |
| `/account/sign-out` | Is asked whether to sign out, when an application asked Hodor to sign them out | `GET` and `DELETE /interaction/session` |
| `/account/signed-out` | Waits, at most five seconds, while the applications they signed in to, or the one application they signed out of, are told through hidden frames that they signed out | [`GET /interaction/signed-out`](../api/interaction-api.md#the-frames-of-a-sign-out) |
| `/account/security` | Manages their second factors and recovery codes, their phone number (Issue-190), and changes their password | [The factor routes](../api/interaction-api.md#managing-ones-factors), the WebAuthn registration routes, [the phone number routes](../api/interaction-api.md#ones-phone-number) and [`PUT /interaction/password`](../api/interaction-api.md#changing-ones-password) |
| `/account/profile` | Sees and changes their name and their [standard claims](contexts/identity.md#standard-claims): names, nickname, addresses of pages and picture, gender, birth date, time zone, telephone number and postal address; asks to change their email address | [`GET` and `PUT /interaction/profile`](../api/interaction-api.md#the-persons-profile) and [`POST /interaction/email`](../api/interaction-api.md#changing-ones-email-address) |
| `/account/confirm-email` | Arrives from the link sent to a new address, and makes it the account's address | [`POST /interaction/email/confirm`](../api/interaction-api.md#changing-ones-email-address) |
| `/account/data` | Downloads everything Hodor keeps about them, and asks for their account's deletion | [`GET /interaction/data`, `GET` and `POST /interaction/deletion`](../api/interaction-api.md#the-persons-data) |
| `/account/attributes` | Sees the tenant's [custom attributes](contexts/identity.md#custom-attributes) with their values, and changes those the tenant lets them edit | [`GET` and `PUT /interaction/attributes`](../api/interaction-api.md#the-persons-attributes) |
| `/account/consent` | Is asked whether an application may have the access it asks for | [`GET` and `POST /interaction/consent`](../api/interaction-api.md#consent) |
| `/account/accept-invitation` | Arrives from the link of an invitation, and joins the organization | [`POST /interaction/invitations/describe` and `/accept`](../api/interaction-api.md#accepting-an-invitation), and `GET /interaction/session` |
| `/account/providers/{alias}/callback` | Arrives back from an identity provider, after signing in through it or proving an identity to link | The sign-in routes, to [finish](../api/interaction-api.md#signing-in-through-an-identity-provider), or [`POST /interaction/links/{alias}/callback`](../api/interaction-api.md#linking-an-identity) |
| `/account/device` | Types the code a device shows, reads which application asks and for what, and allows or denies it | [`POST /interaction/device` and `/device/answer`](../api/interaction-api.md#a-devices-code), and `GET /interaction/session` |
| `/account/sign-in-link` | Arrives from the link of a message to sign in, in the browser that asked for it | `GET /interaction/sign-in` and [`POST /interaction/sign-in/steps/email_link`](../api/interaction-api.md#signing-in-with-a-code-or-a-link-by-email) |

`/account`, `/account/sessions`, `/account/identities`, `/account/profile`, `/account/attributes`, `/account/data` and `/account/security` send a person who is not signed in to `/account/sign-in`, and `/account/device` to `/account/sign-in?continue=device`, and `/account/sign-in` sends a person who is already signed in to `/account`.

**Signing in for an application.** When an application sends a person to Hodor's [authorization endpoint](contexts/oauth.md#signing-in-and-coming-back) and they must sign in, the server sends them to `/account/sign-in?continue=authorization`. With `continue=authorization` in its address the sign-in page does not stop at the session it finds: it goes on with the sign-in in progress, or starts one, even when someone is signed in already, since the application asked for one. A [step-up](contexts/authentication.md#step-up) that the authorization endpoint started is such a sign-in in progress: the page shows the step it names, the second factor or the password, without asking for the identifier. When a sign-in completes, by any way, the identity providers' page that the person comes back to included, and the answer carries `continue`, the page goes there instead of to the account page. The page goes only to an address that starts with its base followed by `/oauth2/`, `/t/{slug}/oauth2/` of its own tenant or `/oauth2/` on the tenant's host; anything else is ignored and the account page is shown. When the application sent `login_hint`, the address carries it too and the sign-in page starts with that identifier filled in; when it sent `domain_hint`, the address carries it, and the page [follows its route](#being-sent-to-ones-organizations-provider); when it sent `ui_locales`, the address carries them and the pages use the first of those languages they have ([the OpenID Provider](contexts/oauth.md#what-a-request-may-ask-of-the-sign-in)).

**Registering for an application.** When an application sends `prompt=create` to a tenant open to registration, the [authorization endpoint](contexts/oauth.md#registering-for-an-application) keeps the request as for a sign-in and sends the browser to `/account/register?continue=authorization`, with `ui_locales` when the application sent them. With `continue=authorization` in its address the registration page says, under its lead, that once the person has chosen a password and signed in, they go back to the application, and its link to sign in carries `continue=authorization`, so that a person who has an account signs in for the application from there. The message and the page that finishes are those of every registration, and the sign-in that follows them goes back to the application as every sign-in does while the request's cookie lives, ten minutes from the request. Without `continue=authorization` the page is the registration page as it was.

**Signing out for an application.** When an application asks Hodor to sign a person out and the request does not prove that it comes from the browser's own session, the [end-session endpoint](contexts/oauth.md#asking-the-person) sends the browser to `/account/sign-out`. The page asks who is signed in. When nobody is, it goes on at once to `/t/{slug}/oauth2/logout/finish`. Otherwise it asks "Sign out of {tenant}?" with two buttons: "Sign out" ends the session as the account page does and goes on to the same address, through `/account/signed-out?continue=logout` when the server kept frames for the sign-out; "Stay signed in" goes to the account page. A session that ended in the meantime counts as signed out. The page never learns where the application wants the person back: that stays with the server, which sends the browser there from the finish.

**Telling the applications.** After the person signs out, on the account page or the sign-out page, the page asks `GET /interaction/signed-out` whether the server kept frames for the sign-out. When it did, the browser goes to `/account/signed-out`, as it does when the end-session endpoint ends a session at once while some application of it has a front-channel logout address; when it did not, the page goes on at once, as it did before, without that page. The page asks the server for the addresses of its frames, which the server made when the session ended and keeps for that page alone ([front-channel logout](contexts/oauth.md#front-channel-logout)); it never reads them from its own address or from anything the browser could change. It loads each in a hidden, sandboxed frame and says that the person's applications are being told. When every frame has loaded or five seconds have passed, it goes on: with `continue=logout` in its address to `/t/{slug}/oauth2/logout/finish`; with `continue=sessions`, when the person [signed one application out](#a-persons-sessions) of this browser's session, back to `/account/sessions`, which says the application was signed out; otherwise to the sign-in page, which says the person is signed out. Without frames it goes on at once.

**Coming back from a provider to a second factor.** When the provider is accepted and the sign-in asks for a second factor next, the page the provider sends the person back to goes to `/account/sign-in`, which asks for it, with nothing said against the provider.

**Signing in again.** `/account/sign-in?continue=security` starts a sign-in even when someone is signed in already, as `continue=authorization` does, and goes back to `/account/security` when it completes; `continue=profile` does the same for `/account/profile`, `continue=identities` for `/account/identities`, and `continue=data` for `/account/data`. The security page, the profile page, the linked identities page and the data page send the person there when a change needs [a recent sign-in](contexts/authentication.md#proving-oneself-again).

**Signing in for a device.** `/account/sign-in?continue=device` goes back to `/account/device` when the sign-in completes. The device page keeps a code given in its address, `?user_code=…`, in the browser's session storage while the person signs in, for that tab alone, and fills the field in with it when they come back.

**Stepping up to approve.** `/account/sign-in?continue=account` goes on with the sign-in in progress, or starts one, even when someone is signed in already, as `continue=authorization` does, and goes back to `/account` when it completes. The account page sends the person there when approving a backchannel authentication request [started a step-up](contexts/oauth.md#on-the-account-page): the sign-in page shows the step the step-up waits for.

Any other path under `/account` is answered with `404` by the server.

Every page first reads [the tenant's description](../api/interaction-api.md#the-tenants-description), `GET /interaction/tenant`, before it shows anything: the tenant's [brand](#the-tenants-brand) and whether it accepts registrations.

### Signing in

![The states of the sign-in page. When the page opens it is Asking. If a session exists it goes to Signed in. If a sign-in is in progress, or one is started, it shows a Step; a pending or rejected answer shows the form for the step named again. From a Step, a failed sign-in goes to Ended, a completed one to Signed in, and an expired one back to Asking. From Ended, the person starting again goes back to Asking. From Signed in, the page goes to the account page](../images/diagrams/sign-in-page-states.svg)

The page is a renderer for the answer of the interaction interface:

- On opening, it asks who is signed in. If nobody is, it asks where the current sign-in stands, and starts one if there is none. A reloaded page therefore continues where it was.
- It shows the form for the `step` in the answer: `identifier`, `password`, `webauthn`, `totp`, `hotp`, `text_message` or `enrollment`. A step the page does not know is shown as "this page cannot continue this sign-in", never guessed at.
- The `totp` form asks for the code the person's authenticator application shows, in one field with `autocomplete="one-time-code"` and a numeric keyboard on phones, and offers to start again with another identifier.
- The `identifier` step also offers a passkey, in a browser that can use one: a button, "sign in with a passkey", and, where the browser supports conditional requests, the passkeys it holds offered in the identifier field itself (`autocomplete="username webauthn"`). Either asks the server for [the passkey challenge](../api/interaction-api.md#signing-in-with-a-passkey); a passkey that answers signs the person in with nothing more. The conditional request is abandoned as soon as the person types an identifier, presses the button or leaves the step. Asking for the challenge changes the sign-in, so an identifier sent at that same moment can be answered `authentication.transaction_modified_concurrently`; the page then sends the identifier once more, since the first was not taken. Only the identifier is sent again: it counts no attempt.
- The `webauthn` step is one button, "use the security key". Pressing it asks the server for [the challenge](../api/interaction-api.md#the-webauthn-step), then the person's authenticator through the browser, and sends the answer. When the authenticator gives none, because the person cancelled or it timed out, nothing is sent and the page says the key did not answer; a browser that cannot use security keys is told so.
- The `hotp` form asks for the code the person's token shows, as the `totp` form does. Below a rejected code it offers "my token's codes are not accepted", which shows two fields, "a code" and "the next code", for the person to press their token twice and [resynchronize it](../architecture/contexts/authentication.md#the-hotp-step) (Issue-190).
- The `text_message` step shows "Text a code to my number ending in 78" with the hint the server gives once a code is asked for, and one field for the code with `autocomplete="one-time-code"` and a numeric keyboard on phones. Nothing is sent until the person presses the button, so a reloaded page sends no text; "send another code" is offered after 30 seconds (Issue-190).
- The `totp` form, the `hotp` form, the `text_message` step and the `webauthn` step also offer "use a recovery code instead". It changes the form, in place, to one field for a recovery code, with no numeric keyboard and no automatic capitals or corrections, submitted to the `recovery_code` substitute; a way back to the code of the application, or to the security key, is offered too. A rejected recovery code shows the generic "that did not work" message on the recovery code form.
- A `rejected` answer shows the same form again with one message, "that did not work", whatever the reason. The page has no way of knowing the reason and does not try.
- "Use another address" on the password step abandons the sign-in and starts a new one.
- When the tenant [routes by domain](#being-sent-to-ones-organizations-provider), the `identifier` step asks for the route of what was typed before it submits it.
- The `identifier` step also offers a code or a link by email when the tenant [offers them](../api/interaction-api.md#signing-in-with-a-code-or-a-link-by-email), as [the next section](#signing-in-with-a-code-or-a-link-by-email) says, and a code by text message when the tenant offers it, as [its own section](#signing-in-with-a-code-by-text-message) says.
- The `identifier` field takes a phone number too, in a tenant that turned phone numbers on: `+55 11 91234-5678` is sent as typed, and the server reads it as a number because it starts with `+` (Issue-190).
- The `enrollment` step, for a person whose tenant requires a second factor and who has none, sets one up, as [its own section](#enrolling-a-second-factor-during-a-sign-in) says.
- The `new_password` step, for a person who signed in with a temporary password, asks for a new one, as [its own section](#choosing-a-new-password-at-a-sign-in) says.
- A sign-in that expired while the person was typing is started again, and the page says so.
- Under the heading, the page shows the tenant's message on the sign-in page in the language it is shown in, when the tenant wrote one in that language, as text.
- At its end, "No account yet? Register" links to the registration page, only when the tenant accepts registrations. A closed tenant's sign-in page offers no registration ([Decision 0129](../decisions/0129-a-tenants-brand.md)).

### Signing in with a code or a link by email

When the tenant offers them, read from `GET /interaction/sign-in/alternatives` when the page opens, the `identifier` step shows two more buttons under the identifier field, "Email me a code" and "Email me a link". They are shown only while the sign-in is at its first step, like the identity providers. Each uses the address typed in the identifier field; with nothing typed, the page asks for the address first and sends nothing.

- **A code.** The page asks for it, then shows one field for the code, with `autocomplete="one-time-code"` and a numeric keyboard on phones, and one message whatever the address: "if this address has an account here, we sent it a code". The person can ask for another code, which replaces the first, or use another address, which starts a new sign-in. A rejected code shows "that did not work" on the same form.
- **A link.** The page asks for it and says, whatever the address: "if this address has an account here, we sent it a link; open it in this browser within ten minutes". It offers to send another link, or to use another address.

The page sends the language it is being shown in as `locale`, so the message arrives in that language when the person has none of their own.

`/account/sign-in-link`, the page the link opens:

- reads the token from after `#` once and takes it out of the address at the same moment, so that it does not stay in the browser's history;
- asks where the sign-in of this browser stands. When this browser has no sign-in in progress, it says the link works only in the browser where it was asked for, within ten minutes, and offers to sign in; it sends nothing;
- otherwise presents the token, and goes on as a sign-in does: to `continue` or the account page when the person is signed in, and to `/account/sign-in` when a second factor is asked for next, which shows it;
- says "that link did not work", with a way to sign in, when the token is rejected or the sign-in has moved on, in the same words whatever the reason.

### Signing in with a code by text message

When the tenant offers `text_message_code`, the `identifier` step shows "Text me a code" beside the email buttons, while the sign-in is at its first step. It uses what was typed when it starts with `+`, and otherwise asks for the number in a field of its own with `type="tel"` and `autocomplete="tel"`. A number the server refuses as malformed, or of a country the tenant does not list, is said next to the field, since it says nothing about anyone. Otherwise the page shows one field for the code, with `autocomplete="one-time-code"`, and one message whatever the number: "if this number belongs to an account here, we texted it a code". The person can ask for another code after 30 seconds, or use another number, which starts a new sign-in. A rejected code shows "that did not work" on the same form.

### Enrolling a second factor during a sign-in

When the answer names the `enrollment` step, the sign-in page says that the organization requires a second factor and that the person has none yet, and offers what [the server lists](../api/interaction-api.md#enrolling-a-second-factor-during-a-sign-in): "set up an authenticator application", "add a security key" and "add a passkey", the last two only in a browser that can use one. It offers to start again with another identifier too; it never offers to go on without a factor, since there is no way to.

- **An authenticator application.** The page begins the enrollment and shows the QR code, drawn in the page from the `otpauth://` address as [the security page](#a-persons-own-factors) draws it, the secret as text in groups of four, and one field for the code the application shows, with `autocomplete="one-time-code"` and a numeric keyboard on phones. A rejected code shows "that did not work" on the same form, the QR code still shown, and the person types the code again. "Choose another way" goes back to the choice.
- **A security key or a passkey.** The page asks for a name, as the security page does, then begins the registration and asks the authenticator through the browser. When the authenticator gives no answer, nothing is sent and the page says the key did not answer; a rejected answer shows "that did not work", and pressing the button again begins a new registration.
- **The recovery codes.** When the answer that completes the sign-in holds recovery codes, the page shows them once, in a list the person can copy, as the security page does, with a button the person presses once they have kept them. Only then does it go on, to `continue` or the account page. Leaving the page forgets them; the person can make a new set from the security page.
- `authentication.enrollment_not_needed` means the person has a factor by now: the page says so and starts the sign-in again, which asks for it.

### Choosing a new password at a sign-in

When the answer names `new_password`, the person signed in with a [temporary password](contexts/credential.md#temporary-passwords) an administrator gave them. The page says so, "Your password was given to you by an administrator. Choose your own to go on", and shows one field for the new password, with `autocomplete="new-password"`, and a button. What is wrong with a password, the policy's length, the temporary one used again or a breached one, is said next to the field, and the person types another; the sign-in still waits. Once accepted, the page goes on as for any completed sign-in. There is no way past the step but choosing; "start again" abandons the sign-in.

### Signing in through an identity provider

When the tenant [offers identity providers](contexts/federation.md#signing-in-through-a-provider), the sign-in page lists them under the first form, each as a button, "Continue with" and the provider's name. They are shown only while the sign-in is at its first step: a provider is chosen at the start or not at all.

Choosing one asks the server for the address at the provider and sends the browser there. The page refuses to go anywhere that is not an HTTP or HTTPS address.

A [directory](contexts/federation.md#signing-in-through-a-directory) is different: nobody leaves for it. Choosing one shows a form on the same page, "Username at" and the directory's name, and a password, with a way back to the other ways of signing in. What it answers is shown like the answer to a password of Hodor's own: "that did not work", or how long to wait after too many attempts.

The provider sends the person back to `/account/providers/{alias}/callback`. That page:

- reads the code and the state from its address once and takes them out of the address at the same moment, so that the code does not stay in the browser's history;
- presents them to the server, from Hodor's own origin, and goes on to the account page when the person is signed in;
- sends the person back to the sign-in page otherwise, with one message, "that did not work", or "the sign-in was not finished at the provider" when the provider sent no code. It asks the server nothing in that second case;
- sends the person back to the sign-in page, in the same sign-in, with "you already have an account with the address you use at" and the provider's name, "sign in to it to link" the provider, when the answer says [a link waits](../api/interaction-api.md#when-a-link-waits). The sign-in page shows its first form, the identifier, with its passkey and its providers, and the person signs in to their account; the identity is linked when that sign-in completes ([linking at a sign-in](contexts/federation.md#linking-at-a-sign-in)). A directory's form answered so shows the same message in place of "that did not work", and the identifier form in place of the directory's, since the account is proved with its own way in.

A SAML identity provider does not send the person back with a code: it posts its response to Hodor's [assertion consumer](contexts/federation.md#when-the-response-arrives), which checks it, keeps its answer and sends the browser to the same page with `binding=saml`, the state and a receipt in the address. The page then takes the state and the receipt out of the address in the same way and presents those two. An address with `binding=saml` and no receipt is one the assertion consumer could not use, and the page says "that did not work" without asking the server anything. Apple posts its answer to the provider's [form post address](contexts/federation.md#when-apples-answer-arrives) the same way, which sends the browser here with `binding=form_post`, the state and a receipt, and the page does the same with them.

The page decides nothing and shows nothing of what the provider sent.

### Being sent to one's organization's provider

A tenant's [routing rules](contexts/federation.md#routing-and-home-realm-discovery) choose, for a sign-in, which providers the page offers and whether Hodor's own ways are allowed: the identifier and the password, a passkey, a code or a link by email. The page follows the route the server answers ([the route of a sign-in](../api/interaction-api.md#the-route-of-a-sign-in)) and decides nothing itself.

**When the page opens**, it asks for the route before an address, `GET /interaction/sign-in/route`, beside the alternatives. While the sign-in is at its first step:

- the buttons of providers are the route's providers, in its order, in place of every provider of the tenant;
- when the route does not allow Hodor's own ways, the page shows no password, no passkey and no code or link by email. With `by_address`, it still shows one field, "Email address", whose button asks for the route of what is typed; without it, it shows the providers alone;
- when the route allows Hodor's own ways, the page is as it was, with the route's providers.

**When the person types an address** and the route said `by_address`, the page asks for the route of what was typed, `POST /interaction/sign-in/route`, before it submits the identifier:

| The route of the address | What the page does |
|---|---|
| Not routed, or routed with Hodor's own ways and no provider | Submits the identifier and goes on to the password, as without rules |
| One provider, without Hodor's own ways | Says "Taking you to {provider}" and chooses that provider at once, as its button would. A directory shows its form instead, the address filled in as the username |
| Several providers, or a provider with Hodor's own ways | Shows "Your organization signs you in with:" and the route's providers as buttons; when Hodor's own ways are allowed, also "Continue with a password", which submits the identifier. "Use another address" goes back to the field |
| No provider and no Hodor's own ways | Says "Your organization's sign-in is not available right now. Ask your administrator." and offers to use another address |

A refusal of the identifier step, `authentication.method_not_offered`, which the page meets only when the rules changed while it was open, is shown as the route of the address would be: the page asks for the route again and follows it. Asking for a code or a link by email for such an address is refused the same way, and the page says "Your organization signs you in with its own provider" and asks for the route.

**With a hint.** When the address of the page carries `login_hint` holding an `@` and the route said `by_address`, the page asks for the route of that address when it opens; otherwise, when it carries `domain_hint`, the route of that domain. The address, which names the person, comes before the domain. It follows the route at once only to one provider without Hodor's own ways. Otherwise it shows the field, with the `login_hint` filled in, and follows the route of what is typed as above. A `domain_hint` that is not a domain is ignored.

**On registration and recovery.** A registration or a recovery asked for with an address the rules send to its organization's provider is refused with `authentication.method_not_offered`: the page says "Your organization signs you in with its own provider", with a link to the sign-in page.

### Asking for consent

When a third-party application asks for access the person has not agreed to, the [authorization endpoint](contexts/oauth.md#asking) sends the browser to `/account/consent`. The page:

- reads what the request asks for. Without a request waiting for this browser, it says there is nothing to answer and offers the account page;
- names the application, in the heading: "Billing wants to access your account";
- when the application's request names an [organization](contexts/oauth.md#the-organization-of-a-sign-in), names it under the heading, "For Acme Corporation", beside the organization's logo when it has one. The logo is the one the tenant gave the organization, served by Hodor ([logos](contexts/tenant.md#logos)); its name is shown as text;
- for an application that [registered itself](contexts/oauth.md#a-registered-client), names it by the name it gave itself, shows its logo beside the heading, says below it that the application named itself and the tenant has not checked who it is, and links to its home page, privacy policy and terms of service when it named them. The logo is an image of the application's choosing at an HTTPS address, loaded without a referrer, and the links open in a new tab without one. The pages' content security policy lets images come from any HTTPS address for this;
- lists what it asks for, one line per scope. The scopes of OpenID Connect are worded by the page in the person's language: `openid` "know who you are", `profile` "see your name and username", `email` "see your email address", `address` and `phone` likewise. A scope of a resource server shows the description its administrator wrote, with the resource server's name; that text is shown as text, never as markup;
- says so plainly when the application asks for offline access: "keep this access when you are not using it";
- from Issue-197, shows each of the request's [authorization details](contexts/oauth.md#what-the-person-is-asked) under the scopes, as a card of its own: the type's name as its heading, with the resource server's name, then the summary in the page's language, otherwise in English, its words as text and each value of the application quoted in a monospaced style of its own, a missing one as "not given"; under it, in one of the browser's own disclosure elements, "What the application sent", every member by its path and value. Nothing of it is markup. The device page and the account page's sign-ins waiting show the details the same way;
- offers two buttons, "allow" and "deny". Neither is chosen for the person: nothing is answered until one is pressed;
- sends the answer, then goes where the answer says, which is only ever an address of the tenant's own authorization endpoint, as after a sign-in.

**Requests through the backchannel.** Above the applications, the account page lists the [backchannel authentication requests](contexts/oauth.md#on-the-account-page) waiting for the person, when there are any, under "Sign-ins waiting for you": for each, "Call centre asks you to approve a sign-in", the scopes worded as on the consent page, offline access said plainly, the binding message under "It shows this message:", as text, and until when it waits; and two buttons, "Approve" and "Deny". Nothing is answered until one is pressed. After "Approve", the page says the sign-in was approved, or, when the session is not enough, goes to `/account/sign-in?continue=account` for what it lacks and comes back to the account page, where the person presses "Approve" again; when the person cannot reach what the approval needs, the page says so and offers only to deny. After "Deny", the page says the request was denied. A request answered or expired in the meantime is taken off the list, with a notice that it no longer waits.

The account page lists the applications the person agreed to, each with what it may do and until when, and a button, "withdraw", that asks nothing more: a withdrawn agreement only means the application asks again. Under them, the history of their agreements, from `GET /interaction/consents/history`, is folded in one of the browser's own disclosure elements, "History of your agreements", shown only when there is one: each entry says what happened, "You agreed to Billing", "You refused Billing", "You withdrew Billing" or "An administrator withdrew Billing", when, and the scopes it was about, by name. It is read only. Beside an application that named a [login initiation address](contexts/oauth.md#the-login-initiation-address), a link, "sign in at Partner portal", starts a sign-in there: it opens the address the server gave, with the tenant's issuer as `iss`, in a new tab without a referrer. The page shows the link only when that address is HTTPS, and builds nothing of it itself.

### The device page

A device without a keyboard, a television or a command-line tool, shows the person a code and the address `/t/{slug}/account/device` ([the device authorization grant](contexts/oauth.md#the-device-authorization-grant)). The page:

- sends a person who is not signed in to sign in first, and comes back;
- asks for the code in one field, "Code shown on your device", that takes it in any case, with or without the hyphen. A code in the page's address, from `verification_uri_complete`, is filled in, and nothing more: the person still presses "Continue";
- after "Continue", shows what the code is for, in the heading: "Living-room television wants to sign in as you", the scopes worded as on the consent page, offline access said plainly, and a warning in its own box: "Only go on if you started this on your own device and it shows WDJB-MJHT. If someone sent you this code, deny it.";
- offers two buttons, "Allow" and "Deny". Neither is chosen for the person;
- after "Allow", says that the device is signed in and the person can go back to it; after "Deny", that the device was refused. Either way the code is used, and the field is offered again for another;
- says, for a code that is unknown, expired or already used, that it does not match any device waiting, and to check it against the device, with nothing that tells which; and when too many codes were typed from the address, how long to wait.

The page's words are its own, in English and Brazilian Portuguese, kept apart from the other pages' messages in `frontend/auth-ui/src/pages/device-messages.ts`.

### Registering and recovering

In a tenant that does not accept registrations, as [its description](../api/interaction-api.md#the-tenants-description) says, the registration page asks for nothing: it says that the tenant creates its accounts itself and that an administrator can invite the person, and links to the sign-in page. The server refuses a registration of a closed tenant anyway, with `authentication.registration_closed`; the page only stops offering it.

Asking shows the same message whatever the address: "if this address can be used, a message is on its way". The page sends the language it is being shown in as `locale`, so the message arrives in that language.

The link in the message carries its token after `#`, which a browser never sends to a server. The page that finishes reads it from there and sends it in the body of its one request. The token never goes into storage, into another address or into a log.

Finishing signs the person in, through what their sign-in still asks ([Decision 0119](../decisions/0119-the-account-pages-completed.md)). The answer has the shape of every sign-in answer:

- `completed`: the person is signed in, and the page goes to `continue` when the answer carries it, as after any sign-in, otherwise to the account page;
- `pending`: the person has more to give, their second factor or, under a tenant that requires one, a factor to set up. The page goes to `/account/sign-in`, which finds the sign-in in progress and shows its step;
- `failed`: no sign-in could be started. The page sends the person to sign in, with a message saying the account is ready or the password was changed, as before.

### Accepting an invitation

`/account/accept-invitation`, the page the link of an [invitation](../architecture/contexts/authentication.md#invitations-to-an-organization) opens, reads the token from after `#` and asks what it is for. It shows the organization and the address, then one of three things:

- the address has no account: a form to choose a password and, optionally, a name, which creates the account and the membership, then sends the person to sign in;
- the address has an account and the person is signed in as it: one button, "join", which makes the membership and sends them to their account page;
- the address has an account and nobody is signed in: a way to sign in, and the advice to open the link in the message again once signed in; the token is never kept anywhere, so the page cannot come back to it by itself;
- another account is signed in: what to do, and a way to sign out.

A link that no longer works says so, in the same words whatever the reason.

### A person's own factors

`/account/security` shows the person's second factors and lets them change them, by the rules of [the authentication context](contexts/authentication.md#a-persons-own-factors). The account page links to it.

| Part | What the person sees and does |
|---|---|
| Authenticator application | Whether one is in use. Setting one up shows a QR code and the secret as text, in groups of four, then asks for a code; removing one asks to confirm first. Not shown when the installation offers none |
| Security keys and passkeys | Each key with its name, whether it is a passkey, when it was added and last used. Adding a security key or a passkey asks for a name and then for the key; a key can be renamed and removed, removing after confirming |
| HOTP token | Whether one is in use. Setting one up shows a QR code of the `otpauth://hotp/` address and the secret as text, then asks for a code; "resynchronize" asks for two codes in a row; removing asks to confirm first. Not shown when the installation offers none. Issue-190 |
| Phone number | In a tenant that turned phone numbers on: the person's number, or "Add a phone number". Adding asks for the number in a field with `type="tel"` and `autocomplete="tel"`, texts a code, and asks for it; a new number replaces the one before. Removing asks to confirm first. Before the person adds one, the page says in a warning that a text message is the weakest second factor, that whoever takes over the number receives its codes, and offers a security key or an authenticator application instead. Issue-190 |
| Recovery codes | How many unused codes are left. Generating a new set, after confirming, shows it once |
| A recent sign-in | When changes need the person to sign in again, a notice says so, with a button to the sign-in page; the change buttons appear when the sign-in is recent |

Recovery codes made with the first factor, or on request, are shown once in a list the person can copy, with a button the person presses once they have kept them. Leaving the page forgets them.

The QR code is drawn in the page from the `otpauth://` address as an SVG of squares, with the `qrcode-generator` library (MIT, no dependencies): no image is fetched, no markup is made from text, so the [Content Security Policy](#content-security-policy) is unchanged. The address never leaves the page.

### A person's account

The person changes their own email address and password, by the rules of [the authentication context](contexts/authentication.md#a-persons-address-and-password):

| Part | Page | What the person sees and does |
|---|---|---|
| Email address | `/account/profile` | Their primary address, from the profile, and "Change address": a field for the new address. A change needs a recent sign-in, as a change of factors does: without one, a notice and a button to sign in again, which comes back to the profile page. After asking, the page says "if this address can be used, a link is on its way to it; your address stays as it is until you follow it", the same whatever the address |
| Confirming the address | `/account/confirm-email` | Opened from the link in the message, signed in or not, on any device. It reads the token from after `#`, sends it at once, and says the address is now the account's, or that the link no longer works, in the same words whatever the reason |
| Password | `/account/security` | "Change password": the current password and the new one, with `autocomplete="current-password"` and `"new-password"`. A wrong current password is said next to its field; what is wrong with the new one, next to its own. Once changed, the page says the person's other sessions were ended |

The token of the link never goes into storage, into another address or into a log, as for recovery.

### A person's own attributes

`/account/attributes` shows every [custom attribute](contexts/identity.md#custom-attributes) of the tenant's schema, in the order the schema lists them, by its display name. The account page links to it.

| Attribute | What the person sees |
|---|---|
| Editable by the person, `text` with allowed values | A list to choose from, with an empty choice |
| Editable by the person, `text` | A text field, as long as the attribute allows |
| Editable by the person, `integer` | A number field, within the attribute's bounds |
| Editable by the person, `date` | A date field |
| Editable by the person, `boolean` | A choice of yes and no, with an empty choice |
| Editable by administrators only | Its value as text, or "not set", which the person cannot change |

A required attribute is marked so. Saving sends the values of the attributes the person may edit, all together; an attribute the server refuses is marked next to its field, by its code: a value that breaks the attribute, an attribute that is required, or one the person may not edit, which a page loaded before the schema changed could send. A page with no attribute the person may edit has no save button, and a tenant without attributes is told it has none.

### A person's sessions

`/account/sessions` lists the person's sessions that are still active, newest first, by the rules of [the session context](contexts/session.md#a-persons-own-sessions) and [signing an application out](contexts/oauth.md#signing-an-application-out-of-a-session). The account page links to it.

| Part | What the person sees and does |
|---|---|
| A session | Its device, as words the page reads from the browser's description, such as "Firefox on Linux", or "an unknown device"; the address it started from; when it started and when it was last used. The session of this browser is marked "this browser" |
| Its applications | The applications signed in with it, by name, each with a button, "Sign out of Billing". A session with none says so |
| Ending it | "End this session", beside every session but this browser's, which the account page signs out of. Asks nothing more |
| Ending the others | "End every other session", when there are others. Asks nothing more, and says how many ended |

Signing an application out of this browser's session goes through `/account/signed-out?continue=sessions` when the server kept a frame for the application, as [telling the applications](#the-pages) says, and comes back here; otherwise the page says at once that the application was signed out, and that it may sign the person in again without asking while their session lasts. A session or an application gone in the meantime is taken off the list, with a notice that it was no longer there.

The page reads the device from the description and nothing else: the browser's name, Edge, Opera, Firefox, Chrome or Safari, and its system, Windows, macOS, iOS, Android, ChromeOS or Linux, each the first it recognizes. It shows the description as text, never as markup.

#### Places, devices and recent sign-ins

Issue-193 adds to the page, by the rules of [a session's device and place](contexts/session.md#a-sessions-device-and-place) and [the history of sign-ins](contexts/session.md#the-history-of-sign-ins) ([Decision 0138](../decisions/0138-session-limits-and-devices.md)). Not built yet.

| Part | What the person sees and does |
|---|---|
| The place of a session | The region then the country, "near São Paulo, Brazil", where São Paulo is the region the database names, never a city, or "near Brazil" when only the country is known, the country named in the page's language from its code. Nothing when no place is known. A sentence under the list says that places are guessed from addresses and may be wrong |
| A trusted device | "Trusted device" beside a session whose device the person trusts, as Decision 0137 (Issue-192) defines trust; the devices themselves are on the devices page of Issue-192 |
| The same browser | "This browser" on the current session, as before, and "this browser, an earlier sign-in" on another session of the same device, which a sign-in before Issue-193 may have left |
| A notice after the limit | When the person arrives from a sign-in that ended sessions to make room under the tenant's limit, the account page says "You were signed in on too many devices: your oldest session was ended." and links here |
| Recent sign-ins | A disclosure element, folded, "Recent sign-ins": the person's latest 100 lines, newest first, each with when, the device in words, the address, the place, how they signed in, in words such as "password and a code", and what happened: signed in, proved themselves again, or refused because they were signed in on too many devices; a line whose session is still active says so, and one that ended sessions says how many. A sentence says that a sign-in they do not recognize is a reason to end that session and change their password |

### Refused or signed out by the session limit

When the tenant [limits concurrent sessions](contexts/session.md#concurrent-sessions), the sign-in page says what happened. Issue-193, not built yet.

| Situation | What the sign-in page says |
|---|---|
| The sign-in answers `refused` with `session_limit_reached` | "You are signed in on too many devices. Acme lets you be signed in on at most 3 at once. Sign out on one of them, or wait for one to end, then sign in again.", with the tenant's name and the `maximum` of the answer, and a button to sign in again. The person is not signed in, and an application that waits is not answered |
| `GET /interaction/session` answers `401` with `session.ended_by_limit` | "You were signed out here because your account signed in on another device, and Acme limits how many devices you can be signed in on at once.", above the form of the first step |

The words are the pages' own, in English and Brazilian Portuguese, as every message is.

### A person's linked identities

`/account/identities` lists the identities of other [identity providers](contexts/federation.md#links) linked to the person's account, by the rules of [linking from the account page](contexts/federation.md#linking-from-the-account-page). The account page links to it.

| Part | What the person sees and does |
|---|---|
| A linked identity | The provider's name, when it was linked and when it last signed the person in. Never the subject |
| Unlinking | "Unlink Google", beside each. Needs a recent sign-in, as a change of factors does. Refused, and said so, when it is the person's last way in |
| Linking | A button for each provider the tenant offers that a person leaves for, "Link Google". Needs a recent sign-in: without one, a notice and a button to sign in again, which comes back here (`continue=identities`) |
| A recent sign-in | When linking or unlinking needs the person to sign in again, a notice says so, with a button to the sign-in page |

Linking asks the server for the address at the provider and sends the browser there, as signing in through a provider does. The provider sends the person back to `/account/providers/{alias}/callback`, the page of every answer of that provider. The page tells a link from a sign-in by the state the provider sent back: the state of a link starts with `link-`. For a link it reads the code and the state, or the state and the receipt for SAML and Apple, takes them out of the address at the same moment, and presents them to `POST /interaction/links/{alias}/callback`, with the session's CSRF token. Then it goes to `/account/identities`, which says the identity was linked, that it belongs to an account already, or that it did not work, in the same words whatever else the reason.

### A person's data

`/account/data` gathers what the person may do with their data, by the rules of [a person's data](contexts/identity.md#a-persons-data) ([Decision 0122](../decisions/0122-a-persons-data-exported-and-erased.md)). The account page links to it.

| Part | What the person sees and does |
|---|---|
| Downloading | "Download your data": what the file holds, in a sentence, and a button. It asks `GET /interaction/data` and saves the answer as `hodor-<tenant>-data.json`, made in the page from the answer, which is never shown as markup. Needs a recent sign-in |
| Deleting | "Delete your account": what is deleted, what the audit log keeps, and how long the tenant waits, read from `GET /interaction/deletion`: "your account is deleted in 14 days; signing in before then keeps it", or, with a grace of 0, "your account is deleted within minutes". A field asks to type `delete`, and the button stays disabled until the field holds it. Needs a recent sign-in |
| After asking | Every session of the person has ended, this one included: the page shows when the deletion is due, says a message is on its way to their address, and offers only to sign in, which keeps the account |
| A recent sign-in | When downloading or deleting needs the person to sign in again, a notice says so, with a button to the sign-in page, which comes back here (`continue=data`) |

### What a person is told when something goes wrong

The pages show their own words, chosen by the `code` of the [problem document](../api/api-spec.md#conventions-for-the-json-apis), never the server's `detail`. A code the pages have no words for is shown as "something went wrong", with the request identifier to quote.

| Code | What the page says |
|---|---|
| `authentication.too_many_attempts` | Too many attempts; when to try again, from `Retry-After` |
| `authentication.registration_closed` | This organization does not accept registrations |
| `authentication.verification_token_invalid` | The link was already used or has expired; how to ask for a new one |
| `authentication.method_not_offered` | This way of signing in is not offered here |
| `authentication.enrollment_not_needed` | The person has a second factor now and is to sign in again to use it; the page starts the sign-in again, which asks for it |
| `credential.password_too_short`, `credential.password_too_long`, `credential.password_is_own_name`, `credential.password_reused`, `credential.password_breached` | What is wrong with the password, next to the field |
| `credential.breach_check_unavailable` | The password could not be checked; try again in a moment |
| `identity.display_name_invalid` | The name cannot be used, next to the field |
| `credential.current_password_wrong` | The current password is not right, next to its field |
| `identity.email_invalid` | That is not an email address, next to the field |
| `identity.identifier_duplicate` | That is the address the account has already, next to the field |
| `credential.hashing_overloaded` | The server is busy; try again in a moment |
| `authentication.recent_sign_in_required` | Sign in again to make this change, with a button to do it |
| `authentication.last_second_factor` | This is the last second factor and the organization requires one; add another first |
| `credential.totp_code_wrong` | That is not the code the application shows |
| `credential.totp_enrollment_not_found` | Setting up took too long; start again |
| `credential.webauthn_name_invalid` | The name cannot be used, next to the field |
| `credential.webauthn_registration_refused`, `credential.webauthn_credential_exists` | The key could not be added, or is added already |
| `session.not_found`, `oauth.application_not_signed_in` | The session, or the application in it, is no longer there; the list is read again |
| `federation.identity_already_linked` | That identity is linked to an account already |
| `federation.link_refused` | Linking did not work |
| `federation.last_way_in` | This is the last way to sign in to the account; set a password or link another identity first |
| `federation.link_not_found` | The link is no longer there; the list is read again |
| `identity.deletion_not_confirmed` | Type `delete` to confirm, next to the field |
| `identity.invalid_transition` | The account cannot be deleted from here; an administrator can |
| No answer at all | The server could not be reached |

## Language

The pages exist in English (`en`) and Brazilian Portuguese (`pt-BR`). The language is the one the person chose on the pages in this browser, when they chose one; then the first of the languages an application asked for with `ui_locales` that the pages have; then the first of the browser's preferred languages that they have; anything else falls back to the tenant's [default language](contexts/tenant.md#the-brand), English unless the tenant chose Brazilian Portuguese. All copy lives in one file per language, and a test fails if one language has a message the other lacks.

**Choosing.** Every page ends with a select field of the browser's own, "Language", offering "English" and "Português (Brasil)", each written in its own language. Choosing one shows the page in it at once, without loading it again, and remembers it in the browser's local storage under `hodor-pages-language`, for every tenant on this host ([Decision 0119](../decisions/0119-the-account-pages-completed.md)). Nothing is sent to the server: the language of a person's messages stays the one they registered with, and the pages send the language they show as `locale` where they ask for a message, as before. A browser that refuses local storage keeps the choice for the page it was made on.

## Appearance

The pages are built from the components of the [design system](../design/design-system.md): Astryx components under the Hodor theme, in its light or its dark mode.

**Choosing the appearance.** Every page ends, after the language, with a second select field of the browser's own, "Appearance": "Same as this device", "Light" and "Dark". Until the person chooses, the pages follow the device's setting (`prefers-color-scheme`), and change with it. A choice is shown at once and remembered in local storage under `hodor-pages-mode`, as the language is. Nine of them are used: `Card`, `Heading`, `Text`, `VStack`, `TextInput`, `CheckboxInput`, `Banner`, `Button` and `Link`. The pages reach them through a few parts of their own (`Frame`, `Form`, `Field`, `Notice`, `Submit`, `Words`), so that a page says what it shows and each Astryx component is configured in one place.

The styles are compiled files: Astryx's two style sheets, the compiled Hodor theme, and one small style sheet of the pages for the layout of a page. The pages' own code writes no inline style, and no theme is defined in the browser ([design system, section 10](../design/design-system.md#10-how-it-is-built)).

The fonts are IBM Plex Sans, bundled with the application and served by `hodor-server`. Nothing is loaded from another origin.

## The tenant's brand

Every page shows the tenant as its [brand](contexts/tenant.md#the-brand) says, read once from [its description](../api/interaction-api.md#the-tenants-description) when the page opens ([Decision 0129](../decisions/0129-a-tenants-brand.md)):

![How a tenant's brand reaches its pages: an administrator sets the brand through the administration interface, which checks the theme's contrast and writes the logo again, and stores both in the tenant; the hosted pages in the person's browser read the tenant's description, then load the logo and the theme's style sheet, both served by Hodor from the tenant's own addresses](../images/diagrams/tenant-brand.svg)

1. An administrator replaces the brand, through the console, the administration interface or `hodor-cli`. Hodor checks every pair of the theme's colors against level AA and refuses a theme that breaks one.
2. The administrator sets the logo as a PNG file. Hodor decodes it and writes its pixels again as a new PNG, which it stores.
3. The brand and the logo are kept with the tenant's data, in PostgreSQL, under the tenant's row-level security.
4. A page opens in the person's browser and reads the tenant's description: its name, whether it accepts registrations, its default language, its message on the sign-in page, and the addresses of its logo and its theme.
5. The page loads the logo and the theme's style sheet from those addresses, which are Hodor's, under the tenant. Nothing is fetched from another site.

- **The name** replaces the slug above every heading, "Organization: Acme", and in the title of the browser's tab. Until the description is read, and when it cannot be, the pages show the slug, as before.
- **The logo** is shown above the name, at most 48 pixels high and 160 wide, with an empty text alternative, since the name beside it says the same.
- **The theme's style sheet** is added to the page with a link element, before the page is shown. It sets the accent of the Hodor theme in both appearances, so the person's choice of light or dark still applies. Nothing else of the pages changes: their layout, their font and their other colors are Hodor's.
- **The message on the sign-in page** is shown under the sign-in heading, in the language of the page, as text.

The pages never build a style, a script or markup from what the tenant gave: the name and the message are text, the logo is an image Hodor wrote, and the theme is a style sheet Hodor wrote. The [Content Security Policy](#content-security-policy) is the same for every tenant.

Astryx made the pages heavier, because it ships one style sheet for all of its components and its components bring their shared machinery with them:

| File | Before Astryx | With Astryx |
|---|---|---|
| Style sheet | 29 kilobytes (6 compressed) | 495 kilobytes (55 compressed) |
| Script | 242 kilobytes (75 compressed) | 701 kilobytes (222 compressed) |

Both are files with the content in their name, kept by the browser for good after the first visit. Making them smaller (a style sheet holding only the components in use, built with `@astryxdesign/build`) is not done yet.

## Accessibility

- Every page can be used with the keyboard alone, in the order a person reads it.
- When a page opens or shows something else, focus moves to its heading, so that a screen reader announces it. When a form asks for something to be typed first, focus moves to that field instead: a person types the address, presses Enter, types the password and presses Enter.
- Every field has a visible label. An error about a field is tied to the field; an error about the whole form is announced as an alert.
- Fields carry the `autocomplete` values password managers rely on: `username`, `current-password`, `new-password`, `email`, `name`, `one-time-code`.
- Where the design system has no component, the pages use the browser's own control with a visible label: the select fields of the language and the appearance, and the disclosure element of the history of agreements.
- The pages are checked by an automated accessibility checker in the browser tests, against Web Content Accessibility Guidelines 2.2 level AA.

## How the pages are served

The application is built into a directory of static files: one `index.html` and files whose names carry a hash of their contents. `hodor-server` is told where that directory is with `HODOR_PAGES_DIRECTORY`.

| Request | Answer |
|---|---|
| `GET /t/{slug}/account` and the pages listed above, the one a provider sends people back to included, whatever its alias; on a tenant's host, `GET /account` and the same pages without `/t/{slug}` | `index.html`, the same for every tenant and every page. The application reads its base and the page from the address: a path that starts with `/t/{slug}/` names the tenant, and any other is on a tenant's host, whose tenant the server resolved from the host |
| `GET /auth-ui/assets/{file}` | A file of the application: a script, a style sheet, a font or an image |
| `GET /t/{slug}/branding/logos/{sha256}.png` | A [logo](contexts/tenant.md#logos) of the tenant or of one of its organizations, as Hodor wrote it |
| `GET /t/{slug}/branding/theme/{tag}.css` | The style sheet Hodor wrote from the tenant's [theme](contexts/tenant.md#the-theme), while the tag is the current theme's |

- The tenant is resolved as for every route under `/t/{slug}`, or by the host on a tenant's host ([how a request finds its tenant](contexts/tenant.md#how-a-request-finds-its-tenant)): a tenant that does not exist or is suspended gets the same answer as on any other route, not a page.
- On a tenant's host, the files of the application are answered at the same addresses, `/auth-ui/assets/{file}`, and the logo and the theme at `/branding/…`. The [tenant's description](../api/interaction-api.md#the-tenants-description) answers the addresses of the logo and the theme under the base of the address it was asked at.
- `index.html` is read once, when the server starts. A directory without it stops the server at startup with a message naming the directory.
- `index.html` is sent with `Cache-Control: no-cache`, so a browser always asks whether it changed. The other files are sent with `Cache-Control: public, max-age=31536000, immutable`: a changed file has another name.
- Without `HODOR_PAGES_DIRECTORY` the server serves no pages and both kinds of request are answered with `404`. The container image sets it; a server run from source serves pages only when the application was built and the setting points at the result.

The files of the application are the same for all tenants and contain nothing secret, so they are served outside `/t/{slug}`. A tenant's logo and theme are the tenant's own, so they are served under `/t/{slug}`, resolved as every route of the tenant is, and each address names its content: they are cached for a year, `public, max-age=31536000, immutable`, and a new logo or a new theme has a new address. An address that is not the tenant's current logo, one of its organizations', or its current theme is answered `404`.

### Content Security Policy

`index.html` is sent with this policy, which replaces the stricter one every other response carries:

| Directive | Value | Why |
|---|---|---|
| `default-src` | `'none'` | Nothing is allowed unless a line below allows it |
| `script-src` | `'self'` | Scripts come from files served by this server only. No inline script, no `eval` |
| `style-src` | `'self'` | Style sheets come from files served by this server only. No inline style |
| `font-src`, `img-src` | `'self'` | Same for fonts and images |
| `connect-src` | `'self'` | The pages may call this server only |
| `form-action` | `'none'` | No form is ever submitted by the browser itself: the pages send JSON. A form that escaped the scripts cannot put a password into an address |
| `base-uri` | `'none'` | The address that relative links start from cannot be changed |
| `frame-ancestors` | `'none'` | The pages cannot be shown inside another page |
| `require-trusted-types-for` | `'script'` | Text can never be turned into markup or script by assigning it to the page |
| `trusted-types` | `'none'` | No exception to the line above can be created |

**The signed-out page** is sent with this policy and one directive more, for that answer only: `frame-src`, naming the site (scheme, host and port) of each frame the server kept for it. Without frames there is no `frame-src`, and no frame can be loaded ([the policy of the signed-out page](contexts/oauth.md#the-policy-of-the-signed-out-page)). Being made for one browser's sign-out, it is sent with `Cache-Control: no-store` instead of `no-cache`.

The other headers every response carries stay as they are: `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy: no-referrer` and `Strict-Transport-Security`.

The browser tests fail if a page reports a violation of this policy.

A tenant's [brand](#the-tenants-brand) changes nothing of it: the logo and the theme's style sheet are files of the tenant served by Hodor itself, which `img-src 'self'` and `style-src 'self'` allow, and the page adds the style sheet with a link element, never with an inline style.

## Where the code is

| Path | What it holds |
|---|---|
| `frontend/auth-ui/src/` | The application: pages, the client for the interaction interface, the copy in both languages |
| `frontend/auth-ui/src/parts/` | The few parts every page is made of, each one an Astryx component configured for these pages |
| `frontend/auth-ui/src/themes/hodor/` | The Hodor theme: its source and, compiled from it by `npm run theme`, the style sheet and module the pages load |
| `frontend/auth-ui/browser-tests/` | The tests that drive a real browser against a running stack |
| `crates/protocol-http/src/pages.rs` | Serving `index.html` and the files, and the Content Security Policy |

The application is built with Vite and written in TypeScript. It has no router library and no state library: a page and one request at a time do not need them. Going from one page to another is an ordinary navigation of the browser, so every page starts from nothing and holds nothing over from the page before, except the language and the appearance the person chose, which local storage keeps.

### Working on the pages

```bash
cd frontend/auth-ui
```

```bash
npm ci
```

```bash
npm run lint && npm run typecheck && npm test
```

```bash
npm run build
```

The build writes `frontend/auth-ui/dist`. A server run from source serves it when `HODOR_PAGES_DIRECTORY` points there; since `index.html` is read when the server starts, the server is restarted after a build. The Compose stack builds the pages into the image by itself.

The browser tests run against a stack that is already up, with a tenant that accepts registrations ([local setup](../development/local-setup.md#running-the-browser-tests)):

```bash
npm run browser-tests
```

## How the pages are tested

| Layer | What it shows | Where it runs |
|---|---|---|
| Unit tests of the application | The client turns answers and problem documents into what the pages show; both languages have the same messages; each page renders the step it is given; the registration page an application opened says it goes back to the application, in both languages, and links to sign in for the application; the sign-in page follows a route: the route's providers in place of the tenant's, no password where the route allows none, the route of a typed address asked before the identifier, one provider chosen at once, a choice of several, a route that offers nothing, and the hints; the pages show the tenant's name, logo and message from its description, offer no registration when it is closed, add the theme's style sheet with a link element and never a style, and fall back to the tenant's default language; the consent page names the organization of the request with its logo; the backgrounds the server checks a theme against are those of the compiled Hodor theme | `npm test` in `frontend/auth-ui`, with no server |
| Tests of the HTTP layer | The listed pages get `index.html` with the policy above, other paths get `404`, files get the right caching, and a path cannot climb out of the directory; a tenant's logo and theme are served with their type, policy and caching, only under their own tenant and only while current, and the theme's sheet holds nothing but the five properties | `cargo test`, with a directory made by the test; Node.js is not needed |
| Tests of the server binary | The real `hodor-server` serves the pages of the directory it is given, serves none without the setting, and refuses to start with a directory that has no application | `cargo test`, with a directory made by the test |
| Browser tests | A person registers, reads the message, chooses a password, signs in and signs out; recovers a password; is refused with a wrong password; signs in with the keyboard alone; registers a security key and signs in with it, and registers a passkey and signs in with it alone, through virtual authenticators of Chromium; on the security page, as a person made through the development identity provider, sets up an authenticator application with a code computed by the test and keeps the recovery codes, is asked for its code at the next sign-in, is offered a new sign-in by `continue=security`, adds a passkey, generates new codes, renames and removes the passkey, and does all of it with the keyboard alone; signs in with a code sent by email, which a new sign-in rejects, and with a link sent by email, which signs nothing in when opened in another browser and is refused the second time; and, under a tenant's second factor policy, sets up an authenticator application from the secret beside its QR code, or a security key, while signing in, keeps the recovery codes, and is asked for it at the next sign-in; and, as a person an application asked for through the backchannel, reads the request's binding message and scopes on the account page, approves it, after which the application's poll gets the tokens, and denies another, after which the poll gets `access_denied`, the message by email naming the application and never the hint; and, on the account pages, sees two sessions with their devices and the applications signed in with each, signs one application out of one session while the other application stays signed in, ends the other session, reads the history of their agreements, links an identity of the development identity provider after signing in again and unlinks it, is refused unlinking the last way in of a person the provider created, chooses Brazilian Portuguese and the dark appearance and finds them again on the next page, receives a message when a second factor is added, and is signed in at the end of registration and of recovery, asked for their second factor after recovery when they have one; and, on the data page, downloads their data, whose file holds their address and attributes and nothing of another person, asks for their account's deletion, is signed out of every session, receives the message saying when it is due, and keeps the account by signing in again; and, under a rule of the tenant that sends a domain to the development identity provider, types an address of that domain and lands at the provider, types an address of another domain and is asked for the password, and does it with the keyboard alone; and, in a tenant with a brand, sees its name, logo and message on the sign-in page in the theme's accent, finds no link to register while the tenant is closed and a page that offers none, and, asked to consent for an application on behalf of an organization, sees the organization's name and logo. No page reports a Content Security Policy violation, a script error or an accessibility violation | Playwright with Chromium against the Compose stack, in continuous integration |

The browser tests read the messages from the development mail server of the Compose stack, as a person would read their mailbox, and sign in through [the development identity provider](../development/local-setup.md#the-development-identity-provider) of the same stack: created on the first visit, recognized on the second, refused when the address belongs to an account that exists, and told so when the person cancels.

## Not built yet

| Item | Planned in |
|---|---|
| Browsers other than Chromium in the browser tests | Hardening pass |
| Enrolling a second factor during a sign-in in the browser tests. Today the pages are checked by their unit tests, and the whole sign-in against the real server by the tests of the server binary | Issue-104 |
| The approximate place of a session, recognizing a device again, and the history of sign-ins | Issue-193 |
| Linking an identity through a directory | When it is asked for |
| Coming back to the security page, the profile page or the linked identities page after signing in again through an identity provider. `continue` is not carried through the provider, so the person comes back to the account page and opens the page again | With linking with proof of control, Issue-183 |
