# Decision 0119: A person sees each of their sessions with its device, its last activity and the applications signed in with it, and signs one application out of one session, its grants revoked and the application told through the back channel and, in this browser, the front channel; they read the history of their consents, link an identity of a provider after a recent sign-in and the provider's own proof, and unlink one that is not their last way in; the pages remember a language and an appearance in the browser; a second factor added is told by email; registration and recovery end signed in, through the steps the sign-in still asks

Status: Accepted (requested by the project owner's coordinator on 2026-12-04). It builds Issue-176 of [Milestone 23](../product/epics.md#milestone-23-the-consoles-completed), the last part of 0.7.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)).

## Context

The account pages let a person see that they are signed in, approve backchannel requests, withdraw a consent, and manage their profile, attributes, password and factors. The interaction interface could already list a person's sessions and end them, but no page used it. Issue-176 asks for the rest of what a person does with their own account (Requirement-Session-03, 04 and 06, for the person):

- sessions with their device and last activity, the applications signed in within each, and signing one application out: its grant ended, and back-channel and front-channel logout sent; ending a session;
- the history of consents, and revoking one;
- linked identities: linking another after proving both, and unlinking one that is not the last way in;
- a choice of language and a remembered theme;
- an email when a second factor is added;
- being signed in at the end of registration and recovery.

Its acceptance: a person never sees or ends another's session, consent or link; signing one application out leaves the others; linking never happens on an email address alone. Issue-177, a person's data exported and erased, builds on these pages.

Building it raised these questions:

- **What "an application signed in within a session" is.** Hodor has no record of an application session of its own. What it has are grants: each authorization code is issued under a grant that names the client, the person and the session it was made in, and back-channel and front-channel logout already find a session's clients by them.
- **What signing one application out ends.** The application's grants, its refresh tokens and its access tokens as far as Hodor answers for them; the application's own session, which only the application can end when it is told; and the person's session at Hodor, which the other applications share.
- **How the application is told.** Back-channel logout runs from the outbox in the worker, once per client and session; front-channel logout needs the browser that holds the session.
- **What the device of a session is.** The session keeps the address and the browser's description seen when it started. Places, devices recognized again and a history of sign-ins are Issue-193.
- **How linking is proved.** The person proves the account by being signed in; the external identity is proved by the provider. Both must belong to the same browser and the same moment, and the identity must be found by its subject, never its address. [Issue-183](../product/epics.md#milestone-24-every-provider-and-the-way-to-the-right-one) will link at a sign-in that collides with an existing account; this issue links from the account page, where the person is already known.
- **Where the provider sends the person back.** Each provider has one callback address, registered at the provider, which the sign-in page already uses.
- **What "the last way in" is.** A person may have a password, passkeys, security keys, an authenticator application and links.
- **Where a language and a theme are remembered.** The pages have no store of a person's preferences, and most pages are shown to people who are not signed in.
- **Whether being signed in at the end of recovery skips the second factor.** Recovery proves the mailbox and sets a password; it says nothing of a security key.

## Decision

- **The applications of a session are the clients with an active grant made in it whose scopes hold `openid`**, each once, named as the list of consents names them: the application's name, or a registered client's own name. `GET /interaction/sessions` answers them with each session. A grant revoked, for whatever reason, takes its client off the session's list until the client gets a new grant in the session.
- **Signing an application out of a session revokes every active grant of the person for that client made in that session**, with the reason `signed_out`, and records `oauth.application_signed_out` with the client, the person and the session. The person's session and the other applications' grants are untouched. `DELETE /interaction/sessions/{session_id}/applications/{client_id}` does it, for the person's own active session only; a session that is not theirs is answered as one that does not exist.
- **The application is told as when the session ends.** The worker's fan-out of back-channel logout hears `oauth.application_signed_out` as it hears `session.revoked`, and makes one delivery for that client, with the logout token of that session's `sid`. Deliveries are made once per event and client, no longer once per client and session: a client signed out of a session, which signs the person in again in it, is told again when the session ends. When the session is the browser's own and the client has a front-channel logout address, the server keeps one frame for it, and the page loads it through the signed-out page, which then comes back to the sessions page. Another session's browser is not here to load a frame, as for ending another session.
- **The device is read from the browser's description by the page**, as words such as "Firefox on Linux", with the address and the last activity the session already keeps. Nothing new is stored. The page decides nothing by it; an unknown description is shown as "an unknown device".
- **The history of consents is the history Hodor already keeps**, read at `GET /interaction/consents/history`: the person's latest 100 entries, given, refused and withdrawn, by whom and when, with the scopes. It is read only, as the history is.
- **Linking is begun from the account page after a recent sign-in**, the five minutes the changes of factors ask, and finished by the provider's answer in the same session. `POST /interaction/links/{alias}` keeps a pending authorization for the session and the person, as a sign-in keeps one for its transaction, and answers the address at the provider. The provider sends the person back to the provider's one callback page, which tells a link from a sign-in by its state: the state of a link starts with `link-`. The page finishes at `POST /interaction/links/{alias}/callback`, with the session's cookie and its CSRF token. The pending authorization is taken before anything is checked, and the answer is checked as for a sign-in: the state, the provider, PKCE, the nonce, the token's signature and issuer, and for SAML the receipt. The external identity is then found by its provider and subject only. One that belongs to anyone, this person included, is refused with `federation.identity_already_linked`; otherwise it is linked to the person of the session.
- **Linking is offered for the providers a person leaves for**: OpenID Connect, GitHub and SAML. A directory is not offered: a link through one would mean typing its password on the account page, which waits for a need.
- **A link has an identifier**, given when it is made, by which the page names it; the subject never leaves the server.
- **The last way in is kept.** Unlinking, also after a recent sign-in, is refused with `federation.last_way_in` when the person has no password, no passkey and no other link: a security key, an authenticator application and recovery codes are second factors and sign nobody in alone. An email code or link is not counted: whether a tenant offers it can change.
- **Linking and unlinking are recorded** as `federation.identity_linked` and `federation.identity_unlinked`, now with `through`: `sign_in` for the link a provider made when it created the person, `account_page` for the person's own.
- **The pages remember a language and an appearance in the browser**, in local storage, as the console remembers its mode. Every page ends with two of the browser's own select fields, the language, English or Brazilian Portuguese, and the appearance, the device's, light or dark. A chosen language comes before an application's `ui_locales` and the browser's languages. The choice belongs to the browser, not to the person: it is shown before anyone signs in, and nothing is sent to the server.
- **A second factor added is told by email**: the message `second_factor_added` goes to the person's primary address, in their language, when an authenticator application is confirmed, or a security key or a passkey is registered, on the security page or at the enrollment step of a sign-in. It is put in the queue right after the change, as `password_changed` is after a recovery. A person without an address gets none.
- **Registration and recovery end signed in, through the steps the sign-in still asks.** Completing either starts a sign-in for the person with the password proven, as a step-up starts one with the methods it carries: the identifier and password steps are satisfied, and the steps after them are asked as at any sign-in. A person with a second factor gives it on the sign-in page; a tenant that requires one asks a new person to set one up; a person with nothing more to give is signed in at once. The answer has the shape of every sign-in answer. Recovery still ends every session first. When no sign-in can be started, the answer says so and the person signs in as before.

## Consequences

- The account page links to two new pages, the sessions page and the linked identities page; the keyboard test walks them in order.
- An application signed out may sign the person in again without asking anything, while the person's session lasts: signing an application out ends what it holds, not the person's session. The page says so.
- `oauth.logout_delivery` is unique per event and client (migration 0169). A client signed out of a session that later ends gets a second logout token for the same `sid`, which it handles as a repeated one.
- `federation.external_identity` gets an identifier and `federation.pending_authorization` the person a link is for (migration 0170). A pending authorization is for a sign-in, by its transaction, or for a link, by its session.
- Completing registration and recovery answers `200` with a sign-in answer instead of `204`. The pages are their one client.
- A second factor added by an operator through `hodor-cli totp enroll` sends no message: the operator acts outside the person's pages.
- A browser shared by several people shares the language and appearance chosen in it.

## Alternatives considered

- **A record of application sessions in the session context**: it would duplicate what grants say, and the OAuth context would have to keep it in step with every code, refresh and revocation.
- **Signing an application out by ending the person's session and starting a new one**: it would sign every other application out too, which the acceptance forbids.
- **A second callback address per provider for links**: every administrator would register it at every provider, and a provider that allows one address only could not link.
- **Asking the server, on the callback page, whether a link waits**: two requests on every sign-in through a provider, and a race between a sign-in and a link begun in the same browser.
- **Linking from the account page with a directory's password**: a password of another system typed on Hodor's page, counted by its attempts, for no request yet.
- **Counting every factor as a way in**: a security key or an authenticator application alone signs nobody in.
- **Keeping the language on the person's profile**: the pages that most need a language, signing in and registering, are shown before anyone is known; the person's language for messages stays the one they registered with.
- **Signing in at the end of recovery with nothing more asked**: anyone who reads the person's mailbox would then pass their second factor.
