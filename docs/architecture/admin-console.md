# The admin console

The admin console is where the people who run a tenant do it from a browser: see its users, create, change, suspend, reactivate and remove them, edit their standard claims and custom attributes, give a temporary password, end their sessions and withdraw their consents, define the tenant's custom attributes, gather them into groups, keep the organizations of its business customers with their units, members and invitations, keep the service accounts and agents that act in it with their API keys, connect the identity providers people sign in with, of every kind, register the applications that ask Hodor who someone is with every setting of their clients, let clients register themselves, set the tenant's OAuth settings, define the roles and permissions of its resource servers and give them, write, check and simulate policies for Open Policy Agent, read the record of decisions, say which SPIFFE trust domains its workloads may come from, rotate and revoke its signing keys, run its certificate authority and sign its meshes' intermediates, trust authorities for client certificates, keep its break-glass accounts, answer the support grants asked of it, set the tenant's own settings, tell other systems what happens through webhooks, name its security contacts and choose its security alerts, stream its audit log to a security event management system, and read, export and verify the audit log. It is the first part of [the control plane](../design/control-plane.md), built on what the server can answer today ([Decision 0020](../decisions/0020-console-on-the-hodor-session.md)).

It is an application of static files, `admin-console`, served by `hodor-server` on the tenant's origin, built from the components of the [design system](../design/design-system.md). It talks only to the [console interface](../api/console-interface.md).

![What the administrator's browser asks hodor-server for, at the tenant's address. The admin-console application in the browser loads the console's page and files, sends the person to the hosted pages to sign in, and calls the console interface. The console interface runs the handlers and permissions of the administration interface, which use the identity, session, authorization and audit contexts](../images/diagrams/admin-console-requests.svg)

1. The browser loads the console's page, `GET /tenants/acme/console/…`, and its files, `GET /admin-console/assets/…`.
2. With no session, the console sends the browser to the hosted pages to sign in, `/tenants/acme/account/sign-in`.
3. The console calls the console interface, `/tenants/acme/console/api/…`, with the session cookie and the CSRF token.
4. The console interface runs the handlers and permissions of the administration interface.
5. Those handlers use the identity, session, authorization and audit contexts.

## Signing in

The console has no sign-in of its own. A person signs in on the [hosted pages](hosted-pages.md) of the tenant; the session that leaves is what the console interface recognizes, and the console keeps an [administrator session](#administrator-sessions) of its own beside it.

1. The console opens and asks `GET /me`.
2. With no session, the answer is `401` and the console sends the browser to `/tenants/{slug}/account/sign-in`. After signing in, the person opens the console again.
3. With a session whose user holds no role, the console says that this account has no access to the console of this tenant, and offers the way back to the account page.
4. With a session that has no administrator session in force and cannot start one, `/me` says so, and the console asks the person to prove who they are again in a dialog of its own ([a step-up inside the console](#a-step-up-inside-the-console)), or, under [the tenant's rule](#the-rule-of-a-security-key-or-a-passkey) for an administrator with no security key or passkey, shows only the way to add one.
5. Otherwise the console shows what the person's permissions allow.

Signing out is the sign-out of the session, `DELETE /interaction/session`, after which the console sends the browser to the sign-in page. It ends the administrator session with the person's session.

The first administrator of a tenant is made with `hodor-cli admin bootstrap` ([administration interface](../api/admin-api.md#the-first-administrator)). That user has no password until they recover one on the hosted pages, which is also how they first sign in.

## Administrator sessions

An **administrator session** is the console's own record of an administrator's use of it, held beside the person's session ([Decision 0115](../decisions/0115-administrators-sessions.md), Requirement-Console-01). The person's session says who is signed in in this browser, for the account pages, the applications and the console alike; the administrator session says how long the console still answers for it. The browser holds nothing more: the console interface finds the administrator session by the person's session, and the account pages and the authorization endpoint never read or move it.

![The states of an administrator session: after the person signs in there is none in force; a console request within five minutes of a sign-in or a step-up puts one in force; each console request keeps it in force; idle for the tenant's limit, 12 hours after it started, or the tenant's rule not met, it ends; a step-up in the console followed by a console request puts a new one in force; when the person's session ends, so does it](../images/diagrams/administrator-session-states.svg)

| Field | Meaning |
|---|---|
| Identifier | Names this administrator session in the audit log. A new one replaces the one that ended, with a new identifier |
| Session | The person's session it belongs to. There is at most one per person's session, and it goes with it |
| User | Whose it is: the session's user |
| Started at | When the console interface first recognized the session after a fresh sign-in |
| Last activity | When the console interface last answered for it, to the nearest 15 seconds |
| Ends at | 12 hours after it started. The person's session may end first |
| Assurance | The assurance of the person's session when it started: single factor, multi-factor or phishing-resistant |

| Rule | Why |
|---|---|
| It starts only on a sign-in of the last five minutes: the console interface starts one when it recognizes a session that has none in force, whose user proved who they are at most five minutes before, by signing in or by a step-up, and whose assurance reaches what [the tenant requires of administrators](#the-rule-of-a-security-key-or-a-passkey) | An idle or old console is never opened again by a session that was simply still alive |
| Every request of the console interface while it is in force moves its last activity, at most every 15 seconds. Nothing else does | The console's idleness is its own: the account pages and an application's sign-in keep the person's session alive, not the console |
| It ends after the tenant's idle limit without a console request: 15 minutes unless the tenant's [administrator session policy](contexts/tenant.md#administrator-session-policy) sets less, from 5 to 15 | Requirement-Console-01, after NIST SP 800-63B at its third level |
| It ends 12 hours after it started, whatever the activity | The absolute limit of the requirement. The tenant's own session lifetime may end the person's session sooner, and the administrator session with it |
| Under the tenant's rule, it ends at the next request whose session is not phishing-resistant | The rule holds from the moment it is turned on |
| Its state is computed from its times against the tenant's policy as it is at each request: nothing runs for it to end | A shorter idle limit or the rule applies from the next request, to every administrator session at once |
| It is never revived: after it ends, the person proves who they are again, and the next request starts a new one | The proof is fresh, so the new one may start |
| Starting one records `session.administrator_session_started`, with the person, the session and the assurance. Its end records nothing | As a session's expiry records nothing |

The record is kept in the session context ([storage](contexts/session.md#sessionadministrator_session)). An administrator session of a [break-glass account](#break-glass-accounts) is a use of the account, as every sign-in of it is; a platform administrator never holds one in another tenant, and reads it through a [support grant](#support-grants) instead.

### What the console shows

- **The account menu** in the scope bar shows the session end time and links to the account and security pages. The session ends 12 hours after it starts or when the person’s session ends, whichever comes first. The menu also contains **Sign out**.
- **A warning before the idle limit**: two minutes before it, measured from the console's last request, a banner says that the console session ends soon without activity, with "Stay signed in", which asks `GET /me` and so counts as activity. The console sends no request of its own while nobody uses it, so leaving it open does not keep it alive.
- **After the idle limit or the 12 hours**: the next request is answered `401` with `console.reauthentication_required`, and the console opens [a step-up](#a-step-up-inside-the-console) in a dialog over the screen the person was on. Completed, the request is sent again; cancelled, the screen says the action was not done.

## Break-glass accounts

A **break-glass account** is a person of the tenant kept for the day every other way in has failed: its password and second factor are sealed away, and nobody uses it on an ordinary day ([Decision 0117](../decisions/0117-break-glass-accounts-and-support-grants.md), Requirement-Console-06). A tenant marks it as one, with the reason it keeps it, and every use of it is then recorded and reported.

| Rule | Why |
|---|---|
| A person of the tenant may be marked, with a reason of 1 to 500 characters; a service account or an agent may not. A tenant marks at most ten | A break-glass account is a person's way in, and two are usually enough |
| Every sign-in the account completes, wherever it starts, every step-up of it, and every access token `hodor-cli admin bootstrap` issues for it, is a use. Each is recorded as `identity.break_glass_account_used`, with how and the session, before the sign-in answers; a use that cannot be recorded fails the sign-in | The use of a break-glass account is never silent, whether it reaches the console, the account pages or an application |
| The mark counts the uses since it was set, with the first and the last | The posture and the tenant see at once that it was used, how often, and when |
| [The posture](../api/admin-api.md#the-security-posture) reports each break-glass account used since it was marked, the check `break_glass_account_used`, of severity `high`, until an administrator marks the account again, which puts its count back to zero, or takes the mark away | After a use the tenant changes the account's credentials, seals them again and marks it again: that is when the finding ends |
| Marking, marking again and taking a mark away need [a recent sign-in](#recent-authentication), as actions of level 2, and each is recorded | Taking the mark away silences the next use |

Every use raises [the alert](contexts/webhooks.md#alerts) `break_glass_account_used`, from `identity.break_glass_account_used`, by webhook and by email to the tenant's security contacts, unless the tenant turned it off. The posture also reports a tenant that marks fewer than two break-glass accounts, the check `fewer_than_two_break_glass_accounts`, of severity `high`.

Break-glass accounts are marked, listed and unmarked from the console's [break-glass accounts](#break-glass-accounts-and-support-grants-in-the-console) screen and the page of the person, through [the administration interface](../api/admin-api.md#break-glass-accounts), and with `hodor-cli user break-glass`.

## Support grants

A **support grant** is how a platform administrator, an administrator of the system tenant, reads a tenant's data: for a reason, for a time, for the permissions the tenant approves, and only then ([Decision 0117](../decisions/0117-break-glass-accounts-and-support-grants.md), Requirement-Console-08). Without one a platform administrator reads nothing of a tenant.

![How a platform administrator reads tenant acme through a support grant, between the platform administrator, the system tenant's administration interface, acme's administration interface, acme's audit log and acme's administrator: the platform administrator asks for the grant from the system tenant, which writes it in acme and records it in acme's audit log; acme's administrator approves it; the platform administrator reads a user at acme's interface with the header Hodor-Support-Grant; acme's interface records tenant.support_grant_used in acme's audit log, then answers; acme's administrator ends the grant](../images/diagrams/support-grant.svg)

1. A platform administrator asks for a grant from the system tenant, `POST /tenants/acme/support-grants`, with a reason, the permissions and the minutes.
2. The grant is written in tenant acme, and the asking is recorded in acme's audit log.
3. Acme's administrator sees the grant waiting and approves it, after a recent sign-in.
4. The platform administrator reads at acme's own administration interface, `GET /tenants/acme/api/v1/administration/users/…`, with their access token of the system tenant and `Hodor-Support-Grant` naming the grant.
5. The server checks the token in the system tenant, then the grant in acme: in force, asked by this person, and holding the permission of the read. It records the read in acme's audit log, and answers.
6. Acme's administrator ends the grant whenever they choose; the next read is refused.

| State | What it means |
|---|---|
| `requested` | Asked, waiting for the tenant's answer. It expires 24 hours after it was asked |
| `active` | Approved, in force until the minutes asked have passed since the approval |
| `denied` | The tenant refused it |
| `ended` | The tenant ended it, or the platform administrator withdrew or ended it |
| `expired` | Its time passed, before an answer or after the approval |

| Rule | Why |
|---|---|
| A grant is a row of the tenant it reaches, under that tenant's row-level security. The platform administrator reads the grants of one tenant at a time, by its slug, from the system tenant | The tenant reads it like any of its rows; nothing outside the tenant holds a copy |
| The reason is 1 to 1000 characters; the scope, 1 to 22 permissions that only read, those of the tenant auditor role but `tenants:read` and `support-grants:read`; the time, 15 to 480 minutes from the approval | A grant never changes anything, never exports the audit log, and never lasts more than a working day |
| The tenant approves it as asked or denies it, and ends it at any moment, through its administration interface; approving needs [a recent sign-in](#recent-authentication), as an action of level 2 | The tenant decides who reads its data, and can always take it back |
| Only the platform administrator who asked may use it, while they may sign in and hold `support-grants:write` in the system tenant | A grant is not passed from hand to hand |
| Every read through it is recorded as `tenant.support_grant_used` in the tenant's audit log, with the operation and the path, before it is answered; a read whose record cannot be written is not answered | Every read audited in the tenant's log, as the requirement asks |
| Asking, approving, denying and ending it are recorded in the tenant's audit log too | The tenant's log tells the whole story of each grant |
| Nothing makes an ended, denied or expired grant good again | Support asks anew, and the tenant answers anew |

How the request is checked, and what it is answered, is in [the administration interface](../api/admin-api.md#reading-through-a-support-grant). A platform administrator reads through the administration interface: the console of a tenant recognizes only that tenant's sessions, so a session of the system tenant never opens it. The tenant's administrators see the grants asked of the tenant and answer and end them on the console's [support grants](#break-glass-accounts-and-support-grants-in-the-console) screen, or through the administration interface; an operator lists and ends them with `hodor-cli tenant support-grants` and `end-support-grant`.

## The security posture

The posture screen is the console's landing screen for a person who may read the audit log: `/` opens it first. It answers whether the tenant is configured safely and whether anything is wrong right now, from what the server computes ([the security posture](../api/admin-api.md#the-security-posture), [Decision 0116](../decisions/0116-the-security-posture-completed.md)); the console computes nothing of it.

- **The score**, from 0 to 100, with its trend over 30 days as a line of the days that have a score, and the findings counted by severity and accepted. The score is the server's: the console shows what `GET /posture` answers.
- **The findings**, high first, each with its check in words, why it matters, the object it names, linked to its screen when the console has one, and since when. A finding with an acceptance is dimmed, with its reason, who accepted it and until when. A person with `posture:write` accepts a finding, with a reason and a number of days, after [a recent sign-in](#recent-authentication), and withdraws an acceptance.
- **Live signals**: sign-ins that succeeded and failed with the rate of failures, lockouts, step-ups, refresh token reuse detected and authorization denials, each a tile with its total of the last 24 hours and a line of its hours.
- **Recent administrative changes**: the latest changes of people and workloads, each with its action, actor and time, opening its record on the audit screen.

The screen reads the score, the findings, the signals and the changes when it opens, and again when the person asks; it does not poll.

The screen is built as [How a screen is built](#how-a-screen-is-built) says: `posture` and `auditRecord`, the audit screen with one record open, are rows of `src/address.ts` and of the registry, the posture alone under Overview, the first section of the navigation; its five reads are in `src/operations.ts`; accepting, of level 2, and withdrawing, of level 1, are actions of the catalog; its copy is in `en-posture.ts` and `pt-BR-posture.ts`. It departs from the pattern in two places. It is neither a collection nor one resource, but a page of four parts, each read on its own and each failing on its own. And accepting a finding goes through `parts/Confirm.tsx` with the reason and the days as its fields, without a typed name: the reason is what the person confirms, and the recent sign-in the action needs is asked by the server. Accepting is a `POST`, sent with an `Idempotency-Key`; withdrawing deletes an entry of the list of acceptances, which has no read of its own and so no tag to send.

## Recent authentication

An action of level 2 and above of [the ladder](#the-dangerous-action-ladder) needs a sign-in of the last five minutes (Requirement-Console-03). The server checks it, not only the console: the console interface answers an operation of [its table](../api/console-interface.md#operations-that-need-a-recent-sign-in) with `401` and `console.step_up_required`, `"max_age": 300`, when the person last proved who they are more than five minutes before, after their permission is checked. The console then runs the same step-up as after the idle limit, and sends the request again.

![How the admin console completes a recent authentication before an action of level 2, between the admin console, the console interface and the interaction interface](../images/diagrams/administrator-recent-authentication.svg)

1. The person confirms suspending a user, an action of level 2, and the console asks the console interface.
2. The person signed in more than five minutes ago: the console interface answers `401` with `console.step_up_required` and `max_age` 300. Nothing was done.
3. The console opens the step-up dialog and asks the console interface to start a step-up of the person's session.
4. The console interface starts it, sets the sign-in cookie of the step-up and answers the first step, here the password, with its CSRF token.
5. The person types their password in the dialog, and the console submits it to the interaction interface, as the sign-in page would.
6. The step-up completes: the person's session is raised, with a new token in the session cookie, and its sign-in is now.
7. The console asks `GET /me`.
8. The answer carries the CSRF token of the session's new token.
9. The console sends the suspension again.
10. The console interface finds a sign-in of the last five minutes and suspends the user.

### A step-up inside the console

The dialog asks for each step the step-up names, in the console, without leaving the screen:

| Step | What the dialog asks |
|---|---|
| `password` | The person's password, in a field that hides it |
| `totp` | The code of their authenticator application, or a recovery code instead |
| `webauthn` | Their security key or passkey, through the browser's own prompt after "Use my security key"; or a recovery code instead |

A rejected answer says "That did not work" and how many tries are left; a step-up that failed or expired says so and offers to start again. "Cancel" abandons the step-up, `DELETE /interaction/sign-in`, and the request it stood before is not sent. A step the dialog does not know, such as choosing a new password in place of a temporary one, is not guessed at: the dialog says it cannot continue here and offers to sign out and sign in again.

A person whose step-up cannot be started, who signs in only through an identity provider or with a passkey alone, is told `409` with `console.step_up_unreachable`: a step-up never accepts those ways in ([step-up](contexts/authentication.md#step-up)). The dialog says so and offers "Sign out and sign in again", after which the console is a fresh sign-in.

### The rule of a security key or a passkey

A tenant may require that its administrators sign in with a security key or a passkey, the rule `phishing_resistant_required` of its [administrator session policy](contexts/tenant.md#administrator-session-policy) (Requirement-Console-05). An administrator is a person who holds a role in the tenant, as the console counts them. Under the rule, an administrator session starts only on a session whose assurance is phishing-resistant:

- An administrator who has a security key or a passkey and signed in without it is asked for it: the step-up demands a phishing-resistant sign-in, and asks the password and then the key.
- An administrator who has none is answered `403` with `console.enrollment_required` on every route but `GET /me` and the start of a step-up. The console shows only a page that says the tenant requires one, with a link to the account's security page, `/tenants/{slug}/account/security`, where the person adds it, and a link back to the console.

Whether the rule is on or not, [the security posture](../api/admin-api.md#the-security-posture) reports every administrator who may sign in and has neither, with the check `administrator_without_phishing_resistant_factor`.

## The frame

Every screen has the frame of [the control plane, section 3](../design/control-plane.md#3-page-anatomy), as far as it applies today:

- **Scope bar**: Hodor's mark, the tenant's slug, the person's roles, when the [administrator session](#what-the-console-shows) ends, the command palette, the light or dark mode, and the person's menu with sign-out. The tenant is always the one in the address ([Requirement-Console-10](../product/requirements.md#admin-console-admin-console)); there is no tenant switcher, because a person belongs to one tenant.
- **Navigation**: only the screens the person may open. Users, groups, organizations, service accounts, agents and the custom attributes are under Directory; identity providers, routing rules, the sign-in flow (Issue-191), applications, the OAuth settings, client registration and the authorities for client certificates under Access; roles and permissions, policies and the record of decisions under Authorization, as [the control plane](../design/control-plane.md#2-information-architecture) groups them; the signing keys, the certificate authority, the trust domains, the break-glass accounts and the support grants under Security, where the control plane puts the keys; the audit records, the webhooks, the security alerts and the audit streams under Audit; the tenant's settings and its verified domains under Settings. Screens whose resources the server does not have are absent, not disabled.
- **Command palette** (`Ctrl+K` or `⌘K`): jumps to a screen, and opens a user when a user identifier is pasted.

The console opens in the dark mode and remembers the person's choice in the browser.

## Screens

| Address under `/tenants/{slug}/console` | Screen | Needs |
|---|---|---|
| `/` | Sends to the first screen the person may open | — |
| `/posture` | Security posture: the score with its trend over 30 days, the findings by severity with their objects and how to fix each, the accepted ones dimmed with their reason and end; accept a finding as a known risk, withdraw an acceptance; the live signals of the last 24 hours as tiles with a line of their hours; the latest administrative changes, each opening its audit record | `audit:read`; `posture:write` to accept and withdraw |
| `/users` | Users sorted by creation time, with local search and status filters over all loaded pages. Administrators with write access can create a user. | `users:read`; `users:write` to create |
| `/users/{user_id}` | One user: profile, the [standard claims](contexts/identity.md#standard-claims) the person has, their [custom attributes](contexts/identity.md#custom-attributes) by the tenant's schema, identifiers with their verification, active sessions, the consents they gave, second factors and how many recovery codes are left, whether they are a break-glass account with its reason and uses, the roles they hold, the groups they are in, each marked as direct or through another group, and the organizations they are a member of with their units; a deletion the person asked for, with when it is due; change the display name, the language and the username, change the email address, give a temporary password, edit the standard claims, edit the custom attributes; suspend, reactivate or remove the user; end a session; withdraw a consent; remove the authenticator application, a key or the recovery codes; remove the HOTP token or the phone number (Issue-190); mark the person as a break-glass account, mark them again, take the mark away; give a role, take a role away; download the person's data, on their request ([a person's data](contexts/identity.md#a-persons-data)) | `users:read`; `users:export` to download the person's data, after a sign-in of the last five minutes; `sessions:read` for the sessions; `credentials:read` for the factors; `roles:read` for the roles; `groups:read` for the groups; `organizations:read` for the organizations; `users:write`, `sessions:revoke`, `credentials:write` and `roles:write` for the actions |
| `/custom-attributes` | Custom attributes: the tenant's schema, a table in the order the attributes were made, each with its name, display name, type, its bounds or allowed values, whether it is required, who may edit it and its SCIM attribute, loaded a page at a time; define an attribute, change one, remove one | `users:read`; `users:write` for every change |
| `/groups` | Groups: a table, oldest first, with each group's description and when it was created, loaded a page at a time; create a group with a name and an optional description | `groups:read`; `groups:write` to create |
| `/groups/{group_id}` | One group: its name and description, and its direct members, users first, then groups, loaded a page at a time; the roles it holds; change the name and description, delete the group, add a user or a group by its identifier, take a member out, give a role, take a role away | `groups:read`; `groups:write` for every change; `roles:read` for its roles and `roles:write` to give or take one |
| `/organizations` | Organizations: a table, oldest first, with each organization's description and when it was created, loaded a page at a time; create an organization with a name and an optional description | `organizations:read`; `organizations:write` to create |
| `/organizations/{organization_id}` | One organization: its name and description; its units as a tree, each indented under its parent, with its kind, unit or department; its members with their units, loaded a page at a time; its pending invitations with the address, the units and when each expires; its logo, when it has one. Change the name and description, set its logo from a PNG file or remove it, delete the organization; create a unit, rename it, change its kind or move it under another parent, delete a unit with no unit below it; put a member, by user identifier, with their units, or change a member's units; take a member out; invite an email address with units and the language of the message, and withdraw a pending invitation | `organizations:read`; `organizations:write` for every change |
| `/service-accounts` | Service accounts: a table, oldest first, with each one's status and when it was created, loaded a page at a time; create one with a name and its owners, given by their user identifiers | `workloads:read`; `workloads:write` to create |
| `/service-accounts/{service_account_id}` | One service account: its name, status and owners, each owner by name when the person may read users and by identifier otherwise; its API keys, newest first, each with its name, the last four characters of the key, its scopes, the application it asks about, its status, when it expires, when it was last used and which key replaced it; the roles it holds. Rename it and replace its owners, disable, enable or delete it; make an API key, shown once; rotate a key, the new one shown once; revoke a key; take a role away | `workloads:read`; `workloads:write` for every change; `roles:read` for its roles and `roles:write` to take one away |
| `/agents` | Agents: as service accounts | `workloads:read`; `workloads:write` to create |
| `/agents/{agent_id}` | One agent: as one service account | As one service account |
| `/webhooks` | Webhook endpoints: a table, oldest first, with each one's address, description and how many event types it receives, loaded a page at a time; register an endpoint with its address, an optional description and the event types it receives, chosen from the catalog the server gives, and see its secret once | `webhooks:read`; `webhooks:write` to register |
| `/webhooks/{endpoint_id}` | One endpoint: its address and description, the event types it receives, the secrets that sign for it now with when each started and, during a rotation, when the previous one stops; its deliveries, newest first, a page at a time, filtered by status (all, pending, delivered or set aside), each with the event type, the status, how many attempts were made, the last answer or error, when the next attempt is due or when it finished. Replace the event types it receives, rotate its secret, the new one shown once, remove the endpoint; deliver a set-aside delivery again | `webhooks:read`; `webhooks:write` for every change |
| `/alerts` | Security alerts: the tenant's security contacts, and the five [alerts](contexts/webhooks.md#alerts), each with its severity, the event type that raises it and whether it is on; change the contacts and turn each alert on or off | `webhooks:read`; `webhooks:write` to change |
| `/audit-streams` | Audit streams: a table, oldest first, with each stream's address, format, description, status, a failing stream marked as such, its place and when it last delivered; make a stream, at most five, and see its secret once when it sends JSON lines | `webhooks:read`; `webhooks:write` to make one |
| `/audit-streams/{audit_stream_id}` | One stream: its format, address, description and certificate authority; its status, place, failed attempts in a row, when it is tried next, its last error and since when it fails, when it last delivered; for JSON lines, the secrets that sign for it now with when each started and, during a rotation, when the previous one stops. Try it now, rotate its secret, the new one shown once, remove it | `webhooks:read`; `webhooks:write` for every change |
| `/audit` | Audit records: a table, a page at a time, filtered by actor, action, target, client, address and time, newest or oldest first, with a panel showing the whole record and its hashes; the head of the chain and the anchor of its last cut; export a run of the chain to a file | `audit:read` |
| `/audit/{sequence}` | The same screen with one record's panel open, which the recent changes of the posture link to. The sequence is written as the server writes it, 1 to 19 digits without a leading zero, up to 9223372036854775807, the largest the server keeps; the console keeps its digits as text, so that a sequence past what a browser counts exactly is never rounded | `audit:read` |
| `/identity-providers` | Identity providers: a table ordered by alias, with kind, status and whether each creates users; add a provider of any kind, OpenID Connect, GitHub, a directory, SAML, Facebook or LinkedIn | `identity-providers:read`; `identity-providers:write` to add |
| `/identity-providers/{provider_id}` | One provider: the callback address to register at the provider, or for a directory where it searches, or for a SAML provider the address of Hodor's metadata to give it; its settings, the standard claims and custom attributes it fills, the fields it keeps up to date, the groups it gives, what happens to its people when it is disabled, and a run of that in progress; change them, replace the client secret of a provider that has one, disable or enable it | `identity-providers:read`; `identity-providers:write` for the actions, and `groups:write` besides to change its group mappings; `groups:read` for the names of groups, shown as identifiers without it |
| `/routing-rules` | [Routing rules](contexts/federation.md#routing-and-home-realm-discovery): a table in the order they are tried, the rules of applications first, each with its name, priority, application by name, domains, networks, providers by name and whether Hodor's own ways are allowed; a domain the tenant does not hold verified is marked "routes nothing"; add a rule | `identity-providers:read`; `applications:read` for the names of applications, shown as identifiers without it; `domains:read` to mark the domains that route nothing, left unmarked without it; `identity-providers:write` to add |
| `/routing-rules/{rule_id}` | One rule: what it matches and what it chooses, in a sentence and in its parts, each domain with its state and a link to its page; change the rule, remove it | `identity-providers:read`; `identity-providers:write` for the actions |
| `/flow` | The [sign-in flow](contexts/authentication.md#editing-a-tenants-flow) (Issue-191): the version in force, or the built-in flow, with its steps in words; the version in report-only, its end and the summary of what it would have decided, with its records a page at a time, filtered by comparison and application; the publications, newest first, each with who published it, when and whether it was a rollback; the versions, newest first, each with its state; draft a version from the built-in flow or from one of them; roll back | `flows:read`; `flows:write` for every action |
| `/flow/versions/{number}` | One version: in the [flow editor](#the-flow-editor) while it is a draft, read-only once it is final; its report, each problem beside its step; simulate it; put it in report-only or end report-only; publish it; draft a new version from it; remove a draft | `flows:read`; `flows:write` for every action |
| `/domains` | The tenant's [verified domains](contexts/tenant.md#verified-domains): a table ordered by name, with each one's state, the outcome of its last check in words and when it is checked next, the tenant's [host](contexts/tenant.md#a-tenants-host) marked; claim a domain, after which its page shows the record to publish. Above the table, the host with its issuer, the name to point it at with a `CNAME` record and a button that copies it, and removing it | `domains:read`; `domains:write` to claim and to remove the host |
| `/domains/{domain_id}` | One domain: the `TXT` record to publish, its name and value each with a button that copies it; its state, its last check and what it found in words, since when it fails and since when its lookups fail, when it lost its verification, when it is checked next; the routing rules that name it, each with a link; whether it is the tenant's host; verify it now, release it, and make it the tenant's host, after a dialog that says the host is a second issuer and that people register their security keys and passkeys again there | `domains:read`, and `identity-providers:read` for the rules that name it; `domains:write` for the actions |
| `/applications` | Applications: a table, oldest first, with whether each is first party and its status; register an application | `applications:read`; `applications:write` to register |
| `/applications/{application_id}` | One application: its settings, its clients, its resource server with the scopes it defines and a link to the resource server's page; change the application, disable or enable it, create a client, register or change its resource server | `applications:read`; `applications:write` for every change |
| `/clients/{client_id}` | One client: every setting the administration interface has, in [the sections of a client](#the-sections-of-a-client), each with its own form; its secrets by expiry and its keys, or the address of its key set; its claim mappers; the roles it holds. Change each section, give it a new secret with its lifetime and how long the previous one keeps working, end a secret, add or remove a key, add, change or remove a claim mapper, disable or enable it, give a role, take a role away | `applications:read`; `applications:write` for every change; `roles:read` for its roles and `roles:write` to give or take one |
| `/client-certificate-authorities` | Authorities for client certificates: a table, oldest first, each with its name, subject, issuer, validity and fingerprint; add one with a name and its certificate; see one whole, its certificate to copy; remove one | `applications:read`; `applications:write` for every change |
| `/keys` | Signing keys: the tenant's three key sets, signing, encryption and data, each a table of its versions, newest first, with the version's identifier, which is its `kid` in the published key set, its algorithm, state, provider and the times it was made, activated, started retiring, retires and was retired or revoked, with the reason of a revocation; rotate the signing or the encryption key set, with an algorithm; revoke a version with a reason | `keys:read`; `keys:write` for every change |
| `/certificate-authority` | The tenant's certificate authority: its kind, state, trust domains, name constraints, common name, lifetimes, key by its identifier and provider, its certificate and its fingerprint, its validity and the address of its bundle, or the certificate signing request it waits to have signed; create a root or an intermediate authority, install the certificate the tenant's root signed, remove the authority; its intermediates, newest first, a page at a time, each with its subject, names, validity and state, one whole in a panel with its certificate and chain; sign an intermediate from a mesh's certificate signing request; withdraw one with a reason | `certificate-authority:read`; `certificate-authority:write` for the authority and to withdraw; `certificate-authority:sign` to sign |
| `/break-glass-accounts` | Break-glass accounts: the persons the tenant marks, oldest first, each with their name, the reason, who marked them and when, and how many times they were used since, with the first and the last use; mark a person, chosen by name, mark one again, take a mark away | `users:read`; `users:write` for every change |
| `/support-grants` | Support grants: the grants asked of the tenant, newest first, the 100 latest, each with its state, who asked, the reason, the permissions, the minutes, and when it was asked, answered and ends; one grant whole in a panel; approve or deny a grant waiting for an answer, end one that waits or is in force | `support-grants:read`; `support-grants:write` for every change |
| `/settings` | The tenant's settings, each a card with its own form: the password policy, breached passwords, the session policy, the second factor policy, registration, email sign-in, text messages (Issue-190), administrators' sessions, the assurance levels, SCIM deprovisioning, the limits on requests with the bounds in force, the retention of the audit log, of ended sessions and of an account whose person asked for its deletion, and the tenant's brand with its logo | Any one of `users:read`, `assurance-levels:read`, `applications:read`, `audit:read` and `branding:read`, the screen showing only the cards the person may read: `users:read`, and `users:write` to change, for the people's policies, administrators' sessions, registration, email sign-in, text messages and SCIM deprovisioning; `assurance-levels:read` and `assurance-levels:write` for the assurance levels; `applications:read` and `applications:write` for the limits on requests; `audit:read` and `audit:write` for the retention; `branding:read` and `branding:write` for the brand and the logo |
| `/messages` | The tenant's messages: each template with the languages of the tenant's versions and of Hodor's own; a version open in an editor of its subject and body, with the variables it may use and the one it must use, beside its preview, the subject, the HTML in a sandboxed frame and the text; **Preview**, then **Save**, enabled only once the text on the screen was previewed as it is; **Remove**, going back to Hodor's own; the sender in a card, with whether it is in use and why not. ([a tenant's messages](contexts/notification.md#a-tenants-messages)) | `messages:read`; `messages:write` to preview and for every change |
| `/trust-domains` | Trust domains: a table, oldest first, with each one's name, source, the state of its bundle (in force, failing to be fetched, or none for the mesh) and its last refresh: for a bundle endpoint when it was last fetched, when it is fetched next and, while fetching fails, since when and why, in words; loaded a page at a time; add a trust domain with its name and one source | `keys:read`; `keys:write` to add |
| `/trust-domains/{trust_domain_id}` | One trust domain: its name, source and bundle endpoint address; the bundle in force summarized, with its sequence number, its refresh hint, how many authorities it holds for X509-SVIDs and for JWT-SVIDs and when it last changed, or, for the mesh, that it has none; for a bundle endpoint, the last fetch that read, the next one and, while fetching fails, since when and why. Replace its source, remove it | `keys:read`; `keys:write` for every change |
| `/oauth-settings` | The tenant's OAuth settings, each a card with its own form: pushed authorization requests, how long a pushed request waits and whether every client must push; DPoP, whether every proof must carry a nonce Hodor gave; session management, whether it is offered to clients' pages; backchannel authentication, whether it is offered, the life of a request, the interval between polls, the least an approval must reach, whether the person is sent an email, and the most an authentication device service may vouch for | `applications:read`; `applications:write` for every change |
| `/client-registration` | Client registration: whether clients may register themselves, the application they belong to, the ways a registration is allowed, how many clients it may hold, and the policy of what they may become; the initial access tokens, newest first, each with its name, its last four characters, its status, how many registrations it allowed of how many, when it expires and when it was last used; the issuers of software statements the tenant trusts, each with its keys counted or its key set address. Change the settings; make an initial access token, shown once; revoke one; name an issuer with its keys or its key set address; remove one | `applications:read`; `applications:write` for every change |
| `/authorization` | Roles and permissions: the tenant's roles across its resource servers, each under its resource server with a link to the resource server's page, with its permissions, conditions and inclusions, each of which can be changed, its conditions written as text and checked by the server; the engine of each resource server and what it does when the engine fails; give a role to a user, a client or a group, for the whole tenant, one application or one organization, from and until a time | `roles:read`; `roles:write` to change or give a role; `bindings:read` for the engines |
| `/resource-servers/{resource_server_id}` | One resource server: its audience, name and scopes, and the application it belongs to; the permissions it declares; its roles; its binding to an engine; its access control list, filtered by resource and by principal and loaded a page at a time; from Issue-197, its [types of authorization details](contexts/oauth.md#types-of-authorization-details), each with its name, its summary in each language and its schema. Change the name and scopes; register a type, change it, check a sample detail against it, remove it; declare a permission, remove one; define a role, change it, remove it; bind it to an engine or change its binding, remove the binding; grant an entry, remove one | `applications:read`; `roles:read` and `roles:write` for permissions and roles; `bindings:read` and `bindings:write`; `access-entries:read` and `access-entries:write` |
| `/policies` | Policies: what is published for Open Policy Agent and whether every instance runs it; the tenant's policy versions, newest first, each with its state, whether the tenant or the operator wrote it, and when; draft a version in the [editor](#the-policy-editor) | `policies:read`; `policies:write` to draft |
| `/policies/{number}` | One policy version: its files, its state, the report of its checks and tests; have it checked, have it tested, simulate it against a resource server with inputs and read each simulation's results beside what is published; draft a new version from it; for a tested version, the command that publishes it | `policies:read`; `policies:write` for every action |
| `/decisions` | The record of decisions: newest first, a page at a time, filtered by effect, resource server, subject and time; a record whole, with its input and the paths that were masked; the settings of the record, what it keeps, the share of allows sampled, the masks and how long it keeps records, changed with a form | `decisions:read`; `decision-log:write` to change the settings |

Publishing and rolling back a policy version are not in the console: a published bundle is signed with the installation's bundle signing key, which only `hodor-cli` holds ([Decision 0118](../decisions/0118-the-console-catalog-of-operations.md)). The page of a tested version shows the command, `hodor-cli policy publish --tenant <slug> --version <number>`, to run where the key is. Registering and disabling instances of Open Policy Agent stays the operator's, with `hodor-cli policy-agent instance`, since an instance may serve every tenant.

An owner of a service account or an agent is a person of the tenant, [chosen by name](#choosing-by-name). The server refuses an identifier that is not a person's, and the console says so in words. A confidential client of a secret or a key may act as a service account or an agent, given by its identifier in the client's general settings; it then asks for client credentials, and the client of an agent may exchange tokens under the exchange rules of its own section. The client's page names its principal, with a link to the workload.

A client may prove who it is with its workload's identity, as [the OAuth context](contexts/oauth.md#an-identity-forwarded-by-a-proxy) says: a JWT-SVID (`spiffe_jwt`), an X509-SVID the proxy forwards (`spiffe_x509`), a certificate the proxy forwards (`tls_client_auth`) or a Linkerd identity (`linkerd_identity`). The client's form offers these methods beside the secrets and the key, each with a sentence that says what it means. Choosing one asks for the service account the client acts as, by its identifier, which the console checks has the shape of one before asking, and for the identity the method takes: the SPIFFE identifier for the two SPIFFE methods, the Linkerd identity for Linkerd, and one of the two, chosen, for a forwarded certificate. Such a client asks only for client credentials and has no secret, so the form offers only that grant and no redirect address. The form also sets whether the client's access tokens are bound to the certificate the proxy forwards, except for a client of a Linkerd identity, whose proxy forwards none. The server checks every rule, and the console says each refusal in words.

The general form sets three more things a client of a bank or of another high-value interface needs ([Decision 0102](../decisions/0102-finishing-dpop-security-profiles-and-encryption.md)), each with a sentence that says what it means:

- **Tokens bound to a key by DPoP**, for any client: every token request of the client must then come with a [DPoP proof](contexts/oauth.md#dpop), and its tokens are good only with a proof of the same key. Beside it, a client of the authorization code may be made to **require pushed requests**: every request of the client is then [pushed](contexts/oauth.md#pushed-authorization-requests) first.
- **A security profile**, for a confidential client: none, the FAPI 2.0 Security Profile (`fapi2_security`), FAPI 2.0 Message Signing (`fapi2_message_signing`), FAPI 1.0 Advanced (`fapi1_advanced`) or FAPI-CIBA (`fapi_ciba`), each with the [rules it holds the client to](contexts/oauth.md#security-profiles) in one sentence. A client that does not keep a rule is refused by the server, and the console says that a rule of the profile is broken and which, in the server's own words, such as that the client must require pushed requests.
- **Encryption**, for a confidential client: for its ID tokens, its UserInfo answers, its signed authorization answers and its signed introspection answers, none or one of the five key management algorithms, `RSA-OAEP`, `RSA-OAEP-256`, `ECDH-ES`, `ECDH-ES+A128KW` and `ECDH-ES+A256KW`, with one of the four content encryption algorithms, `A128CBC-HS256` unless another is chosen; and for its request objects, none, `RSA-OAEP-256` or `ECDH-ES`, which then refuses every request object of the client that is not [encrypted to the tenant](contexts/oauth.md#encrypted-request-objects) so. The answers are [encrypted](contexts/oauth.md#encrypted-answers) to a key of the client's own, of `use` `enc`, so the form says that a key must be added first; a client without one is refused, and the console says so in words.

Choosing none for an encryption removes it.

### The sections of a client

The page of a client shows every setting the administration interface has, in sections. Each section lists its settings as they are, and its **Change** opens a form of that section alone, which sends only its members, with the tag of the client the page read ([changing what someone else changed](#changing-what-someone-else-changed)). The server checks the whole client against every rule at each change, and the console says a refusal in words, naming the rule when the server names it. A section that does not apply to the client is not shown: the sign-in of a client without the authorization code, the backchannel authentication of a client without its grant, the exchange rules of a client that is not an agent's.

| Section | Settings | Shown for |
|---|---|---|
| General | Name, type, how it proves who it is, the workload identity or the subject of its certificate, the workload it acts as, grants, scopes, redirect addresses, post-logout redirect addresses, front-channel logout address, allowed origins, the algorithm of signed introspection answers, tokens bound to a certificate or to a key by DPoP, pushed requests, security profile, encryption | Every client. The form is the one that creates a client |
| Sign-in | [Response types](contexts/oauth.md#response-types-of-a-client); [the mark for access tokens through the browser](contexts/oauth.md#the-mark-for-access-tokens-through-the-browser), with the scopes it allows and who set it and when; whether PKCE is required; the subject type, public or [pairwise](contexts/oauth.md#pairwise-subject-identifiers), and the sector identifier address; the [defaults of a sign-in](contexts/oauth.md#defaults-for-a-sign-in), `max_age`, `acr_values` and whether `auth_time` is needed | A client with the authorization code |
| Signatures and request objects | How its ID tokens, UserInfo answers and signed authorization answers are signed; how its [request objects](contexts/oauth.md#request-objects) must be signed; its [request object addresses](contexts/oauth.md#request-object-addresses); the address of its key set | Every client; the key set address for a confidential client |
| Back-channel logout | The address Hodor sends a logout token to, and whether it needs `sid` | A client with the authorization code |
| Token lifetimes | How long its access tokens, ID tokens and refresh tokens live, how long a refresh token may go unused, and how long a person's consent to it lasts | Every client |
| Backchannel authentication | How its tokens are delivered, poll, ping or push, the endpoint Hodor notifies, and the algorithm its requests are signed with | A client with the backchannel authentication grant |
| Token exchange | The [exchange rules](contexts/oauth.md#token-exchange): which audience a token presented to it may be exchanged for | A client acting as an agent, with the token exchange grant |

The form of each section says, beside each setting, what it does, in one sentence, and the consequence that cannot be undone: changing the subject type or the sector of a pairwise client changes the identifier by which it knows every person; a client marked for access tokens through the browser is a finding of [the security posture](../api/admin-api.md#the-security-posture) for as long as it is marked, and the mark is refused beside tokens bound to a certificate or a key. The response types that return an access token are offered only while the mark is set. A key set address is refused while the client holds keys: the form says to remove them first.

A client's general form offers, for a confidential client, the methods of secrets and keys, `client_secret_basic`, `client_secret_post`, `private_key_jwt` and `self_signed_tls_client_auth`, and those of a workload's identity. For `tls_client_auth` it asks which identity the certificate holds: a SPIFFE identifier or a Linkerd identity, for a workload's client, or one [subject value](contexts/oauth.md#the-certificate-of-a-client-of-mutual-tls) of a certificate from the tenant's authorities for client certificates, chosen among the five members of RFC 8705, for any other client, which then acts as no workload. A client created with a secret method may be given its first secret's lifetime, 365 days unless changed.

The general form offers [the JWT bearer grant](contexts/oauth.md#which-clients-may-present-an-assertion) to a confidential client without a principal or a security profile, and says beside it that the client presents only the assertions of the issuers of assertions that list it, which the administration interface and `hodor-cli` manage.

Its secrets are given again with their lifetime, 365 days unless changed, and how long the newest previous secret keeps working, 7 days unless changed, from 0 to 30.

A client that [registered itself](contexts/oauth.md#managing-a-registration) shows, in a section of its own and read-only, what its registration named, and an administrator changes it as any other client; the client may still change its registration with its registration access token, which sends no `If-Match`. Whichever change is stored later wins: a change of the registration replaces the members it names whatever the console showed, and a change from the console whose form was read before it is refused with `412`, changing nothing, since the client's tag is no longer the one the form sent ([changing what someone else changed](#changing-what-someone-else-changed)).

A claim mapper adds one claim to the client's tokens ([claim mappers](contexts/oauth.md#claim-mappers)). The section lists the client's mappers by claim, each with its targets, the scope it needs and its source in words. Adding or changing one asks for the claim's name, the tokens it goes in, ID token, access token or UserInfo, an optional scope among the client's, and its source: one of the person's attributes, a custom attribute by name, the person's groups, whether the person is in a group given by its identifier, the person's organization, its identifier or its name, or a constant written as JSON, which the console refuses before asking when it is not JSON or is `null`.

### The tenant's OAuth settings

Each card of `/oauth-settings` shows a setting of the tenant as the server answers it, and its **Change** opens a form of that setting, which sends the whole document with the tag of its read. The forms keep to the bounds the server checks, and say them: a pushed request waits 10 to 600 seconds; a backchannel request lives 10 to 600 seconds, and a client polls every 5 to 60.

### Client registration

The settings of client registration are one document the console sends whole, with the tag of its read, as the interface requires. The form asks whether registration is on; the application every registered client belongs to, chosen among the tenant's applications that are not first party; the ways, initial access tokens, software statements, or open to anyone, which it says is refused while a client of the tenant is held to a security profile; how many clients the application may hold, 1 to 1000; and the policy, the grants, response types, scopes, authentication methods and subject types a registration may name, the hosts every address of a registration must name, any host when left empty, and whether a confidential client may register without PKCE, which it says only a tenant that runs the conformance suite's Dynamic plan needs. Turning registration off keeps the settings that were set.

An initial access token is made with a name, its lifetime in hours, 168 unless changed, and how many registrations it allows, 1 unless changed; the token is shown once. An issuer of software statements is named with its issuer, exactly as its statements write `iss`, a name, and either its public keys as a JSON array of JSON Web Keys, at most five, each with a `kid`, which the console refuses before asking when it is not such an array, or its key set address. An issuer is never changed: one whose keys change is removed and named again.

### Resource servers and roles

The page of a resource server holds what the authorization engine knows of it. A permission is declared with its name, `resource:action`, and a description. A role is defined with its name, its description, its permissions one a line, each optionally followed by `if` and a condition in Common Expression Language, and the roles it includes, one a line, written `<audience>#<role>`. The server checks each condition and each inclusion, and the console shows its refusal in the form.

A role is given from the roles screen, from the page of a user, of a client or of a group: to a principal by its kind, a user or a group [chosen by name](#choosing-by-name) and a client by its identifier, prefilled on those pages; a role chosen among the tenant's roles; for the whole tenant, one application chosen among the tenant's, or one organization given by its identifier; and optionally from and until a time. The form says that whoever holds the role may do what it allows from the next decision, and that a role of `hodor:admin` makes them an administrator of the tenant.

A binding is set with its engine, native or Open Policy Agent, its time limit, 1 to 5000 milliseconds and 200 unless changed, whether the resource server is sensitive, whether its decisions may trust attributes the caller asserts, and the actions allowed when the engine fails, one a line. When any action fails open, the form says, before its button, that each such action is allowed while the engine is failing, and recorded each time.

An entry of the access control list is granted with a permission chosen among those the resource server declares, the identifier of one resource, and a principal by its kind and identifier. The list is filtered by kind and identifier of the resource and by principal.

**Types of authorization details** (Issue-197). The page lists the resource server's types of [authorization details](contexts/oauth.md#rich-authorization-requests). A type is registered with its type, its name and summary in English and, optionally, in Brazilian Portuguese, and its schema written as JSON in a text area; the server checks the schema and the placeholders, and the console shows its refusal, with the JSON pointer it names, in the form. **Check a detail** takes a sample detail as JSON and shows the summary as the consent page would, or the first failure. Removing a type asks for confirmation and says that every client allowed it loses it. The client's form gains **Authorization details types it may ask for**, chosen among the tenant's types.

### The policy editor

A policy version is a set of files, each with its path in the tenant's tree and its text. The editor shows one text area per file, in a fixed-width font, without spelling correction, where the Tab key inserts two spaces; files are added and removed, and the version is saved as a draft, which the server stores as the tenant's next version. A version never changes: editing an existing version drafts a new one from its files. The editor does not color the syntax; the server's check reports each error with its file and line.

A draft is checked, then tested, by the worker on its next pass: the version's page says that it waits, and **Read again** asks for its state. The console sends no request of its own while nobody uses it, so it does not watch the version. A simulation takes a resource server, chosen among the tenant's, and its inputs, a JSON array of at most 100 input documents, which the console refuses before asking when it is not one; its results come the same way, with **Read again**, and show for each input the version's answer, what is published, and whether they differ.

A client of the authorization code may be given a [front-channel logout address](contexts/oauth.md#the-front-channel-logout-address), and whether it requires `iss` and `sid` there. Beside the field the form says that the address is loaded in the person's browser when they sign out there, on the site of one of the client's redirect addresses, and that a session an administrator ends has no browser to load it in: such a client is told only through back-channel logout. The server checks the address, and the console says a refusal in words.

Any client may be given its [allowed origins](contexts/oauth.md#allowed-origins), one a line, in a field beside its redirect addresses. Beside the field the form says that these are the origins a program running in a browser calls the token endpoint, the revocation endpoint and UserInfo from, each a scheme, a host and a port with no path, such as `https://app.example.com`. The server checks each, and the console says a refusal in words.

A trust domain is added with its name and one source, chosen among three, each with a sentence that says what it means: a bundle endpoint, given by its HTTPS address, which the server fetches before it keeps anything; a bundle given here, pasted as JSON, which the console refuses before asking when it is not JSON; or the mesh, with nothing more. Replacing a trust domain's source is the same form without the name, which never changes. The page of a trust domain counts the authorities of its bundle and does not show them: the administration interface gives the bundle whole. Why fetching a bundle fails is said in words, from the code the server records.

An API key is made with a name, its scopes, one a line, each a permission of the administration interface or a scope of the Authorization API, the application it asks the Authorization API about when it has such a scope, and its lifetime in days, 90 unless changed. Rotating a key asks for the new key's lifetime in days, 90 unless changed, from 1 to 365, and how many days the old one keeps working, 7 unless changed, from 0 to 30. An endpoint's secret is rotated with how many hours the previous one keeps signing, 24 unless changed, from 0 to 168. The server checks every scope, and the console says each refusal in words.

An endpoint's event types are chosen with a checkbox each, from the catalog `GET /webhook-event-types` answers, grouped as [the webhooks context](contexts/webhooks.md#which-events-are-published) groups them. An endpoint's address cannot be changed: one that moves is registered again and the old one removed.

A member of a group, or of an organization, is a user or a group [chosen by name](#choosing-by-name). A user who is a member is shown by name when the person may read users, and by identifier otherwise; a group inside a group is always shown by name. The groups of a user say whether the user is in each directly or only through another group inside it.

A unit's parent is chosen among the organization's units; choosing none puts it at the top. Moving a unit carries the units below it. The server refuses a unit put under itself or below one of its own units, a tree deeper than ten levels, and the deletion of a unit that still has units below it, and the console says each in words, as it says a group that would end up inside itself, or nested deeper than the tenant allows.

The console adds and changes [identity providers of every kind](#identity-providers-of-every-kind).

An action the person may not take is not offered. The server checks every request regardless.

### The flow editor

A version of the sign-in flow is edited with forms, not as text (Issue-191; the canvas of Issue-220 comes later over the same interface). The editor shows:

- the description and the minimum assurance, chosen among single factor, two kinds of factor, and two kinds one of which is a passkey or a security key, each with a sentence that says what it means;
- **Steps**, one card per step in order, each with its authenticator, or the options of a choice and the name the tenant gives it, its requirement, its condition and its substitutes, and **Move up**, **Move down** and **Remove**; **Add a step** offers only the authenticators [`GET /flow/authenticators`](../api/admin-api.md#the-sign-in-flow) says the tenant may use there;
- **Alternatives**, one card each, added and removed the same way;
- for a conditional step, a condition built in place: a fact chosen from a list, applications and groups [chosen by name](#choosing-by-name), ranges of addresses one a line, and **All of**, **Any of** and **Not** to combine them, at most three levels deep, as the server allows. The console shows the condition in a sentence under its parts.

Every control is reached and used with the keyboard alone, the order of steps included. **Save the draft** sends the whole document with the tag of the version's read, and the report is read again after it: each error and warning is shown on the card of its step, and the ones of the whole version above the steps. A draft with errors is saved; it cannot be published or put in report-only, and those actions say why.

**Simulate** opens a form of cases: a person chosen by name, or described by the means they have, and the context, an application chosen by name, an address, the levels asked for and whether it is a step-up. The results show, for each case, the version's decisions and those of the flow in force side by side, the steps performed and passed over with why, and whether they differ. A simulation changes nothing, and the form says so.

**Publish** opens a dialog of level 3 that shows, before the slug is typed, the report's warnings and the administrators who could not sign in under the version; the server refuses the publication when nobody who can repair the flow could. **Roll back** names the version that will be in force again.

### Choosing by name

A form that names a user or a group, a member of a group or an organization, an owner of a workload, a person to mark as a break-glass account, or the principal of a role, offers a field that searches as the person types: two characters or more ask the list of the interface with [its search](../api/admin-conventions.md#the-fields-of-each-list), `GET /users?search=…&limit=10` or `GET /groups?search=…&limit=10`, a moment after the last key, and show what it answers, a user by name and primary address, a group by name. The person chooses one, and the form keeps its identifier; nothing is sent until the person chooses. A search matches the start of a display name, an email address or a username, or of a group's name, without regard to case. A user identifier pasted whole is taken as it is, so that a person who cannot read users still names one. The principal of a role that is a client is given by its identifier, or from the client's own page, where it is filled in: the interface has no search of clients across applications.

### A person's page

The page of a user is the page of a person or of a workload; a workload's own changes are on [its screen](#screens), and the forms below are offered for a person only.

- **Change** opens a form of the display name, up to 200 characters, the language, a language tag such as `pt-BR` or none, and the username, or none to remove it. It sends only what changed, with the user's tag. The email address is not in it.
- **Change email address** asks for the new address. The server sends a link to it, good for 24 hours, and nothing changes until the person follows it; the form says so, and that the address is not a way to sign in until then. It is an action of level 2: the person's current address is typed in full.
- **Give a temporary password** asks for a password, in a field that hides it, typed twice. The server checks it as any new password, ends every session of the person, tells them by email, and the person chooses their own at their next sign-in. It is an action of level 2: the person's address is typed in full. The password is sent once and forgotten by the page: no screen shows it, and the server keeps no way to.
- **Standard claims** lists the claims the person has; **Change** opens a form with a field for each of [the standard claims](contexts/identity.md#standard-claims), the parts of the address among them, and whether the telephone number is verified. The form sends them all, a field left empty removing its claim. The server checks each, and a refusal names the claim, never the value.
- **Custom attributes** lists the person's values by the tenant's schema, read from `GET /custom-attributes`, each by its display name; **Change** opens a form with a field for each attribute of its type: a text field, a field of a whole number, a switch for a required boolean and a choice of yes, no or no value for one that is not, a date. An attribute with allowed values is a choice among them. A required attribute is marked. The form sends them all, a field left empty removing its value, as the interface takes them.
- **Consents** lists the consents the person gave that stand, each with the application, its scopes, when it was given and when it expires; **Withdraw** removes one, and every active grant of the person for that client is revoked.
- **Reactivate** is offered for a Suspended or Deactivated person, and **Remove** for anyone not Deleted. Removing erases the person's identifiers, name, language and claims, ends their sessions and revokes their grants, and cannot be undone: the person's address is typed in full.
- **Phone number and HOTP token** (Issue-190). The identifiers show the person's phone number, verified, beside their address, and the second factors show whether an HOTP token is in use. **Remove the phone number** and **Remove the HOTP token** are actions of level 2, the address typed in full. There is no form to add a number or set one as verified: only the person does, by typing back the code texted to it. The page says so where the number would be.
- **Break-glass account** says whether the person is marked, with the reason, who marked them and when, and how many times the account was used since, with the first and the last use. **Mark as break-glass account** and **Mark again**, after a use, ask for the reason; **Take the mark away** says that the next use is no longer a finding. Each is of level 2, the address typed in full.

### Custom attributes

The schema is a table of the tenant's [custom attributes](contexts/identity.md#custom-attributes), at most 50. **Define an attribute** opens a form of a new one: its name, which never changes, its display name, its type, `text`, `integer`, `boolean` or `date`, which never changes either, and, by type, the most characters and the allowed values of a text, one a line, or the least and the most of an integer; whether it is required; who may edit it, the person on their account page or administrators only; and the SCIM attribute it is read from, if any. **Change** opens the same form for one attribute, filled from a read of it, without the name and the type, and sends its tag. The form says before its button that a bound narrowed below a value some person holds is refused, with how many people hold one. **Remove** is of level 2: the attribute's name typed in full, and every person's value of it goes with it.

### Identity providers of every kind

**Add a provider** asks first for the kind, then for the fields of that kind, each with a sentence that says what it means:

| Kind | What the form asks |
|---|---|
| OpenID Connect | The alias, the display name, the issuer, the client identifier, the client secret, the scopes |
| GitHub | The alias, the display name, the client identifier and the client secret of the GitHub application, the scopes. GitHub has no issuer to give |
| Directory | The alias, the display name, the address of the directory, `ldaps://host`, the name Hodor binds with to search and its password, the base and the filter of the search, and the attributes of the subject, the email address and the name, `entryUUID`, `mail` and `cn` unless changed |
| SAML | The alias, the display name, the identity provider's entity identifier, its single sign-on address, its signing certificate in PEM, and the attributes of the email address and the name, `email` and `name` unless changed. A SAML provider has no client secret |
| Apple | The alias, the display name, the Services ID as the client identifier, the team identifier and the key identifier at Apple, each 10 uppercase letters and digits, and the private key Apple made, the `.p8` file, chosen from the computer. The issuer is Apple's, `https://appleid.apple.com`, and the scopes are `name email` unless changed |
| Microsoft | The alias, the display name, the client identifier and the client secret of the registration at Microsoft, the issuer, `https://login.microsoftonline.com/organizations/v2.0` for work and school accounts unless changed to `https://login.microsoftonline.com/common/v2.0` to add personal accounts, the scopes, and which organizations may sign in: a list of their tenant identifiers, one a line, from 1 to 100, or **Any organization**. Choosing any organization says, in a warning, that anyone can create an organization at Microsoft and sign in, and turns off **trusts email**, which the server refuses for such a provider |
| Facebook | The alias, the display name, the App ID and the App Secret, the scopes, `public_profile` and `email` unless changed. The issuer may be left out. It has no switch to create people or to trust addresses, and says why: a Facebook provider does neither ([signing in with Facebook](contexts/federation.md#signing-in-with-facebook)) |
| LinkedIn | The alias, the display name, the client identifier and the client secret, the scopes, `openid`, `email` and `profile` unless changed. The issuer may be left out. It has no switch to trust addresses, and says why: only LinkedIn's own word vouches for one |

Every kind also asks whether the people it lets in are created and whether it vouches for their addresses, but Facebook asks neither and LinkedIn only the first. Every kind offers two lists of pairs: the standard claims a person it creates is given, each from an attribute of the provider, for a directory and a SAML provider; and the tenant's custom attributes it fills, each from a claim or an attribute of the provider, for every kind. The secret, the directory's password or Apple's private key is typed into a field that hides it, or for Apple read from the file chosen, sent once, and never shown again: the server hands Apple's key to the key provider at once ([Decision 0124](../decisions/0124-apple-and-microsoft-accounts-of-any-organization.md)).

Every kind's form then has four more parts ([Decision 0130](../decisions/0130-providers-lifecycle-and-what-they-say.md)):

| Part | What it asks | Where it is absent |
|---|---|---|
| **Automatic linking domains** | The domains for which the provider links an existing account by itself, one a line, at most 20, with a sentence that says it is the tenant's statement that the provider is authoritative for those addresses, and a mark beside each domain the tenant does not hold verified, "links nothing yet", read with `domains:read` ([automatic linking](contexts/federation.md#automatic-linking)) | Facebook, LinkedIn and a Microsoft provider that lets in any organization, with a sentence that says why |
| **Keeping people up to date** | A row for each field the provider's kind gives, the custom attributes it fills among them, each with a choice of **Once**, the default, **The person wins** and **The provider wins**, and a sentence under the choices that says what each does at the next sign-in. Choosing **The provider wins** for a field the person may edit says that their change will be replaced ([keeping a person up to date](contexts/federation.md#keeping-a-person-up-to-date)) | Apple, with a sentence that says Apple gives the name only once |
| **Groups from the provider** | A list of mappings, each the claim or attribute, the exact value and a group chosen by name from the tenant's groups, read with `groups:read`; at most 50. A sentence says that whoever the provider says holds the value gets the group and everything given to it ([groups from a provider](contexts/federation.md#groups-from-a-provider)) | GitHub, Facebook, LinkedIn, Apple and a Microsoft provider that lets in any organization, with a sentence that says why. Shown read only to an administrator without `groups:write`, and never sent by their form |
| **When the provider is disabled** | **Keep their sessions**, the default, **End their sessions** or **Unlink them**, each with a sentence that says what happens to the people linked to it ([disabling a provider](contexts/federation.md#disabling-a-provider)) | Nowhere |

The page of a provider shows the settings of its kind. **Change** opens the form of its kind without the alias and the kind, which never change, and without the secret, which **Replace client secret** changes for a provider that has one; a directory's password is replaced the same way. For a SAML provider the page shows the address of Hodor's metadata to give the identity provider, and **Change** takes a new certificate when the identity provider changes its keys. For Apple the page shows the team and key identifiers and, as the address to register, the provider's form post address; **Change** takes a new team identifier but not the key identifier, and **Replace key** takes the new `.p8` file and its key identifier together, in one request, since the two never change one without the other. For Microsoft the page shows the organizations let in, or that any may sign in, and **Change** replaces the list whole. Every page shows the automatic linking domains, the precedence of each field the provider gives, its group mappings with each group by name and a link to it, its disable policy, and while a disable policy is being applied, a banner with the policy, when it started and how many people it has reached, refreshed every ten seconds. The server refuses a directory whose host is not on the installation's list, and a certificate it cannot use, and the console says each in words, the reason the server names included.

### Signing keys

The screen of [the tenant's keys](contexts/keys.md) shows the signing, encryption and data key sets, each with its versions; nothing of a key is ever shown, not even its public part, which the published key set holds. Keys rotate by themselves on a schedule; the screen is for looking at them and for the day a key must not wait.

- **Rotate** is offered for the signing and the encryption key sets. It asks for the algorithm, ES256 unless changed, or RS256, PS256 or EdDSA for signing, RSA-OAEP-256 unless changed, or ECDH-ES for encryption, and says that the version it replaces starts retiring and stays published for the installation's overlap, so that tokens already issued still verify. It is of level 3, confirmed as an action of level 2: the tenant's slug typed in full.
- **Revoke** is offered for each version that is not revoked or retired. It asks for the reason, 1 to 200 characters, and says that a signing version leaves the published key set at once, so that every token it signed stops verifying, and that revoking the active version before rotating leaves the tenant signing nothing until the next pass of the rotation job. It is of level 3, confirmed as an action of level 2: the tenant's slug typed in full.

### The certificate authority

The screen of [the tenant's certificate authority](contexts/keys.md#the-certificate-authority-of-a-tenant) is offered only when the installation turns the authority on with `HODOR_CERTIFICATE_AUTHORITY`: otherwise `GET /me` lists none of its permissions, and the navigation does not show it.

- With no authority, **Create the authority** asks for its kind, root or intermediate, its trust domains, one a line, at most ten, its common name, its lifetime in days for a root, the lifetime of the intermediates it signs, whether its name constraints hold URIs, on unless changed, and up to ten more DNS names its constraints permit. Before its button the form says that a root is in force at once and its trust domains become the tenant's, that an intermediate waits for its certificate, and, when URIs are left unconstrained, that this is for a Linkerd mesh that must accept other meshes' identities.
- An intermediate authority that waits shows its certificate signing request, to copy and have the tenant's root sign; **Install the certificate** takes the certificate the root signed and the certificates above it, in PEM, and the authority is in force. It is of level 2: the tenant's slug typed in full.
- **Remove the authority** is of level 2: the authority's common name typed in full. Its trust domains of source `authority` go with it, and every workload its intermediates vouch for is refused from the next request.
- The intermediates are a table, newest first, loaded a page at a time; choosing one reads it and shows it whole, its names, constraints, certificate and chain to copy, and its fingerprints. **Sign an intermediate** takes a mesh's certificate signing request in PEM and an optional lifetime in days, and shows the intermediate signed. **Withdraw** asks for the reason, 1 to 200 characters, and says that every intermediate of the same key is withdrawn with it and that the workloads they vouch for are refused from the next request; it is of level 2, the intermediate's subject typed in full.

### Authorities for client certificates

The authorities whose certificates may authenticate a client of `tls_client_auth` with a subject value ([authorities for client certificates](contexts/oauth.md#authorities-for-client-certificates)) are a table under Access, at most 20. **Add an authority** asks for a name and the certificate, in PEM, and says before its button that from the next request every certificate it issued may authenticate a client whose subject value it holds. Choosing one reads it and shows it whole, its certificate to copy. **Remove** is of level 2: the authority's name typed in full, and from the next request no certificate it issued authenticates a client.

### Break-glass accounts and support grants in the console

The screen of break-glass accounts lists [the marks](#break-glass-accounts), oldest first. A mark used since it was set is shown with its count and its last use, the posture's finding beside it. **Mark a person** asks for the person, [chosen by name](#choosing-by-name), and the reason, 1 to 500 characters; **Mark again**, offered for a mark that was used, asks for the reason again and puts the count back to zero, which ends the finding; **Take the mark away** says that the next use of the account is no longer reported. Each reads the mark first and is of level 2: the person's name, as the mark shows it, typed in full.

The screen of support grants lists [the grants](#support-grants) asked of the tenant, newest first, the 100 latest; older ones are in the audit log. A grant that waits is shown first, with who asks, the reason, each permission in words and the minutes it would last. Choosing a grant reads it and shows it whole, with its actions:

- **Approve** puts the grant in force, as it was asked, for its minutes from now. The dialog names the platform administrator, the permissions and when it would end, and says that every read through it is recorded in the tenant's audit log. It is of level 2: the tenant's slug typed in full.
- **Deny** refuses a grant that waits, and **End** ends a grant that waits or is in force, at once: the next read through it is refused. Each is of level 1, a dialog that names the consequence.

### The tenant's settings

The screen of the tenant's settings holds one card for each document of [the tenant's settings](contexts/tenant.md#settings) that the person may read, as the screen of the OAuth settings does. Each card shows the document as the server answers it, and its **Change** opens a form of that document, which sends it whole with the tag of its read. The forms keep to the bounds the server checks and say them:

| Card | What its form asks | Level |
|---|---|---|
| Password policy | The fewest characters of a password, 8 to 128, the most, from the fewest to 1024, and how many previous passwords cannot be used again, 0 to 24 | 2 |
| Breached passwords | Whether a new password found in the list of breached passwords is refused, and whether a new password is refused or allowed when the list cannot be read | 2 |
| Session policy | Minutes of inactivity after which a session ends, and hours after which it ends whatever happens, up to 30 days; the form shows them as minutes and hours and sends seconds | 2 |
| Second factor policy | Whether every sign-in must prove a second factor | 2 |
| Registration | Whether anyone may register | 2 |
| Email sign-in | Whether people may sign in with a code, or with a link, sent to their address | 1 |
| Text messages | Whether people may add a phone number, sign in with a code texted to it, and use it as a second factor, and the country calling codes a number may have, 1 to 50, at least one when phone numbers are on. The form keeps the two uses off while phone numbers are off. Issue-190 | 2 |
| Administrators' sessions | Minutes without a request of the console after which an administrator session ends, 5 to 15, and whether administrators must sign in with a security key or a passkey; the form says that it applies to administrators already working, the person using the console included | 2 |
| Assurance levels | One to three levels, each a name, as applications write it in `acr_values`, and its requirement, one factor, two kinds of factor, or two kinds of factor one of which is a passkey or a security key | 2 |
| SCIM deprovisioning | Whether a SCIM client's removal deactivates a person or deletes them | 1 |
| Limits on requests | The tenant's own bounds, each a limited endpoint, a bound, tenant, client or address, and a count a minute, 1 to 1,000,000; beside them the bounds in force with the installation's ceiling, which is in force while it is lower | 1 |
| Retention | Days the audit records are kept, 30 to 3650, or forever; days ended sessions are kept, 0 to 3650, or as the installation keeps them; and days an account is kept after its person [asked for its deletion](contexts/identity.md#deletion-asked-by-the-person), 0 to 30 | 2 |
| Brand | The tenant's name, 1 to 100 characters; its default language; the message on the sign-in page in English and in Brazilian Portuguese, each at most 300 characters, left empty for none; and whether the pages use Hodor's colors or the tenant's theme, with its six colors, the accent, the text on the accent and the accent's text for the light and the dark appearance, each written `#rrggbb` beside a sample of the color. The server checks the contrast of every pair, and the form says a refusal with the pair the server names. The card shows the logo, with **Choose a logo** to send a PNG file of at most 256 kibibytes and **Remove the logo** | 1 |

A form of level 2 asks for the tenant's slug typed in full below its fields, as the forms of the OAuth settings do. Turning the second factor off, opening registration, weakening the password policy or turning off the rule of a security key says, before the button, what it lets in. Turning on a code by text message to sign in says that whoever holds a person's phone signs in with it and with nothing else, and that every text is paid for; turning the second-factor use of text messages off, while the tenant requires a second factor, says that the people whose only second factor is their phone will set up another at their next sign-in, trusting whoever holds their password then. Shortening the retention says that the worker removes the oldest records at its next pass, with an anchor where it cuts, and that removed records cannot be read again.

### Exporting and verifying the audit log

The audit screen shows the head of the chain, its last sequence and hash, and the anchor of its last cut by retention, with what the cut removed, read from `GET /audit-chain`; an administrator compares the head with what an export ends with, as [verifying](contexts/audit.md#verifying) says.

**Export** asks for the first and the last sequence of the run, both optional, the whole chain unless given, and downloads the answer of `GET /audit-records/export` as the file the server names, such as `audit-acme-100-4210.ndjson`. Exporting moves personal data out of Hodor, so it is an action of level 2, the only one of the console that reads: the tenant's slug typed in full, after a sign-in of the last five minutes. When the run asked for is longer than 100,000 records, the export holds the first ones, and the screen says where the next part starts. The file is verified with `hodor-cli audit verify --file`; the console does not verify it.

### Security alerts and audit streams in the console

The screen of security alerts reads `GET /alerts` and shows the tenant's security contacts, or that it has none, and a table of the five alerts, each with its severity, the event type that raises it and whether it is on. **Change** opens one form of both, which sends them whole with the tag of the read: the contacts, one address a line, at most ten, and a switch for each alert. The form says before its button that a contact removed receives no more alerts and that an alert turned off is no longer sent, by email or by webhook, though it stays in the audit log. It is of level 2: the tenant's slug typed in full. A tenant with no contact is told that its alerts reach only its endpoints subscribed to `webhooks.alert_raised` and its audit log.

The screen of audit streams lists [the streams](contexts/webhooks.md#audit-streams), oldest first. A failing stream is marked so in red, with since when, as the posture's finding `audit_stream_failing` reports it. **Make a stream** asks for the format, syslog over TLS or JSON lines over HTTPS, each with a sentence that says what it sends; the address, `host:port` for syslog and an HTTPS address for JSON lines; an optional description; and, for syslog only, an optional certificate authority in PEM, the only roots the receiver's certificate is then checked against. The form says before its button that every record written from now on leaves Hodor for that address, and that the records before are an export. It is of level 2: the tenant's slug typed in full. A stream of JSON lines is made with its signing secret, shown once.

Choosing a stream reads it and shows it whole. A stream's address and format never change: to move it, an administrator makes a new one and removes the old. Its actions:

- **Try now** makes the stream due at once, whatever its status, and shows it as the server answers it. Of level 1, a dialog that says it sends from its place.
- **Rotate the secret**, for JSON lines only, asks how many hours the previous secret keeps signing, 24 unless changed, from 0 to 168, as for an endpoint; the new secret is shown once. Of level 2: the stream's address typed in full.
- **Remove** is of level 2: the stream's address typed in full. Its secrets go with it, and records written after its place are no longer sent there; they stay in the audit log.

### The dangerous action ladder

Each action has one level, written once in the console's action catalog (`src/actions.ts`), and its confirmation follows from the level ([design system, section 6.2](../design/design-system.md#62-the-dangerous-action-ladder)). Every action of level 2 and above also needs [a recent authentication](#recent-authentication): the catalog names the operations of each such action, and a test checks that each is in the server's table of operations that need one.

| Action | Level | Confirmation |
|---|---|---|
| Create a user | 0 | None: a form |
| End one session | 1 | A dialog that names the consequence |
| Remove a user's authenticator application, a key, their recovery codes, their HOTP token or their phone number (the last two with Issue-190) | 2 | The user's address typed in full: the person can no longer use it, and when it is the last second factor the recovery codes go too and, under a policy that requires one, the person cannot sign in until one is enrolled for them |
| Suspend a user | 2 | The reason, which the server requires, and the user's address typed in full |
| Add an identity provider | 1 | The form says who will be able to sign in, and whether they get an account, before its button |
| Change an identity provider's settings | 1 | The form, with the same sentence when people it lets in will be created |
| Replace an identity provider's client secret | 1 | A dialog that says sign-ins use the new secret at once |
| Enable an identity provider | 1 | A dialog that says it will be offered on the sign-in page, and, while a disable policy is being applied, that enabling stops it and that what it ended stays ended |
| Disable an identity provider | 2 | A choice of what happens to its people, the provider's disable policy chosen, with a sentence for each: their sessions kept; their sessions ended, in every application; or their sessions ended, their links removed and the groups it gave taken away. Then the alias typed in full: nobody signs in through it until it is enabled again |
| Register an application | 1 | The form says, before its button, whether people will be asked for consent: a first-party application is not asked |
| Change an application | 1 | The form, with the same sentence |
| Enable an application or a client | 1 | A dialog that says its clients, or it, get tokens again |
| Disable an application | 2 | The application's name typed in full: none of its clients gets a token until it is enabled again |
| Create a client | 1 | The form; a client with a secret gets its first secret, shown once |
| Change a client | 1 | The form, checked by the server against every rule of a client |
| Register or change a resource server | 1 | The form, which says that the audience can never be changed |
| Give a client a new secret | 2 | The client's name typed in full: every older secret but the newest stops at once, and the new one is shown once |
| End one secret of a client | 2 | The client's name typed in full: whatever still uses it stops getting tokens at once |
| Add a key to a client | 1 | The form, which refuses a key with a private part |
| Remove a key of a client | 1 | A dialog that names the `kid`: assertions signed with it are refused from now on |
| Disable a client | 2 | The client's name typed in full: it gets no token until it is enabled again |
| Change a role, or define one | 1 | The form; the server checks every permission and condition, and its refusal is shown in the form |
| Remove a role | 2 | The role's name typed in full: what it allowed everyone who holds it is denied from the next decision, and a role another role includes is refused |
| Declare a permission | 1 | The form |
| Remove a permission | 2 | The permission's name typed in full: a role that holds it is refused it from the next decision |
| Give a role | 3 | The role's name typed in full: whoever holds it may do what it allows from the next decision, and a role of `hodor:admin` makes them an administrator of the tenant |
| Bind a resource server, or change its binding | 1 | The form, which says, when an action fails open, that it is allowed while the engine is failing |
| Grant an entry of an access control list | 1 | The form |
| Remove an entry of an access control list | 1 | A dialog that names the permission, the resource and the principal: what it allowed is denied from the next decision, unless a role allows it |
| Draft a policy version, have it checked or tested, simulate it | 0 | None: a form or a button. Nothing reaches a decision until it is published, with `hodor-cli` |
| Draft a version of the sign-in flow, change or remove a draft, simulate a version | 0 | None: a form or a button. Nothing reaches a sign-in until it is published (Issue-191) |
| Put a version of the sign-in flow in report-only, or end report-only | 1 | A dialog that says what it records for every sign-in of the tenant, for how long, that it changes none, and that the version can no longer be changed |
| Publish a version of the sign-in flow | 3 | The tenant's slug typed in full, after the report's warnings and the administrators who could not sign in under it: every sign-in that starts from then on runs it |
| Roll back the sign-in flow | 2 | The tenant's slug typed in full: the version named is in force again for every sign-in that starts from then on |
| Change the settings of the record of decisions | 2 | The tenant's slug typed in full: decisions made from then on are kept as the settings say, and a decision not kept cannot be read later |
| Add or change a claim mapper | 1 | The form, which says that the claim is in the tokens issued from then on |
| Remove a claim mapper | 1 | A dialog that names the claim: tokens issued from then on do not carry it |
| Change the pushed authorization requests of the tenant | 2 | The tenant's slug typed in full: when pushing is no longer required, clients may send their requests through the browser again |
| Change DPoP of the tenant | 2 | The tenant's slug typed in full: when nonces are no longer required, a proof made earlier may be used until it expires |
| Change session management of the tenant | 1 | The form, which says whether clients' pages are given `session_state` and the check-session frame |
| Change backchannel authentication of the tenant | 2 | The tenant's slug typed in full: the life of a request, the interval between polls and the least an approval must reach apply to requests and approvals from then on |
| Change client registration | 2 | The tenant's slug typed in full: the ways and the policy apply to every registration from then on, and open registration lets anyone register a client |
| Make an initial access token | 1 | The form, which says the token is shown once; the token is shown once |
| Revoke an initial access token | 1 | A dialog that names the token: no registration is allowed with it from then on; clients it registered stay |
| Name an issuer of software statements | 1 | The form, which says that statements its keys sign are trusted from then on |
| Remove an issuer of software statements | 1 | A dialog that names the issuer: its statements are refused from then on; clients registered with them stay |
| Take a role away from a person or a client | 2 | The role's name typed in full: what it allowed is denied from the next decision |
| Remove a resource server's binding | 2 | The resource server's audience typed in full: every decision about it is denied until it is bound again |
| Create a group or an organization | 0 | None: a form |
| Change a group or an organization | 1 | The form, which says that whatever was given to it stays given, since its identifier does not change |
| Delete a group | 2 | The group's name typed in full: every member is taken out of it, and it is taken out of every group it was in |
| Add a member to a group | 1 | The form says that, when the member is a group, its members are in this group too, through it |
| Take a member out of a group | 1 | A dialog that says the member, and whoever is in the group through it, are no longer in this group |
| Delete an organization | 2 | The organization's name typed in full: its units, members and pending invitations are deleted with it |
| Create a unit | 0 | None: a form |
| Change a unit | 1 | The form, which says that moving a unit carries every unit below it |
| Delete a unit | 2 | The unit's name typed in full: its members are taken out of it, and stay in the organization |
| Put a member in an organization, or change their units | 1 | The form, with the units the member will be in |
| Take a member out of an organization | 1 | A dialog that says the person is no longer a member, nor in any of its units |
| Invite an email address | 1 | The form says that a message with a link goes to the address, good for seven days, and that an earlier invitation of this organization to the same address stops working |
| Withdraw an invitation | 1 | A dialog that names the address: the link in the message stops working |
| Create a service account or an agent | 0 | None: a form |
| Rename a service account or an agent, or replace its owners | 1 | The form, which says that its clients, keys and roles stay as they are |
| Enable a service account or an agent | 1 | A dialog that says its clients get tokens and its keys work again |
| Disable a service account or an agent | 2 | Its name typed in full: its clients get no tokens, its tokens stop at once and its API keys stop working until it is enabled again |
| Delete a service account or an agent | 2 | Its name typed in full: its tokens and API keys are revoked, its name erased and its owners forgotten, and it cannot be enabled again |
| Make an API key | 1 | The form, which says the key is shown once; the key is shown once |
| Revoke an API key | 2 | The key's name typed in full: whatever still uses it is refused at once |
| Register a webhook endpoint | 1 | The form says, before its button, that every event of the chosen types will be sent to the address, signed with a secret shown once |
| Replace the event types of an endpoint | 1 | The form, which says that only events that happen from now on are sent with the new choice |
| Rotate an endpoint's secret | 2 | The endpoint's address typed in full, and the hours the previous secret keeps signing, 24 unless changed: the new secret is shown once, and the previous one keeps signing for those hours, after which a receiver that still checks with it refuses every delivery |
| Remove an endpoint | 2 | The endpoint's address typed in full: its secrets and every delivery, pending, delivered or set aside, are removed with it |
| Change the security contacts and alerts | 2 | The tenant's slug typed in full: the form says that a contact removed receives no more alerts and that an alert turned off is no longer sent |
| Make an audit stream | 2 | The tenant's slug typed in full: the form says that every record written from now on leaves Hodor for the address; a secret of JSON lines is shown once |
| Try an audit stream now | 1 | A dialog that says the stream sends at once from its place |
| Rotate an audit stream's secret | 2 | The stream's address typed in full, and the hours the previous secret keeps signing, 24 unless changed: the new secret is shown once |
| Remove an audit stream | 2 | The stream's address typed in full: records written after its place are no longer sent there |
| Deliver a set-aside delivery again | 1 | A dialog that says the endpoint receives the event again, with the same `webhook-id` |
| Add a trust domain | 1 | The form says, before its button, that workloads of the trust domain are trusted as its source says from the next request, and that a bundle endpoint is fetched first and nothing is kept unless it answers a bundle that reads |
| Replace the source of a trust domain | 1 | The form says that the trust domain trusts only what the new source says from the next request, and that a refusal leaves it with the source and the bundle it had |
| Remove a trust domain | 2 | The trust domain's name typed in full: every workload of it is refused from the next request, and its bundle is removed with it |
| Accept a finding of the posture as a known risk | 2 | The form asks for the reason, 1 to 500 characters, and the days, 1 to 90, 7 unless changed, and says before its button that the finding stops counting in the score until then, and counts again after |
| Withdraw an acceptance | 1 | A dialog that says the finding counts in the score again at once |
| Change a person's display name, language or username | 1 | The form, which says that the username is a way to sign in and what UserInfo answers as `preferred_username` |
| Change a person's email address | 2 | The person's address typed in full: a link goes to the new address, and nothing changes until the person follows it |
| Give a temporary password | 2 | The person's address typed in full: every session of theirs ends, they are told by email, and they choose their own password at their next sign-in |
| Change a person's standard claims or custom attributes | 1 | The form, which says that a field left empty removes the value, and that tokens issued from then on carry the new values |
| Reactivate a user | 1 | A dialog that says the person may sign in again, and that the sessions and grants the suspension ended stay ended |
| Remove a user | 2 | The person's address typed in full: their identifiers, name and claims are erased, their sessions end, their grants are revoked, and it cannot be undone |
| Withdraw a consent | 1 | A dialog that names the application: every active grant of the person for its client is revoked, and the person is asked again at the next sign-in |
| Define a custom attribute, or change one | 1 | The form, which says that the name and the type never change, and that a bound narrowed below a value some person holds is refused |
| Remove a custom attribute | 2 | The attribute's name typed in full: every person's value of it is removed with it |
| Mark a break-glass account, or mark it again | 2 | The person's name typed in full: every use of the account from then on is recorded and reported, and marking again ends the finding of a use |
| Take a break-glass mark away | 2 | The person's name typed in full: the next use of the account is no longer reported |
| Approve a support grant | 2 | The tenant's slug typed in full: the platform administrator named reads what the permissions allow until the grant ends, each read recorded in the tenant's audit log |
| Deny a support grant | 1 | A dialog that says the platform administrator reads nothing through it |
| End a support grant | 1 | A dialog that says the next read through it is refused |
| Rotate a key set | 3 | Confirmed as level 2, the tenant's slug typed in full: a new version signs from now on, and the one it replaces stays published for the installation's overlap |
| Revoke a key version | 3 | Confirmed as level 2, the reason and the tenant's slug typed in full: a signing version leaves the published key set at once, and every token it signed stops verifying |
| Create the certificate authority | 1 | The form, which says that a root is in force at once and its trust domains become the tenant's, and that an intermediate waits for its certificate |
| Install the authority's certificate | 2 | The tenant's slug typed in full: the authority is in force, and its trust domains become the tenant's |
| Remove the certificate authority | 2 | The authority's common name typed in full: its trust domains go with it, and every workload its intermediates vouch for is refused from the next request |
| Sign an intermediate | 1 | The form, which says that the mesh's workloads under the intermediate are trusted from the next request, until it expires or is withdrawn |
| Withdraw an intermediate | 2 | The reason and the intermediate's subject typed in full: every intermediate of the same key is withdrawn, and their workloads are refused from the next request |
| Add an authority for client certificates | 1 | The form, which says that every certificate it issued may authenticate a client whose subject value it holds from the next request |
| Remove an authority for client certificates | 2 | The authority's name typed in full: no certificate it issued authenticates a client from the next request |
| Change the password policy, breached passwords, the session policy, the second factor policy, registration, administrators' sessions, the assurance levels, the text messages (Issue-190) or the retention | 2 | The tenant's slug typed in full: the setting applies from the next request, or, for the retention, from the worker's next pass |
| Change email sign-in, SCIM deprovisioning or the limits on requests | 1 | The form, which says that it applies to requests that arrive after it |
| Change the tenant's brand, set or remove its logo, or set or remove an organization's logo | 1 | The form, which says that the pages show it from the next page a person opens |
| Export the audit log | 2 | The tenant's slug typed in full: the run of the chain is downloaded, with the personal data its records hold |
| Rotate an API key | 1 | The dialog asks the new key's lifetime and how long the old one keeps working, and says the new key is shown once |
| Add a routing rule | 1 | The form says, before its button, whom the rule sends where, and, when Hodor's own ways are off, that those people can no longer sign in with a password, a passkey, or a code or a link by email |
| Replace a routing rule | 1 | The form, with the same sentence |
| Remove a routing rule | 2 | The rule's name typed in full: the people it routed get the next rule that matches them, or the tenant's default, at their next sign-in |
| Claim a domain | 0 | None: a form. The domain's page then shows the record to publish |
| Verify a domain | 0 | None: a button. What the check found is said in words |
| Release a domain | 3 | The domain's name typed in full: routing on it stops at once, and another tenant can hold it |

The dialog says what will happen in words the reader can check, never puts the destructive button first or focused, and does not act on Enter. After the action a toast confirms it; the audit record it produced is on the audit screen.

A form of a setting of the tenant whose action is of level 2, such as client registration or the password policy, asks for the tenant's slug typed in full below its fields, before its button, and its button is the form's: the form is its own dialog. An action of level 3, such as giving a role or rotating a key set, is confirmed as one of level 2: the step-up does not yet prefer a passkey.

### Changing what someone else changed

The console follows [the conventions of the administration interface](../api/admin-conventions.md), so that two administrators changing the same thing never overwrite each other (Requirement-Console-09, [Decision 0118](../decisions/0118-the-console-catalog-of-operations.md)):

- **Every change sends the tag of the read the screen showed.** The client of the console interface keeps the `ETag` each read answers, by the read's path, and the tag each change answers. A change of a resource that has a read sends `If-Match` with the tag it holds for that read: a client's settings, secrets and keys the client's tag, a role the role's, a setting of the tenant the setting's, a person's profile, claims, attributes and life the user's, a rotation or a revocation the key set's, the installation or removal of the authority the authority's.
- **A form of an entry of a list reads the entry when it opens.** A claim mapper, a role, an entry of an access control list, an initial access token, an issuer of software statements, a custom attribute, a break-glass mark, a support grant, an intermediate and an authority for client certificates are shown in a list, which is not a version of any of them; their forms, and the dialogs that remove them, ask for the entry first, fill themselves from it, and send its tag.
- **A change refused with `412` changes nothing.** The form or dialog stays open and says that someone changed this since it was opened, with **Show the latest**, which reads it again; the person makes their change again on what they now see. The console never sends the change again with the newer tag by itself.
- **Every `POST` carries an `Idempotency-Key`**, a new one for each action the person takes, the same when the request is sent again after a step-up. The answer kept with it is the one the server gave first, secret included, so a creation whose answer was lost is not made twice.

### What the console never does

- It never shows or sets a password. A new user chooses one by recovering it.
- It never shows an identity provider's client secret. A secret is typed into a field that hides it, sent once, and forgotten by the page; the provider's screen says only that one is set.
- It shows a client's new secret once, in the answer that made it, and forgets it when that dialog closes. The dialog says so and offers to copy it; no screen shows it again, because the server cannot.
- It shows an API key, and an endpoint's or an audit stream's signing secret, once, in the answer that made it, as it shows a client's new secret, and forgets it when that dialog closes. A key is named afterwards by its last four characters, and a secret by when it started.
- It never shows the body of a webhook delivery: the server answers a delivery without it.
- It never shows the link of an invitation, nor anything of its secret. The server sends the link in the message and keeps only a hash of the secret; the console shows the address, the units and when the invitation expires.
- It shows an initial access token once, in the answer that made it, as it shows a client's new secret. A token is named afterwards by its last four characters.
- It never shows what a client's key set address answers, nor a registered client's registration access token: the server shows neither.
- It never shows a temporary password after the form that gave it, nor a directory's password: each is typed into a field that hides it, sent once, and forgotten by the page.
- It never shows anything of a key of the tenant, of its certificate authority or of an intermediate: the server answers a key by its identifier and provider alone. Certificates and certificate signing requests are public, and are shown to copy.
- It never reads the tenant through a support grant: a grant is answered here, and used by a platform administrator through the administration interface.
- It never publishes a policy version: the key that signs bundles is not on the server.
- It never holds a token: there is none to hold.
- It never shows data it did not get from the server.

## How a screen is built

Every screen of the console is built the same way, so that a new resource takes a row in each table below and a screen in the pattern of the others.

| Piece | Where | What it holds |
|---|---|---|
| Addresses | `src/address.ts` | The table of the console's addresses: for each collection its segment under `/tenants/{slug}/console`, the name of its list screen and the name of the screen of one of it. Parsing an address and writing one read the same table |
| Screens | `src/screens/registry.tsx` | For each screen: the permission it needs, or the permissions any one of which opens it, as for the tenant's settings, the entry of the navigation it belongs to, and the component that draws it. The frame draws the navigation, chooses the screen and says that a screen the person may not open does not exist, all from this table |
| Navigation | `src/App.tsx`, `SECTIONS` | The groups of the navigation and their entries, in the order of [the control plane](../design/control-plane.md#2-information-architecture) |
| Actions | `src/actions.ts` | Every action that changes something: its level, its permission and the operations of the interface it sends, as `METHOD /path` written as the OpenAPI document writes them |
| Reads and the rest | `src/operations.ts` | The reads the console makes; the read whose tag each change sends; and every operation of the interface the console does not have, with the issue that brings it or why it is not a tenant console's |
| Client | `src/client.ts` | The only code that knows paths and answers. It refuses to send an operation the catalog does not name, and adds `If-Match` and `Idempotency-Key` as [changing what someone else changed](#changing-what-someone-else-changed) says |
| Copy | `src/messages/` | One file per language, and beside them one file per language for each area of screens, such as `en-oauth.ts` and `pt-BR-oauth.ts`, which the language's file takes in. A test fails if a language lacks a message another has |

A screen of a collection is a table, loaded a page at a time when the interface pages it, with the button that creates one when the person may. A screen of one resource shows what it is first, then its parts as sections, each with its facts and the actions on it; a setting with several members is a section whose **Change** opens a form of that section alone. Forms are dialogs: `parts/SettingsForm.tsx` is the dialog of a form, with the level of its action under its title, its refusal shown at the top, and the typed slug when the action is of level 2 and above. Dangerous actions go through `parts/Confirm.tsx`, whose confirmation follows the level of the action in the catalog. Every dialog of the console is `parts/Dialog.tsx`, Astryx's dialog drawn only while it is open: it notes the element that had the focus when it opened, before a field of the dialog takes the focus, and gives the focus back to that element when the dialog closes, by Escape, by **Cancel**, by its close button or after its form was sent, if the element is still on the page. A rule of the linter refuses Astryx's dialog anywhere else in the console. The words under the title of a dialog say what it asks: "type to confirm" only when it asks for a name to be typed, and "confirm the consequence" for a dialog of level 2 and above that does not.

Three tests hold the pieces together: one of the console compares the catalog and `src/operations.ts` with the OpenAPI document, so that every operation of the interface has a form, a read or a reason; one of the server holds the actions of level 2 and above to [the operations that need a recent sign-in](../api/console-interface.md#operations-that-need-a-recent-sign-in) and the others to the operations outside them; and one of the server holds the reads of `src/operations.ts` to the reads the server tags each change with. Each screen has unit tests that render it against answers written as the server writes them.

The console catalog records which operations are available elsewhere. The system tenant administers other tenants and an [authentication device service](contexts/oauth.md#through-an-authentication-device-service) answers backchannel requests. Administrators manage JWT bearer assertion issuers through the administration API or `hodor-cli assertion-issuer`. During Milestone 28 acceptance, use the [SAML client API](../api/admin-api.md#saml-clients) to list and register service providers, rotate their signing certificates and remove registrations. The console's OAuth client forms do not manage those registrations.

One action reads: exporting the audit log, `GET /audit-records/export`, is a read the server holds to [a recent sign-in](#recent-authentication), so it is an action of level 2 of the catalog rather than a read, and the console's test allows a `GET` in the catalog for it alone ([Decision 0120](../decisions/0120-the-consoles-security-directory-and-tenant-screens.md)).

## Language

English and Brazilian Portuguese, chosen as on the hosted pages. All copy lives in one file per language, and a test fails if one has a message the other lacks.

## How it is served

As the hosted pages are: one `index.html` answers for every screen of every tenant, with the same Content Security Policy, and the other files are served outside any tenant, at `/admin-console/assets`, with names that carry a hash of their content. The console's policy has one directive more than theirs, `frame-src 'self'`, so that it can show [the preview of a message](contexts/notification.md#the-preview) from an answer of its own in a sandboxed frame.

The server answers with `index.html` only at the addresses of the console's screens, its list `CONSOLE_PATHS` in `crates/protocol-http/src/pages.rs`; any other address under `/tenants/{slug}/console` is not found. A test of the server holds that list to the console's own, `src/address.ts`, so a new screen is the console when reloaded or opened from a link.

One thing differs from the hosted pages. Astryx places a menu, a tooltip or a toast with rules it writes into the page as a style element, which the policy refuses. The build writes those rules into the console's compiled style sheet instead (`src/layer-rules.css`, filled by `vite.config.ts`), and `index.html` carries the mark that tells Astryx they are in place. A change of Astryx's version is followed by a look at the browser's console for a refused style.

`hodor-server` is told where the built console is with `HODOR_CONSOLE_DIRECTORY`. Without it the server serves no console page; the console interface is still answered. The image builds the console and sets the variable.

## Where the code is

| Path | What it holds |
|---|---|
| `frontend/admin-console/src/` | The application: the frame, with the end of the console session and the warning before the idle limit, the screens and their registry, the client of the console interface, which sends a refused request again after a step-up with the same tag and key, the action catalog and the operations, the copy in both languages |
| `frontend/admin-console/src/parts/` | Hodor's own components the console needs: the dialog every other one is drawn in, which gives the focus back to what opened it, the confirmation dialogs of the ladder, the dialog of a form, the identifier, the step-up dialog, the secret shown once |
| `frontend/admin-console/browser-tests/` | The tests that drive a real browser against a running stack, and what they share in `support.ts` |
| `frontend/admin-console/src/webauthn.ts` | Turning the options of the WebAuthn step into what the browser takes, and its answer back |
| `crates/protocol-http/src/admin.rs` | The handlers shared by the administration interface and the console interface, how each knows who is asking, the administrator session the console interface keeps, and the tables of operations, of conditional changes and of operations that need a recent sign-in |
| `crates/session/src/domain/administrator.rs` | The administrator session and its rules |
| `crates/protocol-http/src/pages.rs` | Serving an application of static files: the hosted pages and the console |

The console reads the compiled Hodor theme from `frontend/auth-ui/src/themes/hodor/`, as the showcase does.

## Working on it

```bash
cd frontend/admin-console
npm ci
npm run lint && npm run typecheck && npm test && npm run build
```

Each screen has unit tests, which render it against answers written as the server writes them; the three tests of [how a screen is built](#how-a-screen-is-built) hold the catalog to the server; and browser tests drive the console against a running stack.

### The browser tests

The browser tests drive Chromium with Playwright against the console as the image serves it, with the whole [development stack](../development/local-setup.md#running-the-development-stack) behind it, as the [hosted pages' tests](hosted-pages.md#how-the-pages-are-tested) do. Each test makes a tenant of its own and its first administrator with `hodor-cli admin bootstrap`, who chooses a password through a recovery link; then it signs in through the console's real sign-in: the console sends the browser to the tenant's sign-in page, the administrator signs in there, and opens the console again ([signing in](#signing-in)).

| Test file | What it shows |
|---|---|
| `sign-in.spec.ts` | Nobody signed in is sent to the sign-in page; signed in, the console opens on the security posture; a person without a role is told they have no access; signing out returns to the sign-in page |
| `clients-and-applications.spec.ts` | Issue-174: an application registered, not the tenant's own, and a confidential client made with its secret shown once, never on the client's page, even reloaded, and taken when the client proves who it is, where a wrong one is refused; a public client, which has no secret; a resource server of the application, listed by the authorization screen; the record of decisions; a policy version drafted in the editor, checked and tested on the worker's next pass, and the command that publishes it shown |
| `security-directory-and-tenant.spec.ts` | Issue-175: the signing keys rotated, with the tenant's slug typed; a person's standard claims edited; a custom attribute defined; a setting of the tenant changed; the security alerts given a contact; an audit stream of JSON lines made, its secret shown once |
| `posture.spec.ts` | The security posture: its score, its findings, and a finding accepted for a week |
| `confirmations.spec.ts` | An action that needs a recent sign-in: with the sign-in moved six minutes into the past in the stack's database, suspending a person opens the step-up dialog, and after the password the person is suspended. An action that needs a typed confirmation: its button stays disabled until the name is typed in full. A change refused with `412` because another administrator changed the same thing through the administration interface: the form says so, and **Show the latest** shows what is there now |
| `controls.spec.ts` | Directory filters, audit dates in UTC, chronological order, mobile navigation and keyboard focus |
| `keyboard.spec.ts` | The keyboard alone: the first stop of Tab the link that skips to the screen, the navigation walked with Tab, a screen opened with Enter, its form opened, filled and submitted, and the result shown, without the mouse; a dialog closed with Escape, which gives the focus back to the button that opened it; and a screen opened from the search with its shortcut |

Every test fails when the page breaks the Content Security Policy, throws an error or writes one to the browser's console, but for the browser's word that the frame of [a message's preview](contexts/notification.md#the-preview) refused a script: the tests' own watcher is put in every frame, and refusing it is what that frame is for; and on each screen it opens, an automatic accessibility check, axe, finds no violation of the Web Content Accessibility Guidelines 2.2 at level AA it can test. A frame that may run no script, such as [the preview of a message](contexts/notification.md#the-preview), is left out of that check: axe is a script that runs in each frame, and the browser keeps it out; what the frame shows is a message, written by Hodor, not a screen of the console. Long values are pasted into a field, never typed key by key. How to run them is in [local setup](../development/local-setup.md#the-consoles-browser-tests); continuous integration runs them against the image, after the hosted pages' browser tests.

`npm run dev` serves the console at `http://localhost:4175/tenants/acme/console/` and passes `/tenants/…/console/api`, `/tenants/…/interaction` and `/tenants/…/account` on to a server at `http://localhost:8080`, so that the console in development works against the [development stack](../development/local-setup.md#running-the-development-stack).

## What is not built yet

The console is used in production with these known gaps. Each is a requirement of [the console](../product/requirements.md#admin-console-admin-console) or a screen of [the control plane](../design/control-plane.md).

| Missing | Why | Arrives with |
|---|---|---|
| Sign-in by OpenID Connect, with the tokens kept by the server | Hodor issues no tokens yet ([Decision 0020](../decisions/0020-console-on-the-hodor-session.md)) | Phase 2 |
| A step-up inside the console for a person who signs in only through an identity provider or with a passkey alone | A step-up never accepts an alternative; such a person signs out and signs in again | Linking with proof of control, Milestone 24 |
| A step-up that prefers a passkey for the actions of level 3 | Levels 2 and 3 both ask for a sign-in of the last five minutes, by the steps of the tenant's flow ([Decision 0115](../decisions/0115-administrators-sessions.md)) | Later |
| Reading a tenant through a support grant from the console, with the warning scope bar of [the control plane](../design/control-plane.md#5-how-the-console-protects-itself) | The console of a tenant recognizes only its own sessions; a platform administrator reads through the administration interface | Later |
| Live activity beyond the posture's tiles | The server has no resources for live activity yet. The [security posture](#the-security-posture) is built | Milestone 31 |
| The issuers of assertions of [the JWT bearer grant](contexts/oauth.md#the-issuers-of-assertions-a-tenant-trusts): naming, changing and removing them | The administration interface and `hodor-cli assertion-issuer` manage them ([Decision 0133](../decisions/0133-the-jwt-bearer-grant.md)) | With the console pages of clients |
| Choosing a client by name as the principal of a role on the roles screen | The interface searches clients within one application only; a client's own page gives it a role with the client filled in | Later |
| Verifying an export of the audit log in the browser | `hodor-cli audit verify --file` verifies it without the database | Not planned |
| The platform's screens in the system tenant: deleting a tenant, reading its purge report, and asking for, reading and withdrawing support grants | They are operations of the system tenant on another tenant, which the console of a tenant does not hold; a platform administrator uses the administration interface and `hodor-cli` | Not scheduled |
| Adding GitHub providers and directories, and changing their settings or secret, from the console | The form is the one of OpenID Connect providers | Issue-175 |
| Live activity beyond the posture's tiles, signing keys, the certificate authority, authorities for client certificates | The server has no resources for live activity yet; the administration interface and `hodor-cli` manage the rest. The [security posture](#the-security-posture) is built | Milestone 31 for live activity; Issue-175 for the rest |
| The tenant's settings: its policies for people, administrators' sessions, assurance levels, limits on requests, breached passwords, SCIM deprovisioning, email sign-in, the retention of the audit log | The administration interface and `hodor-cli` set them | Issue-175 |
| Exporting the audit log and reading the head of its chain from the console | The administration interface and `hodor-cli audit` do | Issue-175 |
| Reactivating, changing or removing a user, changing their email address, giving a temporary password, withdrawing a consent, changing a person's standard claims and custom attributes, and the tenant's schema of custom attributes | The administration interface and `hodor-cli` do | Issue-175 |
| Choosing a member of a group or an organization, an owner of a workload, or the principal of a role, by name, rather than pasting an identifier | The administration interface [searches](../api/admin-conventions.md#lists) users and groups by the start of their names; the console's forms do not ask it yet | Issue-175 |
| Listing a workload's clients, or the workloads a person owns | The administration interface has no such listing; a client's page names its principal | Next |
| Publishing and rolling back a policy version from the console | The key that signs bundles is not on the server; the page of a tested version shows the command ([Decision 0118](../decisions/0118-the-console-catalog-of-operations.md)) | Not planned |
| Syntax colors and completion in the policy editor | The editor is a text area per file; the server's check reports each error with its place | Later |
| A visual canvas of the sign-in flow, with the difference from the version in force | The editor of Issue-191 is made of forms | Issue-220, Milestone 31 |
