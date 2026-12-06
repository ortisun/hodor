# The session context

The `session` context owns sessions: the record that a user signed in to a tenant from a browser, and for how long that remains true. It answers one question for the rest of the system: who, if anyone, is this request from?

It does not sign anyone in. The `authentication` context decides that a user proved who they are and asks this context to start a session. Everything after that, such as the session's expiry and its revocation, belongs here.

This page specifies the part built in Milestone 1, what the account pages ask of it since Issue-176, and [devices](#devices), recognized by a cookie and trusted by their person (Issue-192, specified and not built yet). Limits on concurrent sessions are added by Issue-193.

## What a session is

| Field | Meaning |
|---|---|
| Identifier | A `SessionId`. Safe to show and to log; it does not grant access |
| User | Whose session it is |
| Token | The secret the browser presents. Only its hash is stored |
| Signed in at | When the user last proved who they are: the latest of the times below |
| Assurance | How strongly: single factor, multi-factor or phishing-resistant ([what a sign-in must reach](authentication.md#what-a-sign-in-must-reach)) |
| Methods | Which methods were used, for example `password`, each with the time it was last proven |
| Last activity | When the session was last used, to the nearest minute |
| Idle timeout | How long the session survives without activity |
| Absolute expiry | The moment after which the session ends whatever happens |
| Where from | The address and the browser description seen when it started, for the user's own review |
| Device | The [device](#devices) it was started on, Issue-192 |
| Revocation | When and why it was ended early, if it was |

### The token

- The token is 32 random bytes from the operating system, written as 64 hexadecimal characters.
- It is returned once, when the session starts or its token is replaced. Hodor stores only its SHA-256 hash, so a copy of the database contains no usable token.
- A plain hash is enough: the token has 256 bits of randomness, so there is nothing to guess and a slow hash would add nothing.
- The session identifier and the token are different things on purpose. The identifier appears in lists, events and logs; the token appears nowhere but the browser's cookie.

### The facts a session carries

A session records the facts of the sign-in: when, how strongly, and by which methods. Other contexts read these facts to decide whether the session is good enough for what is being asked, without knowing how sign-in works. An application that requires a recent or a stronger sign-in compares its requirement with these facts.

Each method keeps the time it was proven, so that a request that accepts only a recent sign-in (`max_age`) can tell which of them are recent: a person who signed in with a password in the morning and answered with a security key a minute ago has a recent key and an old password.

### Raising a session

A [step-up](authentication.md#step-up) does not start a new session: it **raises** the one the person has.

| Rule | Why |
|---|---|
| Only an active session is raised, and only for the user it belongs to | A session ended meanwhile is not brought back |
| The methods proven in the step-up are added, or their time is moved to now when the session had them already. The methods it did not prove keep their times | Each method says when it was last proven |
| The assurance becomes the higher of the session's and the step-up's | A step-up that carried only the recent methods does not lower what the older ones proved |
| Signed in at becomes now | The person proved who they are now |
| The token is replaced | What the session may do increased |
| The timeouts and the absolute expiry do not change | A step-up does not keep a session alive past its limit |

## Lifecycle

![The lifecycle of a session: start makes it Active; being used keeps it Active; idle for too long, or the absolute expiry reached, makes it Expired; sign out, an administrator or a password change makes it Revoked; Expired and Revoked end it](../../images/diagrams/session-states.svg)

| State | Accepted | How it is reached |
|---|---|---|
| Active | Yes | Started and neither expired nor revoked |
| Expired | No | No activity for the idle timeout, or the absolute expiry has passed |
| Revoked | No | Ended on purpose; carries a reason |

Rules:

- A session is Expired from the moment either limit passes. Nothing has to run for that to take effect: the state is computed from the stored times whenever the session is presented.
- The absolute expiry is fixed when the session starts and can never be extended. No amount of activity keeps a session alive past it.
- Using a session moves its last activity forward, but at most once a minute, so that a busy session does not cause a write per request.
- The timeouts are copied into the session when it starts, from the tenant's [session policy](tenant.md#session-policy). Changing the policy affects new sessions, not existing ones.
- Revoking is final and can be repeated without effect. An expired session can still be revoked, which records why.
- Replacing the token gives the session a new secret and makes the old one useless at once. It is done whenever what the session is allowed to do increases, so that a token captured earlier cannot ride along.

## A person's own sessions

A person sees and ends their own sessions on [the sessions page](../hosted-pages.md#a-persons-sessions) of the account pages, through [the interaction interface](../../api/interaction-api.md#listing-sessions) (Requirement-Session-04 and 06, for the person; [Decision 0119](../../decisions/0119-the-account-pages-completed.md)).

| What the person sees | Where it comes from |
|---|---|
| Their active sessions, newest first | List a user's sessions |
| The device of each | The browser's description kept when the session started, read into words by the page. Nothing else is kept of a device |
| The address, the start and the last activity | The session, as stored |
| The applications signed in with each | The [OAuth context](oauth.md#signing-an-application-out-of-a-session): the clients with an active grant made in the session whose scopes hold `openid`. This context does not know which applications a session served |

| Rule | Why |
|---|---|
| Only the person's own sessions are listed, and only those of the tenant of the address | A person never learns of another's sessions |
| Ending a session that is not the person's, does not exist or has ended is answered the same | The same |
| Signing an application out of a session leaves the session active | The person's other applications still use it |
| Ending a session tells its applications, as any revocation does | `session.revoked` reaches back-channel logout |

## Devices

> [!NOTE]
> Specified for Issue-192 of Milestone 26 ([Decision 0137](../../decisions/0137-risk-signals-and-trusted-devices.md)); not built yet.

A **device** is one browser at one address of one tenant, recognized by a cookie that holds a random identifier and a secret. It is what the [risk signals](authentication.md#risk-signals) `new_device` and `trusted_device` read, what a person trusts, and the device each session is started on. Issue-193 shows it on each of a person's sessions (Decision 0138): the device of a session and the device a person trusts are the same identifier.

| Rule | Why |
|---|---|
| A device is made when a sign-in completes in a browser that presented no device of the tenant, or one that is unknown, of another tenant or whose secret is wrong: the answer sets [the device cookie](../../api/interaction-api.md#the-device-cookie). Nothing is made for a sign-in that does not complete | Someone who cannot sign in leaves nothing behind |
| The cookie holds the device's identifier and a secret of 256 bits; Hodor keeps the secret's SHA-256, the [host](tenant.md#a-tenants-host) it was made at, and the description of the browser that first presented it, cut to 256 characters | A copy of the database recognizes no browser |
| **Never a fingerprint.** Nothing about the browser is measured, hashed or compared: not its fonts, screen, canvas, plug-ins, languages or headers. A browser that cleared its cookies is a new device | Recognizing a browser without its consent would identify people across what they did not choose to link |
| One device serves whoever signs in on it. What it is to each person is a record of its own: when they first and last completed a sign-in on it, and their trust | A device known to one person is new to another, and one person's trust is worth nothing to another |
| The session records the device it started on, `device_id`. A step-up keeps the session's device | The sessions page names the device of each session; trusting needs the session's own device |
| The same browser at the installation's address and at the tenant's own host is two devices | A cookie of one address is never sent to the other |
| A device is looked up by tenant, identifier and the hash of the secret together | A cookie presented to another tenant finds nothing |

### Trusted devices

A person **trusts** a device so that their tenant's flow may ask less of it, such as no second factor. Trust is a [fact a condition reads](authentication.md#signals-in-a-flow), never a factor: a sign-in on a trusted device proves what its steps prove, and no more.

![The states of a device for one person: a completed sign-in makes it Known; a sign-in keeps it Known; trusting it after a sign-in of two factors makes it Trusted; the end of the trust's days, a password reset, a second factor removed by an administrator or the tenant turning trust off make it Known again; forgetting it, or the history passing, ends it, and a Trusted device ends only by being forgotten](../../images/diagrams/session-known-device-states.svg)

| Rule | Why |
|---|---|
| Only the person trusts a device, and only the device the browser holds: [`PUT /interaction/devices/current/trust`](../../api/interaction-api.md#a-persons-devices), with the session's CSRF token and the device's cookie | An administrator never trusts a device for someone |
| It needs a session started on that very device, and methods proven in the last five minutes that reach multi-factor | Whoever holds only a password, or a session cookie copied to another browser, cannot trust their own browser |
| Trusting replaces the device's secret, and the answer sets the cookie anew | A cookie copied before the device was trusted carries no trust |
| Trust lasts the tenant's [trusted device days](tenant.md#sign-in-risk-policy), 30 by default, from the moment it was given; signing in does not extend it | Every so often the person proves both factors again |
| At most 10 trusted devices a person; trusting another ends the trust of the one used longest ago | A person's trust does not spread without end |
| Trust ends at once when the person or an administrator forgets the device; when the person's password is reset by recovery or replaced by a temporary one; when an administrator removes one of their second factors; when they are suspended, deactivated or removed; and, for every device of the tenant, when the tenant turns trusted devices off | Each is a moment someone else may have had the person's factors |
| Trust is read at every sign-in from its row | An ended trust is ended for the next sign-in on every server |

**Forgetting** a device removes what it is to the person, its trust with it: the next sign-in on it is a new device. It needs no recent sign-in, since it only asks more of the next sign-in. The device itself goes when no person is known on it any more.

### A person's own devices

A person sees and forgets their devices on [the devices page](../hosted-pages.md#a-persons-devices) of the account pages, through [the interaction interface](../../api/interaction-api.md#a-persons-devices); an administrator sees and forgets them [on the person's page](../admin-console.md#a-persons-page) and through [the administration interface](../../api/admin-api.md#a-users-devices).

| What the person sees | Where it comes from |
|---|---|
| Each device they are known on, last used first | The device's record for the person |
| The device in words, such as "Firefox on Linux", and its host | The description and the host of the device |
| When they first and last signed in on it, and its latest place by region and country | Their record, and the place of their latest completed sign-in on it in [the authentication context](authentication.md#what-is-kept) |
| Whether they trust it, and until when | Their record |
| Whether it is the device of this browser | The device cookie of the request |

### Limits and retention

| What | Limit or retention |
|---|---|
| Devices a person is known on | 50; past that, the one used longest ago is forgotten, a trusted one last |
| Trusted devices a person | 10 |
| A device's record for a person | Removed the tenant's history, 90 days by default, after the person's last sign-in on it, unless it is trusted until later |
| A device no person is known on | Removed by the cleanup `devices` |
| The cookie | 400 days in the browser; worth nothing once its device is removed |

Every record of a device names a person, its description included, and is personal data: in the person's export under `devices`, and erased with them.

### Command-line tool

| Command | What it does | Prints |
|---|---|---|
| `hodor-cli device list --tenant <slug> --user <id or login identifier>` | Lists the devices the person is known on, last used first | One line per device: `<id> <host or -> <last sign-in> <country or -> trusted-until <time or ->`, then its description |
| `hodor-cli device forget --tenant <slug> --user <id or login identifier> (--device <id> \| --all)` | Forgets one device of the person, or all of them, as an administrator would, with the system as the actor | `forgotten <count>` |

They need `HODOR_DATABASE_URL`, as the tenant commands do, and exit with a status that is not zero on a refusal.

## Administrator sessions

The admin console keeps a record of its own beside a person's session: an **administrator session**, with its own last activity, idle limit and 12 hours ([Decision 0115](../../decisions/0115-administrators-sessions.md)). It belongs to this context because it is a fact about a session, and it is specified, with its rules and its states, in [the admin console](../admin-console.md#administrator-sessions). This context keeps it and computes its state; the console interface decides when to ask.

| Rule | Where it is enforced |
|---|---|
| At most one per person's session; a new one replaces the one that ended | The store keeps one row per session |
| It starts only for an active session whose sign-in is at most five minutes old and whose assurance reaches what is required | `AdministratorSession::start` |
| In force until the idle limit passes without activity, at most 12 hours after it started | `AdministratorSession::state_at`, against the limits given at each request |
| Activity is recorded at most every 15 seconds | `AdministratorSession::record_activity` |

## Operations

| Use case | What it does |
|---|---|
| Start session | Creates a session for a user with the sign-in facts and the tenant's timeouts, and returns the token once |
| Find by token | Returns the active session a token belongs to, and records the activity. A token that is malformed, unknown, expired or revoked finds nothing, and all four look the same to the caller |
| List a user's sessions | Returns the user's active sessions, newest first, for the account pages and for administrators |
| Revoke session | Ends one session, with a reason |
| Revoke one of a user's sessions | Ends a session only if it belongs to the given user and is active; otherwise it reports that there is no such session, without saying which was the case. This is what a person uses on their own sessions |
| Revoke a user's sessions | Ends all of a user's active sessions, optionally keeping one: used when a password changes, where the session that made the change survives. It can also run in the caller's unit of work, as [deprovisioning](provisioning.md#deprovisioning) does |
| Replace token | Gives a session a new token |
| Raise session | Adds the methods of a step-up to a session, raises its assurance and replaces its token, as [raising a session](#raising-a-session) says |
| Recognize a device | For a sign-in that starts: the device a cookie names, when its secret is right, in the tenant. Issue-192 |
| Describe a device for a person | Whether it is new, known or trusted for the person. Issue-192 |
| Record a sign-in on a device | At completion: makes the device when the browser presented none that was recognized, and moves the person's last sign-in on it to now. Issue-192 |
| Trust a device, forget a device | As [trusted devices](#trusted-devices) says; forgetting also every device of a person, or every device but one. Issue-192 |
| List a person's devices | For the person and for administrators. Issue-192 |
| Admit an administrator | For a session the console interface recognized: finds its administrator session and records the activity when it is in force; otherwise starts a new one when it may, or says that the person must prove who they are again |

### Events

| Event type | When |
|---|---|
| `session.started` | A session started; carries the user, the assurance and the methods |
| `session.revoked` | A session was ended on purpose; carries the reason |
| `session.raised` | A step-up raised a session; carries the user, the new assurance and the methods proven |
| `session.administrator_session_started` | An administrator session started; carries the session, the user and the assurance |
| `session.device_trusted` | A person trusted a device; carries the device, the user and when the trust ends. Issue-192 |
| `session.device_forgotten` | A device was forgotten for a person, or its trust ended before its time; carries the device, the user, whether it was trusted, and why: `person`, `administrator`, `password_reset`, `factor_removed`, `account_ended`, `limit` or `policy_off`. Issue-192 |

Expiry produces no event, since nothing happens at that moment. Events carry identifiers and never a token or its hash. The address and browser description stay in the session row. The OAuth context hears `session.revoked`, with its `session_id` and `user_id`, to tell the applications signed in to with the session that it ended ([back-channel logout](oauth.md#back-channel-logout)); the session context does not know it does. When the session ends in its own browser, the HTTP layer also asks the OAuth context for the frames of [front-channel logout](oauth.md#front-channel-logout), which tell the same applications through that browser; the session context does not take part in that either.

### Ports

| Port | Purpose |
|---|---|
| `SessionStore` | Store and load sessions; find one by the hash of its token; list and revoke a user's sessions |
| `AdministratorSessionStore` | Find the administrator session of a session; store one, replacing the one before |
| `DeviceStore` | Find a device by its identifier and the hash of its secret; make one; keep what it is to each person; trust and forget; list a person's devices; remove what passed the history. Issue-192 |
| `Digest` | Compute SHA-256. Defined in the kernel because every context that stores tokens needs it |
| `RandomSource` | Produce the token's random bytes |

## Storage

### `session.session`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `user_id` | `uuid` | The user, of the identity context. Not a database foreign key |
| `token_hash` | `bytea` | SHA-256 of the token; unique within the tenant |
| `signed_in_at` | `timestamptz` | |
| `assurance` | `text` | `single_factor`, `multi_factor` or `phishing_resistant` |
| `methods` | `text[]` | |
| `method_proven_at` | `timestamptz[]` | When each of `methods` was last proven, in the same order. Null in rows stored before it existed, which read every method as proven at `signed_in_at` |
| `started_at`, `last_activity_at` | `timestamptz` | |
| `idle_timeout_seconds` | `integer` | Copied from the tenant's policy at the start |
| `absolute_expires_at` | `timestamptz` | Never changes |
| `client_address`, `client_description` | `text` | As seen at the start; the description is cut to 256 characters |
| `device_id` | `uuid` | The [device](#devices) it was started on; null for a session started before migration 0204. Not a database foreign key, so that removing a device keeps the session's row |
| `revoked_at` | `timestamptz` | Null unless revoked |
| `revocation_reason` | `text` | |

A tenant table under row-level security. A token is looked up by tenant and hash together, so a token presented to another tenant finds nothing.

Rows of expired and revoked sessions stay for seven days, then [the cleanup job](../../operations/deployment.md#cleanup) of the worker removes them.

### `session.administrator_session`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `session_id` | `uuid` | Primary key, and a foreign key to `session.session`: removed with the session |
| `id` | `uuid` | The administrator session's identifier, new each time one starts |
| `user_id` | `uuid` | The session's user |
| `started_at`, `last_activity_at` | `timestamptz` | |
| `absolute_expires_at` | `timestamptz` | 12 hours after `started_at` |
| `assurance` | `text` | The session's assurance when it started |

A tenant table under row-level security (migration 0160). The idle limit is not stored: it is the tenant's, read at each request.

### `session.device` and `session.known_device`

Added by migration 0204, Issue-192.

| Table | Columns | Notes |
|---|---|---|
| `device` | `tenant_id`, `id` (primary key together), `secret_hash` (`bytea`, SHA-256 of the cookie's secret), `host` (`text`, the tenant's host it was made at, or null for the installation's address), `description` (`text`, cut to 256 characters), `created_at` | Looked up by tenant, identifier and hash together |
| `known_device` | `tenant_id`, `device_id`, `user_id` (primary key together; `device_id` a foreign key to `device`), `first_signed_in_at`, `last_signed_in_at`, `trusted_at`, `trusted_until` (both null unless trusted) | What the device is to one person. A partial index on `(tenant_id, user_id)` where `trusted_until` is set serves the limit of trusted devices |

Tenant tables under row-level security. The worker removes the rows of `known_device` whose `last_signed_in_at`, and `trusted_until` when it is later, are older than the tenant's history, then the devices no row names, the cleanup kind `devices`; erasing a person removes their rows of `known_device`, and the devices only they were known on.

## Not built yet

| Item | Planned in |
|---|---|
| Removing old rows | Later in Phase 1 |
| Limits on concurrent sessions | Issue-193 |
| Devices and trusted devices | Issue-192, specified here and not built yet |
