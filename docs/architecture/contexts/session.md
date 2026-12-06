# The session context

The `session` context owns sessions: the record that a user signed in to a tenant from a browser, and for how long that remains true. It answers one question for the rest of the system: who, if anyone, is this request from?

It does not sign anyone in. The `authentication` context decides that a user proved who they are and asks this context to start a session. Everything after that, such as the session's expiry and its revocation, belongs here.

This page specifies the part built in Milestone 1, what the account pages ask of it since Issue-176, and the limit on concurrent sessions, the device and place of each session and the history of sign-ins that Issue-193 specifies ([Decision 0138](../../decisions/0138-session-limits-and-devices.md)), not built yet. Trusted devices are Issue-192's (Decision 0137).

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
| Place | The country and the region Issue-192's lookup gave for the address, or none. Issue-193 |
| Host | The tenant's [own host](tenant.md#a-tenants-host) the session was made at, or none for the installation's address. A session is good only at the address it was made at |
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
| The device of each | The browser's description kept when the session started, read into words by the page. From Issue-192 the session also records the device it started on, which Decision 0137 defines |
| The address, the start and the last activity | The session, as stored |
| The applications signed in with each | The [OAuth context](oauth.md#signing-an-application-out-of-a-session): the clients with an active grant made in the session whose scopes hold `openid`. This context does not know which applications a session served |

| Rule | Why |
|---|---|
| Only the person's own sessions are listed, and only those of the tenant of the address | A person never learns of another's sessions |
| Ending a session that is not the person's, does not exist or has ended is answered the same | The same |
| Signing an application out of a session leaves the session active | The person's other applications still use it |
| Ending a session tells its applications, as any revocation does | `session.revoked` reaches back-channel logout |

Issue-193 adds to what the person sees, not built yet:

| What the person sees | Where it comes from |
|---|---|
| The place of each session, "near São Paulo, Brazil" | The session's [place](#a-sessions-device-and-place), as stored |
| Whether the session's device is one they trust | Decision 0137's record of the session's device for the person |
| Which other sessions are of this same browser | The sessions whose device, `device_id`, is the device of the browser that asks |
| Their recent sign-ins | [The history of sign-ins](#the-history-of-sign-ins) |

## Concurrent sessions

A tenant may limit how many sessions each of its people holds at once, with its [session limit policy](tenant.md#session-limit-policy): a maximum, 1 to 100, and what happens when a new session would pass it, `end_oldest` or `refuse_new` (Requirement-Session-05, [Decision 0138](../../decisions/0138-session-limits-and-devices.md)). By default there is no maximum. Issue-193, not built yet.

![How a new session is admitted under the tenant's limit: the browser signing in, in the area of the person's browsers, sends the last step of its sign-in to hodor-server; hodor-server, in Hodor, writes to the tables session.session and session.sign_in in PostgreSQL and to the outbox, then answers the browser signing in; hodor-worker takes the event from the outbox and tells the applications of the ended session, outside Hodor; the browser of the oldest session, beside the browser signing in, sends its next request to hodor-server](../../images/diagrams/session-limit-admission.svg)

1. The browser signing in submits the last step of its sign-in, and the authentication context [completes it](authentication.md#completing-a-sign-in) and asks this context to start a session.
2. In one transaction, this context takes the lock of the person, ends the session this browser held, counts the person's active sessions, then starts the new session, ending the oldest first, or refuses it; it writes the sign-in's line of history either way.
3. In the same transaction, each session it ended writes `session.revoked` to the outbox.
4. hodor-server answers the browser signing in: completed, with the session cookie and how many sessions the limit ended, or refused, with no cookie.
5. hodor-worker takes each `session.revoked` from the outbox.
6. hodor-worker sends a logout token to each application signed in with the ended session that has a [back-channel logout address](oauth.md#back-channel-logout).
7. The browser of the oldest session sends its next request, finds its session ended, and is told why.

| Rule | Why |
|---|---|
| A session counts when it is active: not revoked, its absolute expiry not passed, its last activity within its idle timeout | An expired session holds nothing, though nothing ran when it expired |
| The person's sessions of this tenant count together, those made at the installation's address and at the tenant's host alike. An administrator session is not counted apart | They are one person's sessions of one tenant. Another tenant's person with the same address is another person |
| The limit is applied when a session starts, after every step of the sign-in. A step-up starts no session and is never limited | A refusal tells nothing to someone who does not hold every factor |
| Starting a session takes a transaction-scoped advisory lock of PostgreSQL named after the tenant and the person, before it counts; the count, the sessions ended and the new session are one transaction | Two sign-ins of one person at the same moment are one after the other, so the limit holds even then. The person may have no session to lock |
| The oldest is the session that started first, the smaller identifier first on a tie. When the person holds more than the maximum, as after the tenant lowered it, as many of the oldest are ended as leave room for the new one | The requirement says the oldest; a lower maximum is reached at the next sign-in |
| Under `refuse_new`, a [break-glass account](../admin-console.md#break-glass-accounts) has its oldest session ended instead of being refused | The account is kept for an emergency |
| A session ended by the limit is revoked with the reason `session_limit`, and `session.revoked` names the session that `replaced_by` it | Its applications are told, as for every ended session; the audit log says why |
| A refusal records `session.refused_by_limit`, with the person, the maximum and the methods proven; no session starts and no cookie is set | The sign-in is spent, as any completed one |
| Changing the policy ends no session | A session keeps what it started with, as with the timeouts |

### What the browsers are told

| Who | What they are told |
|---|---|
| The browser refused | The sign-in's status `refused`, with the reason `session_limit_reached` and the maximum. The sign-in page says the person is signed in on too many devices, the maximum, and to sign out on one or wait for one to end |
| The browser whose sign-in ended the oldest | The completed sign-in carries `sessions_ended`. The account page, when the person goes there, says that their oldest session was ended |
| The browser of the session ended | Its next `GET /interaction/session` answers `401` with `session.ended_by_limit`, in place of `session.not_authenticated`, and the sign-in page says why it was signed out. Only the holder of the session's token learns it; every other route answers as for any ended session |

No email is sent: the history of sign-ins and the notice in the ended browser say it where the person looks.

## The session a browser held

A sign-in that completes in a browser that holds a session ends that session, whoever it belongs to, before the new one starts: a person proving themselves again for an application (`prompt=login`), or another person signing in in a browser left signed in. Issue-193, not built yet.

| Rule | Why |
|---|---|
| The session is the one the tenant's session cookie names at the address the sign-in completes at, if it is active | A token that finds nothing ends nothing |
| It is ended with the reason `signed_in_again`, in the transaction that starts the new one, before the count, and `session.revoked` names the session that `replaced_by` it | It never takes a place under the limit, and no session is left that nobody can use |
| Its applications are told through the back channel only | The browser goes on to the account page or to the application that asked; no frame of front-channel logout is kept. An application that sends the person back is answered by the new session without a prompt |
| A [step-up](#raising-a-session) ends nothing | It raises the session the browser holds |

## A session's device and place

What the session keeps about where it was started, for the person's own review (Requirement-Session-06). The device is Issue-192's (Decision 0137); Issue-193 adds the place, not built yet.

| Fact | What is kept | From what |
|---|---|---|
| Description | What the browser said about itself, cut to 256 characters. The pages and the console read it into words, such as "Firefox on Linux" | The `User-Agent` of the request that started the sign-in |
| Address | The address of [the client](../../api/api-spec.md#the-client-address) | The request that started the sign-in |
| Device | `device_id`, the device the session started on, as Decision 0137 defines devices, their cookie and their trust. This page adds nothing to a device | Decision 0137, which records it when the sign-in completes |
| Place | The country, as its ISO 3166-1 two-letter code, and the region, the name of the first subdivision as the database gives it in English, such as "São Paulo". Never the city, coordinates, a postal code or a radius of accuracy | The place Decision 0137's lookup kept on the sign-in's transaction, from the geolocation database the operator gives. None without a database, for a private or reserved address, or for an address it does not know |

| Rule | Why |
|---|---|
| Every fact is handed to this context with the facts of the sign-in when the session starts, and never taken again; this context looks nothing up | A session says where it started; Issue-192 reads where each request comes from |
| The place is shown as approximate, the region then the country, "near São Paulo, Brazil", or "near Brazil" when only the country is known. São Paulo there is the state, never a city | A virtual private network, a mobile carrier or a database out of date places a person wrongly; Decision 0137 never keeps a city |
| None of these facts reaches an application, a token, a logout token or an event | They are for the person and the tenant's administrators |

## The history of sign-ins

Each completed sign-in, step-up and refusal by the limit is a **line of history**, so that a person sees when and from where their account was used (Requirement-Session-06). Issue-193, not built yet.

| Field | Meaning |
|---|---|
| When | The moment the sign-in completed |
| Outcome | `signed_in`, `stepped_up` or `refused_by_limit` |
| Methods and assurance | What the sign-in proved, and the assurance it reached |
| Description, address, device and place | As [the session keeps them](#a-sessions-device-and-place), of this sign-in. For a refusal, the device is the one the browser presented, when Decision 0137 recognized it, or none: a refused sign-in makes no device and adds nothing to Decision 0137's history, as a sign-in that did not complete |
| Host | The tenant's own host it completed at, or none |
| Session | The session started or raised. None for a refusal |
| Sessions ended | How many sessions the limit ended for it |

| Rule | Why |
|---|---|
| A line is read only by its person's identifier, inside the tenant | The history shows nothing of another person |
| The person reads their latest 100 lines, newest first; an administrator reads a person's with `sessions:read` | The same history, for the person and for whoever helps them |
| Failed attempts are not lines | They are counted against what was typed, not against a person ([protection against guessing](authentication.md#protection-against-guessing)) |
| Lines are kept 90 days, or the tenant's [retention](tenant.md#retention-policy) of the history, 1 to 3650 days, then [the cleanup](../../operations/deployment.md#cleanup) of `sign_in_history` removes them | Where a person was is kept for weeks, not years |
| Erasing a person removes their lines; the export of their data holds them | The history is the person's data |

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
| Start session | Creates a session for a user with the sign-in facts and the tenant's timeouts, and returns the token once. From Issue-193: under the lock of the person, ends the session the browser held, applies the tenant's [limit](#concurrent-sessions), and writes the line of history; it answers the session and its token with how many sessions it ended, or a refusal |
| Find by token | Returns the active session a token belongs to, and records the activity. A token that is malformed, unknown, expired or revoked finds nothing, and all four look the same to the caller |
| List a user's sessions | Returns the user's active sessions, newest first, for the account pages and for administrators |
| List a user's sign-ins | Returns the user's lines of history, newest first, for the account pages and for administrators. Issue-193 |
| Why a token's session ended | For a presented token whose session of the tenant is kept and was revoked by the limit, says so; for every other token, nothing. Used by `GET /interaction/session` alone. Issue-193 |
| Revoke session | Ends one session, with a reason |
| Revoke one of a user's sessions | Ends a session only if it belongs to the given user and is active; otherwise it reports that there is no such session, without saying which was the case. This is what a person uses on their own sessions |
| Revoke a user's sessions | Ends all of a user's active sessions, optionally keeping one: used when a password changes, where the session that made the change survives. It can also run in the caller's unit of work, as [deprovisioning](provisioning.md#deprovisioning) does |
| Replace token | Gives a session a new token |
| Raise session | Adds the methods of a step-up to a session, raises its assurance and replaces its token, as [raising a session](#raising-a-session) says. From Issue-193 it also writes the step-up's line of history |
| Admit an administrator | For a session the console interface recognized: finds its administrator session and records the activity when it is in force; otherwise starts a new one when it may, or says that the person must prove who they are again |

### Events

| Event type | When |
|---|---|
| `session.started` | A session started; carries the user, the assurance and the methods |
| `session.revoked` | A session was ended on purpose; carries the reason, among them `session_limit` and `signed_in_again` from Issue-193, and then `replaced_by`, the session that started in its place |
| `session.refused_by_limit` | The tenant's limit refused a new session; carries the user, the maximum and the methods the sign-in proved. Issue-193 |
| `session.raised` | A step-up raised a session; carries the user, the new assurance and the methods proven |
| `session.administrator_session_started` | An administrator session started; carries the session, the user and the assurance |

Expiry produces no event, since nothing happens at that moment. Events carry identifiers and never a token or its hash. The address and browser description stay in the session row. The OAuth context hears `session.revoked`, with its `session_id` and `user_id`, to tell the applications signed in to with the session that it ended ([back-channel logout](oauth.md#back-channel-logout)); the session context does not know it does. When the session ends in its own browser, the HTTP layer also asks the OAuth context for the frames of [front-channel logout](oauth.md#front-channel-logout), which tell the same applications through that browser; the session context does not take part in that either.

### Ports

| Port | Purpose |
|---|---|
| `SessionStore` | Store and load sessions; find one by the hash of its token; list and revoke a user's sessions. From Issue-193, start one under the lock of its person: lock, list the active ones, revoke and insert in one unit of work |
| `SignInHistoryStore` | Append a line of history; list a person's lines, newest first. Issue-193 |
| `AdministratorSessionStore` | Find the administrator session of a session; store one, replacing the one before |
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
| `host` | `text` | The tenant's own host the session was made at, null for the installation's address (migration 0193) |
| `location_country` | `text` | ISO 3166-1 two-letter code, or null. Migration 0206, Issue-193 |
| `location_region` | `text` | The first subdivision as the geolocation database names it in English, at most 100 characters, or null; never set without a country. Migration 0206, Issue-193 |
| `revoked_at` | `timestamptz` | Null unless revoked |
| `revocation_reason` | `text` | |

A tenant table under row-level security. A token is looked up by tenant and hash together, so a token presented to another tenant finds nothing.

Rows of expired and revoked sessions stay for seven days, or the tenant's retention of ended sessions, then [the cleanup job](../../operations/deployment.md#cleanup) of the worker removes them. The count under the limit reads the index of a person's sessions, `(tenant_id, user_id, started_at)`, of migration 0006: no index is added.

### `session.sign_in`

The history of sign-ins. Migration 0207, Issue-193, not built yet.

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `user_id` | `uuid` | The person. Not a database foreign key. Indexed with `tenant_id` and `at`, newest first |
| `at` | `timestamptz` | When the sign-in completed |
| `outcome` | `text` | `signed_in`, `stepped_up` or `refused_by_limit` |
| `session_id` | `uuid` | The session started or raised; null for a refusal |
| `assurance` | `text` | |
| `methods` | `text[]` | |
| `client_address`, `client_description` | `text` | As for a session |
| `device_id` | `uuid` | The device of Decision 0137, or null. Not a database foreign key, so that forgetting a device keeps the line |
| `location_country`, `location_region` | `text` | As for a session |
| `host` | `text` | As for a session |
| `sessions_ended` | `integer` | How many sessions the limit ended; 0 otherwise |

A tenant table under row-level security. Lines are removed by the cleanup of `sign_in_history` after the tenant's retention, and by the erasure of their person.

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

## Not built yet

| Item | Planned in |
|---|---|
| Removing old rows | Later in Phase 1 |
| The limit on concurrent sessions, ending the session a browser held when it signs in again, the device and place of each session, and the history of sign-ins | Issue-193 ([Decision 0138](../../decisions/0138-session-limits-and-devices.md)) |
| Trusted devices | Issue-192 |
| A limit per group of people | Not scheduled |
