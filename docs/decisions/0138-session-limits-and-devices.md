# Decision 0138: A tenant limits each person's concurrent sessions, refusing the new one or ending the oldest, decided in the database under a lock of the person; the session a browser held ends when it signs in again; each session keeps its device, address and approximate place, and each sign-in a line of history the person reads

Status: Accepted (by the project owner's coordinator on 2026-12-06: signing in again in the same browser ends the session it held; the oldest session is the one started first; a refused person is not offered a session to end; no email when the limit ends a session; failed attempts stay out of the history; no limit per group yet; the device and the place come from Decision 0137, which owns the device cookie, `session.device` and `session.session.device_id`, and keeps of a place only the country and the region). It was written for Issue-193 of [Milestone 26](../product/epics.md#milestone-26-adaptive-authentication), the third part of 0.8.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)). It shows the device and the place that Issue-192 records (Decision 0137), and is built after it.

## Context

Two requirements meet in Issue-193:

- **Requirement-Session-05** asks for a limit on concurrent sessions with a policy: refuse the new one, or end the oldest.
- **Requirement-Session-06** asks that a person see their devices and their activity. Issue-176 built half of it ([Decision 0119](0119-the-account-pages-completed.md)): the sessions page shows each session with its device, read by the page from the browser's description, its address, its start and its last activity, and the applications signed in with it. Places, devices recognized again and a history of sign-ins were left to this issue.

The issue adds a third thing: **the session a browser held ends when it signs in again.** Today a sign-in that completes in a browser that already holds a session starts a new one and replaces the cookie; the earlier session stays active, with no browser to use it, until it expires or the person ends it from their list ([the authentication context](../architecture/contexts/authentication.md#not-built-yet)).

The acceptance of the issue says: under a limit the policy holds at the same moment from two browsers; the history shows nothing of another person.

What makes these choices hard:

- **A session is the tenant's, not an application's.** One session in one browser signs a person in to every application of the tenant ([the session context](../architecture/contexts/session.md)). A limit "per application" would have to count something a session does not know.
- **Counting and starting are two steps.** Two browsers that finish a sign-in at the same moment both count the sessions before either starts its own; both see room, and the limit is passed by one. The counting must be serialized per person, and nothing is there to lock when the person has no session yet.
- **The limit is a lever for whoever holds the credentials.** Under "end the oldest" a thief who signs in ends the person's own session; under "refuse the new one" a thief who signs in first keeps the person out. Neither can be prevented by the limit itself; both must be visible.
- **A refusal must tell nothing to someone who does not hold every factor.** If the limit were checked at the password step, "too many sessions" would tell a guesser that the password is right and that the account is in use.
- **Where a person is, is personal data.** An address placed on a map is more than an address. The place must be coarse, come only from what the operator gives, and be kept no longer than needed.
- **The device is Issue-192's.** Decision 0137 defines what a device is, its cookie and its trust, and records on each session the device it started on. A second notion of a device would be a second thing to protect, erase and explain.

## Decision

### The limit

- **A limit per tenant, in a policy of its own**, the **session limit policy** of [the tenant's settings](../architecture/contexts/tenant.md#session-limit-policy): `maximum`, the most active sessions a person may hold at once, 1 to 100, or none; and `when_reached`, `end_oldest` or `refuse_new`. By default there is no maximum, so a tenant that sets nothing sees nothing change, and `when_reached` is `end_oldest`.
- **Not per application.** A session is shared by every application of the tenant; an application that wants a person signed in to it from one place keeps its own session and asks for a fresh sign-in (`prompt=login`).
- **Not per group, for now.** A person in several groups would need a rule of precedence between their limits, and the requirement does not ask for it. A limit per group can be added later as "the smallest of the tenant's and of the person's groups" without changing what is stored.
- **Counted per person in the tenant: the sessions that are active.** A session counts when it is not revoked, its absolute expiry has not passed, and its last activity is within its idle timeout, as [the lifecycle](../architecture/contexts/session.md#lifecycle) computes it. Sessions made at the installation's address and at the tenant's [own host](../architecture/contexts/tenant.md#a-tenants-host) count together: they are the same person's sessions of the same tenant. An [administrator session](../architecture/admin-console.md#administrator-sessions) lives inside a person's session and is not counted apart. Another tenant's sessions of a person with the same address are never counted: they are another person.
- **Applied when a session starts, after every step.** The limit is checked by the session context when the authentication context asks it to start a session, at the end of [completing a sign-in](../architecture/contexts/authentication.md#completing-a-sign-in), every way a session starts included: a sign-in of any flow, through an identity provider, a passkey, a code or a link, and registration and recovery ending signed in. Nobody who has not proved every step the sign-in asks ever meets the limit, so a refusal tells nothing to someone who knows only the password. A [step-up](../architecture/contexts/authentication.md#step-up) raises a session and starts none, and is never limited.
- **The database decides.** Starting a session takes a lock of the person in the transaction that starts it, a transaction-scoped advisory lock of PostgreSQL named after the tenant and the person, as other stores of Hodor do; then it ends the session the browser held, counts, ends the oldest or refuses, and inserts, and the lock is given back at commit. Two sign-ins of one person at the same moment are thus one after the other: the second counts the session the first started. The store in memory, for tests, holds a lock of its own per person.
- **The oldest is the one that started first**, the earliest `started_at`, the smaller identifier first on a tie. When the tenant lowered its maximum and the person holds more than it allows, as many of the oldest are ended as leave room for the new one: the person ends up at the maximum.
- **A break-glass account is never refused.** Under `refuse_new` a [break-glass account](../architecture/admin-console.md#break-glass-accounts) has its oldest session ended instead: the account is kept for an emergency, and its every use is already recorded and reported.
- **Changing the policy ends nothing.** A lower maximum applies at the next session a person starts; the sessions already active stay until they end.

### The session a browser held

- **A sign-in that completes in a browser holding a session ends it**, whoever that session belongs to: the same person proving themselves again (`prompt=login`, `max_age` past), or another person signing in in a browser left signed in. Before a cookie is replaced, the session it named is ended with the reason `signed_in_again`, in the transaction that starts the new one and before the count, so it never takes a place under the limit.
- **Only a session of this tenant, made at this address, and active.** The cookie read is the tenant's session cookie at the address the sign-in completes at; a token that finds nothing ends nothing.
- **Its applications are told through the back channel**, as for every ended session: `session.revoked` reaches [back-channel logout](../architecture/contexts/oauth.md#back-channel-logout). No frame of front-channel logout is kept: the browser is on its way to the account page or to the application that asked, and the applications of the new session would be framed with the old. An application signed in with the old session that sends the person back to Hodor is answered by the new session without a prompt.
- **A step-up ends nothing.** It raises the session the browser holds.

### What the person sees

- **Refused.** The sign-in ends with the new status `refused` and the reason `session_limit_reached`, with the tenant's maximum. No session starts and no cookie is set; the sign-in is spent, as any completed one. The sign-in page says: "You are signed in on too many devices. Acme lets you be signed in on at most 3 at once. Sign out on one of them, or wait for one to end, then sign in again." An application that waits is not answered: the person signs in again when they can, as after a failed sign-in.
- **The oldest ended, in the browser that signs in.** The answer of the completed sign-in carries `sessions_ended`, how many sessions the limit ended. When the page goes on to the account page, it says "You were signed in on too many devices: your oldest session was ended." When an application waits, the page goes on at once; the history says it.
- **The oldest ended, in its own browser.** The next request of that browser finds its session ended. `GET /interaction/session` then answers `401` with `session.ended_by_limit` in place of `session.not_authenticated`, and the sign-in page says "You were signed out here because your account signed in on another device, and Acme limits how many devices you can be signed in on at once." This tells the holder of a session's token, and nobody else, why that session ended: a token is a secret of 256 bits, so whoever presents it held the session. Every other route answers as it does for any ended session.
- **No email.** A session ended by the limit is not told by email: under `end_oldest` it happens at every sign-in past the maximum, and the history and the notice in the ended browser say it where the person looks.

### How it is recorded and told

- **An ended session is revoked as any is**, with the reason `session_limit` or `signed_in_again`, and records `session.revoked`, which now carries `replaced_by`, the session that started in its place. The OAuth context hears it and sends each client signed in with it a logout token through the back channel ([which sessions, which clients](../architecture/contexts/oauth.md#which-sessions-which-clients)). No frame of front-channel logout is kept: the ended session's browser is not the one in the request, as when a person ends another of their sessions.
- **A refusal records `session.refused_by_limit`**, with the person, the maximum and the methods the sign-in proved. `authentication.succeeded` is not recorded: no session started.
- **Changing the policy records `tenant.settings_changed`**, as every policy of people does.

### The device, the address and the place of a session

- **The device is Decision 0137's.** The session keeps the browser's description as it does today, cut to 256 characters, which the pages and the console read into words such as "Firefox on Linux", and the device it started on, `session.session.device_id`, which Decision 0137 records (its migration 0204). This decision adds nothing to a device: a session shows its device's identifier, whether the person trusts it, and whether it is the device of the browser that asks, all read from Decision 0137's records of the device for the person.
- **The address is the one seen when the sign-in started**, as today: the address of [the client](../api/api-spec.md#the-client-address), read through the proxies the operator names.
- **The place is a country and a region, from Decision 0137's lookup, or nothing.** Decision 0137 places the sign-in's address in the geolocation database the operator gives, while the sign-in is in progress, and keeps the place on the sign-in's transaction. The session keeps two of its parts when it starts: the country, as its ISO 3166-1 two-letter code, and the region, the name of the first subdivision as the database gives it in English, such as "São Paulo". Never the city, the coordinates, a postal code or the database's radius of accuracy. When Decision 0137 found no place, without a database, for an address of a private or reserved range, or for an address the database does not know, the place is empty. It is never looked up again. The pages show it as approximate, "near São Paulo, Brazil", the region then the country named in the page's language, or "near Brazil" when only the country is known: São Paulo there is the state, never a city.
- **The session context looks nothing up.** The authentication context hands it the description, the address, the device and the place with the facts of the sign-in, as it hands the address today.

### The history of sign-ins

- **Each completed sign-in, step-up and refusal is a line of history** of the session context, in a table of its own: when, the outcome (`signed_in`, `stepped_up` or `refused_by_limit`), the methods and the assurance, the description, the address, the device, the place, the host, the session started or raised, and how many sessions the limit ended. Failed attempts are not lines: they are counted against what was typed, not against a person, and a line for them would tell the person nothing they could act on that the lockout does not.
- **The person reads their own**, their latest 100 lines, newest first, on the sessions page; an administrator reads a person's with `sessions:read`. A line is read only by its person's identifier, inside the tenant, under row-level security: the history shows nothing of another person.
- **Kept 90 days**, or what the tenant sets in its [retention policy](../architecture/contexts/tenant.md#retention-policy), 1 to 3650 days; [the cleanup](../operations/deployment.md#cleanup) of `sign_in_history` removes older lines.

### Retention, erasure and export

- A session's place goes with its row, which the cleanup of `sessions` removes after the tenant's retention of ended sessions, as today.
- [Erasing a person](../architecture/contexts/identity.md#erasure) removes their lines of history with their sessions. [The export](../architecture/contexts/identity.md#a-persons-data) of a person's data holds their sessions with their devices' identifiers and places, and their history; their devices are in it as Decision 0137 says.
- None of it reaches an application: not in a token, not at UserInfo, not in a logout token. Events carry identifiers, never the description or the place.

### The surfaces

- **The administration interface**: `GET` and `PUT /session-limit` under `users:read` and `users:write`; `GET /users/{user_id}/sign-ins` under `sessions:read`; `device_id`, `location` and `trusted_device` on each session of `GET /users/{user_id}/sessions`; `sign_in_history_days` in `/retention`.
- **The interaction interface**: the status `refused` of a sign-in; `sessions_ended` on a completed one; `session.ended_by_limit`; `device_id`, `location`, `trusted_device` and `this_device` on each session of `GET /interaction/sessions`; `GET /interaction/sign-ins`.
- **`hodor-cli`**: `hodor-cli tenant session-limit --slug <slug> [--maximum <1 to 100|none>] [--when-reached <end-oldest|refuse-new>]`, and `--sign-in-history <days|installation>` on `hodor-cli tenant retention`.
- **The console**: a card **Session limit** among the tenant's settings, an action of level 2; on a person's page, each session's device in words, its place and its trusted mark, and the person's history of sign-ins.
- **The hosted pages**: the refusal, the notices, the place and trusted mark of each session, and **Recent sign-ins** on the sessions page.

## Consequences

- Migration 0206 adds to `session.session` the place, `location_country` and `location_region`; the device is Decision 0137's `device_id`, of its migration 0204, and the count under the limit reads the existing index of a person's sessions, `(tenant_id, user_id, started_at)`. Migration 0207 adds `session.sign_in`, a tenant table under row-level security.
- Every sign-in that completes takes a lock of its person. Sign-ins of one person are serialized at that moment only, for the few milliseconds of the transaction; different people never wait on each other.
- A person who signs in again in the same browser, as an application's `prompt=login` asks, ends their earlier session and its applications are told: an application that honours back-channel logout signs the person out, then signs them in again without a prompt at its next request to Hodor. That is the price of never leaving a session nobody can use.
- Under `refuse_new` a person who left sessions open on devices they no longer have cannot sign in until those end; an administrator ends them, or the person waits for their idle timeout. The console's card says so before its button.
- Under `end_oldest` whoever holds a person's every factor can end the person's oldest session. The history and the notice in the ended browser make it visible; the limit does not prevent it, and was never meant to.
- The place is only as good as the operator's database: a virtual private network, a mobile carrier or a database out of date puts a person in the wrong region. The pages say "near", and nothing decides by the place in this issue; Issue-192's signals do.
- Issue-193 is built after Issue-192, whose devices and places it shows.

## Alternatives considered

- **The limit inside `/session-policy`.** One document for how sessions behave. Set aside: that document is replaced whole, every member required, so adding members would break every caller that sends it today; a policy of its own has its own tag and its own card.
- **A limit per application.** Set aside: a session is not an application's, as the context says.
- **Counting in a serializable transaction, or by a row per person with a counter.** Serializable isolation would have the database refuse one of two conflicting sign-ins and make the server try again; a counter would have to be kept true through every way a session ends, expiry included, which writes nothing. The advisory lock is what Hodor's other stores already use to serialize one owner's rows, and the count is read from the sessions themselves.
- **Ending the session idle the longest instead of the oldest.** Closer to "the one the person forgot". Set aside: the requirement says the oldest, and a session started first is the one a person expects to go; the order can change later without changing what is stored.
- **Letting the refused person choose a session to end.** Some services do. Set aside: under `refuse_new` the tenant chose that the sessions already in use win; offering to end one makes it `end_oldest` with a choice, and shows a list of devices to whoever was refused.
- **A finer place, the city.** It would let a person tell their home from a stranger's more often. Set aside: Decision 0137 never keeps a city, and the region with the device is enough to recognize one's own sessions. **The country alone** would be less, and is what a database of countries gives.
- **The history read from the audit log.** The log has `authentication.succeeded` already. Set aside: its records carry no description or place, are kept as long as the tenant keeps its log, possibly forever, and are never erased; a person's history must be erased with the person and kept for weeks, not years.
- **A device identifier of Issue-193's own**, or a digest of Decision 0137's kept beside it. Set aside: Decision 0137 records the device of each session, and a second record would be a second thing to protect, erase and explain.
