# The tenant context

The `tenant` context owns tenants: the hard isolation boundary of Hodor. It answers three questions for the rest of the system: which tenants exist, whether a tenant may serve requests, and which policies apply inside it.

How isolation is enforced in every layer is described in [multi-tenancy](../multi-tenancy.md). This page specifies the context itself: its rules, its data and its operations.

## What a tenant is

| Field | Meaning |
|---|---|
| Identifier | A `TenantId`, assigned at creation and never changed |
| Slug | The name used in addresses: `https://host/t/{slug}` |
| Host | Optional: one of its verified domains, where every address of the tenant is answered without the slug and which is its second issuer; see [a tenant's host](#a-tenants-host) |
| Display name | A human-readable name, 1 to 100 characters: the name of its [brand](#the-brand), which its pages show |
| Status | Where the tenant is in its life; see [lifecycle](#lifecycle) |
| Settings | The policies that apply inside the tenant; see [settings](#settings) |
| Brand | How its pages show it: name, logo, theme, a message on the sign-in page and a default language; see [the brand](#the-brand) |
| Deletion date | Set while deletion is pending: the moment after which the tenant's data may be purged |
| Deletion requested by | Who scheduled the deletion: an administrator of the system tenant, or the system for `hodor-cli`. Kept until the tenant is purged, and copied into [the purge's report](#the-report) |

### Slug rules

A slug:

- has 2 to 63 characters;
- contains only lowercase letters `a` to `z`, digits and hyphens;
- starts and ends with a letter or a digit;
- does not contain two hyphens in a row;
- is unique across the installation;
- never changes once the tenant exists. Addresses, issuer names and tokens are built from it, so renaming would break every integration.

Some slugs are reserved and cannot be chosen: `system`, `platform`, `admin`, `api`, `static`, `health`. The `system` slug belongs to the tenant of the platform administrators and is created only by the bootstrap command.

## Lifecycle

![The lifecycle of a tenant: create makes it Provisioning; activate makes it Active; suspend makes it Suspended and reactivate makes it Active again; schedule deletion makes an Active or a Suspended tenant Pending deletion; cancel deletion returns it to Suspended; mark deleted, after the deletion date, makes it Deleted, where its lifecycle ends](../../images/diagrams/tenant-states.svg)

| Status | Serves requests | Meaning | What a request to `/t/{slug}` gets |
|---|---|---|---|
| Provisioning | No | Created, but its initial data is not complete yet | `404`, as if the tenant did not exist |
| Active | Yes | Normal operation | The requested resource |
| Suspended | No | Data is kept; every request is refused with a distinct error | `403` with code `tenant.suspended` |
| Pending deletion | No | Will be purged after the deletion date unless deletion is cancelled | `403` with code `tenant.suspended` |
| Deleted | No | Data has been purged; only the record that the tenant existed remains | `404`, as if the tenant did not exist |

Rules:

- Every transition not drawn above is rejected.
- Suspending records a reason.
- Scheduling deletion sets the deletion date to now plus the grace period, which is 30 days unless the caller gives another. A grace period shorter than one day is rejected, and so is one longer than 3650 days.
- The system tenant can never be scheduled for deletion: `tenant.system_tenant_protected`.
- Cancelling deletion returns the tenant to Suspended, never straight to Active. Someone has to decide to reactivate it.
- A tenant can be marked Deleted only after its deletion date, and only by [the purge](#deletion-and-the-purge).
- A deleted tenant's slug is never given again: its row in [the directory](#platformtenant_directory) stays, and a new tenant asking for the slug is refused with `tenant.slug_taken` ([Decision 0110](../../decisions/0110-deleting-a-tenant.md)).
- Each successful transition produces one event (see [events](#events)).

## Deletion and the purge

Deleting a tenant takes two steps and some time between them. Someone schedules the deletion, with `hodor-cli tenant delete` or `DELETE /tenants/{slug}` of [the system tenant's administration interface](../../api/admin-api.md#tenants), and the tenant stops serving requests at once. Once the deletion date has passed, the worker **purges** it: it removes every row of the tenant from every tenant table, its audit log, key versions and sealed secrets included, and leaves a signed report in the system tenant. Why it is built this way is [Decision 0110](../../decisions/0110-deleting-a-tenant.md); how an operator does it is [delete a tenant](../../guide/tenants/delete-a-tenant.md).

![How a deleted tenant is purged: hodor-worker marks the tenant's directory row deleted, opens the purge's record in the system tenant, removes the rows of every tenant table of the deleted tenant, signs the report with the system tenant's signing key and records it in the system tenant's audit log; the platform administrators read the purge's record](../../images/diagrams/tenant-purge.svg)

1. The worker finds a tenant pending deletion whose deletion date has passed, and marks it Deleted. The directory row follows, and from then on a request to the tenant gets `404`.
2. It opens the purge's record in the system tenant, with the tenant's slug, who asked, the end of its audit chain and the names of its keys held in OpenBao, and records `tenant.deleted` in the system tenant's audit log.
3. It removes the tenant's rows, one tenant table at a time, each in a transaction of its own that adds the count to the purge's record.
4. When a whole pass over the tables finds no row of the tenant, it signs the report with the system tenant's ES256 key.
5. It stores the signed report and records `tenant.purged` in the system tenant's audit log.
6. The platform's administrators read the report through the administration interface or `hodor-cli tenant purge-report`.

### Which tables

The purge takes its tables from PostgreSQL's catalog: every table that carries the `tenant_isolation` policy and a `tenant_id` column. That is what [the schema rules](../multi-tenancy.md#validation) require of every table that is not on the short platform list, so a table added later is purged without any change. Two tests hold this:

- one compares the tables the purge visits with the tables the schema rules check, and fails when one is missing;
- one adds a tenant table of its own, puts a row of the tenant in it, and sees the purge remove it.

Tables are emptied children first: a table is visited only after every tenant table whose foreign key refers to it. A test fails if those foreign keys ever form a cycle, other than a table that refers to itself.

The rows are removed by one function, `platform.purge_tenant_rows`, owned by the schema's owner, so that it may remove what the application role may not: key versions, the sealing state, intermediates, policy bundles, the history of consents and audit records. The application role may call it, and the function refuses unless it is called inside the system tenant, the tenant it purges is `deleted` in the directory and is not the system tenant, and the table carries the policy and the column. It returns how many rows it removed.

### Resuming

Every step can be repeated, so a purge that stops, because the worker was killed or the database went away, finishes on a later pass:

| Step | If the worker stops after it |
|---|---|
| The tenant marked Deleted | The next pass finds a deleted tenant without a finished purge, and goes on |
| The purge's record opened | The next pass finds the record and goes on with the tables |
| A table emptied | Its rows and its count were committed together: the next pass finds the table empty and adds nothing |
| The report signed and stored | The purge is finished; nothing is done again |

The purge passes over every table until a whole pass removes nothing, at most three passes each time the worker runs: an event still in the tenant's outbox may become an audit record while the purge runs, and the next pass removes it. A purge runs one tenant at a time, under an advisory lock, so two workers never purge together.

### The audit log

The tenant's audit records are removed with every other row: deletion ends the retention of a tenant's records. The trigger that keeps records from being removed lets the purge function through for the tenant it purges, and nothing else ([append-only](audit.md#append-only)). What remains:

- the end of the chain, the sequence and hash of the tenant's last record when the purge began, in the purge's record and its report;
- `tenant.deleted` and `tenant.purged` in the system tenant's audit log, with the tenant's identifier and slug.

An operator who must keep a tenant's records exports them before the deletion date.

### Keys and secrets

Key versions and sealed secrets are rows, and are removed like any other. A version of the local provider holds its key wrapped under the root keys, so removing the row destroys the key; a secret sealed under the tenant's data keys can no longer be opened. A key held in OpenBao cannot be deleted by Hodor, whose policy refuses it: the report names each one, signing keys and the key of the certificate authority, for the operator to delete. The database's backups keep the tenant until they expire.

### The report

The report is a JSON document, signed as a JSON Web Signature (RFC 7515) in compact form with the system tenant's ES256 key: `alg` `ES256`, `kid` the key version, `typ` `hodor-tenant-purge-report`. Its members:

| Member | What it holds |
|---|---|
| `tenant_id`, `slug` | The tenant that was purged |
| `deletion_requested_by` | Who scheduled the deletion: `{ "kind": "user", "id": "…" }` or `{ "kind": "system" }` |
| `deleted_at` | When the tenant was marked Deleted |
| `purge_started_at`, `purge_finished_at` | When the purge began and ended |
| `tables` | Every tenant table, in the order visited, with the rows removed from it: `{ "table": "identity.user", "rows": 42 }`. A table with no row of the tenant is listed with 0 |
| `rows` | The total |
| `audit_chain` | `{ "records": 1207, "last_hash": "…" }`, the sequence and the SHA-256 in hexadecimal of the tenant's last audit record, or `null` for a tenant that had none |
| `keys_held_elsewhere` | The names of the tenant's keys in OpenBao, for the operator to delete; empty when it had none |

The signature is checked with the system tenant's key version that `kid` names. The system tenant publishes it in its key set, `/t/system/.well-known/jwks.json`, while it is in force, and a version is never removed, so `hodor-cli tenant purge-report` checks a report of any age.

The system tenant is never purged, and nothing purges a tenant that is not past its deletion date.

## Settings

Settings are the tenant's policies. Other contexts read them; only the tenant context changes them. A new tenant gets the defaults below.

### Password policy

| Setting | Default | Allowed |
|---|---|---|
| Minimum length | 12 | 8 to 128 |
| Maximum length | 128 | minimum length to 1024 |
| History depth: how many previous passwords cannot be reused | 5 | 0 to 24 |
| Reject passwords found in [breach lists](credential.md#passwords-found-in-breach-lists) | Yes | Yes or no |
| When the breach list cannot be read | Allow the password | Allow or refuse; either way the audit log records it |

The length and the history are read and set with `GET` and `PUT /password-policy` of [the administration interface](../../api/admin-api.md#the-tenants-policies-for-people), or with `hodor-cli tenant password-policy --slug <slug> [--min-length <8 to 128>] [--max-length <length>] [--history-depth <0 to 24>]`. A new policy applies to passwords given after it; passwords already set are not judged again. The two breach settings are read and set with `hodor-cli tenant breached-passwords --slug <slug> [--reject <on|off>] [--when-unreachable <allow|refuse>]`, or with `GET` and `PUT /breached-passwords` of [the administration interface](../../api/admin-api.md#breached-passwords), and recorded as `tenant.settings_changed`.

### Session policy

| Setting | Default | Allowed |
|---|---|---|
| Idle timeout | 30 minutes | 1 minute to the absolute timeout |
| Absolute timeout | 12 hours | idle timeout to 30 days |

The policy is read and set with `GET` and `PUT /session-policy` of [the administration interface](../../api/admin-api.md#the-tenants-policies-for-people), in seconds, or with `hodor-cli tenant session-policy --slug <slug> [--idle-seconds <seconds>] [--absolute-seconds <seconds>]`. A session takes its timeouts when it starts: a new policy applies to sessions that start after it, and those already started keep theirs.

### Administrator session policy

| Setting | Default | Allowed |
|---|---|---|
| Idle limit of an administrator session | 15 minutes | 5 to 15 minutes |
| Administrators sign in with a security key or a passkey | Off | On or off |

How long an [administrator session](../admin-console.md#administrator-sessions), the console's own record beside a person's session, lasts without a request of the console, and whether one starts only on a session whose assurance is phishing-resistant ([Decision 0115](../../decisions/0115-administrators-sessions.md)). Its 12 hours are fixed. Unlike the session policy, it is read at every request of the console: a shorter limit, or the rule turned on, applies to administrator sessions already in force. Settings stored before this policy existed read as the default.

The policy is read and set with `GET` and `PUT /administrator-sessions` of [the administration interface](../../api/admin-api.md#administrators-sessions), or with `hodor-cli tenant administrator-sessions --slug <slug> [--idle-minutes <5 to 15>] [--phishing-resistant <on|off>]`.

### Lockout policy

| Setting | Default | Allowed |
|---|---|---|
| Failed attempts before lockout | 5 | 3 to 20 |
| Window in which attempts are counted | 15 minutes | 1 minute to 24 hours |
| First lockout duration | 1 minute | 10 seconds to the longest lockout |
| Longest lockout duration | 1 hour | first lockout duration to 24 hours |

### Registration policy

| Value | Meaning |
|---|---|
| Closed (default) | Only administrators and invitations create users |
| Open | Anyone can register |

The policy is read and set with `GET` and `PUT /registration-policy` of [the administration interface](../../api/admin-api.md#the-tenants-policies-for-people), or with `hodor-cli tenant registration --slug <slug> --policy <open|closed>`, and applies to requests that arrive after it. Closing registration ends no account and no link already sent: a link to finish a registration sent while it was open is still good.

### Authentication policy

| Setting | Default | Allowed |
|---|---|---|
| Second factor | Not required | Not required, or required |
| Assurance levels | Two levels | See [assurance levels](#assurance-levels) |
| Signing in by email | Neither a code nor a link | See [email sign-in policy](#email-sign-in-policy) |
| Phone numbers and text messages | Off | See [text message policy](#text-message-policy). Issue-190 |

When a second factor is required, no sign-in to the tenant completes with one factor ([what a sign-in must reach](authentication.md#what-a-sign-in-must-reach)). Settings stored before this policy existed read as the default.

The policy is set with `hodor-cli tenant second-factor --slug <slug> --policy required` (or `not-required`), or read and set with `GET` and `PUT /second-factor-policy` of [the administration interface](../../api/admin-api.md#the-tenants-policies-for-people). Turning it on asks every person who has no second factor yet to [set one up during their next sign-in](authentication.md#enrolling-a-second-factor-during-a-sign-in), after the first factor. A tenant that would rather have people enroll before has them add one from [their security page](../hosted-pages.md#a-persons-own-factors) first, or an operator enrolls one with `hodor-cli totp`.

### Email sign-in policy

| Setting | Default | Allowed |
|---|---|---|
| A code by email | Off | On or off |
| A link by email | Off | On or off |

Whether people of the tenant may sign in with [a code or a link sent to their address](authentication.md#signing-in-with-a-code-or-a-link-by-email), each on its own. Turned off, the sign-in page does not offer it, and asking for one or presenting one is refused; a code or a link sent before it was turned off is no longer accepted. Settings stored before this policy existed read as the default.

The policy is set with `hodor-cli tenant email-sign-in --slug <slug> --code <on|off> --link <on|off>`, or with `PUT /email-sign-in` of [the administration interface](../../api/admin-api.md#email-sign-in), and applies to requests that arrive after it.

### Text message policy

| Setting | Default | Allowed |
|---|---|---|
| Phone numbers | Off | On or off: whether people may [add a phone number](authentication.md#adding-a-phone-number), verified by a code by text message, and be found by it at the identifier step |
| A code by text message to sign in | Off | On or off: the alternative `text_message_code`, [in place of the identifier and the password](authentication.md#codes-by-text-message). Needs phone numbers on |
| A code by text message as a second factor | Off | On or off: the step `text_message` after the first factor, and a phone number counted as a [second factor](authentication.md#what-a-second-factor-is). Needs phone numbers on |
| Countries | None | The country calling codes a number may have, such as `1`, `55` or `351`: 1 to 50 codes, each one of the list of the International Telecommunication Union that Hodor keeps, each once. At least one when phone numbers are on |

Whether the tenant's people may use their phone. Every use is off for a new tenant, and each is turned on on its own, so that a tenant may let people sign in with a text message without counting it as a second factor, or count it as a second factor without letting anyone sign in with it alone. A text message is the weakest factor Hodor offers: whoever takes over a number receives its codes, and a code by text message is never [phishing-resistant](#assurance-levels). A number of a country not listed is refused when it is typed, and nothing is sent to it: a tenant lists the countries its people live in, and no more, since texts to some countries cost the sender a great deal and are what fraud that pumps texts aims at. A code of `1` covers the United States, Canada and the islands of the Caribbean that share their plan.

Turned off, nothing is sent and nothing is accepted from then on: the alternative is no longer offered, the step is passed over, and a phone number stops counting as a second factor. Turning the second-factor use off while the tenant [requires a second factor](#authentication-policy) sends the people whose only second factor was their phone to [the enrollment step](authentication.md#enrolling-a-second-factor-during-a-sign-in) at their next sign-in, which trusts whoever holds their first factor; the console says so before its button. Removing a country keeps the numbers of that country, which receive nothing until it is listed again. Settings stored before this policy existed read as the default.

Texts also need the installation's [gateway](notification.md#the-gateway), which the operator sets on the worker: without it, the codes wait and expire.

The policy is set with `hodor-cli tenant text-messages --slug <slug> [--phone-numbers <on|off>] [--sign-in <on|off>] [--second-factor <on|off>] [--country <code> …] [--no-countries]`, or with `GET` and `PUT /text-messages` of [the administration interface](../../api/admin-api.md#text-messages), applies to requests that arrive after it, and is recorded as `tenant.settings_changed`.

### Sign-in risk policy

> [!NOTE]
> Specified for Issue-192 ([Decision 0137](../../decisions/0137-risk-signals-and-trusted-devices.md)); not built yet.

| Setting | Default | Allowed |
|---|---|---|
| History | 90 days | 1 to 365 days: how long a person's known networks, places and devices are remembered after their last sign-in from them, which is what [the risk signals](authentication.md#risk-signals) `new_address`, `new_country` and `new_device` compare with |
| Trusted devices | Off | On or off: whether people may [trust a device](session.md#trusted-devices), so that the fact `trusted_device` may hold |
| Trusted device days | 30 | 1 to 90: how long a device stays trusted from the moment it was trusted |
| A notice of a new device | Off | On or off: whether a person is told by email of a sign-in from a device they had not signed in on |
| A notice of impossible travel | On | On or off: whether a person is told by email of a sign-in with impossible travel |

What the tenant remembers about where its people sign in from, and what it lets a trusted device do. Signals are worked out for every tenant, whatever this policy says; what they change is what the tenant's flow says of them. A trusted device asks less only of a flow that reads `trusted_device`, and never counts as a factor.

Turning trusted devices off ends the trust of every device of the tenant at once, recorded as `session.device_forgotten` with the reason `policy_off`; turning them on again trusts nothing until people trust their devices again. Shortening the trusted device days changes no trust already given. Shortening the history removes, at the worker's next pass, what is now older than it. Settings stored before this policy existed read as the default.

The policy is set with `hodor-cli tenant sign-in-risk --slug <slug> [--history-days <1 to 365>] [--trusted-devices <on|off>] [--trusted-device-days <1 to 90>] [--notify-new-device <on|off>] [--notify-impossible-travel <on|off>]`, or with `GET` and `PUT /sign-in-risk` of [the administration interface](../../api/admin-api.md#sign-in-risk), applies to sign-ins that start after it, and is recorded as `tenant.settings_changed`.

### Group policy

| Setting | Default | Allowed |
|---|---|---|
| Depth of groups | 5 | 1 to 10 |

The [depth](identity.md#groups-inside-groups) of a group is the longest chain of groups inside it, counting itself. Lowering the bound changes no group that exists: it is checked only when a group is added to another, so a tenant whose groups are deeper than the new bound can take groups out but not put more in. Settings stored before this policy existed read as the default. The policy is set with `hodor-cli tenant group-depth --slug <slug> --depth <depth>`.

### SCIM deprovisioning policy

| Setting | Default | Allowed |
|---|---|---|
| Deprovisioning | `deactivate` | `deactivate` or `delete` |

What [deprovisioning](provisioning.md#deprovisioning) through SCIM does to a person: deactivate them, so that they can be restored, or delete them, which erases them. Either way their sessions and grants end at once. Settings stored before this policy existed read as the default. The policy is set with `hodor-cli tenant scim-deprovisioning --slug <slug> --policy <deactivate|delete>`, or with `PUT /scim-deprovisioning` of [the administration interface](../../api/admin-api.md#scim-deprovisioning), and applies to requests that arrive after it.

### Pushed authorization request policy

| Setting | Default | Allowed |
|---|---|---|
| Life of a pushed request | 60 seconds | 10 to 600 seconds |
| Pushed requests required | Off | On or off |

How long a request a client [pushes](oauth.md#pushed-authorization-requests) waits for its browser, answered to the client as `expires_in`, and whether every client of the tenant must push its requests, which discovery says as `require_pushed_authorization_requests`. Turned on, a request of any client that was not pushed is refused, whatever the client's own setting says; turned off, a client may still be held to it by its own. Settings stored before this policy existed read as the default.

The policy is set with `hodor-cli tenant pushed-requests --slug <slug> [--seconds <10 to 600>] [--required <on|off>]`, or with `PUT /pushed-authorization-requests` of [the administration interface](../../api/admin-api.md#pushed-authorization-requests), and applies to requests pushed or sent after it. A pushed request keeps the life it was given.

### DPoP policy

| Setting | Default | Allowed |
|---|---|---|
| Nonces required | Off | On or off |

Whether every [DPoP](oauth.md#dpop) proof sent to the tenant must carry a [nonce](oauth.md#dpop) Hodor gave, at the token and pushed request endpoints, UserInfo, the Authorization API, the SCIM server and the signing of an intermediate ([Decision 0090](../../decisions/0090-dpop-nonces-and-proofs-at-hodor-s-own-resource-servers.md)). Turned on, a proof without a nonce, or with one that is no longer in force, is refused with `use_dpop_nonce` and the current nonce; turned off, a proof's `nonce` is not read. Settings stored before this policy existed read as the default.

The policy is set with `hodor-cli tenant dpop --slug <slug> --nonces <on|off>`, or with `PUT /dpop` of [the administration interface](../../api/admin-api.md#dpop), and applies to requests that arrive after it.

### Session management policy

| Setting | Default | Allowed |
|---|---|---|
| Session management | Off | On or off |

Whether the tenant offers [session management](oauth.md#session-management) to the pages of its clients: `session_state` in every answer of the authorization endpoint to a request of OpenID Connect, the browser state in a cookie a script can read, and the `check_session_iframe`, which discovery then names ([Decision 0088](../../decisions/0088-session-management-as-built.md)). Turned off, none of them is there, and the iframe's addresses answer `404`; a browser state written before stays until the browser's next sign-in, sign-out or authorization request in a tenant that turns it on again. Settings stored before this policy existed read as the default.

The policy is set with `hodor-cli tenant session-management --slug <slug> --enabled <on|off>`, or with `PUT /session-management` of [the administration interface](../../api/admin-api.md#session-management), and applies to requests that arrive after it. Discovery may be kept by caches for five minutes, so a client may take that long to see it.

### Backchannel authentication policy

| Setting | Default | Allowed |
|---|---|---|
| On | Off | On or off |
| Life of a request | 120 seconds | 10 to 600 seconds |
| Interval | 5 seconds | 5 to 60 seconds |
| Approval assurance | `multi_factor` | `single_factor`, `multi_factor` or `phishing_resistant` |
| Message by email | Off | On or off |
| Device service assurance | None | None, `single_factor`, `multi_factor` or `phishing_resistant` |

Whether the tenant offers [client-initiated backchannel authentication](oauth.md#client-initiated-backchannel-authentication), how long a request waits for the person at most, and how long a client waits between two polls. While it is off, the backchannel authentication endpoint answers `404`, the token endpoint does not know the grant `urn:openid:params:grant-type:ciba`, and discovery names neither ([whether a tenant offers it](oauth.md#whether-a-tenant-offers-it)). The life of a request is both what a request lives when the client names no `requested_expiry` and the most it may live when the client names more: it is answered as `expires_in`. The interval is answered as `interval`, and a client that polls sooner is told `slow_down`. Settings stored before this policy existed read as the default, off.

The last three settings are Issue-155's ([Decision 0100](../../decisions/0100-approving-a-backchannel-authentication-request.md)), and settings stored before them read as their defaults:

- **The approval assurance** is the least an approval must reach, whatever the request asks: the approval reaches the stronger of it and the request's own level ([the level of an approval](oauth.md#the-level-of-an-approval)). A requirement, not a level's name, so that renaming a level never weakens it.
- **The message by email**: whether the person a request names is sent a message when it arrives ([telling the person](oauth.md#telling-the-person)).
- **The device service assurance** is the most an [authentication device service](oauth.md#through-an-authentication-device-service) may vouch for when it approves. While it is none, no service may approve; any service with the permission may deny.

The policy is set with `hodor-cli tenant backchannel-authentication --slug <slug> [--enabled <on|off>] [--seconds <10 to 600>] [--interval <5 to 60>] [--approval-assurance <single-factor|multi-factor|phishing-resistant>] [--email <on|off>] [--device-service-assurance <none|single-factor|multi-factor|phishing-resistant>]`, or with `PUT /backchannel-authentication` of [the administration interface](../../api/admin-api.md#backchannel-authentication), and applies to requests that arrive after it, and to approvals given after it. A request keeps the life and the interval it was given; turning the policy off stops every request from being polled.

### Request limit policy

| Setting | Default | Allowed |
|---|---|---|
| A bound of its own for a limited endpoint and a bound | None: the installation's ceiling is in force | 1 to 1,000,000 requests a minute, for each pair of a [limited endpoint](#limited-endpoints-and-their-ceilings) and one of its bounds, each pair once |

The tenant's own bounds on the requests of its [limited endpoints](#limits-on-requests). The bound in force is the lower of the tenant's and the installation's ceiling: a tenant can make a bound tighter, never looser, and none can be turned off. A bound of the tenant above the ceiling is kept and has no effect while the ceiling is lower. A bound per client applies to every client of the endpoint alike, and a bound per address to every address. Settings stored before this policy existed read as the default, none ([Decision 0105](../../decisions/0105-limits-on-requests.md)).

The policy is set with `hodor-cli tenant request-limits --slug <slug> [--limit <endpoint>.<bound>=<count> …]`, or with `PUT /request-limits` of [the administration interface](../../api/admin-api.md#request-limits), and applies to requests that arrive after it.

### Retention policy

| Setting | Default | Allowed |
|---|---|---|
| Audit records | Kept forever | 30 to 3650 days after a record was recorded, or forever |
| Ended sessions | The installation's retention of `sessions`, 7 days unless the operator changed it | 0 to 3650 days after a session ended or expired, or the installation's |
| Account deletion grace | 14 days | 0 to 30 days between a person [asking for their account's deletion](identity.md#deletion-asked-by-the-person) and the deletion; 0 deletes it at the worker's next pass |

How long the tenant keeps what Requirement-Privacy-02 names ([Decision 0112](../../decisions/0112-the-audit-log-searched-kept-and-exported.md)). The worker removes the tenant's oldest audit records from the start of its chain, recording [an anchor](audit.md#retention-and-the-anchor) where it cuts, and its ended sessions with [the cleanup](../../operations/deployment.md#cleanup) of `sessions`. The record of decisions has its retention among [its own settings](authorization.md#the-tenants-settings), 1 to 400 days. The account deletion grace is how long the tenant keeps an account whose person asked for its deletion, during which a sign-in keeps it ([Decision 0122](../../decisions/0122-a-persons-data-exported-and-erased.md)); a request uses the grace in force when it is made, and thirty days keeps a deletion within the month the General Data Protection Regulation allows. Settings stored before this policy existed read as the default, and before the grace existed read it as 14 days.

The policy is set with `hodor-cli tenant retention --slug <slug> [--audit-records <days|forever>] [--sessions <days|installation>] [--account-deletion-grace <days>]`, or with `GET` and `PUT /retention` of [the administration interface](../../api/admin-api.md#retention), and recorded as `tenant.settings_changed`.

### Assurance levels

An application names how strongly it wants the person to have proved who they are with an `acr` value, and every token says which level the sign-in reached ([OpenID Connect Core, section 2](https://openid.net/specs/openid-connect-core-1_0.html#IDToken)). A tenant chooses the names of its levels. Each level names one **requirement** from a closed set:

| Requirement | Reached by |
|---|---|
| `single_factor` | Any sign-in: one factor |
| `multi_factor` | Two kinds of factor: something known and something held, or a passkey, which is both |
| `phishing_resistant` | Two kinds of factor, one of them a key held by the person that answered a challenge for this tenant's address: a security key, a platform authenticator or a passkey. A copied password or code cannot be replayed against it |

The requirements are ordered: a sign-in that reaches one reaches every requirement before it. Which methods amount to which requirement is said by [the authentication context](authentication.md#what-a-sign-in-must-reach).

A code by text message, or a code of an HOTP token, never reaches `phishing_resistant`: a tenant marks a level as high, out of reach of a text message, by giving it that requirement, and keeps text messages from counting towards `multi_factor` by leaving their [second-factor use](#text-message-policy) off (Issue-190).

| Setting | Default | Allowed |
|---|---|---|
| Levels | `urn:hodor:acr:single-factor` for `single_factor`, `urn:hodor:acr:mfa` for `multi_factor` | One to three levels. Each name is 1 to 255 characters of printable ASCII without spaces, the characters `acr_values` can carry; no two levels have the same name or the same requirement |

A tenant that wants applications to ask for a phishing-resistant sign-in adds a level for it, under a name of its choosing. A tenant may leave out the `single_factor` level: a sign-in that reaches no level of the tenant then carries no `acr`.

The levels are names inside one tenant only. A request that names a level another tenant defines asks this tenant for nothing.

The levels are set with `hodor-cli tenant assurance-levels --slug <slug> --level <name>=<requirement> …`, or through the [administration interface](../../api/admin-api.md#assurance-levels).

Settings outside the allowed ranges are rejected as a whole; a tenant never holds a partly valid policy. Quotas are added by a later phase.

## The brand

A tenant's **brand** is how its [hosted pages](../hosted-pages.md#the-tenants-brand) show it: its name, its logo, the colors of its theme, a message on the sign-in page and the language its pages fall back to. Why it is made this way is [Decision 0129](../../decisions/0129-a-tenants-brand.md); how an administrator does it is [brand a tenant](../../guide/tenants/brand-a-tenant.md).

| Part | Default | Allowed |
|---|---|---|
| Name | The display name given at creation | The [display name](#what-a-tenant-is), 1 to 100 characters, without control characters and without a space at either end |
| Default language | `en` | `en` or `pt-BR` |
| Message on the sign-in page | None | At most one per language of the pages, `en` and `pt-BR`, each 1 to 300 characters without control characters and without a space at either end |
| Theme | None: Hodor's own colors | Six colors, see [the theme](#the-theme) |
| Logo | None | A PNG image, see [logos](#logos) |

The name, the default language, the message and the theme are replaced together, by `PUT /branding` of [the administration interface](../../api/admin-api.md#the-brand) or `hodor-cli tenant branding`, and recorded as `tenant.branding_changed`. A brand that breaks a rule is refused as a whole: the tenant keeps the one it had. The name is the tenant's display name, the one `tenant.created` carried; the default language, the message and the theme are kept in the tenant's settings, and settings stored before the brand existed read as the default. The logo is set and removed on its own.

**The default language** is the last the pages fall back to: they show the language the person chose, then the first an application asked for with `ui_locales` that they have, then the first of the browser's that they have, then the tenant's default ([language](../hosted-pages.md#language)). It does not change the language of a person's messages.

### The theme

A theme is six colors, each written `#rrggbb` in hexadecimal and kept lowercase: three for each appearance of the pages, `light` and `dark`.

| Color | What it paints | Contrast it must reach |
|---|---|---|
| `accent` | Primary buttons and the focus ring | 3 to 1 against each background of its appearance |
| `text_on_accent` | The text of a primary button | 4.5 to 1 against `accent` of its appearance |
| `accent_text` | Links and words in the accent | 4.5 to 1 against each background of its appearance |

The backgrounds are those of the Hodor theme: `#ffffff` and `#eff1f2` in the light appearance, `#181c20` and `#22262b` in the dark one. The contrast is the ratio of the Web Content Accessibility Guidelines 2.2, from the relative luminance of each color, and the levels are those of level AA: 4.5 to 1 for text (success criterion 1.4.3) and 3 to 1 for the parts of a control and the focus ring (success criteria 1.4.11 and 2.4.13).

- **Checked when it is saved.** The pairs are checked in the order of the table, light first, and the first that fails refuses the theme with `tenant.theme_contrast_too_low`. Its message names the pair: "in the light appearance, accent_text #7fb2c0 on the background #ffffff has a contrast of 2.32 to 1, below 4.5 to 1". The ratio is written with two decimals, rounded down, so that a ratio said to be below a level is below it.
- **Only colors.** A color written another way, with three digits, an alpha, a name or a function, is refused with `tenant.theme_invalid`, and so is a theme that lacks a color or names one more.
- **Hodor writes the style sheet.** From a saved theme, the server writes a style sheet of five custom properties of the Hodor theme, `--color-accent`, `--focus-outline-color`, `--color-on-accent`, `--color-text-accent` and `--color-icon-accent`, each as `light-dark(<light>, <dark>)`, on the element the theme is drawn on, and nothing else. Its address carries a tag, the first 16 hexadecimal digits of the SHA-256 of the sheet, so that a new theme has a new address.

### Logos

A **logo** is a PNG image of the tenant, or of one of its [organizations](identity.md#organizations), that Hodor shows on the pages: the tenant's above its name on every page, and an organization's on the consent page of a sign-in for it.

- **What is taken.** The PNG file itself, at most 262,144 bytes (256 kibibytes). It must start with the PNG signature, decode whole, every chunk's checksum included, and be 1 to 1024 pixels wide and 1 to 1024 high. Anything else is refused with `tenant.logo_invalid`, saying which rule; a larger file with `tenant.logo_too_large`. The size is read from the image's header before any pixel is decoded, so an image that claims to be larger is refused before it costs memory.
- **What is kept.** Hodor decodes the image, takes the first frame of an animation, and writes the pixels again as a PNG of 8-bit red, green, blue and alpha that holds its header, its data and its end, nothing more. What was given beside the pixels, text, metadata, a color profile, other frames or bytes after the end, is gone. The logo is named by the SHA-256 of the PNG Hodor wrote, in lowercase hexadecimal.
- **One at a time.** The tenant has at most one logo, and each organization at most one. Setting a logo replaces the one before, which is no longer served.
- **Served by Hodor.** A logo is served at `/t/{slug}/branding/logos/{sha256}.png`, to anyone, as the pages are, and only while it is the tenant's or one of its organizations' logo. The answer is `image/png`, with `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, `Cross-Origin-Resource-Policy: same-origin` and `Cache-Control: public, max-age=31536000, immutable`. A name that is not one of this tenant's logos is answered `404`, the same whether another tenant has it or not.
- **An organization's logo goes with it.** Removing an organization removes its logo, through the foreign key of [`tenant.logo`](#tenantlogo).

The tenant's logo is set with `PUT /branding/logo` and removed with `DELETE /branding/logo`; an organization's with `PUT` and `DELETE /organizations/{organization_id}/logo`; both with `hodor-cli tenant logo`. Setting one records `tenant.logo_changed`, removing one `tenant.logo_removed`.

### The public description

The pages learn the brand from `GET /t/{slug}/interaction/tenant`, which answers anyone, without a session ([the interaction interface](../../api/interaction-api.md#the-tenants-description)):

| Field | What it says |
|---|---|
| `name` | The tenant's name |
| `registration` | `open` or `closed`, from the [registration policy](#registration-policy) |
| `default_language` | `en` or `pt-BR` |
| `sign_in_message` | The message of each language that has one |
| `logo` | The address of the tenant's logo, or `null` |
| `theme` | The address of the theme's style sheet, or `null` |

It holds nothing else of the tenant's settings: no policy, no limit, no domain, no person. A closed tenant's pages use it to offer no registration.

## Limits on requests

Every endpoint a stranger can reach is limited in the number of requests it takes from one address, one client and one tenant in a minute, across every server of an installation ([Decision 0105](../../decisions/0105-limits-on-requests.md), Requirement-Security-09). The tenant context owns the bounds, since they are a policy of the tenant, and counts them; `protocol-http` asks it before any handler runs.

### How a request is counted

1. The server finds which [limited endpoint](#limited-endpoints-and-their-ceilings) the request is for, from its method and path. A request for no limited endpoint is not counted.
2. It finds what the request names, without checking anything: the [client address](../../api/api-spec.md#the-client-address), counted by its `/64` network when it is IPv6, and for an endpoint with a bound per client the client's identifier: the user of `Authorization: Basic`, else `client_id` in the form or the query, else the `sub` of a `client_assertion`, read without checking its signature, else the client of the path of a registration. An identifier longer than 255 characters is not counted per client. Each is counted by its SHA-256 digest.
3. In one unit of work of the tenant, `RequestLimits` reads the tenant's [request limit policy](#request-limit-policy) and adds one to the counters of the current window, narrowest first: the address, then the client, then the tenant. It stops at the first counter past its bound, and the bounds after it do not count the request.
4. A request within every bound goes on to its handler, and its answer carries the headers below. A request past a bound is answered `429` at once: no handler runs, no client is authenticated, nothing is hashed or stored but the counter.

The window is fixed: one minute, starting on the minute. Every server counts in the same rows of [`tenant.request_counter`](#tenantrequest_counter), so two servers of one installation count together. A tenant's counters are rows of that tenant only, under row-level security: the bound of one tenant never counts another's requests.

When the counters cannot be reached, the request goes on, with an error in the log and the metric `hodor.http.request_limit.unavailable`: every limited endpoint needs the same database, so refusing would add nothing but an outage.

### Limited endpoints and their ceilings

Each bound has a ceiling, the installation's, which the operator may replace with `HODOR_REQUEST_LIMITS` ([configuration](../../development/local-setup.md#hodor-server)). The defaults, in requests a minute:

| Limited endpoint | Requests | Per tenant | Per client | Per address |
|---|---|---|---|---|
| `token` | `POST /oauth2/token` | 30,000 | 3,000 | 600 |
| `pushed_request` | `POST /oauth2/par` | 6,000 | 600 | 120 |
| `backchannel_authentication` | `POST /oauth2/bc-authorize` | 6,000 | 600 | 120 |
| `revocation` | `POST /oauth2/revoke` | 6,000 | 600 | 120 |
| `introspection` | `POST /oauth2/introspect` | 60,000 | 6,000 | 3,000 |
| `authorization` | `GET` and `POST /oauth2/authorize` | 30,000 | 3,000 | 600 |
| `registration` | `POST /oauth2/register`, whatever its outcome, and every request to `/oauth2/register/{client_id}`, whose client is the one of the path | 600 | 60 | 30 |
| `authorization_api` | Every request under `/api/v1/authorization` | 120,000 | — | 30,000 |
| `interaction` | Every request under `/interaction` but the next one: sign-in steps, registration, recovery, consent, invitations, sessions and factors | 60,000 | — | 1,200 |
| `identity_provider` | `POST /interaction/sign-in/providers/{alias}`, the start of a sign-in through an identity provider | 6,000 | — | 60 |
| `device_authorization` | `POST /oauth2/device-authorization`, the [device authorization endpoint](oauth.md#the-device-authorization-endpoint) | 6,000 | 600 | 120 |
| `device_verification` | `POST /interaction/device` and `POST /interaction/device/answer`, a person typing the code of a device on [the device page](oauth.md#the-device-page) | 6,000 | — | 20 |
| `text_message` | Not a route: each asking for a [code by text message](authentication.md#codes-by-text-message), to sign in, as a second factor or to verify a number, counted by the authentication context before anything is sent, whoever the number belongs to. Issue-190 | 60 | — | 10 |

The limited endpoint `text_message` is counted by the authentication context, not by `protocol-http`, and refuses with `authentication.too_many_attempts` (Issue-190, [Decision 0134](../../decisions/0134-hotp-text-messages-and-phone-numbers.md)); it bounds what a tenant's texts cost in a minute. The two endpoints of the device authorization grant were added by Issue-195 ([Decision 0128](../../decisions/0128-the-device-authorization-grant.md)); a request to `/interaction/device` is counted as `device_verification` and not as `interaction`. The bounds per account are the [authentication context's](authentication.md): the attempts of the password step and the lockout, and the codes and links by email per address asked about. The registration endpoint's ten registrations a minute from one address ([bounds of registration](oauth.md#bounds-of-registration)) stay beside these.

### The answer

| Header | On | Value |
|---|---|---|
| `Retry-After` | A refused request | The seconds until the window ends, at least 1 |
| `RateLimit-Policy` | Every answer of a limited endpoint | Each bound counted, as `"<bound>";q=<count a minute>;w=60`: `"address";q=600;w=60, "client";q=3000;w=60, "tenant";q=30000;w=60` |
| `RateLimit` | Every answer of a limited endpoint | The bound that refused the request, or else the one with the fewest requests left, as `"<bound>";r=<left>;t=<seconds to the end of the window>`: `"address";r=0;t=17` |

The two last are the fields of [the draft of the HTTP working group on rate limit headers](https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/), version 10. The body of a refusal is the endpoint's kind of error: `{"error": "temporarily_unavailable", "error_description": "…"}` with `Cache-Control: no-store` from the token, pushed request, backchannel authentication, device authorization, revocation, introspection and registration endpoints, and a problem document with the code `request.too_many_requests` from the others.

### Metrics

| Metric | Kind | Labels |
|---|---|---|
| `hodor.http.request_limit.refused` | Counter | `endpoint`: the limited endpoint; `bound`: `address`, `client` or `tenant` |
| `hodor.http.request_limit.unavailable` | Counter | `endpoint`: the limited endpoint, for each request let through because the counters could not be reached |

No tenant, client or address is a label.

## Guards of the administration interface

The [administration interface](../../api/admin-api.md) answers [its conventions](../../api/admin-conventions.md) through two things kept per tenant: the **idempotency keys** of its `POST` requests, and the **locks** of the resources it is changing ([Decision 0109](../../decisions/0109-the-conventions-of-the-administration-interface.md)). Both belong to this context because they are kept per tenant, under its row-level security, and belong to no resource of another context.

### Idempotency keys

An idempotency key is the value of an `Idempotency-Key` header, kept with what its first request asked and what it was answered.

| Rule | Value |
|---|---|
| A key | 1 to 255 visible ASCII characters, from `!` to `~` |
| Whose | One tenant and one caller, the user the token, key or session belongs to. The same key of another caller or tenant is another key |
| Kept for | 24 hours from its first request |
| What it is compared with | The fingerprint of the request: the SHA-256 of its method, a line feed, its path, a line feed and its body |
| A claim | Made by the first request, for 60 seconds. A claim past its 60 seconds, whose request never finished, may be claimed again |
| The answer kept | Only a successful one, `2xx`: its status, `Location` and body, sealed under the tenant's data key with the purpose `tenant.idempotency_answer` |

Claiming a key answers one of:

| Claim | When | What the interface does |
|---|---|---|
| `Claimed` | No live key of this caller has the value, or its claim passed without an answer | Runs the request, then keeps its answer or gives the key back |
| `Answered` | The key has an answer, for the same fingerprint | Answers the kept answer |
| `InProgress` | The key is claimed for the same fingerprint and not answered yet | `409`, `request.idempotency_key_in_progress` |
| `AnsweredWithoutAnswer` | The key was answered, the same fingerprint, and no answer could be sealed | `409`, `request.idempotency_answer_not_kept` |
| `Reused` | The key was used for another fingerprint | `422`, `request.idempotency_key_reused` |

### Locks of a resource

A lock names one resource of the interface by the path of its read, such as `/clients/0193f1c2-…`, inside the tenant. It is held by one request, named by a random identifier, for at most 30 seconds, and given back when the change is done. Taking a lock that another request holds and has not given back, before its 30 seconds pass, fails; the interface tries again every 50 milliseconds for 5 seconds. A lock whose 30 seconds passed is taken over, so a server that stopped while holding one blocks nobody for long.

## Support grants

A **support grant** lets one platform administrator, a person of the system tenant, read one tenant for a reason, a time and permissions that only read, once the tenant approved it ([Decision 0117](../../decisions/0117-break-glass-accounts-and-support-grants.md)). What it is for, and how a read through it is checked, is in [the admin console](../admin-console.md#support-grants) and [the administration interface](../../api/admin-api.md#support-grants); this context keeps the grants and decides each read.

![How a platform administrator reads a tenant through a support grant, between the platform administrator, the system tenant's administration interface, acme's administration interface, acme's audit log and acme's administrator](../../images/diagrams/support-grant.svg)

1. A platform administrator asks for a grant from the system tenant.
2. The grant is written in the tenant it reaches, and its asking recorded in that tenant's audit log.
3. The tenant's administrator approves it.
4. The platform administrator reads at the tenant's own administration interface, naming the grant.
5. This context admits the read and records it in the tenant's audit log, then the interface answers.
6. The tenant's administrator ends the grant.

A grant is a row of the tenant it reaches, never of the system tenant. Asking, and reading the grants asked of a tenant from the system tenant, is a [crossing](../multi-tenancy.md#cross-tenant-operations) like the deletion of a tenant: the use case checks that it is asked from inside the system tenant, finds the other tenant by its slug in the directory, and works in that tenant's unit of work.

| Field | Meaning |
|---|---|
| Identifier | Names the grant, in the header of each read and in the audit log |
| Requested by | The platform administrator, by their identifier in the system tenant, and their primary address there when they asked |
| Reason | 1 to 1000 characters once trimmed |
| Scope | 1 to 20 permission names, each a permission that only reads, kept sorted and once each. Which permissions those are is the authorization context's, and the interface checks them before asking this context |
| Minutes | 15 to 480: how long it lasts once approved |
| Requested at | When it was asked |
| Status | `requested`, `approved`, `denied` or `ended`, as stored |
| Answered by, answered at | Who approved or denied it, and when |
| Expires at | For a request, 24 hours after it was asked; once approved, the minutes after the approval |
| Ended by, ended at | Who ended it, the tenant or the platform administrator, and when |

Its state is computed from its status and the time: a request past its 24 hours, or an approved grant past its minutes, is `expired`, and an approved grant before then is `active`.

| Transition | From | By | Code when refused |
|---|---|---|---|
| Ask | — | A platform administrator, from the system tenant, for a tenant that is active and not the system tenant | `tenant.not_found`, `tenant.system_tenant_protected`, `tenant.not_active`, `tenant.support_grant_reason_invalid`, `tenant.support_grant_scope_invalid`, `tenant.support_grant_minutes_invalid` |
| Approve, deny | `requested` | The tenant | `tenant.support_grant_invalid_transition` |
| End | `requested` or `active` | The tenant, or the platform administrator as a withdrawal | `tenant.support_grant_invalid_transition` |
| Admit a read | `active` | The platform administrator who asked, for a permission of its scope | `tenant.support_grant_not_in_force`, `tenant.support_grant_outside_scope` |

An ended, denied or expired grant is never good again. Admitting a read records `tenant.support_grant_used` in the tenant's unit of work and commits it before the read is answered.

## Verified domains

A **verified domain** is a domain name a tenant has proved it controls, by publishing a DNS `TXT` record Hodor gave it ([Decision 0123](../../decisions/0123-verified-domains.md)). [Routing](federation.md#routing-and-home-realm-discovery) a person to their organization's identity provider by the domain of their address and [a tenant's own host](#a-tenants-host) act only on a domain that is verified. How an administrator proves one is in [verify a domain](../../guide/tenants/verify-a-domain.md); the operations are in [the administration interface](../../api/admin-api.md#domains), and the console shows them on its [routing screen](../admin-console.md#screens).

![How a tenant proves a domain: the administrator claims it at the administration interface, publishes the TXT record at the DNS provider, asks Hodor to verify it, Hodor looks the record up through the operator's resolver, and the worker looks it up again every day](../../images/diagrams/domain-verification.svg)

1. The tenant's administrator claims `example.com`. Hodor answers the record to publish, with a token made for this claim.
2. The administrator publishes the `TXT` record at the domain's DNS provider.
3. The administrator asks Hodor to verify the domain.
4. Hodor looks the record up through the resolver the operator named, and the domain becomes verified when the record holds the token.
5. The worker looks the record up again every day, and every hour while it fails.

| Field | Meaning |
|---|---|
| Identifier | Names the domain in the interface and the audit log |
| Name | The domain, lowercased, in the ASCII form DNS writes; see [names](#names-of-domains) |
| Token | 32 random bytes in base64url without padding, 43 characters, made when the domain is claimed and never changed. The record's value is `hodor-domain-verification=<token>` |
| Status | `unverified`, `verified` or `failing`; see [states](#the-states-of-a-domain) |
| Claimed by, claimed at | Who claimed it, as an audit record writes an actor, and when |
| Verified at | When it was last proved after being unverified |
| Last check | When it was last looked up, and what was found: `found`, `record_missing`, `record_mismatch` or `lookup_failed` |
| Failing since | When the first of the definitive failures in a row was found: the record missing or not matching; kept when the domain is lost, cleared when it is verified again |
| Lookup failing since | When the first of the lookups that failed in a row was made, while the domain is held; cleared by the next answer of DNS, whatever it says |
| Lost at | When it lost its verification after its grace; cleared when it is verified again |
| Next check at | When the worker checks it next; empty while it is unverified |

The record is at `_hodor-challenge.<name>`, a label of its own, so that it does not crowd the domain's own `TXT` records and can be delegated with a `CNAME`. It covers the name alone: `eu.example.com` is claimed and proved apart, at `_hodor-challenge.eu.example.com`.

### Names of domains

A name, once trimmed, lowercased, and one final dot removed:

- has at most 253 characters, and at least two labels separated by dots;
- has labels of 1 to 63 letters `a` to `z`, digits and hyphens, none starting or ending with a hyphen;
- has a last label that is not made of digits alone, so an IP address is not a name;
- is given in ASCII: an internationalized name is written in the form that starts `xn--`;
- is not `localhost`, nor under `localhost`, `local`, `invalid` or `arpa`.

A name that breaks a rule is refused with `tenant.domain_name_invalid`.

### The states of a domain

| State | What it means | Held against other tenants |
|---|---|---|
| `unverified` | Claimed, and not proved; or proved once and lost after its grace | No |
| `verified` | The last check found the record | Yes |
| `failing` | Verified, and DNS answered since `failing_since` that the record is missing or does not match; still verified for routing and a host until its grace ends | Yes |

| Check, by an administrator or the worker | From | To | Event |
|---|---|---|---|
| Found | `unverified` | `verified`; checked again in 24 hours | `tenant.domain_verified` |
| Not found, or the lookup failed | `unverified` | `unverified`, the outcome kept | — |
| Found | `verified` | `verified`; checked again in 24 hours | — |
| Not found | `verified` | `failing` since now; checked again in an hour | `tenant.domain_check_failed` |
| The lookup failed | `verified` | `verified`, its lookups failing since the first of them; checked again in an hour | — |
| Found | `failing` | `verified`; checked again in 24 hours | `tenant.domain_check_recovered` |
| Not found, less than 72 hours after `failing_since` | `failing` | `failing`; checked again in an hour | — |
| Not found, 72 hours or more after `failing_since` | `failing` | `unverified`, lost now | `tenant.domain_verification_lost` |
| The lookup failed | `failing` | `failing`, its lookups failing since the first of them; checked again in an hour; never lost for it | — |

A check finds the record when one of the `TXT` records at `_hodor-challenge.<name>` holds `hodor-domain-verification=<token>` exactly, the strings of each record joined as they are. Every other answer is not found, with what was seen: `record_missing` when the name has no `TXT` record or does not exist, `record_mismatch` when it has `TXT` records and none holds the value, and `lookup_failed` when the resolver did not answer within 10 seconds or answered with an error. Only a definitive answer counts toward the grace: `record_missing`, the name having no `TXT` record or not existing at all, and `record_mismatch`. A domain that expired, or whose zone moved to another owner, answers definitively, as its registry removes the delegation or its new servers answer without the record, so it is still lost after its grace. `lookup_failed`, a timeout, a server failure or a refusal, says nothing about the domain: it never unverifies a domain and never starts or ends a grace, so a resolver that fails, Hodor's or the operator's, cannot take every tenant's routing away. The grace runs from the first definitive failure: a definitive failure 72 hours or more after it ends the grace, whatever lookups failed in between. A domain whose own servers stop answering, while it is still delegated to them, stays held until they answer again.

A domain that is verified is shown on the [security posture](#the-security-posture) when it fails: the check `domain_verification_failing` finds each domain that is `failing`, each `verified` domain whose lookups fail, and each that was lost and has been neither verified again nor released. The finding's detail says which: its `outcome` is `lookup_failed` when the lookup failed, and its `since` is when the lookups started failing.

### One tenant at a time

Any number of tenants may claim a name, each with its own token: a claim blocks nobody. A name is **held** by the tenant whose domain of that name is `verified` or `failing`, and by one tenant at most.

| Rule | Code when refused |
|---|---|
| A tenant claims a name once | `tenant.domain_already_claimed` |
| A name another tenant holds is not claimed, nor verified | `tenant.domain_taken`; the answer never says which tenant |
| At most 50 domains a tenant, in any state | `tenant.too_many_domains` |
| A domain that does not exist in the tenant | `tenant.domain_not_found` |
| A domain changed while it was being checked or released | `tenant.domain_changed` |

Which tenant holds a name is kept in [`platform.verified_domain`](#platformverified_domain), outside row-level security, written only by a trigger of [`tenant.domain`](#tenantdomain). Its primary key is the name, so two tenants that verify one name at the same moment cannot both commit: the second is refused with `tenant.domain_taken`. Releasing a domain, losing its verification, or the purge of its tenant removes the row, and the name can be held by another tenant.

### The resolver

Every lookup goes through the port `DomainResolver`. Its adapter is a stub resolver that asks the servers the operator names in `HODOR_DNS_RESOLVERS`, as addresses with an optional port separated by commas, or, when it is unset, the servers of the host's own configuration. It asks for the fully qualified name, so no search domain is added; reads no hosts file; keeps no cache; asks over UDP and falls back to TCP when an answer is truncated; and gives up after 10 seconds. No request, tenant or administrator names a server. Hodor does not validate DNSSEC: an operator who wants the answers authenticated names a validating resolver on a path they trust. The server, the worker and `hodor-cli` each read `HODOR_DNS_RESOLVERS`.

### Checking again

The worker leases the domains that are `verified` or `failing` and whose check is due, across tenants, through the platform connection, eight at once per worker and for 30 seconds each, as it leases the bundles of trust domains. It looks each record up outside any transaction, then records the check in the domain's tenant if the domain is still as it was leased: one released or checked by an administrator meanwhile is skipped. Domains of a deleted tenant are not checked. Each check is counted by `hodor.tenant.domain_check.checks`, by outcome, `lookup_failed` included, and each pass by `hodor.tenant.domain_check.passes`. When the lookups of more than one tenant fail in one pass, the domains the worker leased together, the worker logs it once, as a failure of the resolver, with how many domains and tenants; a failed lookup of a single tenant is logged with its record's name; the pause when no domain is due is `HODOR_DOMAIN_CHECK_POLL_INTERVAL_MS`, a minute unless told otherwise.

## A tenant's host

A tenant's **host** is one of its [verified domains](#verified-domains), such as `login.example.com`, on which Hodor answers every address of the tenant without the path prefix, under an issuer of its own, `https://login.example.com`. The installation's address goes on answering the tenant at `/t/{slug}`, under the issuer it had. Why it is made this way is [Decision 0131](../../decisions/0131-a-tenants-own-host.md); how an administrator does it is [serve a tenant on its own host](../../guide/tenants/serve-a-tenant-on-its-own-host.md); the operations are in [the administration interface](../../api/admin-api.md#the-host).

![How a tenant is answered on its own host: Acme's administrator makes a verified domain the host at hodor-server and points it at the installation at Acme's DNS provider; the person's browser reaches the web server in the operator's network, which asks Hodor's operations listener whether the name is a host, obtains a certificate from a certificate authority on the internet, and passes the request to hodor-server, which finds the tenant among the hosts and domains](../../images/diagrams/tenant-host.svg)

1. Acme's administrator makes `login.example.com`, a domain Acme verified, its host.
2. The administrator points `login.example.com` at the name the operator gives, `HODOR_TENANT_HOST_TARGET`, with a `CNAME` record at Acme's DNS provider.
3. A person's browser opens `https://login.example.com/account/sign-in`, which reaches the operator's web server.
4. The web server has no certificate for the name yet, so it asks Hodor's operations listener whether `login.example.com` is a tenant's host.
5. Told that it is, the web server obtains a certificate for it from a certificate authority, once, and ends TLS with it.
6. The web server passes the request to `hodor-server`, with the host it received.
7. `hodor-server` finds the tenant of the host in `platform.tenant_host`, checks that the tenant still holds the domain, and answers as Acme, with the issuer `https://login.example.com`.

| Field | Meaning |
|---|---|
| Identifier | Names the host in the audit log |
| Name | The domain's name, exactly: a verified domain covers its own name alone |
| Domain | The [domain](#verified-domains) it is made on |
| Issuer | `https://{name}`, followed by `:{HODOR_TENANT_HOST_PORT}` when that port is not 443 |
| Made by, made at | Who made it, as an audit record writes an actor, and when |

### Making a host

| Rule | Code when refused |
|---|---|
| The installation offers hosts: `HODOR_TENANT_HOST_TARGET` is set | `tenant.hosts_not_offered` |
| The domain is the tenant's | `tenant.domain_not_found` |
| The domain is `verified` when the host is made; a `failing` domain keeps a host it has, and cannot be given one | `tenant.host_domain_not_verified` |
| The tenant is not the system tenant | `tenant.system_tenant_protected` |
| The name is not the host of `HODOR_PUBLIC_URL`, nor of `HODOR_MTLS_PUBLIC_URL`, nor `HODOR_TENANT_HOST_TARGET` | `tenant.host_reserved` |
| A host to remove, when removing | `tenant.host_not_found` |
| The host changed while it was being made or removed | `tenant.host_changed` |

A tenant has **one host at most**. Making a host when the tenant has one replaces it: the old name stops being answered at once, and `tenant.host_set` names both. A host is made with `PUT /host` or `hodor-cli tenant host`, and removed with `DELETE /host` or `hodor-cli tenant host --remove`, which records `tenant.host_removed` with the reason `removed`.

**A host lives only on a domain that is held.** Releasing the domain removes the host first, in the same unit of work, with the reason `domain_released`; the domain losing its verification after its grace removes it in the unit of work that records the loss, with the reason `domain_lost`, by the worker. A `failing` domain keeps its host, as it keeps its routing. The database holds the rule as well: [`tenant.host`](#tenanthost) refuses a host whose domain is not `verified` or `failing`, and a domain cannot become `unverified` or be removed while a host is on it, so neither use case can forget the host.

### How a request finds its tenant

The **host of a request** is the authority of its target in HTTP/2, or its `Host` header in HTTP/1.1, lowercased, its port and one final dot removed. Hodor reads no other header for it: not `X-Forwarded-Host`, not `Forwarded`. The web server in front passes the host it received unchanged.

| The host is | The request is answered |
|---|---|
| A tenant's host, while `HODOR_TENANT_HOST_TARGET` is set and the tenant still holds the domain in `platform.verified_domain` | As that tenant, every address without the prefix: `/oauth2/…`, `/.well-known/…`, `/account/…`, `/interaction/…`, `/branding/…`, `/console`, `/api/v1/…`, `/scim/v2/…`. The files of the pages and of the console are answered too, as they are the same for every tenant. A path that starts with `/t/` is `404` `route.not_found`, whatever slug it names. Nothing else of the installation is answered there |
| Anything else: the host of `HODOR_PUBLIC_URL` or `HODOR_MTLS_PUBLIC_URL`, a name of the cluster, an address by number, or none | As the installation's address, as before: a tenant is resolved from `/t/{slug}`, a tenant with a host included |

At both, the tenant's status decides as in [the lifecycle](#lifecycle): a suspended tenant is `403` `tenant.suspended`, an unknown one `404` `tenant.not_found`. Finding the tenant of a host is one indexed read of `platform.tenant_host` and `platform.verified_domain` together, and is not cached.

The resolution leaves, beside the `TenantContext`, the **address of the request**: the tenant's host or the installation's, its issuer, the base of its paths (`/t/{slug}` or nothing), the names and path of its cookies and its WebAuthn relying party. Every handler that writes an issuer, an address or a cookie reads it there, never `HODOR_PUBLIC_URL` and the slug.

### Two issuers

| | The installation's address | The tenant's host |
|---|---|---|
| Addresses of the tenant | `{HODOR_PUBLIC_URL}/t/{slug}/…` | `https://{host}/…` |
| Issuer | `{HODOR_PUBLIC_URL}/t/{slug}` | `https://{host}` |
| Other tenants | At `/t/{their slug}` | Never |
| Cookies | `__Secure-hodor_…`, `Path=/t/{slug}` | `__Host-hodor_…`, `Path=/`, without `Domain` |
| WebAuthn relying party | The installation's host, the same for every tenant | The host, the tenant's alone |
| Aliases for mutual TLS in discovery | Under `HODOR_MTLS_PUBLIC_URL`, when it is set | None |
| Keys, clients, people, consents and settings | The tenant's | The same |

- **The issuer of a request is the issuer of the address it reached**, and so is every `iss` Hodor writes for it: in tokens, in redirects, in signed answers and logout tokens. Every `aud` Hodor checks, of a client assertion or a request object, must hold that issuer, and a DPoP proof's `htu` must be the address the request reached ([the OAuth context](oauth.md#authorization-endpoint)).
- **What a client or a browser carries is good only at the address it was made at.** The sign-in in progress, the session, the pending and pushed authorization requests, the authorization code, the family of refresh tokens, the device request, the backchannel authentication request and its notification, the back-channel logout delivery, the pending authorization of an identity provider, and the WebAuthn credential and its pending registration each record their host, or none for the installation's address (migration 0193). At the other address each is unknown, and answered as an unknown one is.
- **An access token is taken only with the issuer of the address**, by UserInfo, introspection, which answers `{"active": false}` for the other's, the Authorization API, the SCIM server and the signing of intermediates.
- **Not bound to an address**: clients, their secrets and keys, a person's consent to a client, the published key set, registration access tokens, initial access tokens and API keys.
- **Sessions.** A person signed in at one address is not signed in at the other. Their list of sessions shows both kinds, each with the address it is at.
- **Passkeys.** On the host, the relying party is the host, named with the tenant's display name, and a person's credentials made at the installation's address are not offered there; they register them again on the host ([the relying party](credential.md#the-relying-party)).
- **Pages, messages and identity providers.** The pages and the console find their base in their own address ([the hosted pages](../hosted-pages.md#how-the-pages-are-served)). A link in a message names the address of the request that asked for it, and a message no browser asked for links to the host when there is one. An identity provider is sent the addresses of the sign-in's own address, and the pending authorization records which ([federation](federation.md#a-providers-addresses-on-a-tenants-host)).

### Certificates

Hodor never ends TLS for a host and never obtains a certificate: the operator's web server does, as it does for `HODOR_PUBLIC_URL` ([Decision 0131](../../decisions/0131-a-tenants-own-host.md#certificates-the-operators-web-server-holds-them)). Hodor tells it which names are hosts, in two ways:

- **On the operations listener**, `GET /tenant-hosts?domain=<name>` answers `200` with an empty body when the name is the host of an active tenant that holds its domain, and `404` otherwise. A web server that obtains certificates on demand asks it before it asks an authority, so that it never obtains one for a name that is not a host: Caddy's `on_demand_tls` with `ask`.
- **`hodor-cli tenant hosts`** prints every host of the installation, for an operator who writes them into the web server's configuration or into the Helm chart's `tenantHosts.names`.

How to set each web server is in [installing with Docker](../../operations/install-with-docker.md#tenants-own-hosts) and [installing on Kubernetes](../../operations/install-on-kubernetes.md#tenants-own-hosts).

### Settings of the installation

| Setting | Default | Meaning |
|---|---|---|
| `HODOR_TENANT_HOST_TARGET` | Unset | The name the operator's web server answers tenants' hosts at, which a tenant points its host at with a `CNAME` record; the administration interface shows it. Unset: no host can be made and no request is resolved by its host. Read by the server |
| `HODOR_TENANT_HOST_PORT` | `443` | The port the web server answers hosts at. Any other port is written in the host's issuer and relying party's origin, as for a development stack. Read by the server and the worker, which writes the issuer of logout tokens and notifications |

## The security posture

The [security posture](../../api/admin-api.md#the-security-posture) is computed by the administration interface from what every context holds, each time it is asked ([Decision 0116](../../decisions/0116-the-security-posture-completed.md)). This context keeps what the posture cannot compute: the rules of its checks and its score, the acceptances of its findings, and the score of each day.

### Checks and the score

The sixteen checks are a fixed list of the context, `PostureCheck`, each with its name and its severity, in the order the posture lists them. The score is a rule of the context: given the checks that fail, 100 less 20 for each of severity high, 10 for each of medium and 5 for each of low, never below 0. A check fails when it has at least one finding that is not accepted.

### Acceptances

An **acceptance** names a finding by its check and its object's identifier, and accepts its risk for a time.

| Field | Meaning |
|---|---|
| Identifier | Names the acceptance in the interface and the audit log; a new one each time a finding is accepted |
| Check | One of the checks |
| Object | The identifier of the finding's object, 1 to 200 characters, as the finding writes it |
| Reason | 1 to 500 characters once trimmed |
| Accepted by, accepted at | Who accepted it, and when |
| Expires at | 1 to 90 days after it was accepted |

| Rule | Code when refused |
|---|---|
| A reason of 1 to 500 characters, a known check, an object of 1 to 200 characters, and 1 to 90 days | `tenant.posture_acceptance_invalid` |
| One acceptance per finding: accepting it again replaces it | — |
| At most 500 a tenant, those that ended included. Giving one first removes those that ended 90 days or more before | `tenant.posture_acceptances_too_many` |
| Withdrawing removes it | `tenant.posture_acceptance_not_found` for one the tenant does not have |

An acceptance is in force until its time has passed; nothing runs when it ends. The interface checks that the finding is in the posture before it asks this context to accept it.

### The score of each day

Every computation of the posture keeps the day's score, as the row of its UTC day, replacing the row already there: the score, the findings not accepted by severity, the accepted ones, and the checks that failed. Writing it removes the tenant's rows older than 30 days. The trend is the rows of the 30 days before today.

`hodor-server` computes, once an hour, the posture of every active tenant whose posture was not computed in the last hour, so that the trend has a row for each day and [a posture that gets worse](#the-posture-getting-worse) is noticed within the hour. Several servers may do so at once; the last to write keeps the row.

### The posture getting worse

Keeping a day's score compares it with the latest score kept before: the day's own row when there is one, or the most recent day before ([Decision 0121](../../decisions/0121-alerts-and-audit-streams.md)).

- **When a check fails that did not fail in the latest score kept, the context records `tenant.posture_worsened`**, in the same transaction as the row, with the day, the score and the previous one, the previous row's day, and the checks that now fail and did not. The [alert](webhooks.md#alerts) `posture_worsened` is raised from it.
- **A tenant's first score ever records nothing**: there is nothing it got worse than.
- **Comparing and keeping take a lock of the tenant's posture**, an advisory lock of the transaction, so two servers that compute at once record the event once: the second compares with what the first kept.
- **A check that stops failing and fails again records the event again**, whether it was fixed or accepted: an acceptance that ends is a check failing again. A score lower without a new failing check cannot happen, since the score follows from the failing checks.

## Events

| Event type | When |
|---|---|
| `tenant.created` | A tenant is created |
| `tenant.activated` | Provisioning finished |
| `tenant.suspended` | Suspended; carries the reason |
| `tenant.reactivated` | Returned to Active |
| `tenant.deletion_scheduled` | Deletion scheduled; carries the deletion date. Its actor is the platform administrator who asked, by their identifier in the system tenant, or the system for `hodor-cli` |
| `tenant.deletion_cancelled` | Deletion cancelled |
| `tenant.deleted` | Marked Deleted by the purge. Recorded in the **system tenant's** audit log, not the tenant's own: carries the tenant's identifier and slug, and who asked for the deletion |
| `tenant.purged` | The purge finished. Recorded in the system tenant's audit log, with the tenant's identifier and slug, the rows removed, and the SHA-256 of the signed report |
| `tenant.settings_changed` | Settings replaced |
| `tenant.branding_changed` | The [brand](#the-brand) was replaced; carries the name, the default language, the messages on the sign-in page and the theme |
| `tenant.logo_changed` | A [logo](#logos) was set; carries `organization_id`, `null` for the tenant's own, and the logo's `sha256`, `width` and `height` |
| `tenant.logo_removed` | A logo was removed; carries `organization_id` and the logo's `sha256`. Removing an organization removes its logo without this event: the organization's removal is recorded |
| `tenant.support_grant_requested` | A platform administrator asked for a [support grant](#support-grants); carries the grant, who asked with their address, the reason, the scope and the minutes. Its actor is the platform administrator, by their identifier in the system tenant |
| `tenant.support_grant_approved` | The tenant approved it; carries the grant and when it expires |
| `tenant.support_grant_denied` | The tenant denied it; carries the grant |
| `tenant.support_grant_ended` | It was ended; carries the grant and by whom, `tenant` or `platform` |
| `tenant.support_grant_used` | A read through it was admitted; carries the grant, the operation as the interface writes it and the path read. Its actor is the platform administrator |
| `tenant.posture_finding_accepted` | A finding of the [security posture](#the-security-posture) was accepted as a known risk; carries the acceptance, the check, the object, the reason and when it ends |
| `tenant.posture_acceptance_withdrawn` | An acceptance was withdrawn; carries the acceptance, the check and the object |
| `tenant.posture_worsened` | A check of the posture failed that did not in the latest score kept ([the posture getting worse](#the-posture-getting-worse)); carries `day`, `score`, `previous_day`, `previous_score` and `newly_failing`, the names of the checks. Its actor is the system |
| `tenant.domain_claimed` | A [domain](#verified-domains) was claimed; carries the domain and its name, never its token |
| `tenant.domain_verified` | An unverified domain was proved; carries the domain and its name |
| `tenant.domain_check_failed` | A check of a verified domain did not find its record, the first of a run; carries the domain, its name and the outcome. Its actor is the system when the worker checked |
| `tenant.domain_check_recovered` | A check of a failing domain found its record again; carries the domain, its name and since when it failed |
| `tenant.domain_verification_lost` | A failing domain's grace ended and it became unverified; carries the domain, its name, the outcome and since when it failed |
| `tenant.domain_released` | A domain was released; carries the domain, its name and the state it was in |
| `tenant.host_set` | A [host](#a-tenants-host) was made; carries the host, its name, its domain, its issuer and the name of the host it replaced, or `null` |
| `tenant.host_removed` | A host was removed; carries the host, its name and the reason: `removed`, `domain_released` or `domain_lost`. Its actor is the system when the domain was lost |
| `tenant.request_limit_reached` | A bound of a [limited endpoint](#limits-on-requests) refused a request for the first time in its window. Carries the endpoint, the bound, its count a minute, when the window started, and, for a bound per client, the client's identifier as the request named it; never the address. Recorded once a window at most for each counter, by the request that takes the count one past the bound, with the actor anonymous |

## Operations

| Use case | What it does |
|---|---|
| Create tenant | Validates the slug and name, creates the tenant in Provisioning with default settings, activates it, and stores it with its events. The reserved `system` slug is accepted only when the caller asks for the system tenant |
| Get tenant | Returns the tenant of the current context |
| Suspend, reactivate | Apply the transition and store the event |
| Schedule and cancel deletion | Apply the transition, keep who asked, and store the event. Refused for the system tenant |
| Purge a tenant (`TenantPurgeService`) | Run by the worker for every tenant past its deletion date, and for every deleted tenant whose purge is not finished: [deletion and the purge](#deletion-and-the-purge) |
| Read a purge's report | Returns the record of a tenant's purge, with its signed report, to the system tenant |
| Ask for a support grant, list and read the grants asked of a tenant, withdraw one (`SupportGrantService`) | From the system tenant only, for a tenant found by its slug: [support grants](#support-grants) |
| List, read, approve, deny and end the tenant's support grants | In the tenant's own unit of work; listing gives the 100 asked most recently, newest first |
| Admit a read through a support grant | Checks that the grant is in force, asked by the person reading, and holds the permission, and records the read; also finds the system tenant in the directory, where the interface checks the person's token |
| Accept a finding, withdraw an acceptance, list the acceptances (`PostureService`) | In the tenant's unit of work: [acceptances](#acceptances); listing gives those in force and those that ended in the last 90 days, newest first |
| Keep the day's score, read the trend, find the tenants whose posture is due | [The score of each day](#the-score-of-each-day); keeping it records [the posture getting worse](#the-posture-getting-worse); finding the tenants reads every active tenant of the directory, and gives those with no score computed in the last hour |
| Claim, list, read, verify and release the tenant's domains (`DomainService`) | In the tenant's unit of work: [verified domains](#verified-domains); claiming and verifying first ask `DomainHolders` whether another tenant holds the name; verifying looks the record up through `DomainResolver` before the unit of work begins; listing gives every domain, ordered by name |
| Check the domains that are due (`DomainChecker`) | Run by the worker: [checking again](#checking-again). A domain lost with a host on it loses the host in the same unit of work |
| Read, make and remove the tenant's host (`HostService`) | In the tenant's unit of work: [a tenant's host](#a-tenants-host). Releasing a domain with a host on it removes the host first |
| Find the tenant of a host, say whether a name is a host, list every host (`HostDirectory`) | Across tenants: reads `platform.tenant_host` with `platform.verified_domain` and the directory. Used to resolve requests, by the operations listener, and by `hodor-cli tenant hosts` |
| Change settings | Validates and replaces the settings |
| Read and replace the brand, set and remove a logo, read a logo by its name, describe the tenant to the pages, write the theme's style sheet (`BrandingService`) | In the tenant's unit of work: [the brand](#the-brand). Replacing checks every rule and the theme's contrast before anything is stored; setting a logo decodes and writes it again before the unit of work begins |
| Find by slug | Returns the identifier and status for a slug; used to resolve requests |
| List tenants | Returns slug, identifier and status of every tenant; used by the command-line tool |
| Guard a request of the administration interface (`InterfaceGuards`) | Claims an [idempotency key](#idempotency-keys), keeps its answer sealed or gives it back; takes and gives back the [lock of a resource](#locks-of-a-resource); computes the tag of a read |
| Admit a request (`RequestLimits`) | Counts a request of a [limited endpoint](#limits-on-requests) against the bounds in force, narrowest first, and records `tenant.request_limit_reached` when it is the first refused in its window. Answers whether it is admitted, each bound counted with what is left, and when the window ends |

### Ports

| Port | Purpose | Scope |
|---|---|---|
| `TenantRepository` | Store and load the tenant aggregate, with optimistic locking on its version | One tenant: takes a unit of work |
| `TenantDirectory` | Find a tenant by slug; list tenants | Across tenants |
| `RequestLimiter` | Add one to a counter of a window and answer its count: the one limiter port, in PostgreSQL for the server and in memory for tests | One tenant: takes a unit of work |
| `IdempotencyStore` | Claim a key for a fingerprint, keep its sealed answer, give it back | One tenant: takes a unit of work |
| `ResourceLocks` | Take a lock of a resource for a holder until a moment, and give it back | One tenant: takes a unit of work |
| `TenantPurgeStore` | Find the tenants due for a purge, list the tenant tables in purge order, read the end of a tenant's audit chain and its keys held elsewhere, remove a tenant's rows from one table, and store the purge's record | The record and the removal: the system tenant's unit of work. Finding and reading: across tenants, through the platform connection |
| `SupportGrantStore` | Store, read and list a tenant's support grants, with optimistic locking on a grant's version | One tenant: takes a unit of work |
| `PostureStore` | Store, find, remove and list a tenant's acceptances; lock the tenant's posture, read its latest day, keep the day's score and read the days since a date | One tenant: takes a unit of work |
| `DomainStore` | Store, read, list, count and remove a tenant's domains, with optimistic locking on a domain's version; take a domain for a check, skipping one another worker holds | One tenant: takes a unit of work |
| `DomainHolders` | Say which tenant holds a name, if any | Across tenants: reads `platform.verified_domain` |
| `DueDomainChecks` | Find the domains whose check is due, of tenants not deleted | Across tenants, through the platform connection |
| `DomainResolver` | Look up the `TXT` records of a name, and say whether the name has none or the lookup failed | Not bound to a tenant; filled by the DNS adapter |
| `HostStore` | Store, read and remove the tenant's host, with optimistic locking on its version | One tenant: takes a unit of work |
| `HostDirectory` | Find the tenant and status of a host whose domain is held; list every such host with its tenant's slug | Across tenants: reads `platform.tenant_host`, `platform.verified_domain` and `platform.tenant_directory` |
| `LogoStore` | Store, replace, read, find by name and remove the logo of the tenant or of one of its organizations | One tenant: takes a unit of work |
| `ReportSigner` | Sign a report with the system tenant's ES256 key, made on demand, and give the public key of a version to check one. Filled by the keys context | The system tenant |

## Storage

### `tenant.tenant`

One row per tenant, under the same row-level security as every tenant table. Its `tenant_id` equals its own `id`, so a tenant can read and change only its own row.

| Column | Type | Notes |
|---|---|---|
| `tenant_id` | `uuid` | Primary key together with `id`; equal to `id` |
| `id` | `uuid` | |
| `slug` | `text` | Unique |
| `display_name` | `text` | |
| `status` | `text` | `provisioning`, `active`, `suspended`, `pending_deletion`, `deleted` |
| `status_reason` | `text` | Why the tenant was last suspended |
| `settings` | `jsonb` | Validated by the typed settings before it is written; holds the default language, the messages on the sign-in page and the theme of [the brand](#the-brand) |
| `deletion_scheduled_for` | `timestamptz` | Set only while deletion is pending |
| `created_at`, `updated_at` | `timestamptz` | |
| `deletion_requested_by` | `jsonb` | Who scheduled the deletion, as an audit record writes an actor; set exactly while deletion is pending or the tenant is deleted (migration 0151) |
| `version` | `integer` | Incremented on every update; an update with a stale version is rejected |

### `tenant.request_counter`

The counters of [limits on requests](#limits-on-requests): one row per tenant, limited endpoint, bound, key and window, under row-level security (migration 0148).

| Column | Type | Notes |
|---|---|---|
| `tenant_id` | `uuid` | |
| `endpoint` | `text` | The limited endpoint, one of the thirteen names; `device_authorization` and `device_verification` by migration 0187, `text_message` by migration 0199 |
| `bound` | `text` | `address`, `client` or `tenant` |
| `key` | `bytea` | The SHA-256 of the client's identifier or of the address, 32 bytes; empty for the bound per tenant |
| `window_start` | `timestamptz` | The start of the minute counted |
| `window_end` | `timestamptz` | One minute later |
| `count` | `integer` | The requests counted, at least 1 |

The primary key is the tenant, the endpoint, the bound, the key and the start of the window. A count is made or incremented by one `INSERT … ON CONFLICT DO UPDATE … RETURNING`, so two servers counting the same request at the same moment never lose one. The worker removes a row once its window has ended, the cleanup kind `request_counters` ([cleanup](../../operations/deployment.md#cleanup)).

### `tenant.idempotency_key`

The [idempotency keys](#idempotency-keys) of the administration interface, under row-level security (migration 0150).

| Column | Type | Notes |
|---|---|---|
| `tenant_id` | `uuid` | |
| `id` | `uuid` | Primary key together with `tenant_id` |
| `caller_id` | `uuid` | The user who sent the first request |
| `key` | `text` | The key, 1 to 255 visible ASCII characters. Unique with the tenant and the caller |
| `fingerprint` | `bytea` | The SHA-256 of the method, the path and the body, 32 bytes |
| `status` | `integer` | The kept answer's status, from 200 to 299; empty until answered |
| `sealed_answer` | `bytea` | The kept answer, `Location` and body, sealed; empty until answered, or when it could not be sealed |
| `claimed_until` | `timestamptz` | Until when the first request holds the key, 60 seconds after it claimed it |
| `answered_at` | `timestamptz` | When the answer was kept; empty until then |
| `expires_at` | `timestamptz` | 24 hours after the first request |

A key is claimed by one `INSERT … ON CONFLICT DO UPDATE … WHERE` that takes it over only when its day or its claim without an answer has passed, so that of two servers claiming one key at the same moment, one gets it. The worker removes a key past its day, the cleanup kind `idempotency_keys`.

### `tenant.resource_lock`

The [locks of resources](#locks-of-a-resource), under row-level security (migration 0150).

| Column | Type | Notes |
|---|---|---|
| `tenant_id` | `uuid` | |
| `resource` | `text` | The path of the resource's read. Primary key together with `tenant_id` |
| `holder` | `uuid` | The request holding it |
| `expires_at` | `timestamptz` | 30 seconds after it was taken |

A lock is taken by one `INSERT … ON CONFLICT DO UPDATE … WHERE expires_at <= now`, and given back by deleting the row of its holder. The worker removes a lock past its 30 seconds, the cleanup kind `resource_locks`.
### `tenant.purge`

The record of each purge, one row per purged tenant, kept by the system tenant: its `tenant_id` is the system tenant's, never the purged tenant's, so the purge never removes it (migration 0151).

| Column | Type | Notes |
|---|---|---|
| `tenant_id` | `uuid` | The system tenant |
| `id` | `uuid` | The purged tenant; primary key with `tenant_id` |
| `slug` | `text` | The purged tenant's slug |
| `deletion_requested_by` | `jsonb` | Who scheduled the deletion |
| `deleted_at` | `timestamptz` | When the tenant was marked Deleted |
| `started_at`, `finished_at` | `timestamptz` | `finished_at` is null while the purge runs |
| `removed` | `jsonb` | The rows removed so far, an object of table names and counts |
| `audit_sequence`, `audit_hash` | `bigint`, `bytea` | The end of the tenant's audit chain when the purge began; both null when it had no record |
| `keys_held_elsewhere` | `text[]` | The names of the tenant's keys in OpenBao |
| `report` | `text` | The signed report, a JSON Web Signature in compact form; set exactly when finished |
| `version` | `integer` | |

A tenant table under row-level security. The application role may insert, read and update its rows, never delete them.

### `tenant.support_grant`

The [support grants](#support-grants) asked of the tenant, one row each, kept by the tenant they reach (migration 0164).

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key. The tenant the grant reaches |
| `requested_by` | `uuid` | The platform administrator's identifier in the system tenant; not a reference, since that user is another tenant's |
| `requester` | `text` | Their primary address when they asked, at most 320 characters, or empty |
| `reason` | `text` | 1 to 1000 characters |
| `scope` | `text[]` | 1 to 20 permission names |
| `minutes` | `integer` | 15 to 480 |
| `requested_at` | `timestamptz` | |
| `status` | `text` | `requested`, `approved`, `denied` or `ended` |
| `answered_by`, `answered_at` | `jsonb`, `timestamptz` | Set together, once answered |
| `expires_at` | `timestamptz` | When a request expires, then when the approved grant ends |
| `ended_by`, `ended_at` | `jsonb`, `timestamptz` | Set together exactly when `status` is `ended` |
| `version` | `integer` | |

A tenant table under row-level security; its newest grants are found by an index on `tenant_id` and `requested_at`.

### `tenant.posture_acceptance`

The [acceptances](#acceptances) of the tenant's findings, one row each (migration 0165).

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `check_name` | `text` | One of the checks |
| `object_id` | `text` | 1 to 200 characters. Unique with `tenant_id` and `check_name`: one acceptance per finding |
| `reason` | `text` | 1 to 500 characters |
| `accepted_by` | `jsonb` | An actor, as an audit record writes it |
| `accepted_at`, `expires_at` | `timestamptz` | `expires_at` after `accepted_at` by at most 90 days |

### `tenant.posture_score`

The score of each day (migration 0166).

| Column | Type | Notes |
|---|---|---|
| `tenant_id` | `uuid` | Primary key with `day` |
| `day` | `date` | The UTC day |
| `score` | `smallint` | 0 to 100 |
| `high`, `medium`, `low`, `accepted` | `integer` | The findings not accepted by severity, and the accepted ones |
| `failing` | `text[]` | The checks that failed |
| `computed_at` | `timestamptz` | The computation the row keeps |

Both are tenant tables under row-level security.

### `tenant.domain`

The tenant's [domains](#verified-domains), one row each, under row-level security (migration 0177).

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `name` | `text` | The domain, at most 253 characters, lowercased. Unique with `tenant_id` |
| `token` | `text` | 43 characters of base64url |
| `status` | `text` | `unverified`, `verified` or `failing` |
| `claimed_by` | `jsonb` | An actor, as an audit record writes it |
| `claimed_at` | `timestamptz` | |
| `verified_at` | `timestamptz` | Set once the domain was first proved |
| `checked_at`, `check_outcome` | `timestamptz`, `text` | Set together after the first check; the outcome is `found`, `record_missing`, `record_mismatch` or `lookup_failed` |
| `failing_since` | `timestamptz` | Set exactly when the domain is `failing`, or was lost |
| `lookup_failing_since` | `timestamptz` | Set exactly when the domain is `verified` or `failing` and its last check is `lookup_failed` |
| `lost_at` | `timestamptz` | Set only while the domain is `unverified` after a loss |
| `next_check_at` | `timestamptz` | Set exactly when the domain is `verified` or `failing` |
| `leased_until` | `timestamptz` | Until when a worker holds it for a check |
| `version` | `integer` | |

The worker finds the domains due by a partial index on `next_check_at` of the rows that have one. A trigger keeps [`platform.verified_domain`](#platformverified_domain) in step after every insert, change of `status` and removal.

### `tenant.host`

The tenant's [host](#a-tenants-host), one row at most, under row-level security (migration 0192).

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key. `tenant_id` is unique: one host a tenant |
| `domain_id` | `uuid` | With `tenant_id`, a foreign key to `tenant.domain` that refuses to remove a domain a host is on |
| `name` | `text` | The domain's name, copied when the host is made |
| `made_by` | `jsonb` | An actor, as an audit record writes it |
| `made_at` | `timestamptz` | |
| `version` | `integer` | |

A trigger refuses a row whose domain is not `verified` or `failing`, and a trigger of `tenant.domain` refuses to make a domain `unverified` while a host is on it. A trigger keeps [`platform.tenant_host`](#platformtenant_host) in step after every insert, change and removal. The purge removes it before the domains.

### `tenant.logo`

The [logos](#logos) of the tenant and of its organizations, one row each, under row-level security (migration 0188).

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `organization_id` | `uuid` | The organization whose logo it is, or null for the tenant's own. With `tenant_id`, a foreign key to `identity.organization` that removes the logo with the organization. Unique with `tenant_id`, nulls not distinct: one logo for the tenant, one for each organization |
| `sha256` | `text` | 64 lowercase hexadecimal digits of the SHA-256 of `png`; indexed with `tenant_id` |
| `png` | `bytea` | The PNG Hodor wrote |
| `width`, `height` | `integer` | 1 to 1024 |
| `changed_by` | `jsonb` | An actor, as an audit record writes it |
| `changed_at` | `timestamptz` | |

### `platform.tenant_directory`

Resolving a request starts from a slug, before any tenant is known, so it cannot go through a table that row-level security hides. The directory is the answer: a small table that is deliberately **not** under row-level security and holds only what routing needs.

| Column | Type | Notes |
|---|---|---|
| `slug` | `text` | Primary key |
| `tenant_id` | `uuid` | Unique |
| `status` | `text` | Copied from the tenant |

- A trigger on `tenant.tenant` keeps the directory in step; nothing else writes to it. The application role can only read it.
- A deleted tenant's row stays after the purge, with the status `deleted`: it is the record that the tenant existed, and it keeps the slug from being given again.
- It holds no settings, names or any other tenant data.
- Because of it, `hodor-server` needs no cross-tenant database role: it reads the directory, then works inside the tenant it found.
- It is on the short list of tables the schema rules exempt from tenant isolation, with this page as the justification.

### `platform.verified_domain`

Which tenant holds each name that is verified, read before any tenant is known: to refuse a claim of a name another tenant holds; to say whether a tenant holds the domain of an address, for [routing](federation.md#which-rule-decides), read under that tenant's own identifier only; and to check that the tenant of a [host](#a-tenants-host) still holds its domain (migration 0178). Like the directory, it is deliberately **not** under row-level security and holds only what routing needs.

| Column | Type | Notes |
|---|---|---|
| `name` | `text` | Primary key: one tenant holds a name at a time |
| `tenant_id` | `uuid` | The tenant that holds it |
| `domain_id` | `uuid` | Its domain in `tenant.domain` |

- The trigger `platform.sync_verified_domain` of `tenant.domain`, which runs with the rights of the schema's owner, is its only writer: a row is added when a domain becomes `verified` and removed when it becomes `unverified` or is removed, by a release or by the purge of its tenant. A name another tenant holds makes the trigger refuse the change, as a violation of uniqueness that the adapter answers as `tenant.domain_taken`.
- The application role can only read it. It holds no token, setting or name of a person.
- It is on the short list of tables the schema rules exempt from tenant isolation, with this page as the justification.

### `platform.tenant_host`

Which tenant each [host](#a-tenants-host) belongs to, read before any tenant is known, to resolve a request by its host and to answer the operations listener's question (migration 0192). Like the directory, it is deliberately **not** under row-level security and holds only what routing needs.

| Column | Type | Notes |
|---|---|---|
| `name` | `text` | Primary key: one tenant answers on a name |
| `tenant_id` | `uuid` | Unique: one host a tenant |
| `host_id` | `uuid` | Its host in `tenant.host` |

- The trigger `platform.sync_tenant_host` of `tenant.host`, which runs with the rights of the schema's owner, is its only writer. The application role can only read it.
- A row counts only while `platform.verified_domain` has the same name for the same tenant: the read that resolves a request joins the two, so a host whose domain is no longer held is never answered, even if a row were left behind.
- It is on the short list of tables the schema rules exempt from tenant isolation, with this page as the justification.

## Command-line tool

| Command | What it does | Prints |
|---|---|---|
| `hodor-cli tenant create --slug <slug> --name <name> [--open-registration]` | Creates and activates a tenant | The new tenant's slug and identifier |
| `hodor-cli tenant create-system` | Creates the `system` tenant. Does nothing if it already exists, so it is safe to run on every deployment | Whether it was created or already existed |
| `hodor-cli tenant list` | Lists every tenant, ordered by slug | One line per tenant: slug, identifier, status |
| `hodor-cli tenant suspend --slug <slug> --reason <text>` | Suspends a tenant | The tenant's new status |
| `hodor-cli tenant reactivate --slug <slug>` | Reactivates a suspended tenant | The tenant's new status |
| `hodor-cli tenant delete --slug <slug> [--grace-days <1 to 3650>]` | Schedules the tenant's deletion, 30 days from now unless `--grace-days` says otherwise. Refuses the system tenant | `<slug> pending_deletion <deletion date>` |
| `hodor-cli tenant cancel-deletion --slug <slug>` | Cancels a scheduled deletion; the tenant becomes Suspended | `<slug> suspended` |
| `hodor-cli tenant purge-report --slug <slug>` | Reads the report of a deleted tenant's purge from the system tenant, and checks its signature with the key version it names | The report as JSON, then `signature verified with key <kid>`; exits with a non-zero status if the purge has not finished or the signature does not hold |
| `hodor-cli tenant support-grants --slug <slug>` | Lists the tenant's [support grants](#support-grants), newest first | One line per grant: `<id> <state> <address of who asked> <scope, separated by commas> expires <time or ->` |
| `hodor-cli tenant end-support-grant --slug <slug> --grant <id>` | Ends a grant that is waiting or in force, as Hodor itself, for the operator who must cut the platform's access at once | `<id> ended` |
| `hodor-cli tenant domains --slug <slug>` | Lists the tenant's [domains](#verified-domains), ordered by name | One line per domain: `<id> <name> <status> <outcome of the last check or -> <next check or ->` |
| `hodor-cli tenant claim-domain --slug <slug> --domain <name>` | Claims a domain | `<id> <name> unverified`, then the record to publish: `_hodor-challenge.<name> TXT hodor-domain-verification=<token>` |
| `hodor-cli tenant verify-domain --slug <slug> --domain <name>` | Looks the domain's record up now, through `HODOR_DNS_RESOLVERS`, and records the check | `<name> <status> <outcome>`; exits with a non-zero status unless the record was found |
| `hodor-cli tenant release-domain --slug <slug> --domain <name>` | Releases a domain, as Hodor itself, removing a host on it first | `<name> released` |
| `hodor-cli tenant host --slug <slug> [--domain <name> \| --remove]` | Makes the tenant's [host](#a-tenants-host) on one of its verified domains, removes it, or, with neither, prints it | `<slug> host <name> issuer <issuer>`, `<slug> host removed`, or `<slug> host none` |
| `hodor-cli tenant hosts` | Lists every host of the installation whose domain is held, ordered by name, for the operator's web server | One line per host: `<name> <slug> <status of the tenant>` |
| `hodor-cli tenant branding --slug <slug> [--name <name>] [--default-language <en\|pt-BR>] [--sign-in-message <language>=<text> …] [--no-sign-in-message] [--theme <file>] [--no-theme]` | Replaces the [brand](#the-brand) with what is given, keeping what is not; `--sign-in-message` replaces every message with those given, `--no-sign-in-message` removes them; `--theme` reads a JSON file shaped as the theme of `PUT /branding`, `--no-theme` goes back to Hodor's colors; with none of them, prints it | `<slug> branding name <name> default-language <language> sign-in-messages <languages, separated by commas, or none> theme <custom\|none> logo <sha256\|none>` |
| `hodor-cli tenant logo --slug <slug> [--organization <id>] (--png <file> \| --remove)` | Sets the tenant's logo, or an organization's, from a PNG file, or removes it | `<slug> logo <sha256> <width>x<height>`, or `<slug> logo removed` |
| `hodor-cli tenant second-factor --slug <slug> --policy <required\|not-required>` | Sets the [authentication policy](#authentication-policy) | The policy now in force |
| `hodor-cli tenant breached-passwords --slug <slug> [--reject <on\|off>] [--when-unreachable <allow\|refuse>]` | Sets the [password policy](#password-policy) on breached passwords; what is not given stays as it was | The policy now in force: `<slug> breached-passwords reject <on\|off> when-unreachable <allow\|refuse>` |
| `hodor-cli tenant password-policy --slug <slug> [--min-length <8 to 128>] [--max-length <length>] [--history-depth <0 to 24>]` | Sets the length and history of the [password policy](#password-policy); what is not given stays as it was | The policy now in force: `<slug> password-policy min-length <n> max-length <n> history-depth <n>` |
| `hodor-cli tenant session-policy --slug <slug> [--idle-seconds <seconds>] [--absolute-seconds <seconds>]` | Sets the [session policy](#session-policy); what is not given stays as it was | The policy now in force: `<slug> session-policy idle-seconds <n> absolute-seconds <n>` |
| `hodor-cli tenant administrator-sessions --slug <slug> [--idle-minutes <5 to 15>] [--phishing-resistant <on\|off>]` | Sets the [administrator session policy](#administrator-session-policy); what is not given stays as it was | The policy now in force: `<slug> administrator-sessions idle-minutes <n> phishing-resistant <on\|off>` |
| `hodor-cli tenant registration --slug <slug> [--policy <open\|closed>]` | Sets the [registration policy](#registration-policy); without `--policy`, prints it | The policy now in force: `<slug> registration <open\|closed>` |
| `hodor-cli tenant group-depth --slug <slug> --depth <1 to 10>` | Sets the [group policy](#group-policy) | The depth now allowed |
| `hodor-cli tenant email-sign-in --slug <slug> [--code <on\|off>] [--link <on\|off>]` | Sets the [email sign-in policy](#email-sign-in-policy); what is not given stays as it was | The policy now in force: `<slug> email-sign-in code <on\|off> link <on\|off>` |
| `hodor-cli tenant text-messages --slug <slug> [--phone-numbers <on\|off>] [--sign-in <on\|off>] [--second-factor <on\|off>] [--country <code> …] [--no-countries]` | Sets the [text message policy](#text-message-policy); `--country` replaces the countries with those given, `--no-countries` removes them; what is not given stays as it was. Issue-190 | The policy now in force: `<slug> text-messages phone-numbers <on\|off> sign-in <on\|off> second-factor <on\|off> countries <codes, separated by commas, or none>` |
| `hodor-cli tenant sign-in-risk --slug <slug> [--history-days <1 to 365>] [--trusted-devices <on\|off>] [--trusted-device-days <1 to 90>] [--notify-new-device <on\|off>] [--notify-impossible-travel <on\|off>]` | Sets the [sign-in risk policy](#sign-in-risk-policy); what is not given stays as it was. Issue-192 | The policy now in force: `<slug> sign-in-risk history-days <days> trusted-devices <on\|off> trusted-device-days <days> notify-new-device <on\|off> notify-impossible-travel <on\|off>` |
| `hodor-cli tenant scim-deprovisioning --slug <slug> --policy <deactivate\|delete>` | Sets the [SCIM deprovisioning policy](#scim-deprovisioning-policy) | The policy now in force |
| `hodor-cli tenant pushed-requests --slug <slug> [--seconds <10 to 600>] [--required <on\|off>]` | Sets the [pushed authorization request policy](#pushed-authorization-request-policy); what is not given stays as it was | The policy now in force: `<slug> pushed-requests seconds <seconds> required <on\|off>` |
| `hodor-cli tenant dpop --slug <slug> --nonces <on\|off>` | Sets the [DPoP policy](#dpop-policy) | The policy now in force: `<slug> dpop nonces <on\|off>` |
| `hodor-cli tenant session-management --slug <slug> --enabled <on\|off>` | Sets the [session management policy](#session-management-policy) | The policy now in force: `<slug> session-management enabled <on\|off>` |
| `hodor-cli tenant backchannel-authentication --slug <slug> [--enabled <on\|off>] [--seconds <10 to 600>] [--interval <5 to 60>] [--approval-assurance <single-factor\|multi-factor\|phishing-resistant>] [--email <on\|off>] [--device-service-assurance <none\|single-factor\|multi-factor\|phishing-resistant>]` | Sets the [backchannel authentication policy](#backchannel-authentication-policy); what is not given stays as it was | The policy now in force: `<slug> backchannel-authentication enabled <on\|off> seconds <seconds> interval <seconds> approval-assurance <requirement> email <on\|off> device-service-assurance <none\|requirement>` |
| `hodor-cli tenant request-limits --slug <slug> [--limit <endpoint>.<bound>=<count> …] [--clear]` | Replaces the tenant's bounds of the [request limit policy](#request-limit-policy) with those given; `--clear` removes them all; with neither, prints them | One line per bound the tenant set: `<slug> request-limits <endpoint>.<bound>=<count>`, or `<slug> request-limits none` |
| `hodor-cli tenant assurance-levels --slug <slug> [--level <name>=<requirement> …]` | Replaces the [assurance levels](#assurance-levels); without `--level`, prints them | One line per level: its name and its requirement |
| `hodor-cli tenant retention --slug <slug> [--audit-records <30 to 3650\|forever>] [--sessions <0 to 3650\|installation>] [--account-deletion-grace <0 to 30>]` | Sets the [retention policy](#retention-policy); what is not given stays as it was | The policy now in force: `<slug> retention audit-records <days\|forever> sessions <days\|installation> account-deletion-grace <days>` |

These commands connect with `HODOR_DATABASE_URL`, as a member of `hodor_app`. They need no cross-tenant role for the same reason the server does not. A command that fails prints the error's code and message and exits with a non-zero status.

The events these commands produce record the actor as the system, since no authenticated administrator exists yet at this stage.

## How the server resolves a tenant

For every request under `/t/{slug}` on the installation's address, `hodor-server` looks the slug up in the directory and answers according to the status table in [lifecycle](#lifecycle). The lookup is one indexed read of a three-column table and is not cached yet. A request on a tenant's host is resolved by its host instead, and never by its path ([how a request finds its tenant](#how-a-request-finds-its-tenant)).

## Not built yet

| Item | Planned in |
|---|---|
| More than one host a tenant, a tenant answered only on its host, and an address for mutual TLS of a host's own | Not scheduled ([Decision 0131](../../decisions/0131-a-tenants-own-host.md)) |
| Checking that a host's `CNAME` points at `HODOR_TENANT_HOST_TARGET` | Not scheduled: a name pointed elsewhere only fails to reach Hodor |
| Checking unverified claims without being asked | Not scheduled: an administrator asks once the record is published ([Decision 0123](../../decisions/0123-verified-domains.md)) |
| Validating DNSSEC in Hodor | Not planned: the operator names a validating resolver |
| Quotas | Phase 7 |
| A style sheet, a font or a template of a tenant's own on the pages | Not planned ([Decision 0129](../../decisions/0129-a-tenants-brand.md)); a tenant's messages are Issue-188 |
| More tokens of the theme than the accent | Not scheduled: each is one more pair to check ([Decision 0129](../../decisions/0129-a-tenants-brand.md)) |
| Cancelling a deletion and listing tenants through the administration interface, and the console's screens for them | Not scheduled: `hodor-cli` does both |
| Deleting a tenant's keys in OpenBao | Not planned: Hodor's policy refuses it on purpose; the report names them |
| Caching of the slug lookup in the server | When measurements call for it |
| Reading a tenant through a support grant from the console | Later: a platform administrator reads through the administration interface |
