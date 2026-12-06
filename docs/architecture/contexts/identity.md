# The identity context

The `identity` context owns users: who exists inside a tenant, how they are found, and whether they may act. It does not know how a user proves who they are; that belongs to the `credential` and `authentication` contexts.

This page specifies users and their login identifiers, built in Milestone 1, groups and organizations, built in Milestone 7, service accounts and agents, built in Milestone 8 (Issue-93), a person's standard claims, built in Milestone 13 (Issue-123), a tenant's custom attributes, built in Milestone 21 (Issue-165), a person's data exported and erased, built in Milestone 23 (Issue-177), and phone numbers as login identifiers, built in Milestone 26 (Issue-190). Invitations and linked external identities belong to this context too and are specified here when their turn comes.

## What a user is

| Field | Meaning |
|---|---|
| Identifier | A `UserId`, assigned at creation and never changed. It does not depend on the username, the email address or anything else that can change |
| Kind | `human`, `service_account` or `agent`. Programs and artificial intelligence agents are users in their own right and never share a person's credentials; see [service accounts and agents](#service-accounts-and-agents) |
| Status | Where the user is in their life; see [lifecycle](#lifecycle) |
| Display name | Optional, up to 200 characters |
| Locale | Optional language tag such as `en` or `pt-BR`, used for messages sent to the user |
| Login identifiers | The names the user can be found by; see [login identifiers](#login-identifiers) |
| Standard claims | Optional names, addresses, telephone number and postal address of a person, as OpenID Connect names them; see [standard claims](#standard-claims) |
| Custom attributes | The values of the attributes the tenant defines for its people, such as a department; see [custom attributes](#custom-attributes) |
| Deletion due | When a deletion the person asked for will be carried out, or none; see [deletion asked by the person](#deletion-asked-by-the-person) |

A user belongs to exactly one tenant. The same person in two tenants is two users.

## Lifecycle

![The lifecycle of a user: create makes it Pending, or Active when it is already confirmed; activate makes a Pending user Active; suspend makes it Suspended and reactivate makes it Active again; deactivate makes a Pending, Active or Suspended user Deactivated; restore makes a Deactivated user Active; mark deleted makes it Deleted, where its lifecycle ends](../../images/diagrams/identity-user-states.svg)

| Status | May sign in | Meaning |
|---|---|---|
| Pending | No | Created, but not confirmed yet: for example, registered and waiting for email verification |
| Active | Yes, if a person | Normal. A service account or an agent never signs in, whatever its status |
| Suspended | No | Blocked by an administrator or a security rule; carries a reason |
| Deactivated | No | Closed, by the user or an administrator; can be restored |
| Deleted | No | Personal data has been erased; only the identifier remains so that references stay valid. The last row goes when the tenant is [purged](tenant.md#deletion-and-the-purge) |

Rules:

- Every transition not drawn above is rejected.
- Suspending requires a reason.
- A user is created Pending unless the creator states that the user is already confirmed, as an administrator does when creating an account by hand.
- Marking a user Deleted removes their login identifiers and clears the display name, the locale, the standard claims, the custom attributes and a deletion that was due, and [erases what every other context keeps](#erasure) of the person, in the same unit of work. This is the erasure step of a data subject's deletion request.
- Each successful change produces one event (see [events](#events)).
- Marking a user Deleted also takes them out of every group.
- **Suspending a person ends what they hold.** In the same unit of work, every session of the person ends and every grant is revoked, with the refresh token families and access tokens issued from them, through the port `PersonAccess` ([removing and suspending](#removing-and-suspending-a-person)). Reactivating brings nothing back.
- **Only a person may sign in**: a user may sign in when they are of kind `human` and Active. Every part of a sign-in asks this one rule, the completion included, so a service account or an agent can never be given a session.

### Removing and suspending a person

An administrator manages a person's life through [the administration interface](../../api/admin-api.md#a-users-life) ([Decision 0111](../../decisions/0111-managing-people.md)):

| Operation | From | To | What else happens, in the same unit of work |
|---|---|---|---|
| Suspend, with a reason | Active | Suspended | Every session of the person ends and every grant is revoked, with the reason `user_suspended`; the trust of their [devices](session.md#trusted-devices) ends (Issue-192) |
| Reactivate | Suspended, or Deactivated | Active | Nothing comes back: what the suspension ended stays ended. A Deactivated person needs a login identifier left, or `identity.identifier_required` |
| Remove | Pending, Active, Suspended or Deactivated | Deleted, through Deactivated | The person is erased as marking Deleted says, taken out of every group and organization, and every session ends and every grant is revoked, with the reason `user_removed`. Removing a Deleted person changes nothing |

- **Only a person is removed this way.** A service account or an agent is deleted by [its own operation](#its-lifecycle), which also revokes its API keys; removing one here is refused with `identity.workload_removal_refused`.
- **Ending is asked of the other contexts.** The identity context depends on neither the session nor the OAuth context: it asks through `PersonAccess`, which the composition root implements with the object that ends a [deprovisioned](provisioning.md#deprovisioning) person's access and a workload's. Without it, as in a test that gives none, the transitions are made and nothing else ends.
- **A removed person's tokens stop working.** Their sessions are ended; their refresh tokens are refused at once; their access tokens are no longer in force for introspection and UserInfo, and the administration interface refuses the token of a person who may not sign in. An access token a resource server checks by its signature alone is good until it expires, at most its lifetime, as for every revocation ([what ends a family](oauth.md#what-ends-a-family)).
- Each transition records its event with the administrator as the actor, and the OAuth and session contexts record theirs.

## A person's data

A person may ask for everything Hodor keeps about them, and for their account to be deleted: the right of access and the right to erasure of the European Union's General Data Protection Regulation and of Brazil's General Personal Data Protection Law (Requirement-Identity-10, [Decision 0122](../../decisions/0122-a-persons-data-exported-and-erased.md)).

| What | By the person | By an administrator |
|---|---|---|
| Export | On [the account page `/account/data`](../hosted-pages.md#a-persons-data), after a sign-in of the last five minutes: [`GET /interaction/data`](../../api/interaction-api.md#the-persons-data) | On the person's request: [`GET /users/{user_id}/export`](../../api/admin-api.md#exporting-a-persons-data), with `users:export` |
| Deletion | Asked on the same page, after a sign-in of the last five minutes, and carried out after the tenant's grace period unless they sign in: [`POST /interaction/deletion`](../../api/interaction-api.md#the-persons-data) | At once, by [removing the person](#removing-and-suspending-a-person): `DELETE /users/{user_id}` |

### The export

An export is one JSON document, in the format `hodor.personal_data.v1`, made of each context's own reads in the tenant's unit of work. The person and an administrator get the same document.

| Member | What it holds | Read from |
|---|---|---|
| `export`, `tenant`, `exported_at` | The format, the tenant's slug and when the document was made | |
| `person` | The identifier, kind, status, when the person was created and last changed; the display name and locale; the [standard claims](#standard-claims); the [custom attributes](#custom-attributes), by name; the login identifiers, each with its kind, value, whether it is verified and primary, and when it was added; and `deletion_due_at` | This context |
| `groups`, `organizations` | The groups the person is directly in, and the organizations they are a member of with their units, each by identifier and name | This context |
| `factors` | Whether an authenticator application is in use, `null` when the installation offers none; each security key and passkey by its identifier, name, whether it is a passkey, when it was added and last used; how many recovery codes are left. Never a secret, a public key, a credential's identifier or a code | [The credential context](credential.md), through the authentication context |
| `sessions` | Every session the tenant still keeps, active or ended: when it started, was last used and ends or ended, why it ended, the address and the browser's description it started with, the methods and the assurance it reached, and the applications signed in with it. Never its token | [The session context](session.md), and the OAuth context for the applications |
| `devices` | Each [device](session.md#devices) the person is known on: its identifier, its host, the browser's description, when they first and last signed in on it, and until when they trust it. Never its secret. Issue-192 | [The session context](session.md#devices) |
| `known_networks` | Each network the person signed in from, the `/24` or `/64`, with its country, region and whole degrees, and when they first and last signed in from it ([what is kept](authentication.md#what-is-kept)). Issue-192 | The authentication context |
| `consents`, `consent_history` | The agreements that stand, with the application, the scopes and their times; and the latest 100 entries of their history | [The OAuth context](oauth.md#consent) |
| `linked_identities` | Each link to an identity provider, by its identifier, the provider's alias and name, when it was made and last used. Never the subject at the provider | [The federation context](federation.md#links) |
| `audit_records` | The records about the person, newest first, at most 10,000, and `more`, true when there are older ones | [The audit context](audit.md#records-about-a-person) |

**Nothing of another person.** The reads are of the person's own rows, by their identifier, in their tenant. The audit records, which can name others, are written by [the rule of the audit context](audit.md#records-about-a-person): another user who acted is written `another_user` without an identifier, their address left out, and a record whose details name another user keeps only its action, time and actor. To apply it, the export asks this context which of the identifiers the records name are users of the tenant.

**Recorded.** Every export is recorded as `identity.personal_data_exported`, with the person's identifier and who exported it as the actor, after the document is made: it appears in the next export, never in its own.

### Deletion asked by the person

| Step | What happens |
|---|---|
| Asking | The person, signed in within the last five minutes, types `delete` and asks. In one unit of work their `deletion_due_at` is set to now plus the tenant's [grace period](tenant.md#retention-policy), `identity.deletion_requested` is recorded with the moment, and every session ends and every grant is revoked through `PersonAccess`, with the reason `deletion_requested`. The message `account_deletion_requested` tells them by email when it is due and that signing in keeps the account |
| Waiting | The person is Active and may sign in. Nothing they held was kept: their applications ask them to sign in again |
| Signing in | Any sign-in the person completes clears `deletion_due_at` and records `identity.deletion_cancelled`, in the unit of work that records `authentication.succeeded` ([completing a sign-in](authentication.md#completing-a-sign-in)). Nothing that ended comes back |
| Carried out | Once the moment has passed, the worker's job `account_deletions` [removes the person](#removing-and-suspending-a-person), with Hodor itself as the actor, after reading again that the deletion is still due |

| Rule | Code when broken |
|---|---|
| Only a person asks, for themself, from a session of the last five minutes | `authentication.recent_sign_in_required` |
| The person is Active and has no deletion due already | `identity.invalid_transition` |
| The confirmation is the word `delete`, in any case, with spaces around it ignored | `identity.deletion_not_confirmed` |

A Suspended person cannot sign in, so cannot cancel; their deletion is carried out when it is due. A deletion that waits does not stop an administrator from removing the person sooner, nor from suspending or reactivating them.

### Erasure

Marking a person Deleted, by any of the ways a person is removed, asks the port `PersonalDataEraser` to erase what the other contexts keep of them, in the same unit of work, before this context erases its own part. The eraser removes the person's rows:

| Context | What is removed |
|---|---|
| [Credential](credential.md) | The password with its history; the authenticator application; every security key and passkey, and registrations not finished; recovery codes; access tokens of the administration interface |
| [Federation](federation.md) | Every link to an identity provider, with the subject; a link waiting for the provider's answer; a [pending link](federation.md#linking-at-a-sign-in) waiting for the person to prove their account; a sign-in at a SAML identity provider whose kept answer names one of the person's linked subjects at that provider, or one of their addresses |
| [Session](session.md) | Every session, active or ended, with its address and browser's description; the administrator session within it; what each [device](session.md#devices) is to the person, their trust included, and the devices only they were known on (Issue-192) |
| [Authentication](authentication.md) | Sign-ins in progress for the person; codes and links to sign in by email for the person or their addresses; the counts of failed attempts at their identifiers; links of registration, recovery and change of address for the person or their addresses; their [known networks](authentication.md#what-is-kept) (Issue-192) |
| [OAuth](oauth.md) | Consents; the history of consents, through the function `oauth.erase_consent_history`; backchannel authentication requests for the person; device requests the person answered; the [authorization details](oauth.md#what-the-person-is-asked) of their grants, and those their refresh token families' last moves asked for, set to null |
| [Notification](notification.md) | Messages to the person's addresses, waiting, sent, failed or expired |
| This context | Invitations to the person's addresses, and the mark of a [break-glass account](../admin-console.md#break-glass-accounts); then the person's identifiers, profile, claims, attributes and memberships, as marking Deleted says |
| [Provisioning](provisioning.md) | What SCIM set of the person: the external identifier, the enterprise attributes and the types of their addresses |
| [Authorization](authorization.md#the-record-of-decisions) | The record of decisions whose subject is the person |

**What is kept** names the person by identifier only, so that references stay valid and investigations can be made:

| Kept | Why |
|---|---|
| The person's row here: identifier, kind, status Deleted, when it was created and changed | Every other record refers to it. It goes with [the purge](tenant.md#deletion-and-the-purge) of the tenant |
| Grants, authorization codes and refresh token families, revoked, without their authorization details; deliveries of logout tokens | They hold hashes and identifiers; [the cleanup](../../operations/deployment.md#cleanup) removes them |
| Roles given to the identifier, and the ownership of workloads | They name the identifier only; a review shows that the owner or holder left |
| Who did an administrator's work: who wrote a policy, accepted a finding of the posture, claimed a domain, asked for a grant of support or for the tenant's deletion, or holds a lock for a few seconds | They name the identifier only, for a review |
| The [audit log](audit.md#a-person-erased) | Its records are never changed. They name the person by identifier, and keep the addresses the person's requests came from until the tenant's retention removes them |

**Kept for a short time**, because nothing links it to the person:

| Kept | For how long |
|---|---|
| A sign-in at a SAML identity provider whose kept answer names a subject the person never linked at that provider and an address that is not theirs | Until its [pending authorization](federation.md#the-pending-authorization) expires, ten minutes after the sign-in began; the worker removes it within the next minute |

A test reads, from the database, every column of every table that can name a person, by its identifier, an address or a key made from an identifier, and fails for a table that the eraser does not erase and that the list of what is kept does not name.

The address of an [audit stream](webhooks.md#audit-streams) and the [security contacts](webhooks.md#alerts) of a tenant's alerts are the tenant's receivers and mailboxes, not a person's: the list of what is kept names them, and erasing a person leaves them. An alert already emailed to a security contact who is also the person erased is removed with the person's other messages.

## Login identifiers

A login identifier is a name a user can be found by when signing in. A user can have several. Each has a kind, a value, and a record of whether the user proved control of it. A service account or an agent has none: it is never found by a name typed at a sign-in.

| Kind | Example | Needs verification |
|---|---|---|
| Username | `ana.silva` | No |
| Email | `ana@example.com` | Yes: the user proves control by following a link sent to the address |
| Phone | `+5511912345678` | Always: a phone number exists on an account only once the person typed back a code texted to it ([phone numbers](#phone-numbers)). Issue-190 |

### Normalization

Two spellings of the same identifier must not become two accounts. Every identifier is therefore stored twice: as the user typed it, for display, and in a normalized form, for comparison and uniqueness.

**Username**

- 3 to 64 characters.
- Letters `a` to `z` in either case, digits, and the characters `.`, `_` and `-`.
- Starts with a letter or a digit.
- Never contains `@`, so a username can never be mistaken for an email address.
- Normalized by converting to lowercase.

**Email**

- Leading and trailing spaces are removed.
- Exactly one `@`, with something on both sides.
- The part before the `@` has 1 to 64 characters; the whole address has at most 254.
- The part after the `@` is a host name: labels of letters, digits and hyphens separated by dots, at least two labels, no label starting or ending with a hyphen.
- Only ASCII characters are accepted. An address with a non-ASCII host name must be given in its ASCII form.
- Normalized by converting the whole address to lowercase.
- Nothing else is changed. Dots and `+tags` in the part before the `@` are kept, because only some providers ignore them and guessing wrong would merge two different people.

**Phone**

- Spaces, hyphens, dots and parentheses are taken out.
- What is left is E.164: `+`, then a digit from 1 to 9, then 6 to 14 more digits, 7 to 15 digits in all. No extension, no national form: a number without its country code is not a number.
- The normalized form is the stored form, such as `+5511912345678`; `+55 (11) 91234-5678` normalizes to it.
- Whether the digits make a number in use in their country is not checked: the gateway refuses a text to a number that does not exist, and a number that receives no text is never verified.

Normalization is idempotent: normalizing an already normalized value changes nothing.

### Rules

- A normalized identifier of a given kind is unique within the tenant. Two tenants can each have a user with the same email address, or the same phone number.
- A user has at most 10 identifiers.
- A service account or an agent cannot be given one. The refusal is `identity.workload_identifier_refused`.
- A user has at most one primary identifier of each kind. The first identifier of a kind becomes primary; another can be chosen later, and for an email address it must be verified first.
- A verified identifier stays verified. Verifying it again changes nothing and produces no event.
- An identifier can be removed, except the last one of a user who is not Deactivated or Deleted: such a user would have no way to sign in.
- Removing the primary identifier of a kind makes the oldest remaining identifier of that kind primary.
- A user has at most one phone number, and it is always verified: the database refuses a phone identifier without a verification time.

### Changing a person's email address

A person's email address is changed by the person on [the account page](../hosted-pages.md#a-persons-account) or by an administrator through [the administration interface](../../api/admin-api.md#changing-a-persons-email-address). Either way the new address is proved before it is used ([Decision 0111](../../decisions/0111-managing-people.md)):

1. **Asking.** A link is sent to the new address, carried by a verification token of [the authentication context](authentication.md#changing-an-email-address) that names the person and the address and lives 24 hours. **Nothing is added to the person**: the new address is not a login identifier, finds nobody at a sign-in and receives no recovery link while it waits.
2. **Following the link.** The authentication context asks this context to replace the address, in one change of the person: the new address is added already verified and made the primary address, and the previous primary address is removed. The person keeps every other identifier.

| Rule | Why |
|---|---|
| A new address is never a login identifier before it is verified | Whoever owns an address typed by mistake, or by someone with the person's session, could otherwise recover the account |
| The new address must be free in the tenant when the link is followed, or the change is refused and the link spent | Two people never share an address; one taken while the link waited is not taken over |
| A person who is Deleted, or a service account or an agent, has no address to change | Refused with `identity.invalid_transition` or `identity.workload_identifier_refused` |
| Replacing records `identity.identifier_added`, `identity.identifier_verified`, `identity.primary_identifier_changed` and `identity.identifier_removed` | The audit log shows each part, with who followed the link as the actor; never an address |

An address an administrator gives when [creating a person](../../api/admin-api.md#creating-a-user) is the exception, as before: it is a login identifier at once, not yet verified, because the administrator vouches for it, and the person verifies it by recovering a password.

### Phone numbers

A phone number is a login identifier of the kind `phone`, in a tenant whose [text message policy](tenant.md#text-message-policy) turns phone numbers on. It finds the person at the identifier step, it receives the codes of [the text message alternative](authentication.md#codes-by-text-message), and, when the tenant uses text messages as a second factor, it is one of the person's second factors.

| Rule | Why |
|---|---|
| A phone number is added only by the person, through [a code texted to it and typed back](authentication.md#adding-a-phone-number), and is verified from the moment it is added. Neither an administrator, nor SCIM, nor an identity provider adds one | A number nobody proved would be a way in for whoever holds it |
| At most one per person. Adding another replaces it | One phone is what the steps of a sign-in text |
| Unique in the tenant. When a person verifies a number another person holds, the number moves to the one who verified it: it is removed from the other, `identity.identifier_removed` with the reason `claimed_by_another`, and they are told by email | Operators give numbers that were given up to someone else; the one who receives the texts now is the one who proved it |
| A number of a country the tenant does not list is refused when it is typed, `identity.phone_number_country_not_allowed` | A tenant chooses where its texts go, and texts to some countries cost a great deal |
| Turning phone numbers off keeps the numbers people have, but they find nobody and receive nothing until it is turned on again | A setting changed by mistake loses nobody's number |
| A person removes their number; an administrator removes it, for a person who lost their phone. Removing the last second factor under a policy that requires one is refused for the person only, as for [every second factor](authentication.md#the-last-second-factor) | An administrator helps a person who lost their phone |
| The [standard claims](#standard-claims) `phone_number` and `phone_number_verified` are not changed by a phone identifier, nor the other way round | The claim is what someone vouches for and what UserInfo says; the identifier is what signs the person in. They may differ |
| Erasing a person removes their number with their other identifiers, and [the erasure](#erasure) finds the texts sent to it by the number, as it finds email by the address | Nothing of the person stays behind |

### Finding a user at sign-in

What a person types in a login form is matched like this: if it starts with `+` it is treated as a phone number, which only a tenant that turned phone numbers on matches, and only when it is verified; if it contains `@` it is treated as an email address, otherwise as a username. Neither a username nor an address can start with `+`. It is normalized by the rules above and looked up within the tenant. A value that is not a well-formed identifier of its kind matches nobody; it is not an error, so that a login form cannot be used to learn the rules of valid identifiers.

## Standard claims

A person keeps the standard claims of [OpenID Connect Core, section 5.1](https://openid.net/specs/openid-connect-core-1_0.html#StandardClaims), beside the display name and the locale ([Decision 0047](../../decisions/0047-claims-and-the-person-s-claims.md), [Decision 0065](../../decisions/0065-where-the-standard-claims-come-from.md)). They are what UserInfo answers for the scopes `profile`, `address` and `phone` ([UserInfo](oauth.md#userinfo)). Each is optional; together they are one value, replaced as a whole.

| Claim | What it is | Rule |
|---|---|---|
| `given_name`, `family_name`, `middle_name` | The person's names | 1 to 200 characters, without control characters |
| `nickname` | A casual name | As the names |
| `profile` | The address of the person's page elsewhere | An absolute `https` or `http` address with a host, at most 1024 printable ASCII characters, without spaces |
| `picture` | The address of a picture of the person | As `profile`. Hodor never fetches it |
| `website` | The address of the person's site or blog | As `profile` |
| `gender` | | 1 to 50 characters, without control characters. OpenID Connect names `female` and `male`; any other value is kept as given |
| `birthdate` | | `YYYY-MM-DD`; `0000-MM-DD` when the year is not told; or `YYYY` alone. A day that exists in the calendar, not after today |
| `zoneinfo` | The person's time zone | A name of the time zone database, such as `Europe/Paris`: parts separated by `/`, each starting with a letter and made of letters, digits, `_`, `-` and `+`, at most 64 characters in all |
| `phone_number` | | E.164: `+` and 4 to 15 digits, optionally followed by `;ext=` and 1 to 10 digits. Spaces, hyphens, dots and parentheses are taken out first, so `+1 (604) 555-1234` is kept as `+16045551234` |
| `phone_number_verified` | Whether someone vouched for the number | A boolean; false when there is no number. See [who vouches](#who-vouches-for-a-telephone-number) |
| `address` | A postal address, in parts | `formatted`, at most 300 characters, and `street_address`, at most 200, may hold line breaks; `locality`, `region` and `country` at most 100 characters each; `postal_code` at most 20. No other control character. The address is there when one of its parts is |

Rules:

- **Every text is trimmed**, and an empty one is no value. Removing a claim is giving it no value.
- **A claim that breaks its rule refuses the whole change** with `identity.claim_invalid`, `422` through the interfaces. The message names the claim, such as `birthdate`, and never its value. An [identity provider](federation.md#what-hodor-takes-from-the-token) is the exception: what it gives that breaks a rule is left out, and the rest kept.
- **A service account or an agent has none.** Giving one claims is refused with `identity.workload_claims_refused`.
- **A change that leaves the claims as they were changes nothing** and records nothing.
- **A telephone number claim is not a login identifier.** It never finds a person at a sign-in, and Hodor never sends anything to it. A [phone number identifier](#phone-numbers) is a separate thing, proved by a code (Issue-190).

### Who sets them

| Who | Through | What |
|---|---|---|
| The person | [The account page](../hosted-pages.md), `/account/profile`, over [`GET` and `PUT /interaction/profile`](../../api/interaction-api.md#the-persons-profile) | Their display name and every standard claim. Never `phone_number_verified` |
| An administrator | [`PUT /users/{user_id}/claims`](../../api/admin-api.md#a-users-standard-claims) of the administration interface | Every standard claim |
| An operator | [`hodor-cli user claims`](#command-line-tool) | Every standard claim, one at a time |
| An identity provider | The first sign-in, which [creates the person](federation.md#who-the-person-is), and later sign-ins as its [precedence](federation.md#keeping-a-person-up-to-date) says | What it says of the person, through [the claims it gives](federation.md#what-hodor-takes-from-the-token). Never the email address |
| SCIM | [The attributes it maps](provisioning.md#what-each-attribute-is) | Names, nickname, profile page, time zone, the primary telephone number and the primary postal address |

### Who vouches for a telephone number

Hodor does not check that a number is the person's. `phone_number_verified` is what someone who can vouch for it says ([Decision 0065](../../decisions/0065-where-the-standard-claims-come-from.md#a-telephone-number-is-verified-only-on-someones-word)):

- **The person** cannot: a new number they type is not verified, and the number they keep stays as it was.
- **An administrator and an operator** say it, and it is false unless they do.
- **SCIM** vouches for every number it sets, as it does for addresses: the tenant's system of record asserts them.
- **An OpenID Connect provider** vouches when its token says `phone_number_verified` is exactly `true`. GitHub, SAML identity providers and directories never do.

## Custom attributes

A tenant gives its people attributes of its own, such as `department`, `employee_number` or `contractor`, under a **schema**: the list of the attributes it defines ([Decision 0113](../../decisions/0113-custom-attributes.md)). A person keeps a value of each, or none, beside their [standard claims](#standard-claims). One value, kept in one place, is what the account page shows, SCIM and identity providers set, [claim mappers](oauth.md#claim-mappers) write into tokens and [conditions](authorization.md#conditions) compare.

### The schema

Each attribute of the schema is a **definition**:

| Field | Rule |
|---|---|
| Name | 1 to 64 characters: a lowercase letter, then lowercase letters, digits and `_`, such as `employee_number`. Unique in the tenant. **Never changes.** Not `status`, `kind`, `groups` or `organizations`, which Hodor [resolves of a subject](authorization.md#what-hodor-knows-about-a-subject) itself |
| Display name | What the account page shows, such as "Department": 1 to 100 characters without control characters. The name when none is given |
| Type | `text`, `integer`, `boolean` or `date`. **Never changes** |
| Bounds | Of a `text`: `max_length`, 1 to 200 characters, 200 unless given; and `allowed_values`, optional, 1 to 50 different texts within that length, the only values it then takes. Of an `integer`: `minimum` and `maximum`, each optional, within −9007199254740991 and 9007199254740991, the minimum not above the maximum. A `boolean` and a `date` have none |
| Required | Whether a change must leave the attribute with a value; see [the rules of values](#the-rules-of-values). No unless said otherwise |
| Editable by | `person`: the person, on the account page, and administrators. `administrators`: administrators only; the person sees it and cannot change it. `administrators` unless said otherwise |
| SCIM attribute | Optional: the attribute of SCIM's enterprise extension that sets it, one of `employeeNumber`, `costCenter`, `organization`, `division` and `department`. Each names at most one definition of the tenant |

A tenant has at most **50** attributes. A definition that breaks a rule of the table is refused with `identity.attribute_definition_invalid`, naming the field; one of the four reserved names with `identity.attribute_name_reserved`. The schema is not personal data: its events carry the names of attributes.

### What a value is

| Type | A value | Written in JSON as |
|---|---|---|
| `text` | Trimmed; at most `max_length` characters, without control characters; one of `allowed_values` exactly, when there are some. An empty text is no value | A string |
| `integer` | A whole number within the bounds, and within ±9007199254740991 whatever they say | A number |
| `boolean` | `true` or `false` | `true` or `false` |
| `date` | `YYYY-MM-DD`, a day that exists in the calendar | A string |

The largest value of any attribute, as JSON writes it, is a text of 200 characters: **802 bytes**. A person's values are a JSON object from the name of each attribute they have a value of to its value; `null` is no value.

Values are given as JSON by the administration interface and the account page, which take each type only in its own JSON form: `"12"` is not an integer. They are given as text by `hodor-cli`, SCIM, directories and SAML providers, and read by the type: an integer in decimal digits with an optional `-`, a boolean as `true` or `false`, a date as above. An OpenID Connect provider and GitHub give either.

### The rules of values

- **A value that breaks its definition refuses the whole change** with `identity.attribute_invalid`, `422` through the interfaces. The message names the attribute, such as `department`, and never the value.
- **A name the schema does not have refuses the change** with `identity.attribute_unknown`, naming it.
- **Required**: a change by an administrator, through [the administration interface](../../api/admin-api.md#a-users-custom-attributes) or [`hodor-cli`](#command-line-tool), that leaves a required attribute without a value is refused with `identity.attribute_required`, naming it; a change by the person, for the required attributes the person may edit. A person registered, invited, or created by an administrator, SCIM or a provider has no values until someone sets them, and is refused nothing for lacking one; SCIM and providers set what they have, required or not.
- **The person may change only the attributes editable by `person`.** A change of theirs that names another is refused with `identity.attribute_not_editable`, naming it, whatever value it gives; the attributes they may not edit are kept as they were.
- **A service account or an agent has none.** Giving one values is refused with `identity.workload_attributes_refused`.
- **A change that leaves the values as they were changes nothing** and records nothing.
- **Marking a person Deleted erases them**, with the standard claims.

### Who sets them

| Who | Through | What |
|---|---|---|
| The person | [The account page](../hosted-pages.md#a-persons-own-attributes), `/account/attributes`, over [`GET` and `PUT /interaction/attributes`](../../api/interaction-api.md#the-persons-attributes) | The attributes editable by `person`, replaced together; the others kept |
| An administrator | [`PUT /users/{user_id}/attributes`](../../api/admin-api.md#a-users-custom-attributes) of the administration interface | Every attribute, replaced together |
| An operator | [`hodor-cli user attributes`](#command-line-tool) | Every attribute, one at a time, the others kept |
| SCIM | [The enterprise extension](provisioning.md#custom-attributes-through-the-enterprise-extension) | Each attribute whose SCIM attribute a request sets or clears, checked as strictly as an administrator's value. A value that breaks its definition refuses the request |
| An identity provider | The first sign-in, which [creates the person](federation.md#who-the-person-is), and later sign-ins as its [precedence](federation.md#keeping-a-person-up-to-date) says | What the provider gives through [its custom attributes](federation.md#custom-attributes-from-a-provider), leniently: a value that breaks its definition, or names an attribute the schema does not have, is left out and the others are kept |

### Changing the schema

- **Adding an attribute** gives nobody a value. Making one required changes no person either: it is checked on the next change of their values.
- **Changing an attribute** replaces its display name, bounds, whether it is required, who edits it and its SCIM attribute. Its type cannot change: a change that gives another is refused with `identity.attribute_type_fixed`; the administrator removes the attribute and adds it again.
- **A bound narrowed below a value someone holds is refused** with `identity.attribute_values_out_of_bounds`, `409`, naming the attribute and how many people hold such a value: a shorter `max_length`, `allowed_values` that leave one out, a higher minimum or a lower maximum. The administrator changes those people's values first. A value never breaks the schema it is kept under.
- **A SCIM attribute already named by another definition** is refused with `identity.attribute_scim_attribute_taken`.
- **Removing an attribute removes every person's value of it**, in the same unit of work, and each of those people's versions moves on. Mappers and providers that name it write nothing from then on.
- **More than 50 attributes** are refused with `identity.too_many_attributes`.
- **Two changes of one attribute made at the same moment**: the second is refused with `identity.attribute_modified_concurrently`. A change or a removal of an attribute the schema does not have is `identity.attribute_not_found`.
- **Changes of the schema are taken one at a time per tenant**, under a lock of the tenant's schema. A change of a person's values reads the definitions it checks under a shared lock of each, so that a narrowing waits for a value being set, and then sees it.

### Where they are read

| Reader | What it reads |
|---|---|
| [The read of a user](../../api/admin-api.md#a-user) | `attributes`, every value the person has |
| [Claim mappers](oauth.md#sources) | The source `{"kind": "custom_attribute", "attribute": "<name>"}`: one value, by name, into a client's tokens |
| [Conditions](authorization.md#conditions) of the native engine, and the input of Open Policy Agent | `subject.attributes.<name>`, beside what Hodor resolves of a subject |
| The account page | Every attribute of the schema, with the person's value and whether they may edit it |
| [The export of a person's data](#the-export) | Every value, by the definition's name |

UserInfo and the ID token answer none of them by themselves: a tenant chooses, with a mapper, what reaches which client.

**No event, audit record, log, error message or record of decisions carries a value.** `identity.attributes_changed` carries the person's identifier only; a refusal names the attribute; and [the record of decisions](authorization.md#the-record-of-decisions) keeps of a subject only what Hodor resolves of it, never a custom attribute.

## Groups

A **group** gathers users of a tenant under one name, such as `finance` or `on-call`, so that something can be given to all of them at once: a role, a claim in a token, an entry of an access list. Groups belong to the tenant, not to an organization ([Decision 0005](../../decisions/0005-tenant-and-organization.md)).

| Field | Meaning |
|---|---|
| Identifier | A `GroupId`, assigned at creation and never changed |
| Name | 1 to 100 characters, with no control characters and no space at either end. Unique in the tenant without regard to case: `Finance` and `finance` cannot both exist |
| Description | Optional, up to 500 characters |
| Members | Users, and other groups |

### Groups inside groups

A group can be a member of another group. Its members are then members of the other group too, through it.

![Groups inside groups: Ana is a member of payables, Bruno is a member of receivables, and payables, receivables and Carla are members of finance](../../images/diagrams/identity-group-nesting.svg)

Here Ana, Bruno and Carla are all in `finance`: Carla directly, Ana through `payables` and Bruno through `receivables`. The groups a user is in, directly or through other groups, are the user's **effective groups**.

Two rules keep this from going wrong:

- **No cycles.** A group can never be inside itself, however many groups lie between. Adding `finance` to `payables` above is refused, because `payables` is already inside `finance`. The refusal is `identity.group_cycle`.
- **Bounded nesting.** The **depth** of a group is the longest chain of groups inside it, counting itself: a group with no group inside it has depth 1, and `finance` above has depth 2. A tenant's [group policy](tenant.md#group-policy) bounds the depth of every group, 5 by default. Adding a group to another is refused when any group would then be deeper than the bound, with `identity.group_nesting_too_deep`.

Both rules are checked against every group of the tenant at once, under a lock the tenant's changes to nesting take one after the other. Two requests that would make a cycle only together, adding `finance` to `payables` and `payables` to `finance` at the same moment, cannot both succeed.

Effective groups are worked out when they are asked for, from the memberships that are stored. Nothing is kept beside them, so a removed member is out of every group above at once, in the same transaction.

### What changes groups

| Rule | Why |
|---|---|
| A user is a direct member of a group once | Adding again changes nothing and records nothing |
| Only users and groups of the same tenant can be members | Tenants are kept apart |
| A user of any status can be a member, except a Deleted one | A suspended person is still in the groups they were in, and is back in them when reactivated; what a membership grants is the business of whoever reads it, and a suspended user cannot sign in anyway |
| Deleting a group takes it out of every group it was in, and takes every member out of it | Nothing refers to a group that does not exist |
| Renaming a group keeps its identifier | Whatever was given to the group stays given |
| An identity provider adds and takes out the members its [group mappings](federation.md#groups-from-a-provider) name, through the same use cases, and takes out only the members it added | A group can have members from an administrator, SCIM and providers at once; each source takes away only what it gave |

## Organizations

An **organization** is a business customer inside a tenant: a company that uses the tenant's applications, with its own people and its own structure. A software vendor runs one tenant and gives each customer an organization, while an operator hosting unrelated customers gives each a tenant of its own ([Decision 0005](../../decisions/0005-tenant-and-organization.md)).

| Field | Meaning |
|---|---|
| Identifier | An `OrganizationId`, assigned at creation and never changed. Tokens name the organization by it |
| Name | 1 to 100 characters, with no control characters and no space at either end. Unique in the tenant without regard to case |
| Description | Optional, up to 500 characters |
| Units | A tree of the organization's parts |
| Members | Users of the tenant |

A person can be a member of several organizations of their tenant, and of none. Belonging to an organization does not let anyone sign in, and does not by itself let them do anything: roles scoped to an organization and the organization a token carries do that ([Issue-89](../../product/epics.md#slice-w--groups-and-organizations-epic-2)).

### Units

An organization is divided into **units**, which can be divided again: a company into divisions, a division into departments.

| Field | Meaning |
|---|---|
| Identifier | A `UnitId`, assigned at creation and never changed |
| Parent | The unit it is part of, or none for a unit at the top of the organization |
| Name | As a group's name. Unique among the units that share a parent, without regard to case |
| Kind | `unit` or `department`. A department is a unit like any other; the kind only says what the organization calls it |

![The units of an organization: Acme, the organization, is divided into the units Sales and Engineering, and Engineering into the departments Platform and Mobile](../../images/diagrams/identity-organization-units.svg)

Rules of the tree:

- **A unit belongs to one organization**, and its parent is a unit of the same organization.
- **No unit is part of itself.** Moving a unit under one of the units inside it is refused with `identity.unit_cycle`.
- **At most ten levels.** A unit at the top is at level 1; a unit whose level would exceed 10, or that would carry units below it past level 10, is refused with `identity.unit_tree_too_deep`.
- **A unit with units below it cannot be deleted**: they are moved or deleted first, so that nothing is deleted by surprise. The refusal is `identity.unit_not_empty`.
- **Changes to an organization's tree take one lock per organization**, so that two moves cannot make a cycle together.

### Members of an organization

A **membership** puts a user in an organization, and optionally in some of its units.

| Rule | Why |
|---|---|
| A user is a member of an organization once | Adding again changes nothing |
| The units of a membership belong to the same organization | A person cannot be in a department of a company they are not in |
| A member can be in several units, or in none | A person who works in two departments is in both |
| Deleting a unit takes every member out of it, but not out of the organization | The person still works for the company |
| Deleting an organization deletes its units and its memberships | Nothing refers to an organization that does not exist |
| A user of any status can be a member, except a Deleted one; marking a user Deleted ends every membership | As for groups |

### Invitations

An **invitation** asks a person, by their email address, to join an organization. It is how an organization gains members who choose to come, rather than being put there by an administrator.

| Field | Meaning |
|---|---|
| Identifier | Assigned at creation |
| Organization | The organization the person is asked to join |
| Address | The normalized email address the invitation was sent to |
| Units | The units of the organization the person will be in |
| Token | The SHA-256 of the secret the link carries, never the secret |
| Status | `pending`, then `accepted` or `withdrawn` |
| Expires | Seven days after it was made |
| Accepted by | The user who accepted it, once accepted |

Rules:

- **One pending invitation per organization and address.** Inviting the same address again withdraws the earlier invitation, so only the newest link works. Invitations of different organizations to one address do not touch each other.
- **An invitation is accepted once.** Of any number of requests that present its token at the same moment, one succeeds.
- **Accepting makes the membership in the same transaction**, with the units the invitation names. A unit deleted since the invitation was made is left out.
- **An invitation is good while it is pending and unexpired.** A withdrawn, accepted or expired one is refused in one way, whichever it is.
- **Deleting the organization deletes its invitations.**

Making the secret, sending the message and the two ways of accepting are the authentication context's: [invitations to an organization](authentication.md#invitations-to-an-organization).

## Service accounts and agents

A **service account** is a program of the tenant that acts on its own: a nightly export, a service that calls another. An **agent** is an artificial intelligence agent. Both are **workloads**: principals of the tenant that are not people. Each is a user of its kind, `service_account` or `agent`, so that whatever is given to a user can be given to it: [roles](authorization.md#assignments), membership of [groups](#groups), and its own lines in the audit log ([Decision 0031](../../decisions/0031-workloads-are-users.md)).

| Field | Meaning |
|---|---|
| Identifier | Its `UserId`. Its access tokens name it in `sub` |
| Kind | `service_account` or `agent` |
| Name | 1 to 200 characters, kept as the user's display name. Required: it is how administrators tell workloads apart |
| Status | `active`, `disabled` or `deleted`; see below |
| Owners | The people responsible for it: 1 to 10 human users of the tenant |

A workload proves who it is as a [client of the client credentials grant](oauth.md#clients-that-act-as-a-workload) bound to it, or with an [API key](credential.md#api-keys) it holds. It has no login identifier, no password and no second factor, and [only a person may sign in](#lifecycle), so no part of a sign-in can make a session for it.

**An agent differs from a service account in one thing**: [token exchange](oauth.md#token-exchange) lets an agent, and only an agent, act on a person's behalf, with a token whose `act` names it. A service account always acts as itself, and neither is ever the subject of an exchange.

### Its lifecycle

A workload uses three of a user's statuses:

![The lifecycle of a workload: create makes it Active; disable makes it Disabled and enable makes it Active again; delete makes an Active or a Disabled workload Deleted, where its lifecycle ends](../../images/diagrams/identity-workload-states.svg)

| Status | As a user | Its tokens |
|---|---|---|
| `active` | Active | Issued and in force; its API keys work |
| `disabled` | Deactivated, or Suspended if an administrator suspended it as a user | Refused at the token endpoint; those already issued are no longer in force; its API keys are refused, and work again when it is enabled |
| `deleted` | Deleted | As when disabled, its API keys are revoked, and the workload is no longer read or listed: only its identifier remains, in the audit log and wherever it is referred to |

- **A workload is created Active.** Nothing about it needs confirming.
- **Disabling** deactivates it, a suspended one included. **Enabling** restores a deactivated workload, or reactivates a suspended one after revoking its tokens, since suspending it as a user revoked nothing. Disabling a deactivated workload or enabling an active one changes nothing and records nothing.
- **Deleting** deactivates it if it is not already, then ends its access, then marks it Deleted, in one unit of work, in the order a person is removed: its access tokens and API keys are revoked first, with the reason `workload_deleted`, so that every revocation is recorded while the workload still exists; then its name is erased, it leaves every group and organization, it is [erased](#erasure) from the other contexts, and its owners are forgotten.
- **Disabling and deleting end its access at once, in the same unit of work**: through the [`WorkloadAccess`](#port) port, every access token issued for it is revoked, with the reason `workload_disabled` or `workload_deleted`. Enabling it again does not bring a revoked token back; its clients ask for new ones. Even without the revocation, a token of a workload that is not active is not [in force](oauth.md#the-register-of-access-tokens), so a workload suspended as a user stops too.

### Owners

Every workload has at least one owner: a person who answers for what it does, whom a review of the tenant's workloads asks.

| Rule | Why |
|---|---|
| An owner is a human user of the tenant that is not Deleted | A workload cannot answer for another, and a person who left cannot answer for anything |
| A workload has 1 to 10 owners, each once | A workload nobody owns is the one nobody reviews |
| The owners are set when the workload is created, and replaced as a whole | Replacing the list is one change, checked at once: a change that would leave none is refused with `identity.workload_owner_required` |
| An owner who is later marked Deleted stays listed, by identifier | So that a review sees that the workload's owner left, and an administrator names another |
| Owning a workload grants nothing | Owners are who to ask; what an owner may do is given by roles, as for anyone |

The refusals: an owner that is not a user of the tenant, or a Deleted one, is `identity.user_not_found`; a user that is not a person is `identity.workload_owner_invalid`; more than 10 is `identity.too_many_workload_owners`.

## Break-glass accounts

A person of the tenant may be marked as one of its **break-glass accounts**, the accounts kept for the day every other way in has failed, so that every use of one is recorded and reported ([Decision 0117](../../decisions/0117-break-glass-accounts-and-support-grants.md)). What a break-glass account is for, and what the console and the posture do with it, is in [the admin console](../admin-console.md#break-glass-accounts); this context keeps the mark.

| Field | Meaning |
|---|---|
| User | The person marked. One mark per person |
| Reason | Why the tenant keeps the account, 1 to 500 characters once trimmed |
| Marked at, marked by | When it was last marked, and who marked it, written as the actor of an audit record |
| Uses | How many times it was used since it was last marked |
| First used at, last used at | The first and the last use since it was last marked; none while it has not been used |

| Rule | Code when broken |
|---|---|
| Only a person is marked: a service account or an agent is refused | `identity.break_glass_account_not_a_person` |
| The person exists in the tenant and is not Deleted | `identity.user_not_found` |
| A tenant marks at most ten persons | `identity.break_glass_accounts_too_many` |
| Marking a person already marked marks them again: the reason is replaced, and the count and the times of use start again from nothing | — |
| A use is counted only for a person who is marked; for anyone else, recording a use does nothing and records nothing | — |
| A person marked Deleted loses the mark with their row | — |

A use is one of three, each recorded as `identity.break_glass_account_used` with how: `sign_in`, a sign-in the account completed; `step_up`, a step-up of its session; `access_token`, an access token `hodor-cli admin bootstrap` issued for it. The [authentication context](authentication.md#completing-a-sign-in) records the first two when it completes a sign-in or a step-up, before it answers, and fails the sign-in if the use cannot be recorded; the command records the third before it prints the token.

## Events

Events carry identifiers of users and of login identifiers, and the kind of a login identifier, but never its value. An email address is personal data and stays in the identity tables; the audit trail refers to it by identifier.

| Event type | When |
|---|---|
| `identity.user_created` | A user is created; carries the kind and the initial status |
| `identity.user_activated` | Pending to Active |
| `identity.user_suspended` | Suspended; carries the reason |
| `identity.user_reactivated` | Suspended to Active |
| `identity.user_deactivated` | Deactivated |
| `identity.user_restored` | Deactivated to Active |
| `identity.user_deleted` | Marked Deleted and erased |
| `identity.deletion_requested` | The person asked for [their deletion](#deletion-asked-by-the-person); carries `due_at`, when it will be carried out |
| `identity.deletion_cancelled` | A sign-in of the person cancelled the deletion that was due |
| `identity.personal_data_exported` | The person's data was [exported](#the-export), by the person or an administrator, who is the actor |
| `identity.identifier_added` | A login identifier is added |
| `identity.identifier_verified` | A login identifier is verified for the first time |
| `identity.identifier_removed` | A login identifier is removed; carries the reason, `removed` or, for a phone number another person verified, `claimed_by_another` (Issue-190) |
| `identity.primary_identifier_changed` | Another identifier of a kind becomes primary |
| `identity.profile_changed` | Display name, locale or standard claims changed. Carries the user's identifier, never a value |
| `identity.attributes_changed` | A person's [custom attributes](#custom-attributes) changed, by anyone. Carries the user's identifier, never a name or a value |
| `identity.attribute_defined` | An attribute was added to the tenant's schema; carries its name and type |
| `identity.attribute_changed` | An attribute of the schema was changed; carries its name |
| `identity.attribute_removed` | An attribute was removed from the schema, with every value of it; carries its name and how many people held one |
| `identity.group_created` | A group is created |
| `identity.group_changed` | A group's name or description changed |
| `identity.group_deleted` | A group is deleted; carries how many members it had |
| `identity.group_member_added` | A user or a group is added to a group; carries the kind of member and its identifier |
| `identity.group_member_removed` | A user or a group is taken out of a group, by hand or by marking the user Deleted; carries the kind of member and its identifier. Deleting a group records only `identity.group_deleted` |

| `identity.organization_created` | An organization is created |
| `identity.organization_changed` | Its name or description changed |
| `identity.organization_deleted` | It is deleted, with its units and memberships; carries how many members it had |
| `identity.unit_created` | A unit is created; carries its organization, parent and kind |
| `identity.unit_changed` | Its name, kind or parent changed |
| `identity.unit_deleted` | It is deleted; carries its organization |
| `identity.organization_member_added` | A user becomes a member of an organization |
| `identity.organization_member_changed` | The units of a membership changed; carries the units |
| `identity.organization_member_removed` | A user stops being a member, by hand or by being marked Deleted |
| `identity.invitation_created` | An invitation is made; carries the organization. Never the address |
| `identity.invitation_withdrawn` | An invitation is withdrawn, by hand or by a newer one to the same address |
| `identity.invitation_accepted` | An invitation is accepted; carries the organization and the user |
| `identity.workload_owner_added` | A person became an owner of a workload; carries the workload, its kind and the owner |
| `identity.break_glass_account_marked` | A person was marked as a [break-glass account](#break-glass-accounts), or marked again; carries the reason |
| `identity.break_glass_account_unmarked` | The mark was taken away |
| `identity.break_glass_account_used` | A break-glass account was used; carries how, `sign_in`, `step_up` or `access_token`, and the session for the first two. It raises [the alert](webhooks.md#alerts) `break_glass_account_used` |
| `identity.workload_owner_removed` | A person stopped being an owner of a workload; carries the workload, its kind and the owner. Deleting a workload records `identity.user_deleted` only |

Creating a workload records `identity.user_created`, which carries the kind, and one `identity.workload_owner_added` per owner. Disabling records `identity.user_deactivated`, enabling `identity.user_restored` or `identity.user_reactivated`, and deleting `identity.user_deleted`, with the OAuth context's `oauth.access_token_revoked` for each token revoked.

A group's name and description are not personal data, but they can say a great deal about people: they stay in the identity tables, and events carry the group's identifier only. The same holds for organizations and units.

## Operations

| Use case | What it does |
|---|---|
| Create user | Creates a user with at least one login identifier, Pending or already Active |
| List users | Returns the tenant's users in the order they were created, a page at a time |
| Find users, groups, organizations, workloads | A page of one of [the lists](../../api/admin-conventions.md#lists) `USERS`, `GROUPS`, `ORGANIZATIONS`, `SERVICE_ACCOUNTS` or `AGENTS`, read with a `ListQuery`: its filters, its search and its order. The deleted workloads are left out, as when they are listed |
| Get user | Returns a user of the current tenant by identifier |
| Find user by login | Returns the user that a typed login identifier belongs to, if any |
| Activate, suspend, reactivate, deactivate, restore, mark deleted | Apply the transition |
| Suspend, with what the person holds ended | Applies the transition and asks `PersonAccess` to end the person's sessions and grants, in one unit of work |
| Reactivate a person | Reactivates a Suspended user, or restores a Deactivated one |
| Remove a person | Deactivates and marks Deleted, takes the person out of every group and organization, and asks `PersonAccess` to end their sessions and grants, in one unit of work; a Deleted person is answered as they are |
| Request deletion | Sets the person's deletion due after a grace period the caller reads from the tenant, records `identity.deletion_requested` and asks `PersonAccess` to end their sessions and grants, in one unit of work |
| Cancel deletion, in the caller's unit of work | Clears a deletion that is due and records `identity.deletion_cancelled`; does nothing when none is due. For the authentication context, when a sign-in completes |
| Carry out a deletion | Removes the person as an administrator's removal does, with Hodor as the actor, when their deletion is still due; does nothing otherwise. For the worker |
| Users among | Which of some identifiers are users of the tenant, for [the export](#the-export) |
| Record an export | Records `identity.personal_data_exported` |
| Change a person | Replaces the display name, the locale and the username together; a username given replaces the person's, none removes it |
| Replace an email address | Adds a verified address, makes it primary and removes the previous primary address, in one change: for the authentication context, when a link is followed |
| Add, verify, remove a login identifier; choose the primary | Apply the change |
| Give a verified phone number | For the authentication context, once the person typed back the code: takes the number from another person of the tenant who holds it, and gives it to the person, verified and primary, in place of theirs, in one unit of work. Issue-190 |
| Change profile | Replace the display name and locale |
| Change standard claims | Replace the [standard claims](#standard-claims) of a person |
| Create user with standard claims, in the caller's unit of work | For a context that creates a person and gives their claims at once: an identity provider at a first sign-in, SCIM |
| Define, change, remove an attribute | Apply [a change of the schema](#changing-the-schema) under the tenant's lock of its schema; removing also removes every value of it |
| Get an attribute, find attributes | A definition of the tenant, or a page of [the list](../../api/admin-conventions.md#the-fields-of-each-list) `CUSTOM_ATTRIBUTES` read with a `ListQuery`, from the tenant's schema, which holds at most 50 |
| Change attributes | Replace a person's values as an administrator, or those the person may edit as the person, by [the rules of values](#the-rules-of-values) |
| Change attributes by text, in the caller's unit of work | Set or clear some values of a person given as text, strictly for SCIM or leniently for a provider at a first sign-in, the others kept |
| Create group | Creates a group with a name and a description |
| Get group, list groups | A group of the tenant, or a page of them in the order they were created |
| Change group | Replaces the name and the description |
| Delete group | Deletes the group and every membership it is part of |
| Add member, remove member | Adds a user or a group to a group, or takes it out; adding a group checks [the two rules](#groups-inside-groups) |
| List members | The direct members of a group, a page at a time, users and groups apart |
| Effective groups of a user | Every group the user is in, directly or through other groups |
| Create, get, list, change, delete organization | As for groups |
| Create, change, move, delete unit | Moving checks [the rules of the tree](#units) |
| List units | Every unit of an organization, each with its parent |
| Add member, change units, remove member | A user joins an organization, with units or none; the units can be replaced; the user leaves |
| List members of an organization | A page at a time, each with their units |
| Organizations of a user | Every organization the user is a member of, with their units |
| Invite, withdraw an invitation, list pending invitations | Used by the authentication context, which sends the link |
| Find an invitation by the hash of its token; accept it | Accepting uses it up and makes the membership in the caller's unit of work |
| Create user, get user, change user, mark deleted, in the caller's unit of work | For a context that does more in the same transaction, as [provisioning](provisioning.md) does: a change applies any of the transitions and changes above to a loaded user, stores it once and records every event |
| Create, get, change, delete group; add and remove a member; list every member; the groups a user is directly in; in the caller's unit of work | As above, for groups, with the same rules |
| Create workload | Creates a service account or an agent, Active, with its name and owners |
| Get workload, list workloads | A workload of one kind that is not Deleted, with its owners; or a page of them, in the order they were created |
| Change workload | Replaces its name, its owners, or both |
| Mark a break-glass account, take the mark away, get one, list them | Apply [the rules](#break-glass-accounts); listing gives every mark of the tenant, oldest first |
| Record a use of a break-glass account | Counts a use of a marked person and records `identity.break_glass_account_used`; does nothing for a person who is not marked |
| Disable, enable, delete workload | Apply [its lifecycle](#its-lifecycle); disabling and deleting revoke its tokens in the same unit of work |

Every use case that changes a user loads it, applies the change, stores it and records its events in one unit of work. A change that produces no event, such as verifying an identifier that is already verified, changed nothing and stores nothing.

### Port

| Port | Purpose |
|---|---|
| `UserRepository` | Store and load users with their login identifiers, with optimistic locking on the user's version; find a user by a normalized login identifier; find a page of a list's query; read the values of one custom attribute held by the tenant's people, and remove them all |
| `GroupRepository` | Store, load, change and delete groups with optimistic locking on the group's version; add and remove members; list members; take the tenant's lock on nesting; read every link from a group to a group inside it, and the groups a user is directly in; find a page of a list's query |
| `GroupPolicy` | The tenant's bound on the depth of groups, read in the unit of work of the change |
| `InvitationRepository` | Store invitations, withdraw the pending one of an organization and address, find one by the hash of its token, use one up at most once, list an organization's pending invitations |
| `OrganizationRepository` | Store, load, change and delete organizations with optimistic locking; store, change and delete units; take an organization's lock on its tree; add, change and remove memberships; list units, members and a user's organizations; find a page of a list's query |
| `WorkloadRepository` | List the workloads of one kind that are not Deleted, a page at a time, or a page of a list's query; read, replace and forget a workload's owners |
| `PersonAccess` | Ends whatever a person holds, their sessions and grants with what was issued from them, in the caller's unit of work, when they are suspended, removed or ask for their deletion. Implemented in the composition root by the same object as `WorkloadAccess` |
| `PersonalDataEraser` | Removes what the other contexts keep of a person, in the caller's unit of work, when the person is marked Deleted ([erasure](#erasure)). Implemented by one adapter over PostgreSQL |
| `AttributeSchemaRepository` | Store, change and remove the tenant's definitions; read them, or those a change of values checks under a shared lock; take the tenant's lock on its schema; count and remove the values of one attribute held by the tenant's people |
| `BreakGlassAccountStore` | Store, read, list and remove the marks of the tenant's break-glass accounts |
| `WorkloadAccess` | Ends whatever a workload holds, its access tokens first, in the caller's unit of work, and revokes its API keys when it is deleted. Implemented in the composition root with the OAuth and session contexts, which this context does not depend on, by the same object that ends a deprovisioned person's access ([provisioning](provisioning.md#deprovisioning)) |

Every method works inside the tenant of the unit of work it is given.

## Command-line tool

What an administrator does through [the administration interface](../../api/admin-api.md#groups), an operator can do with `hodor-cli`, against the database, naming the tenant by its slug. Each command prints one line per thing it made or found.

| Command | Does |
|---|---|
| `hodor-cli user claims --tenant <slug> --user <id or login identifier> [--given-name <text>] [--family-name <text>] [--middle-name <text>] [--nickname <text>] [--profile <address>] [--picture <address>] [--website <address>] [--gender <text>] [--birthdate <date>] [--zoneinfo <name>] [--phone-number <number>] [--phone-number-verified true\|false] [--formatted-address <text>] [--street-address <text>] [--locality <text>] [--region <text>] [--postal-code <text>] [--country <text>]` | Changes the [standard claims](#standard-claims) given, keeps the others, and prints `<claim> <value>` for every claim the person has, `address.locality` and the other parts of the address by their names. An empty value removes a claim. Without any of them, only prints. The user is named by its identifier, or by a username or email address it has |
| `hodor-cli user attributes --tenant <slug> --user <id or login identifier> [--set <name>=<value> ...] [--unset <name> ...]` | Sets and clears the [custom attributes](#custom-attributes) given, as an administrator, keeps the others, and prints `<name> <value>` for every value the person has. Each value is text, read by the attribute's type. Without any option, only prints |
| `hodor-cli attribute define --tenant <slug> --name <name> --type text\|integer\|boolean\|date [--display-name <text>] [--max-length <characters>] [--allowed-value <text> ...] [--minimum <integer>] [--maximum <integer>] [--required] [--editable-by person\|administrators] [--scim-attribute <name>]` | Adds the attribute to the tenant's schema, or replaces it, and prints `defined <name> <type>` |
| `hodor-cli attribute list --tenant <slug> [--filter …] [--search …] [--sort …]` | Prints `<name> <type> <required or optional> <editable by> <display name>` for every attribute the options read |
| `hodor-cli attribute remove --tenant <slug> --name <name>` | Removes it with every value of it, and prints `removed <name> <how many people held a value>` |
| `hodor-cli group create --tenant <slug> --name <name> [--description <text>]` | Creates a group, and prints `created <id> <name>` |
| `hodor-cli user break-glass --tenant <slug> --user <id or login identifier> (--reason <text> \| --remove)` | Marks the person as a [break-glass account](#break-glass-accounts), or marks them again, as Hodor itself, and prints `break-glass <id> marked <time>`; with `--remove`, takes the mark away and prints `break-glass <id> removed` |
| `hodor-cli user break-glass-accounts --tenant <slug>` | Prints `<id> <address or -> uses <count> marked <time>` for every break-glass account, oldest mark first, with `last-used <time>` after a use |
| `hodor-cli user list --tenant <slug> [--filter <field>=<value> ...] [--search <text>] [--sort <field>\|-<field>]` | Prints `<id> <kind> <status> <email or -> <display name>` for every user of [the list](../../api/admin-conventions.md#the-fields-of-each-list) the options read |
| `hodor-cli group list --tenant <slug> [--filter …] [--search …] [--sort …]` | Prints `<id> <name>` for every group the options read |
| `hodor-cli group add --tenant <slug> --group <id> (--user <id> \| --member-group <id>)` | Adds a member |
| `hodor-cli group remove --tenant <slug> --group <id> (--user <id> \| --member-group <id>)` | Takes a member out |
| `hodor-cli group delete --tenant <slug> --group <id>` | Deletes a group |
| `hodor-cli organization create --tenant <slug> --name <name> [--description <text>]` | Creates an organization, and prints `created <id> <name>` |
| `hodor-cli organization list --tenant <slug> [--filter …] [--search …] [--sort …]` | Prints `<id> <name>` for every organization the options read |
| `hodor-cli organization unit --tenant <slug> --organization <id> --name <name> [--kind unit\|department] [--parent <id>]` | Creates a unit, and prints `created <id> <name>` |
| `hodor-cli organization member --tenant <slug> --organization <id> --user <id> [--unit <id> ...]` | Makes a user a member with those units, or replaces a member's units |
| `hodor-cli organization invite --tenant <slug> --organization <id> --email <address> [--unit <id> ...] [--locale <tag>]` | Invites an address. The message goes out when a worker delivers it; the link starts with `HODOR_PUBLIC_URL` |
| `hodor-cli service-account create --tenant <slug> --name <name> --owner <id> [--owner <id> ...]` | Creates a service account, and prints `created <id> <name>` |
| `hodor-cli service-account list --tenant <slug> [--filter …] [--search …] [--sort …]` | Prints `<id> <status> <name>` for every service account that is not deleted and the options read |
| `hodor-cli service-account disable\|enable\|delete --tenant <slug> --id <id>` | Applies [its lifecycle](#its-lifecycle), and prints `<status> <id>` |
| `hodor-cli agent create\|list\|disable\|enable\|delete …` | The same, for agents |
| `hodor-cli service-account key create --tenant <slug> --id <id> --name <name> --scope <scope> [--scope <scope> ...] [--application <id>] [--lifetime-days <days>]` | Makes an [API key](credential.md#api-keys) for the workload, and prints `key <id>`, `api-key <value>`, once, and `expires <time>` |
| `hodor-cli service-account key list --tenant <slug> --id <id>` | Prints `<key id> <status> <hint> <name>` for every key of the workload, newest first |
| `hodor-cli service-account key rotate --tenant <slug> --id <id> --key <key id> [--lifetime-days <days>] [--keep-previous-days <days>]` | Replaces a key, and prints the new one as `key create` does |
| `hodor-cli service-account key revoke --tenant <slug> --id <id> --key <key id>` | Revokes a key, and prints `revoked <key id>` |
| `hodor-cli agent key …` | The same, for agents |

The options of a list command are the parameters of [its list](../../api/admin-conventions.md#lists): `--filter` repeated for several filters, `--search` the start of a name, `--sort` a field, or `--sort=-<field>` descending. The command reads every page.

A refusal is the same as through the administration interface, with the same code, and the command exits with a status that is not zero.

## Storage

### `identity.user`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `kind` | `text` | `human`, `service_account`, `agent` |
| `status` | `text` | `pending`, `active`, `suspended`, `deactivated`, `deleted` |
| `status_reason` | `text` | Why the user was last suspended |
| `display_name`, `locale` | `text` | Optional |
| `given_name`, `family_name`, `middle_name`, `nickname`, `gender`, `zoneinfo`, `phone_number` | `text` | Optional, each with its [bound](#standard-claims) checked by the database too |
| `profile`, `picture`, `website` | `text` | Optional; at most 1024 characters |
| `birthdate` | `text` | Optional; `YYYY`, or `YYYY-MM-DD`, checked by the database for its shape and by the domain for its day |
| `phone_number_verified` | `boolean` | False unless there is a number |
| `address_formatted`, `address_street_address`, `address_locality`, `address_region`, `address_postal_code`, `address_country` | `text` | Optional, the parts of the address |
| `attributes` | `jsonb` | The person's [custom attributes](#custom-attributes): an object of at most 50 members, `{}` when none. Added by migration 0158 |
| `deletion_due_at` | `timestamptz` | When a [deletion the person asked for](#deletion-asked-by-the-person) will be carried out; `NULL` when none is due, and always for a user who is not a person or is Deleted. Added by migration 0175, with an index of the deletions due |
| `created_at`, `updated_at` | `timestamptz` | |
| `version` | `integer` | Incremented on every update; a stale update is rejected |

The standard claims are added by migration 0098, which also moves the given and family names SCIM had set from `provisioning.user_attribute`, those of at most 200 characters.

### `identity.user_identifier`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `user_id` | `uuid` | References the user, within the tenant |
| `kind` | `text` | `username`, `email`, or `phone` (migration 0198); a `phone` row always has `verified_at` |
| `value_normalized` | `text` | Unique per tenant and kind |
| `value_display` | `text` | As the user typed it |
| `verified_at` | `timestamptz` | Null until verified |
| `is_primary` | `boolean` | At most one per user and kind |
| `created_at` | `timestamptz` | |

Both tables are tenant tables under row-level security. Uniqueness of login identifiers is enforced by the database, so two concurrent registrations of the same address cannot both succeed.

Migration 0152 adds the indexes [the lists](../../api/admin-conventions.md#lists) read by, each starting with the tenant: users by `created_at` and by their display name in lowercase, in the `C` collation, each then by identifier; login identifiers by `value_normalized` in the `C` collation, which serves a search of the start of an address or a username; groups and organizations by `name_normalized` in the `C` collation, then by identifier.

### `identity.attribute_definition`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `name` | `uuid`, `text` | Primary key |
| `display_name` | `text` | |
| `type` | `text` | `text`, `integer`, `boolean` or `date` |
| `max_length` | `integer` | 1 to 200 for `text`; absent otherwise |
| `allowed_values` | `text[]` | At most 50, for `text`; absent otherwise |
| `minimum`, `maximum` | `bigint` | For `integer`, each optional; absent otherwise |
| `required` | `boolean` | |
| `editable_by` | `text` | `person` or `administrators` |
| `scim_attribute` | `text` | One of the five attributes of the enterprise extension, or absent. Unique per tenant when present |
| `created_at`, `updated_at` | `timestamptz` | |
| `version` | `integer` | Incremented on every change; a stale change is rejected |

A tenant table under row-level security, added by migration 0158. The database checks the rules of each column; the domain checks the rest, such as the values that a narrowing would leave out. The lock on a tenant's schema is a PostgreSQL advisory lock of the transaction, on a key made from the tenant, after which the change holds the tenant's definitions with `FOR UPDATE`; a change of values reads the definitions it checks with `FOR SHARE`, so each waits for the other, and a narrowing checks the values held before it stores anything.

### `identity.group`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `name` | `text` | As written |
| `name_normalized` | `text` | The name in lower case. Unique per tenant |
| `description` | `text` | Optional |
| `created_at`, `updated_at` | `timestamptz` | |
| `version` | `integer` | Incremented on every update; a stale update is rejected |

### `identity.group_member`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `group_id` | `uuid` | The group the member is in; removed with it |
| `user_id` | `uuid` | The member, when it is a user; removed with the user's row |
| `member_group_id` | `uuid` | The member, when it is a group; removed with that group |
| `member_id` | `uuid` | Whichever of the two is set, made by the database. With the tenant and the group, the primary key |
| `added_at` | `timestamptz` | |

Exactly one of `user_id` and `member_group_id` is set, and a member is in a group once: a user and a group never share an identifier. A group is never its own member, which the database checks too. Both are tenant tables under row-level security, and the lock on nesting is a PostgreSQL advisory lock of the transaction, taken on a key made from the tenant.

### `identity.organization`

As `identity.group`: `tenant_id`, `id`, `name`, `name_normalized` unique per tenant, `description`, `created_at`, `updated_at`, `version`.

### `identity.organization_unit`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `organization_id` | `uuid` | The organization; removed with it |
| `parent_id` | `uuid` | The parent unit of the same organization, or null at the top. A unit with units below cannot be removed |
| `name`, `name_normalized` | `text` | `name_normalized` unique per organization and parent |
| `kind` | `text` | `unit` or `department` |
| `created_at`, `updated_at` | `timestamptz` | |

### `identity.organization_member` and `identity.organization_member_unit`

`identity.organization_member` holds one row per user and organization, with `added_at`, removed with either. `identity.organization_member_unit` holds one row per membership and unit, removed with the membership or the unit; the database checks that the unit is of the membership's organization. All are tenant tables under row-level security, and the lock on a tree is a PostgreSQL advisory lock of the transaction, on a key made from the organization.

### `identity.organization_invitation`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `organization_id` | `uuid` | Removed with the organization |
| `email` | `text` | The normalized address |
| `unit_ids` | `uuid[]` | The units the person will be in |
| `token_hash` | `bytea` | SHA-256 of the secret; unique within the tenant |
| `status` | `text` | `pending`, `accepted` or `withdrawn`; at most one `pending` per organization and address |
| `created_at`, `expires_at` | `timestamptz` | |
| `accepted_by`, `accepted_at`, `withdrawn_at` | | Set when it happens |

### `identity.break_glass_account`

The marks of the tenant's [break-glass accounts](#break-glass-accounts) (migration 0163).

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `user_id` | `uuid` | Primary key. References `identity.user` with the tenant, and goes with it |
| `reason` | `text` | 1 to 500 characters |
| `marked_at` | `timestamptz` | |
| `marked_by` | `jsonb` | The actor, as an audit record writes it |
| `uses` | `integer` | Zero or more, since `marked_at` |
| `first_used_at`, `last_used_at` | `timestamptz` | Both set exactly when `uses` is above zero, in that order, and not before `marked_at` |

A tenant table under row-level security.

### `identity.workload_owner`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `workload_id`, `owner_id` | `uuid` | Primary key. Both reference `identity.user` with the tenant; an owner is never its own workload |
| `added_at` | `timestamptz` | |

A tenant table under row-level security. That the workload is a service account or an agent, and the owner a person, is checked by the use cases, which load both in the same unit of work.

## Not built yet

| Item | Planned in |
|---|---|
| An export of a person's data with `hodor-cli`: the administration interface and the console export it | Not scheduled |
| A person's data in other formats than JSON, or sent to another provider | Not scheduled |
| Bringing a provider's custom attributes up to date on later sign-ins | Milestone 24 |
| Custom attributes of several values, of an object, or set through another extension of SCIM than the enterprise one | Not scheduled |
| Editing a person's standard claims in the admin console, which shows them | With the console's user pages |
| A `picture` kept by Hodor, uploaded by the person | Not scheduled: a picture is an address the person gives |
| Managing organizations through the administration interface, the command-line tool and the console | Milestone 7, Issue-88 |
| Managing groups through the administration interface, the command-line tool and the console | Milestone 7, Issue-88 |
| Roles given to groups, and groups in tokens | Milestone 7, Issue-89 |
| An administrator starting the verification of a person's number, or several numbers per person | Not scheduled ([Decision 0134](../../decisions/0134-hotp-text-messages-and-phone-numbers.md)) |
| Linked external identities | Phase 3 |
| Non-ASCII email addresses | Not scheduled |
| Listing the clients bound to a workload, and the workloads a person owns | Not scheduled. The console's pages of Issue-97 name a client's principal on the client's page instead |
