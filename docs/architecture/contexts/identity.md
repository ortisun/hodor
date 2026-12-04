# The identity context

The `identity` context owns users: who exists inside a tenant, how they are found, and whether they may act. It does not know how a user proves who they are; that belongs to the `credential` and `authentication` contexts.

This page specifies users and their login identifiers, built in Milestone 1, groups and organizations, built in Milestone 7, service accounts and agents, built in Milestone 8 (Issue-93), and a person's standard claims, built in Milestone 13 (Issue-123). Invitations and linked external identities belong to this context too and are specified here when their turn comes.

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
- Marking a user Deleted removes their login identifiers and clears the display name, the locale and the standard claims. This is the erasure step of a data subject's deletion request.
- Each successful change produces one event (see [events](#events)).
- Marking a user Deleted also takes them out of every group.
- **Suspending a person ends what they hold.** In the same unit of work, every session of the person ends and every grant is revoked, with the refresh token families and access tokens issued from them, through the port `PersonAccess` ([removing and suspending](#removing-and-suspending-a-person)). Reactivating brings nothing back.
- **Only a person may sign in**: a user may sign in when they are of kind `human` and Active. Every part of a sign-in asks this one rule, the completion included, so a service account or an agent can never be given a session.

### Removing and suspending a person

An administrator manages a person's life through [the administration interface](../../api/admin-api.md#a-users-life) ([Decision 0111](../../decisions/0111-managing-people.md)):

| Operation | From | To | What else happens, in the same unit of work |
|---|---|---|---|
| Suspend, with a reason | Active | Suspended | Every session of the person ends and every grant is revoked, with the reason `user_suspended` |
| Reactivate | Suspended, or Deactivated | Active | Nothing comes back: what the suspension ended stays ended. A Deactivated person needs a login identifier left, or `identity.identifier_required` |
| Remove | Pending, Active, Suspended or Deactivated | Deleted, through Deactivated | The person is erased as marking Deleted says, taken out of every group and organization, and every session ends and every grant is revoked, with the reason `user_removed`. Removing a Deleted person changes nothing |

- **Only a person is removed this way.** A service account or an agent is deleted by [its own operation](#its-lifecycle), which also revokes its API keys; removing one here is refused with `identity.workload_removal_refused`.
- **Ending is asked of the other contexts.** The identity context depends on neither the session nor the OAuth context: it asks through `PersonAccess`, which the composition root implements with the object that ends a [deprovisioned](provisioning.md#deprovisioning) person's access and a workload's. Without it, as in a test that gives none, the transitions are made and nothing else ends.
- **A removed person's tokens stop working.** Their sessions are ended; their refresh tokens are refused at once; their access tokens are no longer in force for introspection and UserInfo, and the administration interface refuses the token of a person who may not sign in. An access token a resource server checks by its signature alone is good until it expires, at most its lifetime, as for every revocation ([what ends a family](oauth.md#what-ends-a-family)).
- Each transition records its event with the administrator as the actor, and the OAuth and session contexts record theirs.

## Login identifiers

A login identifier is a name a user can be found by when signing in. A user can have several. Each has a kind, a value, and a record of whether the user proved control of it. A service account or an agent has none: it is never found by a name typed at a sign-in.

| Kind | Example | Needs verification |
|---|---|---|
| Username | `ana.silva` | No |
| Email | `ana@example.com` | Yes: the user proves control by following a link sent to the address |

Phone numbers are a third kind, added with the passwordless methods in Phase 4.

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

Normalization is idempotent: normalizing an already normalized value changes nothing.

### Rules

- A normalized identifier of a given kind is unique within the tenant. Two tenants can each have a user with the same email address.
- A user has at most 10 identifiers.
- A service account or an agent cannot be given one. The refusal is `identity.workload_identifier_refused`.
- A user has at most one primary identifier of each kind. The first identifier of a kind becomes primary; another can be chosen later, and for an email address it must be verified first.
- A verified identifier stays verified. Verifying it again changes nothing and produces no event.
- An identifier can be removed, except the last one of a user who is not Deactivated or Deleted: such a user would have no way to sign in.
- Removing the primary identifier of a kind makes the oldest remaining identifier of that kind primary.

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

### Finding a user at sign-in

What a person types in a login form is matched like this: if it contains `@` it is treated as an email address, otherwise as a username. It is normalized by the rules above and looked up within the tenant. A value that is not a well-formed identifier of its kind matches nobody; it is not an error, so that a login form cannot be used to learn the rules of valid identifiers.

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
- **A telephone number is not a login identifier.** It never finds a person at a sign-in, and Hodor never sends anything to it. Telephone numbers as identifiers come with Phase 4, with their own verification.

### Who sets them

| Who | Through | What |
|---|---|---|
| The person | [The account page](../hosted-pages.md), `/account/profile`, over [`GET` and `PUT /interaction/profile`](../../api/interaction-api.md#the-persons-profile) | Their display name and every standard claim. Never `phone_number_verified` |
| An administrator | [`PUT /users/{user_id}/claims`](../../api/admin-api.md#a-users-standard-claims) of the administration interface | Every standard claim |
| An operator | [`hodor-cli user claims`](#command-line-tool) | Every standard claim, one at a time |
| An identity provider | The first sign-in, which [creates the person](federation.md#who-the-person-is) | What it says of the person, through [the claims it gives](federation.md#what-hodor-takes-from-the-token) |
| SCIM | [The attributes it maps](provisioning.md#what-each-attribute-is) | Names, nickname, profile page, time zone, the primary telephone number and the primary postal address |

### Who vouches for a telephone number

Hodor does not check that a number is the person's. `phone_number_verified` is what someone who can vouch for it says ([Decision 0065](../../decisions/0065-where-the-standard-claims-come-from.md#a-telephone-number-is-verified-only-on-someones-word)):

- **The person** cannot: a new number they type is not verified, and the number they keep stays as it was.
- **An administrator and an operator** say it, and it is false unless they do.
- **SCIM** vouches for every number it sets, as it does for addresses: the tenant's system of record asserts them.
- **An OpenID Connect provider** vouches when its token says `phone_number_verified` is exactly `true`. GitHub, SAML identity providers and directories never do.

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
- **Deleting** deactivates it if it is not already, then marks it Deleted, in one unit of work: its name is erased, it leaves every group and organization, its owners are forgotten and its API keys are revoked, with the reason `workload_deleted`.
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
| `identity.identifier_added` | A login identifier is added |
| `identity.identifier_verified` | A login identifier is verified for the first time |
| `identity.identifier_removed` | A login identifier is removed |
| `identity.primary_identifier_changed` | Another identifier of a kind becomes primary |
| `identity.profile_changed` | Display name, locale or standard claims changed. Carries the user's identifier, never a value |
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
| Change a person | Replaces the display name, the locale and the username together; a username given replaces the person's, none removes it |
| Replace an email address | Adds a verified address, makes it primary and removes the previous primary address, in one change: for the authentication context, when a link is followed |
| Add, verify, remove a login identifier; choose the primary | Apply the change |
| Change profile | Replace the display name and locale |
| Change standard claims | Replace the [standard claims](#standard-claims) of a person |
| Create user with standard claims, in the caller's unit of work | For a context that creates a person and gives their claims at once: an identity provider at a first sign-in, SCIM |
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
| Disable, enable, delete workload | Apply [its lifecycle](#its-lifecycle); disabling and deleting revoke its tokens in the same unit of work |

Every use case that changes a user loads it, applies the change, stores it and records its events in one unit of work. A change that produces no event, such as verifying an identifier that is already verified, changed nothing and stores nothing.

### Port

| Port | Purpose |
|---|---|
| `UserRepository` | Store and load users with their login identifiers, with optimistic locking on the user's version; find a user by a normalized login identifier; find a page of a list's query |
| `GroupRepository` | Store, load, change and delete groups with optimistic locking on the group's version; add and remove members; list members; take the tenant's lock on nesting; read every link from a group to a group inside it, and the groups a user is directly in; find a page of a list's query |
| `GroupPolicy` | The tenant's bound on the depth of groups, read in the unit of work of the change |
| `InvitationRepository` | Store invitations, withdraw the pending one of an organization and address, find one by the hash of its token, use one up at most once, list an organization's pending invitations |
| `OrganizationRepository` | Store, load, change and delete organizations with optimistic locking; store, change and delete units; take an organization's lock on its tree; add, change and remove memberships; list units, members and a user's organizations; find a page of a list's query |
| `WorkloadRepository` | List the workloads of one kind that are not Deleted, a page at a time, or a page of a list's query; read, replace and forget a workload's owners |
| `PersonAccess` | Ends whatever a person holds, their sessions and grants with what was issued from them, in the caller's unit of work, when they are suspended or removed. Implemented in the composition root by the same object as `WorkloadAccess` |
| `WorkloadAccess` | Ends whatever a workload holds, its access tokens first, in the caller's unit of work, and revokes its API keys when it is deleted. Implemented in the composition root with the OAuth and session contexts, which this context does not depend on, by the same object that ends a deprovisioned person's access ([provisioning](provisioning.md#deprovisioning)) |

Every method works inside the tenant of the unit of work it is given.

## Command-line tool

What an administrator does through [the administration interface](../../api/admin-api.md#groups), an operator can do with `hodor-cli`, against the database, naming the tenant by its slug. Each command prints one line per thing it made or found.

| Command | Does |
|---|---|
| `hodor-cli user claims --tenant <slug> --user <id or login identifier> [--given-name <text>] [--family-name <text>] [--middle-name <text>] [--nickname <text>] [--profile <address>] [--picture <address>] [--website <address>] [--gender <text>] [--birthdate <date>] [--zoneinfo <name>] [--phone-number <number>] [--phone-number-verified true\|false] [--formatted-address <text>] [--street-address <text>] [--locality <text>] [--region <text>] [--postal-code <text>] [--country <text>]` | Changes the [standard claims](#standard-claims) given, keeps the others, and prints `<claim> <value>` for every claim the person has, `address.locality` and the other parts of the address by their names. An empty value removes a claim. Without any of them, only prints. The user is named by its identifier, or by a username or email address it has |
| `hodor-cli group create --tenant <slug> --name <name> [--description <text>]` | Creates a group, and prints `created <id> <name>` |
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
| `created_at`, `updated_at` | `timestamptz` | |
| `version` | `integer` | Incremented on every update; a stale update is rejected |

The standard claims are added by migration 0098, which also moves the given and family names SCIM had set from `provisioning.user_attribute`, those of at most 200 characters.

### `identity.user_identifier`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `user_id` | `uuid` | References the user, within the tenant |
| `kind` | `text` | `username`, `email` |
| `value_normalized` | `text` | Unique per tenant and kind |
| `value_display` | `text` | As the user typed it |
| `verified_at` | `timestamptz` | Null until verified |
| `is_primary` | `boolean` | At most one per user and kind |
| `created_at` | `timestamptz` | |

Both tables are tenant tables under row-level security. Uniqueness of login identifiers is enforced by the database, so two concurrent registrations of the same address cannot both succeed.

Migration 0152 adds the indexes [the lists](../../api/admin-conventions.md#lists) read by, each starting with the tenant: users by `created_at` and by their display name in lowercase, in the `C` collation, each then by identifier; login identifiers by `value_normalized` in the `C` collation, which serves a search of the start of an address or a username; groups and organizations by `name_normalized` in the `C` collation, then by identifier.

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

### `identity.workload_owner`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `workload_id`, `owner_id` | `uuid` | Primary key. Both reference `identity.user` with the tenant; an owner is never its own workload |
| `added_at` | `timestamptz` | |

A tenant table under row-level security. That the workload is a service account or an agent, and the owner a person, is checked by the use cases, which load both in the same unit of work.

## Not built yet

| Item | Planned in |
|---|---|
| Custom attributes of a person, validated by a tenant's schema | Not scheduled |
| Editing a person's standard claims in the admin console, which shows them | With the console's user pages |
| A `picture` kept by Hodor, uploaded by the person | Not scheduled: a picture is an address the person gives |
| Managing organizations through the administration interface, the command-line tool and the console | Milestone 7, Issue-88 |
| Managing groups through the administration interface, the command-line tool and the console | Milestone 7, Issue-88 |
| Roles given to groups, and groups in tokens | Milestone 7, Issue-89 |
| Phone numbers as login identifiers | Phase 4 |
| Linked external identities | Phase 3 |
| Non-ASCII email addresses | Not scheduled |
| Listing the clients bound to a workload, and the workloads a person owns | Not scheduled. The console's pages of Issue-97 name a client's principal on the client's page instead |
