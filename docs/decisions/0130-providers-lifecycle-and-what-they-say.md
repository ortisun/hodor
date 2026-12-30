# Decision 0130: A provider says what happens to its people when it is disabled, keep, end their sessions or unlink, and the worker applies it in batches; at every sign-in it brings a person's profile and custom attributes up to date under a precedence per field, the provider's, the person's or once; and it gives and takes away the groups its mappings name, from the exact values of a claim

Status: Accepted (by the project owner's coordinator on 2026-12-05: `end_sessions` ends every session of a linked person, as the alternatives explain; changing group mappings asks for `groups:write` and no recent sign-in beyond the console's usual level; the account page showing which fields a provider keeps stays for later). It builds Issue-184 of [Milestone 24](../product/epics.md#milestone-24-every-provider-and-the-way-to-the-right-one), the first part of 0.8.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)), on the custom attributes of [Decision 0113](0113-custom-attributes.md) and the links of [Decision 0127](0127-linking-with-proof-of-control.md).

## Context

Three requirements of the federation context were left for Milestone 24:

- **Requirement-Federation-09**, a provider's deactivation with a policy for the identities already linked. Disabling a provider stops new sign-ins through it and nothing else: its people keep their sessions, their refresh tokens and their links ([identity providers](../architecture/contexts/federation.md#identity-providers)). Threat-Federation-10 is a deactivated provider that keeps granting access.
- **Requirement-Federation-10**, the profile brought up to date at each sign-in, with a precedence that can be set. A provider gives a person's name, language, [standard claims](../architecture/contexts/identity.md#standard-claims) and [custom attributes](../architecture/contexts/federation.md#custom-attributes-from-a-provider) only at the first sign-in, which creates the person ([Decision 0065](0065-where-the-standard-claims-come-from.md), [Decision 0113](0113-custom-attributes.md)). A later sign-in changes none of them, so a person who moves to another department at their organization keeps the old one in Hodor until an administrator changes it.
- **Requirement-Federation-04**, the declarative mapping of what a provider says to the profile, groups and attributes. The profile and the custom attributes are mapped already: a directory and a SAML provider name the attribute of each standard claim ([claim attributes](../architecture/contexts/federation.md#claim-attributes)), an OpenID Connect provider gives them by their own names, and every provider names the claim of each custom attribute. **Groups are not mapped**: no group, role or permission is taken from a provider (Threat-Federation-07). GitLab's `groups_direct`, Entra ID's `groups` and `roles`, a directory's `memberOf` and a SAML provider's group attribute are read by nobody.

The epics say what Issue-184 holds: a policy for the people of a disabled provider, keep, end their sessions or unlink; the profile, standard claims and custom attributes brought up to date at each sign-in, with a precedence per attribute; groups and attributes mapped from what a provider says, declaratively. Its acceptance: a disabled provider's people lose their sessions when the policy says so; an attribute the precedence gives to the person is never overwritten; a mapped group is given and taken away with the claim. [Issue-204](../product/epics.md#milestone-29-directories-and-accounts-that-move), directory synchronization, depends on it and reuses its precedence and its mappings.

Building it raised these questions:

- **Whose sessions end.** A session records how it was proved, `external`, and not which provider proved it. A session started with a password may have been raised through the provider afterwards, and tokens issued from either.
- **When the policy runs.** A provider may have tens of thousands of people. Ending their sessions in the unit of work that disables it is unbounded; an outbox handler handles one event in one unit of work, which is unbounded the same way.
- **What the person wins over.** A person who corrects the spelling of their name on the account page, or an administrator who sets a department by hand, must not see it overwritten at the next sign-in when the tenant said so; another tenant wants its directory to be the only truth.
- **How a mapped group is taken away** without taking away a membership an administrator gave, and without taking away every group of every person when a provider stops sending a claim it is too large to send.
- **Who may give a group through a provider.** A group can hold roles of the tenant's resource servers and entries of access control lists. An administrator who may change providers but not groups would give groups by a mapping. And a claim that the person types at the provider, or that any organization sets, gives a group to whoever types it.

## Decision

### What a disabled provider's people keep

- **A provider has a disable policy, `on_disable`**: what happens to its people when it is disabled. `keep` unless an administrator says otherwise, which is what disabling did before.

| Policy | New sign-ins through it | Sessions and grants of its people | Its links | The groups it gave |
|---|---|---|---|---|
| `keep` | Refused | Kept | Kept | Kept |
| `end_sessions` | Refused | Every session of each person linked to it ends and every grant is revoked, with the refresh token families and the access tokens issued from them, with the reason `provider_disabled` | Kept: enabled again, it signs them in again | Kept |
| `unlink` | Refused | As `end_sessions` | Removed, each recorded as `federation.identity_unlinked` | Taken away, as [below](#groups-mapped-from-what-a-provider-says) |

- **"Its people" are the people linked to it**, and every session of each one ends, however it was proved. A session does not record which provider proved it, and a session started with a password can have been raised through the provider and used since; ending only some sessions would leave access the tenant meant to end. A person linked to the provider who also has a password signs in again with it.
- **The disable operation takes the policy for this time**, `policy`, the provider's `on_disable` when left out. An administrator who disables a provider in an emergency chooses what the tenant decided in advance, or something stronger.
- **Disabling is one unit of work; applying the policy is the worker's.** The disable operation sets the provider disabled, records the run of its policy on the provider, `end_sessions` or `unlink` with no person done yet, and records `federation.provider_disabled` with the policy, in one unit of work. From that moment nobody signs in through it. `hodor-worker`'s job `provider_policies`, every ten seconds, finds the providers with a run, through its connection as a member of `hodor_platform`, and in each tenant, as the application role, takes the next 100 people linked to the provider by their identifier, after the last one done, and in one unit of work ends their sessions and grants, for `unlink` removes their links and takes away the groups the provider gave, records the events, and moves the run past them. When no person is left, the run is removed and `federation.provider_policy_applied` records the policy and how many people it reached.
- **Not through the outbox.** An outbox handler handles one event in one unit of work, and the people of a provider are unbounded. A run kept on the provider is resumable: a worker stopped halfway leaves the run where its last committed batch put it, and no person's sessions are ended twice for one run.
- **Enabling the provider stops a run**, and `federation.provider_policy_applied` records how many people it had reached, with `complete` `false`. What was ended stays ended, what was unlinked stays unlinked.
- **Disabling a disabled provider again with `end_sessions` or `unlink` starts that run**, replacing one in progress from its first person; with `keep` it changes nothing, as before. An administrator who disabled with `keep` and then learns the provider was compromised ends its people's sessions without enabling it first.
- **A person left without a way in by `unlink`** keeps the account: they set a password through recovery, when the tenant offers it, or an administrator gives them one. The rule of the last way in is the person's own unlinking's ([Decision 0119](0119-the-account-pages-completed.md)); an administrator's policy is the tenant's decision.

### Keeping a person up to date, with a precedence per field

- **A provider has a precedence for each field it gives, `precedence`**: an object from a field to `provider`, `person` or `once`. A field it does not name is `once`, so every provider keeps today's behavior until an administrator names a field.

| Precedence | At the first sign-in, which creates the person | At every later sign-in through this provider |
|---|---|---|
| `once` | Set from what the provider gives | Nothing |
| `person` | Set | Set only when the person has no value of it. A value the person has, whoever set it, is never replaced nor removed |
| `provider` | Set | Replaced by what the provider gives. A field the provider gives no value of is removed. A value that breaks the field's rule is left out, and the person's is kept |

- **The fields** are the display name `name`, the language `locale`, each [standard claim](../architecture/contexts/identity.md#standard-claims) by its name, `address` whole and `phone_number` with whether the provider vouches for it, and each custom attribute the provider gives, as `custom_attributes.<name>`. A field the provider's kind cannot give, or a custom attribute that is not among the provider's `custom_attributes`, is refused with `federation.precedence_invalid`, naming it. An Apple provider takes none: Apple gives the name only at the first authorization.
- **The email address is never brought up to date.** It is a login identifier, changed only through its confirmation ([changing a person's email address](../architecture/contexts/identity.md#changing-a-persons-email-address)): an address a provider gives later never becomes one.
- **It happens at every sign-in through the provider of a person already linked**, and at an [automatic link](../architecture/contexts/federation.md#automatic-linking), in the unit of work that marks the link used, before the session is answered. A link made on the account page, or at a sign-in after the person proves the account, changes nothing, as before: the next sign-in through the provider brings the fields up to date.
- **Through the identity context's use cases, leniently**, as at the first sign-in: a value is read and checked as it is there, the identity context records `identity.profile_changed` and `identity.attributes_changed` when something changed, and the federation context records `federation.profile_synchronized` with how many fields changed and how many values were left out, never a name or a value.
- **Two providers of one person** each apply their own precedence; between two that both say `provider` for a field, the last sign-in wins.

### Groups mapped from what a provider says

- **A provider has group mappings, `group_mappings`**: a list of at most 50, each a claim of the provider, a value, and a group of the tenant by its identifier. A person whose claim holds that value, exactly, is a direct member of that group for as long as it does.

```json
"group_mappings": [
  { "claim": "groups", "value": "5f0c1e5a-1d2b-4a8e-9a43-0c1d2e3f4a5b", "group_id": "0193f2a8-…" },
  { "claim": "memberOf", "value": "cn=finance,ou=groups,dc=example,dc=com", "group_id": "0193f2a9-…" }
]
```

- **The claim** is named as the provider's names of custom attributes are, by the rule of its kind: a top-level claim of the ID token for `openid_connect` and `microsoft`, an attribute of the person's entry for `ldap`, an attribute of the assertion for `saml`. Its values are every value it carries: a text or a list of texts for a token, every value of a directory's attribute and every `AttributeValue` of a SAML attribute; anything else in a list is skipped. **The value** is 1 to 1024 characters, compared exactly, without trimming or a change of case. **The group** must be one of the tenant's when the mappings are saved. A claim, a value and a group appear together once; several values may give one group, and one value several groups.
- **Only providers that can vouch for a group map them**: `openid_connect`, `microsoft` when it lists its organizations, `ldap` and `saml`. GitHub, Facebook, LinkedIn and Apple say nothing an organization controls: every field they give is typed by the person. A Microsoft provider that lets in any organization takes none: any organization at Microsoft assigns its own people any role of the application. Each is refused with `federation.group_mappings_invalid`.
- **At every sign-in through the provider**, the first included, Hodor works out the mapped groups the person belongs in from the claims, then:
  - **gives** each of those groups the person is not a direct member of, through the identity context's use case, and records that this provider gave it, in `federation.mapped_membership`;
  - **takes away** each group this provider gave the person that they no longer belong in: the record is removed, and the membership too unless another provider's record holds it.
- **A membership the provider did not give is never taken away by it.** A person already a direct member when the claim first names the group, because an administrator or SCIM made them one, is not recorded, and stays a member when the claim goes. An administrator who takes out a member the provider gave sees them given it again at their next sign-in: a mapping is the provider's word, and the way to take the group from that person is the provider's claim or the mapping.
- **A claim Hodor cannot read changes nothing.** A token that says a claim is elsewhere, as Entra ID does with `_claim_names` when a person is in more groups than a token holds, a claim of more than 1000 values, or a claim that is neither a text nor a list: that claim's mappings neither give nor take away, and the record counts it as unknown. A claim that is absent is a person in none of its values: that is how a group is taken away with the claim.
- **What else takes a mapped group away**: unlinking, the person's own or the `unlink` policy, takes away the groups the provider gave that person, in the same unit of work; a mapping removed or changed takes away, through the worker's job `mapped_groups`, every minute, every membership it no longer backs, 100 people at a time in their tenant's unit of work; erasing a person removes their records with them.
- **Changing a provider's group mappings needs `groups:write`** beside `identity-providers:write`: a mapping gives groups, and an administrator who may not change a group's members must not change them through a provider. Without it, a `POST` or a `PATCH` that gives `group_mappings` is refused with `403`.
- **Recorded**: the identity context records `identity.group_member_added` and `identity.group_member_removed` as for any change of members, and the federation context `federation.groups_synchronized`, with the provider, the person, the groups given and taken away by identifier, how many claims were unknown, and `through`, `sign_in`, `unlink` or `mapping_changed`.

### What is recorded

| Event | When | Carries |
|---|---|---|
| `federation.provider_changed` | As before | And `settings`, the names of the settings changed, such as `group_mappings`, `precedence` or `on_disable`, never their values |
| `federation.provider_disabled` | As before | And `policy`, the policy of this time |
| `federation.provider_policy_applied` | A run of `end_sessions` or `unlink` finished, or was stopped by enabling the provider | The provider, the policy, `people`, how many people it reached, and `complete` |
| `federation.identity_unlinked` | As before, and for each link the `unlink` policy removes | `through` `provider_disabled` and `proof` `administrator` for those |
| `federation.profile_synchronized` | A later sign-in changed a field of the person | The provider, the person, `changed` and `left_out`, two counts |
| `federation.groups_synchronized` | A sign-in, an unlink or a changed mapping gave or took away a mapped group | The provider, the person, `added` and `removed`, group identifiers, `unknown_claims`, a count, and `through` |

Sessions ended by a policy record `session.revoked` with the reason `provider_disabled`, and the OAuth context records its revocations with the same reason; the applications of each session are told as for any session that ends ([back-channel logout](../architecture/contexts/oauth.md#back-channel-logout)).

### The administration interface, the command-line tool and the console

- **A provider gains `on_disable`, `precedence` and `group_mappings`**, given when it is added and replaced whole by a `PATCH`, and `policy_run`, read only: `null`, or the policy, when it started and how many people it has reached. `POST /identity-providers/{provider_id}:disable` takes an optional body, `{ "policy": "end_sessions" }`. No operation is added.
- **`hodor-cli provider add`** takes `--on-disable`, `--precedence <field>=<precedence>` and `--group-mapping <claim> <value> <group>`; a new **`hodor-cli provider change`** changes these and the automatic linking domains of a provider that exists; **`hodor-cli provider disable`** takes `--policy`.
- **The console's form of a provider** gains the automatic linking domains that [Decision 0127](0127-linking-with-proof-of-control.md) set only through the interface and the command-line tool, the precedence of each field the provider gives, its group mappings with a picker of the tenant's groups, and its disable policy; the dialog that disables a provider asks for the policy of this time, the provider's own chosen, and says what it does. The page of a provider shows a run in progress.

### Storage

- **Migration 0190** adds to `federation.identity_provider` `on_disable`, `precedence` and `group_mappings`, with the checks of their shapes and bounds, and the run of a policy: `policy_run`, `policy_run_after`, `policy_run_people` and `policy_run_started_at`, all present or all absent.
- **Migration 0191** adds `federation.mapped_membership`, one row for each group a provider gave a person, under forced row-level security, in the purge's catalog and erased with the person.

## Consequences

- An organization whose people leave keeps Hodor in step without SCIM: a person removed from a group at the provider loses the group, and its roles, at their next sign-in through it, and a provider the tenant stops trusting takes its people's sessions and tokens with it.
- Until that next sign-in, a person keeps a group their provider took away. A tenant that needs it gone at once provisions the person through SCIM, or, with Issue-204, synchronizes its directory.
- A disabled provider's people keep their sessions for up to ten seconds, the worker's next pass, and for the time the run takes, 100 people a batch.
- A person linked to a provider disabled with `end_sessions` loses every session, including those started with a password: the policy is about the person, not the session.
- A person may change, on the account page, a field a provider keeps under `provider`, and see it replaced at the next sign-in. The account page does not yet say which fields a provider keeps.
- An administrator's change of a member a provider gave is undone by the next sign-in while the mapping and the claim stand.
- Three more settings of a provider and its run, in seven more columns of `federation.identity_provider`; one more table; two more jobs of the worker, `provider_policies` every ten seconds and `mapped_groups` every minute; three more events, `federation.provider_policy_applied`, `federation.profile_synchronized` and `federation.groups_synchronized`; two more fields of events, `settings` and `policy`; one more reason of a revoked session, `provider_disabled`; three more error codes, `federation.precedence_invalid`, `federation.group_mappings_invalid` and `federation.disable_policy_invalid`; one more port of the federation context, `PersonSessions`, filled with the object that answers the identity context's `PersonAccess`; one more command, `hodor-cli provider change`. No operation of the administration interface is added, so the console's catalog of operations is unchanged.

## Alternatives considered

- **Ending only the sessions a provider proved.** Set aside: sessions do not record the provider, and recording it would still miss a session raised through it and the tokens issued from it. The policy names people.
- **The policy only as a setting of the provider, or only as a parameter of disabling.** Set aside: a setting alone makes an emergency wait for a change of settings; a parameter alone lets whoever disables forget what the tenant decided. The setting is the default of the parameter.
- **Applying the policy in the unit of work that disables, or as an outbox handler.** Set aside: both are one unit of work for an unbounded number of people.
- **`person` as "never written after someone else changed it"**, tracking who last wrote each field. Set aside: the identity context keeps no writer per field, and a copy of each value's hash in the federation context would be a second record of personal data. `person` fills what is empty and never replaces.
- **A missing claim leaving a `provider` field as it was.** Set aside: a provider that is the truth for a field must be able to clear it, as a directory does when a value is removed. An administrator who cannot rely on a provider sending a field leaves it `once` or `person`.
- **Matching group values by a pattern or a prefix.** Set aside: a pattern turns a typo or a new value at the provider into a group given to people nobody named. Exact values are an allow-list.
- **Creating a group a mapping names when it does not exist.** Set aside: a provider would then decide the tenant's groups and their names.
- **Taking away every membership of a mapped group that the claim does not name**, whoever gave it. Set aside: it would take away the members an administrator or SCIM gave, and two sources of one group would fight.
- **Mapping roles directly.** Set aside: roles are given to groups already ([assignments](../architecture/contexts/authorization.md#assignments)), and a group is visible, auditable and shared with SCIM; a second way to give roles would be a second place to look.
- **Synchronizing the email address.** Set aside: an address becomes a login identifier only once its owner proves it.
