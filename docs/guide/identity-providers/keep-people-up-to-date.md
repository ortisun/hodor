# Keep people's profiles and groups up to date from a provider

A provider gives a person's name, standard claims and custom attributes when their first sign-in creates them, and nothing after that unless you say so. You choose, field by field, whether each later sign-in through the provider brings a field up to date, and you can let the provider put people in your groups by what it says about them: the groups of your organization's Entra ID, the `memberOf` of your directory, the groups of your GitLab ([keeping a person up to date](../../architecture/contexts/federation.md#keeping-a-person-up-to-date), [groups from a provider](../../architecture/contexts/federation.md#groups-from-a-provider), [Decision 0130](../../decisions/0130-providers-lifecycle-and-what-they-say.md)).

![Keeping a person up to date at a sign-in, between the browser, Hodor's server, the identity provider and the tenant's link, person, mapped groups and audit log: the browser comes back from the provider; Hodor checks the provider's answer; it finds the link; it writes each field the precedence lets it; it gives and takes away the mapped groups; it records what changed](../../images/diagrams/federation-keeping-up-to-date.svg)

1. The person signs in at the provider and comes back to Hodor.
2. Hodor checks what the provider answered, as at every sign-in.
3. Hodor finds the person the provider's identity is linked to.
4. Hodor writes each field you let the provider keep, as its precedence says.
5. Hodor gives the person the groups your mappings name for what the provider says, and takes away those the provider gave before and no longer says.
6. The audit log records what changed, and the person is signed in.

## Before you begin

- A token whose role holds `identity-providers:write` in your tenant, and `groups:write` as well to map groups, such as `tenant_administrator`.
- The provider, added to your tenant, and for custom attributes, the provider's [custom attributes](../../architecture/contexts/federation.md#custom-attributes-from-a-provider) naming the claims that give them.
- For groups, the groups, made in your tenant, and a provider that can vouch for them: an OpenID Connect provider, a Microsoft provider that lists its organizations, a directory or a SAML identity provider. GitHub, Facebook, LinkedIn and Apple cannot: everything they say is typed by the person.

## To choose who wins each field

Each field has a **precedence**:

| Precedence | At each sign-in after the first |
|---|---|
| `once` | Nothing changes. Every field is `once` until you name it |
| `person` | The provider fills the field only when the person has no value. A value the person, you or anyone else set stays |
| `provider` | The provider's value replaces the person's, and a field the provider stops giving is removed |

Set it on the provider, naming only the fields that should change:

```bash
curl -s -X PATCH http://localhost:8080/tenants/acme/api/v1/administration/identity-providers/<the provider identifier> \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"precedence": {"given_name": "provider", "family_name": "provider", "nickname": "person", "custom_attributes.department": "provider"}}'
```

or with the command-line tool:

```bash
hodor-cli provider change --tenant acme --alias corporate \
  --precedence given_name=provider --precedence family_name=provider \
  --precedence nickname=person --precedence custom_attributes.department=provider
```

The answer is the provider, with the `precedence` you gave. Giving `precedence` replaces it whole; `{}`, or `--no-precedence`, sets every field back to `once`.

> [!WARNING]
> Under `provider`, a field the provider stops giving is removed at the person's next sign-in. Choose `provider` only for a field the provider always sends: a claim of a scope it is asked for, an attribute every entry of your directory has.

> [!NOTE]
> The email address is never brought up to date: it changes only when its owner confirms a new one. And a person may still change, on their account page, a field you gave to the provider: their change is replaced at their next sign-in.

## To give people groups from what the provider says

A **group mapping** names a claim of the provider, an exact value, and one of your groups. A person whose claim holds that value is a member of the group while it does.

```bash
curl -s -X PATCH http://localhost:8080/tenants/acme/api/v1/administration/identity-providers/<the provider identifier> \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"group_mappings": [{"claim": "groups", "value": "5f0c1e5a-1d2b-4a8e-9a43-0c1d2e3f4a5b", "group_id": "<the group identifier>"}]}'
```

or:

```bash
hodor-cli provider change --tenant acme --alias corporate \
  --group-mapping groups 5f0c1e5a-1d2b-4a8e-9a43-0c1d2e3f4a5b finance
```

What to write for the providers people ask for first:

| Provider | Claim | Value |
|---|---|---|
| Microsoft Entra ID | `groups`, once the registration at Microsoft adds group claims to the ID token | The group's object identifier, as the Azure portal shows it |
| GitLab | `groups_direct` | The group's full path, such as `example/finance` |
| Keycloak | `groups`, with a mapper of group membership that adds it to the ID token | The group's path, such as `/finance`, as the mapper writes it |
| A directory | `memberOf` | The group's distinguished name, exactly as the directory answers it |
| A SAML identity provider | The attribute it sends the groups in | Each value as the provider sends it |

Values are compared exactly, with no change of case. A person's group claim that Hodor cannot read, such as the note Entra ID sends instead of `groups` when a person is in too many groups, changes nothing: the groups the provider gave stay as they were.

## What changes

- **At each sign-in**, the fields you named are written as their precedence says, and the mapped groups are given and taken away. The audit log records `federation.profile_synchronized`, with how many fields changed but never what they hold, and `federation.groups_synchronized`, with the groups given and taken away.
- **A group the provider gave is taken away** when the claim no longer holds the value at a sign-in, when the person unlinks the provider, when you remove the mapping, within a minute, and when the provider is disabled with the policy `unlink`.
- **A member you added yourself stays**, even if the provider stops naming them. A member the provider added and you take out is given the group again at their next sign-in: change the mapping, or the claim at the provider.
- **Until the person signs in again**, they keep a group the provider would take away. For people who must lose access at once, end their sessions, or [disable the provider](disable-a-provider.md) with a policy.

> [!IMPORTANT]
> A mapping gives the group, and everything the group holds: its roles, its entries of access control lists, what claim mappers say of it. Map only values the provider's own administrators control, never a field a person types about themselves.

## Related

- [Keeping a person up to date](../../architecture/contexts/federation.md#keeping-a-person-up-to-date) and [groups from a provider](../../architecture/contexts/federation.md#groups-from-a-provider)
- [Identity providers in the administration interface](../../api/admin-api.md#identity-providers)
- [Give people custom attributes](../people/give-people-custom-attributes.md)
- [Disable a provider](disable-a-provider.md)
