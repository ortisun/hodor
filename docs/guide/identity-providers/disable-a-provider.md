# Disable a provider

Disabling a provider stops every sign-in through it at once. You choose what happens to the people already linked to it: they keep their sessions, they lose them, or they are unlinked from it as well ([disabling a provider](../../architecture/contexts/federation.md#disabling-a-provider), [Decision 0130](../../decisions/0130-providers-lifecycle-and-what-they-say.md)). Disable a provider you stop using, one whose registration was compromised, or one an organization you served has left.

![Applying a provider's disable policy, between an administrator, Hodor's server and worker, and the tenant's provider, links, sessions and audit log: the administrator disables the provider with a policy; the server stores the status and the run of the policy; the worker finds the run, takes the next people linked to the provider, ends their sessions and grants, and records the end of the run](../../images/diagrams/federation-disable-policy.svg)

1. You disable the provider, with a policy.
2. Hodor disables it and records the run of the policy. Nobody signs in through it from then on.
3. Within ten seconds, `hodor-worker` finds the run.
4. It takes the next 100 people linked to the provider.
5. It ends their sessions and revokes their grants, and under `unlink` removes their links and the groups the provider gave them. It repeats steps 4 and 5 until nobody is left.
6. The audit log records that the policy was applied, and to how many people.

## The policies

| Policy | Sessions and tokens of its people | Their links to it | The groups it gave them |
|---|---|---|---|
| `keep` | Kept: they stay signed in, and their applications keep their refresh tokens | Kept | Kept |
| `end_sessions` | Every session of each person ends, whatever it was signed in with, and every grant is revoked with its refresh and access tokens. Their applications are told the sessions ended | Kept: enable the provider again and it signs them in again | Kept |
| `unlink` | As `end_sessions` | Removed | Taken away |

People keep their accounts under every policy. A person who has a password or a passkey signs in again with it. Under `unlink`, a person who signed in only through this provider has no way in left: they set a password through password recovery, if your tenant offers it, or you give them one.

## Before you begin

- A token whose role holds `identity-providers:write` in your tenant, such as `tenant_administrator`. In the console, a sign-in of the last five minutes.
- The provider's identifier or alias: `hodor-cli provider list --tenant acme`.

## To choose a provider's policy in advance

The provider's **disable policy**, `on_disable`, is what disabling it does unless you say otherwise. It is `keep` until you change it:

```bash
hodor-cli provider change --tenant acme --alias corporate --on-disable end_sessions
```

or `{"on_disable": "end_sessions"}` in a `PATCH` of the provider. Whoever disables the provider later, in a hurry, applies what you decided.

## To disable a provider

```bash
hodor-cli provider disable --tenant acme --alias corporate --policy end_sessions
```

or:

```bash
curl -s -X POST 'http://localhost:8080/tenants/acme/api/v1/administration/identity-providers/<the provider identifier>:disable' \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"policy": "end_sessions"}'
```

Leave the policy out to apply the provider's own. The answer is the provider, `200`, with `"status": "disabled"` and its `policy_run` while the worker applies the policy:

```json
"policy_run": { "policy": "end_sessions", "started_at": "2026-12-06T09:00:00Z", "people": 300 }
```

`policy_run` is `null` again once every person was reached. In the console, **Disable** on the provider's page asks for the policy, the provider's own chosen, and for its alias typed in full.

## To end the sessions of a provider you already disabled

Disable it again with the stronger policy:

```bash
hodor-cli provider disable --tenant acme --alias corporate --policy end_sessions
```

A provider disabled with `keep` starts the run of `end_sessions` or `unlink`; disabling again with `keep` changes nothing.

## What changes

- **At once**: nobody signs in through the provider, and it is no longer offered on the sign-in page or by your routing rules.
- **Within seconds**, under `end_sessions` and `unlink`: its people's sessions end, a hundred people at a time, and their applications are told by back-channel logout.
- **In the audit log**: `federation.provider_disabled` with the policy, `session.revoked` with the reason `provider_disabled` for each session, under `unlink` a `federation.identity_unlinked` with `through` `provider_disabled` for each link, and at the end `federation.provider_policy_applied` with how many people it reached.
- **Enabling the provider again** stops a run that has not finished. What it ended stays ended, and links it removed stay removed: those people link the provider again from their account page.

> [!IMPORTANT]
> `end_sessions` ends every session of a person linked to the provider, including those they started with a password. If your own administrator account is linked to it, your console session ends too.

## Related

- [Disabling a provider](../../architecture/contexts/federation.md#disabling-a-provider)
- [Identity providers in the administration interface](../../api/admin-api.md#identity-providers)
- [Keep people's profiles and groups up to date from a provider](keep-people-up-to-date.md)
- [Manage your own account](../people/manage-your-own-account.md), where a person links a provider again
