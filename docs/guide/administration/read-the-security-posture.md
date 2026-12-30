# Read the security posture

The security posture tells you whether your tenant is configured safely and whether anything is wrong right now. Hodor runs seventeen checks against what the tenant holds, lists what each finds, and sums it up in a score from 0 to 100 with its trend over 30 days ([the security posture](../../api/admin-api.md#the-security-posture), [Decision 0116](../../decisions/0116-the-security-posture-completed.md)). The score is a summary; the findings are what you act on.

## Before you begin

- A person of the tenant whose role holds `audit:read` to read the posture, such as `tenant_auditor` or `tenant_administrator`; `posture:write`, which only `tenant_administrator` holds, to accept a finding.
- Through the console, accepting a finding needs a sign-in of the last five minutes; the console asks for it.

## To read the score

In the console, open **Security posture**, the first screen. Through the administration interface:

```bash
curl -s http://localhost:8080/tenants/acme/api/v1/administration/posture \
  -H "Authorization: Bearer <the token>"
```

```json
{
  "score": 60,
  "computed_at": "2026-12-04T10:15:02Z",
  "findings": { "high": 2, "medium": 0, "low": 0, "accepted": 0 },
  "checks": [
    { "check": "administrator_without_phishing_resistant_factor", "severity": "high", "findings": 1, "accepted": 0 },
    { "check": "fewer_than_two_break_glass_accounts", "severity": "high", "findings": 1, "accepted": 0 }
  ],
  "trend": [{ "day": "2026-12-04", "score": 60 }]
}
```

Each check that finds something costs points once, however many objects it finds: 20 for a check of severity high, 10 for medium, 5 for low. A new tenant usually starts at 60: its first administrator has no security key yet, and it has no break-glass accounts.

The trend has one score a day, the last computed that day. Hodor computes every active tenant's posture at least once a day, so a day nobody looked at still has its score.

## To read the findings

```bash
curl -s http://localhost:8080/tenants/acme/api/v1/administration/posture/findings \
  -H "Authorization: Bearer <the token>"
```

Each finding names its `check`, its `severity`, a `summary` of why it matters, the `object` it is about, what it found in `detail`, who set it when Hodor knows, and since when. What to do about each:

| Check | What to do |
|---|---|
| `administrator_without_phishing_resistant_factor` | Have the person add a security key or a passkey on their account's security page, or take their role away. To require one, see [protect the console](protect-the-console.md) |
| `break_glass_account_used` | Find out who used it, change its credentials, seal them again and mark it again: [keep break-glass accounts](keep-break-glass-accounts.md) |
| `fewer_than_two_break_glass_accounts` | Mark two persons as break-glass accounts: [keep break-glass accounts](keep-break-glass-accounts.md) |
| `binding_fails_open` | Empty the actions that fail open of the resource server's binding, or mark it sensitive ([bindings](../../api/admin-api.md#bindings)) |
| `client_marked_for_browser_access_tokens` | Remove the client's mark for access tokens through the browser once the application uses the code flow |
| `administrator_role_unused` | Take the role away from the person; give it back when they need it |
| `signing_key_past_rotation`, `retired_signing_key_still_published` | Check that `hodor-worker` runs and rotates keys; rotate the signing key by hand with `POST /keys/sig:rotate` meanwhile |
| `client_weakened_setting` | Turn `require_pkce` on for the client, or shorten its refresh token lifetime to 90 days or less |
| `registration_without_pkce` | Turn `confidential_clients_without_pkce` off in the client registration policy, unless the tenant runs the conformance suite |
| `identity_provider_trusts_email` | Turn `trusts_email` off for the provider, unless it vouches for every address it gives |
| `domain_verification_failing` | Find out why the domain's record is no longer found, from `detail.outcome`, and publish it again, or release the domain if the tenant no longer uses it. When `detail.outcome` is `lookup_failed`, the resolver failed, not the record: ask the operator; the domain keeps its state: [verify a domain](../tenants/verify-a-domain.md#if-a-verified-domain-starts-failing) |
| `flow_method_turned_off` | Turn the method on again, or [publish a version of the sign-in flow](../people/edit-the-sign-in-flow.md) without it |
| `password_policy_below_baseline` | Raise the minimum length to 12 and reject passwords found in breach lists |
| `client_secret_expiring` | Give the client a new secret and put it in the application before the old one expires |
| `session_lifetime_above_baseline` | Lower the session policy's idle limit to 30 minutes and its lifetime to 12 hours |
| `audit_stream_failing` | Find why the receiver refuses: the stream's `last_error` says it. Fix the receiver, then ask for an attempt at once with `POST /audit-streams/{stream_id}:retry`; the stream sends every record it held, in order ([stream the audit log](../audit/stream-the-audit-log.md)) |

A finding is gone from the next answer once what it names no longer holds.

## To accept a finding as a known risk

Some findings you know about and choose to keep for a while: a client marked for access tokens through the browser that is retired next month, an administrator who is waiting for their security key. Accept the finding, with the reason and the number of days, from 1 to 90:

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/posture/acceptances \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"check": "client_marked_for_browser_access_tokens",
       "object_id": "0193f1d0-5b6a-7c2d-9e1f-3b5a6c7d8e9f",
       "reason": "The billing page is retired in January; its client goes with it",
       "days": 7}'
```

In the console, choose **Accept the risk** on the finding. The finding stays listed, dimmed, with your reason and its end, and no longer counts in the score. When the days have passed, it counts again by itself. Accepting it again replaces the acceptance; a finding has one at most.

An acceptance names one finding. The next client or person the same check finds is reported, accepted or not.

## To withdraw an acceptance

```bash
curl -s -X DELETE http://localhost:8080/tenants/acme/api/v1/administration/posture/acceptances/0193f3aa-1d2e-7f3a-8b4c-5d6e7f8a9b0c \
  -H "Authorization: Bearer <the token>"
```

The finding counts again at once. `GET /posture/acceptances` lists the acceptances in force and those that ended in the last 90 days.

## Live signals and recent changes

The posture screen also shows what happened in the last 24 hours, hour by hour: sign-ins that succeeded and failed, lockouts, step-ups, refresh tokens used twice, and authorization denials, from `GET /posture/signals`. Below them are the latest changes administrators and workloads made, from `GET /posture/changes`, each opening its record in the audit log. An administrator's export of a person's data is not among them: it changes nothing, and it is still recorded in the audit log as `identity.personal_data_exported`, with the administrator as the actor.

## Related

- [The security posture](../../api/admin-api.md#the-security-posture), every check, its object and its detail
- [The security posture in the console](../../architecture/admin-console.md#the-security-posture)
- [Troubleshooting the console](troubleshooting.md)
