# Decision 0116: The security posture runs fourteen checks, each finding of which names one object; its score is 100 less the points of each failing check, kept once a day for a trend of 30 days; a finding may be accepted as a known risk for 1 to 90 days, with a reason, and returns when the acceptance ends

Status: Proposed. It builds Issue-171 of [Milestone 22](../product/epics.md#milestone-22-the-console-protects-itself), the third part of 0.7.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)).

## Context

Requirement-Console-07 asks for a security posture resource: checks computed by the server, findings with a severity and the objects they affect, the acceptance of a risk with a reason and an expiry, and a score. [The control plane](../design/control-plane.md#security-posture) draws its screen: the score with its trend over 30 days, the findings ordered by severity, live signals of the last 24 hours, and the recent changes of administrators. It lists eleven checks, each with the phase that brings it.

Three checks were built before this issue, each with the feature it reports: a client marked for access tokens through the browser ([Decision 0083](0083-the-mark-for-access-tokens-through-the-browser.md)), an administrator without a security key or a passkey ([Decision 0115](0115-administrators-sessions.md)), and a break-glass account used ([Decision 0117](0117-break-glass-accounts-and-support-grants.md)). They are computed when `GET /posture/findings` is asked, and nothing is stored. [Decision 0089](0089-confidential-clients-registered-without-pkce.md) left a check of the registration policy that lets confidential clients go without PKCE to this issue, and Decision 0117 left the check of a tenant with fewer than two break-glass accounts.

Building the rest raised these questions:

- **Which checks are built.** The epics ask for every check whose phase is built. Phases 1, 2 and 5 are; Phase 3's federation is built for OpenID Connect, GitHub, directories and SAML. The delivery of the audit log to a security event management system is [Issue-172](../product/epics.md#slice-alerts-epic-23)'s.
- **What a few of the design's checks mean in Hodor.** Hodor never links an account by an email address (Threat-Federation-01), so the design's check of an identity provider that does has nothing to find. Every client secret expires, so a secret with no expiry cannot exist. "A weakened setting" and "the recommended baseline" name no values. "Unused" names no record of use.
- **How the score is computed** from findings of different severities, and how many objects one check may name.
- **Where a trend comes from.** A score computed when it is asked has no past.
- **What an acceptance names**, how long it lasts, who may give it, and what it changes.
- **What the live signals count**, and what a recent administrative change is.
- **What Issue-172 needs** to alert when the posture gets worse.

## Decision

### The checks

The posture runs fourteen checks. Each finds one kind of case, and names one object in each finding. An object is a person, a client, a key version, an identity provider, a resource server or the tenant itself, by its type, its identifier and a name to show. A check's name and severity never change once released, since alerts and acceptances refer to them.

| Check | Severity | Finds |
|---|---|---|
| `administrator_without_phishing_resistant_factor` | High | A person who holds a role, may sign in and has no security key or passkey (Decision 0115) |
| `break_glass_account_used` | High | A break-glass account used since it was marked (Decision 0117) |
| `fewer_than_two_break_glass_accounts` | High | The tenant, when it marks fewer than two break-glass accounts |
| `binding_fails_open` | High | A resource server whose binding lets at least one action be allowed when its engine fails |
| `client_marked_for_browser_access_tokens` | Medium | A client marked for access tokens through the browser (Decision 0083) |
| `administrator_role_unused` | Medium | A person who may sign in, has held a role for more than 30 days and has not used it in the last 30 |
| `signing_key_past_rotation` | Medium | An active signing key version more than a day past its rotation date |
| `retired_signing_key_still_published` | Medium | A replaced signing key version still published more than a day after its overlap ended |
| `client_weakened_setting` | Medium | A confidential client of the authorization code grant that does not require PKCE, or any client whose refresh tokens live more than 90 days |
| `registration_without_pkce` | Medium | The tenant, when clients may register themselves and its registration policy lets confidential clients go without PKCE (Decision 0089) |
| `identity_provider_trusts_email` | Medium | An identity provider set to take every address it gives as vouched for |
| `password_policy_below_baseline` | Medium | The tenant, when its passwords may be shorter than 12 characters or passwords found in breach lists are accepted |
| `client_secret_expiring` | Low | A client whose last secret in force expires within 14 days |
| `session_lifetime_above_baseline` | Low | The tenant, when a session may stay idle more than 30 minutes or live more than 12 hours |

- **The baseline is the tenant's defaults.** A new tenant's passwords have at least 12 characters and are checked against breach lists, and its sessions idle out after 30 minutes and end after 12 hours. A setting looser than that is below the baseline; a stricter one is not.
- **A weakened client** goes without PKCE while it could use it, which a public client never may, or keeps a refresh token family for more than 90 days, three times the default. Each weakened setting of a client is named in its one finding.
- **A role is used** when its holder starts an administrator session in the console, or is the actor of an administrative change in the audit log: a record of a person or a workload that is not one of the records a sign-in, a token or a person's own account writes. A break-glass account is never reported as unused: not using it is what it is for. A person who only calls the administration interface with an access token and changes nothing is reported, since a program that reads should be a service account with an API key ([Decision 0033](0033-api-keys.md)).
- **A key gets a day.** The worker rotates a key version within minutes of its date; a version still active a day later, or still published a day after its overlap, says that rotation is not running.
- **The design's check of automatic linking by email** is replaced by `identity_provider_trusts_email`, the setting through which an address nobody vouched for becomes a person's verified address. The check of a failing delivery to a security event management system comes with Issue-172, which builds the delivery.
- **The checks read what the contexts already hold**, through their services, when the posture is computed. No context learns about the posture.

### The score

- **The score is 100 less the points of each failing check**: 20 for a check of severity high, 10 for medium and 5 for low, never below 0. A check fails when it has at least one finding that is not accepted.
- **A check counts once, whatever the number of objects it names.** The score says which practices the tenant does not keep; the findings say where. Ten weakened clients cost what one does, and the list names all ten.
- **The posture answers the counts beside the score**: the findings not accepted by severity, the accepted findings, and each check with its number of findings and of accepted ones. A tenant that fixes nine of ten clients sees the count fall while the score holds.

### The trend

- **The score is kept once a day for each tenant**, with the counts of that moment, as a row of the tenant: the day in UTC, the score, the findings by severity, the accepted findings, and the checks that failed. Every computation of `GET /posture` keeps the day's row as it computed it, so the day's row is its last computation.
- **The server computes the posture of every active tenant that has no row for the day**, once an hour, so a day nobody looked at still has its row. Several servers may do so at once: the last to write keeps the day.
- **`GET /posture` answers the trend**: the rows of the 30 days before today that exist, oldest first, and today's from the computation it answers. Writing the day's row removes the tenant's rows older than 30 days.

### Accepting a finding

- **An acceptance names one finding by its check and its object's identifier**, with a reason of 1 to 500 characters and a number of days from 1 to 90. It is in force from when it is given until those days have passed. An acceptance is given only for a finding the posture finds at that moment.
- **An accepted finding stays listed**, with its acceptance, and does not count in the score. **When the acceptance ends, the finding counts again**, if it still holds: nothing runs for this, as the posture is computed when it is asked. A finding that stopped holding is not listed, accepted or not; if it comes back while the acceptance is in force, it is accepted again.
- **One acceptance per finding.** Accepting a finding that has one replaces it, with the new reason and days, and a new identifier. Withdrawing an acceptance removes it, and the finding counts again at once. A tenant holds at most 500 acceptances, those that ended included; an ended one is removed when the finding is accepted again or the acceptance withdrawn, and when any acceptance is given 90 days or more after it ended.
- **Accepting needs the new permission `posture:write`**, which the tenant administrator role holds and the tenant auditor does not, and **a recent sign-in through the console**, as an action of level 2: an acceptance hides a risk from the score. Withdrawing needs the permission only, as it takes nothing away.
- **Giving and withdrawing are recorded**, as `tenant.posture_finding_accepted`, with the check, the object, the reason and the end, and `tenant.posture_acceptance_withdrawn`. An acceptance that ends records nothing, as the posture notices it when it is next computed.
- **The acceptances and the score's rows belong to the tenant context**, beside the tenant's settings; the checks and the score's arithmetic are rules of the posture kept in the tenant context's domain, which the administration interface calls with the findings it gathered.

### Signals and changes

- **`GET /posture/signals` counts the last 24 hours, hour by hour**: successful sign-ins, failed sign-ins, lockouts and step-ups from the audit log, refresh token reuse detected (a refresh token family revoked because a token was used twice), and authorization denials from the record of decisions, which records every denial unless its mode is `off`. Nothing is kept for them: they are counted when asked.
- **`GET /posture/changes` answers the latest 20 administrative changes** of the audit log, as `GET /audit-records` writes a record, so that each links to its record.
- **Both need `audit:read`**, as the findings do.

### What Issue-172 reads

- The day's row holds the failing checks, so a row worse than the previous one, by a check that failed and did not before or by a lower score, is what an alert on the posture getting worse compares. The hourly computation is where such an alert can be raised.

## Consequences

- A new tenant has a posture of 60 or less: its first administrator has no security key yet, and it has no break-glass accounts. The posture tells it what to do first.
- The posture of a tenant with many clients and people costs one read of each kind of object and a search of the audit log for each person who holds a role. It is computed when asked and once an hour, never on a request of anyone else.
- The answer of `GET /posture/findings` gains `accepted`, and `since` may be `null` for a finding of the tenant's settings, which keep no time of change. Its order becomes the severity, then the order of the checks, then the oldest first.
- A tenant that accepts every finding reaches 100, with every finding still listed and every acceptance in its audit log with its reason.
- The console's landing screen is the posture, and every administrator who opens it computes it.
- `hodor-cli` does not show the posture: it is the operators' tool, and the posture is the tenant's administrators'.

## Alternatives considered

- **A score that subtracts for each finding**: ten clients would take a tenant to zero for one practice, and a score that falls through the floor stops saying anything.
- **A score as the share of the checks' weights that pass**: the same order of tenants, and a number that moves when a check is added to Hodor while the tenant changed nothing.
- **Findings stored and closed by a job**: a second record of what the contexts already hold, which goes stale between runs, and which Decision 0117 already set aside for break-glass accounts.
- **Accepting a whole check rather than one finding**: one acceptance would hide every future client or person the check finds, which is the risk the posture exists to show.
- **Acceptances without an end, or of a year**: a risk accepted is a risk someone should look at again; 90 days is a quarter, the rhythm of access reviews.
- **The trend computed only when asked**: a tenant nobody looked at for a week would have no week, and an alert on the posture getting worse would wait for someone to look.
- **A check of the design's automatic linking by email**: it would never find anything, and a check that never fires reads as one that passes.
