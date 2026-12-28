# Decision 0117: A tenant marks its break-glass accounts, and every sign-in, step-up or token of one is recorded, counted and reported on the posture until the account is marked again; a platform administrator reads a tenant only through a support grant the tenant approved, for a reason, a time and read permissions, at the tenant's own interface, each read recorded in the tenant's audit log

Status: Proposed. It builds Issue-170 of [Milestone 22](../product/epics.md#milestone-22-the-console-protects-itself), the third part of 0.7.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)).

## Context

Two requirements of the console were left for this issue:

- **Requirement-Console-06**: break-glass administrator accounts are marked as such, and any use of one raises a high-severity finding and an alert. A break-glass account is an account kept for the day every other way in has failed: its password and second factor are sealed away, and nobody uses it on an ordinary day. Its use is therefore a fact someone must look at, whether it was the emergency it is kept for or someone who found the envelope.
- **Requirement-Console-08**, a Blocker: platform administrators reach a tenant's data only through time-boxed, reasoned support grants, visible to the tenant and audited. The [multi-tenancy model](../architecture/multi-tenancy.md#model) and [Decision 0005](0005-tenant-and-organization.md) have always said that a platform administrator, an administrator of the system tenant, has no standing access to a tenant's data. Until now that was true because nothing let them in at all: the platform's administrators could delete a tenant and read the report of its purge, and nothing more.

[Decision 0115](0115-administrators-sessions.md) foresaw that both would be "administrator sessions with more facts". Building them raised these questions:

- **What counts as a use of a break-glass account.** The console's administrator session is one way in; the account pages, an application's sign-in, a step-up, and an access token issued by `hodor-cli admin bootstrap` are others.
- **How long the finding lasts.** The posture computes its findings when it is asked and stores nothing. A use is a moment, not a state that holds.
- **Who raises the alert.** Alerts on administrative activity, a break-glass account used among them, are [Issue-172](../product/epics.md#slice-alerts-epic-23)'s, which builds the channels that send them.
- **Where a support grant lives.** It is asked from the system tenant and approved in another tenant. Every tenant's rows are kept apart by row-level security, and a grant must be readable by both sides without opening one tenant to the other.
- **How a platform administrator reads through a grant.** The administration interface knows a caller by an access token of its own tenant; a token of the system tenant is unknown anywhere else, as it should be. The console recognizes a person by the session cookie of the tenant in the address, which a session of the system tenant never sends to another tenant.
- **What a grant may allow.** The requirement says "reach tenant data"; the epics say "every read audited".
- **Who must approve.** The epics say the tenant approves; a second approver is Milestone 31's.

## Decision

### Break-glass accounts

- **A break-glass account is a person of the tenant marked as one**, with the reason the tenant keeps it, who marked it and when. The mark belongs to the identity context, beside the person. A service account or an agent cannot be marked. A tenant marks at most ten.
- **Every way of proving who one is counts as a use:** a sign-in completed by the account, wherever it starts, its step-up, and an access token `hodor-cli admin bootstrap` issues for it. A use is recorded at the moment it happens, in the authentication context's completion of a sign-in or a step-up and in the command, as `identity.break_glass_account_used`, with how and, for a sign-in or a step-up, the session. A use that cannot be recorded fails the sign-in: the use of a break-glass account is never silent.
- **The mark counts the uses since it was set**, with the first and the last. The posture's check `break_glass_account_used`, of severity `high`, finds each break-glass account used since it was marked. **The finding stays until an administrator marks the account again**, which is what is done after a use: the credentials are changed and sealed again, and the mark set again with the reason, which puts the count back to zero. Taking the mark away also ends the finding, and is itself recorded.
- **The alert is Issue-172's.** This issue records `identity.break_glass_account_used` in the tenant's audit log and outbox, which is what Issue-172 alerts on, by webhook and by email to the tenant's security contacts. Until it is built, the use is in the audit log and on the posture.
- **"Fewer than two break-glass accounts"**, the other half of the design's check, is a check of the posture like the rest, and comes with [Issue-171](../product/epics.md#slice-administrators-epic-12), which completes the posture's checks.
- **Marking, marking again and taking a mark away need a recent sign-in** through the console, as actions of level 2: removing a mark silences the next use.

### Support grants

- **A support grant is a row of the tenant it reaches**, under that tenant's row-level security, kept by the tenant context: who asked, by their identifier in the system tenant and their address; the reason; the scope; how long it lasts once approved; and its answers. The tenant reads it like any of its own rows. The system tenant keeps no copy: a platform administrator reads the grants of one tenant at a time, by its slug, through the same crossing the deletion of a tenant uses ([Decision 0110](0110-deleting-a-tenant.md)), where the tenant comes from the directory and the request comes from inside the system tenant.
- **A grant goes from asked to approved, denied, ended or expired.** A platform administrator asks, from the system tenant, with a reason, a scope and a number of minutes from 15 to 480. The tenant's administrator approves it as asked or denies it; an answer is given within 24 hours or the request expires. An approved grant is in force from its approval for the minutes asked, and the tenant ends it at any moment; the platform administrator may withdraw a request or end a grant too. Nothing makes an ended, denied or expired grant good again: support asks anew.
- **The scope is a set of permissions that only read**, those of the tenant auditor role but `tenants:read` and `support-grants:read`. A grant never changes anything, never gives a secret the interface does not give an auditor, and never reaches an operation that needs a recent sign-in, such as exporting the audit log.
- **A platform administrator reads at the tenant's own administration interface**, at the tenant's address and paths, with their access token of the system tenant and the header `Hodor-Support-Grant` naming the grant. The tenant of the request still comes from its path. The token is checked in the system tenant, which the server finds in the directory and never takes from the request, with the person's permission `support-grants:write` there; the grant is then looked up in the tenant of the path, so a grant of another tenant is unknown here. The grant must be in force, asked by this same person, and its scope must hold the permission of the operation, which must be a read. Every refusal of a good token says the same, `403` with `admin.support_grant_not_in_force`, whether the grant does not exist here, is another person's, or has ended.
- **Every read is recorded in the tenant's audit log before it is answered**, as `tenant.support_grant_used`, with the grant, the operation and the path, and the platform administrator as the actor, by their identifier in the system tenant, as `tenant.deletion_scheduled` already does. A read whose record cannot be written is not answered.
- **The asking, the answers and the end are recorded in the tenant's audit log** too: `tenant.support_grant_requested`, `tenant.support_grant_approved`, `tenant.support_grant_denied` and `tenant.support_grant_ended`.
- **Two new permissions**: `support-grants:read`, to see grants, and `support-grants:write`, to answer and end them in a tenant, and in the system tenant to ask for, withdraw and use them. The tenant administrator role holds both, and the tenant auditor the first.
- **Approving a grant needs a recent sign-in** through the console, as an action of level 2; denying and ending one does not, since they only take access away.
- **`hodor-cli tenant support-grants` lists a tenant's grants, and `hodor-cli tenant end-support-grant` ends one**, as Hodor itself, for the operator who must cut the platform's access at once. Asking and approving are not commands: they belong to people who sign in.

## Consequences

- A platform administrator without a grant reads nothing of a tenant: their token is unknown in it, and a grant is needed for it to be checked at all. A grant of one tenant reads nothing of another, since it is found only under the row-level security of the tenant in the address.
- The tenant sees every grant asked of it, answers it, and finds each read in its own audit log, with the path read. The platform's own audit log records none of it; the tenant's is the record that matters to the tenant, and it is the one the requirement asks for.
- A support engineer reads through the administration interface or a program, not through the console: the console of a tenant recognizes only that tenant's sessions. The console's screens for a tenant's grants and its break-glass accounts come with Issue-175, which gives every operation of the interface a form.
- A break-glass account that signs in into an application, not the console, still raises the finding: that is a use too.
- A tenant that keeps its break-glass accounts as it should sees no finding until one is used, and sees it until it marks the account again after the use.
- `identity.break_glass_account_used` is written in the same place every other event is, so Issue-172 alerts on it without any change here.

## Alternatives considered

- **A break-glass use as a stored finding, acknowledged by a button**: a second record of what the mark already says, and Issue-171's acceptance of a finding is the general way to accept a risk. Marking the account again is what a tenant must do after a use anyway.
- **Counting only the console's administrator sessions as uses**: a break-glass account that signs in to the account pages, or to an application, would be silent.
- **A grant kept in the system tenant, with a copy in the tenant**: two records of one fact, kept equal across two tenants' row-level security, for a listing across tenants nobody asked for.
- **Reading through a path of the system tenant**, such as `/tenants/system/api/v1/administration/support-grants/{grant}/…`: the grant's tenant would come from the grant itself, found across every tenant, and the server would have to serve another tenant's data under the system tenant's address.
- **Opening the tenant's console to a platform administrator**: the console would have to accept a session of another tenant, which is what keeps one tenant's console from another's people.
- **Grants that change things**: support that must change a tenant's settings asks the tenant's administrator to do it, or uses `hodor-cli`, which an operator of the installation runs and the audit log records as Hodor itself.
