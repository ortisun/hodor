# Administration

A tenant is administered in three ways: the admin console in a browser, for the people who run the tenant; the administration interface, for the programs they write; and `hodor-cli`, for the operators of the installation. This guide is for the administrators of a tenant who use the console, for those who decide how it protects itself, and for those who watch the tenant's security posture.

**Topics**

- [Protect the console: administrators' sessions, recent sign-ins and security keys](protect-the-console.md)
- [Keep break-glass accounts](keep-break-glass-accounts.md)
- [Grant support access to the platform's administrators](grant-support-access.md)
- [Read the security posture, and accept a finding as a known risk](read-the-security-posture.md)
- [Receive security alerts](receive-security-alerts.md)
- [Troubleshooting the console](troubleshooting.md)

The pages on how administration works, its concepts, a first administrator and its limits are not written yet; until they are, [the admin console](../../architecture/admin-console.md), [the administration interface](../../api/admin-api.md) and [the tenant context's command-line tool](../../architecture/contexts/tenant.md#command-line-tool) specify them, and [the first administrator](../../api/admin-api.md#the-first-administrator) says how a tenant gets one.

## Features of the console's protection

**A session of the console's own**
:   The console stops answering 15 minutes after its last use, or sooner if the tenant says so, and 12 hours after it started, while the person's account pages go on working. [Administrator sessions](../../architecture/admin-console.md#administrator-sessions)

**A recent sign-in before what cannot be undone**
:   Suspending a person, removing a factor, disabling a client, giving a role or changing a security policy needs a sign-in of the last five minutes. The server refuses without one, and the console asks for the password and the second factor again in a dialog, then does what was asked. [Recent authentication](../../architecture/admin-console.md#recent-authentication)

**Security keys and passkeys for administrators**
:   A tenant may require that its administrators sign in with a security key or a passkey, which a phishing page cannot relay, and the security posture names every administrator who has none. [The rule](../../architecture/admin-console.md#the-rule-of-a-security-key-or-a-passkey)

**Break-glass accounts that are never used silently**
:   Mark the accounts you keep sealed for an emergency: every sign-in of one is recorded, and the security posture reports it until you seal it again. [Break-glass accounts](../../architecture/admin-console.md#break-glass-accounts)

**No standing access for the platform**
:   The people who run the installation read your tenant only through a support grant you approve, for a reason, a time and permissions that only read, and every read they make is in your audit log. [Support grants](../../architecture/admin-console.md#support-grants)

**A security posture with a score**
:   Fifteen checks of how the tenant is configured, each finding named with the object to fix, a score from 0 to 100 with its trend over 30 days, the live signals of the last day and the latest administrative changes. A finding you choose to keep is accepted for up to 90 days, with a reason. [Read the security posture](read-the-security-posture.md)

**Alerts when it matters**
:   A role given, a key revoked, a policy published, a break-glass account used or the posture getting worse raises an alert, by email to your security contacts and to your webhooks. [Receive security alerts](receive-security-alerts.md)

**Every action in the audit log**
:   What an administrator does through the console is recorded with their user as the actor, as through the administration interface, and the start of each administrator session too. [The audit log](../audit/README.md)

## Common uses

- Your security team asks that an unattended console lock within ten minutes: set the idle limit to 10.
- A tenant holds payment data: require security keys or passkeys of its administrators, and check the posture until no administrator lacks one.
- An administrator leaves their desk with the console open: after the idle limit, whoever sits down must know the password and the second factor.
- Your identity provider is down and nobody can sign in: open the safe, sign in with a break-glass account, and seal it again afterwards.
- A person cannot sign in and the installation's support must look at their account: approve a grant of `users:read` and `audit:read` for an hour.
- An auditor asks how the tenant stands: show the posture's score, its trend, and the reason of every accepted finding.

## What is not built yet

Break-glass accounts, support grants, alerts and audit streams have no screen in the console yet: the administration interface and `hodor-cli` manage them, and the screens come with Issue-175. A platform administrator reads through a grant with the administration interface, not the console. An administrator who signs in only through an identity provider, or with a passkey alone, cannot prove who they are again inside the console: they sign out and sign in again.

## How to start

Read [protect the console](protect-the-console.md), then set the policy of your tenant.
