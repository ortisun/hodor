# Administration

Hodor has three administration surfaces. The browser console supports day-to-day tenant work, the administration interface supports automation, and `hodor-cli` supports platform operations and commands that need local keys or database access.

This guide focuses on protecting tenant administration and responding to security findings.

## Choose an administration surface

| Surface | Use it for | Authentication and scope |
|---|---|---|
| Administration console | Interactive tenant management | A person's tenant session, an administrator session and server-enforced permissions |
| Administration interface | Repeatable tenant automation | An administrator access token or scoped API key |
| `hodor-cli` | Migrations, tenant lifecycle, initial bootstrap, signed policy publication and operational checks | Direct configuration and database access appropriate to the command |

The server authorizes every operation. A hidden console action does not replace the permission check.

## Secure a new tenant

1. Bootstrap the first administrator and add a second independent administrator.
2. Set the administrator-session idle limit.
3. Require phishing-resistant sign-in when the tenant's risk warrants it.
4. Create and test at least two break-glass accounts, then seal their credentials.
5. Name security contacts and enable the required alerts.
6. Review the security posture and resolve high-severity findings.
7. Confirm audit retention, export and external-stream requirements.
8. Test support access with a short, read-only grant if the operating model needs it.

Start with [protect the console](protect-the-console.md).

## Task guides

- [Protect the console](protect-the-console.md)
- [Keep break-glass accounts](keep-break-glass-accounts.md)
- [Grant support access](grant-support-access.md)
- [Read the security posture](read-the-security-posture.md)
- [Receive security alerts](receive-security-alerts.md)
- [Troubleshoot the console](troubleshooting.md)

The full catalog of screens and permission requirements is in [the admin console architecture](../../architecture/admin-console.md#screens).

## Features of administration

**Administrator sessions**
:   The console maintains an administrative scope beside the person's ordinary tenant session. It has an idle limit and a 12-hour absolute limit.

**Recent authentication**
:   Sensitive operations require a sign-in from the last five minutes. The server requests a step-up before completing the operation.

**Phishing-resistant policy**
:   A tenant can require a security key or passkey for administrators. The console guides an administrator without one to the enrollment page.

**Break-glass accounts**
:   A marked emergency account records every sign-in, step-up and bootstrap-token use. Its use remains visible in the security posture until the tenant handles it.

**Time-bounded support grants**
:   A platform administrator requests specific read permissions for a reason and duration. A tenant administrator approves them, and every read through the grant enters the tenant's audit log.

**Security posture**
:   The posture combines configuration checks, recent signals and administrative changes into findings and a score. An accepted risk has a reason and an expiry.

**Security alerts**
:   Important role, key, policy, break-glass and posture events can notify security contacts and webhooks.

## The dangerous-action model

The console classifies operations by consequence. Higher-risk actions require explicit confirmation, a typed name, recent authentication, or a combination of them. The server applies the recent-authentication requirement to its operation catalog.

If the console's administrator session expires, the next protected request receives a reauthentication response. The console starts an in-place step-up and retries the original action only after the proof succeeds.

An administrator who signs in solely through an external provider, or with a passkey alone, may be unable to complete an in-console step-up that requires another supported method. In that case, they sign out and complete a fresh sign-in.

## Operational checklist

- Give administrators individual accounts and roles. Avoid shared everyday credentials.
- Keep emergency accounts separate from ordinary administrator accounts.
- Require phishing-resistant authentication for high-value tenants.
- Review administrators, their factors and their roles on a schedule.
- Make support grants read-only, narrowly scoped and short-lived.
- Treat posture acceptance as a documented temporary risk decision, with an owner and expiry.
- Route alerts to a monitored destination and test both email and webhook delivery.
- Keep automation credentials scoped to the exact administration permissions and application they require.
- Investigate unexpected administrator-session starts, step-ups and break-glass use in the audit log.

## What is not built yet

A platform administrator uses the administration interface when reading through a support grant. The tenant console does not become a cross-tenant platform console.

## Related

- [Admin console architecture](../../architecture/admin-console.md)
- [Administration interface](../../api/admin-api.md)
- [Audit log](../audit/README.md)
- [People and their accounts](../people/README.md)
- [Threat model](../../security/threat-model.md)
