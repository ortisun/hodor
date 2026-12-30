# People and their accounts

A person is a human user in one tenant. They may register, be created by an administrator, arrive through provisioning, or be created after a verified sign-in at an external identity provider. Their account holds identifiers, profile claims, credentials, linked identities, group and organization memberships, sessions and consents.

This guide serves tenant administrators who manage people and people who use Hodor's account pages.

## Account lifecycle

| State or action | Result |
|---|---|
| Create or register | Makes a user in the tenant under its registration and verification rules |
| Suspend | Prevents new use and ends active access under the lifecycle rules while preserving the account |
| Reactivate | Lets the person use the account again |
| Schedule self-deletion | Starts the tenant's grace period and can be cancelled by the person's return |
| Remove as administrator | Erases the account and ends its sessions and tokens immediately |

Use suspension when an investigation or later restoration is possible. Use removal only when the tenant is ready to erase the account from every Hodor context.

## First administrative workflow

1. Sign in to the tenant's console with a user-management role.
2. Open **Directory**, then **Users**.
3. Create a person or open an existing one.
4. Confirm identifiers, profile claims, custom attributes and current status.
5. Give only the roles and group memberships the person needs.
6. Check sessions, factors and consents before changing access.
7. Review the audit record after a sensitive action.

The exact actions are in [manage a person](manage-a-person.md).

## Task guides

- [Manage a person](manage-a-person.md)
- [Withdraw a person's consent](withdraw-a-consent.md)
- [Change an email address](change-an-email-address.md)
- [Give a temporary password](give-a-temporary-password.md)
- [Set the tenant's policies for people](set-the-policies-for-people.md)
- [Edit the sign-in flow](edit-the-sign-in-flow.md)
- [Give people custom attributes](give-people-custom-attributes.md)
- [Offer codes by text message and HOTP tokens](offer-codes-by-text-message-and-hotp-tokens.md)
- [Answer a request about a person's data](answer-a-request-about-a-persons-data.md)
- [Manage your own account](manage-your-own-account.md)
- [Security of people's accounts](security.md)
- [Troubleshooting](troubleshooting.md)

## Features of people's accounts

**Verified identifiers**
:   Hodor records whether an email address or other identifier was proved. A changed email address becomes active only after the required verification.

**Several sign-in methods**
:   A person can use a password, passkey, emailed code or link, authenticator application, security key, recovery code, supported phone method, HOTP token, or linked external identity according to tenant policy.

**Temporary recovery**
:   An administrator can issue a temporary password when ordinary recovery is unavailable. The person must replace it during the next sign-in.

**Tenant-wide policies**
:   Password strength and history, breached-password checks, lockout, session duration, registration, required second factor and account-deletion grace apply consistently at the server.

**A sign-in flow of the tenant's own**
:   Which steps people are asked, when a second factor is asked, which second factors they choose among, and which other ways in they are offered; checked, tried on people you name and on real sign-ins without changing any, published and rolled back. [Edit the sign-in flow](edit-the-sign-in-flow.md)

**Custom attributes**
:   A tenant defines typed attributes with edit rules and constraints. Administrators, provisioning and providers can fill them, token claim mappers can expose them, and authorization conditions can read them.

**Account self-service**
:   A person can manage sessions, credentials, linked identities, consents, language and appearance. They can download their data and ask for deletion.

**Traceable administration**
:   Every administrator, user and system change records the actor, target, client, address and time in the tenant's audit chain.

## Managing access safely

- Verify the target person's immutable identifier before a destructive action. Display names and email addresses can change.
- Suspend first when employment, ownership or incident facts are uncertain.
- Give a temporary password through a separate trusted channel and keep its lifetime short.
- Require a recent sign-in for credential removal, role changes and other sensitive actions.
- Never remove a factor without considering whether another sign-in and recovery method remains.
- Use groups for shared access and review inherited membership before adding a direct role.
- Keep sensitive custom attributes out of tokens unless the client and resource server require them.
- Review sessions and end those associated with a lost device or suspicious location.
- Export data before deletion only when the request and retention rules require it.

Read [security of people's accounts](security.md) for protections enforced by Hodor and responsibilities that remain with the tenant.

## What a person can manage

The hosted account pages let a signed-in person inspect and change their own account within tenant policy. They can end sessions and application access, withdraw consent, add or remove credentials, link providers, download data and request deletion. Some changes require a fresh proof of identity.

The administration console shows the wider tenant view, including status, roles, groups, organizations, sessions, factors and audit-related facts. The server checks permissions for every operation even when a screen or action is hidden.

## What is not built yet

A person's data export is JSON. Other export formats and direct transfer to another provider are not implemented.

## Related

- [Identity context](../../architecture/contexts/identity.md)
- [Authentication context](../../architecture/contexts/authentication.md)
- [Credential context](../../architecture/contexts/credential.md)
- [Hosted pages](../../architecture/hosted-pages.md)
- [Administration interface](../../api/admin-api.md)
