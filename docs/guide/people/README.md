# People and their accounts

The people of a tenant are its users who sign in: they register or are created by an administrator, sign in on the tenant's hosted pages, and keep their own name, address, password and second factors on the account pages. This guide is for the administrators who look after those people, and for the people themselves.

**Topics**

- [Manage a person: suspend, reactivate, change and remove](manage-a-person.md)
- [Withdraw a person's consent](withdraw-a-consent.md)
- [Change an email address](change-an-email-address.md)
- [Give a temporary password](give-a-temporary-password.md)
- [Set the tenant's policies for people](set-the-policies-for-people.md)
- [Give people custom attributes](give-people-custom-attributes.md)
- [Offer codes by text message and HOTP tokens](offer-codes-by-text-message-and-hotp-tokens.md) (Issue-190)
- [Use risk signals and trusted devices](use-risk-signals-and-trusted-devices.md) (Issue-192, not built yet)
- [Answer a request about a person's data](answer-a-request-about-a-persons-data.md)
- [Manage your own account: sessions, applications, agreements, linked identities and your data](manage-your-own-account.md)
- [Security of people's accounts](security.md)
- [Troubleshooting](troubleshooting.md)

The pages on how signing in works, its concepts, a first sign-in, and the limits and monitoring of people are not written yet; until they are, [the authentication context](../../architecture/contexts/authentication.md) and [the identity context](../../architecture/contexts/identity.md) specify them, and [the quick-start](../../operations/quick-start.md) signs a first person in.

## Features of people's accounts

**A life an administrator manages**
:   Suspend a person, let them back in, change their name or username, and remove them for good, their sessions and tokens ended at once. [Manage a person](manage-a-person.md)

**Addresses proved before they are used**
:   A new email address, asked for by the person or by an administrator, becomes the account's only once the link sent to it is followed. [Change an email address](change-an-email-address.md)

**A way back in without email**
:   An administrator gives a temporary password, which the person replaces with their own before they are signed in. [Give a temporary password](give-a-temporary-password.md)

**The tenant's rules for everyone**
:   The length and history of passwords, how long sessions last, whether a second factor is required and whether anyone may register. [Set the tenant's policies for people](set-the-policies-for-people.md)

**Facts of your own about each person**
:   A schema of attributes, such as a department or an employee number, that administrators, SCIM, identity providers and the person fill in, and that tokens and conditions read. [Give people custom attributes](give-people-custom-attributes.md)

**An account each person looks after**
:   A person sees their sessions with their devices and the applications in each, signs one application out or ends a session, reads and withdraws what they agreed to, links the identity they have at another provider, downloads their data, asks for their account's deletion, and chooses the pages' language and appearance. [Manage your own account](manage-your-own-account.md)

**Phone numbers, codes by text message and HOTP tokens** (Issue-190)
:   A person adds a phone number, proved by a code texted to it, and signs in with a code or uses it as a second factor, in a tenant that turns each on for the countries it lists; a hardware token that shows a new code at each press is a second factor too. [Offer codes by text message and HOTP tokens](offer-codes-by-text-message-and-hotp-tokens.md)

**Risk signals and trusted devices** (Issue-192, not built yet)
:   A sign-in from a new device, a new country or a place too far from the last one is told apart, and the tenant's flow asks more of it, and less of a browser the person chose to trust; people see and forget their devices, and are told by email of a sign-in from somewhere new. [Use risk signals and trusted devices](use-risk-signals-and-trusted-devices.md)

**A person's data, given and erased**
:   Everything the tenant keeps about a person in one file, for the person or for an administrator answering them; a deletion asked by the person and carried out after the tenant's grace unless they sign in, or done at once by an administrator, erasing them from every part of Hodor. [Answer a request about a person's data](answer-a-request-about-a-persons-data.md)

**Everything in the audit log**
:   Each change is recorded with who made it: the administrator, the person, or the system for `hodor-cli`. [The audit context](../../architecture/contexts/audit.md)

## Common uses

- An employee leaves: remove them, or suspend them while their manager decides.
- A customer writes to ask what you keep about them, or to be forgotten: export their data, or remove them.
- A person married and changed their address: they change it on their profile page, or you do it for them.
- A person's mail does not arrive and they cannot recover their password: give them a temporary password over the telephone.
- Your security team asks for 15 characters at least and a second factor for everyone: set the password and second factor policies.
- People tire of a code at every sign-in: ask it only from a new device or a new country, and let them trust their own browser.

## What is not built yet

A person's data in other formats than JSON, or sent to another provider, is not scheduled.

## How to start

Sign in to the tenant's [admin console](../../architecture/admin-console.md) as an administrator, or get a token with [`hodor-cli admin bootstrap`](../../api/admin-api.md#the-first-administrator), then follow [manage a person](manage-a-person.md). Every task of this guide is done from the console, the administration interface or `hodor-cli`.

## Related

- [The administration interface](../../api/admin-api.md)
- [The hosted pages](../../architecture/hosted-pages.md)
- [Applications](../applications/README.md)
