# Decision 0127: When an identity of a provider arrives with an address an account of the tenant has, the person proves that account in the same sign-in with its own way in, and the identity is linked when the sign-in completes; a provider links by itself only for the domains an administrator names for it, verified by the tenant, into an account whose address Hodor verified and that holds no link of a provider not trusted for that domain; every link and unlink records how it was proved

Status: Accepted (requested by the project owner's coordinator on 2026-12-05, with the trade-off that a person proves the account only with a password, a passkey or a provider already linked, never with a code or a link by email). It builds Issue-183 of [Milestone 24](../product/epics.md#milestone-24-every-provider-and-the-way-to-the-right-one), the first part of 0.8.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)), on the verified domains of [Decision 0123](0123-verified-domains.md).

## Context

Requirement-Federation-06 asks for account linking only with proof of control, and for automatic linking by email only under an explicit policy, with an address verified by a provider trusted for its domain. Threat-Federation-01 is the takeover that linking on an address alone allows; Threat-Federation-02 is pre-hijacking, an account made in advance with someone else's address that captures them when they arrive through a provider.

Before this decision a sign-in through a provider never touched an existing account: an identity whose address an account has was refused, and the person was told only that it did not work ([who the person is](../architecture/contexts/federation.md#who-the-person-is)). [Decision 0119](0119-the-account-pages-completed.md) let a person who is signed in link a provider from the account page, and kept the last way in. [Decision 0125](0125-routing-and-home-realm-discovery.md) left one consequence open: a person of a routed domain who registered with a password keeps the account, cannot use the password while the rule holds, and has no way to link it to the organization's provider.

The epics say what Issue-183 holds: at a collision the person proves the existing account, then the link is made; automatic linking only under the provider's explicit policy, for an address the provider verified and a provider trusted for that domain; protection against an account made in advance with someone else's address; unlinking never removes the last way in. Its acceptance: no path links on an email address alone; an account made in advance cannot capture the provider's person; every link and unlink is audited with how it was proved.

Building it raised these questions:

- **What proves the existing account.** A code or a link by email proves the mailbox, and the provider has just vouched for that same mailbox. A proof by email would be a link on the address alone.
- **Where the proof happens.** A page of its own that asks for a password would repeat the sign-in without its second factor, its limits on guessing, its lockout or its routing.
- **What "a provider trusted for that domain" is.** A provider cannot be trusted for a domain the tenant never proved it controls; a domain verified by the tenant is the only one Hodor knows to be the tenant's.
- **What an account made in advance is in Hodor.** Registration creates an account only after its mailbox is proved, and a changed address becomes a login identifier only once it is proved, so nobody registers with another person's address. An account still holds an address nobody proved when an administrator or a provisioning client created it, and holds a proved address on the word of a provider set to trust every address it gives.
- **What the person is told.** Telling someone that an account has an address tells them something about the tenant.

## Decision

### Linking at a sign-in, after the person proves the account

- **A collision is an identity that is not linked, whose provider vouches for its address, and whose address is a login identifier of a user of the tenant.** It is looked for whether or not the provider creates users: a provider that creates nobody still links people who prove their accounts. Vouching is as before: `email_verified` exactly `true`, or a provider set to trust email.
- **At a collision that does not link by itself, Hodor keeps a pending link for the sign-in**: the provider, the subject and the user, for ten minutes. The step is refused as before, counted against the sign-in like a rejected step, and recorded as `federation.sign_in_refused` with the reason `email_belongs_to_a_user`. A pending link kept again for the same sign-in replaces the first.
- **The answer tells the page that a link waits**, with the provider's alias and display name and nothing else: the address and the account are not named. The page asks the person to sign in to their account in the same sign-in.
- **The link is made when the sign-in completes**, in the authentication context's last step, through a port, `SignInCompletion`, that the federation context implements: after every step the account asks, its second factor included, was satisfied, after the person was found allowed to sign in, and before the session is answered. It is made when the sign-in completes as the user of the pending link, unexpired, and with one of **the account's own ways in**: its password, one of its passkeys, or a provider already linked to it.
- **A code or a link by email does not prove the account.** It proves the mailbox, which the provider vouched for already. A sign-in that completes with nothing else completes, and no link is made.
- **Anything else makes no link**: a sign-in that completes as another person, a pending link that expired, or an identity linked to someone meanwhile. Each is recorded in `federation.link_refused` with its reason, `another_person`, `not_proved`, `expired` or `already_linked`, and the sign-in completes as it would have without it.
- **A pending link is used once**: completing the sign-in takes it away before anything is checked. One never finished is removed by the worker once expired, as the job `pending_links` of the cleanup.
- **A routing rule still holds.** A person whose domain a rule keeps from Hodor's own ways cannot prove the account with its password or passkey; they prove it with a provider already linked, or the tenant turns on automatic linking for the organization's provider, below.

### Automatic linking, under the provider's explicit policy

- **A provider has automatic linking domains**, none unless an administrator names them: at most 20 domain names, each once, written as [the names of verified domains](../architecture/contexts/tenant.md#names-of-domains) are. Naming a domain is the administrator's statement that this provider is authoritative for the addresses of that domain, and the explicit policy the requirement asks for. It is a setting of the provider, changed with the provider and recorded in `federation.provider_changed`.
- **At a collision, the identity is linked by itself when all of these hold**, and a pending link is kept otherwise:
  1. the domain of the address, after its last `@`, lowercased and without a final dot, is one of the provider's automatic linking domains;
  2. the tenant holds that domain verified, `verified` or `failing` in [Decision 0123](0123-verified-domains.md)'s words, read from `platform.verified_domain` under its own identifier;
  3. the provider vouches for the address;
  4. the account's address is verified in Hodor: its owner proved the mailbox, by registering, recovering a password or confirming a change of address, or the provisioning client or the provider that gave the account vouched for it. An address an administrator typed when creating a person is not verified until its owner recovers a password;
  5. the account may sign in;
  6. every link the account already has is to a provider whose automatic linking domains name the same domain.
- **The link and the sign-in are one**: the identity is linked in the unit of work that marks it used, and the person is signed in as the account.
- **A Microsoft provider that lets in any organization links nobody by itself**: any organization at Microsoft can give its people any address, so naming a domain for it is refused. So is naming one for a Facebook or a LinkedIn provider, where anybody registers with any address ([Decision 0126](0126-facebook-linkedin-and-gitlab.md)). Apple's private relay never matches a domain the tenant verified.

### Accounts made in advance

- **Automatic linking never enters an account whose address nobody proved** (condition 4), and **never one that holds a link of a provider not trusted for the domain** (condition 6). The second is the account a provider set to trust every address made with someone else's address: it holds that provider's link, so the trusted provider of the domain does not join it.
- **Linking by proof needs the account's own way in.** The person the provider vouches for is asked to sign in to the account; someone who made that account in advance holds its password or its link, the person does not, and nothing is linked. Proving the mailbox is never enough.

### The last way in, and the record of each

- **Unlinking is only the person's**, on the account page, after a sign-in of the last five minutes, and is refused with `federation.last_way_in` when no password, no passkey and no other link would be left ([Decision 0119](0119-the-account-pages-completed.md)). The federation context's use case that removed a link with no such check, used by no interface, is removed, so that no path removes a last way in.
- **Every link records how it was proved**, in `federation.identity_linked`, beside `through`, as `proof`:

| `through` | `proof` | When |
|---|---|---|
| `sign_in` | `new_person` | The sign-in created the person, linked to the identity; there was no account to prove |
| `sign_in` | `password`, `passkey` or `another_provider` | A collision, proved by the account's own way in that completed the sign-in |
| `sign_in` | `trusted_domain` | A collision linked by itself, under the provider's automatic linking domains |
| `account_page` | `recent_sign_in` | The person linked it from the account page, signed in within five minutes, after the provider's own proof |

- **Every unlink records how it was proved**, in `federation.identity_unlinked`: `through` `account_page` and `proof` `recent_sign_in`.

## Consequences

- A person who registered with a password and then signs in through a provider with the same address is asked to sign in to the account, and is linked once they do; before, they were refused.
- An organization that verifies its domain and names it on its provider moves its people's existing accounts to the provider as each signs in, without asking them anything, when those accounts' addresses were proved. Decision 0125's open consequence is closed.
- The answer to a provider's callback can say that an account has the address the provider vouched for, to the person the provider vouched for. A provider set to trust every address, wrongly, lets anyone learn that; the security posture already reports such a provider (`identity_provider_trusts_email`).
- A person whose account's only proof is a code by email cannot link at a sign-in; they set a password through recovery first, or link from the account page once signed in.
- One more table, `federation.pending_link` (migration 0185), under row-level security, erased with the person and cleaned up by the worker; one more column of `federation.identity_provider`, `automatic_linking_domains` (migration 0184); one more port of the authentication context; one more field of the sign-in answer, `link`; one more cleanup kind, `pending_links`.
- `federation.identity_linked` and `federation.identity_unlinked` always carry `proof`, and `identity_unlinked` always carries `through`.

## Alternatives considered

- **A page of its own that asks the account's password.** Set aside: it would go around the account's second factor, its limits on guessing and its routing, or repeat them. The sign-in already is the proof.
- **Proving the account by a code sent to the address.** Set aside: it proves what the provider vouched for already, which is linking on the address alone.
- **Automatic linking by a flag on the provider, for every address it vouches for.** Set aside: it makes the provider authoritative for every domain, including those of people it does not manage. Naming domains, each verified by the tenant, is the statement the requirement asks for.
- **A separate operation of the administration interface for the linking policy.** Set aside: it is one more setting of the provider, changed by the same people, recorded in the same event; a separate resource would add two operations for one list.
- **Invalidating an account's credentials and sessions at the first sign-in through a provider**, as the threat model first said for accounts whose address nobody proved. Set aside: Hodor never joins such an account automatically, and linking it by proof needs its own credentials, so there is nothing to invalidate; removing a password an administrator set would lock out the person it was set for.
- **Telling nothing at a collision**, as before. Set aside: the person could not find out that they have an account to prove, and linking at a collision would be unreachable. The answer names only the provider, and only to someone the provider vouched for.
- **Moving an identity that is linked to another account.** Set aside: it would take a way in from that account; merging accounts is Issue-207.
