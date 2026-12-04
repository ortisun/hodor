# Decision 0111: A removed person is erased at once and loses every session and grant; a new email address waits in the link sent to it until it is verified; an administrator gives only a temporary password, which the person replaces before any session starts

Status: Proposed. It builds Issue-164 of [Milestone 21](../product/epics.md#milestone-21-the-administration-interface-completed), the second part of 0.7.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)).

## Context

The administration interface could create a person, read them, suspend them and replace their standard claims. It could not let a suspended person back in, change a person's name or username, remove a person, change an address, or help a person who cannot sign in other than by sending them to recover their password. The tenant's password, session, second factor and registration policies could be set only with `hodor-cli`, two of them not even there. Issue-164 asks for all of it, with three rules: a removed person's sessions and tokens stop working; an address is never a login identifier before it is verified; a temporary password leads to choosing a new one before any session.

Building it raised five questions:

- **What removing a person is.** The identity context has two ends of a life: Deactivated, which can be restored, and Deleted, which erases the person's identifiers, profile and claims and keeps only the identifier. SCIM chooses between them by the tenant's deprovisioning policy.
- **What ends when a person is removed or suspended.** The administration interface already refuses the token of a person who may not sign in, and the OAuth context asks whether a person may sign in at every refresh, introspection and UserInfo. Nothing ended a suspended person's session: it still opened the account pages, and would have been good again after a reactivation.
- **Where a new address waits.** A login identifier is found at sign-in whether it is verified or not, and password recovery sends its link to it. A new address added as an identifier before it is verified would let whoever owns it recover the account.
- **Whether an administrator may set a password.** The interface said an administrator never knows anyone's password. A person who cannot read their mail, or whose address is wrong, has no way back in; the credential context has kept a mark of a temporary password since Milestone 1, and nothing set it or acted on it.
- **Where the person chooses the new password.** After the password step, the person has proved what the administrator knows too, and maybe a second factor. A session started then and refused afterwards would be a session all the same.

## Decision

- **Removing a person erases them at once.** `DELETE /users/{user_id}` deactivates the person if they are not already, marks them Deleted, takes them out of every group and organization, and, in the same unit of work, ends every session and revokes every grant, with the refresh token families and access tokens issued from them. A removal cannot be undone; a person who may come back is suspended instead. A service account or an agent is removed by its own operation, which also revokes its API keys, and is refused here.
- **Suspending ends the same things**, in the same unit of work, with the reason `user_suspended`. Reactivating, `POST /users/{user_id}:reactivate`, lets a Suspended or a Deactivated person sign in again and brings back nothing that ended.
- **Ending is asked of the session and OAuth contexts through a port of the identity context**, `PersonAccess`, which the composition root implements with the object that already ends a deprovisioned person's and a workload's access. The identity context depends on neither.
- **A new email address is never a login identifier before it is verified.** Changing an address, by the person on the account page or by an administrator, sends a link to the new address, a verification token of the purpose `email_change` that names the person and the address and lives 24 hours. Nothing is added to the person until the link is followed. Following it adds the address verified, makes it the primary address and removes the previous one, in one change of the person; then the previous address is told. A newer request replaces the earlier link of the same person.
- **The person proves themselves before asking.** On the account page, changing the address needs [a recent sign-in](../architecture/contexts/authentication.md#proving-oneself-again), as a change of factors does, and the answer is the same whether the new address is free or another person's: the message that reaches it says which. An administrator may be told `identity.identifier_taken`, as at creation.
- **An administrator gives only a temporary password.** `PUT /users/{user_id}/password` sets a password marked temporary, checked by the tenant's password policy and the list of breached passwords, ends every session of the person, and tells them by email. There is no way to give a password that is not temporary.
- **A temporary password leads to a new one before any session.** When the password step proves a password marked temporary, the sign-in goes on through its other steps, second factors included, and then, instead of completing, waits for `new_password`. The person chooses a new password by the tenant's policy, which cannot be the temporary one; the password is set without the mark and the sign-in completes. Nothing passes over it; the person can only abandon the sign-in, and the next one asks again. A sign-in that does not use the password, a passkey, a code by email or an identity provider, does not ask, and the mark stays until the password is used or changed.
- **A person changes their own password** on the account page, giving the current one, which is counted against the lockout as a password at sign-in is. Their other sessions end; the session that asked stays.
- **The tenant's four policies are documents of the interface**: `/password-policy`, `/session-policy`, `/second-factor-policy` and `/registration-policy`, each read with a tag and replaced with `If-Match` taken, and set with `hodor-cli tenant password-policy`, `session-policy`, `second-factor` and `registration`.
- **Every change is in the audit log with its actor**: the identity, credential and authentication events of each change, recorded with the administrator, the person, or the system for `hodor-cli`.

## Consequences

- A removed or suspended person loses their sessions and the refresh tokens of their grants at once, and an access token is no longer in force at introspection and UserInfo. An access token a resource server checks by its signature alone stays good until it expires, as for every revocation.
- An administrator who knows a temporary password can sign in as the person until the person replaces it, and the person is told by email when it is given. The administrator never knows the password the person chooses.
- The mark of a temporary password outlives a sign-in by a passkey or by email; it is acted on at the next sign-in with the password.
- A person whose address is wrong can be given a temporary password and sign in with their username, or with the address as it is, then change the address from the account page.
- The audit log tells a removal from a SCIM deletion by its actor, not by its events: both record `identity.user_deactivated` and `identity.user_deleted`.
- The address an administrator types when creating a person is still a login identifier at once, not yet verified, as before: the administrator vouches for it, and recovery verifies it.

## Alternatives considered

- **Removing as deactivating**, which can be undone. Set aside: SCIM's `deactivate` already offers it, and an administrator who removes a person expects their name and address gone. Suspending is the reversible way out.
- **Adding the new address as an unverified identifier at once**, as creation does. Set aside: the owner of the new address could recover the account before the person confirmed anything.
- **An administrator choosing whether a password is temporary.** Set aside: a password an administrator chose and keeps knowing is a shared secret; there is no case for it that recovery or a temporary password does not serve.
- **Hodor making the temporary password and showing it once.** Set aside for now: the administrator must pass it on anyway, and a password made by Hodor is checked by the same rules. It can be added beside the given one without changing this decision.
- **Choosing the new password right after the password step**, before the second factor. Set aside: whoever holds a stolen temporary password, without the person's second factor, could change the person's password and lock them out.
