# Troubleshooting people's accounts

The problems an administrator or a person meets while managing an account. Look first at the audit log, `GET /audit-records`, which records every change with its actor.

### A person did not receive the link to their new address

**Cause.** The address is another person's, in which case it received a note and no link; the message is still waiting for the worker; or it was sent more than 24 hours ago.

**Solution.** Ask the person to check the new mailbox, including its spam folder, and to ask again. As an administrator, send it with `POST /users/{id}:change-email`, which says `identity.identifier_taken` when the address is someone else's.

### "This link no longer works" when following the link

**Cause.** The link was used, replaced by a newer request, expired after 24 hours, or another person took the address meanwhile.

**Solution.** Ask for the change again and follow the newest link.

### The person signs in with a temporary password and is asked for a new one again

**Cause.** They abandoned the sign-in, or it expired after ten minutes, before choosing a new password. The temporary password is still theirs.

**Solution.** Sign in again and choose a password at the last step. A password the policy refuses is said next to the field.

### An application signed out on the sessions page signs the person in again

**Cause.** Signing an application out ends what it holds, not the person's session at Hodor: the application may sign them in again without asking while the session lasts.

**Solution.** End the session as well, or sign out.

### "That identity is linked to an account already" when linking

**Cause.** The identity at the provider was linked before, to this account or another: a provider may have created an account for it at its first sign-in.

**Solution.** Sign in through the provider to see which account it is. An identity is never moved between accounts; an administrator removes the other account if it should not exist.

### "This is the last way to sign in" when unlinking

**Cause.** The person has no password, no passkey and no other linked identity: a person a provider created has only the link.

**Solution.** Set a password through **Forgot your password?** on the sign-in page, or link another identity, then unlink.

### `412` when changing a person or a policy

**Cause.** The person or the policy changed after you read it.

**Solution.** Read it again, check what changed, and send your change with the new `ETag`.

### `422 identity.workload_removal_refused` when removing

**Cause.** The identifier is a service account's or an agent's.

**Solution.** Delete it with `DELETE /service-accounts/{id}` or `DELETE /agents/{id}`.

### A removed person's access token still works at a resource server

**Cause.** The resource server checks the token's signature alone, without introspection.

**Solution.** The token stops at its expiry. Where that is too late, have the resource server introspect tokens, or shorten the client's access token lifetime.
