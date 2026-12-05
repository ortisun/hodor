# The credential context

The `credential` context owns what a user proves their identity with. It stores each credential safely and answers one kind of question: is this the right secret for this user?

It does not decide whether a sign-in succeeds. That belongs to the `authentication` context, which also counts failed attempts and locks accounts. The credential context only says whether a secret is right.

This page specifies passwords (Milestone 1), access tokens, authenticator applications, security keys, passkeys and recovery codes (Milestone 4), the API keys of service accounts and agents (Milestone 8, Issue-94), the refusal of passwords found in breach lists (Milestone 20, Issue-161), temporary passwords and the ways a password is given (Milestone 21, Issue-164), and HOTP tokens (Milestone 26, Issue-190, [Decision 0134](../../decisions/0134-hotp-text-messages-and-phone-numbers.md)), specified and not built yet. A code sent by text message is not a credential: the [authentication context](authentication.md#codes-by-text-message) keeps it, as it keeps a code by email.

## Passwords

A user has at most one password.

| What is stored | Why |
|---|---|
| The hash of the password | To check a typed password without being able to recover it |
| When it was last changed | For display and for policies about age |
| Whether it must be changed at the next sign-in | Set when an administrator gives someone a [temporary password](#temporary-passwords) |
| The hashes of the previous passwords, up to the history depth | To refuse reusing a recent password |

The password itself is never stored, logged, placed in an event or returned by any operation. In memory it is held in a type that cannot be printed and is wiped when dropped.

### What makes a password acceptable

The rules come from the tenant's [password policy](tenant.md#password-policy). The credential context receives them from its caller; it does not read tenant settings itself.

| Rule | Detail |
|---|---|
| Length | Between the policy's minimum and maximum, counted in characters, not bytes |
| No composition rules | No required digits, symbols or mixed case. Length is what makes a password strong, and composition rules push people toward predictable patterns |
| Not one of the user's own names | A password equal to one of the user's login identifiers, ignoring letter case, is refused |
| Not a recent password | A password equal to the current one or to one in the history is refused |
| Not in a list of breached passwords | When the tenant's policy says so; see [passwords found in breach lists](#passwords-found-in-breach-lists) |
| Any character is allowed | Including spaces and characters outside the Latin alphabet. Nothing is trimmed or altered: the password is hashed exactly as typed |

A password longer than 4,096 bytes is refused before any other work is done, whatever the policy says, so that an oversized input cannot be used to exhaust the server.

### Passwords found in breach lists

A password that appears in a public list of breached passwords is the first one an attacker tries, whatever its length. When the tenant's policy says so, `reject_breached`, on by default, a new password is looked up in such a list and refused if it is there ([Decision 0107](../../decisions/0107-breached-passwords.md)).

| Aspect | Rule |
|---|---|
| When | Every time a password is given: at registration, on accepting an invitation, at recovery, when the person changes it, and when an administrator sets it. All of them reach the credential context's set, change or check of a new password, which looks it up |
| In what order | After the length and the person's own names, before the history: a password refused here costs no hash |
| What the lookup is given | The SHA-1 of the password's UTF-8 bytes, in upper-case hexadecimal, computed in Hodor. SHA-1 is the key of the list, nothing more |
| The answer | `credential.password_breached` (`422`): "this password appears in a list of breached passwords; choose another". It does not say how often |
| Not checked | Passwords already stored. Hodor cannot read them |

The installation reads one source, which the operator chooses:

| Source | Chosen by | How a password is looked up |
|---|---|---|
| The range service, by default | `HODOR_BREACHED_PASSWORDS_RANGE_URL`, `https://api.pwnedpasswords.com/range/` when not set | `GET` of the address followed by the first five characters of the hash, with `Add-Padding: true`, through the [guarded outbound client](../../security/outbound-http.md), within 3 seconds. Each line of the answer is `SUFFIX:COUNT`; the other 35 characters are compared in Hodor, and a line of count zero is padding, never a match. Nothing else is sent: no person, no tenant, no more of the hash |
| A list file, for an installation without outbound access | `HODOR_BREACHED_PASSWORDS_FILE` | The file holds one hash a line, in upper-case hexadecimal, followed or not by `:COUNT`, in ascending order, as the Pwned Passwords downloader writes it. Hodor searches it by halves, a few reads from the disk for each password, and never loads it. The server does not start if the file cannot be opened or its first line has another shape |

When the source cannot be read, because the service does not answer in time, answers with an error or is refused by the guarded client, or the file cannot be read, the tenant's `breached_unreachable` decides:

| Choice | What happens |
|---|---|
| `allow`, the default | The password is accepted as if it were not in the list |
| `refuse` | The password is refused with `credential.breach_check_unavailable` (`503`), and the person can try again |

Either way the event `credential.breach_check_unavailable` is recorded and reaches the audit log. A check made before a token is used up, which stores nothing, records it only when it refuses; the step that stores the password records the one that allows. A password is recorded once.

Nothing of the password reaches a log: not the password, not its hash, not the five characters, and not the address of the request, whose path holds them. A failure is logged with the kind of source and the error's code.

### Who gives a password

Every way a password reaches a user ends in this context, which judges it by the same rules each time, the list of breached passwords included ([Decision 0111](../../decisions/0111-managing-people.md)):

| Who | Through | Use case | Marked temporary |
|---|---|---|---|
| The person, registering or accepting an invitation | [The hosted pages](../hosted-pages.md#registering-and-recovering) | Check password, then set password | No |
| The person, recovering | The link sent to their address | Check new password, then set password | No |
| The person, on the account page | [`PUT /interaction/password`](../../api/interaction-api.md#changing-ones-password), with the current password | Change password | No |
| The person, at a sign-in that proved a temporary password | [The `new_password` step](authentication.md#choosing-a-new-password-at-a-sign-in) | Set password | No |
| An administrator | [`PUT /users/{user_id}/password`](../../api/admin-api.md#giving-a-temporary-password) | Set password | Always |

### Temporary passwords

A **temporary password** is one an administrator gave, which the person must replace. It is a password like any other, hashed and checked the same way, with the mark `must_change` set:

- **Only an administrator sets the mark**, and an administrator never gives a password without it. There is no way to give a person a password that someone else keeps knowing.
- **Verifying answers the mark**: a right password is `verified`, with whether it must be changed. The [authentication context](authentication.md#choosing-a-new-password-at-a-sign-in) acts on it: the sign-in waits for a new password before any session starts.
- **Any other password clears it**: setting one without the mark, or the person changing their own, replaces the record and its mark together.
- **The temporary password is the current one**, so the history refuses it as the new one, `credential.password_reused`, whatever the history depth.

### How a password is hashed

| Aspect | Choice |
|---|---|
| Algorithm | Argon2id |
| Parameters | 19 MiB of memory, 2 passes, 1 lane by default: the baseline recommended by OWASP. Each deployment can raise them |
| Salt | 16 random bytes per password, from the operating system |
| Output | 32 bytes |
| Stored form | The standard text format that names the algorithm, its parameters, the salt and the hash together |

Because the parameters are stored with every hash, they can be raised at any time. A password hashed with different parameters than the current ones still verifies, and is hashed again with the current parameters the next time its owner signs in. No one has to change their password for the installation to become stronger.

### Protecting the server from the cost of hashing

Hashing is deliberately expensive in processor time and memory. Left unbounded, a burst of sign-in attempts could exhaust the server.

- Hashing runs on threads set aside for blocking work, never on the threads that serve requests.
- At most a fixed number of hashes run at once: by default one per processor core.
- A bounded number of requests may wait for their turn: by default four times that number. A request arriving when the queue is full is refused at once with an "unavailable, try again" error rather than waiting.
- The memory the server needs for hashing is therefore known in advance: the number of concurrent hashes times the memory parameter.
- No database transaction stays open while a hash is computed. Every operation reads what it needs, releases the transaction, hashes, and then writes in a second transaction that is rejected if the record changed in between. Slow hashing therefore never holds database connections.

### Checking a password without revealing anything

A wrong password and a user who has no password, or does not exist, must be indistinguishable to whoever is asking, in the answer and in how long the answer takes.

- The answer to a check is only "verified" or "rejected". There is no separate answer for "no such user" or "no password set".
- When there is nothing to check against, a real hash computation with the current parameters is still performed and its result discarded, so that the time taken is the same.

## Access tokens

An access token lets a program act as a user on Hodor's administration interface. It exists so that the interface can be used before OAuth is built; when OAuth access tokens arrive in Phase 2 they replace it.

| Property | Rule |
|---|---|
| Shape | The text `hodor_at_` followed by 64 hexadecimal characters: 32 random bytes from the operating system. The fixed beginning lets tools that scan for leaked secrets recognize one |
| Storage | Only the SHA-256 of the token is stored. The token is returned once, when it is issued |
| Owner | One user. The token can do what that user may do, in that user's tenant, and nothing else |
| Lifetime | Chosen when it is issued, from one minute to 30 days. There is no token that does not expire |
| Ending early | A token can be revoked. Revoking is final |

A token that is malformed, unknown, expired or revoked is refused in the same way. A token of one tenant presented to another is unknown there.

Holding a valid token is not enough: whoever accepts it must still ask the identity context whether the user may sign in, and the [authorization context](authorization.md) whether the user may do what is asked. A suspended user's tokens stop working without anyone revoking them.

## API keys

An API key lets a [service account or an agent](identity.md#service-accounts-and-agents) call Hodor's administration interface and its Authorization API without a token endpoint: the key is presented as it is, as a bearer token ([Decision 0033](../../decisions/0033-api-keys.md)).

| Property | Rule |
|---|---|
| Holder | One service account or agent of the tenant. A person holds no key: a person signs in |
| Shape | The text `hodor_ak_` followed by 64 lowercase hexadecimal characters: 32 random bytes from the operating system |
| Storage | Only the SHA-256 of the key, unique within the tenant. The key is returned once, when it is made or rotated, and never again; the last four characters are kept as a **hint**, so that a person can tell their keys apart |
| Name | 1 to 100 characters without control characters, for administrators |
| Scopes | 1 to 50 of the scopes Hodor's own interfaces understand: a permission of the administration interface, such as `users:read`, or a scope of [the Authorization API](authorization.md#who-may-ask), `authz:evaluate`, `authz:simulate` or `authz:explain`. Each once |
| Application | The application whose resource server the key asks the Authorization API about. Required with a scope of the Authorization API, refused without one |
| Lifetime | 1 to 365 days; 90 unless chosen. There is no key that does not expire |
| Last use | When it was last accepted, to the minute |
| How many | A workload holds at most 10 keys that are neither revoked nor expired, not counting a key that was rotated and still works for its overlap |

### Recognizing a key

The prefix tells anyone who finds a key in a repository, a log or a ticket what it is. Secret scanning tools can be given these patterns, one per kind of secret Hodor makes:

| Secret | Pattern |
|---|---|
| API key | `hodor_ak_[0-9a-f]{64}` |
| Client secret | `hodor_cs_[0-9a-f]{64}` |
| Access token of the administration interface | `hodor_at_[0-9a-f]{64}` |
| [Initial access token](oauth.md#initial-access-tokens) of client registration | `hodor_iat_[0-9a-f]{64}` |
| [Registration access token](oauth.md#the-registration-access-token) of a registered client | `hodor_rat_[0-9a-f]{64}` |

A key found where it should not be is revoked by an administrator of its tenant. A value with the prefix but not the shape matches no key, and nothing is computed or looked up for it.

### When a key is accepted

A presented key is accepted only when all of these hold; otherwise it is refused in one way, whatever the reason:

- it has the shape of a key, and its hash is a key of this tenant;
- it is not revoked and has not expired;
- its holder is a service account or an agent of the tenant that may act. Disabling the workload stops its keys at once; enabling it again lets them work.

What an accepted key may then do is the interface's to decide:

- **At the administration interface** a request needs the route's permission among the key's scopes **and** among the permissions of the built-in roles its holder holds ([the administration interface](../../api/admin-api.md#who-may-call-it)). A key never does more than its holder may. A workload is given a built-in role by the operator, with `hodor-cli admin grant`.
- **At the Authorization API** the key stands for its application, as a client's token does: the resource server asked about is the application's, and the scopes open the routes as a token's do ([who may ask](authorization.md#who-may-ask)).

### Rotation and revocation

- **Rotating** a key makes a new one, with the same holder, name, scopes and application, a lifetime of its own, and returns it once. The old key keeps working for an **overlap** of 0 to 30 days, 7 unless chosen, and never longer than it would have; it then names the key that replaced it. Only a key that was not replaced can be rotated: rotating the same key twice would leave two lines.
- **Revoking** a key ends it at once. Revoking is final, and revoking a revoked key changes nothing.
- **Deleting a workload** revokes its keys, with the reason `workload_deleted`.

## Authenticator applications

An authenticator application on the person's phone shows a six-digit code that changes every thirty seconds: a time-based one-time password, TOTP, as RFC 6238 defines it. It is something the person has, and a second factor after the password.

### The secret and the codes

| Property | Rule |
|---|---|
| Secret | 20 random bytes from the operating system, 160 bits, the length RFC 4226 recommends |
| Parameters | HMAC-SHA-1, six digits, a step of thirty seconds counted from the Unix epoch. These are the values every authenticator application accepts; they are fixed, not stored, and not chosen per tenant |
| At rest | The secret is [sealed](../../security/secrets-at-rest.md) for its tenant with the purpose `credential.totp_secret`. A copy of the database yields no secret |
| Read back | Never by anyone. The secret is shown once, when enrollment begins, and is opened afterwards only to check a code inside the server |
| How many | A user has at most one authenticator application in use, and at most one enrollment waiting to be confirmed |

HMAC-SHA-1 is what the standard and the applications use. [Decision 0008](../../decisions/0008-cryptography.md) offers SHA-2 for new uses; SHA-1 is still sound inside an HMAC, and choosing SHA-256 would leave out applications that only know SHA-1. The computation is done by the `HmacSha1` port, implemented in `adapters-crypto`: the context only turns the result into six digits, as RFC 4226 describes.

### Enrolling

Enrolling takes two calls, so that an application that never received the secret cannot be put in use:

1. **Begin.** A new secret is made and stored as an enrollment waiting to be confirmed, replacing any earlier one that was never confirmed. The answer, given once, holds the secret in Base32 and an `otpauth://totp/` address for a QR code, naming the tenant as the issuer and the person's login identifier as the account. A user who already has an application in use keeps it until the new one is confirmed.
2. **Confirm.** The person types a code their application shows. A right code puts the new application in use and removes the old one; that code counts as used. A wrong code leaves everything as it was. An enrollment not confirmed within ten minutes of beginning is gone: confirming it is refused, and the person begins again. The caller may name the enrollment it confirms, by the identifier beginning gave it: when the enrollment waiting is another, begun since, confirming is refused as if none waited.

Who may enroll is decided by the caller: the person, from [their own pages](authentication.md#a-persons-own-factors) after proving themselves again or [during a sign-in](authentication.md#enrolling-a-second-factor-during-a-sign-in) under a policy that requires a second factor, or an operator with the command-line tool. A sign-in names the enrollment it began when it confirms it.

### Checking a code

A code is right when it is the code of the current step or of the step just before or just after it, so that a phone whose clock is up to thirty seconds off still works.

- **A code works once.** The step of the last accepted code is kept. A code of that step or of an earlier one is refused, even if it is right: whoever reads a code over someone's shoulder cannot use it after them. Of two requests that present the same code at the same moment, one is accepted.
- **The answer is only "verified" or "rejected"**, as for a password. A user without an application in use, an application waiting to be confirmed, a wrong code, a used code and something that is not six digits are all "rejected". Spaces in what was typed are ignored, since applications show codes as two groups of three.
- **Attempts are limited by the authentication context**, with the same counts and lockouts as passwords: six digits are guessed by repetition, not by luck.

### Removing

Removing takes away the application in use and any enrollment waiting to be confirmed. Removing a user's last second factor under a tenant policy that requires one is refused by the caller, [the authentication context](authentication.md#the-last-second-factor), not here.

## HOTP tokens

> [!NOTE]
> Specified for Issue-190 and not built yet ([Decision 0134](../../decisions/0134-hotp-text-messages-and-phone-numbers.md)).

An **HOTP token** shows a code that changes each time its button is pressed, or each time an application is asked for the next one: an HMAC-based one-time password, HOTP, as [RFC 4226](https://www.rfc-editor.org/rfc/rfc4226) defines it. The code is computed from a secret and a **counter** that the token and Hodor each keep. It is something the person has, a second factor after the password, and what a hardware token that has no clock uses.

### The secret, the counter and the codes

| Property | Rule |
|---|---|
| Secret | 20 random bytes from the operating system when Hodor makes it. An imported token's secret is 16 to 64 bytes: RFC 4226 asks for at least 128 bits |
| Parameters | HMAC-SHA-1 of the counter as eight bytes, most significant first, truncated to six digits as RFC 4226, section 5.3, describes; eight digits for an imported token that shows eight. Enrolled tokens always have six |
| At rest | The secret is [sealed](../../security/secrets-at-rest.md) for its tenant with the purpose `credential.hotp_secret`. A copy of the database yields no secret |
| Read back | Never by anyone. The secret is shown once, when enrollment begins, and is opened afterwards only to check a code inside the server |
| The counter | The next counter Hodor expects, stored with the token. It only moves forward |
| How many | A user has at most one HOTP token in use, and at most one enrollment waiting to be confirmed |

The computation uses the `HmacSha1` port, as the [authenticator applications](#authenticator-applications) do.

### Enrolling a token

Enrolling takes two calls, as for an authenticator application:

1. **Begin.** A new secret is made and stored as an enrollment waiting to be confirmed, with the counter 0, replacing any earlier one that was never confirmed. The answer, given once, holds the secret in Base32 and an `otpauth://hotp/` address with `counter=0`, naming the tenant as the issuer and the person's primary login identifier as the account, for an application or a programmable token to load.
2. **Confirm.** The person types the code their token shows. A code within [the look-ahead window](#checking-an-hotp-code) puts the token in use, removes the one in use before, and moves the counter past it. A wrong code leaves everything as it was. An enrollment not confirmed within ten minutes is gone.

**Importing** is the way for a hardware token whose secret its maker gave the operator: `hodor-cli hotp import` reads the secret from a file, with the token's number of digits and its current counter, 0 unless given, and puts the token in use at once, in place of the one in use before. The operator vouches for the token as they do for `hodor-cli totp enroll`, and no message is sent. There is no import through the administration interface or the console: a token's secret never crosses an interface.

### Checking an HOTP code

![The counters of an HOTP token: the counters before the stored one are used and refused; the stored counter and the nine after it are the look-ahead window, where one code is accepted; the counters after it, up to the thousandth from the stored one, are the resynchronization window, where only two codes in a row are accepted; beyond it nothing is accepted; accepting a code stores the counter after it, so the counter never goes back](../../images/diagrams/credential-hotp-counter.svg)

- **The look-ahead window.** A code is right when it is the code of the stored counter or of one of the nine after it: a token whose button was pressed a few times away from Hodor still works. Every code of the window is computed and compared in constant time, so the answer takes the same time wherever the code is.
- **A code works once, and the counter never goes back.** Accepting the code of counter `c` stores `c + 1`, in one statement that changes the row only if its counter is not already past `c`. Of two requests that present the same code at the same moment, one is accepted. A code of a counter before the stored one is refused even when it is right.
- **The answer is only "verified" or "rejected"**, as for a password. A user without a token in use, a token waiting to be confirmed, a wrong code, a used code, a code outside the window and something that is not six, or eight, digits are all "rejected". Spaces in what was typed are ignored.
- **Attempts are limited by the authentication context**, with the same counts and lockouts as passwords, across sign-ins, as RFC 4226, section 7.3, asks. With ten codes accepted, a guess succeeds with a chance of ten in a million, against three for an authenticator application.

### Resynchronizing

A token pressed more than ten times away from Hodor shows codes outside the window. RFC 4226, section 7.4, brings it back with several codes in a row:

1. The person types two codes their token shows one after the other.
2. Hodor looks for them over the next thousand counters from the stored one, `c` to `c + 999`: the first counter `i` whose code is the first code and whose next counter's code is the second.
3. When it finds one, the counter becomes `i + 2`, in the same statement as a code's, and the answer is "verified". Otherwise it is "rejected", and nothing changes.

The chance that two guessed codes are found anywhere in the thousand is one in a billion. Resynchronizing counts as one attempt with the lockout, and records `credential.hotp_resynchronized` with how many counters were passed over, so that an auditor sees a token that moved far. It never moves the counter back. The person does it [at the sign-in step](authentication.md#the-hotp-step), where a token that drifted would otherwise keep them out, or on [their security page](authentication.md#adding-a-factor).

### Removing a token

Removing takes away the token in use and any enrollment waiting to be confirmed. Removing a user's last second factor under a tenant policy that requires one is refused by the caller, [the authentication context](authentication.md#the-last-second-factor).

## Security keys and platform authenticators

A **WebAuthn credential** is a key pair made by an authenticator: a security key, or the one built into a telephone or a computer. The private key never leaves the authenticator; Hodor keeps the public key, and later checks that the authenticator signed a challenge Hodor chose. It proves something the person has. How the checks are written is [Decision 0024](../../decisions/0024-webauthn-checks.md).

### The relying party

The **relying party** is who a credential is made for. A browser lets a page use only the credentials made for the page's own site.

| Part | Value |
|---|---|
| Identifier | The host of the installation's public address, `HODOR_PUBLIC_URL`: `id.example.com` for `https://id.example.com` |
| Origin | The public address without its path: scheme, host and port |
| Name | `Hodor` |

Every tenant is served under the same public address, at `/t/{slug}`, so every tenant has the same relying party. What keeps tenants apart is where a credential is stored: in the tenant it was registered in, under row-level security. A credential registered in one tenant is unknown in every other, and a challenge belongs to one sign-in of one tenant.

**On a tenant's own host** ([Decision 0131](../../decisions/0131-a-tenants-own-host.md)) the relying party is the host, and the tenant's alone:

| Part | On a [tenant's host](tenant.md#a-tenants-host) |
|---|---|
| Identifier | The host's name: `login.example.com` |
| Origin | `https://` and the host, followed by `:{HODOR_TENANT_HOST_PORT}` when that port is not 443 |
| Name | The tenant's display name |

- **A credential is made for one relying party and used only there.** Each credential, and each pending registration, records the host it was made on, or none for the installation's address (migration 0193). A challenge lists only the person's credentials of the request's relying party, and the hash of the relying party identifier is checked against that relying party's. A credential of the other relying party is answered like an unknown one.
- **The display name given to an authenticator on a host** is the person's name alone, without the tenant's name in brackets: the relying party names one tenant already.
- **Making a host moves no credential.** A security key or a passkey registered at the installation's address keeps working there and is not offered on the host; the person registers it again on the host.

### What is stored

| What | Why |
|---|---|
| The credential identifier, as the authenticator made it | To tell the browser which credentials may answer, and to find the one that did. Unique within the tenant |
| The public key, as the COSE key the authenticator sent, and its algorithm | To check signatures. Kept as sent, so that algorithms added later need no conversion |
| The signature counter | To notice a copied authenticator |
| Whether the credential may be backed up, and whether it is | Reported by the authenticator. A credential that may be backed up is a synchronized passkey |
| Whether the credential is discoverable, when the browser said | A discoverable credential can sign a person in without an identifier first, which [passkeys](../../product/epics.md#milestone-4-strong-authentication) will use |
| How the authenticator is reached, as the browser said: `usb`, `nfc`, `ble`, `internal`, `hybrid` | Passed back to the browser, which uses it to offer the right authenticator |
| A name the person gives it | So that they can tell their keys apart |
| When it was registered and last used | For display |

The **user handle** given to an authenticator is the user's identifier, the 16 bytes of the UUID. It names no one: it is not an email address or a login identifier.

### Registering a credential

Registration is done by a person who is signed in, in two requests.

1. **Asking.** Hodor makes a challenge of 32 random bytes and keeps it for five minutes, for this user, as a pending registration. It answers with the options the browser passes to the authenticator:
   - the relying party, the user handle, the user's primary login identifier as the name, and their display name;
   - the challenge;
   - ES256, then RS256, as the algorithms accepted;
   - the user's existing credentials, so that the same authenticator is not registered twice;
   - a discoverable credential preferred, and user verification discouraged: a second factor needs the key, not a fingerprint or a PIN on it;
   - no attestation;
   - the `credProps` extension, so that the browser says whether the credential is discoverable.
2. **Finishing.** The person's browser sends what the authenticator answered. The pending registration is used up first: whatever follows, it cannot be presented again. Then, in order, anything that fails refuses the registration:

| Check | Refused when |
|---|---|
| The pending registration | It is unknown, belongs to another user, or is older than five minutes |
| The client data, read as JSON | Its `type` is not `webauthn.create`; its `challenge` is not the pending one; its `origin` is not the relying party's; it says `crossOrigin` is true |
| The attestation object, read as CBOR | It is not a map holding `fmt`, `attStmt` and `authData`. The statement is not checked, whatever its format |
| The authenticator data | It is shorter than its fixed part; the hash of the relying party identifier is not SHA-256 of Hodor's; the user was not present; it carries no credential; it says the credential is backed up but may not be; anything is left over at its end |
| The credential identifier | It is longer than 1,023 bytes, or the tenant already has a credential with it |
| The public key | It is not an ES256 key on P-256 or an RS256 key of at least 2,048 bits |

The credential is stored with the counter the authenticator reported, and `credential.webauthn_registered` is recorded.

### Renaming and removing a credential

A person tells their keys apart by name, and removes one they lost or no longer use.

- **Renaming** gives a credential a new name, by the rules of a name given at registration: trimmed, at most 64 characters, not empty and without control characters. A name that breaks them is refused, `credential.webauthn_name_invalid`, rather than replaced by the default. `credential.webauthn_renamed` is recorded.
- **Removing** deletes the credential. An authenticator that still holds it can no longer answer for it: its answers are rejected as from an unknown credential. `credential.webauthn_removed` is recorded.
- Both act only on a credential of the user named, in the tenant. Another user's credential, or one that does not exist, is answered in the same way, `credential.webauthn_credential_not_found`, so that a person cannot learn about another's.

### Checking a credential

A sign-in asks for a challenge first and checks the answer second; the challenge is kept with the sign-in, by the [authentication context](authentication.md#steps-that-need-a-challenge).

1. **The challenge.** 32 random bytes, and the options for the browser: the challenge, the relying party identifier, the user's credentials with how each is reached, and user verification discouraged.
2. **The answer.** The browser sends the credential identifier, the client data, the authenticator data, the signature and, when the authenticator gave one, the user handle. Anything that fails is a rejection, and the rejections are not told apart:

| Check | Rejected when |
|---|---|
| The credential | It is not one of this user's in this tenant |
| The user handle | It was sent and is not this user's |
| The client data | Its `type` is not `webauthn.get`; its `challenge` is not the sign-in's; its `origin` is not the relying party's; it says `crossOrigin` is true |
| The authenticator data | It is shorter than 37 bytes; the hash of the relying party identifier is not Hodor's; the user was not present; it says the credential is backed up but may not be; whether the credential may be backed up differs from what was registered |
| The signature | It is not a signature of the authenticator data followed by SHA-256 of the client data, by the stored key |
| The counter | The stored counter or the reported one is not zero, and the reported one is not greater than the stored one |

A counter that does not grow means two authenticators answer for one credential: the credential was copied. The answer is refused and `credential.webauthn_counter_not_increased` is recorded, so that an administrator can see it. An authenticator that keeps no counter reports zero every time, and is accepted.

When every check passes, the counter, whether the credential is backed up and when it was last used are stored.

### Passkeys

A **passkey** is a WebAuthn credential that signs a person in on its own: it is discoverable, so the authenticator keeps it and offers it without being told which credential to use, and the authenticator verifies the person, with a PIN, a fingerprint or a face, before it answers. The person holds the key and unlocked it; that is two factors in one gesture.

**Registering a passkey** is a registration as above, asked for as a passkey. What changes:

| Part | For a passkey |
|---|---|
| What is asked of the authenticator | A discoverable credential **required**, and user verification **required** |
| The user, as the authenticator is told | The display name is followed by the tenant's name in brackets, `Ana Lima (Acme)`, so that a person with accounts in several tenants of one installation can tell their passkeys apart: every tenant shares one relying party |
| The checks of the answer | Every check above, and: the authenticator data must say the user was verified; the browser must not say the credential is not discoverable |
| What is stored | The credential, marked discoverable |

Whether a registration is for a passkey is kept with the pending registration, so the person cannot ask for one kind and finish as the other.

**Checking a passkey's answer** comes before anyone is identified, so the challenge names no credentials:

1. **The challenge.** 32 random bytes, and the options for the browser: the challenge, the relying party identifier, **no** list of credentials, and user verification required. Making it reads nothing from storage.
2. **The answer.** The credential is found by the identifier the answer names, **within the tenant** only. Then, in order, anything that fails is a rejection, and the rejections are not told apart:

| Check | Rejected when |
|---|---|
| The credential | The tenant has no credential with this identifier |
| The user handle | It is missing, or it is not the handle of the user the credential belongs to |
| Everything of [checking a credential](#checking-a-credential) | As there: the client data, the authenticator data, the signature and the counter |
| User verification | The authenticator data does not say the user was verified |

When every check passes, the counter is stored as for any answer, and the answer is the user the credential belongs to.

Any discoverable credential can answer this challenge, including a security key registered as a second factor that happened to be made discoverable, as long as its authenticator verifies the person. The user handle is the user's identifier, so the answer names who is signing in without anyone typing anything.

### What keeps tenants apart

Every tenant of an installation is served under one public address, so every tenant has the same relying party, and a browser may offer a person every passkey it holds for that relying party, whichever tenant it was registered in. Hodor cannot hide those: it gives the browser no list to choose from. What it guarantees is the other half:

- a credential is looked up only in the tenant of the sign-in, under row-level security, so a passkey of another tenant is unknown there, and its answer is a rejection like any other;
- a challenge belongs to one sign-in of one tenant.

The tenant's name in the display name is what lets the person pick the right one.

On a [tenant's own host](tenant.md#a-tenants-host) the relying party is the host, so a browser offers there only the passkeys made for that host, which only the tenant that holds its domain made: the passkeys of other tenants are never offered. A passkey made for the host while another tenant held its domain, before the domain changed hands, may still be shown by a browser and is rejected (Threat-Tenancy-26).

## Recovery codes

Recovery codes let a person in who has lost their second factor: the phone with the authenticator application, or the security key. They are written down or printed when the person enrolls, and each is used in place of the second factor once.

### The codes

| Property | Rule |
|---|---|
| How many | A set of ten codes per user. A user has at most one set |
| Shape | Sixteen characters from the alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, shown in four groups of four separated by hyphens, such as `7K2M-QX9D-4HVN-R8TA` |
| Strength | Each character carries five bits, so a code carries 80 bits from the operating system's random source |
| At rest | Only the SHA-256 of each code is stored. A copy of the database yields no code |
| Read back | Never. The set is shown once, when it is generated |

The alphabet leaves out `I`, `L`, `O` and `U`, so that a code copied by hand is not misread. What a person types is read generously: lowercase counts as uppercase, spaces and hyphens are ignored, `O` is read as `0`, and `I` and `L` as `1`. Anything else that is not sixteen characters of the alphabet is not a code.

80 bits is why a plain SHA-256 is enough, as for the other high-entropy secrets of [Decision 0004](../../decisions/0004-token-formats.md): guessing one code online is stopped by the lockout long before luck matters, and finding a code from its hash in a copy of the database would take about 2⁸⁰ hashes. A slow password hash would add nothing but the cost of checking ten of them on every attempt.

### Generating

- **Generating makes a new set and ends the old one whole.** Every code of the earlier set, used or not, stops working in the same transaction. Two requests that generate at the same moment never leave two sets: one of them is refused, and the person asks again.
- **A set is generated when a person enrolls their first second factor of any kind**, an authenticator application, a security key or a passkey, if they have no set with an unused code: whatever enrolls the factor asks for one and shows it with the confirmation. [The person's own pages](authentication.md#a-persons-own-factors) show it after confirming an authenticator application or registering a key; the command-line tool shows it after confirming an authenticator application.
- **A set can be generated again on request**, which is what a person does after using several codes or when they fear a copy was seen.

### Using a code

- **A code works once.** It is marked used in the statement that accepts it. Of many requests that present the same code at the same moment, exactly one is accepted.
- **The answer is only "verified" or "rejected"**, as for a password, with the number of unused codes left on success, so that the person can be told to generate a new set. A user without a set, a wrong code, a used code, a code of an earlier set and something that is not a code are all "rejected".
- **Attempts are limited by the authentication context**, with the same counts and lockouts as passwords and codes of an authenticator application.
- Using a code is an event of its own, carrying the user and how many codes are left, so that an auditor sees every use.

### Removing

Removing takes away the user's set. The credential context does not remove a set by itself when the last second factor goes; [the authentication context](authentication.md#the-last-second-factor) does, since the codes are useless without a second factor step to stand in for.

## Operations

| Use case | What it does |
|---|---|
| Set password | Gives a user a password without asking for the current one: at registration, at recovery, at a sign-in that proved a temporary one, or, marked temporary, when an administrator gives one. Checks the rules, moves the current hash to the history, stores the new one with its mark |
| Check new password | Says whether a password would be accepted for a user, by the same rules as setting it, without storing anything. Lets a caller refuse a password before doing something that cannot be undone, such as using up a recovery token |
| Check password | The same for a person not created yet, at registration and on accepting an invitation: every rule but the history |
| Change password | The user replaces their own password: the current one must verify first, or `credential.current_password_wrong`. The new one carries no mark |
| Issue access token | Makes a token for a user with a lifetime and a note of what it is for, and returns it once |
| Authenticate access token | Says which user and token a presented token belongs to, or nothing |
| Revoke access token | Ends a token |
| Create API key | Makes a key for a workload with a name, scopes, an application when it needs one, and a lifetime, and returns it once |
| List API keys | A workload's keys, newest first, with their hint and status, never the key |
| Rotate API key | Makes the next key of a line, returned once, and shortens the old one to the overlap |
| Revoke API key | Ends a key; ending one that is revoked changes nothing |
| Revoke every API key of a workload | In the caller's unit of work, when the workload is deleted |
| Authenticate API key | Says which key a presented value is, if it is one that works, and records its use |
| Verify password | Answers "verified" or "rejected". On success, if the stored hash uses old parameters, it is replaced with a fresh one |
| Remove password | Deletes the password and its history, for example when a user is erased |
| Has password | Says whether a user has a password; for administrators and the account pages, never for a sign-in form |
| Begin authenticator application enrollment | Makes a secret, stores it as waiting to be confirmed, and returns it once with its `otpauth://` address |
| Confirm authenticator application enrollment | Puts the waiting application in use when the code typed is right, and, when the caller names an enrollment, only if it is the one waiting |
| Verify authenticator application code | Answers "verified" or "rejected", and marks an accepted code as used |
| Has authenticator application | Says whether a user has an application in use; asked by the sign-in once the person has proved a first factor |
| Remove authenticator application | Takes away the application in use and any enrollment waiting to be confirmed |
| Begin HOTP enrollment | Makes a secret, stores it as waiting to be confirmed with the counter 0, and returns it once with its `otpauth://hotp/` address |
| Confirm HOTP enrollment | Puts the waiting token in use when the code typed is within the look-ahead window |
| Import HOTP token | Puts a token in use from a secret, a number of digits and a counter an operator gives |
| Verify HOTP code | Answers "verified" or "rejected", and moves the counter past an accepted code |
| Resynchronize HOTP token | Answers "verified" or "rejected" for two codes in a row searched over the next thousand counters, and moves the counter past them |
| Has HOTP token | Says whether a user has a token in use |
| Remove HOTP token | Takes away the token in use and any enrollment waiting to be confirmed |
| Begin WebAuthn registration | Makes a pending registration for a user and returns the options for the browser |
| Finish WebAuthn registration | Checks what the authenticator answered and stores the credential |
| WebAuthn challenge | Makes a challenge for a user's credentials and returns it with the options for the browser |
| Verify WebAuthn assertion | Answers "verified" or "rejected" for an answer to a challenge, and stores the new counter |
| Has WebAuthn credentials | Says whether a user has at least one credential, for the authentication context to know whether a step can be performed |
| Begin passkey registration | Makes a pending registration for a passkey and returns the options for the browser |
| Passkey challenge | Makes a challenge that any discoverable credential may answer, with the options for the browser |
| Verify passkey assertion | Answers which user signed in, or nothing, for an answer to a passkey challenge, and stores the new counter |
| List WebAuthn credentials | A user's credentials, oldest first, with their names and when they were registered and last used |
| Rename WebAuthn credential | Gives one of a user's credentials a new name |
| Remove WebAuthn credential | Deletes one of a user's credentials |
| Generate recovery codes | Makes a set of ten codes in place of the user's set, if any, and returns it once |
| Generate recovery codes if none | The same, only when the user has no set with an unused code; answers nothing otherwise. Asked when a first second factor is enrolled |
| Verify recovery code | Answers "verified", with the number of unused codes left, or "rejected", and marks an accepted code as used |
| Count recovery codes | Says how many unused codes a user has |
| Remove recovery codes | Takes away the user's set |

### Events

| Event type | When |
|---|---|
| `credential.password_set` | A password was set or reset; says whether it must be changed at the next sign-in, `must_change`, which is true exactly when an administrator gave a temporary password |
| `credential.password_changed` | A user changed their own password |
| `credential.password_removed` | A password was removed |
| `credential.breach_check_unavailable` | The list of breached passwords could not be read for a new password; carries the user, when there is one, and whether the password was refused or allowed |
| `credential.access_token_issued` | An access token was issued; carries the user, the token's identifier and when it expires |
| `credential.access_token_revoked` | An access token was revoked; carries the user and the token's identifier |
| `credential.api_key_created` | An API key was made; carries the holder, the key's identifier, its scopes and when it expires |
| `credential.api_key_rotated` | A key was replaced; carries the holder, the old key's identifier, the new one's, when the old one now stops and when the new one expires |
| `credential.api_key_revoked` | A key was revoked; carries the holder, the key's identifier and the reason, `revoked_by_administrator` or `workload_deleted` |
| `credential.totp_enrolled` | A user's authenticator application was put in use; carries the user |
| `credential.totp_removed` | A user's authenticator application was removed; carries the user |
| `credential.hotp_enrolled` | A user's HOTP token was put in use, by enrollment or import; carries the user and how, `enrolled` or `imported` |
| `credential.hotp_resynchronized` | A user's HOTP token was resynchronized; carries the user and how many counters were passed over |
| `credential.hotp_removed` | A user's HOTP token was removed; carries the user |
| `credential.webauthn_registered` | A WebAuthn credential was registered; carries the user and Hodor's identifier of the credential |
| `credential.webauthn_counter_not_increased` | An answer came with a counter that did not grow; carries the user and Hodor's identifier of the credential |
| `credential.webauthn_renamed` | A credential was given a new name; carries the user and Hodor's identifier of the credential, not the name |
| `credential.webauthn_removed` | A credential was removed; carries the user and Hodor's identifier of the credential |
| `credential.recovery_codes_generated` | A set of recovery codes was made in place of any earlier one; carries the user |
| `credential.recovery_code_used` | A recovery code was accepted; carries the user and how many unused codes are left |
| `credential.recovery_codes_removed` | A user's set of recovery codes was removed; carries the user |


Events carry the user's identifier and nothing derived from the password, from a token, from a secret of an authenticator application or of an HOTP token, from a counter, from a key or from a recovery code. Beginning an enrollment produces no event: nothing is in use until it is confirmed. Replacing a hash because the parameters changed produces no event: nothing the user or an auditor cares about happened.


### Ports

| Port | Purpose |
|---|---|
| `PasswordStore` | Store and load a user's password record and history, with optimistic locking |
| `AccessTokenStore` | Store access tokens, find one by the hash of its token, mark one revoked |
| `ApiKeyStore` | Store API keys, find one by its hash, list a holder's, count a holder's that work, store a change, and record a use at most once a minute in one statement |
| `BreachedPasswords` | Say whether a password is in a list of breached passwords, or that the list cannot be read. Optional: without one, nothing is looked up, which only tests use; the server always has one, the range service or a list file |
| `PasswordHasher` | Hash a password, verify a password against a stored hash and say whether the hash should be renewed, and perform a discarded computation of equal cost |
| `TotpStore` | Store a user's authenticator application and the enrollment waiting to be confirmed; put one in use; mark a step used only if it is later than the last one, in one statement |
| `HotpStore` | Store a user's HOTP token and the enrollment waiting to be confirmed; put one in use; move the counter to a value only if it is not already past it, in one statement |
| `HmacSha1` | Compute HMAC-SHA-1, from which the codes of both kinds of token are made |
| `SecretBox` | The kernel's port that seals and opens the secret of an authenticator application or of an HOTP token |
| `WebAuthnStore` | Keep pending registrations and use one up exactly once; store credentials, list a user's, find one in the tenant by the identifier the authenticator made, store a new counter only over the one that was read; rename and remove one of a user's credentials |
| `SignatureVerifier` (kernel) | Check a signature made with a WebAuthn credential's key |
| `RecoveryCodeStore` | Store a user's set of recovery codes in place of the earlier one; mark a code used only if it is unused, in one statement; count the unused codes; remove the set |
| `Digest` | The kernel's port that computes the SHA-256 of a recovery code |

The hasher is a port because the choice of library is an infrastructure decision ([Decision 0008](../../decisions/0008-cryptography.md)); the context only knows that hashing is slow and can be unavailable.

## Storage

### `credential.password`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `user_id` | `uuid` | Primary key: one password per user |
| `password_hash` | `text` | Algorithm, parameters, salt and hash in the standard text format |
| `must_change` | `boolean` | |
| `changed_at` | `timestamptz` | |
| `version` | `integer` | Incremented on every update; a stale update is rejected |

### `credential.password_history`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `user_id` | `uuid` | References the password row; removed with it |
| `position` | `smallint` | 0 for the most recently replaced; unique per user |
| `password_hash` | `text` | A previous hash |
| `replaced_at` | `timestamptz` | When it stopped being the current password |

### `credential.access_token`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `user_id` | `uuid` | The user the token acts as |
| `token_hash` | `bytea` | SHA-256 of the token; unique within the tenant |
| `description` | `text` | What the token is for, as written by whoever issued it |
| `created_at`, `expires_at` | `timestamptz` | |
| `revoked_at` | `timestamptz` | Null unless revoked |

### `credential.api_key`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `holder_id` | `uuid` | The workload. Deliberately not a reference: contexts do not reference each other's tables |
| `key_hash` | `bytea` | SHA-256 of the key, 32 bytes; unique within the tenant |
| `hint` | `text` | The last four characters of the key |
| `name` | `text` | |
| `scopes` | `text[]` | |
| `application_id` | `uuid` | Or null. Not a reference: the application is the OAuth context's |
| `created_at`, `expires_at` | `timestamptz` | |
| `last_used_at` | `timestamptz` | Null until used |
| `revoked_at`, `revocation_reason` | `timestamptz`, `text` | Both null or both set |
| `replaced_by` | `uuid` | The key that replaced it, once rotated. Not a reference, so that the cleanup job can remove either first |

A tenant table under row-level security. The cleanup job removes a key 30 days after it expired or was revoked ([cleanup](../../operations/deployment.md#cleanup)).

### `credential.totp`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `user_id` | `uuid` | The user the application belongs to |
| `status` | `text` | `pending` while waiting to be confirmed, `active` once in use. At most one of each per user |
| `sealed_secret` | `bytea` | The secret, sealed for the tenant and the purpose `credential.totp_secret` |
| `created_at` | `timestamptz` | When enrollment began |
| `confirmed_at` | `timestamptz` | Null while pending |
| `last_used_step` | `bigint` | The step of the last accepted code; null until one is accepted |

### `credential.hotp`

Added by migration 0198.

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `user_id` | `uuid` | The user the token belongs to |
| `status` | `text` | `pending` while waiting to be confirmed, `active` once in use. At most one of each per user |
| `sealed_secret` | `bytea` | The secret, sealed for the tenant and the purpose `credential.hotp_secret` |
| `digits` | `smallint` | 6 or 8 |
| `next_counter` | `bigint` | The next counter expected; at least 0. Only ever raised |
| `origin` | `text` | `enrolled` or `imported` |
| `created_at` | `timestamptz` | When enrollment began, or the token was imported |
| `confirmed_at` | `timestamptz` | Null while pending |
| `last_used_at` | `timestamptz` | Null until a code is accepted |

### `credential.webauthn_credential`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `user_id` | `uuid` | The user the credential belongs to |
| `credential_id` | `bytea` | As the authenticator made it; unique within the tenant; at most 1,023 bytes |
| `public_key` | `bytea` | The COSE key |
| `algorithm` | `integer` | The COSE algorithm: `-7` or `-257` |
| `sign_count` | `bigint` | The counter last reported |
| `backup_eligible`, `backed_up` | `boolean` | |
| `discoverable` | `boolean` | Null when the browser did not say |
| `transports` | `text[]` | |
| `name` | `text` | |
| `created_at` | `timestamptz` | |
| `last_used_at` | `timestamptz` | Null until first used |

### `credential.webauthn_registration`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `user_id` | `uuid` | Who asked |
| `challenge` | `bytea` | 32 bytes |
| `passkey` | `boolean` | Whether a passkey was asked for |
| `created_at`, `expires_at` | `timestamptz` | Five minutes apart |

A pending registration is deleted when it is used.

### `credential.recovery_code_set`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `user_id` | `uuid` | The user the set belongs to; unique within the tenant, so a user has at most one set |
| `created_at` | `timestamptz` | When the set was generated |

### `credential.recovery_code`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid` | Primary key |
| `set_id` | `uuid` | The set the code belongs to; the code is removed with it |
| `code_hash` | `bytea` | SHA-256 of the code, as read from what was typed; unique within its set |
| `used_at` | `timestamptz` | Null until the code is accepted |

All nine are tenant tables under row-level security. `user_id` refers to a user of the identity context but is not a database foreign key: contexts do not reference each other's tables.

The design's data model has a general `credential` table with one row per credential of any kind. Each kind still has its own table: what is stored differs too much between kinds, and nothing yet needs to list every credential of a user at once.

## Command-line tool

An operator manages HOTP tokens with `hodor-cli`, against the database, naming the tenant by its slug and the user by its identifier or a login identifier, as for `hodor-cli totp`. Specified for Issue-190, not built yet.

| Command | Does |
|---|---|
| `hodor-cli hotp import --tenant <slug> --user <id or login identifier> --secret-file <file> [--digits 6\|8] [--counter <n>]` | Reads the secret from the file, in Base32 or in hexadecimal, and puts the token in use, in place of the one in use before. Prints `hotp <user id> in-use digits <n> counter <n>`, then, when it is the person's first second factor, their new recovery codes, once |
| `hodor-cli hotp remove --tenant <slug> --user <id or login identifier>` | Removes the token, and prints `hotp <user id> removed` |

The secret is never an argument, which would leave it in the shell's history and in the list of processes. A refusal prints its code and exits with a status that is not zero.

## Not built yet

| Item | Planned in |
|---|---|
| A secret key mixed into every hash, kept outside the database | With the keys context, Phase 2 |
| HOTP tokens, as specified above | Issue-190 |
| Importing tokens' secrets from a file of their maker in the Portable Symmetric Key Container format, RFC 6030 | Not scheduled: `hodor-cli hotp import` takes one secret at a time |
| HOTP tokens with SHA-256, or with a time step of their own | Not planned: RFC 4226 is HMAC-SHA-1, and TOTP is the timed kind |
| A relying party of each tenant's own, so that a browser offers only that tenant's passkeys | With custom domains for tenants, Phase 3 |
| Checking attestation, EdDSA keys | When someone needs them ([Decision 0024](../../decisions/0024-webauthn-checks.md)) |
| A checksum in API keys, so that a scanner can check a key offline | When a scanning service asks for it ([Decision 0033](../../decisions/0033-api-keys.md)) |
| Certificates for programs | Phase 6 |
| Listing and revoking access tokens through an interface, and recording when one was last used | With OAuth in Phase 2, which replaces them |
