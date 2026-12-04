# Decision 0122: A person exports everything Hodor keeps about them, and an administrator does it for them on their request; a person asks for their account's deletion, carried out after the tenant's grace period unless they sign in, and an administrator removes a person at once; erasing takes the person's rows out of every context, and the audit log keeps its records, which name the person by identifier only

Status: Accepted (requested by the project owner's coordinator on 2026-12-04). It builds Issue-177 of [Milestone 23](../product/epics.md#milestone-23-the-consoles-completed), the last part of 0.7.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)).

## Context

Requirement-Identity-10 asks for a person's data to be exported and deleted when the person asks: the right of access and the right to erasure of the European Union's General Data Protection Regulation, and of Brazil's General Personal Data Protection Law. Issue-177 names what to build:

- an export, by the person and by an administrator on the person's request, of their profile, claims, attributes, identifiers, factors without their secrets, sessions, consents, links and the audit records about them;
- deletion by the person after a grace period the tenant sets, cancelled by signing in, and by an administrator.

Its acceptance: the export holds nothing of another person and no secret; after deletion the person's personal data is gone from every context and their audit records keep only the identifier; a deletion is cancelled by the person's sign-in within the grace period.

What existed: [removing a person](0111-managing-people.md) marks them Deleted, which erases their identifiers, profile, claims and custom attributes in the identity context, takes them out of every group and organization, ends their sessions and revokes their grants. The other contexts kept what they held: the password's hash, the second factors, the links to providers, the sessions with their addresses and browsers, the consents and their history, the messages sent to the person's address, what SCIM set, the record of decisions about the person. The account pages, completed by [Decision 0119](0119-the-account-pages-completed.md), show each part of the account on its own page, and nothing gathers them.

Building it raised these questions:

- **Where an export is assembled.** No context knows every other; the identity context depends on none of them.
- **Which audit records are about a person, and what of another person they hold.** A record names its actor and, in its details, the identifiers of what it is about. A record about the person may have been caused by an administrator, from the administrator's address, or name another person beside them; a record the person caused may be about someone else.
- **Whether an export is a secret.** It holds everything Hodor knows of the person, gathered in one file.
- **How erasure reaches every context** without the identity context depending on them, and how a table added later is not forgotten.
- **How erasure fits the audit log**, whose records are never changed ([append-only](../architecture/contexts/audit.md#append-only)) and whose hashes cover the address of each request.
- **What the grace period protects, and what it lets happen.** A person who asks and changes their mind; someone who took the person's session and asks in their name; a person who asks and keeps signing in.
- **What an administrator does.** Removing a person already exists and erases at once.

## Decision

### The export

- **An export is a JSON document in one format, `hodor.personal_data.v1`**, the same for the person and for an administrator: the person's identifier, kind, status and times; their profile, standard claims, custom attributes with the definitions' names, and login identifiers with whether each is verified and primary; the groups and organizations they belong to, by name; their factors, without a secret: whether an authenticator application is in use, each security key and passkey by its name and times, and how many recovery codes are left; their sessions, active and ended ones the tenant still keeps, with the address, the browser's description, the methods and the applications signed in with each; their consents and the history of their consents; their linked identities, by provider and times, never the subject at the provider; a deletion they asked for; and the audit records about them. Nothing of a password, a code, a key, a token or a provider's subject is in it.
- **The export is assembled by the HTTP layer from each context's own reads**, the same reads the account pages and the administration interface use, each in the tenant's unit of work under row-level security. Only the shape of the document and the choice of audit records are new.
- **The audit records about a person are those whose actor is the person or whose details name the person's identifier**, newest first, at most 10,000; `more` says when there are older ones, which an administrator finds by [searching the audit log](../architecture/contexts/audit.md#searching) with the person as the actor or the target.
- **A record holds nothing of another person.** Its actor is written `person` when the person caused it, `another_user` for anyone else of the tenant, never with their identifier, or as the client, Hodor itself or someone not signed in; its address only when the person caused it; and its details only when no value in them anywhere is the identifier of another user of the tenant. A record that names another person keeps its action, its time and who caused it, as above, without its details. Which identifiers are users is asked of the identity context; the audit context applies the rule.
- **The person exports from a new account page, `/account/data`, after a sign-in of the last five minutes**, as a change of factors asks: `GET /interaction/data` answers the file. **An administrator exports with `GET /users/{user_id}/export`**, under a new permission, `users:export`, which the tenant administrator holds and the auditor does not: the export holds the person's sessions, factors and audit records, which a reader of people may not see. Through the console it needs a sign-in of the last five minutes, as exporting the audit log does.
- **Every export is recorded** as `identity.personal_data_exported`, with the person's identifier and who exported it as the actor, after the document is made, so it is in the next export and never in its own.

### Deletion asked by the person

- **A person asks on `/account/data`, after a sign-in of the last five minutes**, with `POST /interaction/deletion`, by typing `delete` into a field, as the console asks to type a name in full. The answer says when the deletion is due.
- **Asking marks the person's deletion due at the end of the tenant's grace period, and ends what they hold.** In one unit of work, the identity context sets the person's `deletion_due_at`, records `identity.deletion_requested` with the moment it is due, and asks `PersonAccess` to end every session and revoke every grant, with the reason `deletion_requested`. The browser that asked is signed out with the rest.
- **The person is told by email**, the message `account_deletion_requested` to their primary address, in their language: when their account will be deleted, and that signing in before then keeps it. A person without an address gets none.
- **Signing in cancels it.** Any sign-in the person completes before the moment, by any method, the end of a registration or a recovery included, clears `deletion_due_at` and records `identity.deletion_cancelled`, in the unit of work that records `authentication.succeeded`. A person who may not sign in, such as one an administrator suspended, cannot cancel this way.
- **The tenant's grace period is part of its retention policy**: `account_deletion_grace_days`, 0 to 30 days, 14 by default, set with `PUT /retention` and `hodor-cli tenant retention --account-deletion-grace`. A request uses the period in force when it is made. With 0 the deletion is due at once and carried out at the worker's next pass. Thirty days keeps a deletion within the month the General Data Protection Regulation allows.
- **The worker carries it out.** A cleanup job, `account_deletions`, finds the persons whose deletion is due, at most a batch per tenant and pass, and removes each as an administrator's removal does, with Hodor itself as the actor, after reading again in the tenant's unit of work that the deletion is still due. A deletion cancelled in the meantime is left alone.

### Deletion by an administrator

- **An administrator's removal is the deletion**: `DELETE /users/{user_id}` erases the person at once, as [Decision 0111](0111-managing-people.md) decided, now from every context. A person who asked for their deletion can be removed sooner this way. There is no grace period: the administrator acts on a request the tenant received, and may suspend instead.
- **The read of a user answers `deletion_due_at`**, so that an administrator sees a deletion that waits.

### Erasure

- **Marking a person Deleted erases what every context keeps of them**, in the same unit of work, whatever removed them: the administrator, the worker after a grace period, or SCIM's deprovisioning by deletion. The identity context asks through a new port, `PersonalDataEraser`, before it erases its own part, so that what is found by the person's addresses can still be found.
- **The eraser is one adapter of the composition root over PostgreSQL**, which removes the person's rows from each context's tables in the tenant's unit of work, as the purge of a tenant removes a tenant's ([Decision 0110](0110-deleting-a-tenant.md)). It removes: the password with its history, the authenticator application, security keys, passkeys, their pending registrations, recovery codes and tokens of `hodor-cli`; the links to providers and pending links, and a sign-in at a SAML identity provider whose kept answer names one of the person's linked subjects or addresses; every session, with the address and browser it kept; sign-ins in progress, codes and links by email, the counts of failed attempts at their identifiers, and links of registration, recovery and change of address; consents, the history of consents and backchannel authentication requests; messages to the person's addresses, sent or waiting, and invitations to them; what SCIM set of the person; and the record of decisions about the person.
- **The history of consents is removed through one function**, `oauth.erase_consent_history`, owned by the schema's owner, which removes the rows of one person of the tenant of the unit of work and nothing else: the application's role still has no right to change the history, as before.
- **A test holds the list.** It reads from the database every column of every table that can name a person, and fails for a table that the eraser does not erase and that is not in the list of what is kept.
- **What is kept names the person by identifier only**: the row of the person in the identity context, with the identifier, kind, status and times, so that references stay valid; revoked grants, codes and tokens, by their hashes; deliveries of logout tokens; roles given to the identifier; ownership of workloads; and the audit log. Revoked grants, codes and tokens leave with their own cleanup.

### The audit log

- **Audit records are kept, unchanged.** The chain covers every field of every record, and changing a record would break it; the [append-only](../architecture/contexts/audit.md#append-only) rules stay as they are.
- **They hold no personal data that identifies the person on its own.** By a rule of every context, events carry identifiers, never an address, a name or a value of a claim or an attribute ([no secrets, by construction](../architecture/contexts/audit.md#no-secrets-by-construction)). Once the person is erased, their identifier points at a row that says only that someone existed and was deleted. What a record keeps of the person is the identifier, and the address of the requests the person made, which [the tenant's retention](../architecture/contexts/tenant.md#retention-policy) removes with the record: a tenant that must not keep addresses beyond a time sets its retention to that time.
- **The deletion is itself in the log**: `identity.deletion_requested`, `identity.deletion_cancelled`, `identity.user_deactivated` and `identity.user_deleted`, each with its actor, so the log shows that the person asked, and when Hodor or an administrator erased them.

## Consequences

- A person gets everything Hodor keeps of them in one file without asking anyone; an administrator answers a request received by other means without reading each part.
- An export is as sensitive as the account. Asking for one needs a recent sign-in, it is never cached (`Cache-Control: no-store`), and it is recorded.
- Asking for deletion signs the person out of every application at once; signing in again within the grace period keeps the account, with nothing of what ended brought back.
- Someone who holds the person's session but not their password and second factor cannot ask: the recent sign-in asks for them. Someone who has both can ask, and the person is told by email and keeps the account by signing in.
- A tenant whose last administrator asks for their own deletion loses its administrator when the deletion is done; an operator makes another with `hodor-cli admin bootstrap`.
- The erasure reaches what Hodor keeps. Copies outside Hodor, such as tokens an application holds, an application's own records, logs, backups and the hashes kept outside the database, are the tenant's and the operator's to handle, and the guides say so.
- The adapter of erasure knows the tables of every context, as the purge of a tenant does; a table added to any context must be added to it or to the list of what is kept, or the test fails.

## Alternatives considered

- **A use case of erasure in each context, called through a port of each.** Seven ports, seven implementations in memory and seven in PostgreSQL, called in one order from the composition root, for what is in each case one `DELETE` of rows by the person's identifier. The single adapter is shorter, and the test over the database's columns catches a forgotten table, which seven ports would not.
- **Rewriting the person's audit records**, to remove their identifier or address. The chain would break, or would have to be recomputed, which is the attack the chain exists to show.
- **Hashing the address in records written from now on**, so that it could be erased while the chain verifies. A change of the chain's format for one field that the tenant's retention already bounds; it can be added later beside this decision.
- **Removing the person's audit records.** The log would lose what an investigation needs, the requests the person made and what was done to them, for an identifier that no longer names anyone.
- **A grace period for an administrator's removal too.** An administrator who means to keep a way back suspends the person; one who removes them acts on a request the tenant has already checked.
- **Deleting at once when the person asks.** A person who asks by mistake, or someone who asks in their name, could not undo it.
- **Keeping the person signed in until the deletion is carried out.** Signing in is what cancels it; a session that went on would make every use of the account a cancellation, or none.
- **Exporting the audit records whole, as the audit log's export does.** They would carry the identifiers and addresses of the administrators who acted on the person, and other people a record names.
- **An export with `users:read`.** A reader of people would read the person's sessions, factors and audit records, which `sessions:read`, `credentials:read` and `audit:read` guard.
