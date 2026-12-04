# Decision 0120: The console exports the audit log as an action that reads, chooses people and groups by name through the interface's search, keeps the tenant's settings on one screen, and leaves the platform's operations out

Status: Accepted. It builds Issue-175 of [Milestone 23](../product/epics.md#milestone-23-the-consoles-completed), the last part of 0.7.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)), on the catalog of [Decision 0118](0118-the-console-catalog-of-operations.md).

## Context

Issue-174 gave the console a catalog of the operations it sends, and a test that lists every other operation of the administration interface with the issue that brings it or why it is not a tenant console's. Issue-175 empties the list of its own: the signing keys, the certificate authority and its intermediates, the authorities for client certificates, the tenant's settings, every kind of identity provider, a person's profile, claims, custom attributes, consents and life, the schema of custom attributes, break-glass accounts, support grants, and the audit log's export, chain and retention. Its acceptance is that every operation on these resources has a form, by the same test, that no screen shows a secret after it was given once, and that a member, an owner or an assignee is chosen by name through search. Building it raised four questions:

- **What the export of the audit log is.** It is a `GET`, and the catalog's test holds that an action never names a `GET` and a read is always one. But the server asks a sign-in of the last five minutes for it, as it does for the actions of level 2 and above, since an export moves personal data out of Hodor; the design ranks it at level 3. Its answer is a file of NDJSON, not a document.
- **How a person is chosen by name.** The interface searches users and groups, and the lists of one application's clients, by the start of a name ([the conventions](../api/admin-conventions.md#the-fields-of-each-list)); it has no search of clients across applications.
- **Where the tenant's settings go.** They are eleven documents with three different permissions: the policies for people, administrators' sessions, registration, email sign-in and SCIM deprovisioning under `users:read`, the assurance levels under their own, the limits on requests under `applications:read`, the retention under `audit:read`.
- **What stays out of a tenant's console.** The system tenant's operations on another tenant (deleting it, its purge report, asking for and withdrawing support grants) and an authentication device service's answers to a backchannel request remain in the interface.

## Decision

- **Exporting the audit log is an action of level 2 that reads.** The catalog's action `exportAuditLog` names `GET /audit-records/export`, the one `GET` the console's test allows in an action. It is confirmed with the tenant's slug typed in full, after the step-up the server asks, and its answer is downloaded by the browser as the file the server names. The chain's head and the retention are a read and a form of the audit screen and of the tenant's settings.
- **A user or a group is chosen by name, a client by identifier.** A field searches `GET /users` or `GET /groups` with `search` and a limit of ten as the person types, from two characters, and keeps the identifier of the one chosen; an identifier pasted whole is taken as it is. It serves the members of groups and organizations, the owners of workloads, the person marked as a break-glass account and the principal of a role that is a user or a group. The principal of a role that is a client is its identifier, or is filled in on the client's page.
- **The tenant's settings are one screen of cards**, `/settings` under Settings, one card per document the person may read, each with its own form as the OAuth settings have, the level of each set by [the server's table](../api/console-interface.md#operations-that-need-a-recent-sign-in): level 2 for the documents that weaken how people or administrators sign in and for the retention, level 1 for email sign-in, SCIM deprovisioning and the limits on requests.
- **Rotating a key set and revoking a key version are of level 3**, as the design ranks them, confirmed as level 2 with the tenant's slug typed: the step-up does not yet prefer a passkey ([Decision 0115](0115-administrators-sessions.md)).
- **The operations of the platform and of a device service stay in `src/operations.ts` with their reason.** No operation is left with an issue to bring it.

## Consequences

- The console's test now fails only when an operation of the interface has no form, no read and no reason; none waits for an issue.
- An export through the console carries the same personal data as one through the interface, behind the same recent sign-in; the file is verified with `hodor-cli audit verify`, which the browser does not run.
- A search sends what the person types to the console interface, after a pause, and only from two characters; each search is a request that keeps the administrator session alive, as any other request of the console does.
- A person who may read users but not the assurance levels, the limits or the retention sees the settings screen with only the cards they may read.

## Alternatives considered

- **The export as a read of `src/operations.ts`**: no change to the test, and no confirmation before personal data leaves; the step-up would come as a surprise in the middle of a download.
- **A search of clients across applications**: a new list of the interface, for one field of one form; a client is given a role from its own page.
- **One screen per setting of the tenant**: eleven entries in the navigation for documents of one or two fields each.
