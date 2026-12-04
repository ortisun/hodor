# Identity application layer

## Overview

The use cases of the identity context (`IdentityService`) and the one storage
port they need (`UserRepository`). Each use case opens a unit of work bound to
the caller's tenant, loads or creates a `User` from the
[domain model](../domain/EGM.md), applies one domain operation, stores the
result and records the resulting events in the same unit of work. Both modules
are `pub(crate)` (`mod.rs`); other crates reach these types through
`hodor_identity::api` (`src/lib.rs`).

## Interface

### Port trait (`ports.rs`)

`UserRepository` (async, `Send + Sync`). Every method takes
`uow: &mut dyn UnitOfWork` and works inside the tenant that unit of work is
bound to. Implemented outside this crate by `PgUserRepository` in
`crates/adapters-postgres/src/identity.rs`, and in memory by
`InMemoryUsers` in `src/testing.rs`.

| Method | Contract (from the doc comments) |
| --- | --- |
| `insert(uow, user)` | Stores a new user. `Conflict` with code `identity.identifier_taken` if another user of the tenant already has one of its login identifiers. |
| `get(uow, id) -> Option<User>` | Loads a user of the tenant. |
| `find_by_identifier(uow, identifier: &NormalizedIdentifier) -> Option<User>` | Loads the tenant's user who has that login identifier. |
| `list(uow, after: Option<UserId>, limit: u32) -> Vec<User>` | Up to `limit` users of the tenant, in creation order, starting after `after`. |
| `find(uow, query: &ListQuery) -> Page<User>` | The page of the tenant's users the query asks for, of every kind, with its filters, search and order. `GroupRepository::find`, `OrganizationRepository::find` and `WorkloadRepository::find(uow, kind, query)` (not the deleted ones) do the same for their lists. |
| `update(uow, user)` | Stores changes to a user loaded earlier, identifiers included. The user's version must be the loaded one; on success the stored version is one higher. `Conflict` `identity.user_modified_concurrently` on a version mismatch, `Conflict` `identity.identifier_taken` if an identifier belongs to another user, `NotFound` if the user does not exist in the tenant. |
| `attribute_values(uow, name) -> Vec<Value>` | Every value of the custom attribute the tenant's people hold. |
| `remove_attribute(uow, name, now) -> u64` | Removes every value of it, each person's version moving on; answers how many held one. |
| `existing(uow, ids) -> Vec<UserId>` | Which of `ids` are users of the tenant, in any status. The default method calls `get` once per identifier. |

`AttributeSchemaRepository` stores the tenant's definitions: `lock` (one change of the schema at a time, and every definition held against a change of values), `all`, `all_for_values` (each definition under a shared lock), `insert`, `update` (at the version loaded; `identity.attribute_modified_concurrently` otherwise) and `remove`. Implemented by `PgAttributeSchemaRepository` and `InMemoryAttributeSchema`.

### Service entry points (`service.rs`)

- `CreateUser` (struct): `kind: UserKind`, `identifiers: Vec<(IdentifierKind, String)>` (as typed), `profile: Profile`, `confirmed: bool` (starts active).
- `IdentityService::new(units_of_work: Arc<dyn UnitOfWorkFactory>, users: Arc<dyn UserRepository>, clock: Arc<dyn Clock>)`. The service is `Clone`; its `Debug` output shows no fields.
- `create(tenant, command: CreateUser, caller) -> User`: runs `create_in` in its own unit of work and commits.
- `create_in(uow, command, verified: bool, caller) -> User`: `create_with_claims_in` with no claims.
- `create_with_claims_in(uow, command, claims: StandardClaims, verified, caller) -> User`: parses each identifier with `NormalizedIdentifier::parse`, calls `User::create`, and, when `verified` is set, verifies every identifier whose kind `needs_verification()`. Gives the user `claims` through `User::change_claims` when there are any, which adds one `identity.profile_changed` and can fail with `identity.claim_invalid`. Inserts the user and records the events in the caller's unit of work; it does not commit. The federation context (a first sign-in) and the provisioning context (SCIM) use it. After an error the caller must abandon the unit of work (doc comment).
- `get(tenant, id) -> User`: `NotFound` with code `identity.user_not_found` if the tenant has no such user. `get_in(uow, id)` does the same in the caller's unit of work.
- `change_in(uow, id, caller, apply)`: loads the user, lets `apply: FnOnce(&mut User) -> Result<Vec<UserEvent>>` make any changes `User` allows, and stores it with every event in the caller's unit of work, without committing; nothing is stored when `apply` answers no event. `now()` is the service's clock, for `apply`. The provisioning context uses these.
- `GroupService` (`groups.rs`) has the same pairs for groups: `create_in`, `get_in`, `change_in` (answers whether anything changed), `delete_in`, `add_member_in` and `remove_member_in` (answer whether the membership changed), `all_members_in` (every direct member, a thousand at a time) and `direct_groups_in`. Each public use case runs its `_in` variant in a unit of work of its own and commits.
- `find(tenant, query: &ListQuery) -> Page<User>`: the list read with filters, a search and an order (`docs/api/admin-conventions.md`, "Lists"); `GroupService::find`, `OrganizationService::find` and `WorkloadService::find(tenant, kind, query) -> Page<Workload>` for theirs.
- `list(tenant, page: &PageRequest) -> Page<User>`: creation order, one page at a time. The cursor is a user identifier; a cursor that does not parse as `UserId` gives `Invalid` with code `request.cursor_invalid`. Asks the repository for `limit + 1` users to decide whether `next_cursor` is set.
- `find_by_login(tenant, typed: &str) -> Option<User>`: interprets the typed text with `NormalizedIdentifier::from_login`; a malformed value returns `Ok(None)` without touching storage.
- Lifecycle: `activate`, `suspend(…, reason, …)`, `reactivate`, `deactivate`, `restore`, `mark_deleted`. Each takes `(tenant, id, caller)` and returns the changed `User`. `mark_deleted_in(uow, id, caller)` does what `mark_deleted` does in the caller's unit of work. `suspend` also ends the person's access with `USER_SUSPENDED`, in its unit of work.
- An administrator's management of a person (Decision 0111), each in one unit of work: `reactivate_person(tenant, id, caller)` reactivates a Suspended person or restores a Deactivated one; `remove_person(tenant, id, caller)` deactivates, ends access with `USER_REMOVED`, then marks Deleted (access ends first, so that the person's applications are told before the erasure removes the sessions), answers a Deleted person as is and refuses a workload with `Invalid` `identity.workload_removal_refused`; `change_person(tenant, id, PersonChanges { display_name, locale, username }, caller)` changes what is given, `username: Some(None)` removing it; `replace_email_in(uow, id, email, caller)` makes a verified address the primary one and removes the earlier primary address, for the authentication context's confirmation of a link.
- `with_person_access(access: Arc<dyn PersonAccess>)`: what ends a suspended or removed person's sessions and grants. Without it the transitions are made and nothing else ends.
- `with_eraser(eraser: Arc<dyn PersonalDataEraser>)`: `mark_deleted_in` reads the user's login identifiers, then asks the eraser to erase the person from every other context in the same unit of work, before it stores the user. Without it only this context's part is erased.
- Deletion asked by the person (Decision 0122): `request_deletion(tenant, id, grace, caller)` and `request_deletion_in(uow, …)` mark the deletion due at now plus `grace` and end the person's access with `DELETION_REQUESTED`; only an active person with no deletion due already may ask (`identity.invalid_transition`). `cancel_deletion_in(uow, id, caller) -> bool` clears a deletion that is due, for the authentication context when a sign-in completes, and answers whether one was. `carry_out_deletion(tenant, id) -> bool`, for the worker, with `Caller::system()`: if the deletion is still due, deactivates the person when needed, ends access with `USER_REMOVED` and marks Deleted, in one unit of work; otherwise does nothing.
- The export of a person's data: `users_among(tenant, ids) -> HashSet<UserId>`, which of `ids` are users of the tenant (`UserRepository::existing`), so that the export names no other user; `record_export(tenant, id, caller)` records `identity.personal_data_exported` with the caller as the actor.
- Login identifiers: `add_identifier(tenant, id, kind, value, caller)`, `verify_identifier(tenant, id, identifier: IdentifierId, caller)`, `choose_primary(…)`, `remove_identifier(…)`.
- `change_profile(tenant, id, profile, caller)`.
- `change_claims(tenant, id, claims: StandardClaims, caller)`: replaces a person's standard claims, as an administrator or an operator does. Claims that are what the person already has change nothing and record nothing.
- `change_own_profile(tenant, id, display_name: Option<String>, claims, caller)`: what the person does on the account page. Replaces the display name and the standard claims in one unit of work, keeps the locale, and records one `identity.profile_changed` at most. The claims go through `User::change_own_claims`, so the person cannot vouch for a telephone number.

### Custom attributes (`attributes.rs`)

- `AttributeService::new(units_of_work, schema: Arc<dyn AttributeSchemaRepository>, users: Arc<dyn UserRepository>, identity: IdentityService, clock)`. A person's values are stored through `identity.change_in`.
- `define(tenant, name, settings, caller) -> (AttributeDefinition, Defined)`: under `schema.lock`, creates the definition (`Defined::Created`) or replaces it (`Defined::Replaced`). A replacement first reads every value of the attribute held (`users.attribute_values`) and refuses one the new bounds leave out with `Conflict` `identity.attribute_values_out_of_bounds`, then stores. Settings that are already the definition's record nothing.
- `get`, `schema`, `schema_in(uow)` and `find(tenant, query) -> Page<AttributeDefinition>`, selected in memory from the whole schema.
- `remove(tenant, name, caller) -> u64`: under the lock, removes the definition and every value of it (`users.remove_attribute`), and records `identity.attribute_removed` with the count.
- `change(tenant, user, AttributeChange, caller) -> User`: reads the schema with `all_for_values`, then applies `Administrator(values)`, `Person(values)` or `Operator(text changes)`, the last one held to `check_required`.
- `change_by_scim_in(uow, user, enterprise, caller)`: the enterprise attributes a definition names, set or cleared strictly; a refusal's message names the attribute and the enterprise attribute. `give_from_provider_in(uow, user, given, caller)`: leniently, for a first sign-in.

### Service accounts and agents (`workloads.rs`)

- `WorkloadService::new(units_of_work, identity: IdentityService, workloads: Arc<dyn WorkloadRepository>, access: Arc<dyn WorkloadAccess>, clock)`. It changes a workload's user through `identity` (`create_in`, `get_in`, `change_in`, `mark_deleted_in`), so `identity` must be wired `with_groups` and `with_organizations` for a deleted workload to leave them.
- `create(tenant, CreateWorkload { kind, name, owners }, caller) -> Workload`: refuses a kind that is not a workload's (`identity.workload_kind_invalid`), checks the name and the owners, makes the user Active without identifiers, stores the owners and records `identity.user_created` and one `identity.workload_owner_added` per owner.
- `get(tenant, kind, id)` and `list(tenant, kind, page)`: a workload of that kind that is not Deleted, with its owners; anything else is `identity.workload_not_found`.
- `change(tenant, kind, id, ChangeWorkload { name, owners }, caller)`: renames through `change_profile` and replaces the owners, each only if it differs.
- `disable`: Active or Suspended to Deactivated, then `access.revoke_access(uow, id, WORKLOAD_DISABLED, caller)`; a Deactivated workload is answered unchanged. `enable`: Deactivated is restored; Suspended has its access revoked first and is then reactivated. `delete`: deactivates if needed, marks Deleted, forgets the owners and revokes with `WORKLOAD_DELETED`. All in one unit of work each.

### Break-glass accounts (`break_glass.rs`)

- Port (`ports.rs`): `BreakGlassAccountStore` with `get(uow, user)`, `put(uow, &account)` (a user not in the tenant is `identity.user_not_found`), `remove(uow, user) -> bool` and `list(uow)`, the oldest mark first. Implemented by `PgBreakGlassAccountStore` and `testing::InMemoryBreakGlassAccounts`.
- `BreakGlassService::new(units_of_work, accounts, users, clock)`:
  - `mark(tenant, user, reason, caller)`: reads the user, refuses an eleventh mark with `Conflict` `identity.break_glass_accounts_too_many` (marking again a person already marked is not one more), stores and records `identity.break_glass_account_marked`.
  - `unmark(tenant, user, caller)`: removes and records `identity.break_glass_account_unmarked`; a person not marked is `identity.break_glass_account_not_found`.
  - `get(tenant, user)` (`identity.user_not_found`, then `identity.break_glass_account_not_found`) and `list(tenant)`.
  - `record_use(tenant, user, how, session_id, caller) -> bool`: for a marked person, counts the use and records `identity.break_glass_account_used` with the person as actor, in a unit of work of its own; `false`, and nothing written, for a person not marked. An error is returned to the caller, which then refuses what it was doing.

### Ports of people (`ports.rs`)

- `PersonAccess`: `revoke_access(uow, person, reason, caller)`, in the caller's unit of work. Implemented by `ServerAccessRevoker` in `apps/hodor-server`; `testing::RecordingPersonAccess` remembers each call.
- `PersonalDataEraser`: `erase(uow, person, identifiers)`, where `identifiers` are the person's login identifiers as each kind normalizes them; removes the person's rows from every other context in the caller's unit of work, before this context erases its own part. Implemented by `PgPersonalDataEraser` in `crates/adapters-postgres`; `testing::RecordingEraser` remembers each call and erases nothing.

### Ports of workloads (`ports.rs`)

- `WorkloadRepository`: `list(uow, kind, after, limit)` (users of the kind that are not Deleted, in creation order), `owners(uow, workload)` (by when they became owners, then by identifier), `replace_owners(uow, workload, owners, now)` (owners that stay keep when they were added), `forget_owners(uow, workload)`. Implemented by `PgWorkloadRepository` and `InMemoryWorkloads`.
- `WorkloadAccess`: `revoke_access(uow, workload, reason, caller)`, in the caller's unit of work, called when a workload is disabled or deleted; and `revoke_credentials(uow, workload, caller)`, its API keys, called when it is deleted only. Implemented in the composition roots: `ServerAccessRevoker` in `apps/hodor-server`, a command-line one in `apps/hodor-cli`.

## Invariants

- Tenant scoping: every use case except the `*_in` variants starts its unit of work with `units_of_work.begin(tenant)`; `create_in` uses the caller's unit of work. Event metadata takes the tenant from `uow.tenant().tenant_id()` (`service.rs: IdentityService::record`).
- One change per unit of work: the private `IdentityService::change` runs `change_in` and commits. A change that produces no event (for example verifying an identifier that is already verified, or choosing the identifier that is already primary) is not stored, and the user is returned unchanged.
- Business rules (status transitions, identifier limits, verification before an email address becomes primary, the last identifier) are enforced by `User` in the domain layer, not here. Uniqueness of an identifier across the users of a tenant is left to `UserRepository::insert` and `update`, which return `identity.identifier_taken`.
- Identifier values are parsed (`NormalizedIdentifier::parse`) before the clock is read or storage is touched, in `create_in` and `add_identifier`.
- The rules of the standard claims, and the refusal of claims for a service account or an agent (`identity.workload_claims_refused`), are enforced by `StandardClaims` and `User`; the service only passes the claims on.
- An owner of a workload is a person of the tenant who is not Deleted: `WorkloadService` loads each one in the unit of work of the change (`identity.user_not_found`, `identity.workload_owner_invalid`).

## Side Effects

- Storage through `UserRepository`: `insert` (`create_in`, `create_with_claims_in`), `get` (`get`, `change`), `find_by_identifier` (`find_by_login`), `list` (`list`), `existing` (`users_among`), `update` (`change`).
- Events: each `UserEvent` is wrapped in `EventEnvelope::new(EventMetadata::new(tenant_id, caller.actor, caller.correlation_id, clock), event)` and passed to `uow.record_event` in the same unit of work as the storage write (`IdentityService::record`). Nothing is recorded for reads.
- Commits: `create` and `change` call `uow.commit()`; `create_in`, `get`, `list` and `find_by_login` do not.
- Clock: `clock.now()` gives the timestamp passed to each domain operation, and the clock is passed to `EventMetadata::new`.

## Verification

- Run: `cargo test -p hodor-identity`
