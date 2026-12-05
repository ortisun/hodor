# Tenant application layer

## Overview

The use cases of the tenant context and the two ports they need. Tenant
changes run inside a unit of work bound to that tenant; lookups by slug go
through the one port that is not bound to a tenant. Both modules are
`pub(crate)` in `mod.rs` and reach other crates through `crate::api`.

## Interface

### Ports (`ports.rs`)

`TenantRepository` (`#[async_trait]`, `Send + Sync`) stores and loads the
tenant aggregate inside the tenant the unit of work is bound to. Implemented
by `PgTenantRepository` in `crates/adapters-postgres/src/tenant.rs` and by
`InMemoryTenants` in [the test-support module](../EGM.md).

| Method | Signature | Documented contract |
| --- | --- | --- |
| `insert` | `(&self, uow: &mut dyn UnitOfWork, tenant: &Tenant) -> Result<(), DomainError>` | `Conflict` `tenant.slug_taken` if another tenant has the slug. |
| `get` | `(&self, uow) -> Result<Option<Tenant>, DomainError>` | Loads the tenant the unit of work is bound to. |
| `update` | `(&self, uow, tenant: &Tenant) -> Result<(), DomainError>` | The version must be the loaded one; the stored version becomes one higher. `Conflict` `tenant.modified_concurrently` on a version mismatch, `NotFound` if absent. |

`TenantDirectory` (`#[async_trait]`, `Send + Sync`) finds tenants across the
installation; it is not bound to a tenant. Implemented by `PgTenantDirectory`
in `crates/adapters-postgres/src/tenant.rs` and by `InMemoryTenants`.

| Method | Signature | Meaning |
| --- | --- | --- |
| `find_by_slug` | `(&self, slug: &str) -> Result<Option<DirectoryEntry>, DomainError>` | The entry for a slug, if a tenant has it. |
| `list` | `(&self) -> Result<Vec<DirectoryEntry>, DomainError>` | Every tenant, ordered by slug. |

`DirectoryEntry { slug: Slug, tenant_id: TenantId, status: TenantStatus }` is
what routing needs to know about a tenant.

### Service (`service.rs`)

- `CreateTenant { slug: String, display_name: String, open_registration: bool, system: bool }`;
  `slug` is ignored when `system` is `true`.
- `TenantService::new(units_of_work: Arc<dyn UnitOfWorkFactory>, tenants: Arc<dyn TenantRepository>, directory: Arc<dyn TenantDirectory>, clock: Arc<dyn Clock>)`.

| Entry point | Returns | Meaning |
| --- | --- | --- |
| `create(&self, command: CreateTenant, caller: Caller)` | `Tenant` | Creates and activates a tenant with default settings, or open registration when asked. |
| `get(&self, context: &TenantContext)` | `Tenant` | The tenant of the context. |
| `suspend(&self, context, reason: &str, caller)` | `Tenant` | Suspends and records why. |
| `reactivate(&self, context, caller)` | `Tenant` | Suspended back to active. |
| `schedule_deletion(&self, context, grace: Option<time::Duration>, caller)` | `Tenant` | Schedules deletion after a grace period. |
| `cancel_deletion(&self, context, caller)` | `Tenant` | Cancels a scheduled deletion; the tenant becomes suspended. |
| `change_settings(&self, context, settings: TenantSettings, caller)` | `Tenant` | Replaces the settings. |
| `find_by_slug(&self, slug: &str)` | `Option<DirectoryEntry>` | Delegates to `TenantDirectory::find_by_slug`. |
| `list(&self)` | `Vec<DirectoryEntry>` | Delegates to `TenantDirectory::list`. |

`Tenant::mark_deleted` is reached only through the purge.

### The purge (`purge.rs`)

- Ports (`ports.rs`): `TenantPurgeStore` (`due(now, limit)`, `tables()` in
  purge order, `audit_chain_end(tenant)`, `keys_held_elsewhere(tenant)`,
  and, in the system tenant's unit of work, `get`, `insert`, `update` and
  `remove_rows(uow, tenant, table) -> u64`) and `ReportSigner`
  (`sign(system, payload)` answering the compact signature,
  `public_key(system, key_id)`).
- `TenantPurgeService::new(PurgePorts { units_of_work, tenants, directory,
  store, signer, verifier, digest, clock })`.

| Entry point | Returns | Meaning |
| --- | --- | --- |
| `run(&self, limit)` | `PurgeRun { tenants, finished, removed, failures }` | Purges the tenants due, one after the other; a failure is kept and the run goes on. |
| `purge(&self, tenant)` | `PurgeOutcome { finished, removed }` | Marks the tenant deleted, opens its record with `tenant.deleted` in the system tenant, empties every table, one transaction each, for up to `PASSES_PER_RUN` passes until one removes nothing, then signs the report and records `tenant.purged`. |
| `report(&self, slug)` | `CheckedReport { report, signed_report, key_id, verified }` | The finished report, with whether its signature holds. |
| `is_system(&self, from)` | `bool` | Whether `from` is the system tenant. |
| `schedule_deletion(&self, from, slug, grace, caller)` | `Tenant` | From the system tenant only (`tenant.not_found` otherwise), the deletion of the tenant with that slug. |

### Support grants (`support.rs`)

- Port (`ports.rs`): `SupportGrantStore` with `insert`, `update` (checked
  by version: `Conflict` `tenant.support_grant_modified_concurrently`, or
  `tenant.support_grant_not_found`), `get` and `list(uow, limit)`, newest
  first, each in the unit of work of the tenant reached. Implemented by
  `PgSupportGrantStore` and `testing::InMemorySupportGrants`.
- `SupportGrantService::new(units_of_work, grants, directory, clock)`:

| Entry point | Meaning |
| --- | --- |
| `system()` | The system tenant's context. |
| `ask(from, slug, request, caller)` | From the system tenant only (`tenant.not_found` otherwise, and for an unknown slug); `tenant.system_tenant_protected` for the system tenant itself, `tenant.not_active` for a tenant that is not active. Writes the grant and `tenant.support_grant_requested` in the tenant asked. |
| `asked(from, slug)`, `asked_one(from, slug, id)`, `withdraw(from, slug, id, caller)` | The same reach; `withdraw` ends the grant as the platform. |
| `list(tenant)`, `get(tenant, id)` | The tenant's grants: the `LISTED_SUPPORT_GRANTS` = 100 newest, or one (`tenant.support_grant_not_found`). |
| `approve`, `deny`, `end(tenant, id, caller)` | The tenant's answers, each recording its event. |
| `state_of(grant)` | Its state now. |
| `in_force(tenant, id, person)` | The grant, if it is active now and `person` asked for it; otherwise `Forbidden` `tenant.support_grant_not_in_force`. |
| `admit(tenant, id, SupportRead { person, permission, operation, path }, caller)` | Checks the grant again in its own unit of work, records `tenant.support_grant_used` with the person as actor and commits, before anything is read. A refusal is `Forbidden` `tenant.support_grant_not_in_force` or `admin.forbidden`; a store that fails fails the read. |

### Verified domains (`domains.rs`)

- Ports (`ports.rs`): `DomainStore` (`insert`, `Conflict`
  `tenant.domain_already_claimed` for a name the tenant has; `get`,
  `find_by_name`, `list` ordered by name, `count` holding a lock of the
  tenant's domains until the unit of work ends, `update` checked by
  version, `tenant.domain_changed` or `tenant.domain_not_found`, and
  `tenant.domain_taken` when it becomes held while another tenant holds the
  name; `remove(id, version) -> bool`; `take` skipping and `lock` waiting
  for a domain another unit of work holds), `DomainHolders`
  (`holder(name)`, across tenants), `DueDomainChecks` (`due(now, limit)`,
  across tenants, held and due and not leased, of tenants not deleted) and
  `DomainResolver` (`txt(name) -> TxtAnswer`, never an error). Implemented
  by `PgDomainStore`, `PgDomainHolders`, `PgDueDomainChecks`,
  `hodor_adapters_dns::DnsResolver` and `testing::InMemoryDomains` and
  `testing::FakeResolver`.
- `DomainService::new(DomainPorts { units_of_work, store, holders,
  resolver, random, clock })`:

| Entry point | Meaning |
| --- | --- |
| `claim(tenant, name, caller)` | Reads the name, refuses one another tenant holds (`tenant.domain_taken`), a fifty-first (`tenant.too_many_domains`) or one claimed already; makes a token and records `tenant.domain_claimed`. |
| `list(tenant)`, `get(tenant, id)`, `find(tenant, name)` | The tenant's domains, ordered by name, or one (`tenant.domain_not_found`). |
| `verify(tenant, id, caller)` | Refuses a name another tenant holds, looks the record up outside any transaction, then locks the domain, refuses one changed meanwhile (`tenant.domain_changed`), records the check and its event if its state changed, and answers the domain as stored. |
| `release(tenant, id, caller)` | Removes the domain in any state, as it was read, and records `tenant.domain_released`. |

- `DomainChecker::new(service, due)`, for the worker: `lease_due(limit)`
  leases up to `limit` domains due, each for `lease_length()` (the time
  limit of a lookup and 20 seconds), skipping those another worker holds;
  `check(lease)` looks the record up and records the check as the system
  if the domain is still of the leased version, answering the outcome's
  name or `CHECK_SKIPPED`. `CONCURRENCY` = 8. The leases of one
  `lease_due` are one pass (`DomainCheckLease::pass`); once a pass's last
  check is done, `take_failed_lookups()` answers its `LookupFailures {
  domains, tenants, record_names }` if a lookup failed, and
  `is_the_resolvers()` when more than one tenant's did, which the worker
  logs once.

### The security posture (`posture.rs`)

- Port (`ports.rs`): `PostureStore` with `insert_acceptance` (`Conflict`
  `tenant.posture_acceptance_exists` when the finding has one),
  `acceptance(id)`, `acceptance_of(check, object_id)`, `acceptances()`
  (newest first), `remove_acceptance(id) -> bool`,
  `remove_acceptances_ended(before) -> u64`, `lock_posture()` (holds the
  tenant's posture until the unit of work ends), `latest_day(day)` (the
  latest row on or before `day`), `keep_day(day, oldest)`
  (replaces the day's row and removes the days before `oldest`) and
  `days(from, until)` (half-open, oldest first), each in the tenant's unit
  of work. Implemented by `PgPostureStore` and `testing::InMemoryPosture`.
- `PostureService::new(units_of_work, store, directory, clock)` (Decision
  0116):

| Entry point | Meaning |
| --- | --- |
| `now()` | The moment the posture is computed at. |
| `accept(tenant, AcceptFinding { check, object_id, reason, days }, caller)` | Removes the acceptances that ended 90 days or more before, then the one the finding had, refuses past `MOST_ACCEPTANCES` = 500 (`Invalid` `tenant.posture_acceptances_too_many`), inserts the acceptance and records `tenant.posture_finding_accepted`. The interface checks first that the finding is in the posture. |
| `withdraw(tenant, id, caller)` | Removes it and records `tenant.posture_acceptance_withdrawn`; `NotFound` `tenant.posture_acceptance_not_found`. |
| `acceptances(tenant)` | Those in force and those that ended in the last 90 days, newest first. |
| `keep_day(tenant, summary, at) -> PostureDay` | Holds the tenant's posture, compares the summary with the latest day kept and, when a check starts failing, records `tenant.posture_worsened` as the system (Decision 0121); keeps the summary as the score of the day of `at`, and removes the days older than `TREND_DAYS` = 30, all in one transaction. |
| `trend(tenant, today)` | The days of the 30 before `today` that have a score, oldest first. |
| `tenants_due()` | The active tenants of the directory not computed in the last hour (`COMPUTED_EVERY`), which the server computes once an hour. |

### The brand (`branding.rs`)

- Port (`ports.rs`): `LogoStore` with `put(logo)` (replaces the owner's
  logo; `NotFound` `identity.organization_not_found` for an organization
  the tenant does not have), `find(owner)`, `find_by_sha256(sha256)` and
  `remove(owner) -> Option<Logo>`, each in the tenant's unit of work.
  Implemented by `PgLogoStore` and `testing::InMemoryLogos`.
- `BrandingService::new(units_of_work, tenants, logos, digest, clock)`
  (Decision 0129):

| Entry point | Meaning |
| --- | --- |
| `read(tenant) -> BrandingRead { name, branding, logo }` | The brand and the tenant's logo, without its bytes. |
| `replace(tenant, name, branding, caller)` | `Tenant::change_branding`, stored with `tenant.branding_changed`; a broken rule changes nothing. |
| `set_logo(tenant, owner, file, caller) -> LogoSummary` | Decodes and writes the file again before opening a unit of work, stores it with `tenant.logo_changed`. |
| `remove_logo(tenant, owner, caller)` | Removes it with `tenant.logo_removed`; `NotFound` `tenant.logo_not_found` when there is none. |
| `logo(tenant, owner)` | The owner's logo, without its bytes. |
| `logo_png(tenant, sha256)` | The PNG of one of the tenant's logos; `tenant.logo_not_found` for any other name. |
| `describe(tenant) -> TenantDescription { name, registration, branding, logo, theme_tag }` | What the hosted pages learn. |
| `theme_sheet(tenant, tag)` | The theme's style sheet when `tag` is its tag; `NotFound` `tenant.theme_not_found` otherwise. |

### Guards of the administration interface (`guards.rs`)

`IdempotencyStore` (`claim(uow, &NewClaim) -> StoredClaim`, `answer(uow,
ClaimId, status, Option<&SealedSecret>, at)`, `release(uow, ClaimId)`) and
`ResourceLocks` (`take(uow, resource, LockHolderId, now, until) -> bool`,
`give_back(uow, resource, holder)`) are implemented by `PgIdempotencyStore`
and `PgResourceLocks` in `crates/adapters-postgres/src/interface_guards.rs`
and by `InMemoryIdempotencyKeys` and `InMemoryResourceLocks`; they pass
`run_idempotency_contract` and `run_lock_contract`.

`InterfaceGuards::new(InterfaceGuardPorts { units_of_work, keys, locks,
secrets: Option<Arc<dyn SecretBox>>, digest, clock })`: `tag(body)`,
`fingerprint(method, path, body)`, `claim(context, caller: UserId, key,
fingerprint) -> Claim` (`Claimed(ClaimId)`, `Answered(KeptAnswer)`,
`InProgress`, `AnswerNotKept`, `Reused`), `keep(context, claim, &KeptAnswer)`
sealing the answer for `tenant.idempotency_answer` when it can,
`give_back(context, claim)`, `lock(context, resource) -> Option<Lock>` (one
try) and `unlock(context, Lock)`. A claim holds a key 60 seconds; a key is
kept 24 hours; a lock 30 seconds.

### Limits on requests (`limits.rs`)

`RequestLimiter` (`#[async_trait]`, `Send + Sync`) counts one request:
`count(&self, uow, counter: &Counter<'_>) -> Result<u32, DomainError>` adds
one to the counter of the tenant the unit of work is bound to, for
`Counter { endpoint, bound, key, window }`, and answers the count with this
request. Implemented by `PgRequestLimiter` in
`crates/adapters-postgres/src/request_limit.rs` and by
`InMemoryRequestLimiter`; both pass `run_limiter_contract`.

`RequestLimits::new(units_of_work, tenants, limiter, ceilings: RequestLimitCeilings, clock)`;
`admit(&self, context, request: &LimitedRequest<'_>) -> Result<Admission, DomainError>`
reads the tenant's settings and counts per address, client and tenant,
narrowest first, in one unit of work, stopping at the first bound passed.
A client identifier longer than `LONGEST_COUNTED_CLIENT_ID` is not counted
per client. When a count is the bound plus one it records
`tenant.request_limit_reached` as `Actor::Anonymous`. `NotFound` when the
tenant has no settings. `Admission { counted: Vec<Counted>, seconds_left }`
has `refused_by()`, `admitted()` and `tightest()`, the bound that refused or
the one with the fewest requests left, narrowest first among equals.

Kernel items used (`hodor_kernel`): `Caller`, `Clock`, `DomainError`,
`EventEnvelope`, `EventMetadata`, `TenantContext`, `TenantId`, `UnitOfWork`,
`UnitOfWorkFactory`.

## Invariants

- `create` uses `Slug::system()` when `command.system` is set, otherwise
  `Slug::parse(&command.slug)?`; all domain steps (`Tenant::create`, optional
  `change_settings` with `RegistrationPolicy::Open`, `activate`) succeed with
  one `now` before a unit of work begins (`service.rs:TenantService::create`).
- `create` opens its unit of work with `TenantContext::assume(tenant.id())`,
  the freshly generated identifier, then inserts, records the events and
  commits (`service.rs:TenantService::create`).
- Every other change runs through the private `change`: begin, load
  (`tenant.not_found` if absent), apply exactly one domain change, `update`,
  record its event, commit. A domain error aborts before any write
  (`service.rs:TenantService::change`, `TenantService::load`).
- Lifecycle rules (which status allows which change, the empty-reason and
  grace-period checks) are enforced in the domain, not here.
- `Caller` is not checked for authorization in this layer; it fills
  `EventMetadata` (`actor`, `correlation_id`) only
  (`service.rs:TenantService::record`).
- `get` begins a unit of work and never commits (`service.rs:TenantService::get`).

## Side Effects

- Reads the injected `Clock`.
- Begins units of work through `UnitOfWorkFactory::begin`; reads and writes
  through `TenantRepository`; reads through `TenantDirectory` outside any
  tenant-bound unit of work.
- Records `TenantEvent` envelopes with `UnitOfWork::record_event`; nothing is
  published directly from this layer.

## Verification

- Run: `cargo test -p hodor-tenant`
