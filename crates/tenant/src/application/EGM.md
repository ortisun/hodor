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

There is no service entry point for `Tenant::mark_deleted`.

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
