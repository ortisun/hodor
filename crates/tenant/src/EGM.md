# hodor-tenant source

## Overview

The tenant context: tenants are the hard isolation boundary of Hodor. It
owns which tenants exist, whether a tenant may serve requests, and which
policies apply inside it (`lib.rs` crate documentation). The specification it
follows is `docs/architecture/contexts/tenant.md`.

`lib.rs` keeps `application` and `domain` private and exposes the public
surface through `pub mod api`.

## Interface

- `api` re-exports:
  - Ports: `TenantRepository`, `TenantDirectory`, `DirectoryEntry`.
  - Service: `TenantService`, `CreateTenant`.
  - Event: `TenantEvent`.
  - Support grants (Decision 0117): `SupportGrantService`, `SupportRead`,
    `LISTED_SUPPORT_GRANTS`, the port `SupportGrantStore`, `SupportGrant`,
    `SupportGrantId`, `SupportGrantSnapshot`, `SupportGrantState`,
    `SupportGrantStatus`, `SupportGrantEvent`, `SupportRequest`,
    `RequestedBy`, `EndedBy`, `Refusal`, their bounds, and
    `support_grant_not_in_force`, `support_grant_scope_invalid` and
    `support_grant_not_found`.
  - The security posture (Decision 0116): `PostureService`, the port
    `PostureStore`, `PostureCheck`, `PostureSeverity`, `PostureSummary`,
    `CheckCount`, `PostureDay`, `AcceptFinding`, `PostureAcceptance`,
    `PostureAcceptanceId`, `PostureAcceptanceSnapshot`, `PostureEvent`,
    `posture_score`, `posture_acceptance_not_found`, `TREND_DAYS` and the
    bounds of an acceptance.
  - The brand (Decision 0129): `BrandingService`, `BrandingRead`,
    `TenantDescription`, the port `LogoStore`, `Branding`, `Color`,
    `Language`, `Theme`, `ThemeColors`, `contrast`, `TEXT_CONTRAST`,
    `CONTROL_CONTRAST`, `LIGHT_BACKGROUNDS`, `DARK_BACKGROUNDS`,
    `LONGEST_SIGN_IN_MESSAGE`, `Logo`, `LogoId`, `LogoImage`, `LogoOwner`,
    `LogoSummary`, `LARGEST_LOGO_BYTES`, `LONGEST_LOGO_SIDE`,
    `is_logo_name`, `logo_not_found` and `logo_too_large`.
  - Verified domains (Decision 0123): `DomainService`, `DomainPorts`,
    `DomainChecker`, `DomainCheckLease`, `LookupFailures`, `CHECK_SKIPPED`, the ports
    `DomainStore`, `DomainHolders`, `DueDomainChecks` and `DomainResolver`,
    `TenantDomain`, `TenantDomainId`, `TenantDomainSnapshot`,
    `TenantDomainEvent`, `DomainName`, `DomainStatus`, `CheckOutcome`,
    `TxtAnswer`, `VerificationToken`, the intervals and bounds
    (`CHECK_INTERVAL`, `RETRY_INTERVAL`, `GRACE`, `LOOKUP_TIME_LIMIT`,
    `MOST_DOMAINS`, `LONGEST_DOMAIN_NAME`, `RECORD_LABEL`,
    `RECORD_VALUE_PREFIX`, `TOKEN_BYTES`, `TOKEN_LENGTH`) and the errors
    `domain_name_invalid`, `domain_not_found`, `domain_taken`,
    `domain_already_claimed`, `too_many_domains` and `domain_changed`.
  - Domain: `Tenant`, `TenantSnapshot`, `TenantStatus`, `Slug`,
    `TenantSettings`, `PasswordPolicy`, `SessionPolicy`, `LockoutPolicy`,
    `RegistrationPolicy`, `AuthenticationPolicy`, `SecondFactorPolicy`.
  - The text message policy (Decision 0134): `TextMessagePolicy`, kept in
    `AuthenticationPolicy.text_messages`, with `phone_numbers`, `sign_in`,
    `second_factor` (every use off by default, and settings stored before
    it existed read as the default) and `countries`, the country calling
    codes a number may have; `allows_country_of(number)`. Validation
    refuses `sign_in` or `second_factor` without `phone_numbers`, phone
    numbers with no country, more than `MAX_COUNTRIES` (50), a code listed
    twice, and a code not in `COUNTRY_CALLING_CODES` (those of the
    International Telecommunication Union that name a country or an area;
    no code begins another). `country_calling_code(number)` gives the code
    a number written as `+` and its digits begins with.
  - Request limits: `LimitedEndpoint`, `Bound`, `RequestLimit`,
    `RequestLimitCeilings`, `RequestLimitPolicy`, `Window`,
    `WINDOW_SECONDS`, `MOST_PER_MINUTE`, `LONGEST_COUNTED_CLIENT_ID`, and
    `counted_address(address)`, the address a limit counts (an IPv4
    address whole, an IPv6 one by its network of 64 bits), which the HTTP
    layer and the authentication context share. `LimitedEndpoint::TextMessage`
    (`text_message`) is not a route: it counts each asking for a code by
    text message, 60 a minute for the tenant and 10 for an address by
    default.
  - From the kernel: `hodor_kernel::Caller`.
- `testing` (public test-support module, compiled only under
  `#[cfg(any(test, feature = "testing"))]`; the `testing` feature enables
  `hodor-kernel/testing`):
  - `InMemoryTenants`: implements both `TenantRepository` and
    `TenantDirectory` over a shared `Arc<Mutex<BTreeMap<TenantId, Tenant>>>`.
  - `Ports<'a> { units_of_work, tenants, directory }` and
    `run_contract(ports: Ports<'_>, prefix: &str)`: the contract both the
    in-memory fake and the PostgreSQL adapter run (module documentation);
    `prefix` keeps slugs apart when runs share a database.
  - `InMemorySupportGrants` (with `fail()`, `fail_after(calls)` and
    `recover()`, after which every call answers `storage.unavailable`),
    `SupportGrantPorts`, `support_grant(at)` and
    `run_support_grant_contract(ports)`: the contract both stores run, other
    tenants included; `in_memory_support_grants(units_of_work, grants,
    tenants, clock)` builds the service on them.
  - `InMemoryPosture`, `PosturePorts`, `posture_acceptance(check,
    object_id, at, days)`, `posture_day(at, score)` and
    `run_posture_contract(ports)`: the contract both stores run, other
    tenants included; `in_memory_posture(units_of_work, store, tenants,
    clock)` builds the service on them.
  - `InMemoryDomains` (every tenant's domains in one place, implementing
    `DomainStore`, `DomainHolders` and `DueDomainChecks`, with
    `change(tenant, id, change)` and `stored(tenant, id)`), `FakeResolver`
    (answers what a test tells it, `NoRecords` otherwise, and records the
    names asked; never the network), `DomainStorePorts`,
    `claimed_domain(name, at)` and `run_domain_contract(ports)`: the
    contract both stores run, other tenants included;
    `in_memory_domains(units_of_work, store, resolver, clock)` builds the
    service on them (`testing/domains.rs`).
  - Logos: `InMemoryLogos` (`len`, `is_empty`), `LogoStorePorts { units_of_work,
    store, tenant, organization, other_tenant }`, `run_logo_contract(ports)`,
    `sample_logo(owner, seed)`, `in_memory_branding(units_of_work, tenants,
    logos, clock)`, and the PNG files `png_file(width, height,
    seed)`, `png_file_of_noise(side)` and `png_file_with_text(text)` for tests of other crates
    (`testing/logos.rs`).
- Subdirectories:
  - [application](./application/EGM.md): `TenantRepository` and
    `TenantDirectory` ports and `TenantService` use cases.
  - [domain](./domain/EGM.md): `Tenant` lifecycle, `Slug` rules,
    `TenantSettings` bounds and `TenantEvent`.

## Invariants

- Other crates may use only what `api` re-exports (`lib.rs`).
- The contract (`testing.rs:run_contract`) requires that a stored tenant
  loads back unchanged; a slug can be taken once (`tenant.slug_taken`); a
  tenant is invisible from another tenant's unit of work; an update raises
  the version by one; a stale update fails with
  `tenant.modified_concurrently`; an update from another tenant fails with
  `tenant.not_found`; the directory follows status changes and lists by slug.
- `InMemoryTenants::insert` rejects a unit of work bound to a different
  tenant with an internal `tenant.context_mismatch` error.

## Side Effects

- None at the crate root. The `testing` module mutates in-process memory
  only.

## Verification

- Run: `cargo test -p hodor-tenant`
