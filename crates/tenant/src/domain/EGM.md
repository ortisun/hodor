# Tenant domain

## Overview

The tenant aggregate and its lifecycle, the slug a tenant is addressed by,
the policies that apply inside a tenant, and the events other contexts hear
about. The domain is pure; time is passed in. All modules are `pub(crate)` in
`mod.rs`; the types below are re-exported through `crate::api`.

## Interface

### `tenant.rs`

- `TenantStatus { Provisioning, Active, Suspended, PendingDeletion, Deleted }`
  with `serves_requests()`, `as_str()` and `from_stored(&str)`.
- `TenantSnapshot`: `id`, `slug`, `display_name`, `status`, `status_reason`,
  `settings`, `deletion_scheduled_for`, `deletion_requested_by: Option<Actor>`,
  `created_at`, `updated_at`,
  `version: u32` (for optimistic locking).
- `Tenant`: `create(slug, display_name, now) -> Result<(Tenant, TenantEvent), DomainError>`,
  `from_snapshot`, `snapshot`, `id`, `status`, `is_system`, and the transitions `activate`,
  `suspend(reason, now)`, `reactivate`, `schedule_deletion(grace: Option<Duration>, requested_by: Actor, now)`,
  `cancel_deletion`, `mark_deleted`, `change_settings(settings, now)`, each
  returning `Result<TenantEvent, DomainError>`.
  Constants: `MAX_DISPLAY_NAME_LENGTH = 100`,
  `DEFAULT_DELETION_GRACE = 30 days`, `MIN_DELETION_GRACE = 1 day`,
  `MAX_DELETION_GRACE = 3650 days`.

### `purge.rs`

The record and the report of a deleted tenant's purge (Decision 0110).

- `TenantPurge { tenant_id, slug, deletion_requested_by, deleted_at,
  started_at, finished_at, removed: BTreeMap<String, u64>, audit_chain:
  Option<AuditChainEnd>, keys_held_elsewhere, report: Option<String>,
  version }`: `start(&Tenant, chain, keys, now)` (only a deleted tenant
  that is not the system tenant), `is_finished`, `add(table, rows)`,
  `rows`, `report(tables, now) -> PurgeReport` (every table in purge
  order, 0 where nothing was removed), `finish(signed, now)` (once,
  `tenant.purge_finished` after).
- `AuditChainEnd { sequence, hash }`; `PurgeReport`, `TableRows`,
  `AuditChain { records, last_hash }` serialize as the report of
  `docs/architecture/contexts/tenant.md`, "The report".
- `signing_input(kid, payload)` and `compact(input, signature)` write the
  JSON Web Signature (`alg` `ES256`, `typ` `REPORT_TYPE`);
  `SignedReport::parse` (`tenant.purge_report_unreadable`) and
  `verify(&PublicKey, &dyn SignatureVerifier)` read and check it; `hex`.

### `limits.rs`

The vocabulary of limits on requests (Decision 0105).

- `LimitedEndpoint`, the twelve limited endpoints in `ALL` (with
  `device_authorization` and `device_verification`, Issue-195), written in snake
  case (`as_str`, `from_name`), with `counts_clients()`, `has(Bound)` and
  `default_ceiling(Bound) -> Option<u32>`, the table of
  `docs/architecture/contexts/tenant.md`.
- `Bound { Tenant, Client, Address }`, `ALL` and `NARROWEST_FIRST`
  (address, client, tenant), `as_str`, `from_name`.
- `RequestLimitCeilings`: the defaults, with replacements read by
  `parse("endpoint.bound=count,…")` from `HODOR_REQUEST_LIMITS`; `of`.
- `RequestLimit { endpoint, bound, per_minute }` and `RequestLimitPolicy`,
  the tenant's own bounds, with `own` and `in_force(ceilings, endpoint,
  bound)`, the lower of the tenant's and the ceiling.
- `Window { start, end }`: `containing(now)`, aligned on the minute, and
  `seconds_left(now)`, 1 to 60.
- `WINDOW_SECONDS = 60`, `MOST_PER_MINUTE = 1_000_000`,
  `LONGEST_COUNTED_CLIENT_ID = 255`.

### `slug.rs`

- `Slug`: `parse(&str)`, `system()`, `from_stored(&str)`, `is_system()`,
  `as_str()`, `Display`; `MIN_LENGTH = 2`, `MAX_LENGTH = 63`.

### `settings.rs`

- `TenantSettings { password, session, lockout, registration, authentication, groups, provisioning, pushed_requests, dpop, session_management, backchannel_authentication, request_limits }` with
  `validate()`; `Default`, `Serialize`, `Deserialize`. `authentication`,
  `groups`, `provisioning`, `pushed_requests`, `dpop`, `session_management` and
  `backchannel_authentication` are `#[serde(default)]`,
  so settings stored before they existed still read.
- `PushedRequestPolicy { lifetime_seconds: u16, required: bool }`, 60 and
  `false` by default, the life 10 to 600 (`SHORTEST_LIFETIME_SECONDS`,
  `LONGEST_LIFETIME_SECONDS`, else `tenant.settings_invalid`), with
  `lifetime()` as `time::Duration`: how long a pushed authorization request
  waits and whether every client must push.
- `DpopPolicy { nonces_required: bool }`, `false` by default: whether
  every DPoP proof sent to the tenant must carry a nonce (Decision 0090).
- `SessionManagementPolicy { enabled: bool }`, `false` by default: whether
  the tenant answers with `session_state`, keeps a browser state and serves
  the `check_session_iframe` (Decision 0088).
- `BackchannelAuthenticationPolicy { enabled: bool, lifetime_seconds: u16, interval_seconds: u16,
  approval_assurance: AssuranceRequirement, email: bool, device_service_assurance:
  Option<AssuranceRequirement> }`, off, 120, 5, `MultiFactor`, off and none by
  default, the life 10 to 600 and the interval 5 to 60
  (`SHORTEST_`/`LONGEST_LIFETIME_SECONDS`, `SHORTEST_`/`LONGEST_INTERVAL_SECONDS`,
  else `tenant.settings_invalid`): whether the tenant offers client-initiated
  backchannel authentication (Decision 0095); the least an approval must
  reach, whether the person is told by email, and the most the tenant's
  authentication device service may vouch for, none letting no service
  approve (Decision 0100). The three later members are `#[serde(default)]`.
- `RetentionPolicy { audit_records_days: Option<u32>, sessions_days:
  Option<u32>, account_deletion_grace_days: u32 }`, the tenant's
  `retention`: audit records kept 30 to 3650 days or forever
  (`SHORTEST_AUDIT_RECORDS_DAYS`, `LONGEST_DAYS`), ended sessions 0 to 3650
  days or as the installation keeps them, and the days between a person
  asking for their account's deletion and the deletion, 0 to 30
  (`LONGEST_ACCOUNT_DELETION_GRACE_DAYS`), 14 by default; else
  `tenant.settings_invalid`. Settings stored before the grace existed read
  it as 14.
- `ProvisioningPolicy { deprovisioning: Deprovisioning }`, where
  `Deprovisioning` is `Deactivate` (the default) or `Delete`, stored as
  `deactivate` and `delete`: what SCIM deprovisioning does.
- `PasswordPolicy { min_length, max_length, history_depth, reject_breached, breached_unreachable }`; `BreachedUnreachable` is `Allow` (the default, also for settings stored before it) or `Refuse`, written `allow` and `refuse`.
- `SessionPolicy { idle_timeout_seconds, absolute_timeout_seconds }` with
  `idle_timeout()` and `absolute_timeout()` as `time::Duration`.
- `AdministratorSessionPolicy { idle_timeout_seconds, phishing_resistant_required }`,
  the settings' `administrator_sessions` (`#[serde(default)]`), with
  `idle_timeout()`: how long the console's administrator session lasts
  without a request of the console, and whether administrators must sign in
  with a security key or a passkey (Decision 0115).
- `LockoutPolicy { max_failures, window_seconds, first_lockout_seconds, longest_lockout_seconds }`.
- `RegistrationPolicy { Closed (default), Open }`, serialized in snake case.
- `AuthenticationPolicy { second_factor, assurance_levels, email_sign_in }`. `email_sign_in` is `EmailSignInPolicy { code: bool, link: bool }`, both `false` by default and when absent from stored settings (`#[serde(default)]`). `assurance_levels`
  is `AssuranceLevels` (`settings.rs:AssuranceLevels`), one to three
  `AssuranceLevel { acr, requirement }` with `AssuranceRequirement`
  `SingleFactor < MultiFactor < PhishingResistant` (snake case); `new` sorts
  weakest first and validates, `levels()` lists weakest first, `asked(acr_values)`
  is the weakest level a request names, `reached(requirement)` the name of the
  strongest level at or below it. The default is `ACR_SINGLE_FACTOR` and
  `ACR_MULTI_FACTOR`; settings stored without the field read it.
- The second factor policy is
  `SecondFactorPolicy { NotRequired (default), Required }`, serialized in snake
  case. Read by the authentication context when a sign-in advances and completes.

### `support.rs`

A support grant: one platform administrator's read of a tenant, asked from
the system tenant and answered by the tenant (Decision 0117), kept in the
tenant it reaches.

- `SupportGrantId` (`define_id!`). Bounds: a reason of 1 to
  `LONGEST_SUPPORT_REASON` = 1000 characters, 1 to
  `MAX_SUPPORT_PERMISSIONS` = 20 permissions, `SHORTEST_SUPPORT_MINUTES` =
  15 to `LONGEST_SUPPORT_MINUTES` = 480, `SUPPORT_ANSWER_WINDOW` = 24 hours,
  and a requester's name of at most `LONGEST_REQUESTER` = 320.
- `SupportGrantStatus` (stored: `requested`, `active`, `denied`, `ended`)
  and `SupportGrantState` (read at a time: the same and `expired`, for a
  request unanswered or a grant past its end). `EndedBy`: `Tenant` or
  `Platform`.
- `SupportGrant`:
  - `request(SupportRequest { requested_by: RequestedBy { id, name },
    reason, scope, minutes }, now)`: the reason trimmed; the scope sorted,
    each permission once, each a lowercase name ending in `:read`
    (`Invalid` `tenant.support_grant_reason_invalid`,
    `tenant.support_grant_scope_invalid`,
    `tenant.support_grant_minutes_invalid`). It expires unanswered after
    `SUPPORT_ANSWER_WINDOW`. Which permissions a grant may hold is the
    authorization context's rule (`Permission::is_grantable_to_support`),
    checked by the interface.
  - `state_at(now)`; `approve(by, now)` sets the end to `now` plus the
    minutes; `deny(by, now)`; `end(by, side, now)` from requested or active.
    Any other change is `Conflict` `tenant.support_grant_invalid_transition`.
  - `admit(person, permission, now) -> Result<(), Refusal>`: `NotInForce`
    unless the grant is active now and `person` asked for it,
    `OutsideScope` unless the permission is in its scope.
- `SupportGrantEvent`, untagged: `Requested` (`tenant.support_grant_requested`,
  with the requester's identifier and name, the reason, the scope and the
  minutes), `Approved { expires_at }` (`tenant.support_grant_approved`),
  `Denied` (`tenant.support_grant_denied`), `Ended { by }`
  (`tenant.support_grant_ended`), `Used { grant_id, operation, path }`
  (`tenant.support_grant_used`).

### `domains.rs`

Verified domains (Decision 0123): a domain a tenant claims, proves with a
DNS `TXT` record holding a token it is given, and keeps proving.

- `TenantDomainId` (`define_id!`). `DomainName::parse(given)`: trimmed,
  one final dot removed, lowercased, ASCII, at most `LONGEST_DOMAIN_NAME` =
  253 characters, two labels or more of 1 to 63 of `a-z`, `0-9` and `-`,
  none starting or ending with `-`, the last not all digits nor
  `localhost`, `local`, `invalid` or `arpa`; otherwise `Invalid`
  `tenant.domain_name_invalid`. `from_stored`, `as_str`, `record_name()`
  (`_hodor-challenge.` and the name).
- `VerificationToken::generate(random)`: `TOKEN_BYTES` = 32 random bytes
  in base64url without padding, `TOKEN_LENGTH` = 43 characters; its
  `Debug` hides it. `from_stored` checks the length and the alphabet.
- `DomainStatus` (`unverified`, `verified`, `failing`; `is_held()` for the
  last two), `CheckOutcome` (`found`, `record_missing`,
  `record_mismatch`, `lookup_failed`), `TxtAnswer` (`Records`,
  `NoRecords`, `Failed`), each read back by name.
- `TenantDomain`: `claim(name, token, actor, now)` (unverified, with the
  event `Claimed`), `from_snapshot`, `snapshot`, `record_value()`
  (`hodor-domain-verification=` and the token), `outcome_of(answer)` (found
  only when one record equals the value exactly), `record_check(outcome,
  now)`: unverified and found becomes verified, checked again after
  `CHECK_INTERVAL` = 24 hours; verified and not found becomes failing,
  checked every `RETRY_INTERVAL` = hour; failing and found recovers;
  failing and not found for `GRACE` = 72 hours from the first failure
  becomes unverified with `lost_at`. Only `record_missing` and
  `record_mismatch` count; `lookup_failed` keeps the state, sets
  `lookup_failing_since` on a held domain, checks again in an hour and
  never loses the domain, and any answer of DNS clears it.
  `is_due(now)`, `lease(now, until)` (`Conflict` `tenant.domain_changed`
  when not due), `needs_attention()` (failing, verified with its
  lookups failing, or lost and not verified again) and `released()`.
- `TenantDomainEvent`, untagged, none carrying the token: `Claimed`
  (`tenant.domain_claimed`), `Verified`, `CheckFailed { outcome }`,
  `CheckRecovered { failing_since }`, `VerificationLost { outcome,
  failing_since }`, `Released { status }`.
- Errors: `domain_not_found` (`NotFound`), `domain_taken`,
  `domain_already_claimed`, `too_many_domains` (more than `MOST_DOMAINS` =
  50) and `domain_changed` (`Conflict`).

### `posture.rs`

The rules of the security posture (Decision 0116): its checks, its score,
the score of each day, and the acceptance of a finding as a known risk.

- `PostureSeverity` (`High`, `Medium`, `Low`, ordered so; `as_str()`,
  `points()`: 20, 10 and 5).
- `PostureCheck`, the sixteen checks in the order of the interface's
  table (the fifteenth, `audit_stream_failing`, high, from Decision 0121; the
  sixteenth, `domain_verification_failing`, medium, from Decision 0123),
  `ALL`, `name()`, `severity()` and `from_name(name)`. A check's name and
  severity never change once released.
- `posture_score(failing)`: 100 less the points of each failing check,
  counted once, never below 0.
- `PostureSummary::of(findings)` from `(check, accepted)` pairs: the score,
  the findings not accepted by severity, the accepted ones, and a
  `CheckCount { check, findings, accepted }` for every check;
  `failing()`; `day(at) -> PostureDay { day, score, high, medium, low,
  accepted, failing, computed_at }`, its day the UTC date of `at`.
- `PostureDay::worsened_since(previous)`: `PostureEvent::PostureWorsened`
  (`tenant.posture_worsened`, with the day, the score, the previous day and
  score, and `newly_failing`, the checks failing now that did not then),
  or nothing when there was no day before or no check started failing
  (Decision 0121).
- `PostureAcceptanceId` (`define_id!`). Bounds: a reason of 1 to
  `LONGEST_ACCEPTANCE_REASON` = 500 characters once trimmed, an object
  identifier of 1 to `LONGEST_FINDING_OBJECT` = 200, `FEWEST_ACCEPTANCE_DAYS`
  = 1 to `MOST_ACCEPTANCE_DAYS` = 90, `MOST_ACCEPTANCES` = 500, an ended
  acceptance kept `ENDED_ACCEPTANCE_KEPT` = 90 days, `TREND_DAYS` = 30.
- `PostureAcceptance`: `accept(AcceptFinding, by, now)` (`Invalid`
  `tenant.posture_acceptance_invalid` for an unknown check or a bound
  broken), `from_snapshot`, `snapshot`, `id`, `check`, `object_id`,
  `names(check, object_id)`, `in_force_at(now)` (before its end),
  `forgotten_at(now)` (90 days after its end) and `withdrawn()`.
  `posture_acceptance_not_found()`.
- `PostureEvent`, untagged: `FindingAccepted { acceptance_id, check,
  object_id, reason, expires_at }` (`tenant.posture_finding_accepted`) and
  `AcceptanceWithdrawn { acceptance_id, check, object_id }`
  (`tenant.posture_acceptance_withdrawn`).

### `branding.rs`

A tenant's brand (Decision 0129): its default language, its messages on the
sign-in page and its theme, checked for contrast.

- `Color`, `#rrggbb` only: `parse` (`Invalid` `tenant.theme_invalid` for
  three digits, an alpha, a name, a function or anything after the six
  digits), `from_bytes`, `bytes()` (its red, green and blue, read by
  `PgMessageBrand` for the colors of a tenant's messages), `luminance()` (the relative luminance of the Web
  Content Accessibility Guidelines); written lowercase by `Display` and
  `Serialize`. `contrast(first, second)`, from 1 to 21.
- `TEXT_CONTRAST` = 4.5, `CONTROL_CONTRAST` = 3; `LIGHT_BACKGROUNDS`
  (`#ffffff`, `#eff1f2`) and `DARK_BACKGROUNDS` (`#181c20`, `#22262b`).
- `Language` (`English` `en`, `BrazilianPortuguese` `pt-BR`; `ALL`,
  `as_str`, `parse`, `Invalid` `tenant.branding_invalid` otherwise).
- `ThemeColors { accent, text_on_accent, accent_text }` and `Theme { light,
  dark }`, both `deny_unknown_fields`. `Theme::check_contrast()` checks, light
  first, the accent on each background (3 to 1), the text on the accent
  (4.5 to 1), then the accent's text on each background (4.5 to 1), and
  refuses the first pair below with `Invalid`
  `tenant.theme_contrast_too_low`, naming the appearance, the two colors
  and the ratio rounded down to two decimals. `Theme::style_sheet()` writes
  one rule on `[data-astryx-theme="hodor"]` with `--color-accent`,
  `--focus-outline-color`, `--color-on-accent`, `--color-text-accent` and
  `--color-icon-accent`, each `light-dark(<light>, <dark>)`, and nothing
  else.
- `Branding { default_language, sign_in_message: BTreeMap<Language,
  String>, theme: Option<Theme> }`, every field `serde(default)`, kept in
  `TenantSettings::branding`. `validate()`: a message of 1 to
  `LONGEST_SIGN_IN_MESSAGE` = 300 characters without a control character or
  a space at either end (`tenant.branding_invalid`), then the theme's
  contrast. `theme_tag(sha256)`: the first 16 hexadecimal digits.

### `logo.rs`

Logos of a tenant and of its organizations (Decision 0129).

- `LogoImage::from_upload(file)`: refuses a file over `LARGEST_LOGO_BYTES` =
  262,144 (`Invalid` `tenant.logo_too_large`), one that does not start with
  PNG's signature, whose header says a side over `LONGEST_LOGO_SIDE` = 1024
  (read before any pixel is decoded), or that does not decode whole with
  every checksum (`Invalid` `tenant.logo_invalid`). The decoder may
  allocate 16 mebibytes and skips text chunks. The first frame's pixels are
  written again as a PNG of 8-bit red, green, blue and alpha holding
  `IHDR`, `IDAT` and `IEND` only. `png()`, `width()`, `height()`,
  `sha256(digest)` in lowercase hexadecimal.
- `LogoOwner` (`Tenant`, `Organization(OrganizationId)`; `organization()`).
- `Logo { id: LogoId, owner, sha256, png, width, height, changed_by,
  changed_at }`, `Logo::new(owner, image, digest, by, at)`, `summary() ->
  LogoSummary { sha256, width, height, changed_at }`.
- `is_logo_name(name)`: 64 lowercase hexadecimal digits.
  `logo_not_found()` (`NotFound` `tenant.logo_not_found`),
  `logo_too_large(length)`.

### `event.rs`

`TenantEvent` (`Serialize`, untagged) implements `hodor_kernel::DomainEvent`:

| Variant | Fields | `event_type()` |
| --- | --- | --- |
| `Created` | `tenant_id`, `slug`, `display_name` | `tenant.created` |
| `Activated` | `tenant_id` | `tenant.activated` |
| `Suspended` | `tenant_id`, `reason` | `tenant.suspended` |
| `Reactivated` | `tenant_id` | `tenant.reactivated` |
| `DeletionScheduled` | `tenant_id`, `deletion_date` (RFC 3339) | `tenant.deletion_scheduled` |
| `DeletionCancelled` | `tenant_id` | `tenant.deletion_cancelled` |
| `Deleted` | `tenant_id`, `slug`, `deletion_requested_by`; recorded in the system tenant | `tenant.deleted` |
| `Purged` | `tenant_id`, `slug`, `rows`, `report_sha256`; recorded in the system tenant | `tenant.purged` |
| `SettingsChanged` | `tenant_id`, `settings: TenantSettings` | `tenant.settings_changed` |
| `RequestLimitReached` | `endpoint`, `bound`, `per_minute`, `window_started_at` (RFC 3339), `client_id` when the bound is a client's; never the address | `tenant.request_limit_reached` |
| `BrandingChanged` | `tenant_id`, `name`, `default_language`, `sign_in_message`, `theme` | `tenant.branding_changed` |
| `LogoChanged` | `organization_id` (null for the tenant's own), `sha256`, `width`, `height` | `tenant.logo_changed` |
| `LogoRemoved` | `organization_id`, `sha256` | `tenant.logo_removed` |

## Invariants

- Lifecycle (`tenant.rs:Tenant`): `create` starts in `Provisioning` with
  default settings and version 0; `activate` requires `Provisioning`;
  `suspend` requires `Active`; `reactivate` requires `Suspended` and clears
  the reason; `schedule_deletion` requires `Active` or `Suspended`;
  `cancel_deletion` requires `PendingDeletion` and leads to `Suspended` (never
  `Active`) with reason `"deletion cancelled"`; `mark_deleted` requires
  `PendingDeletion` and a passed deletion date
  (`tenant.deletion_date_not_reached` otherwise); `schedule_deletion` and
  `mark_deleted` refuse the system tenant (`tenant.system_tenant_protected`),
  and `deletion_requested_by` is kept from the scheduling to the deletion
  and cleared by `cancel_deletion`; `change_settings` is refused
  only for `Deleted`. A wrong status gives `Conflict`
  `tenant.invalid_transition`.
- Only `Active` serves requests (`TenantStatus::serves_requests`).
- The display name is trimmed and must have 1 to 100 characters
  (`tenant.display_name_invalid`); a suspension reason is trimmed and must not
  be empty (`tenant.suspension_reason_missing`); a grace period under one day
  gives `tenant.deletion_grace_too_short`, one over 3650 days
  `tenant.deletion_grace_too_long`.
- A slug has 2 to 63 bytes of lowercase letters, digits and hyphens, starts
  and ends with a letter or digit, and has no `--` (`tenant.slug_invalid`).
  `Slug::parse` also rejects the reserved slugs `system`, `platform`,
  `admin`, `api`, `static`, `health` (`tenant.slug_reserved`);
  `Slug::from_stored` accepts them (`slug.rs`).
- Settings are validated as a whole and the first broken rule gives `Invalid`
  `tenant.settings_invalid` (`settings.rs:TenantSettings::validate`):

| Policy | Default | Allowed |
| --- | --- | --- |
| Password minimum length | 12 | 8 to 128 |
| Password maximum length | 128 | minimum to 1024 |
| Password history depth | 5 | at most 24 |
| Reject breached passwords | `true` | any |
| Session idle timeout | 30 minutes | 1 minute to the absolute timeout |
| Session absolute timeout | 12 hours | at most 30 days |
| Administrator session idle limit | 15 minutes | 5 to 15 minutes |
| Administrators need a security key or a passkey | `false` | any |
| Lockout failures | 5 | 3 to 20 |
| Lockout window | 15 minutes | 1 minute to 24 hours |
| First lockout | 1 minute | 10 seconds to the longest lockout |
| Longest lockout | 1 hour | at most 24 hours |
| Registration | `Closed` | `Closed` or `Open` |

- `TenantStatus::from_stored` returns an internal `tenant.status_unknown`
  error for an unknown name.

## Side Effects

- None. `Tenant::create` calls `TenantId::generate` for the identifier.

## Guards (`guards.rs`)

`IdempotencyKey::parse` (1 to 255 characters from `!` to `~`, otherwise
`request.idempotency_key_invalid`), `Fingerprint::of(digest, method, path,
body)`, `tag_of(digest, body)` (a strong entity tag of the SHA-256 in
base64url), `names(header, tag)` (`*`, a list, a weak form of the tag), and
the lifetimes `IDEMPOTENCY_KEY_LIFETIME`, `IDEMPOTENCY_CLAIM_LIFETIME` and
`RESOURCE_LOCK_LIFETIME`.

## Verification

- Run: `cargo test -p hodor-tenant`
