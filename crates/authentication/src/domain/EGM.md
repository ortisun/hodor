# authentication/src/domain

## Overview

The domain model of the authentication context: flows as data, the engine that
interprets them, the sign-in transaction and its states, the authenticator
extension point, attempt counting and lockout, verification tokens, codes by
text message, and the context's events. The code here does no input or output; time, randomness and
hashing arrive as parameters. Every module is `pub(crate)`; the public names
reach other crates only through `hodor_authentication::api` in `../lib.rs`.

## Interface

### Flows (`flow.rs`)

- `AuthFlow { name, version, steps, alternatives, minimum_assurance }`
  (`flow.rs:AuthFlow`); `AuthFlow::built_in()` is the `"built-in"` flow,
  version 1, with steps `identifier` then `password` and minimum assurance
  `Assurance::SingleFactor`; `with_step(key, authenticator, requirement)` adds
  a step at the end; `with_alternative(key, authenticator)` adds an
  alternative step; `with_substitute(key, authenticator)` lets the kind of
  authenticator satisfy the step with that key in its place;
  `required_steps()` counts the leading required steps. The built-in flow
  is named `BUILT_IN` (`"built-in"`).
- `FlowStep { key, authenticator, requirement, substitutes, options }`
  (`flow.rs:FlowStep`); `substitutes` are kinds of authenticator, each
  submitted under its own kind as key; a step with `options` is a choice,
  and the person picks one of the kinds it names.
- `Requirement` (`flow.rs:Requirement`): `Required`, `Optional` (performed when
  the authenticator's `has_means` says yes), `Conditional(Condition)`
  (performed when the condition holds and `has_means` says yes);
  `is_required()`.
- `Condition` (`flow.rs:Condition`): `AssuranceNotReached`, which holds while
  the satisfied methods are below the assurance the sign-in must reach, and
  `MultiFactorNotReached`, which holds while they are below multi-factor, and
  `StrongerAssuranceNeeded`, which holds while they are below the higher of
  multi-factor and what the sign-in must reach.

### Versions of a tenant's flow (`flow_version.rs`)

- Limits: `MOST_DRAFTS` (20), `MOST_VERSIONS` (500 a tenant),
  `MOST_RECORDS` (100,000 a run of report-only), `REPORT_ONLY_DAYS`
  (from 1 to 30, 7 when not given), `RECORDS_KEPT` (30 days after a run
  ended).
- `FlowRef`: `BuiltIn` or `Version(number)`; serialized as the word
  `"built-in"` or a number.
- `FlowVersion` (`draft`, `change`, `make_final`, `is_final`) over a
  `FlowVersionSnapshot`; `VersionState` is `draft` or `final`; a final
  version never changes (`version_final()`).
- `TenantFlowSnapshot`: what is in force, the run of report-only and the
  next number; `ReportOnlyRun` and `RunEnd` say whether a run is going and
  why it ended. `Publication` records a publication or a rollback.
- `FlowReportRecord`, `Ended` and `Comparison` (`same`, `asks_more`,
  `asks_less`, `asks_otherwise`, `cannot_complete`; `Comparison::of`).
- The refusals: `report_only_running`, `report_only_not_running`,
  `flow_changed`, `version_changed`, `version_not_found`.

### The document of a version (`flow_document.rs`)

- `FlowDocument` with `StepDocument`, `AlternativeDocument`,
  `ConditionDocument`, `AssuranceWord` and `RequirementWord`; at most
  `LARGEST_DOCUMENT` (32 KiB). `from_value` checks the shape alone and
  refuses a member missing or unknown; `canonical()` is the bytes the
  digest is taken over; `to_flow(number)` and `of(flow, description)`
  turn it into an `AuthFlow` and back; `named()` answers the applications
  and the groups it names.

### Checking a flow (`flow_check.rs`)

- `Problem { severity, code, step, message, people }` with `Severity`
  `error` or `warning`; `Problem::locked_out(people)`.
- `Catalog` of `CatalogKind` (`traits`, `availability`, `used_as()`):
  every kind of authenticator and whether the installation and the tenant
  offer it (`Availability`, `why_not()`).
- `rules(flow, traits)` is every rule of a valid flow, the built-in one
  included; `check(document, catalog, known)` adds what is offered,
  conditions that can hold and limits on size, and answers every problem,
  not the first.

### Engine (`engine.rs`)

- `method_not_offered()`: `Forbidden` `authentication.method_not_offered`,
  a way of signing in the tenant or the route does not offer.
- `FlowEngine` (`engine.rs:FlowEngine`): `new()`, `with(authenticator)`
  (a later registration of the same kind replaces the earlier one),
  `validate(flow)`,
  `submit(tenant, flow, transaction, input, demanded, now) -> Progress`
  (`demanded` is the assurance the tenant's policy asks beyond the flow's
  minimum; after a satisfied step the steps to be passed over are passed over,
  and an error leaves the transaction unchanged),
  `submit_step(...) -> Submitted { progress, enrolled }`, the same with what
  an enrollment step put in use (`submit` keeps only `progress`),
  `challenge(tenant, flow, transaction, asked: &ExternalInput, now)` (the
  step named by `asked.step`: the current step's, or an alternative's while
  `current_step` is 0; `asked.fields` go to the authenticator; the
  challenge is kept in the transaction only when the authenticator gives
  one, and so is the `enrollment` it began, in place of an earlier one), `offered_alternatives(tenant, flow)` (the keys of the alternatives
  whose authenticator's `offered` is true), and both `submit` and
  `challenge` refuse an alternative that is not offered with `Forbidden`
  `authentication.method_not_offered`,
  `assurance(transaction) -> Option<Assurance>` over the carried and satisfied
  methods, `assurance_of_methods(methods)` (counts `factor` and
  `second_factor` of every method; two kinds with an authenticator whose
  `resists_phishing()` is true are `PhishingResistant`),
  `satisfied_by(flow, carried)` (steps a step-up starts past),
  `reachable(tenant, flow, transaction, must_reach)` and
  `settle(tenant, flow, transaction, demanded)` for a step-up just started.
- `Authenticator::resists_phishing()` defaults to `false`; the WebAuthn and
  passkey authenticators answer `true`.
- `AuthTransaction::start_step_up(...)` makes a step-up transaction with
  `carried_methods`, `demanded` and `raised_session`; `counted_methods()` is
  the carried methods followed by the satisfied ones.
- Validity rules added for steps that are not required: they come after every
  required step, never establish who is signing in, and prove a factor; only
  required steps count towards the minimum assurance.
- `Progress` (`engine.rs:Progress`): `Next { step }`, `ReadyToComplete`,
  `Rejected { attempts_left }`, `Failed`.

### Authenticators (`authenticator.rs`)

- `Authenticator` trait (`authenticator.rs:Authenticator`), the context's
  extension point: `kind() -> &'static str`, `traits() -> AuthenticatorTraits`,
  `perform(tenant, transaction, input) -> StepOutcome`, and
  `has_means(tenant, transaction) -> bool`, asked only for steps that are not
  required; the default answers `true`; `challenge(tenant, transaction,
  asked: &ExternalInput) -> Option<StepChallenge>`, for a step that checks an
  answer only to a question it asked, or that sends something, as the email
  alternatives do; the default answers `None`; and `offered(tenant) -> bool`,
  asked of alternatives only; the default answers `true`.
- `StepChallenge { challenge: Option<[u8; 32]>, enrollment:
  Option<BegunEnrollment>, options: serde_json::Value }`: what the engine
  keeps in the transaction, if anything, and what the browser needs.

### Enrolling during a sign-in (`enrollment.rs`)

- `EnrollmentKind { AuthenticatorApplication, SecurityKey, Passkey }`,
  `ALL`, `as_str()` `authenticator_application` / `security_key` /
  `passkey`, `parse`, `from_stored`.
- `BegunEnrollment { AuthenticatorApplication(TotpId),
  SecurityKey(WebAuthnRegistrationId), Passkey(WebAuthnRegistrationId) }`,
  `kind()`: what a sign-in began, by the credential context's identifier.
- `Enrolled { kind, recovery_codes: Vec<Secret<String>> }`: what finishing
  put in use, and the codes made with it, shown once (empty when none were
  made).

### What is sent by email (`email.rs`)

- `EmailMethod { Code, Link }`, `as_str()` `email_code` / `email_link`,
  `from_stored`.
- `EmailSecret`: six digits from eight random bytes, or 32 random bytes as 64
  hexadecimal characters; `Debug` is redacted.
- `EmailSecretHash::of_presented(method, value, digest)`: the SHA-256 of six
  ASCII digits (spaces around trimmed) or of 64 lowercase hexadecimal
  characters, `None` for anything else.
- `EmailSignIn::issue(transaction, method, identifier_key, user_id, now,
  random, digest) -> (EmailSignIn, EmailSecret)`: lives
  `EmailSignIn::LIFETIME` (ten minutes) and never past the transaction;
  `accepts(method, presented, now)` is unused, unexpired, of the method,
  belonging to someone and of that hash; `mark_used(now)`.
- `EmailUse { Accepted(UserId), AlreadyUsed, Refused }`: what using one up led
  to.

### What is sent by text message (`text_message.rs`)

- `TextMessagePurpose { SignIn, SecondFactor, PhoneVerification }`,
  `as_str()` `sign_in` / `second_factor` / `phone_verification`,
  `from_stored` (an unknown name is an internal
  `authentication.stored_data_invalid`).
- `TextMessageCodeHash::of_presented(value, digest)`: the SHA-256 of six ASCII
  digits (spaces around trimmed), `None` for anything else; `matches` looks
  at every byte; `Debug` prints `TextMessageCodeHash(..)`.
- `TextMessageCodeSnapshot { id, purpose, transaction_id, number_key,
  phone_number, user_id, code_hash, rejections, created_at, expires_at,
  used_at }`: `transaction_id` for a sign-in only, `phone_number` (E.164)
  for a verification only, `number_key` the digest of the number made as the
  identifier step makes it; `Debug` leaves out the number.
- `TextMessageCode`: `LIFETIME` (five minutes), `MAX_REJECTIONS` (5, wrong
  codes that end a verification). `issue_for_sign_in(transaction, purpose,
  number_key, user_id, now, random, digest)` never lives past the
  transaction, and is made for nobody all the same when the number belongs to
  no one; `issue_for_verification(user_id, phone_number, number_key, now,
  random, digest)`. Both return the six digits to send. `waits_at(now)`,
  `accepts(purpose, presented, now)` (waiting, of the purpose, belonging to
  someone, of that hash), `mark_used(now)`, `record_rejection()`.
- `TextMessageUse { Accepted(UserId), AlreadyUsed, Refused }`: what using one
  up led to.
- `number_hint(phone_number)`: two dots and the last two digits, for a page
  to show.
- `AuthenticatorTraits { identifies, factor, second_factor, method }`;
  `second_factor` is a second kind of evidence the same step provides, as a
  passkey's user verification does.
- `Factor`: `Knowledge`, `Possession`, `Inherence`.
- `StepInput`: `Identifier(String)`, `Password(Secret<String>)`,
  `Totp(Secret<String>)`, `RecoveryCode(Secret<String>)`,
  `External(ExternalInput)`; `step_key()` gives `"identifier"`,
  `"password"`, `"totp"`, `"recovery_code"` or the external input's step.
- `ExternalInput { step, fields }` with `field(name)`.
- `StepOutcome` (`Clone`, no equality: it may hold recovery codes):
  `Identified { candidate, identifier_key }`, `Proven`,
  `Authenticated { user }`, `Enrolled(Enrolled)` (a step only; the engine
  records the authenticator's method and hands the value back),
  `ProvenWithTemporaryPassword` (the password step only: proven, and the
  sign-in then waits for a new password before it completes), `Rejected`.

### Transactions (`transaction.rs`)

- `TransactionId` (defined with `hodor_kernel::define_id!`).
- `AuthTransaction` (`transaction.rs:AuthTransaction`): `LIFETIME` (10
  minutes), `MAX_REJECTIONS` (5), `start(flow, client, binding, now)`,
  `start_proven(flow, client, binding, now, user, identifier_key, proven,
  satisfied_steps)` (a sign-in whose first `satisfied_steps` steps the
  `proven` methods satisfied outside it, at the end of a registration or a
  recovery: the person is identified and the candidate; it starts a new
  session and raises none),
  `for_application(Option<Uuid>)` (the application a sign-in is made for,
  set when it starts), `application()`,
  `from_snapshot`, `snapshot`, `id`, `candidate`, `is_bound_to`, `state_at`,
  `all_steps_satisfied`, `require_in_progress`, `complete(flow, now) -> UserId`,
  `cancel()`, `begun_enrollment()`; `record_enrollment(begun)` keeps what the
  enrollment step began, `record_rejection` leaves it, `record_satisfied`
  empties it. `awaits_new_password(flow)` is true when every step is
  satisfied and the password proven was temporary
  (`new_password_required`, stored); `record_new_password_required` and
  `record_new_password_chosen` set and clear it.
- `TransactionSnapshot` (`transaction.rs:TransactionSnapshot`): the stored
  state, including `current_step`, `candidate`, `identifier_key`,
  `satisfied_methods`, `challenge`, `enrollment`, `rejections`, `status`,
  `expires_at`, `client`, `application`, `binding` and `version`.
  `record_authenticated` (an alternative identified the person) sets
  `identifier_key` to `person_attempt_key(user)`: the prefix
  `attempts of user` and the user's 16 bytes, so that a second factor after
  a provider or a passkey is counted and can be checked.
- `TransactionStatus`: `InProgress`, `Completed`, `Failed`, `Cancelled`, with
  stored names `in_progress`, `completed`, `failed`, `cancelled`
  (`as_str`, `from_stored`).
- `TransactionState`: the status plus `Expired`.

### Attempts (`attempt.rs`)

- `AttemptSubject`: `Identifier([u8; 32])`, `Address([u8; 32])`,
  `TextMessageNumber([u8; 32])` and `TextMessageAddress([u8; 32])`; `kind()`
  gives `"identifier"`, `"address"`, `"text_message_number"` or
  `"text_message_address"`, `key()` the digest. The last two count asking
  for a code by text message, apart from signing in, so that asking never
  locks anyone out; a number has the identifier's limit and an address the
  address's.
- `LockoutRules { max_failures, window, first_lockout, longest_lockout }`;
  `ADDRESS_FACTOR` is 10; `limit_for(subject)`.
- `AttemptCounter`: `new`, `from_stored`, accessors, `locked_until(now)`,
  `count(rules, now) -> Option<Timestamp>`.

### Verification tokens (`verification.rs`)

- `TokenPurpose`: `Registration` (stored `registration`, lifetime 24 hours),
  `PasswordRecovery` (stored `password_recovery`, lifetime 1 hour) and
  `EmailChange` (stored `email_change`, lifetime 24 hours; the token carries
  the user and the new address);
  `as_str`, `from_stored`, `lifetime`.
- `VerificationSecret` (`LENGTH` 64, `expose()`), `VerificationTokenHash`
  (`of_presented`, `from_stored`, `as_bytes`), `VerificationTokenId`,
  `VerificationTokenSnapshot`, `VerificationToken` (`issue`, `from_snapshot`,
  `snapshot`, `id`, `is_good_at`, `mark_used`, `mark_replaced`).

### Domain events (`event.rs`)

`AuthenticationEvent` (`event.rs:AuthenticationEvent`), serialized untagged,
implements `hodor_kernel::DomainEvent`:

| Variant | Fields | `event_type` |
| --- | --- | --- |
| `Succeeded` | `user_id`, `session_id`, `methods` | `authentication.succeeded` |
| `Failed` | `step`, `user_id` (optional) | `authentication.failed` |
| `LockedOut` | `subject`, `until` (RFC 3339) | `authentication.locked_out` |
| `RegistrationCompleted` | `user_id` | `authentication.registration_completed` |
| `RecoveryRequested` | `user_id` | `authentication.recovery_requested` |
| `PasswordReset` | `user_id` | `authentication.password_reset` |
| `EmailSignInSent` | `user_id`, `method` | `authentication.email_sign_in_sent` |
| `TextMessageSent` | `user_id`, `purpose` (`sign_in`, `second_factor` or `phone_verification`) | `authentication.text_message_sent` |
| `SecondFactorEnrolled` | `user_id`, `kind` | `authentication.second_factor_enrolled` |
| `FlowVersionDrafted` | `flow_version`, `digest`, `drafted_from` | `authentication.flow_version_drafted` |
| `FlowVersionChanged` | `flow_version`, `digest` | `authentication.flow_version_changed` |
| `FlowVersionRemoved` | `flow_version` | `authentication.flow_version_removed` |
| `FlowPublished` | `published`, `digest`, `previous`, `rollback`, `locked_out` | `authentication.flow_published` |
| `FlowReportOnlyStarted` | `flow_version`, `digest`, `until` | `authentication.flow_report_only_started` |
| `FlowReportOnlyEnded` | `flow_version`, `records`, `because` | `authentication.flow_report_only_ended` |
| `FlowSimulated` | `flow_version`, `cases`, `targets` | `authentication.flow_simulated` |

## Invariants

- Events never carry the typed identifier, an email address, a phone number,
  a code, a token, a link or anything about a password (`event.rs` module comment; the variants
  carry only the fields above).
- `FlowEngine::validate` returns `Invalid` code `authentication.flow_invalid`
  when a flow has no steps, repeats a step key, names an unknown
  authenticator, proves an identity before any step established whose, has
  no identifying step, does not reach its minimum assurance, has an
  alternative that does not both identify and prove at that assurance, or
  has a substitute that stands for a required step, belongs to an
  alternative, repeats a key, names an unknown authenticator, identifies or
  proves nothing (`engine.rs:FlowEngine::validate`,
  `validate_substitutes`).
- A substitute is accepted only while the sign-in waits for its step; what it
  proves is recorded under its own method, and a rejected substitute counts
  as a rejection of the step, which still waits (`engine.rs:FlowEngine::submit`).
- Assurance: one kind of factor is single-factor, two different kinds are
  multi-factor, none is `None` (`engine.rs:assurance_of`).
- `FlowEngine::submit` requires the transaction to be in progress, accepts an
  alternative only while no step has been satisfied, returns `Invalid` code
  `authentication.unexpected_step` for input meant for another step and
  `Conflict` code `authentication.no_step_pending` when nothing is pending;
  an outcome that the step's place does not allow returns an internal error
  code `authentication.authenticator_misbehaved`. In every error case the
  transaction is left unchanged (`engine.rs:FlowEngine::submit`).
- A wrong secret is not an error for an authenticator: it is
  `StepOutcome::Rejected` (`authenticator.rs:Authenticator::perform`). Only an
  alternative may answer `Authenticated` (`authenticator.rs:StepOutcome`).
- A transaction expires `LIFETIME` after it starts; `state_at` reports
  `Expired` for an in-progress transaction at or past `expires_at`
  (`transaction.rs:AuthTransaction::state_at`). `require_in_progress` returns
  `Conflict` code `authentication.transaction_not_active` otherwise.
- After `MAX_REJECTIONS` rejections the status becomes `Failed`
  (`transaction.rs:AuthTransaction::record_rejection`).
- `complete` returns `Conflict` code `authentication.transaction_incomplete`
  unless every step is satisfied and a candidate is known
  (`transaction.rs:AuthTransaction::complete`); `cancel` does nothing once the
  transaction has ended (`transaction.rs:AuthTransaction::cancel`).
- An unknown stored status is an internal error code
  `authentication.stored_data_invalid` (`transaction.rs:TransactionStatus::from_stored`).
- `version` is incremented on every stored change, for optimistic locking
  (`transaction.rs:TransactionSnapshot::version`); the transaction is bound to
  the SHA-256 of the browser secret (`transaction.rs:TransactionSnapshot::binding`).
- An address may fail `ADDRESS_FACTOR` times more than an identifier
  (`attempt.rs:LockoutRules::limit_for`). `count` resets the window when it
  has passed; reaching the limit starts a lockout whose length doubles with
  each lockout of the same subject, up to `longest_lockout`, and resets the
  failures (`attempt.rs:AttemptCounter::count`).
- A verification token is good only while unused, not replaced and not
  expired (`verification.rs:VerificationToken::is_good_at`). Only the SHA-256
  of its 64-character hexadecimal secret is stored; a presented value of the
  wrong shape yields no hash and nothing is looked up
  (`verification.rs:VerificationTokenHash::of_presented`).
- `Debug` of `VerificationSecret` prints `VerificationSecret([REDACTED])` and
  of `VerificationTokenHash` prints `VerificationTokenHash(..)`
  (`verification.rs`).
- `TokenPurpose::from_stored` returns `Invalid` code
  `authentication.unknown_token_purpose` for an unknown name.

## Side Effects

- None from input or output: no storage, network or clock reads in this
  directory.
- `VerificationToken::issue` draws 32 bytes from the `hodor_kernel::RandomSource`
  it is given and hashes the secret with the given `Digest`
  (`verification.rs:VerificationToken::issue`); `VerificationTokenHash::of_presented`
  hashes with the given `Digest`. `TextMessageCode`'s issuing draws eight
  bytes for its six digits and hashes them with the given `Digest`
  (`text_message.rs:six_digits`).
- `FlowEngine::submit` calls the registered `Authenticator::perform`, whose
  side effects belong to the authenticator (`engine.rs:FlowEngine::submit`).

## Verification

- Run: `cargo test -p hodor-authentication`
