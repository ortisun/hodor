# authentication/src/application

## Overview

The use cases of the authentication context and the storage ports they need
(`mod.rs`: "Use cases of the authentication context and the ports they
need"). It runs a sign-in through the flow engine, guards against guessing by
counting attempts, offers the two built-in authenticators (login identifier
and password), and handles registration and password recovery by email link.
Every module is `pub(crate)`; the public names reach other crates only through
`hodor_authentication::api` in `../lib.rs`.

## Interface

### Port traits (`ports.rs`)

Implemented outside this crate by `crates/adapters-postgres/src/authentication.rs`
(`PgAttemptStore`, `PgTransactionStore`, `PgVerificationTokenStore`) and, for
tests, by the in-memory stores in `../testing.rs`. Every method works inside
the tenant the unit of work is bound to.

- `AttemptStore` (`ports.rs:AttemptStore`)
  - `lock(uow, subject, now) -> AttemptCounter`: loads the counter of a
    subject, creating an empty one if there is none, and keeps it to itself
    until the unit of work ends.
  - `save(uow, counter)`: stores a counter obtained from `lock` in the same
    unit of work.
  - `clear(uow, subject)`: forgets everything counted against a subject.
- `TransactionStore` (`ports.rs:TransactionStore`)
  - `insert(uow, transaction)`: stores a new sign-in transaction.
  - `get(uow, id) -> Option<AuthTransaction>`: loads a transaction of the tenant.
  - `update(uow, transaction)`: stores changes to a transaction loaded earlier,
    guarded by its version.
- `VerificationTokenStore` (`ports.rs:VerificationTokenStore`)
- `EmailSignInStore` (`ports.rs:EmailSignInStore`): `replace`, `get`,
  `use_up`, one row per transaction
  - `insert(uow, token)`: stores a new token.
  - `replace_earlier(uow, purpose, email, now)`: marks every unused token of
    the purpose for the email address as replaced.
  - `replace_earlier_of_user(uow, purpose, user, now)`: the same for every
    unused token of the purpose given to the user, whatever its address: a
    second link to a new address replaces the first.
  - `find(uow, hash, purpose) -> Option<VerificationToken>`: loads the token
    with the given hash and purpose, whether or not it is still good.
  - `use_up(uow, hash, purpose, now) -> Option<VerificationToken>`: uses the
    token up if it is good at `now`, and returns it.

- `SignInRouting` (`ports.rs:SignInRouting`), implemented by the federation
  context's `RoutingService`, and by `StubRouting` in `../testing.rs`:
  `own_ways_allowed(tenant, RoutingQuestion { address, application,
  client_address }) -> bool`, whether the route of a sign-in allows Hodor's
  own ways. The address is what the person typed, or their own primary
  address; something that is not an address has no domain.

### Routing (`routing.rs`)

- `Routing` is `Option<Arc<dyn SignInRouting>>`: each way in that reads an
  address has a `with_routing(Arc<dyn SignInRouting>)`, and asks nothing
  without one. `own_ways_allowed(routing, tenant, question)` is `true`
  without routing; `own_address(user)` is a person's primary email address,
  normalized, the address a password or a passkey is routed by.

### Service entry points (`service.rs`)

- `AuthenticationService` (`service.rs:AuthenticationService`), `Clone`; its
  `Debug` shows only the flow name.
  - `new(units_of_work, transactions, engine, flow, identity, sessions, tenants, digest, random, clock)`:
    wires the use cases; returns `Invalid` if `FlowEngine::validate` rejects
    the flow.
  - `with_break_glass(BreakGlassService)`: once a sign-in completes, after
    the session is started or raised, `complete` calls
    `BreakGlassService::record_use` with `sign_in` or `step_up` and the
    session's identifier. A person not marked records nothing; a use that
    cannot be recorded fails the sign-in, so no break-glass sign-in goes
    unrecorded (Decision 0117).
  - `with_completion(Arc<dyn SignInCompletion>)`: once a sign-in completes,
    right after it is marked completed and before the session is started or
    raised, `complete` calls `SignInCompletion::completed(tenant,
    transaction, user, methods)` with the methods the sign-in satisfied. The
    federation context's `ExternalSignIn` implements it to make a link that
    waited for the sign-in (Decision 0127); an error fails the sign-in.
  - When a sign-in or a step-up completes, `complete` cancels a deletion
    the person asked for, if one is due, through
    `IdentityService::cancel_deletion_in` with the person as the actor, in
    the unit of work that records `AuthenticationEvent::Succeeded`
    (Decision 0122).
  - `start_step_up(tenant, client, StepUpRequest { session_id, user_id, carried, demanded }) -> StepUp`
    (`Started(StartedSignIn)`, `Unreachable`, `NotNeeded`): a step-up of a
    session, counted against the person's primary identifier; completing it
    raises the session through `SessionService::raise` instead of starting one
    (`service.rs:start_step_up`, `complete`). `assurance_of(methods)` asks the
    engine.
  - `start(tenant, client) -> StartedSignIn`: starts a sign-in and returns its
    identifier, the browser secret and the first step. `start_for(tenant,
    client, application: Option<Uuid>)` starts one made for an application,
    which the transaction keeps and every question of its route carries.
  - `with_routing(Arc<dyn SignInRouting>)`: before the engine runs the
    `identifier` step of a sign-in in progress, the route of what was typed
    is asked; when it does not allow Hodor's own ways the step is refused
    with `Forbidden` `authentication.method_not_offered` and the sign-in is
    left as it was. `start_proven` answers `Unreachable` when the route of
    the person's own address does not allow them.
  - `origin(tenant, id, secret) -> SignInOrigin { application,
    client_address }`: where a sign-in in progress comes from, which the
    interaction interface asks its route with.
  - `start_proven(tenant, client, user_id, proven: Vec<String>) -> ProvenSignIn`:
    starts a sign-in for a person who just proved the methods `proven`
    outside a sign-in, such as the password set at the end of a registration
    or a recovery. The steps those methods satisfy are passed over
    (`FlowEngine::satisfied_by`, `AuthTransaction::start_proven`). Every
    later step is asked as at any sign-in, and its attempts are counted
    with those of the person's own primary identifier. It completes at once
    when nothing more is asked.
  - `describe(tenant, id, secret) -> SignIn`: says which step a sign-in is
    waiting for.
  - `submit(tenant, id, secret, input: StepInput) -> SignIn`: runs the current
    step with what was submitted. Reads the tenant's second factor policy on
    every step and again at completion: when it is `Required`, the sign-in
    must reach `Assurance::MultiFactor` or it ends as `SignIn::Failed` with
    `authentication.failed` and no session (`service.rs:demanded`).
  - `cancel(tenant, id, secret)`: ends a sign-in; ending one that has already
    ended changes nothing.
  - A sign-in proven with a temporary password answers `Pending` with the
    step `new_password` (`NEW_PASSWORD`) once nothing else is left, from
    `submit` and `describe`; any other submission is
    `authentication.unexpected_step`.
    `awaiting_new_password(tenant, id, secret) -> UserId` answers the person
    of a sign-in that waits for one, else `Invalid`
    `authentication.unexpected_step`; `complete_with_new_password(tenant, id,
    secret) -> SignIn` records `TemporaryPasswordReplaced` and completes it,
    after `AccountService::replace_temporary_password` set the password.
  - When the step put a factor in use (`FlowEngine::submit_step` answers
    `enrolled`), `submit` records `SecondFactorEnrolled` in a unit of work of
    its own, whatever becomes of the sign-in, and carries the recovery codes
    into the answer.
- `SignIn` (`service.rs:SignIn`): `Pending { transaction_id, step,
  recovery_codes }`, `Rejected { transaction_id, step, attempts_left }`,
  `Failed`, `Completed { session, token, recovery_codes }`; `recovery_codes`
  (`Vec<Secret<String>>`) is empty unless the step just satisfied enrolled a
  first factor.
- `StartedSignIn` (`service.rs:StartedSignIn`): `transaction_id`, `secret`
  (`Secret<String>`), `step`.
- `ProvenSignIn` (`service.rs:ProvenSignIn`): `Completed { session, token }`
  when a session started, `Started(StartedSignIn)` when a step remains, such
  as the second factor, and `Unreachable` when the person may not sign in or
  what they proved does not reach what the tenant requires.

### Registration and recovery (`account.rs`)

- `AccountRequest<'a>` (`account.rs:AccountRequest`): `email`, `locale`,
  `address` (where the request came from, used to limit requests).
- `AccountService` (`account.rs:AccountService`), `Clone`; its `Debug` shows
  only `public_url`.
  - `new(...)`: wires the use cases; a trailing `/` on `public_url` is trimmed.
  - `with_tenant_hosts(hosts: HostService, port)`: the tenant's own host
    for the links of messages. A link asked for by a person points to the
    address they asked at, the tenant's host when the tenant context carries
    one, `https://{host}` with `port` when it is not 443
    (`links.rs:address_of`), else `{public_url}/t/{slug}`; a link an
    administrator asks for points to the tenant's host when it has one
    (`HostService::get`), else the installation's address (Decision 0131).
  - `request_registration`: sends a link to finish registering if the address
    has no account, otherwise a notice that it is already registered.
  - `complete_registration -> UserId`: creates the user, active with the
    address verified, and sets the password.
  - `request_recovery`: sends a recovery link if the address belongs to a
    user who may sign in.
  - `reset_password -> UserId`: sets the password, ends every session of the
    user and tells the owner of the address.
  - `with_routing(Arc<dyn SignInRouting>)`: `request_registration` and
    `request_recovery` ask, after admitting the request, the route of the
    address, without an application and with the request's address; when it
    does not allow Hodor's own ways they are refused with `Forbidden`
    `authentication.method_not_offered` and nothing is sent, whoever the
    address belongs to.
  - `has_password(tenant, user) -> bool`: whether the signed-in person has a
    password, which the account pages ask before the person unlinks their
    last identity of a provider.
  - `own_profile(tenant, user) -> User`: the signed-in person, for the
    account page to show their display name and standard claims; `NotFound`
    when the tenant has no such user.
  - `change_own_profile(tenant, user, display_name, claims: StandardClaims,
    caller) -> User`: replaces the person's display name and standard claims
    through `IdentityService::change_own_profile`, which keeps
    `phone_number_verified` for an unchanged number and makes it false for a
    new one, and records one `identity.profile_changed` when anything
    changed. Refusals are the identity context's: `Invalid`
    `identity.display_name_invalid` or `identity.claim_invalid`, and
    `Conflict` when the person was changed at the same moment.

  - `request_own_email_change(tenant, user, AccountRequest, caller)`: the
    person asks for a link to a new address; counted as recovery is, by the
    asking key. The answer is the same whatever the address: an address of
    another account is sent `EmailInUse` instead of a link, the person's own
    is `Conflict` `identity.identifier_duplicate`, a malformed one `Invalid`
    `identity.email_invalid`.
  - `request_email_change(tenant, user, email, caller) -> Timestamp`: an
    administrator's request, which says `identity.identifier_taken` when the
    address belongs to someone else, and answers when the link expires.
  - Both send `EmailChangeVerification` with a link to `confirm-email`,
    replacing any earlier link of the user (`replace_earlier_of_user`), and
    record `EmailChangeRequested`.
  - `confirm_email_change(tenant, token, caller) -> String`: uses the token
    up, makes the new address the person's verified primary address and
    removes the earlier one (`IdentityService::replace_email_in`), sends
    `EmailChanged` to the earlier address and records `EmailChanged` with
    the person as the actor. A token that is not good is `NotFound`
    `authentication.verification_token_invalid`.
  - `change_own_password(tenant, OwnPasswordChange { user, session, current,
    new, address }, caller)`: counted by the account's key (`counted_key`);
    checks the current password, sets the new one by the tenant's policy,
    ends every other session with the reason `password_changed`, sends
    `PasswordChanged` and records `PasswordChanged`.
  - `give_temporary_password(tenant, user, password, caller)`: an
    administrator's; sets it marked temporary by the policy, ends every
    session with the reason `password_given`, sends `PasswordChanged` and
    records `TemporaryPasswordGiven`. A workload is refused with
    `authentication.workload_password_refused`.
  - `replace_temporary_password(tenant, user, password, caller)`: the
    password the person chooses at the `new_password` step, by the policy;
    the temporary one cannot be chosen again.
  - `deletion_grace(tenant) -> u32`: the tenant's
    `retention.account_deletion_grace_days`.
  - `request_deletion(tenant, user, confirmation, caller) -> Timestamp`: the
    signed-in person asks for their account's deletion (Decision 0122). The
    confirmation must be the word `delete`, trimmed and in any case, or the
    answer is `Invalid` `identity.deletion_not_confirmed`. In one unit of
    work it calls `IdentityService::request_deletion_in` with the tenant's
    grace period, which ends every session and grant, and sends
    `AccountDeletionRequested` to the person's primary email address, if
    any, with the tenant's name and the moment. Answers when the deletion
    is due. The caller checks that the sign-in is recent.

### Attempt counting (`guard.rs`)

- `AttemptGuard` (`guard.rs:AttemptGuard`), `Clone`.
  - `new(units_of_work, attempts, digest, clock)`.
  - `admit(tenant, rules, identifier_key, address, caller)`: admits one
    attempt, counting it against the identifier and, when given, the address.
  - `admit_address(tenant, rules, address, caller)`: admits an attempt that
    names no identifier, counting it against the address only; without an
    address nothing is counted.
  - `succeeded(tenant, identifier_key)`: forgets the identifier's count and
    lockout history.

### Built-in authenticators (`authenticators.rs`)

Both implement the `Authenticator` trait from [`../domain/EGM.md`](../domain/EGM.md).

- `IdentifierAuthenticator` (`authenticators.rs:IdentifierAuthenticator`):
  `kind()` is `"identifier"`; traits `identifies: true`, no factor, no method.
  `new(identity, digest)`.
- `PasswordAuthenticator` (`authenticators.rs:PasswordAuthenticator`):
  `kind()` is `"password"`; traits `identifies: false`,
  `factor: Some(Factor::Knowledge)`, `method: Some("password")`.
  `new(credentials, identity, tenants, guard)`; `with_routing` asks, after
  the password is checked, the route of the candidate's own address, for
  everyone, nobody included; a person whose route refuses Hodor's own ways
  is rejected as for a wrong password, and the attempt counted.
- `TotpAuthenticator` (`authenticators.rs:TotpAuthenticator`): `kind()` is
  `TotpAuthenticator::KIND`, `"totp"`; traits `identifies: false`,
  `factor: Some(Factor::Possession)`, `method: Some("totp")`.
  `new(totp: TotpService, tenants, guard)`. `has_means` asks
  `TotpService::has_totp` for the candidate, and is `false` without one.
- `WebAuthnAuthenticator` (`authenticators.rs:WebAuthnAuthenticator`):
  `kind()` and `KIND` are `"webauthn"`; traits `identifies: false`,
  `factor: Some(Factor::Possession)`, `method: Some("webauthn")`.
  `new(webauthn: WebAuthnService)`. Rejects without a candidate, without a
  challenge in the transaction, or with fields that are not base64url;
  `has_means` asks whether the candidate has credentials; `challenge` asks the
  credential context for one.
- `PasskeyAuthenticator` (`authenticators.rs:PasskeyAuthenticator`):
  `kind()` and `KIND` are `"passkey"`, used as an alternative; traits
  `identifies: true`, `factor: Some(Factor::Possession)`,
  `second_factor: Some(Factor::Inherence)`, `method: Some("passkey")`.
  `new(webauthn, identity, tenants, guard)`. Admits the attempt with
  `AttemptGuard::admit_address` first; answers `Authenticated` with the user
  `WebAuthnService::verify_passkey` names, and rejects without a challenge,
  for an answer that is refused, and for a user who may not sign in;
  `challenge` asks for a passkey challenge, which names no credential.
  `with_routing` rejects, as an answer that is refused, a passkey of a
  person whose own address is routed away from Hodor's own ways.
- `FactorService` (`factors.rs`): `new(identity, tenants, webauthn,
  recovery_codes)` and `with_totp(totp)`; without it no authenticator
  application is offered (`NotFound` `credential.totp_unavailable`).
  `with_notices(notifier, units_of_work, clock)` tells the person by email,
  with the template `second_factor_added`, each time a second factor is put
  in use for them. Without it nobody is told.
  - `factors(tenant, user_id) -> Factors { authenticator_application:
    Option<bool>, keys, recovery_codes_remaining, second_factor_required }`;
    `Factors::second_factors()` counts the application in use and the keys.
  - `begin_authenticator_application` (issuer: the tenant's display name;
    account: the primary email address, else username) and
    `confirm_authenticator_application(tenant, user_id, code, caller) ->
    Option<RecoveryCodes>`; `confirm_begun_authenticator_application(tenant,
    user_id, id: TotpId, code, caller)` confirms only the enrollment `id`
    (`TotpService::confirm_enrollment_of`). `enrollable() ->
    Vec<EnrollmentKind>`: the application only with `with_totp`, a security
    key and a passkey always.
  - `begin_webauthn_registration(tenant, user_id)` (names the person by their
    primary email address, else username, and display name),
    `begin_passkey_registration(tenant, user_id)` (the same, with the
    tenant's display name in brackets after the display name) and
    `finish_webauthn_registration(tenant, user_id, id, response, caller) ->
    RegisteredKey { credential, recovery_codes }`. Both confirmations call
    `RecoveryCodeService::generate_if_none`.
  - `rename_key`, `remove_key(.., by: Remover, caller)`,
    `remove_authenticator_application(.., by, caller)`: removing the last
    second factor under `SecondFactorPolicy::Required` is `Invalid`
    `authentication.last_second_factor` for `Remover::Person` only; when no
    second factor is left the recovery codes are removed.
  - `generate_recovery_codes` (`Invalid` `authentication.second_factor_missing`
    without a second factor) and `remove_recovery_codes` (`NotFound`
    `credential.recovery_codes_not_found`).
- `factors.rs` also holds `RECENT_SIGN_IN` (five minutes),
  `signed_in_recently(signed_in_at, now)`, `recent_sign_in_until` and
  `recent_sign_in_required()` (`Forbidden`
  `authentication.recent_sign_in_required`), which the interaction routes
  apply to the session's `signed_in_at`.
- `AuthenticationService::challenge(tenant, id, secret, asked: ExternalInput)
  -> Value`: asks the current step, or an alternative at the start, for a
  challenge through `FlowEngine::challenge`, with what the person gave, and
  stores the transaction. `alternatives(tenant) -> Vec<String>`: the offered
  alternatives, for the pages.
- `EmailAuthenticator` (`email.rs:EmailAuthenticator`), built with
  `EmailAuthenticator::code(ports)` or `::link(ports)`, and `with_routing`,
  over `EmailSignInPorts
  { units_of_work, sent: EmailSignInStore, identity, tenants, notifier,
  guard, digest, random, clock, public_url }`, and
  `with_tenant_host_port(port)`, for a link asked for on a tenant's host,
  which points to that host (`links.rs:address_of`): kinds `CODE_KIND`
  (`"email_code"`) and `LINK_KIND` (`"email_link"`), traits `identifies:
  true`, `factor: Some(Factor::Knowledge)`, the method its kind. `offered`
  reads `authentication.email_sign_in` of the tenant. `challenge` admits the
  asking against `email_sign_in:<address>` and the client address; with
  routing, an address whose route does not allow Hodor's own ways is
  refused with `authentication.method_not_offered`, nothing kept or sent;
  then it
  replaces the row of the transaction whoever the address belongs to, and
  for a person who may sign in queues `sign_in_code` or `sign_in_link`
  (`{public_url}/t/{slug}/account/sign-in-link#token=…`) and records
  `EmailSignInSent`, in one unit of work. `perform` admits the attempt
  against the row's `identifier_key` (only the address when nothing was
  asked), then `use_up`: `Accepted` answers `Authenticated` for a person who
  may sign in and clears the identifier's count, `AlreadyUsed` is `Conflict`
  `authentication.transaction_modified_concurrently`, anything else
  `Rejected`.
- `EnrollmentAuthenticator` (`enrollment.rs:EnrollmentAuthenticator`),
  `new(factors: FactorService, identity)`: `KIND` `"enrollment"`, traits
  `identifies: false`, `factor: Some(Factor::Possession)`, `method:
  Some("enrollment")`, never `resists_phishing`. The candidate is eligible in
  a transaction that is not a step-up (`raised_session` empty), has satisfied
  a method, and when `FactorService::factors` counts no second factor;
  `has_means` is that and a non-empty `enrollable()`. `challenge` reads the
  field `kind` (`Invalid` `authentication.enrollment_kind_unknown`
  otherwise), refuses an ineligible person with `Conflict`
  `authentication.enrollment_not_needed`, begins through `FactorService`
  and answers `StepChallenge { challenge: None, enrollment:
  Some(BegunEnrollment), options }`, the options `{ kind, secret, uri }` or
  `{ kind, public_key }`. `perform` refuses an ineligible person the same
  way, rejects a person who may not sign in, input of the other kind and
  nothing begun, and finishes the begun enrollment with
  `confirm_begun_authenticator_application` (field `code`) or
  `finish_webauthn_registration` (fields `client_data`,
  `attestation_object`, `transports` joined by commas, `discoverable`,
  `name`), the person as the caller; the credential context's refusals of an
  answer (`credential.totp_code_wrong`, `credential.totp_enrollment_not_found`,
  `credential.webauthn_registration_not_found`,
  `credential.webauthn_registration_refused`,
  `credential.webauthn_credential_exists`) are `Rejected`, anything else is
  passed on. Success is `StepOutcome::Enrolled` with the recovery codes made.
- `RecoveryCodeAuthenticator` (`authenticators.rs:RecoveryCodeAuthenticator`):
  `kind()` is `RecoveryCodeAuthenticator::KIND`, `"recovery_code"`; traits
  `identifies: false`, `factor: Some(Factor::Possession)`,
  `method: Some("recovery_code")`. `new(codes: RecoveryCodeService, tenants,
  guard)`. Used as a substitute of the `webauthn` and `totp` steps
  (`AuthFlow::with_substitute`); `has_means` asks
  `RecoveryCodeService::unused` for the candidate.

## Invariants

- Completion happens once: `TransactionStore::update` must fail with
  `Conflict` code `authentication.transaction_modified_concurrently` when the
  stored version differs, and `NotFound` when the tenant has no such
  transaction (`ports.rs:TransactionStore::update`).
- Of any number of simultaneous `use_up` calls for one token exactly one gets
  it; the others and every later call get nothing
  (`ports.rs:VerificationTokenStore::use_up`).
- Of any number of simultaneous `EmailSignInStore::use_up` calls with the
  right secret exactly one gets `Accepted`; the others get `AlreadyUsed`
  (`ports.rs:EmailSignInStore::use_up`).
- Two units of work locking the same attempt subject are served one after the
  other, which keeps the attempt limit exact (`ports.rs:AttemptStore::lock`).
- A wrong sign-in secret is answered exactly like a missing sign-in:
  `NotFound` code `authentication.transaction_not_found`
  (`service.rs:AuthenticationService::load`, `service.rs:not_found`). The
  secret is 32 random bytes as hexadecimal; only its SHA-256 is bound to the
  transaction (`service.rs:AuthenticationService::start`).
- At completion the candidate must still be allowed to sign in
  (`IdentityService::get` then `may_sign_in`) and the engine must report an
  assurance; otherwise the transaction is cancelled and `SignIn::Failed` is
  returned (`service.rs:AuthenticationService::complete`).
- `pending_step` returns `Conflict` code `authentication.no_step_pending`
  when every step is satisfied (`service.rs:AuthenticationService::pending_step`).
- An attempt is counted when it is admitted, before the password is checked.
  Subjects are sorted before locking so two attempts never wait for each
  other. If any subject is locked out, `admit` returns `RateLimited` code
  `authentication.too_many_attempts` with a retry-after of at least one
  second, counts nothing, and the caller must not check any password
  (`guard.rs:AttemptGuard::admit`, `guard.rs:too_many_attempts`).
- `succeeded` clears only the identifier subject; the address keeps its count
  (`guard.rs:AttemptGuard::succeeded`).
- `IdentifierAuthenticator` always answers `StepOutcome::Identified`, with an
  empty candidate when the identifier belongs to nobody; attempts are keyed
  by the SHA-256 of `"<kind>:<normalized>"`, or `"malformed:<trimmed lowercase>"`
  for input that is not a well-formed identifier
  (`authenticators.rs:IdentifierAuthenticator::perform`).
- `PasswordAuthenticator` rejects when there is no identifier key, admits the
  attempt through the guard first, and does the same lookups and password
  hashing for an unknown identifier (with a generated `UserId`) so neither
  answer nor timing tells the cases apart; it answers `Proven` only when the
  password is verified, the user may sign in and a candidate exists
  (`authenticators.rs:PasswordAuthenticator::perform`).
- `TotpAuthenticator` takes only `StepInput::Totp`, rejects when there is no
  identifier key, admits the attempt through the guard with the tenant's
  lockout rules first (shared with the password by `lockout_rules`), and
  clears the identifier's count when the code is verified
  (`authenticators.rs:TotpAuthenticator::perform`).
- `RecoveryCodeAuthenticator` takes only `StepInput::RecoveryCode`, and
  admits and clears the attempt the same way; a wrong, used, earlier or
  malformed code is the same `StepOutcome::Rejected`
  (`authenticators.rs:RecoveryCodeAuthenticator::perform`).
- Registration is refused with `Forbidden` code
  `authentication.registration_closed` unless the tenant's registration
  policy is `RegistrationPolicy::Open`, checked before anything is counted
  (`account.rs:AccountService::request_registration`).
- `request_registration` and `request_recovery` give the same answer whether
  or not the address has an account or is well formed
  (`account.rs:AccountService::request_registration`,
  `account.rs:AccountService::request_recovery`). Their requests are counted
  under the scopes `"registration"` and `"recovery"`, kept apart from sign-in
  (`account.rs:AccountService::admit`, `account.rs:AccountService::asking_key`).
- Every token failure is `NotFound` code
  `authentication.verification_token_invalid` (`account.rs:invalid_token`).
- `complete_registration` and `reset_password` check the password (and, for
  registration, the display name) before using up the token, so a refused
  password leaves the link usable (`account.rs:AccountService::complete_registration`,
  `account.rs:AccountService::reset_password`).
- `start_proven` answers `Unreachable` for a person who does not exist or
  may not sign in, and starts nothing. Later steps are asked whether or not
  the person has the means for them, so one who cannot give them fails as
  any sign-in does. The transaction is stored before the answer, and a
  completed sign-in records the method `password`
  (`service.rs:AuthenticationService::start_proven`).
- `FactorService` sends `second_factor_added` after
  `confirm_authenticator_application`, `confirm_begun_authenticator_application`
  and `finish_webauthn_registration` succeed. It goes to the person's
  primary email address, in their language, with the variable `tenant_name`,
  and expires after 24 hours. A person without an email address is told
  nothing (`factors.rs:FactorService::tell_second_factor_added`).
- Links have the form `<public_url>/t/<tenant slug>/account/<page>#token=<secret>`,
  with pages `complete-registration` and `reset-password`; the token travels
  in the URL fragment (`account.rs:AccountService::link`,
  `account.rs:AccountService::send_link`). Notices without a link expire after
  `NOTICE_LIFETIME` (24 hours) (`account.rs:NOTICE_LIFETIME`).

## Side Effects

- Each `AuthenticationService` operation opens its own unit of work through
  `hodor_kernel::UnitOfWorkFactory::begin` and calls `TransactionStore`
  `insert`, `get` or `update` (`service.rs:AuthenticationService::start`,
  `::load`, `::store`). The step's authenticator runs with no unit of work
  open (`service.rs:AuthenticationService::submit`).
- Records `AuthenticationEvent::Failed` with a rejected or failed step and
  `AuthenticationEvent::Succeeded` after a session starts, through
  `UnitOfWork::record_event` (`service.rs:AuthenticationService::record`).
- Starts a session with `hodor_session::api::SessionService::start`, using
  idle and absolute timeouts read from `hodor_tenant::api::TenantService::get`
  (`service.rs:AuthenticationService::start_session`).
- Uses `hodor_kernel::RandomSource`, `Digest::sha256` and `Clock::now`
  (`service.rs:AuthenticationService::start`).
- `AttemptGuard::admit` locks and saves counters in one unit of work and
  records `AuthenticationEvent::LockedOut` when a lockout starts;
  `succeeded` calls `AttemptStore::clear` (`guard.rs:AttemptGuard`).
- `IdentifierAuthenticator` calls `hodor_identity::api::IdentityService::find_by_login`;
  `PasswordAuthenticator` calls `TenantService::get` (lockout policy),
  `IdentityService::get` and `hodor_credential::api::CredentialService::verify_password`
  (`authenticators.rs`).
- `AccountService` reads tenant settings, looks up, creates and changes users
  and verifies identifiers through `IdentityService`, sets passwords through
  `CredentialService`, ends sessions with `SessionService::revoke_all_for_user`
  (reason `"password_reset"`), issues and uses up tokens through
  `VerificationTokenStore`, enqueues messages with
  `hodor_notification::api::Notifier::enqueue`, and records
  `RegistrationCompleted`, `RecoveryRequested` and `PasswordReset` events
  (`account.rs:AccountService`).
- `FactorService`, set up `with_notices`, enqueues `second_factor_added`
  with `Notifier::enqueue` in a unit of work of its own
  (`factors.rs:FactorService::tell_second_factor_added`).

## Verification

- Run: `cargo test -p hodor-authentication`
