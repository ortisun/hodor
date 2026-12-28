# OAuth application layer

## Overview

The use cases of applications, clients and resource servers, those of the
authorization endpoint and of the token endpoint, those of back-channel
and front-channel logout, and the storage ports they need. Every use case
runs in a unit of work bound to one
tenant and records its events in it.

## Interface

### Ports (`ports.rs`)

| Port | Methods |
| --- | --- |
| `ApplicationStore` | `insert`, `update` (version checked), `get`, `list` (oldest first), `find(query)` (the page a `ListQuery` asks for) |
| `ClientStore` | `insert` (`oauth.application_not_found` for an application the tenant does not have), `update` (version checked; replaces secrets and keys), `get`, `list_for_application` (oldest first), `find_for_application(application, query)` (the page a `ListQuery` asks for), `bound_to` (the clients bound to a `WorkloadIdentity`, oldest first), `count_for_application`, `count_registered_since(address_hash, since)` (registered clients of that address, or of unknown ones with `None`, made at `since` or later), `lock` (the client with its row locked in the unit of work), `delete` (the client with everything stored that names it; answers whether the tenant had it); `insert` and `update` refuse a client whose identity a client of another principal holds (`oauth.client_spiffe_id_taken`, `oauth.client_linkerd_identity_taken`, Decision 0058) |
| `ResourceServerStore` | `insert` (`oauth.audience_taken`, `oauth.application_has_resource_server`, `oauth.application_not_found`), `update` (version checked; replaces the scopes), `get`, `find_by_audience` (exact), `find_by_application` (the application's one, if any), `list` (oldest first) |
| `AuthorizationRequestStore` | `insert` (`oauth.client_not_found`), `get`, `remove` (answers whether this call removed it; never a pushed request), `answer` (records the answer of a request that waits for consent and has none; answers whether this call recorded it), `push(uow, pushed, keep)` (removes the oldest pushed requests of its client beyond `keep - 1`, then stores it; `oauth.client_not_found`), `take_pushed(uow, client, hash, now)` (marks taken and answers as `TakenReference::First` the pushed request of that client with that reference hash, only if this call marked it, an expired one too; one taken before is answered as `TakenReference::Again` and kept until it expires; the pushed requests counted against `keep` are the untaken ones) |
| `GrantStore` | `insert` (`oauth.client_not_found`), `get`, `update` (status and revocation; `oauth.grant_not_found`), `list_active_for(user, client)`, `list_active_of(user)` (every client, oldest first) |
| `ConsentStore` | `get(user, client)` (withdrawn and expired included), `save` (replaces; `oauth.client_not_found`), `list_standing(user, now)` (newest first), `record` (a history entry; `oauth.client_not_found`), `history_of(user, limit)` (the person's latest `limit` history entries, newest first) |
| `AuthorizationCodeStore` | `insert` (`oauth.grant_not_found`), `find` (by hash), `redeem` (only if not redeemed; answers whether this call redeemed it) |
| `ClientAssertionStore` | `remember(client, jti, expires_at)` (`oauth.client_not_found`; answers whether this call was the first) |
| `ClaimMapperStore` | `lock_client` (locks the client's row in the unit of work; answers whether there is one), `insert` (`oauth.client_not_found`, `oauth.claim_mapper_name_taken`), `update` (version checked, `oauth.claim_mapper_modified_concurrently`), `delete` (answers whether there was one), `get(client, id)`, `list_for_client` (by claim name) |
| `ClientCertificateAuthorityStore` | `lock` (a transaction-scoped advisory lock on the tenant's authorities), `insert` (`oauth.client_certificate_authority_taken` for a certificate the tenant has), `list` (oldest first), `get`, `delete` (answers whether there was one) |
| `ClientRegistrationStore` | `get`, `lock` (the tenant's row locked in the unit of work), `insert` (`oauth.client_registration_modified_concurrently` for a second row, `oauth.client_registration_application_invalid` for an application not of the tenant), `update` (version checked) |
| `InitialAccessTokenStore` | `insert`, `get(id)`, `lock_by_hash` (the token's row locked in the unit of work), `list` (newest first), `count_active(now)`, `record_use` (registrations and last use only), `revoke(id, at)` (answers whether this call revoked it) |
| `SoftwareStatementIssuerStore` (`registration/statements.rs`) | `insert` (`oauth.software_statement_issuer_taken` for an `iss` the tenant names already), `get(id)`, `find(iss)` (compared exactly), `list` (newest first), `remove(id)` (answers whether there was one) |
| `PersonClaimSources` | `attributes(tenant, user)` (none for an unknown user; the person's standard claims among them), `organization_name(tenant, organization)` |

### Service (`service.rs`)

`ApplicationService::new(ApplicationPorts { units_of_work, applications,
clients, resource_servers, digest, random, clock })`:

- Applications: `create_application` (at most 100,
  `oauth.too_many_applications`), `change_application`,
  `set_application_status`, `application`, `applications`, and
  `find_applications(tenant, query)`, the page a `ListQuery` asks for;
  `find_clients(tenant, application, query)` does the same for an
  application's clients, `oauth.application_not_found` for an application
  the tenant does not have.
- Clients: `create_client(CreateClient)` (the application must exist; at
  most 20 per application, `oauth.too_many_clients`; returns the first
  secret once; made without keys, a client that asks for encrypted answers
  must give a key set address, `Client::check_encryption_keys` refusing it
  otherwise with `oauth.client_encryption_key_required`), `change_client`, `rotate_client_secret(RotateSecret)`,
  `revoke_client_secret`, `add_client_key` (the key as JSON),
  `remove_client_key`, `set_client_status`, `client`, `clients`,
  `service_account_of(tenant, &WorkloadIdentity)` (the principal of the
  enabled clients bound to the identity, or `None`; Decision 0058), and
  `marked_clients(tenant)` (the clients marked for access tokens through
  the browser, the one marked longest first, for the security posture).
  `create_client` and `change_client` stamp the mark with the caller's
  actor and the time (`BrowserAccessTokens::stamped`), keeping the record
  of a mark whose scopes are the same (Decision 0083).
- `with_destinations(check)` gives it the kernel's `DestinationCheck`: a
  client's back-channel logout address is checked through it when it is
  set by `create_client`, or new or changed by `change_client`, and the
  check's `http.*` codes become `oauth.client_backchannel_logout_uri_*`.
  Without it, any address is refused with
  `oauth.client_backchannel_logout_uri_forbidden`. A client's request
  object addresses are checked through it too, every one by
  `create_client` and those new to the client by `change_client`, its codes
  becoming `oauth.client_request_uri_forbidden`,
  `oauth.client_request_uri_unresolvable` and
  `oauth.client_request_uri_invalid`; without it, a client with any is
  refused with `oauth.client_request_uri_forbidden`. A client's
  front-channel logout address is not checked through it: Hodor never
  calls that address, and its rules are all in `ClientSettings::checked`.
- A key set address (`jwks_uri`) is checked through the same
  `DestinationCheck` when it is set by `create_client`, or new or changed
  by `change_client`, and never fetched then; the codes are
  `oauth.client_jwks_uri_*`, and without the check any address is
  `oauth.client_jwks_uri_forbidden`.
- `with_sector_documents(http)` gives it the guarded outbound client: a
  pairwise client's sector identifier address is checked through the
  `DestinationCheck` and fetched with `GET` (`SECTOR_DOCUMENT_TIME_LIMIT`,
  at most `MAX_SECTOR_DOCUMENT_BYTES`, 2xx only) by `create_client`, and by
  `change_client` when the address, the redirect addresses or the subject
  type change; `check_sector_document` must find every redirect address in
  it. The codes are `oauth.client_sector_identifier_uri_*`. Without both,
  any address is refused with `oauth.client_sector_identifier_uri_forbidden`.
- Resource servers: `create_resource_server(CreateResourceServer)`,
  `change_resource_server`, `resource_server`,
  `resource_server_by_audience` (`oauth.resource_server_not_found` also for
  a value that cannot be an audience), `resource_server_of(application_id)`
  (the application's one, if any, through `find_by_application`),
  `resource_servers`.
- Types of authorization details (`service/details_types.rs`, Issue-197,
  Decision 0136): `with_authorization_details_types(store)` gives it the
  `AuthorizationDetailsTypeStore`; `register_authorization_details_type(
  RegisterAuthorizationDetailsType)` (the resource server must be the
  tenant's; `oauth.authorization_details_type_taken`; at most 20 per
  resource server and 200 per tenant,
  `oauth.too_many_authorization_details_types`),
  `change_authorization_details_type`, `remove_authorization_details_type`
  (which removes it from every client's `authorization_details_types`),
  `authorization_details_type` and `authorization_details_types`, each
  under its resource server, a type of another one being
  `oauth.authorization_details_type_not_found`;
  `authorization_details_type_by_id`, whichever its resource server, for
  the command-line tool, which names a type by its identifier alone; and
  `check_authorization_details_sample`, which changes nothing and answers
  the summaries or the first `DetailsFailure`. The events are
  `oauth.authorization_details_type_created`, `_changed` and `_removed`.
  `create_client` and `change_client` refuse a client whose
  `authorization_details_types` names a type the tenant does not have, and
  any type without the store, with
  `oauth.client_authorization_details_types_invalid`; without the store
  the use cases of types answer `oauth.authorization_details_types_unavailable`.
- Read together, in one transaction: `client_with_application(client_id)`
  (a `ClientWithApplication`: the client, its application if the tenant
  still has it, and that application's resource server; `NotFound` only
  for the client) and `application_with_resource_server(application_id)`
  (`NotFound` for the application).

### Keys at a client's address (`client_keys.rs`)

`ClientKeySets::new(http, clock)`, one for the server, given to
`TokenService` and `AuthorizationCodeService` with `with_client_key_sets`
(Issue-136, Decision 0079). It keeps, in memory, a `KeptSet` per tenant and
client; `keys_of(sets, tenant, client, signed)` answers the client's own
keys, or for a client with a `jwks_uri` those at its address: `next_step`
decides, the attempt is counted under the lock before the fetch, the fetch
is a `GET` with `KEY_SET_ACCEPT` within `KEY_SET_TIME_LIMIT` through the
`HttpClient` (2xx only, so no redirect, at most `MAX_KEY_SET_BYTES`, read by
`published_keys`), and a failure keeps what was kept. At most
`MAX_KEPT_KEY_SETS` (10 000) clients: `make_room` drops the sets past their
hour and not asked lately, then the one asked longest ago. Without the
sets, such a client has no keys. At the address of a client that uses
neither `private_key_jwt` nor `self_signed_tls_client_auth`, `keys_of`
keeps only the keys of `use` `enc`.
`recipient_of(sets, tenant, client, algorithm)` is the key an answer is
encrypted to: `Client::kept_recipient` for a client without an address,
otherwise `recipient_among` the keys at its address, read by `keys_of`
without a token, so never fetched again for a `kid`; `None` when no key
fits. `encrypted_to_client(encryption, sets, tenant, client, choice,
plaintext, content_type)` encrypts an answer with the client's
`EncryptionChoice` to that key, `content_type` written as `cty`, and is
`None` without `encryption`, without a key that fits, or when the key is
unusable: such an answer is never given unencrypted. The sets are kept per tenant and
`Owner`, a client or an issuer of software statements: `of_issuer(tenant,
issuer, address, statement)` answers the keys at an issuer's address, by
the same rules.

### Authorization endpoint (`authorization.rs`)

`AuthorizationCodeService::new(AuthorizationCodePorts { units_of_work,
applications, clients, resource_servers, requests, grants, codes,
memberships, verifier, digest, random, clock })`;
`with_encryption(keys: KeyService, encryption: Arc<dyn JsonWebEncryption>)`
lets it decrypt encrypted request objects. Its private `opened(tenant,
parameters)` takes a `request` of five parts within
`MAX_REQUEST_OBJECT_BYTES`, before anything is read of it, the client it
names included, reads it with `encryption` and decrypts it with
`KeyService::decrypt`, and answers the parameters with the object it held
as `request` (`with_opened_object`) and `ObjectEncryption::Encrypted` with
the object's algorithms; any other `request` is `Clear`, and every failure,
or an encrypted object without `with_encryption`, is `Undecryptable`, all
alike. The `ObjectEncryption` goes to `check_request_object` through
`RequestObjectCheck::encryption`. `opened` runs on a request object given
by value in `check`, on one fetched from an address in `check_at_address`,
and on one pushed in `push`.

- `check(tenant, issuer, parameters, policy)`: loads the client the request
  names in this tenant and its application. With `request_uri`
  (`parameters.reference()`), the client must be trusted
  (`trusted_client`); a reference of Hodor's shape is hashed
  (`ReferenceHash::of_presented`) and its pushed request taken for that
  client (`take_pushed`), committed whatever comes next, and
  `check_reference` answers. Otherwise it loads the tenant's resource
  servers, ends its reads, and runs `check_request`, a request object
  checked against `issuer`, the clock, the client's keys (`keys_of`, at its
  address through the `ClientKeySets` of `with_client_key_sets`) and
  `verifier`, the kernel's `SignatureVerifier`, with
  `pushed_only` when `policy` (`PushedRequestPolicy`, the tenant's) or the
  client requires pushed requests. A `request_uri` that is an address
  (`Reference::Address`), when the service was given
  `with_request_object_addresses(destinations, http)`, is read instead by
  `check_at_address`, after the resource servers are loaded and the unit
  of work committed, so nothing is held in the database while it is
  fetched: `address_to_fetch` (nothing fetched for `request` beside it, a
  client that must push, or an address that does not start with one of
  the client's `request_uris`), the `DestinationCheck`, a `GET` through the
  `HttpClient` with `REQUEST_OBJECT_ACCEPT` within
  `REQUEST_OBJECT_TIME_LIMIT`, `fetched_object` (2xx, 16 kibibytes,
  text), then `check_request` on `with_fetched_object`,
  with the client's keys from `keys_of` for the object fetched;
  every failure before the content is read is `invalid_request_uri`
  (`refused_fetch`). Without the outbound client an address is answered
  `request_uri_not_supported` by `check_reference`. The outer `Result` is
  storage; the inner one the refusal.
- `push(tenant, issuer, client, parameters, policy)`: for a client that
  already proved who it is, runs `check_pushed_request` against its
  application and the tenant's resource servers and `check_hint` on what
  it gives (a refused hint is `invalid_request`), then keeps the request,
  its response mode and the hint's `sub` with it,
  with `PushedAuthorization::push` for `client_pushed_lifetime(policy, client)` and
  `AuthorizationRequestStore::push` with `MAX_PUSHED_PER_CLIENT`; answers a
  `PushedAnswer` (the reference, once, and `expires_in`), or the
  `TokenError` to answer as JSON.
- `with_id_token_hints(keys)` and `with_pairwise_subjects(pairwise)`
  (Issue-125). `check_hint(tenant, issuer, request)`: when the checked
  request holds `given_hint`, the `id_token_hint` its parameters gave
  (inside its request object when it has one), takes it and checks it with `check_id_token_hint`
  against the tenant's published keys, `verifier` and `issuer` (expiry not checked)
  and keeps its `sub` through `AuthorizationRequest::hinted`; the inner
  error is `(AuthorizationRefusal, reason)`, `invalid_request` at the
  redirect address, also when no keys were given. `hint_names(tenant,
  request, user)`: true without a hint; otherwise whether `subject_for` the
  request's client names `user` as the hint's `sub` (false for a client
  gone or a pairwise client without `with_pairwise_subjects`).
- `hold(tenant, request)`: stores a pending request for ten minutes;
  returns its identifier and the browser's secret.
- `resume(tenant, id, secret)`: `None` unless the secret is the browser's;
  removes the request (once, even when expired) and returns it while it
  lives.
- `pending_application(tenant, id, secret) -> Option<ApplicationId>`: the
  application of the client of the browser's pending request, read without
  taking it; `None` without one, for a wrong secret, once its ten minutes
  are over, or when the tenant no longer has the client. The interaction
  interface starts a sign-in for it and asks its route with it.
- `admits(tenant, request, user)`: true when the request names no
  organization, or `PersonMemberships::is_member` says the person is in
  it; the endpoint answers `access_denied` otherwise, before consent.
- `issue_code(tenant, request, person, caller)`: stores a grant, with the
  request's organization, and a code
  in one unit of work with `oauth.authorization_code_issued`; returns the
  code once. `issue_code_consented(tenant, request, person, consented,
  caller)` does the same with the grant giving the claims of the `claims`
  parameter that `consented` covers; `issue_code` passes the request's
  scopes.
- `answer(tenant, request, person, consented, caller) ->
  AuthorizationAnswer { grant, code }`: what the request's response type
  makes, in one unit of work: nothing for `none`; a grant otherwise, as
  `issue_code_consented` makes it, with a code for a type that returns one
  (`oauth.authorization_code_issued`) and `oauth.id_token_issued` for a type
  that returns an ID token. The ID token itself is signed by
  `TokenService::browser_id_token`, and an access token by
  `TokenService::browser_access_token`.
- `still_answerable(tenant, request)`: for a request of a type that
  returns an access token, the error to send back when its client lost the
  type or the mark since it was checked (`unauthorized_client`), or the
  mark no longer allows one of its scopes (`invalid_scope`); `None`
  otherwise, and for a client that is gone.
- `with_pairwise_subjects(pairwise)` and `names_another(tenant, request,
  user)`: whether the request asked through `claims` for a `sub` that is
  not the person as its client knows them, pairwise for a pairwise client
  (an error without pairwise subjects); a client the tenant no longer has
  knows nobody.
- `redeem_code(tenant, code, presentation, caller)`: every refusal is
  `oauth.code_refused` with the reason as its detail (`unknown`,
  `already_redeemed`, `expired`, `other_client`, ...). A second redemption,
  found as redeemed or lost in the conditional `redeem`, revokes the grant
  (`oauth.grant_revoked`, reason `code_reused`) and commits that.
- `revoke_grants_of_in(uow, user, reason, caller)`: revokes every active
  grant of a person, for every client, in the caller's unit of work, with
  `oauth.grant_revoked` for each; answers how many. Their families and
  access tokens stop being in force with them. SCIM deprovisioning uses it.
- Session management (Decision 0088): `browser_state(signed_in,
  presented)`, the `BrowserStateAnswer` of an answer with the service's
  random source; `session_state(request, browser)`, the `session_state` of
  an answer to `request`, `None` unless its scopes hold `openid`; and
  `is_client_origin(tenant, client_id, origin)`, `false` for an identifier
  that is not a client's, a client or application that is disabled, or an
  origin of none of its redirect addresses.

### Client registration (`registration.rs`)

`ClientRegistrationService::new(ClientRegistrationPorts { units_of_work,
registrations, tokens, applications, digest, random, clock })`, specified
in "Client registration" of the OAuth context and Decision 0075.
`settings` answers `RegistrationInForce` (the defaults, off, when the
tenant set none); `replace` checks `RegistrationSettings::checked`, then
that the application is the tenant's and third party
(`oauth.client_registration_application_invalid`), and stores and records
`oauth.client_registration_changed` unless nothing changed.
`issue_token` locks the settings' row, refuses while off
(`oauth.client_registration_off`, `Conflict`), without the way of tokens
(`oauth.initial_access_tokens_not_allowed`) and past
`MAX_ACTIVE_INITIAL_ACCESS_TOKENS` (`oauth.too_many_initial_access_tokens`),
and records `oauth.initial_access_token_issued`; `revoke_token` records
`oauth.initial_access_token_revoked` once; `token` and `tokens` read.
`admit(uow, presented, caller)` is the registration endpoint's (Issue-133):
inside the caller's unit of work, off is `oauth.client_registration_off`
(`NotFound`); a presented token is hashed only if it has the shape, found
with `lock_by_hash`, spent with `InitialAccessToken::spend` and stored with
`record_use`, recording `oauth.initial_access_token_used`; any refusal of
a token is `oauth.initial_access_token_invalid`, and no token where open
registration is not allowed `oauth.initial_access_token_required`. It
answers `Admission { settings, allowed_by }`; nothing is committed.
`may_register(uow, presented)` decides the same without spending or
recording anything, and `lock_settings(uow)` reads the settings with their
row locked. `may_manage(uow)` answers the settings for managing a
registration, `oauth.client_registration_off` while off.
`may_register_with(uow, presented, with_statement)` and
`admit_with(uow, presented, issuer, caller)` do the same for a
registration that carries a software statement: without the way of
statements it is `oauth.software_statement_unapproved`; without a token it
is admitted as `AllowedBy::SoftwareStatement(issuer)`; and `admit_with`
refuses an issuer the tenant no longer names.

Software statements (`registration/statements.rs`, Issue-135, Decision
0085) are read when the service is built `with_software_statements(
SoftwareStatementPorts { issuers, verifier, key_sets, destinations })`;
without them no issuer can be managed
(`oauth.software_statements_not_wired`) and every statement is
`oauth.software_statement_unapproved`. `add_issuer` checks a key set
address through the destinations (`oauth.client_jwks_uri_forbidden`), then
refuses an `iss` already named (`oauth.software_statement_issuer_taken`)
and a twenty-first issuer (`oauth.too_many_software_statement_issuers`),
recording `oauth.software_statement_issuer_added`; `remove_issuer` records
`oauth.software_statement_issuer_removed`; `issuer` and `issuers` read.
`issuer_of(uow, statement)` finds the issuer a statement names
(`oauth.software_statement_unapproved` for one not named), and
`check_statement(tenant, issuer, statement)` checks it with the issuer's
kept keys or those at its address through `ClientKeySets::of_issuer`.

### The registration endpoint (`service/registered.rs`)

`ApplicationService::register_client(&registration, tenant,
RegisterClient { body, initial_access_token, address_hash }, caller)`,
specified in "The registration endpoint" of the OAuth context and
Decision 0080. In order: `may_register_with` and the bound per address
(`MOST_REGISTRATIONS_PER_ADDRESS` within `REGISTRATION_WINDOW`,
`oauth.too_many_registrations`, `RateLimited` with a wait of 60 seconds),
then the issuer of a software statement by `issuer_of`, in a unit of work
that is dropped uncommitted; the statement checked by `check_statement`
outside any unit of work, and its claims put over the body by
`with_statement`; `read_client_metadata` against the policy's scopes; `Client::create` in the application of registered
clients, each key by `ClientKey::parse` and `Client::add_key`, then
`Client::check_encryption_keys` once its keys are added, marked with
`registered_from`; `check_redirect_hosts` then `check_registration`; the
back-channel logout, key set, request object and sector identifier
addresses through the destinations and sector documents, as `create_client` checks them; then,
in one unit of work, `lock_settings`, the policy again, the application's
bound (`oauth.too_many_registered_clients`, `Forbidden`) and the bound per
address again, `admit_with`, `ClientStore::insert`, and the events of a new
client with `oauth.client_registered`, which names the issuer of a
statement. A change of the settings'
application meanwhile is `oauth.client_registration_modified_concurrently`.
It answers `RegisteredClient { client, secret, access_token }`: the client
is given its registration access token before it is stored.

### Managing a registration (`service/managed.rs`)

Issue-134, specified in "Managing a registration" of the OAuth context and
Decision 0084. `ManageRegistration { client_id, access_token }` names the
registration and carries the token. Every use case admits first, in its
unit of work: `may_manage`, no token `oauth.registration_access_token_required`,
and any token that the client of the address does not hold
`oauth.registration_access_token_invalid`, both `Unauthenticated`.
`read_registration` answers the client and records nothing.
`change_registration(&registration, tenant, ChangeRegistration {
registration, body }, caller)`: admitted in a unit of work that is dropped;
a software statement refused; `read_change` and the secret, if sent, checked
with `accepts_secret` (`oauth.registration_client_secret_mismatch`);
`read_client_metadata`, what a registration never sets (token policy, PKCE,
principal, exchange rules, identities) kept from the client;
`Client::change_registration` with each key by `ClientKey::parse`;
`check_against` the policy; `check_changed_addresses`, shared with
`change_client`; then, in one unit of work, admitted again with
`ClientStore::lock`, the version compared
(`oauth.client_modified_concurrently`), the policy again, `ensure_secret`,
`issue_registration_token`, `ClientStore::update`, and
`oauth.registered_client_changed` with the client's events. It answers
`ChangedRegistration { client, secret, access_token }`.
`remove_registration` admits under `lock`, `ClientStore::delete`s, and
records `oauth.registered_client_removed`.

### Authorities for client certificates (`client_certificate_authority.rs`)

`ClientCertificateAuthorityService::new(ClientCertificateAuthorityPorts {
units_of_work, authorities, certificates, clock })`: `add(tenant, name,
certificate, caller)` reads the PEM or base64 with `certificate_der`, the
certificate with `CertificateCheck::authority`, builds
`ClientCertificateAuthority::new`, then, under `lock`, refuses a
certificate the tenant has (`oauth.client_certificate_authority_taken`) or
a twenty-first (`oauth.client_certificate_authority_too_many`), stores it
and records `oauth.client_certificate_authority_added`; `list`, `get`
(`oauth.client_certificate_authority_not_found`) and `remove`, which
records `oauth.client_certificate_authority_removed` (Decision 0087).

### The JWT bearer grant (`jwt_bearer.rs`)

Issue-196, Decision 0133. The ports: `AssertionIssuerStore` (`lock`, a
transaction-scoped advisory lock on the tenant's issuers; `insert` and
`replace`, `oauth.assertion_issuer_client_invalid` for a client the tenant
does not have; `get`, `get_for_update`, `find(issuer)` compared exactly,
`list` newest first, `remove`, which removes the access token records the
issuer's assertions were traded for); `JwtBearerAssertionStore`
(`remember(issuer, jti, until)`, answering whether this call was the
first); and `AssertionSubjects` (`person`, `linked_person`, `workload`,
`identity_provider`), answered by the identity and federation contexts as
a `FoundSubject`. `TokenService::with_jwt_bearer(JwtBearerPorts)` answers
the grant: the client proves who it is and holds the grant, the assertion
is checked by `check_bearer_assertion` against an issuer that lists the
client, its `jti` remembered before the subject is mapped, the scopes
narrowed, and an access token issued alone, its record naming the issuer;
every refusal is `invalid_grant`, those after the signature recorded as
`oauth.jwt_bearer_assertion_refused`. `AssertionIssuerService::new(
AssertionIssuerPorts { units_of_work, issuers, clients, subjects,
destinations, clock })`: `add(tenant, tenant_issuer, issuer, settings,
caller)`, refusing the tenant's own issuer, an address Hodor may not call
(`oauth.client_jwks_uri_forbidden`), a client that is not confidential,
lacks the grant or has a principal, an issuer named already
(`oauth.assertion_issuer_taken`) and a twenty-first
(`oauth.too_many_assertion_issuers`); `replace`, `remove`, `issuer` and
`issuers`, with the events `oauth.assertion_issuer_added`, `_changed` and
`_removed`. Keys at an issuer's address are fetched and kept as a
client's are (`client_keys.rs`).

### Claim mappers (`claim_mapper.rs`)

`ClaimMapperService::new(ClaimMapperPorts { units_of_work, clients,
mappers, clock })`: `create`, `replace` and `delete` lock the client
(`oauth.client_not_found`), load its mappers and check them together with
`check_together`, then store and record `oauth.claim_mapper_created`,
`_changed` or `_deleted`; `mapper` and `mappers` read.
`ClaimMapping::new(units_of_work, mappers, memberships, sources)` and
`read(tenant, MappedToken { client_id, user_id, scopes, organization },
targets)`: the client's mappers, what those that apply need read now (the
attributes, the effective groups, the organization's name), and the claims
of each target as `MappedClaims::of(target)`. The token endpoint reads the
access token and the ID token of a code and the access token of a refresh;
client credentials and token exchange pass none; UserInfo reads its own.
`person(tenant, user)` reads the person's `PersonAttributes`, for the
claims a grant gives the ID token through the `claims` parameter.

### Token endpoint (`token.rs`)

`TokenService::new(TokenPorts { units_of_work, applications, clients,
resource_servers, grants, assertions, refresh_tokens, access_tokens,
standing, memberships, mapping, secrets, codes, keys, verifier, digest,
random, clock })`, with `mapping` the `ClaimMapping` of the claim mappers,
`codes` the
`AuthorizationCodeService`, `keys` the `KeyService`, `standing` a
`PersonStanding`, `access_tokens` the `AccessTokenRecordStore` of the
register and `secrets` the kernel `SecretBox`. The retry window of
refresh tokens is `DEFAULT_RETRY_WINDOW`, 10 seconds;
`with_retry_window(window)` sets another, 0 to 60 seconds, or answers
`oauth.retry_window_invalid`. `with_trust_domains(TrustDomainService)`
lets it check JWT-SVIDs and forwarded identities, and
`with_certificate_check(Arc<dyn CertificateCheck>)` forwarded
certificates; without them every JWT-SVID, and every client of
`tls_client_auth`, `spiffe_x509` and `linkerd_identity`, is refused.
`with_client_certificate_authorities(Arc<dyn
ClientCertificateAuthorityStore>)` lets it check the certificates of
clients of `tls_client_auth` with a subject value against their tenant's
authorities, and `with_endpoint_aliases(EndpointAliases::new(public,
mutual_tls))` accepts a client assertion's `aud` at the second public
address too (Decision 0087). `check_forwarded` in `forwarded.rs` sends a
client of a subject value, or of `self_signed_tls_client_auth`, to
`check_own_certificate`: a forwarded certificate, never names alone; for a
subject value, a path by `CertificateCheck::issued_by` to the tenant's
authorities and `CertificateSubject::matches` of `details`; for a
self-signed certificate, `holds_key` with one of the client's keys, kept or
at its address.
`with_encryption(Arc<dyn JsonWebEncryption>)` lets it encrypt the ID
tokens of a client that asks for them; without it, such a client is
answered `server_error`, never an ID token unencrypted.

- `token(tenant, Issuer { issuer, token_endpoint }, request,
  correlation_id)`: the outer `Result` is storage, sealing or signing; the
  inner one a `TokenError` to answer with.
  - Certificate-bound tokens: after authentication, the thumbprint of the
    certificate `request.forwarded` holds (`presented_thumbprint`); a
    client with `certificate_bound_access_tokens` and none is
    `invalid_request` before any grant is looked at. Every access token
    of such a client is signed with `cnf` (`sign` and `sign_living` take
    the thumbprint, inserted before the mapped claims). A public client's
    family starts bound to it (`RefreshFamily::bound_to`), and `decide`
    refuses a refresh whose certificate the family does not accept
    (`accepts_certificate`) with `invalid_grant` before deciding, so it
    revokes nothing. Token exchange refuses a subject or actor token whose
    `cnf` the request's certificate does not match
    (`ReadAccessToken::check_certificate`), with `invalid_request`.
  - Authentication: the client named by `client_id`, the `Basic`
    credentials or, without either, the assertion's `iss`; it and its
    application must be enabled; the request's method must be the one it
    was registered with; then the secret (`Client::accepts_secret`), or the
    assertion (`check_assertion`, with the client's keys from `keys_of`:
    for a client with a key set address, the unit of work is closed while
    the address is fetched and a new one remembers the `jti`) whose `jti`
    is remembered and committed at once, or the JWT-SVID: the client named by `client_id` alone, its
    SPIFFE identifier's trust domain found by name in the tenant through
    the `TrustDomainService` (in a unit of work of its own) and its bundle,
    `check_svid` against it and the tenant's issuer, and its `mark`
    remembered through the `ClientAssertionStore` until it expires and
    committed at once; or the forwarded identity (`check_forwarded`,
    `forwarded.rs`): a request with its identifier alone may be a public
    client's or one of a forwarded identity (`PresentedClient::may_be`);
    the identity must have been forwarded, be of the kind the method
    takes, name a trust domain the tenant has (found by name through the
    `TrustDomainService`, in a unit of work of its own), and match the
    client's identity by `names_match`; a certificate is checked against
    the `x509-svid` elements of the trust domain's bundle by
    `CertificateCheck::chains_to`, with the tenant's withdrawn keys read
    through `TrustDomainService::withdrawn_keys` at every such check, and
    only a trust domain of source
    `mesh` believes names or a Linkerd identity without one. Every failure
    is `invalid_client`. Once it has proved who it is, a client held to a
    security profile that `Client::profile_breach` finds breaking a rule is
    `unauthorized_client`, the rule as the reason.
  - `authorization_code`: `unauthorized_client` without that grant;
    `AuthorizationCodeService::redeem_code` (any `oauth.code_refused` is
    `invalid_grant`); the grant must still be `active`. With the
    `refresh_token` grant, a family starts: a `FamilySecret` sealed for
    `FAMILY_SECRET_PURPOSE`, `RefreshFamily::start`, stored with
    `oauth.refresh_token_family_started` in the unit of work of
    `oauth.access_token_issued`.
  - `refresh_token`: `unauthorized_client` without that grant; a malformed
    or unknown token is `invalid_grant`. `RefreshFamily::decide` in its own
    unit of work; a refusal that revokes (`OtherClient`, `Reused`) revokes
    the family, and on reuse the grant (`oauth.grant_revoked`), and commits
    that. Then the grant must be active, `PersonStanding::may_sign_in`, the
    person a member of the grant's organization, if any
    (`PersonMemberships::is_member`), and without offline access
    `session_is_active`. The family's secret is
    opened and the next token derived. A move is `RefreshTokenStore::advance`
    from the family's generation, with `oauth.refresh_token_rotated`; a move
    lost to another refresh looks the token up again, at most twice. A
    family of a client held to a security profile that
    `keeps_refresh_tokens` is kept instead, bound or not:
    `RefreshTokenStore::touch` at its generation, no event, and the answer
    carries the presented token (Decisions 0092 and 0098). A retry
    answers the derived token only if `RefreshFamily::is_newest`, otherwise
    it is reuse. Records `oauth.access_token_issued` with the user as actor.
  - `client_credentials`: `unauthorized_client` without that grant; a
    client with a principal is `invalid_client` unless
    `PersonStanding::workload_that_may_act` answers its kind; scopes
    from `scope`, or every scope the client is allowed that a resource
    server defines; OpenID Connect's scopes are `invalid_scope`; `resource`
    names one resource server or is `invalid_target`. The token's `sub` is
    the principal when there is one, with `principal_kind`, and the client
    otherwise. Records `oauth.client_access_token_issued` with the
    principal. No refresh token.
  - `urn:ietf:params:oauth:grant-type:token-exchange` (`exchange.rs`,
    `TokenService::exchange`): the client must have the grant and act as an
    agent that may act (`workload_that_may_act` answers `agent`); the actor
    token must be the agent's own, issued to the client, without `act`, in
    force; the subject token a person's (no `principal_kind`, `sub` not the
    client), in force with a grant, whose person, found by
    `AccessTokenRegister::person_in_force` and never from the `sub`,
    `may_sign_in`, with a chain of fewer than
    `MAX_ACTORS`; an exchange rule must pair one of its audiences with the
    one asked, which must be a resource server's; `exchanged_scopes` only
    narrows. Token refusals are `invalid_request`, the policy's
    `invalid_target`. The new token is signed with `sign_living` for the
    smaller of the client's lifetime and what is left of the subject
    token, carries `act` (`act_claim`) and the subject's `auth_time`, `acr`
    and `amr`, keeps the subject token's `sub` unchanged, is recorded with
    the subject's grant and family, the agent as
    principal and the subject token as parent (`exchanged_from`), and
    records `oauth.token_exchanged` with the agent as actor. The answer has
    `issued_token_type`.
  - The access token: claims from `claims_for` with a `TokenSubject`,
    whose `organization` is the grant's (`org_id`) and whose `groups` are
    `PersonMemberships::effective_groups` when the scopes hold `groups`,
    read for every token and left out past `MOST_GROUPS_IN_A_TOKEN`, 100;
    signed with `KeyAlgorithm::DEFAULT_SIGNING` through
    `KeyService::sign_naming_key` so that the header's `kid` is the version
    that signs. `signed_with_active_key`, which UserInfo shares, makes the
    tenant's first key of the algorithm with `KeyService::ensure_active`
    when it has none, and only when even then nothing signs is it
    `server_error`.
  - The person as the client knows them: `subject_for` and `session_for`
    (`pairwise.rs`) give the user and session identifiers to a public
    client and, through the `PairwiseSubjects` given with
    `with_pairwise_subjects`, the pairwise ones to a pairwise client; the
    access token's `sub` and the ID token's `sub` and `sid` (`IdTokenNames`)
    are those, from a code and from a refresh. Without it a pairwise client
    is answered `oauth.pairwise_unavailable`, an error of storage.
  - The ID token, when the scopes hold `openid`: claims from
    `id_token_claims`, then the person's claims of the grant's
    `GrantClaims::id_token` (`add_asked_claims`, the person read through
    `ClaimMapping::person`), then the mappers' claims, signed the same way
    with the client's ID token algorithm
    (`ClientSettings::id_token_algorithm`, ES256, RS256, PS256 or EdDSA) and
    lifetime, header `typ` `JWT`. For a client with an
    `id_token_encryption`, `finish_id_token` then encrypts the signed token
    with `encrypted_to_client`, `cty` `JWT`, the keys at its address read
    through the `ClientKeySets`; when it cannot, `server_error`.
  - `browser_access_token(tenant, issuer, request, grant, person,
    correlation_id) -> BrowserAccessToken { access_token, expires_in,
    scope }`: the access token of a type that returns one, for a client
    still marked for it (`still_answerable`, else `unauthorized_client` or
    `invalid_scope`): the code's access token over a `TokenSubject` of the
    person and the grant, with the request's scopes but `offline_access`,
    living `browser_access_token_lifetime` of the client's, five minutes at
    most, never bound; recorded in the register with its grant and with
    `oauth.browser_access_token_issued`, whose actor is the person.
  - `browser_id_token(tenant, issuer, request, grant, person, code,
    access_token)`: the ID token of every type that returns one, from
    `id_token_claims_for` with the request's `nonce`, the person's sign-in,
    `c_hash` of the code and `at_hash` of the access token when they come
    with it, and `s_hash` of the request's `state`; then the
    person's claims of the request's scopes (`claims_of_scopes`) for
    `id_token` alone, with the grant's `GrantClaims::id_token`, within the
    bound, then the mappers' claims of the ID token, signed as above. A
    client the tenant no longer has is `server_error`.
  - `signed_authorization_response(tenant, issuer, client_id, parameters)`:
    the signed answer of JWT Secured Authorization Response Mode
    (Issue-148), `signed_answer_claims` signed with the tenant's active key
    of `signed_answer_algorithm`, made at once when the tenant has none;
    then, for a client that chose `authorization_encryption`, the signed
    token encrypted to its key with `encrypted_to_client`, `cty` `JWT`;
    the inner error is the reason nothing may be sent: the client is gone,
    its security profile does not accept its algorithm, no key signs, or
    no key of the client fits its encryption.
  - The register: every access token issued is recorded with
    `AccessTokenRecordStore::record` in the unit of work of its event: the
    code's with its grant, a refresh's with its grant and family, client
    credentials' with neither and with the principal it was issued for.

### Revocation and introspection (`introspection.rs`)

`AccessTokenRegister::new(units_of_work, access_tokens, grants,
refresh_tokens, standing)`, also `TokenService::register()`:
`in_force(tenant, token_id, client_id)` is true only when the record
exists, is not revoked, names that client, its grant and family, if
any, are active, and its principal, if any, is a workload that may act
(`PersonStanding::workload_that_may_act`); and then each parent of a token
made by exchange, up to `MAX_ACTORS` deep, is in force by the same checks.
`record(tenant, token_id)` reads a record whatever its state, for an
exchange to copy its grant and family. `grant_in_force(tenant, token_id,
client_id)` answers the token's grant when it is in force, and
`person_in_force` that grant's person.

`WorkloadTokens::new(access_tokens, clock)`, also
`TokenService::workload_tokens()`: `revoke_in(uow, principal, reason,
caller)` revokes every record of the principal that is not revoked yet,
in the caller's unit of work, with one `oauth.access_token_revoked` each.

- `TokenService::revoke(tenant, issuer, endpoint, query, correlation_id)`:
  authenticates the client as `token` does, with `endpoint` also accepted
  as an assertion's audience. A token shaped as a refresh token
  (`RefreshTokenHash::of_presented`) of this client revokes its family and
  its grant with `REVOKED_BY_CLIENT`; anything else is read with
  `read_access_token` and, when it is this client's, its record is revoked
  with `oauth.access_token_revoked`. Any other token does nothing; the
  answer is the same.
- `TokenService::push(tenant, issuer, endpoint, request, policy)`
  (`pushed.rs`): authenticates the client of a `PushedRequest` as `token`
  does, with `endpoint`, the pushed request endpoint's address, also
  accepted as an assertion's audience, then hands the parameters to
  `AuthorizationCodeService::push`.
- `TokenService::introspect(tenant, issuer, endpoint, query)`: a public
  client is `invalid_client`. A refresh token of this client is active when
  it is the newest of a standing family, its grant is active and the
  person's standing holds; an access token when `read_access_token` accepts
  it, it is this client's or its audience holds the resource server of the
  client's application, and the register says it is in force; a bound one
  is answered with its `cnf`, never compared with the certificate of the
  introspection request. Otherwise `inactive()`. Nothing is changed.
- `TokenService::introspect_answer(tenant, issuer, endpoint, query, signed)`:
  the same answer, as `IntrospectionAnswer::Json`, or, when `signed`, as
  `IntrospectionAnswer::Signed`, a compact JSON Web Signature of
  `signed_introspection_claims`, made after what the caller may learn about
  is decided, with the tenant's active key of the caller's
  `introspection_algorithm` through `TokenService::signed`, the helper the
  signed answers of the authorization endpoint use, which makes a key when
  the tenant has none. Refusals are the same either way; when no key
  signs, `oauth.introspection_not_signed`, never the JSON answer. For a
  caller that chose `introspection_encryption`, the signed answer is then
  encrypted to its key with `encrypted_to_client`, `cty` `JWT`, still
  `IntrospectionAnswer::Signed`; when no key of the caller fits,
  `oauth.introspection_not_encrypted`, never the signed answer alone.

### Consent (`consent.rs`)

`ConsentService::new(ConsentPorts { units_of_work, consents, requests,
grants, clients, applications, resource_servers, digest, random, clock })`:

- `must_ask(tenant, request, person)`: `must_ask` of the domain with the
  person's consent for the client; reads nothing when nobody is asked
  whatever was agreed (a first-party client without `prompt=consent`).
- `consented_scopes(tenant, request, person)`: for a first-party client its
  allowed scopes, otherwise the person's consent for it that stands, each
  with the request's scopes: what the `claims` parameter may give claims
  of (Decision 0068).
- `hold(tenant, request, person)`: stores a pending request that waits for
  this person's consent in this session; returns its identifier and the
  browser's secret.
- `describe(tenant, id, secret, user, session)`: `None` unless the request
  is this browser's, waits unanswered for this person in this session and
  lives; otherwise the `ConsentQuestion`: the application's name, each
  scope as `AskedScope::OpenId` or `AskedScope::Resource` with the
  description and name of the resource server of the request that defines
  it, whether `offline_access` was asked, and the organization the request
  names, if any, whose name and logo the consent page shows (Decision 0129).
- `answer(tenant, id, secret, person, answer, caller)`: `false` under the
  same conditions as `describe`, or when another answer won; records the
  answer on the request once. `Agreed` saves the consent
  (`Consent::give` with the client's `TokenPolicy::consent`), a `given`
  history entry and `oauth.consent_given`; `Refused` a `refused` entry and
  `oauth.consent_refused`.
- `list(tenant, user)`: the person's standing consents with their
  applications' names (`ListedConsent`).
- `withdraw(tenant, user, client, by, caller)`: `oauth.consent_not_found`
  unless a consent stands; marks it withdrawn, writes a `withdrawn` entry,
  revokes every active grant of the person for the client (reason
  `consent_withdrawn`) and records `oauth.consent_withdrawn` and each
  `oauth.grant_revoked`, in one unit of work.

What the account pages read and do (`consent/account.rs`):

- `applications_of_sessions(tenant, user, sessions)`: for each of the
  person's sessions, the applications signed in with it, as
  `SignedInApplication { client_id, application }`. These are the clients
  with an active grant of the person made in the session whose scopes hold
  `openid`, each once, ordered by name. A session with none has an empty
  list. A client the tenant no longer has is left out. Reads in one unit of
  work and commits nothing.
- `sign_out_application(tenant, user, session, client, caller)`: revokes
  every active grant of the person for the client made in that session,
  with the reason `signed_out` (`SIGNED_OUT`), and records
  `oauth.application_signed_out` and each `oauth.grant_revoked`, in one
  unit of work. It answers `oauth.application_not_signed_in` (not found)
  when the client has no active grant of the person in the session that
  holds `openid`. The caller checks that the session is the person's and
  active. The consent stands: only the session's grants end.
- `history(tenant, user)`: the person's latest `HISTORY_READ` = 100
  entries of the history of their consents, newest first, as
  `ReadHistoryEntry { entry, application }`. The application is named as
  the list of consents names it; the name is empty for a client removed
  since.

`AuthorizationCodeService::resume` also returns `ResumedRequest::consent`,
whom a request waited for and their answer.

### DPoP proofs (`dpop.rs`)

`DpopProofs::new(DpopProofPorts { units_of_work, proofs, verifier, digest,
clock })`; `check(tenant, proof, ProofRequest { method, address,
access_token })` runs `check_proof` (with
`with_endpoint_aliases(EndpointAliases)`, `htu` may also be `address` at
the second public address, `ProofExpectation::alias`, Decision 0087),
then, with `with_nonces(DpopNonces {
policy, secrets })` and a tenant whose `DpopNoncePolicy::nonces_required`
says so, asks the proof's `nonce` to be one of
`PairwiseSubjects::dpop_nonces` (the current window's and the previous
one), else `ProofRefusal::UseNonce` without remembering it (a tenant that
asks without `secrets` is `oauth.dpop_nonces_unavailable`); then
remembers the proof through `DpopProofStore::remember` in one unit of work
of the tenant, and answers the key's thumbprint only to the first; other
refusals are `ProofRefusal::Invalid`. `current_nonce(tenant)` is the
nonce a refusal gives, `None` where none is asked. Given to
`TokenService`, `UserInfoService` and `ResourceAccessService` with
`with_dpop_proofs`, each with `dpop_nonce(tenant)`; without it a proof is
refused (`PROOFS_NOT_CHECKED`). `TokenError::of_proof` maps a refusal to
`invalid_dpop_proof` or `use_dpop_nonce`; `BearerRefusal::UseDpopNonce` is
the latter at a resource. `TokenService::token` binds every grant's tokens to
`Binding { certificate, key }` and refuses a client with
`dpop_bound_access_tokens` without a proof (`invalid_request`); `push`
passes the proved key to `AuthorizationCodeService::push`, which binds the
code to it, or refuses one that differs from `dpop_jkt`
(`invalid_dpop_proof`). A public client's refresh family keeps the key
(`RefreshFamily::bound_to`, `accepts_key`); a code keeps it as `dpop_key`,
checked by `check_redemption` (`CodeRefusal::OtherKey`).
`UserInfoService::answer_presented(tenant, issuer, token, Some(DpopPresentation
{ proof, method, address }), forwarded)` checks the proof with `ath` before
the token, then `check_presented_access_token`.

### The device authorization grant (`device_authorization.rs`)

Issue-195, Decision 0128. `TokenService::with_device_authorization(store)`.
`device_authorize(tenant, issuer, endpoint, form, correlation_id)`
authenticates the client as `push` does, asks for the grant
(`unauthorized_client`), reads the scopes and resources, then draws a user
code and stores the request, each try in a unit of work of its own, drawing
again on `oauth.user_code_taken` up to `MOST_USER_CODE_DRAWS` (3), and
records `oauth.device_authorization_requested` with no actor. It answers a
`DeviceAuthorizationAnswer` whose `verification_uri` is `device_page(issuer)`.
`TokenService::token` answers `GrantRequest::Device` with `poll_device`:
the request found by the hash of `device_code` with its row locked, the
`DevicePoll`, and for an approved request `may_sign_in`, the grant inserted
and the request redeemed in the same unit of work, then `issue_for_code`.
Without the store the endpoint is `server_error` and the grant
`unsupported_grant_type`. `DeviceAnswers::new(DeviceAnswerPorts)`:
`look_up(tenant, typed)` answers a `WaitingDevice` and changes nothing;
`answer(tenant, typed, person, DeviceDecision, correlation_id)` approves or
denies with the person as the actor. Both answer `oauth.user_code_unknown`
for a code that is no code or names nothing waiting.

### Backchannel authentication (`backchannel_authentication.rs`)

`TokenService::with_backchannel_authentication(BackchannelPorts { requests,
persons, issuers, notices })`. `backchannel_authenticate(tenant, issuer, endpoint,
form, BackchannelBounds { lifetime, interval, email }, correlation_id)` authenticates
the client as `push` does, asks for the grant in poll mode
(`unauthorized_client`), requires a signed request of a client that names
an algorithm or is held to a security profile (Decision 0104), checks a
signed request and remembers its `jti`
under `backchannel:` with `ClientAssertionStore::remember`, reads the
request, the scopes (with `openid`) and resources, and only then the hint:
`HintedPersons::person_named` for `login_hint` and a `login_hint_token`'s
email, the tenant's ID tokens and `PersonStanding::may_sign_in` for
`id_token_hint`; nobody is `unknown_user_id`. Then the limits:
`BackchannelRequestStore::count_waiting` answers a `WaitingCount { of_client,
in_all }` and `too_many_waiting` refuses with `access_denied` from 5 of the
client or 20 in all. It stores the request, enqueues a `BackchannelNotice`
through `BackchannelNotices::request_arrived` when `email` is on and
`notices` is given (the identifier, the person, the application's name and
the expiry; never the hint, the binding message or `auth_req_id`), and
records `oauth.backchannel_authentication_requested`, in one unit of work.
`TokenService::token` answers `GrantRequest::Backchannel` with
`poll_backchannel`: the request found by hash with its row locked, the
`PollAnswer`, and for an approved request `may_sign_in`, the grant inserted
and the request redeemed in the same unit of work, then
`issue_for_code`, shared with the code grant. Without the ports the
endpoint is `server_error` and the grant `unsupported_grant_type`.
`BackchannelAnswers::new(BackchannelAnswerPorts { units_of_work, requests,
clients, applications, resource_servers, clock })` (Issue-155, Decision 0100):
`listed(tenant, user)` and `waiting_one(tenant, user, id)` answer
`WaitingRequest { request, application, scopes, offline_access }`, the scopes
worded by `asked_scopes`, shared with the consent page; `approve(tenant, id,
Approver { person, reached, through }, demand, caller)` and
`approve_vouched(tenant, id, Vouched { user, claimed, bound, acr }, demand,
caller)` lock the row, compute the requirement with `demand`, the tenant's
closure over the request's `acr_values`, and call the domain's `approve`;
`approve_vouched` first makes the sign-in with `vouched_sign_in`, which
refuses a claim above the tenant's bound. `deny(tenant, id, user, through,
caller)`. Each records its event in the same unit of work. `waiting_for`
answers the requests alone, for tests.
For a ping or push client the endpoint seals the `client_notification_token`
and the `auth_req_id` with the tenant's `SecretBox` and keeps them in the
request; a push client is answered without `interval`, and its poll is
`unauthorized_client`. `PushedTokens` (`issue`, `revoke`), implemented by
`TokenService`, issues the tokens of one push attempt: `PushAttempt::Tokens`
with the grant, `Refused` for a denial or a person who may no longer sign
in, `Nothing` for a request gone, expired or still pending. The ID token
carries `urn:openid:params:jwt:claim:auth_req_id` and
`urn:openid:params:jwt:claim:rt_hash`.

### Ping and push notifications (`backchannel_notification/`)

`ports.rs`: `BackchannelNotificationStore` and
`DueBackchannelNotifications`. `fan_out.rs`: `BackchannelNotificationFanOut`,
the outbox handler `oauth_backchannel_notification`, makes one notification
for each `oauth.backchannel_authentication_approved` or `_denied` of a ping
or push request. `sender.rs`: `BackchannelNotificationSender::new(
NotificationSenderPorts, LogoutDeliverySettings)`; `lease_due` sets aside
without a request a notification whose request expired or whose client may
no longer be sent to; `send` opens the sealed values, posts the body as
JSON with `Authorization: Bearer` through the guarded client, revokes the
grant of a push that did not arrive (`push_not_delivered`), and erases the
sealed values once the notification ends.

### UserInfo (`userinfo.rs`)

`UserInfoService::new(UserInfoPorts { units_of_work, clients, keys,
verifier, identity, register, memberships, mapping, digest, clock })`;
`with_encryption(encryption, sets: Option<ClientKeySets>)` lets it encrypt
the answers of a client that asks for them, the keys at a client's address
read through `sets`:

- `answer(tenant, issuer, token, forwarded)`: the outer `Result` is
  storage, or the key provider failing to sign; the inner one a
  `BearerRefusal` (`Missing`, `InvalidToken(reason)`,
  `InsufficientScope`). Checks the token with `check_access_token` against
  the tenant's published `ES256` keys and the thumbprint of the
  certificate in `forwarded` (`presented_thumbprint`, with `digest`), so
  that a bound token without its certificate is `InvalidToken`, whichever
  the answer, then asks the register: a token not
  in force is `InvalidToken`. Then it reads the person through
  `IdentityService::get`: an unknown user, or one who may not sign in (not
  `Active`, or a service account or an agent), is `InvalidToken`. The
  person is the one of the token's grant, through
  `AccessTokenRegister::grant_in_force`, never read from its `sub`.
  Answers `userinfo_claims_with` for the token's scopes and the grant's
  `GrantClaims::userinfo`, with the token's own `sub` and the person's
  standard claims from the snapshot, and the claims of the client's
  mappers, as
  `UserInfoAnswer::Json`; when the token's client, read through
  `ClientStore::get` in the token's tenant, has a
  `ClientSettings::userinfo_algorithm`, as `UserInfoAnswer::Signed`: the
  claims with `iss` and `aud` (`signed_userinfo_claims`), header
  `userinfo_header` (`alg`, `kid`, no `typ`), signed through
  `signed_with_active_key`; no key even then is the internal error
  `oauth.userinfo_not_signed`, never an unsigned answer. When the client
  has a `ClientSettings::userinfo_encryption`, the answer is
  `UserInfoAnswer::Encrypted`: the signed answer, `cty` `JWT`, or, without
  a UserInfo algorithm, the claims with `iss` and `aud` as JSON, encrypted
  with `encrypted_to_client`; when it cannot be, the internal error
  `oauth.userinfo_not_encrypted`, never an unencrypted answer. A client
  the tenant no longer has is answered in JSON.
- `published_keys(keys, tenant)` (crate-visible): the tenant's published
  signing keys as `PublishedKey`s, shared with logout.

### Callers of Hodor's own resource servers (`resource_access.rs`)

`ResourceAccessService::new(ResourceAccessPorts { keys, verifier, register,
applications, digest, clock })`:

- `caller(tenant, issuer, audience, token, forwarded)` is
  `caller_presented` with no `DpopPresentation`.
- `caller_presented(tenant, issuer, audience, token, dpop, forwarded)`: the
  outer `Result` is storage; the inner one a `BearerRefusal`. For a token
  presented as `DPoP`, first checks its proof with `DpopProofs` (given by
  `with_dpop_proofs`) for the request's method and address and with `ath`
  (`InvalidDpopProof`, `UseDpopNonce`). Reads the token with
  `read_access_token` against the tenant's published keys, then requires
  the certificate a bound token names in `forwarded` and the proof's key
  for `jkt` (`ReadAccessToken::check_presented`), `audience` among its
  audiences, the register's `in_force`, an enabled client of the tenant and
  an enabled application, the last two read with their resource server by
  `client_with_application`; each failure is `InvalidToken`. Answers a
  `ResourceCaller` (client, application, subject, scopes, the
  application's resource server, and the token's `principal_kind` when its
  client acts as a workload). Checks no scope: `has_scope` is for the
  resource server. The Authorization API, the SCIM server and the signing
  of intermediates at the administration interface are its callers.

### Logout (`logout.rs`)

`LogoutService::new(LogoutPorts { units_of_work, applications, clients, keys,
verifier })`:

- `check(tenant, issuer, parameters)`: the outer `Result` is storage; the
  inner one a `LogoutRefusal { code, reason }`. Checks the shape
  (`check_shape`), then the `id_token_hint` against the published keys
  (`check_id_token_hint`), then loads the client named by `client_id` or
  the hint's `aud` with its application and applies `check_request`.
- `decide(tenant, request, current, by_form)`: what to do with the
  browser's session; the hint's `sub` and `sid` are compared with the
  session's person and session as the hint's client knows them
  (`KnownSession`, from `subject_for` and `session_for`). With
  `with_pairwise_subjects`; without it a pairwise hint asks the person.
- `still_returns(tenant, kept)`: whether a `ReturnAddress` kept in the
  browser while the person was asked still holds (`still_returns` of the
  domain).

### Pairwise subject identifiers (`pairwise.rs`)

`PairwiseSubjects::new(PairwisePorts { units_of_work, secrets, secret_box,
mac, random, clock })`: `subject(tenant, client, user)` and
`session(tenant, client, session)` answer the user or session identifier
for a public client, and for a pairwise client `PairwiseSecret::subject`
and `session` for its sector. `dpop_nonces(tenant, now)` answers the
tenant's DPoP nonces of the current and the previous `nonce_window`
(`PairwiseSecret::dpop_nonce`). The tenant's secret is read with
`PairwiseSecretStore::find` and opened for `PAIRWISE_SECRET_PURPOSE`; a
tenant without one gets one, sealed and stored with
`insert_unless_present` in its own unit of work, then read back so that
two servers use the one stored first. A secret that does not open is
`secret.unreadable`, never replaced.

### Back-channel logout (`backchannel/`)

- `ports.rs`: `SessionClients::clients_of(session)` (the clients with a
  grant made in the session whose scopes hold `openid`, each once);
  `LogoutDeliveryStore` (`insert`, unique per event and client, answers
  whether it stored, `oauth.client_not_found`; `get`; `take`, skipping one
  another unit of work holds; `lock`, waiting; `hold_client`, answering
  whether the tenant has it; `leased(client, now)`; `update`,
  `oauth.logout_delivery_not_found`); `DueLogoutDeliveries::due(now,
  limit)`, across tenants; `TenantIssuer::issuer(tenant)`.
- `fan_out.rs`: `BackChannelLogoutFanOut::new(sessions, clients,
  applications, deliveries, clock)`, an `EventHandler` named
  `oauth_backchannel_logout` for `session.revoked` (`SESSION_REVOKED`) and
  `oauth.application_signed_out` (`APPLICATION_SIGNED_OUT`). It refuses an
  event of another tenant than its unit of work
  (`oauth.tenant_mismatch`), and reads `session_id` and `user_id` from the
  event, and `client_id` from `oauth.application_signed_out`
  (`oauth.session_event_unreadable`). For `session.revoked` it inserts one
  `LogoutDelivery` per client of the session that has an address and is
  enabled with its application. For `oauth.application_signed_out` it
  inserts one for the client the event names, under the same conditions:
  that client has no grant left in the session, so it is not found through
  `SessionClients`. Each delivery carries the event's `event_id`
  (`LogoutDelivery::make(event_id, client, session, user, now)`). A client
  gets one delivery per event, so a session that ends after an application
  was signed out of it tells that client a second time.
- `sender.rs`: `BackChannelLogoutSender::new(LogoutSenderPorts {
  units_of_work, clients, deliveries, due, issuers, keys, http, random,
  clock }, LogoutDeliverySettings { retry, time_limit, in_flight_per_client
  })`. `lease_due(limit)` looks at four times `limit` due deliveries and,
  for each in its tenant, holds the client, takes the delivery, sets it
  aside at once (with `oauth.backchannel_logout_set_aside`) if the client
  has no address or is disabled, leaves it if the client has
  `in_flight_per_client` leased, and otherwise leases it for the time limit
  and `LEASE_MARGIN`, answering `LogoutLease`s. `send(lease)` signs a
  logout token (the client's ID token algorithm, `ensure_active` when the
  tenant has no key of it, a `jti` of 16 random bytes, `sub` and `sid` as
  the client knows them, through `with_pairwise_subjects`), posts
  `logout_token=` in a form through `HttpClient` with no transaction open,
  then records the answer if the delivery `is_as_leased`, answering a
  `LogoutOutcome`; a signing failure is a failed attempt.

### Front-channel logout (`frontchannel.rs`)

- `FrontChannelLogoutStore`: `insert` (the frames of one sign-out) and
  `find(hash)` (the frames kept under that handle hash in the tenant, live
  or not).
- `FrontChannelLogoutService::new(FrontChannelLogoutPorts { units_of_work,
  sessions, clients, applications, store, digest, random, clock })`, with
  `with_pairwise_subjects`:
  - `frames_for(tenant, issuer, session)`: one frame address
    (`frame_address`, with `iss` and `sid`) for each client of
    `SessionClients::clients_of(session)` that has a front-channel logout
    address and is enabled with its application, read in one unit of work;
    the `sid` is the session as the client knows it (`session_for`). A
    pairwise client is left out when the service has no `PairwiseSubjects`
    (`oauth.pairwise_unavailable`); any other error is returned.
  - `sign_out(tenant, issuer, session)`: `frames_for`, then
    `FrontChannelLogout::keep` and `insert` in a unit of work of its own;
    answers the `SignedOutHandle`, or `None`, keeping nothing, when no
    client is to be told.
  - `sign_out_application(tenant, issuer, session, client)`: the same,
    keeping the one frame of the client the person just signed out of the
    session, in the session's own browser. The client is named, not found
    through `SessionClients`, since its grants in the session are revoked.
    Answers `None`, keeping nothing, when the client has no front-channel
    logout address, or it or its application is disabled.
  - `frames(tenant, presented)`: the frames kept under the hash of the
    handle the browser presented while they live; none for a value without
    the shape of a handle (nothing is computed), an unknown or expired
    handle, or one of another tenant.

## Invariants

- A change that changes nothing stores nothing and announces nothing.
- A logout token is signed for each attempt and kept nowhere; no event
  carries it or the client's address.
- The handle of a sign-out's frames is given to the browser once and kept
  nowhere; only its SHA-256 hash is stored. Front-channel logout records
  no event.
- No event carries a pairwise identifier: events name people by their user
  identifier.
- Not found is `oauth.application_not_found`, `oauth.client_not_found` or
  `oauth.resource_server_not_found`, the same for a row of another tenant.

## Verification

- Run: `cargo test -p hodor-oauth --test service`,
  `cargo test -p hodor-oauth --test authorization`,
  `cargo test -p hodor-oauth --test token`,
  `cargo test -p hodor-oauth --test refresh` and
  `cargo test -p hodor-oauth --test revocation`,
  `cargo test -p hodor-oauth --test consent`,
  `cargo test -p hodor-oauth --test backchannel`,
  `cargo test -p hodor-oauth --test frontchannel`,
  `cargo test -p hodor-oauth --test pairwise`; `cargo test -p hodor-oauth
  --lib openid` for the OpenID Provider's domain and `--lib logout` for
  logout's
