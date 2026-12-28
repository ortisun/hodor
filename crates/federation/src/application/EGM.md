# hodor-federation application

## Overview

The use cases of the federation context. `FederationService` (`service.rs`) manages a tenant's identity providers and the links from external identities to users. `ExternalSignIn` (`sign_in.rs`) signs a person in through a provider. Its `sign_in/link.rs` module lets a person who is signed in link an identity of a provider, or remove one, from the account page. It uses one client per kind of provider: OpenID Connect (`openid.rs`), which also serves Apple, Microsoft and LinkedIn, GitHub (`github.rs`), Facebook (`facebook.rs`), SAML (`saml.rs`), and LDAP directories through the `DirectoryClient` port. The port traits in `ports.rs` are implemented by adapter crates. Every module is `pub(crate)` (`mod.rs`), and the public items are re-exported in `hodor_federation::api` (`crates/federation/src/lib.rs`). The domain types used here are described in [domain](../domain/EGM.md).

## Interface

### Ports (`ports.rs`), implemented outside this crate

All ports are `async_trait` traits that are `Send + Sync`. Each store method takes `uow: &mut dyn UnitOfWork` and works inside the tenant the unit of work is bound to (doc comments).

| Trait | Methods | Implemented by |
| --- | --- | --- |
| `ProviderStore` | `insert`, `update`, `get`, `find_by_alias`, `list` (ordered by alias), `find(query)` (the page a `ListQuery` asks for) | `PgProviderStore` in `crates/adapters-postgres/src/federation.rs`; `InMemoryFederation` in `crates/federation/src/testing.rs` |
| `LinkStore` | `insert -> bool`, `find`, `mark_used -> bool`, `get(id) -> Option<ExternalIdentity>`, `list_for_user` (oldest first), `remove -> Option<UserId>` | `PgLinkStore` in `crates/adapters-postgres/src/federation.rs`; `InMemoryFederation` |
| `PendingAuthorizationStore` | `put`, `take`, `keep_response -> bool`, `remove_expired(now, limit) -> u64` | `PgPendingAuthorizationStore` in `crates/adapters-postgres/src/federation.rs`; `InMemoryFederation` |
| `DirectoryClient` | `verify(query, password) -> DirectoryAnswer` | `LdapDirectoryClient` in `crates/adapters-ldap/src/lib.rs` |
| `LockoutPolicy` | `rules(tenant) -> LockoutRules` | `TenantLockout` in `apps/hodor-server/src/main.rs` |
| `RoutingRuleStore` | `insert`, `update` (version checked), `remove -> bool`, `get`, `list` (by priority, then oldest) | `PgRoutingRuleStore` in `crates/adapters-postgres/src/routing.rs`; `InMemoryRoutingRules` in `crates/federation/src/testing/routing.rs` |
| `VerifiedDomains` | `holds(name) -> bool`: whether the tenant of the unit of work holds the name verified | `PgVerifiedDomains` in `crates/adapters-postgres/src/routing.rs`; `InMemoryVerifiedDomains` |
| `HmacSha256` (not `async`) | `mac(key, message) -> [u8; 32]` | `AwsLcHmacSha256` in `crates/adapters-crypto/src/hmac.rs` |
| `PendingLinkStore` | `put` (replaces the sign-in's previous one), `find` (leaves it in place), `take` (once) | `PgPendingLinkStore` in `crates/adapters-postgres/src/federation.rs`; `InMemoryFederation` |

The value types that go with them:

- `DirectoryQuery` has the fields `address`, `bind_name`, `bind_password: Secret<String>`, `base`, `filter` and `attributes`. The filter arrives with the person's input already escaped.
- `DirectoryEntry` has the fields `name` and `attributes: Vec<(String, Vec<Vec<u8>>)>`. `first(attribute)` returns the first value of an attribute, matching the name case-insensitively.
- `DirectoryAnswer` is either `Verified(DirectoryEntry)` or `Refused(&'static str)`. The documented reasons for a refusal are `not_found`, `ambiguous` and `wrong_password`.

### Provider and link management (`service.rs`)

- `CreateProvider` has the fields `alias`, `kind`, `settings` and `client_secret`.
- `ChangeProvider` has the fields `id` and `settings`.
- `LINKED_AT_SIGN_IN` = `"sign_in"` and `THROUGH_ACCOUNT_PAGE` = `"account_page"` say how a link was made or removed. Events carry them in `through`.
- `FederationService` is set up with these functions:
  - `new(units_of_work, providers, links, secrets, clock)`.
  - `allowing_directory_hosts(hosts)`: the `host:port` values this installation may connect to as directories.
  - `allowing_development_hosts(hosts)`: hosts whose issuer may use plain HTTP.
- Administration methods, each of which opens and commits its own unit of work. `create_provider`, `change_provider`, `change_provider_secret`, `change_provider_secret_with_key` and `set_provider_status` take the time cut to the microsecond (`hodor_kernel::to_the_microsecond`), as PostgreSQL keeps it, so the provider they answer has the times a later read answers:
  - `create_provider`
  - `change_provider`
  - `change_provider_secret`
  - `set_provider_status`
  - `unlink_own(tenant, user_id, link_id, signs_in_otherwise, caller)`: removes one of the person's own links, by its identifier, as the account page asks. `signs_in_otherwise` says whether the person has a password or a passkey. It is the only use case that removes a link (Decision 0127).
- Read methods, each of which opens a unit of work and never commits:
  - `provider(id)`
  - `provider_by_alias(alias)`
  - `providers()`
  - `find_providers(tenant, query)`: the page of providers a `ListQuery` asks for.
  - `links_of(user_id)`
- Methods that run in the caller's unit of work and do not commit:
  - `find_user(uow, provider_id, subject)`
  - `link(uow, provider_id, subject, user_id, caller)`: a link made when a provider created the person, recorded as `LINKED_AT_SIGN_IN` with the proof `PROOF_NEW_PERSON`.
  - `link_through(uow, provider_id, subject, user_id, (through, proof), caller)`: the same, recording `through`, which is `LINKED_AT_SIGN_IN` or `THROUGH_ACCOUNT_PAGE`, and `proof`, one of `PROOF_NEW_PERSON`, `PROOF_PASSWORD`, `PROOF_PASSKEY`, `PROOF_ANOTHER_PROVIDER`, `PROOF_TRUSTED_DOMAIN` and `PROOF_RECENT_SIGN_IN`. Each link gets a new `LinkId`.
  - `links_all_trusted_for(uow, user_id, domain) -> bool`: whether every link the user has is to a provider whose automatic linking domains name `domain`.
  - `mark_used(uow, provider_id, subject)`
- `client_secret(tenant, provider) -> Secret<String>` (asynchronous) opens the sealed client secret. Its doc comment says it is only for code that talks to the provider, and that the secret is never returned through an interface.

### Signing in (`sign_in.rs`)

- `ExternalSignIn` is set up with `new(federation, openid, github, saml, identity, pending, units_of_work, secrets, digest, clock, public_url)`. `with_directories(client, guard: AttemptGuard, policy)` adds directory sign-in. `with_linking(pending_links, verified_domains)` adds linking at a sign-in: without it, a collision keeps no pending link and nothing is linked by itself. Its public methods are:
  - `offered(tenant) -> Vec<OfferedProvider>`: the enabled providers, by alias.
  - `callback_address(tenant_slug, alias)`.
  - `begin(tenant, tenant_slug, transaction_id, alias) -> String`: the address at the provider to send the person to.
  - `saml_metadata(tenant, tenant_slug, alias) -> String`: Hodor's metadata as XML, from `hodor_saml::metadata`.
  - `keep_saml_response(tenant, alias, relay_state, response) -> String`: stores a posted SAML response and returns a receipt for the browser.
- `LINK_MARK` = `"link-"` is what the state of a link begun from the account page starts with. The provider has one callback page, and the mark tells a link from a sign-in there.
- `ExternalIdentityAuthenticator::new(sign_in)` implements `hodor_authentication::api::Authenticator`:
  - `kind()` is `EXTERNAL_STEP` (`"external"`).
  - `traits()` sets `identifies: true`, `factor: Some(Factor::Knowledge)` and `method: Some("external")`.
  - `perform` returns `StepOutcome::Authenticated { user }` or `StepOutcome::Rejected`.
- `OfferedProvider` has the fields `alias`, `display_name` and `kind`.

### Linking at a sign-in (`sign_in/collision.rs`)

- A collision is an identity that is not linked, whose provider vouches for its address, and whose address is a login identifier of a user of the tenant (`account_with`, through `IdentityService::find_by_login_in`). It is looked for before `creates_users`.
- `collide` links the identity by itself, with the proof `trusted_domain`, when all six conditions of `links_automatically` hold: the provider names the address's domain, the tenant holds it verified (`VerifiedDomains`), the address is a verified login identifier of the account, the account may sign in, and `links_all_trusted_for`. Otherwise it keeps a `PendingLink` for the sign-in, for `PENDING_LINK_LIFETIME` (ten minutes), and the step is refused with `email_belongs_to_a_user`.
- `link_waiting(tenant, transaction) -> Option<OfferedProvider>`: the provider whose identity waits, unexpired, for the sign-in.
- `impl SignInCompletion for ExternalSignIn`: when a sign-in completes, takes its pending link and links it only for the same user, unexpired, with `proof_of_account(methods)` (`password`, `passkey`, or `another_provider` for `external`); otherwise records `LinkRefused` with `expired`, `another_person`, `not_proved` or `already_linked`.
- `callback_address(public_url, tenant_slug, alias)` returns `{public_url}/tenants/{tenant_slug}/account/providers/{alias}/callback`.

### Linking from the account page (`sign_in/link.rs`)

These are more public methods of `ExternalSignIn`:

- `links_of(tenant, user) -> Vec<ListedLink>`: the person's links, oldest first, each with its provider named. A link of a provider disabled since is listed too.
- `linkable(tenant) -> Vec<OfferedProvider>`: the providers a person may link. These are the tenant's enabled providers that a person leaves for: OpenID Connect, GitHub and SAML, by alias.
- `begin_link(tenant, tenant_slug, session, user, alias) -> String`: begins linking an identity of the provider `alias` to `user`, the person of `session`. It answers the address at the provider.
- `finish_link(tenant, session, user, alias, answer: LinkAnswer, caller)`: finishes the link with what the provider sent back, in the same session.
- `unlink_own(tenant, user, link, signs_in_otherwise, caller)`: calls `FederationService::unlink_own`.
- `LinkAnswer` has the fields `state`, `code: Option<Secret<String>>` (OpenID Connect and GitHub) and `receipt: Option<Secret<String>>` (SAML).
- `ListedLink` has the fields `link: ExternalIdentity`, `alias` and `display_name`.

### Routing (`routing.rs`)

- `RoutingPorts` bundles `units_of_work`, `rules: Arc<dyn RoutingRuleStore>`, `providers: Arc<dyn ProviderStore>`, `verified: Arc<dyn VerifiedDomains>` and `clock`.
- `RoutingService::new(ports)`, with:
  - `create(tenant, &RoutingRuleInput, caller)`, `replace(tenant, id, &RoutingRuleInput, caller)`, `remove(tenant, id, caller)`, `get(tenant, id)` and `list(tenant)`, each answering `NamedRoutingRule`: the rule with its providers named by alias. Input names providers by alias; a rule stores their identifiers.
  - `route(tenant, RouteQuestion) -> Route`: `RouteQuestion` has `application: Option<Uuid>`, `client_address: Option<IpAddr>` and `given: Given` (`Nothing`, `Address(typed)` or `Domain(given)`); `Route` has `routed`, `providers: Vec<OfferedProvider>`, `own_ways` and `by_address`.
  - `impl SignInRouting`: `own_ways_allowed(tenant, RoutingQuestion)` answers whether the rule that decides, if any, allows Hodor's own ways. A client address that does not parse is taken as unknown.

### Provider clients

- `OpenIdClient` (`openid.rs`):
  - `new(http, verifier, digest, random, clock)` and `allowing_development_hosts(hosts)` set it up.
  - `begin(provider, redirect_uri) -> AuthorizationRequest`.
  - `begin_marked(provider, redirect_uri, mark) -> AuthorizationRequest`: as `begin`, with a state that starts with `mark`.
  - `finish(provider, client_secret, redirect_uri, code, code_verifier, nonce) -> VerifiedIdentity`.
- `GitHubClient` (`github.rs`):
  - `new(http, random)` sets it up.
  - `begin(provider, redirect_uri) -> AuthorizationRequest`.
  - `begin_marked(provider, redirect_uri, mark) -> AuthorizationRequest`: as `begin`, with a state that starts with `mark`.
  - `finish(provider, client_secret, redirect_uri, code) -> VerifiedIdentity`.
- `FacebookClient` (`facebook.rs`):
  - `new(http, random, hmac)` sets it up.
  - `begin_marked(provider, redirect_uri, mark) -> AuthorizationRequest`: the address of Facebook's login dialog, with a state that starts with `mark`, and an empty nonce and code verifier.
  - `finish(provider, client_secret, redirect_uri, code) -> VerifiedIdentity`.
  - `FACEBOOK_GRAPH_VERSION` = `"v27.0"` is the version of the Graph interface every address names.
- `SamlClient` (`saml.rs`):
  - `new(random)` sets it up. Its `receipt`, `begin` and `finish` methods are crate-private. `begin` takes a `mark` that the relay state starts with.
  - The public address helpers are `saml_assertion_consumer_address(public_url, tenant_slug, alias)`, which returns `{public_url}/tenants/{tenant_slug}/interaction/sign-in/providers/{alias}/saml`, and `saml_metadata_address(...)`, which returns that address followed by `/metadata`. The metadata address is also Hodor's entity identifier.
  - `saml_service_provider(...)` returns a `hodor_saml::ServiceProvider` built from those two addresses.
  - `MAX_SAML_POSTED_BYTES` equals `hodor_saml::MAX_POSTED_BYTES`.
- `AuthorizationRequest` (`openid.rs`) has the fields `url`, `state`, `nonce` and `code_verifier: Secret<String>`.
- `VerifiedIdentity` (`openid.rs`) has the fields `subject`, `email`, `email_verified`, `name`, `locale` and `claims: StandardClaims`, the person's standard claims as the provider gave them, not yet checked.
- Crate-private: `standard_claims_of(token)` (`openid.rs`) reads the standard claims of an ID token by their own names.

## Invariants

### Managing providers and links (`service.rs`)

- `create_provider` validates before it opens a unit of work. In order, it calls `Alias::parse`, `ProviderSettings::checked_for(kind, development_hosts)` and `check_directory`, then seals the secret.
- `check_directory` applies to `Ldap` providers only. The `directory_host(issuer)` must be on the `allowing_directory_hosts` list, compared case-insensitively. Otherwise the call fails with `Forbidden` `federation.directory_not_allowed`. The list is empty by default.
- Client secrets are 1 to 4096 bytes (`MAX_SECRET_BYTES`); otherwise the call fails with `federation.client_secret_invalid`. They are sealed for the purpose `federation.client_secret`.
- A SAML provider must be created with an empty secret, and an empty value is sealed in its place. `change_provider_secret` refuses a SAML provider.
- A tenant may have at most `MAX_PROVIDERS` = 20 providers. `create_provider` counts them with `ProviderStore::list` in the same unit of work, and fails with `Conflict` `federation.too_many_providers` when the limit is reached.
- Missing records return `NotFound` errors:
  - A missing provider is `federation.provider_not_found`. `provider_by_alias` returns the same error for an alias that does not parse.
  - A missing link in `mark_used` is `federation.link_not_found`. `unlink_own` answers the same for a link that belongs to someone else, so the two cannot be told apart.
  - A subject that is already linked is `Conflict` `federation.identity_already_linked`, raised by `link` and `link_through`.
- `unlink_own` fails with `Conflict` `federation.last_way_in` when the person would be left with no way to sign in: no password, no passkey and no other link.
- `change_with` stores and commits only when the change produces an event. `change_provider` and `set_provider_status` therefore store nothing and announce nothing when nothing changed.
- Each event is recorded in the same unit of work as the write it describes, through `record` and `UnitOfWork::record_event`. Events and the methods that record them:
  - `ProviderCreated`: `create_provider`.
  - `ProviderChanged`: `change_provider`.
  - `ProviderSecretChanged`: `change_provider_secret`.
  - `ProviderEnabled` and `ProviderDisabled`: `set_provider_status`, `disable_provider(tenant, id, policy, caller)`, which applies the provider's `on_disable` when no policy is given, and `enable_provider`, which first records `ProviderPolicyApplied` with `complete` = `false` when it stopped a run.
  - `ProviderPolicyApplied` with `complete` = `true`, and `IdentityUnlinked` with `through` = `provider_disabled` and `proof` = `administrator`: `apply_policy(tenant, id)` (`service/lifecycle.rs`), the worker's job `provider_policies`, which takes the provider with `take_for_run`, ends the sessions of the next 100 people through `PersonSessions`, under `unlink` removes their links and the groups the provider gave, and moves or finishes the run in one unit of work.
  - `GroupsSynchronized`: `synchronize_groups` at each sign-in through a provider (`through` = `sign_in`), `take_away_given` when a person's last link to a provider goes (`unlink`), and `take_away_unbacked(tenant)`, the worker's job `mapped_groups` (`mapping_changed`). Groups are given and taken through the identity context's `GroupService`, wired with `with_mapped_groups(memberships, groups)`; each provider takes away only what its records say it gave, and a membership another provider's record holds stays.
  - `ProfileSynchronized`: `ExternalSignIn::keep_up_to_date`, at each sign-in of a linked person, when a field the precedence names changed.
  - `IdentityLinked`: `link`, with `through` = `sign_in` and `proof` = `new_person`, and `link_through`, with the `through` and the `proof` it is given.
  - `IdentityUnlinked`: `unlink_own`, with `through` = `account_page` and `proof` = `recent_sign_in`.
  - `SignInRefused`: `ExternalSignIn::record_refusal`.
  - `LinkRefused` (`federation.link_refused`): `ExternalSignIn::record_link_refusal`, in a unit of work of its own.
  - `mark_used` records no event.

### Routing rules (`routing.rs`)

- Create, replace and remove each record their event in the unit of work of the write: `RoutingRuleCreated`, `RoutingRuleChanged` and `RoutingRuleRemoved`.
- Input is checked before anything is read (`RoutingRuleInput::check`); an alias the tenant does not have is `federation.routing_rule_invalid` naming it (`unknown_provider`). A fifty-first rule is `federation.too_many_routing_rules`.
- Without a rule that decides, the route is every enabled provider, ordered by alias, with Hodor's own ways and `routed` false. With one, it is the rule's providers that are enabled, in the rule's order, and the rule's `own_ways`.
- The tenant's verified domains are read only when a rule tried for the sign-in names the domain given, through `VerifiedDomains` under the tenant of the unit of work.
- Nothing in a route depends on whether an account has the address.

### Port contracts (`ports.rs` doc comments)

Adapters must keep these rules:

- `ProviderStore`:
  - `insert` returns `federation.alias_taken` for an alias the tenant already uses.
  - `update` succeeds only if the stored version is the version that was read. It then increments the version by one. Otherwise it returns `federation.provider_modified_concurrently`.
- `LinkStore`:
  - `insert` returns `false` and stores nothing when the subject is already linked.
  - `find` looks a link up by the provider and the subject only.
  - `get` reads a link by its identifier, in the tenant of the unit of work only.
- `PendingAuthorizationStore`:
  - `put` replaces any previous pending authorization of the sign-in, or of the session for a link. It keeps `link_user_id` as it is given.
  - `take` is atomic: when several callers take at the same moment, only one gets it.
  - `keep_response` keeps a response only for an unexpired pending authorization that has no response yet, so the first response wins.
  - `remove_expired` removes up to `limit` of the tenant's pending authorizations that had expired at `now`, and returns how many; nobody can finish one of them any more.
- `RoutingRuleStore`:
  - `update` succeeds only if the stored version is the version that was read, then increments it; otherwise, another tenant's rule included, `federation.routing_rule_modified_concurrently`.
  - `list` answers the tenant's rules by priority, then oldest first, then by identifier.
- `PendingLinkStore`:
  - `put` replaces the sign-in's previous pending link, and refuses a provider the tenant does not have with `federation.provider_not_found`.
  - `take` is atomic: of several callers at the same moment, one gets it.
- `VerifiedDomains::holds` answers `true` only for a name the tenant of the unit of work holds, `verified` or `failing`; another tenant's name is answered as one nobody holds.
- `DirectoryClient::verify` must refuse an empty password, and returns `federation.provider_unavailable` when the directory cannot be reached or refuses Hodor's bind.

### Signing in (`sign_in.rs`)

- A disabled provider is treated as one that does not exist (`ExternalSignIn::enabled`).
- `begin` refuses an `Ldap` provider with `federation.provider_not_found`, because nobody is sent to a directory.
- `begin` stores a `PendingAuthorization` with:
  - the SHA-256 hash of the state, not the state itself;
  - the code verifier, sealed for the purpose `federation.code_verifier`;
  - an expiry of `PENDING_LIFETIME` = 10 minutes.
- `finish` takes the pending authorization before it checks anything, so a sign-in cannot be finished twice. A pending authorization of a link is never finished as a sign-in: it is refused with `a_link`. Otherwise `finish` checks, in order:
  - the expiry;
  - that `provider` and `state` fields are present;
  - that the hash of the state matches;
  - that the provider is enabled and is the one the pending authorization names.
- A SAML sign-in finishes only with a stored response, and only when the browser presents a `receipt` whose SHA-256 hash matches the stored receipt hash (`finish_with_saml`).
- `keep_saml_response` returns a receipt in every case, so the caller always answers the same way. It stores the response only if all of these hold:
  - the provider is an enabled SAML provider;
  - the response is non-empty base64, at most `hodor_saml::MAX_POSTED_BYTES`;
  - the relay state is non-empty.
- Directory sign-in (`finish_with_directory`) happens when the submitted input has a `password` field (`ExternalIdentityAuthenticator::perform`). The rules, in order:
  - The identifier is trimmed and must be 1 to 255 characters with no control characters.
  - The attempt is counted with `AttemptGuard::admit` before the directory is asked. The lockout key is the SHA-256 hash of `directory:<provider id>:<lowercased identifier>`.
  - An empty password is refused before the directory is asked.
  - The identifier is escaped for the filter (RFC 4515 escaping in `escaped_for_filter`) and placed at `{identifier}`.
  - A subject value that is not text is written in hexadecimal.
  - The directory is asked for the subject, email and name attributes and every claim attribute, each once. The standard claims are read through `claims_from` from each attribute's first value of at most `LONGEST_CLAIM_VALUE` characters; a telephone number from a directory is never verified.
  - `AttemptGuard::succeeded` is called only when the sign-in succeeds.
- `resolve` finds the user by provider and subject only. An external identity is never let into an existing account because of an email address (module doc comment):
  - If the identity is linked, the user must be able to sign in (`may_sign_in`), and the link is marked as used.
  - If it is not linked, a user is created only when `creates_users` is set, and only with an email address the provider vouched for (`email_verified`) or one the administrator trusts (`trusts_email`).
  - If the email address belongs to an existing user, whether or not the provider creates users, it is a collision: linked by itself under the provider's automatic linking domains, or refused with `email_belongs_to_a_user` with a pending link kept for the person to prove the account in the same sign-in (Decision 0127). The account is never entered on the address alone.
  - The new user and the link are committed in one unit of work.
  - The new user is given the provider's standard claims in that same unit of work, through `IdentityService::create_with_claims_in`, after `StandardClaims::lenient(now)` has left out each claim that breaks its rule and kept the rest, since the person cannot correct them before they are in. A later sign-in changes no claim.
- Refusals are recorded as `SignInRefused` and never shown to the person. The authenticator returns only `Rejected`. The reason names are:
  - `no_pending_authorization`, `a_link`, `authorization_expired`, `answer_incomplete`, `state_mismatch`, `another_provider`, `provider_not_offered` and `another_kind`;
  - `answer_refused`, with the provider client's error detail;
  - `no_response` and `receipt_mismatch`;
  - `identifier_not_usable` and `empty_password`, plus the directory's own reasons;
  - `no_subject`, `user_may_not_sign_in`, `not_linked`, `no_vouched_email`, `email_belongs_to_a_user`, `profile_not_usable` and `linked_meanwhile`;
  - for SAML, the `hodor_saml::Reason` names, `certificate_unusable` and `subject`.

### Linking from the account page (`sign_in/link.rs`)

- The pending authorization of a link is kept under the session's identifier, in the place of a sign-in's transaction. Its `link_user_id` names the person it is for. A sign-in's has `None`.
- `begin_link` uses the same steps as `begin`, with a state that starts with `LINK_MARK`. Begun again in the same session, it replaces the pending authorization from before.
- `begin_link` refuses a provider the tenant does not have enabled, and an `Ldap` provider, with `federation.provider_not_found`.
- `finish_link` takes the pending authorization before it checks anything. It then checks, in order:
  - that there was one (`no_pending_authorization`);
  - that it is for the same person (`another_person`);
  - that the state starts with `link-` (`state_mismatch`);
  - the provider's answer, with the same checks as a sign-in, and the same reasons.
- The identity is found by its provider and subject only. If it belongs to anyone, this person included, the reason is `already_linked`. Otherwise it is linked to the person with `link_through` and `THROUGH_ACCOUNT_PAGE`, and the unit of work commits.
- The person is told little. `already_linked` answers `Conflict` `federation.identity_already_linked`. Every other refusal answers `Invalid` `federation.link_refused`, alike. The reason, and the detail of a failed check, go only into the `LinkRefused` event.
- No user is created and no claim is changed by a link.

### Provider clients

- `OpenIdClient`, discovery and keys:
  - Discovery reads `{issuer}/.well-known/openid-configuration`, which must name exactly the configured issuer.
  - Endpoints must be `https://` (or plain HTTP at a development host) and at most 2048 bytes long.
  - The client secret goes in the HTTP Basic header by default. It goes in the request body only when the provider supports `client_secret_post` and not `client_secret_basic`.
  - The description and keys are kept for `KEPT_FOR_SECONDS` = 3600.
  - A token that names an unknown key causes the keys to be fetched again, at most once every `REFETCH_AFTER_SECONDS` = 60 per provider.
- `OpenIdClient`, `begin` and the token exchange:
  - `begin` makes a random hexadecimal state and nonce, and a proof key for code exchange (PKCE) with `code_challenge_method=S256`.
  - `finish` sends the `code_verifier` with the code.
  - For a provider of the kind `linkedin`, `begin` makes no PKCE, and `finish` sends no `code_verifier` and puts the client secret in the request body, whatever the description says. The nonce is still sent: a token without one is accepted, and a token with another one is refused.
- `OpenIdClient`, the checks on the ID token, in order (`OpenIdClient::check`):
  - The token is at most `MAX_TOKEN_BYTES` = 16 KiB and has three parts.
  - The algorithm is accepted by `SignatureAlgorithm::from_name`.
  - Exactly one published key fits the key id and the algorithm.
  - The signature verifies over the first two parts as they arrived. No claim is read before it does.
  - `iss` equals the configured issuer.
  - `aud` contains the client id. When there are several audiences, `azp` is required, and when present it must equal the client id.
  - `exp` and `iat` are required, and `exp`, `iat` and `nbf` are checked with `CLOCK_SKEW_SECONDS` = 60.
  - `nonce` is non-empty and equals the stored one.
  - `sub` passes `Subject::parse`.
  - `email_verified` counts only when it is the JSON value `true`.
- `OpenIdClient`, the standard claims (`standard_claims_of`): each is read from the ID token by its own name, the parts of the address from the object `address`. A claim that is not text, or longer than `LONGEST_CLAIM_VALUE` characters, is left out. `phone_number_verified` is true only when it is the JSON value `true`.
- `GitHubClient`:
  - The subject is GitHub's numeric user `id`, never the login (`finish`).
  - The email is the first address that is both primary and verified. If there is none, the email is `None`.
  - `email_verified` is `email.is_some()`.
  - The interface is `https://api.github.com` for an issuer equal to `https://github.com`. For any other issuer it is `{issuer}/api/v3` (`interface_of`).
  - The access token is used once and never stored.
  - `avatar_url` becomes the claim `picture` and `blog` the claim `website`, each when it is text of at most `LONGEST_CLAIM_VALUE` characters. GitHub gives no other claim, and no telephone number.
- `FacebookClient`:
  - The code is exchanged by a form posted to `{graph}/{FACEBOOK_GRAPH_VERSION}/oauth/access_token`, so the client secret is never in an address.
  - The person is asked of `{graph}/{FACEBOOK_GRAPH_VERSION}/me` with the fields `id`, `name`, `email` and those the custom attributes name, the access token in the `Authorization` header and `appsecret_proof`, the hexadecimal HMAC-SHA256 of the token keyed with the client secret.
  - The Graph interface is `https://graph.facebook.com` for the issuer `https://www.facebook.com`, and the issuer itself for any other (`graph_of`).
  - The subject is `id`, digits only and at most 64 (`is_scoped_identifier`). `email_verified` is always `false`.
  - The access token is used once and never stored. An error is reduced to its `type` or `code` (`error_word`).
- `SamlClient::finish`:
  - It reads the certificate again; if it can no longer be used, the reason is `certificate_unusable`.
  - It calls `hodor_saml::check_response`, with the stored nonce as the request id.
  - The email and name come from the configured attributes. `email_verified` is always `false`.
  - The standard claims come from the provider's claim attributes through `claims_from`, each from the attribute's first value of at most `LONGEST_CLAIM_VALUE` characters. They are kept in `SamlAnswer::Verified` by the claim's name, and read back by `ClaimField::parse` when the sign-in finishes.

### Errors

- Provider failures map to `Unavailable` `federation.provider_unavailable`. Answers that fail a check map to `Unauthenticated` `federation.identity_not_verified` (`openid.rs` and `github.rs`: `unavailable`, `not_verified`).

## Side Effects

- Network: `OpenIdClient`, `GitHubClient` and `FacebookClient` send HTTP requests only through the `hodor_kernel::HttpClient` port. `DirectoryClient::verify` reaches LDAP through its adapter. `SamlClient` makes no network calls.
- Storage: writes go through `ProviderStore`, `LinkStore`, `PendingAuthorizationStore` and `RoutingRuleStore`, inside `hodor_kernel::UnitOfWork`s begun from `UnitOfWorkFactory`. The new user created on first sign-in, with their standard claims, is written through `hodor_identity::api::IdentityService::create_with_claims_in`, in the same unit of work as the link.
- Events: `FederationEvent`s are recorded on the unit of work with `record_event`. They become durable when the unit of work commits. A refused link is recorded in a unit of work of its own, so the refusal is kept even though nothing else is written.
- Secrets: the `hodor_kernel::SecretBox` port seals and opens client secrets (purpose `federation.client_secret`) and code verifiers (purpose `federation.code_verifier`).
- In-memory cache: `OpenIdClient` keeps each issuer's description and keys in an `Arc<Mutex<HashMap<String, Kept>>>`. Each server instance has its own cache.
- Clock, randomness and hashing go through the `Clock`, `RandomSource` and `Digest` ports.
- Lockout: directory attempts are counted through `hodor_authentication::api::AttemptGuard` (`admit`, `succeeded`), using the rules from `LockoutPolicy`.

## Verification

- Run: `cargo test -p hodor-federation`
