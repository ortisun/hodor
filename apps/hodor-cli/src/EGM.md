# hodor-cli source

## Overview

The operations tool of a Hodor installation: `main.rs`, and
`applications.rs` for the application, client and resource server commands, and
`decisions.rs` for `hodor-cli authorization decision-log show|set` and
`hodor-cli authorization decisions`, and `roles.rs` for
`hodor-cli authorization permission declare|remove|list`, `role define|remove|list`,
`assign`, `revoke`, `access-entry grant|list|remove`, `bind`, `unbind` and
`bindings` (a resource server named by
its audience; `bind` knows the engine names `native` and `open_policy_agent`
through a registry of names only, since the tool never evaluates), and
`webhooks.rs` for `hodor-cli webhook`, `client_certificate_authorities.rs` for
`hodor-cli client-certificate-authority`, `assertion_issuers.rs` for
`hodor-cli assertion-issuer`, `branding.rs` for `hodor-cli tenant
branding` and `tenant logo`, `trust_domains.rs` for
`hodor-cli trust-domain`, `routing.rs` for `hodor-cli routing
list|add|change|remove`, `mesh.rs` for `hodor-cli mesh linkerd-policy`, and
`users.rs` for `hodor-cli user list`, `user claims` and `user attributes`,
`held_keys.rs` for the port `HeldKeys` that holds Apple's private key,
`attributes.rs` for `hodor-cli attribute define|list|remove`,
`details_types.rs` for the `hodor-cli resource-server` commands of the types
of authorization details, and `lists.rs` for
the options every list command of the administration interface's lists
takes. It parses
the command line with clap (`Cli`, `Command`), connects to PostgreSQL and calls
the services of the domain crates directly. It applies migrations, manages
tenants, makes the first administrator of a tenant, verifies the audit chain,
manages identity providers, looks at, rotates and revokes a tenant's keys,
registers Open Policy Agent instances and publishes their signed bundles,
generates secret keys and probes a health endpoint.
manages identity providers and applications, generates secret keys and probes
a health endpoint.
The tool acts as the system: every mutating call passes `caller()`, which
returns `Caller { actor: Actor::System, correlation_id: CorrelationId::generate() }`.

## Interface

Commands, as typed, from the clap enums in `main.rs`:

| Command | Flags and environment variables | What it calls |
| --- | --- | --- |
| `hodor-cli migrate` | `--database-url` / `HODOR_DATABASE_OWNER_URL` (required) | `hodor_adapters_postgres::PgPool::connect`, then `hodor_adapters_postgres::migrate` (`Command::Migrate`) |
| `hodor-cli tenant create` | `--slug`, `--name`, `--open-registration` | `TenantService::create` with `CreateTenant { system: false, .. }` (`TenantCommand::Create`) |
| `hodor-cli tenant create-system` | none | `TenantService::find_by_slug("system")`; when absent, `TenantService::create` with `system: true` (`TenantCommand::CreateSystem`) |
| `hodor-cli tenant list` | none | `TenantService::list` (`TenantCommand::List`) |
| `hodor-cli tenant suspend` | `--slug`, `--reason` | `TenantService::suspend` (`TenantCommand::Suspend`) |
| `hodor-cli tenant reactivate` | `--slug` | `TenantService::reactivate` (`TenantCommand::Reactivate`) |
| `hodor-cli tenant delete` | `--slug`, `--grace-days` | `TenantService::schedule_deletion` (`TenantCommand::Delete`) |
| `hodor-cli tenant cancel-deletion` | `--slug` | `TenantService::cancel_deletion` (`TenantCommand::CancelDeletion`) |
| `hodor-cli tenant purge-report` | `--slug` | `TenantPurgeService::report` and `PurgeReport::verify` (`TenantCommand::PurgeReport`) |
| `hodor-cli tenant support-grants` | `--slug` | `SupportGrantService::list`; one line `<id> <state> <requester or -> <scope, comma-separated> expires <time or ->` per grant, newest first (`TenantCommand::SupportGrants`, `support_grant_line`) |
| `hodor-cli tenant end-support-grant` | `--slug`, `--grant` | `SupportGrantService::end` as the system; prints `<id> ended` (`TenantCommand::EndSupportGrant`) |
| `hodor-cli tenant branding` | `--slug`, `--name`, `--default-language`, `--sign-in-message <language>=<text>` (repeated; replaces every message), `--no-sign-in-message`, `--theme <file>` (JSON of the theme of `PUT /branding`), `--no-theme` | `BrandingService::read`, then, with any option, `BrandingService::replace` as the system with what is given and what was; prints `<slug> branding name <name> default-language <language> sign-in-messages <languages or none> theme <custom or none> logo <sha256 or none>` (`branding.rs`, Decision 0129) |
| `hodor-cli tenant logo` | `--slug`, `--organization <id>`, `--png <file>` or `--remove` | `BrandingService::set_logo` or `remove_logo` as the system, for the tenant or the organization; a file over `LARGEST_LOGO_BYTES` is `tenant.logo_too_large` before it is read; prints `<slug> logo <sha256> <width>x<height>` or `<slug> logo removed` |
| `hodor-cli tenant domains` | `--slug` | `DomainService::list`; one line `<id> <name> <status> <outcome or -> <next check or ->` per domain, ordered by name (`TenantCommand::Domains`, `domains::line`) |
| `hodor-cli tenant claim-domain` | `--slug`, `--domain` | `DomainService::claim` as the system; prints `<id> <name> unverified`, then `_hodor-challenge.<name> TXT hodor-domain-verification=<token>` (`domains::claimed`) |
| `hodor-cli tenant verify-domain` | `--slug`, `--domain`, `--dns-resolvers` (`HODOR_DNS_RESOLVERS`, empty: the host's own) | `DomainService::verify` as the system, through `hodor_adapters_dns::DnsResolver`; prints `<name> <status> <outcome>` and exits with a non-zero status unless the record was found (`domains::checked`, `domains::NOT_VERIFIED`). The other domain commands look nothing up (`domains::NoLookups`) |
| `hodor-cli tenant release-domain` | `--slug`, `--domain` | `DomainService::release` as the system; prints `<name> released` |
| `hodor-cli tenant second-factor` | `--slug`, `--policy` (`required`, `not-required`) | `TenantService::change_settings` with `authentication.second_factor` (`TenantCommand::SecondFactor`) |
| `hodor-cli tenant password-policy` | `--slug`, `--min-length`, `--max-length`, `--history-depth`, each optional | `TenantService::change_settings` with `password.min_length`, `password.max_length` and `password.history_depth`, only what was given; prints `<slug> password-policy min-length <n> max-length <n> history-depth <n>` (`TenantCommand::PasswordPolicy`) |
| `hodor-cli tenant session-policy` | `--slug`, `--idle-seconds`, `--absolute-seconds`, each optional | `TenantService::change_settings` with `session.idle_timeout_seconds` and `session.absolute_timeout_seconds`, only what was given; prints `<slug> session-policy idle-seconds <n> absolute-seconds <n>` (`TenantCommand::SessionPolicy`) |
| `hodor-cli tenant registration` | `--slug`, `--policy` (`open`, `closed`), optional; without it, only prints | `TenantService::change_settings` with `registration`; prints `<slug> registration <open\|closed>` (`TenantCommand::Registration`) |
| `hodor-cli tenant breached-passwords` | `--slug`, `--reject` (`on`, `off`) and `--when-unreachable` (`allow`, `refuse`), each optional; neither to only print | `TenantService::change_settings` with `password.reject_breached` and `password.breached_unreachable`, only what was given; prints `<slug> breached-passwords reject <on\|off> when-unreachable <allow\|refuse>` |
| `hodor-cli tenant email-sign-in` | `--slug`, `--code` and `--link` (`on`, `off`), each optional; neither to only print | `TenantService::change_settings` with `authentication.email_sign_in`, only what was given; prints `<slug> email-sign-in code <on\|off> link <on\|off>` (`TenantCommand::EmailSignIn`) |
| `hodor-cli tenant text-messages` | `--slug`, `--phone-numbers`, `--sign-in` and `--second-factor` (`on`, `off`), `--country <code>` (repeatable, in place of those listed) or `--no-countries`, each optional; none to only print | `TenantService::change_settings` with `authentication.text_messages`, only what was given; prints `<slug> text-messages phone-numbers <on\|off> sign-in <on\|off> second-factor <on\|off> countries <codes joined by commas\|none>` (`TenantCommand::TextMessages`) |
| `hodor-cli tenant pushed-requests` | `--slug`, `--seconds` (10 to 600) and `--required` (`on`, `off`), each optional; neither to only print | `TenantService::change_settings` with `pushed_requests`, only what was given; prints `<slug> pushed-requests seconds <seconds> required <on\|off>` (`TenantCommand::PushedRequests`) |
| `hodor-cli tenant backchannel-authentication` | `--slug`, `--enabled` (`on`, `off`), `--seconds` (10 to 600), `--interval` (5 to 60), each optional | `TenantService::change_settings` with `backchannel_authentication` when one is given; prints `<slug> backchannel-authentication enabled <on\|off> seconds <seconds> interval <seconds>` (`TenantCommand::BackchannelAuthentication`) |
| `hodor-cli tenant dpop` | `--slug`, `--nonces` (`on`, `off`) | `TenantService::change_settings` with `dpop.nonces_required`; prints `<slug> dpop nonces <on\|off>` (`TenantCommand::Dpop`) |
| `hodor-cli tenant session-management` | `--slug`, `--enabled` (`on`, `off`) | `TenantService::change_settings` with `session_management.enabled`; prints `<slug> session-management enabled <on\|off>` (`TenantCommand::SessionManagement`) |
| `hodor-cli tenant scim-deprovisioning` | `--slug`, `--policy` (`deactivate`, `delete`) | `TenantService::change_settings` with `provisioning.deprovisioning`; prints `<slug> scim-deprovisioning <policy>` (`TenantCommand::ScimDeprovisioning`) |
| `hodor-cli tenant retention` | `--slug`, `--audit-records <days\|forever>`, `--sessions <days\|installation>`, `--account-deletion-grace <0 to 30>`; none to only print | `TenantService::change_settings` with `retention`; prints `<slug> retention audit-records <days\|forever> sessions <days\|installation> account-deletion-grace <days>` (`TenantCommand::Retention`, `days_or`) |
| `hodor-cli tenant assurance-levels` | `--slug`, `--level <acr>=<requirement>` repeated; none to only print | `AssuranceLevels::new` then `TenantService::change_settings` with `authentication.assurance_levels`; prints `<slug> <acr> <requirement>` per level, weakest first (`TenantCommand::AssuranceLevels`) |
| `hodor-cli admin bootstrap` | `--tenant`, `--email`, `--token-minutes` (default 60) | `bootstrap_administrator` (`AdminCommand::Bootstrap`) |
| `hodor-cli audit verify` | `--tenant <slug>` or `--file <export>`, and `--anchors <file>` | `verify_audit`, which calls `AuditService::verify_against` with the kept hashes of the tenant, or `verify_audit_file`, which calls `hodor_audit::api::verify_export` and needs no database; prints `intact: <n> records`, with `, <first> to <last>` for a cut chain or an export and `; <k> hashes kept outside agree` with `--anchors` (`verdict`, `AuditCommand::Verify`) |
| `hodor-cli audit export` | `--tenant`, `--from`, `--to` | `export_audit`, which calls `AuditService::export` as the system, recording `audit.exported`, and writes `AuditExport::to_ndjson` to standard output (`AuditCommand::Export`) |
| `hodor-cli provider add` | `--tenant`, `--alias`, `--name`, `--kind` (`openid-connect`, `github`, `ldap`, `saml`, `apple`, `microsoft`, `facebook`, `linkedin`; default `openid-connect`), `--issuer`, `--client-id`, `--scope` (repeatable), `--no-create-users`, `--base`, `--filter`, `--subject-attribute` (default `entryUUID`), `--email-attribute`, `--name-attribute`, `--sign-on-address`, `--certificate`, `--trust-email`, `--automatic-linking-domain` (repeatable; the provider's `automatic_linking_domains`, `federation.automatic_linking_invalid` for a name twice or not a domain, `federation.facebook_invalid` and `federation.linkedin_invalid` for any with those kinds), `--claim-attribute <claim>=<attribute>` (repeatable, such as `given_name=givenName` or `address.locality=l`; the `claim_attributes` of the directory or SAML settings), `--custom-attribute <name>=<claim>` (repeatable, any kind; the provider's `custom_attributes`, `federation.custom_attributes_invalid` without `=`), `--team-id` and `--key-id` (Apple's settings), `--allowed-tenant` (repeatable) or `--any-tenant` (Microsoft's settings), `--on-disable` (`keep`, `end_sessions` or `unlink`; `federation.disable_policy_invalid` otherwise), `--precedence <field>=<provider|person|once>` (repeatable; `federation.precedence_invalid`), `--group-mapping <claim> <value> <group>` (repeatable, three arguments, the group by its identifier or its name; `federation.group_mappings_invalid` with the mapping's place from 1); client secret from `HODOR_PROVIDER_CLIENT_SECRET`, Apple's private key in PEM for `apple` | `FederationService::create_provider` with `HeldKeys` filled by `held_keys.rs:CliHeldKeys` over the keys context's `ImportedKeys` on the installation's key providers (`ProviderCommand::Add`, `run_provider`); prints the provider's line and the address to register at the provider, Apple's form post address for `apple` |
| `hodor-cli provider change` | `--tenant`, `--alias`; `--automatic-linking-domain` (repeatable) or `--no-automatic-linking-domains`, `--on-disable`, `--precedence` (repeatable) or `--no-precedence`, `--group-mapping` (repeatable) or `--no-group-mappings`: each option given replaces its list or value whole | `FederationService::provider_by_alias`, then `FederationService::change_provider` with the provider's settings so changed (`ProviderCommand::Change`); prints the provider's line and its lifecycle lines |
| `hodor-cli provider list` | `--tenant`, the list options of `lists.rs` | `FederationService::find_providers`, every page (`ProviderCommand::List`); after each provider's line, its lifecycle lines (`lifecycle_lines`): `  on-disable <policy>`, `  precedence <field>=<kind> ...` or `-`, `  group-mappings <count>`, and `  policy-run <policy> <people> since <moment>` while a run is under way |
| `hodor-cli provider disable` / `enable` | `--tenant`, `--alias`; `disable` also `--policy` (`keep`, `end_sessions` or `unlink`; the provider's own disable policy unless given) | `FederationService::provider_by_alias`, then `FederationService::disable_provider` with the policy, printing the lifecycle lines too, or `FederationService::set_provider_status` with `ProviderStatus::Enabled` |
| `hodor-cli routing list` | `--tenant` | `RoutingService::list` (`hodor_federation`, Decision 0125), by priority, then oldest first; for each rule the line `<id> <priority> <name>`, then `application <id or ->`, `domains`, `networks` and `providers` (by alias), each comma separated or `-`, and `own-ways on|off` (`routing.rs:line`) |
| `hodor-cli routing add` / `change` | `--tenant`, `change` also `--rule <id>`; `--name`, `--priority` (1 to 1000, 100 unless given), `--application <id>`, `--domain`, `--network` (CIDR) and `--provider <alias>` (each repeatable, providers in order), `--own-ways on|off` (off unless given) | `RoutingService::create` or `RoutingService::replace` as the system; `change` replaces the whole rule, so what is not given is empty, off or 100; prints the rule as `list` does. A value the administration interface refuses is refused here with the same code (`RoutingCommand`, `RuleArguments`) |
| `hodor-cli routing remove` | `--tenant`, `--rule <id>` | `RoutingService::remove` as the system; prints `<id> removed` |
| `hodor-cli flow show` / `built-in` / `versions` / `get` | `--tenant`, `get` also `--version`; every `flow` command takes `--database-url` (`HODOR_DATABASE_URL`), `--public-url` (`HODOR_PUBLIC_URL`, required when run) and `--secret-keys` (`HODOR_SECRET_KEYS`; with them, authenticator applications and identity providers are in the flow as the server has them) | `FlowService::read`, `built_in`, `versions`, `version` and `report`, the service built as the server builds it (`flows.rs:engine_and_flow`, `service`); `show` prints `in force <built-in or number>`, a line `report-only <number> until <time>` while one runs and the latest publication; `built-in` prints the document; `versions` one line per version, newest first, `<number> <draft\|final> <digest> drafted by <user or -> changed <time>`, then `in force` or `in report-only` when it is; `get` the document, then the report (`flows.rs:report_lines`) |
| `hodor-cli flow draft` / `change` / `remove` | `--tenant`; `draft` `--file <document>` or `--from <number or built-in>`; `change` `--version` and `--file`; `remove` `--version` | `FlowService::draft`, `change` and `remove` as the system; a draft is kept with its errors and printed as its report; prints `removed <number>` |
| `hodor-cli flow simulate` | `--tenant`, `--version`, `--cases <file>` (`{ "cases": [ ... ] }`, as `POST /flow/versions/{number}/simulations` takes it) | `FlowService::simulate`, which keeps and sends nothing; one line per case, `<index> <differs\|same> this version: <steps> → <outcome> in force: <steps> → <outcome>` |
| `hodor-cli flow publish` / `rollback` | `--tenant`; `publish` `--version`; `rollback` `--version <number or built-in>`, optional, the version in force before unless given | `FlowService::publish`, with the version's own digest, and `FlowService::rollback`, as the system: a version with errors is refused with `authentication.flow_invalid`, one under which no administrator could sign in with `authentication.flow_would_lock_out`; prints `in force <version> previous <version> <time>` (`flows.rs:published_line`) |
| `hodor-cli flow report-only start` / `stop` / `results` | `--tenant`; `start` `--version`, `--days` (1 to 30, 7 unless given); `results` `--comparison`, `--application`, `--limit` (1 to 200, 50 unless given) | `FlowService::start_report_only`, which makes the version final, `stop_report_only` and `results`; `start` prints as `show`, `stop` prints `report-only ended`, `results` a line `version <number> beside version <number>` with the count of each comparison, then one line per record, newest first |
| `hodor-cli user list` | `--tenant`, the list options of `lists.rs` | `IdentityService::find`, every page, users of every kind; one line `<id> <kind> <status> <email or -> <display name>` each, the email address the first one the user has, normalized (`users.rs:listed`) |
| `hodor-cli group list` / `organization list` | `--tenant`, the list options of `lists.rs` | `GroupService::find` and `OrganizationService::find`, every page; one line `<id> <name>` each (`memberships.rs`) |
| The list options (`lists.rs`) | `--filter <field>=<value>`, repeatable; `--search <text>`; `--sort <field>` or `--sort=-<field>` | `ListOptions::query(shape)` writes them as the parameters of the administration interface, with `limit` 200, and reads them with `ListQuery::read`, so a list refuses here what the interface refuses, with `request.query_invalid`; a filter without `=` is refused the same way. `every(query, read)` reads page after page with `ListQuery::continued` |
| `hodor-cli user attributes` | `--tenant`, `--user` (as for `user claims`), `--set <name>=<value>` and `--unset <name>`, each repeatable | Without any, only prints. Otherwise `AttributeChange::Operator` with each change in the order given, each value text read by the attribute's type, through `AttributeService::change`. Prints `<name> <value>` per value the person has, in the order of the names, a text as it is (`users.rs:run`, `UserCommand::Attributes`; `attributes.rs:printed`, `operator_change`) |
| `hodor-cli attribute define` | `--tenant`, `--name`, `--type text\|integer\|boolean\|date`, `--display-name`, `--max-length`, `--allowed-value` (repeatable), `--minimum`, `--maximum`, `--required`, `--editable-by person\|administrators`, `--scim-attribute` | `DefineArgs::settings` refuses a bound the type does not take with `identity.attribute_definition_invalid`, then `AttributeService::define`; prints `defined <name> <type>` (`attributes.rs:run`) |
| `hodor-cli attribute list` | `--tenant` and the list options | `AttributeService::find` with the shape `CUSTOM_ATTRIBUTES`; one line `<name> <type> <required or optional> <editable by> <display name>` each |
| `hodor-cli attribute remove` | `--tenant`, `--name` | `AttributeService::remove`; prints `removed <name> <how many people held a value>` |
| `hodor-cli user break-glass` | `--tenant`, `--user` (as for `user claims`), `--reason`, or `--remove` | `BreakGlassService::mark`, printing `break-glass <id> marked <time>`, or `unmark`, printing `break-glass <id> removed` (`users.rs:run`, `UserCommand::BreakGlass`) |
| `hodor-cli user break-glass-accounts` | `--tenant` | `BreakGlassService::list`; one line `<id> <email or -> uses <n> marked <time>` per mark, with `last-used <time>` after a use (`UserCommand::BreakGlassAccounts`) |
| `hodor-cli user claims` | `--tenant`, `--user` (its identifier, or a username or email address it has; `identity.user_not_found` otherwise), and each optional: `--given-name`, `--family-name`, `--middle-name`, `--nickname`, `--profile`, `--picture`, `--website`, `--gender`, `--birthdate`, `--zoneinfo`, `--phone-number`, `--phone-number-verified true\|false`, `--formatted-address`, `--street-address`, `--locality`, `--region`, `--postal-code`, `--country` | Without any of them, only prints. Otherwise the person's claims with each given one set through `StandardClaims::set` (an empty value removes it, the others kept), `phone_number_verified` false for a new number unless given, then `IdentityService::change_claims`. Prints `<claim> <value>` per claim the person has, in the order of `ClaimField::ALL`, the parts of the address as `address.<part>` and a line break as `\n`, then `phone_number_verified <true\|false>` when there is a number (`users.rs:run`, `UserCommand::Claims`) |
| `hodor-cli application add` | `--tenant`, `--name`, `--first-party` (third party unless given) | `ApplicationService::create_application`; prints `application <id> <name>` (`applications.rs:run_application`) |
| `hodor-cli application list` | `--tenant`, the list options of `lists.rs` | `ApplicationService::find_applications`, every page; one line `<id> <status> first-party|third-party <name>` each |
| `hodor-cli application disable` / `enable` | `--tenant`, `--id` | `ApplicationService::set_application_status`; prints `application <id> <status>` |
| `hodor-cli client add` | `--tenant`, `--application`, `--name`, `--type`, `--grant` (repeatable, required), `--response-type` (repeatable; `code` alone for a client of `authorization_code` unless given, read by `ResponseType::parse`; a type that returns an access token only with `--browser-access-tokens`), `--redirect-uri`, `--scope` (repeatable), `--authorization-details-type` (repeatable, `ClientSettings::authorization_details_types`, each a type of the tenant; otherwise `oauth.client_authorization_details_types_invalid`), `--method`, `--secret-days` (default 365), `--without-pkce` (a confidential client only), `--id-token-algorithm` (`ES256` unless given, or `RS256`, `PS256` or `EdDSA`; otherwise `oauth.client_id_token_algorithm_invalid`), `--userinfo-signed-response-alg` (`ES256`, `RS256`, `PS256` or `EdDSA`; UserInfo in JSON unless given; otherwise `oauth.client_userinfo_algorithm_invalid`), `--authorization-signed-response-alg` (the signed answers of JWT Secured Authorization Response Mode: `ES256` unless given, or `RS256`, `PS256` or `EdDSA`; otherwise `oauth.client_authorization_algorithm_invalid`), `--introspection-signed-response-alg` (`ES256` unless given, `RS256`, `PS256` or `EdDSA`; otherwise `oauth.client_introspection_algorithm_invalid`), `--request-object-signing-alg` (`ES256`, `RS256`, `PS256` or `none`; none chosen unless given), `--require-pushed-authorization-requests` (`ClientSettings::require_pushed_requests`), `--request-uri` (repeatable, `ClientSettings::request_uris`, checked by the same guarded client; a private address is `oauth.client_request_uri_forbidden`), `--backchannel-logout-uri` (checked by a `GuardedHttpClient` with the development exception of `HODOR_OUTBOUND_DEVELOPMENT_HOSTS`, given to `ApplicationService::with_destinations`; a private address is `oauth.client_backchannel_logout_uri_forbidden`), `--backchannel-logout-session-required`, `--frontchannel-logout-uri` (`ClientSettings::frontchannel_logout_uri`, checked by the OAuth context alone and resolved by nothing; an address on none of the sites of the client's redirect addresses is `oauth.client_frontchannel_logout_uri_invalid`), `--frontchannel-logout-session-required`, `--jwks-uri` (a key set address for a confidential client, checked by the same client and not fetched; otherwise `oauth.client_jwks_uri_*`), `--id-token-encrypted-response-alg` and `--id-token-encrypted-response-enc`, `--userinfo-encrypted-response-alg` and `--userinfo-encrypted-response-enc`, `--authorization-encrypted-response-alg` and `--authorization-encrypted-response-enc` (the JARM answers), `--introspection-encrypted-response-alg` and `--introspection-encrypted-response-enc` (the signed introspection answers), `--request-object-encryption-alg` and `--request-object-encryption-enc` (each pair read by `EncryptionChoice::parse`, `A128CBC-HS256` when only the algorithm is given, `oauth.client_encryption_invalid` otherwise; an answer is encrypted to a key at `--jwks-uri`, a client made here having no kept key, so encrypted answers without it are `oauth.client_encryption_key_required`; a request object only with `RSA-OAEP-256` or `ECDH-ES`), `--principal` (a service account or an agent of the tenant: an agent with the token exchange grant, a service account with a method of `AuthenticationMethod::uses_workload_identity`, checked by `workloads.rs:principal_of` with the kind required, otherwise `oauth.client_principal_invalid`), `--exchange-rule '<subject audience>=><audience>'` (repeatable, `exchange_rule`), `--spiffe-id` (`SpiffeId::parse`, into `ClientSettings::spiffe_id`), `--linkerd-identity` (`LinkerdIdentity::parse`, into `ClientSettings::linkerd_identity`), `--bound-tokens` (`ClientSettings::certificate_bound_access_tokens`), `--backchannel-signing-alg` (`ES256`, `RS256` or `PS256`, `ClientSettings::backchannel_signing_algorithm`, for a client with `--grant urn:openid:params:grant-type:ciba`, which is given `poll` unless `--backchannel-delivery-mode` names `ping` or `push`), `--backchannel-notification-endpoint` (the endpoint of ping and push, checked by the same guarded client; a private address is `oauth.client_backchannel_notification_endpoint_forbidden`), `--dpop-bound-tokens` (`ClientSettings::dpop_bound_access_tokens`, never with `--browser-access-tokens`: `oauth.client_browser_access_tokens_invalid`), at most one of `--tls-client-auth-subject-dn`, `--tls-client-auth-san-dns`, `--tls-client-auth-san-uri`, `--tls-client-auth-san-ip` and `--tls-client-auth-san-email` (`CertificateSubject::from_members`, into `ClientSettings::certificate_subject`, for `tls_client_auth`; otherwise `oauth.client_certificate_subject_invalid`); the rules of identities and methods are the OAuth context's, so `oauth.client_spiffe_id_invalid`, `_taken`, `oauth.client_linkerd_identity_invalid`, `_taken` and `oauth.client_certificate_bound_access_tokens_invalid` are its own | `ApplicationService::create_client`; prints `client <id>` and, for a secret method, `secret <value>` and `expires <time>`, once (`applications.rs:run_client`) |
| `hodor-cli service-account create` / `agent create` | `--tenant`, `--name`, `--owner` (repeatable, required) | `WorkloadService::create` with the kind of the command; prints `created <id> <name>` (`workloads.rs:run`) |
| `hodor-cli service-account list` / `agent list` | `--tenant`, the list options of `lists.rs` | `WorkloadService::find`, every page; one line `<id> <status> <name>` each, the deleted left out |
| `hodor-cli service-account disable` / `enable` / `delete`, and the same of `agent` | `--tenant`, `--id` | `WorkloadService::disable`, `enable` and `delete`; print `<status> <id>` or `deleted <id>`. `CommandLineAccess` implements `WorkloadAccess` with `WorkloadTokens` and, on deletion, `ApiKeyService::revoke_all_of_in`, since a workload holds no session and no grant |
| `hodor-cli service-account key create` / `agent key create` | `--tenant`, `--id`, `--name`, `--scope` (repeatable, required), `--application`, `--lifetime-days` (default 90) | `check_key_scopes`, the application through `ApplicationService::application` (`credential.api_key_application_invalid`), then `ApiKeyService::create`; prints `key <id>`, `api-key <value>` once and `expires <time>` (`workloads.rs:run_key`) |
| `hodor-cli service-account key list` / `rotate` / `revoke`, and the same of `agent` | `--tenant`, `--id`; `--key` for `rotate` and `revoke`; `--lifetime-days` and `--keep-previous-days` (default 7) for `rotate` | `ApiKeyService::list` (one line `<id> <status> <hint> <name>` each), `rotate` (prints as `create`), `revoke` (prints `revoked <id>`) |
| `hodor-cli trust-domain add` | `--tenant`, `--name`, and exactly one of `--bundle-file <path>` (`-` for the standard input, read up to `MAX_BUNDLE_BYTES` and one byte; a file that cannot be read is `keys.trust_bundle_invalid`), `--bundle-endpoint <address>` and `--mesh` (`SourceArguments`, a clap group); `HODOR_OUTBOUND_DEVELOPMENT_HOSTS` | `TrustDomainService::add` with `TrustSourceRequest`, through a `GuardedHttpClient` of `max_response_bytes` `MAX_BUNDLE_BYTES + 1` as `DestinationCheck` and `HttpClient`; prints `added <id>` then `described` (`trust_domains.rs:run`) |
| `hodor-cli assertion-issuer add` / `list` / `remove` | `--tenant`; for `add` `--issuer`, `--name`, `--key '<JSON Web Key>'` once per key or `--jwks-uri`, `--algorithm` once per algorithm, `--client` and `--scope` once each, `--most-lifetime-seconds`, `--subject-rule`, `--identity-provider` and `--binding '<subject>=<workload identifier>'`; `--id` for `remove`; `--public-url` (`HODOR_PUBLIC_URL`) forms the tenant's own issuer and `--development-hosts` (`HODOR_OUTBOUND_DEVELOPMENT_HOSTS`) are the hosts a key set address may name over plain HTTP | `AssertionIssuerService::add` (prints `issuer <id>`), `issuers` (one line `<id> <issuer> keys <n>\|jwks-uri <address> <subject rule> <name>`, newest first), `remove` (prints `removed <id>`); the subject rule's provider and workloads are checked against the identity and federation contexts as the server does (Issue-196) |
| `hodor-cli client-certificate-authority add` / `list` / `remove` | `--tenant`; `--name` and `--certificate <path>` (PEM, `-` for the standard input) for `add`; `--id` for `remove` | `ClientCertificateAuthorityService::add` (prints `authority <id>` and `fingerprint <sha-256>`), `list` (one line `<id> <fingerprint> <not after> <name> <subject>`, tab-separated), `remove` (prints `removed <id>`) |
| `hodor-cli trust-domain list` | `--tenant` | `TrustDomainService::list`, every page; one `line` each: `<id> <name> <source>`, then `fetched <time>` for a bundle endpoint, or `failing-since <time> <code>` while it fails |
| `hodor-cli trust-domain show` | `--tenant`, `--name` | `TrustDomainService::find_by_name` (`keys.trust_domain_not_found` when none); prints `trust-domain <id>` then `described`: `name`, `source`, `bundle-endpoint`, `sequence`, `refresh-hint`, `x509-authorities`, `jwt-authorities`, `bundle-sha256` (`Sha256Digest` of the kept document, as events name it), `bundle-changed`, `fetched`, `next-fetch`, `failing-since`, `last-error`, each only when it applies |
| `hodor-cli trust-domain replace` | `--tenant`, `--name`, and one source as for `add` | the source read first, then `find_by_name` and `TrustDomainService::replace`; prints `replaced <id>` then `described` |
| `hodor-cli trust-domain remove` | `--tenant`, `--name` | `find_by_name`, then `TrustDomainService::remove`; prints `removed <id> <name>` |
| `hodor-cli mesh linkerd-policy` | `--tenant`, `--application`, `--namespace` (a Kubernetes label), `--server` and `--name` (Kubernetes names; `hodor-<application>` unless given), `--output` (the file, read first as the last run) | `applications::open`, `ApplicationService::application` and `resource_server_of` (`oauth.resource_server_not_found` without one); `bound_identities`: every enabled client of an enabled application with a principal and a `linkerd_identity`; `identities_let_in`: for each principal, `IdentityService::get` (an active service account only), `GroupService::effective_groups`, `OrganizationService::organizations_of`, then `RoleService::assignments_on` for the resource server's audience and the application; `render` writes the `MeshTLSAuthentication` (`NOBODY` when no one holds a role) and the `AuthorizationPolicy` as JSON documents after a comment; `read_back` and `changes` compare with the last run; `replace` writes beside and renames. Prints `added`, `removed`, `changed`, `no service account holds a role on`, then `wrote` or `unchanged` (`mesh.rs:run`) |
| `hodor-cli webhook event-types` | none; no tenant | `CATALOG`, one a line (`webhooks.rs:run`) |
| `hodor-cli webhook add` | `--tenant`, `--url`, `--event` (repeatable, required), `--description`; `HODOR_SECRET_KEYS` and `HODOR_OUTBOUND_DEVELOPMENT_HOSTS` | `WebhookService::register`, the address checked by `GuardedHttpClient` as `DestinationCheck`; prints `created <id> <url>` and `secret <whsec_…>`, once |
| `hodor-cli webhook list` | `--tenant` | `WebhookService::list`, every page; one line `<id> <url> <type>,<type>…` each |
| `hodor-cli webhook subscribe` | `--tenant`, `--id`, `--event` (repeatable, required) | `WebhookService::replace_subscriptions`; prints `subscribed <id> <type>,<type>…` |
| `hodor-cli webhook rotate-secret` | `--tenant`, `--id`, `--overlap-hours` (24 unless given); `HODOR_SECRET_KEYS` | `WebhookService::rotate_secret`; prints `secret <whsec_…>` once and `previous-until <time>` |
| `hodor-cli webhook remove` | `--tenant`, `--id` | `WebhookService::remove`; prints `removed <id>` |
| `hodor-cli webhook deliveries` | `--tenant`, `--endpoint`, `--status` (`pending`, `delivered`, `set_aside`) | `WebhookService::deliveries`, the latest 100; one line `<id> <status> <attempts> <event type> <event id>` each |
| `hodor-cli webhook redeliver` | `--tenant`, `--delivery` | `WebhookService::redeliver`; prints `pending <id>` |
| `hodor-cli webhook alerts` | `--tenant` | `AlertService::settings`; prints `contact <address>` for each security contact, then `<alert> <severity> on\|off` |
| `hodor-cli webhook set-alerts` | `--tenant`, `--contact` (repeated), `--off` (repeated) | `AlertService::replace`; prints what `alerts` prints |
| `hodor-cli webhook streams` | `--tenant` | `AuditStreamService::list`; `<id> <format> <status> <place> <attempts>`, oldest first |
| `hodor-cli webhook add-stream` | `--tenant`, `--format`, `--address`, `--certificate-authority <file>`, `--description` | `AuditStreamService::create`; prints `created <id> <format> <place>` and, for `json_lines`, `secret <whsec_…>` |
| `hodor-cli webhook rotate-stream-secret` | `--tenant`, `--id`, `--overlap-hours` | `AuditStreamService::rotate_secret`; prints `secret <whsec_…>` and `previous-until <time>` |
| `hodor-cli webhook retry-stream` | `--tenant`, `--id` | `AuditStreamService::retry`; prints `due <id>` |
| `hodor-cli webhook remove-stream` | `--tenant`, `--id` | `AuditStreamService::remove`; prints `removed <id>` |
| `hodor-cli admin grant` / `revoke` | `--tenant`, `--user`, `--role` (`tenant_administrator`, `tenant_auditor`, `certificate_signer` or `authentication_device_service`) | `AuthorizationService::assign` or `revoke` for a user who exists and is not Deleted; prints `granted <role> <id>` or `revoked <role> <id>` (`built_in_role`) |
| `hodor-cli client list` | `--tenant`, `--application`, the list options of `lists.rs` | `ApplicationService::find_clients`, every page; one line `<id> <status> <type> <method> <name>` each |
| `hodor-cli client rotate-secret` | `--tenant`, `--id`, `--lifetime-days` (default 365), `--keep-previous-days` (default 7) | `ApplicationService::rotate_client_secret`; prints `secret <value>` and `expires <time>`, once |
| `hodor-cli client disable` / `enable` | `--tenant`, `--id` | `ApplicationService::set_client_status`; prints `client <id> <status>` |
| `hodor-cli client mapper add` | `--tenant`, `--client`, `--claim`, `--target` (repeatable, required), `--source`, `--attribute`, `--group`, `--value` (JSON), `--scope` | The group of `group_member` through `GroupService::get` (`memberships::groups`), then `ClaimMapperService::create`; prints `mapper <id>` (`applications.rs:run_mapper`) |
| `hodor-cli client mapper list` | `--tenant`, `--client` | `ClaimMapperService::mappers`; one line `<id> <claim> <targets, comma-separated> <source> <scope or ->` each, the source as `attribute:<name>`, `groups`, `group_member:<group>`, `organization:<attribute>`, `custom_attribute:<name>` or `constant` |
| `hodor-cli client mapper remove` | `--tenant`, `--client`, `--id` | `ClaimMapperService::delete`; prints `removed <id>` |
| `hodor-cli client-registration show` | `--tenant` | `ClientRegistrationService::settings`; one fact a line: `registration on|off`, `application`, `ways`, `most-clients`, `grants`, `response-types`, `scopes`, `methods`, `subject-types`, `hosts` (`any` or comma-separated), `pkce` (`every-client` or `public-clients-only`) (`registration.rs:run`) |
| `hodor-cli client-registration on` | `--tenant`, `--application`, `--way`, `--most-clients` (100), `--grant`, `--response-type`, `--scope`, `--method`, `--subject-type`, `--host` (each repeatable, left out at its default), `--confidential-clients-without-pkce` (Decision 0089) | The policy read by `RegistrationPolicy::from_json`, then `ClientRegistrationService::replace` with registration on; prints what `show` prints, its last line `pkce every-client` or `pkce public-clients-only` |
| `hodor-cli client-registration off` | `--tenant` | The settings in force with `enabled` false, through `replace`; prints what `show` prints |
| `hodor-cli client-registration token add` | `--tenant`, `--name`, `--hours` (168), `--registrations` (1) | `ClientRegistrationService::issue_token`; prints `token <id>`, `initial-access-token <token>`, once, and `expires <time>` |
| `hodor-cli client-registration token list` | `--tenant` | `ClientRegistrationService::tokens`; one line `<id> <status> <used>/<allowed> <expires> …<hint> <name>` each, newest first |
| `hodor-cli client-registration token revoke` | `--tenant`, `--id` | `ClientRegistrationService::revoke_token`; prints `revoked <id>` |
| `hodor-cli client-registration issuer add` | `--tenant`, `--issuer`, `--name`, `--key` (repeatable) or `--jwks-uri` | `ClientRegistrationService::add_issuer`, the address checked by the guarded outbound client with `--development-hosts`; prints `issuer <id>` |
| `hodor-cli client-registration issuer list` | `--tenant` | `ClientRegistrationService::issuers`; one line `<id> <iss> keys <count>` or `<id> <iss> jwks-uri <address>`, then the name, newest first |
| `hodor-cli client-registration issuer remove` | `--tenant`, `--id` | `ClientRegistrationService::remove_issuer`; prints `removed <id>` |
| `hodor-cli resource-server add` | `--tenant`, `--application`, `--audience`, `--name`, `--scope name=description` (repeatable) | `ApplicationService::create_resource_server`; prints `resource-server <id> <audience>` (`applications.rs:run_resource_server`) |
| `hodor-cli resource-server list` | `--tenant` | `ApplicationService::resource_servers`; one line `<id> <audience> <name> [<scopes>]` each |
| `hodor-cli resource-server details-types` | `--tenant`, `--resource-server` | `ApplicationService::authorization_details_types`; one line `<id> <type> <English name>` each (`details_types.rs:list`) |
| `hodor-cli resource-server add-details-type` | `--tenant`, `--resource-server`, `--type`, `--schema <file of JSON>`, `--name tag=text` and `--summary tag=text` (repeatable, required; a language with one and not the other, or a value without `=`, is `oauth.authorization_details_display_invalid`; a file that cannot be read as JSON is `oauth.authorization_details_schema_invalid`) | `ApplicationService::register_authorization_details_type`; prints `authorization-details-type <id>` (`details_types.rs:add`) |
| `hodor-cli resource-server change-details-type` | `--tenant`, `--id`, and every option of adding but `--resource-server` and `--type` | `ApplicationService::authorization_details_type_by_id` for its resource server, then `change_authorization_details_type`; prints `authorization-details-type <id> changed` |
| `hodor-cli resource-server remove-details-type` | `--tenant`, `--id` | `authorization_details_type_by_id`, then `ApplicationService::remove_authorization_details_type`; prints `authorization-details-type <id> removed` |
| `hodor-cli resource-server check-details-type` | `--tenant`, `--id`, `--detail <file of JSON>` | `authorization_details_type_by_id`, then `ApplicationService::check_authorization_details_sample`; prints `valid` and `<language>: <summary>` per language, a value as JSON and a missing one as `not given`; a failure, or a file that is not JSON, is the error `<pointer>: <reason>` and exit 1 (`details_types.rs:check`, through the inner `Err` of `applications.rs:run_resource_server`) |
| `hodor-cli totp enroll` | `--tenant`, `--login`; keys from `HODOR_SECRET_KEYS` | `TotpService::begin_enrollment`, issuer the tenant's display name; prints `secret <Base32>` and `address <otpauth://…>` (`TotpCommand::Enroll`, `run_totp`) |
| `hodor-cli totp confirm` | `--tenant`, `--login`, `--code` | `TotpService::confirm_enrollment`, then `RecoveryCodeService::generate_if_none`; prints `confirmed`, followed by `recovery codes, shown once: 10` and the ten codes when the person had no unused code (`TotpCommand::Confirm`) |
| `hodor-cli totp remove` | `--tenant`, `--login` | `TotpService::remove`; prints `removed` or `nothing to remove` (`TotpCommand::Remove`) |
| `hodor-cli hotp import` | `--tenant`, `--user` (the person's identifier or a login identifier), `--secret-file` (the token's secret in Base32 or hexadecimal, read from a file, never from an argument), `--digits` (6 or 8, default 6), `--counter` (default 0); `HODOR_DATABASE_URL` and `HODOR_SECRET_KEYS` | `read_token_secret`, `HotpService::import`, then `RecoveryCodeService::generate_if_none`; prints `hotp <user id> in-use digits <n> counter <n>`, followed by the recovery codes when the person had no unused code (`HotpCommand::Import`, `run_hotp`) |
| `hodor-cli hotp remove` | `--tenant`, `--user` | `HotpService::remove`; prints `hotp <user id> removed`, or fails with `credential.hotp_not_found` (`HotpCommand::Remove`) |
| `hodor-cli keys list` | `--tenant`, `--key-set` (`sig`, `enc`, `data`; default `sig`) | `KeyService::key_set`, one `key_line` per version (`KeysCommand::List`, `run_keys`) |
| `hodor-cli keys rotate` | `--tenant`, `--algorithm` (`es256`, `rs256`, `ps256`, or for an encryption key `rsa-oaep-256` or `ecdh-es`; default `es256`) | `KeyService::rotate_now` with the overlap of `--key-overlap-hours` (`KeysCommand::Rotate`); a replaced signing key stays published for the overlap, a replaced encryption key leaves the published key set and still decrypts for the overlap |
| `hodor-cli keys revoke` | `--tenant`, `--version`, `--reason` | `KeyService::revoke` (`KeysCommand::Revoke`) |
| `hodor-cli authority sign` | `--tenant`, `--request` (a file, or `-` for standard input), `--lifetime-days`; `HODOR_SECRET_KEYS`, `HODOR_CERTIFICATE_AUTHORITY` (`on` or `development`, else `keys.authority_setting_invalid`) and the key provider's settings | `AuthorityService::sign` (`authority.rs`), acting as the system; prints the certificate then the chain in PEM, and `signed <line>` on standard error; a refusal prints its code, message and detail |
| `hodor-cli authority intermediates` | `--tenant` | `AuthorityService::intermediates`, every page; one line each: identifier, state, serial number, end of validity, subject |
| `hodor-cli authority withdraw` | `--tenant`, `--intermediate`, `--reason` | `AuthorityService::withdraw`; `withdrawn <line>` for each intermediate of the key |
| `hodor-cli recovery-codes generate` | `--tenant`, `--login`; no keys needed | `RecoveryCodeService::generate`: a set in place of any earlier one; prints `recovery codes, shown once: 10` and the ten codes (`RecoveryCodeCommand::Generate`, `run_recovery_codes`) |
| `hodor-cli recovery-codes count` | `--tenant`, `--login` | `RecoveryCodeService::unused`; prints `unused <count>` (`RecoveryCodeCommand::Count`) |
| `hodor-cli recovery-codes remove` | `--tenant`, `--login` | `RecoveryCodeService::remove`; prints `removed` or `nothing to remove` (`RecoveryCodeCommand::Remove`) |
| `hodor-cli policy-agent signing-key` | none; no database | `BundleSigningKey::generate`; prints the private key and the public key in PEM (`PolicyAgentCommand::SigningKey`, `run_policy_agent`) |
| `hodor-cli policy-agent bundle-name` | `--tenant`, optional `--namespace` | `bundle_name`, or with a namespace the package of `decision_path` (`PolicyAgentCommand::BundleName`) |
| `hodor-cli policy-agent instance add` | `--name`, optional `--tenant` (without it, a shared instance) | `BundleService::register`; prints `<identifier>\t<name>` and the credential on the next line, once (`InstanceCommand::Add`) |
| `hodor-cli policy-agent instance list` | none | `BundleService::instances`: name, tenant or `shared`, when registered, `enabled` or `disabled <when>` (`InstanceCommand::List`) |
| `hodor-cli policy-agent instance disable` | `--name` | `BundleService::disable`; `authorization.policy_agent_instance_not_found` if no enabled instance has the name (`InstanceCommand::Disable`) |
| `hodor-cli policy draft` | `--tenant`, `--directory`, `--written-by` (`operator`, `tenant`; default `tenant`) | every file under the directory (`bundle_files`), `PolicyService::draft`; prints `<version>\t<digest>` (`policies.rs`) |
| `hodor-cli policy validate`, `policy test` | `--tenant`, `--version`, `--wait` (seconds, default 60; 0 does not wait) | `PolicyService::validate` or `test`, then polls the version every 500 milliseconds until the worker moved it; `authorization.policy_check_pending` when it did not in time, `authorization.policy_version_rejected` with the report when it was rejected |
| `hodor-cli policy simulate` | `--tenant`, `--version`, `--namespace`, `--inputs` (a JSON file holding a list), `--wait` | `PolicyService::simulate`, then polls the simulation; prints each input's position, `same` or `differs`, the version's answer and the published one |
| `hodor-cli policy publish`, `policy rollback` | `--tenant`, `--version` or `--revision`, `--signing-key-file` / `HODOR_OPEN_POLICY_AGENT_SIGNING_KEY_FILE`, `--signing-key-id` / `HODOR_OPEN_POLICY_AGENT_SIGNING_KEY_ID` (default `hodor`) | `PolicyService::publish` or `roll_back`; prints `<revision>\t<version>\t<entity tag>` |
| `hodor-cli policy status`, `policy versions`, `policy show` | `--tenant`, and `--version` for `show` | `PolicyService::status`, `versions` (the latest 50) or `version` |
| `hodor-cli policy-agent status` | `--tenant` | `BundleService::statuses`: instance, active revision, when reported, last error (`PolicyAgentCommand::Status`) |
| `hodor-cli secrets generate-key` | none | `hodor_adapters_crypto::SecretKeys::generate(&OsRandom)` (`SecretsCommand::GenerateKey`) |
| `hodor-cli secrets reseal` | `--tenant` (optional), `HODOR_DATABASE_URL`, `HODOR_SECRET_KEYS` | `hodor_adapters_postgres::reseal_tenant` per tenant of `TenantDirectory::list`, then `TenantSecretBox::refuse_first_format` when nothing was left unreadable; one line per tenant (`SecretsCommand::Reseal`, `run_reseal`) |
| `hodor-cli probe` | `--addr` (default `127.0.0.1:9090`), `--path` (default `/readyz`) | local `probe`, over `std::net::TcpStream` (`Command::Probe`) |

Global flags of the command groups (`Command` in `main.rs`):

- `tenant`, `admin`, `audit`, `provider`, `routing`, `user`, `application`, `client`,
  `resource-server` and `mesh` take `--database-url` /
  `HODOR_DATABASE_URL`, the application role, connected with
  `Database::connect(&Secret, 2)`.
- `trust-domain` takes `--database-url` / `HODOR_DATABASE_URL` and
  `--development-hosts` / `HODOR_OUTBOUND_DEVELOPMENT_HOSTS` (comma
  separated), as `webhook` does. The bundle endpoint's certificate is checked
  against the machine's authorities, which `SSL_CERT_FILE` replaces.
- `keys` takes `--database-url` / `HODOR_DATABASE_URL`, `--secret-keys` /
  `HODOR_SECRET_KEYS` (required: `run_keys` refuses with
  `secret.keys_missing`) and `--key-overlap-hours` /
  `HODOR_KEY_OVERLAP_HOURS` (default 24, checked by `RotationPolicy::new`).
- `provider` also takes `--secret-keys` / `HODOR_SECRET_KEYS`,
  `--development-hosts` / `HODOR_OUTBOUND_DEVELOPMENT_HOSTS`,
  `--directory-hosts` / `HODOR_DIRECTORY_HOSTS` (both comma separated) and
  `--public-url` / `HODOR_PUBLIC_URL` (default `http://localhost:8080`).

Other symbols in `main.rs`: `ProviderKindArg` (maps to `ProviderKind`),
`caller`, `existing` (tenant lookup by slug), `run_tenant`, `run_provider`,
`provider_line`, `KeySetArg`, `KeyAlgorithmArg`, `run_keys`, `key_line`,
`written`, `bootstrap_administrator`, `verify_audit`, `probe`, and
`caller`, `existing` (tenant lookup by slug), `connect` and `print` (used by
the application commands), `run_tenant`, `run_provider`,
`provider_line`, `bootstrap_administrator`, `verify_audit`, `probe`, and
`main` (`#[tokio::main(flavor = "current_thread")]`).

## Invariants

- Only `migrate` connects as the schema owner. Doc comment on
  `Command::Migrate`: "The server and worker use a different, less privileged
  role and never run migrations." The `tenant` group connects "as a member of
  `hodor_app`; no cross-tenant role is needed" (`Command::Tenant`).
- `tenant`, `admin`, `audit` and `provider` fail with "HODOR_DATABASE_URL or
  --database-url is required" when no URL is given, except `audit verify
  --file`, which reads no database (`main`).
- An unknown slug fails with the error code `tenant.not_found` (`existing`,
  `bootstrap_administrator`, `verify_audit`).
- `bootstrap_administrator` runs in a fixed order: resolve the tenant; parse
  the address with `NormalizedIdentifier::parse(IdentifierKind::Email, ..)`;
  find the user with `IdentityService::find_by_login` or create a confirmed
  human user; refuse with `identity.user_may_not_sign_in` when
  `user.may_sign_in()` is false; assign `Role::TenantAdministrator` through
  `AuthorizationService::assign`; for a break-glass account, record the use
  `access_token` through `BreakGlassService::record_use`, so a failure
  leaves no token; issue a token through `AccessTokenService::issue`. The doc comment on `AdminCommand::Bootstrap`
  says the token "is printed once" and running the command again issues a new
  one and leaves earlier ones as they are. The 1 to 43200 minute range is
  stated in the doc comment only; `main.rs` does not check it.
- `webhooks.rs:run` builds `WebhookService` with `NoKeys` in place of the
  tenants' secret box when `HODOR_SECRET_KEYS` is not given: it refuses to
  seal or open with `secret.keys_missing`, so `add`, `rotate-secret`,
  `add-stream` of `json_lines` and `rotate-stream-secret` are refused and
  the other commands work. Stream addresses are checked by
  `GuardedHttpClient` and `TlsSyslogSender` with the development hosts.
- `run_provider` refuses with `secret.keys_missing` when no secret keys are
  given, because provider secrets are kept encrypted. For every kind except
  SAML it refuses with `federation.client_secret_invalid` when
  `HODOR_PROVIDER_CLIENT_SECRET` is unset; a SAML provider gets an empty
  secret ("A SAML identity provider is not proved anything with a secret.").
- A `--claim-attribute` without `=` is refused with
  `federation.claim_attribute_invalid`, and so are claim attributes given
  for a provider that is neither a directory nor a SAML identity provider
  (`run_provider`).
- `user claims` checks nothing itself: the identity context does, so a
  value the administration interface refuses is refused with the same code,
  `identity.claim_invalid` or, for a service account or an agent,
  `identity.workload_claims_refused` (`users.rs` module documentation).
- `user attributes` and `attribute` check nothing the identity context
  checks, so a value or a definition the administration interface refuses
  is refused with the same code. A `--set` without `=` is refused with
  `identity.attribute_invalid` and a message that repeats nothing given,
  since it may be a value (`attributes.rs:operator_change`).
- The client secret is read from the environment, never from an argument, so
  that it shows neither in the list of processes nor in a shell's history
  (doc comment on `ProviderCommand::Add`).
- Directory settings are built only when `--base` or `--filter` is given, and
  SAML settings only when `--sign-on-address` or `--certificate` is given
  (`run_provider`).
- `tenant create-system` is idempotent: when the slug `system` exists it
  prints `exists <slug> <id>` and creates nothing (`run_tenant`).
- `audit verify` exits with an error when the chain or the export is broken
  and names the record where it breaks (`verify_audit`, `verify_audit_file`,
  `main`).
- `audit verify --file` refuses a file it cannot read with
  `audit.export_unreadable`, and `--anchors` with
  `audit.kept_hashes_unreadable`, and says why: the file was not found,
  permission was denied, it is not UTF-8 text, or the reason `verify_export`
  or `KeptHash::read_all` gives (`verify_audit_file`, `kept_hashes`,
  `unreadable_file`).
- `probe` succeeds only when the first 12 bytes of the answer are exactly
  `HTTP/1.1 200`, with a 3 second connect, read and write timeout (`probe`).
- Every error is returned from `main`, so the process exits non-zero.

## Side Effects

- `migrate` applies the pending schema migrations as the schema owner and
  prints `migrations applied` (`Command::Migrate`).
- `tenant` commands write tenant rows or change a tenant's status
  (`TenantService::create`, `suspend`, `reactivate`).
- `admin bootstrap` may create a user, assigns the administrator role and
  issues an access token; it prints the plaintext token once
  (`bootstrap_administrator`).
- `audit verify` only reads the tenant's audit chain through `PgAuditLog`
  (`verify_audit`).
- `provider add`, `change`, `disable` and `enable` write identity provider rows; the
  client secret is sealed with the keys from `HODOR_SECRET_KEYS`
  (`run_provider`).
- `user claims` replaces a person's standard claims when one is given,
  recording `identity.profile_changed` when they changed (`users.rs:run`).
- `user attributes` changes a person's custom attributes, recording
  `identity.attributes_changed` when they changed; `attribute define` and
  `remove` change the tenant's schema, recording
  `identity.attribute_defined`, `identity.attribute_changed` or
  `identity.attribute_removed`, a removal removing every person's value of
  it (`attributes.rs:run`).
- `totp enroll` stores a sealed secret and prints it once in Base32 with its
  `otpauth://` address; `totp confirm` and `totp remove` change
  `credential.totp` and record `credential.totp_enrolled` or
  `credential.totp_removed` (`run_totp`). `tenant second-factor` and
  `tenant text-messages` change the tenant's settings.
- `hotp import` stores the token's secret sealed, in use at once in place of
  the one in use and any enrollment waiting, and records
  `credential.hotp_enrolled` with `how` `imported`; `hotp remove` removes
  both rows and records `credential.hotp_removed` (`run_hotp`). Without
  `HODOR_SECRET_KEYS` either fails with `secret.keys_missing` before
  anything is read.
- Recovery codes are printed once, when they are made, and stored only as
  SHA-256 hashes; `recovery-codes generate` and `remove` record
  `credential.recovery_codes_generated` or `credential.recovery_codes_removed`
  (`run_recovery_codes`). `totp confirm` makes a set only when the person has
  no unused code, so confirming a new application keeps the codes already
  written down.
- `secrets generate-key` prints a new key once and stores it nowhere; it opens
  no database (`SecretsCommand::GenerateKey`).
- `secrets reseal` exits with a failure when a secret that needed sealing
  again did not open; that tenant keeps accepting the first format
  (`run_reseal`). The `totp`, `hotp` and `provider` commands seal through the same
  `TenantSecretBox` as the server (`secret_box`).
- `probe` opens one TCP connection and sends `GET <path> HTTP/1.1` (`probe`).
- `main.rs` writes no audit record itself; any audit record comes from inside
  the services it calls.

## Verification

- Run: `cargo test -p hodor-cli`
