# hodor-server source

## Overview

The HTTP composition root, in one file, `main.rs`. It parses the
configuration (`Config`), starts telemetry, opens one PostgreSQL pool as the
application role, wires the domain services to their PostgreSQL, crypto,
HTTP and LDAP adapters, and serves two listeners: the public router and the
operations router. Routing itself lives in `hodor_protocol_http`; this file
only nests and merges the routers that crate builds.

## Interface

Configuration (`Config`, clap, command name `hodor-server`):

| Flag | Environment variable | Default |
| --- | --- | --- |
| `--listen-addr` | `HODOR_LISTEN_ADDR` | `0.0.0.0:8080` |
| `--ops-addr` | `HODOR_OPS_ADDR` | `127.0.0.1:9090` |
| `--database-url` | `HODOR_DATABASE_URL` | required |
| `--database-max-connections` | `HODOR_DATABASE_MAX_CONNECTIONS` | 10 |
| `--log-format` (`json`, `pretty`) | `HODOR_LOG_FORMAT` | `json` |
| `--log-filter` | `HODOR_LOG_FILTER` | `info` |
| `--otlp-traces-endpoint` | `HODOR_OTLP_TRACES_ENDPOINT` | unset: no export |
| `--otlp-metrics-endpoint` | `HODOR_OTLP_METRICS_ENDPOINT` | unset: no export |
| `--shutdown-drain-seconds` | `HODOR_SHUTDOWN_DRAIN_SECONDS` | 5 |
| `--public-url` | `HODOR_PUBLIC_URL` | `http://localhost:8080` |
| `--pages-directory` | `HODOR_PAGES_DIRECTORY` | unset |
| `--console-directory` | `HODOR_CONSOLE_DIRECTORY` | unset |
| `--secret-keys` | `HODOR_SECRET_KEYS` | unset |
| `--key-overlap-hours` | `HODOR_KEY_OVERLAP_HOURS` | 24 |
| `--refresh-retry-seconds` | `HODOR_REFRESH_RETRY_SECONDS` | 10, checked by `TokenService::with_retry_window` (0 to 60) |
| `--outbound-development-hosts` | `HODOR_OUTBOUND_DEVELOPMENT_HOSTS` | empty, comma separated |
| `--open-policy-agent-address` | `HODOR_OPEN_POLICY_AGENT_ADDRESS` | unset |
| `--open-policy-agent-tenant-addresses` | `HODOR_OPEN_POLICY_AGENT_TENANT_ADDRESSES` | empty, comma separated `tenant-identifier=origin` |
| `--open-policy-agent-token` | `HODOR_OPEN_POLICY_AGENT_TOKEN` | unset; its value is hidden from the help text |
| `--open-policy-agent-revision-lag-seconds` | `HODOR_OPEN_POLICY_AGENT_REVISION_LAG_SECONDS` | 300; the engine refuses decisions of an older revision after that (`StoredRevisions` over `PgBundleStore`) |
| `--trusted-proxies` | `HODOR_TRUSTED_PROXIES` | empty, comma separated address ranges; `trusted_proxies` refuses one that does not read or holds every address |
| `--forwarded-header` | `HODOR_FORWARDED_HEADER` | `x-forwarded-for`, or `forwarded`, or `none` |
| `--client-identity-header` | `HODOR_CLIENT_IDENTITY_HEADER` | empty: no header of the caller's identity is read; or `client-cert`, `x-forwarded-client-cert`, `l5d-client-id`, given to `TrustedProxies::with_identity_header`. Another value stops the server; a header named without a trusted proxy is logged as never read |
| `--gateway-identities` | `HODOR_GATEWAY_IDENTITIES` | empty: the forwarded header is read from every trusted proxy; or SPIFFE identifiers and Linkerd identities separated by commas, read by `parse_gateways` and given to `TrustedProxies::with_gateways` with `X509CertificateCheck`. An identity that does not read stops the server, and so do gateways named with no trusted proxy, no header of the caller's identity, or `HODOR_FORWARDED_HEADER=none` |
| `--directory-hosts` | `HODOR_DIRECTORY_HOSTS` | empty, comma separated `host:port` |
| `--password-hash-memory-kibibytes` | `HODOR_PASSWORD_HASH_MEMORY_KIBIBYTES` | `19 * 1024` |
| `--password-hash-passes` | `HODOR_PASSWORD_HASH_PASSES` | 2 |
| `--password-hash-lanes` | `HODOR_PASSWORD_HASH_LANES` | 1 |
| `--password-hash-concurrency` | `HODOR_PASSWORD_HASH_CONCURRENCY` | `HashingLimits::for_this_machine()` |
| `--password-hash-queue` | `HODOR_PASSWORD_HASH_QUEUE` | four times the concurrency |
| `--breached-passwords-range-url` | `HODOR_BREACHED_PASSWORDS_RANGE_URL` | `https://api.pwnedpasswords.com/range/` (`DEFAULT_RANGE_ADDRESS`) |
| `--breached-passwords-file` | `HODOR_BREACHED_PASSWORDS_FILE` | unset; set and not empty, `BreachedPasswordFile::open` must succeed or the server does not start, and the range service is not asked |
| `--dns-resolvers` | `HODOR_DNS_RESOLVERS` | empty: the servers of the host's own configuration; IP addresses with an optional port separated by commas, and a value that does not read stops the server (`configuration.dns_resolvers_invalid`) |

Routers, as assembled in `run`:

- `/interaction` nests `hodor_protocol_http::interaction_routes` with the
  `InteractionState` built by `interaction`, merged with
  `hodor_protocol_http::consent_routes`, whose `ConsentState` shares the
  `ConsentService` and `SessionService` of the authorization endpoint, and
  takes `HODOR_PUBLIC_URL` for the issuer a sign-in link carries,
  `organization_service` and `branding` for the organization a request
  names; and with `hodor_protocol_http::tenant_description_routes`, the
  tenant's description, on `branding` (`BrandingService` over
  `PgTenantRepository`, `PgLogoStore` and `Sha256Digest`, Decision 0129).
  `hodor_protocol_http::branding_routes`, on the same, is merged under the
  tenant for its logos and its theme's sheet.
  That endpoint's `AuthorizationCodeService` checks an `id_token_hint`
  with `with_id_token_hints` when `keys` built a `KeyService`, and compares
  a pairwise client's hint through `with_pairwise_subjects` when
  `HODOR_SECRET_KEYS` is set; without keys a hint is refused (Issue-125).
  With the same `KeyService` it decrypts encrypted request objects, given
  `with_encryption` with `AwsLcEncryption`; without keys such an object
  does not decrypt (Issue-152, Decision 0096).
  The same `AuthorizationCodeService` is given to the `InteractionState`
  as `authorizations` once the endpoint is built, so that a sign-in and its
  route know the application of the request the browser holds; its
  `routing` is the `RoutingService` of `routing_service` (Decision 0125).
- Front-channel logout, only when `keys` built a `KeyService` and
  `HODOR_SECRET_KEYS` is set, as for the token and end-session endpoints:
  a `FrontChannel` over the `FrontChannelLogoutService` of
  `front_channel_logout` and `HODOR_PUBLIC_URL` is given to the
  `InteractionState` (`front_channel`), to the `LogoutState` of `logout`
  and to the hosted pages (`Pages::with_front_channel`). Without it no
  client is told through the browser, and the signed-out page is sent with
  the pages' own policy, which allows no frame.
- `/api/v1/administration` nests `hodor_protocol_http::admin_routes` with the
  `AdminState` built by `administration`; its `trust_domains` is the
  `TrustDomainService` of `trust_domains`, over `PgTrustDomainStore`, whose
  bundle endpoints are checked and fetched by a `GuardedHttpClient` with
  the development exception, whatever the keys; its `webhooks` is the
  `WebhookService` of `webhooks`, with `HODOR_SECRET_KEYS` only, whose
  addresses are checked by a `GuardedHttpClient` with the development
  exception; its `applications` is an `ApplicationService` given such a
  client too, with `with_destinations`, to check clients' back-channel
  logout addresses, sector identifier addresses and key set addresses, and
  another with `with_sector_documents`, to fetch sector identifier
  addresses.
- `client_key_sets` builds the one `ClientKeySets` of the server, over a
  `GuardedHttpClient` with the development exception that reads at most
  `MAX_KEY_SET_BYTES` of an answer, given to the authorization endpoint's
  `AuthorizationCodeService` and to the `TokenService` of `token` with
  `with_client_key_sets`, so that both endpoints share the keys kept from
  clients' addresses (Issue-136, Decision 0079), and to the
  `UserInfoService` of `userinfo`, given `with_encryption` with
  `AwsLcEncryption`, so that UserInfo answers are encrypted to a client's
  key kept or at its address. The `TokenService` of `token` is given
  `with_encryption` with `AwsLcEncryption` too, for encrypted ID tokens.
- `token` gives its `TokenService` backchannel authentication with
  `with_backchannel_authentication`: `PgBackchannelRequestStore`,
  `ServerStanding` as `HintedPersons` (`standing.rs`: the person a login
  identifier names, through `IdentityService::find_by_login`, only if they
  may sign in) and `PgSoftwareStatementIssuerStore` for a
  `login_hint_token` (Issue-154, Decision 0095), and
  `ServerBackchannelNotices` (`backchannel_notices.rs`) as
  `BackchannelNotices`: the message `backchannel_authentication_request` to
  the person's verified primary email address in the person's language,
  with the tenant's name, the application's name, the expiry and a link to
  `{public_url}/tenants/{slug}/account`, never the hint (Issue-155, Decision 0100).
- `assertion_subjects` builds `ServerAssertionSubjects`
  (`assertion_subjects.rs`) as `AssertionSubjects`: a person by identifier,
  a deleted user being nobody; a person through the link of an enabled
  provider, its subject compared exactly; a workload, a service account or
  an agent. The token service is given `PgAssertionIssuerStore`,
  `PgJwtBearerAssertionStore` and these subjects with `with_jwt_bearer`,
  and the administration interface an `AssertionIssuerService` whose key
  set addresses the guarded outbound client checks (Issue-196).
- `device_answers` builds `DeviceAnswers` over the PostgreSQL stores, given
  to `device_routes`, which is merged into `/interaction`; the token
  service is given `PgDeviceAuthorizationStore` with
  `with_device_authorization` (Issue-195).
- `backchannel_answers` builds `BackchannelAnswers` over the PostgreSQL
  stores, given to the administration interface and to
  `backchannel_request_routes`, which is merged into `/interaction`.
- `dpop_proofs` builds `DpopProofs` over `PgDpopProofStore`, the
  `AwsLcVerifier`, SHA-256 and the system clock, with `with_nonces`:
  `TenantDpopNonces`, the tenant's `dpop.nonces_required` read through the
  `TenantService`, and the tenants' pairwise secrets when
  `HODOR_SECRET_KEYS` is set. It is given to the `TokenService` of `token`,
  the `UserInfoService` of `userinfo` and the `ResourceAccessService` of
  `resource_access` with `with_dpop_proofs` (Issue-144, Decisions 0086 and
  0090).
- `/console/api` nests `hodor_protocol_http::console_routes`.
- `/api/v1/authorization` nests `hodor_protocol_http::authorization_api_routes`
  with the `AuthorizationApiState` built by `authorization_api`, only when
  `keys` built a `KeyService`: a `ResourceAccessService` over the register
  of access tokens, and an `EvaluationService` over `PgRoleAssignmentStore`,
  `PgEngineBindingStore`, `ServerSubjects` and the registry of
  `authorization_engines` (the native engine with its simulator, and Open
  Policy Agent).
- `/scim/v2` nests `hodor_protocol_http::scim_routes` with the `ScimState`
  built by `scim`, only when `keys` built a `KeyService`: the same
  `ResourceAccessService` as the Authorization API (`resource_access`), and a
  `ProvisioningService` over `IdentityService`, `GroupService`,
  `PgProvisionedUserRepository`, `PgProvisionedGroupRepository`,
  `PgDeprovisioningPolicy` and `deprovisioning::ServerAccessRevoker`, which
  ends a deprovisioned person's sessions (`SessionService::revoke_all_for_user_in`)
  and grants (`AuthorizationCodeService::revoke_grants_of_in`) in the
  provisioning context's unit of work. `access_revoker` builds it.
- The same `ServerAccessRevoker` implements `hodor_identity::api::PersonAccess`
  for the `IdentityService` of `administration`: a suspended or removed person
  loses their sessions and grants, as a deprovisioned one does. The
  `AccountService` of `interaction` is handed to `administration` for the
  address and password operations of the administration interface.
- The same `ServerAccessRevoker` implements `hodor_identity::api::WorkloadAccess`
  for the `WorkloadService` of `administration`: a disabled or deleted service
  account or agent loses its sessions and grants, if any, and every access
  token issued for it (`WorkloadTokens::revoke_in`), in the identity
  context's unit of work; a deleted one also loses its API keys
  (`ApiKeyService::revoke_all_of_in`, `revoke_credentials`). `api_keys`
  builds the `ApiKeyService` over `PgApiKeyStore` that the administration
  interface and the Authorization API (`ApiKeyAccess`) use.
- The identity services that remove people are given
  `with_eraser(Arc::new(PgPersonalDataEraser))`: the `IdentityService` of
  `administration`, the one inside its `WorkloadService`, and the one of the
  SCIM `ProvisioningService`. A user marked Deleted through any of them, a
  person or a workload, is erased from every context in the same unit of
  work.
- `personal_data(config, database)` builds the `PersonalData` that the
  export of a person's data reads, each part from its own context: identity,
  groups, organizations, factors (`factor_service`, with WebAuthn on the
  relying party of `HODOR_PUBLIC_URL`), sessions, consents, the audit log
  and, only when `HODOR_SECRET_KEYS` is set, the `FederationService` for
  linked accounts. It is always given to the `InteractionState` of
  `interaction` and to the `AdminState` of `administration`, as
  `personal_data`; a relying party that does not read from
  `HODOR_PUBLIC_URL` stops the server at startup.
- `HODOR_CERTIFICATE_AUTHORITY` (`certificate_authority`, read by
  `AuthoritySetting::parse`): `off` by default; `on` or `development`
  builds an `AuthorityService` in `authority` (over `PgAuthorityStore`,
  `PgTrustDomainStore`, `PgIntermediateStore`, `X509Certificates` and the
  `KeyProviders` of
  `key_providers`, whose `authorities()` makes its key), given to the
  `AdminState` and merged as `authority_bundle_routes` into the tenant
  routes. With it and the keys, `AdminState.certificate_signing` is the
  `ResourceAccessService` of `resource_access`, which the signing of
  intermediates checks access tokens for the audience
  `urn:hodor:certificate-authority` with. Without `HODOR_SECRET_KEYS`, or with another value, the server
  stops at startup with `keys.authority_setting_invalid`. The
  `TrustDomainService` of `trust_domains` reads withdrawn keys from
  `PgIntermediateStore` whatever the setting, so that the token endpoint
  refuses a path through a withdrawn intermediate.
- `/oauth2/jwks`: `hodor_protocol_http::key_set_routes(KeyService)` is merged
  into the tenant routes when `keys` built a `KeyService` (`PgKeyStore`,
  `LocalKeyProvider` over `HODOR_SECRET_KEYS`); otherwise a warning is logged
  and the address is not served.
- The token, revocation and introspection endpoints share the
  `TokenService` built by `token`, given `with_trust_domains` (the
  `TrustDomainService` of `trust_domains`) and `with_certificate_check`
  (`X509CertificateCheck`), so that JWT-SVIDs and clients of
  `tls_client_auth`, `spiffe_x509` and `linkerd_identity` are checked
  against the tenant's trust domains; the discovery document names those
  methods from `TrustedProxies::identity_header`.
- `/opa/…`: `hodor_protocol_http::policy_agent_routes(BundleService)` is
  merged into the site routes, with `PgInstanceStore`, `PgBundleStore`,
  `PgInstanceStatusStore` and `PgUploadedDecisionStore`. The server never
  holds the key that signs bundles: it serves them as published.
- Hosted pages and the console come from `Pages::load` (given
  `with_front_channel` when there is a `FrontChannel`) and
  `Pages::load_console`, merged through `page_routes` and `asset_routes`.
- The public router is `hodor_protocol_http::public_router`; the operations
  router is `hodor_protocol_http::ops_router(Health)`. Both are served with
  `hodor_protocol_http::serve`. No other path string appears in `main.rs`.

Adapters implemented here:

- `DirectoryResolver` implements `hodor_protocol_http::TenantResolver` over
  `PgTenantDirectory`.
- `DatabaseCheck` implements `hodor_protocol_http::ReadinessCheck` under the
  name `database`, calling `Database::ping`.
- `TenantLockout` implements `hodor_federation::api::LockoutPolicy`, reading
  the tenant's lockout settings into `LockoutRules`.
- `ServerHeldKeys` (`held_keys.rs`), built by `held_keys(setting)`,
  implements `hodor_federation::api::HeldKeys` over the keys context's
  `ImportedKeys` on `key_providers`: an Apple provider's private key is
  imported where `HODOR_KEY_PROVIDER` says, and signs Apple's client secrets
  there. It is given to the `FederationService` of `external_sign_in` and of
  `administration` with `with_held_keys` (Decision 0124).
- `custom_attributes(database, identity)` builds the `AttributeService` on
  `PgAttributeSchemaRepository`, given to the interaction and
  administration states, to `ExternalSignIn::with_attributes` and to
  `ProvisioningService::with_attributes`.
- `ServerRecordBudget` (`flow_records.rs`) implements
  `hodor_authentication::api::RecordBudget`: each record of report-only
  runs within its budget under `tokio::time::timeout`, and one not made is
  counted in `hodor.authentication.flow_report.skipped` by `reason` and
  logged with the reason alone, nothing about the person.
- `interaction` builds a `FlowService` over `PgFlowStore`,
  `PgFlowAdministrators` and `PgFlowApplications`, with the same engine and
  built-in flow as the sign-in, `with_routing` the same `RoutingService`
  and `with_budget(ServerRecordBudget)`, and gives it to the
  `AuthenticationService` with `with_flows`, so a sign-in runs the version
  of the tenant's flow in force; `run` takes it from there and gives it to
  `administration` as `AdminState.flows` (Decision 0135).
- `ServerSubjects` (`subjects.rs`) implements
  `hodor_authorization::api::SubjectAttributeSource`: a user's `status`,
  `kind`, `groups` and `organizations` in one transaction of its
  `units_of_work`, through `IdentityService::get_in`,
  `GroupService::effective_groups_in` and
  `OrganizationService::organizations_of_in`, never kept between
  decisions, then the person's custom attributes by their names, which
  cannot be any of those four; a client's `application`, `client_type` and `enabled` through
  `ApplicationService::client`, and its
  `principal` only when it is bound to one; an identifier that does not
  parse or is not found has no attributes.
- `ServerStanding` (`standing.rs`), built by `standing`, implements
  `hodor_oauth::api::PersonStanding` over `SessionService::list_for_user`
  (a session is active when it is among the person's active sessions) and
  `IdentityService::get` (`may_sign_in`, and `workload_that_may_act`, the
  kind of an active service account or agent; an unknown user may not). The
  token endpoint and every `AccessTokenRegister` (UserInfo, the Authorization
  API and SCIM) use it.
- `ServerMemberships` (`standing.rs`, `ServerMemberships::over(database,
  clock)`) implements `hodor_oauth::api::PersonMemberships` over
  `OrganizationService::organizations_of` (a member when the organization
  is among the person's) and `GroupService::effective_groups`.
- `ServerClaimSources` (`standing.rs`, `ServerClaimSources::over(database,
  clock)`) implements `hodor_oauth::api::PersonClaimSources` over
  `IdentityService::get` (the display name, the primary username and
  email address, whether it is verified, the locale and the person's
  standard claims, which UserInfo and the claim mappers read; nothing for
  an unknown user) and `OrganizationService::get` (the name, or none).
  `claim_mapping` wires both with `PgClaimMapperStore` into the
  `ClaimMapping` of the token endpoint and of UserInfo; `administration`
  gives `AdminState.claim_mappers` its `ClaimMapperService`, and
  `AdminState.client_registration` its `ClientRegistrationService` from
  `client_registration` (on `PgClientRegistrationStore`,
  `PgInitialAccessTokenStore` and `PgApplicationStore`). `registration`
  builds the `RegistrationState` of the registration endpoint and of the
  registration client addresses (Issue-134), merged into
  the `/oauth2` routes whether or not keys are set: an `ApplicationService`
  whose destinations and sector documents are guarded outbound clients
  with the development exception, the same `ClientRegistrationService`,
  `HODOR_PUBLIC_URL` and SHA-256; `software_statements` gives both
  services their `SoftwareStatementPorts` (`PgSoftwareStatementIssuerStore`,
  `AwsLcVerifier`, a guarded outbound client), the registration endpoint's
  with the server's `ClientKeySets` for the keys at an issuer's address; `DiscoveryState.client_registration`
  names the registration endpoint while a tenant's registration is on.

Wiring functions: `interaction` (Argon2id hashing, identity, credential,
WebAuthn with the relying party of `HODOR_PUBLIC_URL`, session, attempt
guard, sign-in flow, accounts and notification queue; the flow is the
built-in one with a `webauthn` step after it, conditional on a stronger
assurance being needed (`StrongerAssuranceNeeded`), a `totp` step when
secrets can be kept, conditional on the sign-in not being multi-factor yet,
then, under the same condition, an `hotp` step (`HotpAuthenticator` over
the `HotpService` of `hotp_service`: `PgHotpStore`, the tenant's secret box
and `AwsLcHmacSha1`, built only when `HODOR_SECRET_KEYS` is set) and a
`text_message` step (`TextMessageAuthenticator::step`), each with
`recovery_code` as its substitute, an `enrollment` step last, conditional on the assurance not being reached
(`AssuranceNotReached`), whose `EnrollmentAuthenticator` uses the same
`FactorService` as the factor routes, built earlier for it by
`factor_service`, `with_notices` over a `Notifier` on `PgMessageQueue`, so
that a second factor a person adds is told to them by email, with
`with_totp` and `with_hotp` when `HODOR_SECRET_KEYS` is set (so the
administration interface and the export see HOTP tokens too), then
`with_attempt_guard` for the interaction routes, and the
alternatives `passkey`, `email_code`, `email_link` and `text_message_code`, the
email ones `EmailAuthenticator`s over `PgEmailSignInStore` and the message queue, offered
where the tenant turned them on; both text message authenticators share
one `TextMessagePorts` (`PgTextMessageCodeStore`, a `Notifier` on
`PgMessageQueue`, the attempt guard, a `RequestLimits` over
`PgRequestLimiter`, and `host`, the host of `HODOR_PUBLIC_URL` without its
scheme, port or path, `host_of`, which the last line of each text binds
the code to), and so does the `PhoneNumberService` given to the
`InteractionState` as `phone_numbers`; the server only queues texts, the
worker hands them to the gateway; the identifier step is wired
`with_phone_policy`, so a phone number finds a person only where the
tenant turned phone numbers on; the `AuthenticationService` is wired
`with_break_glass`, so a sign-in or a step-up of a break-glass account is
recorded before it completes; the password, passkey, email code, email
link and text message code ways in, accounts (registration and recovery) and the
`AuthenticationService` (the identifier step) are each given `with_routing` the same
`RoutingService`, as `SignInRouting`, so a person the tenant's routing rules
send to a provider is refused every way of Hodor's own), `routing_service`
(`RoutingService` over `PgRoutingRuleStore`, `PgProviderStore` and
`PgVerifiedDomains`, given to `interaction` and to `administration` as
`AdminState.routing`), `break_glass` (`BreakGlassService` over
`PgBreakGlassAccountStore`) and `support_grants` (`SupportGrantService` over
`PgSupportGrantStore` and `PgTenantDirectory`), both given to
`administration`, `domains` (`DomainService` over `PgDomainStore`,
`PgDomainHolders` and `hodor_adapters_dns::DnsResolver` on the servers of
`HODOR_DNS_RESOLVERS`, given to `administration`), `branding` (given to
`administration` as `AdminState.branding`), `posture` (`PostureService` over `PgPostureStore` and
`PgTenantDirectory`, given to `administration`; a third
`AdminState` is handed to `record_postures`, spawned at start, which every
`POSTURE_PASS` = one hour computes and keeps the posture of each active
tenant without a score for the day, through
`hodor_protocol_http::record_posture`, logging a failure and going on), `authorization` (given the interaction's
`AuthenticationService`, for step-ups, and `tenant_service`, for the
assurance levels, which `administration` and the discovery document read
too),
`external_sign_in` (`ExternalSignIn` with OpenID Connect, GitHub, SAML and,
through `with_directories`, `LdapDirectoryClient`, and through `with_linking`,
`PgPendingLinkStore` and `PgVerifiedDomains`; the `AuthenticationService` of
the hosted pages takes it `with_completion`, so that a link that waited is
made when the sign-in completes), `keys`, `key_rotation`
(the default policy with `HODOR_KEY_OVERLAP_HOURS`), `token` (the token
endpoint, with `PgRefreshTokenStore`, `ServerStanding`, the secret box,
the retry window of `HODOR_REFRESH_RETRY_SECONDS`, `pairwise_subjects`, and
the `TrustDomainService` of `trust_domains`, to check JWT-SVIDs),
`pairwise_subjects` (`PairwiseSubjects` over `PgPairwiseSecretStore`, a
secret box and `AwsLcHmacSha256`, given to the token endpoint, to
`logout`, the end-session endpoint, and to `front_channel_logout`),
`front_channel_logout` (the `FrontChannelLogoutService` over
`PgSessionClients`, `PgClientStore`, `PgApplicationStore` and
`PgFrontChannelLogoutStore`, with `Sha256Digest`, `OsRandom` and
`SystemClock`), `consents` (the
`ConsentService` over `PgConsentStore`, which the authorization endpoint,
the consent routes and the administration interface use, and which
`interaction` also gives its `InteractionState` as `consents`, for the
applications signed in with each session and for signing one out),
`administration`, `personal_data`,
`development_hosts`, `directory_hosts`, `wait_for`, `stop_signal`, `main`
and `run`.

## Invariants

- The server does not start without `HODOR_DATABASE_URL`: the flag has no
  default (`Config.database_url`).
- Without `HODOR_SECRET_KEYS` the server logs "HODOR_SECRET_KEYS is not set:
  no identity provider can be used", leaves external sign-in out of the flow
  (`external_sign_in` returns `None`) and has no identity providers to manage
  (`administration`). A malformed value aborts startup through
  `SecretKeys::parse`.
- The token endpoint is mounted only with both a key service and
  `HODOR_SECRET_KEYS`; a retry window outside 0 to 60 seconds aborts startup
  (`token`). Its `TokenService` is also the authorization endpoint's
  `id_tokens`, which signs the ID tokens that come through the browser;
  without it, a request for a type that returns one is answered
  `server_error`.
- Every context that keeps secrets (federation, authenticator applications,
  refresh token families, pairwise secrets)
  gets the same kind of `TenantSecretBox`, built by `secret_box` with
  `PgKeyStore`, `LocalKeyProvider` over the root keys, `PgSealingStateStore`
  and the root keys to open the first format.
- An overlap that `RotationPolicy::new` refuses, under 65 minutes, aborts
  startup (`key_rotation`, called by `administration`).
- Invalid hashing parameters or an invalid sign-in flow abort startup
  (`Argon2idHasher::new`, `AuthenticationService::new` in `interaction`).
- Failure to load a configured pages or console directory aborts startup; an
  unset directory only logs a warning (`run`).
- `DirectoryResolver` resolves `Active` tenants as active, `Suspended` and
  `PendingDeletion` as suspended, and `Provisioning` and `Deleted` as absent,
  "indistinguishable from a tenant that never existed".
- `HODOR_OUTBOUND_DEVELOPMENT_HOSTS` is for a development stack on one
  machine; the doc comment says never set it anywhere real.
- Comments in `interaction` and `administration`: "The server only queues
  messages; the worker delivers them." and "The server reads the audit log;
  the worker writes it."
- Telemetry starts before the async runtime and shuts down after it (`main`).
- One stop signal stops both listeners: readiness starts failing
  (`health.begin_draining()`), the server waits `shutdown_drain_seconds`, then
  stops (`run`).

## Side Effects

- Binds a TCP listener on `HODOR_LISTEN_ADDR` for the public router and one on
  `HODOR_OPS_ADDR` for the operations router (`run`).
- Opens one PostgreSQL pool with `Database::connect` as the application role,
  a member of `hodor_app`, shared by every store (`run`).
- Readiness pings the database (`DatabaseCheck`).
- Logs and, when the endpoints are set, exports traces and metrics through
  `hodor_observability::Telemetry::init` (`main`).
- Outbound HTTPS to identity providers goes through `GuardedHttpClient`;
  LDAP connections go through `LdapDirectoryClient`, limited to
  `HODOR_DIRECTORY_HOSTS` (`external_sign_in`).
- Builds the engine registry with `NativeEngine` (over `PgRoleAssignmentStore`
  and `PgNativeRoleStore`, reading access control lists through
  `PgAccessListStore`) and `OpenPolicyAgentEngine` over a
  `ServiceHttpClient` limited to the configured Open Policy Agent origins,
  with a 64-kibibyte limit on answers (`authorization_engines`, called in
  `run`). A wrong origin or tenant pair stops the server at startup. No
  route evaluates through the registry yet (Issue-75).
- Queues notification messages in PostgreSQL through `PgMessageQueue`; it
  sends no mail (`interaction`).
- Reads the built pages and console from disk (`Pages::load`,
  `Pages::load_console`).
- Spawns one task that waits for SIGTERM or Ctrl-C and broadcasts stop over a
  `tokio::sync::watch` channel (`run`, `stop_signal`).

## Verification

- Run: `cargo test -p hodor-server`
