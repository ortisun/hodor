# hodor-worker source

## Overview

The background process, in one file, `main.rs`. It runs its loops side by
side: the outbox dispatch loop, which turns every outbox event into an audit
record, the published ones into webhook deliveries and `session.revoked`
into logout deliveries, the mail delivery loop, which sends queued messages
over SMTP and queued text messages through the gateway, the webhook loop, which sends webhook deliveries many at once,
the audit stream loop, which sends the tenants' audit logs to their
security event management systems, one batch per stream at a time,
the logout loop, which signs and sends logout tokens many at once, the
backchannel notification loop, which tells ping clients and pushes tokens
to push clients many at once, the
trust bundle loop, which fetches the bundles of trust domains from their
endpoints again, the domain check loop, which looks the records of
verified domains up again, six
cleanup loops, one removing pending authorizations that expired, one
removing the records of access tokens that expired, one maintaining the
record of decisions, one cutting each tenant's audit chain to its retention,
one carrying out the deletions persons asked for once they are due,
and one removing every other kind of row that stopped being useful once its
retention passed, the anchor loop (`audit_anchor.rs`), which writes the
latest hash of each tenant's audit chain outside the database, the provider
lifecycle loop (`provider_lifecycle.rs`), which carries out the disable
policies of providers and takes away the groups no mapping backs any more,
the rotation loop,
which rotates the tenants' signing keys, and the policy check loop, which
checks, tests and simulates policy versions with `opa`. It
holds two PostgreSQL pools: one as the application role, to handle each piece
of work inside its tenant, and one as the platform role, used only to find
pending work across tenants. An operations listener serves health endpoints.

## Interface

Configuration (`Config`, clap, command name `hodor-worker`):

| Flag | Environment variable | Default |
| --- | --- | --- |
| `--database-url` | `HODOR_DATABASE_URL` (member of `hodor_app`) | required |
| `--platform-database-url` | `HODOR_PLATFORM_DATABASE_URL` (member of `hodor_platform`) | required |
| `--database-max-connections` | `HODOR_DATABASE_MAX_CONNECTIONS` | 5, for each pool |
| `--ops-addr` | `HODOR_OPS_ADDR` | `127.0.0.1:9091` |
| `--outbox-batch-size` | `HODOR_OUTBOX_BATCH_SIZE` | 100 |
| `--outbox-poll-interval-ms` | `HODOR_OUTBOX_POLL_INTERVAL_MS` | 500 |
| `--smtp-url` | `HODOR_SMTP_URL` | unset: no mail is delivered |
| `--mail-from` | `HODOR_MAIL_FROM` | unset; requires `--smtp-url` |
| `--mail-tenant-senders` | `HODOR_MAIL_TENANT_SENDERS` (`on` or `off`) | `off`: every message is sent from `HODOR_MAIL_FROM`; `on` sends a tenant's messages from its own sender while it holds the sender's domain verified (Decision 0132). The server's must be the same |
| `--mail-batch-size` | `HODOR_MAIL_BATCH_SIZE` | 50 |
| `--mail-poll-interval-ms` | `HODOR_MAIL_POLL_INTERVAL_MS` | 1000 |
| `--cleanup-interval-ms` | `HODOR_CLEANUP_INTERVAL_MS` | 60000 |
| `--cleanup-batch-size` | `HODOR_CLEANUP_BATCH_SIZE` (rows per tenant per pass) | 500 |
| `--cleanup-retention-days` | `HODOR_CLEANUP_RETENTION_DAYS` (`kind=days` pairs, read by `cleanup_retentions`; `pending_authorizations`, `access_tokens`, `audit_records` and `account_deletions` refused) | empty: every kind keeps its default |
| `--audit-anchor-url` | `HODOR_AUDIT_ANCHOR_URL` (`file:///path`, `https://…`, or `http://` to `localhost`, `127.0.0.1` or `[::1]`; read by `audit_anchor::Destination::read`) | empty: nothing is written, said once |
| `--audit-anchor-interval-seconds` | `HODOR_AUDIT_ANCHOR_INTERVAL_SECONDS` (60 to 86400, `audit_anchor::interval`) | 3600 |
| `--secret-keys` | `HODOR_SECRET_KEYS` | unset: keys do not rotate |
| `--key-rotation-days` | `HODOR_KEY_ROTATION_DAYS` | 90 |
| `--key-publication-hours` | `HODOR_KEY_PUBLICATION_HOURS` | 24 |
| `--key-overlap-hours` | `HODOR_KEY_OVERLAP_HOURS` | 24 |
| `--key-rotation-interval-ms` | `HODOR_KEY_ROTATION_INTERVAL_MS` | 600000 |
| `--open-policy-agent-binary` | `HODOR_OPEN_POLICY_AGENT_BINARY` | unset: no version is checked; the image sets `/usr/local/bin/opa` |
| `--open-policy-agent-binary-sha256` | `HODOR_OPEN_POLICY_AGENT_BINARY_SHA256` | unset: only the version is checked |
| `--policy-check-time-limit-seconds` | `HODOR_POLICY_CHECK_TIME_LIMIT_SECONDS` | 30 |
| `--policy-check-memory-mebibytes` | `HODOR_POLICY_CHECK_MEMORY_MEBIBYTES` | 256 |
| `--policy-check-interval-ms` | `HODOR_POLICY_CHECK_INTERVAL_MS` | 2000 |
| `--webhook-max-attempts` | `HODOR_WEBHOOK_MAX_ATTEMPTS` | 8, from 1 to 20 |
| `--webhook-first-retry-ms` | `HODOR_WEBHOOK_FIRST_RETRY_MS` | 30000 |
| `--webhook-time-limit-seconds` | `HODOR_WEBHOOK_TIME_LIMIT_SECONDS` | 10, from 1 to 30 |
| `--webhook-in-flight-per-endpoint` | `HODOR_WEBHOOK_IN_FLIGHT_PER_ENDPOINT` | 4, from 1 to 32 |
| `--webhook-concurrency` | `HODOR_WEBHOOK_CONCURRENCY` | 32, from 1 to 256 |
| `--webhook-poll-interval-ms` | `HODOR_WEBHOOK_POLL_INTERVAL_MS` | 1000, also the pause of the audit stream loop |
| `--audit-stream-max-attempts` | `HODOR_AUDIT_STREAM_MAX_ATTEMPTS` | 8, from 1 to 20 |
| `--audit-stream-first-retry-ms` | `HODOR_AUDIT_STREAM_FIRST_RETRY_MS` | 30000 |
| `--audit-stream-time-limit-seconds` | `HODOR_AUDIT_STREAM_TIME_LIMIT_SECONDS` | 10, from 1 to 30 |
| `--audit-stream-batch-size` | `HODOR_AUDIT_STREAM_BATCH_SIZE` | 100, from 1 to 1000 |
| `--trust-bundle-poll-interval-ms` | `HODOR_TRUST_BUNDLE_POLL_INTERVAL_MS` | 5000 |
| `--domain-check-poll-interval-ms` | `HODOR_DOMAIN_CHECK_POLL_INTERVAL_MS` | 60000 |
| `--dns-resolvers` | `HODOR_DNS_RESOLVERS` | empty: the servers of the host's own configuration; a value that does not read stops the worker |
| `--public-url` | `HODOR_PUBLIC_URL` | unset: no logout token is sent |
| `--tenant-host-port` | `HODOR_TENANT_HOST_PORT` | 443; the port of tenants' hosts, written in the issuer of a delivery made on a host when it is not 443 |
| `--backchannel-logout-max-attempts` | `HODOR_BACKCHANNEL_LOGOUT_MAX_ATTEMPTS` | 8, from 1 to 20 |
| `--backchannel-logout-first-retry-ms` | `HODOR_BACKCHANNEL_LOGOUT_FIRST_RETRY_MS` | 30000 |
| `--backchannel-logout-time-limit-seconds` | `HODOR_BACKCHANNEL_LOGOUT_TIME_LIMIT_SECONDS` | 10, from 1 to 30 |
| `--backchannel-logout-poll-interval-ms` | `HODOR_BACKCHANNEL_LOGOUT_POLL_INTERVAL_MS` | 1000 |
| `--outbound-development-hosts` | `HODOR_OUTBOUND_DEVELOPMENT_HOSTS` (comma-separated `host:port`) | empty |
| `--log-format` (`json`, `pretty`) | `HODOR_LOG_FORMAT` | `json` |
| `--log-filter` | `HODOR_LOG_FILTER` | `info` |
| `--otlp-traces-endpoint` | `HODOR_OTLP_TRACES_ENDPOINT` | unset: no export |
| `--otlp-metrics-endpoint` | `HODOR_OTLP_METRICS_ENDPOINT` | unset: no export |

The text message gateway is not a clap flag: `run` reads it from the
environment with `hodor_adapters_sms::GatewaySettings::from_lookup`
(`HODOR_SMS_PROVIDER`, `twilio`, `http` or unset, and the `HODOR_SMS_*`
settings of the chosen gateway, described in
`crates/adapters-sms/src/EGM.md`). Unset, no text message is sent.

Symbols:

- `run` builds `DeliveryService` (with `PgMessageQueue`,
  `PgPendingMessages::new(platform)`, `SmtpSender`, `SystemClock`, and
  `with_text_messages` the sender of `text_message_sender` when a gateway is
  set; with a gateway and no mail server,
  `DeliveryService::for_text_messages_only`; with neither, none; and
  `with_tenant_messages(TenantMessagePorts { PgMessageTemplates,
  PgMessageSenders, PgMessageBrand, PgSenderDomains, senders_allowed })`, so
  that an email is written with the tenant's version, brand and sender,
  Decision 0132),
  `AuditService` (with `PgAuditLog`, `Sha256Digest`), and
  `PendingAuthorizationCleanup::new(platform, database)`,
  `AccessTokenCleanup::new(platform, database)`,
  `DecisionLogMaintenance::new(platform, database)`,
  `AuditRetention::new(platform, audit)`,
  `AccountDeletions::new(platform, database)`, an `audit_anchor::AnchorWriter`
  over `AuditChainHeads::new(platform)` when `HODOR_AUDIT_ANCHOR_URL` is set,
  one
  `ExpiredRowCleanup::new(kind, retention_days, platform, database)` for
  each of `ExpiredKind::ALL`, and
  `OutboxDispatcher::new(platform, database, [AuditHandler, WebhookFanOut,
  BackChannelLogoutFanOut, BackchannelNotificationFanOut, AlertRaiser])`,
  the last over `PgAlertSettingsStore` and `PgAlertMailbox`, the third over
  `PgSessionClients`, `PgClientStore`, `PgApplicationStore` and
  `PgLogoutDeliveryStore`, the fourth over `PgBackchannelRequestStore` and
  `PgBackchannelNotificationStore`,
  and, with `HODOR_SECRET_KEYS`, `KeyRotationJob::new(platform, KeyService,
  policy)` over `PgKeyStore` and `LocalKeyProvider` and `webhook_sender`
  (a `WebhookSender` over the PostgreSQL stores, `TenantSecretBox`,
  `AwsLcHmacSha256` and a `GuardedHttpClient` limited to the attempt's time
  limit and 64 kibibytes of answer) and `audit_stream_sender` (an
  `AuditStreamSender` over `PgAuditStreamStore`,
  `PgDueAuditStreams::new(platform)`, `PgStreamRecords`,
  `TenantSecretBox`, `AwsLcHmacSha256`, a `GuardedHttpClient` and a
  `TlsSyslogSender` with the same limits; 8 streams at once,
  `AUDIT_STREAM_CONCURRENCY`), and, with `HODOR_PUBLIC_URL` as well,
  `logout_sender` (a `BackChannelLogoutSender` over `PgClientStore`,
  `PgLogoutDeliveryStore`, `PgDueLogoutDeliveries::new(platform)`,
  `TenantIssuers`, a `KeyService` over `PgKeyStore` and `LocalKeyProvider`,
  `OsRandom` and a `GuardedHttpClient` limited in the same way, with
  `PairwiseSubjects` over `PgPairwiseSecretStore`, a `TenantSecretBox` and
  `AwsLcHmacSha256`, so that a pairwise client's logout token names the
  person and the session as it knows them), and `notification_sender` (a
  `BackchannelNotificationSender` over the PostgreSQL stores,
  `PgDueBackchannelNotifications::new(platform)`, `TenantIssuers`, a
  `TenantSecretBox` that opens the sealed `client_notification_token` and
  `auth_req_id`, the client limited as the logout loop's, and `push_tokens`,
  a `TokenService` over the PostgreSQL stores with `ServerStanding`,
  `ServerMemberships` and `ServerClaimSources` from `standing.rs`, which
  issues the tokens of a push), and, with
  `HODOR_OPEN_POLICY_AGENT_BINARY`, `OpaProcessChecker::verified` (the worker
  does not start with a binary it refuses) and
  `PolicyCheckJob::new(platform, policy_service(database), checker)`, and,
  whatever the keys, `bundle_refresher` (a `BundleRefresher` over a
  `TrustDomainService` of `PgTrustDomainStore`, `Sha256Digest` and a
  `GuardedHttpClient` limited to `FETCH_TIME_LIMIT` and
  `MAX_BUNDLE_BYTES`, with `PgDueRefreshes::new(platform)`) and
  `domain_checker` (a `DomainChecker` over a `DomainService` of
  `PgDomainStore`, `PgDomainHolders` and `hodor_adapters_dns::DnsResolver`
  on the servers of `HODOR_DNS_RESOLVERS`, with
  `PgDueDomainChecks::new(platform)`); then
  serves `ops_router(health)` and joins the loops.
- `webhook_settings` reads and bounds the `HODOR_WEBHOOK_*` settings into
  `DeliverySettings`; a value out of bounds stops the worker.
- `backchannel_logout_settings` reads and bounds the
  `HODOR_BACKCHANNEL_LOGOUT_*` settings into `LogoutDeliverySettings`; a
  value out of bounds stops the worker.
- `TenantIssuers` implements the OAuth context's `TenantIssuer`:
  `{HODOR_PUBLIC_URL}/tenants/{slug}`, the slug read through `TenantService::get`,
  or, for a delivery whose tenant context carries the host it was made on,
  `hodor_tenant::api::origin_of(host, port)`, the host's issuer with
  `HODOR_TENANT_HOST_PORT` (`--tenant-host-port`, default 443) when it is
  not 443.
- `sending_loop` runs one `LeasedSends` (implemented for `WebhookSender`,
  `BackChannelLogoutSender` and `BackchannelNotificationSender`), with the
  names of `WEBHOOKS`, `LOGOUT_TOKENS` or `NOTIFICATIONS`; the notifications
  use the `HODOR_BACKCHANNEL_LOGOUT_*` settings and their poll interval: it keeps up to a number of sends in a `JoinSet`
  (`HODOR_WEBHOOK_CONCURRENCY`, or `LogoutDeliverySettings::CONCURRENCY`,
  16): while there is room it calls `lease_due` and spawns `send_one` for
  each lease; otherwise it waits for a send to finish, the poll interval or
  the stop. On stop it waits for the sends under way. `finished` counts
  each outcome.
- `dispatch_loop` calls `OutboxDispatcher::dispatch_batch(batch_size)`.
- `delivery_loop` calls `DeliveryService::deliver_pending(batch_size)`.
- `cleanup_loop` takes a slice of jobs and calls `CleanupJob::run(now,
  batch_size)` on each in turn: `CleanupJob` is
  `PendingAuthorizations(PendingAuthorizationCleanup)`,
  `AccessTokens(AccessTokenCleanup)`, `DecisionLog(DecisionLogMaintenance)`,
  `AuditRecords(AuditRetention)`, `AccountDeletions(AccountDeletions)` or
  `Expired(ExpiredRowCleanup)`, and `name` is its `job` attribute,
  `audit_records` for `AuditRecords`, `account_deletions` for
  `AccountDeletions` and the kind's name for `Expired`.
- `AccountDeletions` finds, through `DueAccountDeletions` on the platform
  pool, up to a batch of persons per tenant whose deletion is due, and calls
  `IdentityService::carry_out_deletion` for each; a deletion cancelled since
  it was found is left alone. Its `IdentityService` is wired with groups,
  organizations, `PgPersonalDataEraser` and `WorkerPersonAccess`, which ends
  the person's sessions (`SessionService::revoke_all_for_user_in`) and grants
  (`AuthorizationCodeService::revoke_grants_of_in`) as the server's revoker
  does.
- `audit_anchor::anchor_loop` calls `AnchorWriter::pass(now)` now and after
  every interval: it reads every chain head, writes those that moved since
  its last successful write as `KeptHash::line()` lines, appended to the file
  and synced to disk or posted as `application/x-ndjson` through a
  `ServiceHttpClient` limited to the address's origin, and counts
  `hodor.audit.anchor.writes{outcome}` and `hodor.audit.anchor.heads`.
- `provider_lifecycle::lifecycle_loop` runs two jobs: `provider_policies`
  every `POLICIES_EVERY` (10 seconds), which finds the providers with a run of
  a disable policy through `ProviderLifecycleWork::policy_runs` on the
  platform pool and calls `FederationService::apply_policy` for each, 100
  people at a time, and `mapped_groups` every `MAPPED_GROUPS_EVERY` (60
  seconds, every sixth pass), which finds the tenants through
  `ProviderLifecycleWork::tenants_with_unbacked` and calls
  `FederationService::take_away_unbacked` for each. Its `FederationService`
  is wired with `with_mapped_groups` and `with_person_sessions` over
  `WorkerPersonAccess`, which implements `PersonSessions` through
  `PersonAccess::revoke_access`. It counts
  `hodor.providers.lifecycle.passes{job,outcome}` and
  `hodor.providers.lifecycle.people`.
- `rotation_loop` calls `KeyRotationJob::run(now)`.
- `purge_loop` calls `TenantPurgeJob::run()` every
  `HODOR_TENANT_PURGE_INTERVAL_MS` (60 000 by default), at once again after
  a full pass without failures; `tenant_purge` builds the job, with
  `HODOR_SECRET_KEYS` only, over `PgTenantPurgeStore` and `KeyReportSigner`.
  It counts `hodor.tenant.purge.passes`, `.tenants` and `.rows` and logs
  `tenant purge failed` per failed tenant.
- `policy_check_loop` calls `PolicyCheckJob::run()`; `policy_service` builds
  `PolicyService` over the PostgreSQL stores.
- `mail_sender` builds the optional `SmtpSender`. `text_message_client`
  builds the outbound client the gateway is called through: a
  `GuardedHttpClient` with its usual time limits, answers of at most 64
  kibibytes and the `HODOR_OUTBOUND_DEVELOPMENT_HOSTS`.
  `mail_sender_missing(delivery)` is true when there is no delivery or it
  delivers texts only.
- `PoolCheck` implements `hodor_protocol_http::ReadinessCheck` over
  `ping_pool`; the checks are named `database` and `platform_database`.
- `LogFormatArg`, `MIN_ERROR_PAUSE`, `wait_for`, `stop_signal`, `main`.

## Invariants

- Mail settings are checked before any database connection. `HODOR_SMTP_URL`
  without a from address fails with "HODOR_MAIL_FROM is required when
  HODOR_SMTP_URL is set" (`mail_sender`); clap rejects `--mail-from` without
  `--smtp-url` (`Config.mail_from`).
- Text message settings are checked before any database connection too: a
  provider named with a setting missing or malformed stops the worker,
  naming the setting (`GatewaySettings::from_lookup`).
- Without `HODOR_SMTP_URL` the worker logs a warning and emails wait; a
  worker with a gateway and no mail server leaves each email for another
  worker a minute later. Without `HODOR_SMS_PROVIDER` it logs a warning and
  texts wait, untried, until they expire with their code; with one it logs
  the provider. With neither, `delivery_loop` returns at once.
- The rotation policy is checked with `RotationPolicy::new` before any
  connection: an overlap under 65 minutes, for example, stops the worker
  with `keys.rotation_policy_invalid`. Without `HODOR_SECRET_KEYS` the worker
  logs a warning and `rotation_loop` returns at once.
- The rotation loop runs at start, then after every pause; a pass skipped
  because another worker held the lock pauses like any other, and a full
  pass without failures is followed by another at once (`rotation_loop`).
- The outbox handlers are `AuditHandler`, `WebhookFanOut`,
  `BackChannelLogoutFanOut`, `BackchannelNotificationFanOut` and
  `AlertRaiser`, which needs no keys either. Comment in
  `run`: "Every event becomes an audit record, in the transaction that marks
  the event delivered." The fan-out runs without keys: deliveries are made
  whether or not this worker can send them.
- Without `HODOR_SECRET_KEYS`, the webhook `sending_loop` returns at once
  and deliveries wait. Without `HODOR_SECRET_KEYS` or `HODOR_PUBLIC_URL`
  the worker logs a warning, the logout `sending_loop` returns at once and
  logout deliveries wait; the fan-out of either needs neither.
- An error never ends a loop: after a failed pass the loop pauses for the
  larger of its poll interval and `MIN_ERROR_PAUSE` (1 second), so a broken
  database is not hammered (`dispatch_loop`, `delivery_loop`,
  `cleanup_loop`).
- The outbox loop runs again at once after a pass that delivered or failed
  any event, and sleeps for the poll interval after an empty pass
  (`dispatch_loop`). The mail loop sleeps whenever nothing was sent or
  expired, because "a pass that only failed would otherwise spin"
  (`delivery_loop`). The cleanup loop runs at start, then after every pause;
  a pass in which any job removed a full batch in every tenant it looked at
  is followed by another at once, since more may be waiting, unless a job
  failed (`cleanup_loop`).
- On the stop signal the worker finishes the current batch: readiness starts
  failing (`health.begin_draining()`), the loops stop before their next
  pass, then the operations server stops (`run`, `wait_for`).

## Side Effects

- Opens two PostgreSQL pools: `Database::connect` with `HODOR_DATABASE_URL`
  and `connect_pool` with `HODOR_PLATFORM_DATABASE_URL` (`run`).
- Writes audit records through `PgAuditLog` while dispatching outbox events
  (`dispatch_loop`).
- Cuts the start of each tenant's audit chain that is older than the
  tenant's retention through `audit.cut_chain`, recording `audit.chain_cut`
  (`cleanup_loop`, job `audit_records`).
- Removes each person whose deletion is due, with Hodor itself as the
  actor: ends their sessions and grants, marks them Deleted and erases them
  from every context (`cleanup_loop`, job `account_deletions`).
- Appends to the file, or posts to the service, named by
  `HODOR_AUDIT_ANCHOR_URL` (`audit_anchor::anchor_loop`).
- Sends mail through `SmtpSender` when `HODOR_SMTP_URL` is set, and text
  messages through the gateway of `HODOR_SMS_PROVIDER`, Twilio or the
  operator's relay, when it is set (`delivery_loop`).
- Deletes expired rows of `federation.pending_authorization`, inside each
  tenant, through `PendingAuthorizationCleanup` (`cleanup_loop`), and logs
  how many when any were removed; and deletes the records of access tokens
  whose token expired, from `oauth.access_token`, through
  `AccessTokenCleanup` (`cleanup_loop`); and prepares the partitions of the
  record of decisions, drops those past 400 days and removes each tenant's
  records past its retention, through `DecisionLogMaintenance`
  (`cleanup_loop`, job `decision_log`); and deletes the rows of each
  `ExpiredKind` past their retention, inside each tenant, through
  `ExpiredRowCleanup` (`cleanup_loop`, job named after the kind).
- Makes, activates and retires signing key versions inside each tenant
  through `KeyRotationJob` (`rotation_loop`), and logs what changed and
  each tenant whose step failed.
- Records metrics on the meter `hodor.worker`: the counters
  `hodor.keys.rotation.passes` (attribute `outcome`: `ok`, `skipped`,
  `error`), `hodor.keys.rotation.changes` (attribute `change`: `created`,
  `activated`, `retired`), `hodor.outbox.events`, `hodor.outbox.passes`,
  `hodor.notification.messages`, `hodor.notification.passes`,
  `hodor.notification.text_messages` (attributes `outcome`: `sent`,
  `failed`, `expired`, and `provider`: `twilio` or `http`; no tenant,
  number or template, and only with a gateway),
  `hodor.cleanup.removed` and `hodor.cleanup.passes` (attribute `job` =
  `pending_authorizations`, `access_tokens`, `decision_log`,
  `account_deletions` or the name of an `ExpiredKind`), `hodor.policy.check.passes`
  (attribute `outcome`) and `hodor.policy.check.done` (attribute `kind`:
  `version`, `simulation`).
- Fetches the bundles of trust domains from their bundle endpoints, through
  `GuardedHttpClient`, eight at once on leases (`sending_loop` with
  `TRUST_BUNDLES`), and records what each fetch did; counts them in
  `hodor.keys.trust_bundle.fetches` (attribute `outcome`: `changed`,
  `unchanged`, `failed`, `skipped`) and `hodor.keys.trust_bundle.passes`
  (attribute `outcome`: `ok`, `error`).
- Looks the records of verified domains up again, through the operator's
  resolvers, eight at once on leases (`sending_loop` with
  `DOMAIN_CHECKS`), and records each check (Decision 0123); counts them in
  `hodor.tenant.domain_check.checks` (attribute `outcome`: `found`,
  `record_missing`, `record_mismatch`, `lookup_failed`, `skipped`) and
  `hodor.tenant.domain_check.passes` (attribute `outcome`: `ok`, `error`).
  A failed lookup never unverifies a domain; `tell_failed_lookups` logs
  one warning for a pass in which more than one tenant's lookups failed,
  as the resolver's failure, and otherwise each record's name.
- Sends webhook deliveries over HTTPS, through `GuardedHttpClient`, to the
  endpoints tenants registered, and records each attempt
  (`sending_loop`); counts them in `hodor.webhooks.attempts` (attribute
  `outcome`: `delivered`, `retrying`, `set_aside`, `skipped`) and
  `hodor.webhooks.passes` (attribute `outcome`: `ok`, `error`).
- Sends audit streams, syslog over TLS through `TlsSyslogSender` and JSON
  lines through `GuardedHttpClient`, and records each attempt
  (`sending_loop`); counts them in `hodor.audit_streams.attempts`
  (attribute `outcome`: `delivered`, `retrying`, `failing`, `skipped`) and
  `hodor.audit_streams.passes` (attribute `outcome`: `ok`, `error`).
- Signs logout tokens with the tenants' keys (`KeyService`, which makes the
  first key of an algorithm when there is none) and posts them, through
  `GuardedHttpClient`, to the back-channel logout addresses of clients
  (`sending_loop`); counts them in `hodor.backchannel_logout.attempts` and
  `hodor.backchannel_logout.passes`, with the same attributes.
- Runs the `opa` binary as a child process for each check, test and
  simulation, through `OpaProcessChecker` (`policy_check_loop`).
- Logs and, when the endpoints are set, exports traces and metrics through
  `hodor_observability::Telemetry::init` (`main`).
- Binds a TCP listener on `HODOR_OPS_ADDR` for health endpoints (`run`).
- Handles SIGTERM and Ctrl-C (`stop_signal`).

## Verification

- Run: `cargo test -p hodor-worker`
