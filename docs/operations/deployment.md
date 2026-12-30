# Deployment architecture

How Hodor is meant to run, and where that is heading. To install it as it is today, follow [installing with Docker](install-with-docker.md) or [installing on Kubernetes](install-on-kubernetes.md); each says what it does not do yet.

## Artifacts

| Artifact | Contents |
|---|---|
| `hodor` image | One image with the three binaries: `hodor-server` (the entrypoint), `hodor-worker` and `hodor-cli`, run by overriding the command. It also holds [the hosted pages](../architecture/hosted-pages.md#how-the-pages-are-served), built into `/usr/share/hodor/auth-ui`, which `HODOR_PAGES_DIRECTORY` points at. The [admin console](../architecture/admin-console.md#how-it-is-served) is built into `/usr/share/hodor/admin-console`, which `HODOR_CONSOLE_DIRECTORY` points at. The account console is added when it exists. Distroless, non-root, `linux/amd64` and `linux/arm64` |
| `hodor-ext-authz` image | [`hodor-ext-authz`](hodor-ext-authz.md) alone, which serves Envoy's external authorization over the Authorization API. Distroless, non-root, `linux/amd64` and `linux/arm64`; the chart installs it with `extAuthz.enabled` |
| `hodor-cert-manager-issuer` image | [`hodor-cert-manager-issuer`](hodor-cert-manager-issuer.md) alone, cert-manager's outside issuer for the tenants' certificate authorities. Distroless, non-root, `linux/amd64` and `linux/arm64`; the chart installs it with `certManagerIssuer.enabled` |
| `hodor-policy-tools` image | The `opa` binary for the Rego validation job (Phase 5) |
| Helm chart | `deploy/install/helm/hodor`: Deployments, service, ingress, migration job, network policy, PodDisruptionBudgets and horizontal pod autoscaler, as [installing on Kubernetes](install-on-kubernetes.md) describes. The optional Open Policy Agent sidecar and Redis come with the phases that use them |
| Compose installation | `deploy/install/docker`: the migrations, the server and the worker on one machine, with PostgreSQL and HTTPS as optional parts, as [installing with Docker](install-with-docker.md) describes |
| Software bill of materials and signatures | CycloneDX software bill of materials and a signature per image |

## Topologies

| Topology | Use | Shape |
|---|---|---|
| Development | Working on Hodor, the demonstrations | Docker Compose in `deploy/docker`: server, worker, PostgreSQL, migrations, VictoriaMetrics, a mail server that delivers nothing and the development identity providers. Its passwords are public |
| Single node | Evaluation, small installations | Docker Compose in `deploy/install/docker`: server, worker, migrations, optional PostgreSQL and HTTPS, every secret from a file of your own |
| Standard high availability | Production | Kubernetes with the chart in `deploy/install/helm/hodor`: 3+ server replicas across zones, 2+ workers, managed PostgreSQL with a standby, optional Redis and Open Policy Agent sidecars |
| Dedicated | Regulated or very large tenants | A separate standard deployment per customer |

## Kubernetes reference

![Where Hodor runs on Kubernetes: requests from the internet reach the ingress or gateway of the cluster, which ends TLS and applies a web application firewall and a coarse rate limit, then reach hodor-server. In the namespace hodor, Hodor is made of hodor-server pods, three or more spread across zones, each with hodor-server on port 8080 for the public and 9090 for operations and an Open Policy Agent sidecar reachable on localhost only, which answers decisions and gets bundles from hodor-server and sends it logs and status; and hodor-worker pods, two or more. The job hodor-cli migrate runs as a pre-upgrade hook. Both pods use the optional Redis in the namespace, the managed PostgreSQL outside the cluster, with a primary, a standby and point-in-time recovery, and outside services: a key management service or Vault, the OpenTelemetry collector, identity providers, an SMTP server and a security event management system. The migration job uses PostgreSQL only](../images/diagrams/kubernetes-deployment.svg)

| Concern | Setting |
|---|---|
| Replicas | Server: 3 minimum, horizontal pod autoscaler on CPU and request concurrency. Worker: 2 minimum |
| Scheduling | Topology spread across zones; PodDisruptionBudget keeps a majority |
| Probes | `startupz` (migrations compatible, keys loaded), `readyz` (database reachable, not draining), `livez` (process responsive). Readiness does not depend on Redis, Open Policy Agent or external identity providers |
| Client address | The ingress controller's pod range in `trustedProxies`, with the network policy on, so that limits count each client: [the address of each client](install-on-kubernetes.md#the-address-of-each-client) |
| Service mesh | `mesh.provider`, `istio` or `linkerd`, injects the proxy, keeps the health checks on the operations port out of it, trusts the local proxy and its identity header, and reads a forwarded address only from the ingress gateways of `gatewayIdentities`: [inside a service mesh](install-on-kubernetes.md#inside-a-service-mesh). Checking tokens and asking decisions at the proxies: [the service mesh guide](service-mesh.md) |
| Caller's identity | Off unless `clientIdentityHeader` names the header the proxy in front of Hodor writes the caller's certificate or identity into: `client-cert`, `x-forwarded-client-cert` or `l5d-client-id`. Read only from the proxies of `trustedProxies`: [the identity of a workload](install-on-kubernetes.md#the-identity-of-a-workload) |
| Shutdown | On SIGTERM: fail readiness, wait for the load balancer, drain in-flight requests, stop; workers finish or release the current job |
| Network policy | Ingress to `:8080` only from the gateway; `:9090` only from monitoring; Open Policy Agent reachable only on localhost; egress restricted to database, Redis, key management service, collector and an egress proxy for identity providers, webhooks and the [list of breached passwords](../architecture/contexts/credential.md#passwords-found-in-breach-lists) |
| Pod security | Non-root, no privilege escalation, all capabilities dropped, read-only filesystem, seccomp default |
| Resources | Memory limit sized for password hashing: `HODOR_PASSWORD_HASH_CONCURRENCY` times `HODOR_PASSWORD_HASH_MEMORY_KIBIBYTES` must fit under the limit, with room for the rest of the server. With the defaults on 4 cores that is 4 × 19 MiB |

## The worker

`hodor-worker` runs background work: delivering outbox events to their handlers ([Decision 0003](../decisions/0003-context-communication.md)), delivering queued messages to the mail server ([the notification context](../architecture/contexts/notification.md)), the cleanup jobs, rotating the tenants' signing keys ([the keys context](../architecture/contexts/keys.md#rotation)), sending webhooks, and the tenants' audit logs to their security event management systems ([the webhooks context](../architecture/contexts/webhooks.md), [audit streams](../architecture/contexts/webhooks.md#audit-streams)), sending logout tokens to the clients of a session that ended ([back-channel logout](../architecture/contexts/oauth.md#back-channel-logout)), notifying a client of the ping or push mode that a backchannel authentication request was answered, and sending it its tokens in push mode ([ping and push](../architecture/contexts/oauth.md#ping-and-push)), fetching the bundles of the tenants' trust domains from their endpoints again ([trust domains](../architecture/contexts/keys.md#keeping-a-fetched-bundle-current)), looking the records of verified domains up again ([checking again](../architecture/contexts/tenant.md#checking-again)), purging the tenants past their deletion date ([deletion and the purge](../architecture/contexts/tenant.md#deletion-and-the-purge)), carrying out the disable policies of identity providers and taking away the groups no mapping backs any more ([disabling a provider](../architecture/contexts/federation.md#disabling-a-provider), [groups from a provider](../architecture/contexts/federation.md#groups-from-a-provider)), and checking, testing and simulating policy versions for Open Policy Agent ([the policy lifecycle](../architecture/contexts/authorization.md#the-policy-lifecycle)).

Two handlers hear every event. The [audit log](../architecture/contexts/audit.md) makes every event an audit record; the [webhooks context](../architecture/contexts/webhooks.md#how-an-event-reaches-an-endpoint) makes one delivery for each endpoint subscribed to the event's type. A third hears `session.revoked` only: the [OAuth context](../architecture/contexts/oauth.md#which-sessions-which-clients) makes one logout delivery for each client signed in to with the session. A fourth hears `oauth.backchannel_authentication_approved` and `oauth.backchannel_authentication_denied` only: the OAuth context makes [one notification](../architecture/contexts/oauth.md#when-a-client-is-notified) for a request of the ping or push mode. A fifth hears the five event types that raise an [alert](../architecture/contexts/webhooks.md#alerts): the webhooks context records `webhooks.alert_raised` and enqueues an email for each of the tenant's security contacts. All five write in the transaction that marks the event dispatched. An installation without a running worker loses nothing, but its audit log, its webhooks, its logout tokens and its notifications fall behind until a worker runs.

Delivering events and messages works the same way:

- **Loop**: the worker asks for a batch of pending work and handles it. If the batch had work in it, it asks again at once; if it was empty, it pauses for the poll interval. A database error is logged and followed by a pause, never by an exit: the worker waits for the database to come back.
- **Scaling**: any number of workers can run. Each event or message is locked with `FOR UPDATE SKIP LOCKED` while it is handled, so workers never handle the same one together and need no leader.
- **Stopping**: on SIGTERM the worker finishes the batches it is handling and exits with code 0. Work that is interrupted is rolled back and done by another worker later.
- **Health**: `/livez` and `/readyz` on the operations listener, as for the server. Readiness depends on both database connections. It does not depend on the mail server: a mail server that is down delays messages, and they are retried.

Mail delivery runs only when `HODOR_SMTP_URL` is set. Without it the worker says so once when it starts, and messages wait in the queue until a worker with a mail server is started or they expire.

Text messages are delivered only when `HODOR_SMS_PROVIDER` names a [gateway](../architecture/contexts/notification.md#the-gateway), `twilio` or `http`. Without it the worker says so once when it starts, and texts wait in the queue and expire with their codes. A gateway named with a setting missing or malformed stops the worker at its start, with the name of the setting. A worker with a gateway and no mail server sends texts and leaves each email, untried, for a worker that has one, looking at it again a minute later. Issue-190

| Metric | Kind | Labels |
|---|---|---|
| `hodor.outbox.events` | Counter | `outcome`: `delivered`, `failed` |
| `hodor.outbox.passes` | Counter | `outcome`: `ok`, `error` |
| `hodor.notification.messages` | Counter | `outcome`: `sent`, `retrying`, `failed`, `expired` |
| `hodor.notification.text_messages` | Counter | `outcome`: `sent`, `failed`, `expired`; `provider`: `twilio`, `http`. Issue-190 |
| `hodor.notification.passes` | Counter | `outcome`: `ok`, `error` |

Key rotation runs only when `HODOR_SECRET_KEYS` is set, with the same keys as the server: the worker makes the keys, and the server signs with them. Without it the worker says so once when it starts, and no tenant gets a signing key. When the signing keys are made in OpenBao, the worker needs the same [OpenBao settings](keys-in-openbao.md#settings) as the server, and a route to OpenBao. Unlike the other jobs, rotation needs a leader: a pass holds a PostgreSQL advisory lock, and a worker that does not get it skips the pass.

| Metric | Kind | Labels |
|---|---|---|
| `hodor.keys.rotation.passes` | Counter | `outcome`: `ok`, `skipped` (another worker held the lock), `error` |
| `hodor.keys.rotation.changes` | Counter | `change`: `created`, `activated`, `retired` |

The purge of deleted tenants runs only when `HODOR_SECRET_KEYS` is set, since it signs each report with the system tenant's key; without it the worker says so once, and tenants past their deletion date wait, refusing every request. It needs the system tenant, which every installation creates. Like rotation, a pass holds an advisory lock, so one worker purges at a time; a pass purges up to ten tenants, one after the other, every `HODOR_TENANT_PURGE_INTERVAL_MS` (a minute unless told otherwise), and a purge that stops in the middle goes on at the next pass. Each table is emptied of the tenant in one transaction: a tenant with millions of audit records makes one long transaction of `audit.record`, which locks only that tenant's rows. When a tenant's signing keys were made in OpenBao, its report names them: Hodor cannot delete a key there, so delete them in OpenBao once the report is written ([delete a tenant](../guide/tenants/delete-a-tenant.md)).

| Metric | Kind | Labels |
|---|---|---|
| `hodor.tenant.purge.passes` | Counter | `outcome`: `ok`, `skipped` (another worker held the lock), `error` |
| `hodor.tenant.purge.tenants` | Counter | `outcome`: `purged`, `failed` |
| `hodor.tenant.purge.rows` | Counter | — |

A purge that keeps failing logs `tenant purge failed` with the tenant and the code of the error, and is tried again at each pass.

The lifecycle of identity providers runs two jobs. `provider_policies`, every ten seconds, finds the providers disabled with the policy `end_sessions` or `unlink` whose run is not finished, and handles 100 of each provider's people per pass: it ends their sessions and grants and, under `unlink`, removes their links and the groups the provider gave them. `mapped_groups`, every minute, takes away the groups a provider gave through a mapping that was removed since. Each provider's run is locked with `FOR UPDATE SKIP LOCKED` while it is handled, so any number of workers can run; a failure in one tenant is logged as `provider lifecycle failed in a tenant` with the code of the error, and the run goes on from where it stopped at the next pass.

| Metric | Kind | Labels |
|---|---|---|
| `hodor.providers.lifecycle.passes` | Counter | `job`: `provider_policies`, `mapped_groups`; `outcome`: `ok`, `error` |
| `hodor.providers.lifecycle.people` | Counter | `job` |

Policy checks run only when `HODOR_OPEN_POLICY_AGENT_BINARY` is set; the image sets it to the `opa` 1.10.1 binary it carries ([Decision 0026](../decisions/0026-policy-checks-in-a-sandbox.md)). The worker refuses to start with a binary of another version, or of another SHA-256 than `HODOR_OPEN_POLICY_AGENT_BINARY_SHA256` when that is set. Without the binary the worker says so once, versions wait, and none can be published. Like rotation, a pass holds an advisory lock, so only one worker checks at a time. Each run is a child process with an empty environment, a directory of its own and a time limit (`HODOR_POLICY_CHECK_TIME_LIMIT_SECONDS`); its memory is bounded only softly (`HODOR_POLICY_CHECK_MEMORY_MEBIBYTES`), so give the worker container a memory limit, as the chart does, and no route out of its network beyond the database, the mail server and the telemetry collector.

| Metric | Kind | Labels |
|---|---|---|
| `hodor.policy.check.passes` | Counter | `outcome`: `ok`, `skipped`, `error` |
| `hodor.policy.check.done` | Counter | `kind`: `version`, `simulation` |

A growing count of `retrying` messages means the mail server is refusing or unreachable; the reason for each message is in the `last_error` column of `notification.message`.

Webhooks are sent only when `HODOR_SECRET_KEYS` is set, with the same keys as the server, since only they open the secrets deliveries are signed with. Without it the worker says so once, and deliveries wait. Unlike the other loops, the webhook loop sends many deliveries at once (`HODOR_WEBHOOK_CONCURRENCY`) and holds no transaction while an endpoint answers: each delivery is leased for the time limit of an attempt plus one minute, so a worker that stops in the middle of a request leaves it to another after that minute. Any number of workers can run; an endpoint never has more than `HODOR_WEBHOOK_IN_FLIGHT_PER_ENDPOINT` deliveries in flight across all of them. Endpoints are on the internet, chosen by tenants: give the worker a route out to public addresses for them, through the [guarded client's](../security/outbound-http.md) rules, and nothing more. The settings and [bounds](../architecture/contexts/webhooks.md#bounds) are on the context's page.

| Metric | Kind | Labels |
|---|---|---|
| `hodor.webhooks.attempts` | Counter | `outcome`: `delivered`, `retrying`, `set_aside`, `skipped` |
| `hodor.webhooks.passes` | Counter | `outcome`: `ok`, `error` |

A growing count of `set_aside` means an endpoint keeps failing; the deliveries say why (`GET /webhook-deliveries?status=set_aside`).

[Audit streams](../architecture/contexts/webhooks.md#audit-streams) are sent by a loop of their own, with `HODOR_SECRET_KEYS` too, up to 8 at once, one batch of records at a time for each stream so that its records stay in order. A syslog stream connects with TLS to the address the tenant gave, on its own port, usually 6514: give the worker a route out to the tenants' receivers on the ports they use, through the same rules, and nothing more. A stream whose receiver fails holds its place in the audit log, and the tenant's posture reports it; nothing piles up anywhere but the audit log itself.

| Metric | Kind | Labels |
|---|---|---|
| `hodor.audit_streams.attempts` | Counter | `outcome`: `delivered`, `retrying`, `failing`, `skipped` |
| `hodor.audit_streams.passes` | Counter | `outcome`: `ok`, `error` |

A count of `failing` means a tenant's receiver has refused eight batches in a row; the stream says why (`GET /audit-streams`).

The bundles of trust domains are fetched again the same way, on leases, by a loop of their own, eight at once, whether or not `HODOR_SECRET_KEYS` is set: a bundle is public. A bundle that does not read, or an endpoint that fails, leaves the bundle in force as it is, and the trust domain says since when and why. Bundle endpoints are chosen by tenants, like webhook endpoints, and need the same route out. The rules are on the [keys context's page](../architecture/contexts/keys.md#keeping-a-fetched-bundle-current).

| Metric | Kind | Attributes |
|---|---|---|
| `hodor.keys.trust_bundle.fetches` | Counter | `outcome`: `changed`, `unchanged`, `failed`, `skipped` |
| `hodor.keys.trust_bundle.passes` | Counter | `outcome`: `ok`, `error` |

The records of verified domains are looked up again the same way, on leases, by a loop of their own, eight at once, whether or not `HODOR_SECRET_KEYS` is set: each verified domain every 24 hours, and every hour once a check fails; a domain whose record DNS says is missing, or does not match, for 72 hours loses its verification. A lookup that failed, a timeout, a server failure or a refusal, never takes a domain away: the domain keeps its state and is tried every hour. Lookups go to the servers of `HODOR_DNS_RESOLVERS`, or the host's own; give the worker and the server a route to them on port 53, UDP and TCP, and nothing more for DNS. Watch `lookup_failed` in `hodor.tenant.domain_check.checks`: while the resolver fails, no domain is lost, and none whose record was removed is taken away either. When the lookups of more than one tenant fail in one pass, the worker logs one warning, `the DNS resolver failed`, with how many domains and tenants.

| Metric | Kind | Attributes |
|---|---|---|
| `hodor.tenant.domain_check.checks` | Counter | `outcome`: `found`, `record_missing`, `record_mismatch`, `lookup_failed`, `skipped` |
| `hodor.tenant.domain_check.passes` | Counter | `outcome`: `ok`, `error` |

Logout tokens are sent the same way, by a loop of their own, only when both `HODOR_SECRET_KEYS` and `HODOR_PUBLIC_URL` are set: the keys sign the token with the tenant's key, and the public address, the same as the server's, names the issuer. Without either the worker says so once, and logout deliveries wait. A worker sends up to 16 at once and a client never has more than 4 in flight. Back-channel logout addresses are on the internet, chosen by tenants, like webhook endpoints, and need the same route out. The settings and [bounds](../architecture/contexts/oauth.md#bounds) are on the OAuth context's page.

| Metric | Kind | Labels |
|---|---|---|
| `hodor.backchannel_logout.attempts` | Counter | `outcome`: `delivered`, `retrying`, `set_aside`, `skipped` |
| `hodor.backchannel_logout.passes` | Counter | `outcome`: `ok`, `error` |

A growing count of `set_aside` means a client's back-channel logout address keeps failing; `oauth.backchannel_logout_set_aside` in the audit log names the client, and the `last_error` column of `oauth.logout_delivery` says why.

The notifications of backchannel authentication are sent by a loop of their own beside it, with the same settings, under the same conditions, and with the same route out: a client's notification endpoint is on the internet too. In push mode the worker issues the client's tokens itself, with the tenant's keys, as the server's token endpoint would ([push](../architecture/contexts/oauth.md#push)). A notification that a client refuses, with a redirect or a status from `400` to `499` but `408` and `429`, is set aside at once, not tried again.

| Metric | Kind | Labels |
|---|---|---|
| `hodor.backchannel_notification.attempts` | Counter | `outcome`: `delivered`, `retrying`, `set_aside`, `skipped` |
| `hodor.backchannel_notification.passes` | Counter | `outcome`: `ok`, `error` |

`oauth.backchannel_notification_set_aside` in the audit log names the client and the request, and the `last_error` column of `oauth.backchannel_notification` says why.

### The hashes of the audit log kept outside

A tenant's audit records are chained, and the head of the chain lives in the same database. Someone who can write to the database could remove the newest records, or rewrite the whole chain with new hashes, and the chain alone would not show it. So the worker writes the latest hash of each tenant's chain somewhere the database cannot reach, and `hodor-cli audit verify --anchors` compares a chain or an export with what it wrote ([hashes kept outside](../architecture/contexts/audit.md#hashes-kept-outside), [Decision 0112](../decisions/0112-the-audit-log-searched-kept-and-exported.md)).

| Variable | Default | Meaning |
|---|---|---|
| `HODOR_AUDIT_ANCHOR_URL` | empty | Where the hashes go. `file:///path/to/file`: one JSON line is added to the file per tenant whose chain moved, the file made when missing and written to disk before the write counts. `https://…`: the same lines in one `POST` of `application/x-ndjson`, answered with any status from 200 to 299 within 10 seconds. `http://` only to `localhost`, `127.0.0.1` or `[::1]`, for development. Empty: nothing is written, and the worker says so once when it starts |
| `HODOR_AUDIT_ANCHOR_INTERVAL_SECONDS` | `3600` | How often the hashes are written, 60 to 86400 |

Every worker writes, each for itself: with several workers, the same head is written once by each, which does no harm. After a restart a worker writes every tenant's head once, then only those that moved. A write that fails is logged and tried again at the next interval with every head not yet written. The worker refuses to start with an address of another kind, or an interval outside its range.

#### Where to point it

The hashes protect the audit log only from someone who cannot also change them. Point `HODOR_AUDIT_ANCHOR_URL` at a place that the database's users, its administrators and its backups cannot write to, and that keeps what it was given:

| Choice | Set | Why it fits |
|---|---|---|
| A log service that only appends, run by another team or account | `https://logs.example.com/ingest/hodor-audit` | The worker posts each write; nobody who runs the database can remove a line |
| A small service in front of a bucket that keeps every version of an object, or that locks objects for a time | `https://anchors.example.com/hodor` | A rewritten object leaves the earlier version behind |
| A file on a disk the worker writes and a separate process ships elsewhere, such as to a log service | `file:///var/lib/hodor/audit-anchors.ndjson` | Simple; it protects only as well as the shipping does, since a file on the worker's own machine can be changed by whoever controls that machine |

Avoid a file on the database's machine, a table in the same database, or a service whose credentials the database's administrators hold: whoever can rewrite the chain could then rewrite the hashes as well, and `hodor-cli audit verify --anchors` would find nothing. For development, `http://localhost:…` or a `file://` path is enough.

Keep what is written as long as the audit records it protects, and give it to `hodor-cli audit verify --anchors` as one file of JSON lines: a service's records are exported to such a file first.

| Metric | Kind | Labels |
|---|---|---|
| `hodor.audit.anchor.writes` | Counter | `outcome`: `ok`, `error` |
| `hodor.audit.anchor.heads` | Counter | — |

A count of `error` that grows means the newest records are protected only by the database; the worker's log says why.

### Cleanup

Many rows are only useful for a while: a session that ended, a link that was used, a code that expired. The worker removes them, so that the database does not grow forever and holds no more personal data than it needs. Every kind of row below has a **retention**: how long it is kept after it stopped being useful. Then it is removed.

| Kind | Stops being useful when | Retention | What removing it also removes |
|---|---|---|---|
| `sessions` | It was ended, or it expired, idle or absolute | 7 days, or the tenant's own [retention of ended sessions](../architecture/contexts/tenant.md#retention-policy) | — |
| `known_devices` | Last successful sign-in from a [recognized browser](../api/interaction-api.md#recognized-browsers) | 90 days | — |
| `sign_in_history` | A sign-in, step-up or limit refusal was recorded | 90 days unless the tenant sets its own retention | — |
| `sign_ins` | The sign-in in progress expired | 1 day | — |
| `flow_reports` | The run of [report-only](../architecture/contexts/authentication.md#report-only) its record belongs to ended; a run that is no longer the tenant's latest ended at the latest when the next one started (Issue-191) | 30 days | — |
| `pending_links` | The [pending link](../architecture/contexts/federation.md#linking-at-a-sign-in) of a sign-in, waiting for the person to prove their account, expired, ten minutes after it was kept | 0 | — |
| `verification_tokens` | The registration or recovery link was used, replaced or expired | 7 days | — |
| `email_sign_ins` | The code or the link to sign in by email expired. A used one expires ten minutes after it was made, at the latest | 1 day | — |
| `text_message_codes` | The [code by text message](../architecture/contexts/authentication.md#codes-by-text-message), to sign in or to verify a phone number, expired, five minutes after it was made. Issue-190 | 1 day | — |
| `messages` | It was sent, failed or expired. Its contents were already erased | 30 days | — |
| `message_previews` | The [preview of a message](../architecture/contexts/notification.md#the-preview) the console showed expired, five minutes after it was made | 0 | — |
| `webauthn_registrations` | A security key or passkey registration was never finished and expired | 0 | — |
| `authorization_requests` | The request kept while the person signs in expired, or a pushed request was never used within its life | 0 | — |
| `authorization_codes` | The code expired | 1 day | — |
| `revoked_grants` | The grant was revoked | 30 days | Its codes, refresh token families and records of access tokens |
| `refresh_token_families` | The family expired or was revoked | 30 days | Its refresh tokens and records of access tokens |
| `client_assertions` | The remembered `jti` of a client assertion expired | 0 | — |
| `jwt_bearer_assertions` | The remembered `jti` of an assertion of [the JWT bearer grant](../architecture/contexts/oauth.md#the-jwt-bearer-grant) expired, 60 seconds after the assertion's `exp` | 0 | — |
| `consents` | It was withdrawn or expired. The history of consents is kept | 30 days | — |
| `administration_access_tokens` | The access token of the administration interface expired or was revoked | 30 days | — |
| `webhook_deliveries` | The webhook delivery was delivered or set aside | 30 days | — |
| `api_keys` | The API key of a service account or an agent expired or was revoked | 30 days | — |
| `logout_deliveries` | The [logout delivery](../architecture/contexts/oauth.md#deliveries-and-retries) was delivered or set aside | 30 days | — |
| `frontchannel_logouts` | The [frames kept for a signed-out page](../architecture/contexts/oauth.md#kept-on-the-server) expired, 120 seconds after the session ended | 0 | — |
| `dpop_proofs` | The remembered `jti` of a [DPoP proof](../architecture/contexts/oauth.md#dpop) expired, 60 seconds after the proof's `iat` | 0 | — |
| `backchannel_authentication_requests` | The [backchannel authentication request](../architecture/contexts/oauth.md#client-initiated-backchannel-authentication) expired, whatever its state | 1 day | — |
| `device_authorizations` | The [device request](../architecture/contexts/oauth.md#the-device-authorization-grant) expired, whatever its state | 1 day | — |
| `request_counters` | The window of a [counter of requests](../architecture/contexts/tenant.md#limits-on-requests) ended, one minute after it started | 0 | — |
| `idempotency_keys` | The [`Idempotency-Key`](../api/admin-conventions.md#repeating-a-request-safely) of a request to the administration interface passed its 24 hours | 0 | Its kept answer, sealed |
| `resource_locks` | The [lock of a resource](../api/admin-conventions.md#one-change-at-a-time) passed its 30 seconds without being given back, because its server stopped | 0 | — |
| `pending_authorizations` | A sign-in that left for an identity provider never came back | 0, fixed | — |
| `access_tokens` | The access token recorded in the register expired | 0, fixed | — |
| `audit_records` | It is older than the tenant's [retention of audit records](../architecture/contexts/tenant.md#retention-policy). Only tenants that set one; removed from the start of the chain, with [an anchor](../architecture/contexts/audit.md#retention-and-the-anchor) recorded where it is cut | The tenant's, 30 to 3650 days | — |
| `account_deletions` | A person [asked for their account's deletion](../architecture/contexts/identity.md#deletion-asked-by-the-person) and did not sign in before it was due. The person is removed as an administrator removes them, with Hodor as the actor, and [erased](../architecture/contexts/identity.md#erasure) from every context | The tenant's account deletion grace, 0 to 30 days, counted from the request | Everything [erasure](../architecture/contexts/identity.md#erasure) removes |

Removing a row never changes an answer Hodor gives:

- **Nothing that can still be used is removed.** A row is removed only after it stopped being useful, so a retention of 0 removes it at the next pass and no sooner.
- **A row that is gone answers like one that was refused.** A code, a refresh token, a link or a session that is no longer stored is refused as unknown. An access token whose record is gone is [not in force](../architecture/contexts/oauth.md#the-register-of-access-tokens).
- **What is longer means more is remembered.** While a revoked refresh token family is kept, presenting one of its tokens again is recognized as reuse. After that it is simply unknown, and refused all the same.
- **The audit log is removed only where a tenant asked for it**, by `audit_records`, from the start of its chain and through [one function](../architecture/contexts/audit.md#how-a-record-is-removed) that never removes a record younger than the tenant's retention or 30 days. The history of consents is never removed by this job. The record of decisions has [its own retention](../architecture/contexts/authorization.md#the-record-of-decisions).

A retention is changed with `HODOR_CLEANUP_RETENTION_DAYS`, as `kind=days` pairs separated by commas, such as `sessions=30,messages=90`. A kind it does not name keeps its default. The worker refuses to start with a kind it does not know, a kind given twice, a number that is not a whole number of days from 0 to 3650, or a retention for `pending_authorizations`, `access_tokens`, `audit_records` or `account_deletions`, whose retention is each tenant's. A tenant's own retention of `sessions` replaces the installation's for that tenant's sessions.

Each kind is a job of its own, run like the others: it finds the tenants that have something to remove through the platform connection, then removes at most `HODOR_CLEANUP_BATCH_SIZE` rows in each tenant as the application role. A pass that removed a full batch is followed by another at once. Workers need no leader: the rows a pass removes are locked with `FOR UPDATE SKIP LOCKED`, so two workers never remove the same row and each skips what the other holds.

| Metric | Kind | Labels |
|---|---|---|
| `hodor.cleanup.removed` | Counter | `job`: the kind |
| `hodor.cleanup.passes` | Counter | `job`: the kind; `outcome`: `ok`, `error` |

Rows that are never removed today: the counters of failed attempts, which keep the escalation of lockouts, and an authenticator application enrollment that was never confirmed, of which a person has at most one.

## Approximate sign-in location

Location lookup is optional. Use a local city or country database in MaxMind DB format, supplied and updated by the operator. Validate the file before starting Hodor.

```bash
hodor-cli geolocation check --file /srv/hodor/geolocation.mmdb
hodor-cli geolocation check --file /srv/hodor/geolocation.mmdb --address 127.0.0.1
```

The second command returns `unknown` for loopback. Set `HODOR_GEOLOCATION_DATABASE=/srv/hodor/geolocation.mmdb` on each server. On Kubernetes, configure `server.geolocationClaim` in the Helm chart. No IP address is sent to an external service. Migration 0205 adds the optional country and first subdivision to sessions and their history. Coordinates are excluded from both the stored location and API responses.

An unreadable, incompatible or oversized file prevents startup. The maximum is 512 MiB. Allow memory for both snapshots during reload. Replace the file atomically. Every ten minutes, Hodor checks its size and modification time. A failed reload logs a warning and leaves the previous snapshot in service.

## Configuration and secrets

| Kind | Source |
|---|---|
| Static configuration | A file plus environment overrides, validated at startup; the process refuses to start on unknown or invalid keys |
| Bootstrap secrets | Database credentials and the root key reference, from Kubernetes secrets or an external secret store; never in the image or chart values |
| Root key | Wraps the per-tenant data keys, and the signing keys the local provider makes. `HODOR_SECRET_KEYS`, from a secret |
| Signing keys in OpenBao | Optional: the tenants' signing keys made and used in OpenBao, never exported. Its address and Hodor's sign-in: [keys in OpenBao](keys-in-openbao.md) |
| Tenant configuration | In the database, managed through the Admin API or Terraform; not in files |

Nothing tenant-specific is configured through deployment files, so adding a tenant never requires a rollout.

## Database

- A managed PostgreSQL service or an operator-run cluster with synchronous standby in another zone and point-in-time recovery.
- A connection pooler in transaction mode is supported; the adapter uses `SET LOCAL` inside transactions and no session state, which keeps it compatible.
- Separate pools for the server, the worker and platform (cross-tenant) access, each with its own database role.
- A pooled connection is checked when it is handed back to its pool, and checked again before it is handed out only when it has been idle for more than a second: a connection used a moment ago needs no second round trip. After a restart of the database, a request may therefore fail on a connection that was used less than a second before the restart.
- Read replicas are optional and used only for audit search and reporting queries.

## Upgrades

**From 0.7.0 to 0.8.0**, follow the [tenant endpoint migration](tenant-endpoints.md). The issuer changes and migrations 0200 and 0208 rename the built-in sign-in flow in pending transactions. Stop the old servers and workers before the migration. The usual rolling upgrade and image-only rollback below do not apply to this transition.

1. The chart runs `hodor-cli migrate` as a pre-upgrade job. Migrations are *expand* only in the release that introduces them.
2. Server and worker roll out; old and new versions run side by side against the expanded schema.
3. The *contract* migration (dropping what the old version needed) ships in the next release.
4. Some releases ask for a command once the new version runs. The changelog of the release names it, and the installation guides say how to run it.

| Upgrading from | Run once, after the upgrade | Why |
|---|---|---|
| 0.1.0 | `hodor-cli secrets reseal`, with the server's `HODOR_DATABASE_URL` and `HODOR_SECRET_KEYS` | Moves the secrets kept by 0.1.0 under a data key of their tenant, then refuses their old format: [secrets at rest](../security/secrets-at-rest.md#moving-the-secrets-of-an-earlier-version). Until it runs they still open as before |

The server checks the schema version at startup and refuses to run against a schema older than it needs or newer than it understands by more than one release. Rollback within one release is a redeploy of the previous image.

## Backup and disaster recovery

| Item | Approach |
|---|---|
| Database | Continuous write-ahead log archiving and daily base backups; restore rehearsed on a schedule (Requirement-Operations-02) |
| Deleted tenants | A purge removes a tenant from the database, not from its backups: the tenant's rows, its wrapped keys among them, stay in every backup taken before the purge until that backup expires. Keep backups no longer than the promise made to tenants about deletion, and never restore a backup over a database that has purged tenants since, which would bring them back; restore it apart and copy out what is needed |
| Keys | Local provider: wrapped keys are in the database backup; the root key is backed up separately and offline. OpenBao: the database holds only each key's name and public key; the keys are in OpenBao's own backups, and a key lost there cannot sign again |
| Redis | Not backed up; it is rebuildable |
| Policy bundles | Rebuildable from `policy_version`; kept in the database |
| Regional failure | Warm standby region with a replicated database; DNS failover; the same root key reachable from both regions. Active-active across regions is out of scope for v1 |
| Verification | Check readiness, tenant discovery and signing keys, run `hodor-cli audit verify --tenant <slug>` for each tenant, and confirm that the worker can process its backlog |

### Rehearse point-in-time recovery

Run these commands from the repository root with Docker, Python 3 and the pinned Rust toolchain. If Cargo uses a different target directory, set `HODOR_BIN_DIR` to its `debug` subdirectory.

```bash
cargo build --locked -p hodor-cli -p hodor-server
python3 deploy/demo/rehearse_restore.py
```

The script starts a disposable PostgreSQL 17 container on loopback ports. It creates two test tenants, verifies a physical base backup, rotates both signing keys, records a named restore point and writes a marker after that point. It waits for the write-ahead log to reach the archive and stops the source. A fresh data directory recovers from the backup and archived log. The check requires the later marker to be absent, both audit chains to match the originals, the restored server to report readiness and both key sets to be available. The container and its temporary storage are removed on exit.

The job fails if the measured gap between the restore point and simulated loss exceeds five minutes or service verification takes longer than thirty minutes. These measurements describe only the generated test data. Rehearse against a representative backup in an isolated environment before relying on the objectives in production. The build job runs this check. The separate weekly workflow runs at 05:23 UTC on Sundays once installed on the default branch.

### Restore a production tenant database

1. Stop writes, workers and outbound deliveries. Preserve the damaged deployment for investigation. Record the last known good timestamp, timeline, backup ID and audit checkpoints for each tenant.
2. In an isolated network, provision a new database with the same PostgreSQL major version and required extensions. Verify the backup manifest and the availability of archived logs through the selected recovery point. Use the database provider's point-in-time recovery process to restore to a new instance.
3. Restore the original key provider independently. For local keys, supply every key identifier and byte value still required to unwrap data. For OpenBao, restore the original key versions, trust anchors and access policy. A newly generated key cannot read an older backup.
4. Check the database timeline, recovery target, expected migration level and tenant inventory. Reapply purges, revocations and access changes that the restore would undo. Keep external delivery blocked until the restored outbox has been reconciled.
5. Start the matching Hodor release on an isolated endpoint. Check readiness and compare each audit chain to the saved checkpoint. Test sign-in, token issuance, signature validation and one allowed and denied request for a test account. If a check fails, keep traffic off the restored instance and investigate the selected restore point and key versions.
6. Switch traffic to a single writable deployment, resume workers and monitor errors and backlog. Record the actual data loss window and elapsed recovery time. Keep the former primary fenced to prevent conflicting writes.

## Observability

| Signal | Content |
|---|---|
| Metrics | The set in section 20 of the specification, plus outbox lag, job queue depth, hashing queue depth, breaker state per Open Policy Agent binding, key age. Pushed over OTLP to VictoriaMetrics ([Decision 0015](../decisions/0015-observability-stack.md)); no scrape endpoint. Every process names itself with `service.name`, `service.version` and `service.instance.id`, a random identifier made when it starts, so that the series of two replicas never mix; add series up across instances to count for the whole deployment |
| Traces | One trace per request across server, database, Open Policy Agent and outbound calls; worker jobs linked to the originating request by `correlation_id` |
| Logs | JSON to stdout with `tenant_id`, `request_id`, `trace_id`; no bodies, no secrets |
| Dashboards and alerts | Shipped with the chart: authentication failure spike, token error rate, p99 latency, outbox lag, Open Policy Agent unhealthy, key rotation overdue, certificate expiry, database pool saturation |

## Scaling notes

- The server is stateless; any node serves any request. In-memory caches are bounded and invalidated by events (through Redis pub/sub when present, by short time to live otherwise).
- Workers coordinate through `FOR UPDATE SKIP LOCKED`; there is no leader election. Cleanup jobs lock the rows they remove the same way. Key rotation and policy checks need one worker at a time and take a database advisory lock.
- The first bottleneck is password hashing CPU, then database connections. Scale servers for the former, the pooler for the latter.
- Every request of a [limited endpoint](../architecture/contexts/tenant.md#limits-on-requests) costs one more short transaction, which updates the tenant's counter of that endpoint: the requests of one tenant to one endpoint wait on that row in turn. Watch `hodor.http.request_limit.refused` for bounds reached, and raise a ceiling with `HODOR_REQUEST_LIMITS` when people behind one address, such as a company's network, share a bound per address ([Decision 0105](../decisions/0105-limits-on-requests.md)).
- While a tenant runs a version of its sign-in flow in [report-only](../architecture/contexts/authentication.md#report-only), each of its sign-ins writes one more row after it answers, in a short transaction of its own given 100 milliseconds. Watch `hodor.authentication.flow_report.skipped`, by `reason`, for records dropped because the database was slow or failing; no sign-in waits on them.
- Open Policy Agent sidecars scale with the server. Bundle downloads are conditional requests, so thousands of instances are cheap.
