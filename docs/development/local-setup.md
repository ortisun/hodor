# Local setup

How to build Hodor, run its checks and start it on your machine. To only run Hodor and see what it does, the [quick-start](../operations/quick-start.md) is shorter.

## What you need

| Tool | Why |
|---|---|
| Rust, the version pinned in `rust-toolchain.toml` | `rustup` installs it automatically on the first `cargo` command |
| Docker | Integration tests start PostgreSQL and VictoriaMetrics in containers; the development stack runs on Compose |
| `cargo-deny`, `cargo-machete` | License, advisory and unused-dependency checks |
| Node.js 24 or newer, with `npm` | Only to work on [the hosted pages](../architecture/hosted-pages.md) or [the admin console](../architecture/admin-console.md), or to run the browser tests. Building and testing the Rust workspace does not need it, and neither does the development stack, which builds the pages inside the image |

```bash
cargo install cargo-deny cargo-machete
```

## The checks

These are the commands continuous integration runs. Run them before opening a pull request.

```bash
cargo fmt --all --check
```

```bash
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

```bash
cargo test --workspace
```

```bash
cargo deny check
```

```bash
cargo machete
```

The integration tests need Docker running. Each test that touches the database starts its own PostgreSQL container, so the suite needs no setup and leaves nothing behind.

The PostgreSQL adapter embeds the SQL migrations at build time. Cargo watches the whole `migrations/` directory so that adding a file rebuilds the adapter. Rebuild `hodor-cli` before running `migrate` from an existing checkout.

The hosted pages have checks of their own, run from `frontend/auth-ui` after `npm ci`:

```bash
npm run theme-check && npm run lint && npm run typecheck && npm test && npm run build
```

### Running the browser tests

The browser tests drive Chromium against a running stack: they register, read the message in the development mail server, sign in and sign out, as a person would. Start [the development stack](#running-the-development-stack), create the tenant `acme` with open registration ([creating your first tenant](#creating-your-first-tenant)), add [the development identity provider](#the-development-identity-provider) to it, then, from `frontend/auth-ui`:

```bash
npx playwright install chromium
```

```bash
npm run browser-tests
```

`HODOR_URL`, `HODOR_MAIL_URL`, `HODOR_TENANT` and `HODOR_PROVIDER` point the tests at a stack on other ports, at another tenant or at a provider under another alias; they default to `http://localhost:8080`, `http://localhost:8025`, `acme` and `development`. The tests create new people on every run and remove nothing. The tests of signing in by email and of setting up a second factor during a sign-in each make a tenant of their own with `hodor-cli`, `browser-` and eight characters, so that the policy they turn on touches no other test, and the test of the profile page does too, so that its sign-in is not counted against the requests the shared tenant takes from one address, which the other tests use up to near their limit; those tenants are not removed either.

Every run asks for about ten links, and a tenant limits how many may be asked for from one address: fifty in fifteen minutes by default, with waits that grow. After several runs in a row the tests stop before they start and say so. Wait, or create another tenant with open registration and name it in `HODOR_TENANT`.

### The console's browser tests

The admin console has browser tests of its own, which drive Chromium against the console the stack's image serves ([the browser tests](../architecture/admin-console.md#the-browser-tests)). They need the development stack and nothing else: each test makes a tenant of its own, `console-` and eight characters, and its first administrator with `hodor-cli`, and those tenants are not removed. From `frontend/admin-console`:

```bash
npm ci
```

```bash
npx playwright install chromium
```

```bash
npm run browser-tests
```

`HODOR_URL` and `HODOR_MAIL_URL` point the tests at a stack on other ports, and `COMPOSE_FILE` and `COMPOSE_PROJECT_NAME` at a stack started under another Compose project, since the tests run `hodor-cli` in the server's container with `docker compose exec server` and, to stand in for minutes passing, change a sign-in's time in its database with `docker compose exec postgres`. A test that fails keeps its trace; `npx playwright show-report` opens the report.

## Running the development stack

The Compose file in `deploy/docker` builds the image and starts everything Hodor needs:

```bash
docker compose -f deploy/docker/compose.yaml up --build --wait
```

| Service | What it is | Where |
|---|---|---|
| `postgres` | PostgreSQL 17, with the database roles created on first start | internal only |
| `migrate` | Runs `hodor-cli migrate` once and exits | — |
| `system-tenant` | Runs `hodor-cli tenant create-system` once and exits. It creates the system tenant unless it exists | — |
| `server` | `hodor-server`, with the hosted pages. It trusts every private address as a [proxy](../api/api-spec.md#the-client-address), as the Docker installation does, so a forwarded header from this machine or another container is believed. Never do that where the port is reachable from elsewhere | <http://localhost:8080>, health on <http://localhost:9090/readyz> |
| `edge` | A web server in front of the server, as a load balancer would be: it keeps the `X-Forwarded-For` it receives from this machine and adds the address it saw. [The demonstration of Milestone 6](../operations/quick-start.md#the-demonstration-of-milestone-6) goes through it. At its second address it is the server's address for mutual TLS, `HODOR_MTLS_PUBLIC_URL`: it asks for a client certificate without checking it and writes it into `Client-Cert`, which the server reads with `HODOR_CLIENT_IDENTITY_HEADER=client-cert`, and its own certificate is of Caddy's own authority. [The demonstration of Milestone 17](../operations/quick-start.md#the-demonstration-of-milestone-17) presents a certificate there. Since this machine is a trusted proxy too, a request to the server's own port can name any certificate: the stack is for one machine | <http://localhost:8081>, <https://localhost:8444> |
| `worker` | `hodor-worker`, writing the audit log and delivering email, webhooks and audit streams. It waits one second after a webhook's first failed attempt and sets a delivery aside after three, so that [the demonstration of Milestone 8](../operations/quick-start.md#the-demonstration-of-milestone-8) sees it in seconds; in the same way an audit stream is `failing` after three failed attempts, one and then two seconds apart, for [the demonstration of Milestone 22](../operations/quick-start.md#the-demonstration-of-milestone-22) | internal only |
| `mail` | A mail server for development. It accepts every message and delivers none: what Hodor sends can be read in its web page | <http://localhost:8025> |
| `provider` | [The development identity provider](#the-development-identity-provider), which lets anyone sign in as anyone | <http://localhost:9400> |
| `saml-provider` | [The development SAML identity provider](#the-development-saml-identity-provider), which lets anyone sign in as anyone too | <http://localhost:9500> |
| `webhook-receiver` | [The development receiver of webhooks](#the-development-receiver-of-webhooks), which keeps what it is sent | <http://localhost:9600> |
| `syslog-receiver` | [The development syslog receiver](#the-development-syslog-receiver), which takes syslog over TLS from audit streams and shows what it got | <http://localhost:9700> |
| `text-message-receiver` | [The development receiver of text messages](#the-development-receiver-of-text-messages), which answers as Twilio and as a relay do, sends nothing and shows what it got. Issue-190 | <http://localhost:9800> |
| `directory` | [The development directory](#the-development-directory), OpenLDAP with one person in it | internal only |
| `victoriametrics` | Metrics backend; the server and the worker push to it over OTLP | <http://localhost:8428/vmui> |
| `victoriatraces` | Traces backend; the server and the worker push to it over OTLP | <http://localhost:10428/select/vmui> |

If one of those ports is taken on your machine, choose others:

```bash
HODOR_HTTP_PORT=18080 HODOR_EDGE_PORT=18081 HODOR_EDGE_TLS_PORT=18444 HODOR_OPS_PORT=19090 HODOR_VM_PORT=18428 HODOR_TRACES_PORT=20428 HODOR_MAIL_PORT=18025 HODOR_PROVIDER_PORT=19400 HODOR_SAML_PROVIDER_PORT=19500 HODOR_WEBHOOK_RECEIVER_PORT=19600 HODOR_SYSLOG_RECEIVER_PORT=19700 HODOR_TEXT_MESSAGE_RECEIVER_PORT=19800 docker compose -f deploy/docker/compose.yaml up --build --wait
```

Set the same variables for every later `docker compose` command on that stack. The commands on this page pass `--no-deps` to `run`, so that running the command-line tool never restarts a service of the stack.

Stop the stack and delete its data:

```bash
docker compose -f deploy/docker/compose.yaml down -v
```

The credentials in the Compose file and in `deploy/docker/postgres-init.sql` are placeholders for local use. They must never be used anywhere else.

### What works today

A person can register, sign in, sign out and recover a forgotten password, in a browser. With the stack running and a tenant created with open registration (see [creating your first tenant](#creating-your-first-tenant)), `hodor-server` serves [the hosted pages](../architecture/hosted-pages.md) under `/tenants/{slug}/account` and [the interaction interface](../api/interaction-api.md) they call under `/tenants/{slug}/interaction`. The worker delivers the messages to the development mail server, where they can be read at <http://localhost:8025>.

What is still missing around it:

- The pages cover registering, signing in, signing out and recovering a password. Seeing and ending one's sessions is in the interaction interface but has no page yet.
- [The administration interface](../api/admin-api.md) is served under `/tenants/{slug}/api/v1/administration`. Its first administrator and their access token come from `hodor-cli admin bootstrap`; see [the first administrator](#the-first-administrator).
- The session cookie is marked `Secure`. Chromium and Firefox accept that on `http://localhost`; Safari does not, and over plain HTTP on any other host name no browser does. Use `localhost` throughout, not `127.0.0.1`: the links in messages point at `localhost`, and a browser keeps the cookies of the two apart.

See [progress](../product/progress.md) for the full picture.

## Configuration

Every setting is a command-line flag with an environment variable of the same meaning. `--help` on each binary lists them.

### `hodor-server`

| Variable | Default | Meaning |
|---|---|---|
| `HODOR_LISTEN_ADDR` | `0.0.0.0:8080` | Public listener |
| `HODOR_OPS_ADDR` | `127.0.0.1:9090` | Operations listener (health). Keep it off the internet |
| `HODOR_DATABASE_URL` | — (required) | Connection URL of a login role that is a member of `hodor_app` |
| `HODOR_DATABASE_MAX_CONNECTIONS` | `10` | Pool size |
| `HODOR_LOG_FORMAT` | `json` | `json` or `pretty` |
| `HODOR_LOG_FILTER` | `info` | `tracing` filter, for example `info,hodor_oauth=debug` |
| `HODOR_OTLP_TRACES_ENDPOINT` | unset | Full URL of the OTLP/HTTP traces endpoint; unset disables export. For VictoriaTraces: `http://<host>:10428/insert/opentelemetry/v1/traces` |
| `HODOR_OTLP_METRICS_ENDPOINT` | unset | Full URL of the OTLP/HTTP metrics endpoint. For VictoriaMetrics: `http://<host>:8428/opentelemetry/v1/metrics` |
| `HODOR_SHUTDOWN_DRAIN_SECONDS` | `5` | How long to keep serving after a stop signal while readiness fails |
| `HODOR_TRUSTED_PROXIES` | empty | Address ranges of the load balancers and web servers whose forwarded header is read, separated by commas. Empty: the client address is always the connection's. See [the client address](../api/api-spec.md#the-client-address) |
| `HODOR_FORWARDED_HEADER` | `x-forwarded-for` | The header trusted proxies write: `x-forwarded-for` or `forwarded`; `none` reads no forwarded address |
| `HODOR_CLIENT_IDENTITY_HEADER` | empty | The header trusted proxies write the caller's identity into: `client-cert`, `x-forwarded-client-cert` or `l5d-client-id`. Empty: none is read. See [the caller's identity from a proxy](../api/api-spec.md#the-callers-identity-from-a-proxy) |
| `HODOR_GATEWAY_IDENTITIES` | empty | The identities of a service mesh's ingress gateways, SPIFFE identifiers or Linkerd identities, separated by commas. Set: the forwarded address is read only from a request whose caller is one of them. See [behind the proxy of a service mesh](../api/api-spec.md#behind-the-proxy-of-a-service-mesh) |
| `HODOR_PUBLIC_URL` | `http://localhost:8080` | The address people reach this installation at, without a path. Links in messages start with it |
| `HODOR_SECRET_KEYS` | unset | The keys that keep secrets [encrypted at rest](../security/secrets-at-rest.md#root-keys) and wrap the tenants' [signing keys](../architecture/contexts/keys.md#the-local-provider). Unset: no identity provider can be used, and none is offered; the key set is not published and keys cannot be managed |
| `HODOR_KEY_OVERLAP_HOURS` | `24` | How long a replaced signing key stays published when an administrator rotates by hand. See [the rotation policy](../architecture/contexts/keys.md#the-rotation-policy) |
| `HODOR_REFRESH_RETRY_SECONDS` | `10` | How long a refresh token used once is answered again, with the same next token, for a client that lost its answer: 0 to 60, 0 turns it off. See [a retry of the same request](../architecture/contexts/oauth.md#a-retry-of-the-same-request) |
| `HODOR_REQUEST_LIMITS` | empty: every ceiling at its default | Ceilings of [limits on requests](../architecture/contexts/tenant.md#limited-endpoints-and-their-ceilings) that replace the defaults, as `endpoint.bound=count` pairs separated by commas, each a count of requests a minute from 1 to 1,000,000, such as `token.address=1200,interaction.address=5000`. A ceiling it does not name keeps its default. The server refuses to start with an endpoint or a bound it does not know, a bound the endpoint does not have, or a pair given twice. A tenant's own bounds apply only below them |
| `HODOR_DNS_RESOLVERS` | empty | The DNS servers that look up the records of [verified domains](../architecture/contexts/tenant.md#the-resolver), as IP addresses with an optional port separated by commas, such as `10.0.0.2,10.0.0.3:5353`. Empty: the servers of the host's own configuration, `/etc/resolv.conf`. A value that does not read stops the process from starting |
| `HODOR_TENANT_HOST_TARGET` | empty | The name tenants point [their own host](../architecture/contexts/tenant.md#a-tenants-host) at with a `CNAME` record. Empty: no host can be made and no request is resolved by its host |
| `HODOR_TENANT_HOST_PORT` | `443` | The port the web server in front answers tenants' hosts at, written in a host's issuer when it is not 443 |
| `HODOR_MAIL_TENANT_SENDERS` | `off` | `on` lets a tenant name [a sender](../architecture/contexts/notification.md#the-sender) on its verified domain; `off` refuses it with `notification.tenant_senders_not_allowed`. Set the worker's the same |
| `HODOR_DIRECTORY_HOSTS` | empty | The LDAP directories identity providers may name, as `host:port` separated by commas, such as `ldap.example.com:636`. Empty: no directory can be added or used. See [which directories may be used](../architecture/contexts/federation.md#which-directories-may-be-used) |
| `HODOR_OUTBOUND_DEVELOPMENT_HOSTS` | empty | Hosts with ports, separated by commas, that [outbound requests](../security/outbound-http.md#the-exception-for-development) may reach at a private address and over plain HTTP. Never set it anywhere real |
| `HODOR_OPEN_POLICY_AGENT_ADDRESS` | unset | The shared [Open Policy Agent](../architecture/contexts/authorization.md#which-instance-answers) instance, an origin such as `http://localhost:8181`, for policy written by the operator. Unset, and with no tenant's own instance: the engine `open_policy_agent` answers every request as indeterminate |
| `HODOR_OPEN_POLICY_AGENT_TENANT_ADDRESSES` | empty | Instances dedicated to one tenant each, as `tenant-identifier=origin` pairs separated by commas. Policy written by a tenant runs only in an instance of its own |
| `HODOR_OPEN_POLICY_AGENT_TOKEN` | unset | The bearer token Hodor presents to every Open Policy Agent instance |
| `HODOR_OPEN_POLICY_AGENT_REVISION_LAG_SECONDS` | `300` | How long after a tenant publishes a revision an instance may still answer with an older one. After that its decisions are `indeterminate`. See [a lagging instance](../architecture/contexts/authorization.md#a-lagging-instance) |
| `HODOR_PAGES_DIRECTORY` | unset; the image sets `/usr/share/hodor/auth-ui` | The directory holding the built [hosted pages](../architecture/hosted-pages.md#how-the-pages-are-served). Unset: no pages are served. Set to a directory without `index.html`: the server does not start |
| `HODOR_CONSOLE_DIRECTORY` | unset; the image sets `/usr/share/hodor/admin-console` | The directory holding the built [admin console](../architecture/admin-console.md#how-it-is-served). Unset: no console page is served; the console interface is still answered. Set to a directory without `index.html`: the server does not start |
| `HODOR_BREACHED_PASSWORDS_RANGE_URL` | `https://api.pwnedpasswords.com/range/` | Where a new password is looked up in a [list of breached passwords](../architecture/contexts/credential.md#passwords-found-in-breach-lists): an HTTPS address that the first five characters of the SHA-1 of the password are added to, answered as Pwned Passwords answers. Reached through the guarded outbound client |
| `HODOR_BREACHED_PASSWORDS_FILE` | unset | A list file of breached passwords, for an installation without outbound access: SHA-1 hashes in upper-case hexadecimal, one a line, followed or not by `:COUNT`, in ascending order. Set: it is read instead of the range service, and the server does not start if it cannot be read. The development stack sets `deploy/docker/breached-passwords.txt` |
| `HODOR_PASSWORD_HASH_MEMORY_KIBIBYTES` | `19456` | Memory one password hash uses. Raising it makes every password harder to guess offline; existing passwords are re-hashed as their owners sign in |
| `HODOR_PASSWORD_HASH_PASSES` | `2` | Passes over that memory |
| `HODOR_PASSWORD_HASH_LANES` | `1` | Lanes computed in parallel within one hash |
| `HODOR_PASSWORD_HASH_CONCURRENCY` | one per processor core | Password hashes computed at the same time. The memory the server needs for hashing is this number times the memory of one hash |
| `HODOR_PASSWORD_HASH_QUEUE` | four times the concurrency | Requests allowed to wait for a hash. One more is answered "busy, try again" |

### `hodor-worker`

The worker connects to the database twice, with different roles: as a member of `hodor_platform` to find pending work across tenants, and as a member of `hodor_app` to handle each piece of work inside its tenant.

| Variable | Default | Meaning |
|---|---|---|
| `HODOR_DATABASE_URL` | — (required) | Connection URL of a login role that is a member of `hodor_app` |
| `HODOR_PLATFORM_DATABASE_URL` | — (required) | Connection URL of a login role that is a member of `hodor_platform` |
| `HODOR_DATABASE_MAX_CONNECTIONS` | `5` | Size of each of the two pools |
| `HODOR_OPS_ADDR` | `127.0.0.1:9091` | Operations listener (health) |
| `HODOR_OUTBOX_BATCH_SIZE` | `100` | Most events handled per pass |
| `HODOR_OUTBOX_POLL_INTERVAL_MS` | `500` | Pause between passes when there is nothing to deliver |
| `HODOR_SMTP_URL` | unset | Where to send mail: `smtps://user:password@host:465` for an encrypted connection, `smtp://user:password@host:587?tls=required` to encrypt after connecting. Plain `smtp://host:25` does not encrypt and is for development only. Unset: no mail is delivered and messages wait |
| `HODOR_MAIL_FROM` | — (required with `HODOR_SMTP_URL`) | The address messages are sent from, for example `Hodor <no-reply@example.com>` |
| `HODOR_MAIL_TENANT_SENDERS` | `off` | `on` sends a tenant's messages from [its own sender](../architecture/contexts/notification.md#the-sender) while it holds the sender's domain verified; set it on the server too |
| `HODOR_MAIL_BATCH_SIZE` | `50` | Most messages handled per pass |
| `HODOR_MAIL_POLL_INTERVAL_MS` | `1000` | Pause between passes when there is no message to deliver |
| `HODOR_SMS_PROVIDER` | unset | The [gateway of text messages](../architecture/contexts/notification.md#the-gateway): `twilio` or `http`. Unset: no text message is sent, and the codes wait and expire. Issue-190, as the settings below |
| `HODOR_SMS_FROM` | unset | The sender: a number in E.164, or a name of letters and digits where the countries texted allow one. Required for `twilio` unless `HODOR_SMS_TWILIO_MESSAGING_SERVICE` is set |
| `HODOR_SMS_TWILIO_ACCOUNT`, `HODOR_SMS_TWILIO_KEY`, `HODOR_SMS_TWILIO_SECRET` | — (required with `twilio`) | The Twilio account's identifier, an API key of it and the key's secret |
| `HODOR_SMS_TWILIO_MESSAGING_SERVICE` | unset | A messaging service of the account, used instead of `HODOR_SMS_FROM` |
| `HODOR_SMS_TWILIO_URL` | `https://api.twilio.com` | Twilio's address; the development stack points it at its receiver |
| `HODOR_SMS_HTTP_URL`, `HODOR_SMS_HTTP_TOKEN` | — (required with `http`) | The HTTPS address of the operator's relay, and the bearer token Hodor presents to it |
| `HODOR_CLEANUP_INTERVAL_MS` | `60000` | Pause between passes of [the cleanup jobs](../operations/deployment.md#cleanup), which remove rows that stopped being useful |
| `HODOR_CLEANUP_RETENTION_DAYS` | empty | Retentions that differ from the defaults, as `kind=days` pairs separated by commas, such as `sessions=30,messages=90`. See [cleanup](../operations/deployment.md#cleanup) |
| `HODOR_CLEANUP_BATCH_SIZE` | `500` | Most rows a cleanup job removes in one tenant per pass |
| `HODOR_AUDIT_ANCHOR_URL` | empty | Where the latest hash of each tenant's audit chain is written: a `file://` path or an `https://` address. See [the hashes of the audit log kept outside](../operations/deployment.md#the-hashes-of-the-audit-log-kept-outside) |
| `HODOR_AUDIT_ANCHOR_INTERVAL_SECONDS` | `3600` | How often those hashes are written, 60 to 86400 |
| `HODOR_SECRET_KEYS` | unset | The same keys as the server's. Unset: [keys do not rotate](../architecture/contexts/keys.md#two-workers-one-rotation), no tenant gets a signing key, no webhook, [audit stream](../architecture/contexts/webhooks.md#audit-streams), logout token or [backchannel notification](../architecture/contexts/oauth.md#ping-and-push) is sent, and no deleted tenant is [purged](../architecture/contexts/tenant.md#deletion-and-the-purge), since its report could not be signed |
| `HODOR_PUBLIC_URL` | unset | The same address as the server's, without a path. It names the issuer of [logout tokens](../architecture/contexts/oauth.md#back-channel-logout) and of pushed tokens. Unset: no logout token and no backchannel notification is sent |
| `HODOR_KEY_ROTATION_DAYS`, `HODOR_KEY_PUBLICATION_HOURS`, `HODOR_KEY_OVERLAP_HOURS` | `90`, `24`, `24` | [The rotation policy](../architecture/contexts/keys.md#the-rotation-policy): how long a signing key signs, how long its successor is published before it signs, how long it stays published after |
| `HODOR_KEY_ROTATION_INTERVAL_MS` | `600000` | Pause between passes of the rotation job |
| `HODOR_TENANT_PURGE_INTERVAL_MS` | `60000` | Pause between passes of [the purge](../architecture/contexts/tenant.md#deletion-and-the-purge), which removes the data of tenants past their deletion date. The development stack sets `5000`, so that [the demonstration of Milestone 21](../operations/quick-start.md#the-demonstration-of-milestone-21) reads a report within seconds |
| `HODOR_OPEN_POLICY_AGENT_BINARY` | unset; the image sets `/usr/local/bin/opa` | The `opa` 1.10.1 binary that [checks, tests and simulates policy versions](../architecture/contexts/authorization.md#what-the-worker-runs). The worker does not start with one of another version. Unset: no version is checked, so none can be published |
| `HODOR_OPEN_POLICY_AGENT_BINARY_SHA256` | unset | The SHA-256 the binary must have, as 64 hexadecimal digits. Unset: only its version is checked |
| `HODOR_POLICY_CHECK_TIME_LIMIT_SECONDS` | `30` | The longest one run of the binary may take; a version whose run takes longer is rejected |
| `HODOR_POLICY_CHECK_MEMORY_MEBIBYTES` | `256` | What `GOMEMLIMIT` asks a run to stay under. The hard bound is the worker container's memory limit |
| `HODOR_POLICY_CHECK_INTERVAL_MS` | `2000` | Pause between passes of the policy check job |
| `HODOR_WEBHOOK_MAX_ATTEMPTS` | `8` | [Attempts](../architecture/contexts/webhooks.md#deliveries) before a webhook delivery is set aside, 1 to 20 |
| `HODOR_WEBHOOK_FIRST_RETRY_MS` | `30000` | The wait after a delivery's first failed attempt; each next wait is twice as long, up to one hour |
| `HODOR_WEBHOOK_TIME_LIMIT_SECONDS` | `10` | The longest one attempt may take, 1 to 30 |
| `HODOR_WEBHOOK_IN_FLIGHT_PER_ENDPOINT` | `4` | Deliveries leased at once to one endpoint, across every worker, 1 to 32 |
| `HODOR_WEBHOOK_CONCURRENCY` | `32` | Deliveries this worker sends at once, 1 to 256 |
| `HODOR_WEBHOOK_POLL_INTERVAL_MS` | `1000` | Pause between passes when no delivery is due, and when no [audit stream](../architecture/contexts/webhooks.md#audit-streams) is |
| `HODOR_AUDIT_STREAM_MAX_ATTEMPTS` | `8` | Failed attempts in a row before an audit stream is [failing](../architecture/contexts/webhooks.md#order-retries-and-the-streams-place), 1 to 20 |
| `HODOR_AUDIT_STREAM_FIRST_RETRY_MS` | `30000` | The wait after a stream's first failed attempt; each next wait is twice as long, up to one hour |
| `HODOR_AUDIT_STREAM_TIME_LIMIT_SECONDS` | `10` | The longest one attempt of a stream may take, 1 to 30 |
| `HODOR_AUDIT_STREAM_BATCH_SIZE` | `100` | Records a stream sends at a time, 1 to 1000 |
| `HODOR_DNS_RESOLVERS` | empty | As for the server: the DNS servers that check [verified domains](../architecture/contexts/tenant.md#checking-again) again |
| `HODOR_TENANT_HOST_PORT` | `443` | As for the server: written in the issuer of a logout token or a notification made on a tenant's host |
| `HODOR_DOMAIN_CHECK_POLL_INTERVAL_MS` | `60000` | Pause between passes when no verified domain is due to be checked again |
| `HODOR_TRUST_BUNDLE_POLL_INTERVAL_MS` | `5000` | Pause between passes when no [trust bundle](../architecture/contexts/keys.md#keeping-a-fetched-bundle-current) is due to be fetched |
| `HODOR_BACKCHANNEL_LOGOUT_MAX_ATTEMPTS` | `8` | [Attempts](../architecture/contexts/oauth.md#deliveries-and-retries) before a logout delivery, or a [backchannel notification](../architecture/contexts/oauth.md#notifications-and-retries), is set aside, 1 to 20. The four `HODOR_BACKCHANNEL_LOGOUT_*` settings apply to both |
| `HODOR_BACKCHANNEL_LOGOUT_FIRST_RETRY_MS` | `30000` | The wait after a logout delivery's first failed attempt; each next wait is twice as long, up to one hour |
| `HODOR_BACKCHANNEL_LOGOUT_TIME_LIMIT_SECONDS` | `10` | The longest one attempt may take, 1 to 30 |
| `HODOR_BACKCHANNEL_LOGOUT_POLL_INTERVAL_MS` | `1000` | Pause between passes when no logout delivery is due |
| `HODOR_OUTBOUND_DEVELOPMENT_HOSTS` | empty | As for the server: hosts with their ports that webhooks, audit streams, logout tokens, backchannel notifications and bundle endpoints may reach without the address check, and over plain HTTP but for a syslog stream, which is always TLS. Never set anywhere real |
| `HODOR_LOG_FORMAT`, `HODOR_LOG_FILTER`, `HODOR_OTLP_TRACES_ENDPOINT`, `HODOR_OTLP_METRICS_ENDPOINT` | as for the server | Telemetry |

### `hodor-cli`

| Command | Variable | Meaning |
|---|---|---|
| `migrate` | `HODOR_DATABASE_OWNER_URL` (required) | Applies pending migrations as the role that owns the schema |
| `tenant create`, `tenant create-system`, `tenant list`, `tenant suspend`, `tenant reactivate`, `tenant delete`, `tenant cancel-deletion`, `tenant purge-report` | `HODOR_DATABASE_URL` (required) | Manage tenants as a member of `hodor_app`. See [the tenant context](../architecture/contexts/tenant.md#command-line-tool) |
| `tenant domains`, `tenant claim-domain`, `tenant verify-domain`, `tenant release-domain` | `HODOR_DATABASE_URL` (required); `HODOR_DNS_RESOLVERS` for `verify-domain` | Manage a tenant's [verified domains](../architecture/contexts/tenant.md#verified-domains) |
| `tenant host`, `tenant hosts` | `HODOR_DATABASE_URL` (required) | Make, read and remove a tenant's [host](../architecture/contexts/tenant.md#a-tenants-host), and list every host of the installation for the web server in front |
| `tenant message-template`, `tenant message-sender` | `HODOR_DATABASE_URL` (required); `HODOR_MAIL_TENANT_SENDERS` for `message-sender` | Read, write, preview and remove a tenant's versions of the templates, and set its sender ([the command-line tool](../architecture/contexts/notification.md#command-line-tool)) |
| `admin bootstrap --tenant <slug> --email <address>` | `HODOR_DATABASE_URL` (required) | Makes a user an administrator of a tenant, creating the user if needed, and prints an access token for [the administration interface](../api/admin-api.md#the-first-administrator) |
| `audit verify --tenant <slug> [--anchors <file>]`, `audit verify --file <export> [--anchors <file>]`, `audit export --tenant <slug> [--from <sequence>] [--to <sequence>]` | `HODOR_DATABASE_URL` (required, except for `verify --file`) | Checks a tenant's chain of audit records from its anchor, or an export without the database, against the hashes kept outside when `--anchors` names their file, and exits non-zero if a record was changed, removed or inserted; writes a run of the chain as NDJSON to standard output. See [the audit context](../architecture/contexts/audit.md#verifying) |
| `provider add`, `provider change`, `provider list`, `provider disable`, `provider enable` | `HODOR_DATABASE_URL` and `HODOR_SECRET_KEYS` (required); `HODOR_DIRECTORY_HOSTS` for a directory | Manage a tenant's [identity providers](../architecture/contexts/federation.md#identity-providers). `provider add` reads the client secret from `HODOR_PROVIDER_CLIENT_SECRET`, never from an argument, so that it does not show in the list of processes or in the history of a shell. A SAML provider (`--kind saml`) has no secret; it takes `--sign-on-address`, `--certificate` with the certificate's PEM, which is not secret, and optionally `--email-attribute` and `--name-attribute`. A directory or a SAML provider takes `--claim-attribute claim=attribute` once per [standard claim](../architecture/contexts/federation.md#claim-attributes) it gives, such as `--claim-attribute given_name=givenName`. An Apple provider (`--kind apple`) takes `--team-id` and `--key-id`, and reads Apple's private key, the `.p8` file's text, from `HODOR_PROVIDER_CLIENT_SECRET`, which hands it to the key provider ([add Sign in with Apple](../guide/identity-providers/add-sign-in-with-apple.md)). A Microsoft provider of several organizations (`--kind microsoft`) takes `--allowed-tenant` once per Microsoft tenant it lets in, or `--any-tenant` ([add Microsoft accounts](../guide/identity-providers/add-microsoft-accounts.md)). `--kind facebook` and `--kind linkedin` take nothing more, and their issuer may be left out; a Facebook provider creates nobody, and neither trusts email ([add Facebook](../guide/identity-providers/add-facebook.md), [add LinkedIn](../guide/identity-providers/add-linkedin.md)). GitLab is the default kind, `openid_connect`, with its issuer ([add GitLab](../guide/identity-providers/add-gitlab.md)). A provider of any kind takes `--custom-attribute name=claim` once per [custom attribute](../architecture/contexts/federation.md#custom-attributes-from-a-provider) it gives, such as `--custom-attribute department=departmentNumber`. A provider of any kind takes `--automatic-linking-domain <name>` once per [automatic linking domain](../architecture/contexts/federation.md#automatic-linking). It takes `--on-disable keep\|end_sessions\|unlink`, its [disable policy](../architecture/contexts/federation.md#disabling-a-provider); `--precedence <field>=provider\|person\|once` once per field it [keeps up to date](../architecture/contexts/federation.md#keeping-a-person-up-to-date), such as `--precedence custom_attributes.department=provider`; and `--group-mapping <claim> <value> <group>` once per [group mapping](../architecture/contexts/federation.md#groups-from-a-provider), three arguments, the group by its identifier or its name, such as `--group-mapping memberOf 'cn=finance,ou=groups,dc=example,dc=com' finance`. `provider change --tenant <slug> --alias <alias>` changes those four settings of a provider that exists and nothing else: each option given replaces its list or its value whole, and `--no-automatic-linking-domains`, `--no-precedence` and `--no-group-mappings` empty a list. `provider disable` takes `--policy keep\|end_sessions\|unlink`, the provider's own disable policy unless given, and prints the run it started, which the worker applies. `provider list` shows the metadata address of a SAML provider, to give the identity provider, and for each provider a line `on-disable <policy>`, a line `precedence <field>=<precedence>…` or `precedence -`, a line `group-mappings <count>`, and while a policy is applied, `policy-run <policy> <people reached> since <time>` |
| `user claims --tenant <slug> --user <id or login>` | `HODOR_DATABASE_URL` (required) | Gives, changes and prints a person's [standard claims](../architecture/contexts/identity.md#standard-claims) |
| `user attributes --tenant <slug> --user <id or login>` | `HODOR_DATABASE_URL` (required) | Sets with `--set <name>=<value>`, clears with `--unset <name>`, and prints a person's [custom attributes](../architecture/contexts/identity.md#custom-attributes) |
| `attribute define`, `attribute list`, `attribute remove` | `HODOR_DATABASE_URL` (required) | Manage the tenant's [schema of custom attributes](../architecture/contexts/identity.md#the-schema). See [the command-line tool](../architecture/contexts/identity.md#command-line-tool) |
| `user list`, and the `list` of groups, organizations, applications, clients, service accounts, agents, providers and custom attributes | `HODOR_DATABASE_URL` (required) | Read a list with `--filter <field>=<value>`, `--search <text>` and `--sort <field>` or `--sort=-<field>`, as [the lists](../api/admin-conventions.md#lists) of the administration interface are read |
| `keys list`, `keys rotate`, `keys revoke` | `HODOR_DATABASE_URL` and `HODOR_SECRET_KEYS` (required); `HODOR_KEY_OVERLAP_HOURS` | Look at a tenant's key versions (`--key-set sig`, `enc` or `data`), rotate its signing key at once (`--algorithm`, ES256 unless given) or one of its encryption keys (`--algorithm rsa-oaep-256` or `ecdh-es`) and revoke a version (`--version`, `--reason`). See [rotating and revoking by hand](../architecture/contexts/keys.md#rotating-and-revoking-by-hand) |
| `secrets generate-key` | — | Prints a new key for `HODOR_SECRET_KEYS`. See [secrets at rest](../security/secrets-at-rest.md#root-keys) |
| `policy draft`, `validate`, `test`, `simulate`, `publish`, `rollback`, `status`, `versions`, `show` | `HODOR_DATABASE_URL` (required); `HODOR_OPEN_POLICY_AGENT_SIGNING_KEY_FILE` and `HODOR_OPEN_POLICY_AGENT_SIGNING_KEY_ID` for `publish` and `rollback` | [The policy lifecycle](../architecture/contexts/authorization.md#the-policy-lifecycle) of a tenant. `validate`, `test` and `simulate` wait for the worker, which needs `HODOR_OPEN_POLICY_AGENT_BINARY`; `--wait 0` does not wait |
| `probe` | — | Requests a health endpoint (`--addr`, `--path`) and exits non-zero unless it answers 200. Used by container health checks, since the image has no shell |

### Creating your first tenant

With the development stack running:

```bash
docker compose -f deploy/docker/compose.yaml run --rm --no-deps --entrypoint /usr/local/bin/hodor-cli -e HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor server tenant create --slug acme --name "Acme" --open-registration
```

The tenant's pages are then at <http://localhost:8080/tenants/acme/account>. `--open-registration` lets anyone register in it; without it only administrators create users, through [the administration interface](../api/admin-api.md).

### Registering your first person

1. Open <http://localhost:8080/tenants/acme/account/register> and give an address, for example `ana@example.com`.
2. Open the development mail server at <http://localhost:8025>, read the message and follow its link.
3. Choose a password of 12 characters or more.
4. Sign in with the address and the password.

The same can be done without a browser, with the requests of [the interaction interface](../api/interaction-api.md#registering-and-recovering-a-password).

### The development identity provider

The stack has an identity provider of its own, `deploy/dev-provider/provider.mjs`: one file for Node.js with no dependencies. It speaks enough OpenID Connect for Hodor to sign people in through it, and **it lets anyone sign in as anyone**: its sign-in page asks who you would like to be, and whether it should vouch for the address. It is there to try signing in through a provider and to test it, and has no other use.

Add it to a tenant:

```bash
docker compose -f deploy/docker/compose.yaml run --rm --no-deps --entrypoint /usr/local/bin/hodor-cli -e HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor -e HODOR_PROVIDER_CLIENT_SECRET=development-client-secret server provider add --tenant acme --alias development --name "Development provider" --issuer http://provider:9400 --client-id hodor
```

The sign-in page of the tenant, <http://localhost:8080/tenants/acme/account/sign-in>, then offers "Continue with Development provider".

Two things in the Compose file make this work, and neither belongs anywhere real:

- `HODOR_OUTBOUND_DEVELOPMENT_HOSTS` names the provider, which is at a private address over plain HTTP. Without it Hodor [refuses to call it](../security/outbound-http.md#the-exception-for-development) and refuses its issuer.
- `HODOR_SECRET_KEYS` holds a key written in the repository.

Hodor reaches the provider as `provider:9400`; a browser reaches it as `localhost:9400`. That is why the provider is told both addresses.

**It also answers as GitLab, LinkedIn and Facebook do**, each under a path of its own, with the shapes their documentation gives: the descriptions, the keys, the tokens and the answers, and the quirks [the federation context](../architecture/contexts/federation.md#signing-in-with-linkedin) writes down. They let anyone sign in as anyone too, and are what the demonstration of external identities signs in through.

| Shaped like | Kind and issuer | What is like the real one |
|---|---|---|
| A self-managed GitLab instance with a path | `openid_connect`, `http://provider:9400/gitlab` | Its description at `/gitlab/.well-known/openid-configuration`, keys of RSA with `use` and `alg`, PKCE, the nonce, a numeric `sub`, `sub_legacy`, `email_verified` and `groups_direct` |
| LinkedIn | `linkedin`, `http://provider:9400/linkedin/oauth` | Its description names no way to present the secret, and the token endpoint, `/linkedin/oauth/v2/accessToken`, accepts it only in the body; its keys name no `use` and no `alg`; its ID token has no nonce; PKCE is not taken |
| Facebook | `facebook`, `http://provider:9400/facebook` | The login dialog at `/facebook/v27.0/dialog/oauth`, the code exchanged at `/facebook/v27.0/oauth/access_token`, and `/facebook/v27.0/me`, which answers only with the access token and its `appsecret_proof`, and has no `email_verified` |

Each is added as the development provider is, with its kind and issuer, the client identifier `hodor` and the secret `development-client-secret`. GitLab's and LinkedIn's sign-in pages are at `localhost:9400`, from their descriptions. Facebook's login dialog is at its issuer, which a browser on the machine reaches only once the name `provider` points at `127.0.0.1`, as a line in `/etc/hosts` makes it.

### The development directory

The stack also has an LDAP directory, `directory`: OpenLDAP with one person in it, `dora`, whose password is `dora-directory-password`. It is for trying a sign-in through a directory and for the browser tests, and has no other use. It is not reachable from outside the stack.

Add it to a tenant:

```bash
docker compose -f deploy/docker/compose.yaml run --rm --no-deps --entrypoint /usr/local/bin/hodor-cli -e HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor -e HODOR_PROVIDER_CLIENT_SECRET=readonly-password server provider add --tenant acme --alias directory --kind ldap --name "Company directory" --issuer ldap://directory:389 --client-id cn=readonly,dc=example,dc=org --base ou=people,dc=example,dc=org --filter "(uid={identifier})" --trust-email
```

The sign-in page then offers "Continue with Company directory". The Compose file names the directory in `HODOR_DIRECTORY_HOSTS` and, since it answers in the clear, in `HODOR_OUTBOUND_DEVELOPMENT_HOSTS`; neither belongs anywhere real.

### The development SAML identity provider

The stack has a SAML identity provider of its own as well, `deploy/dev-saml-provider/saml-provider.mjs`, one file for Node.js with no dependencies. Like the other, **it lets anyone sign in as anyone**. It signs its responses with a key that is written in the repository, beside its certificate, and so is good for nothing but development. It takes the audience, the destination and the request to answer from each request Hodor sends it, so it works with any tenant, alias and port. Only the browser talks to it, at `localhost:9500`, or the port in `HODOR_SAML_PROVIDER_PORT`; the single sign-on address given to Hodor names that port.

Add it to a tenant:

```bash
docker compose -f deploy/docker/compose.yaml run --rm --no-deps --entrypoint /usr/local/bin/hodor-cli -e HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor server provider add --tenant acme --alias corp --kind saml --name "Development SAML provider" --issuer urn:hodor:development-saml-provider --sign-on-address http://localhost:9500/sso --certificate "$(cat deploy/dev-saml-provider/certificate.pem)" --trust-email
```

The sign-in page then offers "Continue with Development SAML provider". The Compose file names `localhost:9500` in `HODOR_OUTBOUND_DEVELOPMENT_HOSTS`, which lets its single sign-on address be plain HTTP; that does not belong anywhere real either. Hodor's metadata for it is at <http://localhost:8080/tenants/acme/interaction/sign-in/providers/corp/saml/metadata>.

### The development receiver of webhooks

The stack has a receiver of webhooks, `deploy/dev-webhook-receiver/receiver.mjs`, one file for Node.js with no dependencies. It answers every `POST` with `204` and keeps the last 500 it got, with their headers and bodies, and `GET /received` shows them as JSON, the oldest first; `?path=<path>` keeps those sent to one path, and `?webhook-id=<id>` those of one event. It checks nothing: checking the signature is the receiver's part that [the demonstration of Milestone 8](../operations/quick-start.md#the-demonstration-of-milestone-8) plays. It keeps the logout tokens the worker posts to an application's back-channel logout address in the same way, a form rather than JSON: [the demonstration of Milestone 9](../operations/quick-start.md#the-demonstration-of-milestone-9) gives its two applications addresses there, `http://webhook-receiver:9600/<tenant>/<application>`, and checks the tokens itself. It also keeps what a `PUT` gives it and answers that to every `GET` of the same path, with the type `application/oauth-authz-req+jwt`, keeping the last 500 paths; `GET /fetched` shows those `GET`s, the oldest first, each with its path, its `accept` header and when it came, and `?path=<path>` keeps those of one path. [The demonstration of Milestone 13](../operations/quick-start.md#the-demonstration-of-milestone-13) keeps its applications' request objects there, at `http://webhook-receiver:9600/request-objects/<run>/<application>/`, and reads what Hodor fetched. [The demonstration of Milestone 19](../operations/quick-start.md#the-demonstration-of-milestone-19) gives a client of backchannel authentication its notification endpoint there, and reads the `authorization` header the receiver keeps beside the others, which holds the client's bearer token. Hodor reaches it as `webhook-receiver:9600`, which the Compose file names in `HODOR_OUTBOUND_DEVELOPMENT_HOSTS` of the server and the worker; a browser or a script on this machine reaches it as `localhost:9600`, or the port in `HODOR_WEBHOOK_RECEIVER_PORT`.

Register it for a tenant:

```bash
docker compose -f deploy/docker/compose.yaml run --rm --no-deps --entrypoint /usr/local/bin/hodor-cli -e HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor server webhook add --tenant acme --url http://webhook-receiver:9600/hodor --event session.started
```

The command prints the endpoint's secret once. The service `server` already holds the stack's `HODOR_SECRET_KEYS` and development exception, which the command needs.

### The development syslog receiver

The stack has a syslog receiver, `deploy/dev-syslog-receiver/receiver.mjs`, one file for Node.js with no dependencies, for the [audit streams](../architecture/contexts/webhooks.md#audit-streams) of the format `syslog`. It listens for TLS on port 6514, reachable from inside the stack only, as `syslog-receiver:6514`, with a certificate for that name signed by a certificate authority of its own, both written in `deploy/dev-syslog-receiver` with their keys: anyone can sign with them, so they belong nowhere real. It reads the messages framed by octet counting, as RFC 5425 says, and keeps the last 5000 in memory, which a restart forgets. `GET /received` on its other port shows them as JSON, the oldest first, each with the `tenant_id` and `sequence` of its structured data, the record its message carries, read as JSON, and the message as it came; `?tenant_id=<tenant>` keeps those of one tenant. It checks nothing else. Hodor reaches it as `syslog-receiver:6514`, which the Compose file names in `HODOR_OUTBOUND_DEVELOPMENT_HOSTS` of the server and the worker; a script on this machine reads what it got at `localhost:9700`, or the port in `HODOR_SYSLOG_RECEIVER_PORT`. [The demonstration of Milestone 22](../operations/quick-start.md#the-demonstration-of-milestone-22) streams a tenant's audit log to it, stops it, and starts it again.

Stream a tenant's audit log to it, trusting its certificate authority alone:

```bash
docker compose -f deploy/docker/compose.yaml run --rm --no-deps --entrypoint /usr/local/bin/hodor-cli -e HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor -v "$PWD/deploy/dev-syslog-receiver:/receiver:ro" server webhook add-stream --tenant acme --format syslog --address syslog-receiver:6514 --certificate-authority /receiver/certificate-authority.pem
```

Then read what it got at <http://localhost:9700/received>.

### The development receiver of text messages

The stack has a receiver of text messages, `deploy/dev-text-message-receiver/receiver.mjs`, one file for Node.js with no dependencies, standing in for [the gateway](../architecture/contexts/notification.md#the-gateway). It answers `POST /2010-04-01/Accounts/{account}/Messages.json` as Twilio does, `201` with a message identifier, and `POST /relay` as an operator's relay does, `202`; it sends nothing. A number that ends in `0000` is answered as a number that cannot receive texts, Twilio's error `21211` or the relay's `422`, so that a refusal can be seen. It keeps the last 500 texts in memory, and `GET /received` shows them as JSON, the oldest first, each with its number, its sender and its body; `?to=<number>` keeps those sent to one number, written in E.164 with `%2B` for the `+`.

The Compose file sets the worker's `HODOR_SMS_PROVIDER=twilio`, `HODOR_SMS_TWILIO_URL=http://text-message-receiver:9800` and development values for the account, the key and the sender, and names `text-message-receiver:9800` in `HODOR_OUTBOUND_DEVELOPMENT_HOSTS`, which lets it be plain HTTP; none of that belongs anywhere real. A script on this machine reads what it got at `localhost:9800`, or the port in `HODOR_TEXT_MESSAGE_RECEIVER_PORT`.

Turn phone numbers on for a tenant, add a number from the security page, then read the code:

```bash
docker compose -f deploy/docker/compose.yaml run --rm --no-deps --entrypoint /usr/local/bin/hodor-cli -e HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor server tenant text-messages --slug acme --phone-numbers on --second-factor on --country 55
curl -s 'http://localhost:9800/received?to=%2B5511912345678'
```

### The first administrator

Make someone an administrator of the tenant and get an access token for them:

```bash
docker compose -f deploy/docker/compose.yaml run --rm --no-deps --entrypoint /usr/local/bin/hodor-cli -e HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor server admin bootstrap --tenant acme --email ana@example.com
```

Use the token it prints to call the administration interface, for example to list the tenant's users:

```bash
curl -s http://localhost:8080/tenants/acme/api/v1/administration/users -H 'Authorization: Bearer <the token>'
```

The token lives for an hour. Running the command again gives a new one.

## Database roles

Hodor never connects as the owner of its tables. See [multi-tenancy](../architecture/multi-tenancy.md#isolation-by-layer) for why.

| Role | Kind | Used by |
|---|---|---|
| Schema owner | Login | `hodor-cli migrate` only |
| `hodor_app` | Group, no login | Row-level security applies; sees one tenant at a time |
| `hodor_platform` | Group, no login | Cross-tenant jobs; sees all tenants |
| A login role in `hodor_app` | Login | `hodor-server`, and `hodor-worker` when it handles an event |
| A login role in `hodor_platform` | Login | `hodor-worker` when it looks for pending work |

The migrations create the two group roles if they are missing. Login roles are created by whoever operates the database; `deploy/docker/postgres-init.sql` shows how.
