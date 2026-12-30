# Test environments

For a separate identity server with a real SAML login, use [SAML with Keycloak](#saml-with-keycloak).

The two general-purpose environments below provide a tenant, a person with a password and an administrator with a token. They run alongside the [development stack](local-setup.md#running-the-development-stack) on separate ports. Use them to try Hodor by hand, run browser tests and demonstrations, or check an installation package.

> **Not for anything real.** Every password and key in them is written in the repository, and the identity providers let anyone sign in as anyone. They speak plain HTTP on `localhost`.

| Environment | What runs | For | Script |
|---|---|---|---|
| **Docker** | The [development stack](local-setup.md#running-the-development-stack) as the Compose project `hodor-test`: PostgreSQL, the server, the worker, the mail server, the metrics and traces, and the three development providers | Trying Hodor by hand, with every way of signing in; the browser tests and the demonstrations | `deploy/test-environment/docker.sh` |
| **Kubernetes** | A cluster in Docker, made with [kind](https://kind.sigs.k8s.io/) and named `hodor-test`, with Hodor installed by [its Helm chart](../operations/install-on-kubernetes.md) and the [evaluation stand-ins](../operations/install-on-kubernetes.md#trying-the-chart-on-a-cluster-of-your-own) for the database and the mail server | Trying the installation package as a cluster runs it: the migration job, the server and the worker as deployments, the chart's settings | `deploy/test-environment/kubernetes.sh` |

They need Docker, Python 3 for the seeding, and for Kubernetes also `kind`, `kubectl` and `helm`. Docker needs about 2 gigabytes of memory for the first, 3 for the second.

## What each one holds when it comes up

| What | Docker | Kubernetes |
|---|---|---|
| Hodor | <http://localhost:38080> | <http://localhost:48080> |
| The messages Hodor sends | <http://localhost:38025> | <http://localhost:48025> |
| The tenant, which accepts registrations | `test`: <http://localhost:38080/tenants/test/account> | `test`: <http://localhost:48080/tenants/test/account> |
| A person with a password | `tester@example.com`, `test-environment-password` | The same |
| An administrator | The same person, with an access token for [the administration interface](../api/admin-api.md) | The same |
| The development OpenID Connect provider, `development` | Offered on the sign-in page; <http://localhost:39400> | — |
| The development directory, `directory` | `dora`, `dora-directory-password` | — |
| The development SAML identity provider, `corp` | Offered on the sign-in page; <http://localhost:39500> | — |
| Metrics and traces | <http://localhost:38428/vmui>, <http://localhost:31428/select/vmui> | — |

The Kubernetes environment holds Hodor and what the chart needs, not the development providers: they are part of the Compose stack, and the chart is about installing Hodor.

An access token lives for an hour. Both scripts print a new one with `token`.

## The Docker environment

```bash
deploy/test-environment/docker.sh up
```

Builds the image from the checkout, starts the stack, waits until everything is healthy, and seeds it: the tenant, the person, the administrator and the three providers. It prints where everything is, and the administrator's token. Running it again starts what was stopped and seeds only what is missing.

| Command | What it does |
|---|---|
| `up` | Builds, starts and seeds, as above |
| `token` | Prints a new access token for the administrator |
| `status` | Shows what is running |
| `logs` | Follows the logs of the server and the worker |
| `down` | Stops everything and keeps the data |
| `reset` | Removes everything, the data included, and starts again from nothing |
| `demonstrate` | Runs the demonstrations of Milestones 1 and 2 against it |

The browser tests and the demonstrations run against it with the addresses set:

```bash
cd frontend/auth-ui && HODOR_URL=http://localhost:38080 HODOR_MAIL_URL=http://localhost:38025 HODOR_TENANT=test npm run browser-tests
```

```bash
cd frontend/admin-console && COMPOSE_PROJECT_NAME=hodor-test HODOR_URL=http://localhost:38080 HODOR_MAIL_URL=http://localhost:38025 npm run browser-tests
```

```bash
deploy/test-environment/docker.sh demonstrate
```

`demonstrate` runs both demonstrations against the environment, with the addresses and the Compose variables it was started with, since the demonstrations call the command-line tool through Compose.

## The Kubernetes environment

```bash
deploy/test-environment/kubernetes.sh up
```

Creates the cluster if it is not there, builds the image and loads it into the cluster, applies the evaluation stand-ins, installs the chart, forwards the ports above to the cluster, and seeds the tenant, the person and the administrator. The forwarded ports keep working while the script's forwarding processes run; `up` starts them again when they stopped.

| Command | What it does |
|---|---|
| `up` | Creates, installs, forwards and seeds, as above |
| `upgrade` | Builds the image again from the checkout and upgrades the release, to try a change to the code or to the chart |
| `token` | Prints a new access token for the administrator |
| `status` | Shows the pods and the release |
| `down` | Stops forwarding the ports. The cluster keeps running |
| `delete` | Deletes the cluster and everything in it |

`kubectl` is pointed at the cluster as `kind-hodor-test`, for looking around:

```bash
kubectl --context kind-hodor-test --namespace hodor get pods
```

## How the seeding works

`deploy/test-environment/seed.py` does what a person and an operator would do, through the same doors: the command-line tool creates the tenant and the providers and makes the administrator, and the person registers through [the interaction interface](../api/interaction-api.md#registering-and-recovering-a-password), reads the message in the mail server and chooses the password. It reuses the helpers of the [demonstrations](../operations/quick-start.md#the-demonstration), checks every answer, and stops at the first one that is not what it should be. It skips what already exists, so it can run again and again.

What the scripts start, and where they keep the forwarding processes of the Kubernetes environment, is under `deploy/test-environment/.local/`, which git ignores.

## Hodor as the SAML identity provider

To inspect both roles on one local server, start the [disposable review deployment](../security/saml-review.md#run-a-disposable-deployment).

The cross-tenant test starts a disposable PostgreSQL database and the real server. It supplies a signed-in session to Chromium. Node-SAML creates a Redirect request and checks both signatures, the audience and request correlation. A second sign-on starts from Hodor. Both must reach the pinned consumer, deliver the mapped team and identify the same person. Replay must fail.

Two more tests start independent service providers on random loopback ports. Keycloak acts as a SAML broker with signature validation enabled. After first login and profile completion, the local OpenID Connect client must receive an authorization code. The [SimpleSAMLphp](https://simplesamlphp.org/download/) application must establish a session and read the mapped team. Both tests start at the service provider. Each removes its own container on exit and leaves the separate Compose lab below alone.

A fourth browser test uses SimpleSAMLphp as the identity provider. The test mounts the public development key pair read-only and enables a synthetic reader in a dedicated container. Chromium signs in to that provider and carries Hodor's Redirect request. The test passes the provider's POST over a private pipe to the harness that owns the sign-in cookie. It checks the signed subject, finishes the single-use receipt and reads the resulting Acme session. Never trust this key in a real deployment.

These tests need Docker, Node.js, OpenSSL 3 or newer and the [hosted pages' Playwright installation](local-setup.md#running-the-browser-tests). Run from the repository root.

```bash
docker build -t hodor:simplesamlphp-test deploy/test-environment/saml/simple
npm ci --prefix deploy/test-environment/saml --ignore-scripts --no-audit --no-fund
cargo test --locked -p hodor-server --test cross_tenant saml_ -- --include-ignored --test-threads=2
```

The script gives each service provider an X.509 certificate issued by a disposable test CA for the RSA public key from the isolated server's metadata. This tests assertion verification without exporting the tenant's private key. Hodor itself publishes only RSA key values. Playwright intercepts the test addresses, routes requests to local ports and follows the service providers’ redirects as new browser navigations. The suite checks SAML messages and application login. It does not test public DNS, TLS termination or automatic metadata import.

### Demonstrating the SAML flows

After installing the peers above, run `bash deploy/demo/saml.sh` from the repository root. It runs the [fixed corpus](../security/saml-attack-corpus.md) for both roles and the issuer fixtures, followed by the cross-tenant tests. The browser tests register Books from metadata, check both sign-on directions and read the mapped team. Separate server tests check refusal of replay, the session shared with OpenID Connect, signed logout and notification of other applications. The tests use disposable tenants and report results by test name.

The [Keycloak lab](#saml-with-keycloak) covers the other direction with Keycloak. The workflow `.github/workflows/saml-review.yml` builds the image and runs that lab first. It copies the release executable from the running container into a one-day artifact. The demonstration job sets `HODOR_TEST_SERVER_BINARY` to the extracted executable and starts an isolated process per server test. Local runs use the Cargo binary by default.

**Encryption limitation.** The pinned SimpleSAMLphp 2.5.6 image signs and verifies plain assertions. During an encrypted sign-in its legacy SAML adapter reported a key transport algorithm mismatch for Hodor's XML Encryption 1.1 RSA-OAEP profile. Keep the [required algorithms](../architecture/contexts/federation.md#saml-encryption). The demonstration checks decryption separately with `xmlsec1` when installed and reports a skip when it is absent. SimpleSAMLphp decryption remains unverified.

For a second independent signature check, install `xmlsec1` 1.3.14 and run `cargo test -p hodor-saml --test issuer -- --include-ignored`. This checks the response and assertion separately for each flow using the development fixture certificate.

## SAML with Keycloak

This separate Docker Compose project runs Keycloak as a SAML identity provider, Hodor as its service provider and a private PostgreSQL database. It uses plain HTTP on the loopback interface for local testing only. It does not change the two environments above.

From the repository root, run:

```bash
python3 deploy/test-environment/saml/lab.py up
```

The first run builds the Hodor image if needed, imports the `hodor` realm and registers Keycloak in Hodor's `saml` tenant. The account is `alice` (`alice@example.com`). Read `SAML_USER_PASSWORD` in `deploy/test-environment/.local/saml.env`. This file also holds the separate password for the Keycloak administrator `admin` and the secrets needed to reopen the database. Keep it private and keep it with the volumes.

1. Open [Hodor sign-in](http://localhost:28080/tenants/saml/account/sign-in) in a private window and choose **Keycloak**.
2. Enter the test account in Keycloak. After signing in, check the address on the Hodor account page.
3. Use a new private window to test another login. Keycloak can reuse its own session after a local sign-out.

| Service | Address |
|---|---|
| Keycloak console | <http://localhost:28180/admin/> |
| Identity provider metadata | <http://localhost:28180/realms/hodor/protocol/saml/descriptor> |
| Identity provider issuer | `http://localhost:28180/realms/hodor` |
| Single sign-on (HTTP-Redirect) | `http://localhost:28180/realms/hodor/protocol/saml` |
| Hodor metadata and entity ID | <http://localhost:28080/tenants/saml/interaction/sign-in/providers/keycloak/saml/metadata> |
| Assertion consumer (HTTP-POST) | `http://localhost:28080/tenants/saml/interaction/sign-in/providers/keycloak/saml` |

The client accepts only this assertion consumer. Keycloak signs the assertion and includes an authentication statement, a persistent name identifier and the `email` and `name` attributes. Hodor pins the signing certificate at registration. The test tenant trusts this realm's email addresses.

Use `python3 deploy/test-environment/saml/lab.py status` to list containers, `down` to stop them and `up` to resume. Both volumes survive `down`. Keycloak imports the realm only on first creation. Use `up --build` to rebuild Hodor after changing its code.

### Check the SAML sign-in in Chromium

The browser check uses Node.js 24 or newer and the hosted pages' Playwright dependency. From the root of the checkout, install the test tools once and run the check with the lab running.

```bash
npm ci --prefix frontend/auth-ui --ignore-scripts
frontend/auth-ui/node_modules/.bin/playwright install chromium --only-shell
node deploy/test-environment/saml/check.mjs
```

Two fresh browser contexts follow Hodor's redirect to Keycloak, submit the test credentials, post the response to Hodor and check that both sessions identify the same person. The check signs out of Hodor after each login.
