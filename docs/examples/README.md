# Worked examples

These examples turn the development stack into complete workflows you can inspect in a browser, an interface response or the audit log. They cover behavior available in the current repository and use commands tested against `develop`.

> [!WARNING]
> The development stack contains public credentials and providers that let anyone sign in as anyone. Run it only on a development machine. Use [install with Docker](../operations/install-with-docker.md) or [install on Kubernetes](../operations/install-on-kubernetes.md) for a deployable configuration.

## Before you begin

You need Docker with Compose and the local ports listed in [local setup](../development/local-setup.md#running-the-development-stack). From the repository root, start the stack and wait for every health check.

```bash
docker compose -f deploy/docker/compose.yaml up --build --wait
```

Confirm the server is ready.

```bash
curl --fail http://localhost:9090/readyz
```

If this is your first run, follow the [quick-start](../operations/quick-start.md) first. It creates the `acme` tenant, registers a person and explains where to read development email.

## Choose a workflow

| Example | What you do | What you need first |
|---|---|---|
| [A tenant and its first administrator](first-tenant-and-administrator.md) | Create a tenant where only administrators add people, make its first administrator with `hodor-cli`, let them choose a password, and open the admin console | The stack |
| [Signing in through identity providers](signing-in-through-identity-providers.md) | Add an OpenID Connect provider, an LDAP directory and a SAML identity provider to a tenant, sign in through each, and add GitHub | The tenant `acme` of the [quick-start](../operations/quick-start.md#2-create-a-tenant) |
| [Calling the administration interface](administration-interface.md) | Get an access token and use `curl` to list, create and suspend users, end a session, read the audit log, and manage identity providers | The tenant `acme` and its administrator from the [quick-start](../operations/quick-start.md#4-make-an-administrator) |

Run the first example from an empty stack. The identity provider and administration examples use the `acme` tenant created by the quick-start.

## Running the command-line tool

`hodor-cli` is in the image. Every example runs it through Compose, as one more container of the stack, so nothing is installed on your machine:

```bash
docker compose -f deploy/docker/compose.yaml run --rm --no-deps --entrypoint /usr/local/bin/hodor-cli -e HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor server tenant list
```

The container is a copy of the `server` service with `hodor-cli` as its entry point. It inherits the development stack's settings, including `HODOR_SECRET_KEYS` and the hosts allowed for development providers. `--no-deps` keeps Compose from starting or restarting dependencies for every command.

Use `--help` after any command to inspect its arguments. [Local setup](../development/local-setup.md#hodor-cli) documents the command-line tool and the variables it reads.

## If the stack is on other ports

If a default port is unavailable, set the matching variables for every `docker compose` command as [local setup](../development/local-setup.md#running-the-development-stack) describes. Use the selected server and operations ports in browser addresses and `curl` commands.

The development stack's passwords and keys are written in the repository. Nothing in these examples belongs anywhere real.

## Stop or reset the stack

Stop the containers while keeping their data.

```bash
docker compose -f deploy/docker/compose.yaml down
```

To repeat the examples from an empty database, remove the development volumes too. This permanently deletes the stack's local data.

```bash
docker compose -f deploy/docker/compose.yaml down --volumes
```

When a step fails, inspect health and recent logs before resetting anything.

```bash
docker compose -f deploy/docker/compose.yaml ps
docker compose -f deploy/docker/compose.yaml logs --tail=200 server worker migrate
```
