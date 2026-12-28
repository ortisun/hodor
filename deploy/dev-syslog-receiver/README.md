# Development syslog receiver

This directory contains the receiver used to exercise Hodor's audit streams. It accepts RFC 5424 messages over Transport Layer Security, framed with the octet-counting format used by RFC 5425, and exposes the messages as JSON for tests and demonstrations. The implementation is one Node.js file with no package dependencies.

> [!WARNING]
> The receiver's private key is committed to this repository. Anyone with the checkout can impersonate it. The HTTP view is unencrypted and unauthenticated. Use this receiver only on an isolated development machine.

## Files and trust

| File | Purpose |
|---|---|
| `receiver.mjs` | Transport Layer Security listener, frame parser and HTTP view |
| `certificate-authority.pem` | Development certificate authority that an audit stream is configured to trust |
| `certificate.pem` | Receiver certificate for `syslog-receiver` and `localhost`, with server authentication usage |
| `key.pem` | Committed P-256 private key for the receiver certificate |

The certificate authority is P-256 and self-signed. Its private key was discarded, so replacing the receiver certificate requires a new authority and an update to every stream that trusts it.

## Run with the development stack

From the repository root, start the stack.

```bash
docker compose -f deploy/docker/compose.yaml up --build --wait
```

Hodor reaches the Transport Layer Security listener at `syslog-receiver:6514` inside the Compose network. The host can reach only the HTTP view, bound to `127.0.0.1:9700`.

```bash
curl --fail http://localhost:9700/health
curl --fail http://localhost:9700/received
```

Create a syslog audit stream for the `acme` tenant. The command mounts this directory into the command-line container so it can read the certificate authority.

```bash
docker compose -f deploy/docker/compose.yaml run --rm --no-deps \
  --entrypoint /usr/local/bin/hodor-cli \
  -e HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor \
  -v "$PWD/deploy/dev-syslog-receiver:/receiver:ro" \
  server webhook add-stream \
  --tenant acme \
  --format syslog \
  --address syslog-receiver:6514 \
  --certificate-authority /receiver/certificate-authority.pem
```

Read every message, or filter the view by tenant identifier.

```bash
curl --fail http://localhost:9700/received
curl --fail 'http://localhost:9700/received?tenant_id=<tenant-identifier>'
```

The [audit stream guide](../../docs/guide/audit/stream-the-audit-log.md) explains production formats, delivery state and operations. [The Milestone 22 demonstration](../../docs/operations/quick-start.md#the-demonstration-of-milestone-22) stops and restarts this receiver to verify retry and recovery behavior.

## Run by itself

The development stack uses Node.js 24. Run the receiver directly by naming the folder that contains its certificate and key.

```bash
FOLDER="$PWD/deploy/dev-syslog-receiver" \
PORT=19700 \
SYSLOG_PORT=16514 \
node deploy/dev-syslog-receiver/receiver.mjs
```

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `9700` | Plain HTTP port for health and received messages |
| `SYSLOG_PORT` | `6514` | Transport Layer Security port for syslog frames |
| `FOLDER` | `/receiver` | Directory containing `certificate.pem` and `key.pem` |

The standalone process listens on all interfaces. Choose ports and network controls appropriate for a development machine.

## Interfaces and stored data

| Interface | Behavior |
|---|---|
| Transport Layer Security on `SYSLOG_PORT` | Accepts positive decimal frame lengths up to one mebibyte, followed by a space and exactly that many bytes |
| `GET /health` | Returns `200` for the Compose health check |
| `GET /received` | Returns `{ "items": [...] }`, oldest first |
| `GET /received?tenant_id=...` | Returns only messages whose Hodor structured data names that tenant |

Each item contains `tenant_id`, `sequence`, `record`, `message` and `received_at`. The first two fields come from Hodor's `hodor@32473` structured data. `record` is the JSON value after the byte order mark. A missing or malformed value is returned as `null`, while `message` preserves the received text.

The receiver keeps the latest 5000 messages in memory. A restart clears them. It does not authenticate clients, validate records or acknowledge messages on the Transport Layer Security connection. An invalid, non-positive or oversized frame closes that connection.

## Troubleshooting

- An empty view means no message has arrived since the receiver started. Create activity in the tenant and inspect the worker logs.
- A stream with a certificate error is using the wrong authority or a host name outside `certificate.pem`.
- Hodor must use `syslog-receiver:6514` from Compose. `localhost:9700` is the HTTP view from the host and does not accept syslog.
- Changing `HODOR_SYSLOG_RECEIVER_PORT` changes only the host port of the HTTP view.
- Restarting the receiver intentionally erases its in-memory messages.

[Local setup](../../docs/development/local-setup.md#the-development-syslog-receiver) gives the complete development-stack context.
