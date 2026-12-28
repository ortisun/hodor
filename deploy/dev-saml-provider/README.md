# Development SAML identity provider

This directory contains the SAML 2.0 identity provider used by Hodor's development stack, browser tests and external identity demonstration. It is a single Node.js file with no package dependencies. It accepts Hodor's authentication requests, lets the person choose an identity and returns a signed response through the browser.

> [!WARNING]
> The private key is committed to this repository and the sign-in page lets anyone claim any identity. Never expose this provider to an untrusted network or configure a real service provider to trust its certificate.

## Files

| File | Purpose |
|---|---|
| `saml-provider.mjs` | HTTP server, sign-in page, metadata and response signing |
| `signing-key.pem` | Committed 2048-bit RSA private key used to sign assertions |
| `certificate.pem` | Self-signed certificate published in metadata and registered with Hodor |

The key pair was created with `openssl req -x509 -newkey rsa:2048 -nodes -days 36500`. Replace the key and certificate together if you regenerate them, then register the new certificate with Hodor.

## Run with the development stack

From the repository root, start the stack.

```bash
docker compose -f deploy/docker/compose.yaml up --build --wait
```

Compose binds the provider to `127.0.0.1:9500`. Verify its health and inspect its metadata.

```bash
curl --fail http://localhost:9500/health
curl --fail http://localhost:9500/metadata
```

Add it to the `acme` tenant created by the [quick-start](../../docs/operations/quick-start.md). The sign-on address is reached by the browser, which is why it uses `localhost`.

```bash
docker compose -f deploy/docker/compose.yaml run --rm --no-deps \
  --entrypoint /usr/local/bin/hodor-cli \
  -e HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor \
  server provider add \
  --tenant acme \
  --alias corp \
  --kind saml \
  --name "Development SAML provider" \
  --issuer urn:hodor:development-saml-provider \
  --sign-on-address http://localhost:9500/sso \
  --certificate "$(cat deploy/dev-saml-provider/certificate.pem)" \
  --trust-email
```

Open <http://localhost:8080/tenants/acme/account/sign-in> and choose **Continue with Development SAML provider**. The complete workflow is in [signing in through identity providers](../../docs/examples/signing-in-through-identity-providers.md).

## Run by itself

The development stack uses Node.js 24. The script also runs directly with no install step.

```bash
node deploy/dev-saml-provider/saml-provider.mjs
```

Configuration is read once at startup.

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `9500` | HTTP listening port |
| `ENTITY_ID` | `urn:hodor:development-saml-provider` | Issuer placed in metadata and responses |
| `BROWSER_URL` | `http://localhost:${PORT}` | Address advertised to the browser in metadata |
| `KEY_FILE` | `signing-key.pem` beside the script | Signing key path |
| `CERTIFICATE_FILE` | `certificate.pem` beside the script | Certificate path |

For a non-default port, keep the advertised browser address aligned with the listening port.

```bash
PORT=9510 BROWSER_URL=http://localhost:9510 \
  node deploy/dev-saml-provider/saml-provider.mjs
```

## HTTP interface

| Method and path | Behavior |
|---|---|
| `GET /health` | Returns `200` for the Compose health check |
| `GET /metadata` | Publishes the entity identifier, certificate and HTTP-Redirect sign-on address |
| `GET /sso` | Reads Hodor's compressed request and shows the development sign-in form |
| `POST /sso/decision` | Signs an allowed assertion or returns a SAML responder status after cancellation |

Successful assertions use RSA with SHA-256 and expire after five minutes. They include a persistent name identifier and the `email` and `name` attributes. The provider keeps no session or user database. Request details move through the browser as hidden form fields.

Hodor validates the signature, issuer, audience, destination, time window and request relationship. The [SAML attack corpus](../../docs/security/saml-attack-corpus.md) defines the responses it must reject.

## Troubleshooting

- A connection failure usually means the `saml-provider` service is unhealthy or `HODOR_SAML_PROVIDER_PORT` changed.
- A signature failure means Hodor was registered with a certificate that does not match `signing-key.pem`.
- An issuer failure means `ENTITY_ID` and the provider's `--issuer` setting differ.
- A redirect to the wrong port means `BROWSER_URL` and the registered `--sign-on-address` differ from the address visible to the browser.

[Local setup](../../docs/development/local-setup.md#the-development-saml-identity-provider) explains how the provider fits into the complete environment.
