# Rotate and revoke signing keys

Hodor rotates a tenant's keys on a schedule. Rotate one at once when a key may have leaked or an application needs another algorithm, and revoke a version that must no longer be trusted.

## Before you begin

- The permission `keys:write`, which the role `tenant_administrator` holds, for the console and the administration interface; or `hodor-cli` with `HODOR_DATABASE_URL` and `HODOR_SECRET_KEYS`.
- In the console, a sign-in of the last five minutes: the console asks you to prove who you are again otherwise. Each form also asks you to type the tenant's slug.
- To replace a key that is no longer trusted, rotate first, then revoke the version that was replaced. Revoking the active version first leaves the tenant signing nothing until the next pass of the rotation job.

## To see the keys

#### With the administration console

Under **Security**, choose **Signing keys**. Each key set, **Signing**, **Encryption** and **Data**, lists its versions, newest first, with the version's identifier, which is its `kid` in the published key set, its algorithm, its state, `pending`, `active`, `retiring`, `retired` or `revoked`, the provider that holds it, and when it was made, activated, started retiring and was retired or revoked.

#### With hodor-cli

```bash
hodor-cli keys list --tenant acme --key-set sig
```

#### With the administration interface

```bash
curl -s http://localhost:8080/tenants/acme/api/v1/administration/keys/sig -H "Authorization: Bearer <the token>"
```

## To rotate a key set

#### With the administration console

1. On **Signing keys**, choose **Rotate** on the **Signing** or the **Encryption** key set.
2. Choose the **Algorithm**: ES256, RS256, PS256 or EdDSA for signing; RSA-OAEP-256 or ECDH-ES for encryption.
3. Type the tenant's slug to confirm, and choose **Rotate key set**.

The new version signs from now on. The one it replaced starts retiring, and stays published for the installation's overlap, so that tokens it signed still verify.

#### With hodor-cli

```bash
hodor-cli keys rotate --tenant acme --algorithm es256
```

#### With the administration interface

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/keys/sig:rotate \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -H "Idempotency-Key: $(uuidgen)" -H 'If-Match: "<the tag of GET /keys/sig>"' \
  -d '{"algorithm": "ES256"}'
```

## To revoke a version

#### With the administration console

1. On **Signing keys**, choose **Revoke** on the version.
2. Type the **Reason**, 1 to 200 characters, and the tenant's slug to confirm.
3. Choose **Revoke version**.

> [!WARNING]
> A signing version leaves the published key set at once: every token it signed stops verifying for whoever fetches the key set again.

#### With hodor-cli

```bash
hodor-cli keys revoke --tenant acme --version <the version's identifier> --reason "the key may have leaked"
```

#### With the administration interface

```bash
curl -s -X POST "http://localhost:8080/tenants/acme/api/v1/administration/keys/sig/versions/<the version's identifier>:revoke" \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -H "Idempotency-Key: $(uuidgen)" -d '{"reason": "the key may have leaked"}'
```

## What changes

A rotation is in the audit log as `keys.version_activated`, with `keys.version_created` when a new version was made, and a revocation as `keys.version_revoked` with its reason. Revoking a revoked version changes nothing.

## Related

- [Rotating and revoking by hand](../../architecture/contexts/keys.md#rotating-and-revoking-by-hand), in the keys context
- [Keys](../../api/admin-api.md#keys) in the administration interface
- [The admin console](../../architecture/admin-console.md#signing-keys)
