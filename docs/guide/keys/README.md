# Keys and certificates

Every tenant has cryptographic keys for signing tokens and for the other protected operations Hodor performs. Keys rotate through a controlled lifecycle and may be held by Hodor's local provider or by OpenBao. An installation can also enable a certificate authority for each tenant.

This guide is for tenant administrators responding to key events and platform operators responsible for the key provider.

## Key sets and lifecycle

| Set | Main purpose | Public material |
|---|---|---|
| Signing | Sign access tokens, ID tokens and other tenant assertions | Published in the tenant's JSON Web Key Set while verifiers may need it |
| Encryption | Decrypt encrypted requests or protect supported protocol data | Published or referenced according to the protocol |
| Data | Protect tenant data that must be read back | Never exposed through the administration surfaces |

A version moves through creation, publication, activation, retirement and final removal from use. The overlap lets token validators learn a new public key before Hodor signs with it and retain an old key until tokens signed by it have expired.

## Routine operation

Automatic rotation should handle normal key age. Administrators inspect the current and next versions in **Security**, **Signing keys**. Platform operators monitor the worker that schedules rotation and the availability of the configured key provider.

Before changing an algorithm, confirm every client and resource server accepts it. Keep the old public key published through the overlap and maximum token lifetime.

## Emergency response

When a private signing key may be compromised, follow [rotate and revoke signing keys](rotate-and-revoke-signing-keys.md).

1. Identify the exact tenant, key set and version.
2. Rotate immediately so Hodor signs new tokens with a new version.
3. Revoke the affected version when continued verification is unsafe.
4. Expect every token signed by that version to fail after verifiers refresh the key set.
5. Investigate the audit log, provider access and dependent applications.
6. Rotate any provider or storage credential involved in the exposure.

Revocation is intentionally disruptive. Use it for compromise or a comparable loss of trust.

## Task guides

- [Rotate and revoke signing keys](rotate-and-revoke-signing-keys.md)
- [Run the tenant's certificate authority](run-a-certificate-authority.md)
- [Trust authorities for client certificates](../applications/trust-authorities-for-client-certificates.md)

## Features of keys and certificates

**Automatic, overlapping rotation**
:   A future version is published before activation. A retiring version remains available until the configured overlap ends.

**Tenant isolation**
:   Each tenant has independent key versions and a separate published key set. A token from one tenant does not validate as a token of another.

**Provider abstraction**
:   The local provider encrypts key material with the installation's root keys. OpenBao can perform signing so the private signing key remains in its transit engine.

**Minimal administration output**
:   The console and administration interface show identifiers, algorithm, state, provider and lifecycle times. They do not return private key material.

**Several signing algorithms**
:   Hodor supports the signing algorithms declared by the protocol and client configuration. Algorithm selection is explicit and verified at the consumer.

**Tenant certificate authority**
:   When enabled by the installation, a tenant can establish a root or intermediate authority and sign intermediates for its service meshes. Withdrawing an intermediate removes that chain from the tenant's trusted set.

**Trust domains and client authorities**
:   A tenant can trust SPIFFE domains for workload identities and certificate authorities for mutual-TLS client authentication.

## Certificate-authority workflow

1. The platform operator enables the certificate-authority capability and prepares the key provider.
2. A tenant administrator creates the tenant authority.
3. Each mesh produces an intermediate certificate signing request under its own operational controls.
4. Hodor signs the approved request and records the intermediate.
5. The mesh installs the returned chain and rotates workload certificates under that intermediate.
6. The administrator withdraws an intermediate when that mesh or issuer loses trust.

Use [run the tenant's certificate authority](run-a-certificate-authority.md) for the exact commands and constraints.

## Operational checklist

- Back up the root secrets and provider state according to the disaster-recovery plan.
- Restrict access to local root keys and OpenBao credentials to the processes that need them.
- Monitor scheduled rotation, publication and provider errors.
- Make token validators refresh on an unknown `kid` while bounding cache age.
- Test algorithm changes with every important client before activation.
- Keep certificate-authority keys and mesh intermediates in the appropriate hardware or secret-management boundary.
- Record the owner, cluster and expiry of every intermediate.
- Withdraw intermediates and revoke signing versions promptly after a verified compromise.

## Common uses

- Rotate a signing set on schedule without interrupting token validation.
- Replace a key whose private material may have leaked.
- Use an algorithm required by an application under an explicit compatibility decision.
- Give Istio or Linkerd an intermediate under a tenant's shared authority.
- Remove trust from a rebuilt or retired cluster.

## Related

- [Keys context](../../architecture/contexts/keys.md)
- [Keys in the administration interface](../../api/admin-api.md#keys)
- [Keys in OpenBao](../../operations/keys-in-openbao.md)
- [Service meshes](../../operations/service-mesh.md)
- [Secrets at rest](../../security/secrets-at-rest.md)
