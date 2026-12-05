# Keys and certificates

Every tenant signs its tokens with keys of its own, decrypts what applications encrypt to it with others, and may run a certificate authority that signs the intermediates of its service meshes. Hodor makes, rotates and retires these keys by itself; this guide is for the administrators who look at them, rotate or revoke one that must not wait, and run the tenant's certificate authority.

**Topics**

- [Rotate and revoke signing keys](rotate-and-revoke-signing-keys.md)
- [Run the tenant's certificate authority](run-a-certificate-authority.md)
- [Trust authorities for client certificates](../applications/trust-authorities-for-client-certificates.md), in the applications guide

The pages on how keys work, their concepts, a first rotation, their limits and their monitoring are not written yet; until they are, [the keys context](../../architecture/contexts/keys.md) specifies them, with [trust domains](../../architecture/contexts/keys.md#trust-domains) and [the certificate authority of a tenant](../../architecture/contexts/keys.md#the-certificate-authority-of-a-tenant).

## Features of keys and certificates

**Keys that rotate by themselves**
:   Each signing and encryption key is made in advance, published before it signs, and retired after an overlap, so that a token is always verified with a key its reader knows. [Rotation](../../architecture/contexts/keys.md#rotation)

**Nothing of a key in any answer**
:   The console and the administration interface name a key by its identifier and the provider that holds it, never its private or public part; the published key set is where public keys are read.

**A rotation or a revocation when it cannot wait**
:   Activate a new key at once, or take a key that is no longer trusted out of the published key set, after a sign-in of the last five minutes. [Rotate and revoke signing keys](rotate-and-revoke-signing-keys.md)

**A certificate authority per tenant**
:   When the installation turns it on, a tenant runs a root or an intermediate authority whose intermediates its service meshes use to give their workloads identities Hodor trusts. [Run the tenant's certificate authority](run-a-certificate-authority.md)

## Common uses

- A key's private part may have leaked: rotate, then revoke the version that was replaced.
- Your security team asks for RSA signatures for an old application: rotate the signing key set to RS256.
- A Linkerd cluster needs an issuer certificate: sign it with the tenant's authority from the mesh's certificate signing request.
- A cluster was rebuilt and its old issuer must no longer be trusted: withdraw its intermediate.

## How to start

Sign in to the tenant's [admin console](../../architecture/admin-console.md) as an administrator and open **Security**, **Signing keys**, or read [rotate and revoke signing keys](rotate-and-revoke-signing-keys.md).

## Related

- [The keys context](../../architecture/contexts/keys.md)
- [Keys](../../api/admin-api.md#keys), [the certificate authority](../../api/admin-api.md#the-certificate-authority) and [intermediates](../../api/admin-api.md#intermediates) in the administration interface
- [Workloads and service meshes](../../architecture/contexts/keys.md#trust-domains)
