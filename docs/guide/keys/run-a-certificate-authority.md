# Run the tenant's certificate authority

A tenant may run its own certificate authority, a root or an intermediate under a root you keep, that signs the intermediates of its service meshes; the meshes then give their workloads identities that Hodor trusts. Create it once, sign an intermediate for each mesh, and withdraw one whose cluster must no longer be trusted.

## Before you begin

- The installation turns the authority on: `HODOR_CERTIFICATE_AUTHORITY` is `on`, or `development` on a machine of your own ([the setting](../../architecture/contexts/keys.md#the-certificate-authority-of-a-tenant)). Otherwise the console shows no **Certificate authority** and the administration interface has none of its operations.
- The permissions `certificate-authority:read` and `certificate-authority:write`, and `certificate-authority:sign` to sign, which the role `tenant_administrator` holds.
- In the console, a sign-in of the last five minutes to install a certificate, remove the authority or withdraw an intermediate.
- The trust domains the authority vouches for: the DNS names your meshes' SPIFFE identities are under, such as `prod.example.com`, at most ten, none the tenant already trusts from another source.

## To create the authority

#### With the administration console

1. Under **Security**, choose **Certificate authority**, then **Create the authority**.
2. Choose its **Kind**: **Root**, in force at once, or **Intermediate**, signed by a root you keep outside Hodor.
3. Give its **Trust domains**, one a line, and if you choose its **Common name**, its **Lifetime in days** for a root, and the **Lifetime of the intermediates it signs**.
4. Leave **Constrain URIs** on unless a Linkerd mesh of the tenant must accept the identities of your other meshes, and add **More DNS names**, such as `istio-system.svc` for an Istio mesh.
5. Choose **Create authority**.

A root's trust domains become the tenant's at once, with the source `authority`. An intermediate shows its certificate signing request: copy it, have your root sign it, then install the certificate.

#### With the administration interface

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/certificate-authority \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' -H "Idempotency-Key: $(uuidgen)" \
  -d '{"kind": "root", "trust_domains": ["prod.example.com"], "common_name": "Example meshes"}'
```

## To install the certificate of an intermediate authority

1. On **Certificate authority**, choose **Install the certificate**.
2. Paste the **Certificate** your root signed, and the **Certificates above it**, nearest first, in PEM.
3. Type the tenant's slug to confirm, and choose **Install certificate**.

Through the administration interface, `POST /certificate-authority:install` takes `{ "certificate": "…", "chain": ["…"] }`.

## To sign an intermediate for a mesh

#### With the administration console

1. On **Certificate authority**, under **Intermediates**, choose **Sign an intermediate**.
2. Paste the mesh's **Certificate signing request** in PEM, and a **Lifetime in days** if you want less than the authority's bound.
3. Choose **Sign intermediate**. The intermediate opens, with its certificate and the chain above it to copy into the mesh.

#### With hodor-cli

```bash
hodor-cli authority sign --tenant acme --request linkerd-issuer.csr > linkerd-issuer.pem
```

[`hodor-cert-manager-issuer`](../../operations/hodor-cert-manager-issuer.md) signs the same way for cert-manager, without a person.

## To withdraw an intermediate

1. On **Certificate authority**, choose the intermediate, then **Withdraw**.
2. Type the **Reason**, and the intermediate's subject to confirm.
3. Choose **Withdraw intermediate**.

> [!WARNING]
> Every intermediate of the same key is withdrawn with it, and the workloads they vouch for are refused from the next request. A withdrawn key can never be signed again.

With `hodor-cli`: `hodor-cli authority withdraw --tenant acme --intermediate <identifier> --reason "the cluster was rebuilt"`.

## To remove the authority

On **Certificate authority**, choose **Remove the authority**, type its common name, and choose **Remove authority**. Its trust domains go with it. Through the administration interface, `DELETE /certificate-authority`.

## What changes

The audit log records `keys.authority_created`, `keys.authority_activated`, `keys.authority_signed` for each signature, `keys.intermediate_withdrawn` and `keys.authority_removed`, with you as the actor. No record carries a key, a certificate or a request.

## Related

- [The certificate authority of a tenant](../../architecture/contexts/keys.md#the-certificate-authority-of-a-tenant), in the keys context
- [The certificate authority](../../api/admin-api.md#the-certificate-authority) and [intermediates](../../api/admin-api.md#intermediates) in the administration interface
- [The admin console](../../architecture/admin-console.md#the-certificate-authority)
