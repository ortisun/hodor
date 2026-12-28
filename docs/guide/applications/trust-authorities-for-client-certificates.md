# Trust authorities for client certificates

A client of `tls_client_auth` with a subject value proves who it is with a certificate issued by an authority you trust. Add the certificate of each issuing authority your clients' certificates come from, and remove one you no longer trust.

## Before you begin

- The permission `applications:write`, which the role `tenant_administrator` holds; or `hodor-cli` with `HODOR_DATABASE_URL`.
- In the console, a sign-in of the last five minutes to remove an authority.
- The authority's certificate, in PEM, at most 16 kibibytes. A tenant trusts at most 20.

## To add an authority

#### With the administration console

1. Under **Access**, choose **Client certificate authorities**, then **Add an authority**.
2. Give its **Name**, such as `Example Corp issuing authority`, and paste its **Certificate**.
3. Choose **Add authority**. The table shows its subject, issuer, validity and fingerprint.

#### With hodor-cli

```bash
hodor-cli client-certificate-authority add --tenant acme --name "Example Corp issuing authority" --certificate authority.pem
```

#### With the administration interface

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/client-certificate-authorities \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' -H "Idempotency-Key: $(uuidgen)" \
  -d "{\"name\": \"Example Corp issuing authority\", \"certificate\": $(jq -Rs . < authority.pem)}"
```

From the next request, every certificate it issued may authenticate a client whose [subject value](../../architecture/contexts/oauth.md#the-certificate-of-a-client-of-mutual-tls) it holds.

## To remove an authority

1. On **Client certificate authorities**, choose the authority, then **Remove**.
2. Type its name to confirm, and choose **Remove authority**.

From the next request, no certificate it issued authenticates a client. With `hodor-cli`: `hodor-cli client-certificate-authority remove --tenant acme --id <identifier>`.

## What changes

The audit log records `oauth.client_certificate_authority_added` and `oauth.client_certificate_authority_removed`, with the authority's name and the SHA-256 of its certificate.

## Related

- [Authorities for client certificates](../../architecture/contexts/oauth.md#authorities-for-client-certificates), in the OAuth context
- [Configure a client](configure-a-client.md)
- [Quotas](quotas.md)
