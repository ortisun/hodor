# Decision 0087: A client that is not a workload proves who it is with a certificate of one of its tenant's authorities and the one subject value it names, or with a certificate of one of its own keys; a second public address is named in discovery as the endpoints for mutual TLS

Status: Accepted

## Context

[Decision 0052](0052-security-profiles.md#mutual-tls-for-clients-that-are-not-workloads) plans mutual TLS for FAPI clients: a company's server, not a workload of a mesh, which holds a certificate of its own. [Issue-146](../product/epics.md#milestone-17-fapi-20-security-profile) builds it on what Milestone 10 built for workloads:

- the certificate reaches Hodor from the web server or proxy in front, in the one header the operator names, and only from a trusted proxy ([Decision 0056](0056-forwarded-client-identity.md));
- a path is checked by `rustls-webpki` in the cryptography adapter, behind the OAuth context's `CertificateCheck` port;
- tokens are bound to the certificate's thumbprint for a client that asks ([Decision 0057](0057-certificate-bound-access-tokens.md)).

Until now `tls_client_auth` bound a client to a SPIFFE identifier or a Linkerd identity, under a trust domain of the tenant, and the client acted as a service account. RFC 8705 has two methods of its own: `tls_client_auth`, whose certificate an authority the server trusts issued and whose subject is one value the client registered (section 2.1), and `self_signed_tls_client_auth`, whose certificate is one the client registered (section 2.2). And it lets a server name, in `mtls_endpoint_aliases`, the addresses at which its endpoints ask for client certificates, so that a browser at the usual addresses is never asked for one (section 5).

This record settles:

- where the authorities a tenant trusts for client certificates are kept, and how a certificate is checked against them;
- how a certificate matches the subject value a client registered, for each of the five members of RFC 8705;
- what makes a certificate one of a client's own keys;
- what the second public address is, and what Hodor does with it;
- what is left for later.

## Decision

### Authorities for client certificates belong to the OAuth context, one list per tenant

- **A tenant's authorities for client certificates** are certificates an administrator gives, through the administration interface or `hodor-cli`, kept in `oauth.client_certificate_authority` under row-level security. They are not trust domains: a trust domain names SPIFFE identities, and its bundle trusts nothing but them ([Decision 0056](0056-forwarded-client-identity.md#alternatives-considered)). An authority here trusts a company's certificates, whatever their names.
- **Each is an authority certificate** in DER or PEM, at most 16 kibibytes: it reads as one certificate, has the basic constraint of an authority, can anchor a path for `rustls-webpki`, and is within its validity when it is given. Anything else is refused with `oauth.client_certificate_authority_invalid`. It has a name, 1 to 200 characters, for people.
- **At most 20 per tenant**, and the same certificate, by the SHA-256 of its DER encoding, only once.
- **Removing one** takes effect from the next request. The tokens already bound to a certificate it issued stay as they are, as for any change of a client.

### `tls_client_auth` with one subject value

- **A client of `tls_client_auth` is bound to exactly one of three things**: a SPIFFE identifier or a Linkerd identity, as before, which makes it a workload's client checked against a trust domain; or one of the five subject members of RFC 8705, section 2.1.2, which makes it a client checked against the tenant's authorities for client certificates: `tls_client_auth_subject_dn`, `tls_client_auth_san_dns`, `tls_client_auth_san_uri`, `tls_client_auth_san_ip` or `tls_client_auth_san_email`. A client with a subject member needs no principal, and may have one as any client may.
- **The certificate is checked as a workload's is**, with the tenant's authorities for client certificates as the only anchors: a path through the chain the proxy forwarded, at most 10 certificates, every signature checked, every certificate within its validity at the time of the request, the certificate itself not an authority and, when it names extended key usages, holding `clientAuth`. No authority of a trust domain, of another tenant or of the system is ever an anchor here.
- **Names without a certificate are refused.** Istio forwards a certificate's names without the certificate by default; they say nothing about which authority issued it, so they cannot authenticate a client of the tenant's authorities.
- **How each member matches**, exactly one value of the certificate:

| Member | Matches |
|---|---|
| `tls_client_auth_subject_dn` | The certificate's subject, as RFC 4514 writes a distinguished name: relative distinguished names last to first, separated by `,`, the attributes of one joined by `+`. Each attribute is compared by its type, a name RFC 4514 and RFC 4519 give (`CN`, `L`, `ST`, `O`, `OU`, `C`, `STREET`, `DC`, `UID`, `SERIALNUMBER`, `emailAddress`) or a dotted object identifier, and by its value, after the escapes of RFC 4514 are read, ignoring case and runs of spaces as `caseIgnoreMatch` of RFC 4517 does. The same attributes in the same order, each relative distinguished name the same set |
| `tls_client_auth_san_dns` | A DNS name of the certificate's subject alternative names, ignoring case. A wildcard is a character like any other: `*.example.com` matches only a certificate that holds `*.example.com` |
| `tls_client_auth_san_uri` | A URI of the subject alternative names, byte for byte |
| `tls_client_auth_san_ip` | An IP address of the subject alternative names, compared as addresses: `2001:db8::1` and `2001:0db8:0:0:0:0:0:1` are the same |
| `tls_client_auth_san_email` | An email address of the subject alternative names, its local part byte for byte and its domain ignoring case |

### `self_signed_tls_client_auth`: a certificate of one of the client's keys

- **The certificate holds the public key of one of the client's keys**: those Hodor keeps, or those [at its address](0079-keys-at-a-client-s-address-kept-in-memory.md), as for `private_key_jwt`. The key's kind and value are compared, the same curve and point or the same modulus and exponent. The connection proved that the client holds the private key; the key proves that the client registered it.
- **No path is checked.** RFC 8705, section 2.2, leaves the certificate unverified beyond the key: the client registered it. **Its validity is checked**: a certificate past its end, or before its start, is refused, so that a client that let a certificate expire does not go on using it unnoticed.
- **Such a client has keys**, as a client of `private_key_jwt` does: at most 5, or a key set address. A client moving away from both methods loses them.

### A second public address, named in discovery

- **`HODOR_MTLS_PUBLIC_URL`**, empty by default, is the address at which the web server in front asks for client certificates. When it is set, discovery names, in `mtls_endpoint_aliases`, the token, pushed request, revocation, introspection and UserInfo endpoints at that address: `{HODOR_MTLS_PUBLIC_URL}/tenants/{slug}/oauth2/…`. The issuer stays the one of `HODOR_PUBLIC_URL`, and so does every other address.
- **Hodor does not tell the addresses apart.** Both reach the same server, which reads a certificate only from the header a trusted proxy writes. What makes the alias different is the web server: it asks for a certificate there and forwards it, and at the usual address it asks for none and removes the header a client could send. A request that reaches the usual address with no certificate is answered as every request without one: a client of mutual TLS is `invalid_client`, and a client that asked for certificate-bound tokens is refused with `invalid_request`.
- **A client assertion may name the alias**: its `aud` may hold the alias of the token endpoint, or of the endpoint it was sent to, beside the issuer and the token endpoint.
- **A DPoP proof may name the alias** ([Decision 0086](0086-dpop-as-built-first.md)): its `htu` may be the endpoint it was sent to at either address, since Hodor does not know which one the request reached. Only the same endpoint is accepted: a proof made for another endpoint at the alias is refused as one made for another endpoint at the usual address. A client bound to its certificate that sends a proof gets tokens bound to both, as any client does.

### What is left for later

- The registration endpoint still refuses `tls_client_auth` and `self_signed_tls_client_auth`, and the five subject members are not read there.
- The admin console has no form for authorities, nor for a client's subject member.
- The conformance stack has no alias address, and no FAPI plan runs: they come with the acceptance, Issue-147.

## Consequences

- A tenant can authenticate a company's servers by their certificates, whatever authority the company uses, without that authority vouching for anything else of the tenant: it is an anchor for clients of a subject member only, and only in its tenant.
- A certificate issued by one of the tenant's authorities authenticates only the client whose subject value it holds. An authority that issues certificates to anyone, such as a public one, would let anyone holding a certificate with a matching name in; an administrator adds only the authorities of the companies the tenant's clients belong to, and the administration interface says so.
- The distinguished name is compared by its parts, not as text, so a client registered with `CN=Billing, O=Example, C=GB` is matched whether the certificate's subject is written with spaces or without, in any case. Two certificates of one authority with the same subject are one client's: the authority is trusted to give each subject once.
- A self-signed certificate is worth what its key is worth. A client that publishes its keys at an address can rotate its certificate by publishing the new key first.
- The second address is an operator's setting, one per installation, as the first is. Every tenant's discovery names it once it is set.

## Alternatives considered

- **Authorities as trust domains of a new source.** One list to manage. Set aside: a trust domain's authorities vouch for SPIFFE identities under its name, and Milestone 10 relies on an authority of one trust domain never vouching for another's names; a company's authority vouches for names no trust domain owns.
- **Matching the distinguished name as text.** Simplest. Set aside: two writings of the same name, with or without spaces after the commas, in another case, or with an attribute escaped, would differ, and RFC 8705 asks for the name, not one writing of it.
- **Matching a self-signed certificate by its thumbprint, `x5t#S256`, or by `x5c` in the client's key.** Narrower. Set aside: not every client puts its certificate in its key, and the key is what proves the client; a client that wants one certificate only publishes a key it uses for nothing else.
- **Telling the alias apart by the request's host.** Hodor could refuse a request of a client of mutual TLS at the usual address. Set aside: the host is the web server's to set, a load balancer may rewrite it, and the forwarded certificate, which only the alias carries, already decides.
