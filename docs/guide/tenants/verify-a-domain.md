# Verify a domain

A tenant proves that it controls a domain, such as `example.com`, by publishing a DNS `TXT` record that Hodor gives it. Once the domain is verified, Hodor can send the people of `example.com` to their organization's identity provider, as [route people to their provider](route-people-to-their-provider.md) says, and answer the tenant on a host of that domain, as [serve a tenant on its own host](serve-a-tenant-on-its-own-host.md) says. Hodor looks the record up again every day, and takes the domain away if the record is gone for three days ([verified domains](../../architecture/contexts/tenant.md#verified-domains), [Decision 0123](../../decisions/0123-verified-domains.md)).

![How a tenant proves a domain: the administrator claims it at the administration interface, publishes the TXT record at the DNS provider, asks Hodor to verify it, Hodor looks the record up through the operator's resolver, and the worker looks it up again every day](../../images/diagrams/domain-verification.svg)

1. You claim `example.com`. Hodor answers the record to publish, with a token made for your tenant.
2. You publish the `TXT` record at the domain's DNS provider.
3. You ask Hodor to verify the domain.
4. Hodor looks the record up through the resolver the operator named, and the domain becomes verified when the record holds the token.
5. The worker looks the record up again every day, and every hour while it fails.

## Before you begin

- A token whose role holds `domains:write` in your tenant, such as `tenant_administrator`; to read domains, `domains:read`, which `tenant_auditor` holds too.
- Access to the DNS zone of the domain, to add a `TXT` record.
- An operator of the installation who has let Hodor resolve names: the server and the worker ask the servers of `HODOR_DNS_RESOLVERS`, or the host's own when it is unset ([the resolver](../../architecture/contexts/tenant.md#the-resolver)).

## To claim the domain

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/domains \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"name": "example.com"}'
```

The answer is the domain, `unverified`, with its `id` and the record to publish:

```json
"record": {
  "type": "TXT",
  "name": "_hodor-challenge.example.com",
  "value": "hodor-domain-verification=Xq3v…"
}
```

The name is lowercased and written as DNS writes it: an internationalized name is given in its form that starts `xn--`. A domain covers its own name only; claim `eu.example.com` apart if people sign in with addresses of it.

In the console, **Domains** claims a domain and shows the record to publish on the domain's page, with a button that copies each part; the same page verifies and releases it.

## To publish the record

At the domain's DNS provider, add a `TXT` record named `_hodor-challenge` in the zone of `example.com`, whose value is the `value` of the answer, exactly. Leave any other `TXT` record where it is. You can check it from your own machine:

```bash
dig +short TXT _hodor-challenge.example.com
```

```text
"hodor-domain-verification=Xq3v…"
```

A provider may take some minutes to publish a change.

## To verify the domain

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/domains/<domain id>:verify \
  -H "Authorization: Bearer <the token>"
```

The answer is the domain as the check left it. `"status": "verified"` means it is proved; `next_check_at` says when the worker checks it again, in 24 hours. Otherwise the domain stays `unverified`, and `last_check.outcome` says why: see [troubleshooting](#troubleshooting). Fix the record and verify again; nothing is lost by trying.

An operator does the same from the command line, as Hodor itself:

```bash
hodor-cli tenant claim-domain --slug acme --domain example.com
hodor-cli tenant verify-domain --slug acme --domain example.com
hodor-cli tenant domains --slug acme
```

`verify-domain` prints `example.com verified found`, or the state and what was found, and exits with a non-zero status unless the record was found.

## To keep the domain verified

Leave the record in place for as long as the tenant uses the domain. The worker looks it up every day.

### If a verified domain starts failing

When a check does not find the record, the domain becomes `failing`. It still counts as verified, and the worker looks it up every hour. The tenant's audit log records `tenant.domain_check_failed`, and the [security posture](../administration/read-the-security-posture.md) shows the finding `domain_verification_failing`, which makes the posture worse and raises the alert `posture_worsened` to your security contacts. Publish the record again, then verify the domain to have it checked at once.

If DNS still answers that the record is missing, or does not match, 72 hours or more after the first such answer, the domain becomes `unverified`, with `lost_at` set, and `tenant.domain_verification_lost` is recorded. Routing on it stops, and another tenant that proves the domain can hold it. Verify it again once the record is back, with the same value: the domain keeps its token for as long as it is claimed.

### If the lookups fail

When Hodor's resolver does not answer, or answers with an error, the check is `lookup_failed`. That says nothing about the domain, so the domain keeps its state, `verified` or `failing`, and never loses its verification for it. The worker tries every hour, `lookup_failing_since` says since when the lookups fail, and the posture shows the finding `domain_verification_failing` with `outcome` `lookup_failed`. Ask the operator to check the resolver; nothing needs to change in your zone, unless `dig` shows that your own servers do not answer.

## To release the domain

```bash
curl -s -X DELETE http://localhost:8080/tenants/acme/api/v1/administration/domains/<domain id> \
  -H "Authorization: Bearer <the token>"
```

The answer is `204`. Routing on the domain stops at once, a [host](serve-a-tenant-on-its-own-host.md) on it is removed, and another tenant can prove it. Remove the `TXT` record afterwards. Through the console, releasing needs a sign-in of the last five minutes. `hodor-cli tenant release-domain --slug acme --domain example.com` does the same.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `last_check.outcome` is `record_missing` | No `TXT` record at `_hodor-challenge.example.com`: not published yet, published at the domain itself, or under a name the provider completed with the zone twice, such as `_hodor-challenge.example.com.example.com` | Publish it at the right name, wait for the provider, check it with `dig`, and verify again |
| `last_check.outcome` is `record_mismatch` | `TXT` records are there, and none holds this tenant's value: a mistyped value, quotes inside the value, or the record of another tenant or of an earlier claim | Copy the `value` of `GET /domains/{domain_id}` again, exactly. A domain released and claimed again has a new value |
| `last_check.outcome` is `lookup_failed` | Hodor's resolver did not answer within 10 seconds or answered with an error, or the domain's servers do not answer | Check with `dig` that the domain resolves; if it does, ask the operator to check `HODOR_DNS_RESOLVERS` and that the server and the worker can reach it. The domain keeps its state meanwhile |
| `409` `tenant.domain_taken` | Another tenant holds the domain: it proved it, and its record is still found, or its grace has not ended | Remove the other tenant's record from your zone if it is not yours to keep; it loses the domain 72 hours after its next check finds the record missing, and you can then verify |
| `409` `tenant.domain_already_claimed` | Your tenant claimed the name already | Use the domain that `GET /domains` lists |
| `409` `tenant.too_many_domains` | The tenant claims 50 domains | Release those it does not use |
| `422` `tenant.domain_name_invalid` | Not a domain name Hodor takes: an address with `@`, a single label such as `intranet`, an IP address, a name with spaces or other characters, an internationalized name not written in its `xn--` form, or `localhost` and names under `local`, `invalid` or `arpa` | Give the domain alone, as DNS writes it |

## Related

- [The tenant context: verified domains](../../architecture/contexts/tenant.md#verified-domains)
- [The administration interface: domains](../../api/admin-api.md#domains)
- [Route people to their organization's provider](route-people-to-their-provider.md)
- [Serve a tenant on its own host](serve-a-tenant-on-its-own-host.md)
- [Read the security posture](../administration/read-the-security-posture.md)
- [Decision 0123](../../decisions/0123-verified-domains.md)
