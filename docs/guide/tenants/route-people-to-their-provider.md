# Route people to their organization's provider

A tenant's routing rules send each person to the right way in. The people of `example.com` type their address on the sign-in page and land at their company's identity provider; the people of one application see only the providers that application offers; the people of the office network go to the provider that serves it. Finding a person's provider from their address is home realm discovery ([routing and home realm discovery](../../architecture/contexts/federation.md#routing-and-home-realm-discovery), [Decision 0125](../../decisions/0125-routing-and-home-realm-discovery.md)).

![Home realm discovery, between the sign-in page, Hodor and the organization's provider: the page asks for the route before an address and is answered; the page asks for the route of the address the person typed; Hodor tries the rules of the sign-in's application, then the tenant's, with the domains this tenant holds verified; it answers one provider and no password; the page chooses that provider and is answered its address; the browser goes to the organization's provider, where the person signs in](../../images/diagrams/home-realm-discovery.svg)

1. When the sign-in page opens, it asks Hodor for the route before any address.
2. Hodor answers which providers to offer, whether a password is allowed, and whether the tenant routes by the domain of an address.
3. The person types `ana@example.com`, and the page asks for the route of that address.
4. Hodor tries the rules of the sign-in's application, then the tenant's, and reads whether your tenant holds `example.com` verified.
5. Your rule sends `example.com` to one provider and allows no password.
6. The page chooses that provider, as a person who pressed its button would.
7. The browser goes to the company's provider, where the person signs in.

## Before you begin

- A token whose role holds `identity-providers:write` in your tenant, such as `tenant_administrator`; to read rules, `identity-providers:read`, which `tenant_auditor` holds too.
- The provider the rule sends people to, added to the tenant and enabled: see [the administration interface](../../api/admin-api.md#identity-providers) or `hodor-cli provider add`.
- For a rule by domain, the domain [verified](verify-a-domain.md) by your tenant. A rule may name a domain before it is verified; it routes nothing until then.

## To send a domain to its provider

```bash
curl -s -X POST http://localhost:8080/tenants/acme/api/v1/administration/routing-rules \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"name": "Example staff", "domains": ["example.com"], "providers": ["corporate"]}'
```

The answer is the rule, `201`. `own_ways` is `false` unless you say otherwise: the people of `example.com` can no longer sign in to your tenant with a password, a passkey, or a code or a link by email, whatever they type, and the page sends them to `corporate` at once. With `hodor-cli`:

```bash
hodor-cli routing add --tenant acme --name "Example staff" --domain example.com --provider corporate
```

To let them choose a password too, give `"own_ways": true` or `--own-ways on`: the page then offers the provider and "Continue with a password". To offer several providers, list them in the order the page shows them.

## To route one application's sign-ins

Give the application's identifier. The rule applies only to the sign-ins made for that application, and is tried before the tenant's rules:

```bash
hodor-cli routing add --tenant acme --name "Payroll uses the corporate provider" \
  --application <application id> --provider corporate
```

A rule without domains applies from the moment the page opens: here the payroll application's sign-in page offers `corporate` alone and no password.

## To route a network

Give the ranges of addresses, as CIDR:

```bash
hodor-cli routing add --tenant acme --name "Office" --network 203.0.113.0/24 --provider corporate --own-ways on
```

The address is the one Hodor sees, the [client address](../../api/api-spec.md#the-client-address): behind a proxy, only a proxy the operator names as trusted forwards the person's own.

## To choose which rule wins

The rules of the sign-in's application are tried first, then the tenant's. Within each, the lowest `priority` first, from 1 to 1000, 100 unless given; then the oldest. The first rule that matches decides; a sign-in no rule matches gets every enabled provider and Hodor's own ways, as before you had rules.

`GET /routing-rules`, or `hodor-cli routing list --tenant acme`, lists them in that order within each group.

## To change or remove a rule

`PUT /routing-rules/{rule_id}`, or `hodor-cli routing change`, replaces the whole rule: give every part you want it to keep. `DELETE /routing-rules/{rule_id}`, or `hodor-cli routing remove`, removes it; through the console, removing needs a sign-in of the last five minutes. The change applies to the next request of every sign-in.

## What applications can send

An application that knows the person's organization sends `domain_hint=example.com` to the authorization endpoint, or the person's address as `login_hint`. The sign-in page asks for the route of the hint at once and goes to the provider when the rule sends the domain to one provider without a password. A hint chooses nothing a person could not choose by typing it.

## What a rule does not do

- **It does not end sessions.** A person who already has a session in the browser is not asked again. A rule of one application holds for the sign-ins made for it; a session made for another application or on the account page is used as it is. To keep a domain's people from passwords everywhere, write the rule for the tenant, without an application.
- **It does not limit which provider a person may choose.** Every enabled provider of the tenant can still be chosen; the rule chooses what the page offers and whether Hodor's own ways are allowed.
- **It does not tell anyone whether an account exists**, nor which tenant holds a domain: the route of an address depends only on its domain, the application, the network and your rules, and a domain your tenant does not hold verified is answered as a domain no rule names ([what discovery tells](../../architecture/contexts/federation.md#what-discovery-tells)).

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| The people of the domain still see the password | The domain is not verified by your tenant, or a rule tried before matches them and allows a password | Check the domain's `status` in `GET /domains`; read the order of your rules |
| "Your organization's sign-in is not available right now" | Every provider the rule offers is disabled, and the rule allows no password | Enable the provider, or change the rule |
| A person who signs in with a username is refused their right password | Their own address is of a domain a rule routes without Hodor's own ways | Expected: they sign in through the provider |
| `422` `federation.routing_rule_invalid` | A part breaks its rule, the rule offers no provider and no password, or it names an alias the tenant does not have; `detail` says which | Fix that part |
| `409` `federation.too_many_routing_rules` | The tenant has 50 rules | Remove those it does not use, or merge rules with the same choice |

## Related

- [Verify a domain](verify-a-domain.md)
- [The federation context: routing and home realm discovery](../../architecture/contexts/federation.md#routing-and-home-realm-discovery)
- [The administration interface: routing rules](../../api/admin-api.md#routing-rules)
- [The sign-in page: being sent to one's organization's provider](../../architecture/hosted-pages.md#being-sent-to-ones-organizations-provider)
- [Decision 0125](../../decisions/0125-routing-and-home-realm-discovery.md)
