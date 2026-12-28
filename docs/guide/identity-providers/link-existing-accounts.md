# Link people's existing accounts to a provider

When you add a provider, some of your people already have an account with the address they use there: they registered with a password, or you created them. The first time such a person signs in through the provider, Hodor asks them to sign in to their account, and links the provider to it when they do. For your own organization's provider, you can let Hodor link those accounts by itself, for the domains you verified ([linking at a sign-in](../../architecture/contexts/federation.md#linking-at-a-sign-in), [Decision 0127](../../decisions/0127-linking-with-proof-of-control.md)).

![Linking at a sign-in, between the person's browser, Hodor and the identity provider: the browser comes back from the provider and finishes; Hodor finds no link, finds an account with the address the provider vouched for, keeps a pending link for the sign-in and refuses the step; the answer says a link waits; the person signs in to the account with its password or passkey, and its second factor; when the sign-in completes as that account, Hodor takes the pending link and links the identity, then answers signed in](../../images/diagrams/federation-linking-at-sign-in.svg)

1. The person signs in at the provider and comes back to Hodor.
2. Hodor finds no link for that identity, and finds an account of your tenant with the address the provider vouched for.
3. Hodor keeps a pending link for this sign-in, for ten minutes, and does not let the identity in.
4. The sign-in page says: "You already have an account with the address you use at Google. Sign in to it to link Google."
5. The person signs in to their account in the same sign-in: its password or a passkey, or a provider already linked to it, then its second factor if it has one.
6. When that sign-in completes, Hodor links the identity to the account.
7. The person is signed in. From then on Google signs them in to that account.

Nothing of this needs you: it is how every provider works. Hodor never links an identity because its address matches an account's. A person who cannot sign in to the account, because someone else made it with their address, links nothing.

## Before you begin

- To let a provider link by itself: a token whose role holds `identity-providers:write` in your tenant, such as `tenant_administrator`.
- The domain [verified](../tenants/verify-a-domain.md) by your tenant, such as `example.com`. A domain your tenant only claimed links nothing.
- A provider that is authoritative for that domain's addresses: one your organization runs, where nobody chooses their own address, such as your own Entra ID tenant or your own directory. Never a social provider where anyone types any address, and never a Microsoft provider that lets in any organization, a Facebook provider or a LinkedIn provider, which Hodor refuses.
- A provider that vouches for the addresses it gives: one that says `email_verified`, or one you set to [trust email](../../architecture/contexts/federation.md#when-a-provider-does-not-say-whether-it-vouches).

## To let a provider link the accounts of a domain by itself

Name the domain among the provider's automatic linking domains, when you add the provider:

```bash
hodor-cli provider add --tenant acme --alias corporate --name "Example staff" \
  --issuer https://login.microsoftonline.com/<your tenant identifier>/v2.0 --client-id <the client identifier> \
  --trust-email --automatic-linking-domain example.com
```

or on a provider you have:

```bash
curl -s -X PATCH http://localhost:8080/tenants/acme/api/v1/administration/identity-providers/<the provider identifier> \
  -H "Authorization: Bearer <the token>" -H 'Content-Type: application/json' \
  -d '{"automatic_linking_domains": ["example.com"]}'
```

The answer is the provider, `200`, with `"automatic_linking_domains": ["example.com"]`. A `PATCH` that gives the list replaces it whole; `[]` turns automatic linking off.

From then on, a person of `example.com` who signs in through `corporate` for the first time is linked to their account and signed in at once, without being asked anything, when all of these hold:

- your tenant holds `example.com` verified;
- `corporate` vouches for the person's address;
- the account's address is verified: the person registered with it, recovered a password through it, confirmed it, or your provisioning client gave it;
- the account may sign in;
- the account has no link to another provider, unless that provider also names `example.com`.

Otherwise the person is asked to sign in to the account, as for any provider. An account you created by hand, whose address nobody has proved yet, is never linked by itself.

> [!IMPORTANT]
> A [routing rule](../tenants/route-people-to-their-provider.md) that keeps the people of `example.com` from passwords and passkeys also keeps them from proving their accounts with one. When you route a domain to its provider and some of its people already have accounts, name the domain on the provider for automatic linking too, or those people cannot link.

## What changes

Each link is recorded in the audit log as `federation.identity_linked`, with `through` `sign_in` and `proof`, how the account was proved: `password`, `passkey` or `another_provider` when the person signed in to it, `trusted_domain` when the provider linked it by itself. A link that was waiting and was not made is recorded as `federation.link_refused`, with its reason: `not_proved` when the person signed in with a code by email only, `another_person` when they signed in to another account, `expired` after ten minutes. The person sees the link on their [linked identities page](../people/manage-your-own-account.md#to-link-the-identity-you-have-at-another-provider), and can unlink it there unless it is their last way in.

## Related

- [Linking at a sign-in](../../architecture/contexts/federation.md#linking-at-a-sign-in), [automatic linking](../../architecture/contexts/federation.md#automatic-linking) and [accounts made in advance](../../architecture/contexts/federation.md#accounts-made-in-advance)
- [Identity providers in the administration interface](../../api/admin-api.md#identity-providers)
- [Verify a domain](../tenants/verify-a-domain.md) and [route people to their organization's provider](../tenants/route-people-to-their-provider.md)
- [Manage your own account](../people/manage-your-own-account.md), where a person links and unlinks providers
