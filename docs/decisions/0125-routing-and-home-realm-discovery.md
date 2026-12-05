# Decision 0125: A tenant's routing rules, of the tenant or of one application, choose by a verified domain, an application and the network a sign-in comes from which providers the sign-in page offers and whether Hodor's own ways are allowed; the first rule that matches decides, the server holds every way in to it, and the answer depends on nothing about accounts

Status: Accepted (requested by the project owner's coordinator on 2026-12-04, with the trade-off that the sign-in page still shows the links to recover a password and to register when a rule leaves out Hodor's own ways, which the server then refuses). It builds Issue-182 of [Milestone 24](../product/epics.md#milestone-24-every-provider-and-the-way-to-the-right-one), the first part of 0.8.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)), on the verified domains of [Decision 0123](0123-verified-domains.md).

## Context

Requirement-Federation-07 asks for routing by domain, home realm discovery, configurable per tenant, per application and per policy. The epics say what Issue-182 holds: rules per tenant and per application, by verified domain, by application and by a condition of the flow, choosing a provider or a list to offer; the sign-in page asks for the address first when the tenant routes; `login_hint` and `domain_hint` are read. Its acceptance: an address of a routed domain never reaches the password step unless the rule allows it; a rule of one application never applies to another; a domain that is not verified routes nothing.

Building it raised these questions:

- **Where a rule lives.** A provider could carry the domains it serves, as some products do. A rule of one application, or one that holds only from a network, does not fit on a provider.
- **Which rule decides** when several match: one of the application and one of the tenant, or two of the tenant.
- **What "a condition of the flow" is** before flows can be edited, which is Milestone 26.
- **How discovery is asked.** The identifier step is the step that reads an address. Once it is satisfied, [an alternative](../architecture/contexts/authentication.md#alternatives), a provider among them, is no longer accepted, so the identifier step cannot be what offers the providers.
- **What "never reaches the password step" covers.** A person can type a username instead of an address, sign in with a passkey, ask for a code or a link by email, register, or recover a password. Each is a way around a rule that only reads what was typed.
- **What discovery tells.** A sign-in form is the most probed surface of the system ([what the person signing in can learn](../architecture/contexts/authentication.md#what-the-person-signing-in-can-and-cannot-learn)). Discovery must not tell whether an account exists, nor which tenant holds a domain to someone who is not in it.

## Decision

### A rule

- **A routing rule belongs to the federation context**, beside the providers it names. A tenant has at most 50.
- **A rule is of the tenant or of one application**, named by its identifier. A rule of an application applies only to the sign-ins made for that application, and is never read for another.
- **It matches a sign-in when each of its criteria holds**; a criterion it leaves empty holds for every sign-in:
  - **domains**, at most 20: the domain of the address the person gives is one of them, exactly, and the tenant holds that domain verified, `verified` or `failing` in [Decision 0123](0123-verified-domains.md)'s words. A rule with domains matches no sign-in before an address is given, and no identifier that is not an address.
  - **the application**: the sign-in is made for it.
  - **networks**, at most 20 ranges of IP addresses: the address the sign-in comes from is in one of them. This is the condition of the flow that Issue-182 holds; conditions on the flow itself come with flow editing (Milestone 26).
- **It chooses**: a list of at most 10 of the tenant's providers to offer, in its order, and whether **Hodor's own ways** are allowed. Hodor's own ways are every way in that Hodor itself proves: a password, a passkey, and a code or a link by email. A rule must offer a provider or allow Hodor's own ways.
- **The first rule that matches decides.** The rules of the sign-in's application are tried before the tenant's, and within each, by priority, from 1 to 1000, lowest first, then oldest first. A specific rule comes before a general one without the administrator having to number them so.
- **A sign-in no rule matches** takes the tenant's default: every enabled provider offered, and Hodor's own ways allowed, as before Issue-182.
- **A disabled provider is left out** of what a rule offers. A rule left with no provider and without Hodor's own ways offers nothing, and the page says that the organization's provider cannot be reached: it never falls back to a password.

### The sign-in's application

- **The application of a sign-in is read on the server**: the application of the client whose [pending authorization request](../architecture/contexts/oauth.md#signing-in-and-coming-back) the browser holds when the sign-in starts, kept with the sign-in. Nothing in the page's address names it. A sign-in started without one, from the account page, has none and is matched only by the tenant's rules.

### Discovery

- **The page asks for the route**, which changes nothing: `GET /interaction/sign-in/route` before an address is given, which only rules without domains can match, and `POST /interaction/sign-in/route` with the address, or with a domain alone. The answer is the providers to offer, whether Hodor's own ways are allowed, and whether a rule decided.
- **The page asks for the address first when the tenant routes by domain**: it asks for the route with what the person typed before it submits the identifier. One provider and no Hodor's own ways sends the person to the provider at once; a list shows those providers, with a way to go on with a password when the rule allows it; anything else goes on to the password as before.
- **`login_hint` and `domain_hint` are read**: the authorization endpoint keeps `domain_hint` as it keeps `login_hint`, at most 255 characters, and both reach the sign-in page in its address. The page asks for the route of the hint's address or domain when it opens, and follows it at once only to one provider without Hodor's own ways; otherwise it shows the form, the address filled in. A hint chooses nothing the person could not choose by typing it.

### The server holds every way in to the rule

The page is never what keeps a rule. With the sign-in's application and the address it comes from:

- **The identifier step** asks the route of what was typed. When the rule does not allow Hodor's own ways, it is refused with `403` and `authentication.method_not_offered`, and the sign-in does not move.
- **The password and the passkey** ask the route of the person's own address, whatever was typed: a username or a passkey cannot go around a rule of the person's domain. When it does not allow Hodor's own ways, they are rejected as a wrong password or a wrong answer is, after the same work.
- **A code or a link by email, registration and password recovery** ask the route of the address given, and are refused with `authentication.method_not_offered`, nothing sent. A sign-in at the end of a registration or a recovery asks the route of the person's address, and does not complete when it is refused.
- **Choosing a provider is not limited.** Every enabled provider of the tenant can still be chosen; the person proves who they are at the provider. A rule chooses what the page offers and whether Hodor's own ways are allowed.

### What discovery tells, and to whom

- **A route depends only on the address's domain, the application, the network and the tenant's rules**, never on whether an account exists or what it holds. An address of a domain answers the same whether anyone has it, and the identifier step's answer is still the same for every identifier when Hodor's own ways are allowed.
- **A tenant reads only the domains it holds itself**, from `platform.verified_domain` under its own identifier. An address of a domain another tenant holds is answered as any domain no rule routes, with the default. The answer never names a rule, a domain or a tenant.
- **Discovery is counted** with every request of the interaction interface, the limited endpoint `interaction`, per address and per tenant.

### Rights and surfaces

- The rules are managed with the providers' permissions, `identity-providers:read` and `identity-providers:write`: a rule is how a tenant's providers are offered. Five operations of the administration interface, `GET` and `POST /routing-rules`, `GET`, `PUT` and `DELETE /routing-rules/{rule_id}`; four commands, `hodor-cli routing list`, `add`, `change` and `remove`; and the console's screen of routing, with the tenant's verified domains beside it, which Decision 0123 left to Issue-182.

## Consequences

- An organization's people are sent to its provider by their address, on every application of the tenant or on one, and cannot sign in with a password, a passkey or a code when the rule says so, whatever they type.
- **A rule of an application holds for the sign-ins made for it.** A session the person already has, made for another application or on the account page, is used by the application as every session is. A tenant that must keep the people of a domain from Hodor's own ways at all writes the rule for the tenant. This is written in the threat model as a residual risk.
- A person of a routed domain who registered before the rule, or has a password, keeps the account; the password stops working while the rule holds. Linking that account to the provider is Issue-183.
- A tenant that releases a domain, or loses it, stops routing it at once: its rules stay, and route nothing until the domain is verified again.
- Two more surfaces of the interaction interface, both reads, and one more column of a sign-in, its application (migration 0182). The rules are kept in `federation.routing_rule` (migration 0181), under row-level security.

## Alternatives considered

- **Domains on the provider**, a provider serving the addresses of the domains it lists. Set aside: a rule of one application, or one for a network, does not fit on a provider, and two applications that send one domain to two providers could not be said.
- **The identifier step answering the route.** Set aside: once it is satisfied, a provider can no longer be chosen in the same sign-in, so the person would start again to follow the route.
- **Finding the tenant of an address across the installation**, from `platform.verified_domain`, so that one sign-in page for every tenant sends a person to their tenant. Set aside: it tells anyone which tenant holds a domain, and a sign-in is always of one tenant, whose address the application knows.
- **One order for every rule, by priority alone.** Set aside: an administrator would have to number the rules of each application under the tenant's to have them tried first, and a new tenant rule could hide an application's.
- **Rules matched by a pattern of the address**, such as a regular expression or a suffix. Set aside: a verified domain covers its name alone ([Decision 0123](0123-verified-domains.md)), and a pattern could route a domain the tenant never proved.
- **Limiting the providers a person may choose to the rule's.** Set aside for now: a provider is not a way around a rule, since the person proves who they are there, and a rule with a domain cannot apply before the person is known.
- **Holding a rule only on the page.** Set aside: the page is a convenience, and a username, a passkey, a code by email or a registration would go around it.
- **Answering an address of a domain another tenant holds with a refusal of its own.** Set aside: it would tell which domains some tenant holds.
