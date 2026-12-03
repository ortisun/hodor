# Decision 0105: Limits on requests are fixed windows of one minute, counted in PostgreSQL per address, client and tenant before any work, under the installation's ceilings and the tenant's own bounds

Status: Proposed (requested by the project owner, who planned 0.7.0 in [Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)). It builds Issue-159 of Milestone 20.

## Context

Requirement-Security-09 asks for limits on requests per tenant, client, address and account on every endpoint a stranger can reach. Until now Hodor had three limits of its own kind: the attempts of the password step and the lockout, per account ([the authentication context](../architecture/contexts/authentication.md)); the codes and links by email, per address asked about; and the ten registrations a minute from one address of the registration endpoint ([Decision 0080](0080-the-registration-endpoint.md)). Nothing bounded the token, revocation, introspection, pushed request, authorization and backchannel authentication endpoints, the Authorization API, the rest of the interaction interface or the start of a sign-in through an identity provider. [Milestone 3](../product/progress.md#before-milestone-3-is-used-anywhere-real) left them for later, waiting for an address Hodor could trust behind a load balancer, which [the client address](../api/api-spec.md#the-client-address) now gives.

[Milestone 20](../product/epics.md#milestone-20-limits-origins-and-breached-passwords) names what Issue-159 builds: one limiter port with a fixed window counted in PostgreSQL and shared by every server; bounds per tenant, client and address, with the installation's ceilings and the tenant's settings within them; `429` with `Retry-After` and the `RateLimit` and `RateLimit-Policy` headers; a metric per limit with bounded labels. A request past a bound does nothing, the bound of one tenant, client or address never counts another's, two servers of one installation count together, and a refused request costs no hash of a password or a secret.

Building it asks questions the milestone does not answer:

- **Where the counters are kept, and in which context.** Redis is optional ([Decision 0007](0007-postgres-required-redis-optional.md)), and counters in each server's memory would let an installation of three servers take three times the bound.
- **Which window.** A fixed window is simple and costs one row per counter; a sliding window or a token bucket is smoother and costs more.
- **In which order the bounds are counted**, so that a stranger at one address cannot spend the whole tenant's bound.
- **How a client is known** before it has proved who it is, since counting after the check would spend a hash on every refused request.
- **What happens when the counters cannot be reached.**
- **How the tenant's own bounds and the installation's ceilings meet.**
- **Which answer each endpoint gives**, since the OAuth endpoints answer JSON of their RFCs and the others problem documents.

## Decision

### One port, a fixed window of one minute, counted in PostgreSQL

- **The port is `RequestLimiter`, of the tenant context.** It adds one to a counter of a window and answers the count. Its only implementation stores the counters in `tenant.request_counter`, a tenant table under row-level security, one row per tenant, endpoint, bound, key and window, made or incremented by one `INSERT … ON CONFLICT DO UPDATE … RETURNING`. Every server counts in the same rows, so an installation of any number of servers counts once. A memory implementation serves the tests of the use case.
- **The use case is `RequestLimits`, of the tenant context**, since a tenant's bounds are a policy of the tenant, as its lockout is. It reads the tenant's settings and counts in one unit of work.
- **The window is fixed, one minute long, starting on the minute** of the clock. A counter's row records when its window ends, and the worker removes the rows of ended windows, the cleanup kind `request_counters`.
- **Each bound counts requests, not failures.** A failure is known only after the work a limit is meant to spare.

### What is counted

| Limited endpoint | Requests | Bounds |
|---|---|---|
| `token` | `POST /oauth2/token` | Tenant, client, address |
| `pushed_request` | `POST /oauth2/par` | Tenant, client, address |
| `backchannel_authentication` | `POST /oauth2/bc-authorize` | Tenant, client, address |
| `revocation` | `POST /oauth2/revoke` | Tenant, client, address |
| `introspection` | `POST /oauth2/introspect` | Tenant, client, address |
| `authorization` | `GET` and `POST /oauth2/authorize` | Tenant, client, address |
| `registration` | `POST /oauth2/register`, whatever its outcome, and every request to `/oauth2/register/{client_id}` | Tenant, client (the managed registration), address |
| `authorization_api` | Every request under `/api/v1/authorization` | Tenant, address |
| `interaction` | Every request under `/interaction` but the next one | Tenant, address |
| `identity_provider` | `POST /interaction/sign-in/providers/{alias}`, the start of a sign-in through an identity provider | Tenant, address |

The device endpoint of the device authorization grant takes a limited endpoint of its own when Issue-195 builds it. The bounds per account stay the authentication context's: the attempts of the password step and the lockout, and the codes and links by email per address asked about. The registration endpoint's ten registrations a minute from one address stay, beside the bounds above.

### Counted before any work, narrowest first

- **The limit is checked in the request's path, before the handler.** A refused request reaches no use case: no client is authenticated, no secret hashed, no password checked, nothing stored but the counter.
- **A client is known by the identifier the request names**, before it proves anything: the user of `Authorization: Basic`, else `client_id` in the form or the query, else the `sub` of a `client_assertion`, read without checking its signature, else the path of a registration. An identifier longer than 255 characters is not counted per client.
- **An address is the [client address](../api/api-spec.md#the-client-address)**, read from trusted proxies only. An IPv6 address is counted by its `/64` network, which one host usually holds whole.
- **Keys are SHA-256 digests** of the client's identifier and of the address or network, so the counters hold neither in clear.
- **The bounds are counted narrowest first: address, then client, then tenant, and a request refused by one is not counted by the next.** A stranger at one address spends at most the address's bound of the client's and the tenant's in a minute.

### Bounds: the installation's ceilings, the tenant's within them

- **Every bound has a ceiling**, the installation's, with a default for each limited endpoint and bound. The operator replaces some with `HODOR_REQUEST_LIMITS`, `endpoint.bound=count` pairs such as `token.address=1200`; the server refuses to start with a name it does not know, a bound the endpoint does not have, a pair given twice, or a count outside 1 to 1,000,000.
- **A tenant may set its own bound** for any of them, through `PUT /request-limits` of the administration interface or `hodor-cli tenant request-limits`, stored in its settings as `request_limits`. The bound in force is the lower of the tenant's and the ceiling: a tenant can make a bound tighter, never looser. A tenant's bound above the ceiling is kept and has no effect while the ceiling is lower.
- **No bound can be turned off**, by the operator or the tenant.

### The answer

- **A refused request is answered `429`** with `Retry-After`, the seconds until its window ends and at least one, and the headers of [the draft of the HTTP working group on rate limit headers](https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/), version 10: `RateLimit-Policy` names the bound, its quota and window, `"address";q=600;w=60`, and `RateLimit` what is left, `"address";r=0;t=17`.
- **An admitted request carries the same two headers**: `RateLimit-Policy` lists every bound counted, and `RateLimit` names the one with the fewest requests left.
- **The body is the endpoint's kind of error.** The token, pushed request, backchannel authentication, revocation, introspection and registration endpoints answer the JSON of OAuth, `{"error": "temporarily_unavailable"}` with a description, not kept by any cache, as the registration endpoint already did. The authorization endpoint, the Authorization API, the interaction interface and the start of a sign-in through a provider answer a problem document with the code `request.too_many_requests`.

### What is recorded

- **`tenant.request_limit_reached`**, an event of the tenant and so a record of its audit log, the first time a bound refuses a request in a window: the endpoint, the bound, its count per minute, when the window started, and the client's identifier as named for a bound per client. Never the address. One event a window at most for each counter, since it is recorded only by the request that takes the count one past the bound.
- **`hodor.http.request_limit.refused`**, a counter of refused requests with the labels `endpoint` and `bound`, ten values and three: no tenant, client or address is a label.
- **`hodor.http.request_limit.unavailable`**, a counter of requests let through because the counters could not be reached, with the label `endpoint`.

### When the counters cannot be reached, the request goes on

A request whose counting fails is let through, with an error in the log and the metric above. Every limited endpoint needs the same database to do anything, so a database that cannot count cannot serve either; refusing would turn a short failure of the counters into a failure of every sign-in.

## Consequences

- Every endpoint the milestone names is bounded across every server of an installation, and every endpoint a later version adds takes a limited endpoint name in the same table.
- Each limited request costs one more short transaction: a read of the tenant's settings and one to three upserts. The tenant's own counter is one row that every limited request of the tenant updates, so the requests of one tenant to one endpoint are serialized on it for the length of an upsert; that bounds one tenant to some thousands of limited requests a second on one endpoint. Redis as the store of counters, for installations that need more, is Milestone 35's, behind the same port.
- A stranger who knows a client's identifier can spend that client's bound from many addresses, since the client is counted before it proves who it is; Threat-OpenID-84 accepts it, as the price of spending no hash on a refused request.
- People behind one address, such as a company's network, share its bounds. The defaults are written for a few hundred people signing in at once from one address; an installation with more raises the ceilings.
- The tenant's bound per client and per address is the same for every client and every address of an endpoint. A bound for one client alone is not offered.

## Alternatives considered

- **Counters in each server's memory.** No round trip. Set aside: the milestone asks for one count across servers, and a bound that grows with the number of servers is no bound.
- **Redis now.** Faster, and made for counters. Set aside: Redis is optional, PostgreSQL is not, and Milestone 35 brings Redis behind the same port.
- **A sliding window or a token bucket.** Smoother at the edges of a window, where a fixed window lets up to twice the bound through in two seconds. Set aside: more state per counter and a read before every write, for a difference the bounds' sizes already allow for.
- **Counting the tenant first.** Simpler to explain. Set aside: a stranger at one address could then spend the tenant's whole bound with requests its own address bound refuses.
- **Counting after the client is authenticated**, so that only a client spends its own bound. Set aside: every refused request would then cost the hash of a secret or the check of a signature, which is what a limit is for, and the milestone forbids it.
- **Refusing when the counters cannot be reached.** Stricter. Set aside: the endpoints behind need the same database, and a refusal would add nothing but an outage.
- **The tenant's bound above the installation's ceiling refused when it is saved.** Clearer to an administrator. Set aside: the ceiling is the operator's, may change on any restart, and is not known to the command-line tool; the administration interface answers the bound in force beside the tenant's own.
- **A bound per account at every endpoint.** Set aside: an account is known only after the identifier step, where the authentication context already counts attempts per account; before it, the address and the tenant are what is known.
