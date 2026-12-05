# Decision 0123: A tenant proves a domain with a DNS TXT record holding a random token it is given; the worker checks it again every day and takes it away after 72 hours of answers that the record is missing, never for a lookup that failed; a verified domain is held by one tenant at a time in a table of the platform, and claiming blocks nobody

Status: Accepted (requested by the project owner's coordinator on 2026-12-04, with the trade-off that a domain whose record was removed while the resolver fails is taken away only 72 hours after the lookups answer again). It builds Issue-179 of [Milestone 24](../product/epics.md#milestone-24-every-provider-and-the-way-to-the-right-one), the first part of 0.8.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)).

## Context

Requirement-Tenancy-03 asks for domains verified by DNS TXT, used for the issuer and for routing to identity providers. Two later issues build on it: routing by the domain of a person's address (Issue-182) and a tenant's own host (Issue-186). Both act on a domain only when the tenant has proved it controls the domain, so the proof is what keeps one tenant from routing or answering for another's people.

[Threat-Tenancy-07](../security/threat-model.md#multi-tenancy), custom domain takeover, has named the controls since the first threat model: DNS verification, periodic re-verification, and the domain released on failure. Building them raised these questions:

- **What the record holds, and where.** A value anyone can compute, such as the domain's name hashed, would be proved by whoever reads the zone after its owner published it.
- **What a claim blocks.** If the first tenant to claim a name held it, a tenant could claim `example.com` before its owner does, and keep it from them without proving anything.
- **How one tenant is kept from holding a domain another holds.** Every tenant's rows are kept apart by row-level security, so a unique index of a tenant table cannot see another tenant's row.
- **When a domain stops being verified.** A record removed on purpose, a domain sold or left to expire, and a resolver that failed for an hour all look the same to one lookup.
- **Who resolves.** A lookup made through a resolver a request names, or a server a tenant chooses, proves nothing.
- **What is said when it fails.** The epics say a record that does not match or disappears leaves the domain unverified and says so.

## Decision

### Claiming and the record

- **A tenant claims a domain by its name**, and is given a record to publish: a `TXT` record at `_hodor-challenge.<domain>` whose value is `hodor-domain-verification=<token>`. The token is 32 random bytes from the operating system's generator, written in base64url without padding, 43 characters, made when the domain is claimed and kept for as long as the claim exists. Claiming the name again after releasing it gives a new token.
- **The record is under a label of its own**, not at the domain itself, so that it does not crowd the domain's own `TXT` records, such as its sender policy, and can be delegated with a `CNAME` to whoever runs the tenant's DNS.
- **A name is a domain name of the form DNS writes**: at most 253 characters, at least two labels of 1 to 63 letters `a` to `z`, digits and hyphens, none starting or ending with a hyphen, the last not made of digits alone. It is lowercased and one final dot removed. An internationalized name is given in its ASCII form, starting `xn--`. `localhost` and names under `localhost`, `local`, `invalid` and `arpa` are refused. A tenant claims at most 50 domains.
- **A verified domain covers its name alone**, not its subdomains. `eu.example.com` is claimed and proved apart from `example.com`, at `_hodor-challenge.eu.example.com`, so a tenant to which a company delegated one subdomain proves that subdomain and no more.

### Proving it, and holding it

- **Verifying looks the record up once**, when an administrator asks. The domain becomes verified if one of the `TXT` records at the name holds the value exactly, each record's strings joined as they are. Otherwise it stays unverified, and the answer says what was found: `record_missing` when the name has no `TXT` record, `record_mismatch` when it has some and none holds the value, such as another tenant's, and `lookup_failed` when the resolver did not answer.
- **Claiming blocks nobody.** Any number of tenants may claim the same name, each with its own token. Only a verified domain is held, and only one tenant holds a name at a time: claiming or verifying a name that another tenant holds is refused with `tenant.domain_taken`, which does not say which tenant holds it. The epics' "can be verified by another only after the first lets it go" is this: the first releases the domain, or loses it by failing its checks.
- **The holder is kept in a table of the platform**, `platform.verified_domain`: the name, the tenant and the domain, outside row-level security like the directory of tenants, and written only by a trigger of `tenant.domain` with the rights of the schema's owner. Its primary key is the name, so two tenants that verify one name at the same moment cannot both commit: the second is refused with `tenant.domain_taken`. The application reads it to refuse a claim early, and, in later issues, to find the tenant of a domain before any tenant is known. It holds no token, address or setting.

### Checking it again

- **The worker checks every verified domain again every 24 hours**, through the same lookup, on leases like the bundles of trust domains, eight at once per worker.
- **A definitive answer that the record is not there starts a grace of 72 hours.** `record_missing`, the name having no `TXT` record or not existing at all, and `record_mismatch` are definitive: DNS answered. The domain becomes `failing`, and is still verified: routing and a host keep working. It is checked again every hour. A check that passes makes it verified again. When a definitive failure comes 72 hours or more after the first, the domain becomes unverified, and says when it lost its verification and what the last check found.
- **A lookup that failed never takes a domain away.** `lookup_failed`, a timeout, a server failure or a refusal, says nothing about who controls the domain. The domain keeps its state, `verified` or `failing`, and is checked again every hour; it starts no grace and ends none. The security posture shows it, the metric of the checks counts it, and when the lookups of more than one tenant fail in one pass the worker logs it once as the resolver's failure. Counting it toward the grace would turn a fault of the operator's infrastructure into an outage of every tenant's routing after three days. The takeover protection holds without it: a domain that expired loses its delegation at its registry and answers that it does not exist, and a domain sold or moved is served by its new owner's servers, which answer without the record.
- **Why 72 hours.** A record removed by mistake or a change of DNS provider must not take a tenant's routing or host away at once. A domain sold or left to expire must not stay with its former tenant for long. Three days is the window most providers of mail and hosting give to prove a domain, and an administrator who watches the posture sees the failure within the hour.
- **What is said.** The first failure records `tenant.domain_check_failed`, a recovery `tenant.domain_check_recovered`, and the loss `tenant.domain_verification_lost`, each with the domain's name and what the check found, in the tenant's audit log. The security posture gets a check, `domain_verification_failing`, of severity `medium`: one finding for each domain that is failing, each verified domain whose lookups fail, its detail saying `lookup_failed`, and each that lost its verification and was not verified again or released. A failed lookup records no event: it is the resolver's, not the tenant's. A check that starts failing makes the posture worse, which raises the alert `posture_worsened` of Issue-172 by webhook and by email to the tenant's security contacts.

### The resolver

- **Every lookup goes through a port**, `DomainResolver`, whose adapter is a stub resolver over the servers the operator names in `HODOR_DNS_RESOLVERS`, or the host's configured servers when it is unset. No request, tenant or administrator names a server.
- **The adapter asks for the fully qualified name**, so no search domain is added; reads no hosts file; keeps no cache, so a record removed is seen at the next check; asks over UDP and falls back to TCP; and gives up after 10 seconds.
- **Hodor does not validate DNSSEC itself.** An operator who wants the answers authenticated names a validating resolver on a path they trust, as the threat model says.

### Rights and surfaces

- Two new permissions: `domains:read`, which the tenant auditor holds, and `domains:write`. Five operations of the administration interface, `GET` and `POST /domains`, `GET` and `DELETE /domains/{domain_id}` and `POST /domains/{domain_id}:verify`, and four commands, `hodor-cli tenant domains`, `claim-domain`, `verify-domain` and `release-domain`. Releasing a domain needs a recent sign-in through the console, as an action of level 3: routing and a host stop at once.
- **The console's screen of domains comes with routing** (Issue-182), whose rules choose providers by verified domain.

## Consequences

- Issue-182 and Issue-186 find a domain's tenant with one read of `platform.verified_domain`, and act only on a domain that is verified or failing.
- A tenant that stops controlling a domain keeps it for at most 72 hours and a day after the record disappears, while Hodor's resolver answers: the daily check, then the grace. While the resolver fails, nothing is lost and nothing is taken: a domain sold during an outage of the resolver goes to its new owner 72 hours after the lookups answer again.
- A domain whose own servers stop answering while it is still delegated to them stays with its tenant until they answer. No one else can prove it meanwhile, since no one's record can be read.
- A tenant can no longer be kept from its own domain by another that claims it first; it can be kept by one that proved it, which is what proving means. The owner then removes the other tenant's record, and the other tenant loses the domain after its grace.
- An operator whose resolver fails keeps every tenant's verified domains. The posture says so from the first hour, the metric of the checks counts each `lookup_failed`, and the worker's log names the resolver.
- One more table outside row-level security. It holds routing data only, and the schema rules list it with this page and [the tenant context](../architecture/contexts/tenant.md#platformverified_domain) as its justification.

## Alternatives considered

- **A token derived from the tenant**, such as an HMAC of the tenant's identifier and the name, stored nowhere. Set aside: anyone who learned the key could prove any tenant, and a token cannot be replaced without replacing the key for every tenant. A random token stored with the claim is unguessable and is the tenant's alone.
- **The record at the domain itself**, as some providers ask. Set aside: it crowds the domain's own `TXT` records, cannot be delegated without the domain, and gains nothing.
- **The first claim holds the name.** Set aside: it lets a tenant keep a domain from its owner without proving anything.
- **A unique index across tenants through a function that bypasses row-level security.** Set aside: a function of the application role that reads every tenant's domains is a hole that must stay narrow forever; a table written only by a trigger and holding routing data alone is the pattern the directory of tenants already follows, and is what routing needs to read anyway.
- **Losing the verification at the first failed check.** Set aside: one bad hour of DNS would take a tenant's routing away. **Never losing it**, as some products do: set aside, as it leaves a sold or expired domain with its former tenant, which is the dangling record Threat-Tenancy-18 names.
- **Counting every failure toward the grace, the resolver's own included**, as this decision first said. Set aside: a resolver that fails for three days, an infrastructure fault of the operator's, would take every tenant's verified domains and with them its routing. The reason given for it, that an expired domain's servers never answer, does not hold: its registry removes the delegation, and the name answers that it does not exist.
- **A severity of its own for a failed lookup**, as another check of the posture. Set aside: the finding is the same, a domain whose proof cannot be read; its detail says `lookup_failed`, and a check's name and severity never change once released.
- **The worker also checks unverified claims on its own**, so that a tenant need not ask. Set aside for now: an administrator asks once the record is published, and an unverified claim checked forever by the worker costs lookups for nothing. It can be added without changing the record.
