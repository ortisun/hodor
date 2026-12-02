# Decision 0085: A software statement is accepted only from an issuer the tenant names, wins over the body, and still answers to the policy

Status: Accepted

## Context

[Decision 0049](0049-dynamic-client-registration.md) names three ways a tenant may let a client register itself, and the second is a software statement ([RFC 7591, section 2.3](https://www.rfc-editor.org/rfc/rfc7591#section-2.3)): a JSON Web Token, signed by someone the tenant trusts, such as the operator of an ecosystem, saying what a piece of software may register as. It says the statement's claims win over the same members of the body, and that the tenant's policy still applies. [Decision 0075](0075-the-registration-settings-of-a-tenant.md) let a tenant choose the way before it worked, and [Decision 0080](0080-the-registration-endpoint.md) refused every statement until Issue-135, since no tenant could name an issuer.

Six questions were open. Where does a tenant say whom it trusts, and how are the issuer's keys known? What must a statement be to be accepted, and must it expire? Which claims win, and over what? How does a statement go together with an initial access token, which already admits a registration on its own? When, in what a registration goes through, is the statement checked, given that checking it may mean fetching the issuer's keys? And what is recorded?

## Decision

### A tenant names the issuers it trusts, each with keys or a key set address

A tenant holds a list of **issuers of software statements**, made and removed by its administrators under client registration:

- **The issuer**, the text the statements' `iss` must hold, compared exactly: 1 to 2000 characters without control characters. Ecosystems write it as they like, an address or a name such as `OpenBanking Ltd`, so no form is imposed. One issuer is named once in a tenant.
- **A name**, 1 to 100 characters, for administrators.
- **Its keys**, in one of two ways, never both: 1 to 5 public keys, each checked as a client's key is (a `kid`, no private part, an accepted kind); or a key set address, its `jwks_uri`, an HTTPS address checked for a public destination when it is added, fetched through the guarded outbound client and kept as a client's set is ([Decision 0079](0079-keys-at-a-client-s-address-kept-in-memory.md)): an hour at most, fetched again for a `kid` it lacks at most once a minute per issuer.

A tenant names at most 20 issuers. An issuer is never changed: one whose keys change is given a key set address, or removed and added again. Removing an issuer stops its statements at once, at every server, and changes no client already registered. Issuers may be named while registration is off, so that a tenant is ready before it turns the way on, and they belong to their tenant alone: an issuer of one tenant is unknown to every other, even when both name the same `iss`.

### A statement is a signed token of an issuer the tenant names, and not past its time

A statement is accepted only when all of these hold:

- the tenant's registration allows the way `software_statement`;
- it is a JSON Web Token in compact form, at most 16 kibibytes, whose claims are a JSON object;
- its header names `RS256`, `PS256` or `ES256`, the algorithms Hodor checks every signature of another with; `none`, or any other, is refused;
- its `iss` is an issuer the tenant names;
- its signature verifies with the one key of that issuer the header chooses, by its `kid` or, without one, as the only key that fits the algorithm, as for a client's assertion;
- its `exp`, when it has one, has not passed, and its `nbf` and `iat`, when it has them, are not in the future, each with the allowance of a minute that every token gets.

A statement need not carry `exp`. RFC 7591 does not ask for one, and ecosystems hand out statements that live as long as the software's place in the ecosystem; the tenant stops trusting them by removing the issuer. A statement that does carry one is refused once it has passed.

Two refusals tell a client what went wrong, as RFC 7591 names them: `unapproved_software_statement` when the tenant does not accept statements or does not name its issuer, and `invalid_software_statement` for anything else, the detail saying which rule.

### The statement's claims win, and the whole is checked as any registration

Every claim of the statement takes the place of the member of the same name in the body; a member the statement does not name stays as the body gives it. The statement's own claims, `iss`, `aud`, `exp`, `nbf`, `iat` and `jti`, are not members of a client and replace nothing, and a `software_statement` inside a statement is not read. What results is read and checked exactly as a registration without a statement: the members by the rules of every client, then the tenant's policy, then the addresses Hodor will call. A statement can narrow what a registration names; it never widens what the policy allows.

### A statement admits a registration on its own, or comes with an initial access token

- A request **without** an initial access token and with a statement the tenant accepts is allowed by the statement, the way `software_statement`.
- A request **with** an initial access token is allowed by that token or by nothing, as before. When it carries a statement too, the statement must be accepted as well, and its claims win just the same.
- A request with a statement, where the tenant's registration does not allow statements, is refused with `unapproved_software_statement`, whatever else it carries: a tenant that never chose the way reads no statement.
- A request with neither is open registration, or refused, as before.

### The statement is checked once the request is admitted, before any member is read

[What a registration goes through](../architecture/contexts/oauth.md#what-a-registration-goes-through) gains a step: once the request is admitted without spending, which for a statement means registration on, the way allowed and the bound per address not reached, the statement is checked, and only then are the members read and the client's addresses called. An issuer's key set address is fetched only for a statement whose `iss` names that issuer, and at most once a minute: it is an address an administrator chose, not one the caller names. In the unit of work that stores the client, the issuer is looked up once more, so that a registration finished after its issuer was removed is refused.

### What is recorded

`oauth.client_registered` carries the way that allowed the registration, `software_statement` when the statement did, and the identifier of the issuer whenever a statement was accepted, beside the token's identifier when a token allowed it. The statement itself is not kept: what it said is in the client. Naming and removing an issuer are `oauth.software_statement_issuer_added` and `oauth.software_statement_issuer_removed`.

## Consequences

- An ecosystem's operator signs statements once, and every tenant that names it lets its members register without an initial access token per developer.
- A tenant trusts an issuer as far as its policy goes and no further: a statement that names a grant, a scope or a host the policy does not list is refused like any registration.
- A statement says what a piece of software may register as, not who presents it: anyone who holds one can register with it, as many times as the bounds of registration allow, and RFC 7591 means it so. Its `jti` is not remembered. What such a registration may be is still bounded by the statement and the policy, and each one is audited with its issuer.
- A statement without `exp` is good for as long as its issuer is named. A tenant that needs statements to run out removes the issuer, or names one whose statements expire.
- An issuer's key set address is called because of a request from anyone who sends a statement naming it, once a minute at most per server.
- A change of a registration with its registration access token (RFC 7592, [Decision 0084](0084-managing-a-registration.md)) still refuses a statement with `unapproved_software_statement`; reading one there by these rules waits until a tenant needs it.

## Alternatives considered

- **Issuers inside the registration policy**, as one more limit. Fewer operations. Set aside: the policy is replaced as a whole, so keys would travel with every change of a scope, and adding or removing a trust is worth an event of its own.
- **Requiring `exp`.** Statements would always run out. Set aside: RFC 7591 does not ask for it, ecosystems do not all write it, and a tenant would have to refuse statements its partners already hold; removing the issuer ends trust at once.
- **A statement as metadata only, never admitting a registration by itself.** Simpler, since tokens and open registration would stay the only ways in. Set aside: Decision 0049 makes it a way, and the ecosystems it serves have no initial access token to give each developer.
- **Changing an issuer's keys in place.** Set aside: a key set address is how keys rotate without an administrator, and removing and adding again is rare and visible.
- **Checking the statement before the request is admitted.** Set aside: the per-address bound and registration being on are cheaper to check, and nothing should be fetched for a tenant whose registration is off.
