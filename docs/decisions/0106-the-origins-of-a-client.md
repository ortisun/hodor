# Decision 0106: A client registers the origins a browser calls Hodor from; the token, revocation and UserInfo endpoints answer an origin some enabled client of the tenant registered, never with credentials, and a preflight reads nothing but that

Status: Proposed. It builds Issue-160 of [Milestone 20](../product/epics.md#milestone-20-limits-origins-and-breached-passwords), the first part of 0.7.0 ([Decision 0097](0097-what-0.7.0-to-1.0.0-hold.md)).

## Context

An application that runs in a browser, a single-page application, calls the token endpoint to redeem its code and refresh its tokens, the revocation endpoint when the person signs out, and UserInfo for the person's claims. Its page is served from its own origin, not Hodor's, so the browser lets it read Hodor's answers only when they carry the cross-origin headers of the Fetch standard. Until now Hodor sent them only on discovery and the key set, which are public, and such an application could not use Hodor at all.

The epics ask for `allowed_origins` on a client, each a scheme, host and port, set wherever a client is set; the headers on the token, revocation and UserInfo endpoints for a registered origin only, without credentials; discovery and the key set readable from any origin; and a preflight answered without touching the client's secrets. Building it raised five questions:

- **How an origin is written and compared.** A browser sends `Origin` in one form: the scheme, the host in lower case, and the port only when it is not the scheme's own. An administrator may write `HTTPS://App.Example.com:443/`.
- **Whose origins a preflight is checked against.** A browser asks before a request that sends `Authorization` or `DPoP`, which is every call to UserInfo and every token request with a DPoP proof. The preflight is an `OPTIONS` request with no body and no credentials: it names no client.
- **Whose origins an answer is checked against.** The token and revocation endpoints know the client from the form, and only after reading it; UserInfo knows it only after the access token passed every check; an answer that refuses a request may know no client at all.
- **What the headers allow.** With `Access-Control-Allow-Credentials`, a browser sends the person's cookies and the certificate it holds for mutual TLS, and lets the page read what they earned.
- **Which clients may register origins**, and how the registration endpoint bounds them.

## Decision

- **A client has `allowed_origins`**, at most 10. Each is `https://` and a host, with a port or without one, and nothing after it: no path, not even `/`, no query, no fragment, no name and password, no `*`. Plain `http://` only to a loopback address written as an address, `127.0.0.1` or `[::1]`, as for a [redirect address](../architecture/contexts/oauth.md#redirect-addresses). A host is a name of letters, digits, hyphens and dots, or an address in brackets. An origin is kept as a browser writes it: the scheme and the host in lower case, the port left out when it is 443 for HTTPS or 80 for HTTP; a repeat, once written that way, is removed. Anything else is refused with `oauth.client_allowed_origin_invalid`, whose detail names the rule, when the client is saved.
- **Any client may have them.** Hodor cannot see where a client runs; a confidential client whose secret is in a browser is its administrator's mistake, as it is without origins.
- **They are set** through the administration interface and its OpenAPI document, `hodor-cli client add --allowed-origin`, the console's client form, and the registration endpoint's member `allowed_origins`, a JSON array of strings, where each origin is bounded by the registration policy's hosts as every address of a registration is. The management of a registration sets and answers it too.
- **An origin is answered at an endpoint when an enabled client of an enabled application of the tenant registered it**, for the preflight and for the answer alike. The request's `Origin` is compared byte for byte with the stored origins; `null` never matches.
- **A preflight**, an `OPTIONS` request with `Origin` and `Access-Control-Request-Method`, is answered `204` by Hodor before any handler of the endpoint, after reading only whether the origin is registered: no client is looked up by its identifier, nothing is authenticated, no secret is hashed. With a registered origin the answer carries `Access-Control-Allow-Origin` with that origin, `Access-Control-Allow-Methods` (`POST`; `GET, POST` at UserInfo), `Access-Control-Allow-Headers: Authorization, Content-Type, DPoP` and `Access-Control-Max-Age: 600`; with any other origin it carries none of them. Both carry `Vary: Origin`.
- **An answer** to a request with a registered `Origin`, success or refusal, carries `Access-Control-Allow-Origin` with that origin, `Access-Control-Expose-Headers: WWW-Authenticate, DPoP-Nonce`, so that the page reads a challenge and a DPoP nonce, and `Vary: Origin`. An answer to any other origin carries `Vary: Origin` and nothing else of these. A request without `Origin` is answered as before.
- **Never `Access-Control-Allow-Credentials`.** A browser then sends no cookie and no client certificate with the request, or, if the page asks it to, does not let the page read the answer. These endpoints do not read cookies, so nothing the person's browser holds on its own can be borrowed by a page.
- **Only the token, revocation and UserInfo endpoints** answer origins. Introspection, pushed requests, backchannel authentication and registration are called by servers, and stay without the headers. Discovery and the key set keep `Access-Control-Allow-Origin: *`; their answers are the same for everyone.

## Consequences

- An application in a browser signs a person in with a code and PKCE, refreshes, revokes and reads UserInfo from its own origin, with DPoP or without.
- One lookup per request that carries `Origin` at the three endpoints, on an index of the column; a request from a server, which sends no `Origin`, costs nothing more.
- The origins of a tenant's clients count together: a page on an origin one client registered can read the answers to requests of another client of the same tenant. It learns nothing by it: without credentials of the browser, an answer is only what the page's own request earned with the code, the verifier, the refresh token or the access token the page already holds.
- A page can learn, by a preflight, whether some client of the tenant registered its origin, as it could by trying the request.
- An origin of a disabled client, or of a client of a disabled application, is answered as one never registered, at once.

## Alternatives considered

- **Checking each answer against the origins of the client of the request**, and only the preflight against the tenant. Closer to the name "origins of a client". Set aside: the preflight cannot, so a page on another client's origin is let through it anyway; an answer that refuses a request before it knows a client would differ from one that knows it; UserInfo learns the client only inside the OAuth context, which would have to hand it back through every refusal; and, with no credential of the browser in play, the narrower check protects nothing the wider one exposes.
- **`Access-Control-Allow-Origin: *` at the three endpoints**, as at discovery. No column and no lookup. Set aside: the epics ask for registered origins only, and a tenant's administrator should decide which sites drive these endpoints from a browser.
- **The origins of a client's redirect addresses**, as session management reads them. Nothing to register. Set aside: every confidential web client's site would become an origin without anyone deciding it, and an application often calls from another origin than the one it is sent back to.
- **Patterns such as `https://*.example.com`.** Fewer origins to write for preview deployments. Set aside: a pattern lets in every host an attacker can make under a domain, and the epics refuse a wildcard.
