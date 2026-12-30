# Decision 0088: The browser state is made at the authorization endpoint and forgotten at every sign-in and sign-out; the `check_session_iframe` answers only the origins of the client's redirect addresses

Status: Proposed (requested by the project owner, who asked for every OpenID certification profile)

## Context

[Decision 0050](0050-logout-and-session-state-in-the-browser.md) chose how Hodor builds [OpenID Connect Session Management 1.0](https://openid.net/specs/openid-connect-session-1_0.html): a browser state of 32 random bytes in a cookie a script can read, `session_state` in the authorization response, and a `check_session_iframe` at `/tenants/{slug}/oauth2/check-session`, off unless the tenant turns it on. Building it, Issue-140, left five questions open.

- **When the cookie is written.** "Made when a session starts and replaced when it ends or its person changes." A session starts in the interaction interface, which knows nothing of the tenant's OAuth settings. Some sessions end with no browser to write a cookie to: an administrator ends them, a password reset, a directory deprovisioning, or they run out.
- **Which answers carry `session_state`.** "Every authorization response, success or error, to a client that asks for it." A request refused while it is being checked is not yet known to be a request of OpenID Connect, or to come from a page that could load the iframe.
- **Which callers the iframe answers.** Decision 0050 says "from any origin". The specification's example refuses "an unexpected origin" with `error`, and the computed value already depends on the caller's origin.
- **How the iframe may be framed.** Every other page of Hodor's refuses to be framed, with `frame-ancestors 'none'` and `X-Frame-Options: DENY`.
- **Where the tenant turns it on.**

The suite's plan, `oidcc-session-management-certification-test-plan`, runs one test besides discovery. It signs the person in, reads `session_state` from the answer, and opens a page of its own. That page holds two frames side by side: Hodor's iframe and a page of the suite at the suite's origin, which is the origin of its redirect address. The second frame posts `client_id session_state` to the first 500 milliseconds after it loads, and expects `unchanged`. After a logout through the end-session endpoint it does the same again and expects `changed`.

## Decision

### The browser state is made at the authorization endpoint, and forgotten at every sign-in and sign-out

- **The cookie is `__Secure-hodor_browser_state`**, with the prefix that Hodor's other cookies carry. It is `Secure`, `SameSite=None`, `Path=/tenants/{slug}` and not `HttpOnly`, as Decision 0050 says. Its value is 32 random bytes in base64url, 43 characters. Anything else in it is read as no browser state.
- **The authorization endpoint makes it.** In a tenant that turns session management on, every answer of the endpoint, `/authorize` and `/authorize/resume`, looks at the browser's session and its cookie:

  | The browser has | The browser state of the answer | The cookie |
  |---|---|---|
  | A session of the tenant, and a browser state | That browser state | Left as it is |
  | A session of the tenant, and no browser state | A new browser state | Set, with a `Max-Age` up to the session's absolute end |
  | No session, and a browser state | None | Forgotten |
  | No session, and no browser state | None | Not written |

  The session is the one the session cookie names, valid now; one that a request does not use, because its hint names another person, still counts.
- **Every sign-in and every sign-out forgets it.** A completed sign-in, a new session or a step-up, and every way a person ends a session in their browser, tell the browser to forget the cookie when the request carried one. The next authorization answer makes a new one. The interaction interface and the end-session endpoint need neither the tenant's settings nor the OAuth context for this: forgetting a cookie that a tenant never set writes nothing.
- **A session that ends without the browser** keeps its cookie until the browser next reaches the authorization endpoint, which forgets it. Until then the iframe answers `unchanged`. A cookie never outlives the session's absolute end, so a session that runs out is seen as changed then at the latest.

### `session_state` is in every answer to a request of OpenID Connect that was read in full

- **Which answers.** Every answer at the redirect address to a request whose scopes hold `openid`, once the request was read in full: the answer with what it asked for, and every error after that, `login_required`, `consent_required`, `access_denied` and `unmet_authentication_requirements` among them. A request refused by its checks, before it is read in full, gets none, nor does an answer at a redirect address that is not an `https://` or `http://` address, which no page of the client can ask the iframe about.
- **The value** is the lowercase hexadecimal SHA-256 of the client's identifier, the origin of the redirect address, the browser state and a salt, joined by single spaces, then `.` and the salt. The salt is 16 random bytes in base64url, made for each answer. Without a browser state the empty text stands in its place. The origin is written as a browser writes it: scheme, lowercase host, and the port only when it is not the scheme's own.
- **The value is computed by the server from the cookie the browser sent**, never stored. A browser that changes its own cookie fools only itself, and the cookie grants nothing.

### The iframe answers only the origins of the client's redirect addresses

- **The page** is `/tenants/{slug}/oauth2/check-session`, static, with one script of Hodor's that its content security policy names by its SHA-256, as [the page of `form_post`](../architecture/contexts/oauth.md#the-page-of-form_post) does. It loads nothing from any other site.
- **It may be framed by any site served over HTTPS**: `frame-ancestors https:`, and no `X-Frame-Options`. The iframe reads a cookie of Hodor's from within a page of another site, and computes with the browser's SubtleCrypto, which only a secure context has: an ancestor that is not HTTPS could not use it anyway.
- **A message is `client_id session_state`**, split at its last space, the salt after the last `.` of the second part. Anything else is answered `error`.
- **The caller's origin is checked** before anything is computed, as the specification's example does. The iframe asks Hodor, at `/tenants/{slug}/oauth2/check-session/origin`, whether the caller's origin is the origin of one of the client's redirect addresses, the client enabled and its application too. The answer is `200` with `{"registered": true}` or `false`, and carries no header that lets another site read it: only a page of Hodor's own can. The iframe keeps each answer for as long as it is loaded. A caller whose origin is not the client's is answered `error`, and nothing is computed for it.
- **Then it answers** `unchanged` when the value it computes from the cookie it reads equals the `session_state`, and `changed` otherwise.
- **It does not check that the caller is its parent.** The suite's relying party asks from a frame beside the iframe, not from the page that holds both, and the specification's own example answers `event.source`, whoever it is.

### The tenant turns it on with a setting of its own

The tenant's [session management policy](../architecture/contexts/tenant.md#session-management-policy) holds one setting, `enabled`, off by default. It is set with `PUT /session-management` of the administration interface or `hodor-cli tenant session-management`, as the tenant's other policies of the OAuth context are. While it is off, discovery leaves out `check_session_iframe`, both addresses of the iframe answer `404`, no answer carries `session_state`, and the authorization endpoint writes no browser state.

## Consequences

- The Session OpenID Provider profile can be certified: the suite's plan reads discovery, `session_state`, `unchanged` before logout and `changed` after.
- A step-up, or a sign-in of the same person, also changes the browser state. A relying party asks again with `prompt=none` and gets a new `session_state` for the same session: one request more, never a wrong answer.
- The iframe costs one small request to Hodor per client and origin while it is loaded, and the relying party's polling costs Hodor nothing after that.
- A session that ends without the browser, by an administrator, a password reset, a directory or by running out idle, is not seen by the iframe until the browser reaches the authorization endpoint again or the session's absolute end. Back-channel logout is what tells applications then, as [Decision 0050](0050-logout-and-session-state-in-the-browser.md) already recommends.
- A relying party whose page is not served over HTTPS cannot frame the iframe.

## Alternatives considered

- **A browser state derived from the session**, the HMAC of its identifier under a secret of the tenant. It would always match the session, without forgetting it at a sign-in. Set aside: every answer would open the tenant's secret, and the iframe would still not see a session that ends without the browser.
- **Making the cookie where the session starts.** Set aside: the interaction interface would read the tenant's OAuth settings and know of a mechanism of the OAuth context, and a session made while the setting was off would still have no browser state.
- **Answering every origin**, as Decision 0050 first wrote. A caller of another origin can only ever get `changed`, since its origin is part of the value. Set aside: the specification's example refuses an unexpected origin, and a refusal says so plainly.
- **Listing the client's origins in the page.** Set aside: the page is loaded before any message, without the client's identifier.
- **Naming each client's sites in `frame-ancestors`.** Set aside: the page does not know which client frames it, and every client's sites would make a header as long as the tenant has clients.
- **Checking that the caller is the iframe's parent**, which the specification's text asks. Set aside: no script can read the parent's origin across sites, and the suite's relying party asks from a sibling frame.
