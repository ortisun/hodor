# Troubleshooting applications

Each entry starts with what you see, says why it happens and what to do. Hodor's answers are deliberately short so that they tell an attacker nothing; the precise reason of a refusal is in Hodor's logs.

## Hodor shows its own error page instead of going back to the application

**What you see.** The browser stays on a page of Hodor that names `oauth.authorization_client_unknown` or `oauth.authorization_redirect_uri_unregistered`, and the application never hears of it.

**Why.** Until Hodor trusts the client and its redirect address, it sends nothing to that address. `oauth.authorization_client_unknown` means that `client_id` is missing, is not a client of the tenant in the address, or names a client or an application that is disabled, or a client without the authorization code grant. `oauth.authorization_redirect_uri_unregistered` means that `redirect_uri` is not, character for character, one of the client's redirect addresses.

**What to do.**

1. Check that the address is the right tenant's, `https://<host>/tenants/<slug>/oauth2/authorize`, and that `client_id` is the identifier `hodor-cli client list` or the console shows.
2. Compare the `redirect_uri` of the request with the client's registered addresses: the scheme, the host, the port, the path and a trailing `/` all count. Encode it in the request, as [getting started](getting-started.md#step-3-send-the-person-to-sign-in) does.
3. Check that the client and its application are enabled.

## The application gets `invalid_request` back from the authorization endpoint

**Why.** A parameter is missing or wrong. The most common, for a client that requires PKCE, which is every public client and every confidential client unless an administrator turned it off:

- `code_challenge` is missing;
- `code_challenge_method` is missing, or is `plain`: Hodor accepts `S256` alone;
- `code_challenge` is not 43 characters of base64url without padding.

**What to do.** Send `code_challenge_method=S256` and the base64url of the SHA-256 of the verifier, without `=`. Every check of the request, in order, is in [checking the request](../../architecture/contexts/oauth.md#checking-the-request).

## The application gets `invalid_scope`

**Why.** The request asks for a scope the client is not registered with, for no scope at all, or for a scope that neither OpenID Connect nor a resource server of the tenant defines.

**What to do.** Compare `scope` with the client's scopes. Add the scope to the client, or ask for fewer.

## The token endpoint answers `invalid_client`, status `401`

**Why.** The client did not prove who it is: the `client_id` or the secret is wrong, the secret expired or was ended by a rotation, the client used another [authentication method](concepts.md#client-authentication-methods) than the one it is registered with, or the client or its application is disabled.

**What to do.**

1. Check which method the client uses: `hodor-cli client list` shows it beside the type. With `client_secret_basic`, send the identifier and the secret in the `Authorization: Basic` header, as `curl -u` does; with `client_secret_post`, in the form.
2. Check the secret's expiry, in the console or with `GET /clients/{client_id}` of the administration interface. A secret older than the newest two stopped at the last rotation.
3. If the secret is lost, [give the client a new one](rotate-a-client-secret.md).

## The browser refuses the token endpoint's or UserInfo's answer with an error about cross-origin requests

**Why.** The page runs on an origin that no enabled client of the tenant lists among its [allowed origins](concepts.md#allowed-origin), so Hodor's answer carries no `Access-Control-Allow-Origin` and the browser keeps it from the page. The origin may be written differently than the browser sends it, such as `http://localhost:5173` for a page opened at `http://127.0.0.1:5173`, or the client may be disabled.

**What to do.**

1. Read the origin the browser sends: the `Origin` header of the request, in the browser's network tools.
2. Compare it with the client's `allowed_origins`, in the console or with `GET /clients/{client_id}` of the administration interface. Add it if it is missing ([let a browser call Hodor from the application's origin](register-a-client.md#let-a-browser-call-hodor-from-the-applications-origin)).
3. Do not ask the browser to send credentials, such as `credentials: "include"` in `fetch`: Hodor never allows them, and the browser then keeps every answer from the page.

## The token endpoint answers `invalid_grant`

**Why.** The code, or the refresh token, cannot be redeemed. For a code:

- it is older than 60 seconds;
- it was already redeemed, and then everything issued from it is ended as well;
- it was issued to another client;
- `redirect_uri` is not the one the authorization request carried;
- `code_verifier` is not the verifier of the request's `code_challenge`.

For a refresh token: it expired, it was unused for too long, it was already used and its next one was issued, or the person's session ended for a family without `offline_access`.

**What to do.** Start the sign-in again for a new code, and redeem it at once. Keep the verifier with the request that made its challenge, and send the same `redirect_uri` byte for byte. A refresh token that answers `invalid_grant` cannot be saved: send the person to sign in again.

## The token endpoint answers `unauthorized_client`

**Why.** The client asked for a grant it is not allowed, such as client credentials for a public client.

**What to do.** Add the grant to the client, which may need a confidential client ([grant types](concepts.md#grant-types)).

## The token endpoint answers `server_error`, status `500`, in a new tenant

**Why.** A tenant without an active signing key cannot issue tokens. Hodor's worker makes the first key on its next pass, every ten minutes unless the operator changed it.

**What to do.** Try again a little later. If it lasts, check that the worker runs ([keys](../../architecture/contexts/keys.md)).

## A request with `prompt=none` comes back with `login_required` or `consent_required`

**Why.** `prompt=none` asks Hodor to answer without showing the person anything. `login_required` means the browser has no session in the tenant that is enough for the request; `consent_required` means the person has not agreed to what a third-party application asks for.

**What to do.** Send the person again without `prompt=none`, so that they can sign in or agree.

## Signing in does not work in Safari on the development stack

**Why.** Safari refuses the session cookie over plain HTTP, and the development stack serves `http://localhost:8080`.

**What to do.** Use Chromium, Chrome, Edge or Firefox on the development stack. A real deployment is served over HTTPS.

## A resource server accepts a token that was revoked

**Why.** A resource server that checks access tokens by their signature alone cannot see a revocation: the token stays good until it expires, five minutes unless an administrator changed it.

**What to do.** Keep access token lifetimes short, or have the resource server ask the [introspection endpoint](how-it-works.md#a-service-calling-another-service), which answers `{"active": false}` for a revoked token at once.

## An endpoint answers `429` with `temporarily_unavailable` or `request.too_many_requests`

**Why.** The request went past a [limit on requests](quotas.md#requests-a-minute): too many in this minute from the application's address, naming its client, or to the whole tenant. The header `RateLimit` names the bound that refused it, `"address"`, `"client"` or `"tenant"`, and `Retry-After` the seconds until the minute ends. Nothing was done: no client was authenticated, no code redeemed. The first refusal of each minute is in the tenant's audit log as `tenant.request_limit_reached`.

**What to do.**

1. Wait the seconds `Retry-After` gives, then send the request again. Read `RateLimit` on every answer, and slow down when what is left runs low.
2. Keep tokens until they expire, rather than asking for a new one at every call, and introspect less often: a resource server may keep an answer for a few seconds.
3. If many people reach Hodor from one address, such as a company's network, the bound per address is shared by all of them: ask the operator to raise its ceiling with `HODOR_REQUEST_LIMITS`.
4. If the refusals name a bound per client that your application does not reach on its own, someone else may be sending requests that name your client. The tenant's audit log and the metric `hodor.http.request_limit.refused` show when it began.
5. Check the tenant's own bounds with `GET /request-limits` of the administration interface: a bound the tenant set is in force when it is lower than the installation's.

## A change of a client or an application is refused with `412` or `428`

**What you see.** A `PATCH`, `PUT`, `DELETE` or action of the administration interface is answered `412` with `request.precondition_failed`, or `428` with `request.precondition_required`.

**Why.** `412`: the request sent `If-Match` with the tag of a version the client, the application or the setting no longer has. Someone else changed it after you read it, an administrator, the console or `hodor-cli`, and your change would have undone theirs. `428`: `PUT /assurance-levels`, `PUT /request-limits` and `PUT /client-registration` replace a whole list and are refused without `If-Match`.

**What to do.**

1. Read the resource again and keep its `ETag`. The `412` answer already carries it.
2. Compare what you meant to change with what changed, and decide.
3. Send the change again with `If-Match` and the new tag ([changing what someone else changed](../../api/admin-conventions.md#changing-what-someone-else-changed)).

## A creation is refused with `422` and `request.idempotency_key_reused`

**Why.** The `Idempotency-Key` was used in the last 24 hours, by the same caller, for another request: another path or another body. Hodor refuses rather than guessing which one you meant.

**What to do.** Use a new key for every new request, and the same key only to send the very same request again ([repeating a request safely](../../api/admin-conventions.md#repeating-a-request-safely)).

## Related

- [Quotas and limits](quotas.md), for the limits on requests and the codes of a change the administration interface refuses
- [The token endpoint](../../architecture/contexts/oauth.md#token-endpoint-and-client-authentication)
- [The interface specifications](../../api/api-spec.md)
- [The conventions of the administration interface](../../api/admin-conventions.md)
