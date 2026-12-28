# hodor-protocol-http source

## Overview

The HTTP layer of Hodor, built on `axum`. It turns HTTP requests into calls
on the bounded contexts' use-case services and turns their results back
into responses. It owns what every route shares: resolving the tenant from
the URL, request identifiers, security headers, body limits, timeouts,
error documents and the health endpoints (`lib.rs` module documentation).

The crate never depends on an adapter. It reaches the outside world through
traits that the composition root implements: `TenantResolver` and
`ReadinessCheck` (`lib.rs`). All modules are private; the public surface is
the set of re-exports in `lib.rs`.

## Interface

### Public symbols

| Symbol | Source | What it is |
| --- | --- | --- |
| `mcp_routes(state)` | `mcp.rs` | Opt-in OAuth protected resource with two caller-scoped tools and stateless HTTP transport. See `docs/operations/mcp.md`. |
| `public_router(resolver, tenant_routes, site_routes, limits)` | `server.rs` | Builds the router for the public listener. |
| `serve(listener, router, shutdown)` | `server.rs` | Serves with `ConnectInfo<SocketAddr>` until `shutdown` resolves, then stops accepting and waits for in-flight requests (`with_graceful_shutdown`). |
| `Limits` | `server.rs` | `max_body_bytes` (default 64 KiB), `max_saml_response_bytes` (default `2 * hodor_federation::api::MAX_SAML_POSTED_BYTES`), `max_policy_agent_report_bytes` (default 1 MiB), `max_scim_bulk_bytes` (default twice `hodor_provisioning::api::MAX_BULK_BYTES`, for `POST /tenants/{slug}/scim/v2/Bulk` only), `max_logo_bytes` (default `hodor_tenant::api::LARGEST_LOGO_BYTES`, 256 KiB, for the `PUT` of a logo only, Decision 0129), `request_timeout` (default 30 seconds). |
| `ops_router(health)`, `Health`, `ReadinessCheck` | `health.rs` | Operations listener. `Health::new(checks)`, `begin_draining`, `is_draining`. `ReadinessCheck` has `name()` and `async check() -> Result<(), String>`. |
| `TenantResolver`, `ResolvedTenant`, `TenantSlug`, `TenantStatus` | `tenant.rs` | `TenantResolver::resolve(slug) -> Result<Option<ResolvedTenant>, DomainError>`. `ResolvedTenant` holds a `TenantContext` and a `TenantStatus` (`Active` or `Suspended`). `TenantSlug(pub String)` is the slug as it appears in the path. |
| `RequestAddress` | `address.rs` | The address a request reached, left beside the `TenantContext` by the resolution of the tenant: `installation(slug)` or `tenant_host(slug, name, origin)`. `issuer(public_url)` is `{public_url}/tenants/{slug}` or the host's origin; `base()` is `/tenants/{slug}` or `""`; `url`, `origin`, `reached`, `cookie_name` (`__Secure-` written `__Host-` on a host), `cookie_path` (always `/` on a host) and `sign_in_address` for the federation context. A request reached a host when `route_by_host` (`tenant.rs`) found its `Host`, never `X-Forwarded-Host`, in `TenantResolver::resolve_host`; its path is routed under `/tenants/{slug}`, a path under `/tenants/` is `404` `route.not_found` there, and only its `__Host-` cookies are read, under their `__Secure-` names (Decision 0131). |
| `Problem` | `problem.rs` | Error response body, `application/problem+json`. `Problem::new(status, code, detail)`, `status()`, `impl From<DomainError>`, `impl IntoResponse`. |
| `ClientAddress(pub Option<IpAddr>)` | `request.rs` | The address of the connection, or the one a trusted proxy forwarded, inserted as a request extension; `request_context` also runs the rest of the request inside `hodor_kernel::origin::with_address`, so every event the request causes carries it. |
| `TrustedProxies`, `AddressRange`, `ForwardedHeader`, `parse_ranges`, `public_router_behind` | `client_address.rs`, `server.rs` | The proxies whose forwarded header is read (`HODOR_TRUSTED_PROXIES`) and that header (`HODOR_FORWARDED_HEADER`: `XForwardedFor`, `Forwarded`, or `None`, which reads no address). `TrustedProxies::with_identity_header(Option<IdentityHeader>)` names the header of the caller's identity those proxies write, and `identity_header()` answers it. `parse_gateways` reads `HODOR_GATEWAY_IDENTITIES` into `WorkloadIdentity` values, SPIFFE identifiers or Linkerd identities, refusing one that does not read with `InvalidGateway`; `TrustedProxies::with_gateways(identities, Arc<dyn CertificateCheck>)` reads the forwarded header only from a caller that is one of them, the check reading a forwarded certificate's names, and `gateways()` answers them. `Resolved::ignored` says why a forwarded header that was there was not read: `Ignored::NoIdentity` or `Ignored::NotAGateway`. |
| `RequestLimiting`, `public_router_limited` | `request_limits.rs`, `server.rs` | `RequestLimiting { limits: RequestLimits, digest }`; `public_router_limited` is `public_router_behind` with the layer of limits on requests on the tenant routes (Decision 0105). |
| `IdentityHeader` | `forwarded_identity.rs` | `ClientCert` (`client-cert` with `client-cert-chain`, RFC 9440), `XForwardedClientCert` (Envoy) or `LinkerdClientId` (`l5d-client-id`), read with `FromStr` from `HODOR_CLIENT_IDENTITY_HEADER`; `as_str()`, `methods()`, the methods of client authentication it makes usable, and `forwards_certificates()`, whether tokens can be bound to what it forwards. The header is read only from a trusted proxy, and only its nearest element, the last: a structured byte sequence with every element of the chain; a pair list read by `Cert` and `Chain` (percent-encoded PEM, the certificate itself left out of the chain) or, without `Cert`, by `URI` and `DNS` and `Hash`, the certificate's SHA-256 in 64 hexadecimal digits (`CertificateThumbprint::from_hex`; one that does not read, or given twice, is left out); a lowercase DNS name. Certificates over 16 kibibytes, more than 10 in a chain and elements that do not read give no identity. |
| `interaction_routes(state)`, `InteractionState` | `interaction.rs` | The interaction interface: browser sign-in, sessions and the applications signed in with them, linked identities (`interaction/links.rs`), the person's data (`interaction/data.rs`), registration and password recovery. |
| `PersonalData` | `personal_data.rs` | What the export of a person's data reads, each part from its own context: `identity`, `groups`, `organizations`, `factors`, `sessions`, `consents` (optional), `federation` (optional), `audit` and `clock`. Given to `InteractionState` and `AdminState`. |
| `authorization_routes(state)`, `AuthorizationState` | `authorize.rs` | The OAuth authorization endpoint: checks a request, its request object first when it has one (`AuthorizationCodeService::check` with the tenant's issuer), issues a code to a signed-in browser whose methods that count (`max_age`) reach the tenant level `acr_values` asks for, starts a step-up of the session when they do not (`AuthenticationService::start_step_up`, giving the browser the sign-in cookie; `unmet_authentication_requirements` when it cannot be reached), or keeps the request while the person signs in, sending them to `/account/sign-in?continue=authorization` with the request's `login_hint`, `domain_hint` and `ui_locales`, or for `prompt=create` to `/account/register?continue=authorization` with `ui_locales` (Issue-125). Once the request passes `check`, `prompt=create` is refused with `invalid_request` when the tenant's registration policy is closed, and `AuthorizationCodeService::check_hint` checks `id_token_hint`; both refusals are answered in the request's response mode. A session whose person `hint_names` does not name counts as none (`login_required` with `prompt=none`), and at the resume a person other than the hint's gets `login_required`. A session of another person than the `sub` the request asked for through `claims` is treated as none as well (`AuthorizationCodeService::names_another`), and after a sign-in that is still another person the answer is `access_denied`; the code is issued with `ConsentService::consented_scopes`, so that its grant gives the claims of the `claims` parameter a consented scope covers (`issue_code_consented`). The code carries the `acr` of the tenant's levels the counted methods reach. What is made is the request's response type's (`AuthorizationCodeService::answer`): a code, an access token signed by `TokenService::browser_access_token` for a marked client, answered with `token_type` `Bearer`, `expires_in` and `scope`, an ID token signed by `TokenService::browser_id_token` with the `at_hash` of that access token, any of them together, or nothing for `none`; before anything is made, `AuthorizationCodeService::still_answerable` refuses a kept request whose client lost its mark; the answer and every error at the redirect address go in the request's response mode (`answer_at`). Without `id_tokens` a type that returns an ID token is answered `server_error`. In a tenant that turns session management on (Decision 0088), every answer of `/authorize` and `/authorize/resume` keeps, sets or forgets the browser state as `AuthorizationCodeService::browser_state` says (`Answering`), and every answer at an `https://` or `http://` redirect address to a request of `openid` read in full, error or not, ends with `session_state` (`refuse`, `issue`); a refusal of the checks carries none. `AuthorizationState { authorization: AuthorizationCodeService, consents, sessions, authentication: AuthenticationService, tenants: TenantService, public_url, id_tokens: Option<TokenService> }`. |
| `check_session`, `check_session_origin`, `BROWSER_STATE_COOKIE`, `CHECK_SESSION_CONTENT_SECURITY_POLICY` | `check_session.rs`, `check_session.js` | Session management through the browser, routed by `authorization_routes`. `GET /oauth2/check-session` is the page of the iframe: one script, `check_session.js`, named by its SHA-256 in a policy of `default-src 'none'`, `connect-src 'self'` and `frame-ancestors https:`, with no `X-Frame-Options` (`MayBeFramed`), `no-store` and `no-referrer`. `GET /oauth2/check-session/origin?client_id=…&origin=…` answers `{"registered": true\|false}` (`AuthorizationCodeService::is_client_origin`) with no header that lets another site read it, `400` `oauth.check_session_request_invalid` unless each is given once. Both answer `404` `route.not_found` while the tenant does not turn session management on. The cookie `__Secure-hodor_browser_state` (`Secure`, `SameSite=None`, `Path=/tenants/{slug}`, not `HttpOnly`) is written by `browser_state_cookie` and forgotten by `forget_browser_state`, which the interaction interface calls at every completed sign-in and sign-out and the end-session endpoint when it ends a session, only when the request carried the cookie. |
| `with_cross_origin(routes, applications)`, `PREFLIGHT_MAX_AGE_SECONDS` | `cross_origin.rs` | Calls from a browser on another origin (Decision 0106): a layer over the routes mounted at `/oauth2` that acts only at `/token`, `/revoke` and `/userinfo`. A request without `Origin` passes untouched; otherwise `ApplicationService::is_allowed_origin` says whether an enabled client of an enabled application of the tenant lists it. A preflight (`OPTIONS` with `Access-Control-Request-Method`) is answered `204` before the handler, with `Access-Control-Allow-Origin`, `-Methods`, `-Headers: Authorization, Content-Type, DPoP` and `-Max-Age: 600` for a registered origin; an answer gets `Access-Control-Allow-Origin` and `Access-Control-Expose-Headers: WWW-Authenticate, DPoP-Nonce`; both always `Vary: Origin`; never `Access-Control-Allow-Credentials`. An `Origin` sent twice is no origin. |
| `consent_routes(state)`, `ConsentState` | `consent.rs` | The consent routes of the interaction interface, merged with `interaction_routes` under `/interaction`, behind the origin check: `GET` and `POST /consent` (what the waiting request asks for, with `registered` and, for a client that registered itself, its own name and the addresses it named; the answer; `404 oauth.consent_request_not_found` for any request that is not this browser's, this person's and this session's, or was answered), `GET /consents`, `GET /consents/history` (`history`: `{ "entries": [{ "client_id", "application", "action", "scopes", "by", "at" }] }`, the person's latest entries, newest first, through `ConsentService::history`) and `DELETE /consents/{client_id}` (`404 oauth.consent_not_found`). The two that change something need the session's CSRF token. `ConsentState { consents, sessions, digest, public_url, organizations, branding }`; when the request names an organization, `GET /consent` answers `organization: { name, logo }`, its name from `OrganizationService::get` and the path of its logo from `BrandingService::logo`, or `null`, and leaves it out for an organization since removed (Decision 0129); each consent listed carries `sign_in_uri`, the client's login initiation address with `iss`, the tenant's issuer, added to its query (`sign_in_uri`), when it has one. |
| `tenant_description_routes(state)`, `branding_routes(state)`, `BrandingState { branding }`, `logo_address`, `theme_address`, `LOGO_CONTENT_SECURITY_POLICY`, `BRANDING_CACHE_CONTROL` | `branding.rs` | Decision 0129. `tenant_description_routes`, merged under `/interaction`: `GET /tenant` answers anyone `{ "name", "registration": "open"|"closed", "default_language", "sign_in_message", "logo", "theme" }`, the last two paths of this host or `null`, with `Cache-Control: no-cache` (`BrandingService::describe`). `branding_routes`, merged under the tenant: `GET /branding/logos/{sha256}.png` (`BrandingService::logo_png`) as `image/png` with `Content-Security-Policy: default-src 'none'; sandbox`, and `GET /branding/theme/{tag}.css` (`BrandingService::theme_sheet`) as `text/css; charset=utf-8`, both with `X-Content-Type-Options: nosniff`, `Cross-Origin-Resource-Policy: same-origin` and `Cache-Control: public, max-age=31536000, immutable`; a name or tag that is not the tenant's current one, of another tenant's or of another form is `404 route.not_found`. |
| `token_routes(state)`, `TokenState` | `token.rs` | The OAuth token, revocation, introspection and pushed request endpoints (`/token`, `/revoke`, `/introspect`, `/par`): each reads the form and the `Basic` credentials, and answers what `TokenService` decides: tokens in the JSON of RFC 6749 (with `issued_token_type` for a token exchange, RFC 8693), an empty `200` for every revocation by a client that proved who it is (RFC 7009), the JSON of RFC 7662, and `201` with `request_uri` and `expires_in` (RFC 9126) for a pushed request, read with `PushedRequest::parse` and given the tenant's `pushed_policy` of its settings. Every answer carries `no-store`. The `ForwardedIdentity` extension of the request, when a trusted proxy forwarded one, is given to the token request (`TokenRequest::with_forwarded`), for the client a request names with its identifier alone and for binding tokens to its certificate, and to the client of a revocation or introspection (`PresentedClient::with_forwarded`). `TokenState { tokens: TokenService, tenants: TenantService, public_url }`. |
| `userinfo_routes(state)`, `UserInfoState` | `openid.rs` | UserInfo at `GET` and `POST /oauth2/userinfo`, mounted under a tenant: reads `Authorization: Bearer`, or `access_token` from a `POST` whose body is `application/x-www-form-urlencoded` (RFC 6750, section 2.2; Issue-125), never the query; both ways at once, or `access_token` twice, is `400` with `WWW-Authenticate: Bearer error="invalid_request"`. It answers what `UserInfoService::answer` decides, given the request's `ForwardedIdentity` for a bound token, however the token came: JSON or, for a client with a UserInfo algorithm, the signed answer, or for a client that asks for encrypted answers the encrypted one (`UserInfoAnswer::Encrypted`), as `application/jwt`, with `Cache-Control: no-store`; a refusal is `401` with `WWW-Authenticate: Bearer` (with `error="invalid_token"` when a token was sent) or `403` with `error="insufficient_scope"`. `UserInfoState { userinfo, public_url }`. |
| `logout_routes(state)`, `LogoutState` | `logout.rs` | The end-session endpoint at `GET` and `POST /oauth2/logout` and `GET /oauth2/logout/finish`, mounted under a tenant. A refused request is the page of `error_page` (status `400`), never a redirect. A `GET` whose hint names the browser's session revokes it (`relying_party_logout`) and forgets the cookie; otherwise, and always for a form, the checked return address is kept in `__Secure-hodor_logout` (`SameSite=Strict`, 600 seconds) and the browser goes to `/account/sign-out`. When a session so revoked had clients to tell through the browser (`sign_out_frames`), the browser goes to `/account/signed-out?continue=logout`, with the request's `ui_locales`, its return address kept in `__Secure-hodor_logout` as when it is asked; otherwise straight back. Either way it gets the cookie of the frames (`frames_cookie`), which forgets an earlier one when there are none. The finish sends a browser still signed in to `/account`, else to the return address checked again (`LogoutService::still_returns`) with `state`, else to `/account/sign-in?notice=signed-out`. Every answer is `Cache-Control: no-store`. `LogoutState { logout, sessions, public_url, front_channel: Option<FrontChannel> }`; `None` tells no client through the browser. |
| `registration_routes(RegistrationState { applications, registration, public_url, digest })` | `registration.rs` | `POST /oauth2/register`, mounted under a tenant: reads the bearer token (any other `Authorization` header is presented as an empty token, refused once registration is known to be on), the JSON body when the request says `application/json` (anything else is `null`), and the SHA-256 of the client address, and answers what `ApplicationService::register_client` decides: `201` with `registration_answer`; `404 route.not_found` while registration is off; `401` with `invalid_token` and `WWW-Authenticate: Bearer realm="{issuer}"` (and `error="invalid_token"` for a token presented); `429` with `temporarily_unavailable` and `Retry-After`; `403` with `access_denied`; `400` with `invalid_redirect_uri`, `unapproved_software_statement` or `invalid_client_metadata`, the description the message and its detail. Every answer carries `Cache-Control: no-store` and `Pragma: no-cache`. Since Issue-134 the answer carries `registration_access_token` and `registration_client_uri`, and `/oauth2/register/{client_id}` takes `GET` (`read`: the client with the token it was sent), `PUT` (`change`: the body read as at the registration, the new token) and `DELETE` (`remove`: `204`); the `client_id` of the path, or nothing when it is not one, and the bearer token go to `ManageRegistration`; `oauth.registration_access_token_required` is challenged without an error, any other refusal of the token with `error="invalid_token"`; `oauth.client_modified_concurrently` is `409` with `temporarily_unavailable`; every answer is `no-store`. |
| `discovery_routes(DiscoveryState { public_url, tenants, identity_header, mtls_public_url, client_registration })` | `openid.rs` | `GET /.well-known/openid-configuration` and `GET /.well-known/oauth-authorization-server`, mounted under a tenant: the same `discovery_document`, with `registration_endpoint` (`with_registration_endpoint`) while the tenant's client registration is on, naming the tenant's assurance levels in `acr_values_supported` and its `pushed_requests.required` as `require_pushed_authorization_requests`, through `with_registration` `create` in `prompt_values_supported` when the tenant's registration policy is open, and, when a header of the caller's identity is named, the methods it makes usable (`advertise_forwarded_methods`) and, for a header that forwards certificates, `tls_client_certificate_bound_access_tokens` (`advertise_certificate_bound_tokens`), with `Cache-Control: public, max-age=300` and `Access-Control-Allow-Origin: *`. |
| `authorization_api_routes(state)`, `AuthorizationApiState`, `AUTHORIZATION_API_AUDIENCE`, `EVALUATE_SCOPE`, `SIMULATE_SCOPE`, `EXPLAIN_SCOPE`, `AUTHORIZATION_OPENAPI`, `AUTHORIZATION_OPERATIONS` | `authorization_api.rs` | The Authorization API, mounted under a tenant at `/api/v1/authorization`: `POST /evaluate`, `/batch` (at most 100; a request that cannot be read is a problem object in its place) and `/simulate` (`against`: exactly one of `published: true`, `revision`, `draft`), and `GET /openapi.json` (`include_str!("../openapi/authorization-v1.json")`; a unit test holds it and `AUTHORIZATION_OPERATIONS` together). The caller comes from `ResourceAccessService::caller` with the audience `urn:hodor:authorization` and the request's `ForwardedIdentity`, or, for a value that `looks_like_api_key`, from `ApiKeyAccess` (the key good in the tenant, its holder a workload that may act, its application an enabled one of the tenant, whose resource server is asked about), then the route's scope; the namespace is the audience of the token client's application's resource server (`authorization.no_resource_server` when it has none) and the context's application is that application. A subject `{"type": "workload_identity", "id": …}` is resolved first by `resolve_workload`, through `ApplicationService::service_account_of`, to `{"type": "user"}` naming the service account the tenant's enabled clients bound to it act as, or the identity itself when none is bound; one that `WorkloadIdentity::parse` refuses is `authorization.workload_identity_invalid` (Decision 0058). Bodies are `deny_unknown_fields` (`request.body_invalid`). Answers name `decision` (`ALLOW`, `DENY`, `INDETERMINATE`), `decision_id`, `evaluated_at`, `engine`, `policy_version`, `reason`, and with `authz:explain` `matched_policies` and a simulation's `trace`; every answer carries `no-store`. `AuthorizationApiState { access, keys: ApiKeyAccess { keys, identity, applications }, evaluation, public_url }`. |
| `scim_routes(state)`, `ScimState { access, provisioning, public_url }`, `SCIM_AUDIENCE`, `SCIM_SCOPE`, `SCIM_MEDIA_TYPE` | `scim.rs` | The SCIM 2.0 server, mounted under a tenant at `/scim/v2`: `GET /ServiceProviderConfig`, `/ResourceTypes[/{name}]`, `/Schemas[/{uri}]`; `GET`, `POST /Users` and `/Groups`; `GET`, `PUT`, `PATCH`, `DELETE` of one user or group; `POST /Bulk`; `.search` answers `501`; any other path a SCIM `404`. Every route first takes the caller from `ResourceAccessService::caller` with the audience `urn:hodor:scim` and the request's `ForwardedIdentity` (in the handlers' `Context`), then needs the scope `scim`; refusals carry the challenge of `bearer::challenge` and a SCIM error. The caller is `Actor::Client`. Every change goes through `perform`, alone or as an operation of a bulk request, so both answer alike: `If-Match` (a bulk operation's `version`) is a `Precondition`; answers carry `ETag` from `meta.version` and `Location` on `201`; `GET` of one resource answers `304` when `If-None-Match` names its version. `bulk` refuses a body past `MAX_BULK_BYTES` or more than 100 operations with `413` `tooMany`, then does each operation in order in its own transaction, resolving `bulkId:` references against what earlier `POST`s created, and stops after `failOnErrors` failures. Bodies must be `application/scim+json` or `application/json` (`415` otherwise); answers are `application/scim+json` with `no-store`, errors in the schema of RFC 7644 (`status` as text, `scimType` from the provisioning codes, `uniqueness` for `identity.identifier_taken` and `identity.group_name_taken`, `412` without one for `provisioning.version_mismatch`). Path parameters are read with `RawPathParams`, since the tenant's is among them. |
| `ClaimsBody`, `AddressBody` (crate-visible) | `claims.rs` | A person's standard claims as the administration and interaction interfaces write them, every member optional and unknown members refused (`deny_unknown_fields`). `ClaimsBody::of(claims, person)` writes those with a value and `phone_number_verified`, and nothing for a workload; `into_claims` gives the identity context the claims unchecked, `phone_number_verified` false unless given. `Debug` prints no value. |
| `bearer`, `presented`, `dpop_proof`, `credentials`, `Credentials`, `reached`, `with_dpop_nonce`, `refused`, `refused_dpop`, `challenge`, `challenge_for`, `dpop_challenge`, `not_cached` (crate-visible) | `bearer.rs` | The token of `Authorization: Bearer` (`bearer`, which refuses the `DPoP` scheme), or of `Bearer` or `DPoP` with its `Scheme` (`presented`, for UserInfo); the token, its scheme and its proof (`credentials`, for the Authorization API, the SCIM server and the signing of an intermediate, whose `presentation(method, address)` is the `DpopPresentation` of a `DPoP` token, `address` built by `reached` from the public address and the request's path); the `DPoP-Nonce` header of a `use_dpop_nonce` refusal (`with_dpop_nonce`), also added by the token, pushed request and UserInfo endpoints; `challenge_for` picks the `DPoP` challenge for a `DPoP` token, which also says `use_dpop_nonce`; the one `DPoP` header of at most 4 kibibytes (`dpop_proof`, also read by the token and pushed request endpoints, `invalid_dpop_proof` when repeated); a refusal to a `DPoP` request with a `DPoP` challenge naming `algs="ES256 PS256 RS256"` and `invalid_token` or `invalid_dpop_proof`; a refusal as `401` with `WWW-Authenticate: Bearer` (`error="invalid_token"` when a token was sent) or `403` with `error="insufficient_scope", scope="…"`, logged with the surface it came from; `Cache-Control: no-store`. Shared by UserInfo and the Authorization API. |
| `admin_routes(state)`, `AdminState`, `CERTIFICATE_AUTHORITY_AUDIENCE` | `admin.rs` | The administration interface, authenticated by bearer access token or by the API key of a workload (`by_token`: a value that `looks_like_api_key` goes to `AdminState.api_keys`, its holder must be `is_workload_that_may_act`, and the route's permission must be among the key's scopes as well as in the holder's roles); the signing of intermediates alone also by an access token of the token endpoint for `urn:hodor:certificate-authority` (`admin/certificate_authority.rs`). |
| `console_routes(state)`, `ConsoleState` | `admin.rs` | The same handlers for the admin console, authenticated by session cookie and admitted through the person's administrator session (`ConsoleState.administrators: AdministratorSessionService`), plus `/me`, which answers `console_session`, and `POST /step-up`, which starts a step-up of the browser's session through `ConsoleState.authentication`, carrying none of its methods (`409 console.step_up_unreachable` when no step can be asked), and `GET /message-previews/{preview_id}`, the HTML of a message's preview (`admin/messages.rs:read_preview`). |
| `PREVIEW_CONTENT_SECURITY_POLICY` | `admin/messages.rs`, re-exported by `admin.rs` | `default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'; sandbox`: the policy of the console's preview of a message (Decision 0132). No script, nothing loaded, the inline style of Hodor's layout, framed only by the console, and sandboxed even when opened alone. |
| `ADMIN_OPENAPI` | `admin.rs` | `include_str!("../openapi/admin-v1.json")`, served at `/openapi.json`. |
| `ADMIN_OPERATIONS` | `admin.rs` | Table of `(method, path as written in the OpenAPI document, Permission)`. Every shared handler looks its permission up here; the documentation says a test holds the table and the OpenAPI document together. |
| `ADMIN_RECENT_AUTHENTICATION` | `admin.rs` | Table of `(method, path as written in the OpenAPI document)`: the operations of level 2 and above, which the console interface refuses with `401 console.step_up_required` and `max_age` 300 after the permission check unless `signed_in_recently`. The administration interface does not read it. Tests hold it to the console's catalog of actions: every operation of an action of level 2 and above is in it, and none of an action below level 2 (Decision 0118); another holds the console's `READ_OF` (`frontend/admin-console/src/operations.ts`) to `ADMIN_CONDITIONAL_CHANGES`. |
| `record_posture(state, tenant) -> PostureDay` | `admin/posture.rs` | Computes a tenant's security posture as `GET /posture` does and keeps it as the score of the day; the server's hourly pass calls it for each active tenant without a score for the day (Decision 0116). |
| `authority_bundle_routes(authority: AuthorityService)` | `authority_bundle.rs` | `GET /certificate-authority/bundle`, mounted under a tenant only when the installation turns the authority on: the bundle of the tenant's active authority as kept, `content-type: application/json` and `Cache-Control: public, max-age=300`; `404` `keys.authority_not_found` without one. |
| `key_set_routes(keys: KeyService)` | `key_set.rs` | `GET /oauth2/jwks`, mounted under a tenant: first `KeyService::ensure_active` for each `IdTokenAlgorithm` (ES256, RS256, PS256, EdDSA), so that the set names the key of the next token, and for each encryption algorithm (`KeyAlgorithm::ENCRYPTION`: RSA-OAEP-256, ECDH-ES), so that a client finds a key to encrypt to before it sends anything; an Ed25519 key is written `kty` `OKP`, `crv` `Ed25519`, `x`; a signing key is written with `use` `sig` and an encryption key with `use` `enc`; then the published key set (the pending, active and retiring signing versions and the active encryption versions) as a JSON Web Key Set, with `Cache-Control: public, max-age=300` (`RotationPolicy::PUBLISHED_FOR`) and `Access-Control-Allow-Origin: *`. |
| `policy_agent_routes(bundles: BundleService)` | `policy_agent.rs` | Mounted at the root, for Open Policy Agent instances, each by its bearer credential: `GET /opa/bundles/{name}` (`application/gzip`, `ETag`, `304` for a matching `If-None-Match`, `Cache-Control: no-store`; `404 authorization.bundle_not_found` for anything the instance may not pull), `POST /opa/status` and `POST /opa/logs` (`204`; a body with `Content-Encoding: gzip` is expanded). A missing, unknown or disabled credential is `401` with `WWW-Authenticate: Bearer`. |
| `Pages` | `pages.rs` | A static application read from a directory: `load` (hosted pages, with the signed-out page), `load_console` (admin console, without it), `with_front_channel(FrontChannel)` (the signed-out page's frames are read through it; without it the page allows no frame), `page_routes`, `asset_routes`. |
| `PAGE_PATHS`, `PROVIDER_CALLBACK_PAGE`, `PAGE_ASSETS_PATH`, `CONSOLE_PATHS`, `CONSOLE_ASSETS_PATH`, `PAGES_CONTENT_SECURITY_POLICY`, `CONSOLE_CONTENT_SECURITY_POLICY` | `pages.rs` | Paths and the content security policies of the static applications: the hosted pages' allows images from any HTTPS address, for a registered client's logo; the console's loads nothing from elsewhere, and allows frames of this server alone (`frame-src 'self'`), for the preview of a message. |
| `FrontChannel { service: FrontChannelLogoutService, public_url }`, `SIGNED_OUT_PAGE` | `signed_out.rs` | Front-channel logout at the HTTP layer: its use cases and the address the tenants' issuers start with, given to `InteractionState`, `LogoutState` and `Pages::with_front_channel`; and the signed-out page's path under `/tenants/{slug}`, `/account/signed-out`. |

`InteractionState` holds `authentication: AuthenticationService`,
`accounts: AccountService` (both `hodor_authentication::api`),
`sessions: SessionService` (`hodor_session::api`),
`factors: FactorService` (`hodor_authentication::api`),
`external: Option<ExternalSignIn>` (`hodor_federation::api`; `None` means no
provider is offered), `digest: Arc<dyn Digest>` and `clock: Arc<dyn Clock>`
(`hodor_kernel`), `front_channel: Option<FrontChannel>` (`None` when the
installation issues no ID token: no client knows a session then),
`attributes: Option<AttributeService>` (`hodor_identity::api`), and
`consents: Option<ConsentService>` (`hodor_oauth::api`; the applications
signed in with each of a person's sessions, and signing one out; `None`
lists no application with any session),
`routing: Option<RoutingService>` (`hodor_federation::api`; the tenant's
routing rules, which `/sign-in/route` asks; `None` answers every enabled
provider and Hodor's own ways, as without a rule),
`authorizations: Option<AuthorizationCodeService>` (`hodor_oauth::api`; reads
the application of the pending authorization request the browser holds,
without taking it, so that a sign-in and its route know the application;
`None` starts every sign-in without one),
`phone_numbers: Option<PhoneNumberService>` (`hodor_authentication::api`;
adding and removing one's phone number, `interaction/phone_number.rs`;
`None` when the installation sends no text, and then every route of
`/phone-number` is `403 authentication.method_not_offered` and the factors
answer `phone_numbers` false), and
`personal_data: PersonalData` (every installation exports).

The layer of `admin/conventions.rs` wraps every route of both
interfaces (`with_conventions`). From `ADMIN_OPERATIONS` and
`ADMIN_CONDITIONAL_CHANGES` (with `IfMatch::Taken` or `Required`; every
other change is in `ADMIN_CHANGES_WITHOUT_A_READ`), it answers `ETag` and
`304` on the reads of resources that change, takes the lock of the resource
and compares `If-Match` before a change (`412`, `428`, `409`
`request.change_in_progress`), and claims `Idempotency-Key` on a `POST`
through `AdminState::guards: InterfaceGuards`. It authorizes once and hands
the caller to the handler's `authorize` through the task-local
`AUTHORIZED`; it reads a resource through the same routes without the layer.

The eight lists read with filters, a search and an order are in
`ADMIN_LISTS`, each path with the context's `ListShape`: `/users`,
`/groups`, `/organizations`, `/service-accounts`, `/agents`,
`/applications`, `/applications/{application_id}/clients` and
`/identity-providers`. Their handlers read the query with
`list_query(shape, query)`, which answers `422` `request.query_invalid` or
`request.cursor_invalid` with the message of the refusal, call the
context's `find` and answer `PageBody`. A test holds the OpenAPI
document's `filter[...]`, `search`, `sort`, `limit` and `cursor`
parameters of each list to its shape.

`AdminState` holds `tokens: AccessTokenService` (`hodor_credential`),
`authorization: AuthorizationService` (`hodor_authorization`),
`identity: IdentityService` (`hodor_identity`), `sessions: SessionService`,
`audit: AuditService` (`hodor_audit`),
`applications: ApplicationService` (`hodor_oauth`; the routes of
`admin/applications.rs`),
`posture: PostureService` (`hodor_tenant`; `admin/posture.rs`, Decision
0116: `GET /posture`, `/posture/findings`, `/posture/signals`,
`/posture/changes` and `/posture/acceptances` with `audit:read`, `POST
/posture/acceptances` and `DELETE /posture/acceptances/{acceptance_id}`
with `posture:write`, the `POST` needing a recent sign-in through the
console. The sixteen checks are computed when asked from the services of
this state: the people who hold a role and their factors, the break-glass
accounts, the bindings and resource servers, every client of every
application, the signing key set and `key_rotation`, the identity
providers, the tenant's domains, the registration settings and the tenant's settings, compared
with `TenantSettings::default()`; a person's last use of a role is the
newest of their `session.administrator_session_started` and their
administrative changes, two searches of the audit log. The findings come by
severity, the order of the checks, then `since`; each carries its
acceptance in force. `GET /posture` keeps the summary as today's score and
answers the trend; `record_posture(state, tenant)`, exported, does the same
for the server's hourly pass. The signals count the audit log and the
record of decisions from the hour 24 hours before the current one through
the end of the current one; the changes are the 20 newest records the
`administrative` search keeps),
`break_glass: BreakGlassService` (`hodor_identity`; `admin/break_glass.rs`:
`GET`, `PUT` and `DELETE /users/{user_id}/break-glass`, the `PUT` taking
only `reason`, and `GET /break-glass-accounts`; marking and unmarking need a
recent sign-in through the console),
`support_grants: SupportGrantService` (`hodor_tenant`;
`admin/support_grants.rs`: the tenant's `GET /support-grants`,
`GET /support-grants/{grant_id}` and its `:approve`, `:deny` and `:end`;
and, in the system tenant alone, `POST` and `GET
/tenants/{slug}/support-grants`, `GET /tenants/{slug}/support-grants/{grant_id}`
and its `:withdraw`, whose scope is checked with
`Permission::is_grantable_to_support` and whose requester is the caller with
their primary address),
`domains: DomainService` (`hodor_tenant`; `admin/domains.rs`, Decision
0123: `GET /domains` and `GET /domains/{domain_id}` with `domains:read`,
`POST /domains`, `POST /domains/{domain_id}:verify` and `DELETE
/domains/{domain_id}` with `domains:write`, the `DELETE` needing a recent
sign-in through the console; a domain is answered with its record to
publish, `last_check` and the times of its checks),
`branding: BrandingService` (`hodor_tenant`; `admin/branding.rs`, Decision
0129: `GET /branding` with `branding:read`, `PUT /branding`, `PUT` and
`DELETE /branding/logo` with `branding:write`, `PUT` and `DELETE
/organizations/{organization_id}/logo` with `organizations:write`, after
`OrganizationService::get` finds the organization; a `PUT /branding` takes
every member, its theme read into `Theme` so that a color written otherwise is
`tenant.theme_invalid` and a language `tenant.branding_invalid`; a logo's body
is the PNG file itself, and its answer `{ "sha256", "width", "height",
"address", "changed_at" }`; `GET /organizations/{organization_id}` carries
`logo` in the same shape, or `null`),
`messages: MessageService` (`hodor_notification`; `admin/messages.rs`,
Decision 0132: `GET /message-templates`, each template with its `variables`,
`required`, the tenant's `languages` and Hodor's `built_in_languages`, and
`GET /message-sender` with `messages:read`; `GET`, `PUT` and `DELETE
/message-templates/{template}/{language}`, `POST
/message-templates/{template}/{language}:preview`, `PUT` and `DELETE
/message-sender` with `messages:write`; the `PUT` and `DELETE` of a version
and of the sender take `If-Match`, and the preview, which changes nothing, is
in `ADMIN_CHANGES_WITHOUT_A_READ`; a version is answered `{ "template",
"language", "source", "subject", "body", "changed_at" }`, a sender `{
"display_name", "address", "domain", "in_use", "not_in_use_because",
"changed_at" }` and a preview `{ "subject", "text", "html" }`, with
`html_address`, `{base}/console/api/message-previews/{preview_id}` with the
`RequestAddress`'s base, `/tenants/{slug}` or nothing on the tenant's host, only
through the console, which keeps the preview for the person who asked; the
links of a preview start at `LinkBase::at(RequestAddress::issuer(public_url))`,
where the administrator is, Decision 0131),
`routing: RoutingService` (`hodor_federation`; `admin/routing.rs`, Decision
0125: the five operations of `/routing-rules` and
`/routing-rules/{rule_id}`, under `identity_providers:read` and
`identity_providers:write`; `PUT` and `DELETE` need `If-Match`, the `DELETE`
a recent sign-in through the console),
`attributes: AttributeService` (`hodor_identity`; the tenant's custom
attributes and a person's values of them, `admin/attributes.rs`:
`PUT /users/{user_id}/attributes`, the whole set of values,
`AttributeChange::Administrator`; `GET /custom-attributes`, a list of the
conventions with the shape `CUSTOM_ATTRIBUTES`; `GET`, `PUT` and `DELETE
/custom-attributes/{name}`, the `PUT` answering `201` for a new attribute
and `200` for a replaced one, every bound the type does not take refused
with `identity.attribute_definition_invalid` by `DefinitionBody::settings`
before the identity context checks the rest),
`factors: FactorService` (`hodor_authentication`; what an administrator sees
and removes of a user's factors and phone number, `admin/factors.rs`),
`accounts: AccountService` (`hodor_authentication`; a link to a person's new
address and a temporary password, `admin/people.rs`),
`decisions: DecisionLog` (`hodor_authorization`; the record of decisions and
its settings, `admin/decisions.rs`),
`roles: RoleService` and `evaluation: EvaluationService` (`hodor_authorization`;
permissions, roles, assignments and bindings, `admin/authorization.rs`, a
resource server named in the path by its identifier and standing for its
audience), `access_lists: AccessListService` (`hodor_authorization`; the
entries of access control lists, `admin/access_lists.rs`, granted under a
resource server named by its identifier and read and removed by their own
identifier at `/access-entries/{entry_id}`; granting the same entry again
answers `200` with it instead of `201`; the principal is checked to be of
the tenant by `admin/authorization.rs:principal`), `policies: Option<PolicyService>` (`hodor_authorization_opa`; policy
versions drafted, checked, tested and simulated, and the publication status;
`None` answers `404` `authorization.policies_unavailable`; publishing is not a
route, since only the command line holds the key that signs bundles),
`trust_domains: TrustDomainService` (`hodor_keys`; the five operations of
`admin/trust_domains.rs`, `/trust-domains` and
`/trust-domains/{trust_domain_id}`, under `keys:read` and `keys:write`; a
bundle is taken and answered as JSON),
`authority: Option<AuthorityService>` (`hodor_keys`; the eight operations of
`admin/certificate_authority.rs`, `/certificate-authority`,
`/certificate-authority:install`, `/certificate-authority/intermediates`
and `/certificate-authority/intermediates/{intermediate_id}` with its
`:withdraw` action in the last segment, under `certificate-authority:read`,
`certificate-authority:write` and `certificate-authority:sign` (signing
alone); a refusal of a `keys.intermediate_` code,
`keys.authority_certificate_unsuitable`, `keys.authority_request_invalid` or
`keys.authority_trust_domain_invalid` that is `Invalid` or `Conflict` is
answered with the domain error's reason as the problem's `detail`
(`refused`), every other as `Problem::from`; merged into the routes only when it is
`Some`; when `None`, `GET /openapi.json` answers the document without those
operations and their schemas, and `/me` lists neither permission),
`certificate_signing: Option<ResourceAccessService>` (`hodor_oauth`; when
`Some`, and only on the administration interface, `POST
/certificate-authority/intermediates` takes a bearer that reads as a JSON
Web Token through `ResourceAccessService::caller` with the audience
`CERTIFICATE_AUTHORITY_AUDIENCE`, `urn:hodor:certificate-authority`, the
tenant's issuer and the request's `ForwardedIdentity`: refused `401`
`admin.not_authenticated` unless good and of a client whose
`principal_kind` is `service_account`, then `403` `admin.forbidden`
without the scope `certificate-authority:sign` or the permission in the
service account's roles, the service account read again and required
active; `signing_workload` holds the rule; the actor is
`Actor::User(service account)`),
`webhooks: Option<WebhookService>` (`hodor_webhooks`; endpoints,
subscriptions, secrets shown once with `Cache-Control: no-store`,
deliveries and delivering again, `admin/webhooks.rs`; `None` answers `503`
`webhooks.not_configured`, except `GET /webhook-event-types`),
`alerts: AlertService` (`hodor_webhooks`; `admin/alerts.rs`, Decision 0121:
`GET /alerts`, the security contacts and each alert with its severity,
event type and whether it is on, and `PUT /alerts`),
`audit_streams: AuditStreamService` (`hodor_webhooks`;
`admin/audit_streams.rs`, Decision 0121: `GET` and `POST /audit-streams`,
`GET` and `DELETE /audit-streams/{audit_stream_id}`, and its `:retry` and
`:rotate-secret`, each action authorized as itself; the answers that show a
secret carry `Cache-Control: no-store`; a `json_lines` stream without keys
answers `503` `webhooks.not_configured`; the posture's
`audit_stream_failing` reads its failing streams),
`federation: Option<FederationService>` (`None` when the installation has no
keys to keep provider secrets with), `keys: Option<KeyService>`
(`hodor_keys`; `None` makes the key routes answer `503`
`keys.not_configured`), `key_rotation: RotationPolicy` (whose overlap a
rotation by hand uses), `applications: ApplicationService`,
`tenants: TenantService` (`hodor_tenant`, for the assurance levels),
`public_url: String` and `personal_data: PersonalData` (the export
of a person's data, which every installation makes).
`ConsoleState` holds an `AdminState` plus `digest` and `clock`.

### Routes

Routes as declared by `.route(...)`, `.nest(...)` and `.nest_service(...)`
calls. The mount points of the interaction, administration and console
routers are the ones their documentation comments name; the mounting itself
happens in the composition root, outside this crate.

`public_router` (`server.rs`): `.nest("/tenants/{tenant}", tenant_routes)`,
`.merge(site_routes)`, and a `route_not_found` fallback on both the tenant
routes and the whole router.

`ops_router` (`health.rs`), for the operations listener:

| Method | Path | Handler |
| --- | --- | --- |
| GET | `/livez` | `livez` |
| GET | `/readyz` | `readyz` |
| GET | `/startupz` | `startupz` |

`interaction_routes` (`interaction.rs`), documented mount point
`/tenants/{slug}/interaction`:

| Method | Path | Handler |
| --- | --- | --- |
| POST, GET, DELETE | `/sign-in` | `start_sign_in`, `describe_sign_in`, `cancel_sign_in` (`start_sign_in` starts the sign-in with the application of the pending authorization request the browser holds, `AuthenticationService::start_for`) |
| GET, POST | `/sign-in/route` | `route::route_before_an_address`, `route::route_of_what_was_given` (`interaction/route.rs`; answer `{ "routed", "providers": [{ "alias", "display_name", "kind" }], "own_ways", "by_address" }` from `RoutingService::route`; the `GET` asks before an address is given, with the application of the pending request and the client address; the `POST` needs the sign-in cookie (`404` without it) and its CSRF token (`403`), takes `{ "address" }` or `{ "domain" }`, exactly one, of at most 255 characters (`422 request.body_invalid` otherwise), and asks with the application and client address stored with the sign-in, `AuthenticationService::origin`; asking changes nothing) |
| POST | `/sign-in/steps/identifier` | `submit_identifier` |
| POST | `/sign-in/steps/password` | `submit_password` |
| POST | `/sign-in/steps/totp` | `submit_totp` (body `{ "code" }`) |
| POST | `/sign-in/steps/hotp` | `submit_hotp` (body `{ "code", "next_code"? }`; with `next_code`, two codes in a row that resynchronize the token; the step `hotp`, `HotpAuthenticator`) |
| POST | `/sign-in/steps/text_message/send` | `ask_for_text_at_the_step` (no body; the challenge of the `text_message` step, which texts a code to the person's own number, answered `202` `{ "status": "accepted", "number_hint" }`) |
| POST | `/sign-in/steps/text_message` | `submit_text_message` (body `{ "code" }`) |
| POST | `/sign-in/steps/text_message_code/send` | `ask_for_text_to_sign_in` (body `{ "phone_number", "locale"? }`; the challenge of the `text_message_code` alternative, answered `202` `{ "status": "accepted" }` whoever the number belongs to) |
| POST | `/sign-in/steps/text_message_code` | `submit_text_message_code` (body `{ "code" }`) |
| POST | `/sign-in/steps/webauthn/options` | `webauthn_options` (the challenge of the WebAuthn step) |
| POST | `/sign-in/steps/webauthn` | `submit_webauthn` |
| POST | `/sign-in/steps/recovery_code` | `submit_recovery_code` (body `{ "code" }`), a substitute of the `webauthn`, `totp`, `hotp` and `text_message` steps |
| POST | `/sign-in/steps/passkey/options` | `passkey_options` (the challenge of the passkey alternative) |
| POST | `/sign-in/steps/passkey` | `submit_passkey` |
| GET | `/sign-in/alternatives` | `offered_alternatives` (`AuthenticationService::alternatives`; no sign-in needed) |
| POST | `/sign-in/steps/email_code/send`, `/sign-in/steps/email_link/send` | `ask_for_code`, `ask_for_link` (body `{ "email", "locale"? }`; the challenge of the email alternative, answered `202` `{ "status": "accepted" }`) |
| POST | `/sign-in/steps/email_code`, `/sign-in/steps/email_link` | `submit_email_code` (body `{ "code" }`), `submit_email_link` (body `{ "token" }`) |
| GET | `/sign-in/steps/enrollment/kinds` | `enrollment_kinds` (`FactorService::enrollable`, `{ "kinds": [...] }`; no sign-in needed) |
| POST | `/sign-in/steps/enrollment/options` | `begin_enrollment` (body `{ "kind" }`, `422` `request.invalid_body` for anything but `authenticator_application`, `security_key` or `passkey`; the challenge of the enrollment step, `200` with its options) |
| POST | `/sign-in/steps/enrollment` | `finish_enrollment` (body `{ "code" }`, or `{ "client_data", "attestation_object", "transports"?, "discoverable"?, "name"? }`; the answer of a sign-in, with `recovery_codes` once when a set was made) |
| GET, PUT | `/profile` | `profile::read_profile`, `profile::replace_profile` (`interaction/profile.rs`; body and answer `{ "display_name", "claims" }`, and the read-only `email` in the answer, the PUT with the session's CSRF token; `AccountService::own_profile` and `change_own_profile`) |
| PUT | `/password` | `account::change_password` (`interaction/account.rs`; body `{ "current_password", "new_password" }`, a session and its CSRF token; `AccountService::change_own_password`, `204`) |
| POST | `/email` | `account::request_email_change` (body `{ "email", "locale"? }`, a recent sign-in as the factor routes need; `AccountService::request_own_email_change`, `202` `{ "status": "accepted" }` whatever the address) |
| POST | `/email/confirm` | `account::confirm_email_change` (body `{ "token" }`, no session needed; `AccountService::confirm_email_change`, `200` `{ "email" }`) |
| POST | `/sign-in/steps/new_password` | `account::submit_new_password` (body `{ "password" }`, the sign-in's CSRF token; `AuthenticationService::awaiting_new_password`, `AccountService::replace_temporary_password`, then `complete_with_new_password`; the answer of a sign-in) |
| GET, PUT | `/attributes` | `attributes::read_attributes`, `attributes::replace_attributes` (`interaction/attributes.rs`; answer `{ "attributes": [...] }`, every attribute of the schema with its bounds, `required`, `editable` and the person's `value` or `null`, never the SCIM attribute; body `{ "attributes": { … } }`, the PUT with the session's CSRF token, `AttributeChange::Person`; `404 route.not_found` when `InteractionState.attributes` is `None`) |
| GET | `/sign-in/providers` | `offered_providers` |
| POST | `/sign-in/providers/{alias}` | `choose_provider` |
| POST | `/sign-in/providers/{alias}/callback` | `finish_with_provider` (a rejection holds `link`, `{ "provider", "display_name" }`, when `ExternalSignIn::link_waiting` names a provider whose identity waits for the person to prove their account; `GET /sign-in` holds it too while it waits) |
| POST | `/sign-in/providers/{alias}/password` | `sign_in_with_directory` (LDAP directory sign-in) |
| GET, DELETE | `/session` | `current_session`, `sign_out` |
| GET | `/signed-out` | `frames_of_sign_out` (`{ "frames": [...] }`, the frames kept under the handle of `__Secure-hodor_signed_out`, `no-store`; no session needed) |
| GET, DELETE | `/sessions` | `list_sessions` (each session with `applications`, `[{ "client_id", "application" }]`, from `ConsentService::applications_of_sessions`, and `host`, the tenant's host it was started on or `null`), `end_other_sessions` |
| DELETE | `/sessions/{session_id}` | `end_session` |
| DELETE | `/sessions/{session_id}/applications/{client_id}` | `sign_application_out` (session and CSRF token; `ConsentService::sign_out_application`, `204`) |
| GET | `/links` | `links::list_links` (`interaction/links.rs`; `{ "links": [{ "id", "provider", "display_name", "linked_at", "last_used_at" }], "providers": [{ "alias", "display_name", "kind" }] }`, the person's links and the providers they may link; both empty when `InteractionState.external` is `None`) |
| POST, DELETE | `/links/{link}` | `links::begin_link` (`{link}` is a provider's alias; `ExternalSignIn::begin_link`, `200` `{ "redirect" }`), `links::unlink` (`{link}` is a link's identifier; `ExternalSignIn::unlink_own`, `204`) |
| POST, DELETE | `/factors/hotp` | `factors::begin_hotp` (recent sign-in; `FactorService::begin_hotp`, `201` `{ "secret", "uri" }`, an `otpauth://hotp/` address), `factors::remove_hotp` (recent sign-in; `FactorService::remove_hotp` with `Remover::Person`, `204`) |
| POST | `/factors/hotp/confirmation` | `factors::confirm_hotp` (body `{ "code" }`, the session and its CSRF token; `FactorService::confirm_hotp`, `200` `{ "recovery_codes"? }`, the codes only when a set was made) |
| POST | `/factors/hotp/resynchronization` | `factors::resynchronize_hotp` (body `{ "code", "next_code" }`, recent sign-in; `FactorService::resynchronize_hotp`, counted against the person and the client address, `200` `{}`) |
| POST, DELETE | `/phone-number` | `phone_number::ask` (`interaction/phone_number.rs`; body `{ "phone_number", "locale"? }`, recent sign-in; `PhoneNumberService::ask` with the client address, `202` `{ "status": "accepted" }`), `phone_number::remove` (recent sign-in; `PhoneNumberService::remove` with `Remover::Person`, `204`) |
| POST | `/phone-number/confirmation` | `phone_number::confirm` (body `{ "code" }`, recent sign-in; `PhoneNumberService::confirm`, `200` `{ "phone_number", "second_factor", "recovery_codes"? }`, the codes only when a set was made) |
| GET | `/data` | `data::download` (`interaction/data.rs`; recent sign-in; the export, `hodor-{slug}-data.json`) |
| GET, POST | `/deletion` | `data::grace` (session; `{ "grace_days" }` from `AccountService::deletion_grace`), `data::request` (recent sign-in; body `{ "confirmation": "delete" }`; `AccountService::request_deletion`, `202` `{ "due_at" }`, the session cookie cleared and the frames of the sign-out kept) |
| POST | `/links/{link}/callback` | `links::finish_link` (`{link}` is the provider's alias; body `{ "state", "code"?, "receipt"? }` as for a sign-in's callback, session and CSRF token; `ExternalSignIn::finish_link`, `200` `{ "status": "linked" }`) |
| POST | `/webauthn/registrations` | `begin_webauthn_registration` (session and CSRF token; `{ "passkey": true }` asks for a passkey) |
| POST | `/webauthn/registrations/{registration_id}` | `finish_webauthn_registration` (session and CSRF token) |
| POST | `/registration` | `request_registration` |
| POST | `/registration/complete` | `complete_registration` (then `signed_in_at_the_end`: `200` with the answer of a sign-in) |
| POST | `/recovery` | `request_recovery` |
| POST | `/recovery/complete` | `reset_password` (then `signed_in_at_the_end`, as for a registration) |
| POST | `/sign-in/providers/{alias}/saml` | `receive_saml_response` (SAML assertion consumer; outside the origin check) |
| GET | `/sign-in/providers/{alias}/saml/metadata` | `saml_metadata` (`application/samlmetadata+xml`) |

`authorization_routes` (`authorize.rs`), documented mount point
`/tenants/{slug}/oauth2`:

| Method | Path | Handler |
| --- | --- | --- |
| GET | `/authorize` | `authorize_by_query` |
| POST | `/authorize` | `authorize_by_form` (only `application/x-www-form-urlencoded`; otherwise the page `oauth.authorization_form_expected`) |
| GET | `/authorize/resume` | `resume` (takes the pending request of the `__Secure-hodor_authorization` cookie once, and removes the cookie unless it keeps the request again to ask for consent) |

A request whose client or redirect address is not trusted gets Hodor's own
HTML page with status `400` and the reason's code (`error_page`). Every
answer to the client, a code or an error, goes through `answer_at(uri,
mode, parameters)`, in the request's `response_mode` (an error in its
`AuthorizationError::mode`): `Query` is a `302` with the parameters added
to the address's query (`redirect_to`, which logout uses too, is
`answer_at` in the query); `Fragment` is a `302` with them as the
address's fragment, written as a form is; `FormPost` is the page of
`form_post::form_post_page`. A signed mode (`query.jwt`, `fragment.jwt`,
`form_post.jwt`) goes through `respond`, which asks
`TokenService::signed_authorization_response` for one JSON Web Token
holding the parameters and sends it as `response` alone in the mode's
`carrier`; when nothing may be signed, or `id_tokens` is absent, it answers
Hodor's own page `oauth.authorization_response_unsigned` and sends nothing
to the client. Errors go through `redirect_error(state, tenant, slug,
error)`, signed for the client `AuthorizationError::client_id` names. Every
other answer is a `302`. The issuer sent as `iss` is
`{public_url}/tenants/{slug}`. The cookie `__Secure-hodor_authorization` is
`Path=/tenants/{slug}`, `SameSite=Strict`, ten minutes; a completed sign-in of
the interaction interface adds `"continue":
"/tenants/{slug}/oauth2/authorize/resume"` to its answer while the browser
holds it (`authorize::waiting`). When the session is enough, `proceed`
asks `ConsentService::must_ask`: a request that must ask is kept with
`ConsentService::hold` and the browser sent to `/account/consent` (with
`ui_locales`), or answered `consent_required` with `prompt=none`. A request
that waited for consent is answered by its answer at `resume`, for the
session it was asked in; any other session, or no answer, is
`access_denied`.

The page of `form_post` (`form_post.rs`, crate-visible
`form_post_page(uri, parameters)`, `SUBMIT_SCRIPT`,
`FORM_POST_CONTENT_SECURITY_POLICY`): status `200`, one form posting to
`uri`, one hidden field per parameter, every name, value and the address
written with `&`, `<`, `>`, `"` and `'` as character references, a
sentence and a button without a name in the form (not in `noscript`, so a
browser that did not run the script can still go on), and the one script
`document.forms[0].submit();`. Headers: `Content-Type: text/html;
charset=utf-8`, `Cache-Control: no-store`, `Pragma: no-cache`,
`Referrer-Policy: no-referrer`, and the policy `default-src 'none';
script-src 'sha256-…'` (the hash of `SUBMIT_SCRIPT`, which a unit test
recomputes), `base-uri 'none'; frame-ancestors 'none';
require-trusted-types-for 'script'; trusted-types 'none'`, without
`form-action`, which browsers check again at the redirects after the post.

`token_routes` (`token.rs`), merged with `authorization_routes` under the
same mount point `/tenants/{slug}/oauth2`:

| Method | Path | Handler |
| --- | --- | --- |
| POST | `/token` | `token` (only `application/x-www-form-urlencoded`, otherwise `invalid_request`; any other method is `405`) |
| POST | `/revoke` | `revoke` (the same form rules; `200` with an empty body for every token once the client proved who it is) |
| POST | `/introspect` | `introspect` (the same form rules; what `TokenService::introspect_answer` answers: JSON, or, when every `Accept` header joined asks for `application/token-introspection+jwt`, the signed answer with that `Content-Type`; refusals stay JSON) |

`Authorization: Basic` is base64 of the form-encoded identifier and secret
(`basic_credentials`, `form_decoded`); a malformed one is `invalid_client`,
another scheme `invalid_request`. `invalid_client` is `401`, with
`WWW-Authenticate: Basic realm="{issuer}"` when `Basic` was used;
`server_error` and a failure of storage or signing are `500`; every other
refusal is `400`. Every answer carries `Cache-Control: no-store` and
`Pragma: no-cache`. The reason of a refusal is logged at `info`, never
sent. The issuer is `{public_url}/tenants/{slug}` and the token endpoint
`{issuer}/oauth2/token`.

Administration and console handlers, shared by both routers
(`admin.rs:shared_routes`):

| Method | Path | Handler |
| --- | --- | --- |
| GET, POST | `/users` | `list_users`, `create_user` |
| GET, POST, PATCH, DELETE | `/users/{user}` | `get_user`, `user_action` (`POST /users/{user_id}:suspend`, `:reactivate` and `:change-email` arrive here; the last answers `202` `{ "email", "expires_at" }` through `AccountService::request_email_change`), `people::change_user` (`IdentityService::change_person`), `people::remove_user` (`IdentityService::remove_person`, `204`) (`admin/people.rs`) |
| PUT | `/users/{user}/password` | `people::give_temporary_password` (body `{ "password" }`; `AccountService::give_temporary_password`, `204`) |
| GET, PUT | `/password-policy`, `/session-policy`, `/second-factor-policy`, `/registration-policy` | `people::read_policy`, `people::set_policy`: the tenant's `password` length and history, `session` timeouts, `authentication.second_factor` and `registration`, `If-Match` required on `PUT`, `users:read` and `users:write` |
| PUT | `/users/{user}/claims` | `replace_user_claims` (a `ClaimsBody`; `IdentityService::change_claims`, answering the user) |
| GET | `/users/{user}/sessions` | `list_user_sessions` (each with `host`, the tenant's host it was started on or `null`) |
| GET | `/users/{user}/export` | `people::export_user` (`users:export`; `PersonalData::export`, answered as `hodor-{slug}-{user_id}.json`) |
| DELETE | `/sessions/{session}` | `revoke_session` |
| GET | `/audit-records` | `audit::search` (`admin/audit.rs`): the query read by `AuditQuery::read` from the decoded pairs, then `AuditService::search` |
| GET | `/audit-records/export` | `audit::export`: `from` and `to` only, `AuditService::export` with the caller, which records `audit.exported`, answered as `application/x-ndjson` with `Content-Disposition: attachment` |
| GET | `/audit-chain` | `audit::chain`: `AuditService::chain`, the head and the anchor in hexadecimal |
| GET, PUT | `/retention` | `retention::read`, `retention::replace` (`admin/retention.rs`): the tenant's `RetentionPolicy`: `audit_records_days` and `sessions_days` required in a `PUT`, even as `null`, and `account_deletion_grace_days` optional, kept when left out; through `TenantService::change_settings` |
| GET, PUT | `/branding` | `branding::read`, `branding::replace` (`admin/branding.rs`, Decision 0129) |
| PUT, DELETE | `/branding/logo` | `branding::set_logo`, `branding::remove_logo` |
| PUT, DELETE | `/organizations/{organization}/logo` | `branding::set_organization_logo`, `branding::remove_organization_logo` |
| GET | `/message-templates` | `messages::list` (`admin/messages.rs`, Decision 0132) |
| GET, PUT, DELETE, POST | `/message-templates/{template}/{language}` | `messages::read`, `messages::save`, `messages::remove`, `messages::preview` (`POST …/{language}:preview` arrives here, the action part of the last segment; any other action is `404 route.not_found` once the caller may preview) |
| GET, PUT, DELETE | `/message-sender` | `messages::read_sender`, `messages::set_sender`, `messages::remove_sender` |
| GET, POST | `/identity-providers` | `list_providers`, `create_provider` |
| GET, PATCH, POST | `/identity-providers/{provider}` | `get_provider`, `change_provider`, `provider_action` (`:disable` and `:enable` arrive here) |
| PUT | `/identity-providers/{provider}/client-secret` | `change_provider_secret` |
| GET, POST | `/keys/{key_set}` | `list_key_versions`, `key_set_action` (`POST /keys/{key_set}:rotate` arrives here); the key set is `sig`, `enc` or `data` (`404` `keys.key_set_not_found` otherwise); `:rotate` takes an algorithm of the set's use, by default ES256 for `sig` and RSA-OAEP-256 for `enc` (`422` `keys.algorithm_unsuitable` for another), and is `422` `keys.rotation_not_offered` for `data` |
| POST | `/keys/{key_set}/versions/{version}` | `key_version_action` (`:revoke` arrives here) |
| GET, POST | `/routing-rules` | `routing::list`, `routing::create` (`admin/routing.rs`, Decision 0125; `identity_providers:read` and `identity_providers:write`; a rule is `{ "id", "name", "priority", "application_id", "domains", "networks", "providers", "own_ways", "created_at", "updated_at" }`, its providers by alias; a body leaves out `priority` for `100`, `application_id` for `null`, the lists for `[]` and `own_ways` for `false`, and an unknown field is `request.body_invalid`) |
| GET, PUT, DELETE | `/routing-rules/{rule}` | `routing::read`, `routing::replace`, `routing::remove` (the `PUT` and `DELETE` need `If-Match`, the `DELETE` a recent sign-in through the console) |
| GET, POST | `/trust-domains` | `trust_domains::list_trust_domains`, `add_trust_domain` (`admin/trust_domains.rs`) |
| GET, PUT, DELETE | `/trust-domains/{trust_domain}` | `get_trust_domain`, `replace_trust_domain` (the name cannot be given), `remove_trust_domain` |
| GET, PUT | `/assurance-levels` | `read_assurance_levels`, `replace_assurance_levels` (`{ "levels": [{ "acr", "requirement" }] }`, weakest first; `tenant.settings_invalid` for levels that break a rule) |
| GET, POST | `/applications` | `applications::list_applications`, `create_application` |
| GET, PATCH, POST | `/applications/{application}` | `get_application`, `change_application`, `application_action` (`:disable` and `:enable` arrive here) |
| GET, POST | `/applications/{application}/clients` | `list_clients`, `create_client` |
| GET, PATCH, POST | `/clients/{client}` | `get_client`, `change_client`, `client_action` (`:disable` and `:enable` arrive here) |
| POST | `/clients/{client}/secrets` | `rotate_secret` (an empty body is `{}`) |
| DELETE | `/clients/{client}/secrets/{secret}` | `revoke_secret` |
| POST | `/clients/{client}/keys` | `add_key` |
| DELETE | `/clients/{client}/keys/{key}` | `remove_key` (the `kid`, percent-decoded) |
| GET, POST | `/clients/{client}/claim-mappers` | `list_mappers`, `create_mapper` (`admin/claim_mappers.rs`) |
| GET, PUT, DELETE | `/clients/{client}/claim-mappers/{mapper}` | `get_mapper`, `replace_mapper`, `delete_mapper` |
| GET, PUT | `/client-registration` | `read_settings`, `replace_settings` (`admin/client_registration.rs`) |
| GET, POST | `/client-registration/initial-access-tokens` | `list_tokens`, `create_token` |
| GET, DELETE | `/client-registration/initial-access-tokens/{token}` | `get_token`, `revoke_token` |
| GET, POST | `/client-certificate-authorities` | `list`, `add` (`admin/client_certificate_authorities.rs`) |
| GET, DELETE | `/client-certificate-authorities/{authority}` | `read`, `remove` |
| GET, POST | `/assertion-issuers` | `list_issuers`, `add_issuer`, which refuses the tenant's own issuer at the installation's address and at its host (`admin/assertion_issuers.rs`, Issue-196) |
| GET, PUT, DELETE | `/assertion-issuers/{issuer}` | `get_issuer`, `replace_issuer` and `remove_issuer`, both with `If-Match` |
| GET, POST | `/resource-servers` | `list_resource_servers`, `create_resource_server` |
| GET, PATCH | `/resource-servers/{resource_server}` | `get_resource_server`, `change_resource_server` |
| GET, POST | `/resource-servers/{resource_server}/authorization-details-types` | `list_types`, `register_type` (`admin/authorization_details_types.rs`, Issue-197) |
| GET, PUT, DELETE, POST | `/resource-servers/{resource_server}/authorization-details-types/{details_type}` | `get_type`, `change_type` and `remove_type`, both with `If-Match`; `check_type` for `…:check`, which answers `valid` with the summaries, or the first failure by its pointer, and takes `applications:read`: the one `POST` a reader may send. A type of another resource server is `oauth.authorization_details_type_not_found` |

The application routes live in `admin/applications.rs` and are merged into
`shared_routes`; they need `ApplicationService` in `AdminState.applications`.
A client's `principal` is checked there through `AdminState.identity`
(`principal_of`, which also asks for an agent when the grants hold token exchange, and for a service account when the method is `spiffe_jwt`, the kept principal included on `PATCH`): a service account or an agent of the tenant that is not
Deleted, otherwise `422` `oauth.client_principal_invalid`; `PATCH` tells a
`principal` left out from one given as `null`, which removes it. A client's
`spiffe_id` is read with `SpiffeId::parse` (`422`
`oauth.client_spiffe_id_invalid`), answered as text or `null`, and on
`PATCH` left out, `null` (removed) or replaced alike. A client's body
carries the ten members of encryption, `id_token_encrypted_response_alg`
and `_enc`, `userinfo_encrypted_response_alg` and `_enc`,
`authorization_encrypted_response_alg` and `_enc`,
`introspection_encrypted_response_alg` and `_enc`, and
`request_object_encryption_alg` and `_enc`, each `null` when none is
chosen, read with `EncryptionChoice::parse`; on `PATCH`,
`changed_encryption` keeps an `_alg` left out, removes it with its `_enc`
when `null`, and keeps an `_enc` left out while its `_alg` stays. Its
`jwks_uri` is that of any confidential client, and a change away from
`private_key_jwt` that leaves it out keeps it when the client asks for
encrypted ID tokens or UserInfo answers.

`create_user` takes `email` and, optionally, `username`, `display_name`
and `locale`; a username becomes a second login identifier. A user's answer
(`UserBody`) carries `claims`, a `ClaimsBody`, empty for a workload, and
`deletion_due_at`, when a deletion the person asked for is carried out, or
`null`. The
settings of a directory and of a SAML identity provider (`DirectoryBody`,
`SamlBody`) carry `claim_attributes`, a map from a standard claim to an
attribute name; left out of a change, the provider's map is kept.

`GET` and `PUT /dpop` (`read_dpop`, `set_dpop` in `admin.rs`,
`applications:read` and `applications:write`) read and replace the
tenant's `dpop` as `{ "nonces_required" }`, required and nothing else
(`422` `request.body_invalid`).

`GET` and `PUT /session-management` (`read_session_management`,
`set_session_management` in `admin.rs`, `applications:read` and
`applications:write`) read and replace the tenant's `session_management`
as `{ "enabled" }`, required and nothing else (`422`
`request.body_invalid`).

`GET` and `PUT /backchannel-authentication`
(`read_backchannel_authentication`, `set_backchannel_authentication` in
`admin.rs`, `applications:read` and `applications:write`) read and replace
the tenant's `backchannel_authentication` as `{ "enabled",
"lifetime_seconds", "interval_seconds", "approval_assurance", "email",
"device_service_assurance" }`, the first three required, the others
`multi_factor`, `false` and `null` unless given, nothing else (`422`
`request.body_invalid`, or `tenant.settings_invalid` out of bounds).

`GET /users/{user_id}/backchannel-authentication-requests`
(`list_backchannel_requests`) and `POST
/backchannel-authentication-requests/{request_id}:approve` and `:deny`
(`answer_backchannel_request`, the action read from the last segment), each
`backchannel-authentication:answer`, are the operations of an
authentication device service (Issue-155, Decision 0100): the list answers
`{ items }` of `BackchannelRequestBody`; an approval takes `{ user_id,
assurance }` and calls `BackchannelAnswers::approve_vouched` with the
tenant's `device_service_assurance` as the bound and `approval_demand`; a
denial takes `{ user_id }`. A request that does not wait for that person in
this tenant is `409` `oauth.backchannel_request_not_waiting`.

`backchannel_requests.rs`: `backchannel_request_routes(BackchannelRequestsState
{ answers, sessions, authentication, tenants, digest })`, merged under
`/interaction`, the account page's: `GET /backchannel-requests` answers `{
requests: [{ id, application, scopes, offline_access, binding_message?,
expires_at }] }` for the session's person; `POST
/backchannel-requests/{request_id}` with the CSRF token and `{ decision:
"allow" | "deny" }` denies, or approves when the session's methods reach the
requirement (`approval_demand`: the request's `acr_values` read as the
authorization endpoint reads them, and the tenant's `approval_assurance`),
answering `{ status: "approved" | "denied" }`; otherwise it starts a step-up
with `AuthenticationService::start_step_up` and answers `{ status:
"step_up", continue: "/tenants/{slug}/account/sign-in?continue=account" }` with
the sign-in cookie, or `403` `oauth.backchannel_assurance_unreachable`.
A client's JSON carries `backchannel_token_delivery_mode`,
`backchannel_client_notification_endpoint` (ping and push, Issue-156) and
`backchannel_authentication_request_signing_alg`; a change that takes the
grant away drops them unless it names them, and a change of the mode to
`poll` drops the endpoint.

`POST /oauth2/bc-authorize` (`backchannel_authenticate` in `token.rs`)
answers `404 route.not_found` while the tenant's policy is off, then reads
the form and `Basic` credentials as `/par` does and answers
`TokenService::backchannel_authenticate`: `{ auth_req_id, expires_in,
interval }` with `no-store`, without `interval` for a push client, or the refusal as the token endpoint writes
it (`access_denied` with `403`, as section 13 of the specification says). `/oauth2/token` answers the grant `urn:openid:params:grant-type:ciba`
with `unsupported_grant_type` while the policy is off, before the client
is authenticated. Discovery adds the endpoint, the grant and their members
with `with_backchannel_authentication` while it is on.

`POST /oauth2/device-authorization` (`device_authorize` in `token.rs`,
Issue-195, Decision 0128) reads the form and `Basic` credentials as
`/oauth2/bc-authorize` does and answers `TokenService::device_authorize`:
`{ device_code, user_code, verification_uri, verification_uri_complete,
expires_in, interval }` with `no-store`, or the refusal as the token
endpoint writes it. `/oauth2/token` answers the grant
`urn:ietf:params:oauth:grant-type:device_code` through the same service.

`device.rs`: `device_routes(DeviceState { answers, sessions,
authentication, tenants, digest })`, merged under `/interaction` behind
the origin check: `POST /device` with `{ user_code }` answers `{
user_code, application, scopes, offline_access, expires_at }` from
`DeviceAnswers::look_up`; `POST /device/answer` with the CSRF token and `{
user_code, decision: "allow" | "deny" }` answers `{ status: "approved" |
"denied" }` from `DeviceAnswers::answer`, the approval carrying the
session's sign-in (`sign_in_of`). Both need the session cookie (`401`
`session.not_authenticated`); a code that names nothing waiting is `404`
`oauth.user_code_unknown`.

`GET` and `PUT /pushed-authorization-requests` (`read_pushed_requests`,
`set_pushed_requests` in `admin.rs`, `applications:read` and
`applications:write`) read and replace the tenant's `pushed_requests` as
`{ "lifetime_seconds", "required" }`, both required and nothing else
(`422` `request.body_invalid`); a life outside 10 to 600 is
`tenant.settings_invalid`. Clients carry
`require_pushed_authorization_requests`, `false` unless given, and
`request_uris`, empty unless given and replaced as a list by `PATCH`.

`GET` and `PUT /breached-passwords` (`read_breached_passwords`,
`set_breached_passwords` in `admin.rs`, `users:read` and `users:write`)
read and replace the tenant's `password.reject_breached` and
`password.breached_unreachable` as `{ "reject", "when_unreachable" }`,
`allow` or `refuse`, both required and nothing else (`422`
`request.body_invalid`).

`GET` and `PUT /email-sign-in` (`read_email_sign_in`, `set_email_sign_in`
in `admin.rs`, `users:read` and `users:write`) read and replace the
tenant's `authentication.email_sign_in` as `{ "code", "link" }`, both
required and nothing else (`422` `request.body_invalid`).

`GET` and `PUT /text-messages` (`read_text_messages`, `set_text_messages`
in `admin.rs`, `users:read` and `users:write`; the `PUT` takes `If-Match`
when sent (`IfMatch::Taken`) and needs a recent sign-in in the console) read and replace the tenant's
`authentication.text_messages` as `{ "phone_numbers", "sign_in",
"second_factor", "countries" }` (`TextMessagesBody`), every member required
and nothing else (`422` `request.body_invalid`); the tenant context's rules
refuse the rest with `tenant.settings_invalid`.

A user's factors (`admin/factors.rs`): `GET /users/{user_id}/factors`
answers the interaction interface's `FactorsBody`, with `hotp` (`{ "in_use"
}`, `null` when the installation offers none) and `phone_number` (`{
"hint", "second_factor" }`, `null` without one). `DELETE
/users/{user_id}/factors/hotp` (`remove_hotp`, `credentials:write`) and
`DELETE /users/{user_id}/phone-number` (`remove_phone_number`,
`users:write`; the number stops being a login identifier and a second
factor, and an administrator never adds one) call `FactorService` with
`Remover::Administrator` and answer `204`; both need a recent sign-in in
the console.

The claim mapper routes live in `admin/claim_mappers.rs`, merged into
`shared_routes`, under the permissions of clients, and need
`ClaimMapperService` in `AdminState.claim_mappers`. A `group_member`
source's group is checked through `AdminState.groups`; another tenant's
group, or none, is `422` `oauth.claim_mapper_group_unknown`.

The authorities for client certificates live in
`admin/client_certificate_authorities.rs`, merged into `shared_routes`,
under `applications:read` and `applications:write`, and need
`ClientCertificateAuthorityService` in
`AdminState.client_certificate_authorities`; an authority is answered with
its certificate in PEM. The client's five subject members
(`tls_client_auth_subject_dn` and the four `tls_client_auth_san_*`) are
read and written by `admin/applications.rs`, through
`CertificateSubject::from_members` and `changed_subject`. Discovery names
`mtls_endpoint_aliases` when `DiscoveryState.mtls_public_url` is set.

Client registration lives in `admin/client_registration.rs`, merged into
`shared_routes`, under `applications:read` and `applications:write`, and
needs `ClientRegistrationService` in `AdminState.client_registration`.
`PUT /client-registration` takes `enabled` and, each at its default when
left out, `application_id`, `ways`, `max_clients` and `policy` (read by
`RegistrationPolicy::from_json`); a token is answered with its hint after
an ellipsis and its status at `ClientRegistrationService::now`, and
`initial_access_token` only in the `201` that made it; `lifetime_hours` is
held far from overflow before the domain refuses it. The issuers of
software statements are at `/client-registration/software-statement-issuers`
(`GET`, `POST` answering `201`) and `/{issuer_id}` (`GET`, `DELETE`
answering `204`); an issuer is answered with its keys as JSON Web Keys or
its `jwks_uri`, and a body with an unknown member is refused.
`registration.rs` answers `oauth.software_statement_invalid` as
`invalid_software_statement` and `oauth.software_statement_unapproved` as
`unapproved_software_statement`.

Service accounts and agents live in `admin/workloads.rs`, merged into
`shared_routes`, and need `WorkloadService` in `AdminState.workloads`. One
set of handlers serves both collections, `/service-accounts` and `/agents`,
each a `Collection` naming its `UserKind` and the paths its operations are
written under in `ADMIN_OPERATIONS` (`workloads:read`, `workloads:write`);
the routes are closures over the collection. `:disable` and `:enable` arrive
at the item's `POST`; any other action is authorized as `:disable` before it
is answered `route.not_found`. A workload's API keys are served there too, under `…/api-keys`, with `AdminState.api_keys` (`ApiKeyService`): the scopes checked by `hodor_authorization::api::check_key_scopes`, an application checked through `AdminState.applications`, the key itself written once in `MadeKeyBody` (no `Debug`), `:rotate` arriving at a key's `POST`.
A client's secret is written only by `create_client` (`client_secret` in
`CreatedClientBody`) and `rotate_secret` (`NewSecretBody`); neither type is
`Debug`, and `ClientBody` names secrets by identifier and expiry only.

`admin_routes` (documented mount point `/tenants/{slug}/api/v1/administration`) adds
`GET /openapi.json` (`openapi`, no authentication). `console_routes`
(documented mount point `/tenants/{slug}/console/api`) adds `GET /me` (`me`),
`POST /step-up` (`step_up`) and `GET /message-previews/{preview}`
(`messages::read_preview`). That read is authorized by `authorize_as` with
the permission of `POST /message-templates/{template}/{language}:preview`,
`messages:write`, yet as a read, without the token against cross-site
requests, since a browser sends a frame's request without it. It answers the
preview's HTML to the person who asked for it, before it expires, as
`text/html; charset=utf-8` with `PREVIEW_CONTENT_SECURITY_POLICY`,
`X-Content-Type-Options: nosniff`, `Cache-Control: no-store`,
`Cross-Origin-Resource-Policy: same-origin` and `X-Frame-Options:
SAMEORIGIN`; any other preview is `404 notification.preview_not_found`.

`Pages::page_routes` answers `GET` with the in-memory `index.html` on every
path of `PAGE_PATHS` plus `PROVIDER_CALLBACK_PAGE` (hosted pages) or of
`CONSOLE_PATHS` (console), to be mounted under `/tenants/{slug}`. The account
pages in `PAGE_PATHS` include `/account/sessions`,
`/account/identities`, `/account/data` and `/account/device`. The hosted pages
also answer `SIGNED_OUT_PAGE` with `signed_out_page` (`signed_out.rs`).
`Pages::asset_routes` serves the `assets` directory with
`.nest_service(PAGE_ASSETS_PATH | CONSOLE_ASSETS_PATH, ServeDir)`, at the
root, outside any tenant.

## Invariants

### Tenant resolution (`tenant.rs`)

- The tenant comes only from the path prefix `/tenants/{slug}`, never from a
  header, query parameter or body (module documentation). `resolve_tenant`
  reads the slug from `OriginalUri`.
- A slug must be 2 to 63 characters of lowercase letters, digits and
  hyphens, starting with a letter or digit (`is_valid_slug`); anything else
  is refused without a lookup.
- Malformed, unknown and absent slugs get the same `404 tenant.not_found`,
  so tenant names cannot be probed. A `Suspended` tenant gets
  `403 tenant.suspended`. For an `Active` tenant, `TenantContext` and
  `TenantSlug` are inserted as request extensions and the tenant identifier
  is recorded on the tracing span.

### Request context and limits (`request.rs`, `server.rs`)

- `request_context` is the outermost layer, so every response, including
  those from inner layers, carries `x-request-id` and the security headers.
  The request identifier is always generated by the server; client-sent
  identifiers are ignored. Only the path is logged, never the query string.
- Security headers added when a response does not set them:
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`,
  `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`,
  `Cache-Control: no-store`,
  `Strict-Transport-Security: max-age=63072000; includeSubDomains`
  (`SECURITY_HEADERS`).
  A response that carries the `MayBeFramed` extension (crate-visible), the
  page of the `check_session_iframe` alone, gets no `X-Frame-Options`.
- The caller's identity is read first, from the one header the operator
  named, only when the connection is from a trusted proxy, and is inserted
  as a `hodor_oauth::api::ForwardedIdentity` extension. A header that does
  not read inserts nothing and is counted by
  `hodor.http.forwarded_identity.unreadable`, by `header`.
- `ClientAddress` is the connection's address, or the address a trusted
  proxy forwarded (`TrustedProxies::resolve_with`, given the identity just
  read). With ingress gateways named, the forwarded header is read only
  when that identity is one of them; otherwise a header that was there is
  counted by `hodor.http.forwarded_address.ignored`, by `reason`.
- `limit_bodies` refuses a body over the limit with
  `413 request.body_too_large`, whether or not it declares its length.
  `POST /tenants/.../interaction/sign-in/providers/.../saml` gets
  `max_saml_response_bytes` (`posts_a_saml_response`); `POST /opa/status`
  and `POST /opa/logs` get `max_policy_agent_report_bytes`, 1 mebibyte
  (`posts_a_policy_agent_report`); `PUT /tenants/{slug}/api/v1/administration/branding/logo`
  and `.../organizations/{organization_id}/logo`, and the same under
  `/tenants/{slug}/console/api`, get `max_logo_bytes` (`sets_a_logo`); every other
  request gets `max_body_bytes`. Requests longer than `request_timeout` get 408
  (`TimeoutLayer`).
- Unknown routes get `404 route.not_found` (`route_not_found`).
- With `public_router_limited`, `limit_requests` (`request_limits.rs`)
  runs inside `resolve_tenant` and before any handler. `endpoint_of` finds
  the limited endpoint by method and path inside the tenant; the client is
  the user of `Authorization: Basic`, else `client_id` of the query or of a
  form body (read whole and passed on), else the unverified `sub` of a
  `client_assertion`, else the registration path's client; the address is
  `counted_address` (`hodor_tenant::api`, shared with the authentication
  context's counting of texts), an IPv6 one by its network of 64 bits; both keyed by
  SHA-256. Past a bound: `429` with `Retry-After`, as
  `temporarily_unavailable` with `no-store` at the endpoints of OAuth and
  registration, as `request.too_many_requests` elsewhere; every counted
  answer carries `RateLimit` and `RateLimit-Policy`. Refusals are counted
  by `hodor.http.request_limit.refused` (`endpoint`, `bound`); a request
  that could not be counted goes on and is counted by
  `hodor.http.request_limit.unavailable` (`endpoint`).

### Error documents (`problem.rs`)

- `DomainError` kinds map to statuses: `NotFound` 404, `Conflict` 409,
  `Invalid` 422, `Forbidden` 403, `Unauthenticated` 401, `RateLimited` 429,
  `Unavailable` 503, anything else 500.
- For 500, the caller gets the generic detail "the request could not be
  completed"; server errors are logged with code, message and detail.
- `type` is `urn:hodor:error:{code}`; the body carries the current
  request identifier; `retry_after_seconds` is sent as `Retry-After`.

### Interaction interface (`interaction.rs`)

- Handlers translate between HTTP and the authentication context and
  "decide nothing about a sign-in themselves" (module documentation).
- Cookies: `__Secure-hodor_signin` holds `{transaction_id}.{secret}`, with
  `Path=/tenants/{slug}/interaction; Max-Age=600; HttpOnly; Secure; SameSite=Strict`,
  and is cleared when a sign-in fails, completes or is cancelled.
  `__Secure-hodor_session` holds the session token, with
  `Path=/tenants/{slug}; HttpOnly; Secure; SameSite=Lax` and a `Max-Age` equal to
  the time left until the session's absolute expiry; it is set when a
  sign-in completes and cleared on sign-out or when the current session is
  ended.
  `__Secure-hodor_signed_out` holds the handle of a sign-out's frames, with
  `Path=/tenants/{slug}; Max-Age=120; HttpOnly; Secure; SameSite=Lax`
  (`FRAMES_LIFETIME`); it is set, or cleared when there is no frame, on
  sign-out, when the current session is ended through
  `/sessions/{session_id}`, when one application is signed out of the
  current session, and when the end-session endpoint ends the session at
  once.
- Cross-site request forgery: the token is the hexadecimal SHA-256 of
  `csrf:` followed by the sign-in secret or the session token
  (`csrf_token`). It must be sent in the `x-csrf-token` header on step
  submissions, provider choice, cancellation, sign-out, ending sessions,
  signing an application out, and linking and unlinking an identity, and
  is compared in constant time (`same`). A wrong or missing token gets
  `403 request.csrf_token_invalid`.
- `/profile` answers only a signed-in person (`401 session.not_authenticated`
  otherwise); its `PUT` needs the CSRF token and reads the body only once
  the person is known, `422 request.invalid_body` for one that cannot be
  read. The rules of the claims are the identity context's
  (`identity.claim_invalid`), and the person cannot vouch for a telephone
  number.
- `/attributes` answers only a signed-in person, as `/profile` does. The
  rules are the identity context's: an attribute the person may not edit is
  refused with `identity.attribute_not_editable` whatever the page sends,
  and each refusal's detail begins with the attribute's name, never its
  value.
- `refuse_other_origins` refuses any request other than GET, HEAD or OPTIONS
  whose `Origin` host differs from `Host`, with `403 request.cross_origin`.
  It is layered over every interaction route except the two SAML routes,
  which are added after the layer; the code comment says another site must
  be able to post to the assertion consumer. The console router applies the
  same layer (`admin.rs:console_routes`).
- A missing, malformed or wrong sign-in cookie gets the same answer as an
  unknown sign-in (`no_sign_in`). Any session failure gets one
  `401 session.not_authenticated` (`not_authenticated`).
- `choose_provider` starts a provider sign-in only for a sign-in that is
  still pending or rejected; otherwise `409 authentication.transaction_not_active`.
- `receive_saml_response` keeps the response unread through
  `ExternalSignIn::keep_saml_response` only when the relay state is a plain
  token of 1 to 80 letters, digits, `-` or `_` (`is_plain_token`) and the
  alias parses, then always answers `303` to
  `/tenants/{slug}/account/providers/{alias}/callback?binding=saml`, adding
  `state` and `receipt` when a response was kept.
- Registration and recovery requests answer `202 {"status":"accepted"}`
  whether or not the address has an account (`accepted`).
- Completing a registration or a recovery signs the person in
  (`signed_in_at_the_end`). A refusal of the token or the password is the
  problem of the account context, as before. Once the password is set,
  `AuthenticationService::start_proven` starts a sign-in with `password`
  already proven, with the client's address and user agent (`client_of`).
  It answers `200` as every sign-in answers (`respond`): completed, with
  the session cookie, or pending at the next step the flow asks, with the
  sign-in cookie. A person who may not sign in gets `200`
  `{"status":"failed"}`; the password is set all the same. A failure to
  start the sign-in is logged as a warning and answered as its problem.
- `/sessions` lists, with each session, the applications signed in with
  it. `DELETE /sessions/{session_id}/applications/{client_id}` needs the
  CSRF token. A session that is not one of the person's active sessions,
  or an identifier that does not read, is `404 session.not_found`. A
  client identifier that does not read, a client not signed in with that
  session, or no `consents`, is `404 oauth.application_not_signed_in`.
  When the session is the browser's own, the answer carries the cookie of
  that application's one frame (`keep_application_frame`).
- Linked identities (`interaction/links.rs`) follow the federation
  context's rules. `GET /links` needs a session. Beginning a link and
  unlinking need a recent sign-in (`factors::recently_signed_in`: the CSRF
  token, then `403 authentication.recent_sign_in_required`), checked before
  anything else is read. Finishing a link needs the session and its CSRF
  token. A link is named by its identifier, never by its subject.
- `begin_link` answers `404 federation.provider_not_found` without
  `external`, or for an alias the tenant has no enabled provider for that a
  person leaves for. The provider sends the browser back to the one
  callback page, `PROVIDER_CALLBACK_PAGE`; the state starts with `link-`,
  so the page posts to `/links/{alias}/callback` instead of the sign-in's.
- `finish_link` answers `422 federation.link_refused` for every refusal
  alike, and `409 federation.identity_already_linked` when the identity
  belongs to anyone, this person included. The reason is recorded in the
  event `federation.link_refused`.
  It reads its body only after the session: a request without a session
  answers `401 session.not_authenticated` whatever its body.
- `unlink` answers `404 federation.link_not_found` without `external`, for
  an identifier that does not read, and for a link that is not the
  person's. It counts a password (`AccountService::has_password`) or a
  passkey (a key with `discoverable` true) as another way in;
  without one, removing the last link is `409 federation.last_way_in`.
- An HOTP token (`interaction/factors.rs`): beginning, resynchronizing and
  removing need a recent sign-in (`factors::recently_signed_in`); confirming
  needs the session and its CSRF token (`signed_in_to_change`). The bodies
  holding codes have no `Debug`. `GET /factors` answers `hotp` and
  `phone_number` as the administration does, and `phone_numbers`, whether
  the tenant has phone numbers on and the installation sends texts, for the
  person only.
- One's phone number (`interaction/phone_number.rs`): each request needs a
  recent sign-in, checked before anything else is read; the rules are the
  authentication context's. Asking answers `202` whether the number is free
  or another person's. The bodies holding a number or a code have no
  `Debug`.
- The `text_message_code` alternative answers `202` whoever the number
  belongs to; the code is texted only to a person who may sign in. The
  bodies of both text message routes have no `Debug`.
- The person's data (`interaction/data.rs`, Decision 0122): downloading
  the export and asking for the deletion need a recent sign-in
  (`factors::recently_signed_in`), checked before the body is read; reading
  the grace period needs a session. A body that does not read is
  `422 request.invalid_body`; a confirmation other than `delete` is
  `identity.deletion_not_confirmed`.
- `PersonalData::export` (`personal_data.rs`) writes one JSON document of
  the format `hodor.personal_data.v1` (`PERSONAL_DATA_FORMAT`): the tenant,
  the moment, the person, their groups, organizations and units, factors
  without secrets, the sessions kept (`SessionService::kept_for_user`) with
  their applications, consents and their history, linked identities, and
  the audit records about the person (`AuditService::records_about`),
  each written by `about_person` with the users among their identifiers
  asked of `IdentityService::users_among`, so the export names no other
  person. It records `identity.personal_data_exported` once the document
  is made, so that record is in the next export, never in its own.
  `attachment` answers it as `application/json` with
  `Cache-Control: no-store` and `Content-Disposition: attachment`.

### Front-channel logout (`signed_out.rs`)

- The frames are made only when a session ends in its own browser:
  `sign_out` and `end_session` of the current session (`keep_frames`), and
  the end-session endpoint ending the session at once (`sign_out_frames`),
  each after the session has ended. The issuer given is
  `{public_url}/tenants/{slug}`. A failure to make them is logged with its code
  and counts as no frame: the session has ended all the same.
- `keep_application_frame` makes the one frame of one application signed
  out of the browser's own session, through
  `FrontChannelLogoutService::sign_out_application`, with the same issuer.
  It sets the cookie of the frames, which forgets an older one when there
  is no frame. Without `FrontChannel` it sets no cookie. A failure is
  logged and counts as no frame: the application is signed out all the
  same.
- `kept_frames` reads the frames by the handle the cookie holds, in the
  tenant of the address; none without `FrontChannel`, without the cookie,
  or when they cannot be read (logged).
- `signed_out_policy`: `PAGES_CONTENT_SECURITY_POLICY`, with
  `; frame-src` and the sites of the frames (`frame_sources`) only when
  there are any; a policy that is not a valid header value falls back to
  the pages' own.

### Administration and console interfaces (`admin.rs`)

- Every shared handler calls `authorize` before reading the body or the
  query, so a refused request learns nothing about what it asked for. An
  operation missing from `ADMIN_OPERATIONS` is refused with
  `403 admin.forbidden`; otherwise `AuthorizationService::check` must allow
  the operation's `Permission`.
- Administration callers present `Authorization: Bearer <token>`, checked by
  `AccessTokenService::authenticate`; the user must exist and pass
  `may_sign_in()`. Every failure gets one `401 admin.not_authenticated` with
  `WWW-Authenticate: Bearer`.
- Console callers are recognized by the `__Secure-hodor_session` cookie
  through `SessionService::find_by_token`, and must send the session's
  `x-csrf-token` on every method other than GET. Failures get
  `401 console.not_authenticated` or `403 request.csrf_token_invalid`.
  Then `AdministratorSessionService::admit` finds, extends or starts the
  person's administrator session against the tenant's
  `administrator_sessions` policy: one that cannot start is
  `401 console.reauthentication_required` (with `assurance` under the rule
  of a security key or a passkey), and a person the rule requires a key of
  who has none is `403 console.enrollment_required`. After the permission,
  an operation of `ADMIN_RECENT_AUTHENTICATION` needs a sign-in of the last
  five minutes; `GET /users/{user_id}/export` is one of them.
- Page requests take `limit` from 1 to `PageRequest::MAX_LIMIT`, else
  `422 request.query_invalid`. Bodies that do not deserialize get
  `422 request.body_invalid`; the provider bodies reject unknown fields.
- `DELETE /tenants/{slug}` and `GET /tenants/{slug}/purge-report`
  (`admin/tenants.rs`) check the caller first like every route, then answer
  `404 route.not_found` outside the system tenant
  (`TenantPurgeService::is_system`); `grace_days` that is not a number gets
  `422 request.query_invalid`.
- A request with the `Hodor-Support-Grant` header and no console session
  is a read through a support grant (`support_grants.rs:through_grant`,
  called by `conventions::guard` before any handler): the bearer must be an
  access token good in the system tenant (an API key, or a token of another
  tenant, is `401 admin.not_authenticated`); its person must hold
  `support-grants:write` there (`403 admin.forbidden`); the grant must be
  in force in this tenant and asked by that person
  (`403 admin.support_grant_not_in_force`); the operation must be a `GET`,
  not in `ADMIN_RECENT_AUTHENTICATION`, with a permission in the grant's
  scope that `is_grantable_to_support` (`403 admin.forbidden`). Then
  `SupportGrantService::admit` records `tenant.support_grant_used` with the
  operation and the real path before the handler runs; a record that cannot
  be written is `500 admin.support_read_not_recorded`. The handler answers
  as for the tenant's own administrator. The console ignores the header.
- Provider routes answer `503 federation.not_configured` when
  `AdminState.federation` is `None`. Provider responses never include the
  client secret.

### Health (`health.rs`)

- Each readiness check has 2 seconds (`CHECK_TIMEOUT`); a check that does
  not answer counts as failed. Only hard dependencies belong in
  `ReadinessCheck` (documentation names the database).
- `/livez` always answers `200 {"status":"ok"}`. `/readyz` fails with
  `503 {"status":"unavailable","failed":[...]}` while draining or when a
  check fails. `/startupz` reports the checks without the draining flag.

### Static applications (`pages.rs`)

- One `index.html`, read once at startup, answers every page of every
  tenant with its policy, `PAGES_CONTENT_SECURITY_POLICY` for the hosted
  pages and `CONSOLE_CONTENT_SECURITY_POLICY` for the console, and
  `Cache-Control: no-cache`,
  except the signed-out page, sent with `signed_out_policy` and
  `Cache-Control: no-store`.
- Assets get `Cache-Control: public, max-age=31536000, immutable`;
  directories are never listed, and anything that is not a file gets
  `404 route.not_found` (`asset_answer`).

## Side Effects

- Network: `serve` accepts connections on the given `TcpListener`.
- Logging: a `tracing` span per request (`http.request`); error logs for
  server errors (`problem.rs`) and warnings for failed readiness checks
  (`health.rs`).
- Disk: `Pages::load` and `Pages::load_console` read `index.html`;
  `asset_routes` serves files from the `assets` directory.
- Cookies: the sign-in and session cookies set and cleared by
  `interaction.rs`, and the cookie of a sign-out's frames set and cleared
  by `interaction.rs` and `logout.rs` (`signed_out.rs`). The console only
  reads the session cookie.
- State changes happen only through the domain services the handlers call:
  sign-in steps, sessions revoked (`sign_out`, `ended_by_user`,
  `revoked_by_administrator`), the frames of a sign-out kept, an
  application signed out of a session, a person's links to identities of
  other providers made and removed, registration and recovery (each
  followed by a sign-in), a person's own
  profile and custom attributes, a deletion a person asks for, the record
  of an export of a person's data, user creation, suspension, standard claims and custom attributes, the tenant's
  schema of custom attributes, and identity provider creation, change, secret change and
  status change. Each authenticated or anonymous `Caller` carries a freshly
  generated `CorrelationId`.

## Verification

- Run: `cargo test -p hodor-protocol-http` (one test file needs Docker; see
  [the crate contract](../EGM.md)).
