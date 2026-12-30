# The console interface

The console interface is what the [admin console](../architecture/admin-console.md) calls. It is the backend-for-frontend of [Decision 0011](../decisions/0011-frontends-bff.md), in the form [Decision 0020](../decisions/0020-console-on-the-hodor-session.md) gives it until Hodor issues tokens. It is for that one application: programs use the [administration interface](admin-api.md).

All paths are relative to the tenant: `https://{host}/tenants/{slug}/console/api`. Requests and responses are JSON and follow the [conventions for the JSON APIs](api-spec.md#conventions-for-the-json-apis). Errors are problem documents. Its operations follow [the conventions of the administration interface](admin-conventions.md) as well: `ETag`, `If-Match`, `If-None-Match` and `Idempotency-Key`, with the same answers.

## Who may call it

A request is answered only if all of these hold, checked in this order, before anything else is done with it:

1. **It comes from this origin**, if it changes something. A request that names another origin is refused.
2. **It carries a session of this tenant** in the session cookie the [hosted pages](../architecture/hosted-pages.md) set at sign-in: known here, not expired, not ended.
3. **Its user may sign in.**
4. **It carries the session's CSRF token** in `X-CSRF-Token`, if it changes something. The token is the one `GET /interaction/session` and `GET /me` give.
5. **The session has an [administrator session](../architecture/admin-console.md#administrator-sessions) in force**, or may start one: one is started when the person proved who they are at most five minutes before and the session reaches what the tenant requires of administrators. It is in force until the tenant's idle limit passes without a request of this interface, 15 minutes unless the tenant's [administrator session policy](admin-api.md#administrators-sessions) sets less, and at most 12 hours after it started. `GET /me` and `POST /step-up` need only steps 1 to 4.
6. **The user holds a role with the permission the route needs**, in this tenant.
7. **The person proved who they are at most five minutes before**, if the route is one of [the operations that need a recent sign-in](#operations-that-need-a-recent-sign-in).

| Failing | Status | Code | Body |
|---|---|---|---|
| 1 | `403` | `request.cross_origin` | |
| 2 or 3 | `401` | `console.not_authenticated`, the same in every case | |
| 4 | `403` | `request.csrf_token_invalid` | |
| 5, the person may prove who they are again | `401` | `console.reauthentication_required` | `assurance`, `phishing_resistant`, when the tenant requires it of administrators |
| 5, the tenant requires a security key or a passkey of administrators and the person has none | `403` | `console.enrollment_required` | |
| 6 | `403` | `admin.forbidden` | |
| 7 | `401` | `console.step_up_required` | `"max_age": 300`, the age in seconds a sign-in may have |

A request that is refused learns nothing about what it asked for, as on the administration interface. The console answers `console.reauthentication_required` and `console.step_up_required` alike: it [starts a step-up](#starting-a-step-up), and sends the request again once it completes.

## Routes

### Who is asking

`GET /me` needs a session and no permission, and never an administrator session in force: it says whether there is one. When the person proved who they are at most five minutes before, it starts one, as any request does. It answers with the person, what they may do, the state of the administrator session, and the CSRF token of their session:

```json
{
  "user": { "id": "0193f1c2-…", "display_name": "Ana Silva", "identifiers": [ … ] },
  "roles": ["tenant_administrator"],
  "permissions": ["users:read", "users:write", "sessions:read", "sessions:revoke", "audit:read", "…"],
  "signed_in_at": "2026-11-21T14:03:11Z",
  "console_session": {
    "state": "active",
    "started_at": "2026-11-21T14:03:20Z",
    "until": "2026-11-22T02:03:20Z",
    "idle_timeout_seconds": 900
  },
  "csrf_token": "9a41…"
}
```

`user` is [a user](admin-api.md#a-user). `signed_in_at` is when the person last proved who they are, by signing in or by a step-up. `console_session` is the administrator session:

| `state` | Meaning | Other fields |
|---|---|---|
| `active` | In force | `started_at`; `until`, when it ends whatever happens: 12 hours after it started, or the end of the person's session if that comes first; `idle_timeout_seconds`, how long it lasts without a request of this interface |
| `reauthentication_required` | None in force, and none can start until the person proves who they are again: [start a step-up](#starting-a-step-up) | `assurance`, `phishing_resistant`, when the tenant requires it of administrators |
| `enrollment_required` | The tenant requires a security key or a passkey of administrators, and the person has none. They add one on the account's security page, then prove who they are with it | — |

A person with no role gets an empty `roles` and `permissions`; the console tells them they have no access here.

### Starting a step-up

`POST /step-up` needs a session, the origin and the CSRF token, and no permission or administrator session. It starts a [step-up](../architecture/contexts/authentication.md#step-up) of the session the browser holds, carrying none of its methods, so that the person proves every step of the tenant's flow again, and demanding the assurance the session already has, or a phishing-resistant sign-in when the tenant requires it of administrators: a person who signed in with a second factor gives it again. The browser chooses neither. It takes no body. It answers as the start of a sign-in does:

```json
{ "status": "pending", "step": "password", "csrf_token": "5b1e…" }
```

and sets the sign-in cookie of the step-up, whose `Path` is `/tenants/{slug}/interaction`. `csrf_token` is the token of the step-up, to send with its steps. The console then submits each step to the [sign-in routes](interaction-api.md#signing-in) of the interaction interface, as the sign-in page does, until the answer is `completed`. The completed step-up raises the person's session: its cookie carries a new token, so the console asks `GET /me` again for the new CSRF token, and its sign-in is now.

| Situation | Status | Code or answer |
|---|---|---|
| The person cannot reach it by the steps of the tenant's flow: they sign in only through an identity provider or with a passkey alone, or the tenant requires a security key or a passkey they do not have | `409` | `console.step_up_unreachable` |

### Operations that need a recent sign-in

These operations are refused with `console.step_up_required` unless the person proved who they are at most five minutes before ([Decision 0115](../decisions/0115-administrators-sessions.md)). They are those of the actions of level 2 and above of [the dangerous action ladder](../architecture/admin-console.md#the-dangerous-action-ladder), and those the design ranks at level 3 and above that the console does not offer yet. The table is `ADMIN_RECENT_AUTHENTICATION` in `crates/protocol-http/src/admin.rs`; the administration interface does not ask for a recent sign-in, since its access tokens and API keys carry none.

| Operations | What they do |
|---|---|
| `POST /users/{user_id}:suspend`, `DELETE /users/{user_id}`, `PUT /users/{user_id}/password`, `POST /users/{user_id}:change-email` | Lock a person out, remove them, or change how they sign in |
| `DELETE /users/{user_id}/factors/authenticator-application`, `DELETE /users/{user_id}/factors/keys/{key_id}`, `DELETE /users/{user_id}/factors/recovery-codes` | Remove a person's factor |
| `DELETE /custom-attributes/{name}` | Remove an attribute and every value of it |
| `PUT /users/{user_id}/break-glass`, `DELETE /users/{user_id}/break-glass` | Mark a [break-glass account](../architecture/admin-console.md#break-glass-accounts), mark it again after a use, or take the mark away, which silences its next use |
| `POST /support-grants/{grant_id}:approve` | Let a platform administrator read the tenant through a [support grant](../architecture/admin-console.md#support-grants) |
| `POST /posture/acceptances` | Accept a finding of the [security posture](admin-api.md#accepting-a-finding) as a known risk, which takes it out of the score |
| `POST /identity-providers/{provider_id}:disable` | Stop sign-ins through a provider |
| `POST /applications/{application_id}:disable`, `POST /clients/{client_id}:disable`, `POST /clients/{client_id}/secrets`, `DELETE /clients/{client_id}/secrets/{secret_id}`, `DELETE /client-certificate-authorities/{authority_id}` | Cut an application or a client off |
| `POST /role-assignments`, `POST /role-assignments:revoke`, `DELETE /resource-servers/{resource_server_id}/binding`, `DELETE /resource-servers/{resource_server_id}/roles/{role}`, `DELETE /resource-servers/{resource_server_id}/permissions/{permission}` | Give or take a role, remove a role or a permission people hold, or deny every decision about a resource server |
| `PUT /client-registration`, `PUT /pushed-authorization-requests`, `PUT /dpop`, `PUT /backchannel-authentication` | Let clients register themselves, or weaken what the tenant asks of its clients' requests |
| `POST /assertion-issuers`, `PUT /assertion-issuers/{issuer_id}` | Let an issuer outside Hodor speak for the tenant's people and workloads, with [the JWT bearer grant](../architecture/contexts/oauth.md#the-jwt-bearer-grant) |
| `PUT /decision-log` | Change what the record of decisions keeps |
| `DELETE /groups/{group_id}`, `DELETE /organizations/{organization_id}`, `DELETE /organizations/{organization_id}/units/{unit_id}` | Delete a group, an organization or a unit |
| `POST /service-accounts/{service_account_id}:disable`, `DELETE /service-accounts/{service_account_id}`, `DELETE /service-accounts/{service_account_id}/api-keys/{api_key_id}`, and the same three of `/agents/{agent_id}` | Stop a workload or one of its keys |
| `POST /webhook-endpoints/{endpoint_id}:rotate-secret`, `DELETE /webhook-endpoints/{endpoint_id}` | Change or remove what signs a tenant's events |
| `PUT /alerts`, `POST /audit-streams`, `DELETE /audit-streams/{audit_stream_id}`, `POST /audit-streams/{audit_stream_id}:rotate-secret` | Silence an [alert](admin-api.md#alerts), copy the audit log out of Hodor, stop a copy, or change what signs it |
| `DELETE /trust-domains/{trust_domain_id}`, `POST /keys/{key_set}:rotate`, `POST /keys/{key_set}/versions/{version_id}:revoke`, `POST /certificate-authority:install`, `DELETE /certificate-authority`, `POST /certificate-authority/intermediates/{intermediate_id}:withdraw` | Change what the tenant's tokens and workloads are trusted by |
| `PUT /password-policy`, `PUT /session-policy`, `PUT /session-limit`, `PUT /second-factor-policy`, `PUT /registration-policy`, `PUT /breached-passwords`, `PUT /assurance-levels`, `PUT /administrator-sessions`, `PUT /retention` | Weaken or change the tenant's security policies, or what its audit log keeps |
| `GET /audit-records/export` | Export the audit log |
| `GET /users/{user_id}/export` | Export everything Hodor keeps about a person ([a person's data](../architecture/contexts/identity.md#a-persons-data)) |
| `DELETE /domains/{domain_id}` | Release a [domain](admin-api.md#domains), which stops routing and a host on it at once |
| `PUT /host`, `DELETE /host` | Make, replace or remove the tenant's [host](admin-api.md#the-host), which changes the issuer of every application that uses it |
| `DELETE /routing-rules/{rule_id}` | Remove a [routing rule](admin-api.md#routing-rules), which may let the people it kept to their organization's provider sign in with a password |
| `POST /flow/versions/{number}:publish`, `POST /flow:rollback` | Change how every person of the tenant signs in, by publishing a version of [the sign-in flow](admin-api.md#the-sign-in-flow) or rolling back (Issue-191) |
| `DELETE /tenants/{slug}` | Delete a tenant, from the system tenant |

### Everything else

Every route of the [administration interface](admin-api.md#routes) exists here at the same path, with the same permission, body and answer:

| Method and path | Permission |
|---|---|
| `POST /users` | `users:write` |
| `GET /users` | `users:read` |
| `GET /users/{user_id}` | `users:read` |
| `POST /users/{user_id}:suspend` | `users:write` |
| `GET /users/{user_id}/devices` | `sessions:read` |
| `GET /users/{user_id}/sign-ins` | `sessions:read` |
| `GET /users/{user_id}/sessions` | `sessions:read` |
| `GET /users/{user_id}/export` | `users:export` |
| `DELETE /users/{user_id}/devices/{device_id}` | `sessions:revoke` |
| `DELETE /sessions/{session_id}` | `sessions:revoke` |
| `GET /audit-records` | `audit:read` |
| `GET /posture` | `audit:read` |
| `GET /posture/findings` | `audit:read` |
| `GET /posture/signals` | `audit:read` |
| `GET /posture/changes` | `audit:read` |
| `GET /posture/acceptances` | `audit:read` |
| `POST /posture/acceptances` | `posture:write` |
| `DELETE /posture/acceptances/{acceptance_id}` | `posture:write` |
| `GET /identity-providers` | `identity-providers:read` |
| `POST /identity-providers` | `identity-providers:write` |
| `GET /identity-providers/{provider_id}` | `identity-providers:read` |
| `PATCH /identity-providers/{provider_id}` | `identity-providers:write` |
| `PUT /identity-providers/{provider_id}/client-secret` | `identity-providers:write` |
| `POST /identity-providers/{provider_id}:disable` | `identity-providers:write` |
| `POST /identity-providers/{provider_id}:enable` | `identity-providers:write` |
| `GET /applications` | `applications:read` |
| `POST /applications` | `applications:write` |
| `GET /applications/{application_id}` | `applications:read` |
| `PATCH /applications/{application_id}` | `applications:write` |
| `POST /applications/{application_id}:disable` | `applications:write` |
| `POST /applications/{application_id}:enable` | `applications:write` |
| `GET /applications/{application_id}/clients` | `applications:read` |
| `POST /applications/{application_id}/clients` | `applications:write` |
| `GET /clients/{client_id}` | `applications:read` |
| `PATCH /clients/{client_id}` | `applications:write` |
| `POST /clients/{client_id}:disable` | `applications:write` |
| `POST /clients/{client_id}:enable` | `applications:write` |
| `POST /clients/{client_id}/secrets` | `applications:write` |
| `DELETE /clients/{client_id}/secrets/{secret_id}` | `applications:write` |
| `POST /clients/{client_id}/keys` | `applications:write` |
| `DELETE /clients/{client_id}/keys/{key_id}` | `applications:write` |
| `GET /clients/{client_id}/claim-mappers` | `applications:read` |
| `POST /clients/{client_id}/claim-mappers` | `applications:write` |
| `GET /clients/{client_id}/claim-mappers/{claim_mapper_id}` | `applications:read` |
| `PUT /clients/{client_id}/claim-mappers/{claim_mapper_id}` | `applications:write` |
| `DELETE /clients/{client_id}/claim-mappers/{claim_mapper_id}` | `applications:write` |
| `GET /resource-servers` | `applications:read` |
| `POST /resource-servers` | `applications:write` |
| `GET /resource-servers/{resource_server_id}` | `applications:read` |
| `PATCH /resource-servers/{resource_server_id}` | `applications:write` |
| `GET /resource-servers/{resource_server_id}/authorization-details-types` | `applications:read` |
| `POST /resource-servers/{resource_server_id}/authorization-details-types` | `applications:write` |
| `GET /resource-servers/{resource_server_id}/authorization-details-types/{type_id}` | `applications:read` |
| `PUT /resource-servers/{resource_server_id}/authorization-details-types/{type_id}` | `applications:write` |
| `DELETE /resource-servers/{resource_server_id}/authorization-details-types/{type_id}` | `applications:write` |
| `POST /resource-servers/{resource_server_id}/authorization-details-types/{type_id}:check` | `applications:read` |
| `GET /groups` | `groups:read` |
| `POST /groups` | `groups:write` |
| `GET /groups/{group_id}` | `groups:read` |
| `PATCH /groups/{group_id}` | `groups:write` |
| `DELETE /groups/{group_id}` | `groups:write` |
| `GET /groups/{group_id}/members` | `groups:read` |
| `POST /groups/{group_id}/members` | `groups:write` |
| `POST /groups/{group_id}/members:remove` | `groups:write` |
| `GET /users/{user_id}/groups` | `groups:read` |
| `GET /organizations` | `organizations:read` |
| `POST /organizations` | `organizations:write` |
| `GET /organizations/{organization_id}` | `organizations:read` |
| `PATCH /organizations/{organization_id}` | `organizations:write` |
| `DELETE /organizations/{organization_id}` | `organizations:write` |
| `PUT /organizations/{organization_id}/logo` | `organizations:write` |
| `DELETE /organizations/{organization_id}/logo` | `organizations:write` |
| `GET /organizations/{organization_id}/units` | `organizations:read` |
| `POST /organizations/{organization_id}/units` | `organizations:write` |
| `PUT /organizations/{organization_id}/units/{unit_id}` | `organizations:write` |
| `DELETE /organizations/{organization_id}/units/{unit_id}` | `organizations:write` |
| `GET /organizations/{organization_id}/members` | `organizations:read` |
| `PUT /organizations/{organization_id}/members/{user_id}` | `organizations:write` |
| `DELETE /organizations/{organization_id}/members/{user_id}` | `organizations:write` |
| `GET /organizations/{organization_id}/invitations` | `organizations:read` |
| `POST /organizations/{organization_id}/invitations` | `organizations:write` |
| `DELETE /organizations/{organization_id}/invitations/{invitation_id}` | `organizations:write` |
| `GET /users/{user_id}/organizations` | `organizations:read` |
| `GET /service-accounts` | `workloads:read` |
| `POST /service-accounts` | `workloads:write` |
| `GET /service-accounts/{service_account_id}` | `workloads:read` |
| `PATCH /service-accounts/{service_account_id}` | `workloads:write` |
| `POST /service-accounts/{service_account_id}:disable` | `workloads:write` |
| `POST /service-accounts/{service_account_id}:enable` | `workloads:write` |
| `DELETE /service-accounts/{service_account_id}` | `workloads:write` |
| `GET /agents` | `workloads:read` |
| `POST /agents` | `workloads:write` |
| `GET /agents/{agent_id}` | `workloads:read` |
| `PATCH /agents/{agent_id}` | `workloads:write` |
| `POST /agents/{agent_id}:disable` | `workloads:write` |
| `POST /agents/{agent_id}:enable` | `workloads:write` |
| `DELETE /agents/{agent_id}` | `workloads:write` |
| `GET /scim-deprovisioning` | `users:read` |
| `PUT /scim-deprovisioning` | `users:write` |
| `GET /email-sign-in` | `users:read` |
| `PUT /email-sign-in` | `users:write` |
| `GET /pushed-authorization-requests` | `applications:read` |
| `PUT /pushed-authorization-requests` | `applications:write` |
| `GET /backchannel-authentication` | `applications:read` |
| `PUT /backchannel-authentication` | `applications:write` |
| `GET /users/{user_id}/backchannel-authentication-requests` | `backchannel-authentication:answer` |
| `POST /backchannel-authentication-requests/{request_id}:approve` | `backchannel-authentication:answer` |
| `POST /backchannel-authentication-requests/{request_id}:deny` | `backchannel-authentication:answer` |
| `GET /webhook-event-types` | `webhooks:read` |
| `GET /webhook-endpoints` | `webhooks:read` |
| `POST /webhook-endpoints` | `webhooks:write` |
| `GET /webhook-endpoints/{endpoint_id}` | `webhooks:read` |
| `DELETE /webhook-endpoints/{endpoint_id}` | `webhooks:write` |
| `PUT /webhook-endpoints/{endpoint_id}/subscriptions` | `webhooks:write` |
| `POST /webhook-endpoints/{endpoint_id}:rotate-secret` | `webhooks:write` |
| `GET /webhook-deliveries` | `webhooks:read` |
| `POST /webhook-deliveries/{delivery_id}:redeliver` | `webhooks:write` |
| `GET /service-accounts/{service_account_id}/api-keys` | `workloads:read` |
| `DELETE /tenants/{slug}` | `tenants:write` |
| `GET /tenants/{slug}/purge-report` | `tenants:read` |
| `POST /service-accounts/{service_account_id}/api-keys` | `workloads:write` |
| `POST /service-accounts/{service_account_id}/api-keys/{api_key_id}:rotate` | `workloads:write` |
| `DELETE /service-accounts/{service_account_id}/api-keys/{api_key_id}` | `workloads:write` |
| `GET /agents/{agent_id}/api-keys` | `workloads:read` |
| `POST /agents/{agent_id}/api-keys` | `workloads:write` |
| `POST /agents/{agent_id}/api-keys/{api_key_id}:rotate` | `workloads:write` |
| `DELETE /agents/{agent_id}/api-keys/{api_key_id}` | `workloads:write` |
| `GET /trust-domains` | `keys:read` |
| `POST /trust-domains` | `keys:write` |
| `GET /trust-domains/{trust_domain_id}` | `keys:read` |
| `PUT /trust-domains/{trust_domain_id}` | `keys:write` |
| `DELETE /trust-domains/{trust_domain_id}` | `keys:write` |
| `GET /assurance-levels` | `assurance-levels:read` |
| `PUT /assurance-levels` | `assurance-levels:write` |
| `GET /administrator-sessions` | `users:read` |
| `PUT /administrator-sessions` | `users:write` |
| `GET /users/{user_id}/break-glass` | `users:read` |
| `PUT /users/{user_id}/break-glass` | `users:write` |
| `DELETE /users/{user_id}/break-glass` | `users:write` |
| `GET /break-glass-accounts` | `users:read` |
| `GET /domains` | `domains:read` |
| `POST /domains` | `domains:write` |
| `GET /domains/{domain_id}` | `domains:read` |
| `POST /domains/{domain_id}:verify` | `domains:write` |
| `DELETE /domains/{domain_id}` | `domains:write` |
| `GET /host` | `domains:read` |
| `PUT /host` | `domains:write` |
| `DELETE /host` | `domains:write` |
| `GET /branding` | `branding:read` |
| `PUT /branding` | `branding:write` |
| `PUT /branding/logo` | `branding:write` |
| `DELETE /branding/logo` | `branding:write` |
| `GET /flow` | `flows:read` |
| `GET /flow/built-in` | `flows:read` |
| `GET /flow/authenticators` | `flows:read` |
| `GET /flow/publications` | `flows:read` |
| `GET /flow/versions` | `flows:read` |
| `POST /flow/versions` | `flows:write` |
| `GET /flow/versions/{number}` | `flows:read` |
| `GET /flow/versions/{number}/report` | `flows:read` |
| `PUT /flow/versions/{number}` | `flows:write` |
| `DELETE /flow/versions/{number}` | `flows:write` |
| `POST /flow/versions/{number}/simulations` | `flows:write` |
| `POST /flow/versions/{number}:publish` | `flows:write` |
| `POST /flow:rollback` | `flows:write` |
| `PUT /flow/report-only` | `flows:write` |
| `DELETE /flow/report-only` | `flows:write` |
| `GET /flow/report-only/results` | `flows:read` |
| `GET /message-templates` | `messages:read` |
| `GET /message-templates/{template}/{language}` | `messages:read` |
| `PUT /message-templates/{template}/{language}` | `messages:write` |
| `DELETE /message-templates/{template}/{language}` | `messages:write` |
| `POST /message-templates/{template}/{language}:preview` | `messages:write`. Also answers `html_address`, the preview below |
| `GET /message-previews/{preview_id}` | `messages:write`, and only the person who asked for the preview. Answers its HTML as `text/html`, for five minutes, with a policy of its own ([the preview](../architecture/contexts/notification.md#the-preview)) |
| `GET /message-sender` | `messages:read` |
| `PUT /message-sender` | `messages:write` |
| `DELETE /message-sender` | `messages:write` |
| `GET /routing-rules` | `identity-providers:read` |
| `POST /routing-rules` | `identity-providers:write` |
| `GET /routing-rules/{rule_id}` | `identity-providers:read` |
| `PUT /routing-rules/{rule_id}` | `identity-providers:write` |
| `DELETE /routing-rules/{rule_id}` | `identity-providers:write` |
| `GET /support-grants` | `support-grants:read` |
| `GET /support-grants/{grant_id}` | `support-grants:read` |
| `POST /support-grants/{grant_id}:approve` | `support-grants:write` |
| `POST /support-grants/{grant_id}:deny` | `support-grants:write` |
| `POST /support-grants/{grant_id}:end` | `support-grants:write` |
| `POST /tenants/{slug}/support-grants` | `support-grants:write` |
| `GET /tenants/{slug}/support-grants` | `support-grants:read` |
| `GET /tenants/{slug}/support-grants/{grant_id}` | `support-grants:read` |
| `POST /tenants/{slug}/support-grants/{grant_id}:withdraw` | `support-grants:write` |
| `PATCH /users/{user_id}` | `users:write` |
| `DELETE /users/{user_id}` | `users:write` |
| `POST /users/{user_id}:reactivate` | `users:write` |
| `POST /users/{user_id}:change-email` | `users:write` |
| `PUT /users/{user_id}/password` | `credentials:write` |
| `PUT /users/{user_id}/claims` | `users:write` |
| `PUT /users/{user_id}/attributes` | `users:write` |
| `GET /custom-attributes` | `users:read` |
| `GET /custom-attributes/{name}` | `users:read` |
| `PUT /custom-attributes/{name}` | `users:write` |
| `DELETE /custom-attributes/{name}` | `users:write` |
| `GET /users/{user_id}/consents` | `users:read` |
| `DELETE /users/{user_id}/consents/{client_id}` | `users:write` |
| `GET /users/{user_id}/factors` | `credentials:read` |
| `DELETE /users/{user_id}/factors/authenticator-application` | `credentials:write` |
| `DELETE /users/{user_id}/factors/keys/{key_id}` | `credentials:write` |
| `DELETE /users/{user_id}/factors/recovery-codes` | `credentials:write` |
| `GET /audit-records/export` | `audit:read` |
| `GET /audit-chain` | `audit:read` |
| `GET /posture/findings` | `audit:read` |
| `GET /keys/{key_set}` | `keys:read` |
| `POST /keys/{key_set}:rotate` | `keys:write` |
| `POST /keys/{key_set}/versions/{version_id}:revoke` | `keys:write` |
| `GET /password-policy` | `users:read` |
| `PUT /password-policy` | `users:write` |
| `GET /session-limit` | `users:read` |
| `PUT /session-limit` | `users:write` |
| `GET /session-policy` | `users:read` |
| `PUT /session-policy` | `users:write` |
| `GET /second-factor-policy` | `users:read` |
| `PUT /second-factor-policy` | `users:write` |
| `GET /registration-policy` | `users:read` |
| `PUT /registration-policy` | `users:write` |
| `GET /breached-passwords` | `users:read` |
| `PUT /breached-passwords` | `users:write` |
| `GET /dpop` | `applications:read` |
| `PUT /dpop` | `applications:write` |
| `GET /session-management` | `applications:read` |
| `PUT /session-management` | `applications:write` |
| `GET /request-limits` | `applications:read` |
| `PUT /request-limits` | `applications:write` |
| `GET /decision-log` | `decisions:read` |
| `PUT /decision-log` | `decision-log:write` |
| `GET /retention` | `audit:read` |
| `PUT /retention` | `audit:write` |
| `GET /decisions` | `decisions:read` |
| `GET /resource-servers/{resource_server_id}/permissions` | `roles:read` |
| `PUT /resource-servers/{resource_server_id}/permissions/{permission}` | `roles:write` |
| `DELETE /resource-servers/{resource_server_id}/permissions/{permission}` | `roles:write` |
| `GET /roles` | `roles:read` |
| `GET /resource-servers/{resource_server_id}/roles/{role}` | `roles:read` |
| `PUT /resource-servers/{resource_server_id}/roles/{role}` | `roles:write` |
| `DELETE /resource-servers/{resource_server_id}/roles/{role}` | `roles:write` |
| `GET /users/{user_id}/role-assignments` | `roles:read` |
| `GET /clients/{client_id}/role-assignments` | `roles:read` |
| `POST /role-assignments` | `roles:write` |
| `POST /role-assignments:revoke` | `roles:write` |
| `GET /resource-servers/{resource_server_id}/access-entries` | `access-entries:read` |
| `POST /resource-servers/{resource_server_id}/access-entries` | `access-entries:write` |
| `GET /access-entries/{entry_id}` | `access-entries:read` |
| `DELETE /access-entries/{entry_id}` | `access-entries:write` |
| `GET /bindings` | `bindings:read` |
| `GET /resource-servers/{resource_server_id}/binding` | `bindings:read` |
| `PUT /resource-servers/{resource_server_id}/binding` | `bindings:write` |
| `DELETE /resource-servers/{resource_server_id}/binding` | `bindings:write` |
| `GET /policy-versions` | `policies:read` |
| `POST /policy-versions` | `policies:write` |
| `GET /policy-versions/{number}` | `policies:read` |
| `POST /policy-versions/{number}:validate` | `policies:write` |
| `POST /policy-versions/{number}:test` | `policies:write` |
| `POST /policy-versions/{number}/simulations` | `policies:write` |
| `GET /policy-simulations/{simulation_id}` | `policies:read` |
| `GET /policy-status` | `policies:read` |
| `GET /groups/{group_id}/role-assignments` | `roles:read` |
| `GET /certificate-authority` | `certificate-authority:read` |
| `POST /certificate-authority` | `certificate-authority:write` |
| `DELETE /certificate-authority` | `certificate-authority:write` |
| `POST /certificate-authority:install` | `certificate-authority:write` |
| `GET /certificate-authority/intermediates` | `certificate-authority:read` |
| `POST /certificate-authority/intermediates` | `certificate-authority:sign` |
| `GET /certificate-authority/intermediates/{intermediate_id}` | `certificate-authority:read` |
| `POST /certificate-authority/intermediates/{intermediate_id}:withdraw` | `certificate-authority:write` |
| `GET /client-registration` | `applications:read` |
| `PUT /client-registration` | `applications:write` |
| `GET /client-registration/initial-access-tokens` | `applications:read` |
| `POST /client-registration/initial-access-tokens` | `applications:write` |
| `GET /client-registration/initial-access-tokens/{token_id}` | `applications:read` |
| `DELETE /client-registration/initial-access-tokens/{token_id}` | `applications:write` |
| `GET /client-registration/software-statement-issuers` | `applications:read` |
| `POST /client-registration/software-statement-issuers` | `applications:write` |
| `GET /client-registration/software-statement-issuers/{issuer_id}` | `applications:read` |
| `DELETE /client-registration/software-statement-issuers/{issuer_id}` | `applications:write` |
| `GET /client-certificate-authorities` | `applications:read` |
| `POST /client-certificate-authorities` | `applications:write` |
| `GET /client-certificate-authorities/{authority_id}` | `applications:read` |
| `DELETE /client-certificate-authorities/{authority_id}` | `applications:write` |
| `GET /assertion-issuers` | `applications:read` |
| `POST /assertion-issuers` | `applications:write` |
| `GET /assertion-issuers/{issuer_id}` | `applications:read` |
| `PUT /assertion-issuers/{issuer_id}` | `applications:write` |
| `DELETE /assertion-issuers/{issuer_id}` | `applications:write` |

The two interfaces are answered by the same handlers and the same table of permissions; a route added to one is added to the other. The one difference is [reading through a support grant](admin-api.md#reading-through-a-support-grant): the console interface recognizes only the sessions of its own tenant, and ignores `Hodor-Support-Grant`. The OpenAPI document is not served here: this interface has one client, which ships with the server.

What an administrator does through the console is recorded in the audit log with their user as the actor, exactly as through the administration interface.
