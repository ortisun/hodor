# admin-console/src

## Overview

The source of the administration console, a React application served under
`/tenants/{tenant}/console`, or under `/console` on a tenant's own host. The
tenant is part of every address, by its slug or by its host, and a tab never
changes tenant on its own. `client.ts` is the only place that knows the paths,
headers and answer shapes of the console interface; `address.ts` maps browser
addresses to screens; `actions.ts` is the catalog of actions that change
something, with their ladder level, permission and the operations they send;
`operations.ts` names the reads, the read whose tag each change sends, and
every other operation of the interface with why it is not a tenant
console's (Decisions 0118 and 0120). `screens/registry.tsx` gives each screen its permission and
component. `App.tsx` decides what a person sees from who they are
(`Client.me`).

## Interface

- `main.tsx:Console` - the root: creates `new Client(place.base)`, picks the copy
  with `chooseMessages(navigator.languages)`, and renders
  `Theme(theme=hodorTheme, mode)`, `LayerProvider` and `App`. The module mounts
  it on `#root` only when
  `placeOf(window.location.pathname, window.location.hostname)` is not
  `null`.
- `App.tsx:App`, `App.tsx:AppProps`, `App.tsx:Mode` - loads `client.me()` and
  shows a spinner, a failure with try again, the page that sends an
  administrator without the security key the tenant requires to
  `securityPath(tenant)` (`enrollmentRequired`), the page that asks a person
  whose console session ended to prove who they are, with the step-up dialog
  open (`reauthenticationRequired`), a no-access notice linking to
  `accountPath(tenant)`, or the frame (top bar with the end of the console
  session, side navigation filtered by permission, command palette on mod+k,
  the warning two minutes before the idle limit with "Stay signed in", and
  the current screen). It hears every new answer of `/me` through
  `client.watchMe`.
- `App.tsx:SECTIONS` - the navigation: Overview (the security posture,
  alone and first, so that `/` sends whoever holds `audit:read` to it),
  Directory (users, groups,
  organizations, service accounts, agents, custom attributes), Access
  (identity providers, routing rules, the sign-in flow, applications, OAuth
  settings, client registration, client certificate authorities), Authorization (roles and
  permissions, policies, decisions), Security (signing keys, certificate
  authority, trust domains, break-glass accounts, support grants), Audit
  (audit records, webhooks, security alerts, audit streams) and Settings
  (tenant settings, domains), each entry shown only with its
  permission (`users:read`, `groups:read`, `organizations:read`,
  `workloads:read`, `identity-providers:read` for providers and routing
  rules, `flows:read` for the sign-in flow, `applications:read`, `roles:read`, `policies:read`,
  `decisions:read`, `keys:read`, `certificate-authority:read`, which `/me`
  lists only when the installation turns the authority on,
  `support-grants:read`, `audit:read`, `webhooks:read`, `domains:read`;
  tenant settings with any one of the permissions its cards read). An
  entry is selected when the shown screen's
  `screens/registry.tsx:underOf` is its screen. The frame gives every screen
  `ScreenProps` with the tenant's slug.
- `address.ts` - `ADDRESSES`, a table of each screen's name and the parts of
  its address under `/tenants/{tenant}/console`, `{id}` for an identifier and
  `{number}` for a whole number of 1 to 19 digits, no leading zero, not
  past 9223372036854775807, the largest signed 64-bit integer
  (`isWholeNumber(text)`, which compares the digits as text): `home` (``), `posture`, `users`, `user`
  (`users/{id}`), `audit`, `auditRecord` (`audit/{number}`, the sequence of
  a record), `providers` (`identity-providers`), `provider`,
  `applications`, `application`, `client` (`clients/{id}`), `oauthSettings`
  (`oauth-settings`), `clientRegistration` (`client-registration`),
  `authorization`, `resourceServer` (`resource-servers/{id}`), `policies`,
  `policyVersion` (`policies/{number}`), `decisions`, `groups`, `group`,
  `organizations`, `organization`, `serviceAccounts` (`service-accounts`),
  `serviceAccount`, `agents`, `agent`, `webhooks`, `webhook`, `alerts`,
  `auditStreams` (`audit-streams`), `auditStream` (`audit-streams/{id}`),
  `trustDomains` (`trust-domains`), `trustDomain`, `customAttributes`
  (`custom-attributes`), `breakGlassAccounts` (`break-glass-accounts`),
  `clientCertificateAuthorities` (`client-certificate-authorities`), `keys`,
  `certificateAuthority` (`certificate-authority`), `supportGrants`
  (`support-grants`), `settings`, `routingRules` (`routing-rules`),
  `routingRule`, `domains`, `domain`, and from Issue-191 `flow` and
  `flowVersion` (`flow/versions/{number}`). `Screen` is derived
  from it: `{ name, id }` for an address with `{id}`, `{ name, number }`
  for one with `{number}`, the number kept as the text of the address and
  never a JavaScript number, which is exact only up to 2^53, `{ name }`
  otherwise. `Place` (`{ tenant, base, screen }`, `base` being `/tenants/{tenant}`
  on the installation's address and `""` on a tenant's own host, where
  `tenant` is the host's name), `placeOf(pathname, hostname = "")`
  and `pathOf(base, screen)` read and write the table; `isIdentifier(text)`,
  `signInPath(base)` (`{base}/account/sign-in`), `accountPath(base)`
  (`{base}/account`) and `securityPath(base)`.
- `actions.ts:ACTIONS`, `ActionName`, `Level`, `Action`, `may(permissions,
  action)` - every action names its `operations`, as `METHOD /path` written
  as the OpenAPI document writes them. `createUser` (level 0,
  `users:write`); `endSession` (1, `sessions:revoke`); `suspendUser` (2,
  `users:write`); `addProvider`, `changeProvider`, `replaceClientSecret`,
  `enableProvider` (1, `identity-providers:write`); `disableProvider` (2,
  `identity-providers:write`); `addApplication`, `changeApplication`,
  `enableApplication`, `addClient`, `changeClient`, `changeResourceServer`,
  `addKey`, `removeKey`, `enableClient`, `addClaimMapper`,
  `changeClaimMapper`, `removeClaimMapper`, `changeSessionManagement`,
  `makeInitialAccessToken`, `revokeInitialAccessToken`,
  `addSoftwareStatementIssuer`, `removeSoftwareStatementIssuer` (1,
  `applications:write`); `disableApplication`, `rotateSecret`,
  `revokeSecret`, `disableClient`, `changePushedRequests`, `changeDpop`,
  `changeBackchannelAuthentication`, `changeClientRegistration` (2,
  `applications:write`); `defineRole`, `declarePermission` (1),
  `removePermission`, `removeRole`, `revokeRole` (2), `giveRole` (3), all
  `roles:write`; `bind` (1), `unbind` (2), `bindings:write`; `grantAccess`,
  `removeAccessEntry` (1, `access-entries:write`); `draftPolicyVersion`,
  `checkPolicyVersion`, `simulatePolicyVersion` (0, `policies:write`);
  `changeDecisionLog` (2, `decision-log:write`); `createGroup` (0),
  `changeGroup`, `addGroupMember`, `removeGroupMember` (1), `deleteGroup`
  (2), all `groups:write`; `createOrganization`, `createUnit` (0),
  `changeOrganization`, `changeUnit`, `putOrganizationMember`,
  `removeOrganizationMember`, `invite`, `withdrawInvitation` (1),
  `deleteOrganization`, `deleteUnit` (2), all `organizations:write`;
  `createWorkload` (0), `changeWorkload`, `enableWorkload`, `createApiKey`,
  `rotateApiKey` (1), `disableWorkload`, `deleteWorkload`, `revokeApiKey`
  (2), all `workloads:write`; `registerEndpoint`, `changeSubscriptions`,
  `redeliver` (1), `rotateEndpointSecret`, `removeEndpoint` (2), all
  `webhooks:write`; `addTrustDomain`, `replaceTrustDomain` (1),
  `removeTrustDomain` (2), all `keys:write`; `addRoutingRule`,
  `replaceRoutingRule` (1), `removeRoutingRule` (2), all
  `identity-providers:write`; `claimDomain`, `verifyDomain` (0),
  `releaseDomain` (3), `makeHost` (3, `PUT /host`), `removeHost` (3,
  `DELETE /host`), all `domains:write`; `removeFactor` (2,
  `credentials:write`), which names the four removals of a person's
  factors, the HOTP token among them; `removePhoneNumber` (2,
  `users:write`, `DELETE /users/{user_id}/phone-number`) and
  `changeTextMessages` (2, `users:write`, `PUT /text-messages`), both of
  Issue-190; `withdrawAcceptance` (1, `DELETE
  /posture/acceptances/{acceptance_id}`), `acceptFinding` (2, `POST
  /posture/acceptances`), both `posture:write`. Issue-175 adds:
  `changeUser`, `reactivateUser`, `changeClaims`, `changeAttributes`,
  `withdrawConsent`, `defineAttribute`, `changeEmailSignIn`,
  `changeScimDeprovisioning` (1), `changeEmail`, `removeUser`,
  `removeAttribute`, `markBreakGlass`, `unmarkBreakGlass`,
  `changePasswordPolicy`, `changeBreachedPasswords`, `changeSessionPolicy`,
  `changeSecondFactorPolicy`, `changeRegistrationPolicy`,
  `changeAdministratorSessions` (2), all `users:write`; `givePassword` (2,
  `credentials:write`); `denySupportGrant`, `endSupportGrant` (1),
  `approveSupportGrant` (2), `support-grants:write`; `rotateKeySet`,
  `revokeKeyVersion` (3, `keys:write`, confirmed as level 2);
  `createCertificateAuthority` (1), `installAuthorityCertificate`,
  `removeCertificateAuthority`, `withdrawIntermediate` (2), all
  `certificate-authority:write`; `signIntermediate` (1,
  `certificate-authority:sign`); `addClientCertificateAuthority`,
  `changeRequestLimits` (1), `removeClientCertificateAuthority` (2),
  `applications:write`; `changeAssuranceLevels` (2,
  `assurance-levels:write`); `changeRetention` (2, `audit:write`); and
  `exportAuditLog` (2, `audit:read`), the one action that names a `GET`,
  `GET /audit-records/export` (Decision 0120); `changeAlerts`,
  `makeAuditStream`, `rotateAuditStreamSecret`, `removeAuditStream` (2) and
  `retryAuditStream` (1), all `webhooks:write`; `changeBranding`,
  `setLogo` and `removeLogo` (1, `branding:write`), and
  `setOrganizationLogo` and `removeOrganizationLogo` (1,
  `organizations:write`), Decision 0129. Issue-191 adds the sign-in flow's:
  `draftFlowVersion`, `changeFlowVersion`, `removeFlowVersion`,
  `simulateFlowVersion` (0), `startFlowReportOnly` (1, `PUT
  /flow/report-only`), `endFlowReportOnly` (1, `DELETE /flow/report-only`),
  `rollBackFlow` (2, `POST /flow:rollback`) and `publishFlowVersion` (3,
  `POST /flow/versions/{number}:publish`), all `flows:write`.
  Issue-197 adds
  `registerDetailsType`, `changeDetailsType` and `removeDetailsType` (1,
  `applications:write`) and `checkDetailsType` (0, `applications:read`,
  `POST /resource-servers/{resource_server_id}/authorization-details-types/{type_id}:check`,
  which changes nothing).
- `operations.ts:READS` - the reads the console makes, `GET /path` as the
  document writes them. `operations.ts:READ_OF` - for each change of a
  resource with a read of its own, that read, as the server's
  `ADMIN_CONDITIONAL_CHANGES` writes it. `operations.ts:NOT_IN_THE_CONSOLE` -
  every other operation of the document with its reason: why it is not a
  tenant console's, the answers of an authentication device service, a
  platform administrator's operations on another tenant, or the issuers of
  assertions of the JWT bearer grant, which the administration interface and
  `hodor-cli assertion-issuer` manage (Decision 0133).
  `operations.ts:operationOf(method, path)` - the operation of the catalog a
  request is, the most specific template first, with the values of its
  parameters, or `null`; `fill(template, values)` writes a template with
  them.
- `client.ts:Client(base)` - every request goes to `{base}/console/api{path}`,
  except sign-out, which uses `{base}/interaction{path}`:

  | Method | Request |
  | --- | --- |
  | `me()` | `GET /me` |
  | `startStepUp()` | `POST /step-up` |
  | `submitStepUp(step, answer)` | `POST /sign-in/steps/{password,totp,recovery_code,webauthn}` (interaction), with the step-up's own token |
  | `stepUpKeyOptions()` | `POST /sign-in/steps/webauthn/options` (interaction) |
  | `cancelStepUp()` | `DELETE /sign-in` (interaction), only while a step-up is in progress |
  | `signOut()` | `DELETE /session` (interaction) |
  | `listUsers(cursor)` | `GET /users?limit=50[&cursor=]` |
  | `getUser(id)` | `GET /users/{id}` |
  | `createUser(email, displayName)` | `POST /users` |
  | `suspendUser(id, reason)` | `POST /users/{id}:suspend` |
  | `exportUser(id)` | `GET /users/{id}/export` (answers the document as indented JSON text, refused unless its `export` starts with `hodor.personal_data.`) |
  | `listSessions(userId)` | `GET /users/{id}/sessions` |
  | `endSession(sessionId)` | `DELETE /sessions/{id}` |
  | `listProviders()` | `GET /identity-providers` |
  | `getProvider(id)` | `GET /identity-providers/{id}` |
  | `addProvider(added)` | `POST /identity-providers`, with `kind` when given and only the fields that kind takes: no issuer for GitHub, Apple, Microsoft, Facebook or LinkedIn when empty, no client identifier or secret for SAML, `directory` for a directory, `saml` for SAML, `apple` with the team and key identifiers for Apple, whose `.p8` key is the client secret, `microsoft` with either `allowed_tenants` or `any_tenant: true` for Microsoft, attribute names left out when empty |
  | `changeProvider(id, change)` | `PATCH /identity-providers/{id}` with only what the change gives; Apple's `team_id` alone, Microsoft's `microsoft` whole; `automatic_linking_domains`, `precedence`, `group_mappings` and `on_disable`, each whole, when given, as `addProvider` sends them |
  | `replaceClientSecret(id, secret, keyId?)` | `PUT /identity-providers/{id}/client-secret`, with `key_id` for Apple's new key |
  | `disableProvider(id, policy?)` | `POST /identity-providers/{id}:disable`, with `{ policy }` when one is given and no body otherwise |
  | `enableProvider(id)` | `POST /identity-providers/{id}:enable` |
  | `listApplications()` | `GET /applications?limit=100`: every application, at most 100 in a tenant, in one page |
  | `getApplication(id)` | `GET /applications/{id}` |
  | `addApplication(settings)` | `POST /applications` |
  | `changeApplication(id, settings)` | `PATCH /applications/{id}` |
  | `disableApplication(id)`, `enableApplication(id)` | `POST /applications/{id}:disable`, `:enable` |
  | `listClients(applicationId)` | `GET /applications/{id}/clients` |
  | `addClient(applicationId, type, settings)` | `POST /applications/{id}/clients`, with `secret_lifetime_days` when given; returns the client and `client_secret` when given |
  | `getClient(id)` | `GET /clients/{id}` |
  | `changeClient(id, settings)` | `PATCH /clients/{id}`; with `addClient`, sends `principal`, `spiffe_id` and `linkerd_identity` only when the settings give them (not `null`; an empty principal is sent `null`, which removes it), the five `tls_client_auth_*` members when `tlsSubject` is given (the chosen one with its value, the others `null`), and `tls_client_certificate_bound_access_tokens` always |
  | `disableClient(id)`, `enableClient(id)` | `POST /clients/{id}:disable`, `:enable` |
  | `changeClientSection(id, change)` | `PATCH /clients/{id}` with only the members of a `ClientChange`: response types, the mark for access tokens through the browser, PKCE, subject type and sector address, the defaults of a sign-in, the signing algorithms, request object addresses, `jwks_uri`, back-channel logout, `token_policy`, backchannel authentication and `exchange_rules` |
  | `rotateSecret(id, lifetimeDays = 365, keepPreviousDays = 7)` | `POST /clients/{id}/secrets` with `{ lifetime_days, keep_previous_days }` |
  | `listClaimMappers(clientId)`, `getClaimMapper(clientId, id)` | `GET /clients/{id}/claim-mappers`, `GET /clients/{id}/claim-mappers/{mapperId}` |
  | `addClaimMapper(clientId, settings)`, `changeClaimMapper(clientId, id, settings)`, `removeClaimMapper(clientId, id)` | `POST /clients/{id}/claim-mappers`, `PUT` and `DELETE /clients/{id}/claim-mappers/{mapperId}`, with `{ claim, targets, scope, source }` |
  | `getPushedRequests()`, `changePushedRequests(settings)` | `GET` and `PUT /pushed-authorization-requests` |
  | `getDpop()`, `changeDpop(settings)` | `GET` and `PUT /dpop` |
  | `getSessionManagement()`, `changeSessionManagement(settings)` | `GET` and `PUT /session-management` |
  | `getBackchannelAuthentication()`, `changeBackchannelAuthentication(settings)` | `GET` and `PUT /backchannel-authentication` |
  | `getClientRegistration()`, `changeClientRegistration(settings)` | `GET` and `PUT /client-registration`; the change always sends the whole document, its application, ways, number and policy |
  | `listInitialAccessTokens()`, `getInitialAccessToken(id)`, `makeInitialAccessToken(name, lifetimeHours, maxRegistrations)`, `revokeInitialAccessToken(id)` | `GET` and `POST /client-registration/initial-access-tokens`, `GET` and `DELETE /client-registration/initial-access-tokens/{id}`; making one answers the token, once |
  | `listStatementIssuers()`, `getStatementIssuer(id)`, `addStatementIssuer(added)`, `removeStatementIssuer(id)` | `GET` and `POST /client-registration/software-statement-issuers`, `GET` and `DELETE /client-registration/software-statement-issuers/{id}`; an issuer is added with `keys` or `jwks_uri`, never both |
  | `revokeSecret(id, secretId)` | `DELETE /clients/{id}/secrets/{secretId}` |
  | `addKey(id, jwk)` | `POST /clients/{id}/keys` |
  | `removeKey(id, kid)` | `DELETE /clients/{id}/keys/{kid}`, the `kid` percent-encoded |
  | `listResourceServers()`, `getResourceServer(id)` | `GET /resource-servers`, `GET /resource-servers/{id}` |
  | `addResourceServer(applicationId, audience, name, scopes)` | `POST /resource-servers` |
  | `changeResourceServer(id, name, scopes)` | `PATCH /resource-servers/{id}` |
  | `listDetailsTypes(resourceServerId)`, `getDetailsType(resourceServerId, id)` | `GET /resource-servers/{id}/authorization-details-types`, `GET /resource-servers/{id}/authorization-details-types/{typeId}` |
  | `registerDetailsType(resourceServerId, type, settings)`, `changeDetailsType(resourceServerId, id, settings)`, `removeDetailsType(resourceServerId, id)` | `POST /resource-servers/{id}/authorization-details-types` with `{ type, display, schema }`, `PUT` of one type with `{ display, schema }`, `DELETE` of one type; a language without a name is not sent |
  | `checkDetail(resourceServerId, id, detail)` | `POST /resource-servers/{id}/authorization-details-types/{typeId}:check` with `{ detail }`, answering a `DetailCheck`: the summary of each language as `SummaryPart`s, or the failure's `pointer` and `reason` |
  | `allDetailsTypes()` | `GET /resource-servers`, then the types of each: every type of the tenant as a `DetailsTypeChoice` (`type`, its English `name`, its `resourceServer`'s name), ordered by type; there is no list of the whole tenant |
  | `listAuditRecords(filter = NO_AUDIT_FILTER, cursor)` | `GET /audit-records?limit=50[&cursor=]` with `filter[actor]`, `filter[action]`, `filter[target]`, `filter[client]`, `filter[address]`, `filter[since]` and `filter[until]` for each part of the filter typed, and `sort=-sequence` for newest first |
  | `listRoles()`, `getRole(resourceServerId, name)` | `GET /roles`, `GET /resource-servers/{id}/roles/{name}` |
  | `defineRole(resourceServerId, role)`, `removeRole(resourceServerId, name)` | `PUT` and `DELETE /resource-servers/{id}/roles/{name}` |
  | `listPermissions(resourceServerId)`, `declarePermission(resourceServerId, name, description)`, `removePermission(resourceServerId, name)` | `GET /resource-servers/{id}/permissions`, `PUT` and `DELETE /resource-servers/{id}/permissions/{name}` |
  | `listAssignments(kind, id)` | `GET /users/{id}/role-assignments`, `/clients/{id}/role-assignments` or `/groups/{id}/role-assignments` |
  | `giveRole(assignment)`, `revokeAssignment(assignment)` | `POST /role-assignments`, `POST /role-assignments:revoke`, with the application or the organization when the assignment is limited to one |
  | `listAccessEntries(resourceServerId, filter, cursor)`, `getAccessEntry(id)` | `GET /resource-servers/{id}/access-entries?limit=50[&cursor=]` with `resource_kind`, `resource_id`, `principal_kind` and `principal_id` when given, `GET /access-entries/{id}` |
  | `grantAccess(resourceServerId, entry)`, `removeAccessEntry(id)` | `POST /resource-servers/{id}/access-entries`, `DELETE /access-entries/{id}` |
  | `listBindings()`, `getBinding(resourceServerId)` | `GET /bindings`, `GET /resource-servers/{id}/binding`; a `404` is `null`, no binding |
  | `bind(resourceServerId, settings)`, `unbind(resourceServerId)` | `PUT` and `DELETE /resource-servers/{id}/binding` |
  | `listPolicyVersions()`, `getPolicyVersion(number)` | `GET /policy-versions`, newest first, `GET /policy-versions/{number}` |
  | `draftPolicyVersion(files)`, `checkPolicyVersion(number, "validate" or "test")` | `POST /policy-versions`, `POST /policy-versions/{number}:validate` or `:test` |
  | `simulate(number, resourceServerId, inputs)`, `getSimulation(id)` | `POST /policy-versions/{number}/simulations`, `GET /policy-simulations/{id}` |
  | `policyStatus()` | `GET /policy-status` |
  | `listDecisions(filter, cursor)` | `GET /decisions?limit=50[&cursor=]` with `from`, `to`, `effect`, `namespace`, `subject_kind` and `subject_id` when given |
  | `getDecisionLog()`, `changeDecisionLog(settings)` | `GET` and `PUT /decision-log`; `allow_sample_percent` is sent only with `sampled` |
  | `getAuditRecord(sequence)` | `GET /audit-records?limit=1&cursor={sequence - 1}` (no cursor for 0), the sequence a string and the cursor counted with `BigInt`: the record whose sequence follows the cursor, or `null` when the answer holds another or none |
  | `getPosture()`, `listFindings()`, `listSignals()`, `listChanges()` | `GET /posture`, `GET /posture/findings`, `GET /posture/signals`, `GET /posture/changes` (audit records) |
  | `acceptFinding(check, objectId, reason, days)`, `withdrawAcceptance(id)` | `POST /posture/acceptances` with `{ check, object_id, reason, days }`, the reason trimmed; `DELETE /posture/acceptances/{id}` |
  | `listGroups(cursor)` | `GET /groups?limit=50[&cursor=]` |
  | `getGroup(id)`, `createGroup(settings)`, `changeGroup(id, settings)`, `deleteGroup(id)` | `GET /groups/{id}`, `POST /groups`, `PATCH /groups/{id}`, `DELETE /groups/{id}`; an empty description is not sent |
  | `listGroupMembers(id, cursor)` | `GET /groups/{id}/members?limit=50[&cursor=]` |
  | `addGroupMember(id, member)`, `removeGroupMember(id, member)` | `POST /groups/{id}/members`, `POST /groups/{id}/members:remove` with `{ kind, id }` |
  | `groupsOfUser(userId)` | `GET /users/{id}/groups` |
  | `listOrganizations(cursor)` | `GET /organizations?limit=50[&cursor=]` |
  | `getOrganization(id)`, `createOrganization(settings)`, `changeOrganization(id, settings)`, `deleteOrganization(id)` | `GET /organizations/{id}` (an `OrganizationRead`, with its `logo` or `null`), `POST /organizations`, `PATCH /organizations/{id}`, `DELETE /organizations/{id}` |
  | `setOrganizationLogo(id, png)`, `removeOrganizationLogo(id)` | `PUT /organizations/{id}/logo` with the bytes of the PNG file as `image/png`, answering the `Logo`; `DELETE /organizations/{id}/logo` |
  | `getBranding()`, `changeBranding(brand)`, `setLogo(png)`, `removeLogo()` | `GET` and `PUT /branding` (the brand sent whole: `name`, `default_language`, `sign_in_message` with only the languages written, `theme` or `null`; the logo is not sent), `PUT /branding/logo` with the bytes of the PNG file as `image/png`, answering the `Logo`, and `DELETE /branding/logo` (Decision 0129) |
  | `listUnits(id)`, `createUnit(id, settings)`, `changeUnit(id, unitId, settings)`, `deleteUnit(id, unitId)` | `GET` and `POST /organizations/{id}/units`, `PUT` and `DELETE /organizations/{id}/units/{unitId}` |
  | `listOrganizationMembers(id, cursor)` | `GET /organizations/{id}/members?limit=50[&cursor=]` |
  | `putOrganizationMember(id, userId, unitIds)`, `removeOrganizationMember(id, userId)` | `PUT` and `DELETE /organizations/{id}/members/{userId}` |
  | `listInvitations(id)`, `invite(id, email, unitIds, locale)`, `withdrawInvitation(id, invitationId)` | `GET` and `POST /organizations/{id}/invitations`, `DELETE /organizations/{id}/invitations/{invitationId}`; the answer to `POST` holds nothing |
  | `organizationsOfUser(userId)` | `GET /users/{id}/organizations` |
  | `listWorkloads(kind, cursor)` | `GET /service-accounts` or `GET /agents`, `?limit=50[&cursor=]` |
  | `getWorkload(kind, id)`, `createWorkload(kind, settings)`, `changeWorkload(kind, id, settings)` | `GET /…/{id}`, `POST /…`, `PATCH /…/{id}` with `{ name, owners }` |
  | `disableWorkload(kind, id)`, `enableWorkload(kind, id)`, `deleteWorkload(kind, id)` | `POST /…/{id}:disable`, `POST /…/{id}:enable`, `DELETE /…/{id}` |
  | `listApiKeys(kind, id)` | `GET /…/{id}/api-keys` |
  | `createApiKey(kind, id, settings)`, `rotateApiKey(kind, id, keyId, options)`, `revokeApiKey(kind, id, keyId)` | `POST /…/{id}/api-keys` with `{ name, scopes, application_id?, lifetime_days }`, `POST /…/{id}/api-keys/{keyId}:rotate` with `lifetime_days` and `keep_previous_days` when given, `DELETE /…/{id}/api-keys/{keyId}`; the first two answer the key and `api_key`, once |
  | `listEventTypes()` | `GET /webhook-event-types` |
  | `listEndpoints(cursor)`, `getEndpoint(id)` | `GET /webhook-endpoints?limit=50[&cursor=]`, `GET /webhook-endpoints/{id}` |
  | `registerEndpoint(settings)`, `rotateEndpointSecret(id, overlapHours?)` | `POST /webhook-endpoints` with `{ url, description?, event_types }`, `POST /webhook-endpoints/{id}:rotate-secret` with `{ overlap_hours }` when given and no body otherwise; both answer the endpoint and its `secret`, once |
  | `replaceSubscriptions(id, eventTypes)`, `removeEndpoint(id)` | `PUT /webhook-endpoints/{id}/subscriptions`, `DELETE /webhook-endpoints/{id}` |
  | `listDeliveries(endpointId, status, cursor)`, `redeliver(id)` | `GET /webhook-deliveries?limit=50[&cursor=]&endpoint_id=…[&status=]`, `POST /webhook-deliveries/{id}:redeliver` |
  | `listTrustDomains(cursor)`, `getTrustDomain(id)` | `GET /trust-domains?limit=50[&cursor=]`, `GET /trust-domains/{id}` |
  | `addTrustDomain(name, settings)`, `replaceTrustDomain(id, settings)`, `removeTrustDomain(id)` | `POST /trust-domains` with `{ name, source, bundle?, bundle_endpoint_url? }`, `PUT /trust-domains/{id}` with the same body without `name`, `DELETE /trust-domains/{id}` |
  | `changeUser(id, change)` | `PATCH /users/{id}` with only the members given, an empty text sent `null`, which removes it |
  | `changeEmail(id, email)`, `givePassword(id, password)` | `POST /users/{id}:change-email`, answering the address and when its link expires; `PUT /users/{id}/password`, the password sent once and kept nowhere |
  | `reactivateUser(id)`, `removeUser(id)` | `POST /users/{id}:reactivate`, `DELETE /users/{id}` |
  | `changeClaims(id, settings)`, `changeAttributes(id, attributes)` | `PUT /users/{id}/claims`, the parts of the address under `address`, an empty claim left out; `PUT /users/{id}/attributes`, an empty text left out |
  | `listConsents(id)`, `withdrawConsent(id, clientId)` | `GET /users/{id}/consents`, `DELETE /users/{id}/consents/{clientId}` |
  | `searchUsers(typed)`, `searchGroups(typed)` | `GET /users?search=…&limit=10`, `GET /groups?search=…&limit=10`, answering `Found` |
  | `listAttributeDefinitions(cursor)`, `allAttributeDefinitions()`, `getAttributeDefinition(name)` | `GET /custom-attributes?limit=50[&cursor=]`, every page of it, `GET /custom-attributes/{name}` |
  | `defineAttribute(name, settings)`, `removeAttribute(name)` | `PUT /custom-attributes/{name}` with only what the settings give, the display name the name when empty; `DELETE /custom-attributes/{name}` |
  | `listBreakGlassAccounts()`, `getBreakGlass(userId)`, `markBreakGlass(userId, reason)`, `unmarkBreakGlass(userId)` | `GET /break-glass-accounts`, `GET`, `PUT` and `DELETE /users/{id}/break-glass`; a mark not found is `null` |
  | `listSupportGrants()`, `getSupportGrant(id)`, `approveSupportGrant(id)`, `denySupportGrant(id)`, `endSupportGrant(id)` | `GET /support-grants`, `GET /support-grants/{id}`, `POST /support-grants/{id}:approve`, `:deny`, `:end` |
  | `listKeyVersions(keySet)`, `rotateKeySet(keySet, algorithm)`, `revokeKeyVersion(keySet, versionId, reason)` | `GET /keys/{set}`, `POST /keys/{set}:rotate` with `{ algorithm }`, `POST /keys/{set}/versions/{id}:revoke` with `{ reason }` |
  | `getCertificateAuthority()`, `createCertificateAuthority(asked)`, `installAuthorityCertificate(certificate, chain)`, `removeCertificateAuthority()` | `GET /certificate-authority`, `null` for `keys.authority_not_found`; `POST /certificate-authority` with only what was given, `lifetime_days` for a root only; `POST /certificate-authority:install`; `DELETE /certificate-authority` |
  | `listIntermediates(cursor)`, `getIntermediate(id)`, `signIntermediate(request, lifetimeDays)`, `withdrawIntermediate(id, reason)` | `GET /certificate-authority/intermediates?limit=50[&cursor=]`, `GET /certificate-authority/intermediates/{id}`, `POST /certificate-authority/intermediates`, `POST /certificate-authority/intermediates/{id}:withdraw` |
  | `listClientCertificateAuthorities()`, `getClientCertificateAuthority(id)`, `addClientCertificateAuthority(name, certificate)`, `removeClientCertificateAuthority(id)` | `GET` and `POST /client-certificate-authorities`, `GET` and `DELETE /client-certificate-authorities/{id}` |
  | `getPasswordPolicy()`, `getSessionPolicy()`, `getSecondFactorRequired()`, `getRegistrationOpen()`, `getEmailSignIn()`, `getTextMessages()`, `getAdministratorSessions()`, `getScimDeprovisioning()`, `getBreachedPasswords()`, `getAssuranceLevels()`, `getRequestLimits()`, `getRetention()`, and a `change…` of each | `GET` and `PUT` of `/password-policy`, `/session-policy`, `/second-factor-policy`, `/registration-policy`, `/email-sign-in`, `/text-messages`, `/administrator-sessions`, `/scim-deprovisioning`, `/breached-passwords`, `/assurance-levels`, `/request-limits` (the tenant's own bounds sent, `in_force` read) and `/retention`, each document sent whole |
  | `getAlerts()`, `changeAlerts(securityContacts, turnedOff)` | `GET /alerts`; `PUT /alerts` with `{ security_contacts, turned_off }`, both whole |
  | `listAuditStreams()`, `getAuditStream(id)`, `makeAuditStream(settings)`, `retryAuditStream(id)`, `rotateAuditStreamSecret(id, overlapHours)`, `removeAuditStream(id)` | `GET /audit-streams` (`items`, no pages), `GET /audit-streams/{id}`; `POST /audit-streams` with `format`, `address`, a description when given and, for syslog, a certificate authority when given, answering the stream and its secret, `null` for syslog; `POST /audit-streams/{id}:retry`; `POST /audit-streams/{id}:rotate-secret` with `{ overlap_hours }`; `DELETE /audit-streams/{id}`. A stream's place is kept as text |
  | `getAuditChain()` | `GET /audit-chain`, the sequences as text |
  | `exportAuditLog(from, to)` | `GET /audit-records/export[?from=&to=]`, answering the text the server wrote, the file name of its `Content-Disposition`, the count of records and the `next` of its last line as text |
  | `listRoutingRules()`, `getRoutingRule(id)` | `GET /routing-rules` (every rule, by priority, no pages), `GET /routing-rules/{id}` |
  | `addRoutingRule(settings)`, `replaceRoutingRule(id, settings)`, `removeRoutingRule(id)` | `POST /routing-rules` and `PUT /routing-rules/{id}` with every part, `{ name, priority, application_id, domains, networks, providers, own_ways }`; `DELETE /routing-rules/{id}` |
  | `listDomains()`, `getDomain(id)` | `GET /domains` (every domain, by name, no pages), `GET /domains/{id}` |
  | `getHost()` | `GET /host`, answering `HostRead`: `host`, a `TenantHost` (`id`, `name`, `domainId`, `issuer`, `discovery`, `madeAt`) or `null`, and `target`, the name to point the host at, `null` when the installation offers none |
  | `makeHost(domainId)`, `removeHost()` | `PUT /host` with `{ domain_id }`, answering `HostRead`; `DELETE /host` |
  | `getFlow()`, `getBuiltInFlow()`, `flowAuthenticators()` | `GET /flow` (the version in force, the version in report-only with its start and end, the latest publication), `GET /flow/built-in` (the built-in flow's document), `GET /flow/authenticators` (each authenticator, whether the tenant offers it, and what it is used as) |
  | `listFlowPublications(cursor)`, `listFlowVersions(cursor)`, `getFlowVersion(number)`, `getFlowReport(number)` | `GET /flow/publications` and `GET /flow/versions` (pages of 50), `GET /flow/versions/{number}`, `GET /flow/versions/{number}/report` (the problems, each with its severity, code, the key of its step or `null` for the whole version, the server's sentence and the people it names) |
  | `draftFlowVersion(source)`, `changeFlowVersion(number, document)`, `removeFlowVersion(number)` | `POST /flow/versions` with `{ document }` or `{ from }` (a version's number or `"built-in"`); `PUT /flow/versions/{number}` with `{ document }`; `DELETE /flow/versions/{number}`. A document is sent in snake case, a step's `condition` only when its requirement is conditional and `substitutes` only when it has some |
  | `simulateFlowVersion(number, cases)` | `POST /flow/versions/{number}/simulations` with `{ cases }`, each a person (`user_id`, or `means` and `groups`) and a context whose empty members are left out, `step_up` only when true; answering for each case the decision of the version and of the flow in force, and whether they differ |
  | `publishFlowVersion(number, digest)`, `rollBackFlow(version)` | `POST /flow/versions/{number}:publish` with `{ digest }`, the digest the screen read; `POST /flow:rollback` with `{}` for the version before the current publication or `{ version }`. Both answer the flow |
  | `startFlowReportOnly(version, days)`, `endFlowReportOnly()`, `flowReportOnlyResults(filter, cursor)` | `PUT /flow/report-only` with `{ version, days }`, answering the flow; `DELETE /flow/report-only`; `GET /flow/report-only/results?limit=50`, with `filter[comparison]` and `filter[application_id]` when given |
  | `claimDomain(name)`, `verifyDomain(id)`, `releaseDomain(id)` | `POST /domains` with `{ name }`, `POST /domains/{id}:verify` with no body, answering the domain as the check left it; `DELETE /domains/{id}` |

- `client.ts` types - `Failure` (`code`, `status`, `requestId`, `signedOut`,
  `needsStepUp` for `401` with `console.step_up_required` or
  `console.reauthentication_required`, `stale` for `412`), `Permission`
  (with `users:export`, `domains:read`, `domains:write`, `branding:read` and
  `branding:write`), `Logo` (`sha256`, `width`, `height`, `address`,
  `changedAt`), `OrganizationRead`, `Branding`, `Theme`, `ThemeColors`,
  `BRAND_LANGUAGES` (`en`, `pt-BR`), `Identifier`,
  `User` (with `deletionDueAt`),
  `Me` (with `consoleSession`), `ConsoleSession` (`active` with `startedAt`,
  `until` and `idleSeconds`; `reauthenticationRequired` with
  `phishingResistant`; `enrollmentRequired`), `StepUpAnswer`,
  `StepUpHandler`, `Session`, `AuditRecord`,
  `Provider`, `NewProvider`, `ProviderChange`, `Application`,
  `ApplicationSettings`, `TokenPolicy`, `ApplicationClient` (an OAuth client:
  the name `Client` is this class), `ClientSettings`, `CreatedClient`,
  `NewSecret`, `Scope`, `ResourceServer`, `Page<T>`, `Named` (with `Group`
  and `Organization`), `NamedSettings`, `GroupMember`, `GroupOfUser`, `Unit`,
  `UnitKind`, `UnitSettings`, `OrganizationMember`, `OrganizationOfUser`,
  `Invitation` (never a link or a secret), `WorkloadKind`, `Workload`,
  `WorkloadSettings`, `ApiKey` (never the key), `ApiKeySettings`, `MadeApiKey`,
  `WebhookEndpoint` (never a secret), `EndpointSettings`, `SignedEndpoint`,
  `DeliveryStatus`, `WebhookDelivery` (never its body), `TrustDomainSource`,
  `TrustDomain`, `RoutingRule`, `RoutingRuleSettings` (a rule without its
  identifier and times), `DomainStatus`, `CheckOutcome`, `Domain` (with its
  `record`, `lastCheck`, `failingSince`, `lookupFailingSince`, `lostAt` and
  `nextCheckAt`), `ClientChange`, `TlsSubject` and `TLS_SUBJECT_MEMBERS`,
  `ExchangeRule`, `BrowserAccessTokens`, `ClaimMapper`, `ClaimSource`,
  `ClaimMapperSettings`, `PushedRequestsSettings`, `DpopSettings`,
  `SessionManagementSettings`, `BackchannelSettings`, `ClientRegistration`,
  `ClientRegistrationSettings`, `RegistrationPolicy`, `InitialAccessToken`,
  `MadeInitialAccessToken` (the token, once), `StatementIssuer`,
  `NewStatementIssuer`, `PrincipalKind` (`user`, `client` or `group`),
  `RoleDefinition`, `RoleAssignment` (with `organizationId` and
  `validFrom`), `DeclaredPermission`, `AccessEntry`, `AccessEntryFilter`,
  `Binding` (with `trustAsserted`), `BindingSettings`, `PolicyFile`,
  `PolicyReport`, `PolicyVersion`, `PolicySimulation`, `PolicyStatus`,
  `DecisionRecord` (with its resource, policy version, duration, input and
  masks), `DecisionFilter` and `NO_DECISION_FILTER`,
  `DecisionLogSettings`, `AuditFilter` and `NO_AUDIT_FILTER`; `AuditRecord`
  has `client` and `address`, and its `sequence` is a string. Answers are
  read with `JSON.parse` and a reviver that keeps a whole number past 2^53
  as the text the server wrote, where the browser gives it, so that a
  sequence is never rounded. `ApplicationClient` holds every setting of a
  client: beside those below, its response types, the mark for access
  tokens through the browser, subject type, sector address, `jwksUri`, the
  defaults of a sign-in, the four signing algorithms, request object
  addresses, back-channel logout, exchange rules, backchannel authentication,
  `tlsSubject`, and what a registration named (`registered`,
  `registration`); `TokenPolicy` has `consentSeconds`. `ClientSettings` has
  `tlsSubject` and `secretLifetimeDays`, `null` to send none.
  `TrustBundleSummary` (the sequence number, the refresh hint
  and how many elements of each `use` the bundle holds; the keys themselves
  are not kept), `BundleRefresh`, `TrustDomainSettings` (one of the three
  sources, with what it needs), and for the security posture
  `Actor` (written as the actor of an audit record), `Severity`, `Posture`,
  `PostureCheck`, `Finding` (with its `FindingObject`, `setBy`, `since` and
  `accepted`, each `null` when the server has none), `Acceptance`, `Signal`
  and `Signals`. `ApplicationClient` has `principal`, the
  workload it acts as, `spiffeId`, `linkerdIdentity` and
  `certificateBoundAccessTokens`; `ClientSettings` has the same four, the
  first three `null` when not sent. Both have `frontchannelLogoutUri`
  (`null` for none; in a change `null` removes one) and
  `frontchannelLogoutSessionRequired`, sent `true` only with an address.
  `ApplicationClient` has `introspectionAlgorithm`, `ES256` when the answer
  names none; `ClientSettings` has it too, `null` for a public client, which
  sends none.
  `User` has `claims`, the
  person's standard claims that have a value as `[name, value]` pairs in the
  order of `CLAIMS` (none for a workload), `phoneNumberVerified`, and
  `attributes`, the custom attributes by name. `Provider` has `directory`
  (`ProviderDirectory`), `saml` (`ProviderSaml`), `apple` (`ProviderApple`,
  the team and key identifiers, never the key), `microsoft`
  (`ProviderMicrosoft`, the tenants let in or any), `metadataAddress`,
  `customAttributes`, and, from Issue-184, `automaticLinkingDomains`,
  `precedence` (a field to a `Precedence` of `PRECEDENCES`, `once`,
  `person` or `provider`), `groupMappings` (`GroupMapping`: `claim`,
  `value`, `groupId`), `onDisable` (a `DisablePolicy` of
  `DISABLE_POLICIES`, `keep`, `end_sessions` or `unlink`) and `policyRun`
  (`PolicyRun`, or `null`); `NewProvider` and `ProviderChange` take the
  first four; `PROVIDER_KINDS` and `ProviderKind`, Apple and
  Microsoft included. Issue-175 adds
  `UserChange`, `EmailChange`, `ClaimsSettings`, `Consent`,
  `ATTRIBUTE_TYPES`, `AttributeType`, `AttributeValue`,
  `AttributeDefinition`, `AttributeSettings`, `BreakGlassMark`,
  `SupportGrantState`, `SupportGrant`, `KEY_SETS`, `KeySet`, `KeyVersion`
  (nothing of the key), `CertificateAuthority`, `NewAuthority`,
  `Intermediate`, `ClientCertificateAuthority`, `PasswordPolicy`,
  `SessionPolicy`, `EmailSignIn`, `TextMessages`, `AdministratorSessions`,
  `BreachedPasswords`, `REQUIREMENTS`, `Requirement`, `AssuranceLevel`,
  `LIMITED_ENDPOINTS`, `BOUNDS`, `RequestLimit`, `RequestLimits`,
  `Retention` (with `accountDeletionGraceDays`, sent back in every change),
  `AuditChain`, `AuditExport`, `Found`, `Alert`, `Alerts`,
  `AuditStreamFormat`, `AuditStream` (never its secret),
  `AuditStreamSettings` and `SignedAuditStream`. Issue-191 adds the
  sign-in flow's: `FLOW_ASSURANCES`, `FLOW_REQUIREMENTS`, `FLOW_COMBINERS`,
  `FLOW_LISTS`, `FlowCondition` (a fact, a list of values, all or any of
  some parts, or the opposite of one part), `FlowStep`, `FlowDocument`,
  `FlowVersionName` (a number or `"built-in"`), `Flow`, `FlowPublication`,
  `FlowAuthenticator`, `FlowVersion` (with its `digest`), `FlowProblem`,
  `FlowReport`, `SIMULATED_MEANS`, `FlowCase`, `FlowDecision`,
  `FlowSimulationResult`, `FLOW_COMPARISONS`, `FlowReportOnlyRecord`,
  `FlowReportOnlyResults` and `FlowReportOnlyFilter`; `Permission` has
  `flows:read` and `flows:write`.
  Issue-197 adds
  `DETAIL_LANGUAGES` (`en`, `pt-BR`), `DetailLanguage`, `DetailWords`,
  `DetailsType`, `DetailsTypeSettings`, `DetailValue`, `SummaryPart`,
  `DetailCheck` and `DetailsTypeChoice`; `ApplicationClient` has
  `authorizationDetailsTypes`, and `ClientSettings` has it too, `null` to
  send none, which leaves a changed client's as they are.
- `client.ts:CLAIMS` - the standard claims in the order the console shows
  them: `given_name`, `middle_name`, `family_name`, `nickname`, `gender`,
  `birthdate`, `zoneinfo`, `profile`, `picture`, `website`, `phone_number`,
  and the parts of the address as `address.formatted`,
  `address.street_address`, `address.locality`, `address.region`,
  `address.postal_code` and `address.country`, read from the `address`
  object of the answer's `claims`.
- `hodor-theme.d.ts` - declares the modules `@hodor-theme/hodor.js`
  (`hodorTheme: DefinedTheme`) and `@hodor-theme/hodor.css`; the alias is
  resolved by `../vite.config.ts`.
- `webauthn.ts` - the hosted pages' WebAuthn helpers reduced to answering a
  challenge (`requestOptions`, `answerOf`, `askAuthenticator`, which answers
  `null` when the person cancels), for the step-up dialog.
- `testing.ts`, `setup.ts` - test support only: a scripted `fetch` behind a
  `Client` for tenant `acme`, which keeps what each request sent (its JSON
  read, or the bytes of a file, its `Content-Type`, tag and key), answer
  builders, and a `HTMLDialogElement` stand-in for the test environment.
- `console.css` styles what the console draws beyond Astryx using theme tokens
  only; `layer-rules.css` receives Astryx's layer placement rules from the
  `hodor-layer-rules` plugin of `../vite.config.ts`.
- `showing.tsx:show(path, script)`, `showing.tsx:UNPROTECTED` - test support
  only: the console rendered at an address with a scripted client, and the
  members a client form sends for a client bound to no key, held to no
  profile and encrypted nothing.
- Subdirectories: [messages](./messages/EGM.md) (copy in English and Brazilian
  Portuguese, a file of each for an area of screens, failure text),
  [parts](./parts/EGM.md) (confirmation dialog, the form of a set of
  settings, why a change was refused, identifier, loading state, a secret
  shown once, the step-up dialog, choosing a user or a group by name), [screens](./screens/EGM.md) (the
  registry of screens; the security posture, users, one user, groups, one group, organizations,
  one organization, service accounts and agents, identity providers, one
  provider, applications, one application, one client with its sections and
  claim mappers, the tenant's OAuth settings, client registration, roles and
  permissions, one resource server, policies, one policy version, decisions,
  trust domains, one trust domain, webhooks, one endpoint, audit, custom
  attributes, break-glass accounts, client certificate authorities, signing
  keys, the certificate authority, support grants, the tenant's settings,
  the sign-in flow and one version of it).

## Invariants

- `client.ts:Client.#send` sends `credentials: "same-origin"`,
  `cache: "no-store"` and `redirect: "error"`, and adds the cross-site request
  forgery token as `X-CSRF-Token` on every non-`GET` request once `me()` has
  stored `csrf_token`; `signOut()` clears it.
- `client.ts:Client.#send` sends a request of the console interface only when
  `operations.ts:operationOf` finds it in the catalog, and throws otherwise
  before anything is sent (`/me` and `/step-up` are sent by their own
  methods). It keeps the `ETag` of every answer by the path of the read it
  belongs to: a read's own path, or for a change the read `READ_OF` names,
  filled with the change's values; an answer without a tag forgets it. A
  change sends `If-Match` with the tag held for its read, when one is held;
  a read and a creation send none. Every `POST` sends a new
  `Idempotency-Key` (a UUID); the request sent again after a step-up sends
  the same key and tag. A change refused with `412` is not sent again: the
  screen offers to show the latest.
- `Client` sends JSON, except the bytes of a logo (a `Uint8Array`), sent as
  they are with `Content-Type: image/png`; the console sends no other file.
- `client.ts:Client.#exchange` is `#send` giving the whole answer, its text
  and the file name of its `Content-Disposition`; `exportAuditLog` uses it,
  and its `GET` is in the catalog as the action `exportAuditLog`, so a
  refusal that asks for a step-up is sent again after it as a change is.
- `client.ts:Client.#send` turns a network error into `Failure(null, 0)` and a
  non-success answer into `Failure(code, status, request_id or X-Request-Id)`;
  an answer missing a required field becomes `Failure(null, 502)`.
- `client.ts:Client.me` returns `null` on a 401 (`Failure.signedOut`), and
  `App.tsx:App` then leaves for `signInPath(tenant)`. Other failures show the
  failure banner.
- `client.ts:Client.#send` hands a console request refused with
  `Failure.needsStepUp` to the handler `App.tsx:Frame` registers through
  `handleStepUps`, which shows `parts/StepUp.tsx:StepUp`; requests refused
  together wait for one dialog. When the person proved who they are, it
  reads `/me` for the raised session's token and sends the request once
  more; otherwise the refusal goes to the screen. Without a handler the
  refusal goes through.
- The idle warning is computed from the last answered request of the
  console interface (`client.watchActivity`, kept in a ref so that a request
  does not render the frame again), checked every 15 seconds; nothing is
  sent while nobody uses the console.
- `App.tsx:Frame` renders a screen through `screens/registry.tsx:show` only
  when `screens/registry.tsx:mayOpen(me.permissions, needsOf(screen))`
  (`home` needs nothing; the tenant's settings open with any one of
  `SETTINGS_READS`); a forbidden screen shows the same not-found page as an
  unknown address. `home` goes to the first allowed entry in the order of
  `SECTIONS`: the posture, users, groups, organizations, service accounts,
  agents, custom attributes, identity providers, the sign-in
  flow, applications, OAuth
  settings, client registration, client certificate authorities, roles and
  permissions, policies, decisions, signing keys, certificate authority,
  trust domains, break-glass accounts, support grants, audit records,
  webhooks, tenant settings. A person with
  no allowed entry sees only the no-access notice.
- `App.tsx:Frame` signs out by calling `client.signOut()` and always leaves for
  the sign-in page afterwards, even when sign-out fails.
- `address.ts:placeOf` accepts tenants matching `^[a-z0-9][a-z0-9-]*$`,
  identifiers of the eight-four-four-four-twelve hexadecimal shape,
  lowercased, and numbers of 1 to 19 digits without a leading zero and not
  past 9223372036854775807, kept as text.
- `main.tsx:Console` reloads the page when back or forward lands on another
  tenant or outside the console.

## Side Effects

- Network: every `Client` method calls `fetch` as listed above.
- `main.tsx` reads and writes `window.localStorage` key `hodor-console-mode`
  (dark unless it holds `light`; storage errors ignored), sets
  `document.documentElement.lang`, calls `window.history.pushState` in `go`,
  `window.location.assign` in `leave`, and listens for `popstate`.
- `App.tsx:App` sets `document.title`; `App.tsx:Frame` registers the mod+k
  hotkey and shows toasts when a screen calls `say`.
- `main.tsx` imports global CSS: IBM Plex fonts, Astryx `reset.css` and
  `astryx.css`, `@hodor-theme/hodor.css`, `layer-rules.css`, `console.css`.

## Verification

- Run from `frontend/admin-console`: `npm test` (Vitest: `App.test.tsx`,
  `address.test.ts`, `client.test.ts`, `catalog.test.ts` (every operation of
  `../../crates/protocol-http/openapi/admin-v1.json` is in exactly one of the
  catalog's changes, `READS` and `NOT_IN_THE_CONSOLE`; `READ_OF` matches the
  document's `If-Match` parameters; every `POST` takes an `Idempotency-Key`),
  `clients.test.tsx`, `oauth.test.tsx`, `authorization.test.tsx`,
  `policies.test.tsx`, `directory.test.tsx`, `security.test.tsx`,
  `tenant.test.tsx`, `providers.test.tsx`, `routing.test.tsx` (the screens
  of routing rules and domains against answers written as the server writes
  them), `flow.test.tsx` (the sign-in flow: its screen, the editor, the
  report on the steps, publishing, rolling back, report-only and the
  simulation, Issue-191), `webauthn.test.ts`,
  `messages/messages.test.ts`, `parts/ChooseByName.test.tsx`,
  `details.test.tsx` (the types of authorization details of a resource
  server, and those a client may ask for),
  `screens/PostureScreen.test.tsx`; every operation's place is one of the
  three but the export, the one `GET` an action names),
  `npm run typecheck`, `npm run lint`.
