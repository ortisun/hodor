# screens

## Overview

The screens of the administration console: the security posture, users and one user, groups and
one group, organizations and one organization, service accounts and agents
and one of each with its API keys, identity providers and one provider,
applications, one application with its clients and resource server, one
client with every setting in sections and its claim mappers, the tenant's
OAuth settings, client registration, roles and permissions, one resource
server with its permissions, roles, binding and access control list,
policies and one policy version, the record of decisions, the trust domains
and one trust domain, webhook endpoints and one endpoint with its
deliveries, the audit log with its chain and export, routing rules and one
rule, the tenant's verified domains and one domain, and, from Issue-175,
a person's forms, custom attributes, break-glass accounts, signing keys, the
certificate authority, client certificate authorities, support grants and
the tenant's settings, and, from Issue-191, the sign-in flow and one version
of it with its editor. `registry.tsx` says which screen each address
shows and what it needs. Each screen loads what it shows
through a method of `../client.ts:Client`, gates every button that changes
something with `../actions.ts:may`, and sends dangerous actions through
`../parts/Confirm.tsx:Confirm`. Screens see values, never addresses of the
console interface. A form of settings uses `../parts/SettingsForm.tsx`, and
a form of one entry of a list reads the entry when it opens, so that the
change sends the tag of what the person saw (Decision 0118).

## Interface

- `registry.tsx:SCREENS` - for each screen of `../address.ts`, `needs` (the
  permission to open it, or a list of which any one opens it, read by
  `mayOpen(held, needs)`; `null` for `home`), `under` (the entry of the
  navigation it is selected under: a list for the page of one of its items,
  `authorization` for a resource server, `policies` for a version) and
  `show(screen, props)`. `registry.tsx:needsOf(screen)`,
  `underOf(screen)` and `show(screen, props)` read it; `../App.tsx` uses
  them. New screens: `oauthSettings` and `clientRegistration` need
  `applications:read`, `resourceServer` `roles:read`, `policies` and
  `policyVersion` `policies:read`, `decisions` `decisions:read`; `posture`
  and `auditRecord` (selected under `audit`) need `audit:read`;
  `routingRules` and `routingRule` `identity-providers:read`, `domains` and
  `domain` `domains:read`.

- `shared.tsx:ScreenProps` - what every screen receives: `client`,
  `tenant` (the slug, typed to confirm a level-2 form of the tenant's
  settings), `me`, `text`, `go(screen)` (open another screen in this tab), `path(screen)` (its
  address, for links) and `say(message)` (announce that something was done).
- `shared.tsx:Page` - the frame of a screen: `title`, optional `lead`,
  `above` (breadcrumbs), `actions`, `children`.
- `UsersScreen.tsx:UsersScreen` - the user table, loaded with
  `client.listUsers()`; "load more" calls `client.listUsers(nextCursor)`.
  "Create user" (gated by `may(..., "createUser")`) opens `CreateUser`, which
  calls `client.createUser(email, name)`.
- `shared.tsx:follow(event, go, screen)` - a plain primary click calls `go`;
  one with meta, control or shift, or another button, is left to the browser.
- `names.tsx:NameOf` - a user, group or organization named by identifier: a
  link to its screen showing its name once `client.getUser`, `getGroup` or
  `getOrganization` answers, or the shortened identifier until then or on
  failure. Without `users:read`, `groups:read` or `organizations:read` it
  shows `../parts/Identifier.tsx:Identifier` and asks for nothing.
- `NamedList.tsx:NamedList` - the table of groups or organizations, a page at
  a time, with "load more", and the creating `NamedForm`, then `go` to the new
  one. `GroupsScreen.tsx:GroupsScreen` (`client.listGroups`,
  `client.createGroup`, `createGroup`) and
  `OrganizationsScreen.tsx:OrganizationsScreen` (`client.listOrganizations`,
  `client.createOrganization`, `createOrganization`) configure it.
- `NamedForm.tsx:NamedForm` - name and optional description; when changing,
  disabled until something differs, and says `identifierKept`. A name taken or
  invalid shows on the name field.
- `GroupScreen.tsx:GroupScreen` - one group (`client.getGroup`), its direct
  members a page at a time (`client.listGroupMembers`) and, with
  `roles:read`, the roles it holds (`RoleAssignments` of kind `group`). Change (`NamedForm`,
  `changeGroup`), delete (`Confirm` `deleteGroup`, the name typed, then `go`
  to `groups`), add a member (`AddMember`, `addGroupMember`: kind and
  identifier, refused without asking the server when not an identifier), take
  one out (`Confirm` `removeGroupMember`).
- `OrganizationForms.tsx:treeOf` - units in tree order, siblings by name, with
  their depth and path (`Engineering / Platform`); a unit whose parent is
  unknown is at the top. `UnitForm` (name, kind, parent; changing excludes the
  unit and every unit below it from the parents), `MemberForm` (user
  identifier when putting, and units), `InviteForm` (address, units, language
  of the message).
- `OrganizationScreen.tsx:OrganizationScreen` - one organization
  (`client.getOrganization`), with its logo (`../parts/Logo.tsx:LogoShown`),
  chosen or removed with `organizations:write` (`setOrganizationLogo`,
  `removeOrganizationLogo`, level 1, reading the organization again after);
  its units (`client.listUnits`, indented by
  `data-depth` on `.console-unit`), members a page at a time
  (`client.listOrganizationMembers`) and pending invitations
  (`client.listInvitations`), each loaded on its own. Change, delete (the name
  typed), create, change or delete a unit (the unit's name typed), put a member
  or change their units (`client.putOrganizationMember`), take one out,
  invite (`client.invite`) and withdraw (`client.withdrawInvitation`).
- `UserMemberships.tsx:UserGroups`, `UserOrganizations` - on `UserScreen`, with
  `groups:read` the user's groups (`client.groupsOfUser`), direct or through
  another; with `organizations:read` their organizations
  (`client.organizationsOfUser`) and units, named from `client.listUnits` of
  each organization with units.
- `WorkloadForm.tsx:WorkloadForm` - a service account's or an agent's name
  and owners, a list of people chosen by name through
  `../parts/ChooseByName.tsx`, the current ones named once their user is
  read (`linesOf` stays for the scopes of `ApiKeys.tsx`); `createWorkload` (level 0) or
  `changeWorkload` (level 1, says `workloadKept`). `ofKind(kind, pair)` picks
  the copy of one kind from a pair.
- `WorkloadsScreen.tsx:WorkloadsScreen` - with `kind` `service_account` or
  `agent`, the table a page at a time (`client.listWorkloads(kind, cursor)`),
  with status and the number of owners, and the creating `WorkloadForm`
  (`client.createWorkload`), then `go` to the new one (`screenOf`).
- `WorkloadScreen.tsx:WorkloadScreen` - one workload (`client.getWorkload`):
  its owners by `NameOf`, its API keys (`ApiKeys`), the roles it holds
  (`RoleAssignments` of kind `user`, with `roles:read`). Change
  (`WorkloadForm`), disable (`Confirm` `disableWorkload`, the name typed),
  enable (`enableWorkload`), delete (`deleteWorkload`, the name typed, then
  `go` to the list).
- `ApiKeys.tsx:ApiKeys` - a workload's keys, newest first
  (`client.listApiKeys`), each with `hodor_ak_…` and its last four
  characters, its scopes, status, expiry and last use. `ApiKeyForm` (name,
  scopes one a line, an optional application identifier, a lifetime of 1 to
  365 days, 90 unless changed) calls `client.createApiKey`; a key that works
  and was not replaced is rotated (`Confirm` `rotateApiKey`,
  `client.rotateApiKey`) and revoked (`Confirm` `revokeApiKey`, the key's name
  typed). A new key goes to `../parts/ShownOnce.tsx:ShownOnce` and is
  forgotten when it closes. Making a key is offered only for an active
  workload.
- `WebhookForms.tsx:EndpointForm`, `SubscriptionsForm` - an endpoint's
  address, description and event types, and replacing its event types. The
  catalog comes from `client.listEventTypes`; each type is a checkbox, in the
  groups of the webhooks context (`groupOf`), and the chosen ones are sent in
  the catalog's order.
- `WebhooksScreen.tsx:WebhooksScreen` - the endpoints a page at a time
  (`client.listEndpoints`), and `EndpointForm` (`registerEndpoint`,
  `client.registerEndpoint`); the secret is shown by `ShownOnce`, then `go` to
  the endpoint.
- `WebhookScreen.tsx:WebhookScreen` - one endpoint (`client.getEndpoint`): its
  settings and event types, its secrets in force, and its deliveries a page at
  a time (`client.listDeliveries(id, status, cursor)`) filtered by status.
  Change the event types (`SubscriptionsForm`, `client.replaceSubscriptions`),
  rotate the secret (`Confirm` `rotateEndpointSecret`, the address typed; the
  new secret by `ShownOnce`), remove it (`removeEndpoint`, the address typed,
  then `go` to `webhooks`), deliver a set-aside delivery again (`Confirm`
  `redeliver`, `client.redeliver`). `DeliveryBadge` is a delivery's status.
  `RotateSecretDialog` rotates an endpoint's secret, or with its `action`,
  `title` and `confirmLabel` given, an audit stream's.
- `AlertsScreen.tsx:AlertsScreen` - the security contacts and the five
  alerts (`client.getAlerts`), each with its severity (`SeverityMark` of
  `PostureScreen.tsx`) and whether it is on; one `SettingsForm` of
  `changeAlerts`, level 2 with the slug typed, sends the contacts, one a line
  and at most ten, and the alerts turned off (`client.changeAlerts`).
- `AuditStreamsScreen.tsx:AuditStreamsScreen` - the streams
  (`client.listAuditStreams`), and the `SettingsForm` of `makeAuditStream`,
  level 2 with the slug typed: the format, the address, a description and,
  for syslog, a certificate authority. A stream of JSON lines' secret is
  shown by `ShownOnce`, then `go` to the stream. `AuditStreamBadge` is a
  stream's status, a failing one with since when.
- `AuditStreamScreen.tsx:AuditStreamScreen` - one stream
  (`client.getAuditStream`): its settings, its delivery with the last error
  of a failing one, and for JSON lines its secrets in force. Try now
  (`Confirm` `retryAuditStream`), rotate the secret of JSON lines
  (`RotateSecretDialog`, the address typed, the new one by `ShownOnce`),
  remove it (`removeAuditStream`, the address typed, then `go` to
  `auditStreams`).
- `TrustDomainForm.tsx:TrustDomainForm` - adds a trust domain (`current`
  `null`: name, `addTrustDomain`, level 1) or replaces the source of one (no
  name, which never changes; `replaceTrustDomain`, level 1). The source is a
  `RadioList` of `bundle_endpoint` (an address), `uploaded` (the bundle in a
  text area, refused with `text.bundleNotJson` without asking the server when
  it is not JSON) and `mesh` (nothing more); `submit(name, settings)` gets a
  `TrustDomainSettings`. It says the consequence before its button, and
  replacing a `mesh` trust domain with `mesh` is not offered.
- `TrustDomainsScreen.tsx:TrustDomainsScreen` - the trust domains a page at a
  time (`client.listTrustDomains`), each with its name as a link, its
  source, `BundleStatus` and when the bundle changed, or that the mesh checks
  its workloads, and its last refresh: when it was fetched, since when and
  why it fails, when it is fetched next; replaced by hand for `uploaded`,
  nothing to fetch for `mesh`. "Add trust domain" (`addTrustDomain`) opens
  `TrustDomainForm` (`client.addTrustDomain`), then `go` to the new one.
- `TrustDomainsScreen.tsx:BundleStatus` - a badge: no bundle (`mesh`), fetching
  fails (a refresh with `failingSince`), or in force.
  `TrustDomainsScreen.tsx:bundleFailure(code, text)` - the code of why a fetch
  fails, in words from `text.bundleFailures`, or the code itself when unknown.
- `TrustDomainScreen.tsx:TrustDomainScreen` - one trust domain
  (`client.getTrustDomain`): its identifier, name, source with its sentence,
  bundle endpoint address; the bundle in force summarized (sequence number,
  refresh hint by `lifetime`, how many authorities for X509-SVIDs and for
  JWT-SVIDs, when it changed), or `text.meshLead` for `mesh`; for a bundle
  endpoint, its refresh (last fetch that read, next fetch, and while failing
  since when and why). Replace the source (`TrustDomainForm`,
  `client.replaceTrustDomain`, the answer replaces the shown value) and
  remove it (`Confirm` `removeTrustDomain`, the name typed, then `go` to
  `trustDomains`), both gated by `may(..., "replaceTrustDomain")`.
- `routing.tsx` - what the screens of routing rules and domains share:
  `useIfAllowed(me, permission, load)` (what a screen reads beside its own
  answer only when the person holds the permission: the providers, the
  applications and the domains for their names and states; `null` while it
  waits, without the permission, or on a failure), `inOrderTried(rules)`
  (the rules of applications first, then the tenant's, each in the server's
  order), `domainsByName`, `routes(domain)` (`verified` or `failing`),
  `providerName` and `applicationName` (the alias or identifier when the
  name cannot be read), `DomainState` (a domain's state, or that it is not
  claimed, with "routes nothing" when it does not route) and
  `sentenceOf(rule, providers, applications, text)` (whom the rule sends
  where, then whether they can still use Hodor's own ways).
- `RoutingRulesScreen.tsx:RoutingRulesScreen` - the rules
  (`client.listRoutingRules`) in the order they are tried: name as a link,
  priority, application (every sign-in, its name with `applications:read`,
  else its identifier), domains, each marked "routes nothing" when the
  tenant does not hold it verified (only with `domains:read`), networks,
  providers by name, and whether Hodor's own ways are allowed. "Add a rule"
  (`addRoutingRule`) opens `RoutingRuleForm`, then `go` to the new rule.
- `RoutingRuleForm.tsx:RoutingRuleForm` - adds a rule (`current` `null`,
  `addRoutingRule`) or replaces every part of one (`replaceRoutingRule`),
  both level 1: name, priority (100 when added), the application (a
  `Selector` of every sign-in and the tenant's applications, or the
  identifier typed without `applications:read`), domains, networks and
  provider aliases one a line, and a `Switch` for Hodor's own ways. Before
  its button, `sentenceOf` the rule as typed: whom it sends where and, when
  own ways are off, that they can no longer sign in with a password, a
  passkey, or a code or a link by email. Every rule of a part is the
  server's.
- `RoutingRuleScreen.tsx:RoutingRuleScreen` - one rule
  (`client.getRoutingRule`): its sentence as the lead; what it matches
  (identifier, priority, application as a link, each domain with
  `DomainState` and a link to its page, networks, times) and what it
  chooses (providers in order, each a link, one not enabled marked as left
  out, and Hodor's own ways in words). Change it (`RoutingRuleForm`,
  `client.replaceRoutingRule`, the answer replaces the shown rule; a `412`
  offers the latest) and remove it (`Confirm` `removeRoutingRule`, level 2,
  the name typed, then `go` to `routingRules`).
- `DomainsScreen.tsx:DomainsScreen` - the tenant's domains
  (`client.listDomains`) by name: `DomainStatus`, `LastCheck` and
  `nextCheck`. "Claim a domain" (`claimDomain`, level 0, a `SettingsForm`
  with the name) `go`es to the claimed domain, whose page shows its record.
  `DomainStatus` is a badge of `verified`, `failing` or `unverified`;
  `LastCheck` what the last check found in words from `text.checkOutcomes`
  and when, or that it was never checked; `nextCheck` when the worker checks
  it next, or that an unverified one is checked only when someone verifies
  it. Above the table, the tenant's host (`client.getHost`, `HostCard`): its
  name, its issuer and the name to point it at, each with a button that
  copies it (`Copyable`, exported for `DomainScreen`), its discovery address
  and when it was made, or that it has none, or that the installation
  offers none; the host's domain carries a "Host" badge in the table.
  "Remove the host" (`Confirm` `removeHost`, level 3, the host's name
  typed) sends `DELETE /host` with the read's tag.
- `DomainScreen.tsx:DomainScreen` - one domain (`client.getDomain`): its
  state in a sentence as the lead; the `TXT` record to publish, its name and
  value each whole with a button that copies it (`useClipboard`); its
  state, claimed and verified times, `LastCheck`, since when its record is
  not found and since when its lookups fail, when it lost its verification,
  and `nextCheck`; with `identity-providers:read`, the routing rules that
  name it, each a link. "Verify now" (`verifyDomain`, level 0,
  `client.verifyDomain`) replaces the shown domain and says what the check
  found; "Release the domain" (`Confirm` `releaseDomain`, level 3, the name
  typed) then `go`es to `domains`. It says whether the domain is the tenant's
  host, and, for a verified domain that is not, while the installation
  offers hosts, "Make it the tenant's host" (`Confirm` `makeHost`, level 3,
  the name typed, not destructive) says that applications get a second
  issuer, that passkeys and security keys are registered again there and
  that a current host is replaced, shows the name to point it at, and sends
  `PUT /host` with `{ domain_id }` and the read's tag.
- `names.tsx:PrincipalOf` - on `ClientScreen`, the workload a client acts as:
  asked as a service account, then as an agent, and shown as a link with its
  name; without `workloads:read`, the identifier.
- `UsersScreen.tsx:nameOf`, `UsersScreen.tsx:StatusBadge` - a user's list name
  (display name, then primary identifier, then `text.unnamed`) and status badge.
- `AuthorizationScreen.tsx:AuthorizationScreen` - roles and permissions at
  `/authorization`: the resource servers (`client.listResourceServers`),
  each a link to its page, the roles (`client.listRoles`) and the engines
  (`client.listBindings`, with `bindings:read`). Change a role (`RoleForm`,
  the role read first with `client.getRole`) and "Give a role"
  (`GiveRoleForm`). Policies and decisions have screens of their own.
- `ResourceServerScreen.tsx:ResourceServerScreen` - one resource server
  (`client.getResourceServer`), with a link to its application and its name
  and scopes changed (`ResourceServerForm`). Its permissions
  (`client.listPermissions`; declare, `declarePermission`; remove,
  `Confirm` `removePermission`, the permission typed), its roles (those of
  `client.listRoles` of its audience; define or change in `RoleForm`, the
  role read first; remove, `Confirm` `removeRole`, the role typed),
  `BindingSection`, `AccessEntries` and, with `applications:read`,
  `DetailsTypes`. `ResourceServerSection.tsx:Section` is the frame of each
  part.
- `DetailsTypes.tsx:DetailsTypes` - the types of authorization details of a
  resource server (Issue-197): a table of each type, its name and summary
  in each language as text and its schema folded in a `details` element;
  register or change in `DetailsTypeForm` (the type, only when
  registering; the name and the summary in English and, both or neither,
  in Brazilian Portuguese; the schema as JSON in a text area, refused as
  not JSON or not an object before sending; the server's refusal, with the
  JSON pointer of its `detail`, shown in the form), the type read first for
  a change, whose `PUT` sends its tag; check a sample detail in `CheckForm`
  (`checkDetailsType`), which shows the summary of each language as the
  consent page would, words as text and each value in a `q` of its own, or
  the first failure by its pointer and reason; remove, the type read first,
  with a `Confirm` (`removeDetailsType`) that says every client allowed it
  loses it.
- `RoleForm.tsx:RoleForm` - a role's description, permissions one a line as
  `name` or `name if condition` (`permissionLines`, `readPermissionLines`)
  and included roles one a line as `<audience>#<role>` (`reference`,
  `readIncludes`, the first wrong line refused before sending), saved with
  `client.defineRole`; a `412` offers the latest.
- `BindingSection.tsx:BindingSection` - the binding of a resource server
  (`client.getBinding`, `null` shows it is not bound): bind or change
  (`BindingForm`, `bind`: engine, time limit 1 to 5000 milliseconds, 200
  unless changed, sensitive, trust asserted, actions allowed when the engine
  fails, with a warning when any is), remove (`Confirm` `unbind`, the
  audience typed).
- `AccessEntries.tsx:AccessEntries` - a resource server's access control list
  a page at a time (`client.listAccessEntries`), filtered by resource
  identifier and principal; "Grant access" (`GrantForm`, `grantAccess`,
  among the declared permissions); remove reads the entry
  (`client.getAccessEntry`), then `Confirm` `removeAccessEntry`.
- `GiveRoleForm.tsx:GiveRoleForm` - gives a role (`giveRole`, level 3, the
  role's name typed): the principal's kind and identifier, or fixed when
  `principal` is given, a role of `client.listRoles`, where (the whole
  tenant, an application of `client.listApplications`, or an organization),
  and valid from and until; a role of `hodor:admin` warns that it makes an
  administrator.
- `RoleAssignments.tsx:RoleAssignments` - the roles a user, a client or a
  group holds (`client.listAssignments(kind, id)`), with where each applies,
  an application or an organization; each taken away with
  `client.revokeAssignment` behind `Confirm` `revokeRole`, the role's name
  typed, and "Give a role" (`GiveRoleForm` for this principal). Shown on
  `UserScreen`, `ClientScreen`, `WorkloadScreen` and `GroupScreen` with
  `roles:read`.
- `OAuthSettingsScreen.tsx:OAuthSettingsScreen` - the tenant's OAuth settings
  at `/oauth-settings`, four `SettingCard`s each read on its own: pushed
  authorization requests (`client.getPushedRequests`; lifetime 10 to 600,
  required), DPoP nonces (`client.getDpop`), session management
  (`client.getSessionManagement`) and backchannel authentication
  (`client.getBackchannelAuthentication`; enabled, lifetime 10 to 600,
  interval 5 to 60, the least an approval reaches, email, what a device
  service may vouch for). Each "Change" opens a `SettingsForm`; pushed
  requests, DPoP and backchannel authentication are level 2, the tenant's
  slug typed, session management level 1. Turning off required pushing or
  nonces warns in the form.
- `OAuthSettingsScreen.tsx:SettingCard`, `within(typed, least, most)`,
  `yesOrNo(value, text)` - a card of one set of the tenant's settings with
  its loading state and "Change", whether a typed whole number is in its
  bounds, and Yes or No: kept for the tenant settings of Issue-175.
- `ClientRegistrationScreen.tsx:ClientRegistrationScreen` - client
  registration at `/client-registration`: its settings
  (`client.getClientRegistration`; `RegistrationForm`,
  `changeClientRegistration`, level 2, the tenant's slug typed; an
  application among those that are not first party, ways, the most clients,
  and the policy), its initial access tokens
  (`client.listInitialAccessTokens`; `TokenForm`, `makeInitialAccessToken`,
  name, lifetime 1 to 2160 hours, 168 unless changed, 1 to 1000
  registrations, the token shown once by `ShownOnce`; revoke reads the token
  first, then `Confirm` `revokeInitialAccessToken`) and the issuers of
  software statements (`client.listStatementIssuers`; `IssuerForm`,
  `addSoftwareStatementIssuer`, keys as a JSON array or a key set address,
  keys that are not one refused before sending; remove reads the issuer
  first).
- `PoliciesScreen.tsx:PoliciesScreen` - policies at `/policies`: what is
  published (`client.policyStatus`: the revision, its version, when, each
  instance and its last error, whether activation is pending), the versions
  newest first (`client.listPolicyVersions`) with `StateBadge`, who wrote
  each, tenant or operator, and when, and "Draft a version" (`PolicyEditor`,
  `draftPolicyVersion`, then `go` to the version). It says that publishing is
  done with `hodor-cli`.
- `PolicyEditor.tsx:PolicyEditor` - one text area for each file, with its
  path, in a fixed-width font (`.console-editor`), without spelling
  correction, where Tab inserts two spaces; files added and removed; saved
  with `client.draftPolicyVersion`.
- `PolicyVersionScreen.tsx:PolicyVersionScreen` - one version at
  `/policies/{number}` (`client.getPolicyVersion`): its files, state, digest
  and report (problems with file and line, code and message; tests with
  package, name, whether they passed and their error). "Check" and "Test"
  (`checkPolicyVersion`), "Simulate" (`PolicySimulationForm`,
  `simulatePolicyVersion`), "Read again" (the version and the simulation,
  `client.getSimulation`; nothing polls), "Draft from this version"
  (`PolicyEditor` with its files), and for a `tested` version the command
  `hodor-cli policy publish --tenant <tenant> --version <number>` with a copy
  button; no publish button (Decision 0118).
- `PolicySimulationForm.tsx:PolicySimulationForm`, `inputsIn(typed)` - a
  resource server and inputs typed as a JSON array of 1 to 100 objects,
  refused before sending otherwise; `client.simulate`.
- `DecisionsScreen.tsx:DecisionsScreen` - the record of decisions at
  `/decisions` (`client.listDecisions(filter, cursor)`, a page at a time),
  filtered by from, until, effect, resource server, and subject kind and
  identifier; a decision opens whole (its input after the masks, the masks
  that erased something, reason, engine, policy version, duration). The
  settings (`client.getDecisionLog`) are changed in `DecisionLogForm`
  (`changeDecisionLog`, level 2, the tenant's slug typed: mode, the share of
  allows kept for `sampled` only, masks one a line, 1 to 400 days).
- `UserScreen.tsx:UserScreen` - one user, loaded with `client.getUser(id)`;
  sessions loaded with `client.listSessions(id)`. "Suspend user"
  (`suspendUser`) calls `client.suspendUser(id, reason)`; "End session"
  (`endSession`) calls `client.endSession(sessionId)`; both go through
  `Confirm`. With `credentials:read` it shows the user's factors from
  `client.listFactors(id)`; with `credentials:write` (`removeFactor`, level 2,
  the typed primary identifier) it removes the application, the HOTP token
  (`removeHotp`, `client.removeHotp`), a key or the recovery codes, and the
  dialog says when it is the last second factor and that no session ends.
  The factors show whether an HOTP token is in use (`noHotpOffered` when the
  installation offers none) and the end of the phone number with whether it
  counts as a second factor. The identifiers show a phone number labelled
  `phoneNumber`, verified; with `users:write`, "Remove the phone number"
  (`removePhoneNumber`, level 2, the address typed) calls
  `client.removePhoneNumber(id)` and reads the person again; its dialog says
  the number no longer signs in nor receives codes and that only the person
  adds one again, and, when the number counted as the last second factor,
  that the recovery codes go too. With no number the card says
  `phoneOnlyThePerson`: there is no form to add one (Issue-190). The typed
  confirmation and the name of the page are never the phone number. A card `standardClaims` lists the person's standard
  claims that have a value, each labelled `text.claimLabel(claim)`, the
  telephone number with a badge `verified` or `notVerified`; with none it
  says `noStandardClaims`. The console shows them and does not change them.
  A deletion the person asked for shows as a warning banner
  `deletionAskedFor(moment(deletionDueAt))`. With `users:export`, "Download
  the person's data" (`downloadUserData`) calls `client.exportUser(id)`,
  whose refusal for want of a recent sign-in the client's step-up handles,
  and saves the answer with `../parts/download.ts:saveFile` as
  `hodor-{tenant}-{id}.json`, then says `userDataDownloaded(file)`; a
  failure shows through `FormFailure`. It is a read, not an action of the
  catalog: no `Confirm`.
- `ProvidersScreen.tsx:ProvidersScreen` - the identity provider table, loaded
  with `client.listProviders()`; "Add provider" (`addProvider`) opens
  `ProviderForm`, which calls `client.addProvider(added)`.
- `ProvidersScreen.tsx:ProviderStatus` - a badge, success when `enabled`.
- `ProviderScreen.tsx:ProviderScreen` - one provider, loaded with
  `client.getProvider(id)`. All its buttons are gated by `changeProvider`:
  change settings (`client.changeProvider`), replace the client secret
  (`Confirm` with `replaceClientSecret`, `client.replaceClientSecret`; for
  Apple, "Replace the key" takes the key identifier and the `.p8` file
  together), disable
  (`Confirm` with `disableProvider`, `client.disableProvider(id, policy)`,
  the policy chosen in a `RadioList`, the provider's `onDisable` first) and
  enable (`Confirm` with `enableProvider`, `client.enableProvider`). It
  shows the automatic linking domains, each a link to its domain with
  `domains:read` and marked "links nothing yet" when the tenant does not
  hold it verified; the precedence of each field the provider gives; the
  group mappings, each group by name, read with `client.getGroup(id)` with
  `groups:read`, and a link to it; and the disable policy. While
  `policyRun` is not `null` it shows `PolicyRunBanner` and reads the
  provider again every ten seconds.
- `ProviderLifecycle.tsx` - what the form and the page share of a provider's
  lifecycle (Issue-184): `linkingAbsence(kind, anyTenant)` and
  `groupsAbsence(kind, anyTenant)` (the key of the sentence that says why a
  kind takes no automatic linking or no group, or `null`),
  `takesPrecedence(kind)` (every kind but Apple),
  `precedenceFields(kind, claimAttributes, customAttributes)` (the fields a
  kind gives, `address` whole, `custom_attributes.<name>` for each custom
  attribute), `precedenceLabel`, `personEdits` (the name and the standard
  claims, and a custom attribute editable by the person),
  `precedenceOf(choices, fields)` (the fields still given, `once` left out),
  `samePrecedence`, `domainsOf` (lowercased, without a final dot, each once),
  `MappingRow`, `rowsOf`, `mappingsOf` (rows without a claim, a value or a
  group left out, the value kept exactly), `sameMappings`, and the parts
  `AbsentPart`, `LinkingMarks`, `AutomaticLinkingField`, `PrecedenceField`,
  `GroupMappingsField` (read only without `groups:write`; a group chosen
  with `ChooseByName`), `DisablePolicyField`, `MappingLine` and
  `PolicyRunBanner`. The form's fields are memoized, so that typing
  elsewhere in the form does not draw them again.
- `ProviderForm.tsx:ProviderForm` - the dialog to add a provider or change one;
  `ProviderForm.tsx:scopesOf` splits typed scopes on whitespace,
  `ProviderForm.tsx:tenantsOf` splits typed Microsoft tenant identifiers on
  whitespace and commas, in lowercase, and `DEFAULT_SCOPES` gives each kind
  the server's own default scopes. For Apple it asks the Services ID, the
  team and key identifiers and the `.p8` file, read with `File.text()` into
  the secret's state; for Microsoft the organizations let in, one a line, or
  "Let in any organization", which shows a warning and turns trusting
  addresses off and disables it. Every kind then has the four parts of
  `ProviderLifecycle.tsx`, each absent with its sentence for a kind that
  does not take it. It takes `me`, for the schema (`users:read`), the
  domains (`domains:read`) and whether it may send group mappings
  (`groups:write`), and `groupNames` from the page. Adding sends
  `automatic_linking_domains` and `precedence` for the kinds that take them,
  `group_mappings` only with `groups:write`, and `on_disable` always;
  changing sends each only when it changed, and an empty list to take away
  domains or mappings from a Microsoft provider turned to any organization.
- `ApplicationsScreen.tsx:ApplicationsScreen` - the application table, loaded
  with `client.listApplications()`; "Register application" (`addApplication`)
  opens `ApplicationForm`, which calls `client.addApplication(settings)`, then
  `go` to the new application.
- `ApplicationForm.tsx:ApplicationForm` - name and first party; says before its
  button whether people will be asked for consent (`consentSkipped`,
  `consentAsked`). When changing, it is disabled until something differs.
- `ApplicationScreen.tsx:ApplicationScreen` - one application, its clients and
  its resource server, loaded together with `client.getApplication(id)`,
  `client.listClients(id)` and `client.listResourceServers()` (the one whose
  `applicationId` is this one), with a link to the resource server's page
  for those with `roles:read`. Change (`changeApplication`), disable (`Confirm`
  with `disableApplication`, the name typed), enable (`enableApplication`),
  create a client (`ClientForm`, `client.addClient`) and register or change the
  resource server (`ResourceServerForm`).
- `ClientForm.tsx:ClientForm` - the general settings, to create a client or
  change one, given the `Client` to read the tenant's types of
  authorization details with (`client.allDetailsTypes`), which "Authorization
  details types it may ask for" offers as checkboxes, each type's English
  name and resource server, with any the client has that the list lacks;
  not shown for a client that registered itself; the list is sent only
  once read and when it names a type or the client had one: name, type (only when creating), method (a `RadioList` of the
  confidential methods, `client_secret_basic`, `client_secret_post`,
  `private_key_jwt`, `self_signed_tls_client_auth` and those of a workload's
  identity, each with its sentence from `text.methodHints`; not for a public
  client), grants (`client_credentials`, the backchannel authentication grant
  and the token exchange grant not offered to a public client; the JWT bearer
  grant, `JWT_BEARER_GRANT`, offered only to a confidential client without
  "Acts as" or a security profile, and, once chosen, `text.jwtBearerGrantHint`
  beside it: the client presents only the assertions of the issuers that list
  it), redirect
  addresses one per line (`linesOf`), addresses after signing out, the
  front-channel logout address with, once one is written, a `Switch` for
  `frontchannelLogoutSessionRequired`, scopes separated by spaces, the
  algorithm of signed introspection answers (not for a public client), and
  whether access tokens are bound to the certificate (not for
  `linkerd_identity`). A method of a workload's identity (`spiffe_jwt`,
  `spiffe_x509`, `tls_client_auth`, `linkerd_identity`) asks for the
  workload's identifier, refused with `text.principalNotAnIdentifier` without
  asking the server when it has not the shape of one, and for the identity
  it takes: the SPIFFE identifier, the Linkerd identity, or for
  `tls_client_auth` one of those or a subject value of its certificate, one
  of the five members of RFC 8705 with its value (`tlsSubject`), which is no
  workload. Any other confidential client may be given "Acts as", optional;
  emptied, it removes the principal a client had. Creating a client of a
  secret asks how many days its first secret lives, 365 unless changed, sent
  only when changed. `submit(type, settings)` returns a promise; a failure it
  throws is shown and the form stays open.
- `ResourceServerForm.tsx:ResourceServerForm` - audience (fixed when changing),
  name and scopes one per line as `name description` (`definedScopesOf`,
  `writtenScopes`).
- `ClientScreen.tsx:ClientScreen` - one client, loaded with
  `client.getClient(id)`: its identifier whole, the General section (the
  settings of `ClientForm`), `ClientSections`, `ClaimMappers`, secrets by
  identifier and expiry, and keys for any confidential client. Change
  (`ClientForm`, `client.changeClient`), give a new secret (`Confirm` with
  `rotateSecret`, the name typed, with its lifetime, 1 to 730 days, 365
  unless changed, and the days the previous one keeps working, 0 to 30, 7
  unless changed; `client.rotateSecret`), end a secret (`revokeSecret`, the
  name typed), add a key (`KeyForm`, `client.addKey`), remove a key
  (`removeKey`), disable (`disableClient`, the name typed) and enable
  (`enableClient`). After a change the client is read again in place.
- `ClientSections.tsx:ClientSections` - the sections of a client, each shown
  and changed in a `SettingsForm` of `changeClient` that sends only its
  fields through `client.changeClientSection`: Sign-in (response types, the
  mark for access tokens through the browser with its scopes, PKCE, subject
  type and sector address, the defaults of a sign-in), Signatures and
  request objects, Back-channel logout, Token lifetimes (five, consent
  among them), Backchannel authentication (for a client with
  `BACKCHANNEL_GRANT`), Token exchange (for a client with `EXCHANGE_GRANT`,
  the rules one a line as `<subject audience> => <audience>`, `rulesIn`),
  and Registration, read-only, for a client that registered itself. A `412`
  offers to read the client again.
- `ClaimMappers.tsx:ClaimMappers` - a client's claim mappers
  (`client.listClaimMappers`): add (`ClaimMapperForm`, `addClaimMapper`),
  change and remove, each reading the mapper first (`client.getClaimMapper`)
  so the change sends its tag (`changeClaimMapper`; `Confirm`
  `removeClaimMapper`). The source is an attribute of the person (18), a
  custom attribute, the groups, membership of one group, the organization's
  identifier or name, or a constant typed as JSON, refused before sending
  when it is not.
- `AuditScreen.tsx:AuditScreen` - the audit record table, loaded with
  `client.listAuditRecords(filter)`, filtered by actor, action, target,
  client, address, since and until, oldest or newest first; "load more"
  passes the same filter and `nextCursor`; each record shows its client and
  address, and opens a read-only dialog with its details, previous hash and
  hash. With `opened`
  (the `auditRecord` screen, `/audit/{number}`), it also reads that record
  with `client.getAuditRecord(sequence)` and opens its dialog, or says the
  log no longer has it (`recordNotFound`); closing the dialog then goes to
  `audit`.
- `PostureScreen.tsx:PostureScreen` - the security posture, the landing
  screen for `audit:read`: `client.getPosture()` (the score as a ring with
  its text, its trend over 30 days as a line beside the first and last
  scores in words, the counts by severity and accepted, when it was
  computed), `client.listFindings()` (in the server's order, each with its
  severity as a shape and a word, its check and what to do from
  `postureChecks` and `postureFixes`, the server's summary, its object linked
  to the user, client or provider screen when the person may open it, since
  when and who set it; an accepted one dimmed with `.console-finding--accepted`,
  its reason, when its acceptance ends and who accepted it),
  `client.listSignals()` (one tile per signal with its total, a line of its
  25 hours as an image with a text alternative, and the rate of failed
  sign-ins), `client.listChanges()` (action, actor and time, each linking to
  `auditRecord`). Each part loads and fails on its own; "Read again" reads
  all four, and nothing is polled. "Accept the risk" (`acceptFinding`, level
  2) is `Confirm` with the reason, 1 to 500 characters once trimmed, and the
  days, 1 to 90, 7 unless changed, then `client.acceptFinding`; the step-up
  the server asks for is the frame's, through the client. "Withdraw"
  (`withdrawAcceptance`, level 1) is `Confirm`, then
  `client.withdrawAcceptance`. Both read the posture and findings again.

- Issue-175 (Decision 0120):
  - `PersonForms.tsx` and `PersonSections.tsx` - the forms and cards of a
    person's page (profile, address, temporary password, claims, custom
    attributes, consents, the break-glass mark), shown only for a person
    who is not Deleted and only with the action's permission; Remove is never
    offered on one's own page. `MarkDialog` reads the mark before each
    change so it is sent with its tag.
  - `CustomAttributesScreen.tsx:CustomAttributesScreen` - the schema; a
    change starts from a read of the attribute and offers neither its name
    nor its type; a yes-or-no attribute that is not required is a choice of
    yes, no or no value.
  - `BreakGlassAccountsScreen.tsx:BreakGlassAccountsScreen` - the marks,
    oldest first, marked, marked again and unmarked through `MarkDialog`,
    the person chosen by name.
  - `KeysScreen.tsx:KeysScreen` - the key sets, nothing of a key; rotates a
    signing or encryption set and revokes a version with the tenant's slug
    typed and the tag of the set's read, and reads the set again after.
  - `CertificateAuthorityScreen.tsx:CertificateAuthorityScreen`, `Pem`,
    `certificatesIn` - creates the authority, installs an intermediate
    authority's certificate, removes it, and signs, shows and withdraws
    intermediates, each change with the tag of its read.
  - `ClientCertificateAuthoritiesScreen.tsx:ClientCertificateAuthoritiesScreen`
    - adds authorities for client certificates, and reads one whole before
    removing it with its name typed.
  - `SettingsScreen.tsx:SettingsScreen` - one `SettingCard` per document of
    the tenant's settings the person may read, each replaced whole from its
    own form at its action's level; the screen opens with any one of
    `SETTINGS_READS` (`users:read`, `assurance-levels:read`,
    `applications:read`, `audit:read`, `branding:read`), which `registry.tsx`
    and `../App.tsx` use as its `needs`. With `branding:read`,
    `BrandSetting` shows the brand (Decision 0129): its name, default
    language, message of the sign-in page in each language, Hodor's or the
    tenant's colors, each written beside a `Swatch`, and the logo. Change
    opens `BrandForm` (`changeBranding`, level 1), which sends the brand
    whole: a name of 1 to 100 characters, messages of at most 300 on one
    line, an empty one left out, and, when "Use the tenant's colors" is on,
    six colors written `#rrggbb` (`themeWritten`), starting from the Hodor
    theme's own; a refusal of the server names the pair of colors it
    refuses. "Choose a logo" and "Remove the logo" (`setLogo`,
    `removeLogo`, level 1) read the brand again after. The card of text
    messages (`changeTextMessages`, level 2, slug typed, Issue-190) reads
    `client.getTextMessages()` with `client.getSecondFactorRequired()`; its
    form has a switch for phone numbers, one for signing in and one for the
    second factor, the two uses disabled and turned off while phone numbers
    are off, and the country calling codes, one field each, added and
    removed, ready when `countriesReady` (1 to 3 digits, each once, at most
    50, at least one while phone numbers are on). Turning signing in on
    warns `textSignInOnWarning`; turning the second factor off while the
    tenant requires one warns `textSecondFactorOffWarning`.
  - `SupportGrantsScreen.tsx:SupportGrantsScreen` - the grants asked of the
    tenant, those waiting first; one is read whole before Approve (level 2,
    slug typed), Deny or End.
  - `AuditScreen.tsx:AuditScreen` also shows the chain's head and last cut
    and exports a run (`exportAuditLog`, level 2, slug typed, sequences kept
    as text), handed to the browser by `../parts/download.ts:download`.
  - `ProviderForm.tsx:ProviderForm` adds a provider of any kind, asking the
    kind first, and changes one without its alias, kind or secret;
    `ProviderScreen.tsx` shows each kind's own settings and never a secret.
  - The members of groups and organizations, the owners of workloads and a
    user or group principal of a role are chosen by name; rotating an API
    key asks its lifetime and the days the previous key keeps working, and
    rotating an endpoint's secret the hours the previous one keeps signing,
    0 to 168.

- Issue-191 (the sign-in flow, docs/architecture/admin-console.md, "The flow
  editor"); both screens need `flows:read` and sit under the sign-in flow in
  Access:
  - `flow.tsx` - what the flow's screens share: `versionName` (a number as
    "Version N", or the built-in flow), `useNaming(client, me, document)`
    (the names of the applications and groups a document names, read only
    with `applications:read` and `groups:read`, the identifier otherwise),
    `conditionSentence` (a condition in words), `stepTitle`,
    `requirementSentence`, `problemsByKey` (the report's problems by the key
    of their step; a problem without a step is the whole version's),
    `Problems` (each problem as a banner: its severity and its code in
    words, the server's sentence beneath), `VersionBadges` and `FlowInWords`
    (a document read only: its steps, conditions, substitutes and
    alternatives in words).
  - `FlowScreen.tsx:FlowScreen` - the flow (`client.getFlow`): the version
    in force, or the built-in flow, in words (`getBuiltInFlow` or
    `getFlowVersion`); while a version runs in report-only, its end, what it
    recorded (`flowReportOnlyResults`, filtered by comparison and by
    application, with "Load more") and a link to it; the publications and
    the versions, each paged with "Load more". "Draft from the built-in
    flow" and "Draft from version N" (`draftFlowVersion`) `go` to the new
    draft; "Roll back" (`RollBackDialog`) is offered only once something was
    published.
  - `FlowVersionScreen.tsx:FlowVersionScreen` - one version
    (`client.getFlowVersion`) with its report (`getFlowReport`): its state,
    who drafted it and when, the report's counts, the whole version's
    problems, then the steps. A draft, for a person with `flows:write`, is
    edited in `FlowEditor` (the authenticators read with
    `flowAuthenticators`); any other version is shown with `FlowInWords`.
    Its actions, each gated by `may`: Simulate, Run in report-only or End
    report-only, Publish, Draft from this version and Remove the draft. When
    the report has errors, Publish and Run in report-only are disabled and a
    banner says why; the draft is kept.
  - `FlowEditor.tsx:FlowEditor` - a draft as a form: one card per step,
    numbered, each with the authenticator, or the name and options of a
    choice (`CheckboxList`, in the order they were checked), its
    requirement (a choice can only be optional or conditional), its
    condition (`ConditionField`), its substitutes, the report's problems for
    its key, Move up, Move down (the focus stays on the moved button) and
    Remove. "Add a step" offers only the authenticators used as a step that
    the tenant offers, and a choice of second factors; an authenticator the
    tenant does not offer is noted on its card. The alternatives are cards
    with Remove and "Add an alternative". "Save the draft"
    (`changeFlowVersion`, level 0) sends the document whole and reads the
    report again; a `412` offers the latest.
  - `FlowCondition.tsx:ConditionField` - a condition built from parts: a
    fact, a list of addresses (ranges one a line), of applications (a
    `Selector`, or the identifier typed without `applications:read`) or of
    groups (chosen by name), all or any of some parts, or the opposite of
    one part, nested at most three deep; the sentence it makes is shown
    beneath.
  - `FlowSimulation.tsx:FlowSimulationForm`, `SimulationResults` - simulates
    a version (`simulateFlowVersion`, level 0): its lead says it changes
    nothing; 1 to 20 cases, each a person of the tenant chosen by name or a
    person described by the means they have and their groups, an
    application, an address, the levels asked for and whether it is a
    step-up. The results show each case's decision under the version and
    under the flow in force side by side, marked when they differ.
  - `FlowDialogs.tsx` - `PublishDialog` (level 3: reads the report again,
    an error blocks it, then the warnings and the administrators who could
    not sign in under the version, by name, before the tenant's slug is
    typed; sends the digest of the version read), `RollBackDialog` (level 2:
    the version to put back, the one before the current publication unless
    another is chosen, named in a sentence; the slug typed),
    `ReportOnlyDialog` (level 1: days, 1 to 30, 7 unless changed, with what
    it records, that it changes no sign-in, and that the version can no
    longer change) and `EndReportOnlyDialog` (level 1, what was recorded is
    kept).

## Invariants

- A button that changes something renders only when
  `may(me.permissions, action)` holds; `AuditScreen` changes nothing and has no
  gates.
- A form of one entry of a list (a claim mapper, a role, an entry of an
  access control list, an initial access token, an issuer of software
  statements) reads the entry before its change is sent, so the change sends
  the tag of that read. A change refused with `412` changes nothing and,
  through `../parts/FormFailure.tsx`, offers to show the latest.
- An initial access token is shown only by `ShownOnce`, right after it is
  made; a policy version is never published from the console.
- `PostureScreen.tsx:PostureScreen` computes nothing of the posture: the
  score, the counts, the order of the findings and the signals are the
  server's; the console only draws them, and the rate of failed sign-ins
  from the two totals. Accepting needs no typed name: the form, with its
  reason and days, is the confirmation the ladder row of the specification
  asks for.
- `UserScreen.tsx:UserScreen` lists sessions only when `me.permissions`
  includes `sessions:read`, offers "Download the person's data" only when
  they include `users:export`, never puts the export in the page, and
  offers "Suspend user" only for an `active` user
  who is not `me.user.id`. Suspending needs a non-empty reason and, being level
  2, the typed primary identifier value (or the user identifier when there is
  none).
- `ProviderScreen.tsx:ProviderScreen` offers change settings and replace secret
  only when `provider.kind` is `openid_connect`; for other kinds a person with
  the change permission sees a banner saying the provider is managed
  elsewhere. Disabling, at level 2, needs the provider alias typed.
- A client's secret is shown only by `../parts/ShownOnce.tsx:ShownOnce`, right
  after the answer that made it (creating a client with a secret method, giving
  a new secret), and is dropped from state when that dialog closes. Creating a
  client with a secret goes to the client's page only after the dialog closes.
- `ClientScreen.tsx:KeyForm` refuses text that is not JSON with
  `text.keyNotJson` without asking the server, as `TrustDomainForm` refuses a
  bundle with `text.bundleNotJson`.
- A trust domain's keys are never shown: the client keeps only how many
  elements of each `use` its bundle holds.
- `ProviderForm.tsx:ProviderForm` sends, when changing, only the fields that
  differ and is disabled until one does; when adding, alias, display name,
  issuer, client identifier and secret must all be non-empty; for Apple the
  Services ID, team and key identifiers and the key file, for Microsoft the
  client identifier, the secret and at least one organization or any, for
  GitHub, Facebook and LinkedIn the client identifier and the secret. Facebook
  shows neither the creates-users switch nor the trusts-email switch, and
  LinkedIn not the trusts-email switch: choosing either kind turns them off,
  and a sentence says why. The secret field, and Apple's chosen file, are cleared after a successful submit
  and never shown again.
- `UsersScreen.tsx:CreateUser` is a level 0 form, its own confirmation; the
  codes `identity.identifier_taken` and `identity.email_invalid` show on the
  email field.
- An invitation shows its address, units and expiry only; no link or secret
  is ever read from an answer.
- Lists with "load more" (users, audit, groups, organizations, the members of
  a group or an organization, workloads, endpoints, deliveries, trust
  domains, the entries of an access control list, decisions) do nothing while busy or when
  `nextCursor` is `null`; the provider and session lists are not paged.
- The flow's screens compute nothing of a report or a simulation: the
  problems, their severities, the people a warning names and every decision
  are the server's. A step's problems are those whose `step` is its key.
  Publishing sends the digest of the version the screen read, and a change,
  a publication, a rollback and report-only send the tag of their read.
- A plain primary click on a link calls `go`; a click with meta, control or
  shift, or another button, keeps the browser's own navigation to `path()`.

## Side Effects

- Each screen requests its data on mount through `../parts/Loaded.tsx:useLoaded`.
- After a change succeeds the screen calls `say(...)` and then: creating a
  user or adding a provider calls `go` to the new one; suspending a user or
  changing, disabling or enabling a provider replaces the shown value with the
  answer; suspending a user and ending a session reload the sessions; replacing
  a secret reloads the provider.
- `UserScreen.tsx` downloads a file through the browser when the person's
  data is exported.
- `ProviderScreen.tsx` clears the typed secret, and Apple's chosen file and
  key identifier, whenever a dialog closes.

## Verification

- Run from `frontend/admin-console`: `npm test` (Vitest; the screens are
  exercised through `App.test.tsx`, `clients.test.tsx` (a client's sections,
  claim mappers, a new secret's lifetime, the client form),
  `oauth.test.tsx` (the tenant's OAuth settings and client registration),
  `authorization.test.tsx` (resource servers, roles, bindings, access
  control lists, giving a role, a group's roles, the link from an
  application) and `policies.test.tsx` (policies, a version, simulations,
  decisions and their settings, the audit log's filters),
  `directory.test.tsx`, `security.test.tsx`, `tenant.test.tsx` and
  `providers.test.tsx` (the screens of Issue-175), and `flow.test.tsx` (the
  sign-in flow of Issue-191).
