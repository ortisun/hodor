# The authorization context

The `authorization` context answers one question: may this user do this? Other parts of Hodor ask it and obey the answer; none of them decides for itself.

The whole design, with policies, several engines and Open Policy Agent, is in [authorization](../authorization.md). This page specifies what is built:

- the fixed roles that protect Hodor's own administration interface, from Milestone 1;
- the engine contract of [Decision 0009](../../decisions/0009-authorization-engine-contract.md), from Milestone 5 (Issue-72): the request, the decision, engines and the binding that says which engine answers for a resource server;
- native role-based access control, from Milestone 5 (Issue-73): permissions and roles a tenant defines for its resource servers, who holds them, and the native engine that answers from them. The fixed roles above are its built-in roles for Hodor's administration;
- per-resource access control lists, from Milestone 9 (Issue-102): entries that let one user, client or group do what one permission says to one resource, read by the native engine beside the roles.
- Linkerd policies written from the roles, from Milestone 11 (Issue-111): the identities of the service accounts that hold a role on an application's resource server, written for Linkerd and applied by the operator.

## Permissions

A permission names something that can be done: a kind of resource and an action on it, written `resource:action`.

| Permission | Allows |
|---|---|
| `users:read` | Seeing users and their login identifiers |
| `users:write` | Creating users and suspending them |
| `users:export` | Exporting everything Hodor keeps about a person, on the person's request ([a person's data](identity.md#a-persons-data)). The tenant auditor does not hold it: an export is made for the person, by those who answer their requests |
| `sessions:read` | Seeing a user's sessions |
| `sessions:revoke` | Ending a session |
| `audit:read` | Reading the audit log, exporting it, reading its chain head and anchor, and reading the tenant's [retention](tenant.md#retention-policy) and its [security posture](../../api/admin-api.md#the-security-posture) with its signals, changes and acceptances |
| `audit:write` | Setting the tenant's [retention](tenant.md#retention-policy): how long its audit records and ended sessions are kept, and how long an account waits after its person asked for its deletion |
| `identity-providers:read` | Seeing the tenant's identity providers, without their secrets |
| `identity-providers:write` | Adding, changing, enabling and disabling identity providers, and replacing their secrets |
| `keys:read` | Listing a tenant's key versions, and its trust domains with their bundles |
| `keys:write` | Rotating a tenant's signing key and revoking key versions; adding, replacing and removing trust domains |
| `applications:read` | Seeing the tenant's applications, their clients and resource servers, without any secret |
| `applications:write` | Registering and changing applications, clients and resource servers, giving clients secrets and keys, and enabling and disabling them |
| `assurance-levels:read` | Seeing the tenant's assurance levels |
| `assurance-levels:write` | Replacing the tenant's assurance levels |
| `credentials:read` | Seeing which second factors a user has and how many recovery codes are left, never a secret or a code |
| `credentials:write` | Removing a user's authenticator application, security keys, passkeys and recovery codes |
| `roles:read` | Seeing the permissions of resource servers, the tenant's roles and who holds them |
| `roles:write` | Declaring and removing permissions, defining and removing roles, and giving and taking away roles |
| `bindings:read` | Seeing which engine answers for each resource server |
| `bindings:write` | Binding a resource server to an engine and removing the binding |
| `policies:read` | Seeing the tenant's policy versions, their reports and simulations, and what is published |
| `policies:write` | Drafting policy versions, asking for their checks and tests, and asking for simulations |
| `groups:read` | Seeing the tenant's groups, their members and the groups a user is in |
| `groups:write` | Creating, changing and deleting groups, and adding and taking out members |
| `organizations:read` | Seeing organizations, their units, their members and pending invitations, and the organizations a user is in |
| `organizations:write` | Creating, changing and deleting organizations and units, adding, changing and taking out members, and inviting and withdrawing invitations |
| `workloads:read` | Seeing the tenant's service accounts and agents, with their owners |
| `workloads:write` | Creating service accounts and agents, renaming them, replacing their owners, and disabling, enabling and deleting them |
| `webhooks:read` | Seeing the tenant's webhook endpoints, without their secrets, the event types they can receive, and their deliveries, without their bodies |
| `webhooks:write` | Registering and removing webhook endpoints, replacing their subscriptions, rotating their secrets, and delivering again what was set aside |
| `access-entries:read` | Seeing the entries of the access control lists of resource servers |
| `access-entries:write` | Granting and removing entries of access control lists |
| `certificate-authority:read` | Seeing the tenant's [certificate authority](keys.md#the-certificate-authority-of-a-tenant): its certificate, its request and its name constraints. Listed only on an installation that turns the authority on |
| `certificate-authority:write` | Creating the tenant's certificate authority, installing its certificate and removing it, and withdrawing the intermediates it signed |
| `certificate-authority:sign` | Signing the intermediates of the tenant's meshes with its certificate authority ([signing intermediates](keys.md#signing-intermediates)), and nothing else. Also the one scope of an API key or an access token that only signs |
| `tenants:read` | Reading the reports of other tenants' purges. Used only in the system tenant ([tenants](../../api/admin-api.md#tenants)) |
| `tenants:write` | Scheduling another tenant's deletion. Used only in the system tenant |
| `support-grants:read` | Seeing the [support grants](../admin-console.md#support-grants) asked of the tenant; in the system tenant, those asked of another tenant |
| `support-grants:write` | Approving, denying and ending the support grants asked of the tenant; in the system tenant, asking another tenant for one, withdrawing it, and reading through it ([Decision 0117](../../decisions/0117-break-glass-accounts-and-support-grants.md)) |
| `domains:read` | Seeing the tenant's [domains](tenant.md#verified-domains), with the record that proves each |
| `domains:write` | Claiming, verifying and releasing the tenant's domains ([Decision 0123](../../decisions/0123-verified-domains.md)) |
| `branding:read` | Seeing the tenant's [brand](tenant.md#the-brand): its name, default language, message on the sign-in page, theme and logo |
| `branding:write` | Replacing the tenant's brand and setting and removing its logo ([Decision 0129](../../decisions/0129-a-tenants-brand.md)) |
| `flows:read` | Seeing the tenant's [sign-in flow](authentication.md#editing-a-tenants-flow): the version in force, its versions and their reports, the publications and the records of report-only (Issue-191) |
| `flows:write` | Drafting, changing and removing versions of the sign-in flow, simulating them, putting one in report-only, publishing and rolling back ([Decision 0135](../../decisions/0135-editing-sign-in-flows.md)) |
| `messages:read` | Seeing the tenant's [versions of the message templates](notification.md#a-tenants-messages) and its sender |
| `messages:write` | Saving, previewing and removing the tenant's versions of the message templates, and setting and removing its sender ([Decision 0132](../../decisions/0132-a-tenants-messages.md)) |
| `posture:write` | Accepting a finding of the [security posture](../../api/admin-api.md#the-security-posture) as a known risk, and withdrawing an acceptance ([Decision 0116](../../decisions/0116-the-security-posture-completed.md)) |
| `backchannel-authentication:answer` | Listing the [backchannel authentication requests](oauth.md#through-an-authentication-device-service) waiting for a person, and approving or denying one on the person's behalf, as the tenant's authentication device service does, and nothing else. Also the one scope of that service's API key |

## Roles

A role is a named set of permissions. The roles of Hodor's administration are fixed: they are part of Hodor and cannot be changed or added to. They are the **built-in roles** of the namespace `hodor:admin` in [native role-based access control](#native-role-based-access-control); roles a tenant defines for its own resource servers are described there.

| Role | Permissions | Meant for |
|---|---|---|
| `tenant_administrator` | All of the above | The people who run a tenant |
| `tenant_auditor` | `users:read`, `sessions:read`, `audit:read`, `identity-providers:read`, `keys:read`, `applications:read`, `assurance-levels:read`, `credentials:read`, `decisions:read`, `roles:read`, `bindings:read`, `policies:read`, `groups:read`, `organizations:read`, `workloads:read`, `webhooks:read`, `access-entries:read`, `certificate-authority:read`, `tenants:read`, `support-grants:read`, `domains:read`, `branding:read`, `flows:read`, `messages:read` | People who must be able to see everything and change nothing |
| `certificate_signer` | `certificate-authority:sign` | The workload that signs the intermediates of the tenant's meshes, such as the service account of `hodor-cert-manager-issuer`, and nothing else ([Decision 0071](../../decisions/0071-signing-intermediates.md)) |
| `authentication_device_service` | `backchannel-authentication:answer` | The service account of the tenant's authentication device service, which reports a person's answer to a backchannel authentication request, and nothing else ([Decision 0100](../../decisions/0100-approving-a-backchannel-authentication-request.md)) |

A user holds a role in one tenant. Holding a role in one tenant means nothing in another: an assignment is a row of its tenant, like everything else.

## The check

![The check: May this user do this? leads to the user's roles in the tenant, then to Does any role hold the permission?; yes is Allow, no is Deny](../../images/diagrams/authorization-role-check.svg)

- **Deny is the default.** A user with no role, a role that lacks the permission and a user that does not exist all get the same answer: deny, with the reason `no_matching_role`.
- **The tenant comes from the caller's credential and the address of the request**, never from anything the caller sends in a body.
- **Nothing is cached.** Every check reads the user's roles. Taking a role away takes effect on the next request.
- **It is the native engine's answer for `hodor:admin`.** The check and the native engine read the same assignments and the same built-in role definitions, and give the same reason: the first role, in the fixed order, that holds the permission.

The check says whether a user may do something. Whether the user is who they claim to be, and whether they may sign in at all, is decided before it is asked, by whoever asks.

## Operations

| Use case | What it does |
|---|---|
| Assign role | Gives a user a role in the tenant. Giving a role the user already holds changes nothing and announces nothing |
| Revoke role | Takes a role away. Taking away a role the user does not hold changes nothing |
| Roles of a user | Lists the roles a user holds in the tenant |
| Check | Answers allow or deny for a user and a permission |

### Events

| Event type | When |
|---|---|
| `authorization.role_assigned` | A user was given a role; carries the user and the role |
| `authorization.role_revoked` | A role was taken away; carries the user and the role |

### Port

| Port | Purpose |
|---|---|
| `RoleAssignmentStore` | Store, remove and list a user's role assignments |

## Storage

### `authorization.role_assignment`

Who holds which role, for the built-in roles and for the roles a tenant defines. Since Issue-73 it holds both; the rows written before it became assignments of the built-in roles of `hodor:admin` to users, for the whole tenant, without an end.

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `principal_kind`, `principal_id`, `namespace`, `role`, `application`, `organization` | `uuid`, `text`, `text`, `text`, `text`, `text`, `text` | Primary key. `principal_kind` is `user`, `client` or `group`. `application` and `organization` are both empty for an assignment to the whole tenant; at most one of them is set |
| `valid_from`, `valid_until` | `timestamptz` | Both optional; when both are given, the end comes after the start |
| `assigned_at` | `timestamptz` | |
| `role_namespace` | `text` | Generated: the namespace, or nothing for `hodor:admin`. It carries the reference to `authorization.role`, so that an assignment of a tenant's role names a role that exists and goes when the role goes |

A tenant table under row-level security. In `hodor:admin` the role is one of the built-in roles, the principal is a user, the assignment covers the whole tenant and has no start or end; the database refuses anything else there. `principal_id` refers to a user of the identity context or a client of the OAuth context but is deliberately not a foreign key: contexts do not reference each other's tables.

### `authorization.engine_binding`

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `namespace` | `uuid`, `text` | Primary key. The namespace is compared byte for byte; `hodor:admin` is refused |
| `engine` | `text` | The registered engine's name |
| `timeout_milliseconds` | `integer` | 1 to 5000 |
| `sensitive` | `boolean` | |
| `fail_open_actions` | `text[]` | Empty when `sensitive` |
| `trust_asserted` | `boolean` | |
| `created_at`, `updated_at` | `timestamptz` | |

A tenant table under row-level security. The namespace is a resource server's audience but not a foreign key, for the same reason as above.

## The engine contract

Applications ask about their own resources: whether a subject may do an action to a resource of one of their resource servers. The question goes to one **engine**, the one the tenant **bound** to that resource server. The context owns the question, the answer and the binding; an engine only decides.

### The request

| Part | What it is | Rules |
|---|---|---|
| Namespace | The resource server asked about, by its audience (`https://…` or `urn:…`, as in [the OAuth context](oauth.md#resource-servers)), or `hodor:admin` for Hodor's own administration | At most 255 characters, no fragment, no space |
| Subject | Who wants to act: a kind, `user` or `client`, and an identifier | The identifier has 1 to 255 characters and no control character |
| Asserted attributes | What the caller claims about the subject, such as roles it keeps itself | Kept apart from what Hodor resolves; **not given to the engine** unless the binding trusts them |
| Resource | A kind (`document`), an optional identifier and attributes | A kind is 1 to 64 characters of lower-case letters, digits, `-`, `_` and `.`, starting with a letter |
| Action | What is to be done (`read`) | Same characters as a kind |
| Context | Attributes of the moment, such as the address the request came from, an optional correlation identifier, the application the request is made for, and the organization it is made in, when there are | The application is an identifier of 1 to 255 characters without a control character. It is what an assignment scoped to an application is compared with. The organization is an organization's identifier, what an assignment scoped to an organization is compared with |

Attributes are names with JSON values. A set holds at most 64 names of at most 64 characters each.

**The request never names a tenant.** The tenant is the one of the caller's credential, passed beside the request as `TenantContext`; nothing in the request can point at another tenant.

### The answer

| Field | What it is |
|---|---|
| `decision_id` | A new identifier for every decision |
| `effect` | `allow`, `deny` or `indeterminate` |
| `evaluated_at` | When the decision was made, by Hodor's clock |
| `engine` | The engine that answered; absent when no engine was reached |
| `policy_version` | The revision of the policies the engine used, when it has one |
| `reason` | A stable code, safe to show to the caller, such as `no_matching_role` |
| `matched_policies` | The policies that decided. Only callers allowed to see explanations receive them ([the Authorization API](../../api/api-spec.md#authorization-api), Issue-75) |
| `metadata` | How long the evaluation took, whether it came from a cache, and whether asserted attributes were given to the engine |

**`indeterminate` means the engine could not decide**: it failed, timed out, was not available, or said so itself. Whoever enforces the answer treats it as deny: only `allow` permits. It exists so that logs and metrics tell "denied by policy" from "could not evaluate".

An engine does not write the whole answer. It returns its part (the effect, the reason, the revision and the matched policies), and the context adds the identifier, the time, the engine's name and the duration. No engine can claim another's name or another moment.

### Engines

An engine has a name (`native`, `open_policy_agent`, …), says what it can do beyond deciding (simulation, explanation), and answers one request or a batch, one answer per request in the same order. An engine that does not answer a batch in one call answers its requests one after the other.

Simulation is a separate ability of the engines that have it: the same request evaluated against a draft, a chosen revision or what is published. A simulated answer is never taken as a real decision.

Engines are registered when a binary starts. A binding names an engine; a binding cannot name an engine that is not registered.

### Bindings

A binding says which engine answers for one resource server in a tenant, and how failure is handled.

| Setting | Meaning | Default and bounds |
|---|---|---|
| Namespace | The resource server's audience | Unique in the tenant; never `hodor:admin` |
| Engine | The registered engine that answers | |
| Time limit | How long the engine may take | 200 milliseconds; 1 to 5000 |
| Sensitive | Whether a failure may ever allow | `false` |
| Actions that fail open | The actions for which a failure allows instead of being indeterminate | None. Must be empty when the namespace is sensitive. At most 50 |
| Trust asserted attributes | Whether the engine receives what the caller claims | `false` |

One request is answered by exactly one engine. Decisions of several engines are not combined.

**A resource server without a binding is denied everything**, with the reason `no_engine_bound`.

**Hodor's administration namespace, `hodor:admin`, is never bound and never rebound.** It is always answered by the native engine inside this context, from the built-in roles above, with nothing outside the context involved: an outage of Open Policy Agent can never lock administrators out of the system that fixes it. Its binding is fixed: sensitive, nothing fails open, asserted attributes are never trusted.

### Evaluating

![Evaluating a request: from the request and the caller's tenant to Binding for the namespace?; none is deny with no_engine_bound; found leads to Engine registered?, then yes to Resolve the subject's attributes, then to Ask the engine within the time limit, whose answer in time is the engine's answer; a binding that cannot be read, an engine not registered, attributes that cannot be resolved, and an engine that fails, times out or answers indeterminate all lead to a failure](../../images/diagrams/authorization-engine-evaluation.svg)

A failure is answered like this:

![Answering a failure: Does this action fail open?; no is indeterminate, with the cause; yes leads to Failure recorded in the audit log?, where yes is allow with fail_open and no is indeterminate, with the cause](../../images/diagrams/authorization-engine-failure.svg)

1. **The binding.** The administration namespace has its fixed one. Any other is read from storage; none means deny with `no_engine_bound`.
2. **The subject's attributes** are resolved by Hodor through a `SubjectAttributeSource`. A subject Hodor does not know has no attributes; it is not told apart from one that has none, so the answer does not reveal who exists.
3. **The engine decides.** The time limit is given to the engine, which stops waiting when it is reached (an engine that talks to another service sets it on its connection). If the answer arrives after the limit anyway, by Hodor's clock, it is not used.
4. **A failure is indeterminate, unless the binding lets that action fail open.** Then the answer is allow with the reason `fail_open`, and only if the event `authorization.failed_open` was stored with it; when it cannot be stored, the answer stays indeterminate.

The causes of failure have their own reasons:

| Reason | Cause |
|---|---|
| `binding_unavailable` | The binding could not be read |
| `engine_unavailable` | The binding names an engine that is not registered in this binary |
| `subject_unavailable` | The subject's attributes could not be resolved |
| `engine_failed` | The engine returned an error, or a batch answer of the wrong length |
| `engine_timed_out` | The engine answered after the time limit |

A batch holds at most 100 requests and gives one answer per request, in order; a failure of one does not fail the others. Requests bound to the same engine are sent to it together.

### Ports of the engine contract

| Port | Purpose |
|---|---|
| `AuthorizationEngine` | Decides one request or a batch |
| `PolicySimulator` | Evaluates a request against a chosen set of policies, for the engines that can |
| `EngineBindingStore` | Store, read, list and remove a tenant's bindings |
| `SubjectAttributeSource` | Resolve what Hodor knows about a user or a client |

### Events of the engine contract

| Event type | When |
|---|---|
| `authorization.engine_bound` | A binding was made or changed; carries the namespace and the engine |
| `authorization.engine_unbound` | A binding was removed; carries the namespace |
| `authorization.failed_open` | A failure allowed because the binding lets the action fail open; carries the namespace, the action, the engine and the cause |

## The Authorization API

Applications ask through [the Authorization API](../../api/api-spec.md#authorization-api): `evaluate`, `batch` and `simulate` under `/tenants/{slug}/api/v1/authorization`. The context owns what is decided; the API only reads the caller's token, builds the request and writes the answer.

Every request under that path is the limited endpoint `authorization_api` of [limits on requests](tenant.md#limits-on-requests), counted per address and per tenant before the caller's token is read: past a bound it is answered `429` with the code `request.too_many_requests`, `Retry-After` and the `RateLimit` headers, and nothing is evaluated. The defaults are high, 30,000 a minute from one address, since a proxy such as [`hodor-ext-authz`](../../operations/hodor-ext-authz.md) asks for every request of the applications behind it from a few addresses.

### Who may ask

The caller presents an **access token of the tenant**, issued by [Hodor's token endpoint](oauth.md#token-endpoint-and-client-authentication) and checked as UserInfo checks one: signed by a published key of the tenant, from the tenant's issuer, not expired, presented with its certificate when it is [bound to one](oauth.md#certificate-bound-access-tokens), presented as `Authorization: DPoP` with a proof of its key when it is bound to a key with [DPoP](oauth.md#dpop), and still in force in [the register of access tokens](oauth.md#revocation-introspection-and-metadata), so a revoked token is refused at once.

- **Its audience must include `urn:hodor:authorization`**, the Authorization API's audience. A tenant opens the API by registering, once, a resource server with this audience and the scopes `authz:evaluate`, `authz:simulate` and `authz:explain`, on an application of its own (for example one named for the API), with [the administration interface](../../api/admin-api.md) or `hodor-cli resource-server add`. A client asks for a token with `resource=urn:hodor:authorization` and the scopes it needs; most callers use client credentials.
- **`authz:evaluate`** opens `evaluate` and `batch`; **`authz:simulate`** opens `simulate`.
- **`authz:explain`** adds the policies that decided, and a simulation's trace, to the answer. Without it the caller gets the stable reason code only.

A token of another tenant fails the signature and issuer checks, whatever its body says.

Every answer carries `x-fapi-interaction-id`, as UserInfo's does ([UserInfo](oauth.md#userinfo)): the caller's own when it is one UUID, otherwise the request's identifier. The conformance stack's plans of FAPI 2.0 client credentials call `evaluate` as their protected resource ([conformance](../../operations/conformance.md)).

The caller may instead present the **API key** of a service account or an agent ([API keys](credential.md#api-keys)), as the bearer token. The key must be good in the tenant and its holder a workload that may act. It needs no audience: it stands for the application it names, whose resource server is the one asked about, and its scopes open the routes as a token's do. A key of another tenant is unknown here.

Which scopes a key may hold is one rule of this context, so that every interface that makes keys agrees on it: a permission of [Hodor's administration](#permissions), or one of the three scopes above. Anything else is `authorization.scope_unknown`. A scope of the Authorization API needs the key to name an application (`authorization.scope_needs_application`), and a key that names an application holds one (`authorization.application_without_scope`).

### What is asked about

**The resource server asked about is the one of the application the token's client belongs to**, or that the key names. An application has at most one resource server, so the caller never names a namespace: it asks about its own resources and no other application's. A client whose application has no resource server is refused with `authorization.no_resource_server`. Hodor's administration namespace is never reachable through the API.

**The application of the request is the token client's application.** It is what an assignment scoped to an application is compared with.

The body names the subject, the asserted attributes, the resource, the action and the context's attributes, as in [the request](#the-request). It never names a tenant. A person is named by their user identifier. The `sub` of an access token issued to a [pairwise client](oauth.md#pairwise-subject-identifiers) is not one, and names nobody here: Hodor does not turn a pairwise identifier back into a person ([Decision 0040](../../decisions/0040-pairwise-subjects.md)).

**A workload may be named by its identity** (Issue-110, [Decision 0058](../../decisions/0058-hodor-ext-authz.md)): a subject of type `workload_identity` whose identifier is a SPIFFE identifier or a Linkerd identity, read by the OAuth context's rules for [a client's binding](oauth.md#the-spiffe-identifier-of-a-client). The API resolves it before anything is decided, through the OAuth context, to the service account the enabled clients of the tenant bound to that identity act as, since an identity binds the clients of one service account only. The request is then about that user, with the subject kind `user`, and the engine, [the record of decisions](#the-record-of-decisions) and the answer see that user, never the identity. An identity no enabled client of the tenant binds is a subject Hodor does not know: a user whose identifier is the identity itself, with no attributes, decided and recorded as any other. One that reads as neither kind of identity is refused with `authorization.workload_identity_invalid`. The authorization context and its engines do not know about identities.

### What Hodor knows about a subject

The binaries resolve a subject's attributes through the identity and OAuth contexts:

| Subject | Attributes |
|---|---|
| A user | `status` (`active`, `suspended`, …), `kind` (`human`, `service_account` or `agent`), `groups`, the identifiers of every group the user is in, directly or through other groups, and `organizations`, the identifiers of the organizations the user is a member of. And each [custom attribute](identity.md#custom-attributes) the person has a value of, by its name: a text or a date as a string, an integer as a number, a boolean as itself. No custom attribute can take one of the four names before it |
| A client | `application` (its application's identifier), `client_type` (`confidential` or `public`) and `enabled`; and `principal`, the identifier of the service account or agent it acts as, only when it is [bound to one](oauth.md#clients-that-act-as-a-workload) |

A token made by [token exchange](oauth.md#token-exchange) names the person in `sub` and the agent in `act`: an application that asks about the token's subject asks about the person, and may pass the agent as an asserted attribute when its policy cares. A [service account or an agent](identity.md#service-accounts-and-agents) is a user. The token of a client that acts as one names it in `sub`, so an application that asks about the token's subject asks about the workload, with the subject kind `user`, and the roles assigned to the workload decide.

A subject Hodor does not know, including an identifier that is not one of its own, has no attributes, as for any engine. The attributes are given to the engine and never written back to the caller.

A user's attributes, their custom attributes, their groups and their organizations are read together, in one transaction, at every decision; nothing of them is kept from one decision to the next. A person whose `department` changed is decided by the new one on the next decision.

### The cost of a decision

An `evaluate` spends nearly all its time waiting for the database: each statement is a round trip, and the statements themselves take tens of microseconds. For a person, answered by the native engine, it reads in seven short transactions, each started by `BEGIN` and [the tenant's setting](../multi-tenancy.md) in one round trip, after the tenant's slug:

| Transaction | What it reads |
|---|---|
| The token's keys | The tenant's published signing keys |
| The register | The token's record in [the register of access tokens](oauth.md#revocation-introspection-and-metadata) |
| The caller | The token's client, its application and the application's resource server, together |
| The binding | The resource server's binding |
| The subject | The person, their groups and their organizations, together |
| The native engine | The role revision, the entries of the resource the request names, and the assignments of a principal whose roles are not kept for that revision |
| The record | The tenant's settings of [the record of decisions](#the-record-of-decisions), and the record |

About 33 statements in all. The rollbacks of the six transactions that only read are sent after their connection is handed back, so about 27 round trips stand between the request and its answer. A pooled connection is checked again before it is handed out only when it has been idle for more than a second ([the database](../../operations/deployment.md#database)). Nothing in the table is kept between decisions, except what the native engine keeps for the current role revision ([caching and the role revision](#caching-and-the-role-revision)), so a revoked token, a disabled client, a person taken out of a group and a removed entry all count on the next decision.

`cargo test --release -p hodor-server --test evaluate_latency -- --ignored --nocapture` measures it against the real server and a real database: a tenant with four roles (one including another, one holding its permission with a condition), two groups one inside the other, two role assignments to groups and two to a person, and one entry; four questions asked in turn, allowed through a group's role, through the entry and through the condition, and refused. It prints the 50th and 99th percentiles of one caller asking 2000 times, the decisions per second of 16 callers at once, and the statements of each question. On an Apple M3 Max laptop with PostgreSQL 17 in Docker Desktop, and a load average of 18 to 42 from other builds on the same machine, it measured, three times each:

| | One caller, 50th percentile | One caller, 99th percentile | 16 callers at once |
|---|---|---|---|
| Before: 11 transactions, about 53 statements and a check of the connection before each transaction | 10.2 to 10.6 milliseconds | 22 to 24 milliseconds | 330 to 350 decisions per second |
| Now | 5.5 to 6.1 milliseconds | 12 to 21 milliseconds | 530 to 610 decisions per second |

So [Requirement-Performance-04](../../product/requirements.md#performance-and-scale), a 99th percentile of 5 milliseconds for the native engine, is not met on that machine, where a round trip to a database in Docker Desktop's virtual machine is slow and the processor is shared. It is to be measured again on a server with its database on the same network, by the load tests of [the testing strategy](../testing.md#load-and-chaos).

### Simulating

`simulate` takes the same request and the policies to evaluate against: what is published, one revision, or a draft. It answers at once. Nothing is recorded, and nothing fails open. The native engine simulates against what is published only, and says how it decided; a revision or a draft of the native engine, and any selection for an engine that cannot simulate, are refused with `authorization.simulation_unsupported`.

Open Policy Agent has no simulator behind this route yet. A version of a tenant's Rego is simulated through [the policy lifecycle](#the-policy-lifecycle) instead: `hodor-cli policy simulate` asks the worker to evaluate a validated or tested version against inputs the operator writes, and the answer comes back when the worker has run `opa eval`. The route answers `authorization.simulation_unsupported` for a resource server bound to Open Policy Agent.

## The record of decisions

Every decision an application asks for is recorded, whichever engine made it, in one format, so that a tenant can see who was allowed or refused what, and why.

### Who writes it

**Hodor records what it decided, at the moment it decided.** `EvaluationService` writes the record of each `evaluate` and of each request of a `batch`, for the native engine and for Open Policy Agent alike: Hodor holds the request, the subject's attributes and the answer, so one writer gives one format and one place where masking happens.

- **The record is written after the answer is decided, in its own short transaction**, one insert for an `evaluate` and one for a whole `batch`. The answer does not wait for anything else, and a record that cannot be written never changes the answer: the failure is counted and the answer is given as decided. A record is therefore lost only when its own write fails. Writing in the outbox would have doubled the writes of every decision for a record nobody acts on.
- **A simulation is never recorded**, and neither is a decision about `hodor:admin`, which the audit log of each action already covers.
- **What Open Policy Agent uploads stays a report of the instance.** Its uploaded decisions ([decision logs](#the-service-interface)) keep no input; they are not merged into the record, since every decision an instance makes for Hodor is already recorded by Hodor with its input masked. They are kept as long as the tenant's record and removed with it.
- **An instance erases the whole input before uploading.** The bundles of a tenant may write only under the tenant's own tree, so a mask in `system.log.mask` cannot come with them; a shared instance would need one mask for every tenant. Instances are started with `deploy/open-policy-agent/decision-log-mask.rego`, which erases `/input` from every decision before it leaves the instance.

### What a record holds

| Field | Holds |
|---|---|
| Decision | Its identifier, the one the answer carries |
| Resource server | The namespace asked about |
| Subject | Its kind and identifier |
| Action | The action |
| Resource | Its type, and its identifier when the request named one |
| Effect and reason | `allow`, `deny` or `indeterminate`, and the stable reason code |
| Engine and policy version | The engine that decided, and the revision or version it decided with |
| Time and duration | When it was decided, and how long it took in microseconds |
| Input | What the engine was given, with the tenant's masks applied: the subject's resolved attributes, the asserted attributes when the binding trusts them, the resource's attributes, the context's attributes and the application. Of the subject, only what Hodor resolves of its own, the attributes of the table [above](#what-hodor-knows-about-a-subject) before a person's custom attributes: **a custom attribute's value is never recorded**, whatever the masks say ([Decision 0113](../../decisions/0113-custom-attributes.md)) |
| Masked | The paths that were masked, never what they held |

### The tenant's settings

| Setting | Values | Default |
|---|---|---|
| Mode | `full` (every decision), `sampled` (every refusal and indeterminate decision, and a share of the allows), `deny_only` (refusals and indeterminate decisions), `off` | `full` |
| Share of allows kept | 1 to 99 percent, for `sampled` only | — |
| Masks | Up to 32 paths, each erased from the input before it is stored | none |
| Retention | 1 to 400 days | 30 days |

**A mask** names a path into the input: `subject.attributes.<name>`, `asserted.<name>`, `resource.attributes.<name>` or `context.attributes.<name>`, possibly deeper into an object, with `*` alone as the last segment for every member at that level, such as `resource.attributes.*`. A path is at most 200 characters. What a mask names is removed before the record is written, so it is never stored; the record lists the paths that removed something. The identifiers of the subject and of the resource are not masked: they are what a record is found by.

Sampling draws from the operating system's random source, so it does not follow any pattern of the requests. The settings change with `hodor-cli authorization decision-log` and [the administration interface](../../api/admin-api.md#the-record-of-decisions); a change is recorded as `authorization.decision_log_changed` and applies to decisions made after it.

### Reading it

The administration interface lists a tenant's records newest first, a page at a time, filtered by time range, effect, resource server and subject; `hodor-cli authorization decisions` prints the same. A tenant reads only its own records.

The [security posture](../../api/admin-api.md#live-signals-and-recent-changes) counts a tenant's refusals hour by hour, between two moments, as one of its live signals: the records whose effect is `deny`, which every mode but `off` keeps.

### Storage of the record

| Table | Kind | Holds |
|---|---|---|
| `"authorization".decision_log` | Tenant table, partitioned by day on the time of the decision | The records. Its primary key is the tenant, the time and the decision |
| `"authorization".decision_log_setting` | Tenant table | The tenant's settings; no row means the defaults |

**Partitioned by day, shared by every tenant, and emptied per tenant.** One partition per day holds every tenant's records of that day. A partition per tenant and day would let a tenant's old records be dropped at once, but it multiplies partitions by the number of tenants, which PostgreSQL plans poorly beyond a few thousand. So the worker does two things:

- **It prepares the partitions** of the next seven days and drops those older than the longest retention, 400 days, through `"authorization".maintain_decision_log_partitions`, a function owned by the schema's owner that only the platform role may call. A default partition catches a record whose day has no partition yet; preparing that day moves its rows out of the default first.
- **It deletes, tenant by tenant, the records older than the tenant's retention**, a bounded number per pass, as the application role, and with them the decisions the tenant's instances uploaded.

Row-level security applies to the partitioned table; the application role is granted the partitioned table only, never a partition, so records are reached only through it and its policy.

### Events of the record

| Event | When | Data |
|---|---|---|
| `authorization.decision_log_changed` | The tenant's settings changed | The mode, the share of allows, the number of masks and the retention, never the paths |

## Native role-based access control

The native engine answers for the resource servers a tenant binds to it, `native`, and always for `hodor:admin`. It answers from **permissions**, **roles** and **assignments** kept in this context, and needs nothing outside it.

![The native engine's model: a user or client holds a role by an assignment; a role holds the permissions of its resource server and includes other roles, which hold their permissions](../../images/diagrams/authorization-native-role-model.svg)

An assignment covers the whole tenant or one application, and may have a start and an end.

### Permissions of a resource server

A tenant declares the permissions of each of its resource servers. A permission is written `resource:action`, the resource kind and the action of a [request](#the-request): `document:read` allows the action `read` on resources of the kind `document`. Both halves follow the rules of a kind and an action. A permission has a description of at most 500 characters.

Permissions cannot be declared for `hodor:admin`: its permissions are [the fixed ones](#permissions). Removing a permission removes it from every role that held it.

### Roles

A role belongs to one resource server, its namespace, and has a name, unique in that namespace: a lower-case letter followed by lower-case letters, digits, `-`, `_` and `.`, at most 64 characters. It holds permissions of its own namespace only, at most 200, and may **include** other roles, at most 50.

- **A role holds what the roles it includes hold.** A role that includes another of its own namespace is a **hierarchy**: a senior role (`editor`) includes a junior one (`viewer`) and holds everything the junior holds. A role that includes roles of other namespaces is a **composite role**: `support` may include `viewer` of the documents server and `reader` of the billing server, and holding it is holding both. Inclusion is followed as far as it goes.
- **Inclusion never makes a cycle.** A role that would include itself, directly or through other roles, is refused with `authorization.role_cycle`. Inclusion is at most 10 roles deep; a deeper chain is refused with `authorization.role_inclusion_too_deep`.
- **A role cannot include a built-in role**, and no role can be defined in `hodor:admin`: what a tenant defines never reaches Hodor's administration.
- **A role holds only permissions declared for its namespace.** An undeclared permission or an included role that does not exist is refused when the role is defined.
- **Defining a role again replaces it**: its description, its permissions, their conditions and what it includes. **A role that another role includes cannot be removed** (`authorization.role_in_use`); removing a role removes its assignments.

### Conditions

A permission a role holds may carry a **condition**: an expression in [Common Expression Language](https://cel.dev) that must also hold for the role to allow it. The condition belongs to the role's holding of the permission, not to the permission: `editor` may hold `document:write` only for documents of the subject's department, while `owner` holds it without a condition. A role that includes `editor` holds `document:write` with `editor`'s condition. The interpreter and its limits are in [Decision 0025](../../decisions/0025-condition-language.md).

A condition reads four variables:

| Variable | What it holds |
|---|---|
| `subject` | `kind` (`user` or `client`), `id`, `attributes` (what Hodor resolved), `asserted` (what the caller claims, empty unless the binding trusts it) |
| `resource` | `kind`, `id` (or `null`), `attributes` |
| `action` | The action, a string |
| `context` | `attributes` of the moment, `application` (or `null`), and `time`, the moment of the decision by Hodor's clock, as RFC 3339 text in UTC to the second (`2024-10-04T00:00:00Z`): comparing the text compares the moments |

```text
subject.attributes.department == resource.attributes.department
  && context.time < "2027-01-01T00:00:00Z"
```

`subject.attributes.department` here is a [custom attribute](identity.md#custom-attributes) of the tenant's schema. A person without a value of it has no such member: a condition that reads it **fails**, as below, and never allows; `has(subject.attributes.department)` asks first. A date is text, `YYYY-MM-DD`, so comparing two compares the days.

**When a role is defined, every condition is checked**, and the role is refused if one fails:

| Refused with | When |
|---|---|
| `authorization.condition_invalid` | It is empty, longer than 1000 characters, holds a control character other than a line break or a tab, does not parse, names a variable other than the four above, or writes a message literal. The detail says what is wrong |
| `authorization.condition_too_costly` | It has more than 256 nodes, or comprehensions (`all`, `exists`, `exists_one`, `map`, `filter`) nested more than two deep |
| `authorization.condition_without_permission` | It is given for a permission the role does not hold |
| `authorization.conditions_unavailable` | The binary was started without the condition language |

**Every run of a condition is bounded**: at most 1000 iterations across its comprehensions, and a deadline of 10 milliseconds or what is left of the engine's time limit, whichever comes first. At most 32 conditions are run for one decision.

A condition holds only when it gives `true`. One that gives anything else, names an attribute the request does not carry, goes past its bounds or fails in any other way, **fails**: it never allows. Guard optional attributes with `has(resource.attributes.department)`.

### Assignments

An assignment gives a role to a **principal**: a user, a client (an application acting for itself), or a [group](identity.md#groups). A role given to a group is held by every user in it, directly or through other groups, for as long as they are.

| Part | Meaning |
|---|---|
| Principal | A user, by its identifier; a client, by its client identifier; or a group, by its identifier. A service account and an agent are users, and are given roles as users are |
| Role | The role, by namespace and name. It must exist |
| Scope | The whole tenant, one application, or one [organization](identity.md#organizations). An assignment to an application applies only to requests made for that application, those whose context names it. An assignment to an organization applies only to requests made in that organization, those whose context names it, and only while the subject is a member of it |
| Start and end | Both optional. Before the start and from the end on, the assignment allows nothing. The end must come after the start |

Assigning the same role to the same principal with the same scope again replaces its start and end; with nothing changed, it changes nothing and announces nothing. Built-in roles are not given this way: they are given by [the bootstrap command](../../api/admin-api.md#the-first-administrator), as before.

### How the native engine decides

For a request about the resource server `namespace`, with the resource kind `kind` and the action `action`, when the request names a resource identifier, [the access control list](#access-control-lists) is read first: an entry for the request's resource that names the subject or one of its groups allows, and roles are not read. Otherwise:

1. The principals are the request's subject and, for a user, every group in the user's resolved attribute `groups`. The assignments of each in the tenant are read.
2. An assignment counts when it is in force at the moment of the decision and its scope is the whole tenant, the application named by the request's context, or the organization named by the request's context when the user's resolved attribute `organizations` holds it.
3. From each assignment that counts, the role and every role it includes are followed. Every permission of `namespace` they hold is collected, each with the condition it is held with, if any.
4. If `kind:action` is held **without a condition** through any assignment, the answer is **allow** with the reason `matching_role`. It names the assigned roles that led there, written `namespace#role`, and reports the tenant's role revision.
5. Otherwise the conditions it is held with are run, at most 32. If one holds, the answer is **allow** with `matching_role`, naming the assigned roles whose condition held.
6. If none holds and at least one failed, the answer is **indeterminate** with the reason `condition_failed`: the engine could not tell. The evaluation treats it as any failure of an engine, so it denies unless the binding lets the action fail open.
7. If every condition ran and gave `false`, the answer is **deny** with the reason `condition_not_met`.
8. If `kind:action` is not held at all, the answer is **deny** with the reason `no_matching_role`. An undeclared permission, an unknown subject and a subject with no assignment get the same answer, so the answer does not reveal what exists.

An allow from one assignment is not undone by a condition that failed on another: each assignment is a reason to allow on its own.

For `hodor:admin` the built-in roles are used, the subject must be a user, and the answer is the one of [the check](#the-check): the reason is the name of the first role that allows, and the revision is `fixed_roles`. Built-in roles have no conditions.

### Caching and the role revision

Groups and organizations come with the subject, resolved at every decision, so **taking a person out of a group or an organization takes effect on the next decision** too, without the role revision changing.

The native engine keeps, per tenant and principal, what the principal's assignments come to: the permissions, with the role, the scope, the start and the end of each assignment that gives them, and each condition compiled. A stored condition that no longer compiles, after an upgrade of the interpreter, is kept as failing: the decisions it takes part in are indeterminate. Every change to a tenant's permissions, roles or assignments raises **the tenant's role revision** in the same transaction. Before using what it keeps, the engine reads the revision: when it has changed, it reads everything again. So **a change takes effect on the next decision**, whichever instance of Hodor answers it. The start and end of assignments are checked at every decision, so time passing needs no change. `hodor:admin` is not cached.

### Operations of native role-based access control

| Use case | What it does |
|---|---|
| Declare permission | Declares, or describes again, a permission of a resource server |
| Remove permission | Removes it, and removes it from every role |
| Permissions | Lists the permissions of a resource server |
| Define role | Creates a role or replaces it, after the checks above |
| Remove role | Removes a role no other role includes, with its assignments |
| Roles | Lists the tenant's roles, or one role |
| Assign | Gives a role to a principal, for the tenant or an application, with an optional start and end |
| Revoke | Takes it away |
| Assignments of a principal | Lists a principal's assignments |
| Assignments on a resource server | Of the assignments of some principals, those in force now that give a role on a resource server and apply to requests made for one application, as [Linkerd policies](#linkerd-policies-from-roles) count them |

They are not reachable through the administration interface, the command-line tool or the console yet; that is Issue-80.

### Events of native role-based access control

| Event type | When |
|---|---|
| `authorization.permission_declared` | A permission was declared or described again; carries the namespace and the permission |
| `authorization.permission_removed` | A permission was removed |
| `authorization.role_defined` | A role was created or replaced; carries the namespace and the name |
| `authorization.role_removed` | A role was removed |
| `authorization.principal_role_assigned` | A role was given to a principal, or its start and end changed; carries the principal, the role and the scope |
| `authorization.principal_role_revoked` | A role was taken away from a principal |

### Port of native role-based access control

| Port | Purpose |
|---|---|
| `NativeRoleStore` | Store, read and remove a tenant's permissions, roles and assignments, and read and raise its role revision |
| `ConditionLanguage` | Check and compile a condition; a compiled condition runs against one request. Implemented by `CelConditionLanguage` in `hodor-authorization-native` |

### Storage of native role-based access control

| Table | Primary key | What it holds |
|---|---|---|
| `authorization.permission` | `tenant_id`, `namespace`, `name` | The declared permissions, with a description |
| `authorization.role` | `tenant_id`, `namespace`, `name` | The roles, with a description |
| `authorization.role_permission` | `tenant_id`, `namespace`, `role`, `permission` | What each role holds, with the condition's text when it has one (1 to 1000 characters). Goes with its role and with its permission |
| `authorization.role_inclusion` | `tenant_id`, `namespace`, `role`, `included_namespace`, `included_role` | What each role includes. Goes with the including role; the included role cannot be removed while it is there |
| `authorization.role_revision` | `tenant_id` | The tenant's role revision |
| `authorization.role_assignment` | See [above](#authorizationrole_assignment) | Who holds which role |

All are tenant tables under row-level security. None of them may name `hodor:admin` except the assignments of the built-in roles.

## Access control lists

A role says what a principal may do to every resource of a kind. An **entry** of an access control list says what a principal may do to **one** resource: the group `finance` may read the document `d-42`. Entries belong to the native engine, which reads them beside the roles; an engine bound by a tenant to Open Policy Agent never sees them. Why they are built this way is [Decision 0035](../../decisions/0035-access-control-lists.md).

![An entry of an access control list: a user, client or group holds, by an entry, one permission of a resource server on one resource, whose kind is the permission's and which has an identifier](../../images/diagrams/authorization-access-entry.svg)

### An entry

| Part | What it is | Rules |
|---|---|---|
| Identifier | A new identifier for every entry | It is how an entry is read and removed |
| Resource server | Its namespace, a resource server's audience | Never `hodor:admin`: `authorization.namespace_reserved` |
| Permission | A permission written `resource:action`, such as `document:read`. Its first half is the kind of the resource | It must be declared for the resource server: `authorization.permission_not_declared` |
| Resource | The resource's identifier, as the application names it in a request | 1 to 255 characters, no control character: `authorization.resource_invalid` |
| Principal | A user, a client or a group, by its identifier, as for [assignments](#assignments). A service account and an agent are users | The administration interface refuses one that is not of the tenant, as for assignments |
| Granted at | When it was granted | |

**An entry only allows**, and has no scope, no start, no end and no condition: it holds until it is removed.

- **Granting the same principal the same permission on the same resource again** answers the entry that exists, changes nothing and announces nothing.
- **Removing a permission removes every entry that names it**, as it removes it from every role.
- **An entry that names a user, a client or a group that is removed later stays**, and allows nothing: identifiers are not reused.

### How entries decide

For a request about the resource server `namespace` that names a resource of the kind `kind` with the identifier `id`, and the action `action`, before roles are read ([how the native engine decides](#how-the-native-engine-decides)):

1. The principals are the subject and, for a user, every group in the user's resolved attribute `groups`, as for roles.
2. The entries of the tenant for `namespace`, the permission `kind:action` and the resource `id` that name one of the principals are read, at most 64.
3. If there is one, the answer is **allow** with the reason `matching_entry`. It names each entry that allowed, written `entry:<identifier>`, and reports the tenant's role revision.
4. If there is none, roles decide, as [the native engine decides](#how-the-native-engine-decides). A deny still says `no_matching_role`: the answer does not tell whether the resource has entries for others.

A request that names no resource identifier is decided by roles alone. An entry allows only on its own resource: `document:read` on `d-42` says nothing about `d-43`, nor about `d-42` of another resource server.

**Entries are not cached.** They are read at every decision that names a resource, in one query on an index of the tenant, the resource server, the resource and the principal. A new entry, a removed one, and a person taken out of a group that an entry names all take effect on the next decision, whichever instance of Hodor answers it. Granting and removing entries does not raise the role revision, so it does not make the engine read every principal's roles again.

A simulation says which entry decided, as it says which role did.

### Operations of access control lists

| Use case | What it does |
|---|---|
| Grant | Gives a principal a permission on one resource, or answers the entry that already does |
| Remove | Removes an entry by its identifier |
| Entry | Reads one entry by its identifier |
| Entries | Lists the entries of a resource server, oldest first, a page at a time, filtered by resource kind, resource and principal |

### Events of access control lists

| Event type | When |
|---|---|
| `authorization.access_entry_granted` | An entry was granted; carries its identifier, the namespace, the permission, the resource and the principal |
| `authorization.access_entry_removed` | An entry was removed; carries the same |

### Port of access control lists

| Port | Purpose |
|---|---|
| `AccessListStore` | Store, read, list and remove a tenant's entries, find the one that names the same principal, permission and resource, and read the entries of one resource that name some principals |

### Storage of access control lists

`authorization.access_entry`, migration 0061:

| Column | Type | Notes |
|---|---|---|
| `tenant_id`, `id` | `uuid`, `uuid` | Primary key |
| `namespace` | `text` | Never `hodor:admin` |
| `permission` | `text` | With the namespace and the tenant, a reference to `authorization.permission`: an entry goes with its permission |
| `resource_kind` | `text` | Generated: the first half of the permission |
| `resource_id` | `text` | 1 to 255 characters |
| `principal_kind`, `principal_id` | `text`, `text` | `user`, `client` or `group`; the identifier has 1 to 255 characters. Not a reference, as for assignments: contexts do not reference each other's tables |
| `granted_at` | `timestamptz` | |

A tenant table under row-level security. The namespace, the permission, the resource and the principal are unique together in a tenant. An index on the tenant, the namespace, the resource kind and the resource answers the decisions and the listings of a resource; another on the tenant and the principal answers the listings of a principal.

### Command-line tool

What an administrator does through [the administration interface](../../api/admin-api.md#access-control-lists), an operator can do with `hodor-cli`, against the database, naming the tenant by its slug and the resource server by its audience. A refusal has the same code, and the command exits with a status that is not zero.

| Command | Does |
|---|---|
| `hodor-cli authorization access-entry grant --tenant <slug> --namespace <audience> --permission <resource:action> --resource <id> (--user <id> \| --client <id> \| --group <id>)` | Grants an entry, or finds the one that exists, and prints `granted <entry id>` |
| `hodor-cli authorization access-entry list --tenant <slug> --namespace <audience> [--resource-kind <kind>] [--resource <id>] [--user <id> \| --client <id> \| --group <id>]` | Prints `<entry id> <permission> <resource> <principal kind>:<principal id>` for every entry that matches, oldest first |
| `hodor-cli authorization access-entry remove --tenant <slug> --id <entry id>` | Removes an entry, and prints `removed`, or `no such entry` |

## Linkerd policies from roles

Linkerd checks no token and asks no outside decision. What it offers is its own policy: a `Server` names a port of some pods, an `AuthorizationPolicy` says who may reach it, and a `MeshTLSAuthentication` lists the identities of the workloads it lets in. [Decision 0029](../../decisions/0029-hodor-in-a-service-mesh.md#linkerd-gets-three-paths-since-it-can-ask-no-outside-decision) gives Linkerd a coarse path between workloads: policies written from Hodor's roles. `hodor-cli mesh linkerd-policy` writes them for one application (Issue-111). How the command chose what it writes is [Decision 0059](../../decisions/0059-linkerd-policies-from-roles.md).

### Who is let in

The command lets in the Linkerd identity of every service account that holds a role on the application's resource server. For each client of the tenant bound to a Linkerd identity ([an identity forwarded by a proxy](oauth.md#an-identity-forwarded-by-a-proxy)), the identity is written when all of these hold:

- the client is enabled, its application is enabled, and the client acts as a principal;
- the principal is a service account of the tenant, active: not disabled, not deleted;
- the service account, or a group it is in, directly or through other groups, has an assignment in force at the moment of the run whose role is of the resource server's namespace, or includes such a role as far as inclusion goes;
- that assignment is for the whole tenant, for this application, or for an organization the service account is a member of.

Several clients may be bound to the same Linkerd identity, one in each application, when they all act as the same service account, as `hodor-ext-authz` needs ([Decision 0058](../../decisions/0058-hodor-ext-authz.md#an-identity-binds-the-clients-of-one-service-account)). The identity is then written once, when any one of those clients meets these conditions: disabling one of them, or its application, leaves the identity let in as long as another is enabled, since the workload still gets tokens through it. A client of another service account cannot be bound to an identity a client already holds (`oauth.client_linkerd_identity_taken`), so an identity names one service account of the tenant, and a role held by one service account never lets in another's workload.

What the role allows is not looked at: any role on the resource server lets the workload reach it, and what it may do there is still decided by the application, which can ask [the Authorization API](#the-authorization-api) with the caller's identity. A condition on a permission is not run. An assignment to the client itself is not read, since a client bound to a Linkerd identity acts as its service account. Everything is read in the named tenant alone, under row-level security, so a service account of another tenant never appears, even when it is bound to the same Linkerd identity.

The roles are read whichever engine the resource server is bound to. For a resource server bound to Open Policy Agent, they are what the policy reads, if it reads them at all.

### What is written

One file, holding two resources of `policy.linkerd.io/v1alpha1`, both named `hodor-<application identifier>` unless `--name` gives another name, in the Kubernetes namespace `--namespace` names, and labelled `app.kubernetes.io/managed-by: hodor-cli` and `app.kubernetes.io/part-of: hodor`:

- a `MeshTLSAuthentication` whose `identities` are the Linkerd identities let in, exactly, in order, each once;
- an `AuthorizationPolicy` whose `targetRef` is the `Server` named by `--server`, and whose `requiredAuthenticationRefs` names that `MeshTLSAuthentication`.

The `Server` is the operator's: it says which pods and which port the application listens on, which Hodor does not know.

The file is YAML whose two documents are written in JSON, which is YAML too, and which every YAML reader reads the same way. It starts with a comment naming the application, and holds nothing that changes from one run to the next unless the identities, the names or the target change, so a file under version control changes only when the policy does.

```yaml
# Written by hodor-cli mesh linkerd-policy for the application 0193f1c4-0000-7000-8000-00000000000a of the tenant acme.
# Apply it as it is and do not edit it: the next run reads it back to say what changed.
---
{
  "apiVersion": "policy.linkerd.io/v1alpha1",
  "kind": "MeshTLSAuthentication",
  "metadata": {
    "labels": {
      "app.kubernetes.io/managed-by": "hodor-cli",
      "app.kubernetes.io/part-of": "hodor"
    },
    "name": "hodor-0193f1c4-0000-7000-8000-00000000000a",
    "namespace": "billing"
  },
  "spec": {
    "identities": [
      "invoicer.billing.serviceaccount.identity.linkerd.cluster.local"
    ]
  }
}
---
{
  "apiVersion": "policy.linkerd.io/v1alpha1",
  "kind": "AuthorizationPolicy",
  ...
}
```

**When no service account holds a role**, the `MeshTLSAuthentication` names one identity, `nobody.hodor.serviceaccount.identity.linkerd.invalid`, which no workload can have: `invalid` is a name reserved by RFC 6761 that no trust domain uses. Linkerd refuses an empty list, and leaving the two resources out would leave in the cluster the ones an earlier run wrote, with every identity they let in.

### Written, never applied

The command reads the database and writes a file. It talks to no cluster and needs no right in any. The operator applies the file, with `kubectl apply` or through the tool that deploys their cluster, as Decision 0029 chose: a controller that applies policies as roles change would need rights over every cluster's policies, and is not built.

So **the policy trails the roles until the command is run again and its file applied**. A role given is not let in by Linkerd before that; a role taken away still lets the workload through Linkerd until then, though the application, if it asks the Authorization API, refuses it at once. An operator who runs the command on a schedule, or after each change of roles, keeps the trail short.

### What changed since the last run

The last run is remembered by its own file. Before writing, the command reads the file `--output` names, if there is one, and compares what it holds with what it is about to write. It prints, one per line:

| Line | When |
|---|---|
| `added <identity>` | An identity is let in that the last run did not let in. On a first run, every identity |
| `removed <identity>` | An identity the last run let in is not let in any more |
| `changed namespace <before> <after>`, `changed name <before> <after>`, `changed server <before> <after>` | The resources move or target another `Server`. Those the last run wrote stay in the cluster until the operator deletes them |
| `no service account holds a role on <audience>` | Nobody is let in |
| `wrote <file>` | Last, when the file was new or changed |
| `unchanged <file>` | Last, when the file already held exactly this; it is not written again |

Identities come in order, added before removed. The identity that lets nobody in is never reported as added or removed.

The file is replaced whole, through a file beside it renamed over it, so a run that fails leaves the last one as it was. A file that does not read as one this command wrote, or that was written for another application, is not replaced: it may be something else, and the command refuses rather than overwrite it.

### The command

| Command | Does |
|---|---|
| `hodor-cli mesh linkerd-policy --tenant <slug> --application <application identifier> --namespace <Kubernetes namespace> --server <Server name> --output <file> [--name <name>]` | Writes the two resources for the application to the file, and prints what changed since the file was last written |

It takes `--database-url` or `HODOR_DATABASE_URL`, the application role, as the other commands do. It refuses, with a status that is not zero and nothing written:

| Code | When |
|---|---|
| `tenant.not_found` | No tenant has the slug |
| `oauth.application_not_found` | The tenant has no such application |
| `oauth.resource_server_not_found` | The application has no resource server: there is no role on it to hold |
| `authorization.linkerd_name_invalid` | The namespace is not a Kubernetes label: 1 to 63 lower-case letters, digits and `-`, starting and ending with a letter or a digit. Or the name or the `Server` is not a Kubernetes name: such labels separated by `.`, 253 characters at most. A name made from the application's identifier always is |
| `authorization.linkerd_policy_unreadable` | The file exists but cannot be read, or is not a policy this command wrote |
| `authorization.linkerd_policy_of_another_application` | The file was written for another application |
| `authorization.linkerd_policy_unwritable` | The file cannot be written |

## Open Policy Agent as an engine

The engine `open_policy_agent` asks an Open Policy Agent instance through its Data API. It lives in its own crate, `hodor-authorization-opa`, which depends on this context and the kernel only. Nothing in this context knows that Open Policy Agent exists ([Decision 0010](../../decisions/0010-opa-integration.md)). The integration as a whole, with bundles and the policy lifecycle, is in [the authorization architecture](../authorization.md#open-policy-agent-integration). This section is what the engine does with one request.

### Which instance answers

Instances are named by whoever operates the installation, in the server's configuration, never by a tenant, a binding or a request:

| Setting | Meaning |
|---|---|
| `HODOR_OPEN_POLICY_AGENT_ADDRESS` | The shared instance. It runs only policy written by the operator, parameterized by each tenant's data |
| `HODOR_OPEN_POLICY_AGENT_TENANT_ADDRESSES` | Instances dedicated to one tenant each, as `tenant-identifier=address` pairs separated by commas. Policy written by a tenant runs only in an instance of its own |
| `HODOR_OPEN_POLICY_AGENT_TOKEN` | The bearer token Hodor presents to every instance. Open Policy Agent's own interface must require it, and be reachable only from Hodor |

A tenant with an instance of its own is answered by it; any other tenant by the shared instance. With neither, the engine is still registered and answers `indeterminate` with `policy_engine_not_configured`, so that a binding to it fails closed instead of being refused.

An address is an origin, `http://` or `https://`, a host and an optional port, with no path, query, fragment, name or password. Plain HTTP is accepted because the default deployment is a sidecar on `localhost`; the server warns at startup about a plain HTTP address that is not on the machine itself.

### How the instance is reached

Not through the guarded client of [outbound HTTP](../../security/outbound-http.md): that client refuses private addresses, which is where Open Policy Agent lives. The engine has a client of its own, which **calls only the configured origins, exactly**, and refuses everything else, whatever the address resolves to. The addresses come from the operator, and the path is built by the engine, so no input of a tenant or a caller can steer a request anywhere else. The rules that are not about addresses stay: no redirects, no proxy, a limit on the size of the answer (64 kibibytes) and on time.

### The decision path

```text
POST /v1/data/hodor/tenants/t<tenant>/resource_servers/r<namespace>/decision
```

- `<tenant>` is the tenant's identifier, from the caller's credential, as 32 hexadecimal digits.
- `<namespace>` is the first 32 hexadecimal digits of the SHA-256 of the binding's namespace, the resource server's audience. An audience is an address or a name that cannot be a segment of a Rego package; its digest can.

Both come from the `TenantContext` and the binding. **Nothing in the request is part of the path**: an attribute, a resource kind or an identifier that names another tenant or another path is only input that the policy sees.

The policy that answers a tenant's resource server is therefore the rule `decision` of the package `hodor.tenants.t<tenant>.resource_servers.r<namespace>`. Whoever writes the policy declares that package; `hodor-cli policy-agent bundle-name --tenant … --namespace …` prints it, and publishing refuses a module whose package is outside the tenant's tree.

### The input

```json
{
  "input": {
    "namespace": "https://api.example.com",
    "subject": { "kind": "user", "id": "…", "attributes": { … } },
    "asserted": { … },
    "resource": { "kind": "document", "id": "…", "attributes": { … } },
    "action": "read",
    "context": { … }
  }
}
```

`subject.attributes` are those Hodor resolved. `asserted` is empty unless the binding trusts what the caller asserts.

### The answer

The only answer taken is a result that is an object with a boolean `allow`:

```json
{ "result": { "allow": true, "reason": "owner_may_read", "policies": ["documents/owner"] } }
```

| What came back | Effect | Reason |
|---|---|---|
| `allow` is `true` | `allow` | `reason` if given, otherwise `policy_allowed` |
| `allow` is `false` | `deny` | `reason` if given, otherwise `policy_denied` |
| No `result`: the rule is not defined for this input, or no policy exists at the path | `indeterminate` | `policy_undefined` |
| Anything else: `allow` missing or not a boolean, a `reason` that is not a code of lower-case letters, digits and `_`, `policies` that are not at most 64 strings, a body that is not JSON | `indeterminate` | `policy_answer_malformed` |

`policies` become the decision's matched policies. The revision comes from the answer's provenance: see [the revision of a decision](#the-revision-of-a-decision).

### Failures

Every failure is `indeterminate`, with its own reason. The evaluation then treats it like any other failure of an engine: it denies, unless the binding lets that action fail open.

| Reason | Cause |
|---|---|
| `policy_engine_timed_out` | No answer within the binding's time limit |
| `policy_engine_unreachable` | No connection, twice |
| `policy_engine_error` | An answer with a status other than 200 |
| `policy_engine_unavailable` | The instance's circuit is open |
| `policy_engine_not_configured` | No instance answers this tenant |

- **Time.** The binding's time limit is the whole budget. Each attempt is given what is left of it as its own limit on the connection.
- **One retry**, only when the first attempt could not connect and time is left. It is made at once: a context has no timer, so there is no wait and no jitter. There is never a retry after a time-out or an error status, which would only double the load on an instance that is already struggling.
- **A circuit breaker per instance.** It opens after 5 failures in a row, or when at least half of the last 10 seconds' requests failed and there were at least 10 of them. While it is open the instance is not called, and the answer is `policy_engine_unavailable` at once. After 5 seconds one request is let through as a probe: if it succeeds the circuit closes, if not it opens again for another 5 seconds. Only the instance's failures count (time-outs, connections, error statuses); an undefined or malformed answer is a fault of the policy, not of the instance.

### How policies reach an instance

In production, only as signed bundles that the instance pulls from Hodor: see [Bundles](#bundles). Hodor never sends a policy through Open Policy Agent's Policy API. The tests of the engine alone load policies into a container of their own as files; the tests of the bundles load them the production way.

### The revision of a decision

The engine asks with `?provenance=true`, and Open Policy Agent answers with the revision of every bundle it has activated. The revision of the tenant's bundle, named `t<tenant>`, is the decision's `policy_version`. An answer without it, from an instance that loaded its policies some other way, has no revision.

### The capabilities file

`deploy/open-policy-agent/capabilities.json` lists the built-in functions a policy may use. It is the list of Open Policy Agent 1.10.1 without:

| Built-in | Why it is removed |
|---|---|
| `http.send` | Calls any address from inside a decision |
| `net.lookup_ip_addr` | Resolves names: a lookup is a request, and its answer leaks what the network looks like |
| `opa.runtime` | Reads the instance's configuration and environment, where its credentials are |
| `providers.aws.sign_req` | Signs requests to a cloud with credentials of the instance |

Its `allow_net` is empty, so no built-in may reach the network even if one were added back. The functions that only compute on addresses (`net.cidr_contains` and the others of `net.cidr_*`) stay: they read nothing outside the policy.

Open Policy Agent has no setting that limits the built-ins of a running instance. The file is enforced when a policy version is checked, tested and simulated (`opa check`, `opa test` and `opa eval`, each with `--capabilities`; see [the policy lifecycle](#the-policy-lifecycle)), so no bundle using a removed built-in is ever published. An instance should run without a route out of its network as well.

## Bundles

An Open Policy Agent instance gets its policies and data from Hodor only, as signed bundles that it pulls. It reports which revision it runs, and uploads the decisions it made. This is the other direction from the engine: there Hodor calls the instance, here the instance calls Hodor. The two directions have their own credentials:

| Direction | Credential | Where it is set |
|---|---|---|
| Hodor asks an instance for a decision | `HODOR_OPEN_POLICY_AGENT_TOKEN`, the bearer token the instance's interface requires | The server's configuration and the instance's authorization policy |
| An instance pulls bundles, reports its status and uploads decisions | A credential of that instance alone, issued by Hodor when the instance is registered | Hodor keeps its hash; the instance's configuration holds the credential |

All of it lives in `hodor-authorization-opa`, which depends on this context and the kernel only. Nothing in this context knows about bundles.

### Instances

An instance is registered by whoever operates the installation, with `hodor-cli policy-agent instance add`:

- **Shared**, without a tenant. It may pull the bundle of any tenant, but only bundles written by the operator.
- **Of a tenant's own**, with `--tenant`. It may pull that tenant's bundle and no other, whoever wrote it.

That is the isolation rule of [Decision 0010](../../decisions/0010-opa-integration.md): Rego written by a tenant never reaches an instance that runs another tenant's policies, because Rego can read every document an instance holds.

Registering an instance prints its credential once: `hodor_pa_` followed by 43 characters, 32 random bytes in base64url. Hodor keeps only the SHA-256 of it. A high-entropy credential needs no slow hash ([Decision 0004](../../decisions/0004-token-formats.md)). An instance is never deleted. Disabling it refuses its credential at once, and the instance keeps running the last bundle it activated.

The instances are the installation's, not a tenant's, so they are a platform table: a shared instance is known before any tenant is. Registering and disabling them is not in a tenant's audit log; it is done by the operator from the command line. Managing them through the administration interface is Issue-80.

### What a bundle holds

A bundle is built for one tenant and holds:

- the tenant's policy modules (`.rego` files) and data documents (`data.json` files), at the paths they were given under the tenant's tree `hodor/tenants/t<tenant>/`;
- `.manifest`, with the revision and one root, `hodor/tenants/t<tenant>`;
- `.signatures.json`, Hodor's signature over every other file.

The root is what keeps tenants apart in a shared instance: Open Policy Agent refuses a bundle that writes outside its roots, and two bundles whose roots overlap. Before signing, Hodor checks every module: its `package` must be `hodor.tenants.t<tenant>` or a package below it, and a data document must sit under the tenant's tree. A file of any other kind is refused. Whether the modules compile, against [the capabilities file](#the-capabilities-file), is [the policy lifecycle](#the-policy-lifecycle)'s to check: a bundle is built only from a tested version.

Each bundle records **who wrote it**: the operator or the tenant. Only a bundle written by the operator is served to a shared instance. `hodor-cli policy draft` takes `--written-by operator` or `--written-by tenant`, and it is `tenant` unless the operator says otherwise, so that a mistake keeps a bundle off the shared instance rather than putting it there.

The revision is a number per tenant: 1, then 2, and so on, written as text in the manifest. A bundle is never changed or removed once it is published. Publishing a previous version again is a new revision; that is [the rollback](#publishing-and-rolling-back).

### Signing

Hodor signs bundles with **a key of the installation**, an ECDSA P-256 key (ES256). It is not a tenant's signing key: those rotate every 90 days and sign tokens, and every instance would need every tenant's key. The operator makes the key with `hodor-cli policy-agent signing-key`, which prints the private key and the public key. The public key goes into each instance's configuration. Only the command-line tool, which publishes, needs the private key: `HODOR_OPEN_POLICY_AGENT_SIGNING_KEY_FILE` names the file that holds it, and `HODOR_OPEN_POLICY_AGENT_SIGNING_KEY_ID` its name, `hodor` by default. The server serves the bundles as they were signed and never holds the key.

The signature is Open Policy Agent's own format. `.signatures.json` holds one JSON Web Signature in compact form. Its header names the algorithm and the key (`kid`). Its payload lists every other file of the bundle with the SHA-256 of its contents. Hodor writes JSON files in the canonical form Open Policy Agent hashes them in: keys sorted, no space, numbers as written. Their bytes and their hash therefore agree whichever way they are read.

To change the key, the operator adds the new public key to every instance under a new name, then publishes with the new key. Instances verify each bundle with the key its `kid` names.

### The service interface

| Route | Called by Open Policy Agent to |
|---|---|
| `GET /opa/bundles/t<tenant>` | Download the tenant's latest bundle |
| `POST /opa/status` | Report which revision of each bundle it runs |
| `POST /opa/logs` | Upload the decisions it made |

The routes belong to no tenant, since a shared instance serves several. Every request carries the instance's credential as a bearer token. A missing, unknown or disabled credential is answered `401`, with nothing else.

**Bundles.** A bundle the instance may not pull is answered `404`, exactly like a tenant with no bundle, so an instance cannot tell another tenant's bundle from no bundle at all. The answer carries an `ETag`, the SHA-256 of the archive. A request whose `If-None-Match` matches it is answered `304` without the archive. The archive is `application/gzip`.

**Status.** Open Policy Agent's status report names each bundle with its active revision, when it was last activated and its last error. For each bundle of a tenant the instance serves (its own tenant, or any tenant for a shared instance), Hodor keeps the latest report, one per instance and tenant. Bundles of other tenants are ignored. This is the record [the policy lifecycle](#activation) reads to know when a revision is active everywhere.

**Decision logs.** Open Policy Agent uploads its decisions as gzip-compressed JSON arrays. Hodor accepts at most 1 mebibyte compressed and 8 mebibytes once expanded, and at most 10,000 decisions per upload. For each decision under the tree of a tenant the instance serves, Hodor keeps:

- the decision's identifier;
- its path;
- the revision of the tenant's bundle;
- whether it allowed;
- when it was made.

The same decision uploaded twice is kept once. **Neither the input nor the whole result is kept**: they can hold personal data, and masking them belongs to the record of decisions (Issue-76). That issue joins these decisions to the ones Hodor records. Decisions outside a tenant's tree, or of a tenant the instance does not serve, are dropped. An upload whose body says `Content-Encoding: gzip` is expanded; a status report may come either way.

The status and log reports may be up to 1 mebibyte, larger than the 64 kibibytes of every other request.

### Configuring an instance

```yaml
services:
  hodor:
    url: https://hodor.example.com/opa
    credentials:
      bearer:
        token: hodor_pa_…
bundles:
  t0193a1…:
    service: hodor
    resource: bundles/t0193a1…
    signing:
      keyid: hodor
keys:
  hodor:
    algorithm: ES256
    key: |
      -----BEGIN PUBLIC KEY-----
      …
      -----END PUBLIC KEY-----
status:
  service: hodor
decision_logs:
  service: hodor
```

Every instance is started with the mask policy of the record of decisions next to its configuration, `opa run --server --config-file config.yaml deploy/open-policy-agent/decision-log-mask.rego`, so that no input leaves it ([who writes the record](#who-writes-it)).

An instance of a tenant's own lists that tenant's bundle. A shared instance lists one bundle for each tenant it answers. `hodor-cli policy-agent bundle-name --tenant` prints the name, and `--namespace` prints the package a resource server's `decision` rule belongs to.

### Storage of bundles

| Table | Kind | Holds |
|---|---|---|
| `platform.policy_agent_instance` | Platform table | Identifier, unique name, the tenant of an instance of a tenant's own, the SHA-256 of the credential, when it was registered and disabled |
| `"authorization".policy_bundle` | Tenant table | Revision (primary key with the tenant), who wrote it, the archive, its SHA-256, when it was published. Append only for the application role |
| `"authorization".policy_agent_status` | Tenant table | One row per instance: active revision, last activation, last error, when it was reported |
| `"authorization".policy_agent_decision` | Tenant table | One row per instance and decision identifier: path, revision, whether it allowed, when it was made and received |

The instance table is the second platform table after the tenant directory. It holds no secret, only a hash. It must be readable before a tenant is known, because a credential is checked first.

### Events of bundles

| Event | When | Data |
|---|---|---|
| `authorization.policy_bundle_published` | A bundle is published | Revision, who wrote it, the SHA-256 of the archive |

## The policy lifecycle

A bundle is published only from a **policy version that was checked and tested** with the `opa` binary. Between the files someone writes and the bundle an instance pulls there are four steps: a version is drafted, validated, tested and published. A simulation may be run on the way. A rollback publishes an earlier version again. The mechanism that runs `opa` is [Decision 0026](../../decisions/0026-policy-checks-in-a-sandbox.md). The whole lifecycle lives in `hodor-authorization-opa`, like the bundles; running the binary is the adapter `hodor-adapters-policy-check`.

### Versions

A tenant's policy is the set of files its bundle holds: Rego modules and data documents, at their paths under the tenant's tree. A **version** is one such set, numbered 1, 2 and so on per tenant. It records:

- who wrote it, the operator or the tenant, as for a bundle;
- its files, checked as a bundle's are when it is drafted (paths, kinds, the package of every module, size), with data documents in canonical form;
- its **digest**: the SHA-256 of the canonical JSON `{"files":[{"path":…,"sha256":…},…]}`, files by path, which names its contents whoever reads it;
- its state, and the report of its last check.

**A version never changes.** Editing a policy is drafting a new version. Files whose name ends in `_test.rego` are the version's tests. They are checked and run like the other modules, and left out of every bundle the version is published in.

### States

![The states of a policy version: draft makes it draft; validate makes it validating; compiling makes it validated, not compiling makes it rejected; test makes a validated version testing; every test passing makes it tested, a failing test makes it rejected; publishing a tested version, or rolling back to it, leaves it tested](../../images/diagrams/authorization-policy-version-states.svg)

| State | Means |
|---|---|
| `draft` | Drafted, not checked |
| `validating` | Waiting for the worker to check it |
| `validated` | Compiles in strict mode against the capabilities file |
| `testing` | Waiting for the worker to run its tests |
| `tested` | Its tests pass. Only a tested version can be published |
| `rejected` | It did not compile, a test failed, or a run took too long. Final: the report says why, and the fix is a new version |

`validate` and `test` only ask: the worker does the work on its next pass and records the report. A version with no test file is tested with no test; the report says it holds none. Whoever publishes it sees that.

### What the worker runs

The worker looks for versions waiting in `validating` or `testing`, and simulations waiting, in every tenant. It works through them one tenant at a time, under an advisory lock so that two workers do not check the same version. For each run it writes the version's files into a new directory, under the tenant's tree as a bundle holds them, with Hodor's capabilities file, and runs:

| Step | Command | Refused when |
|---|---|---|
| Validate | `opa check --strict --capabilities capabilities.json policy` | Any error: a parse error, a type error, an unsafe variable, a removed built-in, anything strict mode refuses |
| Test | `opa test --capabilities capabilities.json --format json policy` | A test fails or errs, or the modules do not compile |
| Simulate | `opa eval --capabilities capabilities.json --data policy --data simulation …` | It is not refused; it reports |

A run that takes longer than its limit is killed and the version refused with `policy_check_timed_out`. A run that cannot start, because the binary is missing or the directory cannot be written, leaves the version waiting and is tried on a later pass. The report keeps, for each problem, the file and line within the tenant's tree, the code `opa` gave and its message; for each test, its name, its package and whether it passed.

### Simulation

A simulation evaluates a validated or tested version against **requests given by whoever runs it**, never against the decisions Hodor recorded. Those hold no input, so that no personal data is kept for them (see [Bundles](#the-service-interface)).

- It names a resource server and up to 100 inputs, each the `input` document the engine would send ([the input](#the-input)), 1 mebibyte in all.
- The worker evaluates the resource server's `decision` rule for every input with the version. It does the same with the version of the tenant's latest bundle, when that bundle was published from a version. Both run in one process each, through a module of Hodor's own that is never published.
- The result, for each input, is the version's answer, the published answer, and whether they differ. An input whose rule is not defined is reported as undefined.
- **The inputs are erased when the simulation is done**: only the results are kept, by position in the list. Whoever writes inputs should still write made-up subjects, as they would in a test.

### Publishing and rolling back

- **Publishing** takes a tested version, builds and signs its bundle as [Bundles](#bundles) say, without its test files, and records which version each revision was built from. Bundle and record are written in one transaction.
- **Rolling back** to revision `n` publishes the version revision `n` was built from **as a new revision**. History is never rewritten: after a rollback from 3 to 1, the latest revision is 4, with the files of 1. An instance runs it after its next pull, as it would any revision. A revision published before versions existed, or written into the store some other way, has no version and cannot be rolled back to.

Publishing directly from a directory of files, as `hodor-cli policy-agent publish` did, is no longer possible: every bundle comes from a tested version.

### Activation

A revision is published when it is stored; it is **active** when every instance that should run it says it does. The instances that should run a tenant's bundle are its enabled instances that may pull it:

- an instance of the tenant's own, always;
- a shared instance, when the bundle was written by the operator and the instance has reported this tenant's bundle at least once. A shared instance pulls only the tenants listed in its configuration, so it is not waited for until it shows it is one of them.

The status of a tenant's policy lists those instances with the revision each last reported, when, and its last error. It says **pending activation** while one of them runs an older revision or has never reported. With no such instance, nothing is waited for, and the status says that no instance runs it.

### A lagging instance

An instance that runs an older revision than the latest published one is lagging. A short lag is normal: an instance pulls on its own schedule, a minute or two by default. A long one means it cannot pull, or refuses the bundle. Its answers then come from a policy someone replaced, perhaps because it allowed too much.

So the engine compares the revision a decision was made with ([the revision of a decision](#the-revision-of-a-decision)) to the tenant's latest published revision. When the latest was published **more than the allowed lag ago**, five minutes by default (`HODOR_OPEN_POLICY_AGENT_REVISION_LAG_SECONDS`), and the decision was made with an older revision or with none, the answer is `indeterminate` with the reason `policy_revision_stale`, and the binding's failure policy applies. Within the lag, the older revision's answer stands.

The latest revision of each tenant is read from storage and kept for 10 seconds. If it cannot be read, the answer is `indeterminate` with `policy_revision_unknown`. A tenant with no published bundle has nothing to lag behind.

### Operations of the lifecycle

| Operation | Who | Does |
|---|---|---|
| `draft` | Operator, command line | Checks the files and stores a new version in `draft` |
| `validate` | Operator, command line | Moves a draft to `validating` |
| `test` | Operator, command line | Moves a validated version to `testing` |
| `simulate` | Operator, command line | Stores a simulation of a validated or tested version, waiting for the worker |
| `run_pending` | Worker | Checks, tests and simulates what waits in a tenant |
| `publish` | Operator, command line | Publishes a tested version as the next revision |
| `roll_back` | Operator, command line | Publishes the version of an earlier revision as the next revision |
| `status` | Operator, command line | The latest revisions, what each instance runs, whether activation is pending |

`hodor-cli policy draft|validate|test|simulate|publish|rollback|status|versions|show` call them. `validate`, `test` and `simulate` wait for the worker's report, a minute by default (`--wait`). The administration interface and the console are Issue-80.

### Events of the lifecycle

| Event | When | Data |
|---|---|---|
| `authorization.policy_version_drafted` | A version is drafted | Its number, who wrote it, its digest |
| `authorization.policy_version_checked` | The worker validated or tested a version | Its number and the state it reached |
| `authorization.policy_version_published` | A version is published | Its number, the revision, whether it was a rollback |

No event carries a file, an input or a result.

### Storage of the lifecycle

| Table | Holds |
|---|---|
| `"authorization".policy_version` | Number (primary key with the tenant), who wrote it, the files as JSON, the digest, the state, the last report as JSON, when it was drafted and last changed |
| `"authorization".policy_publication` | One row per revision built from a version: the revision and the version's number. Append only for the application role, like the bundles |
| `"authorization".policy_simulation` | Identifier, the version, the resource server, the inputs while it waits, the results once done, its state, when it was asked for and done |

All three are tenant tables under row-level security. The files and the reports are text: no column of them holds a secret.

## Not built yet

| Item | Planned in |
|---|---|
| Roles given through groups and organizations | When groups and organizations exist ([Decision 0023](../../decisions/0023-what-0.2.0-holds.md)) |
| Assigning and revoking roles through the administration interface. Today the only way to give a role is [the bootstrap command](../../api/admin-api.md#the-first-administrator), and there is no way to take one away | Phase 2 |
| Conditions on per-resource access control lists, on policies that target a resource kind, and static type checking of conditions | Not planned before 0.2.0 ([Decision 0023](../../decisions/0023-what-0.2.0-holds.md), [Decision 0025](../../decisions/0025-condition-language.md)) |
| The administration interface asking through the engine contract instead of the check above | With the management of Issue-80 |
| A bound per client at the Authorization API: the caller is known only once its token or key is checked, which a limit is meant to spare; it is bounded per address and per tenant ([limits on requests](tenant.md#limits-on-requests)) | When a tenant needs it |
| The record of decisions | Issue-76 |
| Retention of the decisions instances upload, and joining them to the record of decisions | Issue-76 |
| A discovery bundle, so that a shared instance learns the tenants it answers without listing them in its configuration | When the number of tenants calls for it |
| A health check of each instance every 5 seconds. Today an instance's health is known from the decisions it answers, through its circuit, and from the status it reports | Issue-80 |
| Instances and their credentials managed through the administration interface, a query token of each instance's own for the Data API, and mutual TLS | Issue-80 |
| A cache of decisions | When a binding declares its policy deterministic |
| Managing bindings, permissions, roles and assignments through the administration interface, the command-line tool and the console | Issue-80 |
| Relationships between resources (relationship-based access control) | Later phase ([Decision 0023](../../decisions/0023-what-0.2.0-holds.md)) |
| Entries of an access control list that deny, and entries with a scope, a start, an end or a condition | When asked for ([Decision 0035](../../decisions/0035-access-control-lists.md)) |
| Managing access control lists from the console | With the console pages of authorization |
| A controller that applies Linkerd policies as roles change, and Linkerd policies that target an `HTTPRoute` instead of a whole `Server` | Not in 0.4.0 ([Decision 0029](../../decisions/0029-hodor-in-a-service-mesh.md#alternatives-considered)) |
