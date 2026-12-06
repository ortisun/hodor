# Domain model

## Bounded context map

![The bounded contexts of Hodor and how they depend on each other. Above, federation implements the Authenticator service provider interface of authentication and is a Customer/Supplier of identity; saml uses session, keys and identity; authentication is a Customer/Supplier of notification, credential, session and identity and a Conformist of tenant. In the middle row, the contexts the others use: notification, credential, session, keys, identity and tenant. Below, oauth (OAuth 2.x, OpenID Connect, clients and consent) is a Customer/Supplier of session, keys and identity and a Conformist of tenant; provisioning (the SCIM server) is a Customer/Supplier of identity; authorization reads roles and groups from identity through a port, as a policy information point. Aside, audit consumes events from the kernel, the Shared Kernel of identifiers, TenantContext, events and errors, through an access control list. A note says that an arrow goes from the context that uses to the context it uses, and that an arrow without a label is a Customer/Supplier relationship](../images/diagrams/bounded-context-map.svg)

Relevant relationships:

| Upstream → Downstream | Type | Note |
|---|---|---|
| `kernel` → all | Shared Kernel | Kept minimal; changes require review |
| `identity` → `authentication`, `oauth`, `federation`, `provisioning` | Customer/Supplier | Downstream uses the `identity::api` facade |
| `authentication` → `federation` | Open Host (`Authenticator` service provider interface) | Inverts the dependency: federation is a flow step |
| `oauth` ↔ `authentication` | No code dependency | Joined over HTTP: `oauth` requires a session with certain facts; the interaction is orchestrated in `protocol-http` |
| External identity providers → `federation` | Anti-Corruption Layer | Each connector translates the provider into `ExternalIdentity` |
| Open Policy Agent → `authorization` | Anti-Corruption Layer | `OpaAuthorizationAdapter` |
| all → `audit` | Published Language (events) | No context depends on `audit` |

`authorization` needs the subject's roles and groups. It defines the `SubjectAttributeSource` port (a policy information point); the implementation that queries `identity` is wired in the composition root, so `authorization` stays independent of `identity`.

## Ubiquitous language

| Term | Definition |
|---|---|
| **Tenant** | Hard isolation boundary with its own issuer, keys, policies and data. Equivalent to a *realm*. |
| **Organization** | B2B structure *inside* a tenant (a customer or partner company). Not an isolation boundary. |
| **User** | Person or account with an immutable identifier, belonging to exactly one tenant. |
| **Identifier** | Username, email or phone used to locate a user. |
| **External Identity** | A (`provider`, `subject`) pair from an external identity provider linked to a user. |
| **Principal** | The subject of an action: user, service account or agent. |
| **Credential** | Proof of authentication owned by a principal. |
| **Authentication Transaction** | One execution of an authentication flow, from start to session. |
| **Single sign-on Session** | The browser's authenticated state in the tenant. |
| **Client Session** | A client's participation in a single sign-on session. |
| **Device** | One browser at one address of a tenant, recognized by a cookie holding a random identifier, never by a fingerprint; the device a session is started on. |
| **Trusted Device** | A device a person chose to trust after a sign-in of two factors, for a number of days; a fact a flow's condition may read, never a factor. |
| **Risk Signal** | A fact about where a sign-in comes from, such as a new device, a new country or impossible travel, which a flow's conditions read and which never refuses a sign-in by itself. |
| **Application** | A registered system; owns one or more clients and may be a resource server. |
| **Grant** | Authorization given to a client for a subject and a set of scopes. |
| **Token Family** | The chain of refresh tokens that descends from one grant. |
| **Policy** | A versioned authorization rule (native or Rego). |
| **Decision** | The result of an authorization evaluation. |

## Aggregates by context

### `tenant`

![The tenant aggregate. Tenant has the fields id (TenantId), slug (Slug), status (TenantStatus) and settings (TenantSettings) and the operations suspend, reactivate and scheduleDeletion. A tenant holds exactly one TenantSettings, with the fields password (PasswordPolicy), session (SessionPolicy), lockout (LockoutPolicy), registration (RegistrationPolicy), branding (Branding) and quotas (Quotas). A tenant has any number of Domain, with the fields id (DomainId), name (Hostname), verification (VerificationState) and purpose (DomainPurpose)](../images/diagrams/tenant-aggregate.svg)

Invariants: `slug` is unique and never changes; a verified domain belongs to one tenant; a suspended tenant issues no tokens and creates no sessions.

The full specification of this context, with slug rules, lifecycle, settings and storage, is in [the tenant context](contexts/tenant.md).

### `identity`

![The identity aggregates. User has the fields id (UserId), kind (UserKind), status (UserStatus), profile (Profile) and attributes (Attributes) and the operations activate, suspend with a reason, and deactivate. A user holds any number of Identifier (kind, value, verified, primary) and any number of ExternalIdentity (provider, subject, linkedAt, method), and is a member of groups, many to many; a Group has id, name and parent. Organization has id, name and status (OrgStatus); it holds any number of OrganizationUnit (id, parent) and has any number of Membership (user, organization, unit, status) and any number of Invitation (id, email, token, expiresAt). Each membership refers to exactly one user](../images/diagrams/identity-aggregates.svg)

`UserKind` covers `human`, `service_account` and `agent`: workloads and agents are first-class principals with their own lifecycle and audit trail, and never receive human credentials.

Invariants: `(tenant, kind, value)` of an `Identifier` is unique; `(tenant, provider, subject)` of an `ExternalIdentity` is unique; an active `human` user has at least one identifier or one external identity; groups form no cycles.

Users and their login identifiers, the part built in Milestone 1, are specified in full in [the identity context](contexts/identity.md).

"Department" is not an aggregate: it is an `OrganizationUnit` with a type. See the [critical review](critical-review.md).

### `credential`

| Aggregate | Stored state | Operations |
|---|---|---|
| `PasswordCredential` | Argon2id hash in PHC format, parameter version, hash history | `verify`, `change`, `needs_rehash` |
| `TotpCredential` | Encrypted secret, algorithm, digits, period, last accepted step | `verify` (rejects replay of the same step) |
| `WebAuthnCredential` | Credential identifier, COSE public key, counter, authenticator model identifier, backup flags, transports | `verify_assertion` |
| `RecoveryCodeSet` | Code hashes, used markers | `consume` |
| `ApiKey` | Prefix, hash, scopes, expiry | `verify`, `revoke` |
| `Certificate` | SHA-256 fingerprint, subject distinguished name, validity | `matches` |

Passwords, the part built in Milestone 1, are specified in full in [the credential context](contexts/credential.md).

Every credential has a `CredentialId`, an `owner: PrincipalId`, a `status` and created, last-used and revoked timestamps. Client secrets belong to the `oauth` context.

### `session`

![The session aggregates. SsoSession has the fields id (SessionId), user (UserId), authTime (Timestamp), acr (Acr), amr (a list of Amr), lastActivity and absoluteExpiry (Timestamp) and device (DeviceId), and the operations touch, elevate with acr and amr, and revoke with a reason. A single sign-on session holds any number of ClientSession, with the fields client (ClientId), startedAt (Timestamp) and sid (string), and is started on a Device, with the fields id (DeviceId), secret (SecretHash), host (Host) and description (string) and the operation recognize with a secret. A device is known to each person as a KnownDevice, with the fields device (DeviceId), user (UserId), firstSignedIn, lastSignedIn and trustedUntil (Timestamp) and the operations trust until a time and forget with a reason](../images/diagrams/session-aggregate.svg)

Browser sessions, the part built in Milestone 1, are specified in full in [the session context](contexts/session.md).

The session carries the *authentication facts* (`auth_time`, `acr`, `amr`). That is what lets `oauth` decide whether a new login is needed without knowing the `authentication` context.

### `authentication`

| Aggregate | Role |
|---|---|
| `AuthFlow` | Versioned definition: a graph of steps with a type (`required`, `alternative`, `conditional`, `optional`), conditions, and the authenticator of each step |
| `AuthTransaction` | Execution: flow and version, current step, candidate principal, accumulated facts (`amr`), risk signals, expiry, opaque return context |
| `LoginAttempt` | Attempt record (hashed normalized identifier, IP, outcome); the basis for lockout and credential-stuffing detection |

Invariants: a transaction only advances through its current step; it expires in minutes; on completion it is consumed exactly once.

### `federation`

| Aggregate | Role |
|---|---|
| `IdentityProvider` | Connector type, protocol, endpoints or discovery, client identifier, encrypted secret, scopes, claim mapping, just-in-time and linking policies, branding, status |
| `RoutingRule` | Condition (email domain, application, organization) → provider; ordered by priority |
| `PendingAuthorization` | What Hodor keeps while a person is away at an external identity provider: the hash of the `state`, the `nonce` and the sealed `code_verifier` of the request it made; single use, short time to live, bound to the `AuthTransaction` |
| `LinkRequest` | A link request pending proof of control |

### `oauth`

Specified in [the OAuth context](contexts/oauth.md). A client's subject type and sector decide how it knows a person ([pairwise subject identifiers](contexts/oauth.md#pairwise-subject-identifiers)).

![The OAuth aggregates. Application (id, name, firstParty, status) holds any number of Client and has at most one ResourceServer (audience, name, scopes). Client (id, type, redirectUris, grantTypes, authMethod, allowedScopes, requirePkce, tokenPolicy, status) holds at most two ClientSecret (hash, expiresAt) and at most five ClientKey (kid, publicKey as a JWK). Consent (user, client, scopes, expiresAt) refers to exactly one client. Grant (id, subject, client, scopes, session, status) holds at most one RefreshTokenFamily (id, current, generation, with the operations rotate and detectReuse) and at most one AuthorizationCode (hash, challenge, expiresAt)](../images/diagrams/oauth-aggregates.svg)

Invariants: redirect URIs are compared by exact equality; a public client has no secret and requires PKCE; at most two secrets of a client work at once, and only their hashes are kept; an authorization code is redeemed at most once, and a second attempt revokes the grant; presenting an already rotated refresh token revokes the whole family.

### `keys`

A `KeySet` (per tenant and use: `sig`, `enc`, `data`) contains `KeyVersion`s with states `pending → active → retiring → retired`, and `revoked` from any of them. Only one version is `active` per algorithm; a `retiring` version stays in the JWKS until the longest-lived token it signed has expired. A version's key is made and used by a `KeyProvider` and is never read by the context. Specified in [the keys context](contexts/keys.md).

### `authorization`

| Aggregate | Role |
|---|---|
| `Role` | Resource server (namespace), name, permissions, included roles (a hierarchy within the namespace, a composite across namespaces) |
| `Permission` | `resource_type` + `action`, owned by a resource server |
| `RoleAssignment` | Principal (a user or a client; groups and organizations later) → role, scoped to the tenant or one application, with validity |
| `AclEntry` | Specific resource → principal → actions |
| `RelationTuple` | `object#relation@subject` (relationship-based access control) |
| `Policy` / `PolicyVersion` | Native rule (attribute-based access control condition) or Rego module; immutable version with checksum |
| `PolicyBundle` | Published set of versions with a revision; the unit distributed to Open Policy Agent |
| `EngineBinding` | Which engine answers for which *namespace* (resource server) in a tenant, with its failure policy |
| `DecisionRecord` | Recorded decision, with input reduced according to the retention policy |

### `audit`

`AuditRecord`: Identifier, tenant, timestamp, actor (principal, client, IP), action, target, outcome, secret-free metadata, `prev_hash` and `hash`. Immutable.

## Domain events (sample)

| Context | Events |
|---|---|
| `tenant` | `TenantCreated`, `TenantSuspended`, `DomainVerified` |
| `identity` | `UserCreated`, `UserSuspended`, `IdentifierVerified`, `ExternalIdentityLinked`, `ExternalIdentityUnlinked`, `MembershipAdded` |
| `credential` | `PasswordChanged`, `CredentialEnrolled`, `CredentialRevoked` |
| `authentication` | `AuthenticationSucceeded`, `AuthenticationFailed`, `AccountLocked` |
| `session` | `SessionStarted`, `SessionElevated`, `SessionRevoked` |
| `oauth` | `ConsentGranted`, `ConsentRevoked`, `TokenIssued`, `TokenRevoked`, `RefreshTokenReuseDetected`, `ClientSecretRotated` |
| `keys` | `KeyRotated`, `KeyRevoked` |
| `authorization` | `PolicyPublished`, `PolicyRolledBack`, `RoleAssigned`, `RoleRevoked` |

Every event carries `event_id`, `tenant_id`, `occurred_at`, `actor` and `correlation_id`. Reactions across contexts (for example `SessionRevoked` → revoke grants) are event handlers run by the worker, idempotent on `event_id`.
