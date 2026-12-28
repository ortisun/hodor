// The client for the console interface. It is the only place that knows
// paths, headers and the shape of answers; the screens see values. It
// sends only the operations the catalog names (`actions.ts` and
// `operations.ts`), each change with the tag of the read the screen showed
// and each `POST` with an idempotency key. See docs/api/console-interface.md
// and docs/architecture/admin-console.md, "Changing what someone else
// changed".

import { fill, operationOf } from "./operations";

/** Why a request did not do what was asked. */
export class Failure {
  constructor(
    /** The `code` of the problem document; `null` when there was none. */
    readonly code: string | null,
    /** The HTTP status; `0` when the server could not be reached. */
    readonly status: number,
    /** The identifier to quote when reporting the problem. */
    readonly requestId: string | null = null,
    /** The `detail` of the problem document, in English; `null` when there was none. */
    readonly detail: string | null = null,
  ) {}

  /** Someone changed what the screen showed since it was read: nothing was changed. */
  get stale(): boolean {
    return this.status === 412;
  }

  /** The session is gone: the person signs in again. */
  get signedOut(): boolean {
    return this.status === 401 && !this.needsStepUp;
  }

  /**
   * The person must prove who they are again before the console goes on:
   * their console session ended, or the action needs a sign-in of the
   * last five minutes. See docs/api/console-interface.md, "Who may call it".
   */
  get needsStepUp(): boolean {
    return (
      this.status === 401 &&
      (this.code === "console.reauthentication_required" || this.code === "console.step_up_required")
    );
  }
}

export type Permission =
  | "users:read"
  | "users:write"
  | "users:export"
  | "sessions:read"
  | "sessions:revoke"
  | "audit:read"
  | "audit:write"
  | "identity-providers:read"
  | "identity-providers:write"
  | "keys:read"
  | "keys:write"
  | "applications:read"
  | "applications:write"
  | "credentials:read"
  | "credentials:write"
  | "decisions:read"
  | "decision-log:write"
  | "access-entries:read"
  | "access-entries:write"
  | "roles:read"
  | "roles:write"
  | "bindings:read"
  | "bindings:write"
  | "policies:read"
  | "policies:write"
  | "groups:read"
  | "groups:write"
  | "organizations:read"
  | "organizations:write"
  | "workloads:read"
  | "workloads:write"
  | "webhooks:read"
  | "webhooks:write"
  | "posture:write"
  | "certificate-authority:read"
  | "certificate-authority:write"
  | "certificate-authority:sign"
  | "assurance-levels:read"
  | "assurance-levels:write"
  | "support-grants:read"
  | "support-grants:write"
  | "domains:read"
  | "domains:write"
  | "branding:read"
  | "branding:write"
  | "flows:read"
  | "flows:write"
  | "messages:read"
  | "messages:write";

/** A permission a role holds, with its condition when it has one. */
export interface HeldPermission {
  name: string;
  condition: string | null;
}

/** A role a tenant defined for one resource server. */
export interface RoleDefinition {
  namespace: string;
  name: string;
  description: string;
  permissions: HeldPermission[];
  includes: { namespace: string; name: string }[];
}

/** Who may hold a role or an entry of an access control list: a service account or an agent is a `user`. */
export type PrincipalKind = "user" | "client" | "group";

/** A role given to a user, a client or a group. */
export interface RoleAssignment {
  principal: { kind: PrincipalKind; id: string };
  role: { namespace: string; name: string };
  /** The application it is limited to; `null` for the whole tenant or an organization. */
  applicationId: string | null;
  /** The organization it is limited to; `null` for the whole tenant or an application. */
  organizationId: string | null;
  validFrom: string | null;
  validUntil: string | null;
}

/** A permission a resource server declares, written `resource:action`. */
export interface DeclaredPermission {
  namespace: string;
  name: string;
  description: string;
}

/** One entry of a resource server's access control list. */
export interface AccessEntry {
  id: string;
  namespace: string;
  permission: string;
  resourceKind: string;
  resourceId: string;
  principal: { kind: PrincipalKind; id: string };
  grantedAt: string;
}

/** What narrows a list of entries of an access control list; `null` for any. */
export interface AccessEntryFilter {
  resourceKind: string | null;
  resourceId: string | null;
  principal: { kind: PrincipalKind; id: string } | null;
}

/** Which engine answers for a resource server. */
export interface Binding {
  namespace: string;
  engine: string;
  timeLimitMilliseconds: number;
  sensitive: boolean;
  failOpenActions: string[];
  /** Whether the engine trusts what the asking application asserts. */
  trustAsserted: boolean;
}

/** What an administrator decides about a binding. */
export interface BindingSettings {
  engine: "native" | "open_policy_agent";
  timeLimitMilliseconds: number;
  sensitive: boolean;
  failOpenActions: string[];
  trustAsserted: boolean;
}

/** A file of a policy version, its path within the tenant's tree. */
export interface PolicyFile {
  path: string;
  contents: string;
}

/** A problem a check found, or a test that ran. */
export interface PolicyReport {
  diagnostics: { file: string | null; row: number | null; code: string; message: string }[];
  tests: { package: string; name: string; passed: boolean; error: string | null }[];
}

/** A version of the tenant's policies for Open Policy Agent. */
export interface PolicyVersion {
  number: number;
  /** `tenant` for one drafted by the tenant, `operator` for one the operator wrote. */
  writtenBy: string;
  digest: string;
  /** `draft`, `validating`, `validated`, `testing`, `tested` or `rejected`. */
  state: string;
  report: PolicyReport | null;
  draftedAt: string;
  changedAt: string;
  /** Its files; the list of versions gives none. */
  files: PolicyFile[];
}

/** A simulation of a version against inputs, beside what is published. */
export interface PolicySimulation {
  id: string;
  version: number;
  namespace: string;
  /** `waiting`, `done` or `failed`. */
  state: string;
  comparedWith: number | null;
  results: { index: number; candidate: unknown; published: unknown; differs: boolean }[];
  report: PolicyReport | null;
  askedAt: string;
  doneAt: string | null;
}

/** What the record of decisions keeps. */
export interface DecisionLogSettings {
  /** `full`, `sampled`, `deny_only` or `off`. */
  mode: string;
  /** The share of allows kept, with `sampled` only. */
  allowSamplePercent: number | null;
  masks: string[];
  retentionDays: number;
}

/** What narrows the record of decisions; `null` for any. */
export interface DecisionFilter {
  from: string | null;
  to: string | null;
  effect: string | null;
  namespace: string | null;
  subject: { kind: "user" | "client"; id: string } | null;
}

export const NO_DECISION_FILTER: DecisionFilter = { from: null, to: null, effect: null, namespace: null, subject: null };

/** What is published for Open Policy Agent, and what each instance runs. */
export interface PolicyStatus {
  latest: { revision: number; version: number | null; publishedAt: string } | null;
  instances: { instance: string; activeRevision: string | null; current: boolean; error: string | null }[];
  pendingActivation: boolean;
}

/** One recorded decision. */
export interface DecisionRecord {
  id: string;
  namespace: string;
  subject: string;
  action: string;
  resource: string;
  effect: "allow" | "deny" | "indeterminate";
  reason: string;
  engine: string | null;
  policyVersion: string | null;
  decidedAt: string;
  durationMicroseconds: number;
  /** What the engine was given, after the tenant's masks. */
  input: Record<string, unknown>;
  /** The masks that erased something. */
  masked: string[];
}

/** A security key or a passkey of a person. Nothing of its key is ever here. */
export interface PersonKey {
  id: string;
  name: string;
  passkey: boolean;
  createdAt: string;
  lastUsedAt: string | null;
}

/** A person's second factors, as an administrator sees them. */
export interface PersonFactors {
  /** `null` when the installation offers no authenticator application. */
  authenticatorApplication: { inUse: boolean } | null;
  /** `null` when the installation offers no HOTP token. */
  hotp: { inUse: boolean } | null;
  /**
   * The end of the person's verified number, such as `••78`, and whether it
   * counts as a second factor; `null` when they have none or the tenant has
   * not turned phone numbers on.
   */
  phoneNumber: { hint: string; secondFactor: boolean } | null;
  keys: PersonKey[];
  recoveryCodesRemaining: number;
  secondFactorRequired: boolean;
}

export interface Identifier {
  id: string;
  kind: string;
  value: string;
  verified: boolean;
  primary: boolean;
}

export interface User {
  id: string;
  kind: string;
  status: string;
  statusReason: string | null;
  displayName: string | null;
  locale: string | null;
  identifiers: Identifier[];
  /**
   * The person's standard claims that have a value, in the order of
   * `CLAIMS`: `given_name` and the others, and the parts of the address as
   * `address.locality` and so on. None for a workload.
   */
  claims: [string, string][];
  /** Whether someone vouched for the telephone number. */
  phoneNumberVerified: boolean;
  /** When the deletion the person asked for is due; `null` when they asked for none. */
  deletionDueAt: string | null;
  /** The person's custom attributes that have a value, by name, each in its type's own form. None for a workload. */
  attributes: Record<string, AttributeValue>;
  createdAt: string;
  updatedAt: string;
}

/** The standard claims of a person, in the order the console shows them. */
export const CLAIMS = [
  "given_name",
  "middle_name",
  "family_name",
  "nickname",
  "gender",
  "birthdate",
  "zoneinfo",
  "profile",
  "picture",
  "website",
  "phone_number",
  "address.formatted",
  "address.street_address",
  "address.locality",
  "address.region",
  "address.postal_code",
  "address.country",
] as const;

/**
 * The console's own session beside the person's session: in force, ended
 * until the person proves who they are again, or waiting for a security key
 * the tenant requires. See docs/architecture/admin-console.md,
 * "Administrator sessions".
 */
export type ConsoleSession =
  | {
      state: "active";
      startedAt: string;
      /** When it ends whatever happens. */
      until: string;
      /** How long it lasts without a request of the console. */
      idleSeconds: number;
    }
  | {
      state: "reauthenticationRequired";
      /** Whether the tenant requires a security key or a passkey of administrators. */
      phishingResistant: boolean;
    }
  | { state: "enrollmentRequired" };

/** Who is using the console, and what they may do. */
export interface Me {
  user: User;
  roles: string[];
  permissions: string[];
  signedInAt: string;
  consoleSession: ConsoleSession;
}

/** Where a step-up the console runs in its dialog stands. */
export interface StepUpAnswer {
  status: "pending" | "rejected" | "failed" | "completed";
  /** The step it waits for, when it waits. */
  step: string | null;
  /** How many more rejections it tolerates, after a rejection. */
  attemptsLeft: number | null;
}

export interface KnownBrowser {
  id: string;
  lastSeen: string;
  trustedUntil: string | null;
  description: string | null;
}

export interface SignInRecord {
  location: string | null;
  recordedAt: string;
  outcome: "signed_in" | "stepped_up" | "refused_by_limit";
  address: string | null;
  description: string | null;
  host: string | null;
}

/**
 * Called when a request needs the person to prove who they are again;
 * answers whether they did. The console shows its step-up dialog.
 */
export type StepUpHandler = (failure: Failure) => Promise<boolean>;

function consoleSession(body: Fields): ConsoleSession {
  switch (body["state"]) {
    case "active":
      return {
        state: "active",
        startedAt: required(body["started_at"]),
        until: required(body["until"]),
        idleSeconds: typeof body["idle_timeout_seconds"] === "number" ? body["idle_timeout_seconds"] : 900,
      };
    case "enrollment_required":
      return { state: "enrollmentRequired" };
    default:
      return { state: "reauthenticationRequired", phishingResistant: body["assurance"] === "phishing_resistant" };
  }
}

function stepUpAnswer(body: Fields): StepUpAnswer {
  const status = body["status"];
  const left = body["attempts_left"];
  return {
    status: status === "rejected" || status === "failed" || status === "completed" ? status : "pending",
    step: text(body["step"]),
    attemptsLeft: typeof left === "number" ? left : null,
  };
}

export interface Session {
  location: string | null;
  sessionId: string;
  startedAt: string;
  lastActivityAt: string;
  expiresAt: string;
  address: string | null;
  description: string | null;
}

/** What narrows the audit log; `null` for any. */
export interface AuditFilter {
  /** `user:<identifier>`, `client:<identifier>`, `system` or `anonymous`. */
  actor: string | null;
  /** An event type, or every event type of a context, such as `identity.*`. */
  action: string | null;
  target: string | null;
  client: string | null;
  /** An address, or a network such as `203.0.113.0/24`. */
  address: string | null;
  since: string | null;
  until: string | null;
  newestFirst: boolean;
}

export const NO_AUDIT_FILTER: AuditFilter = {
  actor: null,
  action: null,
  target: null,
  client: null,
  address: null,
  since: null,
  until: null,
  newestFirst: false,
};

export interface AuditRecord {
  /** Its place in the chain, as the text the server wrote: it may be past what a JavaScript number holds exactly. */
  sequence: string;
  /** The client the record is about or that acted; `null` for none. */
  client: string | null;
  /** The address the request came from; `null` for none. */
  address: string | null;
  action: string;
  occurredAt: string;
  recordedAt: string;
  actor: { kind: string; id: string | null };
  correlationId: string;
  details: Record<string, unknown>;
  previousHash: string;
  hash: string;
}

/** Who did something, written as the actor of an audit record is. */
export interface Actor {
  kind: string;
  id: string | null;
}

/** The severity of a check of the security posture. */
export type Severity = "high" | "medium" | "low";

/** One check the server runs, with its findings not accepted and accepted. */
export interface PostureCheck {
  check: string;
  severity: Severity;
  findings: number;
  accepted: number;
}

/** The security posture: the score the server computed, its counts and its trend. */
export interface Posture {
  score: number;
  computedAt: string;
  findings: { high: number; medium: number; low: number; accepted: number };
  checks: PostureCheck[];
  /** The score of each day that has one, oldest first, today's last. */
  trend: { day: string; score: number }[];
}

/** That a finding is known and its risk accepted, for a reason and until a date. */
export interface Acceptance {
  id: string;
  reason: string;
  acceptedBy: Actor;
  acceptedAt: string;
  expiresAt: string;
}

/** What a finding names: a person, a client, a key, a provider, a resource server or the tenant. */
export interface FindingObject {
  type: string;
  id: string;
  /** What to show for it; `null` when the server has no name for it. */
  name: string | null;
  /** The application of a client; `null` for anything else. */
  applicationId: string | null;
}

/** One case a check of the posture found. */
export interface Finding {
  check: string;
  severity: Severity;
  /** Why it matters, in English, from the server. */
  summary: string;
  object: FindingObject;
  /** Who set what the finding reports; `null` when nothing keeps it. */
  setBy: Actor | null;
  /** When the finding started to hold; `null` when nothing keeps it. */
  since: string | null;
  accepted: Acceptance | null;
}

/** One live signal: its total of the last 24 hours and its 25 hourly counts, oldest first. */
export interface Signal {
  signal: string;
  total: number;
  hours: number[];
}

export interface Signals {
  from: string;
  until: string;
  signals: Signal[];
}

/** An identity provider. Its client secret is never part of it: the server never gives it back. */
export interface Provider {
  id: string;
  alias: string;
  kind: string;
  displayName: string;
  issuer: string;
  clientId: string;
  scopes: string[];
  createsUsers: boolean;
  /** Whether the provider vouches for the addresses it gives. */
  trustsEmail: boolean;
  status: string;
  /** The address to register at the provider, where it sends people back to; `null` for a directory. */
  callbackAddress: string | null;
  /** Where a directory searches, and which of its attributes say what; `null` for every other kind. */
  directory: ProviderDirectory | null;
  /** A SAML identity provider's settings; `null` for every other kind. */
  saml: ProviderSaml | null;
  /** Sign in with Apple's team and key identifiers; `null` for every other kind. The key itself is never given back. */
  apple: ProviderApple | null;
  /** The Microsoft organizations a provider lets in; `null` for every other kind. */
  microsoft: ProviderMicrosoft | null;
  /** What to give a SAML identity provider: Hodor's entity identifier and where responses are posted. */
  metadataAddress: string | null;
  /** Which claim or attribute of the provider gives which of the tenant's custom attributes. */
  customAttributes: Record<string, string>;
  /** The domains for which the provider links an existing account by itself. */
  automaticLinkingDomains: string[];
  /** Who wins each field of a person at the sign-ins after the first; a field it does not name is `once`. */
  precedence: Record<string, Precedence>;
  /** Which exact value of which claim makes a person a member of which group of the tenant. */
  groupMappings: GroupMapping[];
  /** What disabling the provider does to the people linked to it, unless said otherwise. */
  onDisable: DisablePolicy;
  /** While a disable policy is being applied: which, since when, and how many people it reached. */
  policyRun: PolicyRun | null;
  createdAt: string;
  updatedAt: string;
}

/**
 * Who wins a field of a person at a later sign-in: set at the first one
 * only, the person's value kept, or the provider's value written. See
 * docs/architecture/contexts/federation.md, "Keeping a person up to date".
 */
export const PRECEDENCES = ["once", "person", "provider"] as const;
export type Precedence = (typeof PRECEDENCES)[number];

/** What disabling a provider does to the people linked to it. */
export const DISABLE_POLICIES = ["keep", "end_sessions", "unlink"] as const;
export type DisablePolicy = (typeof DISABLE_POLICIES)[number];

/** A person whose claim or attribute holds the value, exactly, is a member of the group. */
export interface GroupMapping {
  claim: string;
  value: string;
  groupId: string;
}

/** A disable policy being applied: the policy, when it started, and how many people it reached. */
export interface PolicyRun {
  policy: DisablePolicy;
  startedAt: string;
  people: number;
}

export const PROVIDER_KINDS = ["openid_connect", "github", "apple", "microsoft", "ldap", "saml", "facebook", "linkedin"] as const;
export type ProviderKind = (typeof PROVIDER_KINDS)[number];

/** How a directory is searched, and which attribute gives the subject, the address, the name and each standard claim. */
export interface ProviderDirectory {
  base: string;
  filter: string;
  subjectAttribute: string;
  emailAttribute: string;
  nameAttribute: string;
  claimAttributes: Record<string, string>;
}

/** Where a SAML identity provider signs people in, the certificate it signs with, and which attribute gives what. */
export interface ProviderSaml {
  singleSignOnAddress: string;
  certificate: string;
  emailAttribute: string;
  nameAttribute: string;
  claimAttributes: Record<string, string>;
}

/** Sign in with Apple: the team and the key at Apple, each 10 uppercase letters and digits. */
export interface ProviderApple {
  teamId: string;
  keyId: string;
}

/** The Microsoft organizations let in: those listed by their tenant identifiers, or any. */
export interface ProviderMicrosoft {
  allowedTenants: string[];
  anyTenant: boolean;
}

/** What an administrator gives to add a provider. */
export interface NewProvider {
  /** `openid_connect` when left out. */
  kind?: ProviderKind;
  alias: string;
  displayName: string;
  /** Left empty for GitHub, which has none to give. */
  issuer: string;
  /** Empty for SAML. */
  clientId: string;
  /** Empty for SAML, which has no secret. */
  clientSecret: string;
  scopes: string[];
  createsUsers: boolean;
  trustsEmail?: boolean;
  directory?: ProviderDirectory;
  saml?: ProviderSaml;
  /** For Apple, whose private key, the `.p8` file, is the client secret. */
  apple?: ProviderApple;
  microsoft?: ProviderMicrosoft;
  customAttributes?: Record<string, string>;
  automaticLinkingDomains?: string[];
  precedence?: Record<string, Precedence>;
  /** Sent only by someone who may change groups: `groups:write`. */
  groupMappings?: GroupMapping[];
  onDisable?: DisablePolicy;
}

/** What an administrator may change of a provider; what is left out stays as it is. */
export interface ProviderChange {
  displayName?: string;
  issuer?: string;
  clientId?: string;
  scopes?: string[];
  createsUsers?: boolean;
  trustsEmail?: boolean;
  directory?: Partial<ProviderDirectory>;
  saml?: Partial<ProviderSaml>;
  /** Apple's key identifier changes only with its key. */
  apple?: { teamId: string };
  /** Replaced whole. */
  microsoft?: ProviderMicrosoft;
  customAttributes?: Record<string, string>;
  /** Each of these is replaced whole. */
  automaticLinkingDomains?: string[];
  precedence?: Record<string, Precedence>;
  /** Sent only by someone who may change groups: `groups:write`. */
  groupMappings?: GroupMapping[];
  onDisable?: DisablePolicy;
}

/** An application registered in the tenant. */
export interface Application {
  id: string;
  name: string;
  /** A first-party application is not asked for consent. */
  firstParty: boolean;
  status: string;
  createdAt: string;
  updatedAt: string;
}

/** What an administrator gives to register or change an application. */
export interface ApplicationSettings {
  name: string;
  firstParty: boolean;
}

/** How long a client's tokens live, in seconds. */
export interface TokenPolicy {
  accessTokenSeconds: number;
  idTokenSeconds: number;
  refreshTokenSeconds: number;
  refreshIdleSeconds: number;
  /** How long a person's consent to the client lasts before they are asked again. */
  consentSeconds: number;
}

/** The members of RFC 8705 that name the one value a client's certificate must hold. */
export const TLS_SUBJECT_MEMBERS = ["subject_dn", "san_dns", "san_uri", "san_ip", "san_email"] as const;
export type TlsSubjectMember = (typeof TLS_SUBJECT_MEMBERS)[number];

/** The value of a certificate a client of `tls_client_auth` that is not a workload proves itself with. */
export interface TlsSubject {
  member: TlsSubjectMember;
  value: string;
}

/** What an agent's client may exchange for which audience. */
export interface ExchangeRule {
  subjectAudience: string;
  audience: string;
}

/** The mark that lets a client get an access token through the browser. */
export interface BrowserAccessTokens {
  /** The scopes the token may carry beyond those of OpenID Connect. */
  scopes: string[];
  markedBy: { kind: string; id: string | null };
  markedAt: string;
}

/** Where a claim's value comes from. */
export interface ClaimSource {
  /** `attribute`, `custom_attribute`, `groups`, `group_member`, `organization` or `constant`. */
  kind: string;
  /** The attribute, for `attribute`, `custom_attribute` and `organization`. */
  attribute: string | null;
  /** The group, for `group_member`. */
  groupId: string | null;
  /** The value, for `constant`: any JSON value but null. */
  value: unknown;
}

/** A claim added to a client's tokens. */
export interface ClaimMapper {
  id: string;
  clientId: string;
  claim: string;
  /** `id_token`, `access_token` and `userinfo`. */
  targets: string[];
  /** The scope a token must hold for the claim to be added; `null` for any. */
  scope: string | null;
  source: ClaimSource;
  createdAt: string;
  updatedAt: string;
}

/** What an administrator decides about a claim mapper. */
export type ClaimMapperSettings = Pick<ClaimMapper, "claim" | "targets" | "scope" | "source">;

/** The tenant's pushed authorization requests. */
export interface PushedRequestsSettings {
  lifetimeSeconds: number;
  /** Whether every client must push its requests. */
  required: boolean;
}

/** The tenant's DPoP nonces. */
export interface DpopSettings {
  noncesRequired: boolean;
}

/** The tenant's session management of OpenID Connect. */
export interface SessionManagementSettings {
  enabled: boolean;
}

/** The tenant's backchannel authentication. */
export interface BackchannelSettings {
  enabled: boolean;
  lifetimeSeconds: number;
  intervalSeconds: number;
  /** The least an approval must reach: `single_factor`, `multi_factor` or `phishing_resistant`. */
  approvalAssurance: string;
  /** Whether the person is sent an email when a request arrives. */
  email: boolean;
  /** The most an authentication device service may vouch for; `null` for none. */
  deviceServiceAssurance: string | null;
}

/** What a registration may name. */
export interface RegistrationPolicy {
  grantTypes: string[];
  responseTypes: string[];
  scopes: string[];
  /** The authentication methods. */
  methods: string[];
  subjectTypes: string[];
  /** The hosts every address must name; `null` for any. */
  hosts: string[] | null;
  confidentialWithoutPkce: boolean;
}

/** The tenant's client registration. */
export interface ClientRegistration {
  enabled: boolean;
  /** The application every registered client belongs to. */
  applicationId: string | null;
  /** `initial_access_token`, `software_statement` and `open`. */
  ways: string[];
  maxClients: number;
  policy: RegistrationPolicy;
  updatedAt: string | null;
}

export type ClientRegistrationSettings = Omit<ClientRegistration, "updatedAt">;

/** A token that lets clients register. The token itself is shown once. */
export interface InitialAccessToken {
  id: string;
  name: string;
  /** Its last four characters, after an ellipsis. */
  hint: string;
  /** `active`, `expired`, `used_up` or `revoked`. */
  status: string;
  maxRegistrations: number;
  registrations: number;
  createdAt: string;
  expiresAt: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
}

export interface MadeInitialAccessToken {
  token: InitialAccessToken;
  /** The token, in this answer only. */
  secret: string;
}

/** An issuer whose software statements the tenant trusts. */
export interface StatementIssuer {
  id: string;
  issuer: string;
  name: string;
  keys: Record<string, unknown>[];
  jwksUri: string | null;
  createdAt: string;
}

export interface NewStatementIssuer {
  issuer: string;
  name: string;
  /** Its public keys; used when `jwksUri` is `null`. */
  keys: unknown[];
  jwksUri: string | null;
}

/** What of a client may be encrypted: its answers of four kinds, and its request objects. */
export const ENCRYPTED = ["id_token", "userinfo", "authorization", "introspection", "request_object"] as const;
export type Encrypted = (typeof ENCRYPTED)[number];

/** How one of them is encrypted: the key management algorithm and the content encryption. */
export interface Encryption {
  algorithm: string;
  content: string;
}

/** The content encryption a client takes when it names none. */
export const DEFAULT_CONTENT_ENCRYPTION = "A128CBC-HS256";

/** The members of the administration interface that hold one encryption: its `_alg` and its `_enc`. */
function encryptionMembers(what: Encrypted): [string, string] {
  return what === "request_object"
    ? ["request_object_encryption_alg", "request_object_encryption_enc"]
    : [`${what}_encrypted_response_alg`, `${what}_encrypted_response_enc`];
}

/**
 * A client of an application: what talks to Hodor's endpoints. Its
 * secrets are named by identifier and expiry; the server never gives a
 * secret back after the answer that made it.
 */
export interface ApplicationClient {
  /** The `client_id`. Not a secret. */
  id: string;
  applicationId: string;
  name: string;
  type: string;
  authenticationMethod: string;
  grantTypes: string[];
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  /** The address the signed-out page loads in a frame to tell it; `null` for none. */
  frontchannelLogoutUri: string | null;
  /** Whether it needs `iss` and `sid` in the address of its frame. */
  frontchannelLogoutSessionRequired: boolean;
  /** The origins a program running in a browser calls the token endpoint, revocation and UserInfo from. */
  allowedOrigins: string[];
  allowedScopes: string[];
  /** The types of authorization details it may ask for. */
  authorizationDetailsTypes: string[];
  requirePkce: boolean;
  tokenPolicy: TokenPolicy;
  secrets: { id: string; createdAt: string; expiresAt: string }[];
  keys: { kid: string; jwk: Record<string, unknown>; addedAt: string }[];
  /** The service account or agent the client acts as; `null` for none. */
  principal: string | null;
  /** The SPIFFE identifier it is bound to, for a method that takes one; `null` otherwise. */
  spiffeId: string | null;
  /** The Linkerd identity it is bound to, for a method that takes one; `null` otherwise. */
  linkerdIdentity: string | null;
  /** Whether its access tokens are bound to the certificate the proxy forwards. */
  certificateBoundAccessTokens: boolean;
  /** How its signed introspection answers are signed: `ES256`, `RS256`, `PS256` or `EdDSA`. */
  introspectionAlgorithm: string;
  /** Whether every token request must come with a DPoP proof, its tokens bound to the proof's key. */
  dpopBoundAccessTokens: boolean;
  /** Whether every authorization request of the client must be pushed first. */
  requirePushedRequests: boolean;
  /** The security profile it is held to, `fapi2_security`, `fapi2_message_signing`, `fapi1_advanced` or `fapi_ciba`; `null` for none. */
  securityProfile: string | null;
  /** How each of its answers is encrypted to it, and how its request objects must be; `null` for none. */
  encryption: Record<Encrypted, Encryption | null>;
  /** What the authorization endpoint may answer it with, such as `code` or `code id_token`. */
  responseTypes: string[];
  /** The mark for access tokens through the browser; `null` for none. */
  browserAccessTokens: BrowserAccessTokens | null;
  /** `public` or `pairwise`. */
  subjectType: string;
  sectorIdentifierUri: string | null;
  /** Where it publishes its keys; `null` for keys kept by Hodor. */
  jwksUri: string | null;
  /** The `max_age`, in seconds, of a request that names none; `null` for none. */
  defaultMaxAge: number | null;
  defaultAcrValues: string[];
  requireAuthTime: boolean;
  idTokenAlgorithm: string;
  /** `null` for UserInfo answered as JSON, unsigned. */
  userinfoAlgorithm: string | null;
  authorizationAlgorithm: string;
  /** How it signs its request objects; `null` for any the tenant takes. */
  requestObjectAlgorithm: string | null;
  requestUris: string[];
  backchannelLogoutUri: string | null;
  backchannelLogoutSessionRequired: boolean;
  exchangeRules: ExchangeRule[];
  /** `poll`, `ping` or `push`, for a client of backchannel authentication; `null` otherwise. */
  backchannelDeliveryMode: string | null;
  backchannelNotificationEndpoint: string | null;
  backchannelSigningAlgorithm: string | null;
  /** The value its certificate holds, for `tls_client_auth` without a workload's identity; `null` otherwise. */
  tlsSubject: TlsSubject | null;
  /** Whether it registered itself; such a client shows what its registration named. */
  registered: boolean;
  /** What a registration named; `null` for a client an administrator made. */
  registration: {
    applicationType: string | null;
    clientUri: string | null;
    logoUri: string | null;
    policyUri: string | null;
    tosUri: string | null;
    initiateLoginUri: string | null;
  };
  status: string;
  createdAt: string;
  updatedAt: string;
}

/**
 * A change of some of a client's settings, as a section of its page makes
 * it: what is left out stays as it is.
 */
export interface ClientChange {
  responseTypes?: string[];
  /** The scopes of the mark; `null` removes the mark. */
  browserAccessTokens?: { scopes: string[] } | null;
  requirePkce?: boolean;
  subjectType?: string;
  sectorIdentifierUri?: string | null;
  defaultMaxAge?: number | null;
  defaultAcrValues?: string[];
  requireAuthTime?: boolean;
  idTokenAlgorithm?: string;
  userinfoAlgorithm?: string | null;
  authorizationAlgorithm?: string;
  requestObjectAlgorithm?: string | null;
  requestUris?: string[];
  jwksUri?: string | null;
  backchannelLogoutUri?: string | null;
  backchannelLogoutSessionRequired?: boolean;
  tokenPolicy?: TokenPolicy;
  backchannelDeliveryMode?: string | null;
  backchannelNotificationEndpoint?: string | null;
  backchannelSigningAlgorithm?: string | null;
  exchangeRules?: ExchangeRule[];
}

/** The member of the administration interface each part of a change is sent as. */
const CHANGE_MEMBERS: Record<keyof ClientChange, string> = {
  responseTypes: "response_types",
  browserAccessTokens: "browser_access_tokens",
  requirePkce: "require_pkce",
  subjectType: "subject_type",
  sectorIdentifierUri: "sector_identifier_uri",
  defaultMaxAge: "default_max_age",
  defaultAcrValues: "default_acr_values",
  requireAuthTime: "require_auth_time",
  idTokenAlgorithm: "id_token_signed_response_alg",
  userinfoAlgorithm: "userinfo_signed_response_alg",
  authorizationAlgorithm: "authorization_signed_response_alg",
  requestObjectAlgorithm: "request_object_signing_alg",
  requestUris: "request_uris",
  jwksUri: "jwks_uri",
  backchannelLogoutUri: "backchannel_logout_uri",
  backchannelLogoutSessionRequired: "backchannel_logout_session_required",
  tokenPolicy: "token_policy",
  backchannelDeliveryMode: "backchannel_token_delivery_mode",
  backchannelNotificationEndpoint: "backchannel_client_notification_endpoint",
  backchannelSigningAlgorithm: "backchannel_authentication_request_signing_alg",
  exchangeRules: "exchange_rules",
};

function clientChangeBody(change: ClientChange): Fields {
  const body: Fields = {};
  for (const [key, value] of Object.entries(change) as [keyof ClientChange, unknown][]) {
    if (value === undefined) {
      continue;
    }
    if (key === "tokenPolicy") {
      const policy = value as TokenPolicy;
      body[CHANGE_MEMBERS[key]] = {
        access_token_seconds: policy.accessTokenSeconds,
        id_token_seconds: policy.idTokenSeconds,
        refresh_token_seconds: policy.refreshTokenSeconds,
        refresh_idle_seconds: policy.refreshIdleSeconds,
        consent_seconds: policy.consentSeconds,
      };
    } else if (key === "exchangeRules") {
      body[CHANGE_MEMBERS[key]] = (value as ExchangeRule[]).map((rule) => ({
        subject_audience: rule.subjectAudience.trim(),
        audience: rule.audience.trim(),
      }));
    } else {
      body[CHANGE_MEMBERS[key]] = typeof value === "string" ? value.trim() : value;
    }
  }
  return body;
}

/** What an administrator decides about a client. */
export interface ClientSettings {
  name: string;
  authenticationMethod: string;
  grantTypes: string[];
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  /** The front-channel logout address; `null` for none, which removes one a client had. */
  frontchannelLogoutUri: string | null;
  frontchannelLogoutSessionRequired: boolean;
  /** The origins a browser calls Hodor from; the list replaces the client's. */
  allowedOrigins: string[];
  allowedScopes: string[];
  /**
   * The types of authorization details it may ask for, the list replacing
   * the client's; `null` to send none, which leaves a changed client's as
   * they are and gives a new one none.
   */
  authorizationDetailsTypes: string[] | null;
  /**
   * The service account or agent the client acts as; `null` to send none,
   * which leaves a changed client's principal as it is, and empty to remove it.
   */
  principal: string | null;
  /** The SPIFFE identifier to bind it to; `null` to send none. */
  spiffeId: string | null;
  /** The Linkerd identity to bind it to; `null` to send none. */
  linkerdIdentity: string | null;
  certificateBoundAccessTokens: boolean;
  /**
   * How its signed introspection answers are signed; `null` to send none,
   * which leaves a changed client's as it is and gives a new one `ES256`.
   */
  introspectionAlgorithm: string | null;
  dpopBoundAccessTokens: boolean;
  requirePushedRequests: boolean;
  /** The security profile; `null` for none, which removes a changed client's. */
  securityProfile: string | null;
  /**
   * The value of a certificate for `tls_client_auth` without a workload's
   * identity; `null` to send none, which leaves a changed client's as it is.
   */
  tlsSubject: TlsSubject | null;
  /** How many days a new client's first secret lasts; `null` to send none, 365 days. Only on creation. */
  secretLifetimeDays: number | null;
  /**
   * How each is encrypted, `null` for one not encrypted, which removes a
   * changed client's; the whole `null` to send none, for a public client,
   * which has no keys to encrypt to.
   */
  encryption: Record<Encrypted, Encryption | null> | null;
}

/** A new client, with its first secret when it has one: shown once. */
export interface CreatedClient {
  client: ApplicationClient;
  secret: string | null;
}

/** A new secret of a client: shown once. */
export interface NewSecret {
  id: string;
  secret: string;
  expiresAt: string;
}

export interface Scope {
  name: string;
  description: string;
}

/** The interface that accepts an application's access tokens. */
export interface ResourceServer {
  id: string;
  applicationId: string;
  /** The audience of its tokens. It never changes. */
  audience: string;
  name: string;
  scopes: Scope[];
  createdAt: string;
  updatedAt: string;
}

/** The languages the words of a type of authorization details are written in; English always. */
export const DETAIL_LANGUAGES = ["en", "pt-BR"] as const;
export type DetailLanguage = (typeof DETAIL_LANGUAGES)[number];

/** What a type of authorization details says on the consent page in one language. */
export interface DetailWords {
  name: string;
  /** The summary, with `{/pointer}` for each value of a detail. */
  summary: string;
}

/**
 * A type a detail of `authorization_details` may have at a resource
 * server: its schema and its words for the consent page. See
 * docs/api/admin-api.md, "Authorization details types".
 */
export interface DetailsType {
  id: string;
  resourceServerId: string;
  /** What a detail's `type` holds. It never changes. */
  type: string;
  /** By language; English always. */
  display: Partial<Record<DetailLanguage, DetailWords>>;
  /** The JSON Schema, as the server keeps it. */
  schema: unknown;
  createdAt: string;
  updatedAt: string;
}

/** What an administrator decides about a type: its type only when it is registered. */
export interface DetailsTypeSettings {
  display: Partial<Record<DetailLanguage, DetailWords>>;
  schema: unknown;
}

/** A value of a detail, as the server gives it back in a summary. */
export type DetailValue = string | number | boolean | null | (string | number | boolean | null)[];

/** A part of a summary: the administrator's words, a value of the detail, or a value it does not hold. */
export type SummaryPart = { kind: "text"; text: string } | { kind: "value"; value: DetailValue } | { kind: "missing" };

/**
 * What a check of a sample detail answered: the summary as the consent
 * page would show it, in each language of the type, or the first failure,
 * with its place and never the value.
 */
export type DetailCheck =
  | { valid: true; summaries: Partial<Record<string, SummaryPart[]>> }
  | { valid: false; pointer: string; reason: string };

/** A type of the tenant, as the form of a client offers it. */
export interface DetailsTypeChoice {
  type: string;
  /** Its name in English. */
  name: string;
  /** The name of its resource server. */
  resourceServer: string;
}

export interface Page<T> {
  items: T[];
  /** What to ask for next; `null` on the last page. */
  nextCursor: string | null;
}

/** A group of users, or an organization: both have a name and an optional description. */
export interface Named {
  id: string;
  name: string;
  description: string | null;
  createdAt: string;
  updatedAt: string;
}

export type Group = Named;
export type Organization = Named;

/**
 * A logo of the tenant or of one of its organizations, as Hodor wrote it
 * again from the PNG file it was given (Decision 0129).
 */
export interface Logo {
  /** The SHA-256 digest of the file Hodor wrote, which names it. */
  sha256: string;
  width: number;
  height: number;
  /** Where Hodor serves it: a path of this host. */
  address: string;
  changedAt: string;
}

/** An organization as its own read answers it: with its logo, or `null`. */
export interface OrganizationRead extends Organization {
  logo: Logo | null;
}

/** What an administrator gives to create or change a group or an organization. */
export interface NamedSettings {
  name: string;
  /** Empty for none. */
  description: string;
}

/** A direct member of a group: a user, or another group. */
export interface GroupMember {
  kind: "user" | "group";
  id: string;
}

/** A group a user is in, and whether they are in it directly rather than only through another group. */
export interface GroupOfUser {
  id: string;
  direct: boolean;
}

export type UnitKind = "unit" | "department";

/** A part of an organization. */
export interface Unit {
  id: string;
  /** The unit it is part of; `null` at the top of the organization. */
  parentId: string | null;
  name: string;
  kind: UnitKind;
  createdAt: string;
  updatedAt: string;
}

/** What an administrator decides about a unit: all three replace what it had. */
export interface UnitSettings {
  parentId: string | null;
  name: string;
  kind: UnitKind;
}

/** A user's membership of an organization, with the units they are in. */
export interface OrganizationMember {
  userId: string;
  unitIds: string[];
  addedAt: string;
}

/** An organization a user is a member of, with the units they are in. */
export interface OrganizationOfUser {
  organizationId: string;
  unitIds: string[];
  addedAt: string;
}

/**
 * A pending invitation to an organization. Its link and its secret are
 * never here: the server sends the link in the message only.
 */
export interface Invitation {
  id: string;
  email: string;
  unitIds: string[];
  createdAt: string;
  expiresAt: string;
}

/** The two kinds of workload, each under a path of its own. */
export type WorkloadKind = "service_account" | "agent";

/** A service account or an agent: a principal of the tenant that is not a person. */
export interface Workload {
  id: string;
  kind: WorkloadKind;
  name: string;
  status: string;
  /** The user identifiers of the people responsible for it, in the order they became owners. */
  owners: string[];
  createdAt: string;
  updatedAt: string;
}

/** What an administrator gives to create a workload, or to rename it and replace its owners. */
export interface WorkloadSettings {
  name: string;
  owners: string[];
}

/** An API key of a workload. The key itself is never here: only its last four characters. */
export interface ApiKey {
  id: string;
  name: string;
  hint: string;
  scopes: string[];
  applicationId: string | null;
  status: string;
  createdAt: string;
  expiresAt: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
  replacedBy: string | null;
}

/** What an administrator gives to make an API key. */
export interface ApiKeySettings {
  name: string;
  scopes: string[];
  /** Needed with a scope of the Authorization API; `null` otherwise. */
  applicationId: string | null;
  lifetimeDays: number;
}

/** A new API key, and the key itself: shown once. */
export interface MadeApiKey {
  key: ApiKey;
  secret: string;
}

/** Where the bundle of a trust domain comes from. */
export type TrustDomainSource = "uploaded" | "bundle_endpoint" | "mesh";

/** The bundle a trust domain trusts now, summarized: its authorities are counted, never shown. */
export interface TrustBundleSummary {
  sequence: number | null;
  /** In seconds; `null` when the bundle gives none. */
  refreshHint: number | null;
  x509Authorities: number;
  jwtAuthorities: number;
}

/** How a fetched bundle is kept current: for a bundle endpoint only. */
export interface BundleRefresh {
  /** The last fetch that read; `null` before any. */
  fetchedAt: string | null;
  nextAt: string;
  /** While fetching fails: since when, and the code of the last reason. */
  failingSince: string | null;
  lastError: string | null;
}

/** A SPIFFE trust domain the tenant trusts. */
export interface TrustDomain {
  id: string;
  name: string;
  source: TrustDomainSource;
  /** For `bundle_endpoint` only. */
  bundleEndpointUrl: string | null;
  /** The bundle in force; `null` for `mesh`. */
  bundle: TrustBundleSummary | null;
  bundleChangedAt: string | null;
  /** For `bundle_endpoint` only. */
  refresh: BundleRefresh | null;
  createdAt: string;
  updatedAt: string;
}

/** Where a trust domain's bundle comes from, with what that source needs. */
export type TrustDomainSettings =
  | { source: "uploaded"; bundle: unknown }
  | { source: "bundle_endpoint"; bundleEndpointUrl: string }
  | { source: "mesh" };

/** A webhook endpoint, with when its secrets in force started and stop. Never a secret. */
export interface WebhookEndpoint {
  id: string;
  url: string;
  description: string | null;
  eventTypes: string[];
  /** Newest first; `expiresAt` is `null` for the current secret. */
  secrets: { createdAt: string; expiresAt: string | null }[];
  createdAt: string;
  updatedAt: string;
}

/** What an administrator gives to register an endpoint. */
export interface EndpointSettings {
  url: string;
  /** Empty for none. */
  description: string;
  eventTypes: string[];
}

/** An endpoint with its new secret: shown once. */
export interface SignedEndpoint {
  endpoint: WebhookEndpoint;
  secret: string;
}

export type DeliveryStatus = "pending" | "delivered" | "set_aside";

/** One event on its way to one endpoint, without the body it carries. */
export interface WebhookDelivery {
  id: string;
  endpointId: string;
  eventId: string;
  eventType: string;
  status: DeliveryStatus;
  attempts: number;
  nextAttemptAt: string | null;
  lastResponseStatus: number | null;
  lastError: string | null;
  createdAt: string;
  finishedAt: string | null;
}

// ---- Issue-175: security, directory and the tenant ----

/** What an administrator changes of a person; a member left out stays, `null` removes it. */
export interface UserChange {
  displayName?: string | null;
  locale?: string | null;
  username?: string | null;
}

/** A change of address asked for: the link goes to it, good until `expiresAt`. */
export interface EmailChange {
  email: string;
  expiresAt: string;
}

/** A person's standard claims as a form writes them: each of `CLAIMS` by name, empty for none. */
export interface ClaimsSettings {
  /** Each of `CLAIMS` by name, the parts of the address as `address.locality`; one left out or empty is removed. */
  claims: Partial<Record<(typeof CLAIMS)[number], string>>;
  phoneNumberVerified: boolean;
}

/** A consent a person gave that stands. */
export interface Consent {
  clientId: string;
  application: string;
  scopes: string[];
  givenAt: string;
  expiresAt: string | null;
}

export const ATTRIBUTE_TYPES = ["text", "integer", "boolean", "date"] as const;
export type AttributeType = (typeof ATTRIBUTE_TYPES)[number];
/** A value of a custom attribute, in its type's own JSON form. */
export type AttributeValue = string | number | boolean;

/** An attribute of the tenant's schema of custom attributes. */
export interface AttributeDefinition {
  name: string;
  displayName: string;
  type: AttributeType;
  maxLength: number | null;
  allowedValues: string[] | null;
  minimum: number | null;
  maximum: number | null;
  required: boolean;
  editableBy: "person" | "administrators";
  scimAttribute: string | null;
  createdAt: string;
  updatedAt: string;
}

/**
 * A routing rule of the tenant: which sign-ins it matches, by the domain
 * of the address given, the application and the network, and what it
 * chooses for them. See docs/api/admin-api.md, "Routing rules".
 */
export interface RoutingRule {
  id: string;
  name: string;
  /** 1 to 1000; lower is tried first. */
  priority: number;
  /** The application whose sign-ins it applies to; `null` for every sign-in of the tenant. */
  applicationId: string | null;
  domains: string[];
  /** Ranges of addresses, as CIDR. */
  networks: string[];
  /** The aliases of the providers the sign-in page offers, in order. */
  providers: string[];
  /** Whether a person it routes may sign in with a password, a passkey, or a code or a link by email. */
  ownWays: boolean;
  createdAt: string;
  updatedAt: string;
}

/** What a form of an attribute sends: the whole definition but its name. */
export type AttributeSettings = Omit<AttributeDefinition, "name" | "createdAt" | "updatedAt">;

/** Who did something, as an audit record names its actor. */
export interface Actor {
  kind: string;
  id: string | null;
}

/** A break-glass account: the mark on a person, and its uses since it was set. */
export interface BreakGlassMark {
  userId: string;
  /** The person's primary address, or their username; `null` for neither. */
  name: string | null;
  reason: string;
  markedAt: string;
  markedBy: Actor;
  uses: number;
  firstUsedAt: string | null;
  lastUsedAt: string | null;
}

export type SupportGrantState = "requested" | "active" | "denied" | "ended" | "expired";

/** A support grant asked of the tenant by a platform administrator. */
export interface SupportGrant {
  id: string;
  state: SupportGrantState;
  requestedBy: { id: string; name: string | null };
  reason: string;
  scope: string[];
  minutes: number;
  requestedAt: string;
  answeredBy: Actor | null;
  answeredAt: string | null;
  expiresAt: string | null;
  endedBy: Actor | null;
  endedAt: string | null;
}

export const KEY_SETS = ["sig", "enc", "data"] as const;
export type KeySet = (typeof KEY_SETS)[number];

/** A version of one of the tenant's keys: nothing of the key itself. */
export interface KeyVersion {
  /** Its `kid` in the published key set. */
  id: string;
  keyUse: string;
  algorithm: string;
  state: string;
  provider: string;
  createdAt: string;
  activatedAt: string | null;
  retiringAt: string | null;
  retireAfter: string | null;
  retiredAt: string | null;
  revokedAt: string | null;
  revocationReason: string | null;
}

/** The tenant's certificate authority. */
export interface CertificateAuthority {
  id: string;
  kind: "root" | "intermediate";
  state: string;
  trustDomains: string[];
  commonName: string;
  lifetimeDays: number | null;
  intermediateLifetimeDays: number;
  forDevelopment: boolean;
  uriConstraints: boolean;
  additionalDnsNames: string[];
  key: { id: string; provider: string; algorithm: string };
  permittedUris: string[];
  permittedDnsNames: string[];
  excludedIpRanges: string[];
  certificate: string | null;
  certificateSigningRequest: string | null;
  serialNumber: string | null;
  notBefore: string | null;
  notAfter: string | null;
  certificateSha256: string | null;
  chain: string[];
  bundleEndpoint: string | null;
  createdAt: string;
  activatedAt: string | null;
}

/** What creating the authority asks; `null` for what the server chooses. */
export interface NewAuthority {
  kind: "root" | "intermediate";
  trustDomains: string[];
  commonName: string | null;
  lifetimeDays: number | null;
  intermediateLifetimeDays: number | null;
  uriConstraints: boolean;
  additionalDnsNames: string[];
}

/** An intermediate the tenant's authority signed for a mesh. */
export interface Intermediate {
  id: string;
  state: string;
  serialNumber: string;
  subject: string;
  uris: string[];
  dnsNames: string[];
  permittedDnsNames: string[];
  excludedDnsNames: string[];
  excludedIpRanges: string[];
  notBefore: string;
  notAfter: string;
  certificate: string;
  chain: string[];
  certificateSha256: string;
  publicKeySha256: string;
  signedAt: string;
  withdrawnAt: string | null;
  withdrawalReason: string | null;
}

/** An authority whose certificates may authenticate clients of `tls_client_auth`. */
export interface ClientCertificateAuthority {
  id: string;
  name: string;
  subject: string;
  issuer: string;
  notBefore: string;
  notAfter: string;
  fingerprint: string;
  certificate: string;
  addedAt: string;
}

export interface PasswordPolicy {
  minLength: number;
  maxLength: number;
  historyDepth: number;
}

export interface SessionLimit {
  maximum: number | null;
  refuseNew: boolean;
}

export interface SessionPolicy {
  idleSeconds: number;
  absoluteSeconds: number;
}

export interface EmailSignIn {
  code: boolean;
  link: boolean;
}

/** The tenant's text message policy (Issue-190). */
export interface TextMessages {
  /** Whether a person may add a phone number. */
  phoneNumbers: boolean;
  /** Whether a person may sign in with a code texted to their number. */
  signIn: boolean;
  /** Whether a code texted to a person's number counts as a second factor. */
  secondFactor: boolean;
  /** The country calling codes a number may have, such as `55`. */
  countries: string[];
}

export interface AdministratorSessions {
  idleMinutes: number;
  phishingResistantRequired: boolean;
}

export interface BreachedPasswords {
  reject: boolean;
  whenUnreachable: "allow" | "refuse";
}

export const REQUIREMENTS = ["single_factor", "multi_factor", "phishing_resistant"] as const;
export type Requirement = (typeof REQUIREMENTS)[number];

export interface AssuranceLevel {
  acr: string;
  requirement: Requirement;
}

export const LIMITED_ENDPOINTS = [
  "token",
  "pushed_request",
  "backchannel_authentication",
  "device_authorization",
  "revocation",
  "introspection",
  "authorization",
  "registration",
  "authorization_api",
  "interaction",
  "identity_provider",
  "device_verification",
] as const;
export const BOUNDS = ["tenant", "client", "address"] as const;

export interface RequestLimit {
  endpoint: string;
  bound: string;
  perMinute: number;
}

export interface RequestLimits {
  /** The tenant's own bounds. */
  limits: RequestLimit[];
  /** Every bound of every limited endpoint, with the count in force and the installation's ceiling. */
  inForce: (RequestLimit & { ceiling: number })[];
}

export interface Retention {
  /** `null`: kept forever. */
  auditRecordsDays: number | null;
  /** `null`: as the installation keeps them. */
  sessionsDays: number | null;
  signInHistoryDays: number | null;
  /** Days an account is kept after its person asked for its deletion, 0 to 30. */
  accountDeletionGraceDays: number;
}

/** The languages of the hosted pages, which a tenant's brand writes in. */
export const BRAND_LANGUAGES = ["en", "pt-BR"] as const;

/** The three colors of one appearance of a theme, each written `#rrggbb`. */
export interface ThemeColors {
  /** The primary buttons and the focus ring. */
  accent: string;
  /** The text on the primary buttons. */
  textOnAccent: string;
  /** The links. */
  accentText: string;
}

/** A tenant's theme: its colors in the light and the dark appearance. */
export interface Theme {
  light: ThemeColors;
  dark: ThemeColors;
}

/**
 * A tenant's brand: its name, the language its pages fall back to, its
 * message on the sign-in page by language, its theme or `null` for
 * Hodor's colors, and its logo. See docs/api/admin-api.md, "The brand".
 */
export interface Branding {
  name: string;
  defaultLanguage: string;
  /** Only the languages the tenant wrote a message in. */
  signInMessage: Record<string, string>;
  theme: Theme | null;
  logo: Logo | null;
}

/**
 * A message template, as `GET /message-templates` lists it: the variables
 * a version may name, the one it must use, and the languages written by
 * the tenant and by Hodor. See docs/api/admin-api.md, "Messages".
 */
export interface MessageTemplate {
  /** Its name, such as `email_verification`. */
  template: string;
  variables: string[];
  /** The variable a version must use: none, or one. */
  required: string[];
  /** The languages of the tenant's versions. */
  languages: string[];
  /** The languages of Hodor's own: `en` and `pt-BR`. */
  builtInLanguages: string[];
}

/** A version of a template in a language: the tenant's, or Hodor's own when the tenant has none. */
export interface MessageTemplateVersion {
  template: string;
  /** The tag, written as the server keeps it, such as `pt-BR`. */
  language: string;
  source: "tenant" | "built_in";
  subject: string;
  /** The template language: a small part of Markdown with placeholders. */
  body: string;
  /** When the tenant saved it; `null` for Hodor's own. */
  changedAt: string | null;
}

/** What a version that is not saved would send, written with sample values. */
export interface MessagePreview {
  subject: string;
  text: string;
  html: string;
  /**
   * Where the console interface serves the HTML for five minutes, to the
   * person who asked, for a sandboxed frame: a path of this origin, or
   * `null` when the answer gave none the console may frame.
   */
  htmlAddress: string | null;
}

/** The tenant's sender, and whether messages go from it now. */
export interface MessageSender {
  displayName: string;
  address: string;
  domain: string;
  inUse: boolean;
  /** `domain_not_verified` or `not_allowed` while it is not in use; `null` while it is. */
  notInUseBecause: string | null;
  changedAt: string;
}

/** One alert: what raises it, how severe it is, and whether the tenant keeps it on. */
export interface Alert {
  alert: string;
  severity: "high" | "medium";
  eventType: string;
  on: boolean;
}

/** The tenant's security contacts and its alerts. */
export interface Alerts {
  securityContacts: string[];
  alerts: Alert[];
  /** `null` until the tenant first changes them. */
  updatedAt: string | null;
}

export type AuditStreamFormat = "syslog" | "json_lines";

/** A stream of the audit log to a security event management system. Never its secret. */
export interface AuditStream {
  id: string;
  format: AuditStreamFormat;
  address: string;
  description: string | null;
  /** A syslog stream's own roots, in PEM; `null` for the operating system's. */
  certificateAuthority: string | null;
  status: "delivering" | "failing";
  /** The sequence of the last record delivered, as text: a sequence may be past what a number holds exactly. */
  place: string;
  /** Failed attempts in a row since the last delivery. */
  attempts: number;
  nextAttemptAt: string | null;
  lastError: string | null;
  failingSince: string | null;
  lastDeliveredAt: string | null;
  /** A stream of JSON lines' secrets in force, newest first; `expiresAt` is `null` for the current one. */
  secrets: { createdAt: string; expiresAt: string | null }[];
  createdAt: string;
  updatedAt: string;
}

/** What an administrator gives to make a stream. */
export interface AuditStreamSettings {
  format: AuditStreamFormat;
  address: string;
  /** Empty for none. */
  description: string;
  /** Empty for none; syslog only. */
  certificateAuthority: string;
}

/** A stream with its new secret, shown once; `null` for syslog, which has none. */
export interface SignedAuditStream {
  auditStream: AuditStream;
  secret: string | null;
}

/** The end of the audit chain and the anchor of its last cut. */
export interface AuditChain {
  head: { sequence: string; hash: string };
  anchor: { sequence: string; hash: string; removed: number; cutAt: string } | null;
}

/** A run of the chain, as the file the server named. */
export interface AuditExport {
  fileName: string;
  contents: string;
  /** How many records it holds. */
  records: number;
  /** Where the next part starts when the run asked for was longer; `null` otherwise. */
  next: string | null;
}

/** One found by a search: a user or a group, by its identifier and what names it. */
export interface Found {
  id: string;
  name: string;
  /** A user's primary address, when it is not the name. */
  detail: string | null;
}

/** Everything of a routing rule an administrator gives: a change replaces the whole rule. */
export type RoutingRuleSettings = Omit<RoutingRule, "id" | "createdAt" | "updatedAt">;

/** The state of a domain: only a `verified` or `failing` one is held, and routes. */
export type DomainStatus = "unverified" | "verified" | "failing";

/** What a check of a domain's record found. */
export type CheckOutcome = "found" | "record_missing" | "record_mismatch" | "lookup_failed";

/**
 * A domain the tenant claims and proves with a DNS `TXT` record. See
 * docs/api/admin-api.md, "Domains".
 */
export interface Domain {
  id: string;
  name: string;
  status: DomainStatus;
  /** What to publish at the domain's DNS provider; the same for as long as the domain is claimed. */
  record: { type: string; name: string; value: string };
  claimedAt: string;
  verifiedAt: string | null;
  /** `null` before the first check. */
  lastCheck: { at: string; outcome: CheckOutcome } | null;
  failingSince: string | null;
  lookupFailingSince: string | null;
  lostAt: string | null;
  /** `null` while it is unverified: the worker checks only a domain it holds. */
  nextCheckAt: string | null;
}

/** The tenant's own host: one of its verified domains, where it is its own issuer. */
export interface TenantHost {
  id: string;
  name: string;
  domainId: string;
  issuer: string;
  discovery: string;
  madeAt: string;
}

/** The tenant's host, `null` without one, and the name a host is pointed at, `null` when none is offered. */
export interface HostRead {
  host: TenantHost | null;
  target: string | null;
}

// ---- Issue-191: the tenant's sign-in flow ----

/** What every sign-in of a version must reach, the weakest first. */
export const FLOW_ASSURANCES = ["single_factor", "multi_factor", "phishing_resistant"] as const;
export type FlowAssurance = (typeof FLOW_ASSURANCES)[number];

/** How a step is required. */
export const FLOW_REQUIREMENTS = ["required", "optional", "conditional"] as const;
export type FlowRequirement = (typeof FLOW_REQUIREMENTS)[number];

/** The members that combine conditions, as a flow's document writes them. */
export const FLOW_COMBINERS = ["all", "any", "not"] as const;

/** The members that hold a list of the tenant's applications, ranges of addresses or groups. */
export const FLOW_LISTS = ["application_in", "address_in", "member_of"] as const;
export type FlowList = (typeof FLOW_LISTS)[number];

/**
 * The condition of a conditional step, as the editor holds it: a fact, a
 * list of applications, ranges or groups, or a combination of conditions.
 * The client writes it as the document does, `{ "fact": … }`,
 * `{ "application_in": [ … ] }`, `{ "all": [ … ] }`, `{ "not": … }`.
 */
export type FlowCondition =
  | { kind: "fact"; fact: string }
  | { kind: FlowList; values: string[] }
  | { kind: "all" | "any"; parts: FlowCondition[] }
  | { kind: "not"; part: FlowCondition };

/** One step of a version: one authenticator, keyed by its kind, or a choice under the name the tenant gives it. */
export interface FlowStep {
  /** The authenticator that performs it; `null` for a choice. */
  authenticator: string | null;
  /** The name the tenant gives a choice; `null` for a step of one authenticator. */
  key: string | null;
  /** The options of a choice, in the order they are offered; empty for a step of one authenticator. */
  choice: string[];
  requirement: FlowRequirement;
  /** Only a conditional step has one. */
  condition: FlowCondition | null;
  substitutes: string[];
}

/** The document of a version of the sign-in flow (docs/architecture/contexts/authentication.md, "Editing a tenant's flow"). */
export interface FlowDocument {
  description: string;
  minimumAssurance: FlowAssurance;
  steps: FlowStep[];
  /** The authenticator of each alternative, which is also its key. */
  alternatives: string[];
}

/** A version of the flow: `built-in`, or the number of one of the tenant's versions. */
export type FlowVersionName = number | "built-in";

/** One publication, a rollback among them. */
export interface FlowPublication {
  sequence: number;
  version: FlowVersionName;
  /** What was in force before it; `null` when the server names nothing. */
  previousVersion: FlowVersionName | null;
  rollback: boolean;
  /** Who published it; `null` for the system, such as `hodor-cli`. */
  publishedBy: string | null;
  publishedAt: string;
}

/** What is in force, what runs in report-only, and the latest publication. */
export interface Flow {
  inForce: FlowVersionName;
  reportOnly: { version: number; startedAt: string; until: string } | null;
  latestPublication: FlowPublication | null;
}

/** What one authenticator is, and where a version may name it. */
export interface FlowAuthenticator {
  kind: string;
  /** Whether it establishes who is signing in. */
  identifies: boolean;
  /** The kind of factor it proves, `knowledge`, `possession` or the like; `null` for none. */
  proves: string | null;
  resistsPhishing: boolean;
  /** Where a version may name it: `step`, `option`, `substitute`, `alternative`. */
  usedAs: string[];
  /** Whether the installation and the tenant offer it now. */
  offered: boolean;
  /** Why it is not offered, such as `turned_off_by_the_tenant`; `null` when it is. */
  whyNot: string | null;
}

/** What a version may name: the authenticators, the facts of conditions and the members that build them. */
export interface FlowAuthenticators {
  authenticators: FlowAuthenticator[];
  facts: string[];
  members: string[];
}

/** A version of the tenant's flow. The list gives no document. */
export interface FlowVersion {
  number: number;
  /** `draft` or `final`. */
  state: string;
  inForce: boolean;
  inReportOnly: boolean;
  digest: string;
  /** What it was drafted from; `null` when it was written whole. */
  draftedFrom: FlowVersionName | null;
  draftedBy: string | null;
  draftedAt: string;
  changedAt: string;
  document: FlowDocument | null;
}

/** One problem a check of a version found. */
export interface FlowProblem {
  severity: "error" | "warning";
  code: string;
  /** The key of the step or alternative it concerns; `null` for the whole version. */
  step: string | null;
  /** In English, as the server writes it. */
  message: string;
  /** The people it names, such as the administrators who could not sign in. */
  people: string[];
}

/** The report of a version, checked at the moment it was asked for. */
export interface FlowReport {
  number: number;
  digest: string;
  valid: boolean;
  problems: FlowProblem[];
}

/** The means a person described in a simulation may have. */
export const SIMULATED_MEANS = [
  "password",
  "totp",
  "hotp",
  "text_message",
  "webauthn",
  "passkey",
  "recovery_code",
  "external",
] as const;

/** One case of a simulation: a person, by identifier or described, and the context of their sign-in. */
export interface FlowCase {
  person: { userId: string } | { means: string[]; groups: string[] };
  context: {
    applicationId: string | null;
    address: string | null;
    acrValues: string | null;
    stepUp: boolean;
  };
}

/** What one flow decided for a case. */
export interface FlowDecision {
  steps: { key: string; decision: string; because: string | null; options: string[] }[];
  alternatives: string[];
  /** `completes` or `cannot_complete`. */
  outcome: string;
  /** Why it cannot complete: `assurance_not_reachable` or `may_not_sign_in`. */
  because: string | null;
  methods: string[];
  assurance: string | null;
  acr: string | null;
}

/** For each case, what the version and the flow in force would decide. */
export interface FlowSimulationResult {
  case: number;
  version: FlowDecision;
  inForce: FlowDecision;
  differs: boolean;
}

/** How a sign-in recorded in report-only compares with what the flow in force asked. */
export const FLOW_COMPARISONS = ["same", "asks_more", "asks_less", "asks_otherwise", "cannot_complete"] as const;

/** One sign-in recorded in report-only. */
export interface FlowReportOnlyRecord {
  recordedAt: string;
  transactionId: string;
  userId: string | null;
  applicationId: string | null;
  stepUp: boolean;
  ended: string;
  asked: string[];
  wouldAsk: string[];
  wouldComplete: boolean;
  comparison: string;
}

/** The records of a run in report-only, a page at a time, with the counts of the whole run. */
export interface FlowReportOnlyResults {
  /** The version that ran in report-only; `null` when no run is kept. */
  version: number | null;
  inForce: FlowVersionName | null;
  /** How many sign-ins compared each way, by comparison. */
  summary: Record<string, number>;
  items: FlowReportOnlyRecord[];
  nextCursor: string | null;
}

/** What narrows the records of report-only; `null` for any. */
export interface FlowReportOnlyFilter {
  comparison: string | null;
  applicationId: string | null;
}

type Fetch = typeof globalThis.fetch;
type Fields = Record<string, unknown>;

/** An answer of the server: its body read as JSON, its tag, its text, and the file name it gave. */
interface Answer {
  body: Fields;
  tag: string | null;
  raw: string;
  fileName: string | null;
}

function text(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function locationOf(value: unknown): string | null {
  const place = fields(value);
  const country = text(place["country"]);
  const region = text(place["region"]);
  return country === null ? null : [region, country].filter(Boolean).join(", ");
}

function fields(value: unknown): Fields {
  return typeof value === "object" && value !== null ? (value as Fields) : {};
}

function list(value: unknown): Fields[] {
  return Array.isArray(value) ? value.map(fields) : [];
}

/** A text the answer must have; an answer without it is not one this client understands. */
function required(value: unknown): string {
  const found = text(value);
  if (found === null) {
    throw new Failure(null, 502);
  }
  return found;
}

function user(body: Fields): User {
  return {
    id: required(body["id"]),
    kind: required(body["kind"]),
    status: required(body["status"]),
    statusReason: text(body["status_reason"]),
    displayName: text(body["display_name"]),
    locale: text(body["locale"]),
    identifiers: list(body["identifiers"]).map((identifier) => ({
      id: required(identifier["id"]),
      kind: required(identifier["kind"]),
      value: required(identifier["value"]),
      verified: identifier["verified"] === true,
      primary: identifier["primary"] === true,
    })),
    ...claimsOf(body["claims"]),
    deletionDueAt: text(body["deletion_due_at"]),
    attributes: attributesOf(body["attributes"]),
    createdAt: required(body["created_at"]),
    updatedAt: required(body["updated_at"]),
  };
}

function claimsOf(value: unknown): Pick<User, "claims" | "phoneNumberVerified"> {
  const given = typeof value === "object" && value !== null ? (value as Fields) : {};
  const address = typeof given["address"] === "object" && given["address"] !== null ? (given["address"] as Fields) : {};
  const claims: [string, string][] = [];
  for (const name of CLAIMS) {
    const found = text(name.startsWith("address.") ? address[name.slice("address.".length)] : given[name]);
    if (found !== null) {
      claims.push([name, found]);
    }
  }
  return { claims, phoneNumberVerified: given["phone_number_verified"] === true };
}

function textMessages(body: Fields): TextMessages {
  return {
    phoneNumbers: body["phone_numbers"] === true,
    signIn: body["sign_in"] === true,
    secondFactor: body["second_factor"] === true,
    countries: Array.isArray(body["countries"])
      ? body["countries"].filter((country): country is string => typeof country === "string")
      : [],
  };
}

function personFactors(body: Fields): PersonFactors {
  const application = body["authenticator_application"];
  const hotp = body["hotp"];
  const phone = body["phone_number"];
  const hint = typeof phone === "object" && phone !== null ? text(fields(phone)["hint"]) : null;
  const remaining = fields(body["recovery_codes"])["remaining"];
  return {
    authenticatorApplication:
      typeof application === "object" && application !== null
        ? { inUse: fields(application)["in_use"] === true }
        : null,
    hotp: typeof hotp === "object" && hotp !== null ? { inUse: fields(hotp)["in_use"] === true } : null,
    phoneNumber: hint === null ? null : { hint, secondFactor: fields(phone)["second_factor"] === true },
    keys: list(body["keys"]).map((key) => ({
      id: required(key["id"]),
      name: required(key["name"]),
      passkey: key["passkey"] === true,
      createdAt: required(key["created_at"]),
      lastUsedAt: text(key["last_used_at"]),
    })),
    recoveryCodesRemaining: typeof remaining === "number" ? remaining : 0,
    secondFactorRequired: body["second_factor_required"] === true,
  };
}

function session(body: Fields): Session {
  return {
    sessionId: required(body["session_id"]),
    location: locationOf(body["location"]),
    startedAt: required(body["started_at"]),
    lastActivityAt: required(body["last_activity_at"]),
    expiresAt: required(body["expires_at"]),
    address: text(body["address"]),
    description: text(body["description"]),
  };
}

/**
 * A sequence of the audit log as text. An answer's whole numbers past 2^53
 * reach here as the text the server wrote (`#request`), the others as
 * numbers that are exact.
 */
function sequenceOf(value: unknown): string | null {
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) {
    return String(value);
  }
  return typeof value === "string" && /^(0|[1-9][0-9]*)$/.test(value) ? value : null;
}

/**
 * Reads an answer's JSON, keeping each whole number that a JavaScript
 * number cannot hold exactly as the text the server wrote, where the
 * browser gives it, so that an audit record's sequence is never rounded.
 */
function parseAnswer(body: string): unknown {
  return JSON.parse(body, (_key, value: unknown, context?: { source?: string }) =>
    typeof value === "number" && Number.isInteger(value) && !Number.isSafeInteger(value) && context?.source !== undefined
      ? context.source
      : value,
  );
}

function auditRecord(body: Fields): AuditRecord {
  const actor = fields(body["actor"]);
  const sequence = sequenceOf(body["sequence"]);
  if (sequence === null) {
    throw new Failure(null, 502);
  }
  return {
    sequence,
    action: required(body["action"]),
    occurredAt: required(body["occurred_at"]),
    recordedAt: required(body["recorded_at"]),
    actor: { kind: text(actor["kind"]) ?? "unknown", id: text(actor["id"]) },
    correlationId: required(body["correlation_id"]),
    client: text(body["client"]),
    address: text(body["address"]),
    details: fields(body["details"]),
    previousHash: required(body["previous_hash"]),
    hash: required(body["hash"]),
  };
}

function directoryOf(value: unknown): ProviderDirectory | null {
  if (typeof value !== "object" || value === null) {
    return null;
  }
  const found = fields(value);
  return {
    base: required(found["base"]),
    filter: required(found["filter"]),
    subjectAttribute: text(found["subject_attribute"]) ?? "",
    emailAttribute: text(found["email_attribute"]) ?? "",
    nameAttribute: text(found["name_attribute"]) ?? "",
    claimAttributes: pairsOf(found["claim_attributes"]),
  };
}

function samlOf(value: unknown): ProviderSaml | null {
  if (typeof value !== "object" || value === null) {
    return null;
  }
  const found = fields(value);
  return {
    singleSignOnAddress: required(found["single_sign_on_address"]),
    certificate: required(found["certificate"]),
    emailAttribute: text(found["email_attribute"]) ?? "",
    nameAttribute: text(found["name_attribute"]) ?? "",
    claimAttributes: pairsOf(found["claim_attributes"]),
  };
}

function appleOf(value: unknown): ProviderApple | null {
  if (typeof value !== "object" || value === null) {
    return null;
  }
  const found = fields(value);
  return { teamId: required(found["team_id"]), keyId: required(found["key_id"]) };
}

function microsoftOf(value: unknown): ProviderMicrosoft | null {
  if (typeof value !== "object" || value === null) {
    return null;
  }
  const found = fields(value);
  return { allowedTenants: strings(found["allowed_tenants"]), anyTenant: found["any_tenant"] === true };
}

function microsoftBody(microsoft: ProviderMicrosoft): Fields {
  return microsoft.anyTenant
    ? { any_tenant: true }
    : { allowed_tenants: microsoft.allowedTenants.map((tenant) => tenant.trim()).filter((tenant) => tenant !== "") };
}

/** An object of names to names, such as a provider's mapping of attributes. */
function pairsOf(value: unknown): Record<string, string> {
  const found: Record<string, string> = {};
  for (const [name, given] of Object.entries(fields(value))) {
    if (typeof given === "string") {
      found[name] = given;
    }
  }
  return found;
}

/** A person's custom attributes, each in its type's own form. */
function attributesOf(value: unknown): Record<string, AttributeValue> {
  const found: Record<string, AttributeValue> = {};
  for (const [name, given] of Object.entries(fields(value))) {
    if (typeof given === "string" || typeof given === "number" || typeof given === "boolean") {
      found[name] = given;
    }
  }
  return found;
}

function directoryBody(directory: Partial<ProviderDirectory>): Fields {
  const body: Fields = {};
  if (directory.base !== undefined) body["base"] = directory.base.trim();
  if (directory.filter !== undefined) body["filter"] = directory.filter.trim();
  if (directory.subjectAttribute !== undefined && directory.subjectAttribute.trim() !== "")
    body["subject_attribute"] = directory.subjectAttribute.trim();
  if (directory.emailAttribute !== undefined && directory.emailAttribute.trim() !== "")
    body["email_attribute"] = directory.emailAttribute.trim();
  if (directory.nameAttribute !== undefined && directory.nameAttribute.trim() !== "")
    body["name_attribute"] = directory.nameAttribute.trim();
  if (directory.claimAttributes !== undefined) body["claim_attributes"] = directory.claimAttributes;
  return body;
}

function samlBody(saml: Partial<ProviderSaml>): Fields {
  const body: Fields = {};
  if (saml.singleSignOnAddress !== undefined) body["single_sign_on_address"] = saml.singleSignOnAddress.trim();
  if (saml.certificate !== undefined) body["certificate"] = saml.certificate.trim();
  if (saml.emailAttribute !== undefined && saml.emailAttribute.trim() !== "") body["email_attribute"] = saml.emailAttribute.trim();
  if (saml.nameAttribute !== undefined && saml.nameAttribute.trim() !== "") body["name_attribute"] = saml.nameAttribute.trim();
  if (saml.claimAttributes !== undefined) body["claim_attributes"] = saml.claimAttributes;
  return body;
}

function precedenceOf(value: unknown): Record<string, Precedence> {
  const found: Record<string, Precedence> = {};
  for (const [field, given] of Object.entries(fields(value))) {
    const known = PRECEDENCES.find((precedence) => precedence === given);
    if (known !== undefined) {
      found[field] = known;
    }
  }
  return found;
}

function disablePolicyOf(value: unknown): DisablePolicy {
  return DISABLE_POLICIES.find((policy) => policy === value) ?? "keep";
}

function policyRunOf(value: unknown): PolicyRun | null {
  if (typeof value !== "object" || value === null) {
    return null;
  }
  const found = fields(value);
  return { policy: disablePolicyOf(found["policy"]), startedAt: required(found["started_at"]), people: whole(found["people"]) };
}

function groupMappingsBody(mappings: GroupMapping[]): Fields[] {
  return mappings.map((mapping) => ({ claim: mapping.claim.trim(), value: mapping.value, group_id: mapping.groupId }));
}

/** The lifecycle of a provider, as a request gives it: only what is given. */
function lifecycleBody(given: Pick<NewProvider, "automaticLinkingDomains" | "precedence" | "groupMappings" | "onDisable">): Fields {
  const body: Fields = {};
  if (given.automaticLinkingDomains !== undefined) body["automatic_linking_domains"] = given.automaticLinkingDomains;
  if (given.precedence !== undefined) body["precedence"] = given.precedence;
  if (given.groupMappings !== undefined) body["group_mappings"] = groupMappingsBody(given.groupMappings);
  if (given.onDisable !== undefined) body["on_disable"] = given.onDisable;
  return body;
}

function provider(body: Fields): Provider {
  return {
    id: required(body["id"]),
    alias: required(body["alias"]),
    kind: required(body["kind"]),
    displayName: required(body["display_name"]),
    issuer: required(body["issuer"]),
    clientId: required(body["client_id"]),
    scopes: strings(body["scopes"]),
    createsUsers: body["creates_users"] === true,
    trustsEmail: body["trusts_email"] === true,
    status: required(body["status"]),
    callbackAddress: text(body["callback_address"]),
    directory: directoryOf(body["directory"]),
    saml: samlOf(body["saml"]),
    apple: appleOf(body["apple"]),
    microsoft: microsoftOf(body["microsoft"]),
    metadataAddress: text(body["metadata_address"]),
    customAttributes: pairsOf(body["custom_attributes"]),
    automaticLinkingDomains: strings(body["automatic_linking_domains"]),
    precedence: precedenceOf(body["precedence"]),
    groupMappings: list(body["group_mappings"]).map((mapping) => ({
      claim: required(mapping["claim"]),
      value: required(mapping["value"]),
      groupId: required(mapping["group_id"]),
    })),
    onDisable: disablePolicyOf(body["on_disable"]),
    policyRun: policyRunOf(body["policy_run"]),
    createdAt: required(body["created_at"]),
    updatedAt: required(body["updated_at"]),
  };
}

function application(body: Fields): Application {
  return {
    id: required(body["id"]),
    name: required(body["name"]),
    firstParty: body["first_party"] === true,
    status: required(body["status"]),
    createdAt: required(body["created_at"]),
    updatedAt: required(body["updated_at"]),
  };
}

function seconds(value: unknown): number {
  return typeof value === "number" ? value : 0;
}

function applicationClient(body: Fields): ApplicationClient {
  const policy = fields(body["token_policy"]);
  return {
    id: required(body["id"]),
    applicationId: required(body["application_id"]),
    name: required(body["name"]),
    type: required(body["type"]),
    authenticationMethod: required(body["authentication_method"]),
    grantTypes: strings(body["grant_types"]),
    redirectUris: strings(body["redirect_uris"]),
    postLogoutRedirectUris: strings(body["post_logout_redirect_uris"]),
    frontchannelLogoutUri: text(body["frontchannel_logout_uri"]),
    frontchannelLogoutSessionRequired: body["frontchannel_logout_session_required"] === true,
    allowedOrigins: strings(body["allowed_origins"]),
    allowedScopes: strings(body["allowed_scopes"]),
    authorizationDetailsTypes: strings(body["authorization_details_types"]),
    requirePkce: body["require_pkce"] === true,
    tokenPolicy: {
      accessTokenSeconds: seconds(policy["access_token_seconds"]),
      idTokenSeconds: seconds(policy["id_token_seconds"]),
      refreshTokenSeconds: seconds(policy["refresh_token_seconds"]),
      refreshIdleSeconds: seconds(policy["refresh_idle_seconds"]),
      consentSeconds: seconds(policy["consent_seconds"]),
    },
    secrets: list(body["secrets"]).map((secret) => ({
      id: required(secret["id"]),
      createdAt: required(secret["created_at"]),
      expiresAt: required(secret["expires_at"]),
    })),
    keys: list(body["keys"]).map((key) => ({
      kid: required(key["kid"]),
      jwk: fields(key["jwk"]),
      addedAt: required(key["added_at"]),
    })),
    principal: text(body["principal"]),
    spiffeId: text(body["spiffe_id"]),
    linkerdIdentity: text(body["linkerd_identity"]),
    certificateBoundAccessTokens: body["tls_client_certificate_bound_access_tokens"] === true,
    introspectionAlgorithm: text(body["introspection_signed_response_alg"]) ?? "ES256",
    dpopBoundAccessTokens: body["dpop_bound_access_tokens"] === true,
    requirePushedRequests: body["require_pushed_authorization_requests"] === true,
    securityProfile: text(body["security_profile"]),
    encryption: encryptionOf(body),
    responseTypes: Array.isArray(body["response_types"]) ? strings(body["response_types"]) : ["code"],
    browserAccessTokens: browserAccessTokensOf(body["browser_access_tokens"]),
    subjectType: text(body["subject_type"]) ?? "public",
    sectorIdentifierUri: text(body["sector_identifier_uri"]),
    jwksUri: text(body["jwks_uri"]),
    defaultMaxAge: wholeOrNull(body["default_max_age"]),
    defaultAcrValues: strings(body["default_acr_values"]),
    requireAuthTime: body["require_auth_time"] === true,
    idTokenAlgorithm: text(body["id_token_signed_response_alg"]) ?? "ES256",
    userinfoAlgorithm: text(body["userinfo_signed_response_alg"]),
    authorizationAlgorithm: text(body["authorization_signed_response_alg"]) ?? "ES256",
    requestObjectAlgorithm: text(body["request_object_signing_alg"]),
    requestUris: strings(body["request_uris"]),
    backchannelLogoutUri: text(body["backchannel_logout_uri"]),
    backchannelLogoutSessionRequired: body["backchannel_logout_session_required"] === true,
    exchangeRules: list(body["exchange_rules"]).map((rule) => ({
      subjectAudience: required(rule["subject_audience"]),
      audience: required(rule["audience"]),
    })),
    backchannelDeliveryMode: text(body["backchannel_token_delivery_mode"]),
    backchannelNotificationEndpoint: text(body["backchannel_client_notification_endpoint"]),
    backchannelSigningAlgorithm: text(body["backchannel_authentication_request_signing_alg"]),
    tlsSubject: tlsSubjectOf(body),
    registered: body["registered"] === true,
    registration: {
      applicationType: text(body["application_type"]),
      clientUri: text(body["client_uri"]),
      logoUri: text(body["logo_uri"]),
      policyUri: text(body["policy_uri"]),
      tosUri: text(body["tos_uri"]),
      initiateLoginUri: text(body["initiate_login_uri"]),
    },
    status: required(body["status"]),
    createdAt: required(body["created_at"]),
    updatedAt: required(body["updated_at"]),
  };
}

function encryptionOf(body: Fields): Record<Encrypted, Encryption | null> {
  const each = (what: Encrypted): Encryption | null => {
    const [algorithm, content] = encryptionMembers(what);
    const chosen = text(body[algorithm]);
    return chosen === null ? null : { algorithm: chosen, content: text(body[content]) ?? DEFAULT_CONTENT_ENCRYPTION };
  };
  return {
    id_token: each("id_token"),
    userinfo: each("userinfo"),
    authorization: each("authorization"),
    introspection: each("introspection"),
    request_object: each("request_object"),
  };
}

/** The members of each encryption; one not encrypted is `null`, which removes it. */
function encryptionBody(encryption: Record<Encrypted, Encryption | null>): Fields {
  const body: Fields = {};
  for (const what of ENCRYPTED) {
    const [algorithm, content] = encryptionMembers(what);
    const chosen = encryption[what];
    body[algorithm] = chosen === null ? null : chosen.algorithm;
    if (chosen !== null) {
      body[content] = chosen.content;
    }
  }
  return body;
}

function resourceServer(body: Fields): ResourceServer {
  return {
    id: required(body["id"]),
    applicationId: required(body["application_id"]),
    audience: required(body["audience"]),
    name: required(body["name"]),
    scopes: list(body["scopes"]).map((scope) => ({
      name: required(scope["name"]),
      description: text(scope["description"]) ?? "",
    })),
    createdAt: required(body["created_at"]),
    updatedAt: required(body["updated_at"]),
  };
}

function detailsTypesPath(resourceServerId: string): string {
  return `/resource-servers/${encodeURIComponent(resourceServerId)}/authorization-details-types`;
}

function detailsTypePath(resourceServerId: string, id: string): string {
  return `${detailsTypesPath(resourceServerId)}/${encodeURIComponent(id)}`;
}

function detailWords(value: unknown): DetailWords | undefined {
  const words = fields(value);
  const name = text(words["name"]);
  return name === null ? undefined : { name, summary: text(words["summary"]) ?? "" };
}

function detailsType(body: Fields): DetailsType {
  const display = fields(body["display"]);
  const words: Partial<Record<DetailLanguage, DetailWords>> = {};
  for (const language of DETAIL_LANGUAGES) {
    const found = detailWords(display[language]);
    if (found !== undefined) {
      words[language] = found;
    }
  }
  return {
    id: required(body["id"]),
    resourceServerId: required(body["resource_server_id"]),
    type: required(body["type"]),
    display: words,
    schema: body["schema"] ?? {},
    createdAt: required(body["created_at"]),
    updatedAt: required(body["updated_at"]),
  };
}

/** The display and the schema, each language with a name; a language left empty is not sent. */
function detailsTypeBody(settings: DetailsTypeSettings): Fields {
  const display: Fields = {};
  for (const language of DETAIL_LANGUAGES) {
    const words = settings.display[language];
    if (words !== undefined) {
      display[language] = { name: words.name.trim(), summary: words.summary.trim() };
    }
  }
  return { display, schema: settings.schema };
}

function detailValue(value: unknown): DetailValue | undefined {
  const scalar = (each: unknown): each is string | number | boolean | null =>
    each === null || typeof each === "string" || typeof each === "number" || typeof each === "boolean";
  if (scalar(value) || (Array.isArray(value) && value.every(scalar))) {
    return value;
  }
  return undefined;
}

function summaryParts(value: unknown): SummaryPart[] {
  return list(value).flatMap((part): SummaryPart[] => {
    if (typeof part["text"] === "string") {
      return [{ kind: "text", text: part["text"] }];
    }
    if (part["missing"] === true) {
      return [{ kind: "missing" }];
    }
    const found = detailValue(part["value"]);
    return found === undefined ? [] : [{ kind: "value", value: found }];
  });
}

function detailCheck(body: Fields): DetailCheck {
  if (body["valid"] === true) {
    const summaries: Partial<Record<string, SummaryPart[]>> = {};
    for (const [language, parts] of Object.entries(fields(body["summaries"]))) {
      summaries[language] = summaryParts(parts);
    }
    return { valid: true, summaries };
  }
  const error = fields(body["error"]);
  return { valid: false, pointer: text(error["pointer"]) ?? "", reason: required(error["reason"]) };
}

function named(body: Fields): Named {
  return {
    id: required(body["id"]),
    name: required(body["name"]),
    description: text(body["description"]),
    createdAt: required(body["created_at"]),
    updatedAt: required(body["updated_at"]),
  };
}

function namedBody(settings: NamedSettings): Fields {
  const description = settings.description.trim();
  // A missing description removes it.
  return { name: settings.name.trim(), ...(description === "" ? {} : { description }) };
}

function groupMember(body: Fields): GroupMember {
  return { kind: body["kind"] === "group" ? "group" : "user", id: required(body["id"]) };
}

function unit(body: Fields): Unit {
  return {
    id: required(body["id"]),
    parentId: text(body["parent_id"]),
    name: required(body["name"]),
    kind: body["kind"] === "department" ? "department" : "unit",
    createdAt: required(body["created_at"]),
    updatedAt: required(body["updated_at"]),
  };
}

function unitBody(settings: UnitSettings): Fields {
  return { parent_id: settings.parentId, name: settings.name.trim(), kind: settings.kind };
}

function organizationMember(body: Fields): OrganizationMember {
  return {
    userId: required(body["user_id"]),
    unitIds: strings(body["unit_ids"]),
    addedAt: required(body["added_at"]),
  };
}

function invitation(body: Fields): Invitation {
  return {
    id: required(body["id"]),
    email: required(body["email"]),
    unitIds: strings(body["unit_ids"]),
    createdAt: required(body["created_at"]),
    expiresAt: required(body["expires_at"]),
  };
}

function clientBody(settings: ClientSettings): Fields {
  return {
    name: settings.name.trim(),
    authentication_method: settings.authenticationMethod,
    grant_types: settings.grantTypes,
    redirect_uris: settings.redirectUris,
    post_logout_redirect_uris: settings.postLogoutRedirectUris,
    frontchannel_logout_uri: settings.frontchannelLogoutUri === null ? null : settings.frontchannelLogoutUri.trim(),
    frontchannel_logout_session_required:
      settings.frontchannelLogoutUri !== null && settings.frontchannelLogoutSessionRequired,
    allowed_origins: settings.allowedOrigins,
    allowed_scopes: settings.allowedScopes,
    ...(settings.authorizationDetailsTypes === null
      ? {}
      : { authorization_details_types: settings.authorizationDetailsTypes }),
    ...(settings.principal === null
      ? {}
      : { principal: settings.principal.trim() === "" ? null : settings.principal.trim() }),
    ...(settings.spiffeId === null ? {} : { spiffe_id: settings.spiffeId.trim() }),
    ...(settings.linkerdIdentity === null ? {} : { linkerd_identity: settings.linkerdIdentity.trim() }),
    tls_client_certificate_bound_access_tokens: settings.certificateBoundAccessTokens,
    ...(settings.introspectionAlgorithm === null
      ? {}
      : { introspection_signed_response_alg: settings.introspectionAlgorithm }),
    dpop_bound_access_tokens: settings.dpopBoundAccessTokens,
    require_pushed_authorization_requests: settings.requirePushedRequests,
    security_profile: settings.securityProfile,
    ...(settings.encryption === null ? {} : encryptionBody(settings.encryption)),
    ...(settings.tlsSubject === null ? {} : tlsSubjectBody(settings.tlsSubject)),
  };
}

/** The five members, the chosen one with its value and the others `null`, which removes them. */
function tlsSubjectBody(subject: TlsSubject): Fields {
  const body: Fields = {};
  for (const member of TLS_SUBJECT_MEMBERS) {
    body[`tls_client_auth_${member}`] = member === subject.member ? subject.value.trim() : null;
  }
  return body;
}

function tlsSubjectOf(body: Fields): TlsSubject | null {
  for (const member of TLS_SUBJECT_MEMBERS) {
    const value = text(body[`tls_client_auth_${member}`]);
    if (value !== null) {
      return { member, value };
    }
  }
  return null;
}

function browserAccessTokensOf(value: unknown): BrowserAccessTokens | null {
  if (value === null || value === undefined) {
    return null;
  }
  const mark = fields(value);
  const by = fields(mark["marked_by"]);
  return {
    scopes: strings(mark["scopes"]),
    markedBy: { kind: text(by["kind"]) ?? "system", id: text(by["id"]) },
    markedAt: required(mark["marked_at"]),
  };
}

function wholeOrNull(value: unknown): number | null {
  return typeof value === "number" ? value : null;
}

/** The collection a kind of workload is under. */
function collectionOf(kind: WorkloadKind): string {
  return kind === "agent" ? "/agents" : "/service-accounts";
}

function workload(body: Fields): Workload {
  return {
    id: required(body["id"]),
    kind: body["kind"] === "agent" ? "agent" : "service_account",
    name: required(body["name"]),
    status: required(body["status"]),
    owners: strings(body["owners"]),
    createdAt: required(body["created_at"]),
    updatedAt: required(body["updated_at"]),
  };
}

function workloadBody(settings: WorkloadSettings): Fields {
  return { name: settings.name.trim(), owners: settings.owners };
}

function apiKey(body: Fields): ApiKey {
  return {
    id: required(body["id"]),
    name: required(body["name"]),
    hint: required(body["hint"]),
    scopes: strings(body["scopes"]),
    applicationId: text(body["application_id"]),
    status: required(body["status"]),
    createdAt: required(body["created_at"]),
    expiresAt: required(body["expires_at"]),
    lastUsedAt: text(body["last_used_at"]),
    revokedAt: text(body["revoked_at"]),
    replacedBy: text(body["replaced_by"]),
  };
}

function madeApiKey(body: Fields): MadeApiKey {
  return { key: apiKey(body), secret: required(body["api_key"]) };
}

function endpoint(body: Fields): WebhookEndpoint {
  return {
    id: required(body["id"]),
    url: required(body["url"]),
    description: text(body["description"]),
    eventTypes: strings(body["event_types"]),
    secrets: list(body["secrets"]).map((secret) => ({
      createdAt: required(secret["created_at"]),
      expiresAt: text(secret["expires_at"]),
    })),
    createdAt: required(body["created_at"]),
    updatedAt: required(body["updated_at"]),
  };
}

function count(value: unknown): number | null {
  return typeof value === "number" ? value : null;
}

function number(value: unknown): number {
  if (typeof value !== "number") {
    throw new Failure(null, 502);
  }
  return value;
}

function severity(value: unknown): Severity {
  return value === "high" || value === "medium" ? value : "low";
}

function actor(value: unknown): Actor {
  const body = fields(value);
  return { kind: text(body["kind"]) ?? "unknown", id: text(body["id"]) };
}

function posture(body: Fields): Posture {
  const counts = fields(body["findings"]);
  return {
    score: number(body["score"]),
    computedAt: required(body["computed_at"]),
    findings: {
      high: count(counts["high"]) ?? 0,
      medium: count(counts["medium"]) ?? 0,
      low: count(counts["low"]) ?? 0,
      accepted: count(counts["accepted"]) ?? 0,
    },
    checks: list(body["checks"]).map((check) => ({
      check: required(check["check"]),
      severity: severity(check["severity"]),
      findings: count(check["findings"]) ?? 0,
      accepted: count(check["accepted"]) ?? 0,
    })),
    trend: list(body["trend"]).map((day) => ({ day: required(day["day"]), score: number(day["score"]) })),
  };
}

function acceptance(body: Fields): Acceptance {
  return {
    id: required(body["id"]),
    reason: required(body["reason"]),
    acceptedBy: actor(body["accepted_by"]),
    acceptedAt: required(body["accepted_at"]),
    expiresAt: required(body["expires_at"]),
  };
}

function finding(body: Fields): Finding {
  const object = fields(body["object"]);
  const accepted = body["accepted"];
  const setBy = body["set_by"];
  return {
    check: required(body["check"]),
    severity: severity(body["severity"]),
    summary: text(body["summary"]) ?? "",
    object: {
      type: required(object["type"]),
      id: required(object["id"]),
      name: text(object["name"]),
      applicationId: text(object["application_id"]),
    },
    setBy: typeof setBy === "object" && setBy !== null ? actor(setBy) : null,
    since: text(body["since"]),
    accepted: typeof accepted === "object" && accepted !== null ? acceptance(fields(accepted)) : null,
  };
}

function signals(body: Fields): Signals {
  return {
    from: required(body["from"]),
    until: required(body["until"]),
    signals: list(body["signals"]).map((signal) => ({
      signal: required(signal["signal"]),
      total: count(signal["total"]) ?? 0,
      hours: Array.isArray(signal["hours"])
        ? signal["hours"].map((hour: unknown) => (typeof hour === "number" ? hour : 0))
        : [],
    })),
  };
}

function trustDomainSource(value: unknown): TrustDomainSource {
  return value === "uploaded" || value === "mesh" ? value : "bundle_endpoint";
}

function trustDomain(body: Fields): TrustDomain {
  const bundle = body["bundle"];
  const refresh = body["refresh"];
  const keys = typeof bundle === "object" && bundle !== null ? list(fields(bundle)["keys"]) : [];
  return {
    id: required(body["id"]),
    name: required(body["name"]),
    source: trustDomainSource(body["source"]),
    bundleEndpointUrl: text(body["bundle_endpoint_url"]),
    bundle:
      typeof bundle === "object" && bundle !== null
        ? {
            sequence: count(fields(bundle)["spiffe_sequence"]),
            refreshHint: count(fields(bundle)["spiffe_refresh_hint"]),
            x509Authorities: keys.filter((key) => key["use"] === "x509-svid").length,
            jwtAuthorities: keys.filter((key) => key["use"] === "jwt-svid").length,
          }
        : null,
    bundleChangedAt: text(body["bundle_changed_at"]),
    refresh:
      typeof refresh === "object" && refresh !== null
        ? {
            fetchedAt: text(fields(refresh)["fetched_at"]),
            nextAt: required(fields(refresh)["next_at"]),
            failingSince: text(fields(refresh)["failing_since"]),
            lastError: text(fields(refresh)["last_error"]),
          }
        : null,
    createdAt: required(body["created_at"]),
    updatedAt: required(body["updated_at"]),
  };
}

function trustDomainBody(settings: TrustDomainSettings): Fields {
  switch (settings.source) {
    case "uploaded":
      return { source: "uploaded", bundle: settings.bundle };
    case "bundle_endpoint":
      return { source: "bundle_endpoint", bundle_endpoint_url: settings.bundleEndpointUrl.trim() };
    case "mesh":
      return { source: "mesh" };
  }
}

function signedEndpoint(body: Fields): SignedEndpoint {
  return { endpoint: endpoint(fields(body["endpoint"])), secret: required(body["secret"]) };
}

function deliveryStatus(value: unknown): DeliveryStatus {
  return value === "delivered" || value === "set_aside" ? value : "pending";
}

function delivery(body: Fields): WebhookDelivery {
  return {
    id: required(body["id"]),
    endpointId: required(body["endpoint_id"]),
    eventId: required(body["event_id"]),
    eventType: required(body["event_type"]),
    status: deliveryStatus(body["status"]),
    attempts: typeof body["attempts"] === "number" ? body["attempts"] : 0,
    nextAttemptAt: text(body["next_attempt_at"]),
    lastResponseStatus: typeof body["last_response_status"] === "number" ? body["last_response_status"] : null,
    lastError: text(body["last_error"]),
    createdAt: required(body["created_at"]),
    finishedAt: text(body["finished_at"]),
  };
}

function routingRule(body: Fields): RoutingRule {
  return {
    id: required(body["id"]),
    name: required(body["name"]),
    priority: number(body["priority"]),
    applicationId: text(body["application_id"]),
    domains: strings(body["domains"]),
    networks: strings(body["networks"]),
    providers: strings(body["providers"]),
    ownWays: body["own_ways"] === true,
    createdAt: required(body["created_at"]),
    updatedAt: required(body["updated_at"]),
  };
}

function routingRuleBody(settings: RoutingRuleSettings): Fields {
  return {
    name: settings.name.trim(),
    priority: settings.priority,
    application_id: settings.applicationId,
    domains: settings.domains,
    networks: settings.networks,
    providers: settings.providers,
    own_ways: settings.ownWays,
  };
}

const DOMAIN_STATUSES: readonly DomainStatus[] = ["unverified", "verified", "failing"];
const CHECK_OUTCOMES: readonly CheckOutcome[] = ["found", "record_missing", "record_mismatch", "lookup_failed"];

function domain(body: Fields): Domain {
  const record = fields(body["record"]);
  const check = body["last_check"];
  const outcome = CHECK_OUTCOMES.find((known) => typeof check === "object" && check !== null && fields(check)["outcome"] === known);
  return {
    id: required(body["id"]),
    name: required(body["name"]),
    // A state the console does not know holds nothing, as an unverified domain does not.
    status: DOMAIN_STATUSES.find((known) => known === body["status"]) ?? "unverified",
    record: { type: required(record["type"]), name: required(record["name"]), value: required(record["value"]) },
    claimedAt: required(body["claimed_at"]),
    verifiedAt: text(body["verified_at"]),
    lastCheck:
      typeof check === "object" && check !== null && outcome !== undefined
        ? { at: required(fields(check)["at"]), outcome }
        : null,
    failingSince: text(body["failing_since"]),
    lookupFailingSince: text(body["lookup_failing_since"]),
    lostAt: text(body["lost_at"]),
    nextCheckAt: text(body["next_check_at"]),
  };
}

function page<T>(body: Fields, item: (fields: Fields) => T): Page<T> {
  return { items: list(body["items"]).map(item), nextCursor: text(body["next_cursor"]) };
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : [];
}

export class Client {
  /** The token to send back with requests that change something; `/me` gives it. */
  #csrfToken: string | null = null;
  /** The token of the step-up in progress, for its steps. */
  #stepUpToken: string | null = null;
  #stepUpHandler: StepUpHandler | null = null;
  /** The step-up the requests that need one wait for, so that one dialog serves them all. */
  #steppingUp: Promise<boolean> | null = null;
  readonly #meListeners = new Set<(me: Me) => void>();
  readonly #activityListeners = new Set<(at: number) => void>();
  /** The tag of each read, by its path, as the server last answered it. */
  readonly #tags = new Map<string, string>();
  /** What every path of the tenant starts with: `/tenants/{slug}`, or nothing on its own host. */
  readonly #base: string;
  readonly #fetch: Fetch;

  constructor(base: string, fetch: Fetch = (...input) => globalThis.fetch(...input)) {
    this.#base = base;
    this.#fetch = fetch;
  }

  /** Who proves the person is there when a request needs it; `null` lets the failure through. */
  handleStepUps(handler: StepUpHandler | null): void {
    this.#stepUpHandler = handler;
  }

  /** Hears every new answer of `/me`, such as the one after a step-up. Returns how to stop. */
  watchMe(listener: (me: Me) => void): () => void {
    this.#meListeners.add(listener);
    return () => this.#meListeners.delete(listener);
  }

  /** Hears every request the console interface answered, which keeps the console session. Returns how to stop. */
  watchActivity(listener: (at: number) => void): () => void {
    this.#activityListeners.add(listener);
    return () => this.#activityListeners.delete(listener);
  }

  /**
   * Sends a request of the console interface. A request of the console
   * interface must be an operation of the catalog; a change carries the tag
   * of its resource's read when the client holds one, and a `POST` a new
   * idempotency key. One refused until the person proves who they are
   * again is sent once more after the step-up the handler runs, with the
   * token of the raised session and the same tag and key.
   */
  async #send(method: string, path: string, body?: unknown, base = "console/api"): Promise<Fields> {
    return (await this.#exchange(method, path, body, base)).body;
  }

  /** Sends as `#send` does, and gives back the whole answer: its body read as JSON, its text and its file name. */
  async #exchange(method: string, path: string, body?: unknown, base = "console/api"): Promise<Answer> {
    const extra: Record<string, string> = {};
    let read: string | null = null;
    if (base === "console/api") {
      const found = operationOf(method, path);
      if (found === null) {
        throw new Error(`${method} ${path} is not an operation of the console's catalog`);
      }
      read = method === "GET" ? path.split("?")[0] ?? path : found.operation.read === null ? null : fill(found.operation.read, found.values);
      const tag = method === "GET" || read === null ? undefined : this.#tags.get(read);
      if (tag !== undefined) {
        extra["If-Match"] = tag;
      }
      if (method === "POST") {
        extra["Idempotency-Key"] = globalThis.crypto.randomUUID();
      }
    }
    try {
      return this.#keep(read, await this.#request(method, path, body, base, this.#csrfToken, extra));
    } catch (failure) {
      const handler = this.#stepUpHandler;
      if (!(failure instanceof Failure) || !failure.needsStepUp || handler === null || base !== "console/api") {
        throw failure;
      }
      this.#steppingUp ??= handler(failure).finally(() => {
        this.#steppingUp = null;
      });
      if (!(await this.#steppingUp)) {
        throw failure;
      }
      await this.me();
      return this.#keep(read, await this.#request(method, path, body, base, this.#csrfToken, extra));
    }
  }

  /** Keeps the tag an answer gave for the read of what it read or changed, and gives the answer back. */
  #keep(read: string | null, answer: Answer): Answer {
    if (read !== null) {
      if (answer.tag === null) {
        this.#tags.delete(read);
      } else {
        this.#tags.set(read, answer.tag);
      }
    }
    return answer;
  }

  async #request(
    method: string,
    path: string,
    body: unknown,
    base: string,
    csrfToken: string | null = this.#csrfToken,
    extra: Record<string, string> = {},
  ): Promise<Answer> {
    const headers: Record<string, string> = { Accept: "application/json", ...extra };
    // The bytes of a file are a logo, the one file the console sends: a PNG file, as it is.
    // The console's own files are made from an `ArrayBuffer`, never a shared one.
    const file = body instanceof Uint8Array ? (body as Uint8Array<ArrayBuffer>) : null;
    if (body !== undefined) {
      headers["Content-Type"] = file === null ? "application/json" : "image/png";
    }
    if (csrfToken !== null && method !== "GET") {
      headers["X-CSRF-Token"] = csrfToken;
    }
    let response: Response;
    try {
      response = await this.#fetch(`${this.#base}/${base}${path}`, {
        method,
        headers,
        body: file ?? (body === undefined ? undefined : JSON.stringify(body)),
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
      });
    } catch {
      throw new Failure(null, 0);
    }
    let parsed: unknown = null;
    let raw = "";
    try {
      raw = await response.text();
      parsed = parseAnswer(raw);
    } catch {
      // No body, or not JSON: handled below by the status alone.
    }
    const answer = fields(parsed);
    if (base === "console/api" && response.status !== 401) {
      const at = Date.now();
      this.#activityListeners.forEach((listener) => listener(at));
    }
    if (!response.ok) {
      throw new Failure(
        text(answer["code"]),
        response.status,
        text(answer["request_id"]) ?? response.headers.get("X-Request-Id"),
        text(answer["detail"]),
      );
    }
    return {
      body: answer,
      tag: response.headers.get("ETag"),
      raw,
      fileName: fileNameOf(response.headers.get("Content-Disposition")),
    };
  }

  /**
   * Who is using the console, and the state of their console session,
   * which asking keeps or starts; `null` when nobody is signed in.
   */
  async me(): Promise<Me | null> {
    let body: Fields;
    try {
      body = (await this.#request("GET", "/me", undefined, "console/api")).body;
    } catch (failure) {
      if (failure instanceof Failure && failure.signedOut) {
        return null;
      }
      throw failure;
    }
    this.#csrfToken = required(body["csrf_token"]);
    const me: Me = {
      user: user(fields(body["user"])),
      roles: strings(body["roles"]),
      permissions: strings(body["permissions"]),
      signedInAt: required(body["signed_in_at"]),
      consoleSession: consoleSession(fields(body["console_session"])),
    };
    this.#meListeners.forEach((listener) => listener(me));
    return me;
  }

  /**
   * Starts a step-up of the person's session, for them to prove who they
   * are again in the console's dialog. A failure with
   * `console.step_up_unreachable` means they cannot here.
   */
  async startStepUp(): Promise<StepUpAnswer> {
    const body = (await this.#request("POST", "/step-up", {}, "console/api")).body;
    this.#stepUpToken = text(body["csrf_token"]);
    return stepUpAnswer(body);
  }

  /** Submits a step of the step-up to the interaction interface, as the sign-in page would. */
  async submitStepUp(step: "password" | "totp" | "recovery_code" | "webauthn", answer: unknown): Promise<StepUpAnswer> {
    const { body } = await this.#request("POST", `/sign-in/steps/${step}`, answer, "interaction", this.#stepUpToken);
    const reached = stepUpAnswer(body);
    if (reached.status === "failed" || reached.status === "completed") {
      this.#stepUpToken = null;
    } else {
      this.#stepUpToken = text(body["csrf_token"]) ?? this.#stepUpToken;
    }
    return reached;
  }

  /** The challenge of the step of a security key or a passkey, in the options the interface gives. */
  async stepUpKeyOptions(): Promise<Record<string, unknown>> {
    const { body } = await this.#request("POST", "/sign-in/steps/webauthn/options", undefined, "interaction", this.#stepUpToken);
    const options = body["public_key"];
    if (typeof options !== "object" || options === null) {
      throw new Failure(null, 200);
    }
    return options as Record<string, unknown>;
  }

  /** Abandons the step-up in progress; the person's session stays as it was. */
  async cancelStepUp(): Promise<void> {
    const token = this.#stepUpToken;
    this.#stepUpToken = null;
    if (token !== null) {
      await this.#request("DELETE", "/sign-in", undefined, "interaction", token);
    }
  }

  /** Signs out of this browser: the session ends, for the console and for the account pages. */
  async signOut(): Promise<void> {
    await this.#send("DELETE", "/session", undefined, "interaction");
    this.#csrfToken = null;
  }

  async listUsers(cursor: string | null = null): Promise<Page<User>> {
    return page(await this.#send("GET", `/users${query(cursor)}`), user);
  }

  async getUser(id: string): Promise<User> {
    return user(await this.#send("GET", `/users/${encodeURIComponent(id)}`));
  }

  async createUser(email: string, displayName: string): Promise<User> {
    const name = displayName.trim();
    return user(
      await this.#send("POST", "/users", { email: email.trim(), ...(name === "" ? {} : { display_name: name }) }),
    );
  }

  /**
   * Everything kept about a person, as the text of a JSON file of the
   * export's format, for an administrator who answers the person's
   * request. It needs a sign-in of the last five minutes, which the
   * step-up handler asks for.
   */
  async exportUser(id: string): Promise<string> {
    const body = await this.#send("GET", `/users/${encodeURIComponent(id)}/export`);
    const format = text(body["export"]);
    // Only a document of the export's own format is saved.
    if (format === null || !format.startsWith("hodor.personal_data.")) {
      throw new Failure(null, 502);
    }
    return JSON.stringify(body, null, 2);
  }

  async suspendUser(id: string, reason: string): Promise<User> {
    return user(await this.#send("POST", `/users/${encodeURIComponent(id)}:suspend`, { reason: reason.trim() }));
  }

  async devices(userId: string): Promise<KnownBrowser[]> {
    const reply = await this.#send("GET", `/users/${encodeURIComponent(userId)}/devices`);
    return list(reply["items"]).flatMap((row): KnownBrowser[] => {
      const id = text(row["id"]);
      const lastSeen = text(row["last_seen"]);
      if (!id || !lastSeen || !Number.isFinite(Date.parse(lastSeen))) return [];
      return [{ id, lastSeen, trustedUntil: text(row["trusted_until"]), description: text(row["description"]) }];
    });
  }

  async forgetBrowser(userId: string, deviceId: string): Promise<void> {
    await this.#send("DELETE", `/users/${encodeURIComponent(userId)}/devices/${encodeURIComponent(deviceId)}`);
  }

  async signIns(userId: string): Promise<SignInRecord[]> {
    const reply = await this.#send("GET", `/users/${encodeURIComponent(userId)}/sign-ins`);
    const items = list(reply["items"]);
    return items.flatMap((row): SignInRecord[] => {
      const recordedAt = text(row["recorded_at"]);
      const outcome = text(row["outcome"]);
      if (recordedAt === null || !Number.isFinite(Date.parse(recordedAt)) ||
          (outcome !== "signed_in" && outcome !== "stepped_up" && outcome !== "refused_by_limit")) return [];
      return [{
        recordedAt,
        outcome,
        address: text(row["address"]),
        description: text(row["description"]),
        host: text(row["host"]),
        location: locationOf(row["location"]),
      }];
    });
  }

  async listSessions(userId: string): Promise<Session[]> {
    const body = await this.#send("GET", `/users/${encodeURIComponent(userId)}/sessions`);
    return list(body["items"]).map(session);
  }

  async endSession(sessionId: string): Promise<void> {
    await this.#send("DELETE", `/sessions/${encodeURIComponent(sessionId)}`);
  }

  async listFactors(userId: string): Promise<PersonFactors> {
    return personFactors(await this.#send("GET", `/users/${encodeURIComponent(userId)}/factors`));
  }

  async removeAuthenticatorApplication(userId: string): Promise<void> {
    await this.#send("DELETE", `/users/${encodeURIComponent(userId)}/factors/authenticator-application`);
  }

  async removeHotp(userId: string): Promise<void> {
    await this.#send("DELETE", `/users/${encodeURIComponent(userId)}/factors/hotp`);
  }

  async removePhoneNumber(userId: string): Promise<void> {
    await this.#send("DELETE", `/users/${encodeURIComponent(userId)}/phone-number`);
  }

  async removePersonKey(userId: string, keyId: string): Promise<void> {
    await this.#send(
      "DELETE",
      `/users/${encodeURIComponent(userId)}/factors/keys/${encodeURIComponent(keyId)}`,
    );
  }

  async removeRecoveryCodes(userId: string): Promise<void> {
    await this.#send("DELETE", `/users/${encodeURIComponent(userId)}/factors/recovery-codes`);
  }

  async listProviders(): Promise<Provider[]> {
    return list((await this.#send("GET", "/identity-providers"))["items"]).map(provider);
  }

  async getProvider(id: string): Promise<Provider> {
    return provider(await this.#send("GET", `/identity-providers/${encodeURIComponent(id)}`));
  }

  /** Adds a provider of any kind; the fields a kind does not take are left out of the request. */
  async addProvider(added: NewProvider): Promise<Provider> {
    const kind = added.kind ?? "openid_connect";
    const body: Fields = {
      ...(added.kind === undefined ? {} : { kind }),
      alias: added.alias.trim(),
      display_name: added.displayName.trim(),
      scopes: added.scopes,
      creates_users: added.createsUsers,
    };
    // GitHub, Apple, Microsoft, Facebook and LinkedIn have an issuer of their own when none is given.
    if (!["github", "apple", "microsoft", "facebook", "linkedin"].includes(kind) || added.issuer.trim() !== "") body["issuer"] = added.issuer.trim();
    if (kind !== "saml") {
      body["client_id"] = added.clientId.trim();
      body["client_secret"] = added.clientSecret;
    }
    if (added.trustsEmail !== undefined) body["trusts_email"] = added.trustsEmail;
    if (kind === "ldap" && added.directory !== undefined) body["directory"] = directoryBody(added.directory);
    if (kind === "saml" && added.saml !== undefined) body["saml"] = samlBody(added.saml);
    if (kind === "apple" && added.apple !== undefined)
      body["apple"] = { team_id: added.apple.teamId.trim(), key_id: added.apple.keyId.trim() };
    if (kind === "microsoft" && added.microsoft !== undefined) body["microsoft"] = microsoftBody(added.microsoft);
    if (added.customAttributes !== undefined) body["custom_attributes"] = added.customAttributes;
    Object.assign(body, lifecycleBody(added));
    return provider(await this.#send("POST", "/identity-providers", body));
  }

  async changeProvider(id: string, change: ProviderChange): Promise<Provider> {
    const body: Fields = {};
    if (change.displayName !== undefined) body["display_name"] = change.displayName.trim();
    if (change.issuer !== undefined) body["issuer"] = change.issuer.trim();
    if (change.clientId !== undefined) body["client_id"] = change.clientId.trim();
    if (change.scopes !== undefined) body["scopes"] = change.scopes;
    if (change.createsUsers !== undefined) body["creates_users"] = change.createsUsers;
    if (change.trustsEmail !== undefined) body["trusts_email"] = change.trustsEmail;
    if (change.directory !== undefined) body["directory"] = directoryBody(change.directory);
    if (change.saml !== undefined) body["saml"] = samlBody(change.saml);
    if (change.apple !== undefined) body["apple"] = { team_id: change.apple.teamId.trim() };
    if (change.microsoft !== undefined) body["microsoft"] = microsoftBody(change.microsoft);
    if (change.customAttributes !== undefined) body["custom_attributes"] = change.customAttributes;
    Object.assign(body, lifecycleBody(change));
    return provider(await this.#send("PATCH", `/identity-providers/${encodeURIComponent(id)}`, body));
  }

  /**
   * Sends a new client secret, once. The page keeps no copy of it. For
   * Apple, the new private key and its key identifier, together.
   */
  async replaceClientSecret(id: string, clientSecret: string, keyId?: string): Promise<void> {
    await this.#send("PUT", `/identity-providers/${encodeURIComponent(id)}/client-secret`, {
      client_secret: clientSecret,
      ...(keyId === undefined ? {} : { key_id: keyId.trim() }),
    });
  }

  /** Disables a provider; with a policy, that policy this time, and the provider's own without one. */
  async disableProvider(id: string, policy?: DisablePolicy): Promise<Provider> {
    return provider(
      await this.#send(
        "POST",
        `/identity-providers/${encodeURIComponent(id)}:disable`,
        policy === undefined ? undefined : { policy },
      ),
    );
  }

  async enableProvider(id: string): Promise<Provider> {
    return provider(await this.#send("POST", `/identity-providers/${encodeURIComponent(id)}:enable`));
  }

  async listRoles(): Promise<RoleDefinition[]> {
    return list((await this.#send("GET", "/roles"))["items"]).map(roleDefinition);
  }

  /** Defines a role, or replaces it whole; the server checks its conditions. */
  async defineRole(resourceServerId: string, role: RoleDefinition): Promise<void> {
    await this.#send(
      "PUT",
      rolePath(resourceServerId, role.name),
      {
        description: role.description,
        permissions: role.permissions.map((held) =>
          held.condition === null ? { name: held.name } : { name: held.name, condition: held.condition },
        ),
        includes: role.includes,
      },
    );
  }

  async listAssignments(kind: PrincipalKind, id: string): Promise<RoleAssignment[]> {
    const owner = kind === "user" ? "users" : kind === "client" ? "clients" : "groups";
    return list((await this.#send("GET", `/${owner}/${encodeURIComponent(id)}/role-assignments`))["items"]).map(
      roleAssignment,
    );
  }

  /** Gives a role; with an application or an organization, only there. */
  async giveRole(assignment: Omit<RoleAssignment, "validFrom"> & { validFrom: string | null }): Promise<RoleAssignment> {
    return roleAssignment(
      await this.#send("POST", "/role-assignments", {
        principal: assignment.principal,
        role: assignment.role,
        ...(assignment.applicationId === null ? {} : { application_id: assignment.applicationId }),
        ...(assignment.organizationId === null ? {} : { organization_id: assignment.organizationId }),
        ...(assignment.validFrom === null ? {} : { valid_from: assignment.validFrom }),
        ...(assignment.validUntil === null ? {} : { valid_until: assignment.validUntil }),
      }),
    );
  }

  async revokeAssignment(assignment: RoleAssignment): Promise<void> {
    await this.#send("POST", "/role-assignments:revoke", {
      principal: assignment.principal,
      role: assignment.role,
      ...(assignment.applicationId === null ? {} : { application_id: assignment.applicationId }),
      ...(assignment.organizationId === null ? {} : { organization_id: assignment.organizationId }),
    });
  }

  async getRole(resourceServerId: string, name: string): Promise<RoleDefinition> {
    return roleDefinition(await this.#send("GET", rolePath(resourceServerId, name)));
  }

  /** Removes a role: what it allowed is denied from the next decision. */
  async removeRole(resourceServerId: string, name: string): Promise<void> {
    await this.#send("DELETE", rolePath(resourceServerId, name));
  }

  async listPermissions(resourceServerId: string): Promise<DeclaredPermission[]> {
    return list(
      (await this.#send("GET", `/resource-servers/${encodeURIComponent(resourceServerId)}/permissions`))["items"],
    ).map(declaredPermission);
  }

  /** Declares a permission, written `resource:action`, or changes its description. */
  async declarePermission(resourceServerId: string, name: string, description: string): Promise<DeclaredPermission> {
    return declaredPermission(
      await this.#send("PUT", permissionPath(resourceServerId, name), { description: description.trim() }),
    );
  }

  async removePermission(resourceServerId: string, name: string): Promise<void> {
    await this.#send("DELETE", permissionPath(resourceServerId, name));
  }

  async listAccessEntries(
    resourceServerId: string,
    filter: AccessEntryFilter,
    cursor: string | null = null,
  ): Promise<Page<AccessEntry>> {
    const parts = [
      filter.resourceKind === null ? "" : `&resource_kind=${encodeURIComponent(filter.resourceKind)}`,
      filter.resourceId === null ? "" : `&resource_id=${encodeURIComponent(filter.resourceId)}`,
      filter.principal === null
        ? ""
        : `&principal_kind=${filter.principal.kind}&principal_id=${encodeURIComponent(filter.principal.id)}`,
    ].join("");
    return page(
      await this.#send(
        "GET",
        `/resource-servers/${encodeURIComponent(resourceServerId)}/access-entries${query(cursor)}${parts}`,
      ),
      accessEntry,
    );
  }

  async getAccessEntry(id: string): Promise<AccessEntry> {
    return accessEntry(await this.#send("GET", `/access-entries/${encodeURIComponent(id)}`));
  }

  /** Lets a principal do what a permission says to one resource. */
  async grantAccess(
    resourceServerId: string,
    entry: { permission: string; resourceId: string; principal: { kind: PrincipalKind; id: string } },
  ): Promise<AccessEntry> {
    return accessEntry(
      await this.#send("POST", `/resource-servers/${encodeURIComponent(resourceServerId)}/access-entries`, {
        permission: entry.permission,
        resource_id: entry.resourceId.trim(),
        principal: { kind: entry.principal.kind, id: entry.principal.id.trim() },
      }),
    );
  }

  async removeAccessEntry(id: string): Promise<void> {
    await this.#send("DELETE", `/access-entries/${encodeURIComponent(id)}`);
  }

  /** The binding of a resource server; `null` when it has none, and the native engine answers with its defaults. */
  async getBinding(resourceServerId: string): Promise<Binding | null> {
    try {
      return binding(await this.#send("GET", `/resource-servers/${encodeURIComponent(resourceServerId)}/binding`));
    } catch (failure) {
      if (failure instanceof Failure && failure.status === 404) {
        return null;
      }
      throw failure;
    }
  }

  async bind(resourceServerId: string, settings: BindingSettings): Promise<Binding> {
    return binding(
      await this.#send("PUT", `/resource-servers/${encodeURIComponent(resourceServerId)}/binding`, {
        engine: settings.engine,
        time_limit_milliseconds: settings.timeLimitMilliseconds,
        sensitive: settings.sensitive,
        fail_open_actions: settings.failOpenActions,
        trust_asserted: settings.trustAsserted,
      }),
    );
  }

  async unbind(resourceServerId: string): Promise<void> {
    await this.#send("DELETE", `/resource-servers/${encodeURIComponent(resourceServerId)}/binding`);
  }

  async listBindings(): Promise<Binding[]> {
    return list((await this.#send("GET", "/bindings"))["items"]).map(binding);
  }

  /** The tenant's policy versions, newest first, without their files. */
  async listPolicyVersions(): Promise<PolicyVersion[]> {
    return list((await this.#send("GET", "/policy-versions"))["items"])
      .map(policyVersion)
      .sort((one, other) => other.number - one.number);
  }

  async getPolicyVersion(number: number | string): Promise<PolicyVersion> {
    return policyVersion(await this.#send("GET", `/policy-versions/${number}`));
  }

  /** Drafts the tenant's next version from these files. */
  async draftPolicyVersion(files: PolicyFile[]): Promise<PolicyVersion> {
    return policyVersion(
      await this.#send("POST", "/policy-versions", {
        files: files.map((file) => ({ path: file.path.trim(), contents: file.contents })),
      }),
    );
  }

  /** Asks the worker to check a version, `validate`, or run its tests, `test`, on its next pass. */
  async checkPolicyVersion(number: number | string, what: "validate" | "test"): Promise<PolicyVersion> {
    return policyVersion(await this.#send("POST", `/policy-versions/${number}:${what}`));
  }

  /** Asks the worker to evaluate a version against inputs, beside what is published. */
  async simulate(number: number | string, resourceServerId: string, inputs: unknown[]): Promise<PolicySimulation> {
    return policySimulation(
      await this.#send("POST", `/policy-versions/${number}/simulations`, {
        resource_server_id: resourceServerId,
        inputs,
      }),
    );
  }

  async getSimulation(id: string): Promise<PolicySimulation> {
    return policySimulation(await this.#send("GET", `/policy-simulations/${encodeURIComponent(id)}`));
  }

  async policyStatus(): Promise<PolicyStatus> {
    const body = await this.#send("GET", "/policy-status");
    const latest = body["latest"] === undefined ? null : fields(body["latest"]);
    return {
      latest:
        latest === null
          ? null
          : {
              revision: typeof latest["revision"] === "number" ? latest["revision"] : 0,
              version: typeof latest["version"] === "number" ? latest["version"] : null,
              publishedAt: required(latest["published_at"]),
            },
      instances: list(body["instances"]).map((instance) => ({
        instance: required(instance["instance"]),
        activeRevision: text(instance["active_revision"]),
        current: instance["current"] === true,
        error: text(instance["error"]),
      })),
      pendingActivation: body["pending_activation"] === true,
    };
  }

  async listDecisions(filter: DecisionFilter, cursor: string | null = null): Promise<Page<DecisionRecord>> {
    const parts = [
      filter.from === null ? "" : `&from=${encodeURIComponent(filter.from)}`,
      filter.to === null ? "" : `&to=${encodeURIComponent(filter.to)}`,
      filter.effect === null ? "" : `&effect=${encodeURIComponent(filter.effect)}`,
      filter.namespace === null ? "" : `&namespace=${encodeURIComponent(filter.namespace)}`,
      filter.subject === null
        ? ""
        : `&subject_kind=${filter.subject.kind}&subject_id=${encodeURIComponent(filter.subject.id)}`,
    ].join("");
    return page(await this.#send("GET", `/decisions${query(cursor)}${parts}`), decisionRecord);
  }

  async getDecisionLog(): Promise<DecisionLogSettings> {
    return decisionLog(await this.#send("GET", "/decision-log"));
  }

  async changeDecisionLog(settings: DecisionLogSettings): Promise<DecisionLogSettings> {
    return decisionLog(
      await this.#send("PUT", "/decision-log", {
        mode: settings.mode,
        ...(settings.mode === "sampled" && settings.allowSamplePercent !== null
          ? { allow_sample_percent: settings.allowSamplePercent }
          : {}),
        masks: settings.masks,
        retention_days: settings.retentionDays,
      }),
    );
  }

  /** Every application: a tenant has at most 100, which one page holds. */
  async listApplications(): Promise<Application[]> {
    return list((await this.#send("GET", "/applications?limit=100"))["items"]).map(application);
  }

  async getApplication(id: string): Promise<Application> {
    return application(await this.#send("GET", `/applications/${encodeURIComponent(id)}`));
  }

  async addApplication(settings: ApplicationSettings): Promise<Application> {
    return application(
      await this.#send("POST", "/applications", { name: settings.name.trim(), first_party: settings.firstParty }),
    );
  }

  async changeApplication(id: string, settings: ApplicationSettings): Promise<Application> {
    return application(
      await this.#send("PATCH", `/applications/${encodeURIComponent(id)}`, {
        name: settings.name.trim(),
        first_party: settings.firstParty,
      }),
    );
  }

  async disableApplication(id: string): Promise<Application> {
    return application(await this.#send("POST", `/applications/${encodeURIComponent(id)}:disable`));
  }

  async enableApplication(id: string): Promise<Application> {
    return application(await this.#send("POST", `/applications/${encodeURIComponent(id)}:enable`));
  }

  async listClients(applicationId: string): Promise<ApplicationClient[]> {
    const body = await this.#send("GET", `/applications/${encodeURIComponent(applicationId)}/clients`);
    return list(body["items"]).map(applicationClient);
  }

  /** Creates a client. Its first secret, when it has one, is in this answer only. */
  async addClient(applicationId: string, type: string, settings: ClientSettings): Promise<CreatedClient> {
    const body = await this.#send("POST", `/applications/${encodeURIComponent(applicationId)}/clients`, {
      ...clientBody(settings),
      ...(settings.secretLifetimeDays === null ? {} : { secret_lifetime_days: settings.secretLifetimeDays }),
      type,
    });
    return { client: applicationClient(body), secret: text(body["client_secret"]) };
  }

  async getClient(id: string): Promise<ApplicationClient> {
    return applicationClient(await this.#send("GET", `/clients/${encodeURIComponent(id)}`));
  }

  async changeClient(id: string, settings: ClientSettings): Promise<ApplicationClient> {
    return applicationClient(await this.#send("PATCH", `/clients/${encodeURIComponent(id)}`, clientBody(settings)));
  }

  /** Changes some of a client's settings, as a section of its page does; the rest stays. */
  async changeClientSection(id: string, change: ClientChange): Promise<ApplicationClient> {
    return applicationClient(
      await this.#send("PATCH", `/clients/${encodeURIComponent(id)}`, clientChangeBody(change)),
    );
  }

  async listClaimMappers(clientId: string): Promise<ClaimMapper[]> {
    return list((await this.#send("GET", `/clients/${encodeURIComponent(clientId)}/claim-mappers`))["items"]).map(
      claimMapper,
    );
  }

  async getClaimMapper(clientId: string, id: string): Promise<ClaimMapper> {
    return claimMapper(await this.#send("GET", claimMapperPath(clientId, id)));
  }

  async addClaimMapper(clientId: string, settings: ClaimMapperSettings): Promise<ClaimMapper> {
    return claimMapper(
      await this.#send("POST", `/clients/${encodeURIComponent(clientId)}/claim-mappers`, claimMapperBody(settings)),
    );
  }

  async changeClaimMapper(clientId: string, id: string, settings: ClaimMapperSettings): Promise<ClaimMapper> {
    return claimMapper(await this.#send("PUT", claimMapperPath(clientId, id), claimMapperBody(settings)));
  }

  async removeClaimMapper(clientId: string, id: string): Promise<void> {
    await this.#send("DELETE", claimMapperPath(clientId, id));
  }

  async getPushedRequests(): Promise<PushedRequestsSettings> {
    return pushedRequests(await this.#send("GET", "/pushed-authorization-requests"));
  }

  async changePushedRequests(settings: PushedRequestsSettings): Promise<PushedRequestsSettings> {
    return pushedRequests(
      await this.#send("PUT", "/pushed-authorization-requests", {
        lifetime_seconds: settings.lifetimeSeconds,
        required: settings.required,
      }),
    );
  }

  async getDpop(): Promise<DpopSettings> {
    return { noncesRequired: (await this.#send("GET", "/dpop"))["nonces_required"] === true };
  }

  async changeDpop(settings: DpopSettings): Promise<DpopSettings> {
    const body = await this.#send("PUT", "/dpop", { nonces_required: settings.noncesRequired });
    return { noncesRequired: body["nonces_required"] === true };
  }

  async getSessionManagement(): Promise<SessionManagementSettings> {
    return { enabled: (await this.#send("GET", "/session-management"))["enabled"] === true };
  }

  async changeSessionManagement(settings: SessionManagementSettings): Promise<SessionManagementSettings> {
    const body = await this.#send("PUT", "/session-management", { enabled: settings.enabled });
    return { enabled: body["enabled"] === true };
  }

  async getBackchannelAuthentication(): Promise<BackchannelSettings> {
    return backchannelSettings(await this.#send("GET", "/backchannel-authentication"));
  }

  async changeBackchannelAuthentication(settings: BackchannelSettings): Promise<BackchannelSettings> {
    return backchannelSettings(
      await this.#send("PUT", "/backchannel-authentication", {
        enabled: settings.enabled,
        lifetime_seconds: settings.lifetimeSeconds,
        interval_seconds: settings.intervalSeconds,
        approval_assurance: settings.approvalAssurance,
        email: settings.email,
        device_service_assurance: settings.deviceServiceAssurance,
      }),
    );
  }

  async getClientRegistration(): Promise<ClientRegistration> {
    return clientRegistration(await this.#send("GET", "/client-registration"));
  }

  /**
   * Replaces the settings whole. Registration turned off is sent with its
   * application, ways, number and policy, so that they are kept for when it
   * is turned on again.
   */
  async changeClientRegistration(settings: ClientRegistrationSettings): Promise<ClientRegistration> {
    return clientRegistration(
      await this.#send("PUT", "/client-registration", {
        enabled: settings.enabled,
        application_id: settings.applicationId,
        ways: settings.ways,
        max_clients: settings.maxClients,
        policy: {
          grant_types: settings.policy.grantTypes,
          response_types: settings.policy.responseTypes,
          scopes: settings.policy.scopes,
          token_endpoint_auth_methods: settings.policy.methods,
          subject_types: settings.policy.subjectTypes,
          hosts: settings.policy.hosts,
          confidential_clients_without_pkce: settings.policy.confidentialWithoutPkce,
        },
      }),
    );
  }

  async listInitialAccessTokens(): Promise<InitialAccessToken[]> {
    return list((await this.#send("GET", "/client-registration/initial-access-tokens"))["items"]).map(
      initialAccessToken,
    );
  }

  async getInitialAccessToken(id: string): Promise<InitialAccessToken> {
    return initialAccessToken(
      await this.#send("GET", `/client-registration/initial-access-tokens/${encodeURIComponent(id)}`),
    );
  }

  /** Makes an initial access token, in this answer only. */
  async makeInitialAccessToken(name: string, lifetimeHours: number, maxRegistrations: number): Promise<MadeInitialAccessToken> {
    const body = await this.#send("POST", "/client-registration/initial-access-tokens", {
      name: name.trim(),
      lifetime_hours: lifetimeHours,
      max_registrations: maxRegistrations,
    });
    return { token: initialAccessToken(body), secret: required(body["initial_access_token"]) };
  }

  async revokeInitialAccessToken(id: string): Promise<void> {
    await this.#send("DELETE", `/client-registration/initial-access-tokens/${encodeURIComponent(id)}`);
  }

  async listStatementIssuers(): Promise<StatementIssuer[]> {
    return list((await this.#send("GET", "/client-registration/software-statement-issuers"))["items"]).map(
      statementIssuer,
    );
  }

  async getStatementIssuer(id: string): Promise<StatementIssuer> {
    return statementIssuer(
      await this.#send("GET", `/client-registration/software-statement-issuers/${encodeURIComponent(id)}`),
    );
  }

  /** Trusts an issuer of software statements, with its keys or the address of its key set. */
  async addStatementIssuer(added: NewStatementIssuer): Promise<StatementIssuer> {
    return statementIssuer(
      await this.#send("POST", "/client-registration/software-statement-issuers", {
        issuer: added.issuer.trim(),
        name: added.name.trim(),
        ...(added.jwksUri === null ? { keys: added.keys } : { jwks_uri: added.jwksUri.trim() }),
      }),
    );
  }

  async removeStatementIssuer(id: string): Promise<void> {
    await this.#send("DELETE", `/client-registration/software-statement-issuers/${encodeURIComponent(id)}`);
  }

  async disableClient(id: string): Promise<ApplicationClient> {
    return applicationClient(await this.#send("POST", `/clients/${encodeURIComponent(id)}:disable`));
  }

  async enableClient(id: string): Promise<ApplicationClient> {
    return applicationClient(await this.#send("POST", `/clients/${encodeURIComponent(id)}:enable`));
  }

  /**
   * Gives a client a new secret, in this answer only, that lasts
   * `lifetimeDays`; its newest previous secret keeps working
   * `keepPreviousDays` more.
   */
  async rotateSecret(id: string, lifetimeDays = 365, keepPreviousDays = 7): Promise<NewSecret> {
    const body = await this.#send("POST", `/clients/${encodeURIComponent(id)}/secrets`, {
      lifetime_days: lifetimeDays,
      keep_previous_days: keepPreviousDays,
    });
    return { id: required(body["id"]), secret: required(body["client_secret"]), expiresAt: required(body["expires_at"]) };
  }

  async revokeSecret(id: string, secretId: string): Promise<void> {
    await this.#send("DELETE", `/clients/${encodeURIComponent(id)}/secrets/${encodeURIComponent(secretId)}`);
  }

  /** Adds a public key, given as the JSON Web Key it is. */
  async addKey(id: string, jwk: unknown): Promise<ApplicationClient> {
    return applicationClient(await this.#send("POST", `/clients/${encodeURIComponent(id)}/keys`, { jwk }));
  }

  async removeKey(id: string, kid: string): Promise<void> {
    await this.#send("DELETE", `/clients/${encodeURIComponent(id)}/keys/${encodeURIComponent(kid)}`);
  }

  async listResourceServers(): Promise<ResourceServer[]> {
    return list((await this.#send("GET", "/resource-servers"))["items"]).map(resourceServer);
  }

  async addResourceServer(applicationId: string, audience: string, name: string, scopes: Scope[]): Promise<ResourceServer> {
    return resourceServer(
      await this.#send("POST", "/resource-servers", {
        application_id: applicationId,
        audience: audience.trim(),
        name: name.trim(),
        scopes,
      }),
    );
  }

  async getResourceServer(id: string): Promise<ResourceServer> {
    return resourceServer(await this.#send("GET", `/resource-servers/${encodeURIComponent(id)}`));
  }

  async changeResourceServer(id: string, name: string, scopes: Scope[]): Promise<ResourceServer> {
    return resourceServer(
      await this.#send("PATCH", `/resource-servers/${encodeURIComponent(id)}`, { name: name.trim(), scopes }),
    );
  }

  async listDetailsTypes(resourceServerId: string): Promise<DetailsType[]> {
    return list((await this.#send("GET", detailsTypesPath(resourceServerId)))["items"]).map(detailsType);
  }

  /** Every type of the tenant, gathered from the lists of its resource servers, ordered by type. */
  async allDetailsTypes(): Promise<DetailsTypeChoice[]> {
    const servers = await this.listResourceServers();
    const lists = await Promise.all(
      servers.map(async (server) =>
        (await this.listDetailsTypes(server.id)).map((each) => ({
          type: each.type,
          name: each.display.en?.name ?? each.type,
          resourceServer: server.name,
        })),
      ),
    );
    return lists.flat().sort((one, other) => (one.type < other.type ? -1 : one.type > other.type ? 1 : 0));
  }

  async getDetailsType(resourceServerId: string, id: string): Promise<DetailsType> {
    return detailsType(await this.#send("GET", detailsTypePath(resourceServerId, id)));
  }

  async registerDetailsType(resourceServerId: string, type: string, settings: DetailsTypeSettings): Promise<DetailsType> {
    return detailsType(
      await this.#send("POST", detailsTypesPath(resourceServerId), { type: type.trim(), ...detailsTypeBody(settings) }),
    );
  }

  async changeDetailsType(resourceServerId: string, id: string, settings: DetailsTypeSettings): Promise<DetailsType> {
    return detailsType(await this.#send("PUT", detailsTypePath(resourceServerId, id), detailsTypeBody(settings)));
  }

  async removeDetailsType(resourceServerId: string, id: string): Promise<void> {
    await this.#send("DELETE", detailsTypePath(resourceServerId, id));
  }

  /** Checks a sample detail against a type, changing nothing. */
  async checkDetail(resourceServerId: string, id: string, detail: unknown): Promise<DetailCheck> {
    return detailCheck(await this.#send("POST", `${detailsTypePath(resourceServerId, id)}:check`, { detail }));
  }

  async listGroups(cursor: string | null = null): Promise<Page<Group>> {
    return page(await this.#send("GET", `/groups${query(cursor)}`), named);
  }

  async getGroup(id: string): Promise<Group> {
    return named(await this.#send("GET", `/groups/${encodeURIComponent(id)}`));
  }

  async createGroup(settings: NamedSettings): Promise<Group> {
    return named(await this.#send("POST", "/groups", namedBody(settings)));
  }

  /** Replaces the name and the description; an empty description removes it. */
  async changeGroup(id: string, settings: NamedSettings): Promise<Group> {
    return named(await this.#send("PATCH", `/groups/${encodeURIComponent(id)}`, namedBody(settings)));
  }

  async deleteGroup(id: string): Promise<void> {
    await this.#send("DELETE", `/groups/${encodeURIComponent(id)}`);
  }

  /** The direct members of a group, users first. */
  async listGroupMembers(id: string, cursor: string | null = null): Promise<Page<GroupMember>> {
    return page(await this.#send("GET", `/groups/${encodeURIComponent(id)}/members${query(cursor)}`), groupMember);
  }

  async addGroupMember(id: string, member: GroupMember): Promise<void> {
    await this.#send("POST", `/groups/${encodeURIComponent(id)}/members`, { kind: member.kind, id: member.id.trim() });
  }

  async removeGroupMember(id: string, member: GroupMember): Promise<void> {
    await this.#send("POST", `/groups/${encodeURIComponent(id)}/members:remove`, { kind: member.kind, id: member.id });
  }

  /** The groups a user is in, directly or through other groups. */
  async groupsOfUser(userId: string): Promise<GroupOfUser[]> {
    return list((await this.#send("GET", `/users/${encodeURIComponent(userId)}/groups`))["items"]).map((found) => ({
      id: required(found["id"]),
      direct: found["direct"] === true,
    }));
  }

  async listOrganizations(cursor: string | null = null): Promise<Page<Organization>> {
    return page(await this.#send("GET", `/organizations${query(cursor)}`), named);
  }

  async getOrganization(id: string): Promise<OrganizationRead> {
    const body = await this.#send("GET", `/organizations/${encodeURIComponent(id)}`);
    return { ...named(body), logo: logoOrNull(body["logo"]) };
  }

  /** Sets the organization's logo from the bytes of a PNG file; answers the logo Hodor wrote. */
  async setOrganizationLogo(id: string, png: Uint8Array<ArrayBuffer>): Promise<Logo> {
    return logo(await this.#send("PUT", `/organizations/${encodeURIComponent(id)}/logo`, png));
  }

  async removeOrganizationLogo(id: string): Promise<void> {
    await this.#send("DELETE", `/organizations/${encodeURIComponent(id)}/logo`);
  }

  async createOrganization(settings: NamedSettings): Promise<Organization> {
    return named(await this.#send("POST", "/organizations", namedBody(settings)));
  }

  /** Replaces the name and the description; an empty description removes it. */
  async changeOrganization(id: string, settings: NamedSettings): Promise<Organization> {
    return named(await this.#send("PATCH", `/organizations/${encodeURIComponent(id)}`, namedBody(settings)));
  }

  async deleteOrganization(id: string): Promise<void> {
    await this.#send("DELETE", `/organizations/${encodeURIComponent(id)}`);
  }

  async listUnits(organizationId: string): Promise<Unit[]> {
    return list((await this.#send("GET", `/organizations/${encodeURIComponent(organizationId)}/units`))["items"]).map(
      unit,
    );
  }

  async createUnit(organizationId: string, settings: UnitSettings): Promise<Unit> {
    return unit(
      await this.#send("POST", `/organizations/${encodeURIComponent(organizationId)}/units`, unitBody(settings)),
    );
  }

  /** Renames a unit, changes its kind, or moves it with what is below it. */
  async changeUnit(organizationId: string, unitId: string, settings: UnitSettings): Promise<Unit> {
    return unit(
      await this.#send(
        "PUT",
        `/organizations/${encodeURIComponent(organizationId)}/units/${encodeURIComponent(unitId)}`,
        unitBody(settings),
      ),
    );
  }

  async deleteUnit(organizationId: string, unitId: string): Promise<void> {
    await this.#send(
      "DELETE",
      `/organizations/${encodeURIComponent(organizationId)}/units/${encodeURIComponent(unitId)}`,
    );
  }

  async listOrganizationMembers(organizationId: string, cursor: string | null = null): Promise<Page<OrganizationMember>> {
    return page(
      await this.#send("GET", `/organizations/${encodeURIComponent(organizationId)}/members${query(cursor)}`),
      organizationMember,
    );
  }

  /** Makes a user a member with these units, or replaces the units of a member. */
  async putOrganizationMember(organizationId: string, userId: string, unitIds: string[]): Promise<OrganizationMember> {
    return organizationMember(
      await this.#send(
        "PUT",
        `/organizations/${encodeURIComponent(organizationId)}/members/${encodeURIComponent(userId.trim())}`,
        { unit_ids: unitIds },
      ),
    );
  }

  async removeOrganizationMember(organizationId: string, userId: string): Promise<void> {
    await this.#send(
      "DELETE",
      `/organizations/${encodeURIComponent(organizationId)}/members/${encodeURIComponent(userId)}`,
    );
  }

  async listInvitations(organizationId: string): Promise<Invitation[]> {
    return list(
      (await this.#send("GET", `/organizations/${encodeURIComponent(organizationId)}/invitations`))["items"],
    ).map(invitation);
  }

  /** Sends an invitation. The answer holds nothing: the link is in the message only. */
  async invite(organizationId: string, email: string, unitIds: string[], locale: string): Promise<void> {
    await this.#send("POST", `/organizations/${encodeURIComponent(organizationId)}/invitations`, {
      email: email.trim(),
      unit_ids: unitIds,
      locale,
    });
  }

  async withdrawInvitation(organizationId: string, invitationId: string): Promise<void> {
    await this.#send(
      "DELETE",
      `/organizations/${encodeURIComponent(organizationId)}/invitations/${encodeURIComponent(invitationId)}`,
    );
  }

  /** The organizations a user is a member of, with their units. */
  async organizationsOfUser(userId: string): Promise<OrganizationOfUser[]> {
    return list((await this.#send("GET", `/users/${encodeURIComponent(userId)}/organizations`))["items"]).map(
      (found) => ({
        organizationId: required(found["organization_id"]),
        unitIds: strings(found["unit_ids"]),
        addedAt: required(found["added_at"]),
      }),
    );
  }

  async listWorkloads(kind: WorkloadKind, cursor: string | null = null): Promise<Page<Workload>> {
    return page(await this.#send("GET", `${collectionOf(kind)}${query(cursor)}`), workload);
  }

  async getWorkload(kind: WorkloadKind, id: string): Promise<Workload> {
    return workload(await this.#send("GET", `${collectionOf(kind)}/${encodeURIComponent(id)}`));
  }

  async createWorkload(kind: WorkloadKind, settings: WorkloadSettings): Promise<Workload> {
    return workload(await this.#send("POST", collectionOf(kind), workloadBody(settings)));
  }

  /** Renames it and replaces the whole list of its owners. */
  async changeWorkload(kind: WorkloadKind, id: string, settings: WorkloadSettings): Promise<Workload> {
    return workload(await this.#send("PATCH", `${collectionOf(kind)}/${encodeURIComponent(id)}`, workloadBody(settings)));
  }

  async disableWorkload(kind: WorkloadKind, id: string): Promise<Workload> {
    return workload(await this.#send("POST", `${collectionOf(kind)}/${encodeURIComponent(id)}:disable`));
  }

  async enableWorkload(kind: WorkloadKind, id: string): Promise<Workload> {
    return workload(await this.#send("POST", `${collectionOf(kind)}/${encodeURIComponent(id)}:enable`));
  }

  async deleteWorkload(kind: WorkloadKind, id: string): Promise<void> {
    await this.#send("DELETE", `${collectionOf(kind)}/${encodeURIComponent(id)}`);
  }

  /** A workload's API keys, newest first. */
  async listApiKeys(kind: WorkloadKind, id: string): Promise<ApiKey[]> {
    return list((await this.#send("GET", `${collectionOf(kind)}/${encodeURIComponent(id)}/api-keys`))["items"]).map(
      apiKey,
    );
  }

  async createApiKey(kind: WorkloadKind, id: string, settings: ApiKeySettings): Promise<MadeApiKey> {
    return madeApiKey(
      await this.#send("POST", `${collectionOf(kind)}/${encodeURIComponent(id)}/api-keys`, {
        name: settings.name.trim(),
        scopes: settings.scopes,
        ...(settings.applicationId === null ? {} : { application_id: settings.applicationId }),
        lifetime_days: settings.lifetimeDays,
      }),
    );
  }

  /** Replaces a key with a new one, shown once; the old one keeps working for the server's default overlap. */
  /**
   * Replaces a key with a new one, shown once. The new key lives
   * `lifetimeDays`, 90 unless given, and the one it replaces keeps working
   * `keepPreviousDays`, 0 to 30, as the server chooses unless given.
   */
  async rotateApiKey(
    kind: WorkloadKind,
    id: string,
    keyId: string,
    options: { lifetimeDays?: number; keepPreviousDays?: number } = {},
  ): Promise<MadeApiKey> {
    const body: Fields = {};
    if (options.lifetimeDays !== undefined) body["lifetime_days"] = options.lifetimeDays;
    if (options.keepPreviousDays !== undefined) body["keep_previous_days"] = options.keepPreviousDays;
    return madeApiKey(
      await this.#send(
        "POST",
        `${collectionOf(kind)}/${encodeURIComponent(id)}/api-keys/${encodeURIComponent(keyId)}:rotate`,
        body,
      ),
    );
  }

  async revokeApiKey(kind: WorkloadKind, id: string, keyId: string): Promise<void> {
    await this.#send("DELETE", `${collectionOf(kind)}/${encodeURIComponent(id)}/api-keys/${encodeURIComponent(keyId)}`);
  }

  /** The event types an endpoint can receive. */
  async listEventTypes(): Promise<string[]> {
    return strings((await this.#send("GET", "/webhook-event-types"))["items"]);
  }

  async listEndpoints(cursor: string | null = null): Promise<Page<WebhookEndpoint>> {
    return page(await this.#send("GET", `/webhook-endpoints${query(cursor)}`), endpoint);
  }

  async getEndpoint(id: string): Promise<WebhookEndpoint> {
    return endpoint(await this.#send("GET", `/webhook-endpoints/${encodeURIComponent(id)}`));
  }

  async registerEndpoint(settings: EndpointSettings): Promise<SignedEndpoint> {
    const description = settings.description.trim();
    return signedEndpoint(
      await this.#send("POST", "/webhook-endpoints", {
        url: settings.url.trim(),
        ...(description === "" ? {} : { description }),
        event_types: settings.eventTypes,
      }),
    );
  }

  async replaceSubscriptions(id: string, eventTypes: string[]): Promise<WebhookEndpoint> {
    return endpoint(
      await this.#send("PUT", `/webhook-endpoints/${encodeURIComponent(id)}/subscriptions`, { event_types: eventTypes }),
    );
  }

  /** Gives an endpoint a new secret, shown once; the previous one keeps signing `overlapHours`, 24 unless given. */
  async rotateEndpointSecret(id: string, overlapHours?: number): Promise<SignedEndpoint> {
    return signedEndpoint(
      await this.#send(
        "POST",
        `/webhook-endpoints/${encodeURIComponent(id)}:rotate-secret`,
        overlapHours === undefined ? undefined : { overlap_hours: overlapHours },
      ),
    );
  }

  async removeEndpoint(id: string): Promise<void> {
    await this.#send("DELETE", `/webhook-endpoints/${encodeURIComponent(id)}`);
  }

  /** An endpoint's deliveries, newest first, of one status or of all. */
  async listDeliveries(
    endpointId: string,
    status: DeliveryStatus | null,
    cursor: string | null = null,
  ): Promise<Page<WebhookDelivery>> {
    const filter = `&endpoint_id=${encodeURIComponent(endpointId)}${status === null ? "" : `&status=${status}`}`;
    return page(await this.#send("GET", `/webhook-deliveries${query(cursor)}${filter}`), delivery);
  }

  async redeliver(id: string): Promise<WebhookDelivery> {
    return delivery(await this.#send("POST", `/webhook-deliveries/${encodeURIComponent(id)}:redeliver`));
  }

  async listTrustDomains(cursor: string | null = null): Promise<Page<TrustDomain>> {
    return page(await this.#send("GET", `/trust-domains${query(cursor)}`), trustDomain);
  }

  async getTrustDomain(id: string): Promise<TrustDomain> {
    return trustDomain(await this.#send("GET", `/trust-domains/${encodeURIComponent(id)}`));
  }

  /** Adds a trust domain; a bundle endpoint is fetched by the server before anything is kept. */
  async addTrustDomain(name: string, settings: TrustDomainSettings): Promise<TrustDomain> {
    return trustDomain(await this.#send("POST", "/trust-domains", { name: name.trim(), ...trustDomainBody(settings) }));
  }

  /** Replaces its source and bundle; the name never changes, and a refusal leaves it as it was. */
  async replaceTrustDomain(id: string, settings: TrustDomainSettings): Promise<TrustDomain> {
    return trustDomain(await this.#send("PUT", `/trust-domains/${encodeURIComponent(id)}`, trustDomainBody(settings)));
  }

  async removeTrustDomain(id: string): Promise<void> {
    await this.#send("DELETE", `/trust-domains/${encodeURIComponent(id)}`);
  }

  async listAuditRecords(filter: AuditFilter = NO_AUDIT_FILTER, cursor: string | null = null): Promise<Page<AuditRecord>> {
    const named: [string, string | null][] = [
      ["actor", filter.actor],
      ["action", filter.action],
      ["target", filter.target],
      ["client", filter.client],
      ["address", filter.address],
      ["since", filter.since],
      ["until", filter.until],
    ];
    const parts = named
      .filter((pair): pair is [string, string] => pair[1] !== null && pair[1].trim() !== "")
      .map(([name, value]) => `&filter%5B${name}%5D=${encodeURIComponent(value.trim())}`)
      .join("");
    const order = filter.newestFirst ? "&sort=-sequence" : "";
    return page(await this.#send("GET", `/audit-records${query(cursor)}${parts}${order}`), auditRecord);
  }

  /**
   * One record of the audit log, by its sequence: the page of one record
   * that continues after the one before it. `null` when the log no
   * longer has it.
   */
  async getAuditRecord(sequence: string): Promise<AuditRecord | null> {
    // Counted as a big integer, so that a sequence past 2^53 is not rounded.
    const cursor = BigInt(sequence) > 0n ? `&cursor=${(BigInt(sequence) - 1n).toString()}` : "";
    const found = page(await this.#send("GET", `/audit-records?limit=1${cursor}`), auditRecord).items[0];
    return found !== undefined && found.sequence === sequence ? found : null;
  }

  async getPosture(): Promise<Posture> {
    return posture(await this.#send("GET", "/posture"));
  }

  async listFindings(): Promise<Finding[]> {
    return list((await this.#send("GET", "/posture/findings"))["items"]).map(finding);
  }

  async listSignals(): Promise<Signals> {
    return signals(await this.#send("GET", "/posture/signals"));
  }

  /** The latest 20 administrative changes of the audit log, newest first. */
  async listChanges(): Promise<AuditRecord[]> {
    return list((await this.#send("GET", "/posture/changes"))["items"]).map(auditRecord);
  }

  /** Accepts a finding as a known risk, for a reason and a number of days. */
  async acceptFinding(check: string, objectId: string, reason: string, days: number): Promise<Acceptance> {
    return acceptance(
      await this.#send("POST", "/posture/acceptances", { check, object_id: objectId, reason: reason.trim(), days }),
    );
  }

  async withdrawAcceptance(id: string): Promise<void> {
    await this.#send("DELETE", `/posture/acceptances/${encodeURIComponent(id)}`);
  }

  // ---- Issue-175: a person ----

  /** Changes a person's display name, language or username; what is left out stays, `null` removes it. */
  async changeUser(id: string, change: UserChange): Promise<User> {
    const body: Fields = {};
    if (change.displayName !== undefined) body["display_name"] = blankless(change.displayName);
    if (change.locale !== undefined) body["locale"] = blankless(change.locale);
    if (change.username !== undefined) body["username"] = blankless(change.username);
    return user(await this.#send("PATCH", `/users/${encodeURIComponent(id)}`, body));
  }

  /** Sends a link to a new address; nothing changes until the person follows it. */
  async changeEmail(id: string, email: string): Promise<EmailChange> {
    const body = await this.#send("POST", `/users/${encodeURIComponent(id)}:change-email`, { email: email.trim() });
    return { email: required(body["email"]), expiresAt: required(body["expires_at"]) };
  }

  /** Gives a temporary password, sent once. The page keeps no copy of it, and no answer holds it. */
  async givePassword(id: string, password: string): Promise<void> {
    await this.#send("PUT", `/users/${encodeURIComponent(id)}/password`, { password });
  }

  async reactivateUser(id: string): Promise<User> {
    return user(await this.#send("POST", `/users/${encodeURIComponent(id)}:reactivate`));
  }

  /** Removes a person for good: their identifiers, name and claims are erased. */
  async removeUser(id: string): Promise<void> {
    await this.#send("DELETE", `/users/${encodeURIComponent(id)}`);
  }

  /** Replaces a person's standard claims; a claim left out or empty is removed. */
  async changeClaims(id: string, settings: ClaimsSettings): Promise<User> {
    const body: Fields = {};
    const address: Fields = {};
    for (const name of CLAIMS) {
      const value = settings.claims[name]?.trim() ?? "";
      if (value === "") {
        continue;
      }
      if (name.startsWith("address.")) {
        address[name.slice("address.".length)] = value;
      } else {
        body[name] = value;
      }
    }
    if (Object.keys(address).length > 0) body["address"] = address;
    body["phone_number_verified"] = settings.phoneNumberVerified;
    return user(await this.#send("PUT", `/users/${encodeURIComponent(id)}/claims`, body));
  }

  /** Replaces a person's custom attributes; one left out or an empty text is removed. */
  async changeAttributes(id: string, attributes: Record<string, AttributeValue>): Promise<User> {
    const body: Fields = {};
    for (const [name, value] of Object.entries(attributes)) {
      if (typeof value === "string" && value.trim() === "") {
        continue;
      }
      body[name] = typeof value === "string" ? value.trim() : value;
    }
    return user(await this.#send("PUT", `/users/${encodeURIComponent(id)}/attributes`, body));
  }

  async listConsents(id: string): Promise<Consent[]> {
    return list((await this.#send("GET", `/users/${encodeURIComponent(id)}/consents`))["items"]).map((given) => ({
      clientId: required(given["client_id"]),
      application: text(given["application"]) ?? required(given["client_id"]),
      scopes: strings(given["scopes"]),
      givenAt: required(given["given_at"]),
      expiresAt: text(given["expires_at"]),
    }));
  }

  /** Withdraws a consent: every active grant of the person for that client is revoked. */
  async withdrawConsent(id: string, clientId: string): Promise<void> {
    await this.#send("DELETE", `/users/${encodeURIComponent(id)}/consents/${encodeURIComponent(clientId)}`);
  }

  /** Users whose display name, address or username starts with what was typed, ten at most. */
  async searchUsers(typed: string): Promise<Found[]> {
    const body = await this.#send("GET", `/users?search=${encodeURIComponent(typed.trim())}&limit=10`);
    return list(body["items"]).map((found) => {
      const person = user(found);
      const address = person.identifiers.find((identifier) => identifier.kind === "email" && identifier.primary)?.value ?? null;
      const name = person.displayName ?? address ?? person.identifiers[0]?.value ?? person.id;
      return { id: person.id, name, detail: address === name ? null : address };
    });
  }

  /** Groups whose name starts with what was typed, ten at most. */
  async searchGroups(typed: string): Promise<Found[]> {
    const body = await this.#send("GET", `/groups?search=${encodeURIComponent(typed.trim())}&limit=10`);
    return list(body["items"]).map((found) => ({ id: required(found["id"]), name: required(found["name"]), detail: null }));
  }

  // ---- Issue-175: custom attributes ----

  async listAttributeDefinitions(cursor: string | null = null): Promise<Page<AttributeDefinition>> {
    return page(await this.#send("GET", `/custom-attributes${query(cursor)}`), attributeDefinition);
  }

  /** Every attribute of the schema, at most 50, read a page at a time. */
  async allAttributeDefinitions(): Promise<AttributeDefinition[]> {
    const found: AttributeDefinition[] = [];
    let cursor: string | null = null;
    do {
      const next: Page<AttributeDefinition> = await this.listAttributeDefinitions(cursor);
      found.push(...next.items);
      cursor = next.nextCursor;
    } while (cursor !== null);
    return found;
  }

  async getAttributeDefinition(name: string): Promise<AttributeDefinition> {
    return attributeDefinition(await this.#send("GET", `/custom-attributes/${encodeURIComponent(name)}`));
  }

  /** Adds an attribute to the schema, or replaces it with the tag of its read. */
  async defineAttribute(name: string, settings: AttributeSettings): Promise<AttributeDefinition> {
    const body: Fields = {
      type: settings.type,
      display_name: settings.displayName.trim() === "" ? name.trim() : settings.displayName.trim(),
      required: settings.required,
      editable_by: settings.editableBy,
    };
    if (settings.maxLength !== null) body["max_length"] = settings.maxLength;
    if (settings.allowedValues !== null && settings.allowedValues.length > 0) body["allowed_values"] = settings.allowedValues;
    if (settings.minimum !== null) body["minimum"] = settings.minimum;
    if (settings.maximum !== null) body["maximum"] = settings.maximum;
    if (settings.scimAttribute !== null && settings.scimAttribute.trim() !== "") body["scim_attribute"] = settings.scimAttribute.trim();
    return attributeDefinition(await this.#send("PUT", `/custom-attributes/${encodeURIComponent(name.trim())}`, body));
  }

  /** Removes an attribute, and every person's value of it. */
  async removeAttribute(name: string): Promise<void> {
    await this.#send("DELETE", `/custom-attributes/${encodeURIComponent(name)}`);
  }

  // ---- Issue-175: break-glass accounts ----

  async listBreakGlassAccounts(): Promise<BreakGlassMark[]> {
    return list((await this.#send("GET", "/break-glass-accounts"))["items"]).map(breakGlassMark);
  }

  /** The mark of a person, read with its tag; `null` when they are not marked. */
  async getBreakGlass(userId: string): Promise<BreakGlassMark | null> {
    try {
      return breakGlassMark(await this.#send("GET", `/users/${encodeURIComponent(userId)}/break-glass`));
    } catch (failure) {
      if (failure instanceof Failure && failure.code === "identity.break_glass_account_not_found") {
        return null;
      }
      throw failure;
    }
  }

  /** Marks a person, or marks them again: the count of uses goes back to zero. */
  async markBreakGlass(userId: string, reason: string): Promise<BreakGlassMark> {
    return breakGlassMark(
      await this.#send("PUT", `/users/${encodeURIComponent(userId)}/break-glass`, { reason: reason.trim() }),
    );
  }

  async unmarkBreakGlass(userId: string): Promise<void> {
    await this.#send("DELETE", `/users/${encodeURIComponent(userId)}/break-glass`);
  }

  // ---- Issue-175: support grants ----

  async listSupportGrants(): Promise<SupportGrant[]> {
    return list((await this.#send("GET", "/support-grants"))["items"]).map(supportGrant);
  }

  async getSupportGrant(id: string): Promise<SupportGrant> {
    return supportGrant(await this.#send("GET", `/support-grants/${encodeURIComponent(id)}`));
  }

  async approveSupportGrant(id: string): Promise<SupportGrant> {
    return supportGrant(await this.#send("POST", `/support-grants/${encodeURIComponent(id)}:approve`));
  }

  async denySupportGrant(id: string): Promise<SupportGrant> {
    return supportGrant(await this.#send("POST", `/support-grants/${encodeURIComponent(id)}:deny`));
  }

  async endSupportGrant(id: string): Promise<SupportGrant> {
    return supportGrant(await this.#send("POST", `/support-grants/${encodeURIComponent(id)}:end`));
  }

  // ---- Issue-175: keys ----

  /** A key set's versions, newest first; nothing of a key. */
  async listKeyVersions(keySet: KeySet): Promise<KeyVersion[]> {
    return list((await this.#send("GET", `/keys/${keySet}`))["items"]).map(keyVersion);
  }

  /** Activates a new version of a signing or encryption key set at once. */
  async rotateKeySet(keySet: "sig" | "enc", algorithm: string): Promise<KeyVersion> {
    return keyVersion(await this.#send("POST", `/keys/${keySet}:rotate`, { algorithm }));
  }

  async revokeKeyVersion(keySet: KeySet, versionId: string, reason: string): Promise<KeyVersion> {
    return keyVersion(
      await this.#send("POST", `/keys/${keySet}/versions/${encodeURIComponent(versionId)}:revoke`, {
        reason: reason.trim(),
      }),
    );
  }

  // ---- Issue-175: the certificate authority ----

  /** The tenant's authority; `null` when it has none. */
  async getCertificateAuthority(): Promise<CertificateAuthority | null> {
    try {
      return certificateAuthority(await this.#send("GET", "/certificate-authority"));
    } catch (failure) {
      if (failure instanceof Failure && failure.code === "keys.authority_not_found") {
        return null;
      }
      throw failure;
    }
  }

  async createCertificateAuthority(asked: NewAuthority): Promise<CertificateAuthority> {
    const body: Fields = {
      kind: asked.kind,
      trust_domains: asked.trustDomains,
      uri_constraints: asked.uriConstraints,
    };
    if (asked.commonName !== null && asked.commonName.trim() !== "") body["common_name"] = asked.commonName.trim();
    if (asked.kind === "root" && asked.lifetimeDays !== null) body["lifetime_days"] = asked.lifetimeDays;
    if (asked.intermediateLifetimeDays !== null) body["intermediate_lifetime_days"] = asked.intermediateLifetimeDays;
    if (asked.additionalDnsNames.length > 0) body["additional_dns_names"] = asked.additionalDnsNames;
    return certificateAuthority(await this.#send("POST", "/certificate-authority", body));
  }

  /** Installs the certificate the tenant's root signed for an intermediate authority. */
  async installAuthorityCertificate(certificate: string, chain: string[]): Promise<CertificateAuthority> {
    return certificateAuthority(
      await this.#send("POST", "/certificate-authority:install", { certificate: certificate.trim(), chain }),
    );
  }

  async removeCertificateAuthority(): Promise<void> {
    await this.#send("DELETE", "/certificate-authority");
  }

  async listIntermediates(cursor: string | null = null): Promise<Page<Intermediate>> {
    return page(await this.#send("GET", `/certificate-authority/intermediates${query(cursor)}`), intermediate);
  }

  async getIntermediate(id: string): Promise<Intermediate> {
    return intermediate(await this.#send("GET", `/certificate-authority/intermediates/${encodeURIComponent(id)}`));
  }

  async signIntermediate(request: string, lifetimeDays: number | null): Promise<Intermediate> {
    const body: Fields = { certificate_signing_request: request.trim() };
    if (lifetimeDays !== null) body["lifetime_days"] = lifetimeDays;
    return intermediate(await this.#send("POST", "/certificate-authority/intermediates", body));
  }

  /** Withdraws an intermediate, with every other one of the same key. */
  async withdrawIntermediate(id: string, reason: string): Promise<Intermediate> {
    return intermediate(
      await this.#send("POST", `/certificate-authority/intermediates/${encodeURIComponent(id)}:withdraw`, {
        reason: reason.trim(),
      }),
    );
  }

  // ---- Issue-175: authorities for client certificates ----

  async listClientCertificateAuthorities(): Promise<ClientCertificateAuthority[]> {
    return list((await this.#send("GET", "/client-certificate-authorities"))["items"]).map(clientCertificateAuthority);
  }

  async getClientCertificateAuthority(id: string): Promise<ClientCertificateAuthority> {
    return clientCertificateAuthority(
      await this.#send("GET", `/client-certificate-authorities/${encodeURIComponent(id)}`),
    );
  }

  async addClientCertificateAuthority(name: string, certificate: string): Promise<ClientCertificateAuthority> {
    return clientCertificateAuthority(
      await this.#send("POST", "/client-certificate-authorities", { name: name.trim(), certificate: certificate.trim() }),
    );
  }

  async removeClientCertificateAuthority(id: string): Promise<void> {
    await this.#send("DELETE", `/client-certificate-authorities/${encodeURIComponent(id)}`);
  }

  // ---- Issue-175: the tenant's settings ----

  async getPasswordPolicy(): Promise<PasswordPolicy> {
    return passwordPolicy(await this.#send("GET", "/password-policy"));
  }

  async changePasswordPolicy(policy: PasswordPolicy): Promise<PasswordPolicy> {
    return passwordPolicy(
      await this.#send("PUT", "/password-policy", {
        min_length: policy.minLength,
        max_length: policy.maxLength,
        history_depth: policy.historyDepth,
      }),
    );
  }

  async getSessionLimit(): Promise<SessionLimit> {
    return sessionLimit(await this.#send("GET", "/session-limit"));
  }

  async changeSessionLimit(policy: SessionLimit): Promise<SessionLimit> {
    return sessionLimit(await this.#send("PUT", "/session-limit", {
      maximum: policy.maximum,
      when_reached: policy.refuseNew ? "refuse_new" : "end_oldest",
    }));
  }

  async getSessionPolicy(): Promise<SessionPolicy> {
    return sessionPolicy(await this.#send("GET", "/session-policy"));
  }

  async changeSessionPolicy(policy: SessionPolicy): Promise<SessionPolicy> {
    return sessionPolicy(
      await this.#send("PUT", "/session-policy", {
        idle_timeout_seconds: policy.idleSeconds,
        absolute_timeout_seconds: policy.absoluteSeconds,
      }),
    );
  }

  /** Whether every sign-in must prove a second factor. */
  async getSecondFactorRequired(): Promise<boolean> {
    return (await this.#send("GET", "/second-factor-policy"))["second_factor"] === "required";
  }

  async changeSecondFactorRequired(required: boolean): Promise<boolean> {
    const body = await this.#send("PUT", "/second-factor-policy", {
      second_factor: required ? "required" : "not_required",
    });
    return body["second_factor"] === "required";
  }

  /** Whether anyone may register. */
  async getRegistrationOpen(): Promise<boolean> {
    return (await this.#send("GET", "/registration-policy"))["registration"] === "open";
  }

  async changeRegistrationOpen(open: boolean): Promise<boolean> {
    const body = await this.#send("PUT", "/registration-policy", { registration: open ? "open" : "closed" });
    return body["registration"] === "open";
  }

  async getEmailSignIn(): Promise<EmailSignIn> {
    const body = await this.#send("GET", "/email-sign-in");
    return { code: body["code"] === true, link: body["link"] === true };
  }

  async changeEmailSignIn(policy: EmailSignIn): Promise<EmailSignIn> {
    const body = await this.#send("PUT", "/email-sign-in", { code: policy.code, link: policy.link });
    return { code: body["code"] === true, link: body["link"] === true };
  }

  async getTextMessages(): Promise<TextMessages> {
    return textMessages(await this.#send("GET", "/text-messages"));
  }

  async changeTextMessages(policy: TextMessages): Promise<TextMessages> {
    return textMessages(
      await this.#send("PUT", "/text-messages", {
        phone_numbers: policy.phoneNumbers,
        sign_in: policy.signIn,
        second_factor: policy.secondFactor,
        countries: policy.countries,
      }),
    );
  }

  async getAdministratorSessions(): Promise<AdministratorSessions> {
    return administratorSessions(await this.#send("GET", "/administrator-sessions"));
  }

  async changeAdministratorSessions(policy: AdministratorSessions): Promise<AdministratorSessions> {
    return administratorSessions(
      await this.#send("PUT", "/administrator-sessions", {
        idle_minutes: policy.idleMinutes,
        phishing_resistant_required: policy.phishingResistantRequired,
      }),
    );
  }

  /** Whether a SCIM client's removal deactivates a person, `deactivate`, or deletes them, `delete`. */
  async getScimDeprovisioning(): Promise<"deactivate" | "delete"> {
    return (await this.#send("GET", "/scim-deprovisioning"))["deprovisioning"] === "delete" ? "delete" : "deactivate";
  }

  async changeScimDeprovisioning(deprovisioning: "deactivate" | "delete"): Promise<"deactivate" | "delete"> {
    const body = await this.#send("PUT", "/scim-deprovisioning", { deprovisioning });
    return body["deprovisioning"] === "delete" ? "delete" : "deactivate";
  }

  async getBreachedPasswords(): Promise<BreachedPasswords> {
    return breachedPasswords(await this.#send("GET", "/breached-passwords"));
  }

  async changeBreachedPasswords(policy: BreachedPasswords): Promise<BreachedPasswords> {
    return breachedPasswords(
      await this.#send("PUT", "/breached-passwords", {
        reject: policy.reject,
        when_unreachable: policy.whenUnreachable,
      }),
    );
  }

  async getAssuranceLevels(): Promise<AssuranceLevel[]> {
    return assuranceLevels(await this.#send("GET", "/assurance-levels"));
  }

  async changeAssuranceLevels(levels: AssuranceLevel[]): Promise<AssuranceLevel[]> {
    return assuranceLevels(
      await this.#send("PUT", "/assurance-levels", {
        levels: levels.map((level) => ({ acr: level.acr.trim(), requirement: level.requirement })),
      }),
    );
  }

  async getRequestLimits(): Promise<RequestLimits> {
    return requestLimits(await this.#send("GET", "/request-limits"));
  }

  /** Replaces the tenant's own bounds. */
  async changeRequestLimits(limits: RequestLimit[]): Promise<RequestLimits> {
    return requestLimits(
      await this.#send("PUT", "/request-limits", {
        limits: limits.map((limit) => ({ endpoint: limit.endpoint, bound: limit.bound, per_minute: limit.perMinute })),
      }),
    );
  }

  async getBranding(): Promise<Branding> {
    return branding(await this.#send("GET", "/branding"));
  }

  /** Replaces the brand whole: every member is sent, `theme` as `null` for Hodor's colors. The logo is kept. */
  async changeBranding(brand: Branding): Promise<Branding> {
    const colors = (one: ThemeColors) => ({
      accent: one.accent,
      text_on_accent: one.textOnAccent,
      accent_text: one.accentText,
    });
    return branding(
      await this.#send("PUT", "/branding", {
        name: brand.name,
        default_language: brand.defaultLanguage,
        sign_in_message: brand.signInMessage,
        theme: brand.theme === null ? null : { light: colors(brand.theme.light), dark: colors(brand.theme.dark) },
      }),
    );
  }

  /** Sets the tenant's logo from the bytes of a PNG file; answers the logo Hodor wrote. */
  async setLogo(png: Uint8Array<ArrayBuffer>): Promise<Logo> {
    return logo(await this.#send("PUT", "/branding/logo", png));
  }

  async removeLogo(): Promise<void> {
    await this.#send("DELETE", "/branding/logo");
  }

  async getRetention(): Promise<Retention> {
    return retention(await this.#send("GET", "/retention"));
  }

  async changeRetention(policy: Retention): Promise<Retention> {
    return retention(
      await this.#send("PUT", "/retention", {
        audit_records_days: policy.auditRecordsDays,
        sessions_days: policy.sessionsDays,
        sign_in_history_days: policy.signInHistoryDays,
        account_deletion_grace_days: policy.accountDeletionGraceDays,
      }),
    );
  }

  // ---- Issue-175: security alerts and audit streams ----

  async getAlerts(): Promise<Alerts> {
    return alerts(await this.#send("GET", "/alerts"));
  }

  /** Replaces the contacts and the alerts turned off, both whole, with the tag of the read. */
  async changeAlerts(securityContacts: string[], turnedOff: string[]): Promise<Alerts> {
    return alerts(await this.#send("PUT", "/alerts", { security_contacts: securityContacts, turned_off: turnedOff }));
  }

  /** Every stream of the tenant, oldest first: at most five, with no pages. */
  async listAuditStreams(): Promise<AuditStream[]> {
    return list((await this.#send("GET", "/audit-streams"))["items"]).map(auditStream);
  }

  async getAuditStream(id: string): Promise<AuditStream> {
    return auditStream(await this.#send("GET", auditStreamPath(id)));
  }

  /** Makes a stream placed at the chain head; one of JSON lines comes with its secret, shown once. */
  async makeAuditStream(settings: AuditStreamSettings): Promise<SignedAuditStream> {
    const description = settings.description.trim();
    const authority = settings.certificateAuthority.trim();
    return signedAuditStream(
      await this.#send("POST", "/audit-streams", {
        format: settings.format,
        address: settings.address.trim(),
        ...(description === "" ? {} : { description }),
        ...(settings.format === "syslog" && authority !== "" ? { certificate_authority: authority } : {}),
      }),
    );
  }

  /** Makes the stream due at once, whatever its status, and answers it. */
  async retryAuditStream(id: string): Promise<AuditStream> {
    return auditStream(await this.#send("POST", `${auditStreamPath(id)}:retry`));
  }

  /** Gives a stream of JSON lines a new secret, shown once; the previous one keeps signing `overlapHours`. */
  async rotateAuditStreamSecret(id: string, overlapHours: number): Promise<SignedAuditStream> {
    return signedAuditStream(
      await this.#send("POST", `${auditStreamPath(id)}:rotate-secret`, { overlap_hours: overlapHours }),
    );
  }

  async removeAuditStream(id: string): Promise<void> {
    await this.#send("DELETE", auditStreamPath(id));
  }

  // ---- Issue-175: the audit log's chain and export ----

  async getAuditChain(): Promise<AuditChain> {
    const body = await this.#send("GET", "/audit-chain");
    const head = fields(body["head"]);
    const anchor = body["anchor"];
    return {
      head: { sequence: sequenceText(head["sequence"]), hash: required(head["hash"]) },
      anchor:
        typeof anchor === "object" && anchor !== null
          ? {
              sequence: sequenceText(fields(anchor)["sequence"]),
              hash: required(fields(anchor)["hash"]),
              removed: whole(fields(anchor)["removed"]),
              cutAt: required(fields(anchor)["cut_at"]),
            }
          : null,
    };
  }

  /**
   * A run of the chain, `from` and `to` its first and last sequence, the
   * whole chain when left out: the text of the export as the server wrote
   * it, the file name it gave, and where the next part starts.
   */
  async exportAuditLog(from: string | null, to: string | null): Promise<AuditExport> {
    const asked = [from === null ? null : `from=${from}`, to === null ? null : `to=${to}`].filter((part) => part !== null);
    const answer = await this.#exchange("GET", `/audit-records/export${asked.length === 0 ? "" : `?${asked.join("&")}`}`);
    const lines = answer.raw.split("\n").filter((line) => line.trim() !== "");
    let end: Fields = {};
    try {
      end = fields(parseAnswer(lines[lines.length - 1] ?? ""));
    } catch {
      // An export without its last line: nothing more to say of it.
    }
    const next = end["next"];
    return {
      fileName: answer.fileName ?? "audit.ndjson",
      contents: answer.raw,
      records: whole(end["records"]),
      next: next === null || next === undefined ? null : sequenceText(next),
    };
  }

  /** The tenant's routing rules, at most 50, by priority, then oldest first. */
  async listRoutingRules(): Promise<RoutingRule[]> {
    return list((await this.#send("GET", "/routing-rules"))["items"]).map(routingRule);
  }

  async getRoutingRule(id: string): Promise<RoutingRule> {
    return routingRule(await this.#send("GET", `/routing-rules/${encodeURIComponent(id)}`));
  }

  async addRoutingRule(settings: RoutingRuleSettings): Promise<RoutingRule> {
    return routingRule(await this.#send("POST", "/routing-rules", routingRuleBody(settings)));
  }

  /** Replaces every part of the rule but its identifier. */
  async replaceRoutingRule(id: string, settings: RoutingRuleSettings): Promise<RoutingRule> {
    return routingRule(await this.#send("PUT", `/routing-rules/${encodeURIComponent(id)}`, routingRuleBody(settings)));
  }

  async removeRoutingRule(id: string): Promise<void> {
    await this.#send("DELETE", `/routing-rules/${encodeURIComponent(id)}`);
  }

  /** The tenant's domains, at most 50, by name. */
  async listDomains(): Promise<Domain[]> {
    return list((await this.#send("GET", "/domains"))["items"]).map(domain);
  }

  async getDomain(id: string): Promise<Domain> {
    return domain(await this.#send("GET", `/domains/${encodeURIComponent(id)}`));
  }

  /** Claims a domain: it is unverified until its record is found. */
  async claimDomain(name: string): Promise<Domain> {
    return domain(await this.#send("POST", "/domains", { name: name.trim() }));
  }

  /** Looks the domain's record up now, and answers the domain as the check left it. */
  async verifyDomain(id: string): Promise<Domain> {
    return domain(await this.#send("POST", `/domains/${encodeURIComponent(id)}:verify`));
  }

  /** Releases the domain: routing on it stops at once, and another tenant can hold its name. */
  async releaseDomain(id: string): Promise<void> {
    await this.#send("DELETE", `/domains/${encodeURIComponent(id)}`);
  }

  /** The tenant's host, if it has one, and the name a host is pointed at. */
  async getHost(): Promise<HostRead> {
    return hostRead(await this.#send("GET", "/host"));
  }

  /** Makes the verified domain `domainId` the tenant's host, replacing the host it had. */
  async makeHost(domainId: string): Promise<HostRead> {
    return hostRead(await this.#send("PUT", "/host", { domain_id: domainId }));
  }

  /** Removes the tenant's host: its issuer stops answering at once. */
  async removeHost(): Promise<void> {
    await this.#send("DELETE", "/host");
  }

  // ---- Issue-191: the tenant's sign-in flow ----

  /** What is in force, what runs in report-only and the latest publication, with the tag publishing requires. */
  async getFlow(): Promise<Flow> {
    return flow(await this.#send("GET", "/flow"));
  }

  /** The built-in flow of this installation, as a document to read or start from. */
  async getBuiltInFlow(): Promise<FlowDocument> {
    return flowDocument(await this.#send("GET", "/flow/built-in"));
  }

  /** What a version may name, and where. */
  async flowAuthenticators(): Promise<FlowAuthenticators> {
    const body = await this.#send("GET", "/flow/authenticators");
    return {
      authenticators: list(body["authenticators"]).map((found) => ({
        kind: required(found["kind"]),
        identifies: found["identifies"] === true,
        proves: text(found["proves"]),
        resistsPhishing: found["resists_phishing"] === true,
        usedAs: strings(found["used_as"]),
        offered: found["offered"] === true,
        whyNot: text(found["why_not"]),
      })),
      facts: strings(body["facts"]),
      members: strings(body["members"]),
    };
  }

  /** Every publication, newest first, a page at a time. */
  async listFlowPublications(cursor: string | null = null): Promise<Page<FlowPublication>> {
    return page(await this.#send("GET", `/flow/publications${query(cursor)}`), flowPublication);
  }

  /** The versions, newest first, a page at a time, without their document. */
  async listFlowVersions(cursor: string | null = null): Promise<Page<FlowVersion>> {
    return page(await this.#send("GET", `/flow/versions${query(cursor)}`), flowVersion);
  }

  async getFlowVersion(number: number | string): Promise<FlowVersion> {
    return flowVersion(await this.#send("GET", `/flow/versions/${number}`));
  }

  /** The report of a version, checked now against the installation and the tenant. */
  async getFlowReport(number: number | string): Promise<FlowReport> {
    const body = await this.#send("GET", `/flow/versions/${number}/report`);
    return {
      number: whole(body["number"]),
      digest: text(body["digest"]) ?? "",
      valid: body["valid"] === true,
      problems: list(body["problems"]).map(flowProblem),
    };
  }

  /** Drafts the tenant's next version from a document, from the built-in flow, or from one of its versions. */
  async draftFlowVersion(from: { document: FlowDocument } | { from: FlowVersionName }): Promise<FlowVersion> {
    return flowVersion(
      await this.#send("POST", "/flow/versions", "document" in from ? { document: flowDocumentBody(from.document) } : from),
    );
  }

  /** Replaces a draft's document, with the tag of the version's read. */
  async changeFlowVersion(number: number | string, document: FlowDocument): Promise<FlowVersion> {
    return flowVersion(await this.#send("PUT", `/flow/versions/${number}`, { document: flowDocumentBody(document) }));
  }

  /** Removes a draft. */
  async removeFlowVersion(number: number | string): Promise<void> {
    await this.#send("DELETE", `/flow/versions/${number}`);
  }

  /** What the version and the flow in force would decide for each case; nothing is kept or sent. */
  async simulateFlowVersion(number: number | string, cases: FlowCase[]): Promise<FlowSimulationResult[]> {
    const body = await this.#send("POST", `/flow/versions/${number}/simulations`, { cases: cases.map(flowCaseBody) });
    return list(body["results"]).map((result) => ({
      case: whole(result["case"]),
      version: flowDecision(fields(result["version"])),
      inForce: flowDecision(fields(result["in_force"])),
      differs: result["differs"] === true,
    }));
  }

  /** Publishes the version whose digest was read, with the tag of the flow. */
  async publishFlowVersion(number: number | string, digest: string): Promise<Flow> {
    return flow(await this.#send("POST", `/flow/versions/${number}:publish`, { digest }));
  }

  /** Puts back the version in force before the current publication, or the one named, with the tag of the flow. */
  async rollBackFlow(version: FlowVersionName | null = null): Promise<Flow> {
    return flow(await this.#send("POST", "/flow:rollback", version === null ? {} : { version }));
  }

  /** Runs a version in report-only for 1 to 30 days, with the tag of the flow. */
  async startFlowReportOnly(version: number, days: number): Promise<Flow> {
    return flow(await this.#send("PUT", "/flow/report-only", { version, days }));
  }

  /** Ends report-only, with the tag of the flow. */
  async endFlowReportOnly(): Promise<void> {
    await this.#send("DELETE", "/flow/report-only");
  }

  /** The records of the run in report-only, or of the latest one kept, newest first, with the counts of the run. */
  async flowReportOnlyResults(filter: FlowReportOnlyFilter, cursor: string | null = null): Promise<FlowReportOnlyResults> {
    const parts = [
      filter.comparison === null ? "" : `&${encodeURIComponent("filter[comparison]")}=${encodeURIComponent(filter.comparison)}`,
      filter.applicationId === null
        ? ""
        : `&${encodeURIComponent("filter[application_id]")}=${encodeURIComponent(filter.applicationId)}`,
    ].join("");
    const body = await this.#send("GET", `/flow/report-only/results${query(cursor)}${parts}`);
    const summary: Record<string, number> = {};
    for (const [comparison, counted] of Object.entries(fields(body["summary"]))) {
      if (typeof counted === "number") {
        summary[comparison] = counted;
      }
    }
    return {
      version: numberOrNull(body["version"]),
      inForce: body["in_force"] === undefined || body["in_force"] === null ? null : flowVersionName(body["in_force"]),
      summary,
      items: list(body["items"]).map((item) => ({
        recordedAt: required(item["recorded_at"]),
        transactionId: text(item["transaction_id"]) ?? "",
        userId: text(item["user_id"]),
        applicationId: text(item["application_id"]),
        stepUp: item["step_up"] === true,
        ended: text(item["ended"]) ?? "",
        asked: strings(item["asked"]),
        wouldAsk: strings(item["would_ask"]),
        wouldComplete: item["would_complete"] === true,
        comparison: text(item["comparison"]) ?? "",
      })),
      nextCursor: text(body["next_cursor"]),
    };
  }
  /** Every message template, with its variables and the languages written. */
  async listMessageTemplates(): Promise<MessageTemplate[]> {
    return list((await this.#send("GET", "/message-templates"))["items"]).map(messageTemplate);
  }

  /** The tenant's version of a template in a language, or Hodor's own when the tenant has none. */
  async getMessageTemplate(template: string, language: string): Promise<MessageTemplateVersion> {
    return messageTemplateVersion(await this.#send("GET", messageTemplatePath(template, language)));
  }

  /** Saves the tenant's version, replacing the one before. */
  async saveMessageTemplate(template: string, language: string, written: { subject: string; body: string }): Promise<MessageTemplateVersion> {
    return messageTemplateVersion(
      await this.#send("PUT", messageTemplatePath(template, language), { subject: written.subject, body: written.body }),
    );
  }

  /** Removes the tenant's version: the template is sent in that language as Hodor writes it. */
  async removeMessageTemplate(template: string, language: string): Promise<void> {
    await this.#send("DELETE", messageTemplatePath(template, language));
  }

  /** Writes a version that is not saved with sample values; nothing is saved. */
  async previewMessageTemplate(template: string, language: string, written: { subject: string; body: string }): Promise<MessagePreview> {
    const body = await this.#send("POST", `${messageTemplatePath(template, language)}:preview`, {
      subject: written.subject,
      body: written.body,
    });
    const address = text(body["html_address"]);
    return {
      subject: required(body["subject"]),
      text: required(body["text"]),
      html: required(body["html"]),
      // Only a path of this tenant's console interface is framed: never another origin.
      htmlAddress: address !== null && address.startsWith(`${this.#base}/console/api/message-previews/`) ? address : null,
    };
  }

  /** The tenant's sender; `null` when it names none. */
  async getMessageSender(): Promise<MessageSender | null> {
    try {
      return messageSender(await this.#send("GET", "/message-sender"));
    } catch (failure) {
      if (failure instanceof Failure && failure.code === "notification.sender_not_found") {
        return null;
      }
      throw failure;
    }
  }

  /** Sets the tenant's sender, on a domain the tenant holds verified. */
  async setMessageSender(displayName: string, address: string): Promise<MessageSender> {
    return messageSender(
      await this.#send("PUT", "/message-sender", { display_name: displayName.trim(), address: address.trim() }),
    );
  }

  /** Removes the tenant's sender: messages come from the installation's address. */
  async removeMessageSender(): Promise<void> {
    await this.#send("DELETE", "/message-sender");
  }
}

/** The tenant's host as the server answers it. */
function hostRead(body: Fields): HostRead {
  const host = body["host"];
  const made = typeof host === "object" && host !== null ? fields(host) : null;
  return {
    host:
      made === null
        ? null
        : {
            id: required(made["id"]),
            name: required(made["name"]),
            domainId: required(made["domain_id"]),
            issuer: required(made["issuer"]),
            discovery: required(made["discovery"]),
            madeAt: required(made["made_at"]),
          },
    target: text(body["target"]),
  };
}

function rolePath(resourceServerId: string, name: string): string {
  return `/resource-servers/${encodeURIComponent(resourceServerId)}/roles/${encodeURIComponent(name)}`;
}

function permissionPath(resourceServerId: string, name: string): string {
  return `/resource-servers/${encodeURIComponent(resourceServerId)}/permissions/${encodeURIComponent(name)}`;
}

function claimMapperPath(clientId: string, id: string): string {
  return `/clients/${encodeURIComponent(clientId)}/claim-mappers/${encodeURIComponent(id)}`;
}

function principalKind(value: unknown): PrincipalKind {
  return value === "client" || value === "group" ? value : "user";
}

function whole(value: unknown): number {
  return typeof value === "number" ? value : 0;
}

function roleDefinition(role: Fields): RoleDefinition {
  return {
    namespace: required(role["namespace"]),
    name: required(role["name"]),
    description: text(role["description"]) ?? "",
    permissions: list(role["permissions"]).map((held) => ({
      name: required(held["name"]),
      condition: text(held["condition"]),
    })),
    includes: list(role["includes"]).map((included) => ({
      namespace: required(included["namespace"]),
      name: required(included["name"]),
    })),
  };
}

function roleAssignment(held: Fields): RoleAssignment {
  const principal = fields(held["principal"]);
  const role = fields(held["role"]);
  return {
    principal: { kind: principalKind(principal["kind"]), id: required(principal["id"]) },
    role: { namespace: required(role["namespace"]), name: required(role["name"]) },
    applicationId: text(held["application_id"]),
    organizationId: text(held["organization_id"]),
    validFrom: text(held["valid_from"]),
    validUntil: text(held["valid_until"]),
  };
}

function declaredPermission(body: Fields): DeclaredPermission {
  return {
    namespace: required(body["namespace"]),
    name: required(body["name"]),
    description: text(body["description"]) ?? "",
  };
}

function accessEntry(body: Fields): AccessEntry {
  const principal = fields(body["principal"]);
  return {
    id: required(body["id"]),
    namespace: required(body["namespace"]),
    permission: required(body["permission"]),
    resourceKind: required(body["resource_kind"]),
    resourceId: required(body["resource_id"]),
    principal: { kind: principalKind(principal["kind"]), id: required(principal["id"]) },
    grantedAt: required(body["granted_at"]),
  };
}

function binding(body: Fields): Binding {
  return {
    namespace: required(body["namespace"]),
    engine: required(body["engine"]),
    timeLimitMilliseconds: whole(body["time_limit_milliseconds"]),
    sensitive: body["sensitive"] === true,
    failOpenActions: strings(body["fail_open_actions"]),
    trustAsserted: body["trust_asserted"] === true,
  };
}

function policyReport(value: unknown): PolicyReport | null {
  if (value === null || value === undefined) {
    return null;
  }
  const report = fields(value);
  return {
    diagnostics: list(report["diagnostics"]).map((found) => ({
      file: text(found["file"]),
      row: typeof found["row"] === "number" ? found["row"] : null,
      code: text(found["code"]) ?? "",
      message: text(found["message"]) ?? "",
    })),
    tests: list(report["tests"]).map((ran) => ({
      package: text(ran["package"]) ?? "",
      name: text(ran["name"]) ?? "",
      passed: ran["passed"] === true,
      error: text(ran["error"]),
    })),
  };
}

function policyVersion(body: Fields): PolicyVersion {
  return {
    number: whole(body["number"]),
    writtenBy: text(body["written_by"]) ?? "tenant",
    digest: text(body["digest"]) ?? "",
    state: required(body["state"]),
    report: policyReport(body["report"]),
    draftedAt: required(body["drafted_at"]),
    changedAt: required(body["changed_at"]),
    files: list(body["files"]).map((file) => ({ path: required(file["path"]), contents: text(file["contents"]) ?? "" })),
  };
}

function policySimulation(body: Fields): PolicySimulation {
  return {
    id: required(body["simulation_id"]),
    version: whole(body["version"]),
    namespace: text(body["namespace"]) ?? "",
    state: required(body["state"]),
    comparedWith: typeof body["compared_with"] === "number" ? body["compared_with"] : null,
    results: list(body["results"]).map((result) => ({
      index: whole(result["index"]),
      candidate: result["candidate"] ?? null,
      published: result["published"] ?? null,
      differs: result["differs"] === true,
    })),
    report: policyReport(body["report"]),
    askedAt: required(body["asked_at"]),
    doneAt: text(body["done_at"]),
  };
}

function decisionLog(body: Fields): DecisionLogSettings {
  return {
    mode: required(body["mode"]),
    allowSamplePercent: typeof body["allow_sample_percent"] === "number" ? body["allow_sample_percent"] : null,
    masks: strings(body["masks"]),
    retentionDays: whole(body["retention_days"]),
  };
}

function decisionRecord(record: Fields): DecisionRecord {
  const subject = fields(record["subject"]);
  const resource = fields(record["resource"]);
  const effect = record["effect"];
  const resourceId = text(resource["id"]);
  return {
    id: required(record["decision_id"]),
    namespace: required(record["namespace"]),
    subject: `${required(subject["kind"])}:${required(subject["id"])}`,
    action: required(record["action"]),
    resource: resourceId === null ? (text(resource["type"]) ?? "") : `${text(resource["type"]) ?? ""}:${resourceId}`,
    effect: effect === "allow" || effect === "indeterminate" ? effect : "deny",
    reason: required(record["reason"]),
    engine: text(record["engine"]),
    policyVersion: text(record["policy_version"]),
    decidedAt: required(record["decided_at"]),
    durationMicroseconds: whole(record["duration_microseconds"]),
    input: fields(record["input"]),
    masked: strings(record["masked"]),
  };
}

function claimMapper(body: Fields): ClaimMapper {
  const source = fields(body["source"]);
  return {
    id: required(body["id"]),
    clientId: required(body["client_id"]),
    claim: required(body["claim"]),
    targets: strings(body["targets"]),
    scope: text(body["scope"]),
    source: {
      kind: required(source["kind"]),
      attribute: text(source["attribute"]),
      groupId: text(source["group_id"]),
      value: source["value"] ?? null,
    },
    createdAt: required(body["created_at"]),
    updatedAt: required(body["updated_at"]),
  };
}

function claimMapperBody(settings: ClaimMapperSettings): Fields {
  const { kind } = settings.source;
  const source: Fields = { kind };
  if (kind === "attribute" || kind === "organization" || kind === "custom_attribute") {
    source["attribute"] = (settings.source.attribute ?? "").trim();
  } else if (kind === "group_member") {
    source["group_id"] = (settings.source.groupId ?? "").trim();
  } else if (kind === "constant") {
    source["value"] = settings.source.value;
  }
  return {
    claim: settings.claim.trim(),
    targets: settings.targets,
    scope: settings.scope === null || settings.scope.trim() === "" ? null : settings.scope.trim(),
    source,
  };
}

function pushedRequests(body: Fields): PushedRequestsSettings {
  return { lifetimeSeconds: whole(body["lifetime_seconds"]), required: body["required"] === true };
}

function backchannelSettings(body: Fields): BackchannelSettings {
  return {
    enabled: body["enabled"] === true,
    lifetimeSeconds: whole(body["lifetime_seconds"]),
    intervalSeconds: whole(body["interval_seconds"]),
    approvalAssurance: text(body["approval_assurance"]) ?? "single_factor",
    email: body["email"] === true,
    deviceServiceAssurance: text(body["device_service_assurance"]),
  };
}

function clientRegistration(body: Fields): ClientRegistration {
  const policy = fields(body["policy"]);
  return {
    enabled: body["enabled"] === true,
    applicationId: text(body["application_id"]),
    ways: strings(body["ways"]),
    maxClients: whole(body["max_clients"]),
    policy: {
      grantTypes: strings(policy["grant_types"]),
      responseTypes: strings(policy["response_types"]),
      scopes: strings(policy["scopes"]),
      methods: strings(policy["token_endpoint_auth_methods"]),
      subjectTypes: strings(policy["subject_types"]),
      hosts: Array.isArray(policy["hosts"]) ? strings(policy["hosts"]) : null,
      confidentialWithoutPkce: policy["confidential_clients_without_pkce"] === true,
    },
    updatedAt: text(body["updated_at"]),
  };
}

function initialAccessToken(body: Fields): InitialAccessToken {
  return {
    id: required(body["id"]),
    name: required(body["name"]),
    hint: text(body["hint"]) ?? "",
    status: required(body["status"]),
    maxRegistrations: whole(body["max_registrations"]),
    registrations: whole(body["registrations"]),
    createdAt: required(body["created_at"]),
    expiresAt: required(body["expires_at"]),
    lastUsedAt: text(body["last_used_at"]),
    revokedAt: text(body["revoked_at"]),
  };
}

function statementIssuer(body: Fields): StatementIssuer {
  return {
    id: required(body["id"]),
    issuer: required(body["issuer"]),
    name: required(body["name"]),
    keys: list(body["keys"]),
    jwksUri: text(body["jwks_uri"]),
    createdAt: required(body["created_at"]),
  };
}

const PAGE_SIZE = 50;

function query(cursor: string | null): string {
  return `?limit=${PAGE_SIZE}${cursor === null ? "" : `&cursor=${encodeURIComponent(cursor)}`}`;
}

// ---- Issue-175: what the answers of security, directory and the tenant hold ----

/** A text with its surrounding spaces taken away, or `null` for a text left empty. */
function blankless(value: string | null): string | null {
  if (value === null) {
    return null;
  }
  const trimmed = value.trim();
  return trimmed === "" ? null : trimmed;
}

/** The file name a `Content-Disposition` gives; `null` when it gives none. */
function fileNameOf(disposition: string | null): string | null {
  const found = disposition === null ? null : /filename="([^"]+)"/.exec(disposition);
  return found?.[1] ?? null;
}

/** A sequence of the audit chain, as a text: past 2^53 the answer keeps it as its digits. */
function sequenceText(value: unknown): string {
  if (typeof value === "number" && Number.isSafeInteger(value)) {
    return String(value);
  }
  if (typeof value === "string" && /^[0-9]+$/.test(value)) {
    return value;
  }
  throw new Failure(null, 502);
}

function numberOrNull(value: unknown): number | null {
  return typeof value === "number" ? value : null;
}

function actorOf(value: unknown): Actor | null {
  if (typeof value !== "object" || value === null) {
    return null;
  }
  const found = fields(value);
  return { kind: required(found["kind"]), id: text(found["id"]) };
}

function attributeType(value: unknown): AttributeType {
  return (ATTRIBUTE_TYPES as readonly unknown[]).includes(value) ? (value as AttributeType) : "text";
}

function attributeDefinition(body: Fields): AttributeDefinition {
  const allowed = body["allowed_values"];
  return {
    name: required(body["name"]),
    displayName: text(body["display_name"]) ?? required(body["name"]),
    type: attributeType(body["type"]),
    maxLength: numberOrNull(body["max_length"]),
    allowedValues: Array.isArray(allowed) ? strings(allowed) : null,
    minimum: numberOrNull(body["minimum"]),
    maximum: numberOrNull(body["maximum"]),
    required: body["required"] === true,
    editableBy: body["editable_by"] === "person" ? "person" : "administrators",
    scimAttribute: text(body["scim_attribute"]),
    createdAt: required(body["created_at"]),
    updatedAt: required(body["updated_at"]),
  };
}

function breakGlassMark(body: Fields): BreakGlassMark {
  return {
    userId: required(body["user_id"]),
    name: text(body["name"]),
    reason: required(body["reason"]),
    markedAt: required(body["marked_at"]),
    markedBy: actorOf(body["marked_by"]) ?? { kind: "system", id: null },
    uses: whole(body["uses"]),
    firstUsedAt: text(body["first_used_at"]),
    lastUsedAt: text(body["last_used_at"]),
  };
}

function supportGrantState(value: unknown): SupportGrantState {
  return value === "active" || value === "denied" || value === "ended" || value === "expired" ? value : "requested";
}

function supportGrant(body: Fields): SupportGrant {
  const asker = fields(body["requested_by"]);
  return {
    id: required(body["id"]),
    state: supportGrantState(body["state"]),
    requestedBy: { id: required(asker["id"]), name: text(asker["name"]) },
    reason: required(body["reason"]),
    scope: strings(body["scope"]),
    minutes: whole(body["minutes"]),
    requestedAt: required(body["requested_at"]),
    answeredBy: actorOf(body["answered_by"]),
    answeredAt: text(body["answered_at"]),
    expiresAt: text(body["expires_at"]),
    endedBy: actorOf(body["ended_by"]),
    endedAt: text(body["ended_at"]),
  };
}

function keyVersion(body: Fields): KeyVersion {
  return {
    id: required(body["id"]),
    keyUse: required(body["key_use"]),
    algorithm: required(body["algorithm"]),
    state: required(body["state"]),
    provider: text(body["provider"]) ?? "",
    createdAt: required(body["created_at"]),
    activatedAt: text(body["activated_at"]),
    retiringAt: text(body["retiring_at"]),
    retireAfter: text(body["retire_after"]),
    retiredAt: text(body["retired_at"]),
    revokedAt: text(body["revoked_at"]),
    revocationReason: text(body["revocation_reason"]),
  };
}

function certificateAuthority(body: Fields): CertificateAuthority {
  const key = fields(body["key"]);
  const constraints = fields(body["name_constraints"]);
  return {
    id: required(body["id"]),
    kind: body["kind"] === "intermediate" ? "intermediate" : "root",
    state: required(body["state"]),
    trustDomains: strings(body["trust_domains"]),
    commonName: text(body["common_name"]) ?? "",
    lifetimeDays: numberOrNull(body["lifetime_days"]),
    intermediateLifetimeDays: whole(body["intermediate_lifetime_days"]),
    forDevelopment: body["for_development"] === true,
    uriConstraints: body["uri_constraints"] !== false,
    additionalDnsNames: strings(body["additional_dns_names"]),
    key: { id: text(key["id"]) ?? "", provider: text(key["provider"]) ?? "", algorithm: text(key["algorithm"]) ?? "" },
    permittedUris: strings(constraints["permitted_uris"]),
    permittedDnsNames: strings(constraints["permitted_dns_names"]),
    excludedIpRanges: strings(constraints["excluded_ip_ranges"]),
    certificate: text(body["certificate"]),
    certificateSigningRequest: text(body["certificate_signing_request"]),
    serialNumber: text(body["serial_number"]),
    notBefore: text(body["not_before"]),
    notAfter: text(body["not_after"]),
    certificateSha256: text(body["certificate_sha256"]),
    chain: strings(body["chain"]),
    bundleEndpoint: text(body["bundle_endpoint"]),
    createdAt: required(body["created_at"]),
    activatedAt: text(body["activated_at"]),
  };
}

function intermediate(body: Fields): Intermediate {
  const constraints = fields(body["name_constraints"]);
  return {
    id: required(body["id"]),
    state: required(body["state"]),
    serialNumber: text(body["serial_number"]) ?? "",
    subject: text(body["subject"]) ?? "",
    uris: strings(body["uris"]),
    dnsNames: strings(body["dns_names"]),
    permittedDnsNames: strings(constraints["permitted_dns_names"]),
    excludedDnsNames: strings(constraints["excluded_dns_names"]),
    excludedIpRanges: strings(constraints["excluded_ip_ranges"]),
    notBefore: required(body["not_before"]),
    notAfter: required(body["not_after"]),
    certificate: required(body["certificate"]),
    chain: strings(body["chain"]),
    certificateSha256: text(body["certificate_sha256"]) ?? "",
    publicKeySha256: text(body["public_key_sha256"]) ?? "",
    signedAt: required(body["signed_at"]),
    withdrawnAt: text(body["withdrawn_at"]),
    withdrawalReason: text(body["withdrawal_reason"]),
  };
}

function clientCertificateAuthority(body: Fields): ClientCertificateAuthority {
  return {
    id: required(body["id"]),
    name: required(body["name"]),
    subject: text(body["subject"]) ?? "",
    issuer: text(body["issuer"]) ?? "",
    notBefore: required(body["not_before"]),
    notAfter: required(body["not_after"]),
    fingerprint: text(body["fingerprint"]) ?? "",
    certificate: text(body["certificate"]) ?? "",
    addedAt: required(body["added_at"]),
  };
}

function passwordPolicy(body: Fields): PasswordPolicy {
  return {
    minLength: number(body["min_length"]),
    maxLength: number(body["max_length"]),
    historyDepth: number(body["history_depth"]),
  };
}

function sessionLimit(body: Fields): SessionLimit {
  return {
    maximum: body["maximum"] === null ? null : number(body["maximum"]),
    refuseNew: body["when_reached"] === "refuse_new",
  };
}

function sessionPolicy(body: Fields): SessionPolicy {
  return {
    idleSeconds: number(body["idle_timeout_seconds"]),
    absoluteSeconds: number(body["absolute_timeout_seconds"]),
  };
}

function administratorSessions(body: Fields): AdministratorSessions {
  return {
    idleMinutes: number(body["idle_minutes"]),
    phishingResistantRequired: body["phishing_resistant_required"] === true,
  };
}

function breachedPasswords(body: Fields): BreachedPasswords {
  return { reject: body["reject"] === true, whenUnreachable: body["when_unreachable"] === "refuse" ? "refuse" : "allow" };
}

function assuranceLevels(body: Fields): AssuranceLevel[] {
  return list(body["levels"]).map((level) => ({
    acr: required(level["acr"]),
    requirement: (REQUIREMENTS as readonly unknown[]).includes(level["requirement"])
      ? (level["requirement"] as Requirement)
      : "single_factor",
  }));
}

function requestLimit(body: Fields): RequestLimit {
  return { endpoint: required(body["endpoint"]), bound: required(body["bound"]), perMinute: whole(body["per_minute"]) };
}

function requestLimits(body: Fields): RequestLimits {
  return {
    limits: list(body["limits"]).map(requestLimit),
    inForce: list(body["in_force"]).map((limit) => ({ ...requestLimit(limit), ceiling: whole(limit["ceiling"]) })),
  };
}

function retention(body: Fields): Retention {
  return {
    auditRecordsDays: numberOrNull(body["audit_records_days"]),
    sessionsDays: numberOrNull(body["sessions_days"]),
    signInHistoryDays: numberOrNull(body["sign_in_history_days"]),
    accountDeletionGraceDays: number(body["account_deletion_grace_days"]),
  };
}

function logo(body: Fields): Logo {
  return {
    sha256: required(body["sha256"]),
    width: whole(body["width"]),
    height: whole(body["height"]),
    address: required(body["address"]),
    changedAt: required(body["changed_at"]),
  };
}

function logoOrNull(value: unknown): Logo | null {
  return typeof value === "object" && value !== null ? logo(fields(value)) : null;
}

function themeColors(body: Fields): ThemeColors {
  return {
    accent: required(body["accent"]),
    textOnAccent: required(body["text_on_accent"]),
    accentText: required(body["accent_text"]),
  };
}

function branding(body: Fields): Branding {
  const theme = body["theme"];
  const signInMessage: Record<string, string> = {};
  for (const [language, message] of Object.entries(fields(body["sign_in_message"]))) {
    if (typeof message === "string") {
      signInMessage[language] = message;
    }
  }
  return {
    name: required(body["name"]),
    defaultLanguage: required(body["default_language"]),
    signInMessage,
    theme:
      typeof theme === "object" && theme !== null
        ? { light: themeColors(fields(fields(theme)["light"])), dark: themeColors(fields(fields(theme)["dark"])) }
        : null,
    logo: logoOrNull(body["logo"]),
  };
}

function alerts(body: Fields): Alerts {
  return {
    securityContacts: strings(body["security_contacts"]),
    alerts: list(body["alerts"]).map((alert) => ({
      alert: required(alert["alert"]),
      severity: alert["severity"] === "high" ? "high" : "medium",
      eventType: required(alert["event_type"]),
      on: alert["on"] === true,
    })),
    updatedAt: text(body["updated_at"]),
  };
}

function auditStream(body: Fields): AuditStream {
  return {
    id: required(body["id"]),
    format: body["format"] === "json_lines" ? "json_lines" : "syslog",
    address: required(body["address"]),
    description: text(body["description"]),
    certificateAuthority: text(body["certificate_authority"]),
    status: body["status"] === "failing" ? "failing" : "delivering",
    place: sequenceText(body["place"]),
    attempts: whole(body["attempts"]),
    nextAttemptAt: text(body["next_attempt_at"]),
    lastError: text(body["last_error"]),
    failingSince: text(body["failing_since"]),
    lastDeliveredAt: text(body["last_delivered_at"]),
    secrets: list(body["secrets"]).map((secret) => ({
      createdAt: required(secret["created_at"]),
      expiresAt: text(secret["expires_at"]),
    })),
    createdAt: required(body["created_at"]),
    updatedAt: required(body["updated_at"]),
  };
}

function signedAuditStream(body: Fields): SignedAuditStream {
  return { auditStream: auditStream(fields(body["audit_stream"])), secret: text(body["secret"]) };
}

function auditStreamPath(id: string): string {
  return `/audit-streams/${encodeURIComponent(id)}`;
}

// ---- Issue-191: what the answers of the sign-in flow hold ----

/** `built-in`, or the number of a version. */
function flowVersionName(value: unknown): FlowVersionName {
  return typeof value === "number" ? value : "built-in";
}

function flowVersionNameOrNull(value: unknown): FlowVersionName | null {
  return value === null || value === undefined ? null : flowVersionName(value);
}

function flowPublication(body: Fields): FlowPublication {
  return {
    sequence: whole(body["sequence"]),
    version: flowVersionName(body["version"]),
    previousVersion: flowVersionNameOrNull(body["previous_version"]),
    rollback: body["rollback"] === true,
    publishedBy: text(body["published_by"]),
    publishedAt: required(body["published_at"]),
  };
}

function flow(body: Fields): Flow {
  const reportOnly = body["report_only"];
  const running = typeof reportOnly === "object" && reportOnly !== null ? fields(reportOnly) : null;
  const latest = body["latest_publication"];
  return {
    inForce: flowVersionName(body["in_force"]),
    reportOnly:
      running === null
        ? null
        : { version: whole(running["version"]), startedAt: required(running["started_at"]), until: required(running["until"]) },
    latestPublication: typeof latest === "object" && latest !== null ? flowPublication(fields(latest)) : null,
  };
}

/** A condition as the document writes it; `null` when it is none the console knows. */
function flowCondition(value: unknown): FlowCondition | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return null;
  }
  const body = fields(value);
  if (typeof body["fact"] === "string") {
    return { kind: "fact", fact: body["fact"] };
  }
  for (const kind of FLOW_LISTS) {
    if (Array.isArray(body[kind])) {
      return { kind, values: strings(body[kind]) };
    }
  }
  for (const kind of ["all", "any"] as const) {
    if (Array.isArray(body[kind])) {
      return {
        kind,
        parts: (body[kind] as unknown[]).map(flowCondition).filter((part): part is FlowCondition => part !== null),
      };
    }
  }
  if ("not" in body) {
    const part = flowCondition(body["not"]);
    return part === null ? null : { kind: "not", part };
  }
  return null;
}

function flowConditionBody(condition: FlowCondition): Fields {
  switch (condition.kind) {
    case "fact":
      return { fact: condition.fact };
    case "all":
    case "any":
      return { [condition.kind]: condition.parts.map(flowConditionBody) };
    case "not":
      return { not: flowConditionBody(condition.part) };
    default:
      return { [condition.kind]: condition.values };
  }
}

function flowRequirement(value: unknown): FlowRequirement {
  return (FLOW_REQUIREMENTS as readonly unknown[]).includes(value) ? (value as FlowRequirement) : "required";
}

function flowDocument(body: Fields): FlowDocument {
  return {
    description: text(body["description"]) ?? "",
    minimumAssurance: (FLOW_ASSURANCES as readonly unknown[]).includes(body["minimum_assurance"])
      ? (body["minimum_assurance"] as FlowAssurance)
      : "single_factor",
    steps: list(body["steps"]).map((step) => {
      const choice = Array.isArray(step["choice"]);
      return {
        authenticator: choice ? null : (text(step["authenticator"]) ?? ""),
        key: choice ? (text(step["key"]) ?? "") : null,
        choice: choice ? strings(step["choice"]) : [],
        requirement: flowRequirement(step["requirement"]),
        condition: flowCondition(step["condition"]),
        substitutes: strings(step["substitutes"]),
      };
    }),
    alternatives: list(body["alternatives"]).map((alternative) => text(alternative["authenticator"]) ?? ""),
  };
}

/**
 * The document as the interface takes it: a step names its authenticator,
 * or its key and its choice; a condition only on a conditional step, and
 * substitutes only when it has some.
 */
export function flowDocumentBody(document: FlowDocument): Fields {
  return {
    description: document.description,
    minimum_assurance: document.minimumAssurance,
    steps: document.steps.map((step) => ({
      ...(step.authenticator === null ? { key: step.key ?? "", choice: step.choice } : { authenticator: step.authenticator }),
      requirement: step.requirement,
      ...(step.requirement === "conditional" && step.condition !== null ? { condition: flowConditionBody(step.condition) } : {}),
      ...(step.substitutes.length === 0 ? {} : { substitutes: step.substitutes }),
    })),
    alternatives: document.alternatives.map((authenticator) => ({ authenticator })),
  };
}

function flowVersion(body: Fields): FlowVersion {
  const document = body["document"];
  return {
    number: whole(body["number"]),
    state: text(body["state"]) ?? "draft",
    inForce: body["in_force"] === true,
    inReportOnly: body["in_report_only"] === true,
    digest: text(body["digest"]) ?? "",
    draftedFrom: flowVersionNameOrNull(body["drafted_from"]),
    draftedBy: text(body["drafted_by"]),
    draftedAt: required(body["drafted_at"]),
    changedAt: text(body["changed_at"]) ?? required(body["drafted_at"]),
    document: typeof document === "object" && document !== null ? flowDocument(fields(document)) : null,
  };
}

function flowProblem(body: Fields): FlowProblem {
  return {
    severity: body["severity"] === "warning" ? "warning" : "error",
    code: required(body["code"]),
    step: text(body["step"]),
    message: text(body["message"]) ?? "",
    people: strings(body["people"]),
  };
}

function flowCaseBody(given: FlowCase): Fields {
  const { context } = given;
  return {
    person: "userId" in given.person ? { user_id: given.person.userId } : { means: given.person.means, groups: given.person.groups },
    context: {
      ...(context.applicationId === null ? {} : { application_id: context.applicationId }),
      ...(context.address === null ? {} : { address: context.address }),
      ...(context.acrValues === null ? {} : { acr_values: context.acrValues }),
      ...(context.stepUp ? { step_up: true } : {}),
    },
  };
}

function flowDecision(body: Fields): FlowDecision {
  return {
    steps: list(body["steps"]).map((step) => ({
      key: required(step["key"]),
      decision: text(step["decision"]) ?? "",
      because: text(step["because"]),
      options: strings(step["options"]),
    })),
    alternatives: strings(body["alternatives"]),
    outcome: text(body["outcome"]) ?? "",
    because: text(body["because"]),
    methods: strings(body["methods"]),
    assurance: text(body["assurance"]),
    acr: text(body["acr"]),
  };
}

function messageTemplatePath(template: string, language: string): string {
  return `/message-templates/${encodeURIComponent(template)}/${encodeURIComponent(language)}`;
}

function messageTemplate(body: Fields): MessageTemplate {
  return {
    template: required(body["template"]),
    variables: strings(body["variables"]),
    required: strings(body["required"]),
    languages: strings(body["languages"]),
    builtInLanguages: strings(body["built_in_languages"]),
  };
}

function messageTemplateVersion(body: Fields): MessageTemplateVersion {
  return {
    template: required(body["template"]),
    language: required(body["language"]),
    source: body["source"] === "tenant" ? "tenant" : "built_in",
    subject: required(body["subject"]),
    body: required(body["body"]),
    changedAt: text(body["changed_at"]),
  };
}

function messageSender(body: Fields): MessageSender {
  return {
    displayName: required(body["display_name"]),
    address: required(body["address"]),
    domain: required(body["domain"]),
    inUse: body["in_use"] === true,
    notInUseBecause: text(body["not_in_use_because"]),
    changedAt: required(body["changed_at"]),
  };
}
