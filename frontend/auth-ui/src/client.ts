// The client for the interaction interface. It is the only place that
// knows paths, headers and the shape of answers; the pages see values.
// See docs/api/interaction-api.md.

import type { KeyRegistration, WebAuthnAnswer } from "./webauthn";

/** Why a request did not do what was asked. */
export class Failure {
  constructor(
    /** The `code` of the problem document; `null` when there was none. */
    readonly code: string | null,
    /** The HTTP status; `0` when the server could not be reached. */
    readonly status: number,
    /** The identifier to quote when reporting the problem. */
    readonly requestId: string | null = null,
    /** How long to wait before trying again, when the server said. */
    readonly retryAfterSeconds: number | null = null,
    /** The problem's `detail`, in English: what was wrong, never a value the person typed. */
    readonly detail: string | null = null,
  ) {}

  get unreachable(): boolean {
    return this.status === 0;
  }
}

export type SignInStatus = "pending" | "rejected" | "failed" | "completed";

/** Where a sign-in stands. */
export interface SignInAnswer {
  status: SignInStatus;
  /**
   * The step to ask for next, when the sign-in goes on: an authenticator's
   * kind, or the name the tenant gave a step that is a choice.
   */
  step: string | null;
  attemptsLeft: number | null;
  /**
   * The kinds the person may answer, in the flow's order, when the step is
   * a choice (Issue-191). Each is answered at its own route, as when the
   * step is that kind. Absent when the step is not a choice.
   */
  options?: string[];
  /**
   * Where to go once the sign-in completed, when an application's request
   * waits for it: an address of Hodor's own authorization endpoint of this
   * tenant, and nothing else.
   */
  continueTo?: string;
  /**
   * The recovery codes made with a second factor the person just set up
   * during the sign-in, shown once before the page goes on.
   */
  recoveryCodes?: string[];
  /**
   * The provider whose identity waits to be linked once the person signs
   * in to the account that has the address it vouched for.
   */
  link?: WaitingLink;
}

/** A provider whose identity waits for the person to prove their account. */
export interface WaitingLink {
  provider: string;
  displayName: string;
}

/** What a person may set up at the enrollment step of a sign-in. */
export type EnrollmentKind = "authenticator_application" | "security_key" | "passkey";

const ENROLLMENT_KINDS: readonly EnrollmentKind[] = ["authenticator_application", "security_key", "passkey"];

/** An identity provider as the sign-in page shows it. */
export interface OfferedProvider {
  alias: string;
  displayName: string;
  /** A directory is signed in through here, with a password; any other provider by leaving for it. */
  isDirectory: boolean;
}

/**
 * What a tenant's routing rules decide for a sign-in: the providers the
 * page offers, and whether Hodor's own ways, a password, a passkey, a code
 * or a link by email, are allowed. See docs/api/interaction-api.md, "The
 * route of a sign-in".
 */
export interface Route {
  /** Whether a rule decided. When it did not, every enabled provider is offered and Hodor's own ways are allowed. */
  routed: boolean;
  /** The providers to offer, in order. */
  providers: OfferedProvider[];
  /** Whether Hodor's own ways are allowed. */
  ownWays: boolean;
  /** Whether a rule names a domain: the page asks for the route of the address typed before it submits it. */
  byAddress: boolean;
}

/** The providers of a list, as the sign-in page shows them; anything else in the list is left out. */
function offeredOf(listed: unknown): OfferedProvider[] {
  if (!Array.isArray(listed)) {
    return [];
  }
  return listed.flatMap((entry: unknown) => {
    const fields = typeof entry === "object" && entry !== null ? (entry as Record<string, unknown>) : {};
    const alias = text(fields["alias"]);
    const displayName = text(fields["display_name"]);
    const isDirectory = text(fields["kind"]) === "ldap";
    return alias !== null && displayName !== null ? [{ alias, displayName, isDirectory }] : [];
  });
}

function routeOf(body: Record<string, unknown>): Route {
  return {
    routed: body["routed"] === true,
    providers: offeredOf(body["providers"]),
    // Only a route that says so keeps the person from Hodor's own ways; the server holds the rule whatever the page shows.
    ownWays: body["own_ways"] !== false,
    byAddress: body["by_address"] === true,
  };
}

/** Who is signed in. */
export interface Session {
  userId: string;
  sessionId: string;
  signedInAt: string;
  expiresAt: string;
}

/** A security key or a passkey of the person. */
export interface Key {
  id: string;
  name: string;
  /** Whether it signs the person in on its own. */
  passkey: boolean;
  createdAt: string;
  lastUsedAt: string | null;
}

/** The person's second factors. */
/** What an invitation's link is for, as the server describes it. */
export interface InvitationDescription {
  organizationName: string;
  email: string;
  hasAccount: boolean;
  expiresAt: string;
}

export interface Factors {
  /** `null` when the installation offers no authenticator application. */
  authenticatorApplication: { inUse: boolean } | null;
  /** `null` when the installation offers no HOTP token. */
  hotp: { inUse: boolean } | null;
  /**
   * The end of the person's verified phone number, as the server writes it,
   * such as `••78`, and whether it counts as a second factor; `null` when
   * they have none or the tenant has not turned phone numbers on.
   */
  phoneNumber: { hint: string; secondFactor: boolean } | null;
  /**
   * Whether the tenant turned phone numbers on, when the server says;
   * `null` when it does not, and the page then learns it from a refusal.
   */
  phoneNumbersOffered: boolean | null;
  keys: Key[];
  recoveryCodesRemaining: number;
  secondFactorRequired: boolean;
  /** Until when changes are allowed without signing in again; `null` when they are not now. */
  recentSignInUntil: string | null;
}

/** A phone number just added: as stored, whether it counts as a second factor, and the recovery codes made with it. */
export interface AddedPhoneNumber {
  phoneNumber: string;
  secondFactor: boolean;
  recoveryCodes: string[] | null;
}

/** An authenticator application being set up: its secret, shown once. */
export interface Enrollment {
  secret: string;
  uri: string;
}

/** A registration of a key that was just asked for. */
export interface BegunKey {
  registrationId: string;
  publicKey: Record<string, unknown>;
}

/** A scope an application asks for, as the consent page shows it. */
export type AskedScope =
  | { kind: "openid"; scope: string }
  | { kind: "resource"; scope: string; description: string; resourceServer: string };

/**
 * What an application that registered itself says of itself. Nobody
 * checked it: the page shows it as the application's own words.
 */
export interface SelfDescription {
  /** Its home page. */
  clientUri: string | null;
  /** An image of its logo. */
  logoUri: string | null;
  /** Its privacy policy. */
  policyUri: string | null;
  /** Its terms of service. */
  tosUri: string | null;
}

/**
 * The organization an application's request signs a person in for: its
 * name, and the path of its logo on this host when it has one.
 */
export interface ConsentOrganization {
  name: string;
  logo: string | null;
}

/**
 * What the pages show of the tenant before anything else: its brand and
 * whether it accepts registrations. See docs/api/interaction-api.md, "The
 * tenant's description".
 */
export interface TenantDescription {
  /** The tenant's name, shown in place of its slug. */
  name: string;
  /** Whether the pages offer to register. */
  registrationOpen: boolean;
  /** The language of the pages for a person whose browser asks for none of theirs. */
  defaultLanguage: string;
  /** The message under the sign-in heading, by language. */
  signInMessage: Record<string, string>;
  /** The path of the tenant's logo on this host, or `null`. */
  logo: string | null;
  /** The path of the style sheet of the tenant's theme on this host, or `null`. */
  theme: string | null;
}

/** One value the application sent: a scalar, or a list of scalars. */
export type DetailValue = string | number | boolean | null | (string | number | boolean | null)[];

/**
 * A part of the summary of a detail: the tenant administrator's words, a
 * value the application sent, or the place of a value it did not send.
 */
export type SummaryPart = { kind: "text"; text: string } | { kind: "value"; value: DetailValue } | { kind: "missing" };

/** What a type of authorization details says of itself in one language. */
export interface DetailDisplay {
  name: string;
  summary: SummaryPart[];
}

/**
 * One detail of a rich authorization request, as the pages show it. The
 * names and the words of each summary are the tenant administrator's; every
 * value is the application's. See docs/api/interaction-api.md,
 * "Authorization details".
 */
export interface AskedDetail {
  type: string;
  /** The name of the resource server whose type it is. */
  resourceServer: string;
  /** By language tag; English always. */
  display: Record<string, DetailDisplay>;
  /** Every value the application sent, by its JSON pointer. */
  members: { pointer: string; value: DetailValue }[];
}

/** What an application's request asks the person to agree to. */
export interface ConsentQuestion {
  /** The application's name; for one that registered itself, the name it gave itself. */
  application: string;
  scopes: AskedScope[];
  /** The details of a rich authorization request; empty when it has none. */
  authorizationDetails: AskedDetail[];
  /** Whether it asks to keep access when the person is not there. */
  offlineAccess: boolean;
  /** For an application that registered itself, what it says of itself. */
  registered: SelfDescription | null;
  /** The organization the request signs the person in for, when it names one. */
  organization: ConsentOrganization | null;
}

/** An address the server gave, only when it is HTTPS: nothing else is loaded or linked to. */
function httpsAddress(value: unknown): string | null {
  return typeof value === "string" && value.startsWith("https://") ? value : null;
}

/**
 * A sign-in an application asked for through the backchannel, waiting for
 * the person's answer on the account page.
 */
export interface BackchannelRequest {
  id: string;
  /** The application's name; for one that registered itself, the name it gave itself. */
  application: string;
  scopes: AskedScope[];
  /** The details of a rich authorization request; empty when it has none. */
  authorizationDetails: AskedDetail[];
  /** Whether it asks to keep access when the person is not there. */
  offlineAccess: boolean;
  /** The words the application asked to show with its request, to match those it shows itself. */
  bindingMessage: string | null;
  expiresAt: string;
}

/**
 * The answer to a backchannel request: done, or the session must reach
 * more first, at the sign-in page this tenant's server named.
 */
export type BackchannelAnswer =
  | { status: "approved" | "denied" }
  | { status: "step_up"; continueTo: string };

/** What a device's code is for, as the device page shows it. */
export interface WaitingDevice {
  /** The code as the device shows it: `WDJB-MJHT`. */
  userCode: string;
  /** The application's name. */
  application: string;
  scopes: AskedScope[];
  /** The details of a rich authorization request; empty when it has none. */
  authorizationDetails: AskedDetail[];
  /** Whether it asks to keep access when the person is not there. */
  offlineAccess: boolean;
  expiresAt: string;
}

/** A value as the application sent it, when it is one the pages show: a scalar, or a list of scalars. */
function detailValueOf(value: unknown): DetailValue | undefined {
  const scalar = (each: unknown): each is string | number | boolean | null =>
    each === null || typeof each === "string" || typeof each === "number" || typeof each === "boolean";
  if (scalar(value)) {
    return value;
  }
  if (Array.isArray(value) && value.every(scalar)) {
    return value;
  }
  return undefined;
}

function summaryOf(listed: unknown): SummaryPart[] {
  if (!Array.isArray(listed)) {
    return [];
  }
  return listed.flatMap((entry: unknown): SummaryPart[] => {
    const fields = typeof entry === "object" && entry !== null ? (entry as Record<string, unknown>) : {};
    if (typeof fields["text"] === "string") {
      return [{ kind: "text", text: fields["text"] }];
    }
    if (fields["missing"] === true) {
      return [{ kind: "missing" }];
    }
    if (!("value" in fields)) {
      return [];
    }
    const value = detailValueOf(fields["value"]);
    return value === undefined ? [] : [{ kind: "value", value }];
  });
}

/**
 * The details of a request as the server describes them for a person: a
 * detail without a type, a resource server or an English name is left out,
 * as is a part of a summary the pages cannot show as text.
 */
function askedDetailsOf(listed: unknown): AskedDetail[] {
  if (!Array.isArray(listed)) {
    return [];
  }
  return listed.flatMap((entry: unknown): AskedDetail[] => {
    const fields = typeof entry === "object" && entry !== null ? (entry as Record<string, unknown>) : {};
    const type = text(fields["type"]);
    const resourceServer = text(fields["resource_server"]);
    const described =
      typeof fields["display"] === "object" && fields["display"] !== null
        ? (fields["display"] as Record<string, unknown>)
        : {};
    const display: Record<string, DetailDisplay> = {};
    for (const [language, words] of Object.entries(described)) {
      const named = typeof words === "object" && words !== null ? (words as Record<string, unknown>) : {};
      const name = text(named["name"]);
      if (name !== null) {
        display[language] = { name, summary: summaryOf(named["summary"]) };
      }
    }
    const members = (Array.isArray(fields["members"]) ? (fields["members"] as unknown[]) : []).flatMap(
      (member: unknown): AskedDetail["members"] => {
        const pair = typeof member === "object" && member !== null ? (member as Record<string, unknown>) : {};
        const pointer = typeof pair["pointer"] === "string" ? pair["pointer"] : null;
        const value = detailValueOf(pair["value"]);
        return pointer === null || value === undefined ? [] : [{ pointer, value }];
      },
    );
    return type === null || resourceServer === null || display["en"] === undefined
      ? []
      : [{ type, resourceServer, display, members }];
  });
}

/** The scopes of a request as the server words them for a person. */
function askedScopesOf(listed: unknown[]): AskedScope[] {
  return listed.flatMap((entry: unknown): AskedScope[] => {
    const fields = typeof entry === "object" && entry !== null ? (entry as Record<string, unknown>) : {};
    const scope = text(fields["scope"]);
    if (scope === null) {
      return [];
    }
    if (fields["kind"] === "openid") {
      return [{ kind: "openid", scope }];
    }
    return [
      {
        kind: "resource",
        scope,
        description: text(fields["description"]) ?? scope,
        resourceServer: text(fields["resource_server"]) ?? "",
      },
    ];
  });
}

/** An application the person agreed to. */
export interface GivenConsent {
  clientId: string;
  application: string;
  scopes: string[];
  givenAt: string;
  expiresAt: string;
  /**
   * Where a sign-in at the application starts, with the tenant's issuer
   * added, for one that named a login initiation address; only an HTTPS
   * address the server gave.
   */
  signInUri: string | null;
}

/** An application signed in with one of the person's sessions. */
export interface SignedInApplication {
  clientId: string;
  application: string;
}

export interface KnownDevice {
  id: string;
  current: boolean;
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

/** One of the person's sessions, as they see it in their own list. */
export interface ListedSession {
  location: string | null;
  sessionId: string;
  /** The session of this browser. */
  current: boolean;
  startedAt: string;
  lastActivityAt: string;
  /** The address the session started from, when it was seen. */
  address: string | null;
  /** The browser's description seen when it started; the page reads a device from it. */
  description: string | null;
  /** The tenant's own host the session was made at, `null` for the installation's address. */
  host: string | null;
  applications: SignedInApplication[];
}

/** One entry of the history of the person's consents. */
export interface ConsentHistoryEntry {
  clientId: string;
  /** Empty for a client removed since. */
  application: string;
  action: "given" | "refused" | "withdrawn";
  by: "person" | "administrator";
  scopes: string[];
  at: string;
}

/** An identity of another provider linked to the person's account. */
export interface LinkedIdentity {
  id: string;
  provider: string;
  displayName: string;
  linkedAt: string;
  lastUsedAt: string;
}

/** A provider the person may link an identity of. */
export interface LinkableProvider {
  alias: string;
  displayName: string;
}

/** The person's links, and the providers they may link. */
export interface Links {
  links: LinkedIdentity[];
  providers: LinkableProvider[];
}

/** What a provider sent back: a code, or for SAML the receipt Hodor gave the browser. */
export type ProviderProof = { code: string } | { receipt: string };

/**
 * The standard claims a person keeps, by the names the server gives them:
 * `given_name` and the others, and the parts of the address as
 * `address.locality` and so on. Each is text; an empty one is no value.
 */
export const CLAIM_FIELDS = [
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

export type ClaimField = (typeof CLAIM_FIELDS)[number];

/** What the account page shows and changes of the person. */
export interface Profile {
  displayName: string;
  /** The account's address, which changes only through a link sent to the new one; `null` when it has none. */
  email: string | null;
  claims: Record<ClaimField, string>;
  /** Whether someone vouched for the telephone number. The person cannot. */
  phoneNumberVerified: boolean;
}

/**
 * One of the tenant's custom attributes, as the account page shows it: its
 * definition, whether the person may change it, and their value. A value
 * is text here, as the person types it; an empty one is no value.
 */
export interface CustomAttribute {
  name: string;
  displayName: string;
  type: "text" | "integer" | "boolean" | "date";
  maxLength: number | null;
  allowedValues: string[];
  minimum: number | null;
  maximum: number | null;
  required: boolean;
  editable: boolean;
  value: string;
}

function attributesOf(body: Record<string, unknown>): CustomAttribute[] {
  const listed = Array.isArray(body["attributes"]) ? (body["attributes"] as Record<string, unknown>[]) : [];
  const types = ["text", "integer", "boolean", "date"] as const;
  return listed.flatMap((item) => {
    const name = text(item["name"]);
    const type = types.find((kind) => kind === item["type"]);
    if (name === null || type === undefined) {
      return [];
    }
    const number = (value: unknown) => (typeof value === "number" ? value : null);
    const value = item["value"];
    return [
      {
        name,
        displayName: text(item["display_name"]) ?? name,
        type,
        maxLength: number(item["max_length"]),
        allowedValues: Array.isArray(item["allowed_values"])
          ? (item["allowed_values"] as unknown[]).filter((each): each is string => typeof each === "string")
          : [],
        minimum: number(item["minimum"]),
        maximum: number(item["maximum"]),
        required: item["required"] === true,
        editable: item["editable"] === true,
        value: value === null || value === undefined ? "" : String(value),
      },
    ];
  });
}

/** The value of an attribute as the server takes it: its type's, or `null` for none. */
function attributeValue(attribute: CustomAttribute): string | number | boolean | null {
  const typed = attribute.value.trim();
  if (typed === "") {
    return null;
  }
  switch (attribute.type) {
    case "integer":
      // Sent as written when it is not a whole number, so that the server
      // refuses it by name.
      return /^-?\d+$/.test(typed) ? Number(typed) : typed;
    case "boolean":
      return typed === "true";
    default:
      return typed;
  }
}

function profileOf(body: Record<string, unknown>): Profile {
  const given =
    typeof body["claims"] === "object" && body["claims"] !== null ? (body["claims"] as Record<string, unknown>) : {};
  const address =
    typeof given["address"] === "object" && given["address"] !== null
      ? (given["address"] as Record<string, unknown>)
      : {};
  const claims = Object.fromEntries(
    CLAIM_FIELDS.map((field) => {
      const value = field.startsWith("address.") ? address[field.slice("address.".length)] : given[field];
      return [field, typeof value === "string" ? value : ""];
    }),
  ) as Record<ClaimField, string>;
  return {
    displayName: text(body["display_name"]) ?? "",
    email: text(body["email"]),
    claims,
    phoneNumberVerified: given["phone_number_verified"] === true,
  };
}

type Fetch = typeof globalThis.fetch;

function locationOf(value: unknown): string | null {
  const place = fieldsOf(value);
  const country = text(place["country"]);
  const region = text(place["region"]);
  return country === null ? null : [region, country].filter(Boolean).join(", ");
}

function fieldsOf(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : {};
}

function stringsOf(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((each): each is string => typeof each === "string") : [];
}

function listedSessionOf(value: unknown): ListedSession[] {
  const fields = fieldsOf(value);
  const sessionId = text(fields["session_id"]);
  const startedAt = text(fields["started_at"]);
  const lastActivityAt = text(fields["last_activity_at"]);
  if (sessionId === null || startedAt === null || lastActivityAt === null) {
    return [];
  }
  const listed = Array.isArray(fields["applications"]) ? (fields["applications"] as unknown[]) : [];
  const applications = listed.flatMap((entry): SignedInApplication[] => {
    const named = fieldsOf(entry);
    const clientId = text(named["client_id"]);
    const application = text(named["application"]);
    return clientId !== null && application !== null ? [{ clientId, application }] : [];
  });
  return [
    {
      sessionId,
      current: fields["current"] === true,
      startedAt,
      lastActivityAt,
      address: text(fields["address"]),
      description: text(fields["description"]),
      host: text(fields["host"]),
      location: locationOf(fields["location"]),
      applications,
    },
  ];
}

function historyEntryOf(value: unknown): ConsentHistoryEntry[] {
  const fields = fieldsOf(value);
  const clientId = text(fields["client_id"]);
  const at = text(fields["at"]);
  const action = (["given", "refused", "withdrawn"] as const).find((known) => known === fields["action"]);
  const by = (["person", "administrator"] as const).find((known) => known === fields["by"]);
  if (clientId === null || at === null || action === undefined || by === undefined) {
    return [];
  }
  return [{ clientId, application: text(fields["application"]) ?? "", action, by, scopes: stringsOf(fields["scopes"]), at }];
}

function linkOf(value: unknown): LinkedIdentity[] {
  const fields = fieldsOf(value);
  const id = text(fields["id"]);
  const provider = text(fields["provider"]);
  const linkedAt = text(fields["linked_at"]);
  if (id === null || provider === null || linkedAt === null) {
    return [];
  }
  return [
    {
      id,
      provider,
      displayName: text(fields["display_name"]) ?? provider,
      linkedAt,
      lastUsedAt: text(fields["last_used_at"]) ?? linkedAt,
    },
  ];
}

function linkableOf(value: unknown): LinkableProvider[] {
  const fields = fieldsOf(value);
  const alias = text(fields["alias"]);
  const displayName = text(fields["display_name"]);
  return alias !== null && displayName !== null ? [{ alias, displayName }] : [];
}

function keyOf(value: unknown): Key | null {
  const fields = typeof value === "object" && value !== null ? (value as Record<string, unknown>) : {};
  const id = text(fields["id"]);
  const name = text(fields["name"]);
  const createdAt = text(fields["created_at"]);
  if (id === null || name === null || createdAt === null) {
    return null;
  }
  return { id, name, passkey: fields["passkey"] === true, createdAt, lastUsedAt: text(fields["last_used_at"]) };
}

/** New recovery codes in an answer, if it holds any. */
function codesOf(body: Record<string, unknown>): string[] | null {
  const codes = body["recovery_codes"];
  return Array.isArray(codes) ? codes.filter((code): code is string => typeof code === "string") : null;
}

/** The kinds a choice offers, in their order; none when the answer carries no list. */
function optionsOf(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((kind): kind is string => typeof kind === "string") : [];
}

/** The provider a sign-in answer says waits to be linked, when it says one in full. */
function waitingLinkOf(value: unknown): WaitingLink | null {
  if (typeof value !== "object" || value === null) {
    return null;
  }
  const fields = value as Record<string, unknown>;
  const provider = text(fields["provider"]);
  const displayName = text(fields["display_name"]);
  return provider !== null && displayName !== null ? { provider, displayName } : null;
}

interface Reply {
  status: number;
  body: Record<string, unknown>;
}

function text(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

const STATUSES: readonly SignInStatus[] = ["pending", "rejected", "failed", "completed"];

/** The failure a refused answer stands for, from its problem document's fields. */
function failureOf(response: Response, fields: Record<string, unknown>): Failure {
  const seconds = Number(response.headers.get("Retry-After"));
  return new Failure(
    text(fields["code"]),
    response.status,
    text(fields["request_id"]) ?? response.headers.get("X-Request-Id"),
    Number.isFinite(seconds) && seconds > 0 ? seconds : null,
    text(fields["detail"]),
  );
}

/** The most days a tenant waits before deleting an account its person asked to delete. */
const MOST_GRACE_DAYS = 30;

export class Client {
  /** The token to send back with requests that change something. */
  #csrfToken: string | null = null;
  readonly #base: string;
  /** The only addresses a completed sign-in may continue to. */
  readonly #continues: string;
  /** The only address an answer to a backchannel request may send the person to. */
  readonly #stepUp: string;
  /** Where this tenant's logos and theme are served: nothing else is loaded from a description. */
  readonly #branding: string;
  readonly #fetch: Fetch;

  /**
   * The client of the tenant whose paths start with `base`: `/tenants/{slug}` on
   * the installation's address, nothing on the tenant's own host.
   */
  constructor(base: string, fetch: Fetch = (...input) => globalThis.fetch(...input)) {
    this.#base = `${base}/interaction`;
    this.#continues = `${base}/oauth2/`;
    this.#stepUp = `${base}/account/sign-in?continue=account`;
    this.#branding = `${base}/branding/`;
    this.#fetch = fetch;
  }

  /**
   * `path` when it is an address where Hodor serves this tenant's logos or
   * theme, on this origin; `null` for anything else.
   */
  #brandingAddress(value: unknown): string | null {
    const path = text(value);
    return path !== null &&
      path.startsWith(this.#branding) &&
      /^[A-Za-z0-9/._-]+$/.test(path) &&
      !path.includes("//") &&
      !path.includes("..")
      ? path
      : null;
  }

  /**
   * The tenant's description: its brand and whether it accepts
   * registrations. A member that cannot be read is left as the pages
   * would show it without a brand.
   */
  async tenantDescription(): Promise<TenantDescription> {
    const reply = await this.#send("GET", "/tenant");
    const name = text(reply.body["name"]);
    if (name === null || name.trim() === "") {
      throw new Failure(null, reply.status);
    }
    const messages = fieldsOf(reply.body["sign_in_message"]);
    const signInMessage: Record<string, string> = {};
    for (const [language, message] of Object.entries(messages)) {
      if (typeof message === "string" && message !== "") {
        signInMessage[language] = message;
      }
    }
    return {
      name,
      // Only a tenant that says it is closed hides registration; the server refuses one anyway.
      registrationOpen: reply.body["registration"] !== "closed",
      defaultLanguage: text(reply.body["default_language"]) ?? "en",
      signInMessage,
      logo: this.#brandingAddress(reply.body["logo"]),
      theme: this.#brandingAddress(reply.body["theme"]),
    };
  }

  async #send(method: string, path: string, body?: unknown): Promise<Reply> {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (this.#csrfToken !== null && method !== "GET") {
      headers["X-CSRF-Token"] = this.#csrfToken;
    }
    let response: Response;
    try {
      response = await this.#fetch(this.#base + path, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
      });
    } catch {
      throw new Failure(null, 0);
    }
    let parsed: unknown = null;
    try {
      parsed = await response.json();
    } catch {
      // No body, or not JSON: handled below by the status alone.
    }
    const fields =
      typeof parsed === "object" && parsed !== null ? (parsed as Record<string, unknown>) : {};
    if (!response.ok) {
      throw failureOf(response, fields);
    }
    const token = text(fields["csrf_token"]);
    if (token !== null) {
      this.#csrfToken = token;
    }
    return { status: response.status, body: fields };
  }

  #signIn(reply: Reply): SignInAnswer {
    const status = STATUSES.find((known) => known === reply.body["status"]);
    if (status === undefined) {
      throw new Failure(null, reply.status);
    }
    if (status === "failed" || status === "completed") {
      this.#csrfToken = null;
    }
    const left = reply.body["attempts_left"];
    const answer: SignInAnswer = {
      status,
      step: text(reply.body["step"]),
      attemptsLeft: typeof left === "number" ? left : null,
    };
    const next = text(reply.body["continue"]);
    if (status === "completed" && next !== null && this.#isOwnAuthorization(next)) {
      answer.continueTo = next;
    }
    const codes = codesOf(reply.body);
    if (codes !== null && codes.length > 0) {
      answer.recoveryCodes = codes;
    }
    const options = optionsOf(reply.body["options"]);
    if (options.length > 0 && (status === "pending" || status === "rejected")) {
      answer.options = options;
    }
    const link = waitingLinkOf(reply.body["link"]);
    if (link !== null && (status === "pending" || status === "rejected")) {
      answer.link = link;
    }
    return answer;
  }

  /** Whether `path` is an address of this tenant's authorization endpoint, on this origin. */
  #isOwnAuthorization(path: string): boolean {
    return path.startsWith(this.#continues) && /^[A-Za-z0-9/_-]+$/.test(path) && !path.includes("//");
  }

  /** Who is signed in; `null` when nobody is. */
  async session(): Promise<Session | null> {
    let reply: Reply;
    try {
      reply = await this.#send("GET", "/session");
    } catch (failure) {
      if (failure instanceof Failure && failure.status === 401) {
        return null;
      }
      throw failure;
    }
    const userId = text(reply.body["user_id"]);
    const sessionId = text(reply.body["session_id"]);
    const signedInAt = text(reply.body["signed_in_at"]);
    const expiresAt = text(reply.body["expires_at"]);
    if (userId === null || sessionId === null || signedInAt === null || expiresAt === null) {
      throw new Failure(null, reply.status);
    }
    return { userId, sessionId, signedInAt, expiresAt };
  }

  /** Signs out of this browser. Needs `session()` to have answered first. */
  async signOut(): Promise<void> {
    await this.#send("DELETE", "/session");
    this.#csrfToken = null;
  }

  /**
   * The addresses the signed-out page loads in its frames: the ones the
   * server kept when the session ended. Only web addresses are kept.
   */
  async signedOutFrames(): Promise<string[]> {
    const reply = await this.#send("GET", "/signed-out");
    const listed = reply.body["frames"];
    if (!Array.isArray(listed)) {
      return [];
    }
    return listed.filter(
      (frame): frame is string => typeof frame === "string" && /^https?:\/\//.test(frame),
    );
  }

  /** Where the sign-in of this browser stands; `null` when there is none. */
  async currentSignIn(): Promise<SignInAnswer | null> {
    try {
      return this.#signIn(await this.#send("GET", "/sign-in"));
    } catch (failure) {
      if (failure instanceof Failure && failure.status === 404) {
        return null;
      }
      throw failure;
    }
  }

  /** The identity providers the tenant offers. */
  async providers(): Promise<OfferedProvider[]> {
    const reply = await this.#send("GET", "/sign-in/providers");
    return offeredOf(reply.body["providers"]);
  }

  /** The route of this sign-in before an address is given. Needs no sign-in, and changes nothing. */
  async route(): Promise<Route> {
    return routeOf((await this.#send("GET", "/sign-in/route")).body);
  }

  /**
   * The route of an address the person typed, or of a domain alone, in
   * the sign-in in progress. Changes nothing.
   */
  async routeOf(given: { address: string } | { domain: string }): Promise<Route> {
    return routeOf((await this.#send("POST", "/sign-in/route", given)).body);
  }

  /**
   * Chooses a provider for the current sign-in. Answers the address at
   * the provider to send the browser to.
   */
  async chooseProvider(alias: string): Promise<string> {
    const reply = await this.#send("POST", `/sign-in/providers/${encodeURIComponent(alias)}`);
    const redirect = text(reply.body["redirect"]);
    // Only ever an address of the web: never a script or a file.
    if (redirect === null || !/^https?:\/\//.test(redirect)) {
      throw new Failure(null, reply.status);
    }
    return redirect;
  }

  /** Signs in through a directory with what the person typed. */
  async signInWithDirectory(alias: string, identifier: string, password: string): Promise<SignInAnswer> {
    return this.#signIn(
      await this.#send("POST", `/sign-in/providers/${encodeURIComponent(alias)}/password`, { identifier, password }),
    );
  }

  /** Finishes the sign-in with what the provider sent back. */
  /**
   * Finishes with what came back: a code from an OpenID Connect provider,
   * or the receipt Hodor gave the browser that carried a SAML response.
   */
  async finishWithProvider(
    alias: string,
    state: string,
    proof: { code: string } | { receipt: string },
  ): Promise<SignInAnswer> {
    return this.#signIn(
      await this.#send("POST", `/sign-in/providers/${encodeURIComponent(alias)}/callback`, { ...proof, state }),
    );
  }

  async startSignIn(): Promise<SignInAnswer> {
    this.#csrfToken = null;
    return this.#signIn(await this.#send("POST", "/sign-in"));
  }

  async submitIdentifier(identifier: string): Promise<SignInAnswer> {
    return this.#signIn(await this.#send("POST", "/sign-in/steps/identifier", { identifier }));
  }

  async submitPassword(password: string): Promise<SignInAnswer> {
    return this.#signIn(await this.#send("POST", "/sign-in/steps/password", { password }));
  }

  /** Sends the password the person chose in place of the temporary one an administrator gave. */
  async submitNewPassword(password: string): Promise<SignInAnswer> {
    return this.#signIn(await this.#send("POST", "/sign-in/steps/new_password", { password }));
  }

  /** Sends a code of the person's authenticator application. */
  async submitTotp(code: string): Promise<SignInAnswer> {
    return this.#signIn(await this.#send("POST", "/sign-in/steps/totp", { code }));
  }

  /**
   * Sends a code of the person's HOTP token; with `nextCode`, the code the
   * token showed after it, to resynchronize the token.
   */
  async submitHotp(code: string, nextCode?: string): Promise<SignInAnswer> {
    const body = nextCode === undefined ? { code } : { code, next_code: nextCode };
    return this.#signIn(await this.#send("POST", "/sign-in/steps/hotp", body));
  }

  /**
   * Asks for a code by text message to the person's own number, at the
   * `text_message` step. Answers the end of the number it went to, as the
   * server writes it, or `null` when it said none.
   */
  async askTextMessage(): Promise<string | null> {
    const reply = await this.#send("POST", "/sign-in/steps/text_message/send");
    return text(reply.body["number_hint"]);
  }

  /** Sends the code texted at the `text_message` step. */
  async submitTextMessage(code: string): Promise<SignInAnswer> {
    return this.#signIn(await this.#send("POST", "/sign-in/steps/text_message", { code }));
  }

  /**
   * Asks for a code by text message to a number, in place of the
   * identifier and the password. The answer is the same whoever the number
   * belongs to.
   */
  async askTextMessageCode(phoneNumber: string, locale: string): Promise<void> {
    await this.#send("POST", "/sign-in/steps/text_message_code/send", { phone_number: phoneNumber, locale });
  }

  /** Sends the code texted in place of the identifier and the password. */
  async submitTextMessageCode(code: string): Promise<SignInAnswer> {
    return this.#signIn(await this.#send("POST", "/sign-in/steps/text_message_code", { code }));
  }

  /** The challenge of the WebAuthn step, in the options the interface gives. */
  async webAuthnOptions(): Promise<Record<string, unknown>> {
    return this.#publicKey("/sign-in/steps/webauthn/options");
  }

  async submitWebAuthn(answer: WebAuthnAnswer): Promise<SignInAnswer> {
    return this.#signIn(await this.#send("POST", "/sign-in/steps/webauthn", answer));
  }

  /** The challenge of signing in with a passkey, while the sign-in waits for the identifier. */
  async passkeyOptions(): Promise<Record<string, unknown>> {
    return this.#publicKey("/sign-in/steps/passkey/options");
  }

  /** Sends what a passkey answered, in place of the identifier and the password. */
  async submitPasskey(answer: WebAuthnAnswer): Promise<SignInAnswer> {
    return this.#signIn(await this.#send("POST", "/sign-in/steps/passkey", answer));
  }

  async #publicKey(path: string): Promise<Record<string, unknown>> {
    const reply = await this.#send("POST", path);
    const options = reply.body["public_key"];
    if (typeof options !== "object" || options === null) {
      throw new Failure(null, reply.status);
    }
    return options as Record<string, unknown>;
  }

  /** The ways to sign in, other than the identifier and the password, that the tenant offers. */
  async alternatives(): Promise<string[]> {
    const reply = await this.#send("GET", "/sign-in/alternatives");
    const listed = reply.body["alternatives"];
    return Array.isArray(listed) ? listed.filter((entry): entry is string => typeof entry === "string") : [];
  }

  /**
   * Asks for a code or a link to be sent to an address, in place of the
   * identifier and the password. The answer is the same whoever the
   * address belongs to.
   */
  async askByEmail(method: "code" | "link", email: string, locale: string): Promise<void> {
    await this.#send("POST", `/sign-in/steps/email_${method}/send`, { email, locale });
  }

  /** Sends the code that came by email. */
  async submitEmailCode(code: string): Promise<SignInAnswer> {
    return this.#signIn(await this.#send("POST", "/sign-in/steps/email_code", { code }));
  }

  /** Sends the token of the link that came by email, within this browser's sign-in. */
  async submitEmailLink(token: string): Promise<SignInAnswer> {
    return this.#signIn(await this.#send("POST", "/sign-in/steps/email_link", { token }));
  }

  /** What can be set up at the enrollment step of a sign-in here, in the order to offer it. */
  async enrollmentKinds(): Promise<EnrollmentKind[]> {
    const reply = await this.#send("GET", "/sign-in/steps/enrollment/kinds");
    const listed = reply.body["kinds"];
    return Array.isArray(listed)
      ? ENROLLMENT_KINDS.filter((kind) => listed.includes(kind))
      : [];
  }

  /** Begins setting up an authenticator application at the enrollment step. The secret is given once. */
  async beginApplicationEnrollment(): Promise<Enrollment> {
    const reply = await this.#send("POST", "/sign-in/steps/enrollment/options", { kind: "authenticator_application" });
    const secret = text(reply.body["secret"]);
    const uri = text(reply.body["uri"]);
    if (secret === null || uri === null) {
      throw new Failure(null, reply.status);
    }
    return { secret, uri };
  }

  /** Begins registering a security key, or a passkey, at the enrollment step: the options for the browser. */
  async beginKeyEnrollment(passkey: boolean): Promise<Record<string, unknown>> {
    const reply = await this.#send("POST", "/sign-in/steps/enrollment/options", {
      kind: passkey ? "passkey" : "security_key",
    });
    const options = reply.body["public_key"];
    if (typeof options !== "object" || options === null) {
      throw new Failure(null, reply.status);
    }
    return options as Record<string, unknown>;
  }

  /** Finishes setting up the application with a code it shows. */
  async finishApplicationEnrollment(code: string): Promise<SignInAnswer> {
    return this.#signIn(await this.#send("POST", "/sign-in/steps/enrollment", { code }));
  }

  /** Finishes registering the key with what the browser answered. */
  async finishKeyEnrollment(registration: KeyRegistration, name: string): Promise<SignInAnswer> {
    const named = name.trim();
    return this.#signIn(
      await this.#send("POST", "/sign-in/steps/enrollment", {
        ...registration,
        ...(named === "" ? {} : { name: named }),
      }),
    );
  }

  /** Sends one of the person's recovery codes, in place of their security key or the code of their application. */
  async submitRecoveryCode(code: string): Promise<SignInAnswer> {
    return this.#signIn(await this.#send("POST", "/sign-in/steps/recovery_code", { code }));
  }

  /** Abandons the sign-in. One that is already gone is not an error. */
  async abandonSignIn(): Promise<void> {
    try {
      await this.#send("DELETE", "/sign-in");
    } catch (failure) {
      if (!(failure instanceof Failure) || failure.unreachable || failure.status >= 500) {
        throw failure;
      }
    } finally {
      this.#csrfToken = null;
    }
  }

  /** What the request waiting in this browser asks for; `null` when none waits for this person. */
  async consentQuestion(): Promise<ConsentQuestion | null> {
    let reply: Reply;
    try {
      reply = await this.#send("GET", "/consent");
    } catch (failure) {
      if (failure instanceof Failure && failure.status === 404) {
        return null;
      }
      throw failure;
    }
    const application = text(reply.body["application"]);
    const listed = reply.body["scopes"];
    if (application === null || !Array.isArray(listed)) {
      throw new Failure(null, reply.status);
    }
    const scopes = askedScopesOf(listed);
    const registered: SelfDescription | null =
      reply.body["registered"] === true
        ? {
            clientUri: httpsAddress(reply.body["client_uri"]),
            logoUri: httpsAddress(reply.body["logo_uri"]),
            policyUri: httpsAddress(reply.body["policy_uri"]),
            tosUri: httpsAddress(reply.body["tos_uri"]),
          }
        : null;
    const named = fieldsOf(reply.body["organization"]);
    const organizationName = text(named["name"]);
    const organization: ConsentOrganization | null =
      organizationName === null
        ? null
        : { name: organizationName, logo: this.#brandingAddress(named["logo"]) };
    return {
      application,
      scopes,
      authorizationDetails: askedDetailsOf(reply.body["authorization_details"]),
      offlineAccess: reply.body["offline_access"] === true,
      registered,
      organization,
    };
  }

  /**
   * Sends the person's answer. Answers where to go: an address of this
   * tenant's authorization endpoint, and nothing else.
   */
  async answerConsent(decision: "allow" | "deny"): Promise<string> {
    const reply = await this.#send("POST", "/consent", { decision });
    const next = text(reply.body["continue"]);
    if (next === null || !this.#isOwnAuthorization(next)) {
      throw new Failure(null, reply.status);
    }
    return next;
  }

  /** The applications the person agreed to. Needs `session()` to have answered first to withdraw one. */
  async consents(): Promise<GivenConsent[]> {
    const reply = await this.#send("GET", "/consents");
    const listed = reply.body["consents"];
    if (!Array.isArray(listed)) {
      return [];
    }
    return listed.flatMap((entry: unknown): GivenConsent[] => {
      const fields = typeof entry === "object" && entry !== null ? (entry as Record<string, unknown>) : {};
      const clientId = text(fields["client_id"]);
      const application = text(fields["application"]);
      const givenAt = text(fields["given_at"]);
      const expiresAt = text(fields["expires_at"]);
      const scopes = Array.isArray(fields["scopes"])
        ? fields["scopes"].filter((scope): scope is string => typeof scope === "string")
        : [];
      const signInUri = httpsAddress(fields["sign_in_uri"]);
      return clientId !== null && application !== null && givenAt !== null && expiresAt !== null
        ? [{ clientId, application, scopes, givenAt, expiresAt, signInUri }]
        : [];
    });
  }

  /** The person's display name and standard claims. */
  async profile(): Promise<Profile> {
    const reply = await this.#send("GET", "/profile");
    return profileOf(reply.body);
  }

  /**
   * Replaces the person's display name and standard claims. A field left
   * empty is removed. Whether the number is verified is the server's to say.
   */
  async saveProfile(displayName: string, claims: Record<ClaimField, string>): Promise<Profile> {
    const body: Record<string, unknown> = {};
    const address: Record<string, string> = {};
    for (const field of CLAIM_FIELDS) {
      const value = claims[field].trim();
      if (value === "") {
        continue;
      }
      if (field.startsWith("address.")) {
        address[field.slice("address.".length)] = value;
      } else {
        body[field] = value;
      }
    }
    if (Object.keys(address).length > 0) {
      body["address"] = address;
    }
    const name = displayName.trim();
    const reply = await this.#send("PUT", "/profile", {
      ...(name === "" ? {} : { display_name: name }),
      claims: body,
    });
    return profileOf(reply.body);
  }

  /** The tenant's custom attributes, with the person's values. */
  async attributes(): Promise<CustomAttribute[]> {
    const reply = await this.#send("GET", "/attributes");
    return attributesOf(reply.body);
  }

  /**
   * Replaces the values of the attributes the person may change. Those
   * they may not are left out: the server keeps them.
   */
  async saveAttributes(attributes: CustomAttribute[]): Promise<CustomAttribute[]> {
    const values = Object.fromEntries(
      attributes.filter((attribute) => attribute.editable).map((attribute) => [attribute.name, attributeValue(attribute)]),
    );
    const reply = await this.#send("PUT", "/attributes", { attributes: values });
    return attributesOf(reply.body);
  }

  /** The sign-ins applications asked for through the backchannel, waiting for the person signed in, newest first. */
  async backchannelRequests(): Promise<BackchannelRequest[]> {
    const reply = await this.#send("GET", "/backchannel-requests");
    const listed = reply.body["requests"];
    if (!Array.isArray(listed)) {
      return [];
    }
    return listed.flatMap((entry: unknown): BackchannelRequest[] => {
      const fields = typeof entry === "object" && entry !== null ? (entry as Record<string, unknown>) : {};
      const id = text(fields["id"]);
      const application = text(fields["application"]);
      const expiresAt = text(fields["expires_at"]);
      const scopes = Array.isArray(fields["scopes"]) ? askedScopesOf(fields["scopes"]) : [];
      return id !== null && application !== null && expiresAt !== null
        ? [
            {
              id,
              application,
              scopes,
              authorizationDetails: askedDetailsOf(fields["authorization_details"]),
              offlineAccess: fields["offline_access"] === true,
              bindingMessage: text(fields["binding_message"]),
              expiresAt,
            },
          ]
        : [];
    });
  }

  /**
   * Approves or denies a backchannel request. Needs `session()` to have
   * answered first. A step-up goes only to this tenant's own sign-in page.
   */
  async answerBackchannelRequest(id: string, decision: "allow" | "deny"): Promise<BackchannelAnswer> {
    const reply = await this.#send("POST", `/backchannel-requests/${encodeURIComponent(id)}`, { decision });
    const status = reply.body["status"];
    if (status === "approved" || status === "denied") {
      return { status };
    }
    const next = text(reply.body["continue"]);
    if (status === "step_up" && next === this.#stepUp) {
      return { status, continueTo: next };
    }
    throw new Failure(null, reply.status);
  }

  /**
   * What the code a person typed is for. Needs `session()` to have
   * answered first. A code that names nothing waiting fails with `404`
   * `oauth.user_code_unknown`.
   */
  async lookUpDevice(userCode: string): Promise<WaitingDevice> {
    const reply = await this.#send("POST", "/device", { user_code: userCode });
    const shown = text(reply.body["user_code"]);
    const application = text(reply.body["application"]);
    const expiresAt = text(reply.body["expires_at"]);
    if (shown === null || application === null || expiresAt === null) {
      throw new Failure(null, reply.status);
    }
    const listed = reply.body["scopes"];
    return {
      userCode: shown,
      application,
      scopes: Array.isArray(listed) ? askedScopesOf(listed) : [],
      authorizationDetails: askedDetailsOf(reply.body["authorization_details"]),
      offlineAccess: reply.body["offline_access"] === true,
      expiresAt,
    };
  }

  /** Allows or denies the device of a code. Needs `session()` to have answered first. */
  async answerDevice(userCode: string, decision: "allow" | "deny"): Promise<"approved" | "denied"> {
    const reply = await this.#send("POST", "/device/answer", { user_code: userCode, decision });
    const status = reply.body["status"];
    if (status === "approved" || status === "denied") {
      return status;
    }
    throw new Failure(null, reply.status);
  }

  /** Withdraws the person's agreement to one application. One already withdrawn is not an error. */
  async withdrawConsent(clientId: string): Promise<void> {
    try {
      await this.#send("DELETE", `/consents/${encodeURIComponent(clientId)}`);
    } catch (failure) {
      if (!(failure instanceof Failure) || failure.status !== 404) {
        throw failure;
      }
    }
  }

  async askToRegister(email: string, locale: string): Promise<void> {
    await this.#send("POST", "/registration", { email, locale });
  }

  /**
   * Finishes a registration with the link's token and the chosen password,
   * which signs the person in through what their sign-in still asks.
   */
  async completeRegistration(token: string, password: string, displayName: string): Promise<SignInAnswer> {
    const name = displayName.trim();
    return this.#signIn(
      await this.#send("POST", "/registration/complete", {
        token,
        password,
        ...(name === "" ? {} : { display_name: name }),
      }),
    );
  }

  /** What an invitation's link is for. */
  async describeInvitation(token: string): Promise<InvitationDescription> {
    const reply = await this.#send("POST", "/invitations/describe", { token });
    return {
      organizationName: text(reply.body["organization_name"]) ?? "",
      email: text(reply.body["email"]) ?? "",
      hasAccount: reply.body["has_account"] === true,
      expiresAt: text(reply.body["expires_at"]) ?? "",
    };
  }

  /**
   * Accepts an invitation. With a password, creates the account of an
   * address that has none; without, joins as the signed-in person.
   */
  async acceptInvitation(token: string, password?: string, displayName?: string): Promise<void> {
    const name = displayName?.trim() ?? "";
    await this.#send("POST", "/invitations/accept", {
      token,
      ...(password === undefined ? {} : { password }),
      ...(name === "" ? {} : { display_name: name }),
    });
  }

  /** Changes the signed-in person's password; their other sessions end. */
  async changePassword(currentPassword: string, newPassword: string): Promise<void> {
    await this.#send("PUT", "/password", { current_password: currentPassword, new_password: newPassword });
  }

  /**
   * Asks for a link to a new address. The answer is the same whatever the
   * address: the account keeps its address until the link is followed.
   */
  async askToChangeEmail(email: string, locale: string): Promise<void> {
    await this.#send("POST", "/email", { email, locale });
  }

  /** Follows the link sent to a new address, and answers the account's address now. */
  async confirmEmail(token: string): Promise<string> {
    const reply = await this.#send("POST", "/email/confirm", { token });
    const email = text(reply.body["email"]);
    if (email === null) {
      throw new Failure(null, reply.status);
    }
    return email;
  }

  async askToRecover(email: string, locale: string): Promise<void> {
    await this.#send("POST", "/recovery", { email, locale });
  }

  /**
   * Chooses a new password with the link's token, which ends every session
   * and signs the person in again through what their sign-in still asks.
   */
  async resetPassword(token: string, password: string): Promise<SignInAnswer> {
    return this.#signIn(await this.#send("POST", "/recovery/complete", { token, password }));
  }

  async devices(): Promise<KnownDevice[]> {
    const reply = await this.#send("GET", "/devices");
    const items = Array.isArray(reply.body["items"]) ? (reply.body["items"] as unknown[]).map(fieldsOf) : [];
    return items.flatMap((row): KnownDevice[] => {
      const id = text(row["id"]);
      const lastSeen = text(row["last_seen"]);
      if (!id || !lastSeen || !Number.isFinite(Date.parse(lastSeen))) return [];
      return [{ id, lastSeen, current: row["current"] === true,
        trustedUntil: text(row["trusted_until"]), description: text(row["description"]) }];
    });
  }

  async trustDevice(): Promise<void> {
    await this.#send("PUT", "/devices/current/trust");
  }

  async forgetDevice(id: string): Promise<void> {
    await this.#send("DELETE", `/devices/${encodeURIComponent(id)}`);
  }

  async signIns(): Promise<SignInRecord[]> {
    const reply = await this.#send("GET", "/sign-ins");
    const items = Array.isArray(reply.body["items"]) ? (reply.body["items"] as unknown[]).map(fieldsOf) : [];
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

  /** The person's active sessions, newest first. */
  async sessions(): Promise<ListedSession[]> {
    const reply = await this.#send("GET", "/sessions");
    const listed = Array.isArray(reply.body["sessions"]) ? (reply.body["sessions"] as unknown[]) : [];
    return listed.flatMap(listedSessionOf);
  }

  /** Ends one of the person's sessions, not this browser's. Needs `session()` to have answered first. */
  async endSession(sessionId: string): Promise<void> {
    await this.#send("DELETE", `/sessions/${encodeURIComponent(sessionId)}`);
  }

  /** Ends every session of the person but this browser's, and answers how many ended. */
  async endOtherSessions(): Promise<number> {
    const reply = await this.#send("DELETE", "/sessions");
    const ended = reply.body["ended"];
    return typeof ended === "number" ? ended : 0;
  }

  /** Signs one application out of one of the person's sessions; the session stays. */
  async signApplicationOut(sessionId: string, clientId: string): Promise<void> {
    await this.#send(
      "DELETE",
      `/sessions/${encodeURIComponent(sessionId)}/applications/${encodeURIComponent(clientId)}`,
    );
  }

  /** The person's latest entries of the history of their consents, newest first. */
  async consentHistory(): Promise<ConsentHistoryEntry[]> {
    const reply = await this.#send("GET", "/consents/history");
    const listed = Array.isArray(reply.body["entries"]) ? (reply.body["entries"] as unknown[]) : [];
    return listed.flatMap(historyEntryOf);
  }

  /** The person's linked identities, and the providers they may link. */
  async links(): Promise<Links> {
    const reply = await this.#send("GET", "/links");
    const links = Array.isArray(reply.body["links"]) ? (reply.body["links"] as unknown[]) : [];
    const providers = Array.isArray(reply.body["providers"]) ? (reply.body["providers"] as unknown[]) : [];
    return { links: links.flatMap(linkOf), providers: providers.flatMap(linkableOf) };
  }

  /**
   * Begins linking an identity of a provider. Answers the address at the
   * provider to send the browser to.
   */
  async beginLink(alias: string): Promise<string> {
    const reply = await this.#send("POST", `/links/${encodeURIComponent(alias)}`);
    const redirect = text(reply.body["redirect"]);
    // Only ever an address of the web: never a script or a file.
    if (redirect === null || !/^https?:\/\//.test(redirect)) {
      throw new Failure(null, reply.status);
    }
    return redirect;
  }

  /** Finishes linking with what the provider sent back. Needs `session()` to have answered first. */
  async finishLink(alias: string, state: string, proof: ProviderProof): Promise<void> {
    await this.#send("POST", `/links/${encodeURIComponent(alias)}/callback`, { ...proof, state });
  }

  /** Unlinks one of the person's identities. */
  async unlink(id: string): Promise<void> {
    await this.#send("DELETE", `/links/${encodeURIComponent(id)}`);
  }

  /**
   * Everything kept about the person, as the text of the JSON file the
   * server answered, to be saved as it is. It hands over everything at
   * once, so it carries the session's token as a change does: needs
   * `session()` to have answered first.
   */
  async downloadData(): Promise<string> {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (this.#csrfToken !== null) {
      headers["X-CSRF-Token"] = this.#csrfToken;
    }
    let response: Response;
    let body: string;
    try {
      response = await this.#fetch(`${this.#base}/data`, {
        method: "GET",
        headers,
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
      });
      body = await response.text();
    } catch {
      throw new Failure(null, 0);
    }
    let parsed: unknown = null;
    try {
      parsed = JSON.parse(body);
    } catch {
      // Not JSON: refused below.
    }
    const fields = typeof parsed === "object" && parsed !== null && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null;
    if (!response.ok) {
      throw failureOf(response, fields ?? {});
    }
    // Only a document of the export's own format is saved.
    if (fields === null || typeof fields["export"] !== "string" || !fields["export"].startsWith("hodor.personal_data.")) {
      throw new Failure(null, response.status);
    }
    return body;
  }

  /** How many days the tenant waits before deleting an account its person asked to delete. */
  async deletionGrace(): Promise<number> {
    const reply = await this.#send("GET", "/deletion");
    const days = reply.body["grace_days"];
    if (typeof days !== "number" || !Number.isInteger(days) || days < 0 || days > MOST_GRACE_DAYS) {
      throw new Failure(null, reply.status);
    }
    return days;
  }

  /**
   * Asks for the account's deletion, with the word the person typed, and
   * answers when it is due. Every session of the person ends, this one
   * included. Needs `session()` to have answered first.
   */
  async requestDeletion(confirmation: string): Promise<string> {
    const reply = await this.#send("POST", "/deletion", { confirmation });
    this.#csrfToken = null;
    const due = text(reply.body["due_at"]);
    if (due === null || Number.isNaN(Date.parse(due))) {
      throw new Failure(null, reply.status);
    }
    return due;
  }

  /** The person's second factors. */
  async factors(): Promise<Factors> {
    const reply = await this.#send("GET", "/factors");
    const application = reply.body["authenticator_application"];
    const hotp = reply.body["hotp"];
    const phone = reply.body["phone_number"];
    const phoneFields = typeof phone === "object" && phone !== null ? (phone as Record<string, unknown>) : null;
    const hint = phoneFields === null ? null : text(phoneFields["hint"]);
    const offered = reply.body["phone_numbers"];
    const codes = reply.body["recovery_codes"];
    const remaining =
      typeof codes === "object" && codes !== null ? (codes as Record<string, unknown>)["remaining"] : null;
    const keys = Array.isArray(reply.body["keys"]) ? reply.body["keys"] : [];
    return {
      authenticatorApplication:
        typeof application === "object" && application !== null
          ? { inUse: (application as Record<string, unknown>)["in_use"] === true }
          : null,
      hotp:
        typeof hotp === "object" && hotp !== null ? { inUse: (hotp as Record<string, unknown>)["in_use"] === true } : null,
      phoneNumber:
        phoneFields !== null && hint !== null ? { hint, secondFactor: phoneFields["second_factor"] === true } : null,
      phoneNumbersOffered: typeof offered === "boolean" ? offered : null,
      keys: keys.flatMap((key: unknown) => keyOf(key) ?? []),
      recoveryCodesRemaining: typeof remaining === "number" ? remaining : 0,
      secondFactorRequired: reply.body["second_factor_required"] === true,
      recentSignInUntil: text(reply.body["recent_sign_in_until"]),
    };
  }

  /** Begins setting up an authenticator application. The secret is given once. */
  async beginAuthenticatorApplication(): Promise<Enrollment> {
    const reply = await this.#send("POST", "/factors/authenticator-application");
    const secret = text(reply.body["secret"]);
    const uri = text(reply.body["uri"]);
    if (secret === null || uri === null) {
      throw new Failure(null, reply.status);
    }
    return { secret, uri };
  }

  /** Confirms the application with a code it shows. Answers new recovery codes, when it is the first factor. */
  async confirmAuthenticatorApplication(code: string): Promise<string[] | null> {
    const reply = await this.#send("POST", "/factors/authenticator-application/confirmation", { code });
    return codesOf(reply.body);
  }

  async removeAuthenticatorApplication(): Promise<void> {
    await this.#send("DELETE", "/factors/authenticator-application");
  }

  /** Begins setting up an HOTP token. The secret is given once. */
  async beginHotp(): Promise<Enrollment> {
    const reply = await this.#send("POST", "/factors/hotp");
    const secret = text(reply.body["secret"]);
    const uri = text(reply.body["uri"]);
    if (secret === null || uri === null) {
      throw new Failure(null, reply.status);
    }
    return { secret, uri };
  }

  /** Puts the token in use with the first code it shows. Answers new recovery codes, when it is the first factor. */
  async confirmHotp(code: string): Promise<string[] | null> {
    const reply = await this.#send("POST", "/factors/hotp/confirmation", { code });
    return codesOf(reply.body);
  }

  /** Brings back a token pressed too often away from Hodor, with two codes it showed one after the other. */
  async resynchronizeHotp(code: string, nextCode: string): Promise<void> {
    await this.#send("POST", "/factors/hotp/resynchronization", { code, next_code: nextCode });
  }

  async removeHotp(): Promise<void> {
    await this.#send("DELETE", "/factors/hotp");
  }

  /** Texts a code to a number the person wants to add. The answer is the same whoever holds the number. */
  async askToAddPhoneNumber(phoneNumber: string, locale: string): Promise<void> {
    await this.#send("POST", "/phone-number", { phone_number: phoneNumber, locale });
  }

  /** Makes the number the person's, with the code texted to it. */
  async confirmPhoneNumber(code: string): Promise<AddedPhoneNumber> {
    const reply = await this.#send("POST", "/phone-number/confirmation", { code });
    const phoneNumber = text(reply.body["phone_number"]);
    if (phoneNumber === null) {
      throw new Failure(null, reply.status);
    }
    const codes = codesOf(reply.body);
    return {
      phoneNumber,
      secondFactor: reply.body["second_factor"] === true,
      recoveryCodes: codes !== null && codes.length > 0 ? codes : null,
    };
  }

  async removePhoneNumber(): Promise<void> {
    await this.#send("DELETE", "/phone-number");
  }

  /** Begins registering a security key, or a passkey. */
  async beginKey(passkey: boolean): Promise<BegunKey> {
    const reply = await this.#send("POST", "/webauthn/registrations", { passkey });
    const registrationId = text(reply.body["registration_id"]);
    const publicKey = reply.body["public_key"];
    if (registrationId === null || typeof publicKey !== "object" || publicKey === null) {
      throw new Failure(null, reply.status);
    }
    return { registrationId, publicKey: publicKey as Record<string, unknown> };
  }

  /** Finishes registering it. Answers new recovery codes, when it is the first factor. */
  async finishKey(registrationId: string, registration: KeyRegistration, name: string): Promise<string[] | null> {
    const named = name.trim();
    const reply = await this.#send("POST", `/webauthn/registrations/${encodeURIComponent(registrationId)}`, {
      ...registration,
      ...(named === "" ? {} : { name: named }),
    });
    return codesOf(reply.body);
  }

  async renameKey(id: string, name: string): Promise<Key> {
    const reply = await this.#send("PATCH", `/factors/keys/${encodeURIComponent(id)}`, { name });
    const key = keyOf(reply.body);
    if (key === null) {
      throw new Failure(null, reply.status);
    }
    return key;
  }

  async removeKey(id: string): Promise<void> {
    await this.#send("DELETE", `/factors/keys/${encodeURIComponent(id)}`);
  }

  /** A new set of recovery codes in place of the old one, shown once. */
  async generateRecoveryCodes(): Promise<string[]> {
    const reply = await this.#send("POST", "/factors/recovery-codes");
    const codes = codesOf(reply.body);
    if (codes === null) {
      throw new Failure(null, reply.status);
    }
    return codes;
  }
}
