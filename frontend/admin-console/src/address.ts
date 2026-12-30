// Where the console is, read from the address. The tenant is part of
// every address of the console: a tab never changes tenant on its own. On
// the installation's address it is named by `/tenants/{slug}`; on the tenant's
// own host by the host alone, where every path is the same without the
// prefix. See docs/architecture/admin-console.md.

/**
 * The addresses of the console's screens, under `/tenants/{tenant}/console`:
 * the screen's name and the parts of its address, `{id}` for an
 * identifier and `{number}` for a whole number, kept as the text the
 * address wrote: an audit record's sequence may be past what a JavaScript
 * number holds exactly. A new screen adds a line
 * here, a component in `screens/registry.tsx` and, when the navigation
 * shows it, an entry of `SECTIONS` in `App.tsx`. See
 * docs/architecture/admin-console.md, "How a screen is built".
 */
const ADDRESSES = {
  home: "",
  posture: "posture",
  users: "users",
  user: "users/{id}",
  audit: "audit",
  auditRecord: "audit/{number}",
  providers: "identity-providers",
  provider: "identity-providers/{id}",
  applications: "applications",
  application: "applications/{id}",
  client: "clients/{id}",
  oauthSettings: "oauth-settings",
  clientRegistration: "client-registration",
  authorization: "authorization",
  resourceServer: "resource-servers/{id}",
  policies: "policies",
  policyVersion: "policies/{number}",
  decisions: "decisions",
  groups: "groups",
  group: "groups/{id}",
  organizations: "organizations",
  organization: "organizations/{id}",
  serviceAccounts: "service-accounts",
  serviceAccount: "service-accounts/{id}",
  agents: "agents",
  agent: "agents/{id}",
  webhooks: "webhooks",
  webhook: "webhooks/{id}",
  alerts: "alerts",
  auditStreams: "audit-streams",
  auditStream: "audit-streams/{id}",
  trustDomains: "trust-domains",
  trustDomain: "trust-domains/{id}",
  customAttributes: "custom-attributes",
  breakGlassAccounts: "break-glass-accounts",
  clientCertificateAuthorities: "client-certificate-authorities",
  keys: "keys",
  certificateAuthority: "certificate-authority",
  supportGrants: "support-grants",
  settings: "settings",
  routingRules: "routing-rules",
  routingRule: "routing-rules/{id}",
  flow: "flow",
  flowVersion: "flow/versions/{number}",
  domains: "domains",
  domain: "domains/{id}",
  messages: "messages",
} as const;

type Addresses = typeof ADDRESSES;
type Named<Name extends keyof Addresses> = Addresses[Name] extends `${string}{id}`
  ? { name: Name; id: string }
  : Addresses[Name] extends `${string}{number}`
    ? { name: Name; number: string }
    : { name: Name };

/** A screen of the console, with the identifier or the number its address names. */
export type Screen = { [Name in keyof Addresses]: Named<Name> }[keyof Addresses];

export interface Place {
  /** What names the tenant: its slug, or the host on the tenant's own host. */
  tenant: string;
  /** What every path of the tenant starts with: `/tenants/{slug}`, or nothing on the tenant's own host. */
  base: string;
  /** `null` when the address is under the console and names no screen it has. */
  screen: Screen | null;
}

const TENANT = /^[a-z0-9][a-z0-9-]*$/;
const IDENTIFIER = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NUMBER = /^[1-9][0-9]{0,18}$/;
/** The largest whole number the server takes in an address: the largest signed 64-bit integer. */
const LARGEST = "9223372036854775807";

/**
 * Whether a text is a whole number the server takes in an address: 1 to
 * 19 digits, no leading zero, and not past the largest signed 64-bit
 * integer. It is compared as text, never turned into a JavaScript number,
 * which is exact only up to 2^53.
 */
export function isWholeNumber(text: string): boolean {
  return NUMBER.test(text) && (text.length < LARGEST.length || text <= LARGEST);
}

/** Whether a text has the shape of an identifier, such as a user's. */
export function isIdentifier(text: string): boolean {
  return IDENTIFIER.test(text);
}

/**
 * The tenant and the screen an address names; `null` when it is not the
 * console's. On the tenant's own host `hostname`, the server resolved the
 * tenant from it, and the address starts with `/console`.
 */
export function placeOf(pathname: string, hostname = ""): Place | null {
  const parts = pathname.split("/").filter((part) => part !== "");
  if (parts[0] === "console" && hostname !== "") {
    return { tenant: hostname, base: "", screen: screenOf(parts.slice(1)) };
  }
  const [prefix, tenant, console, ...rest] = parts;
  if (prefix !== "tenants" || tenant === undefined || !TENANT.test(tenant) || console !== "console") {
    return null;
  }
  return { tenant, base: `/tenants/${tenant}`, screen: screenOf(rest) };
}

function screenOf(rest: string[]): Screen | null {
  for (const [name, address] of Object.entries(ADDRESSES)) {
    const expected = address === "" ? [] : address.split("/");
    if (expected.length !== rest.length) {
      continue;
    }
    let found: Record<string, unknown> | null = { name };
    expected.forEach((part, index) => {
      const given = rest[index] ?? "";
      if (found === null) {
        return;
      }
      if (part === "{id}") {
        found = isIdentifier(given) ? { ...found, id: given.toLowerCase() } : null;
      } else if (part === "{number}") {
        found = isWholeNumber(given) ? { ...found, number: given } : null;
      } else if (part !== given) {
        found = null;
      }
    });
    if (found !== null) {
      return found as unknown as Screen;
    }
  }
  return null;
}

/** The address of a screen of the console of the tenant whose paths start with `base`. */
export function pathOf(base: string, screen: Screen): string {
  const address: string = ADDRESSES[screen.name];
  const filled = address
    .replace("{id}", "id" in screen ? screen.id : "")
    .replace("{number}", "number" in screen ? screen.number : "");
  return filled === "" ? `${base}/console` : `${base}/console/${filled}`;
}

/** Where a person signs in, and where they land when they have no access here. */
export function signInPath(base: string): string {
  return `${base}/account/sign-in`;
}

export function accountPath(base: string): string {
  return `${base}/account`;
}

/** Where a person adds a security key or a passkey, which a tenant may require of its administrators. */
export function securityPath(base: string): string {
  return `${base}/account/security`;
}
