// Where a page is: which tenant, which page. The tenant comes from the
// address and from nothing else, as on the server: from `/tenants/{slug}` on the
// installation's address, from the host on the tenant's own host, where
// every path is the same without `/tenants/{slug}`. See
// docs/architecture/hosted-pages.md, "The pages".

export const PAGES = [
  "sign-in",
  "register",
  "complete-registration",
  "recover",
  "reset-password",
  "consent",
  "account",
  "sign-out",
  "security",
  "profile",
  "attributes",
  "accept-invitation",
  "sign-in-link",
  "signed-out",
  "confirm-email",
  "sessions",
  "identities",
  "data",
  "device",
] as const;

export type PageName = (typeof PAGES)[number];

/** Something to tell the person on the page they are sent to. */
export const NOTICES = [
  "registered",
  "password-changed",
  "signed-out",
  "provider-refused",
  "provider-cancelled",
  "application-signed-out",
  "identity-linked",
  "identity-already-linked",
  "link-refused",
] as const;

export type NoticeName = (typeof NOTICES)[number];

export interface Place {
  /** What names the tenant until its brand is read: its slug, or the host on the tenant's own host. */
  tenant: string;
  /**
   * What every path of the tenant starts with at this address, its base:
   * `/tenants/{slug}` on the installation's address, nothing on the tenant's own
   * host.
   */
  base: string;
  /** `null` when the address is under `/account` but names no page. */
  page: PageName | "provider-callback" | null;
  /** The alias of the identity provider, on the page it sends people back to. */
  provider?: string;
}

const CALLBACK = /^(?:\/tenants\/([a-z0-9][a-z0-9-]{1,62}))?\/account\/providers\/([a-z0-9][a-z0-9-]{1,31})\/callback\/?$/;

const PATH = /^(?:\/tenants\/([a-z0-9][a-z0-9-]{1,62}))?\/account(?:\/([a-z-]+))?\/?$/;

/**
 * Reads the tenant and the page from a path such as `/tenants/acme/account/sign-in`
 * on the installation's address, or `/account/sign-in` on the tenant's own
 * host `hostname`, which the server resolved the tenant from.
 */
export function placeOf(pathname: string, hostname = ""): Place | null {
  const named = (slug: string | undefined) =>
    slug === undefined ? { tenant: hostname, base: "" } : { tenant: slug, base: `/tenants/${slug}` };
  const back = CALLBACK.exec(pathname);
  if (back?.[2] !== undefined) {
    return { ...named(back[1]), page: "provider-callback", provider: back[2] };
  }
  const match = PATH.exec(pathname);
  if (!match) {
    return null;
  }
  const [, slug, name] = match;
  if (name === undefined) {
    return { ...named(slug), page: "account" };
  }
  const page = PAGES.find((known) => known === name && known !== "account");
  return { ...named(slug), page: page ?? null };
}

/** The path of a page of the tenant whose paths start with `base`. */
export function pathOf(base: string, page: PageName, notice?: NoticeName): string {
  const path = page === "account" ? `${base}/account` : `${base}/account/${page}`;
  return notice ? `${path}?notice=${notice}` : path;
}

/** The notice named in a query string, if it is one the pages know. */
export function noticeOf(search: string): NoticeName | null {
  const named = new URLSearchParams(search).get("notice");
  return NOTICES.find((known) => known === named) ?? null;
}

/** A page that asks the person to sign in again for a change, and is come back to. */
export type SignInAgainFor = "security" | "profile" | "identities" | "data";

/**
 * What a sign-in started from this address continues: an application's
 * request, a change on the security, profile, linked identities or data
 * page that needs the person to sign in again, or an approval on the account
 * page that needs more than the session has. Either way the person signs
 * in even when they are signed in already.
 */
export function continuationOf(search: string): "authorization" | SignInAgainFor | "account" | null {
  const named = new URLSearchParams(search).get("continue");
  const known = ["authorization", "security", "profile", "identities", "data", "account"] as const;
  return known.find((each) => each === named) ?? null;
}

/** Whether a sign-in started from this address goes back to the device page. */
export function continuesDevice(search: string): boolean {
  return new URLSearchParams(search).get("continue") === "device";
}

/** Where the device page sends a person who is not signed in. */
export function deviceSignInPath(base: string): string {
  return `${base}/account/sign-in?continue=device`;
}

/**
 * The code a device's `verification_uri_complete` carries, when it could
 * be one: at most 64 characters of letters, hyphens and spaces. The server
 * reads it; the page only fills the field in with it.
 */
export function userCodeOf(search: string): string | null {
  const code = new URLSearchParams(search).get("user_code");
  return code !== null && /^[A-Za-z -]{1,64}$/.test(code) ? code : null;
}

/**
 * Where the signed-out page goes on to, other than the sign-in page: the
 * finish of an application's request to sign out, or back to the sessions
 * page after one application was signed out of this browser's session. It
 * names one of Hodor's own places, never an address.
 */
export function signedOutContinuation(search: string): "logout" | "sessions" | null {
  const named = new URLSearchParams(search).get("continue");
  return named === "logout" || named === "sessions" ? named : null;
}

/**
 * Whether the signed-out page goes on to the finish of an application's
 * request to sign out, rather than to the sign-in page.
 */
export function continuesLogout(search: string): boolean {
  return signedOutContinuation(search) === "logout";
}

/**
 * Whether the address says that an application's request waits for this
 * sign-in, so that the person signs in even when they are signed in already.
 */
export function continuesAuthorization(search: string): boolean {
  return continuationOf(search) === "authorization";
}

/**
 * The sign-in page that signs the person in again and comes back to the
 * page that asked: the security, the profile, the linked identities or the
 * data page.
 */
export function signInAgainPath(base: string, back: SignInAgainFor = "security"): string {
  return `${base}/account/sign-in?continue=${back}`;
}

/**
 * The identifier an application suggested with `login_hint`, if any. A
 * hint fills the field in; the person can change it.
 */
export function loginHintOf(search: string): string | null {
  const hint = new URLSearchParams(search).get("login_hint");
  return hint !== null && hint.trim() !== "" && hint.length <= 255 ? hint : null;
}

const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/**
 * The domain of the person's organization an application named with
 * `domain_hint`, written as the names of verified domains are: trimmed,
 * lowercased, without a final dot. A hint that is not a domain name, at
 * most 253 characters of at least two labels of letters, digits and
 * hyphens whose last is not digits alone, is ignored. See
 * docs/architecture/hosted-pages.md, "Being sent to one's organization's
 * provider".
 */
export function domainHintOf(search: string): string | null {
  const hint = new URLSearchParams(search).get("domain_hint");
  if (hint === null || hint.length > 255) {
    return null;
  }
  const name = hint.trim().toLowerCase().replace(/\.$/, "");
  const labels = name.split(".");
  const last = labels[labels.length - 1] ?? "";
  if (name.length > 253 || labels.length < 2 || !labels.every((label) => DOMAIN_LABEL.test(label))) {
    return null;
  }
  return /^[0-9]+$/.test(last) ? null : name;
}

/**
 * The languages an application asked for with `ui_locales`, in its order:
 * language tags separated by spaces.
 */
export function uiLocalesOf(search: string): string[] {
  const locales = new URLSearchParams(search).get("ui_locales");
  return locales === null ? [] : locales.split(" ").filter((tag) => tag !== "");
}

/**
 * The token of a link from a message. It comes after `#`, which a browser
 * never sends to a server.
 */
export function tokenOf(hash: string): string | null {
  const token = new URLSearchParams(hash.replace(/^#/, "")).get("token");
  return token && /^[0-9a-f]{16,128}$/.test(token) ? token : null;
}

/** What an identity provider put in the address when it sent the person back. */
/** The state of a link starts with this, so that the provider's one callback page tells it from a sign-in's. */
export const LINK_MARK = "link-";

export interface ProviderAnswer {
  code: string | null;
  state: string | null;
  /** The provider's own word for why it sent no code, such as `access_denied`. */
  error: string | null;
  /**
   * `saml` when a SAML identity provider's response was posted to Hodor,
   * `form_post` when Apple's answer was, which sent the browser here with
   * the state and a receipt instead of a code.
   */
  binding: "saml" | "form_post" | null;
  /** What Hodor gave the browser that carried a posted answer. */
  receipt: string | null;
}

/** The bindings of an answer posted to Hodor; any other word is none. */
function bindingOf(word: string | null): ProviderAnswer["binding"] {
  return word === "saml" || word === "form_post" ? word : null;
}

export function providerAnswerOf(search: string): ProviderAnswer {
  const query = new URLSearchParams(search);
  return {
    code: query.get("code"),
    state: query.get("state"),
    error: query.get("error"),
    binding: bindingOf(query.get("binding")),
    receipt: query.get("receipt"),
  };
}
