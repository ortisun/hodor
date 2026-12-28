import type { NoticeName, PageName } from "../address";
import { type AskedScope, type Client, Failure } from "../client";
import type { Messages } from "../messages";

/** What every page is given. */
export interface PageProps {
  /** What names the tenant until its brand is read: its slug, or its host. */
  tenant: string;
  /** What every path of the tenant starts with: `/tenants/{slug}`, or nothing on its own host. */
  base: string;
  client: Client;
  text: Messages;
  /** Sends the person to another page of the tenant. */
  go: (page: PageName, notice?: NoticeName) => void;
  /** Sends the browser to another site: an identity provider. */
  leave: (url: string) => void;
  /** The path of another page of the tenant, for links. */
  path: (page: PageName) => string;
}

/** The key of an authenticator application in groups of four, as people type it. */
export function grouped(secret: string): string {
  return secret.replace(/(.{4})/g, "$1 ").trim();
}

/** Anything thrown that is not a failure of a request is shown as "something went wrong". */
export function asFailure(thrown: unknown): Failure {
  return thrown instanceof Failure ? thrown : new Failure(null, 500);
}

/** What a scope lets the application do, in the person's language. */
export function wordsFor(scope: AskedScope, text: Messages): string {
  if (scope.kind === "resource") {
    return text.consentScopeOfResource(scope.description, scope.resourceServer);
  }
  switch (scope.scope) {
    case "openid":
      return text.consentScopeOpenid;
    case "profile":
      return text.consentScopeProfile;
    case "email":
      return text.consentScopeEmail;
    case "address":
      return text.consentScopeAddress;
    case "phone":
      return text.consentScopePhone;
    case "groups":
      return text.consentScopeGroups;
    default:
      return scope.scope;
  }
}
