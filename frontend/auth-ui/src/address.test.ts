import { describe, expect, it } from "vitest";
import {
  continuationOf,
  continuesDevice,
  continuesLogout,
  deviceSignInPath,
  loginHintOf,
  noticeOf,
  pathOf,
  placeOf,
  providerAnswerOf,
  signedOutContinuation,
  signInAgainPath,
  tokenOf,
  uiLocalesOf,
  userCodeOf,
} from "./address";

describe("placeOf", () => {
  it("reads the tenant and the page from the path", () => {
    expect(placeOf("/tenants/acme/account/sign-in")).toEqual({ tenant: "acme", base: "/tenants/acme", page: "sign-in" });
    expect(placeOf("/tenants/acme-corp/account/reset-password")).toEqual({
      tenant: "acme-corp",
      base: "/tenants/acme-corp",
      page: "reset-password",
    });
  });

  it("takes /account, with or without a final slash, as the account page", () => {
    expect(placeOf("/tenants/acme/account")).toEqual({ tenant: "acme", base: "/tenants/acme", page: "account" });
    expect(placeOf("/tenants/acme/account/consent")).toEqual({ tenant: "acme", base: "/tenants/acme", page: "consent" });
    expect(placeOf("/tenants/acme/account/")).toEqual({ tenant: "acme", base: "/tenants/acme", page: "account" });
    expect(placeOf("/tenants/acme/account/sign-out")).toEqual({ tenant: "acme", base: "/tenants/acme", page: "sign-out" });
    expect(placeOf("/tenants/acme/account/sign-in-link")).toEqual({ tenant: "acme", base: "/tenants/acme", page: "sign-in-link" });
    expect(placeOf("/tenants/acme/account/signed-out")).toEqual({ tenant: "acme", base: "/tenants/acme", page: "signed-out" });
    expect(placeOf("/tenants/acme/account/confirm-email")).toEqual({ tenant: "acme", base: "/tenants/acme", page: "confirm-email" });
    expect(placeOf("/tenants/acme/account/sessions")).toEqual({ tenant: "acme", base: "/tenants/acme", page: "sessions" });
    expect(placeOf("/tenants/acme/account/identities")).toEqual({ tenant: "acme", base: "/tenants/acme", page: "identities" });
    expect(placeOf("/tenants/acme/account/data")).toEqual({ tenant: "acme", base: "/tenants/acme", page: "data" });
  });

  it("goes back to the sessions page after signing one application out, and nowhere it is not told", () => {
    expect(signedOutContinuation("?continue=sessions")).toBe("sessions");
    expect(signedOutContinuation("?continue=logout")).toBe("logout");
    for (const search of ["", "?continue=account", "?continue=%2Ftenants%2Facme%2Faccount%2Fsessions", "?next=sessions"]) {
      expect(signedOutContinuation(search), search).toBeNull();
    }
    expect(continuesLogout("?continue=sessions")).toBe(false);
  });

  it("goes on to the finish of a logout only when the address says so in its own words", () => {
    expect(continuesLogout("?continue=logout")).toBe(true);
    expect(continuesLogout("?continue=logout&ui_locales=pt-BR")).toBe(true);
    for (const search of ["", "?continue=authorization", "?continue=https%3A%2F%2Fevil.example.net", "?next=logout"]) {
      expect(continuesLogout(search), search).toBe(false);
    }
  });

  it("knows the tenant but no page for a name it does not have", () => {
    expect(placeOf("/tenants/acme/account/elsewhere")).toEqual({ tenant: "acme", base: "/tenants/acme", page: null });
    expect(placeOf("/tenants/acme/account/account")).toEqual({ tenant: "acme", base: "/tenants/acme", page: null });
  });

  it("refuses anything that is not a tenant's account path", () => {
    for (const path of ["/", "/tenants/acme", "/tenants/Acme/account", "/tenants/a/account", "/x/acme/account", "/tenants/acme/account/a/b"]) {
      expect(placeOf(path), path).toBeNull();
    }
  });
});

describe("a tenant's own host", () => {
  it("reads the page from the path without the prefix, the tenant being the host", () => {
    expect(placeOf("/account/sign-in", "login.acme.example")).toEqual({
      tenant: "login.acme.example",
      base: "",
      page: "sign-in",
    });
    expect(placeOf("/account", "login.acme.example")).toEqual({
      tenant: "login.acme.example",
      base: "",
      page: "account",
    });
    expect(placeOf("/account/providers/google/callback", "login.acme.example")).toEqual({
      tenant: "login.acme.example",
      base: "",
      page: "provider-callback",
      provider: "google",
    });
  });

  it("writes every path without the prefix", () => {
    expect(pathOf("", "sign-in", "registered")).toBe("/account/sign-in?notice=registered");
    expect(pathOf("", "account")).toBe("/account");
    expect(signInAgainPath("", "profile")).toBe("/account/sign-in?continue=profile");
    expect(deviceSignInPath("")).toBe("/account/sign-in?continue=device");
  });
});

describe("pathOf", () => {
  it("is what placeOf reads", () => {
    expect(pathOf("/tenants/acme", "sign-in")).toBe("/tenants/acme/account/sign-in");
    expect(pathOf("/tenants/acme", "account")).toBe("/tenants/acme/account");
    expect(pathOf("/tenants/acme", "sign-in", "registered")).toBe("/tenants/acme/account/sign-in?notice=registered");
  });
});

describe("noticeOf", () => {
  it("accepts only the notices the pages know", () => {
    expect(noticeOf("?notice=signed-out")).toBe("signed-out");
    expect(noticeOf("?notice=<script>")).toBeNull();
    expect(noticeOf("")).toBeNull();
  });
});

describe("tokenOf", () => {
  const token = "ab12".repeat(16);

  it("reads the token after the hash sign", () => {
    expect(tokenOf(`#token=${token}`)).toBe(token);
  });

  it("refuses what cannot be a token", () => {
    expect(tokenOf("")).toBeNull();
    expect(tokenOf("#token=")).toBeNull();
    expect(tokenOf("#token=not-hexadecimal")).toBeNull();
    expect(tokenOf(`#other=${token}`)).toBeNull();
  });
});

describe("the page a provider sends people back to", () => {
  it("is read from the path, with the provider's alias", () => {
    expect(placeOf("/tenants/acme/account/providers/google/callback")).toEqual({
      tenant: "acme",
      base: "/tenants/acme",
      page: "provider-callback",
      provider: "google",
    });
    expect(placeOf("/tenants/acme/account/providers/entra-id/callback/")?.provider).toBe("entra-id");
  });

  it("is no page when the alias could not be one", () => {
    for (const path of [
      "/tenants/acme/account/providers/Google/callback",
      "/tenants/acme/account/providers//callback",
      "/tenants/acme/account/providers/a/b/callback",
      "/tenants/acme/account/providers/google",
    ]) {
      expect(placeOf(path)?.page ?? null, path).toBeNull();
    }
  });

  it("reads what the provider put in the address", () => {
    const nothing = { code: null, state: null, error: null, binding: null, receipt: null };
    expect(providerAnswerOf("?code=abc&state=def")).toEqual({ ...nothing, code: "abc", state: "def" });
    expect(providerAnswerOf("?error=access_denied&state=def")).toEqual({
      ...nothing,
      state: "def",
      error: "access_denied",
    });
    expect(providerAnswerOf("")).toEqual(nothing);
    expect(providerAnswerOf("?binding=saml&state=def&receipt=ghi")).toEqual({
      ...nothing,
      state: "def",
      binding: "saml",
      receipt: "ghi",
    });
    expect(providerAnswerOf("?binding=form_post&state=def&receipt=ghi")).toEqual({
      ...nothing,
      state: "def",
      binding: "form_post",
      receipt: "ghi",
    });
    expect(providerAnswerOf("?binding=other&state=def").binding).toBeNull();
  });
});

describe("what an application asked of the sign-in", () => {
  it("reads the login hint, and nothing for an empty or long one", () => {
    expect(loginHintOf("?continue=authorization&login_hint=ana%40example.com")).toBe("ana@example.com");
    expect(loginHintOf("?continue=authorization")).toBeNull();
    expect(loginHintOf("?login_hint=%20")).toBeNull();
    expect(loginHintOf(`?login_hint=${"a".repeat(256)}`)).toBeNull();
  });

  it("reads the languages in the order they were asked for", () => {
    expect(uiLocalesOf("?ui_locales=pt-BR%20en")).toEqual(["pt-BR", "en"]);
    expect(uiLocalesOf("?ui_locales=pt-BR+en")).toEqual(["pt-BR", "en"]);
    expect(uiLocalesOf("?continue=authorization")).toEqual([]);
  });
});

describe("signing in again", () => {
  it("knows the security page and what a sign-in continues", () => {
    expect(placeOf("/tenants/acme/account/security")).toEqual({ tenant: "acme", base: "/tenants/acme", page: "security" });
    expect(continuationOf("?continue=authorization")).toBe("authorization");
    expect(continuationOf("?continue=security")).toBe("security");
    expect(continuationOf("?continue=account")).toBe("account");
    expect(continuationOf("?continue=profile")).toBe("profile");
    expect(continuationOf("?continue=identities")).toBe("identities");
    expect(continuationOf("?continue=data")).toBe("data");
    expect(continuationOf("?continue=sessions")).toBeNull();
    expect(continuationOf("?continue=https://elsewhere.example")).toBeNull();
    expect(continuationOf("")).toBeNull();
    expect(signInAgainPath("/tenants/acme")).toBe("/tenants/acme/account/sign-in?continue=security");
    expect(signInAgainPath("/tenants/acme", "profile")).toBe("/tenants/acme/account/sign-in?continue=profile");
    expect(signInAgainPath("/tenants/acme", "identities")).toBe("/tenants/acme/account/sign-in?continue=identities");
    expect(signInAgainPath("/tenants/acme", "data")).toBe("/tenants/acme/account/sign-in?continue=data");
  });
});

describe("the device page", () => {
  it("is a page of its own, signed in to and come back to", () => {
    expect(placeOf("/tenants/acme/account/device")).toEqual({ tenant: "acme", base: "/tenants/acme", page: "device" });
    expect(pathOf("/tenants/acme", "device")).toBe("/tenants/acme/account/device");
    expect(deviceSignInPath("/tenants/acme")).toBe("/tenants/acme/account/sign-in?continue=device");
    expect(continuesDevice("?continue=device")).toBe(true);
    expect(continuesDevice("?continue=account")).toBe(false);
    // Coming back to the device page asks for no new sign-in.
    expect(continuationOf("?continue=device")).toBeNull();
  });

  it("fills the field with a code from its address, and with nothing that cannot be one", () => {
    expect(userCodeOf("?user_code=WDJB-MJHT")).toBe("WDJB-MJHT");
    expect(userCodeOf("?user_code=wdjb%20mjht")).toBe("wdjb mjht");
    expect(userCodeOf("?user_code=<script>")).toBeNull();
    expect(userCodeOf(`?user_code=${"A".repeat(65)}`)).toBeNull();
    expect(userCodeOf("?user_code=")).toBeNull();
    expect(userCodeOf("")).toBeNull();
  });
});
