import { describe, expect, it } from "vitest";
import { accountPath, isIdentifier, isWholeNumber, pathOf, placeOf, securityPath, signInPath } from "./address";

const ID = "0193f1c2-0000-7000-8000-000000000001";

describe("placeOf", () => {
  it("reads the tenant and the screen from the address", () => {
    expect(placeOf("/tenants/acme/console")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: { name: "home" } });
    expect(placeOf("/tenants/acme/console/")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: { name: "home" } });
    expect(placeOf("/tenants/acme/console/users")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: { name: "users" } });
    expect(placeOf(`/tenants/acme/console/users/${ID}`)).toEqual({ tenant: "acme", base: "/tenants/acme", screen: { name: "user", id: ID } });
    expect(placeOf("/tenants/acme/console/audit")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: { name: "audit" } });
    expect(placeOf("/tenants/acme/console/audit/42")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: { name: "auditRecord", number: "42" } });
    expect(placeOf("/tenants/acme/console/posture")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: { name: "posture" } });
    expect(placeOf("/tenants/acme/console/identity-providers")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: { name: "providers" } });
    expect(placeOf(`/tenants/acme/console/identity-providers/${ID}`)).toEqual({
      tenant: "acme",
      base: "/tenants/acme",
      screen: { name: "provider", id: ID },
    });
    expect(placeOf(`/tenants/acme/console/service-accounts/${ID}`)).toEqual({
      tenant: "acme",
      base: "/tenants/acme",
      screen: { name: "serviceAccount", id: ID },
    });
    expect(placeOf(`/tenants/acme/console/agents/${ID}`)).toEqual({ tenant: "acme", base: "/tenants/acme", screen: { name: "agent", id: ID } });
    expect(placeOf(`/tenants/acme/console/webhooks/${ID}`)).toEqual({ tenant: "acme", base: "/tenants/acme", screen: { name: "webhook", id: ID } });
    expect(placeOf("/tenants/acme/console/trust-domains")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: { name: "trustDomains" } });
    expect(placeOf(`/tenants/acme/console/trust-domains/${ID}`)).toEqual({
      tenant: "acme",
      base: "/tenants/acme",
      screen: { name: "trustDomain", id: ID },
    });
    expect(placeOf("/tenants/acme/console/oauth-settings")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: { name: "oauthSettings" } });
    expect(placeOf("/tenants/acme/console/client-registration")).toEqual({
      tenant: "acme",
      base: "/tenants/acme",
      screen: { name: "clientRegistration" },
    });
    expect(placeOf(`/tenants/acme/console/resource-servers/${ID}`)).toEqual({
      tenant: "acme",
      base: "/tenants/acme",
      screen: { name: "resourceServer", id: ID },
    });
    expect(placeOf("/tenants/acme/console/policies")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: { name: "policies" } });
    expect(placeOf("/tenants/acme/console/policies/12")).toEqual({
      tenant: "acme",
      base: "/tenants/acme",
      screen: { name: "policyVersion", number: "12" },
    });
    expect(placeOf("/tenants/acme/console/decisions")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: { name: "decisions" } });
  });

  it("names no screen for an address of the console that has none", () => {
    expect(placeOf("/tenants/acme/console/no-such-screen")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: null });
    expect(placeOf("/tenants/acme/console/users/not-an-identifier")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: null });
    expect(placeOf(`/tenants/acme/console/users/${ID}/more`)).toEqual({ tenant: "acme", base: "/tenants/acme", screen: null });
    expect(placeOf("/tenants/acme/console/groups/finance")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: null });
    expect(placeOf(`/tenants/acme/console/organizations/${ID}/units`)).toEqual({ tenant: "acme", base: "/tenants/acme", screen: null });
    expect(placeOf(`/tenants/acme/console/service-accounts/${ID}/api-keys`)).toEqual({ tenant: "acme", base: "/tenants/acme", screen: null });
    expect(placeOf("/tenants/acme/console/agents/helper")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: null });
    expect(placeOf("/tenants/acme/console/webhook-endpoints")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: null });
    expect(placeOf("/tenants/acme/console/trust-domains/cluster.local")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: null });
    expect(placeOf(`/tenants/acme/console/trust-domains/${ID}/bundle`)).toEqual({ tenant: "acme", base: "/tenants/acme", screen: null });
    // A policy version is named by its number, never 0 nor with a leading zero.
    expect(placeOf("/tenants/acme/console/policies/0")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: null });
    expect(placeOf("/tenants/acme/console/policies/012")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: null });
    expect(placeOf("/tenants/acme/console/policies/draft")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: null });
    expect(placeOf("/tenants/acme/console/flow/versions/0")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: null });
    expect(placeOf("/console/flow/versions/5", "id.example.com")).toEqual({
      tenant: "id.example.com",
      base: "",
      screen: { name: "flowVersion", number: "5" },
    });
    expect(placeOf("/tenants/acme/console/resource-servers/https%3A%2F%2Fapi")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: null });
    expect(placeOf("/tenants/acme/console/posture/findings")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: null });
    expect(placeOf("/tenants/acme/console/audit/042")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: null });
    expect(placeOf("/tenants/acme/console/audit/-1")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: null });
  });

  it("is not the console's when the address is elsewhere", () => {
    expect(placeOf("/tenants/acme/account")).toBeNull();
    expect(placeOf("/console")).toBeNull();
    expect(placeOf("/tenants/Not A Tenant/console")).toBeNull();
  });
});

describe("a tenant's own host", () => {
  it("reads the screen from the path without the prefix, the tenant being the host", () => {
    expect(placeOf("/console", "login.acme.example")).toEqual({
      tenant: "login.acme.example",
      base: "",
      screen: { name: "home" },
    });
    expect(placeOf(`/console/users/${ID}`, "login.acme.example")).toEqual({
      tenant: "login.acme.example",
      base: "",
      screen: { name: "user", id: ID },
    });
    expect(placeOf("/console/domains", "login.acme.example")?.screen).toEqual({ name: "domains" });
    expect(placeOf("/account", "login.acme.example")).toBeNull();
  });

  it("writes every address without the prefix", () => {
    expect(pathOf("", { name: "domains" })).toBe("/console/domains");
    expect(pathOf("", { name: "home" })).toBe("/console");
    expect(signInPath("")).toBe("/account/sign-in");
    expect(accountPath("")).toBe("/account");
    expect(securityPath("")).toBe("/account/security");
  });
});

describe("a number in the address", () => {
  it("is taken from one digit up to the largest signed 64-bit integer, and kept as the text written", () => {
    expect(isWholeNumber("1")).toBe(true);
    expect(isWholeNumber("9")).toBe(true);
    expect(isWholeNumber("1000000000")).toBe(true);
    expect(isWholeNumber("9223372036854775807")).toBe(true);
    // Past 2^53 a JavaScript number would round it: the address keeps every digit.
    expect(placeOf("/tenants/acme/console/audit/9223372036854775807")).toEqual({
      tenant: "acme",
      base: "/tenants/acme",
      screen: { name: "auditRecord", number: "9223372036854775807" },
    });
    expect(placeOf("/tenants/acme/console/audit/9007199254740993")).toEqual({
      tenant: "acme",
      base: "/tenants/acme",
      screen: { name: "auditRecord", number: "9007199254740993" },
    });
    expect(placeOf("/tenants/acme/console/audit/1")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: { name: "auditRecord", number: "1" } });
  });

  it("is refused past the largest signed 64-bit integer, with a leading zero, or when it is not digits", () => {
    expect(isWholeNumber("9223372036854775808")).toBe(false);
    expect(isWholeNumber("9999999999999999999")).toBe(false);
    expect(isWholeNumber("10000000000000000000")).toBe(false);
    expect(isWholeNumber("0")).toBe(false);
    expect(isWholeNumber("07")).toBe(false);
    expect(isWholeNumber("")).toBe(false);
    expect(isWholeNumber("1e3")).toBe(false);
    expect(isWholeNumber("+1")).toBe(false);
    expect(placeOf("/tenants/acme/console/audit/9223372036854775808")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: null });
    expect(placeOf("/tenants/acme/console/audit/0042")).toEqual({ tenant: "acme", base: "/tenants/acme", screen: null });
  });
});

describe("pathOf", () => {
  it("writes the address placeOf reads", () => {
    const screens = [
      { name: "home" },
      { name: "users" },
      { name: "user", id: ID },
      { name: "audit" },
      { name: "providers" },
      { name: "provider", id: ID },
      { name: "groups" },
      { name: "oauthSettings" },
      { name: "clientRegistration" },
      { name: "resourceServer", id: ID },
      { name: "policies" },
      { name: "policyVersion", number: "7" },
      { name: "decisions" },
      { name: "group", id: ID },
      { name: "organizations" },
      { name: "organization", id: ID },
      { name: "serviceAccounts" },
      { name: "serviceAccount", id: ID },
      { name: "agents" },
      { name: "agent", id: ID },
      { name: "webhooks" },
      { name: "webhook", id: ID },
      { name: "trustDomains" },
      { name: "trustDomain", id: ID },
      { name: "posture" },
      { name: "auditRecord", number: "42" },
      { name: "auditRecord", number: "9223372036854775807" },
      { name: "flow" },
      { name: "flowVersion", number: "5" },
    ] as const;
    for (const screen of screens) {
      expect(placeOf(pathOf("/tenants/acme", screen))).toEqual({ tenant: "acme", base: "/tenants/acme", screen });
    }
  });
});

describe("isIdentifier", () => {
  it("knows the shape of an identifier", () => {
    expect(isIdentifier(ID)).toBe(true);
    expect(isIdentifier("ana@example.com")).toBe(false);
  });
});
