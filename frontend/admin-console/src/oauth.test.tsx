import { cleanup, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { en } from "./messages/en";
import { show } from "./showing";
import { applicationBody, json, meBody, problem, tagged } from "./testing";

afterEach(cleanup);

const OUTSIDERS = "0193f1c2-0000-7000-8000-0000000000b2";
const TOKEN = "0193f4a0-0000-7000-8000-000000000071";
const ISSUER = "0193f4a0-0000-7000-8000-000000000072";
const APPLICATIONS = ["applications:read", "applications:write"];

const pushedBody = (more: Record<string, unknown> = {}) => ({ lifetime_seconds: 60, required: false, ...more });
const backchannelBody = (more: Record<string, unknown> = {}) => ({
  enabled: false,
  lifetime_seconds: 120,
  interval_seconds: 5,
  approval_assurance: "multi_factor",
  email: false,
  device_service_assurance: null,
  ...more,
});

/** The four settings of the OAuth settings screen, each read with its tag. */
const settings = () => ({
  "GET /console/api/me": [json(200, meBody())],
  "GET /console/api/pushed-authorization-requests": [tagged(200, pushedBody(), "pushed-1")],
  "GET /console/api/dpop": [tagged(200, { nonces_required: false }, "dpop-1")],
  "GET /console/api/session-management": [tagged(200, { enabled: false }, "session-1")],
  "GET /console/api/backchannel-authentication": [tagged(200, backchannelBody(), "backchannel-1")],
});

const registrationBody = (more: Record<string, unknown> = {}) => ({
  enabled: false,
  application_id: null,
  ways: ["initial_access_token"],
  max_clients: 100,
  policy: {
    grant_types: ["authorization_code"],
    response_types: ["code"],
    scopes: ["openid", "profile", "email"],
    token_endpoint_auth_methods: ["client_secret_basic", "private_key_jwt"],
    subject_types: ["public"],
    hosts: null,
    confidential_clients_without_pkce: false,
  },
  updated_at: null,
  ...more,
});

const tokenBody = (more: Record<string, unknown> = {}) => ({
  id: TOKEN,
  name: "Partner developers",
  hint: "…3f9a",
  status: "active",
  max_registrations: 5,
  registrations: 2,
  created_at: "2026-11-22T14:03:11Z",
  expires_at: "2026-11-29T14:03:11Z",
  last_used_at: null,
  revoked_at: null,
  ...more,
});

const issuerBody = (more: Record<string, unknown> = {}) => ({
  id: ISSUER,
  issuer: "https://statements.example.com",
  name: "Example federation",
  keys: [],
  jwks_uri: "https://statements.example.com/keys",
  created_at: "2026-11-22T14:03:11Z",
  ...more,
});

/** The client registration screen, its settings off, with one token and one issuer. */
const registration = () => ({
  "GET /console/api/me": [json(200, meBody())],
  "GET /console/api/client-registration": [tagged(200, registrationBody(), "registration-1")],
  "GET /console/api/applications?limit=100": [
    json(200, {
      items: [applicationBody(), applicationBody({ id: OUTSIDERS, name: "Partner apps", first_party: false })],
    }),
  ],
  "GET /console/api/client-registration/initial-access-tokens": [json(200, { items: [tokenBody()] })],
  "GET /console/api/client-registration/software-statement-issuers": [json(200, { items: [issuerBody()] })],
});

describe("the navigation", () => {
  it("shows the tenant's OAuth settings and client registration under Access", async () => {
    show("/tenants/acme/console/oauth-settings", { ...settings(), "GET /console/api/me": [json(200, meBody(APPLICATIONS))] });
    const settingsLink = await screen.findByRole("link", { name: en.oauthSettings });
    expect(settingsLink.getAttribute("href")).toBe("/tenants/acme/console/oauth-settings");
    expect(screen.getByRole("link", { name: en.clientRegistration }).getAttribute("href")).toBe(
      "/tenants/acme/console/client-registration",
    );
  });
});

describe("the tenant's OAuth settings", () => {
  it("shows each setting as the server has it", async () => {
    show("/tenants/acme/console/oauth-settings", settings());
    expect(await screen.findByRole("heading", { name: en.oauthPushedTitle })).toBeTruthy();
    expect(screen.getByRole("heading", { name: en.oauthDpopTitle })).toBeTruthy();
    expect(screen.getByRole("heading", { name: en.oauthSessionManagementTitle })).toBeTruthy();
    expect(screen.getByRole("heading", { name: en.oauthBackchannelTitle })).toBeTruthy();
    expect(await screen.findByText(en.oauthSeconds(60))).toBeTruthy();
    expect(await screen.findByText(en.oauthSeconds(120))).toBeTruthy();
    expect(screen.getByText(en.oauthAssurances["multi_factor"] ?? "")).toBeTruthy();
    expect(screen.getByText(en.oauthNoDeviceService)).toBeTruthy();
  });

  it("changes pushed requests at level 2, with the tenant typed and the tag of the read", async () => {
    const { sent, user } = show("/tenants/acme/console/oauth-settings", {
      ...settings(),
      "PUT /console/api/pushed-authorization-requests": [
        tagged(200, pushedBody({ lifetime_seconds: 90, required: true }), "pushed-2"),
      ],
    });
    const card = (await screen.findByRole("heading", { name: en.oauthPushedTitle })).closest("section");
    await user.click(await within(card as HTMLElement).findByRole("button", { name: en.oauthChange }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.level(2), { exact: false })).toBeTruthy();
    const lifetime = within(dialog).getByLabelText(en.oauthPushedLifetimeLabel);
    await user.clear(lifetime);
    await user.type(lifetime, "90");
    await user.click(within(dialog).getByRole("switch", { name: en.oauthPushedRequiredLabel }));
    const save = within(dialog).getByRole("button", { name: en.oauthSavePushed });
    expect(save.getAttribute("aria-disabled")).toBe("true");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(save);
    expect(await screen.findByText(en.oauthSeconds(90))).toBeTruthy();
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.path).toBe("/console/api/pushed-authorization-requests");
    expect(put?.body).toEqual({ lifetime_seconds: 90, required: true });
    expect(put?.ifMatch).toBe('"pushed-1"');
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("refuses a lifetime outside 10 to 600 seconds before sending it", async () => {
    const { sent, user } = show("/tenants/acme/console/oauth-settings", settings());
    const card = (await screen.findByRole("heading", { name: en.oauthPushedTitle })).closest("section");
    await user.click(await within(card as HTMLElement).findByRole("button", { name: en.oauthChange }));
    const dialog = await screen.findByRole("dialog");
    const lifetime = within(dialog).getByLabelText(en.oauthPushedLifetimeLabel);
    await user.clear(lifetime);
    await user.type(lifetime, "601");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    expect(within(dialog).getByRole("button", { name: en.oauthSavePushed }).getAttribute("aria-disabled")).toBe("true");
    expect(sent.some((request) => request.method === "PUT")).toBe(false);
  });

  it("changes session management at level 1, without typing", async () => {
    const { sent, user } = show("/tenants/acme/console/oauth-settings", {
      ...settings(),
      "PUT /console/api/session-management": [tagged(200, { enabled: true }, "session-2")],
    });
    const card = (await screen.findByRole("heading", { name: en.oauthSessionManagementTitle })).closest("section");
    await user.click(await within(card as HTMLElement).findByRole("button", { name: en.oauthChange }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByLabelText(en.typeToConfirm("acme"))).toBeNull();
    await user.click(within(dialog).getByRole("switch", { name: en.oauthSessionManagementLabel }));
    await user.click(within(dialog).getByRole("button", { name: en.oauthSaveSessionManagement }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.body).toEqual({ enabled: true });
    expect(put?.ifMatch).toBe('"session-1"');
  });

  it("changes backchannel authentication whole", async () => {
    const { sent, user } = show("/tenants/acme/console/oauth-settings", {
      ...settings(),
      "PUT /console/api/backchannel-authentication": [
        tagged(
          200,
          backchannelBody({ enabled: true, approval_assurance: "phishing_resistant", device_service_assurance: "multi_factor" }),
          "backchannel-2",
        ),
      ],
    });
    const card = (await screen.findByRole("heading", { name: en.oauthBackchannelTitle })).closest("section");
    await user.click(await within(card as HTMLElement).findByRole("button", { name: en.oauthChange }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("switch", { name: en.oauthBackchannelEnabledLabel }));
    await user.click(within(dialog).getByRole("combobox", { name: en.oauthApprovalAssuranceLabel }));
    await user.click(await screen.findByRole("option", { name: en.oauthAssurances["phishing_resistant"] }));
    await user.click(within(dialog).getByRole("combobox", { name: en.oauthDeviceServiceLabel }));
    await user.click(await screen.findByRole("option", { name: en.oauthAssurances["multi_factor"] }));
    await user.click(within(dialog).getByRole("switch", { name: en.oauthEmailLabel }));
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(within(dialog).getByRole("button", { name: en.oauthSaveBackchannel }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "PUT")?.body).toEqual({
      enabled: true,
      lifetime_seconds: 120,
      interval_seconds: 5,
      approval_assurance: "phishing_resistant",
      email: true,
      device_service_assurance: "multi_factor",
    });
  });

  it("says when someone changed a setting since the form opened, and shows the latest", async () => {
    const { sent, user } = show("/tenants/acme/console/oauth-settings", {
      ...settings(),
      "GET /console/api/dpop": [
        tagged(200, { nonces_required: false }, "dpop-1"),
        tagged(200, { nonces_required: true }, "dpop-2"),
      ],
      "PUT /console/api/dpop": [problem(412, "request.precondition_failed")],
    });
    const card = (await screen.findByRole("heading", { name: en.oauthDpopTitle })).closest("section") as HTMLElement;
    await user.click(await within(card).findByRole("button", { name: en.oauthChange }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("switch", { name: en.oauthDpopNoncesLabel }));
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(within(dialog).getByRole("button", { name: en.oauthSaveDpop }));
    expect(await within(dialog).findByText(en.changedSinceOpened)).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: en.showLatest }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(await within(card).findByText(en.oauthYes)).toBeTruthy();
    expect(sent.filter((request) => request.path === "/console/api/dpop" && request.method === "GET")).toHaveLength(2);
  });

  it("offers no change to someone who may only read", async () => {
    show("/tenants/acme/console/oauth-settings", { ...settings(), "GET /console/api/me": [json(200, meBody(["applications:read"]))] });
    expect(await screen.findByRole("heading", { name: en.oauthPushedTitle })).toBeTruthy();
    await screen.findByText(en.oauthSeconds(60));
    expect(screen.queryByRole("button", { name: en.oauthChange })).toBeNull();
  });
});

describe("client registration", () => {
  it("shows the settings, the initial access tokens and the issuers", async () => {
    show("/tenants/acme/console/client-registration", registration());
    expect(await screen.findByRole("heading", { name: en.registrationSettingsTitle })).toBeTruthy();
    expect(await screen.findByText("Partner developers")).toBeTruthy();
    expect(screen.getByText("…3f9a")).toBeTruthy();
    expect(screen.getByText(en.registrationCount(2, 5))).toBeTruthy();
    expect(await screen.findByText("https://statements.example.com")).toBeTruthy();
    expect(screen.getAllByText(en.registrationOff).length).toBeGreaterThan(0);
  });

  it("turns registration on at level 2, offering only applications that are not first party, with the tag of the read", async () => {
    const { sent, user } = show("/tenants/acme/console/client-registration", {
      ...registration(),
      "PUT /console/api/client-registration": [
        tagged(200, registrationBody({ enabled: true, application_id: OUTSIDERS }), "registration-2"),
      ],
    });
    const card = (await screen.findByRole("heading", { name: en.registrationSettingsTitle })).closest("section");
    await user.click(await within(card as HTMLElement).findByRole("button", { name: en.oauthChange }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("switch", { name: en.registrationEnabledLabel }));
    await user.click(within(dialog).getByRole("combobox", { name: en.registrationApplicationLabel }));
    expect(screen.queryByRole("option", { name: "Billing" })).toBeNull();
    await user.click(await screen.findByRole("option", { name: "Partner apps" }));
    await user.click(within(dialog).getByRole("checkbox", { name: en.registrationWays["software_statement"] }));
    const hosts = within(dialog).getByLabelText(en.registrationHostsLabel);
    await user.type(hosts, "partner.example.com");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(within(dialog).getByRole("button", { name: en.registrationSave }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.ifMatch).toBe('"registration-1"');
    expect(put?.body).toEqual({
      enabled: true,
      application_id: OUTSIDERS,
      ways: ["initial_access_token", "software_statement"],
      max_clients: 100,
      policy: {
        grant_types: ["authorization_code"],
        response_types: ["code"],
        scopes: ["openid", "profile", "email"],
        token_endpoint_auth_methods: ["client_secret_basic", "private_key_jwt"],
        subject_types: ["public"],
        hosts: ["partner.example.com"],
        confidential_clients_without_pkce: false,
      },
    });
  });

  it("keeps the whole document when registration is turned off", async () => {
    const on = registrationBody({ enabled: true, application_id: OUTSIDERS, ways: ["open"], max_clients: 7 });
    const { sent, user } = show("/tenants/acme/console/client-registration", {
      ...registration(),
      "GET /console/api/client-registration": [tagged(200, on, "registration-1")],
      "PUT /console/api/client-registration": [tagged(200, { ...on, enabled: false }, "registration-2")],
    });
    const card = (await screen.findByRole("heading", { name: en.registrationSettingsTitle })).closest("section");
    await user.click(await within(card as HTMLElement).findByRole("button", { name: en.oauthChange }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("switch", { name: en.registrationEnabledLabel }));
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(within(dialog).getByRole("button", { name: en.registrationSave }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "PUT")?.body).toMatchObject({
      enabled: false,
      application_id: OUTSIDERS,
      ways: ["open"],
      max_clients: 7,
    });
  });

  it("makes an initial access token and shows it once", async () => {
    const { sent, user } = show("/tenants/acme/console/client-registration", {
      ...registration(),
      "POST /console/api/client-registration/initial-access-tokens": [
        json(201, {
          ...tokenBody({ id: "0193f4a0-0000-7000-8000-000000000073", name: "Acme mobile team", max_registrations: 1, registrations: 0 }),
          initial_access_token: `hodor_iat_${"ab".repeat(32)}`,
        }),
      ],
    });
    await user.click(await screen.findByRole("button", { name: en.registrationMakeToken }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText(en.registrationTokenNameLabel), "Acme mobile team");
    expect((within(dialog).getByLabelText(en.registrationTokenLifetimeLabel) as HTMLInputElement).value).toBe("168");
    await user.click(within(dialog).getByRole("button", { name: en.registrationMakeTokenButton }));
    expect(await screen.findByText(`hodor_iat_${"ab".repeat(32)}`)).toBeTruthy();
    expect(screen.getByText(en.registrationKeepToken)).toBeTruthy();
    const post = sent.find((request) => request.method === "POST");
    expect(post?.body).toEqual({ name: "Acme mobile team", lifetime_hours: 168, max_registrations: 1 });
    expect(post?.idempotencyKey).not.toBeNull();
    await user.click(screen.getByRole("button", { name: en.secretKept }));
    expect(await screen.findByText("Acme mobile team")).toBeTruthy();
    expect(screen.queryByText(`hodor_iat_${"ab".repeat(32)}`)).toBeNull();
  });

  it("reads a token before revoking it, and revokes it with the tag of that read", async () => {
    const { sent, user } = show("/tenants/acme/console/client-registration", {
      ...registration(),
      [`GET /console/api/client-registration/initial-access-tokens/${TOKEN}`]: [tagged(200, tokenBody(), "token-1")],
      [`DELETE /console/api/client-registration/initial-access-tokens/${TOKEN}`]: [
        new Response(null, { status: 204 }),
      ],
    });
    await user.click(await screen.findByRole("button", { name: en.registrationRevoke }));
    const dialog = await screen.findByRole("dialog");
    await user.click(await within(dialog).findByRole("button", { name: en.registrationRevokeButton }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const revoked = sent.find((request) => request.method === "DELETE");
    expect(revoked?.ifMatch).toBe('"token-1"');
    expect(sent.map((request) => `${request.method} ${request.path}`)).toContain(
      `GET /console/api/client-registration/initial-access-tokens/${TOKEN}`,
    );
  });

  it("names an issuer with its public keys, and refuses keys that are not a JSON array without sending", async () => {
    const KEY = { kty: "EC", crv: "P-256", kid: "one", x: "x", y: "y" };
    const { sent, user } = show("/tenants/acme/console/client-registration", {
      ...registration(),
      "POST /console/api/client-registration/software-statement-issuers": [
        json(201, issuerBody({ id: "0193f4a0-0000-7000-8000-000000000074", issuer: "https://other.example", name: "Other", keys: [KEY], jwks_uri: null })),
      ],
    });
    await user.click(await screen.findByRole("button", { name: en.registrationNameIssuer }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText(en.registrationIssuerLabel), "https://other.example");
    await user.type(within(dialog).getByLabelText(en.registrationIssuerNameLabel), "Other");
    const keys = within(dialog).getByLabelText(en.registrationPublicKeysLabel);
    await user.type(keys, "not json");
    await user.click(within(dialog).getByRole("button", { name: en.registrationNameIssuer }));
    expect(await within(dialog).findByText(en.registrationKeysUnreadable)).toBeTruthy();
    expect(sent.some((request) => request.method === "POST")).toBe(false);
    await user.clear(keys);
    await user.click(keys);
    await user.paste(JSON.stringify([KEY]));
    await user.click(within(dialog).getByRole("button", { name: en.registrationNameIssuer }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "POST")?.body).toEqual({
      issuer: "https://other.example",
      name: "Other",
      keys: [KEY],
    });
    expect(await screen.findByText("https://other.example")).toBeTruthy();
  });

  it("names an issuer by its key set address", async () => {
    const { sent, user } = show("/tenants/acme/console/client-registration", {
      ...registration(),
      "POST /console/api/client-registration/software-statement-issuers": [
        json(201, issuerBody({ id: "0193f4a0-0000-7000-8000-000000000075", issuer: "https://third.example", name: "Third" })),
      ],
    });
    await user.click(await screen.findByRole("button", { name: en.registrationNameIssuer }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText(en.registrationIssuerLabel), "https://third.example");
    await user.type(within(dialog).getByLabelText(en.registrationIssuerNameLabel), "Third");
    await user.click(within(dialog).getByRole("radio", { name: en.registrationKeySetAddress }));
    await user.type(within(dialog).getByLabelText(en.registrationKeySetAddressLabel), "https://third.example/keys");
    await user.click(within(dialog).getByRole("button", { name: en.registrationNameIssuer }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "POST")?.body).toEqual({
      issuer: "https://third.example",
      name: "Third",
      jwks_uri: "https://third.example/keys",
    });
  });

  it("reads an issuer before removing it", async () => {
    const { sent, user } = show("/tenants/acme/console/client-registration", {
      ...registration(),
      [`GET /console/api/client-registration/software-statement-issuers/${ISSUER}`]: [
        tagged(200, issuerBody(), "issuer-1"),
      ],
      [`DELETE /console/api/client-registration/software-statement-issuers/${ISSUER}`]: [
        new Response(null, { status: 204 }),
      ],
    });
    await user.click(await screen.findByRole("button", { name: en.registrationRemoveIssuer }));
    const dialog = await screen.findByRole("dialog");
    await user.click(await within(dialog).findByRole("button", { name: en.registrationRemoveIssuerButton }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "DELETE")?.ifMatch).toBe('"issuer-1"');
    await waitFor(() => expect(screen.queryByText("https://statements.example.com")).toBeNull());
  });

  it("offers nothing to change to someone who may only read", async () => {
    show("/tenants/acme/console/client-registration", {
      ...registration(),
      "GET /console/api/me": [json(200, meBody(["applications:read"]))],
    });
    expect(await screen.findByText("Partner developers")).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.oauthChange })).toBeNull();
    expect(screen.queryByRole("button", { name: en.registrationMakeToken })).toBeNull();
    expect(screen.queryByRole("button", { name: en.registrationNameIssuer })).toBeNull();
    expect(screen.queryByRole("button", { name: en.registrationRevoke })).toBeNull();
  });
});
