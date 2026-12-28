import { cleanup, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { en } from "./messages/en";
import { tenantsOf } from "./screens/ProviderForm";
import { show } from "./showing";
import { json, meBody, providerBody } from "./testing";

afterEach(cleanup);

const APPLE = "0193f1c2-0000-7000-8000-00000000000d";
const MICROSOFT = "0193f1c2-0000-7000-8000-00000000000e";
const KEY = "-----BEGIN PRIVATE KEY-----\nMIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQg\n-----END PRIVATE KEY-----\n";
const CONTOSO = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const FABRIKAM = "9188040d-6c67-4c5b-b112-36a304b66dad";

const appleBody = (more: Record<string, unknown> = {}) =>
  providerBody({
    id: APPLE,
    alias: "apple",
    kind: "apple",
    display_name: "Apple",
    issuer: "https://appleid.apple.com",
    client_id: "com.example.signin",
    scopes: ["name", "email"],
    callback_address: "https://auth.example/tenants/acme/interaction/sign-in/providers/apple/form-post",
    apple: { team_id: "TEAM123456", key_id: "KEY1234567" },
    ...more,
  });

const microsoftBody = (more: Record<string, unknown> = {}) =>
  providerBody({
    id: MICROSOFT,
    alias: "microsoft",
    kind: "microsoft",
    display_name: "Microsoft",
    issuer: "https://login.microsoftonline.com/organizations/v2.0",
    client_id: "00000000-1111-2222-3333-444444444444",
    scopes: ["openid", "email", "profile"],
    microsoft: { allowed_tenants: [CONTOSO], any_tenant: false },
    ...more,
  });

const list = (script: Record<string, Response[]>) => ({
  "GET /console/api/me": [json(200, meBody())],
  "GET /console/api/identity-providers": [json(200, { items: [] })],
  ...script,
});

/** Opens the form that adds a provider, and chooses its kind. */
async function adding(user: ReturnType<typeof show>["user"], kind: string) {
  await user.click(await screen.findByRole("button", { name: en.addProvider }));
  const dialog = await screen.findByRole("dialog");
  await user.click(within(dialog).getByRole("combobox", { name: en.providerKindLabel }));
  await user.click(await screen.findByRole("option", { name: en.providerKindNames[kind] }));
  return dialog;
}

/** The file input a label names: the design system labels its button too. */
function fileInput(dialog: HTMLElement, label: string): HTMLInputElement {
  const found = within(dialog)
    .getAllByLabelText(label)
    .find((element) => element instanceof HTMLInputElement && element.type === "file");
  if (!(found instanceof HTMLInputElement)) {
    throw new Error(`no file input labelled ${label}`);
  }
  return found;
}

/** The `.p8` file Apple lets an administrator download once. */
const keyFile = () => new File([KEY], "AuthKey_KEY1234567.p8", { type: "application/octet-stream" });

describe("tenantsOf", () => {
  it("takes one tenant identifier a line, in lowercase, and leaves out the empty lines", () => {
    expect(tenantsOf(`${CONTOSO.toUpperCase()}\n\n  ${FABRIKAM}, \n`)).toEqual([CONTOSO, FABRIKAM]);
    expect(tenantsOf("  \n")).toEqual([]);
  });
});

describe("adding Apple", () => {
  it("sends the team and key identifiers with the key read from its file, Apple's scopes, no issuer, and never shows the key", async () => {
    const { sent, user } = show(
      "/tenants/acme/console/identity-providers",
      list({ "POST /console/api/identity-providers": [json(201, appleBody())] }),
    );
    const dialog = await adding(user, "apple");
    expect(within(dialog).queryByLabelText(en.issuerLabel)).toBeNull();
    expect(within(dialog).queryByLabelText(en.clientSecretLabel)).toBeNull();
    await user.type(within(dialog).getByLabelText(en.aliasLabel), "apple");
    await user.type(within(dialog).getByLabelText(en.providerNameLabel), "Apple");
    await user.type(within(dialog).getByLabelText(en.appleServicesIdLabel), "com.example.signin");
    await user.type(within(dialog).getByLabelText(en.appleTeamIdLabel), "TEAM123456");
    await user.type(within(dialog).getByLabelText(en.appleKeyIdLabel), "KEY1234567");
    const add = within(dialog).getByRole("button", { name: en.addProvider });
    expect(add.hasAttribute("disabled") || add.getAttribute("aria-disabled") === "true").toBe(true);
    await user.upload(fileInput(dialog, en.appleKeyLabel), keyFile());
    await waitFor(() => expect(add.hasAttribute("disabled") || add.getAttribute("aria-disabled") === "true").toBe(false));
    await user.click(add);
    await waitFor(() => expect(sent.some((request) => request.method === "POST")).toBe(true));
    expect(sent.find((request) => request.method === "POST")?.body).toEqual({
      kind: "apple",
      alias: "apple",
      display_name: "Apple",
      scopes: ["name", "email"],
      creates_users: true,
      client_id: "com.example.signin",
      client_secret: KEY,
      trusts_email: false,
      apple: { team_id: "TEAM123456", key_id: "KEY1234567" },
      automatic_linking_domains: [],
      on_disable: "keep",
      custom_attributes: {},
    });
    expect(screen.queryByText(KEY, { normalizer: (text) => text })).toBeNull();
    expect(screen.queryByDisplayValue(KEY)).toBeNull();
  });
});

describe("adding Microsoft", () => {
  it("sends the organizations let in, one a line, and no issuer when none is given", async () => {
    const { sent, user } = show(
      "/tenants/acme/console/identity-providers",
      list({ "POST /console/api/identity-providers": [json(201, microsoftBody())] }),
    );
    const dialog = await adding(user, "microsoft");
    await user.type(within(dialog).getByLabelText(en.aliasLabel), "microsoft");
    await user.type(within(dialog).getByLabelText(en.providerNameLabel), "Microsoft");
    await user.click(within(dialog).getByLabelText(en.clientIdLabel));
    await user.paste("00000000-1111-2222-3333-444444444444");
    await user.type(within(dialog).getByLabelText(en.clientSecretLabel), "the secret");
    const add = within(dialog).getByRole("button", { name: en.addProvider });
    // Neither a list nor any organization: nothing to send yet.
    expect(add.hasAttribute("disabled") || add.getAttribute("aria-disabled") === "true").toBe(true);
    await user.click(within(dialog).getByLabelText(en.microsoftTenantsLabel));
    await user.paste(`${CONTOSO}\n${FABRIKAM}`);
    await user.click(add);
    await waitFor(() => expect(sent.some((request) => request.method === "POST")).toBe(true));
    expect(sent.find((request) => request.method === "POST")?.body).toEqual({
      kind: "microsoft",
      alias: "microsoft",
      display_name: "Microsoft",
      scopes: ["openid", "email", "profile"],
      creates_users: true,
      client_id: "00000000-1111-2222-3333-444444444444",
      client_secret: "the secret",
      trusts_email: false,
      microsoft: { allowed_tenants: [CONTOSO, FABRIKAM] },
      automatic_linking_domains: [],
      precedence: {},
      on_disable: "keep",
      custom_attributes: {},
    });
  });

  it("warns that any organization cannot be trusted with addresses, and turns trusting them off", async () => {
    const { sent, user } = show(
      "/tenants/acme/console/identity-providers",
      list({ "POST /console/api/identity-providers": [json(201, microsoftBody())] }),
    );
    const dialog = await adding(user, "microsoft");
    await user.type(within(dialog).getByLabelText(en.aliasLabel), "microsoft");
    await user.type(within(dialog).getByLabelText(en.providerNameLabel), "Microsoft");
    await user.type(within(dialog).getByLabelText(en.clientIdLabel), "00000000-1111-2222-3333-444444444444");
    await user.type(within(dialog).getByLabelText(en.clientSecretLabel), "the secret");
    const trusts = within(dialog).getByRole("switch", { name: en.trustsEmailSwitch });
    await user.click(trusts);
    expect(trusts.getAttribute("aria-checked") ?? String((trusts as HTMLInputElement).checked)).toBe("true");
    expect(within(dialog).queryByText(en.microsoftAnyTenantWarning)).toBeNull();
    await user.click(within(dialog).getByRole("switch", { name: en.microsoftAnyTenantSwitch }));
    expect(within(dialog).getByText(en.microsoftAnyTenantWarning)).toBeTruthy();
    expect(within(dialog).queryByLabelText(en.microsoftTenantsLabel)).toBeNull();
    const after = within(dialog).getByRole("switch", { name: en.trustsEmailSwitch });
    expect(after.getAttribute("aria-checked") ?? String((after as HTMLInputElement).checked)).toBe("false");
    expect(after.hasAttribute("disabled") || after.getAttribute("aria-disabled") === "true").toBe(true);
    await user.click(within(dialog).getByRole("button", { name: en.addProvider }));
    await waitFor(() => expect(sent.some((request) => request.method === "POST")).toBe(true));
    const body = sent.find((request) => request.method === "POST")?.body as Record<string, unknown>;
    expect(body["microsoft"]).toEqual({ any_tenant: true });
    expect(body["trusts_email"]).toBe(false);
  });
});

describe("the page of Apple and of Microsoft", () => {
  it("shows Apple's identifiers and form post address, and changes the team without the key", async () => {
    const { sent, user } = show(`/tenants/acme/console/identity-providers/${APPLE}`, {
      "GET /console/api/me": [json(200, meBody())],
      [`GET /console/api/identity-providers/${APPLE}`]: [json(200, appleBody())],
      [`PATCH /console/api/identity-providers/${APPLE}`]: [
        json(200, appleBody({ apple: { team_id: "TEAM654321", key_id: "KEY1234567" } })),
      ],
    });
    expect(await screen.findByText("TEAM123456")).toBeTruthy();
    expect(screen.getByText("KEY1234567")).toBeTruthy();
    expect(screen.getByText(en.appleKeySet)).toBeTruthy();
    expect(screen.getByText("https://auth.example/tenants/acme/interaction/sign-in/providers/apple/form-post")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.changeSettings }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByLabelText(en.appleKeyIdLabel)).toBeNull();
    expect(within(dialog).queryAllByLabelText(en.appleKeyLabel)).toEqual([]);
    const team = within(dialog).getByLabelText(en.appleTeamIdLabel);
    await user.clear(team);
    await user.type(team, "TEAM654321");
    await user.click(within(dialog).getByRole("button", { name: en.saveSettings }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "PATCH")?.body).toEqual({ apple: { team_id: "TEAM654321" } });
  });

  it("replaces Apple's key and its identifier together, once, and never shows the key", async () => {
    const { sent, user } = show(`/tenants/acme/console/identity-providers/${APPLE}`, {
      "GET /console/api/me": [json(200, meBody())],
      [`GET /console/api/identity-providers/${APPLE}`]: [json(200, appleBody()), json(200, appleBody())],
      [`PUT /console/api/identity-providers/${APPLE}/client-secret`]: [new Response(null, { status: 204 })],
    });
    await user.click(await screen.findByRole("button", { name: en.replaceAppleKey }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText(en.appleKeyIdLabel), "KEY7654321");
    await user.upload(fileInput(dialog, en.newAppleKeyLabel), keyFile());
    const replace = within(dialog).getByRole("button", { name: en.replaceAppleKey });
    await waitFor(() =>
      expect(replace.hasAttribute("disabled") || replace.getAttribute("aria-disabled") === "true").toBe(false),
    );
    await user.click(replace);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "PUT")?.body).toEqual({ client_secret: KEY, key_id: "KEY7654321" });
    expect(screen.queryByDisplayValue(KEY)).toBeNull();
  });

  it("lists the organizations Microsoft lets in, and replaces the list whole", async () => {
    const { sent, user } = show(`/tenants/acme/console/identity-providers/${MICROSOFT}`, {
      "GET /console/api/me": [json(200, meBody())],
      [`GET /console/api/identity-providers/${MICROSOFT}`]: [json(200, microsoftBody())],
      [`PATCH /console/api/identity-providers/${MICROSOFT}`]: [
        json(200, microsoftBody({ microsoft: { allowed_tenants: [CONTOSO, FABRIKAM], any_tenant: false } })),
      ],
    });
    expect(await screen.findByText(CONTOSO)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.changeSettings }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText(en.microsoftTenantsLabel), `\n${FABRIKAM}`);
    await user.click(within(dialog).getByRole("button", { name: en.saveSettings }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "PATCH")?.body).toEqual({
      microsoft: { allowed_tenants: [CONTOSO, FABRIKAM] },
    });
  });

  it("says a provider letting in any organization cannot be trusted with addresses", async () => {
    show(`/tenants/acme/console/identity-providers/${MICROSOFT}`, {
      "GET /console/api/me": [json(200, meBody())],
      [`GET /console/api/identity-providers/${MICROSOFT}`]: [
        json(200, microsoftBody({ microsoft: { allowed_tenants: [], any_tenant: true } })),
      ],
    });
    expect(await screen.findByText(en.microsoftAnyTenant)).toBeTruthy();
    expect(screen.getByText(en.microsoftAnyTenantWarning)).toBeTruthy();
  });
});
