import { cleanup, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { en } from "./messages/en";
import { show } from "./showing";
import {
  ACME,
  attributeBody,
  endpointBody,
  GOOGLE,
  HOOK,
  json,
  meBody,
  namedBody,
  problem,
  providerBody,
  tagged,
  userBody,
  WEBHOOKS,
} from "./testing";

afterEach(cleanup);

const DIRECTORY = "0193f1c2-0000-7000-8000-00000000000b";
const CORP = "0193f1c2-0000-7000-8000-00000000000c";
const CAIO = "0193f1c2-0000-7000-8000-000000000003";
const SECRET = "the secret nobody reads back";

/** The tenant's schema of custom attributes, which the form offers to choose from. */
const SCHEMA = "GET /console/api/custom-attributes?limit=50";
const schema = () => json(200, { items: [attributeBody("department"), attributeBody("badge_number", { type: "integer" })] });

const directoryBody = (more: Record<string, unknown> = {}) =>
  providerBody({
    id: DIRECTORY,
    alias: "company",
    kind: "ldap",
    display_name: "Company",
    issuer: "ldaps://directory.example",
    client_id: "cn=hodor,dc=example,dc=com",
    scopes: [],
    callback_address: null,
    directory: {
      base: "ou=people,dc=example,dc=com",
      filter: "(uid={identifier})",
      subject_attribute: "entryUUID",
      email_attribute: "mail",
      name_attribute: "cn",
      claim_attributes: { given_name: "givenName" },
    },
    custom_attributes: {},
    ...more,
  });

const samlBody = (more: Record<string, unknown> = {}) =>
  providerBody({
    id: CORP,
    alias: "corp",
    kind: "saml",
    display_name: "Corp",
    issuer: "http://www.okta.com/exk1abc",
    client_id: "",
    scopes: [],
    callback_address: null,
    saml: {
      single_sign_on_address: "https://corp.okta.com/sso/saml",
      certificate: "-----BEGIN CERTIFICATE-----\nMIIBold\n-----END CERTIFICATE-----",
      email_attribute: "email",
      name_attribute: "name",
      claim_attributes: {},
    },
    metadata_address: "https://auth.example/tenants/acme/interaction/sign-in/providers/corp/saml/metadata",
    custom_attributes: { department: "dept" },
    ...more,
  });

/** Opens the form that adds a provider, and chooses its kind. */
async function adding(user: ReturnType<typeof show>["user"], kind: string) {
  await user.click(await screen.findByRole("button", { name: en.addProvider }));
  const dialog = await screen.findByRole("dialog");
  await user.click(within(dialog).getByRole("combobox", { name: en.providerKindLabel }));
  await user.click(await screen.findByRole("option", { name: en.providerKindNames[kind] }));
  return dialog;
}

const list = (script: Record<string, Response[]>) => ({
  "GET /console/api/me": [json(200, meBody())],
  "GET /console/api/identity-providers": [json(200, { items: [] })],
  ...script,
});

describe("adding a provider of each kind", () => {
  it("sends GitHub without an issuer when none is given, with GitHub's scopes, and never shows the secret again", async () => {
    const { sent, go, user } = show(
      "/tenants/acme/console/identity-providers",
      list({ "POST /console/api/identity-providers": [json(201, providerBody({ kind: "github" }))] }),
    );
    const dialog = await adding(user, "github");
    expect(within(dialog).queryByLabelText(en.issuerLabel)).toBeNull();
    await user.type(within(dialog).getByLabelText(en.aliasLabel), "github");
    await user.type(within(dialog).getByLabelText(en.providerNameLabel), "GitHub");
    await user.type(within(dialog).getByLabelText(en.clientIdLabel), "Iv1.abc");
    const secret = within(dialog).getByLabelText(en.clientSecretLabel);
    expect(secret.getAttribute("type")).toBe("password");
    await user.type(secret, SECRET);
    await user.click(within(dialog).getByRole("button", { name: en.addProvider }));
    await waitFor(() => expect(go).toHaveBeenCalledWith({ name: "provider", id: GOOGLE }));
    expect(sent.at(-1)?.body).toEqual({
      kind: "github",
      alias: "github",
      display_name: "GitHub",
      scopes: ["read:user", "user:email"],
      creates_users: true,
      client_id: "Iv1.abc",
      client_secret: SECRET,
      trusts_email: false,
      automatic_linking_domains: [],
      precedence: {},
      on_disable: "keep",
      custom_attributes: {},
    });
    expect(screen.queryByText(SECRET)).toBeNull();
    expect(screen.queryByDisplayValue(SECRET)).toBeNull();
  });

  it("sends Facebook without an issuer, creating nobody and trusting no address, with no switch to say otherwise", async () => {
    const { sent, user } = show(
      "/tenants/acme/console/identity-providers",
      list({ "POST /console/api/identity-providers": [json(201, providerBody({ kind: "facebook" }))] }),
    );
    const dialog = await adding(user, "facebook");
    expect(within(dialog).queryByRole("switch", { name: en.createsUsersLabel })).toBeNull();
    expect(within(dialog).queryByRole("switch", { name: en.trustsEmailSwitch })).toBeNull();
    expect(within(dialog).getByText(en.facebookCreatesNobody)).toBeTruthy();
    await user.click(within(dialog).getByLabelText(en.aliasLabel));
    await user.paste("facebook");
    await user.click(within(dialog).getByLabelText(en.providerNameLabel));
    await user.paste("Facebook");
    await user.click(within(dialog).getByLabelText(en.clientIdLabel));
    await user.paste("1234567890123456");
    await user.click(within(dialog).getByLabelText(en.clientSecretLabel));
    await user.paste(SECRET);
    await user.click(within(dialog).getByRole("button", { name: en.addProvider }));
    await waitFor(() => expect(sent.at(-1)?.body).toBeTruthy());
    expect(sent.at(-1)?.body).toEqual({
      kind: "facebook",
      alias: "facebook",
      display_name: "Facebook",
      scopes: ["public_profile", "email"],
      creates_users: false,
      client_id: "1234567890123456",
      client_secret: SECRET,
      trusts_email: false,
      precedence: {},
      on_disable: "keep",
      custom_attributes: {},
    });
  });

  it("sends LinkedIn without an issuer, with OpenID Connect's scopes, and no switch to trust its addresses", async () => {
    const { sent, user } = show(
      "/tenants/acme/console/identity-providers",
      list({ "POST /console/api/identity-providers": [json(201, providerBody({ kind: "linkedin" }))] }),
    );
    const dialog = await adding(user, "linkedin");
    expect(within(dialog).getByRole("switch", { name: en.createsUsersLabel })).toBeTruthy();
    expect(within(dialog).queryByRole("switch", { name: en.trustsEmailSwitch })).toBeNull();
    await user.click(within(dialog).getByLabelText(en.aliasLabel));
    await user.paste("linkedin");
    await user.click(within(dialog).getByLabelText(en.providerNameLabel));
    await user.paste("LinkedIn");
    await user.click(within(dialog).getByLabelText(en.clientIdLabel));
    await user.paste("86abcdefghij12");
    await user.click(within(dialog).getByLabelText(en.clientSecretLabel));
    await user.paste(SECRET);
    await user.click(within(dialog).getByRole("button", { name: en.addProvider }));
    await waitFor(() => expect(sent.at(-1)?.body).toBeTruthy());
    expect(sent.at(-1)?.body).toEqual({
      kind: "linkedin",
      alias: "linkedin",
      display_name: "LinkedIn",
      scopes: ["openid", "email", "profile"],
      creates_users: true,
      client_id: "86abcdefghij12",
      client_secret: SECRET,
      trusts_email: false,
      precedence: {},
      on_disable: "keep",
      custom_attributes: {},
    });
  });

  it("sends a directory with its search, its attributes and its pairs, the custom attributes chosen from the schema", async () => {
    const { sent, user } = show(
      "/tenants/acme/console/identity-providers",
      list({
        [SCHEMA]: [schema()],
        "POST /console/api/identity-providers": [problem(403, "federation.directory_not_allowed"), json(201, directoryBody())],
      }),
    );
    const dialog = await adding(user, "ldap");
    expect(within(dialog).queryByLabelText(en.scopesLabel)).toBeNull();
    await user.type(within(dialog).getByLabelText(en.aliasLabel), "company");
    await user.type(within(dialog).getByLabelText(en.providerNameLabel), "Company");
    // Long values are pasted, so that the test does not outlast its time on a
    // busy machine.
    await user.click(within(dialog).getByLabelText(en.directoryAddressLabel));
    await user.paste("ldaps://directory.example");
    await user.click(within(dialog).getByLabelText(en.directoryBindLabel));
    await user.paste("cn=hodor,dc=example,dc=com");
    const password = within(dialog).getByLabelText(en.directoryPasswordLabel);
    expect(password.getAttribute("type")).toBe("password");
    await user.click(password);
    await user.paste(SECRET);
    await user.click(within(dialog).getByLabelText(en.directoryBase));
    await user.paste("ou=people,dc=example,dc=com");
    await user.click(within(dialog).getByLabelText(en.directoryFilter));
    await user.paste("(uid={identifier})");

    // A standard claim, first of the list unless changed, from an attribute.
    const [claims, custom] = within(dialog).getAllByRole("button", { name: en.addPair });
    await user.click(claims as HTMLElement);
    await user.click(within(dialog).getByRole("combobox", { name: en.pairClaim(1) }));
    await user.click(await screen.findByRole("option", { name: "family_name" }));
    await user.type(within(dialog).getByLabelText(en.pairFrom(1)), "sn");
    // A custom attribute of the schema, from an attribute.
    await user.click(custom as HTMLElement);
    expect(within(dialog).getByRole("combobox", { name: en.pairCustomAttribute(1) })).toBeTruthy();
    await user.click(within(dialog).getAllByLabelText(en.pairFrom(1))[1] as HTMLElement);
    await user.paste("departmentNumber");

    const add = within(dialog).getByRole("button", { name: en.addProvider });
    await user.click(add);
    expect(await within(dialog).findByText(en.valueInvalid["federation.directory_not_allowed"] ?? "")).toBeTruthy();
    await user.click(add);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.at(-1)?.body).toEqual({
      kind: "ldap",
      alias: "company",
      display_name: "Company",
      scopes: [],
      creates_users: true,
      issuer: "ldaps://directory.example",
      client_id: "cn=hodor,dc=example,dc=com",
      client_secret: SECRET,
      trusts_email: false,
      directory: {
        base: "ou=people,dc=example,dc=com",
        filter: "(uid={identifier})",
        claim_attributes: { family_name: "sn" },
      },
      automatic_linking_domains: [],
      precedence: {},
      on_disable: "keep",
      custom_attributes: { department: "departmentNumber" },
    });
  });

  it("sends SAML without a client or a secret, and says what trusting its addresses lets in", async () => {
    const { sent, user } = show(
      "/tenants/acme/console/identity-providers",
      list({ "POST /console/api/identity-providers": [json(201, samlBody())] }),
    );
    const dialog = await adding(user, "saml");
    expect(within(dialog).queryByLabelText(en.clientIdLabel)).toBeNull();
    expect(within(dialog).queryByLabelText(en.clientSecretLabel)).toBeNull();
    await user.type(within(dialog).getByLabelText(en.aliasLabel), "corp");
    await user.type(within(dialog).getByLabelText(en.providerNameLabel), "Corp");
    await user.type(within(dialog).getByLabelText(en.samlIssuerLabel), "http://www.okta.com/exk1abc");
    await user.type(within(dialog).getByLabelText(en.singleSignOnLabel), "https://corp.okta.com/sso/saml");
    await user.type(within(dialog).getByLabelText(en.samlCertificateLabel), "PEM");
    await user.type(within(dialog).getByLabelText(en.emailAttributeLabel), "mail");
    await user.click(within(dialog).getByRole("switch", { name: en.trustsEmailSwitch }));
    expect(within(dialog).getByText(en.trustsEmailWarning("Corp"))).toBeTruthy();
    // Without the schema, the custom attribute's name is typed.
    await user.click(within(dialog).getAllByRole("button", { name: en.addPair })[1] as HTMLElement);
    await user.type(within(dialog).getByLabelText(en.pairCustomAttribute(1)), "department");
    await user.type(within(dialog).getByLabelText(en.pairFrom(1)), "dept");
    await user.click(within(dialog).getByRole("button", { name: en.addProvider }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.at(-1)?.body).toEqual({
      kind: "saml",
      alias: "corp",
      display_name: "Corp",
      scopes: [],
      creates_users: true,
      issuer: "http://www.okta.com/exk1abc",
      trusts_email: true,
      saml: {
        single_sign_on_address: "https://corp.okta.com/sso/saml",
        certificate: "PEM",
        email_attribute: "mail",
        claim_attributes: {},
      },
      automatic_linking_domains: [],
      precedence: {},
      on_disable: "keep",
      custom_attributes: { department: "dept" },
    });
  });
});

describe("the page of a provider of each kind", () => {
  it("shows a directory's search and attributes, and changes only what was changed", async () => {
    const { sent, user } = show(`/tenants/acme/console/identity-providers/${DIRECTORY}`, {
      "GET /console/api/me": [json(200, meBody())],
      [`GET /console/api/identity-providers/${DIRECTORY}`]: [tagged(200, directoryBody(), "d1")],
      [SCHEMA]: [schema()],
      [`PATCH /console/api/identity-providers/${DIRECTORY}`]: [
        json(200, directoryBody({ directory: { base: "ou=staff,dc=example,dc=com", filter: "(uid={identifier})" } })),
      ],
    });
    expect(await screen.findByText("entryUUID")).toBeTruthy();
    expect(screen.getByText("givenName")).toBeTruthy();
    expect(screen.getByText(en.directoryPasswordSet)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.changeSettings }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByLabelText(en.aliasLabel)).toBeNull();
    expect(within(dialog).queryByLabelText(en.directoryPasswordLabel)).toBeNull();
    const base = within(dialog).getByLabelText(en.directoryBase);
    await user.clear(base);
    await user.type(base, "ou=staff,dc=example,dc=com");
    await user.click(within(dialog).getByRole("button", { name: en.removePair(1) }));
    await user.click(within(dialog).getByRole("button", { name: en.saveSettings }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const patch = sent.find((request) => request.method === "PATCH");
    expect(patch?.body).toEqual({ directory: { base: "ou=staff,dc=example,dc=com", claim_attributes: {} } });
    expect(patch?.ifMatch).toBe('"d1"');
  });

  it("replaces a directory's password once, and never shows it", async () => {
    const { sent, user } = show(`/tenants/acme/console/identity-providers/${DIRECTORY}`, {
      "GET /console/api/me": [json(200, meBody())],
      [`GET /console/api/identity-providers/${DIRECTORY}`]: [json(200, directoryBody()), json(200, directoryBody())],
      [`PUT /console/api/identity-providers/${DIRECTORY}/client-secret`]: [new Response(null, { status: 204 })],
    });
    await user.click(await screen.findByRole("button", { name: en.replaceDirectoryPassword }));
    const dialog = await screen.findByRole("dialog");
    const password = within(dialog).getByLabelText(en.newDirectoryPasswordLabel);
    expect(password.getAttribute("type")).toBe("password");
    await user.type(password, SECRET);
    await user.click(within(dialog).getByRole("button", { name: en.replaceDirectoryPassword }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "PUT")?.body).toEqual({ client_secret: SECRET });
    expect(screen.queryByText(SECRET)).toBeNull();
    expect(screen.queryByDisplayValue(SECRET)).toBeNull();
  });

  it("shows a SAML provider's metadata and certificate, offers no secret, and takes a new certificate", async () => {
    const { sent, user } = show(`/tenants/acme/console/identity-providers/${CORP}`, {
      "GET /console/api/me": [json(200, meBody())],
      [`GET /console/api/identity-providers/${CORP}`]: [json(200, samlBody())],
      [SCHEMA]: [schema()],
      [`PATCH /console/api/identity-providers/${CORP}`]: [json(200, samlBody())],
    });
    expect(
      await screen.findByText("https://auth.example/tenants/acme/interaction/sign-in/providers/corp/saml/metadata"),
    ).toBeTruthy();
    expect(screen.getByText("https://corp.okta.com/sso/saml")).toBeTruthy();
    expect(screen.getByText("dept")).toBeTruthy();
    expect(screen.queryByText(en.clientSecretSet)).toBeNull();
    expect(screen.queryByRole("button", { name: en.replaceSecret })).toBeNull();
    await user.click(screen.getByRole("button", { name: en.changeSettings }));
    const dialog = await screen.findByRole("dialog");
    const certificate = within(dialog).getByLabelText(en.samlCertificateLabel);
    await user.clear(certificate);
    await user.type(certificate, "NEW PEM");
    await user.click(within(dialog).getByRole("button", { name: en.saveSettings }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "PATCH")?.body).toEqual({ saml: { certificate: "NEW PEM" } });
  });
});

describe("choosing an organization's member by name", () => {
  it("searches the tenant's users and sends the identifier of the one chosen", async () => {
    const { sent, user } = show(`/tenants/acme/console/organizations/${ACME}`, {
      "GET /console/api/me": [json(200, meBody(["users:read", "organizations:read", "organizations:write"]))],
      [`GET /console/api/organizations/${ACME}`]: [json(200, namedBody(ACME, "Acme"))],
      [`GET /console/api/organizations/${ACME}/units`]: [json(200, { items: [] })],
      [`GET /console/api/organizations/${ACME}/members?limit=50`]: [json(200, { items: [] }), json(200, { items: [] })],
      [`GET /console/api/organizations/${ACME}/invitations`]: [json(200, { items: [] })],
      "GET /console/api/users?search=cai&limit=10": [
        json(200, { items: [userBody(CAIO, "caio@example.com", { display_name: "Caio Prado" })] }),
      ],
      [`PUT /console/api/organizations/${ACME}/members/${CAIO}`]: [
        json(200, { user_id: CAIO, unit_ids: [], added_at: "2026-11-23T14:03:11Z" }),
      ],
    });
    await user.click(await screen.findByRole("button", { name: en.putMember }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByRole("combobox", { name: en.memberChoiceLabel }), "cai");
    await user.click(await screen.findByRole("option", { name: "Caio Prado (caio@example.com)" }));
    await user.click(within(dialog).getByRole("button", { name: en.saveMember }));
    await waitFor(() => expect(sent.some((request) => request.method === "PUT")).toBe(true));
    expect(sent.find((request) => request.method === "PUT")?.path).toBe(`/console/api/organizations/${ACME}/members/${CAIO}`);
  });
});

describe("rotating an endpoint's secret", () => {
  it("sends the hours the previous secret keeps signing, and refuses hours past 168 before asking", async () => {
    const { sent, user } = show(`/tenants/acme/console/webhooks/${HOOK}`, {
      "GET /console/api/me": [json(200, meBody(WEBHOOKS))],
      [`GET /console/api/webhook-endpoints/${HOOK}`]: [json(200, endpointBody())],
      [`GET /console/api/webhook-deliveries?limit=50&endpoint_id=${HOOK}`]: [json(200, { items: [] })],
      [`POST /console/api/webhook-endpoints/${HOOK}:rotate-secret`]: [
        json(200, { endpoint: endpointBody(), secret: "whsec_new" }),
      ],
    });
    await user.click(await screen.findByRole("button", { name: en.rotateEndpointSecret }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.rotateEndpointSignsFor(24))).toBeTruthy();
    const hours = within(dialog).getByLabelText(en.rotateOverlapLabel);
    const rotate = within(dialog).getByRole("button", { name: en.rotateEndpointSecret });
    await user.clear(hours);
    await user.type(hours, "169");
    const url = (endpointBody() as { url: string }).url;
    await user.type(within(dialog).getByLabelText(en.typeToConfirm(url)), url);
    expect(rotate.getAttribute("aria-disabled")).toBe("true");
    await user.clear(hours);
    await user.type(hours, "48");
    expect(within(dialog).getByText(en.rotateEndpointSignsFor(48))).toBeTruthy();
    await user.click(rotate);
    expect((await screen.findByTestId("shown-once")).textContent).toBe("whsec_new");
    expect(sent.find((request) => request.method === "POST")?.body).toEqual({ overlap_hours: 48 });
  });
});
