import { cleanup, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { en } from "./messages/en";
import { show } from "./showing";
import {
  authorityBody,
  CLIENT_AUTHORITY,
  clientAuthorityBody,
  empty,
  INTERMEDIATE,
  intermediateBody,
  json,
  KEY_VERSION,
  keyVersionBody,
  meBody,
  OLD_KEY_VERSION,
  problem,
  SECURITY,
  tagged,
} from "./testing";

afterEach(cleanup);

/** The card of a key set, or of the intermediates, by its heading. */
async function card(title: string): Promise<HTMLElement> {
  const heading = await screen.findByRole("heading", { name: title });
  return heading.closest("section") as HTMLElement;
}

async function choose(dialog: HTMLElement, user: ReturnType<typeof show>["user"], label: string, option: string) {
  await user.click(within(dialog).getByRole("combobox", { name: label }));
  await user.click(await screen.findByRole("option", { name: option }));
}

const signing = (more: Record<string, unknown>[] = []) => ({
  items: [
    keyVersionBody(KEY_VERSION),
    keyVersionBody(OLD_KEY_VERSION, {
      state: "retiring",
      retiring_at: "2026-11-25T14:03:11Z",
      retire_after: "2026-12-09T14:03:11Z",
    }),
    ...more,
  ],
});

/** The keys screen, each key set read with its tag. */
const keys = (permissions = SECURITY) => ({
  "GET /console/api/me": [json(200, meBody(permissions))],
  "GET /console/api/keys/sig": [tagged(200, signing(), "sig-1")],
  "GET /console/api/keys/enc": [
    tagged(200, { items: [keyVersionBody("0193f1c2-0000-7000-8000-0000000000e9", { key_use: "enc", algorithm: "RSA-OAEP-256" })] }, "enc-1"),
  ],
  "GET /console/api/keys/data": [tagged(200, { items: [] }, "data-1")],
});

describe("signing keys", () => {
  it("shows each key set's versions with their state and provider, and nothing of a key", async () => {
    show("/tenants/acme/console/keys", keys());
    const sig = await card(en.keySets["sig"] ?? "");
    expect(await within(sig).findByText(en.keyStates["retiring"] ?? "")).toBeTruthy();
    expect(within(sig).getAllByText("local")).toHaveLength(2);
    expect(within(sig).getAllByText("ES256")).toHaveLength(2);
    expect(within(await card(en.keySets["enc"] ?? "")).getByText("RSA-OAEP-256")).toBeTruthy();
    expect(within(await card(en.keySets["data"] ?? "")).getByText(en.noKeyVersions)).toBeTruthy();
    // The data key set rotates only by itself.
    expect(within(await card(en.keySets["data"] ?? "")).queryByRole("button", { name: en.rotateKeySet })).toBeNull();
  });

  it("rotates a key set at once, with the tenant typed and the tag of its read, then reads it again", async () => {
    const script = keys();
    script["GET /console/api/keys/sig"].push(
      tagged(200, signing([keyVersionBody("0193f1c2-0000-7000-8000-0000000000f9", { algorithm: "RS256" })]), "sig-2"),
    );
    const { sent, user } = show("/tenants/acme/console/keys", {
      ...script,
      "POST /console/api/keys/sig:rotate": [json(200, keyVersionBody(KEY_VERSION, { algorithm: "RS256" }))],
    });
    const sig = await card(en.keySets["sig"] ?? "");
    await user.click(await within(sig).findByRole("button", { name: en.rotateKeySet }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.level(3), { exact: false })).toBeTruthy();
    expect(within(dialog).getByText(en.rotateKeySetLead)).toBeTruthy();
    await choose(dialog, user, en.keyAlgorithmLabel, "RS256");
    const rotate = within(dialog).getByRole("button", { name: en.rotateKeySetConfirm });
    expect(rotate.getAttribute("aria-disabled")).toBe("true");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(rotate);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const post = sent.find((request) => request.method === "POST");
    expect(post?.path).toBe("/console/api/keys/sig:rotate");
    expect(post?.body).toEqual({ algorithm: "RS256" });
    expect(post?.ifMatch).toBe('"sig-1"');
    expect(post?.idempotencyKey).not.toBeNull();
    await waitFor(() => expect(sent.filter((request) => request.path === "/console/api/keys/sig")).toHaveLength(2));
  });

  it("revokes a version with a reason and the tenant typed, and warns before revoking the active one", async () => {
    const script = keys();
    script["GET /console/api/keys/sig"].push(tagged(200, signing(), "sig-2"));
    const { sent, user } = show("/tenants/acme/console/keys", {
      ...script,
      [`POST /console/api/keys/sig/versions/${KEY_VERSION}:revoke`]: [
        json(200, keyVersionBody(KEY_VERSION, { state: "revoked", revocation_reason: "leaked" })),
      ],
    });
    const sig = await card(en.keySets["sig"] ?? "");
    const buttons = await within(sig).findAllByRole("button", { name: en.revokeKeyVersion });
    expect(buttons).toHaveLength(2);
    await user.click(buttons[0] as HTMLElement);
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.revokeActiveWarning)).toBeTruthy();
    expect(within(dialog).getByText(en.revokeKeyVersionLead)).toBeTruthy();
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    const revoke = within(dialog).getByRole("button", { name: en.revokeKeyVersionConfirm });
    expect(revoke.getAttribute("aria-disabled")).toBe("true");
    await user.type(within(dialog).getByLabelText(en.reasonLabel), "leaked");
    await user.click(revoke);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const post = sent.find((request) => request.method === "POST");
    expect(post?.body).toEqual({ reason: "leaked" });
    expect(post?.ifMatch).toBe('"sig-1"');
  });

  it("offers no rotation or revocation to whoever may only read keys", async () => {
    show("/tenants/acme/console/keys", keys(["keys:read"]));
    const sig = await card(en.keySets["sig"] ?? "");
    expect(await within(sig).findByText(en.keyStates["active"] ?? "")).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.rotateKeySet })).toBeNull();
    expect(screen.queryByRole("button", { name: en.revokeKeyVersion })).toBeNull();
  });
});

const AWAITING = authorityBody({
  kind: "intermediate",
  state: "awaiting_certificate",
  lifetime_days: null,
  certificate: null,
  certificate_signing_request: "-----BEGIN CERTIFICATE REQUEST-----\nMIIBrequest\n-----END CERTIFICATE REQUEST-----\n",
  serial_number: null,
  not_before: null,
  not_after: null,
  certificate_sha256: null,
  bundle_endpoint: null,
  activated_at: null,
});

const CERTIFICATE = "-----BEGIN CERTIFICATE-----\nMIIBsigned\n-----END CERTIFICATE-----";
const ROOT = "-----BEGIN CERTIFICATE-----\nMIIBroot\n-----END CERTIFICATE-----";

describe("the certificate authority", () => {
  it("creates a root from what was given when the tenant has none", async () => {
    const { sent, user } = show("/tenants/acme/console/certificate-authority", {
      "GET /console/api/me": [json(200, meBody(SECURITY))],
      "GET /console/api/certificate-authority": [problem(404, "keys.authority_not_found"), tagged(200, authorityBody(), "authority-1")],
      "POST /console/api/certificate-authority": [json(201, authorityBody())],
      "GET /console/api/certificate-authority/intermediates?limit=50": [json(200, { items: [] })],
    });
    expect(await screen.findByText(en.noAuthority)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.createAuthority }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByLabelText(en.typeToConfirm("acme"))).toBeNull();
    expect(within(dialog).getByText(en.authorityCreateRoot)).toBeTruthy();
    const create = within(dialog).getByRole("button", { name: en.createAuthorityConfirm });
    expect(create.getAttribute("aria-disabled")).toBe("true");
    await user.type(within(dialog).getByLabelText(en.authorityTrustDomainsLabel), "prod.example.com{Enter}edge.example.com");
    await user.type(within(dialog).getByLabelText(`${en.authorityCommonNameLabel} (${en.optional})`), "Example meshes");
    await user.click(within(dialog).getByRole("switch", { name: en.authorityUriConstraintsLabel }));
    expect(within(dialog).getByText(en.authorityUnconstrainedWarning)).toBeTruthy();
    await user.type(within(dialog).getByLabelText(`${en.authorityDnsNamesLabel} (${en.optional})`), "istio-system.svc");
    await user.click(create);
    expect(await screen.findByRole("heading", { name: "Example meshes" })).toBeTruthy();
    const post = sent.find((request) => request.method === "POST");
    expect(post?.body).toEqual({
      kind: "root",
      trust_domains: ["prod.example.com", "edge.example.com"],
      uri_constraints: false,
      common_name: "Example meshes",
      additional_dns_names: ["istio-system.svc"],
    });
    expect(await screen.findByText(en.noIntermediates)).toBeTruthy();
  });

  it("shows an intermediate authority's request and installs its certificate with the tenant typed and its tag", async () => {
    const { sent, user } = show("/tenants/acme/console/certificate-authority", {
      "GET /console/api/me": [json(200, meBody(SECURITY))],
      "GET /console/api/certificate-authority": [tagged(200, AWAITING, "authority-1"), tagged(200, authorityBody(), "authority-2")],
      "POST /console/api/certificate-authority:install": [json(200, authorityBody())],
      "GET /console/api/certificate-authority/intermediates?limit=50": [json(200, { items: [] })],
    });
    expect(await screen.findByRole("heading", { name: en.authorityAwaiting })).toBeTruthy();
    expect(screen.getByLabelText(en.authorityRequestLabel).textContent).toContain("MIIBrequest");
    // An authority that waits signs nothing yet.
    expect(screen.queryByRole("button", { name: en.signIntermediate })).toBeNull();
    await user.click(screen.getByRole("button", { name: en.installAuthorityCertificate }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByLabelText(en.authorityCertificateLabel));
    await user.paste(CERTIFICATE);
    await user.click(within(dialog).getByLabelText(`${en.authorityChainLabel} (${en.optional})`));
    await user.paste(`${ROOT}\n`);
    const install = within(dialog).getByRole("button", { name: en.installAuthorityCertificateConfirm });
    expect(install.getAttribute("aria-disabled")).toBe("true");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(install);
    await waitFor(() => expect(screen.queryByRole("heading", { name: en.authorityAwaiting })).toBeNull());
    const post = sent.find((request) => request.method === "POST");
    expect(post?.body).toEqual({ certificate: CERTIFICATE, chain: [ROOT] });
    expect(post?.ifMatch).toBe('"authority-1"');
  });

  it("removes the authority with its common name typed", async () => {
    const { sent, user } = show("/tenants/acme/console/certificate-authority", {
      "GET /console/api/me": [json(200, meBody(SECURITY))],
      "GET /console/api/certificate-authority": [tagged(200, authorityBody(), "authority-1"), problem(404, "keys.authority_not_found")],
      "DELETE /console/api/certificate-authority": [empty(204)],
      "GET /console/api/certificate-authority/intermediates?limit=50": [json(200, { items: [] })],
    });
    await user.click(await screen.findByRole("button", { name: en.removeAuthority }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.removeAuthorityWorkloadsValue)).toBeTruthy();
    const remove = within(dialog).getByRole("button", { name: en.removeAuthorityConfirm });
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("Example meshes")), "acme");
    expect(remove.getAttribute("aria-disabled")).toBe("true");
    await user.clear(within(dialog).getByLabelText(en.typeToConfirm("Example meshes")));
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("Example meshes")), "Example meshes");
    await user.click(remove);
    expect(await screen.findByText(en.noAuthority)).toBeTruthy();
    const removal = sent.find((request) => request.method === "DELETE");
    expect(removal?.ifMatch).toBe('"authority-1"');
  });

  it("signs an intermediate from a request and shows it whole", async () => {
    const { sent, user } = show("/tenants/acme/console/certificate-authority", {
      "GET /console/api/me": [json(200, meBody(SECURITY))],
      "GET /console/api/certificate-authority": [tagged(200, authorityBody(), "authority-1")],
      "GET /console/api/certificate-authority/intermediates?limit=50": [
        json(200, { items: [] }),
        json(200, { items: [intermediateBody()] }),
      ],
      "POST /console/api/certificate-authority/intermediates": [json(201, intermediateBody())],
      [`GET /console/api/certificate-authority/intermediates/${INTERMEDIATE}`]: [tagged(200, intermediateBody(), "intermediate-1")],
    });
    await user.click(await screen.findByRole("button", { name: en.signIntermediate }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByLabelText(en.intermediateRequestLabel));
    await user.paste("-----BEGIN CERTIFICATE REQUEST-----\nMIIBmesh\n-----END CERTIFICATE REQUEST-----");
    await user.type(within(dialog).getByLabelText(`${en.intermediateLifetimeLabel} (${en.optional})`), "2");
    await user.click(within(dialog).getByRole("button", { name: en.signIntermediateConfirm }));
    const shown = await screen.findByRole("dialog", { name: "CN=identity.linkerd.cluster.local" });
    expect(within(shown).getByLabelText(en.authorityCertificateLabel).textContent).toContain("MIIBintermediate");
    expect(within(shown).getByLabelText(en.intermediateChainLabel).textContent).toContain("MIIBauthority");
    const post = sent.find((request) => request.method === "POST");
    expect(post?.body).toEqual({
      certificate_signing_request: "-----BEGIN CERTIFICATE REQUEST-----\nMIIBmesh\n-----END CERTIFICATE REQUEST-----",
      lifetime_days: 2,
    });
  });

  it("withdraws an intermediate with a reason, its subject typed and the tag of its read", async () => {
    const { sent, user } = show("/tenants/acme/console/certificate-authority", {
      "GET /console/api/me": [json(200, meBody(SECURITY))],
      "GET /console/api/certificate-authority": [tagged(200, authorityBody(), "authority-1")],
      "GET /console/api/certificate-authority/intermediates?limit=50": [
        json(200, { items: [intermediateBody()], next_cursor: "n1" }),
        json(200, { items: [intermediateBody({ state: "withdrawn" })] }),
      ],
      "GET /console/api/certificate-authority/intermediates?limit=50&cursor=n1": [
        json(200, { items: [intermediateBody({ id: "0193f3b1-0000-7000-8000-0000000000ff", subject: "CN=older" })] }),
      ],
      [`GET /console/api/certificate-authority/intermediates/${INTERMEDIATE}`]: [tagged(200, intermediateBody(), "intermediate-1")],
      [`POST /console/api/certificate-authority/intermediates/${INTERMEDIATE}:withdraw`]: [
        json(200, intermediateBody({ state: "withdrawn", withdrawal_reason: "the cluster was rebuilt" })),
      ],
    });
    const intermediates = await card(en.intermediatesTitle);
    await user.click(await within(intermediates).findByRole("button", { name: en.loadMore }));
    expect(await within(intermediates).findByText("CN=older")).toBeTruthy();
    await user.click(within(intermediates).getByRole("link", { name: "CN=identity.linkerd.cluster.local" }));
    const shown = await screen.findByRole("dialog", { name: "CN=identity.linkerd.cluster.local" });
    await user.click(await within(shown).findByRole("button", { name: en.withdrawIntermediate }));
    const dialog = await screen.findByRole("dialog", { name: en.withdrawIntermediateTitle });
    expect(within(dialog).getByText(en.withdrawIntermediateSameKeyValue)).toBeTruthy();
    await user.type(within(dialog).getByLabelText(en.reasonLabel), "the cluster was rebuilt");
    const withdraw = within(dialog).getByRole("button", { name: en.withdrawIntermediateConfirm });
    expect(withdraw.getAttribute("aria-disabled")).toBe("true");
    await user.type(
      within(dialog).getByLabelText(en.typeToConfirm("CN=identity.linkerd.cluster.local")),
      "CN=identity.linkerd.cluster.local",
    );
    await user.click(withdraw);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const post = sent.find((request) => request.method === "POST");
    expect(post?.body).toEqual({ reason: "the cluster was rebuilt" });
    expect(post?.ifMatch).toBe('"intermediate-1"');
  });

  it("offers nothing to change to whoever may only read the authority", async () => {
    show("/tenants/acme/console/certificate-authority", {
      "GET /console/api/me": [json(200, meBody(["certificate-authority:read"]))],
      "GET /console/api/certificate-authority": [tagged(200, authorityBody(), "authority-1")],
      "GET /console/api/certificate-authority/intermediates?limit=50": [json(200, { items: [] })],
    });
    expect(await screen.findByRole("heading", { name: "Example meshes" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.removeAuthority })).toBeNull();
    expect(screen.queryByRole("button", { name: en.signIntermediate })).toBeNull();
  });
});

describe("authorities for client certificates", () => {
  const listed = (more: Record<string, unknown>[] = []) => ({ items: [clientAuthorityBody(), ...more] });

  it("adds an authority from its name and certificate", async () => {
    const { sent, user } = show("/tenants/acme/console/client-certificate-authorities", {
      "GET /console/api/me": [json(200, meBody(SECURITY))],
      "GET /console/api/client-certificate-authorities": [json(200, { items: [] }), json(200, listed())],
      "POST /console/api/client-certificate-authorities": [json(201, clientAuthorityBody())],
    });
    expect(await screen.findByText(en.noClientAuthorities)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.addClientAuthority }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.clientAuthorityAddLead)).toBeTruthy();
    await user.type(within(dialog).getByLabelText(en.nameLabel), "Example Corp issuing authority");
    await user.click(within(dialog).getByLabelText(en.clientAuthorityCertificateLabel));
    await user.paste(CERTIFICATE);
    await user.click(within(dialog).getByRole("button", { name: en.addClientAuthorityConfirm }));
    expect(await screen.findByRole("link", { name: "Example Corp issuing authority" })).toBeTruthy();
    const post = sent.find((request) => request.method === "POST");
    expect(post?.body).toEqual({ name: "Example Corp issuing authority", certificate: CERTIFICATE });
    expect(post?.idempotencyKey).not.toBeNull();
  });

  it("reads one whole and removes it with its name typed and its tag", async () => {
    const { sent, user } = show("/tenants/acme/console/client-certificate-authorities", {
      "GET /console/api/me": [json(200, meBody(SECURITY))],
      "GET /console/api/client-certificate-authorities": [json(200, listed()), json(200, { items: [] })],
      [`GET /console/api/client-certificate-authorities/${CLIENT_AUTHORITY}`]: [tagged(200, clientAuthorityBody(), "ca-1")],
      [`DELETE /console/api/client-certificate-authorities/${CLIENT_AUTHORITY}`]: [empty(204)],
    });
    await user.click(await screen.findByRole("link", { name: "Example Corp issuing authority" }));
    const shown = await screen.findByRole("dialog", { name: "Example Corp issuing authority" });
    expect((await within(shown).findByLabelText(en.clientAuthorityCertificateLabel)).textContent).toContain("MIIBclient");
    await user.click(within(shown).getByRole("button", { name: en.removeClientAuthority }));
    const dialog = await screen.findByRole("dialog", { name: en.removeClientAuthorityTitle("Example Corp issuing authority") });
    await user.type(
      within(dialog).getByLabelText(en.typeToConfirm("Example Corp issuing authority")),
      "Example Corp issuing authority",
    );
    await user.click(within(dialog).getByRole("button", { name: en.removeClientAuthorityConfirm }));
    expect(await screen.findByText(en.noClientAuthorities)).toBeTruthy();
    const removal = sent.find((request) => request.method === "DELETE");
    expect(removal?.ifMatch).toBe('"ca-1"');
  });

  it("offers no change to whoever may only read applications", async () => {
    const { user } = show("/tenants/acme/console/client-certificate-authorities", {
      "GET /console/api/me": [json(200, meBody(["applications:read"]))],
      "GET /console/api/client-certificate-authorities": [json(200, listed())],
      [`GET /console/api/client-certificate-authorities/${CLIENT_AUTHORITY}`]: [tagged(200, clientAuthorityBody(), "ca-1")],
    });
    expect(screen.queryByRole("button", { name: en.addClientAuthority })).toBeNull();
    await user.click(await screen.findByRole("link", { name: "Example Corp issuing authority" }));
    const shown = await screen.findByRole("dialog");
    expect(await within(shown).findByLabelText(en.clientAuthorityCertificateLabel)).toBeTruthy();
    expect(within(shown).queryByRole("button", { name: en.removeClientAuthority })).toBeNull();
  });
});
