import { cleanup, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { en } from "./messages/en";
import { themeWritten } from "./screens/SettingsScreen";
import { show } from "./showing";
import { ACME, empty, json, MEMBERSHIPS, meBody, namedBody, tagged, unitBody } from "./testing";

afterEach(cleanup);

const BRANDING = ["branding:read", "branding:write"];
const LOGO = "4b1c0e09a4b1c0e09a4b1c0e09a4b1c0e09a4b1c0e09a4b1c0e09a4b1c0e09a1";
const OTHER_LOGO = "7d0e41fb7d0e41fb7d0e41fb7d0e41fb7d0e41fb7d0e41fb7d0e41fb7d0e41fb";

const logoBody = (sha256 = LOGO) => ({
  sha256,
  width: 192,
  height: 48,
  address: `/tenants/acme/branding/logos/${sha256}.png`,
  changed_at: "2026-12-05T10:00:00Z",
});

const THEME = {
  light: { accent: "#0b5cad", text_on_accent: "#ffffff", accent_text: "#0b5cad" },
  dark: { accent: "#4d9be6", text_on_accent: "#0f1114", accent_text: "#8cc0f2" },
};

const brandBody = (more: Record<string, unknown> = {}) => ({
  name: "Acme",
  default_language: "en",
  sign_in_message: { en: "Use your Acme account." },
  theme: null,
  logo: null,
  ...more,
});

/** The settings screen with the brand's card alone. */
const settings = (permissions: string[], script: Record<string, Response[]> = {}) => ({
  "GET /console/api/me": [json(200, meBody(permissions))],
  "GET /console/api/branding": [tagged(200, brandBody(), "brand-1")],
  ...script,
});

/** A PNG file of `size` bytes, as a person chooses one; only its first bytes are a PNG's. */
function pngFile(size: number): File {
  const bytes = new Uint8Array(size);
  bytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  return new File([bytes], "acme-logo.png", { type: "image/png" });
}

/** Whether a button cannot be pressed. */
function disabled(button: HTMLElement): boolean {
  return button.hasAttribute("disabled") || button.getAttribute("aria-disabled") === "true";
}

function fileInput(dialog: HTMLElement): HTMLInputElement {
  const found = within(dialog)
    .getAllByLabelText(en.logoFileLabel)
    .find((element) => element instanceof HTMLInputElement && element.type === "file");
  if (!(found instanceof HTMLInputElement)) {
    throw new Error("no file input");
  }
  return found;
}

/** The brand's card, once it shows the brand. */
async function brandCard(): Promise<HTMLElement> {
  const heading = await screen.findByRole("heading", { name: en.brandTitle });
  const card = heading.closest("section") as HTMLElement;
  await within(card).findByText(en.brandNameLabel);
  return card;
}

/** Replaces what a field holds with a value pasted whole. */
async function pasteInto(user: ReturnType<typeof show>["user"], field: HTMLElement, value: string) {
  await user.clear(field);
  await user.click(field);
  if (value !== "") {
    await user.paste(value);
  }
}

describe("the tenant's brand", () => {
  it("is a card of the settings, for a person who reads only the brand", async () => {
    const { sent } = show(
      "/tenants/acme/console/settings",
      settings(["branding:read"], {
        "GET /console/api/branding": [
          tagged(200, brandBody({ theme: THEME, logo: logoBody(), default_language: "pt-BR" }), "brand-1"),
        ],
      }),
    );
    expect(await screen.findByRole("link", { name: en.tenantSettings })).toBeTruthy();
    const card = await brandCard();
    expect(within(card).getByText("Acme")).toBeTruthy();
    expect(within(card).getByText(en.brandLanguages["pt-BR"] ?? "")).toBeTruthy();
    expect(within(card).getByText("Use your Acme account.")).toBeTruthy();
    expect(within(card).getByText(en.brandNoMessage)).toBeTruthy();
    expect(within(card).getByText(en.brandOwnColors)).toBeTruthy();
    // Each color is written beside a sample drawn in it, never with an inline style.
    const samples = [...card.querySelectorAll(".console-swatch rect")].map((sample) => sample.getAttribute("fill"));
    expect(samples).toEqual(["#0b5cad", "#ffffff", "#0b5cad", "#4d9be6", "#0f1114", "#8cc0f2"]);
    expect(card.querySelector("[style]")).toBeNull();
    const logo = within(card).getByRole("img", { name: en.logoOf("Acme") });
    expect(logo.getAttribute("src")).toBe(`/tenants/acme/branding/logos/${LOGO}.png`);
    expect(within(card).getByText(en.logoSize(192, 48))).toBeTruthy();
    for (const label of [en.oauthChange, en.chooseLogo, en.removeLogo]) {
      expect(within(card).queryByRole("button", { name: label })).toBeNull();
    }
    expect(sent.some((request) => request.path === "/console/api/password-policy")).toBe(false);
  });

  it("is not read by a person without branding:read", async () => {
    const { sent } = show("/tenants/acme/console/settings", {
      "GET /console/api/me": [json(200, meBody(["audit:read"]))],
      "GET /console/api/retention": [
        tagged(200, { audit_records_days: null, sessions_days: null, account_deletion_grace_days: 14 }, "retention-1"),
      ],
    });
    expect(await screen.findByRole("heading", { name: en.retentionTitle })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: en.brandTitle })).toBeNull();
    expect(sent.some((request) => request.path === "/console/api/branding")).toBe(false);
  });

  it("is replaced whole at level 1, with the tag of its read, its colors written beside their samples", async () => {
    const changed = brandBody({
      name: "Acme Corporation",
      default_language: "pt-BR",
      sign_in_message: { "pt-BR": "Use a sua conta da Acme." },
      theme: THEME,
    });
    const { sent, user } = show(
      "/tenants/acme/console/settings",
      settings(BRANDING, { "PUT /console/api/branding": [tagged(200, changed, "brand-2")] }),
    );
    const card = await brandCard();
    await user.click(within(card).getByRole("button", { name: en.oauthChange }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByLabelText(en.typeToConfirm("acme"))).toBeNull();
    expect(within(dialog).getByText(en.brandNextPage)).toBeTruthy();

    await pasteInto(user, within(dialog).getByLabelText(en.brandNameLabel), "Acme Corporation");
    await user.click(within(dialog).getByRole("combobox", { name: en.brandLanguageLabel }));
    await user.click(await screen.findByRole("option", { name: en.brandLanguages["pt-BR"] }));
    const english = en.brandMessageLabel(en.brandLanguages["en"] ?? "");
    const portuguese = en.brandMessageLabel(en.brandLanguages["pt-BR"] ?? "");
    await pasteInto(user, within(dialog).getByLabelText(english), "");
    await pasteInto(user, within(dialog).getByLabelText(portuguese), "Use a sua conta da Acme.");

    await user.click(within(dialog).getByRole("switch", { name: en.brandUseOwnColors }));
    // The tenant's colors start from Hodor's.
    const accents = within(dialog).getAllByLabelText(en.brandAccentLabel);
    expect(accents.map((field) => (field as HTMLInputElement).value)).toEqual(["#007b92", "#007b92"]);
    const texts = within(dialog).getAllByLabelText(en.brandTextOnAccentLabel);
    const links = within(dialog).getAllByLabelText(en.brandAccentTextLabel);
    const typed = [
      [accents[0], "#0B5CAD"],
      [texts[0], "#ffffff"],
      [links[0], "#0b5cad"],
      [accents[1], "#4d9be6"],
      [texts[1], "#0f1114"],
      [links[1], "#8cc0f2"],
    ] as const;
    for (const [field, value] of typed) {
      await pasteInto(user, field as HTMLElement, value);
    }
    // A color not yet written has no sample, and the brand cannot be saved.
    await pasteInto(user, accents[0] as HTMLElement, "#0b5c");
    expect(within(dialog).getByText(en.brandColorsWritten)).toBeTruthy();
    expect(disabled(within(dialog).getByRole("button", { name: en.saveBrand }))).toBe(true);
    await pasteInto(user, accents[0] as HTMLElement, "#0B5CAD");
    const samples = [...dialog.querySelectorAll(".console-swatch rect")].map((sample) => sample.getAttribute("fill"));
    expect(samples).toEqual(["#0B5CAD", "#ffffff", "#0b5cad", "#4d9be6", "#0f1114", "#8cc0f2"]);

    await user.click(within(dialog).getByRole("button", { name: en.saveBrand }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.ifMatch).toBe('"brand-1"');
    expect(put?.body).toEqual({
      name: "Acme Corporation",
      default_language: "pt-BR",
      sign_in_message: { "pt-BR": "Use a sua conta da Acme." },
      theme: THEME,
    });
    expect(await within(card).findByText("Acme Corporation")).toBeTruthy();
    expect((await screen.findAllByText(en.brandSaved)).length).toBeGreaterThan(0);
  });

  it("goes back to Hodor's colors with a theme of null", async () => {
    const { sent, user } = show(
      "/tenants/acme/console/settings",
      settings(BRANDING, {
        "GET /console/api/branding": [tagged(200, brandBody({ theme: THEME }), "brand-1")],
        "PUT /console/api/branding": [tagged(200, brandBody(), "brand-2")],
      }),
    );
    const card = await brandCard();
    await user.click(within(card).getByRole("button", { name: en.oauthChange }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("switch", { name: en.brandUseOwnColors }));
    expect(within(dialog).queryByLabelText(en.brandAccentLabel)).toBeNull();
    await user.click(within(dialog).getByRole("button", { name: en.saveBrand }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "PUT")?.body).toEqual({
      name: "Acme",
      default_language: "en",
      sign_in_message: { en: "Use your Acme account." },
      theme: null,
    });
  });

  it("says a theme refused for its contrast with the pair the server names, and keeps what was typed", async () => {
    const detail =
      "in the light appearance, accent_text #7fb2c0 on the background #ffffff has a contrast of 2.32 to 1, below 4.5 to 1";
    const { user } = show(
      "/tenants/acme/console/settings",
      settings(BRANDING, {
        "GET /console/api/branding": [tagged(200, brandBody({ theme: THEME }), "brand-1")],
        "PUT /console/api/branding": [
          json(422, {
            type: "urn:hodor:error:tenant.theme_contrast_too_low",
            status: 422,
            code: "tenant.theme_contrast_too_low",
            detail,
            request_id: "request-1",
          }),
        ],
      }),
    );
    const card = await brandCard();
    await user.click(within(card).getByRole("button", { name: en.oauthChange }));
    const dialog = await screen.findByRole("dialog");
    const links = within(dialog).getAllByLabelText(en.brandAccentTextLabel);
    await pasteInto(user, links[0] as HTMLElement, "#7fb2c0");
    await user.click(within(dialog).getByRole("button", { name: en.saveBrand }));
    const refusal = await within(dialog).findByRole("alert");
    expect(refusal.textContent).toContain(
      en.serverReason(en.valueInvalid["tenant.theme_contrast_too_low"] ?? "", detail),
    );
    expect((within(dialog).getAllByLabelText(en.brandAccentTextLabel)[0] as HTMLInputElement).value).toBe("#7fb2c0");
  });

  it("sets a logo from a PNG file at level 1, sent as it is, and removes it", async () => {
    const { sent, user } = show(
      "/tenants/acme/console/settings",
      settings(BRANDING, {
        "GET /console/api/branding": [
          tagged(200, brandBody(), "brand-1"),
          tagged(200, brandBody({ logo: logoBody() }), "brand-2"),
          tagged(200, brandBody(), "brand-3"),
        ],
        "PUT /console/api/branding/logo": [tagged(200, logoBody(), "brand-2")],
        "DELETE /console/api/branding/logo": [empty(204)],
      }),
    );
    let card = await brandCard();
    expect(within(card).getByText(en.noLogo)).toBeTruthy();
    expect(within(card).queryByRole("button", { name: en.removeLogo })).toBeNull();
    await user.click(within(card).getByRole("button", { name: en.chooseLogo }));
    let dialog = await screen.findByRole("dialog");
    const set = within(dialog).getByRole("button", { name: en.setLogo });
    expect(disabled(set)).toBe(true);

    // A file larger than Hodor takes is refused before it is sent.
    await user.upload(fileInput(dialog), pngFile(262_145));
    expect(within(dialog).getByText(en.logoFileTooLarge)).toBeTruthy();
    expect(disabled(within(dialog).getByRole("button", { name: en.setLogo }))).toBe(true);

    const file = pngFile(1024);
    await user.upload(fileInput(dialog), file);
    expect(within(dialog).queryByText(en.logoFileTooLarge)).toBeNull();
    await user.click(within(dialog).getByRole("button", { name: en.setLogo }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.path).toBe("/console/api/branding/logo");
    expect(put?.contentType).toBe("image/png");
    expect(put?.ifMatch).toBe('"brand-1"');
    expect(put?.body).toBeInstanceOf(Uint8Array);
    expect([...(put?.body as Uint8Array)]).toEqual([...new Uint8Array(await file.arrayBuffer())]);

    card = await brandCard();
    const shown = await within(card).findByRole("img", { name: en.logoOf("Acme") });
    expect(shown.getAttribute("src")).toBe(`/tenants/acme/branding/logos/${LOGO}.png`);
    await user.click(within(card).getByRole("button", { name: en.removeLogo }));
    dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.removeLogoLead)).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: en.removeLogo }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.at(-2)).toMatchObject({ method: "DELETE", path: "/console/api/branding/logo", ifMatch: '"brand-2"' });
    expect(await within(await brandCard()).findByText(en.noLogo)).toBeTruthy();
  });

  it("checks that every color is written #rrggbb", () => {
    const colors = { accent: "#0b5cad", textOnAccent: "#ffffff", accentText: "#0B5CAD" };
    expect(themeWritten({ light: colors, dark: colors })).toBe(true);
    for (const wrong of ["#fff", "#0b5cad80", "blue", "", "0b5cad"]) {
      expect(themeWritten({ light: colors, dark: { ...colors, accent: wrong } }), wrong).toBe(false);
    }
  });
});

describe("an organization's logo", () => {
  const page = (permissions: string[], organizations: Response[]) => ({
    "GET /console/api/me": [json(200, meBody(permissions))],
    [`GET /console/api/organizations/${ACME}`]: organizations,
    [`GET /console/api/organizations/${ACME}/units`]: [json(200, { items: [unitBody("unit-1", "Sales", null)] })],
    [`GET /console/api/organizations/${ACME}/members?limit=50`]: [json(200, { items: [] })],
    [`GET /console/api/organizations/${ACME}/invitations`]: [json(200, { items: [] })],
  });

  it("is shown in its read, set from a PNG file and removed, with organizations:write", async () => {
    const { sent, user } = show(`/tenants/acme/console/organizations/${ACME}`, {
      ...page(MEMBERSHIPS, [
        tagged(200, namedBody(ACME, "Acme Corporation", { logo: null }), "organization-1"),
        tagged(200, namedBody(ACME, "Acme Corporation", { logo: logoBody(OTHER_LOGO) }), "organization-2"),
        tagged(200, namedBody(ACME, "Acme Corporation", { logo: null }), "organization-3"),
      ]),
      [`PUT /console/api/organizations/${ACME}/logo`]: [tagged(200, logoBody(OTHER_LOGO), "organization-2")],
      [`DELETE /console/api/organizations/${ACME}/logo`]: [empty(204)],
    });
    expect(await screen.findByRole("heading", { name: "Acme Corporation" })).toBeTruthy();
    expect(screen.getByText(en.logoLabel)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.chooseLogo }));
    let dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("heading", { name: en.chooseOrganizationLogoTitle("Acme Corporation") })).toBeTruthy();
    await user.upload(fileInput(dialog), pngFile(512));
    await user.click(within(dialog).getByRole("button", { name: en.setLogo }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "PUT")).toMatchObject({
      path: `/console/api/organizations/${ACME}/logo`,
      contentType: "image/png",
      ifMatch: '"organization-1"',
    });

    const shown = await screen.findByRole("img", { name: en.logoOf("Acme Corporation") });
    expect(shown.getAttribute("src")).toBe(`/tenants/acme/branding/logos/${OTHER_LOGO}.png`);
    await user.click(screen.getByRole("button", { name: en.removeLogo }));
    dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: en.removeLogo }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "DELETE")).toMatchObject({
      path: `/console/api/organizations/${ACME}/logo`,
      ifMatch: '"organization-2"',
    });
    await waitFor(() => expect(screen.queryByRole("img", { name: en.logoOf("Acme Corporation") })).toBeNull());
  });

  it("is only shown to a person who may read the organization", async () => {
    show(`/tenants/acme/console/organizations/${ACME}`, {
      ...page(["users:read", "organizations:read"], [
        json(200, namedBody(ACME, "Acme Corporation", { logo: logoBody(OTHER_LOGO) })),
      ]),
    });
    expect(await screen.findByRole("img", { name: en.logoOf("Acme Corporation") })).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.chooseLogo })).toBeNull();
    expect(screen.queryByRole("button", { name: en.removeLogo })).toBeNull();
  });
});
