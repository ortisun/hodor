import { cleanup, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { en } from "./messages/en";
import { download } from "./parts/download";
import { inOrder } from "./screens/SupportGrantsScreen";
import { countriesReady, hasBound, levelsReady, limitsReady } from "./screens/SettingsScreen";
import { show } from "./showing";
import { ANA, GRANT, grantBody, json, meBody, problem, SECURITY, tagged } from "./testing";

vi.mock("./parts/download", () => ({ download: vi.fn() }));

afterEach(() => {
  cleanup();
  vi.mocked(download).mockClear();
});

const OTHER_GRANT = "0193f3a0-0000-7000-8000-000000000091";

/**
 * The twelve documents of the tenant's settings, each read with its tag.
 * The second factor policy is read twice: by its own card and by the card
 * of text messages, whose form warns when the tenant requires one.
 */
const settings = (permissions: string[] = SECURITY) => ({
  "GET /console/api/me": [json(200, meBody(permissions))],
  "GET /console/api/password-policy": [tagged(200, { min_length: 12, max_length: 128, history_depth: 5 }, "password-1")],
  "GET /console/api/breached-passwords": [tagged(200, { reject: true, when_unreachable: "allow" }, "breached-1")],
  "GET /console/api/session-limit": [
    tagged(200, { maximum: 2, when_reached: "end_oldest" }, "limit-1"),
  ],
  "GET /console/api/session-policy": [
    tagged(200, { idle_timeout_seconds: 1800, absolute_timeout_seconds: 43200 }, "session-1"),
  ],
  "GET /console/api/second-factor-policy": [
    tagged(200, { second_factor: "required" }, "second-1"),
    tagged(200, { second_factor: "required" }, "second-1"),
  ],
  "GET /console/api/registration-policy": [tagged(200, { registration: "closed" }, "registration-1")],
  "GET /console/api/email-sign-in": [tagged(200, { code: false, link: false }, "email-1")],
  "GET /console/api/text-messages": [
    tagged(200, { phone_numbers: false, sign_in: false, second_factor: false, countries: [] }, "texts-1"),
  ],
  "GET /console/api/administrator-sessions": [
    tagged(200, { idle_minutes: 15, phishing_resistant_required: true }, "administrators-1"),
  ],
  "GET /console/api/scim-deprovisioning": [tagged(200, { deprovisioning: "deactivate" }, "scim-1")],
  "GET /console/api/assurance-levels": [
    tagged(
      200,
      {
        levels: [
          { acr: "urn:hodor:acr:single-factor", requirement: "single_factor" },
          { acr: "urn:hodor:acr:mfa", requirement: "multi_factor" },
        ],
      },
      "levels-1",
    ),
  ],
  "GET /console/api/request-limits": [
    tagged(
      200,
      {
        limits: [],
        in_force: [
          { endpoint: "token", bound: "tenant", per_minute: 30000, ceiling: 30000 },
          { endpoint: "token", bound: "address", per_minute: 600, ceiling: 600 },
        ],
      },
      "limits-1",
    ),
  ],
  "GET /console/api/retention": [tagged(200, { audit_records_days: null, sessions_days: null, sign_in_history_days: null, account_deletion_grace_days: 14 }, "retention-1")],
});

/** Opens the form of a card by its title. */
async function openCard(user: ReturnType<typeof show>["user"], title: string) {
  const card = (await screen.findByRole("heading", { name: title })).closest("section");
  await user.click(await within(card as HTMLElement).findByRole("button", { name: en.oauthChange }));
  return screen.findByRole("dialog");
}

async function replace(user: ReturnType<typeof show>["user"], field: HTMLElement, value: string) {
  await user.clear(field);
  if (value !== "") {
    await user.type(field, value);
  }
}

describe("the tenant's settings", () => {
  it("are under Settings, one card for each document, as the server has them", async () => {
    show("/tenants/acme/console/settings", settings());
    const link = await screen.findByRole("link", { name: en.tenantSettings });
    expect(link.getAttribute("href")).toBe("/tenants/acme/console/settings");
    for (const title of [
      en.passwordPolicyTitle,
      en.breachedTitle,
      en.sessionLimitTitle,
      en.sessionPolicyTitle,
      en.secondFactorTitle,
      en.registrationTitle,
      en.emailSignInTitle,
      en.textMessagesTitle,
      en.administratorSessionsTitle,
      en.scimTitle,
      en.assuranceTitle,
      en.limitsTitle,
      en.retentionTitle,
    ]) {
      expect(await screen.findByRole("heading", { name: title })).toBeTruthy();
    }
    expect(await screen.findByText(en.characters(12))).toBeTruthy();
    expect(screen.getByText(en.minutes(30))).toBeTruthy();
    expect(screen.getByText(en.hours(12))).toBeTruthy();
    expect(screen.getByText("urn:hodor:acr:mfa")).toBeTruthy();
    expect(screen.getByText(en.keptForever)).toBeTruthy();
    expect(screen.getByText(en.noOwnLimits)).toBeTruthy();
  });

  it("shows only the cards a person may read, without a way to change them", async () => {
    const { sent } = show("/tenants/acme/console/settings", settings(["users:read"]));
    expect(await screen.findByRole("heading", { name: en.passwordPolicyTitle })).toBeTruthy();
    expect(await screen.findByText(en.characters(12))).toBeTruthy();
    expect(screen.queryByRole("heading", { name: en.assuranceTitle })).toBeNull();
    expect(screen.queryByRole("heading", { name: en.limitsTitle })).toBeNull();
    expect(screen.queryByRole("heading", { name: en.retentionTitle })).toBeNull();
    expect(screen.queryByRole("button", { name: en.oauthChange })).toBeNull();
    expect(sent.some((request) => request.path === "/console/api/retention")).toBe(false);
  });

  it("open for a person who reads only the assurance levels, with that card alone", async () => {
    const { sent } = show("/tenants/acme/console/settings", settings(["assurance-levels:read"]));
    const link = await screen.findByRole("link", { name: en.tenantSettings });
    expect(link.getAttribute("href")).toBe("/tenants/acme/console/settings");
    expect(await screen.findByText("urn:hodor:acr:mfa")).toBeTruthy();
    expect(screen.queryByRole("heading", { name: en.passwordPolicyTitle })).toBeNull();
    expect(screen.queryByRole("heading", { name: en.limitsTitle })).toBeNull();
    expect(screen.queryByRole("heading", { name: en.retentionTitle })).toBeNull();
    expect(screen.queryByRole("heading", { name: en.notFoundTitle })).toBeNull();
    expect(sent.some((request) => request.path === "/console/api/password-policy")).toBe(false);
  });

  it("open for a person who reads only the audit log, with the retention alone", async () => {
    const { sent } = show("/tenants/acme/console/settings", settings(["audit:read"]));
    expect(await screen.findByRole("heading", { name: en.retentionTitle })).toBeTruthy();
    expect(await screen.findByText(en.keptForever)).toBeTruthy();
    expect(screen.getByRole("link", { name: en.tenantSettings })).toBeTruthy();
    expect(screen.queryByRole("heading", { name: en.passwordPolicyTitle })).toBeNull();
    expect(screen.queryByRole("heading", { name: en.assuranceTitle })).toBeNull();
    expect(sent.some((request) => request.path === "/console/api/password-policy")).toBe(false);
    expect(sent.some((request) => request.path === "/console/api/assurance-levels")).toBe(false);
  });

  it("stay closed, and out of the navigation, for a person who reads none of them", async () => {
    const { sent } = show("/tenants/acme/console/settings", settings(["groups:read"]));
    expect(await screen.findByRole("heading", { name: en.notFoundTitle })).toBeTruthy();
    expect(screen.queryByRole("link", { name: en.tenantSettings })).toBeNull();
    expect(sent.some((request) => request.path.startsWith("/console/api/") && request.path !== "/console/api/me")).toBe(false);
  });

  it("changes the password policy at level 2, with the tenant typed, the tag of its read and a warning when weaker", async () => {
    const { sent, user } = show("/tenants/acme/console/settings", {
      ...settings(),
      "PUT /console/api/password-policy": [tagged(200, { min_length: 10, max_length: 64, history_depth: 5 }, "password-2")],
    });
    const dialog = await openCard(user, en.passwordPolicyTitle);
    expect(within(dialog).getByText(en.level(2), { exact: false })).toBeTruthy();
    await replace(user, within(dialog).getByLabelText(en.passwordMinLabel), "10");
    await replace(user, within(dialog).getByLabelText(en.passwordMaxLabel), "64");
    expect(within(dialog).getByText(en.passwordWeakerWarning)).toBeTruthy();
    const save = within(dialog).getByRole("button", { name: en.savePasswordPolicy });
    expect(save.getAttribute("aria-disabled")).toBe("true");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(save);
    expect(await screen.findByText(en.characters(10))).toBeTruthy();
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.path).toBe("/console/api/password-policy");
    expect(put?.body).toEqual({ min_length: 10, max_length: 64, history_depth: 5 });
    expect(put?.ifMatch).toBe('"password-1"');
  });

  it("refuses a password policy outside its bounds before sending it", async () => {
    const { sent, user } = show("/tenants/acme/console/settings", settings());
    const dialog = await openCard(user, en.passwordPolicyTitle);
    await replace(user, within(dialog).getByLabelText(en.passwordMinLabel), "7");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    expect(within(dialog).getByRole("button", { name: en.savePasswordPolicy }).getAttribute("aria-disabled")).toBe("true");
    expect(sent.some((request) => request.method === "PUT")).toBe(false);
  });

  it("changes the maximum using the version of the session limit", async () => {
    const { sent, user } = show("/tenants/acme/console/settings", {
      ...settings(),
      "PUT /console/api/session-limit": [
        tagged(200, { maximum: 3, when_reached: "end_oldest" }, "limit-2"),
      ],
    });
    const dialog = await openCard(user, en.sessionLimitTitle);
    await replace(user, within(dialog).getByLabelText(en.sessionLimitMaximum), "3");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(within(dialog).getByRole("button", { name: en.saveSessionLimit }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.body).toEqual({ maximum: 3, when_reached: "end_oldest" });
    expect(put?.ifMatch).toBe('"limit-1"');
  });

  it("asks for a session in minutes and hours, and sends seconds", async () => {
    const { sent, user } = show("/tenants/acme/console/settings", {
      ...settings(),
      "PUT /console/api/session-policy": [
        tagged(200, { idle_timeout_seconds: 600, absolute_timeout_seconds: 28800 }, "session-2"),
      ],
    });
    const dialog = await openCard(user, en.sessionPolicyTitle);
    expect((within(dialog).getByLabelText(en.sessionIdleLabel) as HTMLInputElement).value).toBe("30");
    expect((within(dialog).getByLabelText(en.sessionAbsoluteLabel) as HTMLInputElement).value).toBe("12");
    await replace(user, within(dialog).getByLabelText(en.sessionIdleLabel), "10");
    await replace(user, within(dialog).getByLabelText(en.sessionAbsoluteLabel), "8");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(within(dialog).getByRole("button", { name: en.saveSessionPolicy }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.body).toEqual({ idle_timeout_seconds: 600, absolute_timeout_seconds: 28800 });
    expect(put?.ifMatch).toBe('"session-1"');
  });

  it("says what turning the second factor off and opening registration let in", async () => {
    const { sent, user } = show("/tenants/acme/console/settings", {
      ...settings(),
      "PUT /console/api/second-factor-policy": [tagged(200, { second_factor: "not_required" }, "second-2")],
      "PUT /console/api/registration-policy": [tagged(200, { registration: "open" }, "registration-2")],
    });
    let dialog = await openCard(user, en.secondFactorTitle);
    await user.click(within(dialog).getByRole("switch", { name: en.secondFactorLabel }));
    expect(within(dialog).getByText(en.secondFactorOffWarning)).toBeTruthy();
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(within(dialog).getByRole("button", { name: en.saveSecondFactor }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    dialog = await openCard(user, en.registrationTitle);
    await user.click(within(dialog).getByRole("switch", { name: en.registrationLabel }));
    expect(within(dialog).getByText(en.registrationOpenWarning)).toBeTruthy();
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(within(dialog).getByRole("button", { name: en.saveRegistration }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    const puts = sent.filter((request) => request.method === "PUT");
    expect(puts.map((request) => [request.path, request.body, request.ifMatch])).toEqual([
      ["/console/api/second-factor-policy", { second_factor: "not_required" }, '"second-1"'],
      ["/console/api/registration-policy", { registration: "open" }, '"registration-1"'],
    ]);
  });

  it("changes email sign-in and SCIM deprovisioning at level 1, without typing", async () => {
    const { sent, user } = show("/tenants/acme/console/settings", {
      ...settings(),
      "PUT /console/api/email-sign-in": [tagged(200, { code: true, link: false }, "email-2")],
      "PUT /console/api/scim-deprovisioning": [tagged(200, { deprovisioning: "delete" }, "scim-2")],
    });
    let dialog = await openCard(user, en.emailSignInTitle);
    expect(within(dialog).queryByLabelText(en.typeToConfirm("acme"))).toBeNull();
    await user.click(within(dialog).getByRole("switch", { name: en.emailCodeLabel }));
    await user.click(within(dialog).getByRole("button", { name: en.saveEmailSignIn }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    dialog = await openCard(user, en.scimTitle);
    expect(within(dialog).queryByLabelText(en.typeToConfirm("acme"))).toBeNull();
    await user.click(within(dialog).getByRole("combobox", { name: en.scimLabel }));
    await user.click(await screen.findByRole("option", { name: en.scimDeprovisioning["delete"] }));
    expect(within(dialog).getByText(en.scimDeleteWarning)).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: en.saveScim }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    const puts = sent.filter((request) => request.method === "PUT");
    expect(puts.map((request) => [request.body, request.ifMatch])).toEqual([
      [{ code: true, link: false }, '"email-1"'],
      [{ deprovisioning: "delete" }, '"scim-1"'],
    ]);
  });

  it("says that administrators' sessions apply to the person using the console, and warns when the key rule goes", async () => {
    const { sent, user } = show("/tenants/acme/console/settings", {
      ...settings(),
      "PUT /console/api/administrator-sessions": [
        tagged(200, { idle_minutes: 5, phishing_resistant_required: false }, "administrators-2"),
      ],
    });
    const dialog = await openCard(user, en.administratorSessionsTitle);
    expect(within(dialog).getByText(en.administratorSessionsNow)).toBeTruthy();
    await replace(user, within(dialog).getByLabelText(en.administratorIdleLabel), "5");
    await user.click(within(dialog).getByRole("switch", { name: en.administratorKeyLabel }));
    expect(within(dialog).getByText(en.administratorKeyOffWarning)).toBeTruthy();
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(within(dialog).getByRole("button", { name: en.saveAdministratorSessions }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.body).toEqual({ idle_minutes: 5, phishing_resistant_required: false });
    expect(put?.ifMatch).toBe('"administrators-1"');
  });

  it("adds an assurance level, its requirement one not yet taken, and sends them all", async () => {
    const { sent, user } = show("/tenants/acme/console/settings", {
      ...settings(),
      "PUT /console/api/assurance-levels": [
        tagged(200, { levels: [{ acr: "urn:hodor:acr:single-factor", requirement: "single_factor" }] }, "levels-2"),
      ],
    });
    const dialog = await openCard(user, en.assuranceTitle);
    await user.click(within(dialog).getByRole("button", { name: en.addLevel }));
    const names = within(dialog).getAllByLabelText(en.assuranceNameLabel);
    expect(names).toHaveLength(3);
    expect(within(dialog).queryByRole("button", { name: en.addLevel })).toBeNull();
    await user.type(names[2] as HTMLElement, "urn:example:keys");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(within(dialog).getByRole("button", { name: en.saveAssurance }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.body).toEqual({
      levels: [
        { acr: "urn:hodor:acr:single-factor", requirement: "single_factor" },
        { acr: "urn:hodor:acr:mfa", requirement: "multi_factor" },
        { acr: "urn:example:keys", requirement: "phishing_resistant" },
      ],
    });
    expect(put?.ifMatch).toBe('"levels-1"');
  });

  it("adds a bound on requests at level 1, and shows the bounds in force beside the ceiling", async () => {
    const { sent, user } = show("/tenants/acme/console/settings", {
      ...settings(),
      "PUT /console/api/request-limits": [
        tagged(
          200,
          {
            limits: [{ endpoint: "token", bound: "address", per_minute: 100 }],
            in_force: [{ endpoint: "token", bound: "address", per_minute: 100, ceiling: 600 }],
          },
          "limits-2",
        ),
      ],
    });
    expect(await screen.findAllByText(en.limitedEndpoints["token"] ?? "")).toHaveLength(2);
    const dialog = await openCard(user, en.limitsTitle);
    expect(within(dialog).queryByLabelText(en.typeToConfirm("acme"))).toBeNull();
    await user.click(within(dialog).getByRole("button", { name: en.addLimit }));
    await user.type(within(dialog).getByLabelText(en.limitCountLabel), "100");
    await user.click(within(dialog).getByRole("button", { name: en.saveLimits }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.body).toEqual({ limits: [{ endpoint: "token", bound: "address", per_minute: 100 }] });
    expect(put?.ifMatch).toBe('"limits-1"');
    expect(await screen.findByText("600")).toBeTruthy();
  });

  it("keeps audit records and an account asked to be deleted for a time, at level 2, saying that the worker removes the oldest", async () => {
    const { sent, user } = show("/tenants/acme/console/settings", {
      ...settings(),
      "PUT /console/api/retention": [tagged(200, { audit_records_days: 365, sessions_days: null, sign_in_history_days: null, account_deletion_grace_days: 7 }, "retention-2")],
    });
    const dialog = await openCard(user, en.retentionTitle);
    await user.click(within(dialog).getByRole("switch", { name: en.retentionAuditForever }));
    expect(within(dialog).getByText(en.retentionShorterWarning)).toBeTruthy();
    await replace(user, within(dialog).getByLabelText(en.retentionAuditLabel), "29");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    expect(within(dialog).getByRole("button", { name: en.saveRetention }).getAttribute("aria-disabled")).toBe("true");
    await replace(user, within(dialog).getByLabelText(en.retentionAuditLabel), "365");
    await replace(user, within(dialog).getByLabelText(en.retentionGraceLabel), "31");
    expect(within(dialog).getByRole("button", { name: en.saveRetention }).getAttribute("aria-disabled")).toBe("true");
    await replace(user, within(dialog).getByLabelText(en.retentionGraceLabel), "7");
    await user.click(within(dialog).getByRole("button", { name: en.saveRetention }));
    expect(await screen.findByText(en.days(365))).toBeTruthy();
    expect(await screen.findByText(en.days(7))).toBeTruthy();
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.body).toEqual({ audit_records_days: 365, sessions_days: null, sign_in_history_days: null, account_deletion_grace_days: 7 });
    expect(put?.ifMatch).toBe('"retention-1"');
  });

  it("changes text messages at level 2: phone numbers first, then their uses, with the countries", async () => {
    const { sent, user } = show("/tenants/acme/console/settings", {
      ...settings(),
      "PUT /console/api/text-messages": [
        tagged(200, { phone_numbers: true, sign_in: true, second_factor: true, countries: ["55", "351"] }, "texts-2"),
      ],
    });
    const dialog = await openCard(user, en.textMessagesTitle);
    expect(within(dialog).getByText(en.level(2), { exact: false })).toBeTruthy();
    // The uses stay off while phone numbers are off.
    const signIn = within(dialog).getByRole("switch", { name: en.textSignInLabel });
    expect(signIn.getAttribute("aria-disabled") === "true" || signIn.hasAttribute("disabled")).toBe(true);
    await user.click(within(dialog).getByRole("switch", { name: en.phoneNumbersLabel }));
    // Phone numbers on with no country is not one the server takes.
    expect(within(dialog).getByText(en.countriesRule)).toBeTruthy();
    for (const country of ["55", "351"]) {
      await user.click(within(dialog).getByRole("button", { name: en.addCountry }));
      const fields = within(dialog).getAllByLabelText(en.countryLabel);
      await user.click(fields[fields.length - 1] as HTMLElement);
      await user.paste(country);
    }
    expect(within(dialog).queryByText(en.countriesRule)).toBeNull();
    await user.click(within(dialog).getByRole("switch", { name: en.textSignInLabel }));
    expect(within(dialog).getByText(en.textSignInOnWarning)).toBeTruthy();
    await user.click(within(dialog).getByRole("switch", { name: en.textSecondFactorLabel }));
    const save = within(dialog).getByRole("button", { name: en.saveTextMessages });
    expect(save.getAttribute("aria-disabled")).toBe("true");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(save);
    expect(await screen.findByText("+55, +351")).toBeTruthy();
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.path).toBe("/console/api/text-messages");
    expect(put?.body).toEqual({ phone_numbers: true, sign_in: true, second_factor: true, countries: ["55", "351"] });
    expect(put?.ifMatch).toBe('"texts-1"');
  });

  it("says what turning the second factor of text messages off does while the tenant requires one, and turns the uses off with phone numbers", async () => {
    const on = { phone_numbers: true, sign_in: true, second_factor: true, countries: ["55"] };
    const { sent, user } = show("/tenants/acme/console/settings", {
      ...settings(),
      "GET /console/api/text-messages": [tagged(200, on, "texts-1")],
      "PUT /console/api/text-messages": [
        tagged(200, { phone_numbers: false, sign_in: false, second_factor: false, countries: ["55"] }, "texts-2"),
      ],
    });
    const dialog = await openCard(user, en.textMessagesTitle);
    expect(within(dialog).queryByText(en.textSignInOnWarning)).toBeNull();
    await user.click(within(dialog).getByRole("switch", { name: en.textSecondFactorLabel }));
    expect(within(dialog).getByText(en.textSecondFactorOffWarning)).toBeTruthy();
    await user.click(within(dialog).getByRole("switch", { name: en.phoneNumbersLabel }));
    expect(within(dialog).getByRole<HTMLInputElement>("switch", { name: en.textSignInLabel }).checked).toBe(false);
    expect(within(dialog).getByRole<HTMLInputElement>("switch", { name: en.textSecondFactorLabel }).checked).toBe(false);
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(within(dialog).getByRole("button", { name: en.saveTextMessages }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "PUT")?.body).toEqual({
      phone_numbers: false,
      sign_in: false,
      second_factor: false,
      countries: ["55"],
    });
  });

  it("does not warn about the second factor of text messages when the tenant requires none", async () => {
    const { user } = show("/tenants/acme/console/settings", {
      ...settings(),
      "GET /console/api/second-factor-policy": [
        tagged(200, { second_factor: "not_required" }, "second-1"),
        tagged(200, { second_factor: "not_required" }, "second-1"),
      ],
      "GET /console/api/text-messages": [
        tagged(200, { phone_numbers: true, sign_in: false, second_factor: true, countries: ["55"] }, "texts-1"),
      ],
    });
    const dialog = await openCard(user, en.textMessagesTitle);
    await user.click(within(dialog).getByRole("switch", { name: en.textSecondFactorLabel }));
    expect(within(dialog).queryByText(en.textSecondFactorOffWarning)).toBeNull();
  });

  it("shows the server's refusal of a text message policy in the form", async () => {
    const { user } = show("/tenants/acme/console/settings", {
      ...settings(),
      "GET /console/api/text-messages": [
        tagged(200, { phone_numbers: true, sign_in: false, second_factor: false, countries: ["55"] }, "texts-1"),
      ],
      "PUT /console/api/text-messages": [problem(422, "tenant.settings_invalid")],
    });
    const dialog = await openCard(user, en.textMessagesTitle);
    await user.click(within(dialog).getByRole("switch", { name: en.textSignInLabel }));
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(within(dialog).getByRole("button", { name: en.saveTextMessages }));
    expect(await within(dialog).findByRole("alert")).toBeTruthy();
    expect(screen.getByRole("dialog")).toBeTruthy();
  });

  it("shows the latest when the document changed since it was read", async () => {
    const { user } = show("/tenants/acme/console/settings", {
      ...settings(),
      "PUT /console/api/email-sign-in": [problem(412, "request.precondition_failed")],
    });
    const dialog = await openCard(user, en.emailSignInTitle);
    await user.click(within(dialog).getByRole("switch", { name: en.emailLinkLabel }));
    await user.click(within(dialog).getByRole("button", { name: en.saveEmailSignIn }));
    expect(await within(dialog).findByText(en.changedSinceOpened)).toBeTruthy();
  });
});

describe("the rules of the settings' forms", () => {
  it("takes from one to fifty country calling codes, each once, while phone numbers are on", () => {
    expect(countriesReady([], false)).toBe(true);
    expect(countriesReady([], true)).toBe(false);
    expect(countriesReady(["55", "351", "1"], true)).toBe(true);
    expect(countriesReady([" 55 "], true)).toBe(true);
    expect(countriesReady(["55", "55"], true)).toBe(false);
    expect(countriesReady(["+55"], true)).toBe(false);
    expect(countriesReady(["0"], true)).toBe(false);
    expect(countriesReady(["1234"], true)).toBe(false);
    expect(countriesReady([""], false)).toBe(false);
    expect(countriesReady(Array.from({ length: 50 }, (_, index) => String(index + 1)), true)).toBe(true);
    expect(countriesReady(Array.from({ length: 51 }, (_, index) => String(index + 1)), true)).toBe(false);
  });

  it("offers no bound per client where an endpoint has none", () => {
    expect(hasBound("token", "client")).toBe(true);
    expect(hasBound("interaction", "client")).toBe(false);
    expect(hasBound("authorization_api", "address")).toBe(true);
    expect(limitsReady([{ endpoint: "identity_provider", bound: "client", count: "5" }])).toBe(false);
    expect(hasBound("device_authorization", "client")).toBe(true);
    expect(hasBound("device_verification", "client")).toBe(false);
    expect(limitsReady([{ endpoint: "device_verification", bound: "address", count: "20" }])).toBe(true);
    expect(
      limitsReady([
        { endpoint: "token", bound: "address", count: "5" },
        { endpoint: "token", bound: "address", count: "6" },
      ]),
    ).toBe(false);
    expect(limitsReady([{ endpoint: "token", bound: "address", count: "1000001" }])).toBe(false);
    expect(limitsReady([])).toBe(true);
  });

  it("takes one to three levels, each its own name without spaces and its own requirement", () => {
    expect(levelsReady([])).toBe(false);
    expect(levelsReady([{ acr: "urn:a", requirement: "single_factor" }])).toBe(true);
    expect(levelsReady([{ acr: "urn a", requirement: "single_factor" }])).toBe(false);
    expect(
      levelsReady([
        { acr: "urn:a", requirement: "single_factor" },
        { acr: "urn:b", requirement: "single_factor" },
      ]),
    ).toBe(false);
  });
});

describe("support grants", () => {
  const grants = () => ({
    "GET /console/api/me": [json(200, meBody(SECURITY))],
    "GET /console/api/support-grants": [
      json(200, {
        items: [
          grantBody({
            id: OTHER_GRANT,
            state: "ended",
            reason: "An older ticket",
            scope: ["keys:read"],
            ended_by: { kind: "user", id: ANA },
          }),
          grantBody(),
        ],
      }),
    ],
  });

  it("lists the grants that wait first, with who asks, why, each permission in words and the minutes", async () => {
    show("/tenants/acme/console/support-grants", grants());
    expect(await screen.findByText(en.grantWaiting(1))).toBeTruthy();
    const rows = screen.getAllByRole("row");
    expect(within(rows[1] as HTMLElement).getByText(grantBody().reason)).toBeTruthy();
    expect(within(rows[2] as HTMLElement).getByText("An older ticket")).toBeTruthy();
    expect(
      screen.getByText(
        `${en.supportPermissions["audit:read"]}, ${en.supportPermissions["users:read"]} · ${en.grantMinutes(60)}`,
      ),
    ).toBeTruthy();
    expect(inOrder([]).length).toBe(0);
  });

  it("approves a grant read whole, at level 2, with the tenant typed and the tag of its read", async () => {
    const { sent, user } = show("/tenants/acme/console/support-grants", {
      ...grants(),
      [`GET /console/api/support-grants/${GRANT}`]: [tagged(200, grantBody(), "grant-1")],
      [`POST /console/api/support-grants/${GRANT}:approve`]: [
        tagged(200, grantBody({ state: "active", answered_by: { kind: "user", id: ANA }, answered_at: "2026-12-04T10:05:00Z" }), "grant-2"),
      ],
    });
    const views = await screen.findAllByRole("button", { name: en.viewGrant });
    await user.click(views[0] as HTMLElement);
    let dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("support@hodor.example")).toBeTruthy();
    expect(within(dialog).getByText(en.supportPermissions["users:read"] ?? "")).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: en.approveGrant }));
    dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.approveRecordedValue)).toBeTruthy();
    expect(within(dialog).getByText("support@hodor.example")).toBeTruthy();
    const confirm = within(dialog).getByRole("button", { name: en.approveGrantConfirm });
    expect(confirm.getAttribute("aria-disabled")).toBe("true");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(confirm);
    expect((await screen.findAllByText(en.grantApproved)).length).toBeGreaterThan(0);
    const post = sent.find((request) => request.method === "POST");
    expect(post?.path).toBe(`/console/api/support-grants/${GRANT}:approve`);
    expect(post?.ifMatch).toBe('"grant-1"');
    expect(post?.idempotencyKey).not.toBeNull();
  });

  it("denies a grant that waits, and ends one in force, at level 1", async () => {
    const { sent, user } = show("/tenants/acme/console/support-grants", {
      ...grants(),
      [`GET /console/api/support-grants/${GRANT}`]: [
        tagged(200, grantBody(), "grant-1"),
        tagged(200, grantBody({ state: "active" }), "grant-3"),
      ],
      [`POST /console/api/support-grants/${GRANT}:deny`]: [tagged(200, grantBody({ state: "denied" }), "grant-2")],
      [`POST /console/api/support-grants/${GRANT}:end`]: [tagged(200, grantBody({ state: "ended" }), "grant-4")],
    });
    const views = await screen.findAllByRole("button", { name: en.viewGrant });
    await user.click(views[0] as HTMLElement);
    let dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: en.denyGrant }));
    dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByLabelText(en.typeToConfirm("acme"))).toBeNull();
    await user.click(within(dialog).getByRole("button", { name: en.denyGrantConfirm }));
    expect((await screen.findAllByText(en.grantDenied)).length).toBeGreaterThan(0);
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    // The grant answered no longer waits: it is listed after the others, as the server ordered them.
    const row = screen.getByText(grantBody().reason).closest("tr") as HTMLElement;
    await user.click(within(row).getByRole("button", { name: en.viewGrant }));
    dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByRole("button", { name: en.approveGrant })).toBeNull();
    await user.click(within(dialog).getByRole("button", { name: en.endGrant }));
    dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: en.endGrantConfirm }));
    expect((await screen.findAllByText(en.grantEndedSaid)).length).toBeGreaterThan(0);

    const posts = sent.filter((request) => request.method === "POST");
    expect(posts.map((request) => [request.path, request.ifMatch])).toEqual([
      [`/console/api/support-grants/${GRANT}:deny`, '"grant-1"'],
      [`/console/api/support-grants/${GRANT}:end`, '"grant-3"'],
    ]);
  });

  it("offers no answer to someone who may only read grants", async () => {
    const { user } = show("/tenants/acme/console/support-grants", {
      ...grants(),
      "GET /console/api/me": [json(200, meBody(["support-grants:read"]))],
      [`GET /console/api/support-grants/${GRANT}`]: [tagged(200, grantBody(), "grant-1")],
    });
    const views = await screen.findAllByRole("button", { name: en.viewGrant });
    await user.click(views[0] as HTMLElement);
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByRole("button", { name: en.approveGrant })).toBeNull();
    expect(within(dialog).queryByRole("button", { name: en.denyGrant })).toBeNull();
  });
});

describe("the audit log's chain and export", () => {
  const audit = (permissions: string[] = SECURITY) => ({
    "GET /console/api/me": [json(200, meBody(permissions))],
    "GET /console/api/audit-records?limit=50": [json(200, { items: [] })],
    "GET /console/api/audit-chain": [
      new Response(
        `{"head":{"sequence":9007199254740993,"hash":"9a41"},"anchor":{"sequence":99,"hash":"5d1c","removed":99,"cut_at":"2026-12-01T03:00:00Z"}}`,
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    ],
  });

  it("shows the head of the chain, its every digit, and where retention last cut it", async () => {
    show("/tenants/acme/console/audit", audit());
    expect(await screen.findByText("9007199254740993")).toBeTruthy();
    expect(screen.getByText("9a41")).toBeTruthy();
    expect(screen.getByText("5d1c")).toBeTruthy();
  });

  it("says a chain never cut", async () => {
    show("/tenants/acme/console/audit", {
      ...audit(),
      "GET /console/api/audit-chain": [json(200, { head: { sequence: 4, hash: "aa" }, anchor: null })],
    });
    expect(await screen.findByText(en.chainNeverCut)).toBeTruthy();
  });

  it("exports a run at level 2, with the tenant typed, downloads it as the server names it and says where the next part starts", async () => {
    const lines = [
      `{"tenant":"acme","after":{"sequence":99,"hash":"5d1c"}}`,
      `{"sequence":100,"hash":"aa"}`,
      `{"end":true,"records":1,"last":{"sequence":100,"hash":"aa"},"next":101}`,
    ].join("\n");
    const { sent, user } = show("/tenants/acme/console/audit", {
      ...audit(),
      "GET /console/api/audit-records/export?from=100": [
        new Response(lines, {
          status: 200,
          headers: {
            "Content-Type": "application/x-ndjson",
            "Content-Disposition": 'attachment; filename="audit-acme-100-100.ndjson"',
          },
        }),
      ],
    });
    await user.click(await screen.findByRole("button", { name: en.exportAuditLog }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.level(2), { exact: false })).toBeTruthy();
    await user.type(within(dialog).getByLabelText(en.exportFromLabel), "0100");
    expect(within(dialog).getByText(en.exportNotNumber)).toBeTruthy();
    await replace(user, within(dialog).getByLabelText(en.exportFromLabel), "100");
    const submit = within(dialog).getByRole("button", { name: en.exportSubmit });
    expect(submit.getAttribute("aria-disabled")).toBe("true");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(submit);
    expect(
      await screen.findByText(`${en.exportDone(1, "audit-acme-100-100.ndjson")} ${en.exportNext("101")}`),
    ).toBeTruthy();
    expect(download).toHaveBeenCalledWith(lines, "audit-acme-100-100.ndjson", "application/x-ndjson");
    expect(sent.find((request) => request.path.startsWith("/console/api/audit-records/export"))?.path).toBe(
      "/console/api/audit-records/export?from=100",
    );
  });

  it("offers the export to whoever may read the audit log, an auditor too", async () => {
    show("/tenants/acme/console/audit", audit(["audit:read"]));
    expect(await screen.findByText("9a41")).toBeTruthy();
    expect(screen.getByRole("button", { name: en.exportAuditLog })).toBeTruthy();
  });
});
