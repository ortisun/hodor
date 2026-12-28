import { cleanup, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { en } from "./messages/en";
import { show } from "./showing";
import {
  ANA,
  attributeBody,
  EMERGENCY,
  empty,
  json,
  markBody,
  meBody,
  problem,
  tagged,
  userBody,
} from "./testing";

afterEach(cleanup);

const BIA = "0193f1c2-0000-7000-8000-0000000000b9";
const BILLING_CLIENT = "0193f1c2-0000-7000-8000-0000000000c9";
/** What a tenant administrator may do on a person's page, without the sections of other screens. */
const PEOPLE = ["users:read", "users:write", "credentials:write"];
const ATTRIBUTES = "GET /console/api/custom-attributes?limit=50";

const bia = (more: Record<string, unknown> = {}) =>
  userBody(BIA, "bia@example.com", { display_name: "Bia Souza", claims: { phone_number_verified: false }, ...more });

/** The page of Bia, with the answers of every read of a person's sections. */
const page = (more: Record<string, unknown[]> = {}, permissions = PEOPLE) => ({
  "GET /console/api/me": [json(200, meBody(permissions))],
  [`GET /console/api/users/${BIA}`]: [tagged(200, bia(), "user-1")],
  [ATTRIBUTES]: [json(200, { items: [] })],
  [`GET /console/api/users/${BIA}/consents`]: [json(200, { items: [] })],
  [`GET /console/api/users/${BIA}/break-glass`]: [problem(404, "identity.break_glass_account_not_found")],
  ...more,
});

async function openForm(user: ReturnType<typeof show>["user"], label: string) {
  await user.click(await screen.findByRole("button", { name: label }));
  return screen.findByRole("dialog");
}

describe("a person's page", () => {
  it("changes only what changed, with the tag of the person's read", async () => {
    const { sent, user } = show(`/tenants/acme/console/users/${BIA}`, {
      ...page(),
      [`PATCH /console/api/users/${BIA}`]: [tagged(200, bia({ display_name: "Bia Lima", locale: "pt-BR" }), "user-2")],
    });
    // The first Change is the profile's; the claims have their own.
    await user.click((await screen.findAllByRole("button", { name: en.personChange }))[0] as HTMLElement);
    const dialog = await screen.findByRole("dialog");
    const name = within(dialog).getByLabelText(en.displayNameLabel);
    await user.clear(name);
    await user.type(name, "Bia Lima");
    await user.type(within(dialog).getByLabelText(en.language), "pt-BR");
    await user.click(within(dialog).getByRole("button", { name: en.personSave }));
    expect(await screen.findByRole("heading", { name: "Bia Lima" })).toBeTruthy();
    const patch = sent.find((request) => request.method === "PATCH");
    expect(patch?.body).toEqual({ display_name: "Bia Lima", locale: "pt-BR" });
    expect(patch?.ifMatch).toBe('"user-1"');
  });

  it("sends a link to a new address only with the person's address typed in full", async () => {
    const { sent, user } = show(`/tenants/acme/console/users/${BIA}`, {
      ...page(),
      [`POST /console/api/users/${BIA}:change-email`]: [
        json(202, { email: "bia.lima@example.com", expires_at: "2026-12-05T10:00:00Z" }),
      ],
    });
    const dialog = await openForm(user, en.changeEmail);
    expect(within(dialog).getByText(en.level(2), { exact: false })).toBeTruthy();
    await user.type(within(dialog).getByLabelText(en.newEmailLabel), "bia.lima@example.com");
    const send = within(dialog).getByRole("button", { name: en.sendLink });
    expect(send.getAttribute("aria-disabled")).toBe("true");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("bia@example.com")), "bia@example.com");
    await user.click(send);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const post = sent.find((request) => request.method === "POST");
    expect(post?.body).toEqual({ email: "bia.lima@example.com" });
    expect(post?.ifMatch).toBeNull();
  });

  it("gives a temporary password typed twice, and never shows it again", async () => {
    const secret = "correct horse battery staple";
    const { sent, user } = show(`/tenants/acme/console/users/${BIA}`, {
      ...page(),
      [`PUT /console/api/users/${BIA}/password`]: [problem(422, "credential.password_breached"), empty(204)],
    });
    const dialog = await openForm(user, en.givePassword);
    const first = within(dialog).getByLabelText(en.temporaryPasswordLabel);
    expect(first.getAttribute("type")).toBe("password");
    await user.type(first, secret);
    await user.type(within(dialog).getByLabelText(en.temporaryPasswordAgainLabel), "something else");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("bia@example.com")), "bia@example.com");
    const give = within(dialog).getByRole("button", { name: en.givePasswordButton });
    expect(give.getAttribute("aria-disabled")).toBe("true");
    expect(within(dialog).getByText(en.passwordsDiffer)).toBeTruthy();

    const again = within(dialog).getByLabelText(en.temporaryPasswordAgainLabel);
    await user.clear(again);
    await user.type(again, secret);
    await user.click(give);
    expect(await within(dialog).findByText(en.valueInvalid["credential.password_breached"] ?? "")).toBeTruthy();
    await user.click(give);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.filter((request) => request.method === "PUT").map((request) => request.body)).toEqual([
      { password: secret },
      { password: secret },
    ]);
    expect(document.body.innerHTML.includes(secret)).toBe(false);
    expect((await screen.findAllByText(en.passwordGiven("Bia Souza"))).length).toBeGreaterThan(0);
  });

  it("replaces the standard claims with the tag of the read, a field left empty removing its claim", async () => {
    const { sent, user } = show(`/tenants/acme/console/users/${BIA}`, {
      ...page(),
      [`GET /console/api/users/${BIA}`]: [
        tagged(200, bia({ claims: { given_name: "Bia", phone_number: "+5511912345678", phone_number_verified: false } }), "user-1"),
      ],
      [`PUT /console/api/users/${BIA}/claims`]: [tagged(200, bia({ claims: { family_name: "Lima" } }), "user-2")],
    });
    const claims = (await screen.findByRole("heading", { name: en.standardClaims })).closest("div") as HTMLElement;
    expect(await screen.findByText("+5511912345678")).toBeTruthy();
    await user.click(within(claims.parentElement as HTMLElement).getByRole("button", { name: en.personChange }));
    const dialog = await screen.findByRole("dialog");
    await user.clear(within(dialog).getByLabelText(en.claimLabel("given_name")));
    await user.type(within(dialog).getByLabelText(en.claimLabel("family_name")), "Lima");
    await user.click(within(dialog).getByRole("switch", { name: en.phoneVerifiedLabel }));
    await user.click(within(dialog).getByRole("button", { name: en.saveClaims }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.body).toEqual({ family_name: "Lima", phone_number: "+5511912345678", phone_number_verified: true });
    expect(put?.ifMatch).toBe('"user-1"');
  });

  it("sets custom attributes with a field of each type, refusing a value outside its bounds", async () => {
    const { sent, user } = show(`/tenants/acme/console/users/${BIA}`, {
      ...page(),
      [`GET /console/api/users/${BIA}`]: [tagged(200, bia({ attributes: { department: "Sales" } }), "user-1")],
      [ATTRIBUTES]: [
        json(200, {
          items: [
            attributeBody("department", { display_name: "Department", allowed_values: ["Sales", "Support"], required: true }),
            attributeBody("badge_number", { display_name: "Badge number", type: "integer", max_length: null, minimum: 1, maximum: 9999 }),
            attributeBody("contractor", { display_name: "Contractor", type: "boolean", max_length: null }),
            attributeBody("start_date", { display_name: "Start date", type: "date", max_length: null }),
          ],
        }),
      ],
      [`PUT /console/api/users/${BIA}/attributes`]: [
        tagged(200, bia({ attributes: { department: "Support", badge_number: 42, contractor: true, start_date: "2026-03-02" } }), "user-2"),
      ],
    });
    expect(await screen.findByText("Sales")).toBeTruthy();
    const card = screen.getByRole("heading", { name: en.customAttributes }).closest("div")?.parentElement as HTMLElement;
    await user.click(within(card).getByRole("button", { name: en.personChange }));
    const dialog = await screen.findByRole("dialog");

    await user.click(within(dialog).getByRole("combobox", { name: en.attributeRequiredMark("Department") }));
    await user.click(await screen.findByRole("option", { name: "Support" }));
    const badge = within(dialog).getByLabelText("Badge number");
    await user.type(badge, "10000");
    const save = within(dialog).getByRole("button", { name: en.saveAttributes });
    expect(save.getAttribute("aria-disabled")).toBe("true");
    await user.clear(badge);
    await user.type(badge, "42");
    await user.click(within(dialog).getByRole("combobox", { name: "Contractor" }));
    await user.click(await screen.findByRole("option", { name: en.oauthYes }));
    await user.type(within(dialog).getByLabelText("Start date"), "2026-03-02");
    await user.click(save);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.body).toEqual({ department: "Support", badge_number: 42, contractor: true, start_date: "2026-03-02" });
    expect(put?.ifMatch).toBe('"user-1"');
    expect(await screen.findByText("2026-03-02")).toBeTruthy();
  });

  it("withdraws a consent, and reads the consents again", async () => {
    const consent = {
      client_id: BILLING_CLIENT,
      application: "Billing",
      scopes: ["openid", "invoices:read"],
      given_at: "2026-11-20T14:03:11Z",
      expires_at: null,
    };
    const { sent, user } = show(`/tenants/acme/console/users/${BIA}`, {
      ...page(),
      [`GET /console/api/users/${BIA}/consents`]: [json(200, { items: [consent] }), json(200, { items: [] })],
      [`DELETE /console/api/users/${BIA}/consents/${BILLING_CLIENT}`]: [empty(204)],
    });
    expect(await screen.findByText("openid invoices:read")).toBeTruthy();
    const dialog = await openForm(user, en.withdraw);
    expect(within(dialog).queryByLabelText(en.typeToConfirm("bia@example.com"))).toBeNull();
    await user.click(within(dialog).getByRole("button", { name: en.withdrawConsentButton }));
    expect(await screen.findByText(en.noConsents)).toBeTruthy();
    expect(sent.some((request) => request.method === "DELETE")).toBe(true);
  });

  it("reactivates a suspended person, and removes a person with their address typed", async () => {
    const { sent, go, user } = show(`/tenants/acme/console/users/${BIA}`, {
      ...page(),
      [`GET /console/api/users/${BIA}`]: [tagged(200, bia({ status: "suspended", status_reason: "left" }), "user-1")],
      [`POST /console/api/users/${BIA}:reactivate`]: [tagged(200, bia(), "user-2")],
      [`DELETE /console/api/users/${BIA}`]: [empty(204)],
    });
    let dialog = await openForm(user, en.reactivateUser);
    await user.click(within(dialog).getByRole("button", { name: en.reactivateUser }));
    await waitFor(() => expect(screen.queryByRole("button", { name: en.reactivateUser })).toBeNull());
    expect(sent.find((request) => request.method === "POST")?.ifMatch).toBe('"user-1"');

    dialog = await openForm(user, en.removeUser);
    const remove = within(dialog).getByRole("button", { name: en.removeUserButton });
    expect(remove.getAttribute("aria-disabled")).toBe("true");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("bia@example.com")), "bia@example.com");
    await user.click(remove);
    await waitFor(() => expect(go).toHaveBeenCalledWith({ name: "users" }));
    expect(sent.find((request) => request.method === "DELETE")?.ifMatch).toBe('"user-2"');
  });

  it("marks the person as a break-glass account, marks them again after a use, and takes the mark away", async () => {
    const mark = (more: Record<string, unknown> = {}) => markBody({ user_id: BIA, name: "bia@example.com", ...more });
    const { sent, user } = show(`/tenants/acme/console/users/${BIA}`, {
      ...page(),
      [`GET /console/api/users/${BIA}/break-glass`]: [
        problem(404, "identity.break_glass_account_not_found"),
        problem(404, "identity.break_glass_account_not_found"),
        tagged(200, mark({ uses: 2, last_used_at: "2026-12-04T11:00:00Z" }), "mark-2"),
        tagged(200, mark(), "mark-3"),
      ],
      [`PUT /console/api/users/${BIA}/break-glass`]: [
        tagged(200, mark({ uses: 2, last_used_at: "2026-12-04T11:00:00Z" }), "mark-2"),
        tagged(200, mark(), "mark-3"),
      ],
      [`DELETE /console/api/users/${BIA}/break-glass`]: [empty(204)],
    });
    expect(await screen.findByText(en.breakGlassNotMarked)).toBeTruthy();
    let dialog = await openForm(user, en.markBreakGlass);
    await user.type(within(dialog).getByLabelText(en.breakGlassReasonLabel), "In the safe");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("bia@example.com")), "bia@example.com");
    await user.click(within(dialog).getByRole("button", { name: en.markButton }));
    expect(await screen.findByText(en.breakGlassUsed(2))).toBeTruthy();

    dialog = await openForm(user, en.markAgain);
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("bia@example.com")), "bia@example.com");
    await user.click(within(dialog).getByRole("button", { name: en.markButton }));
    await waitFor(() => expect(screen.queryByText(en.breakGlassUsed(2))).toBeNull());

    dialog = await openForm(user, en.unmarkBreakGlass);
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("bia@example.com")), "bia@example.com");
    await user.click(within(dialog).getByRole("button", { name: en.unmarkButton }));
    expect(await screen.findByText(en.breakGlassNotMarked)).toBeTruthy();

    const puts = sent.filter((request) => request.method === "PUT");
    // Marking again starts from the reason the mark holds.
    expect(puts.map((request) => request.body)).toEqual([
      { reason: "In the safe" },
      { reason: "Sealed in the safe of the security office" },
    ]);
    expect(puts[1]?.ifMatch).toBe('"mark-2"');
    expect(sent.find((request) => request.method === "DELETE")?.ifMatch).toBe('"mark-3"');
  });

  it("offers no change to whoever may only read people", async () => {
    show(`/tenants/acme/console/users/${BIA}`, page({}, ["users:read"]));
    expect(await screen.findByText(en.breakGlassNotMarked)).toBeTruthy();
    for (const label of [
      en.personChange,
      en.changeEmail,
      en.givePassword,
      en.removeUser,
      en.markBreakGlass,
    ]) {
      expect(screen.queryByRole("button", { name: label })).toBeNull();
    }
  });

  it("offers none of a person's forms for a workload", async () => {
    show(`/tenants/acme/console/users/${BIA}`, {
      ...page(),
      [`GET /console/api/users/${BIA}`]: [tagged(200, bia({ kind: "service_account" }), "user-1")],
    });
    expect(await screen.findByRole("heading", { name: en.profile })).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.givePassword })).toBeNull();
    expect(screen.queryByRole("heading", { name: en.consents })).toBeNull();
  });
});

describe("the schema of custom attributes", () => {
  const schema = (more: Record<string, unknown[]> = {}, permissions = PEOPLE) => ({
    "GET /console/api/me": [json(200, meBody(permissions))],
    [ATTRIBUTES]: [
      json(200, { items: [attributeBody("department", { display_name: "Department" })] }),
      json(200, { items: [] }),
    ],
    ...more,
  });

  it("lists the attributes, and defines one with only what its type takes", async () => {
    const { sent, user } = show("/tenants/acme/console/custom-attributes", {
      ...schema(),
      "PUT /console/api/custom-attributes/badge_number": [
        json(201, attributeBody("badge_number", { type: "integer", max_length: null })),
      ],
    });
    expect(await screen.findByText("Department")).toBeTruthy();
    const dialog = await openForm(user, en.defineAttribute);
    await user.type(within(dialog).getByLabelText(en.attributeNameLabel), "badge_number");
    await user.click(within(dialog).getByRole("combobox", { name: en.attributeTypeLabel }));
    await user.click(await screen.findByRole("option", { name: en.attributeTypes["integer"] }));
    expect(within(dialog).queryByLabelText(en.maxLengthLabel)).toBeNull();
    await user.type(within(dialog).getByLabelText(en.minimumLabel), "10");
    await user.type(within(dialog).getByLabelText(en.maximumLabel), "1");
    const save = within(dialog).getByRole("button", { name: en.saveAttribute });
    expect(save.getAttribute("aria-disabled")).toBe("true");
    await user.clear(within(dialog).getByLabelText(en.maximumLabel));
    await user.type(within(dialog).getByLabelText(en.maximumLabel), "9999");
    await user.click(save);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.body).toEqual({
      type: "integer",
      display_name: "badge_number",
      required: false,
      editable_by: "administrators",
      minimum: 10,
      maximum: 9999,
    });
    expect(put?.ifMatch).toBeNull();
  });

  it("changes an attribute from a read of it, without its name or its type", async () => {
    const { sent, user } = show("/tenants/acme/console/custom-attributes", {
      ...schema(),
      "GET /console/api/custom-attributes/department": [
        tagged(200, attributeBody("department", { display_name: "Department", allowed_values: ["Sales"] }), "attribute-1"),
      ],
      "PUT /console/api/custom-attributes/department": [tagged(200, attributeBody("department"), "attribute-2")],
    });
    await screen.findByText("Department");
    const dialog = await openForm(user, en.personChange);
    expect(within(dialog).queryByLabelText(en.attributeNameLabel)).toBeNull();
    expect(within(dialog).queryByRole("combobox", { name: en.attributeTypeLabel })).toBeNull();
    expect(within(dialog).getByText(en.attributeBoundsWarning)).toBeTruthy();
    await user.type(within(dialog).getByLabelText(en.allowedValuesLabel), "\nSupport");
    await user.click(within(dialog).getByRole("button", { name: en.saveAttribute }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.ifMatch).toBe('"attribute-1"');
    expect(put?.body).toMatchObject({ type: "text", allowed_values: ["Sales", "Support"], max_length: 200 });
  });

  it("removes an attribute only with its name typed in full", async () => {
    const { sent, user } = show("/tenants/acme/console/custom-attributes", {
      ...schema(),
      "GET /console/api/custom-attributes/department": [tagged(200, attributeBody("department"), "attribute-1")],
      "DELETE /console/api/custom-attributes/department": [empty(204)],
    });
    await screen.findByText("Department");
    const dialog = await openForm(user, en.remove);
    const remove = within(dialog).getByRole("button", { name: en.removeAttributeButton });
    expect(remove.getAttribute("aria-disabled")).toBe("true");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("department")), "department");
    await user.click(remove);
    expect(await screen.findByText(en.noAttributes)).toBeTruthy();
    expect(sent.find((request) => request.method === "DELETE")?.ifMatch).toBe('"attribute-1"');
  });

  it("offers no change to whoever may only read people", async () => {
    show("/tenants/acme/console/custom-attributes", schema({}, ["users:read"]));
    await screen.findByText("Department");
    expect(screen.queryByRole("button", { name: en.defineAttribute })).toBeNull();
    expect(screen.queryByRole("button", { name: en.remove })).toBeNull();
  });
});

describe("the break-glass accounts", () => {
  const list = (marks: unknown[], more: Record<string, unknown[]> = {}, permissions = PEOPLE) => ({
    "GET /console/api/me": [json(200, meBody(permissions))],
    "GET /console/api/break-glass-accounts": [json(200, { items: marks }), json(200, { items: [] })],
    ...more,
  });

  it("marks a person chosen by name, after reading whether they are marked", async () => {
    const { sent, user } = show(
      "/tenants/acme/console/break-glass-accounts",
      list([], {
        "GET /console/api/users?search=em&limit=10": [
          json(200, { items: [userBody(EMERGENCY, "emergency-1@example.com")] }),
        ],
        [`GET /console/api/users/${EMERGENCY}/break-glass`]: [problem(404, "identity.break_glass_account_not_found")],
        [`PUT /console/api/users/${EMERGENCY}/break-glass`]: [tagged(200, markBody(), "mark-1")],
      }),
    );
    expect(await screen.findByText(en.noBreakGlass)).toBeTruthy();
    const dialog = await openForm(user, en.markAPerson);
    await user.type(within(dialog).getByRole("combobox", { name: en.breakGlassPersonLabel }), "em");
    await user.click(await screen.findByRole("option", { name: "emergency-1@example.com" }));
    await user.type(within(dialog).getByLabelText(en.breakGlassReasonLabel), "In the safe");
    const mark = within(dialog).getByRole("button", { name: en.markButton });
    expect(mark.getAttribute("aria-disabled")).toBe("true");
    await user.type(
      within(dialog).getByLabelText(en.typeToConfirm("emergency-1@example.com")),
      "emergency-1@example.com",
    );
    await user.click(mark);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.map((request) => `${request.method} ${request.path}`)).toContain(
      `GET /console/api/users/${EMERGENCY}/break-glass`,
    );
    expect(sent.find((request) => request.method === "PUT")?.body).toEqual({ reason: "In the safe" });
  });

  it("marks again a mark that was used, and takes a mark away, each with the tag of its read", async () => {
    const used = markBody({ uses: 3, last_used_at: "2026-12-04T11:00:00Z" });
    const { sent, user } = show(
      "/tenants/acme/console/break-glass-accounts",
      list([used], {
        "GET /console/api/break-glass-accounts": [
          json(200, { items: [used] }),
          json(200, { items: [markBody()] }),
          json(200, { items: [] }),
        ],
        [`GET /console/api/users/${EMERGENCY}/break-glass`]: [tagged(200, used, "mark-1"), tagged(200, markBody(), "mark-2")],
        [`PUT /console/api/users/${EMERGENCY}/break-glass`]: [tagged(200, markBody(), "mark-2")],
        [`DELETE /console/api/users/${EMERGENCY}/break-glass`]: [empty(204)],
      }),
    );
    expect(await screen.findByText("3")).toBeTruthy();
    let dialog = await openForm(user, en.markAgain);
    expect(within(dialog).getByLabelText(en.breakGlassReasonLabel).textContent).toBe(used.reason);
    await user.type(within(dialog).getByLabelText(en.typeToConfirm(used.name)), used.name);
    await user.click(within(dialog).getByRole("button", { name: en.markButton }));
    await waitFor(() => expect(screen.queryByRole("button", { name: en.markAgain })).toBeNull());

    dialog = await openForm(user, en.unmarkBreakGlass);
    await user.type(within(dialog).getByLabelText(en.typeToConfirm(used.name)), used.name);
    await user.click(within(dialog).getByRole("button", { name: en.unmarkButton }));
    expect(await screen.findByText(en.noBreakGlass)).toBeTruthy();
    expect(sent.find((request) => request.method === "PUT")?.ifMatch).toBe('"mark-1"');
    expect(sent.find((request) => request.method === "DELETE")?.ifMatch).toBe('"mark-2"');
  });

  it("links each mark to the person's page, and offers no change to whoever may only read", async () => {
    show("/tenants/acme/console/break-glass-accounts", list([markBody({ user_id: ANA, name: null })], {}, ["users:read"]));
    const link = await screen.findByRole("link", { name: ANA });
    expect(link.getAttribute("href")).toBe(`/tenants/acme/console/users/${ANA}`);
    expect(screen.queryByRole("button", { name: en.markAPerson })).toBeNull();
    expect(screen.queryByRole("button", { name: en.unmarkBreakGlass })).toBeNull();
  });
});
