// The types of authorization details on the page of a resource server,
// and the types a client may ask for in its form. See
// docs/architecture/admin-console.md, "Types of authorization details".

import { cleanup, screen, waitFor, within } from "@testing-library/react";
import type { UserEvent } from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import { en } from "./messages/en";
import { show } from "./showing";
import { BILLING, clientBody, empty, json, meBody, problem, tagged, WEB } from "./testing";

afterEach(cleanup);

const SERVER = "0193f1c2-0000-7000-8000-0000000000d1";
const PAYMENT = "0193f8a0-0000-7000-8000-0000000000a1";
const BASE = `/console/api/resource-servers/${SERVER}`;
const TYPES = `${BASE}/authorization-details-types`;
const ONE = `${TYPES}/${PAYMENT}`;
// The page of a resource server opens with roles:read.
const READS = ["applications:read", "roles:read"];
const WRITES = [...READS, "applications:write"];

const serverBody = {
  id: SERVER,
  application_id: BILLING,
  audience: "https://payments.example.com",
  name: "Payments",
  scopes: [],
  created_at: "2026-12-06T10:00:00Z",
  updated_at: "2026-12-06T10:00:00Z",
};

const schema = {
  type: "object",
  required: ["instructedAmount", "creditorName"],
  properties: {
    instructedAmount: {
      type: "object",
      required: ["amount"],
      properties: { amount: { type: "string", maxLength: 15 } },
    },
    creditorName: { type: "string", maxLength: 70 },
  },
};

/** A type of authorization details, as the console interface writes one. */
function typeBody(more: Record<string, unknown> = {}) {
  return {
    id: PAYMENT,
    resource_server_id: SERVER,
    type: "payment_initiation",
    display: {
      en: { name: "Payment", summary: "Pay {/instructedAmount/amount} to {/creditorName}" },
      "pt-BR": { name: "Pagamento", summary: "Pagar {/instructedAmount/amount} a {/creditorName}" },
    },
    schema,
    created_at: "2026-12-06T10:00:00Z",
    updated_at: "2026-12-06T10:00:00Z",
    ...more,
  };
}

/** The page of the resource server, holding only types; `more` adds or replaces answers. */
function page(permissions: string[], more: Record<string, Response[]> = {}) {
  return {
    "GET /console/api/me": [json(200, meBody(permissions))],
    [`GET ${BASE}`]: [tagged(200, serverBody, "server-1")],
    [`GET ${BASE}/permissions`]: [json(200, { items: [] })],
    "GET /console/api/roles": [json(200, { items: [] })],
    [`GET ${TYPES}`]: [json(200, { items: [typeBody()] })],
    ...more,
  };
}

const section = () => screen.findByRole("region", { name: en.detailsTypesTitle });

/** Pastes a value into a field, as a person would a schema: typed, a brace is a key of its own. */
async function paste(user: UserEvent, field: HTMLElement, value: string) {
  await user.clear(field);
  await user.click(field);
  await user.paste(value);
}

describe("the types of authorization details of a resource server", () => {
  it("are listed with their names and summaries in each language and their schema, and an auditor may only check", async () => {
    show(`/tenants/acme/console/resource-servers/${SERVER}`, page(READS));
    const types = await section();
    expect(await within(types).findByText("payment_initiation")).toBeTruthy();
    expect(within(types).getByText(en.detailsWordsIn("English", "Payment"))).toBeTruthy();
    expect(within(types).getByText("Pay {/instructedAmount/amount} to {/creditorName}")).toBeTruthy();
    expect(within(types).getByText(en.detailsWordsIn("Brazilian Portuguese", "Pagamento"))).toBeTruthy();
    expect(within(types).getByText("Pagar {/instructedAmount/amount} a {/creditorName}")).toBeTruthy();
    // The schema is folded, as JSON.
    const folded = types.querySelector("details");
    expect(folded?.open).toBe(false);
    expect(JSON.parse(folded?.querySelector("pre")?.textContent ?? "")).toEqual(schema);
    expect(within(types).getByRole("button", { name: en.checkDetail })).toBeTruthy();
    for (const button of [en.registerDetailsType, en.changeSection, en.remove]) {
      expect(within(types).queryByRole("button", { name: button })).toBeNull();
    }
  });

  it("says when a resource server has none", async () => {
    show(`/tenants/acme/console/resource-servers/${SERVER}`, page(WRITES, { [`GET ${TYPES}`]: [json(200, { items: [] })] }));
    const types = await section();
    expect(await within(types).findByText(en.noDetailsTypes)).toBeTruthy();
  });

  it("registers a type, saying what the form and the server refuse, with the place the server names", async () => {
    const { sent, user } = show(
      `/tenants/acme/console/resource-servers/${SERVER}`,
      page(WRITES, {
        [`GET ${TYPES}`]: [json(200, { items: [] }), json(200, { items: [typeBody()] })],
        [`POST ${TYPES}`]: [
          json(422, {
            code: "oauth.authorization_details_schema_invalid",
            status: 422,
            detail: "/properties/creditorName/maxLength: not a whole number",
            request_id: "request-1",
          }),
          json(201, typeBody()),
        ],
      }),
    );
    const types = await section();
    await user.click(await within(types).findByRole("button", { name: en.registerDetailsType }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.level(1), { exact: false })).toBeTruthy();
    const save = within(dialog).getByRole("button", { name: en.saveDetailsType });
    expect(save.getAttribute("aria-disabled")).toBe("true");

    await paste(user, within(dialog).getByLabelText(en.detailsTypeLabel), "payment_initiation");
    await paste(user, within(dialog).getByLabelText(en.detailsNameLabel("English")), "Payment");
    await paste(
      user,
      within(dialog).getByLabelText(en.detailsSummaryLabel("English")),
      "Pay {/instructedAmount/amount} to {/creditorName}",
    );
    await paste(user, within(dialog).getByLabelText(en.detailsNameLabel("Brazilian Portuguese")), "Pagamento");
    const typedSchema = within(dialog).getByLabelText(en.detailsSchemaLabel);
    await paste(user, typedSchema, "{ not JSON");
    await user.click(save);
    // What the form can tell is said before the server is asked.
    expect(await within(dialog).findByText(en.detailsNotJson)).toBeTruthy();
    expect(within(dialog).getByText(en.detailsHalfGiven)).toBeTruthy();
    expect(sent.some((request) => request.method === "POST")).toBe(false);

    await paste(
      user,
      within(dialog).getByLabelText(en.detailsSummaryLabel("Brazilian Portuguese")),
      "Pagar {/instructedAmount/amount} a {/creditorName}",
    );
    await paste(user, typedSchema, JSON.stringify(schema, null, 2));
    await user.click(save);
    // The server's refusal names the place in the schema.
    const refused = await within(dialog).findByRole("alert");
    expect(refused.textContent).toContain(en.valueInvalid["oauth.authorization_details_schema_invalid"] ?? "");
    expect(refused.textContent).toContain("/properties/creditorName/maxLength");

    await user.click(save);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const posts = sent.filter((request) => request.method === "POST");
    expect(posts.at(-1)?.path).toBe(TYPES);
    expect(posts.at(-1)?.body).toEqual({
      type: "payment_initiation",
      display: {
        en: { name: "Payment", summary: "Pay {/instructedAmount/amount} to {/creditorName}" },
        "pt-BR": { name: "Pagamento", summary: "Pagar {/instructedAmount/amount} a {/creditorName}" },
      },
      schema,
    });
    expect(posts.at(-1)?.idempotencyKey).not.toBeNull();
    expect(await within(types).findByText("payment_initiation")).toBeTruthy();
  });

  it("changes a type from what it reads when the form opens, with that read's tag, and never its type", async () => {
    const english = { en: { name: "Payment", summary: "Pay {/instructedAmount/amount}" } };
    const { sent, user } = show(
      `/tenants/acme/console/resource-servers/${SERVER}`,
      page(WRITES, {
        [`GET ${TYPES}`]: [json(200, { items: [typeBody()] }), json(200, { items: [typeBody({ display: english })] })],
        [`GET ${ONE}`]: [tagged(200, typeBody(), "type-1")],
        [`PUT ${ONE}`]: [json(200, typeBody({ display: english }))],
      }),
    );
    const types = await section();
    await user.click(await within(types).findByRole("button", { name: en.changeSection }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByLabelText(en.detailsTypeLabel)).toBeNull();
    expect(within(dialog).getByText(en.detailsTypeFixed)).toBeTruthy();
    expect((within(dialog).getByLabelText(en.detailsNameLabel("Brazilian Portuguese")) as HTMLInputElement).value).toBe(
      "Pagamento",
    );
    expect(JSON.parse((within(dialog).getByLabelText(en.detailsSchemaLabel) as HTMLTextAreaElement).value)).toEqual(
      schema,
    );
    // Without Brazilian Portuguese, a person who reads it is shown English.
    await user.clear(within(dialog).getByLabelText(en.detailsNameLabel("Brazilian Portuguese")));
    await user.clear(within(dialog).getByLabelText(en.detailsSummaryLabel("Brazilian Portuguese")));
    await paste(user, within(dialog).getByLabelText(en.detailsSummaryLabel("English")), "Pay {/instructedAmount/amount}");
    await user.click(within(dialog).getByRole("button", { name: en.saveDetailsType }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.path).toBe(ONE);
    expect(put?.ifMatch).toBe('"type-1"');
    expect(put?.body).toEqual({ display: english, schema });
  });

  it("checks a sample detail, showing the summary as the consent page would, or the first failure by its place", async () => {
    const { sent, user } = show(
      `/tenants/acme/console/resource-servers/${SERVER}`,
      page(READS, {
        [`POST ${ONE}:check`]: [
          json(200, {
            valid: true,
            summaries: {
              "pt-BR": [{ text: "Pagar " }, { value: "45.00" }, { text: " a " }, { value: null, missing: true }],
              en: [{ text: "Pay " }, { value: "45.00" }, { text: " to " }, { value: "<b>Merchant A</b>" }],
            },
          }),
          json(200, { valid: false, error: { pointer: "/instructedAmount/amount", reason: "does not match the pattern" } }),
        ],
      }),
    );
    const types = await section();
    await user.click(await within(types).findByRole("button", { name: en.checkDetail }));
    const dialog = await screen.findByRole("dialog");
    const sample = within(dialog).getByLabelText(en.checkDetailLabel) as HTMLTextAreaElement;
    expect(JSON.parse(sample.value)).toEqual({ type: "payment_initiation" });
    await paste(user, sample, "[1, 2]");
    await user.click(within(dialog).getByRole("button", { name: en.checkTheDetail }));
    expect(await within(dialog).findByText(en.detailNotObject)).toBeTruthy();

    const detail = {
      type: "payment_initiation",
      instructedAmount: { amount: "45.00" },
      creditorName: "<b>Merchant A</b>",
    };
    await paste(user, sample, JSON.stringify(detail));
    await user.click(within(dialog).getByRole("button", { name: en.checkTheDetail }));
    expect(await within(dialog).findByText(en.detailValid)).toBeTruthy();
    const summaries = [...dialog.querySelectorAll(".console-detail-summary")];
    // English first, its value of markup shown as its characters, set apart from the words.
    expect(summaries.map((summary) => summary.textContent)).toEqual([
      "Pay 45.00 to <b>Merchant A</b>",
      `Pagar 45.00 a ${en.detailNotGiven}`,
    ]);
    expect([...(summaries[0]?.querySelectorAll("q") ?? [])].map((value) => value.textContent)).toEqual([
      "45.00",
      "<b>Merchant A</b>",
    ]);
    expect(dialog.querySelector(".console-detail-summary b")).toBeNull();
    expect(within(dialog).getByText("Brazilian Portuguese")).toBeTruthy();
    const checks = sent.filter((request) => request.method === "POST");
    expect(checks.at(-1)?.path).toBe(`${ONE}:check`);
    expect(checks.at(-1)?.body).toEqual({ detail });

    await user.click(within(dialog).getByRole("button", { name: en.checkTheDetail }));
    expect(
      await within(dialog).findByText(en.detailRefused("/instructedAmount/amount", "does not match the pattern")),
    ).toBeTruthy();
    expect(dialog.querySelector(".console-detail-summary")).toBeNull();
  });

  it("removes a type after reading it, saying every client allowed it loses it", async () => {
    const { sent, user } = show(
      `/tenants/acme/console/resource-servers/${SERVER}`,
      page(WRITES, {
        [`GET ${TYPES}`]: [json(200, { items: [typeBody()] }), json(200, { items: [] })],
        [`GET ${ONE}`]: [tagged(200, typeBody(), "type-1")],
        [`DELETE ${ONE}`]: [problem(409, "oauth.authorization_details_type_modified_concurrently"), empty(204)],
      }),
    );
    const types = await section();
    await user.click(await within(types).findByRole("button", { name: en.remove }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.removeDetailsTypeTitle("payment_initiation"))).toBeTruthy();
    expect(within(dialog).getByText(en.removeDetailsTypeConsequence)).toBeTruthy();
    expect(within(dialog).getByText(en.removeDetailsTypeConsequenceValue)).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: en.removeTheDetailsType }));
    expect(
      await within(dialog).findByText(en.valueInvalid["oauth.authorization_details_type_modified_concurrently"] ?? ""),
    ).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: en.removeTheDetailsType }));
    expect(await within(types).findByText(en.noDetailsTypes)).toBeTruthy();
    const removals = sent.filter((request) => request.method === "DELETE");
    expect(removals).toHaveLength(2);
    expect(removals.every((request) => request.ifMatch === '"type-1"')).toBe(true);
  });
});

describe("the types of authorization details a client may ask for", () => {
  const CLIENT = `/console/api/clients/${WEB}`;
  const other = {
    ...serverBody,
    id: "0193f1c2-0000-7000-8000-0000000000d2",
    audience: "https://files.example.com",
    name: "Files",
  };
  const files = typeBody({
    id: "0193f8a0-0000-7000-8000-0000000000a2",
    resource_server_id: other.id,
    type: "https://scheme.example.org/files",
    display: { en: { name: "Files", summary: "Read {/path}" } },
  });

  /** The client's page, its form gathering the tenant's types from each resource server's list. */
  function opened(client: Record<string, unknown>, more: Record<string, Response[]> = {}) {
    return {
      "GET /console/api/me": [json(200, meBody())],
      [`GET ${CLIENT}`]: [json(200, clientBody(client))],
      [`GET ${CLIENT}/claim-mappers`]: [json(200, { items: [] })],
      "GET /console/api/resource-servers": [json(200, { items: [serverBody, other] })],
      [`GET ${TYPES}`]: [json(200, { items: [typeBody()] })],
      [`GET /console/api/resource-servers/${other.id}/authorization-details-types`]: [json(200, { items: [files] })],
      ...more,
    };
  }

  it("are chosen among the tenant's types, gathered from its resource servers, and replaced whole", async () => {
    const { sent, user } = show(
      `/tenants/acme/console/clients/${WEB}`,
      opened(
        { authorization_details_types: ["https://scheme.example.org/files"] },
        { [`PATCH ${CLIENT}`]: [json(200, clientBody({ authorization_details_types: ["payment_initiation"] }))] },
      ),
    );
    await user.click(await screen.findByRole("button", { name: en.changeSettings }));
    const dialog = await screen.findByRole("dialog");
    const payment = await within(dialog).findByRole("checkbox", { name: en.detailsTypeChoice("Payment", "Payments") });
    const filesChoice = within(dialog).getByRole("checkbox", { name: en.detailsTypeChoice("Files", "Files") });
    expect((payment as HTMLInputElement).checked).toBe(false);
    expect((filesChoice as HTMLInputElement).checked).toBe(true);
    await user.click(payment);
    await user.click(filesChoice);
    await user.click(within(dialog).getByRole("button", { name: en.saveClient }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "PATCH")?.body).toMatchObject({
      authorization_details_types: ["payment_initiation"],
    });
  });

  it("are left as they are when nothing is chosen and the client had none", async () => {
    const { sent, user } = show(
      `/tenants/acme/console/clients/${WEB}`,
      opened({}, { [`PATCH ${CLIENT}`]: [json(200, clientBody())] }),
    );
    await user.click(await screen.findByRole("button", { name: en.changeSettings }));
    const dialog = await screen.findByRole("dialog");
    expect(await within(dialog).findByRole("checkbox", { name: en.detailsTypeChoice("Payment", "Payments") })).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: en.saveClient }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "PATCH")?.body).not.toHaveProperty("authorization_details_types");
  });

  it("say so when the tenant has none", async () => {
    const { user } = show(`/tenants/acme/console/clients/${WEB}`, {
      ...opened({}),
      "GET /console/api/resource-servers": [json(200, { items: [] })],
    });
    await user.click(await screen.findByRole("button", { name: en.changeSettings }));
    const dialog = await screen.findByRole("dialog");
    expect(await within(dialog).findByText(en.noDetailsTypesToChoose)).toBeTruthy();
  });

  it("are not offered to a client that registered itself", async () => {
    const { sent, user } = show(`/tenants/acme/console/clients/${WEB}`, opened({ registered: true }));
    await user.click(await screen.findByRole("button", { name: en.changeSettings }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByLabelText(en.clientNameLabel)).toBeTruthy();
    expect(within(dialog).queryByText(en.detailsTypesChoiceLabel)).toBeNull();
    expect(sent.some((request) => request.path === "/console/api/resource-servers")).toBe(false);
  });
});
