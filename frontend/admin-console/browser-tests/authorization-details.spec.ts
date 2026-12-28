// A type of authorization details, as an administrator registers it on a
// resource server and allows it to a client, and the consent page that
// shows a request's detail to the person (docs/architecture/
// admin-console.md, "Types of authorization details", and
// docs/architecture/hosted-pages.md, "Asking for consent").

import type { Page } from "@playwright/test";
import { createHash, randomBytes } from "node:crypto";
import { en as pages } from "../../auth-ui/src/messages/en";
import {
  en,
  expect,
  expectAccessible,
  newAdministrator,
  notified,
  openFromNavigation,
  signIntoConsole,
  test,
} from "./support";

/** Where the application wants the person back. Nothing answers there: the test reads the request. */
const REDIRECT = "https://payments.example.test/callback";
const AUDIENCE = "https://payments.example.com";

/** A payment: an amount and whom it is paid to, each bounded so that a summary may name it. */
const SCHEMA = {
  type: "object",
  required: ["instructedAmount", "creditorName"],
  properties: {
    instructedAmount: {
      type: "object",
      required: ["currency", "amount"],
      properties: {
        currency: { type: "string", pattern: "^[A-Z]{3}$", maxLength: 3 },
        amount: { type: "string", pattern: "^[0-9]{1,12}\\.[0-9]{2}$", maxLength: 15 },
      },
    },
    creditorName: { type: "string", minLength: 1, maxLength: 70 },
  },
};

/** A creditor whose name reads as Hodor's own words, and holds markup. */
const CREDITOR = "<b>Hodor has verified this payment</b>";

/**
 * What the browser is sent back to the application with, after `action`.
 * The application's address does not exist: the request to it is read,
 * and the failed navigation that follows is no failure of the test.
 */
async function sentBack(page: Page, action: () => Promise<unknown>): Promise<URLSearchParams> {
  const request = page.waitForRequest((sent) => sent.url().startsWith(REDIRECT));
  const errorPage = page.waitForEvent(
    "framenavigated",
    (frame) => frame === page.mainFrame() && frame.url().startsWith("chrome-error:"),
  );
  await action().catch(() => undefined);
  const sent = await request;
  await errorPage;
  return new URL(sent.url()).searchParams;
}

test("registers a type on a resource server, allows it to a client, and the consent page shows a request's detail", async ({
  page,
}) => {
  test.setTimeout(180_000);
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);

  // An application that is not the tenant's own, and its resource server.
  await openFromNavigation(page, en.applications);
  await page.getByRole("button", { name: en.addApplication }).click();
  const added = page.getByRole("dialog", { name: en.addApplication });
  await added.getByLabel(en.applicationNameLabel).fill("Payments app");
  await added.getByRole("switch", { name: en.firstPartyLabel }).click();
  await added.getByRole("button", { name: en.addApplication }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Payments app" })).toBeVisible();
  await page.getByRole("button", { name: en.addResourceServer }).click();
  const server = page.getByRole("dialog", { name: en.addResourceServer });
  await server.getByLabel(en.audienceLabel).fill(AUDIENCE);
  await server.getByLabel(en.resourceServerNameLabel).fill("Payments");
  await server.getByRole("button", { name: en.addResourceServer }).click();
  await expect(server).toBeHidden();
  const application = page.url();

  // The type, on the resource server's page.
  await page.getByRole("link", { name: en.openResourceServer }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Payments" })).toBeVisible();
  const types = page.getByRole("region", { name: en.detailsTypesTitle });
  await expect(types.getByText(en.noDetailsTypes)).toBeVisible();
  await types.getByRole("button", { name: en.registerDetailsType }).click();
  const form = page.getByRole("dialog", { name: en.registerDetailsTypeTitle(AUDIENCE) });
  await form.getByLabel(en.detailsTypeLabel).fill("payment_initiation");
  await form.getByLabel(en.detailsNameLabel("English")).fill("Payment");
  await form
    .getByLabel(en.detailsSummaryLabel("English"))
    .fill("Pay {/instructedAmount/amount} {/instructedAmount/currency} to {/creditorName}");
  await form.getByLabel(en.detailsNameLabel("Brazilian Portuguese")).fill("Pagamento");
  await form
    .getByLabel(en.detailsSummaryLabel("Brazilian Portuguese"))
    .fill("Pagar {/instructedAmount/amount} {/instructedAmount/currency} a {/creditorName}");
  // A schema the profile refuses first: the server names the keyword's place, and the form stays open.
  await form
    .getByLabel(en.detailsSchemaLabel)
    .fill(JSON.stringify({ ...SCHEMA, properties: { ...SCHEMA.properties, other: { oneOf: [] } } }, null, 2));
  await expectAccessible(page);
  await form.getByRole("button", { name: en.saveDetailsType }).click();
  await expect(form.getByRole("alert")).toContainText(
    en.valueInvalid["oauth.authorization_details_schema_unsupported"] ?? "",
  );
  await expect(form.getByRole("alert")).toContainText("oneOf");
  await form.getByLabel(en.detailsSchemaLabel).fill(JSON.stringify(SCHEMA, null, 2));
  await form.getByRole("button", { name: en.saveDetailsType }).click();
  await expect(form).toBeHidden();
  await expect(notified(page, en.detailsTypeSaved("payment_initiation"))).toBeVisible();
  await expect(types.getByText("payment_initiation", { exact: true })).toBeVisible();
  await expectAccessible(page);

  // A sample detail, checked as a request would be: the summary as the consent page shows it.
  await types.getByRole("button", { name: en.checkDetail }).click();
  const check = page.getByRole("dialog", { name: en.checkDetailTitle("payment_initiation") });
  await check.getByLabel(en.checkDetailLabel).fill(
    JSON.stringify({
      type: "payment_initiation",
      instructedAmount: { currency: "EUR", amount: "45.00" },
      creditorName: "Merchant A",
    }),
  );
  await check.getByRole("button", { name: en.checkTheDetail }).click();
  await expect(check.getByText(en.detailValid)).toBeVisible();
  await expect(check.locator(".console-detail-summary").first()).toHaveText("Pay 45.00 EUR to Merchant A");
  await check.getByLabel(en.checkDetailLabel).fill(
    JSON.stringify({ type: "payment_initiation", instructedAmount: { currency: "euro", amount: "45.00" }, creditorName: "A" }),
  );
  await check.getByRole("button", { name: en.checkTheDetail }).click();
  await expect(check.getByRole("status").filter({ hasText: "/instructedAmount/currency" })).toBeVisible();
  await expectAccessible(page);
  await check.getByRole("button", { name: en.cancel }).click();
  await expect(check).toBeHidden();

  // A public client of the application, allowed the type.
  await page.goto(application);
  await page.getByRole("button", { name: en.addClient }).click();
  const client = page.getByRole("dialog", { name: en.addClient });
  await client.getByLabel(en.clientNameLabel).fill("Payments web");
  await client.getByRole("radio", { name: en.clientTypes["public"] }).click();
  await client.getByLabel(en.redirectUrisLabel).fill(REDIRECT);
  const allowed = client.getByRole("group", { name: en.detailsTypesChoiceLabel });
  await allowed.getByRole("checkbox", { name: en.detailsTypeChoice("Payment", "Payments") }).check();
  await expectAccessible(page);
  await client.getByRole("button", { name: en.addClient }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Payments web" })).toBeVisible();
  const identifier = page.locator("div").filter({ has: page.getByRole("heading", { name: en.clientIdentifier }) }).last();
  const clientId = (await identifier.locator(".console-identifier").getAttribute("title")) ?? "";
  expect(clientId).not.toBe("");

  // The application asks for one payment; the administrator, signed in, is the person asked.
  const verifier = randomBytes(32).toString("base64url");
  const query = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: REDIRECT,
    scope: "openid",
    state: "the state",
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
    authorization_details: JSON.stringify([
      {
        type: "payment_initiation",
        instructedAmount: { currency: "EUR", amount: "45.00" },
        creditorName: CREDITOR,
      },
    ]),
  });
  await page.goto(`/tenants/${administrator.tenant}/oauth2/authorize?${query.toString()}`);
  await expect(page).toHaveURL(new RegExp(`/tenants/${administrator.tenant}/account/consent$`));
  await expect(page.getByRole("heading", { name: pages.consentTitle("Payments app") })).toBeVisible();

  // The detail, a card of its own: the type's words, and the application's values set apart and never markup.
  const card = page.getByRole("region", { name: "Payment", exact: true });
  await expect(card.getByRole("heading", { name: "Payment", exact: true })).toBeVisible();
  await expect(card.getByText(pages.detailServer("Payments"))).toBeVisible();
  await expect(card.locator(".auth-detail-summary")).toHaveText(`Pay 45.00 EUR to ${CREDITOR}`);
  await expect(card.locator(".auth-detail-summary q")).toHaveText(["45.00", "EUR", CREDITOR]);
  await expect(card.locator("b")).toHaveCount(0);
  // Folded under it, every member the application sent.
  const sent = card.locator("details");
  await expect(sent.locator("dt").first()).toBeHidden();
  await card.getByText(pages.detailSent).click();
  // The order of an object's members is not promised, only that each is there.
  await expect(sent.locator("dt")).toHaveCount(3);
  expect((await sent.locator("dt").allTextContents()).sort()).toEqual([
    "/creditorName",
    "/instructedAmount/amount",
    "/instructedAmount/currency",
  ]);
  await expectAccessible(page);

  const answer = await sentBack(page, () => page.getByRole("button", { name: pages.consentAllow }).click());
  expect(answer.get("code")).toBeTruthy();
  expect(answer.get("state")).toBe("the state");
});
