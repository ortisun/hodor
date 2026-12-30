import { expect, type Page } from "@playwright/test";
import { createHmac, randomInt } from "node:crypto";
import { TEXTS } from "./stack";
import {
  PASSWORD,
  at,
  en,
  expectAccessible,
  fromBase32,
  newAddress,
  newTenant,
  registerSignedIn,
  test,
} from "./support";

// HOTP tokens, codes by text message and phone numbers (Issue-190). Each
// test has a tenant of its own, whose policy of text messages no other
// test feels. The texts are read from the development receiver, which
// sends none.

/** A tenant that uses phone numbers of Brazil, for signing in and as a second factor. */
function aTenantThatTexts(): string {
  return newTenant(["text-messages", "--phone-numbers", "on", "--sign-in", "on", "--second-factor", "on", "--country", "55"]);
}

/** A Brazilian mobile number nobody has used before, never one the receiver refuses. */
function newNumber(): string {
  return `+55119${String(randomInt(10_000_000, 99_999_999))}`;
}

/** The code in text number `count` to `number`, waiting for the worker to send it. */
async function codeTextedTo(number: string, count: number): Promise<string> {
  for (let tries = 0; tries < 50; tries += 1) {
    const response = await fetch(`${TEXTS}/received?to=${encodeURIComponent(number)}`);
    const { items } = (await response.json()) as { items: { body: string }[] };
    const found = /\b(\d{6})\b/.exec(items[count - 1]?.body ?? "");
    if (found?.[1] !== undefined) {
      return found[1];
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  throw new Error(`no text number ${count} to ${number}`);
}

/** What an HOTP token shows for this secret at this counter (RFC 4226). */
function token(secret: Buffer, counter: number): string {
  const moving = Buffer.alloc(8);
  moving.writeBigUInt64BE(BigInt(counter));
  const mac = createHmac("sha1", secret).update(moving).digest();
  const offset = mac.readUInt8(19) & 0x0f;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

/** A new person of `tenant`, signed in a moment ago, on the security page. */
async function onTheSecurityPage(page: Page, tenant: string): Promise<string> {
  const address = newAddress();
  await registerSignedIn(page, address, PASSWORD, tenant);
  await page.goto(at("security", tenant));
  await expect(page.getByRole("heading", { name: en.securityTitle })).toBeVisible();
  return address;
}

/** Signs out from the account page, back at the sign-in page. */
async function signOut(page: Page, tenant: string): Promise<void> {
  await page.goto(at("", tenant));
  await page.getByRole("button", { name: en.signOut }).click();
  await expect(page.getByText(en.noticeSignedOut)).toBeVisible();
}

test("a person adds a phone number, then signs in with a code texted to it", async ({ page }) => {
  const tenant = aTenantThatTexts();
  await onTheSecurityPage(page, tenant);
  const number = newNumber();

  await page.getByRole("button", { name: en.addPhoneNumber }).click();
  await expect(page.locator("#root").getByText(en.phoneWarning)).toBeVisible();
  const field = page.getByLabel(en.phoneNumberLabel, { exact: true });
  await expect(field).toHaveAttribute("type", "tel");
  await expect(field).toHaveAttribute("autocomplete", "tel");
  await expectAccessible(page);
  await field.fill(number);
  await page.getByRole("button", { name: en.textCodeToNumber }).click();
  await expect(page.locator("#root").getByText(en.phoneCodeSent)).toBeVisible();
  await page.getByLabel(en.textMessageCodeLabel, { exact: true }).fill(await codeTextedTo(number, 1));
  await page.getByRole("button", { name: en.confirmPhoneNumber }).click();

  // A first second factor comes with recovery codes, shown once.
  await expect(page.getByRole("heading", { name: en.codesTitle })).toBeVisible();
  await page.getByRole("button", { name: en.codesKept }).click();
  await expect(page.getByText(`${en.phoneEnding(number.slice(-2))} ${en.phoneCountsAsSecondFactor}`)).toBeVisible();
  await expectAccessible(page);

  // The number is a login identifier: a code texted to it signs the person in.
  await signOut(page, tenant);
  await page.getByLabel(en.identifierLabel, { exact: true }).fill(number);
  await page.getByRole("button", { name: en.textMeACode }).click();
  await expect(page.locator("#root").getByText(en.textMessageCodeSent)).toBeVisible();
  const code = page.getByLabel(en.textMessageCodeLabel, { exact: true });
  await expect(code).toHaveAttribute("autocomplete", "one-time-code");
  await expect(code).toHaveAttribute("inputmode", "numeric");
  await expectAccessible(page);
  await code.fill(await codeTextedTo(number, 2));
  await page.getByRole("button", { name: en.signIn, exact: true }).click();
  await expect(page.getByRole("heading", { name: en.accountTitle })).toBeVisible();
  const session = await page.request.get(`/tenants/${tenant}/interaction/session`);
  expect(((await session.json()) as { methods: string[] }).methods).toEqual(["text_message_code"]);
});

test("a person whose number is their second factor asks for the text after the password", async ({ page }) => {
  const tenant = aTenantThatTexts();
  const address = await onTheSecurityPage(page, tenant);
  const number = newNumber();
  await page.getByRole("button", { name: en.addPhoneNumber }).click();
  await page.getByLabel(en.phoneNumberLabel, { exact: true }).fill(number);
  await page.getByRole("button", { name: en.textCodeToNumber }).click();
  await page.getByLabel(en.textMessageCodeLabel, { exact: true }).fill(await codeTextedTo(number, 1));
  await page.getByRole("button", { name: en.confirmPhoneNumber }).click();
  await page.getByRole("button", { name: en.codesKept }).click();

  await signOut(page, tenant);
  await page.getByLabel(en.identifierLabel, { exact: true }).fill(address);
  await page.getByRole("button", { name: en.continue, exact: true }).click();
  await page.getByLabel(en.passwordLabel, { exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: en.signIn, exact: true }).click();

  // Nothing is texted until the person asks.
  await page.getByRole("button", { name: en.textMessageAsk }).click();
  await expect(page.locator("#root").getByText(en.textMessageSentTo(number.slice(-2)))).toBeVisible();
  await expectAccessible(page);
  await page.getByLabel(en.textMessageCodeLabel, { exact: true }).fill(await codeTextedTo(number, 2));
  await page.getByRole("button", { name: en.signIn, exact: true }).click();
  await expect(page.getByRole("heading", { name: en.accountTitle })).toBeVisible();
});

test("a number of a country the tenant does not list is refused next to the field", async ({ page }) => {
  const tenant = aTenantThatTexts();
  await onTheSecurityPage(page, tenant);
  await page.getByRole("button", { name: en.addPhoneNumber }).click();
  await page.getByLabel(en.phoneNumberLabel, { exact: true }).fill("+351912345678");
  await page.getByRole("button", { name: en.textCodeToNumber }).click();
  // Next to the field; the announcement for screen readers says it too.
  await expect(page.locator("#root").getByText(en.phoneNumberCountryNotAllowed)).toBeVisible();
  await expectAccessible(page);
});

test("a person sets up an HOTP token, signs in with it, and resynchronizes it after pressing it away", async ({ page }) => {
  const tenant = aTenantThatTexts();
  const address = await onTheSecurityPage(page, tenant);

  await page.getByRole("button", { name: en.setUpHotp }).click();
  await expect(page.getByRole("img", { name: en.hotpQrLabel })).toBeVisible();
  const secret = fromBase32(await page.locator(".auth-code").first().innerText());
  await expectAccessible(page);
  await page.getByLabel(en.hotpLabel).fill(token(secret, 0));
  await page.getByRole("button", { name: en.confirmApplication }).click();
  await page.getByRole("button", { name: en.codesKept }).click();
  await expect(page.getByText(en.hotpInUse)).toBeVisible();

  await signOut(page, tenant);
  await page.getByLabel(en.identifierLabel, { exact: true }).fill(address);
  await page.getByRole("button", { name: en.continue, exact: true }).click();
  await page.getByLabel(en.passwordLabel, { exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: en.signIn, exact: true }).click();

  // Pressed fifty times away from Hodor: past the look-ahead window of ten.
  const code = page.getByLabel(en.hotpLabel, { exact: false });
  await expect(code).toHaveAttribute("autocomplete", "one-time-code");
  await code.fill(token(secret, 50));
  await page.getByRole("button", { name: en.signIn, exact: true }).click();
  await expect(page.getByRole("main").getByRole("alert")).toContainText(en.rejected);
  await page.getByRole("button", { name: en.hotpNotAccepted }).click();
  await page.getByLabel(en.hotpFirstCodeLabel).fill(token(secret, 51));
  await page.getByLabel(en.hotpNextCodeLabel).fill(token(secret, 52));
  await expectAccessible(page);
  await page.getByRole("button", { name: en.signIn, exact: true }).click();
  await expect(page.getByRole("heading", { name: en.accountTitle })).toBeVisible();
});
