// Text messages and phone numbers in the console (Issue-190): the card of
// the tenant's text messages, and a person's page, which offers no way to
// add a number (docs/architecture/admin-console.md).

import {
  administration,
  en,
  expect,
  expectAccessible,
  newAdministrator,
  openFromNavigation,
  signIntoConsole,
  test,
} from "./support";

test("turns text messages on, with a country, once the tenant's name is typed", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  await openFromNavigation(page, en.tenantSettings);
  const card = page.locator("section").filter({ has: page.getByRole("heading", { name: en.textMessagesTitle }) });
  await card.getByRole("button", { name: en.oauthChange }).click();
  const form = page.getByRole("dialog", { name: en.textMessagesTitle });

  // The uses stay off until phone numbers are on.
  await expect(form.getByRole("switch", { name: en.textSignInLabel })).toBeDisabled();
  await form.getByRole("switch", { name: en.phoneNumbersLabel }).click();
  await form.getByRole("button", { name: en.addCountry }).click();
  await form.getByLabel(en.countryLabel).fill("55");
  await form.getByRole("switch", { name: en.textSignInLabel }).click();
  await expect(form.getByText(en.textSignInOnWarning)).toBeVisible();
  await form.getByRole("switch", { name: en.textSecondFactorLabel }).click();
  await expectAccessible(page);

  const save = form.getByRole("button", { name: en.saveTextMessages });
  await expect(save).toBeDisabled();
  await form.getByLabel(en.typeToConfirm(administrator.tenant)).fill(administrator.tenant);
  await save.click();
  await expect(form).toBeHidden();
  await expect(card.getByText("+55", { exact: true })).toBeVisible();

  const read = await administration(administrator, "GET", "/text-messages");
  expect(await read.json()).toEqual({ phone_numbers: true, sign_in: true, second_factor: true, countries: ["55"] });
});

test("says on a person's page that only the person adds a phone number", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  await openFromNavigation(page, en.users);
  await page.getByRole("link", { name: administrator.address }).click();
  await expect(page.getByRole("heading", { level: 1, name: administrator.address })).toBeVisible();
  await expect(page.getByText(en.phoneOnlyThePerson)).toBeVisible();
  await expect(page.getByRole("button", { name: en.removePhoneNumber })).toHaveCount(0);
  await expect(page.getByText(en.hotpToken)).toBeVisible();
  await expectAccessible(page);
});
