// The sign-in flow (Issue-191): an administrator drafts a version from the
// built-in flow, reads its report and simulates a described person
// (docs/architecture/admin-console.md, "The flow editor").

import { en, expect, expectAccessible, newAdministrator, openFromNavigation, signIntoConsole, test } from "./support";

test("drafts a version from the built-in flow, reads its report and simulates a described person", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  await openFromNavigation(page, en.flowNavigation, en.flowScreenTitle);
  await expectAccessible(page);

  // A draft is the built-in flow copied: nothing reaches a sign-in yet.
  await page.getByRole("button", { name: en.flowDraftFromBuiltIn }).click();
  await expect(page.getByRole("heading", { level: 1, name: /^Version \d+$/ })).toBeVisible();
  await expect(page.getByText(en.flowDraftLead)).toBeVisible();
  await expect(page.getByRole("heading", { level: 2, name: en.flowReportTitle })).toBeVisible();
  await expect(page.getByText(/^The report found no problem\.$|^\d+ errors? and \d+ warnings?\.$/)).toBeVisible();
  await expectAccessible(page);

  // A simulation of a person with a password and a security key, from an address.
  await page.getByRole("button", { name: en.flowSimulate, exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText(en.flowSimulateLead)).toBeVisible();
  await dialog.getByRole("radio", { name: en.flowDescribePerson }).check();
  await dialog.getByRole("checkbox", { name: en.flowMeans["webauthn"] ?? "" }).check();
  await dialog.getByLabel(en.flowAddressLabel).fill("203.0.113.20");
  await expectAccessible(page);
  await dialog.getByRole("button", { name: en.flowSimulate, exact: true }).click();
  await expect(page.getByRole("heading", { name: en.flowSimulationTitle })).toBeVisible();
  await expect(page.getByText(en.flowSimulationChangedNothing)).toBeVisible();
  await expect(page.getByText(/^This version, \d+$/)).toBeVisible();
  await expectAccessible(page);
});
