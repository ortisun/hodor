// What the console asks before it acts: a name typed in full, a sign-in of
// the last five minutes, and a change made on what someone else did not
// change since the form opened (docs/architecture/admin-console.md, "The
// dangerous action ladder" and "Changing what someone else changed").

import { randomUUID } from "node:crypto";
import type { Page } from "@playwright/test";
import {
  type Administrator,
  administration,
  en,
  expect,
  expectAccessible,
  inTenant,
  newAdministrator,
  openFromNavigation,
  signIntoConsole,
  test,
} from "./support";

/** Creates a person from the users screen, which then shows their page. */
async function createUser(page: Page): Promise<string> {
  const address = `person-${randomUUID().slice(0, 8)}@example.com`;
  await openFromNavigation(page, en.users);
  await page.getByRole("button", { name: en.createUser }).click();
  const dialog = page.getByRole("dialog", { name: en.createUserTitle });
  await dialog.getByLabel(en.emailLabel).fill(address);
  await dialog.getByRole("button", { name: en.createUser }).click();
  await expect(page.getByRole("heading", { level: 1, name: address })).toBeVisible();
  return address;
}

test("suspends a person only once their address is typed in full", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  const address = await createUser(page);
  await expectAccessible(page);

  await page.getByRole("button", { name: en.suspendUser }).click();
  const dialog = page.getByRole("dialog", { name: en.suspendTitle(address) });
  await expect(dialog.getByText(en.level(2), { exact: false })).toBeVisible();
  const suspend = dialog.getByRole("button", { name: en.suspendUser });
  await dialog.getByLabel(en.reasonLabel).fill("A check of the account");
  await expect(suspend).toBeDisabled();
  const typed = dialog.getByLabel(en.typeToConfirm(address));
  await typed.fill(address.slice(0, -1));
  await expect(suspend).toBeDisabled();
  await typed.fill(address);
  await expect(suspend).toBeEnabled();
  await expectAccessible(page);
  await suspend.click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText(en.suspendedBecause("A check of the account"))).toBeVisible();
});

test("asks for a sign-in of the last five minutes before an action of level 2, then takes it", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  const address = await createUser(page);
  // Standing in for six minutes without proving who she is.
  movedBack(administrator, 6);

  await page.getByRole("button", { name: en.suspendUser }).click();
  const dialog = page.getByRole("dialog", { name: en.suspendTitle(address) });
  await dialog.getByLabel(en.reasonLabel).fill("Left the company");
  await dialog.getByLabel(en.typeToConfirm(address)).fill(address);
  await dialog.getByRole("button", { name: en.suspendUser }).click();

  const proving = page.getByRole("dialog", { name: en.stepUpTitle });
  await expect(proving.getByText(en.stepUpRecent)).toBeVisible();
  await expectAccessible(page);
  await proving.getByLabel(en.stepUpPassword).fill(administrator.password);
  await proving.getByRole("button", { name: en.continueStepUp }).click();
  await expect(proving).toBeHidden();
  // The suspension was sent again after the step-up, and done.
  await expect(page.getByText(en.suspendedBecause("Left the company"))).toBeVisible();
});

test("refuses a change made on what another administrator changed since, and shows the latest", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  await openFromNavigation(page, en.tenantSettings);
  await expectAccessible(page);
  const card = page.locator("section").filter({ has: page.getByRole("heading", { name: en.passwordPolicyTitle }) });
  await card.getByRole("button", { name: en.oauthChange }).click();
  const form = page.getByRole("dialog", { name: en.passwordPolicyTitle });
  await form.getByLabel(en.passwordMinLabel).fill("14");

  // Meanwhile, another administrator changes the same policy.
  const read = await administration(administrator, "GET", "/password-policy");
  const policy = (await read.json()) as Record<string, unknown>;
  const changed = await administration(administrator, "PUT", "/password-policy", { ...policy, min_length: 16 }, {
    "If-Match": read.headers.get("ETag") ?? "",
  });
  expect(changed.status).toBe(200);

  await form.getByLabel(en.typeToConfirm(administrator.tenant)).fill(administrator.tenant);
  await form.getByRole("button", { name: en.savePasswordPolicy }).click();
  await expect(form.getByRole("alert")).toContainText(en.changedSinceOpened);
  await expectAccessible(page);
  await form.getByRole("button", { name: en.showLatest }).click();
  await expect(form).toBeHidden();
  // What is there now is the other administrator's change; this one was not made.
  await expect(card.getByText(en.characters(16))).toBeVisible();
  await expect(card.getByText(en.characters(14))).toHaveCount(0);
});

/** Moves the administrator's sign-ins `minutes` into the past in the stack's database. */
function movedBack(administrator: Administrator, minutes: number): void {
  inTenant(
    administrator.tenant,
    `UPDATE session.session SET signed_in_at = signed_in_at - interval '${minutes} minutes', ` +
      `started_at = started_at - interval '${minutes} minutes' ` +
      `WHERE user_id = '${administrator.id}' AND revoked_at IS NULL;`,
  );
}
