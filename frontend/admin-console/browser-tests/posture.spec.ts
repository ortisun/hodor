// The security posture: its score, its findings, a finding accepted
// (docs/architecture/admin-console.md, "The security posture").

import { en, expect, expectAccessible, newAdministrator, openFromNavigation, signIntoConsole, test } from "./support";

test("shows the score and the findings, and accepts a finding for a week", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  await openFromNavigation(page, en.posture);
  const score = page.getByRole("img", { name: /^Score \d+ of 100$/ });
  await expect(score).toBeVisible();
  await expectAccessible(page);

  // A new tenant keeps no break-glass account: a finding the posture names.
  const check = en.postureChecks["fewer_than_two_break_glass_accounts"] ?? "";
  const finding = page.getByRole("listitem").filter({ hasText: check });
  await expect(finding).toBeVisible();
  await finding.getByRole("button", { name: en.acceptRisk }).click();
  const dialog = page.getByRole("dialog", { name: en.acceptRiskTitle(check) });
  const accept = dialog.getByRole("button", { name: en.acceptRisk });
  await expect(accept).toBeDisabled();
  await dialog.getByLabel(en.acceptReasonLabel).fill("Two accounts are being sealed this week");
  await dialog.getByLabel(en.acceptDaysLabel).fill("7");
  await expectAccessible(page);
  await accept.click();
  await expect(dialog).toBeHidden();
  await expect(finding.getByText(/^Accepted until /)).toBeVisible();
  await expect(finding.getByRole("button", { name: en.withdrawAcceptance })).toBeVisible();
});
