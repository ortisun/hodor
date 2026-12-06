// What a provider does after the first sign-in and when it is disabled,
// through the console against the stack: a GitHub provider added with an
// automatic linking domain and a disable policy, then disabled with
// another policy chosen in the dialog (docs/architecture/admin-console.md,
// "Identity providers of every kind", and Decision 0130). GitHub is
// reached only at a sign-in, so the stack needs nothing of it.

import { randomUUID } from "node:crypto";
import { en, expect, expectAccessible, newAdministrator, notified, openFromNavigation, signIntoConsole, test } from "./support";

test("adds a provider with its disable policy, and disables it with the policy chosen in the dialog", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  await openFromNavigation(page, en.providers);

  await page.getByRole("button", { name: en.addProvider }).click();
  const form = page.getByRole("dialog", { name: en.addProvider });
  await form.getByRole("combobox", { name: en.providerKindLabel }).click();
  await page.getByRole("option", { name: en.providerKindNames["github"] }).click();
  await expect(form.getByText(en.groupMappingsAbsent["github"] ?? "")).toBeVisible();
  // Each value is filled whole, as a paste does.
  await form.getByLabel(en.aliasLabel).fill("github");
  await form.getByLabel(en.providerNameLabel).fill("GitHub");
  await form.getByLabel(en.clientIdLabel, { exact: true }).fill("Iv1.0123456789abcdef");
  await form.getByLabel(en.clientSecretLabel, { exact: true }).fill(`secret-${randomUUID()}-${randomUUID()}`);
  // The tenant holds no domain yet: the one named links nothing yet.
  await form.getByLabel(en.automaticLinkingLabel).fill("example.com");
  await expect(form.getByText(en.linksNothingYet)).toBeVisible();
  await form.getByRole("radio", { name: en.disablePolicyNames["end_sessions"] }).check();
  await expectAccessible(page);
  await form.getByRole("button", { name: en.addProvider }).click();

  await expect(page.getByRole("heading", { level: 1, name: "GitHub" })).toBeVisible();
  await expect(page.getByText(en.disablePolicyNames["end_sessions"] ?? "")).toBeVisible();
  await expect(page.getByText("example.com", { exact: true })).toBeVisible();

  await page.getByRole("button", { name: en.disableProvider }).click();
  const dialog = page.getByRole("dialog", { name: en.disableProviderTitle("GitHub") });
  await expect(dialog.getByRole("radio", { name: en.disablePolicyNames["end_sessions"] })).toBeChecked();
  await dialog.getByRole("radio", { name: en.disablePolicyNames["unlink"] }).check();
  const disable = dialog.getByRole("button", { name: en.disableProvider });
  await expect(disable).toBeDisabled();
  await dialog.getByLabel(en.typeToConfirm("github")).fill("github");
  await expectAccessible(page);
  await disable.click();
  await expect(dialog).toBeHidden();
  await expect(notified(page, en.providerDisabled("GitHub"))).toBeVisible();
  await expect(page.getByRole("button", { name: en.enableProvider })).toBeVisible();
});
