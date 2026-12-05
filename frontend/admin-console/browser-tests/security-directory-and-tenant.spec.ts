// Security, the directory and the tenant: signing keys, custom attributes,
// security alerts and audit streams, as an administrator changes them
// (docs/architecture/admin-console.md, "Security, directory and tenant").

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

/** Where the stack's receiver of webhooks is, as the server reaches it. */
const RECEIVER_INSIDE = "http://webhook-receiver:9600";

test("rotates the signing key set once the tenant's name is typed", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  await openFromNavigation(page, en.signingKeys);
  await expectAccessible(page);
  const signing = page.locator("section").filter({ has: page.getByRole("heading", { name: en.keySets["sig"] ?? "" }) });
  const before = await signing.getByRole("row").count();

  await signing.getByRole("button", { name: en.rotateKeySet }).click();
  const form = page.getByRole("dialog", { name: en.rotateKeySetTitle(en.keySets["sig"] ?? "") });
  const rotate = form.getByRole("button", { name: en.rotateKeySetConfirm });
  await expect(rotate).toBeDisabled();
  await form.getByLabel(en.typeToConfirm(administrator.tenant)).fill(administrator.tenant);
  await expectAccessible(page);
  await rotate.click();
  await expect(form).toBeHidden();
  await expect(notified(page, /^A new \w+ version is active\.$/)).toBeVisible();
  await expect(signing.getByRole("row")).toHaveCount(before + 1);
});

test("edits a person's standard claims", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  await openFromNavigation(page, en.users);
  await page.getByRole("link", { name: administrator.address }).click();
  await expect(page.getByRole("heading", { level: 1, name: administrator.address })).toBeVisible();
  const claims = page.locator("div").filter({ has: page.getByRole("heading", { name: en.standardClaims }) }).last();
  await claims.getByRole("button", { name: en.personChange }).click();
  const form = page.getByRole("dialog", { name: en.changeClaimsTitle(administrator.address) });
  await form.getByLabel(en.claimLabel("given_name"), { exact: true }).fill("Ana");
  await form.getByLabel(en.claimLabel("family_name"), { exact: true }).fill("Lima");
  await expectAccessible(page);
  await form.getByRole("button", { name: en.saveClaims }).click();
  await expect(form).toBeHidden();
  await expect(page.getByText("Lima", { exact: true })).toBeVisible();
  await expectAccessible(page);
});

test("changes a setting of the tenant once the tenant's name is typed", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  await openFromNavigation(page, en.tenantSettings);
  const card = page.locator("section").filter({ has: page.getByRole("heading", { name: en.passwordPolicyTitle }) });
  await card.getByRole("button", { name: en.oauthChange }).click();
  const form = page.getByRole("dialog", { name: en.passwordPolicyTitle });
  await form.getByLabel(en.passwordMinLabel).fill("14");
  const save = form.getByRole("button", { name: en.savePasswordPolicy });
  await expect(save).toBeDisabled();
  await form.getByLabel(en.typeToConfirm(administrator.tenant)).fill(administrator.tenant);
  await save.click();
  await expect(form).toBeHidden();
  await expect(card.getByText(en.characters(14))).toBeVisible();
});

test("defines a custom attribute of the tenant's people", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  await openFromNavigation(page, en.customAttributes);
  await page.getByRole("button", { name: en.defineAttribute }).click();
  const form = page.getByRole("dialog", { name: en.defineAttribute });
  await form.getByLabel(en.attributeNameLabel, { exact: true }).fill("department");
  await form.getByLabel(en.attributeDisplayNameLabel).fill("Department");
  await expectAccessible(page);
  await form.getByRole("button", { name: en.saveAttribute }).click();
  await expect(form).toBeHidden();
  await expect(notified(page, en.attributeSaved("Department"))).toBeVisible();
  await expect(page.getByRole("cell", { name: "department", exact: true })).toBeVisible();
  await expectAccessible(page);
});

test("names the tenant's security contacts", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  await openFromNavigation(page, en.securityAlerts);
  await expectAccessible(page);
  await page.getByRole("button", { name: en.changeAlerts }).click();
  const form = page.getByRole("dialog", { name: en.changeAlertsTitle });
  await form.getByLabel(en.securityContactsLabel).fill("security@example.com\nsoc@example.com");
  await form.getByLabel(en.typeToConfirm(administrator.tenant)).fill(administrator.tenant);
  await expectAccessible(page);
  await form.getByRole("button", { name: en.saveAlerts }).click();
  await expect(form).toBeHidden();
  await expect(notified(page, en.alertsSaved)).toBeVisible();
  await expect(page.getByText("soc@example.com")).toBeVisible();
});

test("makes an audit stream of JSON lines, whose signing secret is shown once", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  await openFromNavigation(page, en.auditStreams);
  await page.getByRole("button", { name: en.makeAuditStream }).click();
  const form = page.getByRole("dialog", { name: en.makeAuditStreamTitle });
  await form.getByRole("combobox", { name: en.auditStreamFormatLabel }).click();
  await page.getByRole("option", { name: en.auditStreamFormats["json_lines"] ?? "" }).click();
  await form.getByLabel(en.auditStreamAddressLabel).fill(`${RECEIVER_INSIDE}/streams/${administrator.tenant}`);
  await form.getByLabel(en.typeToConfirm(administrator.tenant)).fill(administrator.tenant);
  await expectAccessible(page);
  await form.getByRole("button", { name: en.makeAuditStreamSubmit }).click();

  const shown = page.getByRole("dialog", { name: en.signingSecretShownOnceTitle });
  const secret = (await shown.getByTestId("shown-once").textContent()) ?? "";
  expect(secret).toMatch(/^whsec_/);
  await expectAccessible(page);
  await shown.getByRole("button", { name: en.secretKept }).click();
  await expect(shown).toBeHidden();
  await expect(page.getByText(`${RECEIVER_INSIDE}/streams/${administrator.tenant}`).first()).toBeVisible();
  await expect(page.getByText(secret)).toHaveCount(0);
  await expectAccessible(page);
});
