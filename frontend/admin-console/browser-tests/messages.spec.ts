// A tenant's messages: a version written, previewed in a frame that runs
// no script, and saved, as an administrator does it
// (docs/architecture/admin-console.md, the screen `/messages`, and
// Decision 0132). The page is watched for any violation of the Content
// Security Policy, the preview's own included.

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

test("writes a version of a template, previews it in a sandboxed frame and saves it", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  await openFromNavigation(page, en.messagesTitle);
  await expect(page.getByText(en.senderNone)).toBeVisible();
  await expectAccessible(page);

  const name = en.messageTemplateNames["email_verification"] ?? "";
  await page.getByRole("button", { name: `${name}: ${en.openLanguage("en")}` }).click();
  const editor = page.getByRole("region", { name: en.versionTitle(name, "en") });
  await expect(editor.getByText(en.versionBuiltIn)).toBeVisible();
  const save = editor.getByRole("button", { name: en.saveMessage });
  await expect(save).toBeDisabled();

  await editor.getByLabel(en.subjectLabel).fill("Welcome to {{tenant_name}}: confirm your address");
  await editor
    .getByLabel(en.bodyLabel)
    .fill("# Welcome\n\nConfirm that this address is **yours**.\n\n[Confirm your address]({{link}})\n\nThe link stops working on {{expires_at}}.\n");
  await editor.getByRole("button", { name: en.previewMessage }).click();

  const frame = editor.locator("iframe");
  await expect(frame).toHaveAttribute("sandbox", "");
  await expect(frame).toHaveAttribute("src", new RegExp(`^/tenants/${administrator.tenant}/console/api/message-previews/`));
  // The HTML Hodor wrote, in the frame: the tenant's name at its top, the button to the link.
  const inside = page.frameLocator(`iframe[title="${en.previewFrameTitle}"]`);
  await expect(inside.getByText("Initech").first()).toBeVisible();
  await expect(inside.getByRole("link", { name: "Confirm your address" })).toBeVisible();
  await expect(editor.getByText("Welcome to Initech: confirm your address")).toBeVisible();
  await expect(editor.getByLabel(en.previewText)).toContainText("#token=preview");
  await expectAccessible(page);

  await expect(save).toBeEnabled();
  await save.click();
  await expect(notified(page, en.messageSaved)).toBeVisible();
  await expect(editor.getByText(en.versionTenant)).toBeVisible();

  // A version that breaks the template language is refused, naming what was found.
  await editor.getByLabel(en.bodyLabel).fill("[Pay here](https://example.net)\n");
  await editor.getByRole("button", { name: en.previewMessage }).click();
  await expect(editor.getByRole("alert")).toContainText(en.valueInvalid["notification.template_invalid"] ?? "");
  await expect(save).toBeDisabled();
});
