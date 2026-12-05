// The console with the keyboard alone: the navigation walked with Tab, a
// screen opened with Enter, a form opened, filled and submitted, a dialog
// closed with Escape giving the focus back, and the search opened with its
// shortcut (docs/architecture/admin-console.md, "The browser tests").

import type { Locator, Page } from "@playwright/test";
import { en, expect, expectAccessible, newAdministrator, signIntoConsole, test } from "./support";

/** The most presses of Tab a person makes to reach anything on a screen. */
const MOST_PRESSES = 80;

/** Presses Tab until `target` has the focus, and fails if it never does. */
async function tabTo(page: Page, target: Locator): Promise<void> {
  for (let pressed = 0; pressed < MOST_PRESSES; pressed += 1) {
    if (await target.evaluate((element) => element === document.activeElement)) {
      return;
    }
    await page.keyboard.press("Tab");
  }
  throw new Error(`Tab never reached ${String(target)}`);
}

test("walks the navigation, opens a screen and a form, fills it and submits it without the mouse", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);

  // The first stop of Tab is the frame's link past the navigation, to the screen.
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Skip to content" })).toBeFocused();

  // From the navigation to the groups, with Tab and Enter.
  const groups = page.getByRole("navigation", { name: "Side navigation" }).getByRole("link", { name: en.groups, exact: true });
  await tabTo(page, groups);
  await expect(groups).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { level: 1, name: en.groups })).toBeVisible();

  // The form, opened from its button.
  const create = page.getByRole("button", { name: en.createGroup });
  await tabTo(page, create);
  await page.keyboard.press("Enter");
  const form = page.getByRole("dialog", { name: en.createGroupTitle });
  await expect(form).toBeVisible();
  // The dialog takes the focus, on its first field.
  const name = form.getByLabel(en.nameLabel, { exact: true });
  await expect(name).toBeFocused();
  await page.keyboard.type("Auditors");
  await page.keyboard.press("Tab");
  await page.keyboard.type("Who reads the audit log");
  await expectAccessible(page);
  await tabTo(page, form.getByRole("button", { name: en.createGroup }));
  await page.keyboard.press("Enter");
  await expect(form).toBeHidden();
  await expect(page.getByRole("heading", { level: 1, name: "Auditors" })).toBeVisible();

  // Escape closes a dialog, and the focus goes back to the button that
  // opened it, so the next Tab goes on from there.
  const change = page.getByRole("button", { name: en.changeSettings });
  await tabTo(page, change);
  await page.keyboard.press("Enter");
  const settings = page.getByRole("dialog", { name: en.changeSettingsTitle("Auditors") });
  await expect(settings).toBeVisible();
  await expect(settings.getByLabel(en.nameLabel, { exact: true })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(settings).toBeHidden();
  await expect(change).toBeFocused();
});

test("opens a screen from the search with its shortcut", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  // The shortcut the console shows on its search button, for the browser the tests drive.
  await expect(page.getByRole("button", { name: /Control \+ K$/ })).toBeVisible();
  await page.keyboard.press("Control+k");
  const search = page.getByRole("dialog", { name: en.searchOrRun });
  await expect(search).toBeVisible();
  await page.keyboard.type(en.customAttributes);
  await expect(search.getByRole("option", { name: new RegExp(en.customAttributes) })).toBeVisible();
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { level: 1, name: en.customAttributes })).toBeVisible();
  await expectAccessible(page);
});
