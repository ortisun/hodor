import { en, expect, expectAccessible, newAdministrator, openFromNavigation, signIntoConsole, test } from "./support";

test("filters loaded users and selects a UTC audit interval", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  await openFromNavigation(page, en.users);
  const search = page.getByLabel(en.filterUsers);
  await search.fill("no-user-with-this-name");
  await expect(page.getByRole("heading", { name: en.noMatch })).toBeVisible();
  await page.getByRole("button", { name: en.clearFilters }).click();
  await expect(page.getByRole("link", { name: administrator.address })).toBeVisible();
  await page.getByRole("combobox", { name: en.columnStatus }).click();
  await page.getByRole("option", { name: en.status["active"], exact: true }).click();
  await expectAccessible(page);

  await openFromNavigation(page, en.auditRecords);
  await page.getByRole("button", { name: en.pastWeek }).click();
  const since = page.getByLabel(en.auditSince, { exact: true });
  const until = page.getByLabel(en.auditUntil, { exact: true });
  const start = await since.inputValue();
  const end = await until.inputValue();
  expect(Date.parse(end) - Date.parse(start)).toBe(7 * 86400000);

  const calendar = page.getByRole("button", { name: `${en.selectDate} · ${en.auditSince}` });
  await calendar.click();
  await page.keyboard.press("Escape");
  await expect(calendar).toBeFocused();
  await expect(since).toHaveValue(start);
  await calendar.press("Enter");
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel(en.timeUtc).fill("09:15:30");
  await expectAccessible(page);
  await dialog.getByRole("button", { name: en.applyDate }).click();
  const chosen = `${start.slice(0, 10)}T09:15:30Z`;
  await expect(since).toHaveValue(chosen);
  await page.getByRole("radio", { name: en.newestFirst }).check();
  const request = page.waitForResponse((response) => response.url().includes("/audit-records?"));
  await page.getByRole("button", { name: en.filter, exact: true }).click();
  const response = await request;
  expect(response.status()).toBe(200);
  const query = new URL(response.url()).searchParams;
  expect(query.get("filter[since]")).toBe(chosen);
  expect(query.get("filter[until]")).toBe(end);
  expect(query.get("sort")).toBe("-sequence");
  await expectAccessible(page);
  await page.setViewportSize({ width: 390, height: 844 });
  const results = page.locator(".console-audit-results");
  const available = await results.evaluate((element) => element.clientWidth);
  expect(await results.getByRole("table").evaluate((table) => table.clientWidth)).toBeLessThanOrEqual(available);
});

test("opens and dismisses navigation on a phone", async ({ page }) => {
  const administrator = await newAdministrator();
  await page.setViewportSize({ width: 390, height: 844 });
  await signIntoConsole(page, administrator);
  const toggle = page.getByRole("button", { name: en.toggleMenu });
  await toggle.click();
  await expect(page.getByRole("navigation")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(toggle).toBeFocused();
  await toggle.click();
  await openFromNavigation(page, en.users);
  await expect(page.getByRole("navigation")).toBeHidden();
  await expect(page.getByRole("link", { name: administrator.address })).toBeVisible();
  const email = page.getByRole("link", { name: administrator.address });
  expect(await email.evaluate((link) => link.getBoundingClientRect().height)).toBeLessThan(72);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await expectAccessible(page);
});
