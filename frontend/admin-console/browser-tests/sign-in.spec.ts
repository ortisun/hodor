// The console's real sign-in: the Hodor session (Decision 0020).

import { randomUUID } from "node:crypto";
import {
  administration,
  choosePassword,
  consoleAt,
  en,
  expect,
  expectAccessible,
  newAdministrator,
  signInFromTheConsole,
  signIntoConsole,
  test,
} from "./support";

test("sends a person nobody signed in to the sign-in page, and opens on the posture once they sign in", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  await expect(page).toHaveURL(new RegExp(`${consoleAt(administrator.tenant, "posture")}$`));
  await expectAccessible(page);

  await page.getByRole("button", { name: en.userMenu }).click();
  await page.getByRole("button", { name: en.signOut }).click();
  await expect(page).toHaveURL(new RegExp(`/tenants/${administrator.tenant}/account/sign-in`));
  // Signed out, any screen of the console is the sign-in page again.
  await page.goto(consoleAt(administrator.tenant, "users"));
  await expect(page).toHaveURL(new RegExp(`/tenants/${administrator.tenant}/account/sign-in`));
});

test("tells a person who holds no role that this account has no access, and offers the account page", async ({ page }) => {
  const administrator = await newAdministrator();
  const address = `someone-${randomUUID().slice(0, 8)}@example.com`;
  const made = await administration(administrator, "POST", "/users", { email: address });
  expect(made.status).toBe(201);
  const person = { tenant: administrator.tenant, address, password: await choosePassword(administrator.tenant, address) };

  await signInFromTheConsole(page, person);
  await expect(page.getByRole("heading", { level: 1, name: en.noAccessTitle })).toBeVisible();
  await expect(page.getByRole("navigation")).toHaveCount(0);
  await expectAccessible(page);
  await page.getByRole("link", { name: en.goToAccount }).click();
  await expect(page).toHaveURL(new RegExp(`/tenants/${administrator.tenant}/account$`));
});
