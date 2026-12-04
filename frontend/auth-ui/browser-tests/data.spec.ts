import { expect } from "@playwright/test";
import { readFile } from "node:fs/promises";
import {
  PASSWORD,
  at,
  en,
  expectAccessible,
  mailTo,
  newAddress,
  newTenant,
  operator,
  registerSignedIn,
  signIn,
  test,
} from "./support";

// A person's data (Issue-177, Decision 0122): downloading everything kept
// about them, and asking for their account's deletion, which signing in
// cancels and which the worker carries out once due. Specified in
// docs/architecture/hosted-pages.md and docs/api/interaction-api.md.

test("a person downloads their data, asks for their account's deletion, and keeps it by signing in", async ({
  page,
}) => {
  const tenant = newTenant();
  const address = newAddress();
  await registerSignedIn(page, address, PASSWORD, tenant);

  await page.getByRole("link", { name: en.dataLink }).click();
  await expect(page.getByRole("heading", { name: en.dataTitle, level: 1 })).toBeVisible();
  await expect(page.getByText(en.deletionGrace(14))).toBeVisible();
  await expectAccessible(page);

  // The file holds the person, and is saved under the tenant's name.
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: en.downloadData }).click();
  const saved = await download;
  const file = `hodor-${tenant}-data.json`;
  expect(saved.suggestedFilename()).toBe(file);
  const exported = JSON.parse(await readFile(await saved.path(), "utf8")) as {
    export: string;
    tenant: string;
    person: { identifiers: { value: string }[] };
  };
  expect(exported.export).toBe("hodor.personal_data.v1");
  expect(exported.tenant).toBe(tenant);
  expect(exported.person.identifiers.map((identifier) => identifier.value)).toEqual([address]);
  await expect(page.getByText(en.dataDownloaded(file))).toBeVisible();

  // Nothing is asked until the word is typed.
  const remove = page.getByRole("button", { name: en.deleteAccount });
  await expect(remove).toBeDisabled();
  await page.getByLabel(en.deleteConfirmLabel).fill("delete");
  await expect(remove).toBeEnabled();
  await remove.click();
  await expect(page.getByText(en.deletionMessageSent)).toBeVisible();
  await expectAccessible(page);
  // The first message was the link that registered the person.
  const message = await mailTo(address, 2);
  expect(message.subject).toBe("Your account at Initech will be deleted");

  // Signed out everywhere, this browser too.
  await page.goto(at("", tenant));
  await expect(page).toHaveURL(new RegExp(`${at("sign-in", tenant)}$`));

  // Signing in keeps the account: asking again is accepted, which it would
  // not be while a deletion was still due.
  await signIn(page, address, PASSWORD, tenant);
  await expect(page.getByRole("heading", { name: en.accountTitle })).toBeVisible();
  await page.goto(at("data", tenant));
  await page.getByLabel(en.deleteConfirmLabel).fill("delete");
  await page.getByRole("button", { name: en.deleteAccount }).click();
  await expect(page.getByText(en.deletionMessageSent)).toBeVisible();
  await mailTo(address, 3);
});

test("a deletion due at once is carried out by the worker, and the person can no longer sign in", async ({ page }) => {
  // The worker's cleanup passes come a minute apart on the stack.
  test.setTimeout(180_000);
  const tenant = newTenant(["retention", "--account-deletion-grace", "0"]);
  const address = newAddress();
  await registerSignedIn(page, address, PASSWORD, tenant);
  await page.goto(at("data", tenant));
  await expect(page.getByText(en.deletionGrace(0))).toBeVisible();
  await page.getByLabel(en.deleteConfirmLabel).fill(" Delete ");
  await page.getByRole("button", { name: en.deleteAccount }).click();
  await expect(page.getByText(en.deletionMessageSent)).toBeVisible();

  // Signing in now would keep the account: the audit log says when the
  // worker removed the person, with Hodor itself as the actor.
  await expect
    .poll(
      () =>
        operator("audit", "export", "--tenant", tenant)
          .split("\n")
          .filter((line) => line.includes('"identity.user_deleted"'))
          .map((line) => (JSON.parse(line) as { actor: { kind: string } }).actor.kind),
      { message: "the person is removed", timeout: 150_000, intervals: [5_000] },
    )
    .toEqual(["system"]);

  await signIn(page, address, PASSWORD, tenant);
  await expect(page.getByRole("alert")).toContainText(en.rejected);
});
