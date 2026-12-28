// Applications, their clients and their resource servers, as an
// administrator registers them (docs/architecture/admin-console.md,
// "Applications and clients" and "Authorization").

import type { Page } from "@playwright/test";
import { SERVER } from "./stack";
import {
  en,
  expect,
  expectAccessible,
  newAdministrator,
  openFromNavigation,
  operator,
  signIntoConsole,
  test,
} from "./support";

/** Registers an application from the applications screen, which then shows its page. */
async function registerApplication(page: Page, name: string, firstParty: boolean): Promise<void> {
  await openFromNavigation(page, en.applications);
  await page.getByRole("button", { name: en.addApplication }).click();
  const dialog = page.getByRole("dialog", { name: en.addApplication });
  await dialog.getByLabel(en.applicationNameLabel).fill(name);
  if (!firstParty) {
    await dialog.getByRole("switch", { name: en.firstPartyLabel }).click();
    await expect(dialog.getByText(en.consentAsked(name))).toBeVisible();
  }
  await expectAccessible(page);
  await dialog.getByRole("button", { name: en.addApplication }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("heading", { level: 1, name })).toBeVisible();
}

test("registers an application and a confidential client, whose secret is shown once and works", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  await registerApplication(page, "Travel", false);

  await page.getByRole("button", { name: en.addClient }).click();
  const form = page.getByRole("dialog", { name: en.addClient });
  await form.getByLabel(en.clientNameLabel).fill("Travel batch");
  const grants = form.getByRole("group", { name: en.grantsLabel });
  await grants.getByRole("checkbox", { name: en.grants["authorization_code"] }).uncheck();
  await grants.getByRole("checkbox", { name: en.grants["client_credentials"] }).check();
  await form.getByLabel(en.allowedScopesLabel).fill("");
  await expectAccessible(page);
  await form.getByRole("button", { name: en.addClient }).click();

  // The secret, in the one place the console ever shows it.
  const shown = page.getByRole("dialog", { name: en.shownOnceTitle });
  const secret = (await shown.getByTestId("shown-once").textContent()) ?? "";
  expect(secret).not.toBe("");
  await expectAccessible(page);
  await shown.getByRole("button", { name: en.secretKept }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Travel batch" })).toBeVisible();
  await expect(page.getByText(secret)).toHaveCount(0);
  await expectAccessible(page);

  // The client's page is the console when reloaded, and still not the secret.
  await page.reload();
  await expect(page.getByRole("heading", { level: 1, name: "Travel batch" })).toBeVisible();
  await expect(page.getByText(secret)).toHaveCount(0);

  // The client proves who it is with the secret it was given: introspection
  // answers it, where a wrong secret is refused.
  const identifier = page.locator("div").filter({ has: page.getByRole("heading", { name: en.clientIdentifier }) }).last();
  const clientId = (await identifier.locator(".console-identifier").getAttribute("title")) ?? "";
  expect(clientId).not.toBe("");
  const introspect = (password: string) =>
    fetch(`${SERVER}/tenants/${administrator.tenant}/oauth2/introspect`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Authorization: `Basic ${Buffer.from(`${encodeURIComponent(clientId)}:${encodeURIComponent(password)}`).toString("base64")}`,
      },
      body: new URLSearchParams({ token: "not-a-token-of-this-tenant" }),
    });
  expect((await introspect(`${secret}-not`)).status).toBe(401);
  const answer = await introspect(secret);
  expect(answer.status, await answer.clone().text()).toBe(200);
  expect(await answer.json()).toEqual({ active: false });
});

test("registers a confidential client of the JWT bearer grant, which the server offers", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  await registerApplication(page, "Pipelines", true);

  await page.getByRole("button", { name: en.addClient }).click();
  const form = page.getByRole("dialog", { name: en.addClient });
  await form.getByLabel(en.clientNameLabel).fill("Partner pipeline");
  const grants = form.getByRole("group", { name: en.grantsLabel });
  const jwtBearer = "urn:ietf:params:oauth:grant-type:jwt-bearer";
  await grants.getByRole("checkbox", { name: en.grants["authorization_code"] }).uncheck();
  await grants.getByRole("checkbox", { name: en.grants[jwtBearer] }).check();
  // Beside it: the client presents only the assertions of the issuers that list it.
  await expect(form.getByText(en.jwtBearerGrantHint)).toBeVisible();
  await form.getByLabel(en.allowedScopesLabel).fill("");
  await expectAccessible(page);
  await form.getByRole("button", { name: en.addClient }).click();
  const shown = page.getByRole("dialog", { name: en.shownOnceTitle });
  await shown.getByRole("button", { name: en.secretKept }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Partner pipeline" })).toBeVisible();
  await expect(page.getByText(en.grants[jwtBearer] ?? "")).toBeVisible();

  // Discovery names the grant in every tenant.
  const discovery = await fetch(`${SERVER}/tenants/${administrator.tenant}/.well-known/openid-configuration`);
  expect(((await discovery.json()) as { grant_types_supported: string[] }).grant_types_supported).toContain(jwtBearer);
});

test("registers a public client, which has no secret, and a resource server of the application", async ({ page }) => {
  const administrator = await newAdministrator();
  await signIntoConsole(page, administrator);
  await registerApplication(page, "Payroll", true);

  await page.getByRole("button", { name: en.addClient }).click();
  const form = page.getByRole("dialog", { name: en.addClient });
  await form.getByLabel(en.clientNameLabel).fill("Payroll web");
  await form.getByRole("radio", { name: en.clientTypes["public"] }).click();
  await form.getByLabel(en.redirectUrisLabel).fill("https://payroll.example.com/callback");
  await form.getByRole("button", { name: en.addClient }).click();
  // No secret to keep: the console goes to the client's page.
  await expect(page.getByRole("heading", { level: 1, name: "Payroll web" })).toBeVisible();
  await expect(page.getByText("https://payroll.example.com/callback")).toBeVisible();
  await expect(page.getByRole("heading", { name: en.secrets })).toHaveCount(0);
  await page.goBack();

  await expect(page.getByRole("heading", { level: 1, name: "Payroll" })).toBeVisible();
  await page.getByRole("button", { name: en.addResourceServer }).click();
  const server = page.getByRole("dialog", { name: en.addResourceServer });
  await server.getByLabel(en.audienceLabel).fill("https://payroll.example.com/api");
  await server.getByLabel(en.resourceServerNameLabel).fill("Payroll API");
  await server.getByLabel(en.definedScopesLabel).fill("payslips:read");
  await expectAccessible(page);
  await server.getByRole("button", { name: en.addResourceServer }).click();
  await expect(server).toBeHidden();
  await expect(page.getByText("https://payroll.example.com/api")).toBeVisible();

  // Its roles, permissions and engine are on its own page, which the authorization screen lists too.
  await page.getByRole("link", { name: en.openResourceServer }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Payroll API" })).toBeVisible();
  await expectAccessible(page);
  await openFromNavigation(page, en.rolesAndPermissions, en.authorization);
  await expect(page.getByRole("link", { name: "https://payroll.example.com/api" })).toBeVisible();
  await expectAccessible(page);
  await openFromNavigation(page, en.decisions, en.decisionsScreenTitle);
  await expectAccessible(page);
});

/** Reads the version again, as a person does, until its state is `state`: the console does not poll. */
async function readUntil(page: Page, state: string): Promise<void> {
  await expect(async () => {
    await page.getByRole("button", { name: en.readAgain }).click();
    await expect(page.getByText(en.policyStates[state] ?? "", { exact: true })).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 120_000, intervals: [2_000] });
}

test("drafts a policy in the editor, checks and tests it, and shows the command that publishes it", async ({ page }) => {
  test.setTimeout(300_000);
  const administrator = await newAdministrator();
  // The package of a resource server's policies, under the tenant's tree.
  const policy = operator(
    "policy-agent",
    "bundle-name",
    "--tenant",
    administrator.tenant,
    "--namespace",
    "https://travel.example.com/api",
  );
  await signIntoConsole(page, administrator);
  await openFromNavigation(page, en.policies, en.policiesScreenTitle);
  await expectAccessible(page);

  await page.getByRole("button", { name: en.draftVersion }).click();
  const editor = page.getByRole("dialog", { name: en.draftVersion });
  await editor.getByLabel(en.filePath).fill("travel/policy.rego");
  await editor
    .getByLabel(en.fileContents)
    .fill(`package ${policy}\n\ndefault allow := false\n\nallow if input.action == "read"\n`);
  await editor.getByRole("button", { name: en.addFile }).click();
  await editor.getByLabel(en.filePath).nth(1).fill("travel/policy_test.rego");
  await editor
    .getByLabel(en.fileContents)
    .nth(1)
    .fill(`package ${policy}\n\ntest_reading if allow with input as {"action": "read"}\n`);
  await expectAccessible(page);
  await editor.getByRole("button", { name: en.saveDraft }).click();
  await expect(editor).toBeHidden();
  await expect(page.getByRole("heading", { level: 1, name: en.versionName(1) })).toBeVisible();

  // Checked and tested on the worker's next pass.
  await page.getByRole("button", { name: en.checkVersion }).click();
  await readUntil(page, "validated");
  await page.getByRole("button", { name: en.testVersion }).click();
  await readUntil(page, "tested");
  await expect(page.getByText(en.testPassed)).toBeVisible();
  // Published with hodor-cli alone, where the key that signs bundles is kept.
  await expect(page.getByRole("heading", { name: en.publishTitle })).toBeVisible();
  await expect(page.getByText(`hodor-cli policy publish --tenant ${administrator.tenant} --version 1`)).toBeVisible();
  await expectAccessible(page);
});
