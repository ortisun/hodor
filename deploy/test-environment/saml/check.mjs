// Keep the same Playwright version as the hosted pages' browser tests.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { parseEnv } from "node:util";

const require = createRequire(new URL("../../../frontend/auth-ui/package.json", import.meta.url));
const { chromium } = require("@playwright/test");
const settings = new URL("../.local/saml.env", import.meta.url);
const { SAML_USER_PASSWORD: password } = parseEnv(readFileSync(settings, "utf8"));
const tenant = "http://localhost:28080/tenants/saml";
const consumer = tenant + "/interaction/sign-in/providers/keycloak/saml";

async function signIn(browser) {
  const context = await browser.newContext({ locale: "en-US" });
  try {
    const page = await context.newPage();
    await page.goto(tenant + "/account/sign-in");
    await page.getByRole("button", { name: "Continue with Keycloak" }).click();
    await page.waitForURL("http://localhost:28180/realms/hodor/protocol/saml?*");
    await page.locator("#username").fill("alice");
    await page.locator("#password").fill(password);
    const posted = page.waitForRequest((request) =>
      request.url() === consumer && request.method() === "POST"
    );
    await page.locator("#kc-login").click();
    const form = new URLSearchParams((await posted).postData());
    assert.ok(form.get("SAMLResponse") && form.get("RelayState"), "Missing SAML form fields");
    await page.getByRole("heading", { name: "You are signed in" }).waitFor();
    const session = await context.request.get(tenant + "/interaction/session");
    assert.equal(session.status(), 200);
    const { user_id } = await session.json();
    assert.ok(user_id, "Expected a user in the Hodor session");
    await page.getByRole("button", { name: "Sign out" }).click();
    await page.getByRole("button", { name: "Continue with Keycloak" }).waitFor();
    return user_id;
  } finally {
    await context.close();
  }
}

const browser = await chromium.launch();
try {
  const first = await signIn(browser);
  assert.equal(await signIn(browser), first, "A second sign-in must reach the same Hodor account");
  console.log("Two Keycloak SAML sign-ins reached the same Hodor account.");
} finally {
  await browser.close();
}
