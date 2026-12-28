import { expect } from "@playwright/test";
import { deviceEn } from "../src/pages/device-messages";
import { SERVER } from "./stack";
import { PASSWORD, at, en, expectAccessible, newAddress, newTenant, operator, register, signIn, test } from "./support";

const DEVICE_CODE = "urn:ietf:params:oauth:grant-type:device_code";

/** A television's application of the tenant, with a public client of the device authorization grant. */
function aTelevision(tenant: string): string {
  // The tenant signs tokens with a key of its own; the operator makes it now.
  operator("keys", "rotate", "--tenant", tenant);
  const application =
    /^application (\S+)/.exec(operator("application", "add", "--tenant", tenant, "--name", "Films"))?.[1] ?? "";
  const printed = operator(
    "client", "add", "--tenant", tenant, "--application", application, "--name", "Living-room television",
    "--type", "public", "--grant", DEVICE_CODE, "--scope", "openid",
  );
  return /^client (\S+)$/m.exec(printed)?.[1] ?? "";
}

/** Posts a form to an endpoint of the tenant as the public client, which names itself. */
async function asDevice(
  tenant: string,
  clientId: string,
  endpoint: string,
  form: Record<string, string>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const answer = await fetch(`${SERVER}/tenants/${tenant}/oauth2/${endpoint}`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: clientId, ...form }),
  });
  return { status: answer.status, body: (await answer.json()) as Record<string, unknown> };
}

test("a person signs a device in by typing its code on the device page, and the device gets its tokens once", async ({
  page,
}) => {
  const tenant = newTenant();
  const clientId = aTelevision(tenant);
  const address = newAddress();
  await register(page, address, PASSWORD, tenant);

  // The television asks, and shows the person its code and the page.
  const asked = await asDevice(tenant, clientId, "device-authorization", { scope: "openid" });
  expect(asked.status, JSON.stringify(asked.body)).toBe(200);
  const userCode = String(asked.body["user_code"]);
  const deviceCode = String(asked.body["device_code"]);
  expect(userCode).toMatch(/^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/);
  expect(String(asked.body["verification_uri"])).toMatch(new RegExp(`/tenants/${tenant}/account/device$`));

  // The person opens the page with the code, from a link or a QR code,
  // and is sent to sign in first; the code comes back with them.
  const complete = new URL(String(asked.body["verification_uri_complete"]));
  await page.goto(complete.pathname + complete.search);
  await expect(page).toHaveURL(new RegExp(`${at("sign-in", tenant)}\\?continue=device$`));
  await signIn(page, address, PASSWORD, tenant);
  await expect(page).toHaveURL(new RegExp(`${at("device", tenant)}$`));
  const field = page.getByLabel(deviceEn.codeLabel);
  await expect(field).toHaveValue(userCode);

  // Filled in, and nothing more: the device still waits.
  const pending = await asDevice(tenant, clientId, "token", { grant_type: DEVICE_CODE, device_code: deviceCode });
  expect(pending.status).toBe(400);
  expect(pending.body["error"]).toBe("authorization_pending");

  await page.getByRole("button", { name: deviceEn.continueLabel }).click();
  await expect(page.getByRole("heading", { name: deviceEn.wantsToSignIn("Films") })).toBeVisible();
  await expect(page.getByText(deviceEn.warning(userCode))).toBeVisible();
  await expect(page.getByText(en.consentScopeOpenid)).toBeVisible();
  await expectAccessible(page);
  await page.getByRole("button", { name: deviceEn.allow }).click();
  await expect(page.getByText(deviceEn.approved)).toBeVisible();

  // The television's next poll, at least its interval after the last,
  // gets the tokens; the one after that gets nothing.
  await page.waitForTimeout(5_500);
  const tokens = await asDevice(tenant, clientId, "token", { grant_type: DEVICE_CODE, device_code: deviceCode });
  expect(tokens.status, JSON.stringify(tokens.body)).toBe(200);
  expect(tokens.body["id_token"]).toBeTruthy();
  await page.waitForTimeout(5_500);
  const again = await asDevice(tenant, clientId, "token", { grant_type: DEVICE_CODE, device_code: deviceCode });
  expect(again.status).toBe(400);
  expect(again.body["error"]).toBe("invalid_grant");

  // The code, used, matches no device waiting.
  await page.getByLabel(deviceEn.codeLabel).fill(userCode.toLowerCase());
  await page.getByRole("button", { name: deviceEn.continueLabel }).click();
  await expect(page.getByText(deviceEn.codeUnknown)).toBeVisible();
});
