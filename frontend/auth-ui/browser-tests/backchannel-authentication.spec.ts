import { expect } from "@playwright/test";
import { SERVER } from "./stack";
import {
  PASSWORD,
  at,
  en,
  expectAccessible,
  fromBase32,
  mailTo,
  newAddress,
  newTenant,
  operator,
  phone,
  register,
  signIn,
  test,
} from "./support";

const CIBA = "urn:openid:params:grant-type:ciba";
const BINDING_MESSAGE = "Order 4711";

/** A call centre's application of the tenant, with a confidential client that may ask through the backchannel. */
function aCallCentre(tenant: string): { clientId: string; secret: string } {
  // The tenant signs tokens with a key of its own; the operator makes it now.
  operator("keys", "rotate", "--tenant", tenant);
  const application =
    /^application (\S+)/.exec(operator("application", "add", "--tenant", tenant, "--name", "Call centre"))?.[1] ?? "";
  const printed = operator(
    "client", "add", "--tenant", tenant, "--application", application, "--name", "Call centre desk",
    "--type", "confidential", "--grant", CIBA, "--scope", "openid",
  );
  return {
    clientId: /^client (\S+)$/m.exec(printed)?.[1] ?? "",
    secret: /^secret (\S+)$/m.exec(printed)?.[1] ?? "",
  };
}

/** Posts a form to an endpoint of the tenant as the client. */
async function asClient(
  tenant: string,
  client: { clientId: string; secret: string },
  endpoint: string,
  form: Record<string, string>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const answer = await fetch(`${SERVER}/tenants/${tenant}/oauth2/${endpoint}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Authorization: `Basic ${Buffer.from(`${encodeURIComponent(client.clientId)}:${encodeURIComponent(client.secret)}`).toString("base64")}`,
    },
    body: new URLSearchParams(form),
  });
  return { status: answer.status, body: (await answer.json()) as Record<string, unknown> };
}

test("a person approves a backchannel request on the account page only after a sign-in that reaches its level", async ({
  page,
}) => {
  // A tenant that offers backchannel authentication, asks for a
  // multi-factor approval, as it does unless told otherwise, and tells the
  // person by email.
  const tenant = newTenant(["backchannel-authentication", "--enabled", "on", "--email", "on"]);
  const client = aCallCentre(tenant);
  const address = newAddress();
  await register(page, address, PASSWORD, tenant);
  await signIn(page, address, PASSWORD, tenant);
  await expect(page.getByRole("heading", { name: en.accountTitle })).toBeVisible();

  // The person sets up an authenticator application, which the approval
  // will need; the session itself stays at one factor.
  await page.getByRole("link", { name: en.securityLink }).click();
  await page.getByRole("button", { name: en.setUpApplication }).click();
  const secret = fromBase32(await page.locator(".auth-code").first().innerText());
  await page.getByLabel(en.totpLabel).fill(phone(secret));
  await page.getByRole("button", { name: en.confirmApplication }).click();
  await page.getByRole("button", { name: en.codesKept }).click();
  await expect(page.getByText(en.applicationInUse)).toBeVisible();

  // The call centre asks, naming the person by their address.
  const asked = await asClient(tenant, client, "bc-authorize", {
    scope: "openid",
    login_hint: address,
    binding_message: BINDING_MESSAGE,
  });
  expect(asked.status).toBe(200);
  const authReqId = String(asked.body["auth_req_id"]);

  // The message tells the person to look at the account page, and carries
  // neither the binding message nor the identifier the client holds. It
  // comes after the registration's and the one that told of the second
  // factor added.
  expect((await mailTo(address, 2)).subject).toContain("A second factor was added");
  const message = await mailTo(address, 3);
  expect(message.text).toContain(`/tenants/${tenant}/account`);
  expect(message.text).not.toContain(BINDING_MESSAGE);
  expect(message.text).not.toContain(authReqId);

  // The account page lists it, with the words the call centre shows.
  await page.goto(at("", tenant));
  const waiting = page.getByRole("region", { name: en.backchannelRequestsTitle });
  await expect(waiting.getByText(BINDING_MESSAGE)).toBeVisible();
  await expectAccessible(page);

  // Approving with one factor asks for the second first; nothing is
  // approved yet.
  await waiting.getByRole("button", { name: en.backchannelApprove("Call centre") }).click();
  await expect(page).toHaveURL(new RegExp(`${at("sign-in", tenant)}\\?continue=account$`));
  const pending = await asClient(tenant, client, "token", { grant_type: CIBA, auth_req_id: authReqId });
  expect(pending.status).toBe(400);
  expect(pending.body["error"]).toBe("authorization_pending");
  const code = page.getByLabel(en.totpLabel);
  await expect(code).toBeFocused();
  await code.fill(phone(secret, 1));
  await page.getByRole("button", { name: en.signIn, exact: true }).click();

  // Back on the account page, the request still waits; approved now.
  await expect(page.getByRole("heading", { name: en.accountTitle })).toBeVisible();
  await page
    .getByRole("region", { name: en.backchannelRequestsTitle })
    .getByRole("button", { name: en.backchannelApprove("Call centre") })
    .click();
  await expect(page.getByText(en.backchannelApproved("Call centre"))).toBeVisible();

  // The call centre's next poll, at least its interval of five seconds
  // after the last, gets the tokens.
  await page.waitForTimeout(5_500);
  const tokens = await asClient(tenant, client, "token", { grant_type: CIBA, auth_req_id: authReqId });
  expect(tokens.status, JSON.stringify(tokens.body)).toBe(200);
  expect(tokens.body["id_token"]).toBeTruthy();
});
