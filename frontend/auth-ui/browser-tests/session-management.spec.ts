import { expect, type Frame, type Page } from "@playwright/test";
import { createHash, randomBytes } from "node:crypto";
import { SERVER } from "./stack";
import { PASSWORD, at, en, newAddress, newTenant, operator, register, signIn, test } from "./support";

// The `check_session_iframe` of OpenID Connect Session Management 1.0, in a
// page of a relying party on another site: it answers `unchanged` while the
// browser's session goes on, `changed` once the person signs out, and
// `error` to a page whose origin is not the client's. Specified in
// docs/architecture/contexts/oauth.md, "Session management", and
// Decision 0088.

/**
 * The relying party's site. The test answers there itself. It is served
 * over HTTPS, as a page that frames the iframe must be; on `localhost`, so
 * that the browser lets it frame a server on the same machine.
 */
const SITE = "https://localhost:9443";
const REDIRECT = `${SITE}/callback`;
/** A site that is not the client's. */
const OTHER_SITE = "https://localhost:9444";

/** A page of a relying party that frames the iframe of `tenant`. */
function relyingPartyPage(tenant: string): string {
  return `<!doctype html><html lang=en><title>Shop</title><h1>Shop</h1>
<iframe title="Session" src="${SERVER}/tenants/${tenant}/oauth2/check-session" hidden></iframe></html>`;
}

/** A first-party application with a public client at `REDIRECT`. Answers the client. */
function firstPartyClient(tenant: string): string {
  const application = /^application (\S+)/.exec(
    operator("application", "add", "--tenant", tenant, "--name", "Shop", "--first-party"),
  )?.[1];
  expect(application).toBeTruthy();
  const client = /^client (\S+)/.exec(
    operator(
      "client",
      "add",
      "--tenant",
      tenant,
      "--application",
      application ?? "",
      "--name",
      "Shop web",
      "--type",
      "public",
      "--grant",
      "authorization_code",
      "--redirect-uri",
      REDIRECT,
      "--scope",
      "openid",
    ),
  )?.[1];
  expect(client).toBeTruthy();
  return client ?? "";
}

/** The authorization request of the client. */
function authorizeAddress(tenant: string, client: string): string {
  const verifier = randomBytes(32).toString("base64url");
  const query = new URLSearchParams({
    response_type: "code",
    client_id: client,
    redirect_uri: REDIRECT,
    scope: "openid",
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
  });
  return `${SERVER}/tenants/${tenant}/oauth2/authorize?${query.toString()}`;
}

/** The iframe of the page, once it is loaded. */
async function iframeOf(page: Page): Promise<Frame> {
  const element = page.locator("iframe");
  await expect(element).toHaveCount(1);
  const frame = await (await element.elementHandle())?.contentFrame();
  expect(frame).toBeTruthy();
  await frame?.waitForLoadState();
  return frame as Frame;
}

/**
 * What the iframe answers to `message`, posted by the page that frames it.
 * The page takes an answer only from the server's origin.
 */
async function ask(page: Page, message: string): Promise<string> {
  await iframeOf(page);
  return page.evaluate(
    ({ message, server }) =>
      new Promise<string>((resolve) => {
        const answered = (event: MessageEvent): void => {
          if (event.origin === server) {
            window.removeEventListener("message", answered);
            resolve(String(event.data));
          }
        };
        window.addEventListener("message", answered);
        document.querySelector("iframe")?.contentWindow?.postMessage(message, server);
      }),
    { message, server: new URL(SERVER).origin },
  );
}

test("the iframe tells the client's page whether the session it was given goes on", async ({ page }) => {
  const tenant = newTenant(["session-management", "--enabled", "on"]);
  const address = newAddress();
  await register(page, address, PASSWORD, tenant);
  await signIn(page, address, PASSWORD, tenant);
  await expect(page.getByRole("heading", { name: en.accountTitle })).toBeVisible();
  const client = firstPartyClient(tenant);

  // The browser takes the test's pages for pages of the public Internet,
  // and asks the person before one reaches a server on this machine: the
  // person allows it.
  await page.context().grantPermissions(["local-network-access"], { origin: SITE });
  await page.context().grantPermissions(["local-network-access"], { origin: OTHER_SITE });
  for (const site of [SITE, OTHER_SITE]) {
    await page.context().route(`${site}/**`, (route) =>
      route.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: relyingPartyPage(tenant) }),
    );
  }

  // Sent back to the client with a code and a `session_state`. The browser
  // does not let the test answer a redirect, so the test reads where it
  // was sent and opens that address itself, in a tab of its own: the first
  // is still busy with the redirect it could not follow.
  const sent = page.waitForRequest((request) => request.url().startsWith(REDIRECT));
  await page.goto(authorizeAddress(tenant, client)).catch(() => undefined);
  const back = (await sent).url();
  const site = await page.context().newPage();
  await site.goto(back);
  const answer = new URL(back).searchParams;
  expect(answer.get("code")).toMatch(/^[A-Za-z0-9_-]{43}$/);
  const sessionState = answer.get("session_state") ?? "";
  expect(sessionState).toMatch(/^[0-9a-f]{64}\.[A-Za-z0-9_-]{22}$/);

  // The iframe is Hodor's, framed by the client's page, with its policy.
  const frameAnswer = site.waitForResponse((response) => response.url().includes("/oauth2/check-session"));
  await site.reload();
  const headers = (await frameAnswer).headers();
  expect(headers["content-security-policy"]).toMatch(/script-src 'sha256-[A-Za-z0-9+/]+=*';/);
  expect(headers["content-security-policy"]).toContain("frame-ancestors https:");
  expect(headers["x-frame-options"]).toBeUndefined();

  expect(await ask(site, `${client} ${sessionState}`)).toBe("unchanged");
  expect(await ask(site, `${client} ${sessionState.replace(/^./, (first) => (first === "0" ? "1" : "0"))}`)).toBe(
    "changed",
  );
  expect(await ask(site, "nothing a relying party would send")).toBe("error");

  // A page of another site asking for the same client is not answered.
  await site.goto(`${OTHER_SITE}/`);
  expect(await ask(site, `${client} ${sessionState}`)).toBe("error");

  // The person signs out: the same `session_state` is now `changed`.
  await site.goto(`${SERVER}${at("", tenant)}`);
  await site.getByRole("button", { name: en.signOut }).click();
  await expect(site.getByText(en.noticeSignedOut)).toBeVisible();
  await site.goto(REDIRECT);
  expect(await ask(site, `${client} ${sessionState}`)).toBe("changed");
});
