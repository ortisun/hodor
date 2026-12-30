import { expect, type Page } from "@playwright/test";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { ptBR } from "../src/messages/pt-BR";
import { SERVER } from "./stack";
import {
  PASSWORD,
  PROVIDER_NAME,
  at,
  en,
  expectAccessible,
  newAddress,
  newTenant,
  operator,
  registerSignedIn,
  signIn,
  signInThroughProvider,
  test,
} from "./support";

// The account pages completed (Issue-176, Decision 0119): a person's
// sessions and the applications of each, signing one application out,
// linking and unlinking an identity, and the language and the appearance
// remembered in the browser. Specified in docs/architecture/hosted-pages.md.

/** Where the applications of these tests want the person back. Nothing answers there. */
const SITE = "https://apps.example.test";

/** A first-party application with a public client, which asks nothing of the person. Answers the client. */
function firstPartyClient(tenant: string, name: string): string {
  const application = /^application (\S+)/.exec(
    operator("application", "add", "--tenant", tenant, "--name", name, "--first-party"),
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
      `${name} web`,
      "--type",
      "public",
      "--grant",
      "authorization_code",
      "--redirect-uri",
      `${SITE}/${name.toLowerCase()}`,
      "--scope",
      "openid",
    ),
  )?.[1];
  expect(client).toBeTruthy();
  return client ?? "";
}

/**
 * Signs in to the application `name` with the browser's session, as the
 * application would send the person, and answers the code it is sent back
 * with. Nothing answers at the application's address: the request to it
 * is read, and the browser's error page that follows is waited for.
 */
async function signInTo(page: Page, tenant: string, client: string, name: string): Promise<void> {
  const verifier = randomBytes(32).toString("base64url");
  const back = `${SITE}/${name.toLowerCase()}`;
  const query = new URLSearchParams({
    response_type: "code",
    client_id: client,
    redirect_uri: back,
    scope: "openid",
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
  });
  const request = page.waitForRequest((sent) => sent.url().startsWith(back));
  const errorPage = page.waitForEvent(
    "framenavigated",
    (frame) => frame === page.mainFrame() && frame.url().startsWith("chrome-error:"),
  );
  await page.goto(`${SERVER}/tenants/${tenant}/oauth2/authorize?${query.toString()}`).catch(() => undefined);
  const sent = await request;
  await errorPage;
  expect(new URL(sent.url()).searchParams.get("code")).toBeTruthy();
}

test("a person sees two sessions with their applications, signs one application out of one, and ends the other", async ({
  page,
  browser,
}) => {
  // Two isolated browser sessions and two complete authorization flows.
  test.setTimeout(90_000);
  const tenant = newTenant();
  const address = newAddress();
  const shop = firstPartyClient(tenant, "Shop");
  const payroll = firstPartyClient(tenant, "Payroll");

  // The laptop: registered, signed in at the end, and into both applications.
  await registerSignedIn(page, address, PASSWORD, tenant);
  await signInTo(page, tenant, shop, "Shop");
  await signInTo(page, tenant, payroll, "Payroll");

  // The phone: another browser, another device, into one application.
  const phoneContext = await browser.newContext({
    userAgent: "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Mobile Safari/537.36",
  });
  const phone = await phoneContext.newPage();
  await signIn(phone, address, PASSWORD, tenant);
  await expect(phone.getByRole("heading", { name: en.accountTitle })).toBeVisible();
  await signInTo(phone, tenant, shop, "Shop");

  await page.goto(at("", tenant));
  await page.getByRole("link", { name: en.sessionsLink }).click();
  await expect(page.getByRole("heading", { name: en.sessionsTitle })).toBeVisible();
  await expectAccessible(page);
  const sessions = page.getByRole("list", { name: en.sessionsTitle }).locator(":scope > li");
  const laptopSession = sessions.getByRole("region").filter({ hasText: en.thisBrowser });
  const phoneSession = sessions.getByRole("region", { name: en.deviceWords("Chrome", "Android") });
  await expect(phoneSession).toBeVisible();
  await expect(laptopSession.getByRole("button", { name: en.signOutOf("Shop") })).toBeVisible();
  await expect(laptopSession.getByRole("button", { name: en.signOutOf("Payroll") })).toBeVisible();
  await expect(phoneSession.getByRole("button", { name: en.signOutOf("Shop") })).toBeVisible();
  await expect(phoneSession.getByRole("button", { name: en.signOutOf("Payroll") })).toHaveCount(0);
  await expect(sessions).toHaveCount(2);

  // Signing Shop out of this browser's session keeps Payroll, and the session.
  await laptopSession.getByRole("button", { name: en.signOutOf("Shop") }).click();
  await expect(page.getByText(en.applicationSignedOut("Shop"))).toBeVisible();
  await expect(laptopSession.getByRole("button", { name: en.signOutOf("Shop") })).toHaveCount(0);
  await expect(laptopSession.getByRole("button", { name: en.signOutOf("Payroll") })).toBeVisible();
  await expect(phoneSession.getByRole("button", { name: en.signOutOf("Shop") })).toBeVisible();
  await expectAccessible(page);

  // Ending the phone's session signs the phone out.
  await phoneSession.getByRole("button", { name: en.endSession }).click();
  await expect(page.getByText(en.sessionEnded)).toBeVisible();
  await expect(phoneSession).toHaveCount(0);
  await phone.goto(at("", tenant));
  await expect(phone).toHaveURL(new RegExp(`${at("sign-in", tenant)}$`));
  await phoneContext.close();

  // The laptop is still signed in.
  await page.goto(at("", tenant));
  await expect(page.getByRole("heading", { name: en.accountTitle })).toBeVisible();
});

test("a person links another identity of the provider, signs in through it, and unlinks it, never the last way in", async ({
  page,
}) => {
  // A person the provider created: one link, and no password. Made through
  // the provider rather than by registering, whose requests the shared
  // tenant counts for every test of the run.
  const first = `subject-${randomUUID()}`;
  const second = `subject-${randomUUID()}`;
  await signInThroughProvider(page, { subject: first, email: newAddress() });
  await expect(page.getByRole("heading", { name: en.accountTitle })).toBeVisible();

  await page.getByRole("link", { name: en.identitiesLink }).click();
  await expect(page.getByRole("heading", { name: en.identitiesTitle })).toBeVisible();
  await expect(page.getByRole("button", { name: en.unlinkProvider(PROVIDER_NAME), exact: true })).toHaveCount(1);
  await expectAccessible(page);

  // Their one link is their last way in.
  await page.getByRole("button", { name: en.unlinkProvider(PROVIDER_NAME), exact: true }).click();
  await expect(page.getByRole("main").getByRole("alert")).toHaveText(en.lastWayIn);
  await expectAccessible(page);

  // Signed in a moment ago: linking another identity is allowed. Its
  // address is nobody's: only the subject links.
  await page.getByRole("button", { name: en.linkProvider(PROVIDER_NAME), exact: true }).click();
  await expect(page.getByRole("heading", { name: PROVIDER_NAME })).toBeVisible();
  await page.getByLabel("Subject").fill(second);
  await page.getByLabel("Email address").fill(newAddress());
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByText(en.noticeIdentityLinked)).toBeVisible();
  await expect(page).toHaveURL(new RegExp(`${at("identities")}$`));
  await expect(page.getByRole("button", { name: en.unlinkProvider(PROVIDER_NAME), exact: true })).toHaveCount(2);
  await expectAccessible(page);

  // Linking the same identity again is refused: it belongs to an account already.
  await page.getByRole("button", { name: en.linkProvider(PROVIDER_NAME), exact: true }).click();
  await page.getByLabel("Subject").fill(second);
  await page.getByLabel("Email address").fill(newAddress());
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByText(en.noticeIdentityAlreadyLinked)).toBeVisible();

  // From then on the second identity signs the same person in.
  await page.context().clearCookies();
  await signInThroughProvider(page, { subject: second, email: newAddress() });
  await expect(page.getByRole("heading", { name: en.accountTitle })).toBeVisible();
  await page.goto(at("identities"));
  await page.getByRole("button", { name: en.unlinkProvider(PROVIDER_NAME), exact: true }).first().click();
  await expect(page.getByText(en.identityUnlinked(PROVIDER_NAME))).toBeVisible();
  await expect(page.getByRole("button", { name: en.unlinkProvider(PROVIDER_NAME), exact: true })).toHaveCount(1);
});

test("a language and an appearance chosen are found again on the next page", async ({ page }) => {
  await page.goto(at("sign-in"));
  await expect(page.locator("html")).toHaveAttribute("lang", "en");
  await page.getByRole("combobox", { name: en.languageLabel }).selectOption("pt-BR");
  await expect(page.getByRole("heading", { name: ptBR.signInTitle })).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("lang", "pt-BR");
  await page.getByRole("combobox", { name: ptBR.appearanceLabel }).selectOption("dark");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expectAccessible(page);

  await page.goto(at("register"));
  await expect(page.getByRole("heading", { name: ptBR.registerTitle })).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(page.getByRole("combobox", { name: ptBR.languageLabel })).toHaveValue("pt-BR");
  await expect(page.getByRole("combobox", { name: ptBR.appearanceLabel })).toHaveValue("dark");
  await expectAccessible(page);

  // Back to the device's: the page follows the browser's setting again.
  await page.getByRole("combobox", { name: ptBR.appearanceLabel }).selectOption("device");
  await page.getByRole("combobox", { name: ptBR.languageLabel }).selectOption("en");
  await expect(page.getByRole("heading", { name: en.registerTitle })).toBeVisible();
  await expect(page.locator("html")).not.toHaveAttribute("data-theme", "dark");
});
