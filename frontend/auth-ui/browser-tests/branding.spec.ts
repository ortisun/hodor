// A tenant's brand on its pages: its name, logo, message and accent on the
// sign-in page, no registration while it is closed, and the organization
// a person signs in for on the consent page. See
// docs/architecture/hosted-pages.md, "The tenant's brand", and Decision 0129.

import { expect, type Page } from "@playwright/test";
import { createHash, randomBytes } from "node:crypto";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { crc32, deflateSync } from "node:zlib";
import { at, compose, en, expectAccessible, newAddress, newTenant, operator, registerSignedIn, test } from "./support";

/** A PNG file of one color, as an administrator's export would be. */
function png(width: number, height: number, [red, green, blue]: [number, number, number]): Buffer {
  const chunk = (kind: string, data: Buffer) => {
    const length = Buffer.alloc(4);
    length.writeUInt32BE(data.length);
    const named = Buffer.concat([Buffer.from(kind, "latin1"), data]);
    const check = Buffer.alloc(4);
    check.writeUInt32BE(crc32(named));
    return Buffer.concat([length, named, check]);
  };
  const header = Buffer.alloc(13);
  header.writeUInt32BE(width, 0);
  header.writeUInt32BE(height, 4);
  header.set([8, 2, 0, 0, 0], 8);
  const row = Buffer.concat([Buffer.from([0]), Buffer.from(Array.from({ length: width }, () => [red, green, blue]).flat())]);
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", header),
    chunk("IDAT", deflateSync(Buffer.concat(Array.from({ length: height }, () => row)))),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

/**
 * Runs `hodor-cli` in the development stack with `files` in `/brand` of its
 * container, as an operator who brought them, and answers what it printed.
 */
function operatorWithFiles(files: Record<string, Buffer | string>, ...arguments_: string[]): string {
  const directory = mkdtempSync(join(tmpdir(), "hodor-brand-"));
  try {
    // The tool runs as a user of its own in the container: the directory a
    // temporary one is made with only its owner may open.
    chmodSync(directory, 0o755);
    for (const [name, content] of Object.entries(files)) {
      const path = join(directory, name);
      writeFileSync(path, content);
      chmodSync(path, 0o644);
    }
    return compose(
      "run",
      "--rm",
      "--no-deps",
      "-v",
      `${directory}:/brand:ro`,
      "--entrypoint",
      "/usr/local/bin/hodor-cli",
      "-e",
      "HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor",
      "server",
      ...arguments_,
    );
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

const THEME = {
  light: { accent: "#0b5cad", text_on_accent: "#ffffff", accent_text: "#0b5cad" },
  dark: { accent: "#4d9be6", text_on_accent: "#0f1114", accent_text: "#8cc0f2" },
};

/** A tenant with a brand: a name, a message in both languages, a theme and a logo. Answers its slug. */
function brandedTenant(): string {
  const tenant = newTenant();
  operatorWithFiles(
    { "theme.json": JSON.stringify(THEME) },
    "tenant",
    "branding",
    "--slug",
    tenant,
    "--name",
    "Acme Brand",
    "--sign-in-message",
    "en=Use your Acme account.",
    "--sign-in-message",
    "pt-BR=Use a sua conta da Acme.",
    "--theme",
    "/brand/theme.json",
  );
  const logo = operatorWithFiles({ "logo.png": png(96, 32, [11, 92, 173]) }, "tenant", "logo", "--slug", tenant, "--png", "/brand/logo.png");
  expect(logo).toMatch(new RegExp(`^${tenant} logo [0-9a-f]{64} 96x32$`));
  return tenant;
}

/** Waits until an image has been loaded and drawn. */
async function expectLoaded(page: Page, selector: string): Promise<void> {
  await expect.poll(() => page.locator(selector).evaluate((image: HTMLImageElement) => image.complete && image.naturalWidth)).toBe(96);
}

test("a branded tenant's sign-in page shows its name, logo and message in its accent", async ({ page }) => {
  const tenant = brandedTenant();
  await page.goto(at("sign-in", tenant));

  await expect(page.getByText("Organization: Acme Brand")).toBeVisible();
  await expect(page.getByText(`Organization: ${tenant}`)).toHaveCount(0);
  await expect(page).toHaveTitle(`${en.signInTitle} · Acme Brand`);
  await expect(page.getByText("Use your Acme account.")).toBeVisible();
  await expectLoaded(page, "img.auth-brand-logo");
  await expect(page.locator("img.auth-brand-logo")).toHaveAttribute("src", new RegExp(`^/tenants/${tenant}/branding/logos/[0-9a-f]{64}\\.png$`));

  // The theme is a sheet of Hodor's, under the tenant, added with a link.
  const sheet = page.locator(`link[rel="stylesheet"][href^="/tenants/${tenant}/branding/theme/"]`);
  await expect(sheet).toHaveCount(1);
  await expect(page.getByRole("button", { name: en.continue })).toHaveCSS("background-color", "rgb(11, 92, 173)");
  await expect(page.getByRole("link", { name: en.register })).toBeVisible();
  await expectAccessible(page);

  // In the dark appearance, the dark accent.
  await page.getByLabel(en.appearanceLabel).selectOption("dark");
  await expect(page.getByRole("button", { name: en.continue })).toHaveCSS("background-color", "rgb(77, 155, 230)");
  await expectAccessible(page);

  // In Brazilian Portuguese, the message in Brazilian Portuguese.
  await page.getByLabel(en.languageLabel).selectOption("pt-BR");
  await expect(page.getByText("Use a sua conta da Acme.")).toBeVisible();
  await expect(page.getByText("Use your Acme account.")).toHaveCount(0);
});

test("a closed tenant's pages offer no registration", async ({ page }) => {
  const tenant = brandedTenant();
  operator("tenant", "registration", "--slug", tenant, "--policy", "closed");

  await page.goto(at("sign-in", tenant));
  await expect(page.getByText("Use your Acme account.")).toBeVisible();
  await expect(page.getByRole("link", { name: en.forgotPassword })).toBeVisible();
  await expect(page.getByRole("link", { name: en.register })).toHaveCount(0);
  await expectAccessible(page);

  await page.goto(at("register", tenant));
  await expect(page.getByRole("heading", { name: en.registrationClosedTitle })).toBeVisible();
  await expect(page.getByText(en.registrationClosedLead)).toBeVisible();
  await expect(page.getByLabel(en.emailLabel)).toHaveCount(0);
  await page.getByRole("link", { name: en.goToSignIn }).click();
  await expect(page).toHaveURL(new RegExp(`${at("sign-in", tenant)}$`));
  await expectAccessible(page);
});

/** Where the application of the consent test wants the person back. Nothing answers there. */
const REDIRECT = "https://portal.example.test/callback";

test("the consent page names the organization a person signs in for, with its logo", async ({ page }) => {
  const tenant = brandedTenant();
  const address = newAddress();
  await registerSignedIn(page, address, undefined, tenant);
  const session = await page.evaluate(async (path) => (await fetch(path)).json() as Promise<{ user_id: string }>, `/tenants/${tenant}/interaction/session`);

  const organization = /^created (\S+) Acme Corporation$/m.exec(
    operator("organization", "create", "--tenant", tenant, "--name", "Acme Corporation"),
  )?.[1];
  expect(organization).toBeTruthy();
  operator("organization", "member", "--tenant", tenant, "--organization", organization ?? "", "--user", session.user_id);
  operatorWithFiles(
    { "organization.png": png(96, 32, [120, 40, 160]) },
    "tenant",
    "logo",
    "--slug",
    tenant,
    "--organization",
    organization ?? "",
    "--png",
    "/brand/organization.png",
  );

  const application = /^application (\S+)/.exec(operator("application", "add", "--tenant", tenant, "--name", "Portal"))?.[1];
  const client = /^client (\S+)/.exec(
    operator(
      "client",
      "add",
      "--tenant",
      tenant,
      "--application",
      application ?? "",
      "--name",
      "Portal web",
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
  const query = new URLSearchParams({
    response_type: "code",
    client_id: client ?? "",
    redirect_uri: REDIRECT,
    scope: "openid",
    state: "the state",
    organization: organization ?? "",
    code_challenge: createHash("sha256").update(randomBytes(32).toString("base64url")).digest("base64url"),
    code_challenge_method: "S256",
  });
  await page.goto(`/tenants/${tenant}/oauth2/authorize?${query.toString()}`);

  await expect(page).toHaveURL(new RegExp(`${at("consent", tenant)}$`));
  await expect(page.getByRole("heading", { name: en.consentTitle("Portal") })).toBeVisible();
  await expect(page.getByText(en.consentForOrganization("Acme Corporation"))).toBeVisible();
  // The tenant's logo above its name, and the organization's beside its own.
  await expect(page.locator("img.auth-brand-logo")).toHaveCount(2);
  const organizationLogo = page.locator(".auth-consent-organization img.auth-brand-logo");
  await expect(organizationLogo).toHaveAttribute("src", new RegExp(`^/tenants/${tenant}/branding/logos/[0-9a-f]{64}\\.png$`));
  await expectLoaded(page, ".auth-consent-organization img.auth-brand-logo");
  await expectAccessible(page);
});
