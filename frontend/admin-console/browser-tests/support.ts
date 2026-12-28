// What the browser tests of the console share: a browser that fails the
// test when a page misbehaves, the accessibility check, a tenant with its
// first administrator made as an operator makes them, and the console's
// real sign-in, the Hodor session (Decision 0020).

import AxeBuilder from "@axe-core/playwright";
import { expect, test as base, type Locator, type Page } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { en as pages } from "../../auth-ui/src/messages/en";
import { en } from "../src/messages/en";
import { MAIL, SERVER } from "./stack";

export { en };

/** The root of the repository, where the Compose file of the stack is. */
const ROOT = fileURLToPath(new URL("../../../", import.meta.url));

/** The owner of the stack's database, a placeholder credential of the stack. */
const OWNER_DATABASE_URL = "postgres://hodor_owner:dev-owner@postgres:5432/hodor";

function compose(...arguments_: string[]): string {
  return execFileSync("docker", ["compose", ...arguments_], {
    cwd: ROOT,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "inherit"],
    env: { ...process.env, COMPOSE_FILE: process.env["COMPOSE_FILE"] ?? "deploy/docker/compose.yaml" },
  }).trim();
}

/**
 * Runs `hodor-cli` in the development stack, in the running server's
 * container, as an operator does, and answers what it printed.
 * `COMPOSE_FILE` and `COMPOSE_PROJECT_NAME`, when set, name a stack started
 * another way.
 */
export function operator(...arguments_: string[]): string {
  return compose(
    "exec",
    "-T",
    "-e",
    "HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor",
    "server",
    "/usr/local/bin/hodor-cli",
    ...arguments_,
  );
}

/**
 * Runs `statement` in the stack's database, in the tenant's scope, as the
 * schema's owner. Only for what no operation does, such as moving a
 * sign-in into the past, standing in for the minutes it would take.
 */
export function inTenant(tenant: string, statement: string): void {
  compose(
    "exec",
    "-T",
    "postgres",
    "psql",
    OWNER_DATABASE_URL,
    "-v",
    "ON_ERROR_STOP=1",
    "-q",
    "-c",
    `BEGIN;
SELECT set_config('app.tenant_id', tenant_id::text, true) FROM platform.tenant_directory WHERE slug = '${tenant}';
${statement}
COMMIT;`,
  );
}

/** Someone who administers a tenant: their address, password, identifier and the operator's token. */
export interface Administrator {
  tenant: string;
  address: string;
  password: string;
  id: string;
  /** The token of the administration interface `hodor-cli admin bootstrap` printed. */
  token: string;
}

interface Summary {
  ID: string;
}

/** The token of the newest link sent to `address`, read from the development mail server. */
async function linkTokenFor(address: string): Promise<string> {
  let token = "";
  await expect
    .poll(
      async () => {
        const query = encodeURIComponent(`to:"${address}"`);
        const found = (await (await fetch(`${MAIL}/api/v1/search?query=${query}`)).json()) as { messages: Summary[] };
        const newest = found.messages[0];
        if (newest === undefined) {
          return "";
        }
        const { Text: text } = (await (await fetch(`${MAIL}/api/v1/message/${newest.ID}`)).json()) as { Text: string };
        token = /#token=([0-9a-f]+)/.exec(text)?.[1] ?? "";
        return token;
      },
      { message: `the link to ${address}`, timeout: 20_000 },
    )
    .not.toBe("");
  return token;
}

/** Chooses a password for `address` through a recovery link, as a person does, and answers it. */
export async function choosePassword(tenant: string, address: string): Promise<string> {
  // Made for each run, so that no list of breached passwords holds it.
  const password = `console-tests-${randomUUID()}`;
  const asked = await fetch(`${SERVER}/tenants/${tenant}/interaction/recovery`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: address }),
  });
  expect(asked.status, "asking for a recovery link").toBe(202);
  const chosen = await fetch(`${SERVER}/tenants/${tenant}/interaction/recovery/complete`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: await linkTokenFor(address), password }),
  });
  expect(chosen.status, "choosing a password").toBe(200);
  return password;
}

/**
 * A tenant of its own, made with the command-line tool, and its first
 * administrator, made with `hodor-cli admin bootstrap`, who chooses a
 * password through a recovery link as the quick start says.
 */
export async function newAdministrator(): Promise<Administrator> {
  const tenant = `console-${randomUUID().slice(0, 8)}`;
  operator("tenant", "create", "--slug", tenant, "--name", "Initech");
  operator("keys", "rotate", "--tenant", tenant);
  const address = `ana-${randomUUID().slice(0, 8)}@example.com`;
  const said = Object.fromEntries(
    operator("admin", "bootstrap", "--tenant", tenant, "--email", address)
      .split("\n")
      .map((line) => [line.slice(0, line.indexOf(" ")), line.slice(line.indexOf(" ") + 1)]),
  ) as Record<string, string>;
  const id = (said["user"] ?? "").split(" ")[0] ?? "";
  const token = said["token"] ?? "";
  return { tenant, address, password: await choosePassword(tenant, address), id, token };
}

/** A request of the administration interface with the operator's token, as another administrator would make. */
export async function administration(
  administrator: Administrator,
  method: string,
  path: string,
  body?: unknown,
  headers: Record<string, string> = {},
): Promise<Response> {
  return fetch(`${SERVER}/tenants/${administrator.tenant}/api/v1/administration${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${administrator.token}`,
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      ...headers,
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

/** The address of a screen of the console. */
export function consoleAt(tenant: string, path = ""): string {
  return path === "" ? `/tenants/${tenant}/console` : `/tenants/${tenant}/console/${path}`;
}

/** Someone who signs in: the tenant, their address and their password. */
export interface Person {
  tenant: string;
  address: string;
  password: string;
}

/**
 * Opens the console and signs in through its real sign-in: the console
 * sends a person nobody signed in to the tenant's sign-in page; signed in
 * there, the person opens the console again (docs/architecture/
 * admin-console.md, "Signing in").
 */
export async function signInFromTheConsole(page: Page, person: Person): Promise<void> {
  await page.goto(consoleAt(person.tenant));
  await expect(page).toHaveURL(new RegExp(`/tenants/${person.tenant}/account/sign-in`));
  await page.getByLabel(pages.identifierLabel, { exact: true }).fill(person.address);
  await page.getByRole("button", { name: pages.continue, exact: true }).click();
  await page.getByLabel(pages.passwordLabel, { exact: true }).fill(person.password);
  await page.getByRole("button", { name: pages.signIn, exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`/tenants/${person.tenant}/account$`));
  await page.goto(consoleAt(person.tenant));
}

/** Signs an administrator in to the console, which starts on the first screen they may open: the posture. */
export async function signIntoConsole(page: Page, administrator: Person): Promise<void> {
  await signInFromTheConsole(page, administrator);
  await expect(page.getByRole("heading", { level: 1, name: en.posture })).toBeVisible();
}

/** Opens a screen from the navigation, as a person clicks it; its heading is `title`, the label unless given. */
export async function openFromNavigation(page: Page, label: string, title = label): Promise<void> {
  await page.getByRole("navigation", { name: "Side navigation" }).getByRole("link", { name: label, exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: title })).toBeVisible();
}

/**
 * Every test gets a page that is watched: a violation of the Content
 * Security Policy, an error thrown by a script or an error written to the
 * console fails the test, whatever else it was about.
 */
export const test = base.extend<{ misbehavior: string[] }>({
  misbehavior: [
    async ({ page }, use) => {
      const seen: string[] = [];
      await page.addInitScript(() => {
        document.addEventListener("securitypolicyviolation", (event) => {
          console.error(`policy violation: ${event.violatedDirective} by ${event.blockedURI || "inline"}`);
        });
      });
      page.on("pageerror", (error) => seen.push(`script error: ${error.message}`));
      page.on("console", (message) => {
        // A request the server refused is written to the console by the
        // browser: a stale tag, a step-up asked for, nobody signed in yet.
        // The script above is put in every frame, and the frame of a
        // message's preview, which may run none, refuses it, as it must.
        if (
          message.type() === "error" &&
          !message.text().startsWith("Failed to load resource") &&
          !refusedByThePreview(message.text())
        ) {
          seen.push(`console: ${message.text()}`);
        }
      });
      await use(seen);
      expect(seen, "the console misbehaved").toEqual([]);
    },
    { auto: true },
  ],
});

/** Whether the browser says the sandboxed frame of a message's preview refused a script. */
function refusedByThePreview(text: string): boolean {
  return /^Blocked script execution in 'http:\/\/[^']+\/tenants\/[^/']+\/console\/api\/message-previews\/[^/']+' because the document's frame is sandboxed and the 'allow-scripts' permission is not set\.$/.test(
    text,
  );
}

/** What the console said it did, in the toast that tells it. */
export function notified(page: Page, text: string | RegExp): Locator {
  return page.getByRole("region", { name: "Notifications" }).getByText(text);
}

/** Fails if the screen shown breaks a rule of the accessibility guidelines the checker can test. */
export async function expectAccessible(page: Page): Promise<void> {
  // What is measured is what a person is left looking at, once what fades in has.
  // An animation that never ends, such as a spinner, or one cancelled on the
  // way, by a dialog that closed, has nothing to wait for.
  await page.evaluate(() =>
    Promise.all(
      document
        .getAnimations()
        .filter((animation) => animation.effect?.getComputedTiming().endTime !== Infinity)
        .map((animation) => animation.finished.catch(() => undefined)),
    ),
  );
  // The checker is a script that runs in each frame, and a frame that may
  // run no script, such as the preview of a message, keeps it out: the
  // browser refuses it there, and the check waits until the test times out.
  const found = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .exclude('iframe[sandbox=""]')
    .analyze();
  const violations = found.violations.map(
    (violation) => `${violation.id}: ${violation.nodes.map((node) => node.target.join(" ")).join(", ")}`,
  );
  expect(violations, `accessibility at ${page.url()}`).toEqual([]);
}

export { expect };
