// Routing by the domain of an address (Issue-182): under a rule of the
// tenant that sends a domain to the development identity provider without
// Hodor's own ways, an address of that domain lands at the provider, and
// an address of another domain is asked for its password, with a pointer
// and with the keyboard alone.
//
// A rule by domain routes only a domain the tenant holds verified, and the
// development stack has no DNS server. The test starts one for the run,
// CoreDNS on the stack's network serving the domain's TXT record, verifies
// the domain through it with `hodor-cli tenant verify-domain`, and removes
// it afterwards. See docs/architecture/contexts/federation.md, "Routing
// and home realm discovery".

import { expect } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  at,
  compose,
  en,
  expectAccessible,
  newAddress,
  newTenant,
  operator,
  operatorWith,
  PROVIDER,
  PROVIDER_NAME,
  test,
} from "./support";

/** The DNS server the tests of the DNS adapter use too (crates/adapters-dns/tests/coredns.rs). */
const COREDNS = "coredns/coredns:1.12.4";

/** Where the development provider is, from the server's side, and who Hodor is there (browser-tests/stack.ts). */
const PROVIDER_ISSUER = "http://provider:9400";
const PROVIDER_CLIENT_ID = "hodor";
const PROVIDER_CLIENT_SECRET = "development-client-secret";

function docker(...arguments_: string[]): string {
  return execFileSync("docker", arguments_, { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] }).trim();
}

/** The record `hodor-cli tenant claim-domain` says to publish: its name and its value. */
function recordOf(printed: string): { name: string; value: string } {
  const line = printed.split("\n").find((each) => each.includes(" TXT "));
  const [name, , value] = line?.trim().split(/\s+/) ?? [];
  if (name === undefined || value === undefined) {
    throw new Error(`no record to publish in:\n${printed}`);
  }
  return { name, value };
}

/**
 * Starts CoreDNS on the network of the stack's server, answering for
 * `domain` alone with its `TXT` record, as the domain's DNS provider
 * would. Answers the container and the address the stack reaches it at.
 */
function startDnsServer(domain: string, record: { name: string; value: string }): { container: string; address: string } {
  const server = compose("ps", "--quiet", "server").split("\n")[0] ?? "";
  const network = docker(
    "inspect",
    "--format",
    "{{range $name, $_ := .NetworkSettings.Networks}}{{println $name}}{{end}}",
    server,
  ).split("\n")[0];
  if (server === "" || network === undefined || network === "") {
    throw new Error("the stack's server is not running");
  }
  const folder = mkdtempSync(join(tmpdir(), "hodor-routing-"));
  try {
    mkdirSync(join(folder, "zones"));
    writeFileSync(join(folder, "Corefile"), `${domain}:53 {\n    file /zones/${domain}\n}\n`);
    writeFileSync(
      join(folder, "zones", domain),
      [
        `$ORIGIN ${domain}.`,
        `@ 3600 IN SOA ns.${domain}. hostmaster.${domain}. 1 7200 3600 1209600 60`,
        `@ 3600 IN NS ns.${domain}.`,
        "ns 3600 IN A 192.0.2.53",
        `${record.name}. 3600 IN TXT "${record.value}"`,
        "",
      ].join("\n"),
    );
    const container = docker("create", "--network", network, COREDNS, "-conf", "/Corefile");
    docker("cp", join(folder, "Corefile"), `${container}:/Corefile`);
    docker("cp", join(folder, "zones"), `${container}:/zones`);
    docker("start", container);
    const address = docker("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container);
    return { container, address };
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}

/** Verifies the domain through the DNS server, asking again while it starts. */
async function verify(tenant: string, domain: string, resolver: string): Promise<void> {
  for (let attempt = 1; ; attempt += 1) {
    try {
      // Exits with a non-zero status unless the record was found.
      operatorWith({ HODOR_DNS_RESOLVERS: `${resolver}:53` }, "tenant", "verify-domain", "--slug", tenant, "--domain", domain);
      return;
    } catch (failure) {
      if (attempt === 10) {
        throw failure;
      }
      await new Promise((done) => setTimeout(done, 500));
    }
  }
}

test.describe("routing by the domain of an address", () => {
  const domain = `routed-${randomUUID().slice(0, 8)}.example`;
  let tenant = "";
  let dns: { container: string; address: string } | null = null;

  test.beforeAll(async () => {
    test.setTimeout(180_000);
    // A tenant of its own, so that its rule is felt by no other test.
    tenant = newTenant();
    operatorWith(
      { HODOR_PROVIDER_CLIENT_SECRET: PROVIDER_CLIENT_SECRET },
      "provider",
      "add",
      "--tenant",
      tenant,
      "--alias",
      PROVIDER,
      "--name",
      PROVIDER_NAME,
      "--issuer",
      PROVIDER_ISSUER,
      "--client-id",
      PROVIDER_CLIENT_ID,
    );
    const record = recordOf(operator("tenant", "claim-domain", "--slug", tenant, "--domain", domain));
    dns = startDnsServer(domain, record);
    await verify(tenant, domain, dns.address);
    // Sends the domain to the provider, and allows no password: --own-ways is off unless given.
    operator("routing", "add", "--tenant", tenant, "--name", "Routed people", "--domain", domain, "--provider", PROVIDER);
  });

  test.afterAll(() => {
    if (dns !== null) {
      docker("rm", "--force", dns.container);
    }
    if (tenant !== "") {
      // Another run's tenant may then hold a domain of that name.
      operator("tenant", "release-domain", "--slug", tenant, "--domain", domain);
    }
  });

  test("an address of the routed domain lands at its provider, and another address is asked for its password", async ({
    page,
  }) => {
    await page.goto(at("sign-in", tenant));
    const field = page.getByLabel(en.identifierLabel, { exact: true });
    await expect(field).toBeVisible();
    await expectAccessible(page);

    await field.fill(`ana@${domain}`);
    await page.getByRole("button", { name: en.continue, exact: true }).click();
    // The provider's own page, on its own origin: no password was asked here.
    await expect(page.getByRole("heading", { name: PROVIDER_NAME })).toBeVisible();

    // A new sign-in, in a browser that forgot the one left at the provider.
    await page.context().clearCookies();
    await page.goto(at("sign-in", tenant));
    await field.fill(newAddress());
    await page.getByRole("button", { name: en.continue, exact: true }).click();
    await expect(page.getByLabel(en.passwordLabel, { exact: true })).toBeVisible();
    await expectAccessible(page);
  });

  test("the same, with the keyboard alone", async ({ page }) => {
    await page.goto(at("sign-in", tenant));
    const field = page.getByLabel(en.identifierLabel, { exact: true });
    await expect(field).toBeFocused();
    await page.keyboard.type(newAddress());
    await page.keyboard.press("Enter");
    await expect(page.getByLabel(en.passwordLabel, { exact: true })).toBeFocused();

    await page.context().clearCookies();
    await page.goto(at("sign-in", tenant));
    await expect(field).toBeFocused();
    await page.keyboard.type(`ana@${domain}`);
    await page.keyboard.press("Enter");
    await expect(page.getByRole("heading", { name: PROVIDER_NAME })).toBeVisible();
  });
});
