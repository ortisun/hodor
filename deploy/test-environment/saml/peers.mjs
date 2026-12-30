import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomBytes, X509Certificate } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const callback = "https://books.example.org/callback";
const docker = (...args) =>
  execFileSync("docker", args, { encoding: "utf8" }).trim();

export async function ready(url) {
  for (let attempt = 0; attempt < 90; attempt++) {
    try {
      const response = await fetch(url, {
        redirect: "manual",
        signal: AbortSignal.timeout(1500),
      });
      await response.body?.cancel();
      if (response.status < 400) return;
    } catch {
      // The container may be running before its HTTP listener is ready.
    }
    await delay(500);
  }
  throw new Error("SAML peer did not start");
}

export async function routePeer(page, base, origin, allowed = []) {
  await page.route(origin + "/**", async (route) => {
    const url = new URL(route.request().url());
    const response = await route.fetch({
      url: base + url.pathname + url.search,
      headers: {
        ...(await route.request().allHeaders()),
        "x-forwarded-proto": "https",
        "x-forwarded-host": url.host,
      },
      maxRedirects: 0,
    });
    // Playwright routes only the first URL in an HTTP redirect chain.
    // Start a new navigation for each GET so all hops stay in the lab.
    const location = response.headers().location;
    if (location && [301, 302, 303].includes(response.status())) {
      const target = new URL(location, url);
      if (![origin, ...allowed].includes(target.origin)) return route.abort();
      const body =
        "<script>location.replace(" +
        JSON.stringify(target.href) +
        ")</script>";
      return route.fulfill({
        status: 200,
        headers: {
          "set-cookie": response.headers()["set-cookie"] ?? "",
          "content-type": "text/html",
        },
        body,
      });
    }
    await route.fulfill({ response });
  });
}

export async function checkPeer({ page, peer, acs, issuer, entity, idpCert }) {
  assert.ok(["simple", "keycloak"].includes(peer));
  const { origin } = new URL(acs);
  const cert = new X509Certificate(idpCert).raw.toString("base64");
  const dir = mkdtempSync(join(tmpdir(), "hodor-peer-"));
  let id;
  try {
    const simple = peer === "simple";
    const args = simple
      ? [
          "-e",
          "TEST_IDP=" + issuer,
          "-e",
          "TEST_CERT=" + cert,
          "-e",
          "TEST_SALT=" + randomBytes(24).toString("hex"),
          process.env.SIMPLE_TEST_IMAGE || "hodor:simplesamlphp-test",
        ]
      : keycloak(dir, origin, issuer, entity, cert);
    id = docker("run", "--rm", "-d", "-p", "127.0.0.1::8080", ...args);
    const base = "http://" + docker("port", id, "8080/tcp");
    await ready(
      base +
        (simple
          ? "/books.php"
          : "/realms/books/.well-known/openid-configuration"),
    );
    let posted = false;
    page.on("request", (request) => {
      if (request.url() === acs && request.method() === "POST") posted = true;
    });
    await routePeer(page, base, origin, [
      new URL(issuer).origin,
      new URL(callback).origin,
    ]);
    if (simple) {
      await page.goto(origin + "/books.php");
      await page.getByRole("button", { name: "Allow once" }).click();
      await page.waitForURL(origin + "/books.php");
      assert.deepEqual(JSON.parse(await page.locator("body").innerText()), [
        "Sales",
      ]);
    } else await broker(page, origin);
    assert.ok(posted, "Expected a POST to the registered consumer");
  } finally {
    rmSync(dir, { recursive: true, force: true });
    if (id) docker("rm", "-f", id);
  }
}

function keycloak(dir, origin, issuer, entity, cert) {
  const file = join(dir, "books-realm.json");
  writeFileSync(
    file,
    JSON.stringify({
      realm: "books",
      enabled: true,
      sslRequired: "none",
      clients: [
        {
          clientId: "books",
          publicClient: true,
          protocol: "openid-connect",
          redirectUris: [callback],
          standardFlowEnabled: true,
        },
      ],
      identityProviders: [
        {
          alias: "hodor",
          providerId: "saml",
          enabled: true,
          trustEmail: true,
          config: {
            entityId: entity,
            idpEntityId: issuer + "/metadata",
            singleSignOnServiceUrl: issuer + "/sso",
            postBindingAuthnRequest: "false",
            postBindingResponse: "true",
            wantAuthnRequestsSigned: "false",
            wantAssertionsSigned: "true",
            validateSignature: "true",
            signingCertificate: cert,
            nameIDPolicyFormat:
              "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
            principalType: "SUBJECT",
            syncMode: "IMPORT",
          },
        },
      ],
    }),
  );
  return [
    "--mount",
    "type=bind,src=" +
      file +
      ",dst=/opt/keycloak/data/import/books-realm.json,readonly",
    "quay.io/keycloak/keycloak:26.4.7@sha256:9409c59bdfb65dbffa20b11e6f18b8abb9281d480c7ca402f51ed3d5977e6007",
    "start-dev",
    "--import-realm",
    "--hostname=" + origin,
    "--proxy-headers=xforwarded",
  ];
}

async function broker(page, origin) {
  const params = new URLSearchParams({
    client_id: "books",
    redirect_uri: callback,
    response_type: "code",
    scope: "openid",
    kc_idp_hint: "hodor",
  });
  const atCallback = (url) => url.origin + url.pathname === callback;
  await page.route(atCallback, (route) => route.fulfill({ body: "Received" }));
  await page.goto(
    origin + "/realms/books/protocol/openid-connect/auth?" + params,
  );
  await page.getByRole("button", { name: "Allow once" }).click();
  await page.locator("#email").fill("reader@example.org");
  await page.locator("#firstName").fill("Test");
  await page.locator("#lastName").fill("Reader");
  await page
    .locator('input[type="submit"],button[type="submit"]')
    .first()
    .click();
  await page.waitForURL(atCallback);
  assert.ok(new URL(page.url()).searchParams.get("code"));
}
