// The Rust harness owns the sign-in cookie. Return the peer's original form
// over the private pipe so the same browser can complete the receipt flow.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

import { ready, routePeer } from "./peers.mjs";

const { chromium } = createRequire(
  new URL("../../../frontend/auth-ui/package.json", import.meta.url),
)("@playwright/test");
const docker = (...args) =>
  execFileSync("docker", args, { encoding: "utf8" }).trim();

const redirect = new URL(readFileSync(0, "utf8"));
const origin = "https://simple.example.org";
const acs =
  "http://localhost:8080/tenants/acme/interaction/sign-in/providers/corp/saml";
assert.equal(redirect.origin, origin);
const fixtures = fileURLToPath(
  new URL("../../dev-saml-provider/", import.meta.url),
);
const id = docker(
  "run",
  "--rm",
  "-d",
  "-p",
  "127.0.0.1::8080",
  "--mount",
  "type=bind,src=" + fixtures + ",dst=/app/cert,readonly",
  "-e",
  "TEST_ACS=" + acs,
  "-e",
  "TEST_SALT=" + randomBytes(24).toString("hex"),
  process.env.SIMPLE_TEST_IMAGE || "hodor:simplesamlphp-test",
);
let browser;
try {
  const base = "http://" + docker("port", id, "8080/tcp");
  await ready(base + "/saml2/idp/metadata.php");
  browser = await chromium.launch();
  const page = await browser.newPage();
  page.setDefaultTimeout(15000);
  await page.route("**/*", (route) => route.abort());
  await page.route(acs, (route) => route.fulfill({ body: "Received" }));
  await routePeer(page, base, origin);
  await page.goto(origin + "/reader.php");
  assert.deepEqual(JSON.parse(await page.locator("body").innerText()), [
    "reader@example.org",
  ]);
  const posted = page.waitForRequest(
    (request) => request.url() === acs && request.method() === "POST",
  );
  const [request] = await Promise.all([posted, page.goto(redirect.href)]);
  const form = new URLSearchParams(request.postData());
  assert.ok(form.get("SAMLResponse"));
  assert.equal(form.get("RelayState"), redirect.searchParams.get("RelayState"));
  process.stdout.write(request.postData());
} finally {
  try {
    await browser?.close();
  } finally {
    docker("rm", "-f", id);
  }
}
