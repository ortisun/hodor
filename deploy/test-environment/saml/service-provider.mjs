// Driven by the isolated cross-tenant suite. Keep the browser on the public
// issuer while routing only the tenant paths to the test server's random port.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createPublicKey, generateKeyPairSync } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { checkPeer } from "./peers.mjs";

const { chromium } = createRequire(
  new URL("../../../frontend/auth-ui/package.json", import.meta.url),
)("@playwright/test");
const { base, session, peer, acs } = JSON.parse(readFileSync(0, "utf8"));
const root = "/tenants/acme/saml/idp";
const issuer = "http://localhost:8080" + root;
const entity = "urn:test:books";

// These consumers accept X.509 certificates. Wrap the published RSA public key
// with a disposable test CA. No Hodor signing secret leaves the server.
function certificate(metadata) {
  const component = (name) =>
    Buffer.from(
      metadata.match(new RegExp(`<ds:${name}>([^<]+)</ds:${name}>`))[1],
      "base64",
    ).toString("base64url");
  const key = createPublicKey({
    format: "jwk",
    key: { kty: "RSA", n: component("Modulus"), e: component("Exponent") },
  });
  const dir = mkdtempSync(join(tmpdir(), "hodor-sp-"));
  try {
    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    writeFileSync(
      join(dir, "ca.pem"),
      privateKey.export({ format: "pem", type: "pkcs8" }),
      { mode: 0o600 },
    );
    writeFileSync(
      join(dir, "idp.pem"),
      key.export({ format: "pem", type: "spki" }),
    );
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-new",
        "-subj",
        "/CN=test-ca",
        "-key",
        "ca.pem",
        "-out",
        "ca.crt",
      ],
      { cwd: dir },
    );
    return execFileSync(
      "openssl",
      [
        "x509",
        "-new",
        "-subj",
        "/CN=test-idp",
        "-force_pubkey",
        "idp.pem",
        "-CA",
        "ca.crt",
        "-CAkey",
        "ca.pem",
      ],
      { cwd: dir, encoding: "utf8" },
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const metadata = await (await fetch(base + root + "/metadata")).text();
const idpCert = certificate(metadata);
const browser = await chromium.launch();
try {
  const context = await browser.newContext({ locale: "en-US" });
  await context.addCookies([
    {
      name: "__Secure-hodor_session",
      value: session,
      domain: "localhost",
      path: "/tenants/acme",
      secure: true,
      httpOnly: true,
      sameSite: "Lax",
    },
  ]);
  await context.route("**/*", async (route) => {
    const url = new URL(route.request().url());
    if (peer === "node" && url.href === acs)
      return route.fulfill({ body: "Received" });
    if (!url.href.startsWith(issuer + "/")) return route.abort();
    const response = await route.fetch({
      url: base + url.pathname + url.search,
      maxRedirects: 0,
    });
    await route.fulfill({ response });
  });
  const page = await context.newPage();
  page.setDefaultTimeout(10000);
  if (peer === "node") await checkNode(page);
  else await checkPeer({ page, peer, acs, issuer, entity, idpCert });
} finally {
  await browser.close();
}

async function checkNode(page) {
  const { SAML } = createRequire(import.meta.url)("@node-saml/node-saml");
  const subjects = [];
  for (const launch of [false, true]) {
    const sp = new SAML({
      issuer: entity,
      audience: entity,
      entryPoint: issuer + "/sso",
      callbackUrl: acs,
      idpCert,
      idpIssuer: issuer + "/metadata",
      wantAuthnResponseSigned: true,
      wantAssertionsSigned: true,
      rejectReplayedAssertions: true,
      validateInResponseTo: launch ? "ifPresent" : "always",
      disableRequestedAuthnContext: true,
      identifierFormat: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
    });
    const url = launch
      ? issuer + "/launch?entity_id=" + encodeURIComponent(entity)
      : await sp.getAuthorizeUrlAsync("books", {});
    const response = await page.goto(url);
    assert.equal(response.status(), 200);
    const posted = page.waitForRequest(acs);
    await page.getByRole("button", { name: "Allow once" }).click();
    const form = new URLSearchParams((await posted).postData());
    assert.equal(form.get("RelayState"), launch ? null : "books");
    const { profile } = await sp.validatePostResponseAsync({
      SAMLResponse: form.get("SAMLResponse"),
    });
    assert.equal(profile.issuer, issuer + "/metadata");
    assert.equal(profile.team, "Sales");
    assert.ok(profile.nameID);
    subjects.push(profile.nameID);
    await assert.rejects(
      sp.validatePostResponseAsync({ SAMLResponse: form.get("SAMLResponse") }),
    );
  }
  assert.equal(subjects[0], subjects[1]);
}
