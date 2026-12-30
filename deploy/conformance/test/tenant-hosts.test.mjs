import assert from "node:assert/strict";
import test from "node:test";
import { endpoints, serveTenant, verifiedSingleEndpoint } from "../tenant-hosts.mjs";

test("path issuers keep their separate mutual TLS alias", () => {
  const { issuer, isHodor } = endpoints(false);
  assert.equal(issuer("conformance"), "https://hodor.localhost:8453/tenants/conformance");
  assert.equal(issuer("conformance-fapi", true), "https://mtls.hodor.localhost:8454/tenants/conformance-fapi");
  assert.ok(isHodor(issuer("conformance") + "/account/sign-in"));
  assert.ok(!isHodor(issuer("conformance") + "-unknown/account/sign-in"));
});

test("tenant hosts use a single origin for discovery and mutual TLS", () => {
  const { issuer, isHodor } = endpoints(true);
  for (const slug of ["conformance", "conformance-dynamic", "conformance-fapi", "conformance-ciba"]) {
    assert.equal(issuer(slug), `https://${slug}.example.test:8453`);
    assert.equal(issuer(slug), issuer(slug, true));
    assert.ok(isHodor(issuer(slug) + "/account/recover"));
    assert.ok(!isHodor(issuer(slug) + ".other.test/"));
  }
  assert.throws(() => issuer("other"), /Unknown conformance tenant/);
});

test("an assigned domain is reused and invalid DNS data stops provisioning", () => {
  const current = "conformance host conformance.example.test issuer https://conformance.example.test:8453";
  serveTenant(() => current, "", "conformance");
  assert.throws(() => serveTenant(() => "wrong TXT value", "", "conformance"), /expected DNS challenge/);
});

test("a single token endpoint needs correct discovery and a passing holder-of-key check", async () => {
  const issuer = endpoints(true).issuer("conformance-fapi");
  const metadata = { issuer, token_endpoint: issuer + "/oauth2/token", tls_client_certificate_bound_access_tokens: true };
  const holder = { name: "fapi2-security-profile-final-ensure-holder-of-key-required", result: "PASSED", status: "FINISHED" };
  const testName = holder.name + "-at-non-alias-token-endpoint";
  const discovery = (overrides = {}) => async (url, options) => {
    assert.equal(url, issuer + "/.well-known/openid-configuration");
    assert.equal(options.redirect, "error");
    return Response.json({ ...metadata, ...overrides });
  };
  assert.ok(await verifiedSingleEndpoint(testName, [holder], discovery()));
  for (const results of [[], [{ ...holder, status: "INTERRUPTED" }], [{ ...holder, result: "SKIPPED" }]]) {
    assert.equal(await verifiedSingleEndpoint(testName, results, discovery()), false);
  }
  for (const change of [{ issuer: "other" }, { token_endpoint: "other" },
    { mtls_endpoint_aliases: {} }, { tls_client_certificate_bound_access_tokens: false }]) {
    assert.equal(await verifiedSingleEndpoint(testName, [holder], discovery(change)), false);
  }
  assert.equal(await verifiedSingleEndpoint(testName, [holder], async () => new Response(null, { status: 404 })), false);
});

test("the key proof must come from the same profile and tenant", async () => {
  for (const [name, tenant] of [
    ["fapi1-advanced-final-ensure-mtls-holder-of-key-required", "conformance-fapi"],
    ["fapi-ciba-id1-ensure-mtls-holder-of-key-required", "conformance-ciba"],
  ]) {
    const issuer = endpoints(true).issuer(tenant);
    const testName = name + "-at-non-alias-token-endpoint";
    const passed = { name, result: "PASSED", status: "FINISHED" };
    const discovery = async (url) => {
      assert.equal(url, issuer + "/.well-known/openid-configuration");
      return Response.json({ issuer, token_endpoint: issuer + "/oauth2/token", tls_client_certificate_bound_access_tokens: true });
    };
    assert.ok(await verifiedSingleEndpoint(testName, [passed], discovery));
    assert.equal(await verifiedSingleEndpoint(testName, [{ ...passed, name: "other" }], discovery), false);
    assert.equal(await verifiedSingleEndpoint(name, [passed], discovery), false);
  }
});
