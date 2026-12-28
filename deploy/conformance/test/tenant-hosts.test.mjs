import assert from "node:assert/strict";
import test from "node:test";
import { endpoints, serveTenant } from "../tenant-hosts.mjs";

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
