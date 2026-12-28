// The conformance stack only. These four names resolve to its HTTPS proxy.
import { execFileSync } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const tenants = ["conformance", "conformance-dynamic", "conformance-fapi", "conformance-ciba"];
const host = (tenant) => `${tenant}.example.test`;

export function endpoints(ownHosts) {
  function issuer(tenant, mutual = false) {
    if (!tenants.includes(tenant)) throw new Error(`Unknown conformance tenant ${tenant}`);
    if (ownHosts) return `https://${host(tenant)}:8453`;
    const origin = mutual ? "https://mtls.hodor.localhost:8454" : "https://hodor.localhost:8453";
    return `${origin}/tenants/${tenant}`;
  }
  return {
    issuer,
    isHodor: (url) => tenants.some((tenant) => url.startsWith(issuer(tenant) + "/")),
  };
}

// Only the verifying CLI uses this private zone. The test never publishes
// a port, writes public DNS or changes the server's resolver.
export function serveTenant(cli, composeFile, tenant) {
  const issuer = endpoints(true).issuer(tenant);
  const domain = host(tenant);
  const read = () => cli("tenant", "host", "--slug", tenant).trim();
  const expected = `${tenant} host ${domain} issuer ${issuer}`;
  if (read() === expected) return;
  const claim = cli("tenant", "claim-domain", "--slug", tenant, "--domain", domain);
  const [name, type, value] = claim.trim().split("\n").at(-1).split(" ");
  if (name !== `_hodor-challenge.${domain}` || type !== "TXT" || !/^hodor-domain-verification=[\w-]+$/.test(value)) {
    throw new Error("The CLI did not return the expected DNS challenge");
  }
  const zone = mkdtempSync(join(tmpdir(), "hodor-zone-"));
  let container;
  try {
    writeFileSync(join(zone, "Corefile"), "example.test:1053 {\n    file /zone/example.test\n}\n");
    writeFileSync(join(zone, "example.test"), `$ORIGIN example.test.
@ 60 IN SOA ns.example.test. hostmaster.example.test. 1 7200 3600 1209600 60
@ 60 IN NS ns.example.test.
ns 60 IN A 192.0.2.53
${name}. 60 IN TXT "${value}"
`);
    chmodSync(zone, 0o755);
    for (const file of ["Corefile", "example.test"]) chmodSync(join(zone, file), 0o644);
    const docker = (...args) => execFileSync("docker", args, { encoding: "utf8" }).trim();
    container = docker("compose", "-f", composeFile, "run", "--rm", "-d", "-T",
      "--no-deps", "-v", `${zone}:/zone:ro`, "domain-verification");
    const address = docker("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container);
    if (!address) throw new Error("No resolver address on the conformance network");
    cli("tenant", "verify-domain", "--slug", tenant, "--domain", domain, "--dns-resolvers", `${address}:1053`);
    cli("tenant", "host", "--slug", tenant, "--domain", domain);
    if (read() !== expected) throw new Error(`The tenant is not served at ${issuer}`);
  } finally {
    try {
      if (container) execFileSync("docker", ["stop", container]);
    } finally {
      rmSync(zone, { recursive: true, force: true });
    }
  }
}

const suffix = "-at-non-alias-token-endpoint";
const holderChecks = new Map([
  ["fapi1-advanced-final-ensure-mtls-holder-of-key-required", "conformance-fapi"],
  ["fapi2-security-profile-final-ensure-holder-of-key-required", "conformance-fapi"],
  ["fapi-ciba-id1-ensure-mtls-holder-of-key-required", "conformance-ciba"],
]);

export function isNonAliasCheck(test) {
  return test.endsWith(suffix) && holderChecks.has(test.slice(0, -suffix.length));
}

// A test of the non-alias endpoint is inapplicable only if discovery
// really offers one endpoint and the suite checked key possession there.
export async function verifiedSingleEndpoint(test, results, request = fetch) {
  if (!isNonAliasCheck(test)) return false;
  const holder = test.slice(0, -suffix.length);
  const issuer = endpoints(true).issuer(holderChecks.get(holder));
  if (!results.some((r) => r.name === holder && r.status === "FINISHED" && r.result === "PASSED")) {
    return false;
  }
  const response = await request(`${issuer}/.well-known/openid-configuration`, {
    redirect: "error", signal: AbortSignal.timeout(5000),
  });
  if (!response.ok) return false;
  const metadata = await response.json();
  return metadata.issuer === issuer && metadata.token_endpoint === `${issuer}/oauth2/token` &&
    metadata.tls_client_certificate_bound_access_tokens === true && !Object.hasOwn(metadata, "mtls_endpoint_aliases");
}
