// Runs plans of the OpenID conformance suite against Hodor, in the stack of
// compose.yaml, and fails unless every test ends as expected.json expects
// for its plan, as docs/operations/conformance.md says. The plans are those
// of plans.json, by their short names: the core set, the Basic OpenID
// Provider, Config OpenID Provider, RP-Initiated OpenID Provider and
// Back-Channel OpenID Provider plans with `code`, the Basic and
// Back-Channel plans again with pairwise clients and the Dynamic plan with
// `code`, unless CONFORMANCE_PLANS names others: the Implicit plan for the
// response types `id_token` and `id_token token`, the Hybrid plan for
// `code id_token`, `code token` and `code id_token token`, the three Form
// Post plans, of the code flow and of the implicit and hybrid flows in each
// of the same response types, the RP-Initiated, Back-Channel and
// Front-Channel plans in each of the other five response types, the
// Front-Channel plan with `code` with a public and with a pairwise client,
// the Session plan in each of the six response types, or the 3rd Party-Init
// and Dynamic plans, whose clients the suite registers itself, the Dynamic
// plan once for each of `code` (in the core set), `id_token` and
// `code id_token`, the FAPI 2.0 Message Signing plan with
// `private_key_jwt` and DPoP, plain and with JARM, against clients of a
// tenant of its own, or the FAPI-CIBA plan in poll and ping, with
// `private_key_jwt` and with mutual TLS, against clients held to FAPI-CIBA
// in a tenant of their own, approved through `ciba-approver`. A plan that
// plans.json says waits for something runs only when CONFORMANCE_PLANS
// names it. Continuous integration runs one plan in each job.
//
// NOT FOR ANYTHING REAL: the person, the clients and their secrets are made
// here for the run and written to the console.
//
//   HODOR_IMAGE=hodor:conformance docker compose -f deploy/conformance/compose.yaml up --wait
//   (cd deploy/conformance && npm ci && node run.mjs)
//
// The suite's own browser cannot run Hodor's pages, which are a React
// application, so this script is the browser: whenever a test waits for one,
// it opens the addresses the test names in Chromium, signs in on Hodor's
// pages, and takes the screenshot a test asks for when it expects a page of
// Hodor's to show an error.
//
// Environment: CONFORMANCE_ONLY (comma-separated test names, to run only
// those), CONFORMANCE_REPORT (a file to write the results to as JSON),
// CONFORMANCE_PLANS (comma-separated short names of plans.json, to run only
// those; the core set unless given).

import { execFileSync } from "node:child_process";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { endpoints, serveTenant, verifiedSingleEndpoint } from "./tenant-hosts.mjs";
import { deviceCredentials } from "./ciba-device.mjs";
import { chromium } from "playwright";
import { allowedResults, readExpected, readPlans, whatFailed } from "./runs.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const COMPOSE_FILE = join(HERE, "compose.yaml");

const SUITE = "https://localhost.emobix.co.uk:8443/";
const ownHosts = process.env.CONFORMANCE_TENANT_HOSTS === "1";
const { issuer: issuerFor, isHodor } = endpoints(ownHosts);
const MAIL = `http://127.0.0.1:${process.env.HODOR_CONFORMANCE_MAIL_PORT ?? "28025"}`;
const TENANT = "conformance";
const ALIAS = "hodor";
const PERSON = "conformance@example.com";
const OPERATOR = "operator@example.com";
const PASSWORD = "conformance-suite-password";
// The keys of compose.yaml's server, which seal its signing keys.
const SECRET_KEYS = "conformance:gV8TjmTiZoYOlhsN4OdTTiWMwWa1t/o5RPNGCdbBNro=";
const ISSUER = issuerFor(TENANT);
const CALLBACK = `${SUITE}test/a/${ALIAS}/callback`;
const END_SESSION = `${ISSUER}/oauth2/logout`;
const POST_LOGOUT = `${SUITE}test/a/${ALIAS}/post_logout_redirect`;
// The suite's back-channel logout address, `test/a/{alias}/backchannel_logout`,
// as the worker reaches it: through the relay of compose.yaml.
const RELAY = "suite-relay:8080";
const BACKCHANNEL_LOGOUT = `http://${RELAY}/test/a/${ALIAS}/backchannel_logout`;
// The suite's front-channel logout address, which the browser of this script
// loads in a frame of Hodor's signed-out page: on the suite's own site, as
// its redirect address is, which Hodor requires.
const FRONTCHANNEL_LOGOUT = `${SUITE}test/a/${ALIAS}/frontchannel_logout`;
// The sector identifier address of the second pairwise client, answered by
// `sector-document` of compose.yaml with the suite's redirect address. Its
// host is that client's sector.
const SECTOR_DOCUMENT_HOST = "sector-document:8080";
const SECTOR_IDENTIFIER_URI = `http://${SECTOR_DOCUMENT_HOST}/redirect_uris.json`;
const ONLY = (process.env.CONFORMANCE_ONLY ?? "").split(",").filter((name) => name !== "");
// The plans this script can run, by their short names in plans.json, each
// with its runner in `main`; the core set runs unless others are named.
// expected.json is read and checked against them before anything runs.
const LISTED = readPlans();
const PLANS = LISTED.map((plan) => plan.name);
const CORE_PLANS = LISTED.filter((plan) => plan.core).map((plan) => plan.name);
const EXPECTED = readExpected(PLANS);
const CHOSEN = (process.env.CONFORMANCE_PLANS ?? CORE_PLANS.join(","))
  .split(",")
  .filter((name) => name !== "");
for (const name of CHOSEN) {
  if (!PLANS.includes(name)) {
    throw new Error(`no plan is named ${name}; the plans are ${PLANS.join(", ")}`);
  }
  const waitsFor = LISTED.find((plan) => plan.name === name).waitsFor;
  if (waitsFor !== null) {
    console.log(`${name} waits for ${waitsFor}; it runs because CONFORMANCE_PLANS names it`);
  }
}

// Both servers show certificates of their own making.
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

function step(message) {
  console.log(`\n== ${message}`);
}

/** Runs `hodor-cli` in the stack, as an operator would. */
function cli(...args) {
  return execFileSync(
    "docker",
    [
      "compose", "-f", COMPOSE_FILE, "run", "--rm", "--no-deps", "-T",
      "--entrypoint", "/usr/local/bin/hodor-cli",
      "-e", "HODOR_DATABASE_URL=postgres://hodor_server:dev-server@postgres:5432/hodor",
      // The server's, so that `keys rotate` makes a key the server can use.
      "-e", `HODOR_SECRET_KEYS=${SECRET_KEYS}`,
      // The back-channel logout address is checked, and the sector
      // identifier address fetched, when the client is made, as the server
      // does it: the relay and the sector document are the exceptions.
      "-e", `HODOR_OUTBOUND_DEVELOPMENT_HOSTS=${RELAY},${SECTOR_DOCUMENT_HOST}`,
      "hodor", ...args,
    ],
    { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] },
  );
}

/** The value after `label` on the line that starts with it, in what `hodor-cli` printed. */
function printed(output, label) {
  const line = output.split("\n").find((candidate) => candidate.startsWith(`${label} `));
  if (line === undefined) {
    throw new Error(`hodor-cli printed no ${label}:\n${output}`);
  }
  return line.split(" ")[1];
}

async function suite(method, path, { query, body } = {}) {
  const url = new URL(path, SUITE);
  for (const [name, value] of Object.entries(query ?? {})) {
    if (value === undefined) {
      continue;
    }
    url.searchParams.set(name, typeof value === "string" ? value : JSON.stringify(value));
  }
  const response = await fetch(url, {
    method,
    headers: body === undefined ? {} : { "content-type": "application/json" },
    body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body),
  });
  if (!response.ok) {
    throw new Error(`${method} ${url}: ${response.status} ${await response.text()}`);
  }
  const text = await response.text();
  return text === "" ? null : JSON.parse(text);
}

async function waitForState(module, states, seconds) {
  const until = Date.now() + seconds * 1000;
  for (;;) {
    const answer = await suite("GET", `api/runner/${module}/wait-state`, {
      query: { states: [...states, "INTERRUPTED"].join(","), timeoutMs: "10000" },
    });
    if (answer?.state !== undefined && [...states, "INTERRUPTED"].includes(answer.state)) {
      return answer.state;
    }
    if (Date.now() > until) {
      throw new Error(`test ${module} never reached ${states.join(" or ")}`);
    }
  }
}

// ---------------------------------------------------------------------------
// Hodor: the tenant, the application, its clients and the person.
// ---------------------------------------------------------------------------

function seedHodor() {
  step("A tenant, an application and ten clients in Hodor");
  if (!cli("tenant", "list").split("\n").some((line) => line.includes(` ${TENANT} `) || line.startsWith(`${TENANT} `))) {
    cli("tenant", "create", "--slug", TENANT, "--name", "Conformance", "--open-registration");
  }
  if (ownHosts) serveTenant(cli, COMPOSE_FILE, TENANT);
  // Session management, Issue-140: every answer to a request of OpenID
  // Connect carries `session_state`, and discovery names the
  // `check_session_iframe`, for the Session plan. The other plans ignore
  // both, as a relying party that does not watch the session does.
  cli("tenant", "session-management", "--slug", TENANT, "--enabled", "on");
  // A first-party application: nobody is asked for consent.
  const application = printed(
    cli("application", "add", "--tenant", TENANT, "--name", "OpenID conformance suite", "--first-party"),
    "application",
  );
  const client = (name, method, more = []) => {
    const output = cli(
      "client", "add", "--tenant", TENANT, "--application", application, "--name", name,
      "--type", "confidential", "--method", method, "--without-pkce",
      "--grant", "authorization_code", "--grant", "refresh_token",
      "--redirect-uri", CALLBACK, "--post-logout-redirect-uri", POST_LOGOUT,
      "--scope", "openid", "--scope", "profile", "--scope", "email", "--scope", "address",
      "--scope", "phone", "--scope", "offline_access",
      // The suite's request object tests send unsigned objects, which Hodor
      // reads only from a client that chose `none` or no algorithm
      // (Decision 0091); `none` says so outright.
      "--request-object-signing-alg", "none",
      ...more,
    );
    return { client_id: printed(output, "client"), client_secret: printed(output, "secret") };
  };
  // A static client of the suite cannot choose how its ID tokens are
  // signed, so each client is made with one of the four algorithms Hodor
  // offers, and every one of them signs the ID tokens of some client: the
  // suite checks each against the tenant's key set.
  const signedWith = (algorithm) => ["--id-token-algorithm", algorithm];
  // The clients of the Basic plan also serve the Implicit and Hybrid plans,
  // which use them the same way: each may be answered with a code, an ID
  // token, an access token, or any of them together. The types that return
  // an access token need the mark, with no scope beyond those of OpenID
  // Connect, which are all the suite asks for.
  const throughTheBrowser = [
    "--response-type", "code", "--response-type", "id_token", "--response-type", "code id_token",
    "--response-type", "id_token token", "--response-type", "code token",
    "--response-type", "code id_token token", "--browser-access-tokens",
  ];
  return {
    first: client("First client", "client_secret_basic",
      [...signedWith("ES256"), ...throughTheBrowser]),
    second: client("Second client", "client_secret_basic",
      [...signedWith("RS256"), ...throughTheBrowser]),
    post: client("Client that sends its secret in the form", "client_secret_post",
      [...signedWith("PS256"), ...throughTheBrowser]),
    // The back-channel plan's alone: a test of another plan that signs out
    // never gets a logout token it does not wait for.
    // It has every response type too, as the logout plans run once for
    // each, Issue-138.
    backchannel: client("Client told when the session ends", "client_secret_basic", [
      "--backchannel-logout-uri", BACKCHANNEL_LOGOUT, "--backchannel-logout-session-required",
      ...signedWith("PS256"), ...throughTheBrowser,
    ]),
    // The front-channel plan's alone, for the same reason.
    frontchannel: client("Client told through the browser", "client_secret_basic", [
      "--frontchannel-logout-uri", FRONTCHANNEL_LOGOUT, "--frontchannel-logout-session-required",
      ...signedWith("ES256"), ...throughTheBrowser,
    ]),
    // The same four, pairwise, for the plans' second run: each knows the
    // person by an identifier of its sector. The second names a sector
    // identifier address, so its sector is another host than the others'.
    pairwise: {
      first: client("Pairwise first client", "client_secret_basic", [
        "--subject-type", "pairwise", ...signedWith("EdDSA"),
      ]),
      second: client("Pairwise second client", "client_secret_basic", [
        "--subject-type", "pairwise", "--sector-identifier-uri", SECTOR_IDENTIFIER_URI,
        ...signedWith("PS256"),
      ]),
      post: client("Pairwise client that sends its secret in the form", "client_secret_post", [
        "--subject-type", "pairwise", ...signedWith("RS256"),
      ]),
      backchannel: client("Pairwise client told when the session ends", "client_secret_basic", [
        "--subject-type", "pairwise",
        "--backchannel-logout-uri", BACKCHANNEL_LOGOUT, "--backchannel-logout-session-required",
        ...signedWith("EdDSA"),
      ]),
      frontchannel: client("Pairwise client told through the browser", "client_secret_basic", [
        "--subject-type", "pairwise",
        "--frontchannel-logout-uri", FRONTCHANNEL_LOGOUT, "--frontchannel-logout-session-required",
        ...signedWith("RS256"),
      ]),
    },
  };
}

// The tenant whose clients register themselves, for the plans of dynamic
// registration: open, for the suite's host alone, in an application of its
// own that is never first party. Its policy allows what the Dynamic plan
// registers: the response types that return no access token, never one
// that does (Decision 0083); every scope the person has claims for; a
// secret, sent either way, or a key; a public or a pairwise subject; and
// confidential clients without PKCE, since the suite sends no code
// challenge (Decision 0089).
const DYNAMIC_TENANT = "conformance-dynamic";
let registrationSeeded = false;

function seedRegistration() {
  if (registrationSeeded) {
    return;
  }
  registrationSeeded = true;
  step(`The tenant ${DYNAMIC_TENANT}, open to the suite's registrations`);
  if (!cli("tenant", "list").split("\n").some((line) => line.startsWith(`${DYNAMIC_TENANT} `))) {
    cli("tenant", "create", "--slug", DYNAMIC_TENANT, "--name", "Conformance, registration");
  }
  if (ownHosts) serveTenant(cli, COMPOSE_FILE, DYNAMIC_TENANT);
  const application = printed(
    cli("application", "add", "--tenant", DYNAMIC_TENANT, "--name", "Clients the suite registered"),
    "application",
  );
  cli(
    "client-registration", "on", "--tenant", DYNAMIC_TENANT, "--application", application,
    // The suite names two hosts of its own besides itself: a second
    // redirect address at example.org that no authorization uses, and
    // terms of service at openid.net.
    "--way", "open", "--host", new URL(SUITE).hostname, "--host", "example.org", "--host", "openid.net",
    "--grant", "authorization_code", "--grant", "refresh_token",
    "--response-type", "code", "--response-type", "id_token", "--response-type", "code id_token",
    ...["openid", "profile", "email", "address", "phone", "offline_access"].flatMap((scope) => ["--scope", scope]),
    ...["client_secret_basic", "client_secret_post", "private_key_jwt"].flatMap((method) => ["--method", method]),
    "--subject-type", "public", "--subject-type", "pairwise",
    "--confidential-clients-without-pkce",
  );
}

// ---------------------------------------------------------------------------
// FAPI: the tenant of the security profiles, its clients, their keys and
// certificates. Issues 147 and 153.
// ---------------------------------------------------------------------------

// The tenant whose clients are held to a security profile. Its application
// is third party, so that the person can refuse consent where a test asks.
const FAPI_TENANT = "conformance-fapi";
const FAPI_ISSUER = issuerFor(FAPI_TENANT);
// The second address of compose.yaml, where the web server asks for client
// certificates: discovery names it as `mtls_endpoint_aliases`.
const MTLS = "https://mtls.hodor.localhost:8454";
// The resource the suite calls with the access tokens it gets: UserInfo, at
// the address for mutual TLS, so that a certificate-bound token comes with
// its certificate, and a token bound by DPoP with its proof.
const FAPI_USERINFO = `${issuerFor(FAPI_TENANT, true)}/oauth2/userinfo`;
// The scopes the suite asks for: every scope of OpenID Connect a person has
// claims for, so that the person agrees to each claim the `claims`
// parameter asks for, as a third-party application needs.
const FAPI_SCOPES = ["openid", "profile", "email", "address", "phone"];
const FAPI_SCOPE = FAPI_SCOPES.join(" ");
// The resource of the plans of client credentials, whose tokens name no
// person and read no UserInfo: the Authorization API's `evaluate`, at the
// address for mutual TLS, asked whether a person may read an account of
// the clients' application, with the API's scope.
const FAPI_EVALUATE = `${issuerFor(FAPI_TENANT, true)}/api/v1/authorization/evaluate`;
const EVALUATE_SCOPE = "authz:evaluate";
const FAPI_EVALUATE_RESOURCE = {
  resourceUrl: FAPI_EVALUATE,
  resourceMethod: "POST",
  resourceMediaType: "application/json",
  // An object: the suite writes it as the body's JSON itself.
  resourceRequestBody: {
    subject: { type: "user", id: "ada" },
    resource: { type: "account", id: "conformance" },
    action: "read",
  },
};
// The resource of the plans of client credentials whose tokens are bound
// to the certificate, which the suite calls with no body: the stack's own
// resource server, `fapi-resource` of compose.yaml, at the address for
// mutual TLS, where the certificate is forwarded to it. It introspects the
// token with a client of the clients' application, whose resource server
// `Accounts` the scope `accounts:read` is of (Decision 0114).
const FAPI_ACCOUNTS = `${MTLS}/fapi-resource/accounts`;
const ACCOUNTS_SCOPE = "accounts:read";
let fapiSeeded = null;
let fapiResourceStarted = false;

/** Runs `openssl`, which makes the authority and the clients' certificates. */
function openssl(...args) {
  execFileSync("openssl", args, { stdio: ["ignore", "ignore", "pipe"] });
}

/**
 * A key pair for a client: the private key as the suite wants it in its
 * configuration, a JSON Web Key Set, and the public key as Hodor keeps it.
 */
function signingKey(algorithm, kid) {
  const { privateKey } = algorithm === "PS256"
    ? generateKeyPairSync("rsa", { modulusLength: 2048 })
    : generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = { ...privateKey.export({ format: "jwk" }), kid, alg: algorithm, use: "sig" };
  const { d, p, q, dp, dq, qi, ...public_ } = jwk;
  return { jwks: { keys: [jwk] }, public: public_ };
}

/**
 * The authority for client certificates and one certificate of each name it
 * issues, made with `openssl` in a folder of their own, every time: nothing
 * of them is kept beyond the run.
 */
function certificates(names) {
  const folder = mkdtempSync(join(tmpdir(), "hodor-conformance-fapi-"));
  const at = (file) => join(folder, file);
  openssl(
    "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
    "-keyout", at("authority.key"), "-out", at("authority.crt"),
    "-subj", "/C=GB/O=Hodor conformance/CN=Hodor conformance client authority",
    "-addext", "basicConstraints=critical,CA:TRUE",
    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
  );
  writeFileSync(at("client.ext"), "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n");
  const made = {};
  for (const name of names) {
    openssl(
      "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
      "-keyout", at(`${name}.key`), "-out", at(`${name}.csr`),
      "-subj", `/C=GB/O=Hodor conformance/CN=${name}`,
    );
    openssl(
      "x509", "-req", "-in", at(`${name}.csr`), "-days", "2",
      "-CA", at("authority.crt"), "-CAkey", at("authority.key"), "-CAcreateserial",
      "-extfile", at("client.ext"), "-out", at(`${name}.crt`),
    );
    made[name] = {
      key: readFileSync(at(`${name}.key`), "utf8"),
      cert: readFileSync(at(`${name}.crt`), "utf8"),
      ca: readFileSync(at("authority.crt"), "utf8"),
      // As RFC 4514 writes the subject: its last attribute first.
      subject: `CN=${name},O=Hodor conformance,C=GB`,
    };
  }
  const authority = readFileSync(at("authority.crt"), "utf8");
  rmSync(folder, { recursive: true, force: true });
  return { authority, made };
}

/** Calls the administration interface of `tenant` with an operator's token. */
async function admin(token, tenant, method, path, body) {
  const response = await fetch(`${issuerFor(tenant)}/api/v1/administration${path}`, {
    method,
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  if (!response.ok) {
    throw new Error(`${method} ${path} at ${tenant}: ${response.status} ${text}`);
  }
  return text === "" ? null : JSON.parse(text);
}

/**
 * The tenant `conformance-fapi`, with the person and an authority for client
 * certificates, and the means to make its clients. Made once a run.
 */
async function seedFapi(browser) {
  if (fapiSeeded !== null) {
    return fapiSeeded;
  }
  step(`The tenant ${FAPI_TENANT} and its authority for client certificates`);
  if (!cli("tenant", "list").split("\n").some((line) => line.startsWith(`${FAPI_TENANT} `))) {
    cli("tenant", "create", "--slug", FAPI_TENANT, "--name", "Conformance, FAPI");
  }
  if (ownHosts) serveTenant(cli, COMPOSE_FILE, FAPI_TENANT);
  await makePerson(browser, FAPI_TENANT);
  // A token that outlives the longest plan, for the consents withdrawn
  // before a test in which the person refuses.
  const token = printed(cli("admin", "bootstrap", "--tenant", FAPI_TENANT, "--email", OPERATOR,
    "--token-minutes", "720"), "token");
  // Not first party: the person is asked for consent the first time each
  // client signs them in, and refuses it when a test asks them to.
  const application = (await admin(token, FAPI_TENANT, "POST", "/applications",
    { name: "OpenID conformance suite, FAPI", first_party: false })).id;
  // The Authorization API, opened by its resource server, and the
  // application's own resource server, which a decision is about.
  // An earlier run on this stack may have opened the API already.
  const servers = await admin(token, FAPI_TENANT, "GET", "/resource-servers");
  if (!servers.items.some((server) => server.audience === "urn:hodor:authorization")) {
    const api = (await admin(token, FAPI_TENANT, "POST", "/applications",
      { name: "Authorization API", first_party: true })).id;
    await admin(token, FAPI_TENANT, "POST", "/resource-servers", {
      application_id: api, audience: "urn:hodor:authorization", name: "Authorization API",
      scopes: [{ name: EVALUATE_SCOPE, description: "Asks for decisions" }],
    });
  }
  await admin(token, FAPI_TENANT, "POST", "/resource-servers", {
    application_id: application, audience: `https://accounts.conformance.example/${application}`,
    name: "Accounts", scopes: [{ name: "accounts:read", description: "Reads your accounts" }],
  });
  const listed = await admin(token, FAPI_TENANT, "GET", "/users");
  const person = listed.items
    .find((user) => user.identifiers.some((identifier) => identifier.value === PERSON)).id;
  const { authority, made } = certificates(["client-one", "client-two"]);
  await admin(token, FAPI_TENANT, "POST", "/client-certificate-authorities",
    { name: "Hodor conformance client authority", certificate: authority });

  /**
   * Makes a client of `settings` through the administration interface,
   * with the public part of `key` among its keys when one is given, and
   * answers the suite's configuration of it: its identifier, the scope it
   * asks for, its private keys and its certificate.
   */
  const client = async (name, settings, key, certificate) => {
    const created = await admin(token, FAPI_TENANT, "POST", `/applications/${application}/clients`, {
      // The suite's second client of a FAPI plan comes back with a query
      // in its redirect address, which Hodor compares exactly.
      name, type: "confidential", redirect_uris: [CALLBACK, `${CALLBACK}?dummy1=lorem&dummy2=ipsum`],
      allowed_scopes: [...FAPI_SCOPES, EVALUATE_SCOPE, ACCOUNTS_SCOPE],
      ...settings,
    });
    if (key !== undefined) {
      await admin(token, FAPI_TENANT, "POST", `/clients/${encodeURIComponent(created.id)}/keys`, { jwk: key.public });
    }
    return {
      client: { client_id: created.id, scope: FAPI_SCOPE, ...(key === undefined ? {} : { jwks: key.jwks }) },
      mtls: certificate === undefined ? undefined
        : { key: certificate.key, cert: certificate.cert, ca: certificate.ca },
    };
  };
  /**
   * Withdraws every consent the person gave, so that the next sign-in
   * asks again and the person can refuse.
   */
  const withdrawConsents = async () => {
    const consents = await admin(token, FAPI_TENANT, "GET", `/users/${person}/consents`);
    for (const consent of consents.items) {
      await admin(token, FAPI_TENANT, "DELETE",
        `/users/${person}/consents/${encodeURIComponent(consent.client_id)}`);
    }
  };
  // The client with which the stack's resource server introspects the
  // tokens of client credentials meant for `Accounts`.
  const introspecting = await admin(token, FAPI_TENANT, "POST", `/applications/${application}/clients`, {
    name: "FAPI resource server", type: "confidential", grant_types: ["client_credentials"],
    authentication_method: "client_secret_basic", allowed_scopes: [],
  });
  fapiSeeded = {
    client, withdrawConsents, certificates: [made["client-one"], made["client-two"]], pairs: new Map(),
    resourceClient: { id: introspecting.id, secret: introspecting.client_secret },
  };
  return fapiSeeded;
}

/**
 * The two clients of the FAPI 2.0 Security Profile plan for one way of
 * proving who they are, `private-key` or `mtls`, and one binding of their
 * tokens, `dpop` or `mtls`, Issue-147: held to the profile, pushing every
 * request, each with the grant of client credentials too, the plan's
 * profile for it. Made once a run.
 */
async function fapi2Clients(browser, auth, binding) {
  const seeded = await seedFapi(browser);
  const name = `fapi2-${auth}-${binding}`;
  if (!seeded.pairs.has(name)) {
    const pair = [];
    // The first client's key is RSA, so that the suite can sign an
    // assertion with `RS256` and see it refused; the second's is P-256.
    // A client of mutual TLS has one too: the suite starts no plan whose
    // clients have no private key in its configuration.
    for (const [index, algorithm] of [[0, "PS256"], [1, "ES256"]]) {
      const key = signingKey(algorithm, `${name}-${index + 1}`);
      const certificate = seeded.certificates[index];
      pair.push(await seeded.client(`FAPI 2.0, ${auth}, ${binding}, ${index + 1}`, {
        grant_types: ["authorization_code", "refresh_token", "client_credentials"],
        security_profile: "fapi2_security",
        require_pushed_authorization_requests: true,
        id_token_signed_response_alg: algorithm,
        ...(auth === "private-key"
          ? { authentication_method: "private_key_jwt" }
          : { authentication_method: "tls_client_auth", tls_client_auth_subject_dn: certificate.subject }),
        ...(binding === "dpop"
          ? { dpop_bound_access_tokens: true }
          : { tls_client_certificate_bound_access_tokens: true }),
      }, key, auth === "mtls" || binding === "mtls" ? certificate : undefined));
    }
    seeded.pairs.set(name, pair);
  }
  return seeded.pairs.get(name);
}

/**
 * The two clients of the FAPI 1.0 Advanced plan for one way of proving who
 * they are, Issue-153. Every request of theirs is a signed request object,
 * so each has a key, and its tokens are bound to its certificate whatever
 * its authentication. The plan sends no code challenge with a request by
 * value, and one with every pushed request, which the profile requires.
 * Made once a run.
 */
async function fapi1Clients(browser, auth) {
  const seeded = await seedFapi(browser);
  const name = `fapi1-${auth}`;
  if (!seeded.pairs.has(name)) {
    const pair = [];
    for (const [index, algorithm] of [[0, "PS256"], [1, "ES256"]]) {
      const key = signingKey(algorithm, `${name}-${index + 1}`);
      const certificate = seeded.certificates[index];
      pair.push(await seeded.client(`FAPI 1.0 Advanced, ${auth}, ${index + 1}`, {
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code id_token", "code"],
        security_profile: "fapi1_advanced",
        require_pkce: false,
        tls_client_certificate_bound_access_tokens: true,
        id_token_signed_response_alg: algorithm,
        authorization_signed_response_alg: algorithm,
        request_object_signing_alg: algorithm,
        ...(auth === "private-key"
          ? { authentication_method: "private_key_jwt" }
          : { authentication_method: "tls_client_auth", tls_client_auth_subject_dn: certificate.subject }),
      }, key, certificate));
    }
    seeded.pairs.set(name, pair);
  }
  return seeded.pairs.get(name);
}

/**
 * Starts the stack's resource server, `fapi-resource`, with the credentials
 * of the client it introspects with. Once a run.
 */
async function startFapiResource(browser) {
  if (fapiResourceStarted) {
    return;
  }
  const { resourceClient } = await seedFapi(browser);
  step("The resource server of the plans of client credentials: fapi-resource");
  execFileSync("docker", ["compose", "-f", COMPOSE_FILE, "--profile", "fapi-resource", "up", "-d", "--wait", "fapi-resource"], {
    stdio: "inherit",
    env: {
      ...process.env,
      ...(ownHosts && { FAPI_INTROSPECTION: "http://https:9080/oauth2/introspect" }),
      FAPI_RESOURCE_CLIENT_ID: resourceClient.id,
      FAPI_RESOURCE_CLIENT_SECRET: resourceClient.secret,
    },
  });
  fapiResourceStarted = true;
}

/** The suite's configuration of a FAPI plan, for a pair of clients. */
function fapiConfig(description, [first, second], resource = { resourceUrl: FAPI_USERINFO }) {
  return {
    alias: ALIAS,
    description,
    server: { discoveryUrl: `${FAPI_ISSUER}/.well-known/openid-configuration` },
    client: first.client,
    client2: second.client,
    ...(first.mtls === undefined ? {} : { mtls: first.mtls, mtls2: second.mtls }),
    resource,
  };
}

/** The variant of the FAPI 2.0 Message Signing plan, in the response mode `responseMode`. */
function messageSigning(responseMode) {
  return {
    client_auth_type: "private_key_jwt",
    sender_constrain: "dpop",
    fapi_profile: "plain_fapi",
    fapi_request_method: "signed_non_repudiation",
    fapi_response_mode: responseMode,
    openid: "openid_connect",
    authorization_request_type: "simple",
  };
}

/**
 * The two clients of the FAPI 2.0 Message Signing plan, Issue-150: held to
 * the profile, proving who they are with `private_key_jwt`, binding their
 * tokens with DPoP, pushing every request as a signed request object, and
 * answered in JARM signed with `PS256` when they ask (Decision 0098). Each
 * key is RSA, so that the suite can try `RS256` and see it refused. Made
 * once a run.
 */
async function messageSigningClients(browser) {
  const seeded = await seedFapi(browser);
  const name = "fapi2-message-signing";
  if (!seeded.pairs.has(name)) {
    const pair = [];
    for (const index of [0, 1]) {
      pair.push(await seeded.client(`FAPI 2.0 Message Signing, ${index + 1}`, {
        grant_types: ["authorization_code", "refresh_token"],
        security_profile: "fapi2_message_signing",
        require_pushed_authorization_requests: true,
        authentication_method: "private_key_jwt",
        dpop_bound_access_tokens: true,
        id_token_signed_response_alg: "PS256",
        authorization_signed_response_alg: "PS256",
      }, signingKey("PS256", `${name}-${index + 1}`)));
    }
    seeded.pairs.set(name, pair);
  }
  return seeded.pairs.get(name);
}

/** The links of the messages sent to `address`, newest first. */
async function messageLinks(address) {
  const found = await (await fetch(`${MAIL}/api/v1/search?query=${encodeURIComponent(`to:"${address}"`)}`)).json();
  const links = [];
  for (const summary of found.messages) {
    const message = await (await fetch(`${MAIL}/api/v1/message/${summary.ID}`)).json();
    const link = /https?:\/\/\S+#token=[0-9a-f]+/.exec(message.Text);
    if (link !== null) {
      links.push(link[0]);
    }
  }
  return links;
}

/** The link of the newest message sent to `address` by `tenant`. */
async function messageLink(address, tenant) {
  for (let attempt = 0; attempt < 40; attempt += 1) {
    const link = (await messageLinks(address)).find((candidate) => candidate.startsWith(issuerFor(tenant) + "/"));
    if (link !== undefined) {
      return link;
    }
    await new Promise((resolve) => setTimeout(resolve, 500));
  }
  throw new Error(`no message of ${tenant} reached ${address}`);
}

async function makePerson(browser, tenant = TENANT) {
  step(`The person the suite signs in as at ${tenant}: ${PERSON}`);
  if ((await messageLinks(PERSON)).some((link) => link.startsWith(issuerFor(tenant) + "/"))) {
    console.log("made by an earlier run on this stack");
    return;
  }
  const issuer = issuerFor(tenant);
  // Made by an administrator with a username and a name, and given every
  // standard claim, so that UserInfo has each claim the tests of the scopes
  // want; the person then chooses a password through the link that
  // recovering it sends, as any person made this way would.
  const token = printed(cli("admin", "bootstrap", "--tenant", tenant, "--email", OPERATOR), "token");
  const made = await fetch(`${issuer}/api/v1/administration/users`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify({ email: PERSON, username: "ada", display_name: "Ada Conformance", locale: "en" }),
  });
  if (made.status !== 201) {
    throw new Error(`the administration interface did not make ${PERSON}: ${made.status} ${await made.text()}`);
  }
  cli(
    "user", "claims", "--tenant", tenant, "--user", PERSON,
    "--given-name", "Ada", "--middle-name", "Augusta", "--family-name", "Conformance",
    "--nickname", "Ada", "--gender", "female", "--birthdate", "1990-12-10",
    "--zoneinfo", "Europe/London", "--profile", "https://ada.example.com/profile",
    "--picture", "https://ada.example.com/picture.png", "--website", "https://ada.example.com",
    "--phone-number", "+44 20 7946 0000", "--phone-number-verified", "true",
    "--street-address", "12 St James's Square", "--locality", "London", "--region", "England",
    "--postal-code", "SW1Y 4JH", "--country", "GB",
    "--formatted-address", "12 St James's Square, London SW1Y 4JH, United Kingdom",
  );
  const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: "en-US" });
  const page = await context.newPage();
  await page.goto(`${issuer}/account/recover`);
  const email = page.locator('input[type="email"], input[name="email"]').first();
  await email.fill(PERSON);
  await email.press("Enter");
  await page.goto(await messageLink(PERSON, tenant));
  const password = page.locator('input[name="password"], input[autocomplete="new-password"]').first();
  await password.fill(PASSWORD);
  await password.press("Enter");
  await page.waitForURL((url) => !url.hash.includes("token="), { timeout: 15_000 });
  await context.close();
}

// ---------------------------------------------------------------------------
// The browser the suite waits for.
// ---------------------------------------------------------------------------

/**
 * Signs in on Hodor's pages until the browser leaves them, or they stop
 * asking. The page a test may want a screenshot of is kept in `shown.shot`,
 * since the test asks for it after the browser has left: the consent
 * question when one is asked, which shows what a registered client names,
 * as `oidcc-registration-logo-uri` wants, and otherwise the first sign-in
 * page, which `oidcc-prompt-login` and `oidcc-max-age-1` made Hodor show.
 */
async function throughHodor(page, shown, refuse = false) {
  const identifier = page.locator('input[name="identifier"]').first();
  const password = page.locator('input[name="password"]').first();
  // The question a client that is not first party asks, as every client
  // the suite registers is: allowed, once for each page that asks it.
  const allow = page.getByRole("button", { name: refuse ? "Deny" : "Allow" }).first();
  let acted = "";
  const keep = async () => {
    if (acted === "") {
      shown.shot = await page.screenshot({ fullPage: true });
    }
  };
  for (let tick = 0; tick < 60; tick += 1) {
    const url = page.url();
    if (url.startsWith(SUITE)) {
      return "left";
    }
    if (isHodor(url)) {
      if (await password.isVisible().catch(() => false)) {
        if (acted !== `password ${url}`) {
          await keep();
          await password.fill(PASSWORD);
          await password.press("Enter");
          acted = `password ${url}`;
        }
      } else if (await identifier.isVisible().catch(() => false)) {
        if (acted !== `identifier ${url}`) {
          await keep();
          await identifier.fill(PERSON);
          await identifier.press("Enter");
          acted = `identifier ${url}`;
        }
      } else if (await allow.isVisible().catch(() => false)) {
        if (acted !== `consent ${url}`) {
          shown.shot = await page.screenshot({ fullPage: true });
          await allow.click();
          acted = `consent ${url}`;
        }
      } else if (url.includes("/account/signed-out")) {
        // Hodor's signed-out page loads the clients' frames and goes on by
        // itself, within five seconds.
      } else if (tick > 10) {
        // A page of Hodor's that asks nothing: an error, or a question the
        // test did not expect to be answered.
        return "stayed";
      }
    }
    await page.waitForTimeout(250);
  }
  return "stayed";
}

/**
 * Follows a sign-out through Hodor's pages until the browser leaves them or
 * rests on one: the end-session endpoint's own error page, or the sign-in
 * page saying the person signed out. When Hodor asks whether to sign out,
 * the person says yes, as the suite's tests of a logout without a hint
 * expect; nobody signs in again here, so the page the test asks a
 * screenshot of is the one the sign-out ended on.
 */
async function throughLogout(page) {
  let answered = false;
  let resting = 0;
  for (let tick = 0; tick < 80; tick += 1) {
    const url = page.url();
    if (url.startsWith(SUITE)) {
      return "left";
    }
    if (isHodor(url)) {
      const path = new URL(url).pathname;
      if (path.endsWith("/account/sign-out")) {
        const yes = page.getByRole("button", { name: "Sign out", exact: true });
        if (!answered && await yes.isVisible().catch(() => false)) {
          await yes.click();
          answered = true;
        }
        resting = 0;
      } else if (path.endsWith("/account/signed-out")) {
        // The signed-out page loads the clients' frames and goes on by
        // itself, within five seconds.
        resting = 0;
      } else {
        // The end-session endpoint's error page, or the sign-in page that
        // says the person signed out: once it has rested a moment, it is
        // the page to show.
        resting += 1;
        if (resting > 8) {
          return "stayed";
        }
      }
    }
    await page.waitForTimeout(250);
  }
  return "stayed";
}

/**
 * Uploads a screenshot for every image a test is waiting for: of the page
 * of Hodor's the browser rests on, or, once it has left Hodor's pages, of
 * the last one that asked for something.
 */
async function answerPlaceholders(module, page, shown) {
  const images = (await suite("GET", `api/log/${module}/images`)) ?? [];
  for (const entry of images) {
    if (entry.upload !== undefined && entry.img === undefined) {
      const shot = isHodor(page.url()) || shown.shot === null
        ? await page.screenshot({ fullPage: true })
        : shown.shot;
      await suite("POST", `api/log/${module}/images/${entry.upload}`, {
        body: `data:image/png;base64,${shot.toString("base64")}`,
      });
    }
  }
}

async function runModule(plan, entry, browser) {
  const created = await suite("POST", "api/runner", {
    query: { test: entry.testModule, plan, variant: entry.variant ?? {} },
  });
  const module = created.id;
  const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: "en-US" });
  const page = await context.newPage();
  const visited = new Set();
  const shown = { shot: null };
  // The tests in which the person refuses: the consent they gave is
  // withdrawn first, so that Hodor asks again, and the person answers
  // **Deny**, which sends `access_denied` back to the client.
  const refuse = entry.testModule.endsWith("user-rejects-authentication");
  // The test in which the browser goes to the authorization endpoint twice
  // with one pushed reference, and signs in only the second time: it counts
  // the visits the browser reports, so this browser reports each before it
  // goes there, and leaves the first page as it is. Reported after, the
  // answer to the second visit, Hodor's immediate refusal of the reused
  // reference, could reach the suite before the report, which would take it
  // for an answer to the first.
  const twice = entry.testModule.includes("reused-request-uri-prior-to-auth-completion");
  let visits = 0;
  if (refuse && fapiSeeded !== null) {
    await fapiSeeded.withdrawConsents();
  }
  try {
    let state = await waitForState(module, ["CONFIGURED", "WAITING", "FINISHED"], 120);
    if (state === "CONFIGURED" && entry.testModule === "oidcc-server-rotate-keys") {
      // The test waits for the operator to rotate the server's signing
      // keys, then to start it: Hodor's own command does the first.
      step(`Rotating the signing keys of ${DYNAMIC_TENANT}`);
      console.log(cli("keys", "rotate", "--tenant", DYNAMIC_TENANT, "--algorithm", "rs256").trim());
      await suite("POST", `api/runner/${module}`);
    }
    if (state === "CONFIGURED") {
      state = await waitForState(module, ["WAITING", "FINISHED"], 120);
    }
    const until = Date.now() + 300_000;
    const unvisited = async () => {
      const browserState = (await suite("GET", `api/runner/browser/${module}`)) ?? {};
      return (browserState.urls ?? []).filter((url) => twice || !visited.has(url));
    };
    while (state !== "FINISHED" && state !== "INTERRUPTED" && Date.now() < until) {
      for (const url of await unvisited()) {
        visited.add(url);
        if (twice) {
          visits += 1;
          await suite("POST", `api/runner/browser/${module}/visit`, { query: { url } });
        }
        await page.goto(url, { waitUntil: "domcontentloaded" }).catch(() => {});
        if (twice && visits === 1) {
          // The sign-in page, shown and left alone.
          await page.waitForLoadState("networkidle").catch(() => {});
          continue;
        }
        // A test that sends the browser to the end-session endpoint is
        // signing the person out, not in.
        const where = url.startsWith(END_SESSION) ? await throughLogout(page) : await throughHodor(page, shown, refuse);
        if (where === "left") {
          // The suite's page that takes the answer back to the suite.
          await page.locator("#submission_complete").waitFor({ timeout: 20_000 }).catch(() => {});
        }
      }
      // A screenshot is of the page the test sent the browser to last: a
      // test may ask for one just before it names the address, as the
      // logout tests do, so the browser goes to every address the test
      // named first, and the screenshot waits until a moment passes with
      // none new.
      await new Promise((resolve) => setTimeout(resolve, 1000));
      if ((await unvisited()).length === 0) {
        await answerPlaceholders(module, page, shown);
      }
      const info = await suite("GET", `api/info/${module}`);
      state = info.status;
      if (state !== "FINISHED" && state !== "INTERRUPTED") {
        await new Promise((resolve) => setTimeout(resolve, 1000));
      }
    }
  } finally {
    await context.close();
  }
  const info = await suite("GET", `api/info/${module}`);
  return { name: entry.testModule, module, status: info.status, result: info.result };
}

/**
 * Runs the tests of a plan. A plan that sets the response type of each of
 * its tests itself, as the Implicit and Hybrid plans do, runs only those of
 * `responseType` when it is given.
 */
async function runPlan(name, config, variant, browser, label = name, responseType = undefined) {
  step(`Plan ${label}`);
  const plan = await suite("POST", "api/plan", { query: { planName: name, variant }, body: config });
  const results = [];
  for (const entry of plan.modules) {
    if (ONLY.length > 0 && !ONLY.includes(entry.testModule)) {
      continue;
    }
    if (responseType !== undefined && entry.variant?.response_type !== responseType) {
      continue;
    }
    if (name === "fapi-ciba-id1-test-plan" && cibaWaiting !== null) {
      await refreshDeviceToken();
      await denyWaitingCiba();
    }
    const result = await runModule(plan.id, entry, browser);
    console.log(`${result.result ?? result.status}\t${result.name}\t${SUITE}log-detail.html?log=${result.module}`);
    results.push({ plan: label, ...result });
  }
  return results;
}

/**
 * The response types of 0.5.0, each with the ending of the short names of
 * its logout plans: `code`'s plans have none.
 */
const RESPONSE_TYPES = [
  ["code", ""],
  ["id_token", "-id-token"],
  ["code id_token", "-code-id-token"],
  ["id_token token", "-id-token-token"],
  ["code token", "-code-token"],
  ["code id_token token", "-code-id-token-token"],
];

/**
 * The runners of the RP-Initiated and Session plans in every response type,
 * and of the Back-Channel and Front-Channel plans in every response type
 * but `code`, whose runners are written out in `main`. Each plan takes the
 * response type as a variant.
 */
function logoutPlans(config, clients, browser) {
  const runners = {};
  for (const [responseType, ending] of RESPONSE_TYPES) {
    const variant = { client_registration: "static_client", response_type: responseType };
    runners[`rp-initiated${ending}`] = () => runPlan("oidcc-rp-initiated-logout-certification-test-plan",
      { ...config, client2: undefined, client_secret_post: undefined }, variant, browser,
      `oidcc-rp-initiated-logout-certification-test-plan (${responseType})`);
    // Issue-140: the Session plan signs the person in, asks Hodor's
    // `check_session_iframe` from a frame of the suite's beside it, which
    // must answer `unchanged`, signs the person out at the end-session
    // endpoint with the ID token as its hint, and asks again, which must
    // answer `changed`. It uses the Basic plan's first client.
    runners[`session${ending}`] = () => runPlan("oidcc-session-management-certification-test-plan",
      { ...config, client2: undefined, client_secret_post: undefined }, variant, browser,
      `oidcc-session-management-certification-test-plan (${responseType})`);
    if (ending === "") {
      continue;
    }
    runners[`backchannel${ending}`] = () => runPlan(
      "oidcc-backchannel-rp-initiated-logout-certification-test-plan",
      { ...config, client: clients.backchannel, client2: undefined, client_secret_post: undefined },
      variant, browser, `oidcc-backchannel-rp-initiated-logout-certification-test-plan (${responseType})`);
    runners[`frontchannel${ending}`] = () => runPlan(
      "oidcc-frontchannel-rp-initiated-logout-certification-test-plan",
      { ...config, client: clients.frontchannel, client2: undefined, client_secret_post: undefined },
      variant, browser, `oidcc-frontchannel-rp-initiated-logout-certification-test-plan (${responseType})`);
  }
  return runners;
}


// ---------------------------------------------------------------------------
// FAPI-CIBA, Issue-158: clients held to the profile, in a tenant of their
// own whose backchannel authentication is on, and the authentication
// device service the suite calls to approve.
// ---------------------------------------------------------------------------

const CIBA_TENANT = "conformance-ciba";
const CIBA_ADMIN = `${issuerFor(CIBA_TENANT)}/api/v1/administration`;
// The suite's notification endpoint of a ping client, as the worker
// reaches it: through the relay, as the back-channel logout address is.
const CIBA_NOTIFICATION = `http://${RELAY}/test/a/${ALIAS}/ciba-notification-endpoint`;
// Where the suite asks for each request to be approved or denied:
// `ciba-approver` of compose.yaml, which this script starts once it has
// made what the approver needs.
const CIBA_APPROVAL = "http://ciba-approver:8090/ciba?auth_req_id={auth_req_id}&action={action}";

// The device service's token and the person, once the FAPI-CIBA tenant is
// made, so that the requests still waiting can be denied before each test.
let cibaWaiting = null;

// Renew between modules so that the pending request and the approver
// always use the same token for the whole request lifetime (60 seconds).
async function refreshDeviceToken() {
  if (cibaWaiting.expires > Date.now() / 1000 + 120) return;
  Object.assign(cibaWaiting, await cibaWaiting.issue());
  execFileSync("docker", ["compose", "-f", COMPOSE_FILE, "--profile", "ciba", "up", "-d", "--wait", "ciba-approver"], {
    stdio: "inherit",
    env: {
      ...process.env,
      ...(ownHosts && { CIBA_ADMIN_URL: "http://https:9081/api/v1/administration" }),
      CIBA_DEVICE_SERVICE_TOKEN: cibaWaiting.token,
      CIBA_USER_ID: cibaWaiting.user,
      CIBA_CLIENT_ID: cibaWaiting.clients,
    },
  });
}

/**
 * Denies, as the device service, every request still waiting for the
 * person: the plan's tests leave requests unanswered, and Hodor refuses a
 * sixth of one client waiting for the person.
 */
async function denyWaitingCiba() {
  const call = async (method, path, body) => {
    const response = await fetch(`${CIBA_ADMIN}${path}`, {
      method,
      headers: {
        authorization: `Bearer ${cibaWaiting.token}`,
        ...(body === undefined ? {} : { "content-type": "application/json" }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await response.text();
    // A request that ended meanwhile is no longer waiting: nothing to do.
    if (!response.ok && response.status !== 404 && response.status !== 409) {
      throw new Error(`${method} ${path}: ${response.status} ${text}`);
    }
    return text === "" ? null : JSON.parse(text);
  };
  const waiting = await call("GET", `/users/${cibaWaiting.user}/backchannel-authentication-requests`);
  for (const request of waiting?.items ?? []) {
    await call("POST", `/backchannel-authentication-requests/${encodeURIComponent(request.id)}:deny`, { user_id: cibaWaiting.user });
  }
}

/** A request to the administration interface of the FAPI-CIBA tenant, which must succeed. */
async function cibaAdmin(token, method, path, body) {
  const response = await fetch(`${CIBA_ADMIN}${path}`, {
    method,
    headers: {
      authorization: `Bearer ${token}`,
      ...(body === undefined ? {} : { "content-type": "application/json" }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  if (!response.ok) {
    throw new Error(`${method} ${path}: ${response.status} ${text}`);
  }
  return text === "" ? null : JSON.parse(text);
}

/**
 * An RSA key pair for `PS256`, as the suite takes it, its private key in
 * `jwks`, and as Hodor registers it, its public key alone: RSA, so that the
 * suite can also sign with `RS256` and see it refused. And `certificate`,
 * one the run's authority signed for the client, which the suite presents.
 */
function cibaCredentials(name, certificate) {
  const key = signingKey("PS256", `${name}-${randomUUID()}`);
  return {
    jwks: key.jwks,
    publicJwk: key.public,
    subject: certificate.subject,
    mtls: { cert: certificate.cert, key: certificate.key, ca: certificate.ca },
  };
}

/**
 * The tenant, its person, its policy, its authentication device service
 * and two clients held to FAPI-CIBA in `mode`, proving who they are with
 * `auth`, `private_key_jwt` or `mtls`; then the approver for them. Answers
 * the plan's configuration.
 */
async function seedCiba(browser, mode, auth) {
  step(`The tenant ${CIBA_TENANT}, its device service and two clients of FAPI-CIBA (${mode}, ${auth})`);
  if (!cli("tenant", "list").split("\n").some((line) => line.startsWith(`${CIBA_TENANT} `))) {
    cli("tenant", "create", "--slug", CIBA_TENANT, "--name", "Conformance, FAPI-CIBA");
  }
  if (ownHosts) serveTenant(cli, COMPOSE_FILE, CIBA_TENANT);
  await makePerson(browser, CIBA_TENANT);
  const bootstrapped = cli("admin", "bootstrap", "--tenant", CIBA_TENANT, "--email", OPERATOR);
  const token = printed(bootstrapped, "token");
  const operator = printed(bootstrapped, "user");
  await cibaAdmin(token, "PUT", "/backchannel-authentication", {
    enabled: true, lifetime_seconds: 60, interval_seconds: 5,
    device_service_assurance: "multi_factor",
  });
  const users = await cibaAdmin(token, "GET", "/users");
  const person = (users.items ?? []).find((user) => JSON.stringify(user).includes(PERSON));
  if (person === undefined) {
    throw new Error(`${PERSON} is not among the users of ${CIBA_TENANT}`);
  }
  const account = await cibaAdmin(token, "POST", "/service-accounts", {
    name: `Conformance device service ${randomUUID()}`, owners: [operator],
  });
  cli("admin", "grant", "--tenant", CIBA_TENANT, "--user", account.id, "--role", "authentication_device_service");
  const application = printed(
    cli("application", "add", "--tenant", CIBA_TENANT, "--name", "OpenID conformance suite, FAPI-CIBA", "--first-party"),
    "application",
  );
  const client = async (name, certificate) => {
    const credentials = cibaCredentials(name, certificate);
    const settings = {
      name: `FAPI-CIBA ${name}`,
      type: "confidential",
      grant_types: ["urn:openid:params:grant-type:ciba", "refresh_token"],
      allowed_scopes: ["openid", "profile", "email", "offline_access"],
      authentication_method: auth === "mtls" ? "tls_client_auth" : "private_key_jwt",
      backchannel_token_delivery_mode: mode,
      backchannel_authentication_request_signing_alg: "PS256",
      tls_client_certificate_bound_access_tokens: true,
      id_token_signed_response_alg: "PS256",
      security_profile: "fapi_ciba",
      ...(auth === "mtls" ? { tls_client_auth_subject_dn: credentials.subject } : {}),
      ...(mode === "ping" ? { backchannel_client_notification_endpoint: CIBA_NOTIFICATION } : {}),
    };
    const made = await cibaAdmin(token, "POST", `/applications/${application}/clients`, settings);
    await cibaAdmin(token, "POST", `/clients/${made.id}/keys`, { jwk: credentials.publicJwk });
    return { id: made.id, ...credentials };
  };
  // An authority made for this run, given to the tenant, and a certificate
  // it signs for each client: a client of `tls_client_auth` proves who it
  // is with it, and every client's tokens are bound to it.
  const tag = `ciba-${mode}-${auth === "mtls" ? "mtls" : "private-key"}`;
  const { authority, made: issued } = certificates([`${tag}-first`, `${tag}-second`]);
  await cibaAdmin(token, "POST", "/client-certificate-authorities",
    { name: `Hodor conformance client authority, ${tag}, ${randomUUID()}`, certificate: authority });
  const [first, second] = [await client("first", issued[`${tag}-first`]),
    await client("second", issued[`${tag}-second`])];
  const issue = await deviceCredentials(cibaAdmin.bind(null, token), issuerFor(CIBA_TENANT), application, account.id);
  cibaWaiting = { issue, user: person.id, clients: `${first.id},${second.id}`, expires: 0 };
  step("The authentication device service the suite calls: ciba-approver");
  await refreshDeviceToken();
  // `offline_access`: the device service's approval names no session of
  // Hodor, and its refresh tokens last only with it (Decision 0100). The
  // level asked for is the one the device service vouches for.
  const suiteClient = (made) => ({
    client_id: made.id,
    scope: "openid profile email offline_access",
    acr_value: "urn:hodor:acr:mfa",
    jwks: made.jwks,
    hint_type: "login_hint",
    hint_value: PERSON,
  });
  return {
    alias: ALIAS,
    description: `Hodor, FAPI-CIBA (${mode}, ${auth})`,
    server: { discoveryUrl: `${issuerFor(CIBA_TENANT)}/.well-known/openid-configuration` },
    client: suiteClient(first),
    client2: suiteClient(second),
    mtls: first.mtls,
    mtls2: second.mtls,
    // A resource the access token must reach with the certificate it is
    // bound to: UserInfo, for `openid`, at the address for mutual TLS,
    // where the certificate is forwarded.
    resource: { resourceUrl: `${issuerFor(CIBA_TENANT, true)}/oauth2/userinfo` },
    automated_ciba_approval_url: CIBA_APPROVAL,
  };
}

/**
 * The runners of the FAPI plans, against the tenant `conformance-fapi`:
 * the FAPI 2.0 Security Profile plan with OpenID Connect and with client
 * credentials, for each way of proving who the client is, a signed
 * assertion or a certificate, and each binding of its tokens, DPoP or the
 * certificate, Issue-147; and the FAPI 1.0 Advanced plan for each way of
 * proving who the client is, by value and pushed, plain and with JARM,
 * Issue-153.
 */
function fapiPlans(browser) {
  const runners = {};
  const authentications = [["private-key", "private_key_jwt"], ["mtls", "mtls"]];
  for (const [auth, clientAuthType] of authentications) {
    for (const binding of ["dpop", "mtls"]) {
      const common = { client_auth_type: clientAuthType, sender_constrain: binding };
      runners[`fapi2-${auth}-${binding}`] = async () => {
        const clients = await fapi2Clients(browser, auth, binding);
        return runPlan("fapi2-security-profile-final-test-plan",
          fapiConfig("Hodor, FAPI 2.0 Security Profile", clients),
          { ...common, openid: "openid_connect", fapi_profile: "plain_fapi" }, browser,
          `fapi2-security-profile-final-test-plan (${clientAuthType}, ${binding}, OpenID Connect)`);
      };
      runners[`fapi2-client-credentials-${auth}-${binding}`] = async () => {
        // With DPoP the suite posts its question to `evaluate`; with tokens
        // bound to the certificate it sends no body, and calls the stack's
        // resource server instead (Decision 0114).
        const bound = binding === "mtls";
        if (bound) {
          await startFapiResource(browser);
        }
        const scope = bound ? ACCOUNTS_SCOPE : EVALUATE_SCOPE;
        const clients = (await fapi2Clients(browser, auth, binding))
          .map((made) => ({ ...made, client: { ...made.client, scope } }));
        return runPlan("fapi2-security-profile-final-test-plan",
          fapiConfig("Hodor, FAPI 2.0 Security Profile, client credentials", clients,
            bound ? { resourceUrl: FAPI_ACCOUNTS } : FAPI_EVALUATE_RESOURCE),
          { ...common, openid: "plain_oauth", fapi_profile: "fapi_client_credentials_grant" }, browser,
          `fapi2-security-profile-final-test-plan (${clientAuthType}, ${binding}, client credentials)`);
      };
    }
    for (const [method, requestMethod] of [["by-value", "by_value"], ["pushed", "pushed"]]) {
      for (const [mode, responseMode] of [["plain", "plain_response"], ["jarm", "jarm"]]) {
        runners[`fapi1-${auth}-${method}-${mode}`] = async () => {
          const clients = await fapi1Clients(browser, auth);
          return runPlan("fapi1-advanced-final-test-plan",
            fapiConfig("Hodor, FAPI 1.0 Advanced", clients),
            { client_auth_type: clientAuthType, fapi_profile: "plain_fapi",
              fapi_auth_request_method: requestMethod, fapi_response_mode: responseMode }, browser,
            `fapi1-advanced-final-test-plan (${clientAuthType}, ${requestMethod}, ${responseMode})`);
        };
      }
    }
  }
  return runners;
}

// ---------------------------------------------------------------------------

/** The suite takes a minute or two to start; `up --wait` cannot tell. */
async function suiteReady() {
  step("Waiting for the suite to answer");
  for (let attempt = 0; attempt < 120; attempt += 1) {
    const ready = await fetch(new URL("api/runner/available", SUITE)).then((r) => r.ok, () => false);
    if (ready) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 2500));
  }
  throw new Error("the suite never answered");
}

async function main() {
  await suiteReady();
  const clients = seedHodor();
  const browser = await chromium.launch();
  try {
    await makePerson(browser);
    const config = {
      alias: ALIAS,
      description: "Hodor",
      server: { discoveryUrl: `${ISSUER}/.well-known/openid-configuration` },
      client: clients.first,
      client2: clients.second,
      // A Hodor client proves who it is in the one way it was registered
      // with; the suite takes the client of the test that sends the secret
      // in the form from here.
      client_secret_post: clients.post,
    };
    const plans = {
      basic: () => runPlan("oidcc-basic-certification-test-plan", config,
        { server_metadata: "discovery", client_registration: "static_client" }, browser),
      // This plan sets its own variants.
      config: () => runPlan("oidcc-config-certification-test-plan", config, undefined, browser),
      // The client of this plan is the one with a back-channel logout
      // address; the plan sets the rest of its variants.
      backchannel: () => runPlan("oidcc-backchannel-rp-initiated-logout-certification-test-plan",
        { ...config, client: clients.backchannel, client2: undefined, client_secret_post: undefined },
        { client_registration: "static_client", response_type: "code" }, browser),
      // The pairwise configuration, the acceptance of Issue-98: the same
      // plans with clients that know the person by an identifier of their
      // sector. The suite checks that UserInfo, a second sign-in and the
      // logout token give the `sub` and `sid` of the ID token.
      "basic-pairwise": () => runPlan("oidcc-basic-certification-test-plan",
        { ...config, client: clients.pairwise.first, client2: clients.pairwise.second,
          client_secret_post: clients.pairwise.post },
        { server_metadata: "discovery", client_registration: "static_client" }, browser,
        "oidcc-basic-certification-test-plan (pairwise)"),
      "backchannel-pairwise": () => runPlan(
        "oidcc-backchannel-rp-initiated-logout-certification-test-plan",
        { ...config, client: clients.pairwise.backchannel, client2: undefined,
          client_secret_post: undefined },
        { client_registration: "static_client", response_type: "code" }, browser,
        "oidcc-backchannel-rp-initiated-logout-certification-test-plan (pairwise)"),
      // Issue-129: the code flow of the Basic plan, every answer posted by
      // Hodor's page of `form_post`. The Form Post plans of the implicit and
      // hybrid flows come after the plans of their response types.
      "formpost-basic": () => runPlan("oidcc-formpost-basic-certification-test-plan", config,
        { server_metadata: "discovery", client_registration: "static_client" }, browser),
      // The ID token through the browser, Issue-127: the answer in the
      // fragment, alone and with a code. Each plan holds the tests of every
      // response type of its profile and sets the type of each test itself;
      // only those of `id_token` and `code id_token` run here; those of the
      // types that return an access token follow.
      "implicit-id-token": () => runPlan("oidcc-implicit-certification-test-plan", config,
        { server_metadata: "discovery", client_registration: "static_client" }, browser,
        "oidcc-implicit-certification-test-plan (id_token)", "id_token"),
      "hybrid-code-id-token": () => runPlan("oidcc-hybrid-certification-test-plan", config,
        { server_metadata: "discovery", client_registration: "static_client" }, browser,
        "oidcc-hybrid-certification-test-plan (code id_token)", "code id_token"),
      // The access token through the browser, Issue-128, for the marked
      // clients: the other response types of the two plans.
      "implicit-id-token-token": () => runPlan("oidcc-implicit-certification-test-plan", config,
        { server_metadata: "discovery", client_registration: "static_client" }, browser,
        "oidcc-implicit-certification-test-plan (id_token token)", "id_token token"),
      "hybrid-code-token": () => runPlan("oidcc-hybrid-certification-test-plan", config,
        { server_metadata: "discovery", client_registration: "static_client" }, browser,
        "oidcc-hybrid-certification-test-plan (code token)", "code token"),
      "hybrid-code-id-token-token": () => runPlan("oidcc-hybrid-certification-test-plan", config,
        { server_metadata: "discovery", client_registration: "static_client" }, browser,
        "oidcc-hybrid-certification-test-plan (code id_token token)", "code id_token token"),
      // Issue-131: the Form Post plans of the implicit and hybrid flows,
      // every answer posted by Hodor's page of `form_post`, against the
      // same clients; like the plans above, each sets the response type of
      // its tests itself, and runs here once for each type.
      "formpost-implicit-id-token": () => runPlan("oidcc-formpost-implicit-certification-test-plan", config,
        { server_metadata: "discovery", client_registration: "static_client" }, browser,
        "oidcc-formpost-implicit-certification-test-plan (id_token)", "id_token"),
      "formpost-implicit-id-token-token": () => runPlan("oidcc-formpost-implicit-certification-test-plan", config,
        { server_metadata: "discovery", client_registration: "static_client" }, browser,
        "oidcc-formpost-implicit-certification-test-plan (id_token token)", "id_token token"),
      "formpost-hybrid-code-id-token": () => runPlan("oidcc-formpost-hybrid-certification-test-plan", config,
        { server_metadata: "discovery", client_registration: "static_client" }, browser,
        "oidcc-formpost-hybrid-certification-test-plan (code id_token)", "code id_token"),
      "formpost-hybrid-code-token": () => runPlan("oidcc-formpost-hybrid-certification-test-plan", config,
        { server_metadata: "discovery", client_registration: "static_client" }, browser,
        "oidcc-formpost-hybrid-certification-test-plan (code token)", "code token"),
      "formpost-hybrid-code-id-token-token": () => runPlan("oidcc-formpost-hybrid-certification-test-plan", config,
        { server_metadata: "discovery", client_registration: "static_client" }, browser,
        "oidcc-formpost-hybrid-certification-test-plan (code id_token token)", "code id_token token"),
      // Issue-139: the client of this plan has a front-channel logout
      // address; Hodor's signed-out page loads it in a frame of this
      // script's browser, with `iss` and the `sid` of the ID token.
      frontchannel: () => runPlan("oidcc-frontchannel-rp-initiated-logout-certification-test-plan",
        { ...config, client: clients.frontchannel, client2: undefined, client_secret_post: undefined },
        { client_registration: "static_client", response_type: "code" }, browser),
      "frontchannel-pairwise": () => runPlan(
        "oidcc-frontchannel-rp-initiated-logout-certification-test-plan",
        { ...config, client: clients.pairwise.frontchannel, client2: undefined,
          client_secret_post: undefined },
        { client_registration: "static_client", response_type: "code" }, browser,
        "oidcc-frontchannel-rp-initiated-logout-certification-test-plan (pairwise)"),
      // Issue-138: the plans of logout initiated by the relying party, once
      // for each response type, as the Foundation asks of a logout
      // submission. The RP-Initiated plan uses the Basic plan's first
      // client, which has no logout address of its own; the Back-Channel
      // and Front-Channel plans their own clients, which have every
      // response type and the mark too. With `code`, the Back-Channel and
      // Front-Channel plans are those above. The Session plan, Issue-140,
      // runs once for each response type as well.
      ...logoutPlans(config, clients, browser),
      // Issue-134: the suite registers a client with `initiate_login_uri`,
      // reads it back with its registration access token and removes it,
      // and registers one whose address is not HTTPS, which is refused.
      // The plan sets every variant but the response type.
      "3rdparty-init": async () => {
        seedRegistration();
        await makePerson(browser, DYNAMIC_TENANT);
        return runPlan("oidcc-3rdparty-init-login-certification-test-plan", {
          alias: ALIAS,
          description: "Hodor, 3rd Party-Init",
          server: { discoveryUrl: `${issuerFor(DYNAMIC_TENANT)}/.well-known/openid-configuration` },
          client: { client_name: "Hodor 3rd Party-Init" },
        }, { response_type: "code" }, browser);
      },
      // Issue-137: the Dynamic plan, whose clients the suite registers at
      // the same tenant, once for each response type a registration may
      // name. Its sector identifier documents, key sets and request objects
      // are the suite's own addresses, which Hodor fetches through
      // `suite-for-hodor`; one of its tests waits while Hodor's own command
      // rotates the tenant's signing keys.
      ...Object.fromEntries([["dynamic-code", "code"], ["dynamic-id-token", "id_token"],
        ["dynamic-code-id-token", "code id_token"]].map(([short, responseType]) => [short, async () => {
        seedRegistration();
        await makePerson(browser, DYNAMIC_TENANT);
        return runPlan("oidcc-dynamic-certification-test-plan", {
          alias: ALIAS,
          description: "Hodor, Dynamic",
          server: { discoveryUrl: `${issuerFor(DYNAMIC_TENANT)}/.well-known/openid-configuration` },
          client: { client_name: "Hodor Dynamic" },
        }, { response_type: responseType }, browser,
        `oidcc-dynamic-certification-test-plan (${responseType})`);
      }])),
      // Issues 147 and 153: the FAPI plans, whose clients are held to a
      // security profile and call Hodor's address for mutual TLS.
      ...fapiPlans(browser),
      // Issue-150: the FAPI 2.0 Message Signing plan, with `private_key_jwt`
      // and DPoP, against clients of the FAPI tenant held to the profile;
      // plain, and with every answer in JARM.
      ...Object.fromEntries([["fapi2-message-signing", "plain_response", "plain"],
        ["fapi2-message-signing-jarm", "jarm", "JARM"]].map(([name, mode, shown]) => [name,
        async () => runPlan("fapi2-message-signing-final-test-plan",
          fapiConfig("Hodor, FAPI 2.0 Message Signing", await messageSigningClients(browser)),
          messageSigning(mode), browser, `fapi2-message-signing-final-test-plan (${shown})`),
      ])),
      // Issue-158: the FAPI-CIBA plan, once for each mode and each way the
      // client proves who it is, as the Foundation certifies each. Every
      // run presents the client's certificate at the token endpoint, so
      // each waits, in plans.json, for the stack's address for mutual TLS.
      ...Object.fromEntries([["poll", "private_key_jwt"], ["ping", "private_key_jwt"], ["poll", "mtls"],
        ["ping", "mtls"]].map(([mode, auth]) => [
        `fapi-ciba-${mode}-${auth === "mtls" ? "mtls" : "private-key"}`,
        async () => runPlan("fapi-ciba-id1-test-plan", await seedCiba(browser, mode, auth), {
          client_auth_type: auth, ciba_mode: mode, fapi_ciba_profile: "plain_fapi",
          client_registration: "static_client",
        }, browser, `fapi-ciba-id1-test-plan (${mode}, ${auth})`),
      ])),
    };
    // Every plan of plans.json has its runner here, and every runner its
    // entry there, so that continuous integration never gives a job to a
    // plan this script cannot run, nor leaves one out.
    const unlisted = Object.keys(plans).filter((name) => !PLANS.includes(name));
    const unrun = PLANS.filter((name) => !Object.hasOwn(plans, name));
    if (unlisted.length > 0 || unrun.length > 0) {
      throw new Error(
        `plans.json and run.mjs disagree: not in plans.json: ${unlisted.join(", ") || "none"}; `
          + `no runner: ${unrun.join(", ") || "none"}`,
      );
    }
    const results = [];
    for (const name of PLANS.filter((plan) => CHOSEN.includes(plan))) {
      const completed = await plans[name]();
      for (const result of completed) {
        const outcome = result.status === "FINISHED" ? result.result : result.status;
        const singleEndpoint = ownHosts && outcome === "SKIPPED" &&
          EXPECTED[result.name]?.SKIPPED?.singleEndpointPlans?.includes(name) &&
          await verifiedSingleEndpoint(result.name, completed);
        const allowed = allowedResults(EXPECTED, result.name, name, singleEndpoint).includes(outcome);
        results.push({ run: name, ...result, outcome, allowed });
      }
    }
    if (process.env.CONFORMANCE_REPORT) {
      writeFileSync(process.env.CONFORMANCE_REPORT, JSON.stringify(results, null, 2));
    }

    step("Results");
    const unexpected = [];
    for (const result of results) {
      const mark = result.allowed ? "ok" : "UNEXPECTED";
      console.log(`${mark}\t${result.outcome}\t${result.plan}\t${result.name}`);
      if (!result.allowed) {
        unexpected.push(result);
      }
    }
    if (unexpected.length > 0) {
      // What the suite's log says of each, for a run nobody can open the
      // suite's pages of, such as one in continuous integration.
      for (const result of unexpected) {
        console.log(`\nWhy ${result.name} (${result.plan}) ended ${result.outcome}:`);
        const log = await suite("GET", `api/log/${result.module}`).catch((error) => {
          console.log(`  the log could not be read: ${error.message}`);
          return [];
        });
        for (const line of whatFailed(log)) {
          console.log(`  ${line}`);
        }
      }
      console.log(`\n${unexpected.length} tests did not end as expected.json expects for their plan.`);
      process.exitCode = 1;
    }
  } finally {
    await browser.close();
  }
}

await main();
