// The tests of fapi-resource.mjs, against a fake introspection endpoint
// that records what it was asked.
//
//   node --test deploy/conformance/test/fapi-resource.test.mjs

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { test } from "node:test";

import { resourceOf, resourceServer, thumbprintOf } from "../fapi-resource.mjs";

const CLIENT_ID = "the-resource-servers-client";
const CLIENT_SECRET = "its secret: with a colon";
const TOKEN = "eyJ.the-token.sig";
// Bytes standing for a certificate's DER encoding, and another's.
const CERTIFICATE = Buffer.from("the certificate the suite presented");
const OTHER = Buffer.from("another certificate");
const THUMBPRINT = createHash("sha256").update(CERTIFICATE).digest("base64url");
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const header = (der) => `:${der.toString("base64")}:`;

function listening(server) {
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve(`http://127.0.0.1:${server.address().port}`));
  });
}

/**
 * A fake introspection endpoint answering `answer` with `status`, recording
 * every request.
 */
async function fakeIntrospection({ answer = {}, status = 200 } = {}) {
  const seen = [];
  const server = createServer((request, response) => {
    let body = "";
    request.on("data", (chunk) => (body += chunk));
    request.on("end", () => {
      seen.push({ method: request.method, authorization: request.headers["authorization"],
        type: request.headers["content-type"], body: new URLSearchParams(body) });
      response.writeHead(status, { "Content-Type": "application/json" });
      response.end(JSON.stringify(answer));
    });
  });
  const url = `${await listening(server)}/tenants/conformance-fapi/oauth2/introspect`;
  return { url, seen, close: () => server.close() };
}

const ACTIVE = {
  active: true, client_id: "the-suites-client", scope: "accounts:read", token_type: "Bearer",
  cnf: { "x5t#S256": THUMBPRINT },
};

async function checked(answer, request, status = 200) {
  const introspection = await fakeIntrospection({ answer, status });
  try {
    const check = resourceOf({ introspectionUrl: introspection.url, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET });
    return { result: await check(request), seen: introspection.seen };
  } finally {
    introspection.close();
  }
}

test("the thumbprint is the SHA-256 of the forwarded certificate, and none when none was presented", () => {
  assert.equal(thumbprintOf(header(CERTIFICATE)), THUMBPRINT);
  assert.equal(thumbprintOf("::"), null, "Caddy's header when no certificate was presented");
  assert.equal(thumbprintOf(undefined), null);
  assert.equal(thumbprintOf("not a byte sequence"), null);
});

test("a token bound to the certificate presented is answered 200, after introspection by the resource's own client", async () => {
  const { result, seen } = await checked(ACTIVE, {
    authorization: `Bearer ${TOKEN}`, clientCert: header(CERTIFICATE),
    interactionId: "C0FFEE00-1111-4222-8333-444455556666",
  });
  assert.equal(result.status, 200);
  assert.deepEqual(result.body, { client_id: "the-suites-client", scope: "accounts:read" });
  assert.equal(result.interactionId, "c0ffee00-1111-4222-8333-444455556666", "the client's own, in lower case");
  assert.equal(seen.length, 1);
  assert.equal(seen[0].method, "POST");
  assert.equal(seen[0].type, "application/x-www-form-urlencoded");
  assert.equal(seen[0].body.get("token"), TOKEN);
  const basic = Buffer.from(`${encodeURIComponent(CLIENT_ID)}:${encodeURIComponent(CLIENT_SECRET)}`).toString("base64");
  assert.equal(seen[0].authorization, `Basic ${basic}`, "HTTP Basic, the identifier and secret form-encoded");
});

test("every refusal is 401 invalid_token, with an interaction identifier of its own", async () => {
  const cases = [
    ["no token", ACTIVE, { clientCert: header(CERTIFICATE) }],
    ["a token of DPoP", ACTIVE, { authorization: `DPoP ${TOKEN}`, clientCert: header(CERTIFICATE) }],
    ["a token Hodor answers as not active", { active: false }, { authorization: `Bearer ${TOKEN}`, clientCert: header(CERTIFICATE) }],
    ["a token bound to nothing", { ...ACTIVE, cnf: undefined }, { authorization: `Bearer ${TOKEN}`, clientCert: header(CERTIFICATE) }],
    ["a token bound to a key by DPoP", { ...ACTIVE, cnf: { jkt: "abc" } }, { authorization: `Bearer ${TOKEN}`, clientCert: header(CERTIFICATE) }],
    ["no certificate", ACTIVE, { authorization: `Bearer ${TOKEN}`, clientCert: "::" }],
    ["no certificate header", ACTIVE, { authorization: `Bearer ${TOKEN}` }],
    ["another certificate", ACTIVE, { authorization: `Bearer ${TOKEN}`, clientCert: header(OTHER) }],
  ];
  for (const [what, answer, request] of cases) {
    const { result } = await checked(answer, { ...request, interactionId: "not a uuid" });
    assert.equal(result.status, 401, what);
    assert.match(result.wwwAuthenticate, /^Bearer/, what);
    assert.match(UUID.test(result.interactionId) ? "uuid" : result.interactionId, /^uuid$/, `${what}: a new UUID`);
    assert.notEqual(result.interactionId, "not a uuid");
  }
});

test("introspection that fails is 502, never a 200", async () => {
  const { result } = await checked({ error: "invalid_client" },
    { authorization: `Bearer ${TOKEN}`, clientCert: header(CERTIFICATE) }, 401);
  assert.equal(result.status, 502);
});

test("the server takes GET and POST, with a body or without, at its path alone", async () => {
  const introspection = await fakeIntrospection({ answer: ACTIVE });
  const server = resourceServer(resourceOf({
    introspectionUrl: introspection.url, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET,
  }));
  const base = await listening(server);
  try {
    const headers = { authorization: `Bearer ${TOKEN}`, "client-cert": header(CERTIFICATE) };
    for (const [method, body] of [["GET", undefined], ["POST", undefined], ["POST", "{\"anything\": true}"]]) {
      const response = await fetch(`${base}/fapi-resource/accounts`, { method, headers, body });
      assert.equal(response.status, 200, `${method} ${body ?? "without a body"}`);
      assert.match(response.headers.get("x-fapi-interaction-id"), UUID);
      assert.equal(response.headers.get("cache-control"), "no-store");
      assert.deepEqual(await response.json(), { client_id: "the-suites-client", scope: "accounts:read" });
    }
    const refused = await fetch(`${base}/fapi-resource/accounts`, { headers: { "client-cert": header(CERTIFICATE) } });
    assert.equal(refused.status, 401);
    assert.match(refused.headers.get("www-authenticate"), /^Bearer/);
    assert.match(refused.headers.get("x-fapi-interaction-id"), UUID);
    assert.equal((await fetch(`${base}/elsewhere`, { headers })).status, 404);
    assert.equal((await fetch(`${base}/fapi-resource/accounts`, { method: "DELETE", headers })).status, 405);
  } finally {
    server.close();
    introspection.close();
  }
});
