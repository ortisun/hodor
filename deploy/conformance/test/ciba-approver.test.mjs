// The tests of ciba-approver.mjs, against a fake administration interface
// that records what it was asked.
//
//   node --test deploy/conformance/test/ciba-approver.test.mjs

import assert from "node:assert/strict";
import { createServer } from "node:http";
import { test } from "node:test";

import { approverOf, approverServer } from "../ciba-approver.mjs";

const TOKEN = "device.access.token";
const PERSON = "0193f1c2-0000-7000-8000-000000000001";
const SUITE_CLIENT = "client-of-the-suite";

function listening(server) {
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve(`http://127.0.0.1:${server.address().port}`));
  });
}

/**
 * A fake administration interface: lists `waiting` (newest first) after
 * `listedEmpty` empty answers, and answers an approval or denial with
 * `answerStatus`. Records every request.
 */
async function fakeAdmin({ waiting = [], listedEmpty = 0, answerStatus = 200, listStatus = 200 } = {}) {
  const seen = [];
  let lists = 0;
  const server = createServer((request, response) => {
    let body = "";
    request.on("data", (chunk) => (body += chunk));
    request.on("end", () => {
      seen.push({
        method: request.method,
        path: request.url,
        authorization: request.headers["authorization"],
        body: body === "" ? null : JSON.parse(body),
      });
      response.setHeader("Content-Type", "application/json");
      if (request.method === "GET") {
        lists += 1;
        response.statusCode = listStatus;
        response.end(JSON.stringify(lists <= listedEmpty ? { items: [] } : { items: waiting }));
        return;
      }
      response.statusCode = answerStatus;
      response.end(
        JSON.stringify(
          answerStatus === 200
            ? { status: request.url.endsWith(":approve") ? "approved" : "denied" }
            : { code: "oauth.backchannel_assurance_not_allowed" },
        ),
      );
    });
  });
  const base = await listening(server);
  return { seen, base, server };
}

async function helperFor(admin, options = {}) {
  const answer = approverOf({
    admin: admin.base,
    accessToken: TOKEN,
    userId: PERSON,
    clientId: SUITE_CLIENT,
    waitMs: 1_000,
    pollMs: 20,
    ...options,
  });
  const server = approverServer(answer);
  return { base: await listening(server), server };
}

const request = (id, client) => ({ id, client_id: client, user_id: PERSON, status: "pending" });

test("approves the newest request of the suite's client through the operation, vouching multi-factor", async (t) => {
  const admin = await fakeAdmin({
    waiting: [request("r-other", "another-client"), request("r-new", SUITE_CLIENT), request("r-old", SUITE_CLIENT)],
  });
  const helper = await helperFor(admin);
  t.after(() => {
    admin.server.close();
    helper.server.close();
  });

  const answer = await fetch(`${helper.base}/ciba?auth_req_id=what-the-client-holds&action=allow`, { method: "POST" });
  assert.equal(answer.status, 200);
  assert.deepEqual(await answer.json(), { status: "approved" });
  assert.deepEqual(
    admin.seen.map(({ method, path }) => `${method} ${path}`),
    [`GET /users/${PERSON}/backchannel-authentication-requests`, "POST /backchannel-authentication-requests/r-new:approve"],
  );
  assert.ok(admin.seen.every((seen) => seen.authorization === `Bearer ${TOKEN}`));
  assert.deepEqual(admin.seen[1].body, { user_id: PERSON, assurance: "multi_factor" });
  // The identifier only the client holds never reaches Hodor.
  assert.ok(admin.seen.every((seen) => !JSON.stringify(seen).includes("what-the-client-holds")));
});

test("answers for each of the suite's clients when it has two, never for another", async (t) => {
  const admin = await fakeAdmin({
    waiting: [request("r-other", "another-client"), request("r-second", "second-client"), request("r-first", SUITE_CLIENT)],
  });
  const helper = await helperFor(admin, { clientId: `${SUITE_CLIENT},second-client` });
  t.after(() => {
    admin.server.close();
    helper.server.close();
  });

  const answer = await fetch(`${helper.base}/ciba?auth_req_id=x&action=allow`);
  assert.equal(answer.status, 200);
  assert.equal(admin.seen.at(-1).path, "/backchannel-authentication-requests/r-second:approve");
});

test("denies through the operation, also answering a GET", async (t) => {
  const admin = await fakeAdmin({ waiting: [request("r-1", SUITE_CLIENT)] });
  const helper = await helperFor(admin);
  t.after(() => {
    admin.server.close();
    helper.server.close();
  });

  const answer = await fetch(`${helper.base}/ciba?auth_req_id=x&action=deny`);
  assert.equal(answer.status, 200);
  assert.deepEqual(await answer.json(), { status: "denied" });
  assert.equal(admin.seen.at(-1).path, "/backchannel-authentication-requests/r-1:deny");
  assert.deepEqual(admin.seen.at(-1).body, { user_id: PERSON });
});

test("waits for the request to appear", async (t) => {
  const admin = await fakeAdmin({ waiting: [request("r-1", SUITE_CLIENT)], listedEmpty: 3 });
  const helper = await helperFor(admin);
  t.after(() => {
    admin.server.close();
    helper.server.close();
  });

  const answer = await fetch(`${helper.base}/ciba?auth_req_id=x&action=allow`);
  assert.equal(answer.status, 200);
  assert.equal(admin.seen.filter((seen) => seen.method === "GET").length, 4);
});

test("answers 502 when no request of the suite's client appears in time", async (t) => {
  const admin = await fakeAdmin({ waiting: [request("r-other", "another-client")] });
  const helper = await helperFor(admin, { waitMs: 100 });
  t.after(() => {
    admin.server.close();
    helper.server.close();
  });

  const answer = await fetch(`${helper.base}/ciba?auth_req_id=x&action=allow`);
  assert.equal(answer.status, 502);
  assert.ok(admin.seen.every((seen) => seen.method === "GET"), "nothing is answered");
});

test("answers 502 with what Hodor said when it refuses", async (t) => {
  const admin = await fakeAdmin({ waiting: [request("r-1", SUITE_CLIENT)], answerStatus: 422 });
  const helper = await helperFor(admin);
  t.after(() => {
    admin.server.close();
    helper.server.close();
  });

  const answer = await fetch(`${helper.base}/ciba?auth_req_id=x&action=allow`);
  assert.equal(answer.status, 502);
  const body = await answer.json();
  assert.equal(body.hodor.status, 422);
  assert.equal(body.hodor.body.code, "oauth.backchannel_assurance_not_allowed");
});

test("answers 502 when the token may not list", async (t) => {
  const admin = await fakeAdmin({ listStatus: 403 });
  const helper = await helperFor(admin);
  t.after(() => {
    admin.server.close();
    helper.server.close();
  });

  const answer = await fetch(`${helper.base}/ciba?auth_req_id=x&action=allow`);
  assert.equal(answer.status, 502);
  assert.equal((await answer.json()).hodor.status, 403);
});

test("refuses anything but an action of allow or deny with an identifier, asking Hodor nothing", async (t) => {
  const admin = await fakeAdmin({ waiting: [request("r-1", SUITE_CLIENT)] });
  const helper = await helperFor(admin);
  t.after(() => {
    admin.server.close();
    helper.server.close();
  });

  for (const path of ["/ciba?auth_req_id=x&action=maybe", "/ciba?action=allow", "/elsewhere?auth_req_id=x&action=allow"]) {
    const answer = await fetch(`${helper.base}${path}`);
    assert.ok(answer.status === 400 || answer.status === 404, path);
    await answer.body?.cancel();
  }
  assert.deepEqual(admin.seen, []);
});
