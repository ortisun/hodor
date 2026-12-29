// The conformance stack's authentication device service: the address the
// suite's backchannel authentication plans call as
// `automated_ciba_approval_url`, answered through the operations of
// Hodor's administration interface and nothing else.
// docs/operations/conformance.md, "The helper for backchannel
// authentication", is the human-maintained page; Decision 0100 says why.
//
//   node ciba-approver.mjs
//     Serves `GET` and `POST /ciba?auth_req_id=…&action=allow|deny` on
//     CIBA_APPROVER_PORT (8090 unless given), answering for the person
//     CIBA_USER_ID and the clients of CIBA_CLIENT_ID, one identifier or
//     several joined by commas, of the tenant whose
//     administration interface is HODOR_ADMIN_URL (such as
//     `http://hodor:8080/tenants/conformance/api/v1/administration`), with the access token
//     HODOR_DEVICE_SERVICE_TOKEN of a service account holding
//     `authentication_device_service`.
//
// It never sends `auth_req_id` to Hodor, which no operation takes: the
// plan runs one request at a time, so the newest request of its clients
// waiting for the person is the one the suite asks about. The FAPI-CIBA
// plan has two clients, the second for its tests of one client's request
// signed or redeemed by the other.
//
// Node's standard library only, so that it runs before `npm ci`.

import { createServer } from "node:http";
import { pathToFileURL } from "node:url";

/** What an approval vouches the person reached. */
export const VOUCHED_ASSURANCE = "multi_factor";

/**
 * Answers the request of `clientId`, one identifier or several joined by
 * commas, waiting for `userId`: `action` is
 * `allow` or `deny`. Waits up to `waitMs` for one to appear. Answers
 * `{ status, body }`, the status for the suite: `200` once Hodor answered
 * the request, `502` with what Hodor said otherwise.
 */
export function approverOf({ admin, accessToken, userId, clientId, waitMs = 10_000, pollMs = 250, fetch = globalThis.fetch }) {
  const call = async (method, path, body) => {
    const response = await fetch(`${admin}${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: "application/json",
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let parsed = null;
    try {
      parsed = await response.json();
    } catch {
      // No body, or not JSON: the status says enough.
    }
    return { status: response.status, body: parsed };
  };

  const clients = String(clientId).split(",").filter((id) => id !== "");
  const newestWaiting = async () => {
    const deadline = Date.now() + waitMs;
    for (;;) {
      const listed = await call("GET", `/users/${encodeURIComponent(userId)}/backchannel-authentication-requests`);
      if (listed.status !== 200) {
        return { failure: listed };
      }
      // Newest first, as the operation lists them.
      const found = (listed.body?.items ?? []).find((item) => clients.includes(item.client_id));
      if (found !== undefined) {
        return { request: found };
      }
      if (Date.now() >= deadline) {
        return { failure: { status: 404, body: { detail: "no request of the clients waits for the person" } } };
      }
      await new Promise((resolve) => setTimeout(resolve, pollMs));
    }
  };

  return async (action) => {
    const { request, failure } = await newestWaiting();
    if (failure !== undefined) {
      return { status: 502, body: { hodor: failure } };
    }
    const answered =
      action === "allow"
        ? await call("POST", `/backchannel-authentication-requests/${encodeURIComponent(request.id)}:approve`, {
            user_id: userId,
            assurance: VOUCHED_ASSURANCE,
          })
        : await call("POST", `/backchannel-authentication-requests/${encodeURIComponent(request.id)}:deny`, {
            user_id: userId,
          });
    return answered.status === 200
      ? { status: 200, body: { status: answered.body?.status ?? null } }
      : { status: 502, body: { hodor: answered } };
  };
}

/** The server of the address the suite calls, answering through `answer`. */
export function approverServer(answer) {
  return createServer(async (request, response) => {
    const send = (status, body) => {
      response.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      response.end(JSON.stringify(body));
    };
    const url = new URL(request.url ?? "/", "http://approver");
    if (url.pathname !== "/ciba" || (request.method !== "GET" && request.method !== "POST")) {
      send(404, { error: "not_found" });
      return;
    }
    const action = url.searchParams.get("action");
    if (!url.searchParams.get("auth_req_id") || (action !== "allow" && action !== "deny")) {
      send(400, { error: "auth_req_id and an action of allow or deny are needed" });
      return;
    }
    // The body, if any, says nothing the query does not.
    request.resume();
    try {
      const { status, body } = await answer(action);
      send(status, body);
    } catch (error) {
      send(502, { error: String(error) });
    }
  });
}

function required(name) {
  const value = process.env[name];
  if (!value) {
    throw new Error(`${name} is needed`);
  }
  return value;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const answer = approverOf({
    admin: required("HODOR_ADMIN_URL").replace(/\/$/, ""),
    accessToken: required("HODOR_DEVICE_SERVICE_TOKEN"),
    userId: required("CIBA_USER_ID"),
    clientId: required("CIBA_CLIENT_ID"),
  });
  const port = Number(process.env["CIBA_APPROVER_PORT"] ?? "8090");
  approverServer(answer).listen(port, () => {
    console.log(`answering backchannel authentication requests at :${port}/ciba`);
  });
}
