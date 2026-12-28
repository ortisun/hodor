// The protected resource of the FAPI 2.0 plans of client credentials whose
// tokens are bound to a certificate: a resource server of the harness, not
// of Hodor, which checks a token as a tenant's own resource server would.
// docs/operations/conformance.md, "The resource server of client
// credentials", is the human-maintained page; Decision 0114 says why.
//
//   node fapi-resource.mjs
//     Serves `GET` and `POST /fapi-resource/accounts`, with a body or
//     without, on FAPI_RESOURCE_PORT (8091 unless given). Introspects the
//     token of `Authorization: Bearer` at HODOR_INTROSPECTION_URL (such as
//     `http://hodor:8080/tenants/conformance-fapi/oauth2/introspect`) as the
//     client FAPI_RESOURCE_CLIENT_ID with the secret
//     FAPI_RESOURCE_CLIENT_SECRET, and compares the token's `cnf.x5t#S256`
//     with the certificate the web server in front forwarded in
//     `Client-Cert`, as RFC 9440 writes it.
//
// Node's standard library only, so that it runs before `npm ci`.

import { createHash, randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { pathToFileURL } from "node:url";

/** Where the resource answers. */
export const RESOURCE_PATH = "/fapi-resource/accounts";

const UUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

/**
 * The `x5t#S256` of the certificate in a `Client-Cert` header: the SHA-256
 * of its DER encoding, in base64url. `null` when the header names none, as
 * the web server writes `::` for a request that presented no certificate.
 */
export function thumbprintOf(clientCert) {
  const found = /^:([A-Za-z0-9+/=]+):$/.exec(String(clientCert ?? "").trim());
  if (found === null) {
    return null;
  }
  return createHash("sha256").update(Buffer.from(found[1], "base64")).digest("base64url");
}

/**
 * The `x-fapi-interaction-id` of an answer: the client's own when it sent
 * one UUID, in lower case, otherwise a new one.
 */
export function interactionIdOf(given) {
  return typeof given === "string" && UUID.test(given) ? given.toLowerCase() : randomUUID();
}

/**
 * The check of a request: answers `{ status, body, interactionId,
 * wwwAuthenticate }` for `{ authorization, clientCert, interactionId }`,
 * the request's headers.
 */
export function resourceOf({ introspectionUrl, clientId, clientSecret, fetch = globalThis.fetch }) {
  const basic = Buffer.from(`${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`).toString("base64");
  return async ({ authorization, clientCert, interactionId }) => {
    const id = interactionIdOf(interactionId);
    const refused = (description) => ({
      status: 401,
      body: { error: "invalid_token", error_description: description },
      interactionId: id,
      wwwAuthenticate: `Bearer error="invalid_token", error_description="${description}"`,
    });
    const token = /^Bearer\s+(\S+)$/i.exec(String(authorization ?? "").trim())?.[1];
    if (token === undefined) {
      return { ...refused("a bearer token is needed"), wwwAuthenticate: "Bearer" };
    }
    const response = await fetch(introspectionUrl, {
      method: "POST",
      headers: {
        Authorization: `Basic ${basic}`,
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      },
      body: new URLSearchParams({ token }).toString(),
    });
    if (response.status !== 200) {
      return { status: 502, body: { error: "introspection failed", status: response.status }, interactionId: id };
    }
    const told = await response.json();
    if (told.active !== true) {
      return refused("the token is not active");
    }
    const bound = told.cnf?.["x5t#S256"];
    if (typeof bound !== "string") {
      return refused("the token is not bound to a certificate");
    }
    const presented = thumbprintOf(clientCert);
    if (presented === null || presented !== bound) {
      return refused("the token is bound to another certificate");
    }
    return { status: 200, body: { client_id: told.client_id, scope: told.scope }, interactionId: id };
  };
}

/** The server of the resource, answering through `check`. */
export function resourceServer(check) {
  return createServer(async (request, response) => {
    const send = (status, body, headers = {}) => {
      response.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store", ...headers });
      response.end(JSON.stringify(body));
    };
    const { pathname } = new URL(request.url ?? "/", "http://resource");
    if (pathname !== RESOURCE_PATH) {
      send(404, { error: "not_found" });
      return;
    }
    if (request.method !== "GET" && request.method !== "POST") {
      send(405, { error: "method_not_allowed" }, { Allow: "GET, POST" });
      return;
    }
    // A body, if any, is not read: the suite sends one only with DPoP.
    request.resume();
    try {
      const result = await check({
        authorization: request.headers["authorization"],
        clientCert: request.headers["client-cert"],
        interactionId: request.headers["x-fapi-interaction-id"],
      });
      send(result.status, result.body, {
        "x-fapi-interaction-id": result.interactionId,
        ...(result.wwwAuthenticate === undefined ? {} : { "WWW-Authenticate": result.wwwAuthenticate }),
      });
    } catch (error) {
      send(502, { error: String(error) }, { "x-fapi-interaction-id": interactionIdOf(undefined) });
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
  const check = resourceOf({
    introspectionUrl: required("HODOR_INTROSPECTION_URL"),
    clientId: required("FAPI_RESOURCE_CLIENT_ID"),
    clientSecret: required("FAPI_RESOURCE_CLIENT_SECRET"),
  });
  const port = Number(process.env["FAPI_RESOURCE_PORT"] ?? "8091");
  resourceServer(check).listen(port, () => {
    console.log(`answering the FAPI resource at :${port}${RESOURCE_PATH}`);
  });
}
