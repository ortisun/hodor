import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { ACTIONS } from "./actions";
import { fill, NOT_IN_THE_CONSOLE, operationOf, READ_OF, READS } from "./operations";

/** Every operation of the administration interface's OpenAPI document, with what it says of it. */
function documented(): Map<string, { parameters: string[] }> {
  // The tests run from the console's folder.
  const path = resolve(process.cwd(), "../../crates/protocol-http/openapi/admin-v1.json");
  const document = JSON.parse(readFileSync(path, "utf8")) as {
    paths: Record<string, Record<string, { parameters?: { $ref?: string; name?: string }[] }>>;
  };
  const found = new Map<string, { parameters: string[] }>();
  for (const [template, methods] of Object.entries(document.paths)) {
    for (const [method, operation] of Object.entries(methods)) {
      if (!["get", "post", "put", "patch", "delete"].includes(method)) {
        continue;
      }
      found.set(`${method.toUpperCase()} ${template}`, {
        parameters: (operation.parameters ?? []).map((parameter) => parameter.$ref ?? parameter.name ?? ""),
      });
    }
  }
  return found;
}

/** The one read that is an action: it needs a recent sign-in, as a change of level 2 does. */
const EXPORT = "GET /audit-records/export";

const CHANGES: string[] = Object.values(ACTIONS).flatMap((action) => [...action.operations]);

describe("the catalog of the console", () => {
  const document = documented();

  it("names only operations of the interface", () => {
    for (const operation of [...CHANGES, ...READS, ...Object.keys(NOT_IN_THE_CONSOLE)]) {
      expect(document.has(operation), operation).toBe(true);
    }
  });

  it("leaves out only the operations that are not a tenant console's, or that a later issue brings", () => {
    for (const reason of Object.values(NOT_IN_THE_CONSOLE)) {
      expect(reason.startsWith("Not a tenant console's") || /^Issue-[0-9]+: /.test(reason), reason).toBe(true);
      // Issue-175 gives every operation of a tenant console a form or a read.
      expect(reason.startsWith("Issue-175"), reason).toBe(false);
    }
  });

  it("has a form, a read or a reason for every operation of the interface, and only one", () => {
    for (const operation of document.keys()) {
      const places = [
        CHANGES.includes(operation),
        (READS as readonly string[]).includes(operation),
        operation in NOT_IN_THE_CONSOLE,
      ].filter(Boolean).length;
      expect(places, operation).toBe(1);
    }
  });

  it("names each change of an action once", () => {
    expect(new Set(CHANGES).size).toBe(CHANGES.length);
    for (const operation of CHANGES) {
      // Exporting the audit log is the one action that reads (Decision 0120).
      expect(operation.startsWith("GET ") && operation !== EXPORT, operation).toBe(false);
    }
    for (const operation of READS) {
      expect(operation.startsWith("GET "), operation).toBe(true);
    }
  });

  it("knows the read of every change that takes If-Match, and that read is one it makes", () => {
    for (const operation of CHANGES) {
      const parameters = document.get(operation)?.parameters ?? [];
      const takesTag = parameters.some((parameter) => parameter.includes("IfMatch"));
      expect(operation in READ_OF, operation).toBe(takesTag);
    }
    for (const [operation, read] of Object.entries(READ_OF)) {
      expect(CHANGES, operation).toContain(operation);
      expect(READS as readonly string[], read).toContain(`GET ${read}`);
    }
  });

  it("sends an Idempotency-Key on every POST the document takes one on", () => {
    for (const operation of CHANGES.filter((change) => change.startsWith("POST "))) {
      const parameters = document.get(operation)?.parameters ?? [];
      expect(
        parameters.some((parameter) => parameter.includes("IdempotencyKey")),
        operation,
      ).toBe(true);
    }
  });
});

describe("operationOf", () => {
  it("finds the operation of a request, the most specific first, with its values", () => {
    expect(operationOf("POST", "/users/abc:suspend")).toEqual({
      operation: { method: "POST", template: "/users/{user_id}:suspend", read: "/users/{user_id}" },
      values: { user_id: "abc" },
    });
    expect(operationOf("PUT", "/resource-servers/r1/permissions/document:read")?.values).toEqual({
      resource_server_id: "r1",
      permission: "document:read",
    });
    expect(operationOf("POST", "/role-assignments:revoke")?.operation.template).toBe("/role-assignments:revoke");
    expect(operationOf("GET", "/users?limit=50")?.operation.template).toBe("/users");
    expect(operationOf("DELETE", "/users/abc/consents/c1")?.values).toEqual({ user_id: "abc", client_id: "c1" });
    expect(operationOf("DELETE", "/tenants/acme")).toBeNull();
  });

  it("fills a read with the values of the change", () => {
    const found = operationOf("DELETE", "/clients/c1/secrets/s1");
    expect(found?.operation.read).toBe("/clients/{client_id}");
    expect(fill(found?.operation.read ?? "", found?.values ?? {})).toBe("/clients/c1");
  });
});
