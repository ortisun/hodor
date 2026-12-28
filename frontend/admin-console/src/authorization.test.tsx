import { cleanup, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { en } from "./messages/en";
import { show } from "./showing";
import {
  ACME,
  ANA,
  applicationBody,
  BILLING,
  empty,
  FINANCE,
  json,
  meBody,
  namedBody,
  problem,
  tagged,
  userBody,
} from "./testing";

afterEach(cleanup);

const PAYROLL = "https://payroll.example.com";
const SERVER = "0193f1c2-0000-7000-8000-0000000000d1";
const ENTRY = "0193f3a1-0000-7000-8000-000000000071";
const BASE = `/console/api/resource-servers/${SERVER}`;
const READS = ["applications:read", "roles:read", "bindings:read", "access-entries:read"];
const WRITES = [...READS, "applications:write", "roles:write", "bindings:write", "access-entries:write"];

const serverBody = {
  id: SERVER,
  application_id: BILLING,
  audience: PAYROLL,
  name: "Payroll",
  scopes: [],
  created_at: "2026-11-22T14:03:11Z",
  updated_at: "2026-11-22T14:03:11Z",
};
const approver = {
  namespace: PAYROLL,
  name: "approver",
  description: "Approves invoices",
  permissions: [{ name: "invoice:approve", condition: "resource.attributes.amount <= 1000" }],
  includes: [{ namespace: PAYROLL, name: "clerk" }],
  created_at: "2026-11-22T14:03:11Z",
  updated_at: "2026-11-22T14:03:11Z",
};
const otherRole = { ...approver, namespace: "https://other.example.com", name: "reader", includes: [] };
const permission = { namespace: PAYROLL, name: "invoice:approve", description: "Approve an invoice" };
const bindingBody = {
  namespace: PAYROLL,
  engine: "native",
  time_limit_milliseconds: 200,
  sensitive: false,
  fail_open_actions: [],
  trust_asserted: false,
  created_at: "2026-11-22T14:03:11Z",
  updated_at: "2026-11-22T14:03:11Z",
};
const entryBody = {
  id: ENTRY,
  namespace: PAYROLL,
  permission: "invoice:approve",
  resource_kind: "invoice",
  resource_id: "i-42",
  principal: { kind: "group", id: FINANCE },
  granted_at: "2026-11-22T14:03:11Z",
};
const assignment = {
  principal: { kind: "user", id: ANA },
  role: { namespace: PAYROLL, name: "approver" },
  organization_id: ACME,
  assigned_at: "2026-11-22T14:03:11Z",
};

/** The page of the resource server, answered once; `more` adds or replaces answers. */
function page(permissions: string[], more: Record<string, Response[]> = {}) {
  return {
    "GET /console/api/me": [json(200, meBody(permissions))],
    [`GET ${BASE}`]: [tagged(200, serverBody, "server-1")],
    [`GET ${BASE}/permissions`]: [json(200, { items: [permission] })],
    "GET /console/api/roles": [json(200, { items: [approver, otherRole] })],
    [`GET ${BASE}/binding`]: [tagged(200, bindingBody, "binding-1")],
    [`GET ${BASE}/access-entries?limit=50`]: [json(200, { items: [entryBody] })],
    [`GET ${BASE}/authorization-details-types`]: [json(200, { items: [] })],
    ...more,
  };
}

describe("the page of a resource server", () => {
  it("shows its permissions, its roles, its engine and its access control list, and an auditor changes nothing", async () => {
    show(`/tenants/acme/console/resource-servers/${SERVER}`, page(READS));
    expect(await screen.findByRole("heading", { name: "Payroll" })).toBeTruthy();
    expect(await screen.findByText("Approve an invoice")).toBeTruthy();
    expect(await screen.findByText("approver")).toBeTruthy();
    // A role of another resource server is not this page's.
    expect(screen.queryByText("reader")).toBeNull();
    expect(await screen.findByText(en.engines["native"] ?? "")).toBeTruthy();
    expect(await screen.findByText("i-42")).toBeTruthy();
    for (const button of [en.declarePermission, en.defineRole, en.changeBinding, en.grantAccess, en.remove]) {
      expect(screen.queryByRole("button", { name: button })).toBeNull();
    }
  });

  it("declares a permission, and removes one only with its name typed", async () => {
    const { sent, user } = show(
      `/tenants/acme/console/resource-servers/${SERVER}`,
      page(WRITES, {
        [`PUT ${BASE}/permissions/invoice%3Apay`]: [
          problem(422, "authorization.permission_invalid"),
          json(200, { namespace: PAYROLL, name: "invoice:pay", description: "Pay" }),
        ],
        [`GET ${BASE}/permissions`]: [
          json(200, { items: [permission] }),
          json(200, { items: [permission] }),
          json(200, { items: [] }),
        ],
        [`DELETE ${BASE}/permissions/invoice%3Aapprove`]: [empty(204)],
      }),
    );
    await user.click(await screen.findByRole("button", { name: en.declarePermission }));
    let dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText(en.permissionNameLabel), "invoice:pay");
    await user.type(within(dialog).getByLabelText(en.permissionDescriptionLabel), "Pay");
    await user.click(within(dialog).getByRole("button", { name: en.declare }));
    expect(
      await within(dialog).findByText(en.valueInvalid["authorization.permission_invalid"] ?? ""),
    ).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: en.declare }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "PUT")?.body).toEqual({ description: "Pay" });

    const permissions = screen.getByRole("region", { name: en.permissionsTitle });
    await user.click(within(permissions).getByRole("button", { name: en.remove }));
    dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.level(2), { exact: false })).toBeTruthy();
    const remove = within(dialog).getByRole("button", { name: en.removeThePermission });
    expect(remove.getAttribute("aria-disabled")).toBe("true");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("invoice:approve")), "invoice:approve");
    await user.click(remove);
    expect(await screen.findByText(en.noPermissions)).toBeTruthy();
    expect(sent.some((request) => request.method === "DELETE")).toBe(true);
  });

  it("changes a role from what it reads when the form opens, with that read's tag, and defines a new one", async () => {
    const { sent, user } = show(
      `/tenants/acme/console/resource-servers/${SERVER}`,
      page(WRITES, {
        [`GET ${BASE}/roles/approver`]: [tagged(200, approver, "approver-1")],
        [`PUT ${BASE}/roles/approver`]: [problem(412, "request.precondition_failed"), json(200, approver)],
        [`PUT ${BASE}/roles/clerk`]: [json(200, { ...approver, name: "clerk", includes: [] })],
        "GET /console/api/roles": [
          json(200, { items: [approver] }),
          json(200, { items: [approver] }),
          json(200, { items: [approver] }),
        ],
      }),
    );
    const roles = await screen.findByRole("region", { name: en.rolesOfServerTitle });
    await user.click(await within(roles).findByRole("button", { name: en.editRole }));
    let dialog = await screen.findByRole("dialog");
    const named = within(dialog).getByLabelText(en.roleNameLabel) as HTMLInputElement;
    expect(named.disabled || named.getAttribute("aria-disabled") === "true").toBe(true);
    expect((within(dialog).getByLabelText(en.roleIncludesLabel) as HTMLTextAreaElement).value).toBe(`${PAYROLL}#clerk`);
    await user.click(within(dialog).getByRole("button", { name: en.saveRole }));
    // Someone changed it since: nothing changed, and the latest is offered.
    expect(await within(dialog).findByText(en.changedSinceOpened)).toBeTruthy();
    expect(sent.find((request) => request.method === "PUT")?.ifMatch).toBe('"approver-1"');
    await user.click(within(dialog).getByRole("button", { name: en.showLatest }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    await user.click(within(roles).getByRole("button", { name: en.defineRole }));
    dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText(en.roleNameLabel), "clerk");
    await user.type(within(dialog).getByLabelText(en.rolePermissionsLabel), "invoice:read");
    await user.type(within(dialog).getByLabelText(en.roleIncludesLabel), "not a reference");
    await user.click(within(dialog).getByRole("button", { name: en.saveRole }));
    expect(await within(dialog).findByText(en.roleIncludesInvalid("not a reference"))).toBeTruthy();
    await user.clear(within(dialog).getByLabelText(en.roleIncludesLabel));
    await user.click(within(dialog).getByRole("button", { name: en.saveRole }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const defined = sent.filter((request) => request.method === "PUT").at(-1);
    expect(defined?.path).toBe(`${BASE}/roles/clerk`);
    expect(defined?.body).toEqual({ description: "", permissions: [{ name: "invoice:read" }], includes: [] });
  });

  it("removes a role only with its name typed", async () => {
    const { sent, user } = show(
      `/tenants/acme/console/resource-servers/${SERVER}`,
      page(WRITES, {
        [`DELETE ${BASE}/roles/approver`]: [problem(409, "authorization.role_in_use"), empty(204)],
        "GET /console/api/roles": [json(200, { items: [approver] }), json(200, { items: [] })],
      }),
    );
    const roles = await screen.findByRole("region", { name: en.rolesOfServerTitle });
    await user.click(await within(roles).findByRole("button", { name: en.remove }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("approver")), "approver");
    await user.click(within(dialog).getByRole("button", { name: en.removeTheRole }));
    expect(await within(dialog).findByText(en.valueInvalid["authorization.role_in_use"] ?? "")).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: en.removeTheRole }));
    expect(await within(roles).findByText(en.noRolesOfServer)).toBeTruthy();
    expect(sent.filter((request) => request.method === "DELETE")).toHaveLength(2);
  });

  it("binds to an engine, warning of actions that fail open, and removes the binding with the audience typed", async () => {
    const opa = { ...bindingBody, engine: "open_policy_agent", time_limit_milliseconds: 300, fail_open_actions: ["read"] };
    const { sent, user } = show(
      `/tenants/acme/console/resource-servers/${SERVER}`,
      page(WRITES, {
        [`PUT ${BASE}/binding`]: [tagged(200, opa, "binding-2")],
        [`DELETE ${BASE}/binding`]: [empty(204)],
      }),
    );
    const engine = await screen.findByRole("region", { name: en.bindingSectionTitle });
    await user.click(await within(engine).findByRole("button", { name: en.changeBinding }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("radio", { name: en.engines["open_policy_agent"] ?? "" }));
    const limit = within(dialog).getByLabelText(en.timeLimitLabel);
    await user.clear(limit);
    await user.type(limit, "9000");
    expect(within(dialog).queryByText(en.failOpenWarning)).toBeNull();
    await user.type(within(dialog).getByLabelText(en.failOpenLabel), "read");
    expect(within(dialog).getByText(en.failOpenWarning)).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: en.saveBinding }));
    // Out of range: said before the server is asked.
    expect(await within(dialog).findByText(en.timeLimitOutOfRange)).toBeTruthy();
    expect(sent.some((request) => request.method === "PUT")).toBe(false);
    await user.clear(limit);
    await user.type(limit, "300");
    await user.click(within(dialog).getByRole("button", { name: en.saveBinding }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.ifMatch).toBe('"binding-1"');
    expect(put?.body).toEqual({
      engine: "open_policy_agent",
      time_limit_milliseconds: 300,
      sensitive: false,
      fail_open_actions: ["read"],
      trust_asserted: false,
    });
    expect(await within(engine).findByText(en.engines["open_policy_agent"] ?? "")).toBeTruthy();

    await user.click(within(engine).getByRole("button", { name: en.unbind }));
    const confirm = await screen.findByRole("dialog");
    await user.type(within(confirm).getByLabelText(en.typeToConfirm(PAYROLL)), PAYROLL);
    await user.click(within(confirm).getByRole("button", { name: en.unbind }));
    expect(await within(engine).findByText(en.notBound)).toBeTruthy();
    expect(sent.find((request) => request.method === "DELETE")?.ifMatch).toBe('"binding-2"');
  });

  it("says a resource server is not bound, and binds it", async () => {
    const { user } = show(
      `/tenants/acme/console/resource-servers/${SERVER}`,
      page(WRITES, {
        [`GET ${BASE}/binding`]: [problem(404, "authorization.binding_not_found")],
        [`PUT ${BASE}/binding`]: [tagged(200, bindingBody, "binding-1")],
      }),
    );
    const engine = await screen.findByRole("region", { name: en.bindingSectionTitle });
    expect(await within(engine).findByText(en.notBound)).toBeTruthy();
    await user.click(within(engine).getByRole("button", { name: en.bindToEngine }));
    const dialog = await screen.findByRole("dialog");
    expect((within(dialog).getByLabelText(en.timeLimitLabel) as HTMLInputElement).value).toBe("200");
    await user.click(within(dialog).getByRole("button", { name: en.saveBinding }));
    expect(await within(engine).findByText(en.engines["native"] ?? "")).toBeTruthy();
  });

  it("grants access to one resource, filters the list, loads more, and removes an entry after reading it", async () => {
    const granted = { ...entryBody, id: "0193f3a1-0000-7000-8000-000000000072", resource_id: "i-43" };
    const { sent, user } = show(
      `/tenants/acme/console/resource-servers/${SERVER}`,
      page(WRITES, {
        [`GET ${BASE}/access-entries?limit=50`]: [
          json(200, { items: [entryBody], next_cursor: "1" }),
          json(200, { items: [entryBody, granted] }),
        ],
        [`GET ${BASE}/permissions`]: [json(200, { items: [permission] }), json(200, { items: [permission] })],
        [`GET ${BASE}/access-entries?limit=50&cursor=1`]: [json(200, { items: [granted] })],
        [`GET ${BASE}/access-entries?limit=50&resource_id=i-42&principal_kind=group&principal_id=${FINANCE}`]: [
          json(200, { items: [entryBody] }),
          json(200, { items: [] }),
        ],
        [`POST ${BASE}/access-entries`]: [json(201, granted)],
        [`GET /console/api/access-entries/${ENTRY}`]: [tagged(200, entryBody, "entry-1")],
        [`DELETE /console/api/access-entries/${ENTRY}`]: [empty(204)],
      }),
    );
    const list = await screen.findByRole("region", { name: en.accessListTitle });
    await user.click(await within(list).findByRole("button", { name: en.loadMore }));
    expect(await within(list).findByText("i-43")).toBeTruthy();

    await user.click(within(list).getByRole("button", { name: en.grantAccess }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText(en.resourceIdentifierLabel), "i-43");
    await user.click(within(dialog).getByRole("radio", { name: en.principalKinds["group"] ?? "" }));
    await user.type(within(dialog).getByLabelText(en.principalIdentifierLabel), FINANCE);
    await user.click(within(dialog).getByRole("button", { name: en.grantAccess }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const post = sent.find((request) => request.method === "POST");
    expect(post?.body).toEqual({
      permission: "invoice:approve",
      resource_id: "i-43",
      principal: { kind: "group", id: FINANCE },
    });
    expect(post?.idempotencyKey).not.toBeNull();

    await user.type(within(list).getByLabelText(en.resourceIdentifierLabel), "i-42");
    await user.click(within(list).getByRole("radio", { name: en.principalKinds["group"] ?? "" }));
    await user.type(within(list).getByLabelText(en.principalIdentifierLabel), FINANCE);
    await user.click(within(list).getByRole("button", { name: en.filterEntries }));
    await waitFor(() => expect(within(list).queryByText("i-43")).toBeNull());

    await user.click(within(list).getByRole("button", { name: en.remove }));
    const confirm = await screen.findByRole("dialog");
    expect(within(confirm).getByText("invoice:approve")).toBeTruthy();
    await user.click(within(confirm).getByRole("button", { name: en.removeTheEntry }));
    expect(await within(list).findByText(en.noAccessEntries)).toBeTruthy();
    expect(sent.find((request) => request.method === "DELETE")?.ifMatch).toBe('"entry-1"');
  });
});

describe("giving a role", () => {
  it("is offered on the roles screen, with each resource server a link to its page", async () => {
    const { go, sent, user } = show("/tenants/acme/console/authorization", {
      "GET /console/api/me": [json(200, meBody([...WRITES, "applications:read"]))],
      "GET /console/api/roles": [json(200, { items: [approver] }), json(200, { items: [approver] })],
      "GET /console/api/resource-servers": [json(200, { items: [serverBody] })],
      "GET /console/api/bindings": [json(200, { items: [] })],
      "GET /console/api/applications?limit=100": [json(200, { items: [applicationBody()] })],
      "POST /console/api/role-assignments": [problem(422, "authorization.validity_invalid"), json(201, assignment)],
      "GET /console/api/users?search=ana&limit=10": [
        json(200, { items: [userBody(ANA, "ana@example.com", { display_name: "Ana Lima" })] }),
      ],
    });
    const link = await screen.findByRole("link", { name: PAYROLL });
    expect(link.getAttribute("href")).toBe(`/tenants/acme/console/resource-servers/${SERVER}`);
    await user.click(link);
    expect(go).toHaveBeenCalledWith({ name: "resourceServer", id: SERVER });

    await user.click(screen.getByRole("button", { name: en.giveRole }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.level(3), { exact: false })).toBeTruthy();
    expect(within(dialog).getByText(en.giveRoleNotice)).toBeTruthy();
    // A client is named by its identifier, and an identifier that is not one is said.
    await user.click(within(dialog).getByRole("radio", { name: en.principalKinds["client"] ?? "" }));
    await user.type(within(dialog).getByLabelText(en.principalIdentifierLabel), "web");
    expect(await within(dialog).findByText(en.notAnIdentifier)).toBeTruthy();
    // A person is chosen by name.
    await user.click(within(dialog).getByRole("radio", { name: en.principalKinds["user"] ?? "" }));
    await user.type(within(dialog).getByRole("combobox", { name: en.principalUserLabel }), "ana");
    await user.click(await screen.findByRole("option", { name: "Ana Lima (ana@example.com)" }));
    await user.click(within(dialog).getByRole("radio", { name: en.oneApplicationChoice }));
    await user.type(within(dialog).getByLabelText(en.columnUntil), "2027-01-31T18:00:00Z");
    const give = within(dialog).getByRole("button", { name: en.giveTheRole });
    expect(give.getAttribute("aria-disabled")).toBe("true");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("approver")), "approver");
    await user.click(give);
    expect(await within(dialog).findByText(en.valueInvalid["authorization.validity_invalid"] ?? "")).toBeTruthy();
    await user.click(give);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const posts = sent.filter((request) => request.method === "POST");
    expect(posts.at(-1)?.body).toEqual({
      principal: { kind: "user", id: ANA },
      role: { namespace: PAYROLL, name: "approver" },
      application_id: BILLING,
      valid_until: "2027-01-31T18:00:00.000Z",
    });
    // Each try is a new action, with its own key.
    expect(posts[0]?.idempotencyKey).not.toBe(posts[1]?.idempotencyKey);
  });

  it("warns that a role of hodor:admin makes an administrator", async () => {
    const admin = { ...approver, namespace: "hodor:admin", name: "tenant_auditor", includes: [] };
    const { user } = show("/tenants/acme/console/authorization", {
      "GET /console/api/me": [json(200, meBody(WRITES))],
      "GET /console/api/roles": [json(200, { items: [approver] }), json(200, { items: [approver, admin] })],
      "GET /console/api/resource-servers": [json(200, { items: [serverBody] })],
      "GET /console/api/bindings": [json(200, { items: [] })],
    });
    await user.click(await screen.findByRole("button", { name: en.giveRole }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByText(en.giveAdministratorRoleNotice)).toBeNull();
    await user.click(await within(dialog).findByRole("combobox", { name: en.roleChoiceLabel }));
    await user.click(await screen.findByRole("option", { name: en.roleChoice("tenant_auditor", "hodor:admin") }));
    expect(within(dialog).getByText(en.giveAdministratorRoleNotice)).toBeTruthy();
  });

  it("is offered on a group's page, for the group, and its roles show where they apply", async () => {
    const held = { ...assignment, principal: { kind: "group", id: FINANCE } };
    const { sent, user } = show(`/tenants/acme/console/groups/${FINANCE}`, {
      "GET /console/api/me": [json(200, meBody(["groups:read", "roles:read", "roles:write"]))],
      [`GET /console/api/groups/${FINANCE}`]: [json(200, namedBody(FINANCE, "finance"))],
      [`GET /console/api/groups/${FINANCE}/members?limit=50`]: [json(200, { items: [] })],
      [`GET /console/api/groups/${FINANCE}/role-assignments`]: [
        json(200, { items: [held] }),
        json(200, { items: [held, { ...held, organization_id: undefined }] }),
      ],
      "GET /console/api/roles": [json(200, { items: [approver] })],
      "POST /console/api/role-assignments": [json(201, held)],
    });
    expect(await screen.findByText(en.oneOrganization(ACME))).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.giveRole }));
    const dialog = await screen.findByRole("dialog");
    // The principal is the group: neither its kind nor its identifier is asked.
    expect(within(dialog).queryByLabelText(en.principalIdentifierLabel)).toBeNull();
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("approver")), "approver");
    await user.click(within(dialog).getByRole("button", { name: en.giveTheRole }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "POST")?.body).toEqual({
      principal: { kind: "group", id: FINANCE },
      role: { namespace: PAYROLL, name: "approver" },
    });
    expect(await screen.findByText(en.wholeTenant)).toBeTruthy();
  });
});

describe("the page of an application", () => {
  it("links its resource server to the page of its permissions and roles, for those who may read them", async () => {
    const { go, user } = show(`/tenants/acme/console/applications/${BILLING}`, {
      "GET /console/api/me": [json(200, meBody(READS))],
      [`GET /console/api/applications/${BILLING}`]: [json(200, applicationBody())],
      [`GET /console/api/applications/${BILLING}/clients`]: [json(200, { items: [] })],
      "GET /console/api/resource-servers": [json(200, { items: [serverBody] })],
    });
    await user.click(await screen.findByRole("link", { name: en.openResourceServer }));
    expect(go).toHaveBeenCalledWith({ name: "resourceServer", id: SERVER });
  });

  it("shows no link to someone who may not read roles", async () => {
    show(`/tenants/acme/console/applications/${BILLING}`, {
      "GET /console/api/me": [json(200, meBody(["applications:read"]))],
      [`GET /console/api/applications/${BILLING}`]: [json(200, applicationBody())],
      [`GET /console/api/applications/${BILLING}/clients`]: [json(200, { items: [] })],
      "GET /console/api/resource-servers": [json(200, { items: [serverBody] })],
    });
    expect(await screen.findByText("Payroll")).toBeTruthy();
    expect(screen.queryByRole("link", { name: en.openResourceServer })).toBeNull();
  });
});
