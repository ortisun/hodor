import { cleanup, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { en } from "./messages/en";
import { show } from "./showing";
import { empty, json, meBody, problem, tagged, WEBHOOKS } from "./testing";

afterEach(cleanup);

const STREAM = "0193f4a0-0000-7000-8000-0000000000a1";
const FAILING = "0193f4a0-0000-7000-8000-0000000000a2";

function alertsBody(more: Record<string, unknown> = {}) {
  return {
    security_contacts: ["security@acme.example"],
    alerts: [
      { alert: "administrator_role_given", severity: "high", event_type: "authorization.role_assigned", on: true },
      { alert: "key_revoked", severity: "high", event_type: "keys.version_revoked", on: true },
      { alert: "policy_published", severity: "medium", event_type: "authorization.policy_bundle_published", on: false },
      { alert: "break_glass_account_used", severity: "high", event_type: "identity.break_glass_account_used", on: true },
      { alert: "posture_worsened", severity: "medium", event_type: "tenant.posture_worsened", on: true },
    ],
    updated_at: "2026-12-04T10:00:00Z",
    ...more,
  };
}

function streamBody(more: Record<string, unknown> = {}) {
  return {
    id: STREAM,
    format: "syslog",
    address: "siem.acme.example:6514",
    description: "Our security event management system",
    certificate_authority: null,
    status: "delivering",
    place: 4210,
    attempts: 0,
    next_attempt_at: null,
    last_error: null,
    failing_since: null,
    last_delivered_at: "2026-12-04T09:30:02Z",
    secrets: [],
    created_at: "2026-12-01T10:00:00Z",
    updated_at: "2026-12-04T09:30:02Z",
    ...more,
  };
}

const failingBody = (more: Record<string, unknown> = {}) =>
  streamBody({
    id: FAILING,
    format: "json_lines",
    address: "https://siem.acme.example/hodor",
    description: null,
    status: "failing",
    attempts: 9,
    next_attempt_at: "2026-12-04T11:00:00Z",
    last_error: "http.unreachable: the address did not answer",
    failing_since: "2026-12-04T09:47:12Z",
    secrets: [{ created_at: "2026-12-01T10:00:00Z", expires_at: null }],
    ...more,
  });

describe("the security alerts screen", () => {
  it("shows the contacts and each alert, on or off, and offers no change without webhooks:write", async () => {
    show("/tenants/acme/console/alerts", {
      "GET /console/api/me": [json(200, meBody(["webhooks:read"]))],
      "GET /console/api/alerts": [tagged(200, alertsBody(), "alerts-1")],
    });
    expect(await screen.findByText("security@acme.example")).toBeTruthy();
    expect(screen.getByText(en.alertNames["policy_published"] as string)).toBeTruthy();
    expect(screen.getByText("authorization.role_assigned")).toBeTruthy();
    expect(screen.getAllByText(en.alertOn)).toHaveLength(4);
    expect(screen.getAllByText(en.alertOff)).toHaveLength(1);
    expect(screen.queryByRole("button", { name: en.changeAlerts })).toBeNull();
  });

  it("says that alerts reach only the endpoints and the audit log while the tenant has no contact", async () => {
    show("/tenants/acme/console/alerts", {
      "GET /console/api/me": [json(200, meBody(WEBHOOKS))],
      "GET /console/api/alerts": [tagged(200, alertsBody({ security_contacts: [], updated_at: null }), "alerts-1")],
    });
    expect(await screen.findByText(en.noSecurityContacts)).toBeTruthy();
    expect(screen.getByText(en.noSecurityContactsHint)).toBeTruthy();
  });

  it("replaces the contacts and the alerts turned off, with the tag of the read and the tenant's slug typed", async () => {
    const { sent, user } = show("/tenants/acme/console/alerts", {
      "GET /console/api/me": [json(200, meBody(WEBHOOKS))],
      "GET /console/api/alerts": [tagged(200, alertsBody(), "alerts-1")],
      "PUT /console/api/alerts": [
        tagged(
          200,
          alertsBody({ security_contacts: ["security@acme.example", "oncall@acme.example"] }),
          "alerts-2",
        ),
      ],
    });
    await user.click(await screen.findByRole("button", { name: en.changeAlerts }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.changeAlertsConsequence)).toBeTruthy();
    const contacts = within(dialog).getByLabelText(en.securityContactsLabel);
    await user.type(contacts, "\noncall@acme.example");
    await user.click(within(dialog).getByRole("switch", { name: en.alertNames["policy_published"] as string }));
    await user.click(within(dialog).getByRole("switch", { name: en.alertNames["key_revoked"] as string }));
    const save = within(dialog).getByRole("button", { name: en.saveAlerts });
    expect(save.getAttribute("aria-disabled")).toBe("true");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(save);
    expect(await screen.findByText("oncall@acme.example")).toBeTruthy();
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.body).toEqual({
      security_contacts: ["security@acme.example", "oncall@acme.example"],
      turned_off: ["key_revoked"],
    });
    expect(put?.ifMatch).toBe('"alerts-1"');
  });

  it("refuses more than ten contacts before asking", async () => {
    const { sent, user } = show("/tenants/acme/console/alerts", {
      "GET /console/api/me": [json(200, meBody(WEBHOOKS))],
      "GET /console/api/alerts": [tagged(200, alertsBody({ security_contacts: [] }), "alerts-1")],
    });
    await user.click(await screen.findByRole("button", { name: en.changeAlerts }));
    const dialog = await screen.findByRole("dialog");
    const eleven = Array.from({ length: 11 }, (_, index) => `team${index}@acme.example`).join("\n");
    await user.click(within(dialog).getByLabelText(en.securityContactsLabel));
    await user.paste(eleven);
    expect(within(dialog).getByText(en.securityContactsTooMany)).toBeTruthy();
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    expect(within(dialog).getByRole("button", { name: en.saveAlerts }).getAttribute("aria-disabled")).toBe("true");
    expect(sent.some((request) => request.method === "PUT")).toBe(false);
  });

  it("says a refused contact in words, and keeps what was typed", async () => {
    const { user } = show("/tenants/acme/console/alerts", {
      "GET /console/api/me": [json(200, meBody(WEBHOOKS))],
      "GET /console/api/alerts": [tagged(200, alertsBody(), "alerts-1")],
      "PUT /console/api/alerts": [problem(422, "webhooks.security_contacts_invalid")],
    });
    await user.click(await screen.findByRole("button", { name: en.changeAlerts }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText(en.securityContactsLabel), "\nnot an address");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(within(dialog).getByRole("button", { name: en.saveAlerts }));
    expect(
      await within(dialog).findByText(en.valueInvalid["webhooks.security_contacts_invalid"] as string),
    ).toBeTruthy();
    expect((within(dialog).getByLabelText(en.securityContactsLabel) as HTMLTextAreaElement).value).toContain(
      "not an address",
    );
  });
});

describe("the audit streams screens", () => {
  it("lists the streams, a failing one marked with since when", async () => {
    show("/tenants/acme/console/audit-streams", {
      "GET /console/api/me": [json(200, meBody(["webhooks:read"]))],
      "GET /console/api/audit-streams": [json(200, { items: [streamBody(), failingBody()] })],
    });
    expect(await screen.findByText("siem.acme.example:6514")).toBeTruthy();
    expect(screen.getByText(en.auditStreamStatus["delivering"] as string)).toBeTruthy();
    expect(screen.getByText(en.auditStreamStatus["failing"] as string)).toBeTruthy();
    expect(screen.getByText(en.auditStreamFormats["json_lines"] as string)).toBeTruthy();
    expect(screen.getAllByText("4210")).toHaveLength(2);
    expect(screen.queryByRole("button", { name: en.makeAuditStream })).toBeNull();
  });

  it("makes a syslog stream with its certificate authority, at level 2, and opens it without a secret", async () => {
    const { go, sent, user } = show("/tenants/acme/console/audit-streams", {
      "GET /console/api/me": [json(200, meBody(WEBHOOKS))],
      "GET /console/api/audit-streams": [json(200, { items: [] })],
      "POST /console/api/audit-streams": [json(201, { audit_stream: streamBody(), secret: null })],
    });
    await user.click(await screen.findByRole("button", { name: en.makeAuditStream }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.makeAuditStreamConsequence)).toBeTruthy();
    await user.type(within(dialog).getByLabelText(en.auditStreamAddressLabel), "siem.acme.example:6514");
    await user.type(
      within(dialog).getByLabelText(`${en.auditStreamAuthorityLabel} (${en.optional})`),
      "-----BEGIN CERTIFICATE-----",
    );
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(within(dialog).getByRole("button", { name: en.makeAuditStreamSubmit }));
    await waitFor(() => expect(go).toHaveBeenCalledWith({ name: "auditStream", id: STREAM }));
    expect(screen.queryByTestId("shown-once")).toBeNull();
    const made = sent.find((request) => request.method === "POST");
    expect(made?.body).toEqual({
      format: "syslog",
      address: "siem.acme.example:6514",
      certificate_authority: "-----BEGIN CERTIFICATE-----",
    });
    expect(made?.idempotencyKey).not.toBeNull();
  });

  it("shows the secret of a stream of JSON lines once, and sends no certificate authority with it", async () => {
    const { go, sent, user } = show("/tenants/acme/console/audit-streams", {
      "GET /console/api/me": [json(200, meBody(WEBHOOKS))],
      "GET /console/api/audit-streams": [json(200, { items: [] })],
      "POST /console/api/audit-streams": [json(201, { audit_stream: failingBody({ status: "delivering" }), secret: "whsec_stream" })],
    });
    await user.click(await screen.findByRole("button", { name: en.makeAuditStream }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("combobox", { name: en.auditStreamFormatLabel }));
    await user.click(await screen.findByRole("option", { name: en.auditStreamFormats["json_lines"] as string }));
    expect(within(dialog).queryByLabelText(`${en.auditStreamAuthorityLabel} (${en.optional})`)).toBeNull();
    await user.type(within(dialog).getByLabelText(en.auditStreamAddressLabel), "https://siem.acme.example/hodor");
    await user.type(within(dialog).getByLabelText(`${en.descriptionLabel} (${en.optional})`), "Ours");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(within(dialog).getByRole("button", { name: en.makeAuditStreamSubmit }));
    expect((await screen.findByTestId("shown-once")).textContent).toBe("whsec_stream");
    expect(sent.find((request) => request.method === "POST")?.body).toEqual({
      format: "json_lines",
      address: "https://siem.acme.example/hodor",
      description: "Ours",
    });
    expect(go).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: en.secretKept }));
    expect(go).toHaveBeenCalledWith({ name: "auditStream", id: FAILING });
    await waitFor(() => expect(screen.queryByText("whsec_stream")).toBeNull());
  });

  it("shows a failing stream with its last error, and tries it now with the tag of its read", async () => {
    const { sent, user } = show(`/tenants/acme/console/audit-streams/${FAILING}`, {
      "GET /console/api/me": [json(200, meBody(WEBHOOKS))],
      [`GET /console/api/audit-streams/${FAILING}`]: [tagged(200, failingBody(), "stream-1")],
      [`POST /console/api/audit-streams/${FAILING}:retry`]: [
        tagged(200, failingBody({ next_attempt_at: "2026-12-04T10:00:00Z" }), "stream-2"),
      ],
    });
    expect(await screen.findByText("http.unreachable: the address did not answer")).toBeTruthy();
    expect(screen.getByText(en.auditStreamFailingLead)).toBeTruthy();
    expect(screen.getByText("9")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.retryAuditStream }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.retryAuditStreamLead)).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: en.retryAuditStream }));
    expect((await screen.findAllByText(en.auditStreamRetried)).length).toBeGreaterThan(0);
    const retry = sent.find((request) => request.method === "POST");
    expect(retry?.path).toBe(`/console/api/audit-streams/${FAILING}:retry`);
    expect(retry?.ifMatch).toBe('"stream-1"');
  });

  it("rotates a stream's secret with an overlap, the new one shown once, and offers no rotation for syslog", async () => {
    const { sent, user } = show(`/tenants/acme/console/audit-streams/${FAILING}`, {
      "GET /console/api/me": [json(200, meBody(WEBHOOKS))],
      [`GET /console/api/audit-streams/${FAILING}`]: [tagged(200, failingBody(), "stream-1")],
      [`POST /console/api/audit-streams/${FAILING}:rotate-secret`]: [
        json(200, { audit_stream: failingBody(), secret: "whsec_rotated" }),
      ],
    });
    await user.click(await screen.findByRole("button", { name: en.rotateAuditStreamSecret }));
    const dialog = await screen.findByRole("dialog");
    const hours = within(dialog).getByLabelText(en.rotateOverlapLabel);
    await user.clear(hours);
    await user.type(hours, "12");
    await user.type(
      within(dialog).getByLabelText(en.typeToConfirm("https://siem.acme.example/hodor")),
      "https://siem.acme.example/hodor",
    );
    await user.click(within(dialog).getByRole("button", { name: en.rotateAuditStreamSecret }));
    expect((await screen.findByTestId("shown-once")).textContent).toBe("whsec_rotated");
    const rotate = sent.find((request) => request.method === "POST");
    expect(rotate?.body).toEqual({ overlap_hours: 12 });
    expect(rotate?.ifMatch).toBe('"stream-1"');
    cleanup();

    show(`/tenants/acme/console/audit-streams/${STREAM}`, {
      "GET /console/api/me": [json(200, meBody(WEBHOOKS))],
      [`GET /console/api/audit-streams/${STREAM}`]: [tagged(200, streamBody(), "stream-1")],
    });
    expect(await screen.findByText(en.auditStreamAuthorityNone)).toBeTruthy();
    expect(screen.getByRole("button", { name: en.retryAuditStream })).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.rotateAuditStreamSecret })).toBeNull();
  });

  it("removes a stream after its address is typed, and goes back to the list", async () => {
    const { go, sent, user } = show(`/tenants/acme/console/audit-streams/${STREAM}`, {
      "GET /console/api/me": [json(200, meBody(WEBHOOKS))],
      [`GET /console/api/audit-streams/${STREAM}`]: [tagged(200, streamBody(), "stream-1")],
      [`DELETE /console/api/audit-streams/${STREAM}`]: [empty(204)],
    });
    await user.click(await screen.findByRole("button", { name: en.removeAuditStream }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.removeAuditStreamValue)).toBeTruthy();
    const remove = within(dialog).getByRole("button", { name: en.removeAuditStream });
    expect(remove.getAttribute("aria-disabled")).toBe("true");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("siem.acme.example:6514")), "siem.acme.example:6514");
    await user.click(remove);
    await waitFor(() => expect(go).toHaveBeenCalledWith({ name: "auditStreams" }));
    expect(sent.find((request) => request.method === "DELETE")?.ifMatch).toBe('"stream-1"');
  });

  it("says a sixth stream is refused in words", async () => {
    const { user } = show("/tenants/acme/console/audit-streams", {
      "GET /console/api/me": [json(200, meBody(WEBHOOKS))],
      "GET /console/api/audit-streams": [json(200, { items: [streamBody()] })],
      "POST /console/api/audit-streams": [problem(409, "webhooks.too_many_audit_streams")],
    });
    await user.click(await screen.findByRole("button", { name: en.makeAuditStream }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText(en.auditStreamAddressLabel), "other.acme.example:6514");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(within(dialog).getByRole("button", { name: en.makeAuditStreamSubmit }));
    expect(
      await within(dialog).findByText(en.valueInvalid["webhooks.too_many_audit_streams"] as string),
    ).toBeTruthy();
  });
});
