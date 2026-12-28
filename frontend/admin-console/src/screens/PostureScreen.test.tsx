import { cleanup, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { en } from "../messages/en";
import { show } from "../showing";
import { ANA, BIA, BILLING, empty, json, meBody, problem, type scripted, userBody, WEB } from "../testing";

afterEach(cleanup);

const ACCEPTANCE = "0193f3aa-0000-7000-8000-000000000071";
const TENANT = "0193f3ab-0000-7000-8000-000000000072";

/** Who may read the posture, open what its findings name, and accept or withdraw. */
const ADMINISTRATOR = ["users:read", "audit:read", "applications:read", "identity-providers:read", "posture:write"];

const postureBody = (score = 70, accepted = 1) => ({
  score,
  computed_at: "2026-12-04T10:15:02Z",
  findings: { high: 1, medium: 1, low: 0, accepted },
  checks: [{ check: "administrator_without_phishing_resistant_factor", severity: "high", findings: 1, accepted: 0 }],
  trend: [
    { day: "2026-11-05", score: 60 },
    { day: "2026-12-04", score },
  ],
});

const unprotected = {
  check: "administrator_without_phishing_resistant_factor",
  severity: "high",
  summary: "An administrator who signs in without a security key or a passkey can be phished",
  object: { type: "user", id: BIA, name: "bia@example.com" },
  detail: { roles: ["tenant_administrator"] },
  set_by: null,
  since: "2026-11-20T10:00:00Z",
  accepted: null,
};

const marked = {
  check: "client_marked_for_browser_access_tokens",
  severity: "medium",
  summary: "The client may receive access tokens through the browser",
  object: { type: "client", id: WEB, application_id: BILLING, name: "Billing web site" },
  detail: { scopes: ["invoices:read"] },
  set_by: { kind: "system", id: null },
  since: "2026-11-27T10:12:00Z",
  accepted: {
    id: ACCEPTANCE,
    reason: "The billing page is retired in January",
    accepted_by: { kind: "user", id: ANA },
    accepted_at: "2026-12-04T10:20:00Z",
    expires_at: "2026-12-11T10:20:00Z",
  },
};

const weakPasswords = {
  check: "password_policy_below_baseline",
  severity: "medium",
  summary: "Short passwords, or passwords found in breach lists, are guessed",
  object: { type: "tenant", id: TENANT, name: "acme" },
  detail: { settings: ["min_length"] },
  set_by: null,
  since: null,
  accepted: null,
};

const hours = (total: number) => [...Array.from({ length: 24 }, () => 0), total];

const signalsBody = {
  from: "2026-12-03T10:00:00Z",
  until: "2026-12-04T10:15:02Z",
  signals: [
    { signal: "sign_ins_succeeded", total: 300, hours: hours(300) },
    { signal: "sign_ins_failed", total: 100, hours: hours(100) },
    { signal: "lockouts", total: 2, hours: hours(2) },
    { signal: "step_ups", total: 7, hours: hours(7) },
    { signal: "refresh_token_reuse", total: 1, hours: hours(1) },
    { signal: "authorization_denials", total: 31, hours: hours(31) },
  ],
};

const suspension = {
  sequence: 42,
  action: "identity.user_suspended",
  occurred_at: "2026-12-04T09:03:11.482913Z",
  recorded_at: "2026-12-04T09:03:11.731002Z",
  actor: { kind: "user", id: ANA },
  correlation_id: "0193f1d0-0000-7000-8000-000000000009",
  details: { user_id: BIA, reason: "left the company" },
  previous_hash: "9a41",
  hash: "c07e",
};

/** The answers of the screen when it opens, and of the posture and findings read again after a change. */
function opened(permissions = ADMINISTRATOR, more: Parameters<typeof scripted>[0] = {}) {
  return {
    "GET /console/api/me": [json(200, meBody(permissions))],
    "GET /console/api/posture": [json(200, postureBody()), json(200, postureBody(50, 0))],
    "GET /console/api/posture/findings": [
      json(200, { items: [unprotected, marked, weakPasswords] }),
      json(200, { items: [unprotected, { ...marked, accepted: null }, weakPasswords] }),
    ],
    "GET /console/api/posture/signals": [json(200, signalsBody)],
    "GET /console/api/posture/changes": [json(200, { items: [suspension] })],
    [`GET /console/api/users/${ANA}`]: [json(200, userBody(ANA, "ana@example.com", { display_name: "Ana Lima" }))],
    ...more,
  };
}

function rowOf(check: string): HTMLElement {
  const row = screen.getByText(en.postureChecks[check] ?? check).closest("li");
  if (row === null) {
    throw new Error(`no finding of ${check}`);
  }
  return row;
}

describe("the security posture", () => {
  it("is where the console starts for whoever may read the audit log", async () => {
    const { go } = show("/tenants/acme/console", { "GET /console/api/me": [json(200, meBody(["audit:read"], ["tenant_auditor"]))] });
    await waitFor(() => expect(go).toHaveBeenCalledWith({ name: "posture" }));
    expect(screen.getByRole("link", { name: en.posture }).getAttribute("href")).toBe("/tenants/acme/console/posture");
  });

  it("is not where the console starts for whoever may not read the audit log", async () => {
    const { go } = show("/tenants/acme/console", {
      "GET /console/api/me": [json(200, meBody(["users:read"]))],
      "GET /console/api/users?limit=50": [json(200, { items: [] })],
    });
    await waitFor(() => expect(go).toHaveBeenCalledWith({ name: "users" }));
    expect(go).not.toHaveBeenCalledWith({ name: "posture" });
    expect(screen.queryByRole("link", { name: en.posture })).toBeNull();
  });

  it("shows the score with its trend, the findings with their objects and acceptances, the signals and the changes", async () => {
    show("/tenants/acme/console/posture", opened());
    expect(await screen.findByRole("img", { name: en.postureScoreOf(70) })).toBeTruthy();
    expect(screen.getByText(en.postureTrendSummary(60, "Nov 5, 2026", 70))).toBeTruthy();
    const counts = screen.getByRole("list", { name: en.postureCounts });
    expect(within(counts).getByText(en.severities["high"] ?? "")).toBeTruthy();

    // High first, as the server orders them; severity in words, not only in color.
    const unprotectedRow = await waitFor(() => rowOf("administrator_without_phishing_resistant_factor"));
    expect(within(unprotectedRow).getByText(en.severities["high"] ?? "")).toBeTruthy();
    expect(within(unprotectedRow).getByText(unprotected.summary)).toBeTruthy();
    expect(within(unprotectedRow).getByRole("link", { name: "bia@example.com" }).getAttribute("href")).toBe(
      `/tenants/acme/console/users/${BIA}`,
    );
    expect(unprotectedRow.className).not.toContain("accepted");

    const markedRow = rowOf("client_marked_for_browser_access_tokens");
    expect(markedRow.className).toContain("console-finding--accepted");
    expect(within(markedRow).getByText(marked.accepted.reason)).toBeTruthy();
    expect(within(markedRow).getByText(/^Accepted until/)).toBeTruthy();
    expect(within(markedRow).getByText(en.actorSystem)).toBeTruthy();
    expect(within(markedRow).getByRole("link", { name: "Billing web site" }).getAttribute("href")).toBe(
      `/tenants/acme/console/clients/${WEB}`,
    );
    expect(await within(markedRow).findByRole("link", { name: "Ana Lima" })).toBeTruthy();

    // The tenant has no screen of its own: its name is plain text.
    const tenantRow = rowOf("password_policy_below_baseline");
    expect(within(tenantRow).getByText("acme")).toBeTruthy();
    expect(within(tenantRow).queryByRole("link", { name: "acme" })).toBeNull();

    expect(screen.getByText(en.postureSignals["sign_ins_failed"] ?? "")).toBeTruthy();
    expect(screen.getByText("31")).toBeTruthy();
    expect(screen.getByText(en.failureRate("25%"))).toBeTruthy();
    expect(screen.getByRole("img", { name: en.signalHours(31, 31) })).toBeTruthy();

    expect(screen.getByText("identity.user_suspended")).toBeTruthy();
    expect(screen.getByRole("link", { name: en.openRecord }).getAttribute("href")).toBe("/tenants/acme/console/audit/42");
  });

  it("offers an auditor nothing to accept or withdraw", async () => {
    show("/tenants/acme/console/posture", opened(["audit:read"]));
    await screen.findByText(unprotected.summary);
    expect(screen.queryByRole("button", { name: en.acceptRisk })).toBeNull();
    expect(screen.queryByRole("button", { name: en.withdrawAcceptance })).toBeNull();
    // Without the permission to read users, the object is named, not linked.
    expect(screen.getByText("bia@example.com")).toBeTruthy();
    expect(screen.queryByRole("link", { name: "bia@example.com" })).toBeNull();
  });

  it("accepts a finding with a reason and a number of days, then reads the posture again", async () => {
    const { sent, user } = show(
      "/tenants/acme/console/posture",
      opened(ADMINISTRATOR, {
        "POST /console/api/posture/acceptances": [
          json(201, { ...marked.accepted, check: unprotected.check, object_id: BIA, in_force: true }),
        ],
      }),
    );
    await screen.findByText(unprotected.summary);
    await user.click(within(rowOf(unprotected.check)).getByRole("button", { name: en.acceptRisk }));
    const dialog = await screen.findByRole("dialog");
    // Level 2, and no name to type: the reason and the days are the confirmation.
    expect(within(dialog).getByText(`${en.level(2)} · ${en.levelFriction[1]}`, { exact: false })).toBeTruthy();
    expect(within(dialog).queryByText(en.levelFriction[2] ?? "", { exact: false })).toBeNull();
    expect(within(dialog).getByText(en.acceptConsequence(en.days(7)))).toBeTruthy();
    const confirm = within(dialog).getByRole("button", { name: en.acceptRisk });
    expect(confirm.getAttribute("aria-disabled")).toBe("true");

    await user.type(within(dialog).getByLabelText(en.acceptReasonLabel), "  Her key arrives on Monday  ");
    const days = within(dialog).getByLabelText(en.acceptDaysLabel);
    await user.clear(days);
    await user.type(days, "91");
    expect(within(dialog).getByText(en.acceptDaysInvalid)).toBeTruthy();
    expect(confirm.getAttribute("aria-disabled")).toBe("true");
    await user.clear(days);
    await user.type(days, "14");
    expect(within(dialog).getByText(en.acceptConsequence(en.days(14)))).toBeTruthy();

    await user.click(confirm);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const posted = sent.find((request) => request.method === "POST");
    expect(posted?.idempotencyKey).toBeTruthy();
    expect(posted?.body).toEqual({
      check: "administrator_without_phishing_resistant_factor",
      object_id: BIA,
      reason: "Her key arrives on Monday",
      days: 14,
    });
    expect(await screen.findByRole("img", { name: en.postureScoreOf(50) })).toBeTruthy();
  });

  it("asks for a recent sign-in when the server refuses an acceptance without one, then accepts", async () => {
    const { sent, user } = show(
      "/tenants/acme/console/posture",
      opened(ADMINISTRATOR, {
        "GET /console/api/me": [
          json(200, meBody(ADMINISTRATOR)),
          json(200, { ...meBody(ADMINISTRATOR), csrf_token: "token-after-the-step-up" }),
        ],
        "POST /console/api/posture/acceptances": [
          problem(401, "console.step_up_required"),
          json(201, { ...marked.accepted, check: unprotected.check, object_id: BIA, in_force: true }),
        ],
        "POST /console/api/step-up": [json(200, { status: "pending", step: "password", csrf_token: "token-of-the-step-up" })],
        "POST /interaction/sign-in/steps/password": [json(200, { status: "completed" })],
      }),
    );
    await screen.findByText(unprotected.summary);
    await user.click(within(rowOf(unprotected.check)).getByRole("button", { name: en.acceptRisk }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText(en.acceptReasonLabel), "Her key arrives on Monday");
    await user.click(within(dialog).getByRole("button", { name: en.acceptRisk }));

    const stepUp = (await screen.findByText(en.stepUpRecent)).closest("dialog, [role=dialog]") as HTMLElement;
    await user.type(await within(stepUp).findByLabelText(en.stepUpPassword), "the password{Enter}");

    await waitFor(() =>
      expect(sent.filter((request) => request.path === "/console/api/posture/acceptances")).toHaveLength(2),
    );
    const acceptances = sent.filter((request) => request.path === "/console/api/posture/acceptances");
    expect(acceptances.map((request) => request.csrfToken)).toEqual(["token-of-the-session", "token-after-the-step-up"]);
    expect(acceptances[1]?.body).toEqual({
      check: "administrator_without_phishing_resistant_factor",
      object_id: BIA,
      reason: "Her key arrives on Monday",
      days: 7,
    });
  });

  it("withdraws an acceptance after a dialog that says the finding counts again", async () => {
    const { sent, user } = show(
      "/tenants/acme/console/posture",
      opened(ADMINISTRATOR, { [`DELETE /console/api/posture/acceptances/${ACCEPTANCE}`]: [empty(204)] }),
    );
    await screen.findByText(marked.summary);
    await user.click(within(rowOf(marked.check)).getByRole("button", { name: en.withdrawAcceptance }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.withdrawAcceptanceLead)).toBeTruthy();
    expect(within(dialog).getByText(en.level(1), { exact: false })).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: en.withdrawAcceptance }));

    await waitFor(() =>
      expect(sent.some((request) => request.method === "DELETE" && request.path.endsWith(ACCEPTANCE))).toBe(true),
    );
    await waitFor(() => expect(rowOf(marked.check).className).not.toContain("accepted"));
  });

  it("says in words why an acceptance was refused", async () => {
    const { user } = show(
      "/tenants/acme/console/posture",
      opened(ADMINISTRATOR, {
        "POST /console/api/posture/acceptances": [problem(404, "tenant.posture_finding_not_found")],
      }),
    );
    await screen.findByText(unprotected.summary);
    await user.click(within(rowOf(unprotected.check)).getByRole("button", { name: en.acceptRisk }));
    const dialog = await screen.findByRole("dialog");
    await user.type(within(dialog).getByLabelText(en.acceptReasonLabel), "Her key arrives on Monday");
    await user.click(within(dialog).getByRole("button", { name: en.acceptRisk }));
    expect(await within(dialog).findByText(en.postureFindingNotFound)).toBeTruthy();
  });
});

describe("a record of the audit log opened by its address", () => {
  it("is read by its sequence and shown whole, and closing it goes back to the audit log", async () => {
    const { go, user } = show("/tenants/acme/console/audit/42", {
      "GET /console/api/me": [json(200, meBody(["audit:read"], ["tenant_auditor"]))],
      "GET /console/api/audit-chain": [json(200, { head: { sequence: 42, hash: "9a41" }, anchor: null })],
      "GET /console/api/audit-records?limit=50": [json(200, { items: [] })],
      "GET /console/api/audit-records?limit=1&cursor=41": [json(200, { items: [suspension], next_cursor: "42" })],
    });
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.recordTitle("42"))).toBeTruthy();
    expect(within(dialog).getByText("c07e")).toBeTruthy();
    await user.keyboard("{Escape}");
    await waitFor(() => expect(go).toHaveBeenCalledWith({ name: "audit" }));
  });

  it("says so when the audit log no longer has it", async () => {
    show("/tenants/acme/console/audit/42", {
      "GET /console/api/me": [json(200, meBody(["audit:read"], ["tenant_auditor"]))],
      "GET /console/api/audit-chain": [json(200, { head: { sequence: 42, hash: "9a41" }, anchor: null })],
      "GET /console/api/audit-records?limit=50": [json(200, { items: [] })],
      "GET /console/api/audit-records?limit=1&cursor=41": [json(200, { items: [{ ...suspension, sequence: 43 }] })],
    });
    expect(await screen.findByText(en.recordNotFound("42"))).toBeTruthy();
  });
});
