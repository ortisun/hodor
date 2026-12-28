import { cleanup, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { moment } from "./messages";
import { en } from "./messages/en";
import { show } from "./showing";
import { ANA, BILLING, json, meBody, problem, tagged } from "./testing";

afterEach(cleanup);

const EVERYTHING = [
  "policies:read",
  "policies:write",
  "decisions:read",
  "decision-log:write",
  "audit:read",
  "applications:read",
];
const PAYROLL = "https://payroll.example.com";
const PAYROLL_SERVER = "0193f1c2-0000-7000-8000-0000000000d1";
const SIMULATION = "0193f4b0-2a1c-7d3e-9f5a-6b7c8d9e0f1a";
const DECISION = "0193f4b0-0000-7000-8000-0000000000e1";

const serverBody = {
  id: PAYROLL_SERVER,
  application_id: BILLING,
  audience: PAYROLL,
  name: "Payroll",
  scopes: [],
  created_at: "2026-11-22T14:03:11Z",
  updated_at: "2026-11-22T14:03:11Z",
};

const POLICY = 'package hodor.tenants.tacme\n\nallow if input.subject.id == "x"\n';

function versionBody(number: number, more: Record<string, unknown> = {}) {
  return {
    number,
    written_by: "tenant",
    digest: "5b1f0c2e9a7d4b38",
    state: "draft",
    drafted_at: "2026-11-28T10:31:07Z",
    changed_at: "2026-11-28T10:31:07Z",
    files: [{ path: "resource_servers/rab/policy.rego", contents: POLICY }],
    ...more,
  };
}

const statusBody = {
  latest: { revision: 4, version: 2, published_at: "2026-11-27T09:00:00Z" },
  instances: [
    { instance: "opa-east", active_revision: "4", current: true, error: null },
    { instance: "opa-west", active_revision: "3", current: false, error: "bundle download failed" },
  ],
  pending_activation: true,
};

describe("the policies", () => {
  it("show what is published, each instance, and the versions newest first", async () => {
    show("/tenants/acme/console/policies", {
      "GET /console/api/me": [json(200, meBody(["policies:read"], ["tenant_auditor"]))],
      "GET /console/api/policy-status": [json(200, statusBody)],
      "GET /console/api/policy-versions": [
        json(200, { items: [versionBody(2, { state: "tested" }), versionBody(3, { written_by: "operator" })] }),
      ],
    });
    expect(await screen.findByText(en.publishedRevision(4, 2, moment("2026-11-27T09:00:00Z", en)))).toBeTruthy();
    expect(screen.getByText(en.activationWaiting)).toBeTruthy();
    expect(screen.getByText(en.runsLatest)).toBeTruthy();
    expect(screen.getByText(en.runsRevision("3"))).toBeTruthy();
    expect(screen.getByText(en.instanceError("bundle download failed"))).toBeTruthy();
    const links = screen.getAllByRole("link", { name: /^Version \d$/ });
    expect(links.map((link) => link.textContent)).toEqual(["Version 3", "Version 2"]);
    expect(links[0]?.getAttribute("href")).toBe("/tenants/acme/console/policies/3");
    expect(screen.getByText(en.writers["operator"] ?? "")).toBeTruthy();
    expect(screen.getByText(en.policyStates["tested"] ?? "")).toBeTruthy();
    // Only the command line publishes; an auditor drafts nothing.
    expect(screen.getByText(en.publishedWithCli)).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.draftVersion })).toBeNull();
  });

  it("are drafted in an editor whose Tab inserts two spaces, and the draft's page opens", async () => {
    const { sent, go, user } = show("/tenants/acme/console/policies", {
      "GET /console/api/me": [json(200, meBody(EVERYTHING))],
      "GET /console/api/policy-status": [json(200, { instances: [], pending_activation: false })],
      "GET /console/api/policy-versions": [json(200, { items: [] })],
      "POST /console/api/policy-versions": [
        problem(422, "authorization.bundle_file_invalid"),
        json(201, versionBody(1, { files: undefined })),
      ],
    });
    expect(await screen.findByText(en.nothingPublishedYet)).toBeTruthy();
    expect(screen.getByText(en.noVersions)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.draftVersion }));
    const dialog = await screen.findByRole("dialog");
    const save = within(dialog).getByRole("button", { name: en.saveDraft });
    expect(save.getAttribute("aria-disabled")).toBe("true");

    await user.type(within(dialog).getByLabelText(en.filePath), "policy.rego");
    const contents = within(dialog).getByLabelText(en.fileContents);
    expect(contents.getAttribute("spellcheck")).toBe("false");
    await user.type(contents, "allow if{Tab}true");
    expect((contents as HTMLTextAreaElement).value).toBe("allow if  true");
    // The focus stayed in the file.
    expect(document.activeElement).toBe(contents);

    await user.click(within(dialog).getByRole("button", { name: en.addFile }));
    expect(within(dialog).getAllByLabelText(en.filePath)).toHaveLength(2);
    await user.type(within(dialog).getAllByLabelText(en.filePath)[1] as HTMLElement, "data.json");
    await user.type(within(dialog).getAllByLabelText(en.fileContents)[1] as HTMLElement, "{{}");
    await user.click(within(dialog).getByRole("button", { name: en.saveDraft }));
    expect(await within(dialog).findByText(en.valueInvalid["authorization.bundle_file_invalid"] ?? "")).toBeTruthy();
    await user.click(within(dialog).getAllByRole("button", { name: en.removeFile })[1] as HTMLElement);
    expect(within(dialog).getAllByLabelText(en.filePath)).toHaveLength(1);
    await user.click(within(dialog).getByRole("button", { name: en.saveDraft }));
    await waitFor(() => expect(go).toHaveBeenCalledWith({ name: "policyVersion", number: "1" }));
    const drafts = sent.filter((request) => request.method === "POST");
    expect(drafts.at(-1)?.body).toEqual({ files: [{ path: "policy.rego", contents: "allow if  true" }] });
    expect(drafts.every((request) => request.idempotencyKey !== null)).toBe(true);
  });
});

describe("a policy version", () => {
  it("shows its files and report, is checked with the tag of its read, and is read again on request", async () => {
    const rejected = versionBody(3, {
      state: "rejected",
      report: {
        diagnostics: [
          { file: "resource_servers/rab/policy.rego", row: 3, code: "rego_parse_error", message: "unexpected if" },
        ],
        tests: [],
      },
    });
    const { sent, user } = show("/tenants/acme/console/policies/3", {
      "GET /console/api/me": [json(200, meBody(EVERYTHING))],
      "GET /console/api/policy-versions/3": [
        tagged(200, versionBody(3), "read-1"),
        tagged(200, versionBody(3, { state: "validating" }), "read-2"),
        tagged(200, rejected, "read-3"),
      ],
      "POST /console/api/policy-versions/3:validate": [tagged(200, versionBody(3, { state: "validating" }), "read-2")],
    });
    expect(await screen.findByText(en.policyStates["draft"] ?? "")).toBeTruthy();
    expect(screen.getByRole("heading", { name: en.versionName(3) })).toBeTruthy();
    expect(screen.getByText(/allow if input\.subject\.id/)).toBeTruthy();
    expect(screen.getByText(en.noReport)).toBeTruthy();
    // Only a tested version is published, and never from here.
    expect(screen.queryByText(en.publishTitle)).toBeNull();

    await user.click(screen.getByRole("button", { name: en.checkVersion }));
    expect(await screen.findByText(en.policyStates["validating"] ?? "")).toBeTruthy();
    const check = sent.find((request) => request.method === "POST");
    expect(check?.path).toBe("/console/api/policy-versions/3:validate");
    expect(check?.ifMatch).toBe('"read-1"');

    await user.click(screen.getByRole("button", { name: en.readAgain }));
    expect(await screen.findByText(en.policyStates["validating"] ?? "")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.readAgain }));
    expect(await screen.findByText("unexpected if")).toBeTruthy();
    expect(screen.getByText(en.fileAndLine("resource_servers/rab/policy.rego", 3))).toBeTruthy();
    expect(screen.getByText("rego_parse_error")).toBeTruthy();
  });

  it("tested, shows the command that publishes it and offers no button that publishes", async () => {
    const tested = versionBody(3, {
      state: "tested",
      report: {
        diagnostics: [],
        tests: [
          { package: "hodor.tenants.tacme", name: "test_owner_may_read", passed: true },
          { package: "hodor.tenants.tacme", name: "test_stranger_may_not", passed: false, error: "expected deny" },
        ],
      },
    });
    show("/tenants/acme/console/policies/3", {
      "GET /console/api/me": [json(200, meBody(EVERYTHING))],
      "GET /console/api/policy-versions/3": [tagged(200, tested, "read-1")],
    });
    expect(await screen.findByText(en.publishTitle)).toBeTruthy();
    expect(screen.getByText("hodor-cli policy publish --tenant acme --version 3")).toBeTruthy();
    expect(screen.getByText("test_owner_may_read")).toBeTruthy();
    expect(screen.getByText("expected deny")).toBeTruthy();
    expect(screen.getByText(en.testFailed)).toBeTruthy();
    expect(screen.queryByRole("button", { name: /publish/i })).toBeNull();
  });

  it("is simulated against inputs checked before they are sent, and the results are read again on request", async () => {
    const waiting = {
      simulation_id: SIMULATION,
      version: 3,
      namespace: PAYROLL,
      state: "waiting",
      results: [],
      asked_at: "2026-11-28T10:40:00Z",
    };
    const done = {
      ...waiting,
      state: "done",
      compared_with: 2,
      results: [
        { index: 0, candidate: { allow: true }, published: { allow: true }, differs: false },
        { index: 1, candidate: { allow: false }, published: null, differs: true },
      ],
      done_at: "2026-11-28T10:40:30Z",
    };
    const { sent, user } = show("/tenants/acme/console/policies/3", {
      "GET /console/api/me": [json(200, meBody(EVERYTHING))],
      "GET /console/api/policy-versions/3": [
        tagged(200, versionBody(3, { state: "tested" }), "read-1"),
        tagged(200, versionBody(3, { state: "tested" }), "read-1"),
      ],
      "GET /console/api/resource-servers": [json(200, { items: [serverBody] })],
      "POST /console/api/policy-versions/3/simulations": [json(202, waiting)],
      [`GET /console/api/policy-simulations/${SIMULATION}`]: [json(200, done)],
    });
    await user.click(await screen.findByRole("button", { name: en.simulateVersion }));
    const dialog = await screen.findByRole("dialog");
    const inputs = within(dialog).getByLabelText(en.simulationInputs);
    await user.click(inputs);
    await user.paste("{ not json");
    await user.click(within(dialog).getByRole("button", { name: en.simulateVersion }));
    expect(await within(dialog).findByText(en.simulationInputsInvalid)).toBeTruthy();
    expect(sent.some((request) => request.method === "POST")).toBe(false);

    await user.clear(inputs);
    await user.click(inputs);
    await user.paste('[{"action": "read"}, {"action": "write"}]');
    await user.click(within(dialog).getByRole("button", { name: en.simulateVersion }));
    expect(await screen.findByText(en.simulationStates["waiting"] ?? "")).toBeTruthy();
    expect(sent.find((request) => request.method === "POST")?.body).toEqual({
      resource_server_id: PAYROLL_SERVER,
      inputs: [{ action: "read" }, { action: "write" }],
    });

    await user.click(screen.getByRole("button", { name: en.readAgain }));
    expect(await screen.findByText(en.simulationStates["done"] ?? "")).toBeTruthy();
    expect(screen.getByText(en.comparedWith(2))).toBeTruthy();
    expect(screen.getByText(en.undefinedAnswer)).toBeTruthy();
    expect(screen.getByText(en.differs)).toBeTruthy();
  });

  it("is the start of a new draft, the editor filled with its files", async () => {
    const { user } = show("/tenants/acme/console/policies/3", {
      "GET /console/api/me": [json(200, meBody(EVERYTHING))],
      "GET /console/api/policy-versions/3": [tagged(200, versionBody(3), "read-1")],
    });
    await user.click(await screen.findByRole("button", { name: en.draftFromVersion }));
    const dialog = await screen.findByRole("dialog");
    expect((within(dialog).getByLabelText(en.filePath) as HTMLInputElement).value).toBe(
      "resource_servers/rab/policy.rego",
    );
    expect((within(dialog).getByLabelText(en.fileContents) as HTMLTextAreaElement).value).toBe(POLICY);
  });
});

describe("the record of decisions", () => {
  const record = {
    decision_id: DECISION,
    namespace: PAYROLL,
    subject: { kind: "user", id: ANA },
    action: "invoice:approve",
    resource: { type: "invoice", id: "inv-7" },
    effect: "deny",
    reason: "no_matching_role",
    engine: "native",
    decided_at: "2026-11-28T10:00:00Z",
    duration_microseconds: 412,
    input: { subject: { attributes: { email: null } } },
    masked: ["subject.attributes.email"],
  };
  const settings = { mode: "full", masks: [], retention_days: 30 };

  it("is filtered, paged, and shows a record whole", async () => {
    const filtered = `GET /console/api/decisions?limit=50&from=2026-11-28T00%3A00%3A00Z&effect=deny&namespace=${encodeURIComponent(PAYROLL)}&subject_kind=user&subject_id=${ANA}`;
    const { user } = show("/tenants/acme/console/decisions", {
      "GET /console/api/me": [json(200, meBody(["decisions:read", "applications:read"], ["tenant_auditor"]))],
      "GET /console/api/decision-log": [tagged(200, settings, "log-1")],
      "GET /console/api/resource-servers": [json(200, { items: [serverBody] })],
      "GET /console/api/decisions?limit=50": [json(200, { items: [] })],
      [filtered]: [json(200, { items: [record], next_cursor: "c2" })],
      [`${filtered.replace("limit=50", "limit=50&cursor=c2")}`]: [
        json(200, { items: [{ ...record, decision_id: "0193f4b0-0000-7000-8000-0000000000e2", reason: "policy_denied" }] }),
      ],
    });
    expect(await screen.findByText(en.noDecisionsRecorded)).toBeTruthy();
    expect(screen.getByText(en.decisionModes["full"] ?? "")).toBeTruthy();
    // An auditor reads the settings and changes nothing.
    expect(screen.queryByRole("button", { name: en.changeDecisionLog })).toBeNull();

    await user.type(screen.getByLabelText(en.filterFrom), "2026-11-28T00:00:00Z");
    await user.click(screen.getByRole("combobox", { name: en.filterEffect }));
    await user.click(await screen.findByRole("option", { name: en.decisionEffects["deny"] ?? "" }));
    await user.click(screen.getByRole("combobox", { name: en.filterServer }));
    await user.click(await screen.findByRole("option", { name: PAYROLL }));
    await user.type(screen.getByLabelText(en.subjectIdLabel), ANA);
    await user.click(screen.getByRole("button", { name: en.filter }));
    expect(await screen.findByText("no_matching_role")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.loadMore }));
    expect(await screen.findByText("policy_denied")).toBeTruthy();

    await user.click(screen.getAllByRole("button", { name: en.viewDecision })[0] as HTMLElement);
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("invoice:inv-7")).toBeTruthy();
    expect(within(dialog).getByText(en.microseconds(412))).toBeTruthy();
    expect(within(dialog).getByText("subject.attributes.email")).toBeTruthy();
    expect(within(dialog).getByText(/"email": null/)).toBeTruthy();
  });

  it("has its settings changed at level 2, read when the form opens, and told when someone changed them since", async () => {
    const { sent, user } = show("/tenants/acme/console/decisions", {
      "GET /console/api/me": [json(200, meBody(EVERYTHING))],
      "GET /console/api/decision-log": [
        tagged(200, settings, "log-1"),
        tagged(200, settings, "log-2"),
        tagged(200, { ...settings, retention_days: 60 }, "log-3"),
        tagged(200, { ...settings, retention_days: 60 }, "log-3"),
      ],
      "GET /console/api/resource-servers": [json(200, { items: [serverBody] })],
      "GET /console/api/decisions?limit=50": [json(200, { items: [] })],
      "PUT /console/api/decision-log": [
        problem(412, "request.precondition_failed"),
        tagged(200, { mode: "sampled", allow_sample_percent: 10, masks: ["subject.attributes.email"], retention_days: 90 }, "log-4"),
      ],
    });
    await user.click(await screen.findByRole("button", { name: en.changeDecisionLog }));
    let dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("radio", { name: en.decisionModes["sampled"] ?? "" }));
    await user.type(within(dialog).getByLabelText(en.sampleLabel), "10");
    await user.type(within(dialog).getByLabelText(en.masksLabel), "subject.attributes.email");
    const days = within(dialog).getByLabelText(en.retentionLabel);
    await user.clear(days);
    await user.type(days, "90");
    const save = within(dialog).getByRole("button", { name: en.saveDecisionLog });
    expect(save.getAttribute("aria-disabled")).toBe("true");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(save);
    expect(await within(dialog).findByText(en.changedSinceOpened)).toBeTruthy();
    expect(sent.find((request) => request.method === "PUT")?.ifMatch).toBe('"log-2"');

    // The latest is shown, and the change is made again from it.
    await user.click(within(dialog).getByRole("button", { name: en.showLatest }));
    expect(await screen.findByText(en.daysCount(60))).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.changeDecisionLog }));
    dialog = await screen.findByRole("dialog");
    expect((within(dialog).getByLabelText(en.retentionLabel) as HTMLInputElement).value).toBe("60");
    await user.click(within(dialog).getByRole("radio", { name: en.decisionModes["sampled"] ?? "" }));
    await user.type(within(dialog).getByLabelText(en.sampleLabel), "10");
    await user.type(within(dialog).getByLabelText(en.masksLabel), "subject.attributes.email");
    await user.clear(within(dialog).getByLabelText(en.retentionLabel));
    await user.type(within(dialog).getByLabelText(en.retentionLabel), "90");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(within(dialog).getByRole("button", { name: en.saveDecisionLog }));
    expect(await screen.findByText(en.daysCount(90))).toBeTruthy();
    const saved = sent.filter((request) => request.method === "PUT").at(-1);
    expect(saved?.ifMatch).toBe('"log-3"');
    expect(saved?.body).toEqual({
      mode: "sampled",
      allow_sample_percent: 10,
      masks: ["subject.attributes.email"],
      retention_days: 90,
    });
  });
});

describe("the audit log's filters", () => {
  const record = {
    sequence: 42,
    action: "identity.user_suspended",
    occurred_at: "2026-11-20T14:03:11Z",
    recorded_at: "2026-11-20T14:03:11Z",
    actor: { kind: "user", id: ANA },
    correlation_id: "0193f1d0-0000-7000-8000-000000000009",
    client: "hodor-admin-console",
    address: "203.0.113.7",
    details: {},
    previous_hash: "9a41",
    hash: "c07e",
  };

  it("narrow the records, newest first, and the next page keeps them", async () => {
    const filtered = `GET /console/api/audit-records?limit=50&filter%5Bactor%5D=user%3A${ANA}&filter%5Baction%5D=identity.*&filter%5Baddress%5D=203.0.113.0%2F24&sort=-sequence`;
    const { user } = show("/tenants/acme/console/audit", {
      "GET /console/api/me": [json(200, meBody(["audit:read"], ["tenant_auditor"]))],
      "GET /console/api/audit-records?limit=50": [json(200, { items: [] })],
      [filtered]: [json(200, { items: [record], next_cursor: "41" })],
      [filtered.replace("limit=50", "limit=50&cursor=41")]: [json(200, { items: [{ ...record, sequence: 41 }] })],
    });
    expect(await screen.findByText(en.noRecords)).toBeTruthy();
    await user.type(screen.getByLabelText(en.auditActor), `user:${ANA}`);
    await user.type(screen.getByLabelText(en.auditAction), "identity.*");
    await user.type(screen.getByLabelText(en.auditAddress), "203.0.113.0/24");
    await user.click(screen.getByRole("combobox", { name: en.auditOrder }));
    await user.click(await screen.findByRole("option", { name: en.newestFirst }));
    await user.click(screen.getByRole("button", { name: en.filter }));
    expect(await screen.findByText("42")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.loadMore }));
    expect(await screen.findByText("41")).toBeTruthy();

    await user.click(screen.getAllByRole("button", { name: en.viewRecord })[0] as HTMLElement);
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("hodor-admin-console")).toBeTruthy();
    expect(within(dialog).getByText("203.0.113.7")).toBeTruthy();
  });
});
