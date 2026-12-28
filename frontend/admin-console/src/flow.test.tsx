// The screens of the sign-in flow and its editor (Issue-191): what a
// reader sees, how the editor builds the document it saves, and the
// confirmations of publishing, rolling back and report-only. See
// docs/architecture/admin-console.md, "The flow editor", and
// docs/api/admin-api.md, "The sign-in flow".

import { cleanup, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { ACTIONS } from "./actions";
import { en } from "./messages/en";
import { READ_OF, READS } from "./operations";
import { show } from "./showing";
import { ANA, BIA, json, meBody, tagged, userBody } from "./testing";

afterEach(cleanup);

const READER = ["flows:read"];
const WRITER = ["flows:read", "flows:write"];

const BUILT_IN = {
  description: "The built-in flow",
  minimum_assurance: "single_factor",
  steps: [
    { authenticator: "identifier", requirement: "required" },
    { authenticator: "password", requirement: "required" },
    {
      authenticator: "webauthn",
      requirement: "conditional",
      condition: { fact: "stronger_assurance_needed" },
      substitutes: ["recovery_code"],
    },
    { authenticator: "enrollment", requirement: "conditional", condition: { fact: "assurance_not_reached" } },
  ],
  alternatives: [{ authenticator: "passkey" }],
};

/** The document of version 5 before the editor changes it. */
const DRAFT = {
  description: "A second factor outside the office",
  minimum_assurance: "single_factor",
  steps: [
    { authenticator: "identifier", requirement: "required" },
    { authenticator: "password", requirement: "required" },
    { authenticator: "enrollment", requirement: "conditional", condition: { fact: "assurance_not_reached" } },
  ],
  alternatives: [{ authenticator: "passkey" }],
};

function versionBody(number: number, more: Record<string, unknown> = {}) {
  return {
    number,
    state: "draft",
    in_force: false,
    in_report_only: false,
    digest: `digest-${number}`,
    drafted_from: "built-in",
    drafted_by: ANA,
    drafted_at: "2026-12-05T08:40:00Z",
    changed_at: "2026-12-05T08:52:00Z",
    document: DRAFT,
    ...more,
  };
}

function flowBody(more: Record<string, unknown> = {}) {
  return { in_force: 4, report_only: null, latest_publication: null, ...more };
}

const PUBLISHED_FOUR = {
  sequence: 3,
  version: 4,
  previous_version: 2,
  rollback: false,
  published_by: ANA,
  published_at: "2026-12-04T17:20:00Z",
};

const AUTHENTICATORS = {
  authenticators: [
    { kind: "identifier", identifies: true, proves: null, resists_phishing: false, used_as: ["step"], offered: true },
    { kind: "password", identifies: false, proves: "knowledge", resists_phishing: false, used_as: ["step"], offered: true },
    { kind: "totp", identifies: false, proves: "possession", resists_phishing: false, used_as: ["step", "option"], offered: true },
    { kind: "webauthn", identifies: false, proves: "possession", resists_phishing: true, used_as: ["step", "option"], offered: true },
    { kind: "recovery_code", identifies: false, proves: "possession", resists_phishing: false, used_as: ["substitute"], offered: true },
    { kind: "enrollment", identifies: false, proves: "possession", resists_phishing: false, used_as: ["step"], offered: true },
    { kind: "passkey", identifies: true, proves: "possession", resists_phishing: true, used_as: ["alternative"], offered: true },
    {
      kind: "email_code",
      identifies: true,
      proves: "knowledge",
      resists_phishing: false,
      used_as: ["alternative"],
      offered: false,
      why_not: "turned_off_by_the_tenant",
    },
  ],
  facts: ["assurance_not_reached", "multi_factor_not_reached", "stronger_assurance_needed", "step_up"],
  members: ["application_in", "address_in", "member_of", "all", "any", "not"],
};

const LOCKED_OUT = {
  severity: "warning",
  code: "administrators_locked_out",
  step: null,
  message: "1 administrator could not sign in under this version",
  people: [BIA],
};

function reportBody(number: number, problems: unknown[] = []) {
  return {
    number,
    digest: `digest-${number}`,
    valid: !problems.some((problem) => (problem as { severity: string }).severity === "error"),
    problems,
  };
}

/** The card of a step of the editor, by its heading. */
function card(name: string): HTMLElement {
  const heading = screen.getByRole("heading", { name });
  const found = heading.closest("li");
  if (found === null) {
    throw new Error(`no card for ${name}`);
  }
  return found;
}

async function choose(within_: HTMLElement, label: string, option: string, user: ReturnType<typeof show>["user"]) {
  await user.click(within(within_).getByRole("combobox", { name: label }));
  await user.click(await screen.findByRole("option", { name: option }));
}

describe("the sign-in flow's catalog", () => {
  it("reads every route of the flow and sends each change with the tag it needs, at its level", () => {
    for (const read of [
      "GET /flow",
      "GET /flow/built-in",
      "GET /flow/authenticators",
      "GET /flow/publications",
      "GET /flow/versions",
      "GET /flow/versions/{number}",
      "GET /flow/versions/{number}/report",
      "GET /flow/report-only/results",
    ]) {
      expect(READS as readonly string[]).toContain(read);
    }
    expect(READ_OF["PUT /flow/versions/{number}"]).toBe("/flow/versions/{number}");
    for (const change of ["POST /flow/versions/{number}:publish", "POST /flow:rollback", "PUT /flow/report-only", "DELETE /flow/report-only"]) {
      expect(READ_OF[change], change).toBe("/flow");
    }
    expect(ACTIONS.publishFlowVersion.level).toBe(3);
    expect(ACTIONS.rollBackFlow.level).toBe(2);
    expect(ACTIONS.startFlowReportOnly.level).toBe(1);
    expect(ACTIONS.endFlowReportOnly.level).toBe(1);
    for (const action of ["draftFlowVersion", "changeFlowVersion", "removeFlowVersion", "simulateFlowVersion"] as const) {
      expect(ACTIONS[action].level, action).toBe(0);
    }
    for (const action of Object.values(ACTIONS).filter((each) => each.operations.some((operation) => operation.includes("/flow")))) {
      expect(action.permission).toBe("flows:write");
    }
  });
});

describe("the sign-in flow", () => {
  it("is under Access for a reader, with the built-in flow in words, report-only filtered and no action", async () => {
    const results = {
      version: 5,
      in_force: "built-in",
      summary: { same: 1610, asks_more: 190, asks_less: 24, asks_otherwise: 6, cannot_complete: 2 },
      items: [
        {
          recorded_at: "2026-12-05T10:02:11Z",
          transaction_id: "0193f5aa-0000-7000-8000-000000000001",
          user_id: BIA,
          application_id: null,
          step_up: false,
          ended: "completed",
          asked: ["password"],
          would_ask: ["password", "webauthn"],
          would_complete: false,
          comparison: "cannot_complete",
        },
      ],
      next_cursor: null,
    };
    const { sent, user } = show("/tenants/acme/console/flow", {
      "GET /console/api/me": [json(200, meBody(READER, ["tenant_auditor"]))],
      "GET /console/api/flow": [
        tagged(
          200,
          flowBody({
            in_force: "built-in",
            report_only: { version: 5, started_at: "2026-12-05T09:00:00Z", until: "2026-12-12T09:00:00Z" },
          }),
          "flow-1",
        ),
      ],
      "GET /console/api/flow/built-in": [json(200, BUILT_IN)],
      "GET /console/api/flow/report-only/results?limit=50": [json(200, results)],
      "GET /console/api/flow/report-only/results?limit=50&filter%5Bcomparison%5D=cannot_complete": [json(200, results)],
      "GET /console/api/flow/publications?limit=50": [json(200, { items: [] })],
      "GET /console/api/flow/versions?limit=50": [
        json(200, { items: [versionBody(5, { state: "final", in_report_only: true, document: undefined })] }),
      ],
    });
    expect(await screen.findByText(en.flowStepTitle(3, en.flowAuthenticatorNames["webauthn"] ?? ""))).toBeTruthy();
    expect(screen.getByRole("link", { name: en.flowNavigation }).getAttribute("href")).toBe("/tenants/acme/console/flow");
    expect(screen.getByText(en.access)).toBeTruthy();
    expect(screen.getByText(en.flowWhen(en.flowFactSentences["stronger_assurance_needed"] ?? ""))).toBeTruthy();
    expect(screen.getByText(en.flowSubstitutesSentence([en.flowAuthenticatorNames["recovery_code"] ?? ""]))).toBeTruthy();
    expect(screen.getByText(new RegExp(en.flowBuiltInLead))).toBeTruthy();

    // The summary of report-only, in the guide's words, and its records.
    expect(await screen.findByText("1610")).toBeTruthy();
    expect(screen.getAllByText(en.flowComparisons["cannot_complete"] ?? "").length).toBeGreaterThan(0);
    expect(screen.getByText(`${en.flowAuthenticatorNames["password"]}, ${en.flowAuthenticatorNames["webauthn"]}`)).toBeTruthy();
    await choose(document.body, en.flowComparisonFilter, en.flowComparisons["cannot_complete"] ?? "", user);
    await user.click(screen.getByRole("button", { name: en.filter }));
    await waitFor(() =>
      expect(sent.some((request) => request.path.endsWith("filter%5Bcomparison%5D=cannot_complete"))).toBe(true),
    );

    // A reader changes nothing.
    // Version 5 is linked from report-only and from the versions.
    const links = screen.getAllByRole("link", { name: en.flowVersionName(5) });
    expect(links.map((link) => link.getAttribute("href"))).toEqual(["/tenants/acme/console/flow/versions/5", "/tenants/acme/console/flow/versions/5"]);
    expect(screen.queryByRole("button", { name: en.flowDraftFromBuiltIn })).toBeNull();
    expect(screen.queryByRole("button", { name: en.flowRollBack })).toBeNull();
    expect(screen.queryByRole("button", { name: en.flowDraftFromVersion(5) })).toBeNull();
  });

  it("is not in the navigation of whoever may not read it", async () => {
    show("/tenants/acme/console/users", {
      "GET /console/api/me": [json(200, meBody(["users:read"]))],
      "GET /console/api/users?limit=50": [json(200, { items: [] })],
    });
    expect(await screen.findByRole("link", { name: en.users })).toBeTruthy();
    expect(screen.queryByRole("link", { name: en.flowNavigation })).toBeNull();
  });

  it("drafts a version from the built-in flow and opens it", async () => {
    const { sent, go, user } = show("/tenants/acme/console/flow", {
      "GET /console/api/me": [json(200, meBody(WRITER))],
      "GET /console/api/flow": [tagged(200, flowBody({ in_force: "built-in" }), "flow-1")],
      "GET /console/api/flow/built-in": [json(200, BUILT_IN)],
      "GET /console/api/flow/publications?limit=50": [json(200, { items: [] })],
      "GET /console/api/flow/versions?limit=50": [json(200, { items: [] })],
      "POST /console/api/flow/versions": [tagged(201, versionBody(1), "v1-1")],
    });
    await user.click(await screen.findByRole("button", { name: en.flowDraftFromBuiltIn }));
    await waitFor(() => expect(go).toHaveBeenCalledWith({ name: "flowVersion", number: "1" }));
    const drafted = sent.find((request) => request.method === "POST");
    expect(drafted?.body).toEqual({ from: "built-in" });
    expect(drafted?.idempotencyKey).not.toBeNull();
    // Nothing was published, so there is nothing to roll back.
    expect(screen.queryByRole("button", { name: en.flowRollBack })).toBeNull();
  });

  it("rolls back at level 2, naming the version that will be in force again, with the tag of the flow", async () => {
    const after = flowBody({
      in_force: 2,
      latest_publication: { ...PUBLISHED_FOUR, sequence: 4, version: 2, previous_version: 4, rollback: true },
    });
    const { sent, user } = show("/tenants/acme/console/flow", {
      "GET /console/api/me": [json(200, meBody(WRITER))],
      "GET /console/api/flow": [tagged(200, flowBody({ latest_publication: PUBLISHED_FOUR }), "flow-1")],
      "GET /console/api/flow/versions/4": [tagged(200, versionBody(4, { state: "final", in_force: true }), "v4-1")],
      "GET /console/api/flow/versions/2": [tagged(200, versionBody(2, { state: "final", in_force: true }), "v2-1")],
      "GET /console/api/flow/publications?limit=50": [
        json(200, {
          items: [PUBLISHED_FOUR, { ...PUBLISHED_FOUR, sequence: 2, version: 2, previous_version: "built-in" }],
        }),
        json(200, { items: [] }),
      ],
      "GET /console/api/flow/versions?limit=50": [json(200, { items: [] }), json(200, { items: [] })],
      "POST /console/api/flow:rollback": [tagged(200, after, "flow-2")],
    });
    await user.click(await screen.findByRole("button", { name: en.flowRollBack }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.flowRollBackNames(en.flowVersionName(2)))).toBeTruthy();
    const confirm = within(dialog).getByRole("button", { name: en.flowRollBack });
    expect(confirm.getAttribute("aria-disabled") === "true" || confirm.hasAttribute("disabled")).toBe(true);
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(confirm);
    expect(await screen.findByText(en.flowRolledBack(en.flowVersionName(2)))).toBeTruthy();
    const rollback = sent.find((request) => request.method === "POST");
    expect(rollback?.path).toBe("/console/api/flow:rollback");
    expect(rollback?.body).toEqual({});
    expect(rollback?.ifMatch).toBe('"flow-1"');
    expect(rollback?.idempotencyKey).not.toBeNull();
  });

  it("rolls back to the built-in flow when it is chosen, and names it", async () => {
    const { sent, user } = show("/tenants/acme/console/flow", {
      "GET /console/api/me": [json(200, meBody(WRITER))],
      "GET /console/api/flow": [tagged(200, flowBody({ latest_publication: PUBLISHED_FOUR }), "flow-1")],
      "GET /console/api/flow/versions/4": [tagged(200, versionBody(4, { state: "final", in_force: true }), "v4-1")],
      "GET /console/api/flow/built-in": [json(200, BUILT_IN)],
      "GET /console/api/flow/publications?limit=50": [json(200, { items: [PUBLISHED_FOUR] }), json(200, { items: [] })],
      "GET /console/api/flow/versions?limit=50": [json(200, { items: [] }), json(200, { items: [] })],
      "POST /console/api/flow:rollback": [tagged(200, flowBody({ in_force: "built-in" }), "flow-2")],
    });
    await user.click(await screen.findByRole("button", { name: en.flowRollBack }));
    const dialog = await screen.findByRole("dialog");
    await choose(dialog, en.flowRollBackToLabel, en.flowBuiltIn, user);
    expect(within(dialog).getByText(en.flowRollBackNames(en.flowBuiltIn))).toBeTruthy();
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(within(dialog).getByRole("button", { name: en.flowRollBack }));
    await waitFor(() => expect(sent.find((request) => request.method === "POST")?.body).toEqual({ version: "built-in" }));
  });
});

describe("a version of the sign-in flow", () => {
  it("is shown in words to a reader, each problem on its step's card and the version's above, with no action", async () => {
    show("/tenants/acme/console/flow/versions/5", {
      "GET /console/api/me": [json(200, meBody(READER, ["tenant_auditor"]))],
      "GET /console/api/flow/versions/5": [tagged(200, versionBody(5), "v5-1")],
      "GET /console/api/flow/versions/5/report": [
        json(
          200,
          reportBody(5, [
            LOCKED_OUT,
            { severity: "error", code: "never_performed", step: "enrollment", message: "No sign-in can reach the step", people: [] },
          ]),
        ),
      ],
      "GET /console/api/flow": [tagged(200, flowBody(), "flow-1")],
    });
    const enrollment = (await screen.findByText(en.flowStepTitle(3, en.flowAuthenticatorNames["enrollment"] ?? ""))).closest("li");
    expect(enrollment).not.toBeNull();
    expect(
      within(enrollment as HTMLElement).getByText(`${en.flowSeverities["error"]}: ${en.flowProblemCodes["never_performed"]}`),
    ).toBeTruthy();
    expect(await screen.findByText(`${en.flowSeverities["warning"]}: ${en.flowProblemCodes["administrators_locked_out"]}`)).toBeTruthy();
    expect(screen.getByText(en.flowReportCounts(1, 1))).toBeTruthy();
    for (const action of [en.flowSimulate, en.flowPublish, en.flowRunReportOnly, en.flowDraftFromThis, en.flowRemoveDraft, en.flowSaveDraft]) {
      expect(screen.queryByRole("button", { name: action }), action).toBeNull();
    }
    expect(screen.queryByRole("combobox", { name: en.flowRequirementLabel })).toBeNull();
  });

  it("is edited with forms: a choice with a nested condition, moved up, saved whole with the version's tag", async () => {
    const saved = {
      description: "A second factor outside the office",
      minimum_assurance: "multi_factor",
      steps: [
        { authenticator: "identifier", requirement: "required" },
        { authenticator: "password", requirement: "required" },
        {
          key: "second_factor",
          choice: ["webauthn", "totp"],
          requirement: "conditional",
          condition: { all: [{ fact: "stronger_assurance_needed" }, { not: { address_in: ["203.0.113.0/24"] } }] },
          substitutes: ["recovery_code"],
        },
        { authenticator: "enrollment", requirement: "conditional", condition: { fact: "assurance_not_reached" } },
      ],
      alternatives: [{ authenticator: "passkey" }],
    };
    const { sent, user } = show("/tenants/acme/console/flow/versions/5", {
      "GET /console/api/me": [json(200, meBody(WRITER))],
      "GET /console/api/flow/versions/5": [tagged(200, versionBody(5), "v5-1")],
      "GET /console/api/flow/versions/5/report": [
        json(
          200,
          reportBody(5, [
            { severity: "error", code: "never_performed", step: "enrollment", message: "No sign-in can reach the step", people: [] },
          ]),
        ),
        json(200, reportBody(5, [LOCKED_OUT])),
      ],
      "GET /console/api/flow": [tagged(200, flowBody(), "flow-1")],
      "GET /console/api/flow/authenticators": [json(200, AUTHENTICATORS)],
      "PUT /console/api/flow/versions/5": [tagged(200, versionBody(5, { document: saved }), "v5-2")],
    });
    // The report's error stands on its step's card, and stops publishing, saying why.
    const enrollmentTitle = en.flowStepTitle(3, en.flowAuthenticatorNames["enrollment"] ?? "");
    await screen.findByRole("heading", { name: enrollmentTitle });
    const enrollment = card(enrollmentTitle);
    expect(
      await within(enrollment).findByText(`${en.flowSeverities["error"]}: ${en.flowProblemCodes["never_performed"]}`),
    ).toBeTruthy();
    expect(screen.getByText(en.flowBlockedByErrors)).toBeTruthy();
    const publish = screen.getByRole("button", { name: en.flowPublish });
    expect(publish.getAttribute("aria-disabled") === "true" || publish.hasAttribute("disabled")).toBe(true);
    // A way in the tenant turned off is not offered, and says why.
    expect(screen.getByText(en.flowNotOfferedHere([`${en.flowAuthenticatorNames["email_code"]} (${en.flowWhyNot["turned_off_by_the_tenant"]})`]))).toBeTruthy();

    await user.click(screen.getByRole("radio", { name: en.flowAssurances["multi_factor"] ?? "" }));

    // A choice of second factors, named as the guide names it.
    await choose(document.body, en.flowNewStepLabel, en.flowChoiceOfSecondFactors, user);
    await user.click(screen.getByRole("button", { name: en.flowAddStep }));
    const choice = card(en.flowStepTitle(4, en.flowChoiceTitle("second_factor", [])));
    await user.click(within(choice).getByRole("checkbox", { name: en.flowAuthenticatorNames["webauthn"] ?? "" }));
    await user.click(within(choice).getByRole("checkbox", { name: en.flowAuthenticatorNames["totp"] ?? "" }));

    // All of: a stronger assurance is needed, and not: the address is in the office's range.
    await choose(choice, en.flowConditionLabel, en.flowConditionKinds["all"] ?? "", user);
    const first = within(choice).getByRole("group", { name: en.flowPartLabel(1) });
    await choose(first, en.flowFactLabel, en.flowFacts["stronger_assurance_needed"] ?? "", user);
    await user.click(within(choice).getByRole("button", { name: en.flowAddPart }));
    await choose(choice, en.flowPartLabel(2), en.flowConditionKinds["not"] ?? "", user);
    const negated = within(choice).getByRole("group", { name: en.flowNegatedLabel });
    await choose(negated, en.flowNegatedLabel, en.flowConditionKinds["address_in"] ?? "", user);
    await user.click(within(negated).getByLabelText(en.flowRangesLabel));
    await user.paste("203.0.113.0/24");
    await user.click(within(choice).getByRole("checkbox", { name: en.flowAuthenticatorNames["recovery_code"] ?? "" }));
    expect(
      within(choice).getByText(
        en.flowWhen(
          en.flowAllOfSentence([
            en.flowFactSentences["stronger_assurance_needed"] ?? "",
            en.flowNotSentence(en.flowAddressIn(["203.0.113.0/24"])),
          ]),
        ),
      ),
    ).toBeTruthy();

    // Moved above the enrollment, with the keyboard's focus kept on the button that moved it.
    const up = within(choice).getByRole("button", { name: en.flowMoveUp });
    await user.click(up);
    const moved = card(en.flowStepTitle(3, en.flowChoiceTitle("second_factor", ["Security key", "Authenticator application"])));
    expect(document.activeElement).toBe(within(moved).getByRole("button", { name: en.flowMoveUp }));
    expect(card(en.flowStepTitle(4, en.flowAuthenticatorNames["enrollment"] ?? ""))).toBeTruthy();
    // Moved down to the end, where the focus stays in its card, and up again.
    await user.click(within(moved).getByRole("button", { name: en.flowMoveDown }));
    expect(document.activeElement?.textContent).toBe(en.flowMoveUp);
    await user.click(
      within(card(en.flowStepTitle(4, en.flowChoiceTitle("second_factor", ["Security key", "Authenticator application"])))).getByRole(
        "button",
        { name: en.flowMoveUp },
      ),
    );

    await user.click(screen.getByRole("button", { name: en.flowSaveDraft }));
    expect(await screen.findByText(en.flowSaved(5))).toBeTruthy();
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.path).toBe("/console/api/flow/versions/5");
    expect(put?.ifMatch).toBe('"v5-1"');
    expect(put?.body).toEqual({ document: saved });
    // The report is read again after the save: the error is gone, the warning of the whole version is above the steps.
    expect(await screen.findByText(`${en.flowSeverities["warning"]}: ${en.flowProblemCodes["administrators_locked_out"]}`)).toBeTruthy();
    expect(screen.queryByText(en.flowBlockedByErrors)).toBeNull();
  });

  it("removes a step and an alternative, and adds one the tenant offers", async () => {
    const { sent, user } = show("/tenants/acme/console/flow/versions/5", {
      "GET /console/api/me": [json(200, meBody(WRITER))],
      "GET /console/api/flow/versions/5": [tagged(200, versionBody(5), "v5-1")],
      "GET /console/api/flow/versions/5/report": [json(200, reportBody(5)), json(200, reportBody(5))],
      "GET /console/api/flow": [tagged(200, flowBody(), "flow-1")],
      "GET /console/api/flow/authenticators": [json(200, AUTHENTICATORS)],
      "PUT /console/api/flow/versions/5": [tagged(200, versionBody(5), "v5-2")],
    });
    const enrollmentTitle = en.flowStepTitle(3, en.flowAuthenticatorNames["enrollment"] ?? "");
    await screen.findByRole("heading", { name: enrollmentTitle });
    const enrollment = card(enrollmentTitle);
    await user.click(within(enrollment).getByRole("button", { name: en.flowRemoveStep(en.flowAuthenticatorNames["enrollment"] ?? "") }));
    await user.click(screen.getByRole("button", { name: en.flowRemoveAlternative(en.flowAuthenticatorNames["passkey"] ?? "") }));
    expect(screen.getByText(en.flowNoAlternatives)).toBeTruthy();
    await choose(document.body, en.flowNewAlternativeLabel, en.flowAuthenticatorNames["passkey"] ?? "", user);
    await user.click(screen.getByRole("button", { name: en.flowAddAlternative }));
    await user.click(screen.getByRole("button", { name: en.flowSaveDraft }));
    await waitFor(() => expect(sent.some((request) => request.method === "PUT")).toBe(true));
    expect(sent.find((request) => request.method === "PUT")?.body).toEqual({
      document: {
        description: DRAFT.description,
        minimum_assurance: "single_factor",
        steps: [
          { authenticator: "identifier", requirement: "required" },
          { authenticator: "password", requirement: "required" },
        ],
        alternatives: [{ authenticator: "passkey" }],
      },
    });
  });

  it("is published at level 3: the warnings and the administrators who could not sign in are shown before the slug", async () => {
    const final = versionBody(5, { state: "final", document: DRAFT });
    const { sent, user } = show("/tenants/acme/console/flow/versions/5", {
      "GET /console/api/me": [json(200, meBody([...WRITER, "users:read"]))],
      "GET /console/api/flow/versions/5": [tagged(200, final, "v5-1"), tagged(200, { ...final, in_force: true }, "v5-2")],
      "GET /console/api/flow/versions/5/report": [
        json(200, reportBody(5, [LOCKED_OUT])),
        json(200, reportBody(5, [LOCKED_OUT])),
        json(200, reportBody(5, [LOCKED_OUT])),
      ],
      "GET /console/api/flow": [tagged(200, flowBody(), "flow-1")],
      [`GET /console/api/users/${ANA}`]: [json(200, userBody(ANA, "ana@example.com", { display_name: "Ana Lima" }))],
      [`GET /console/api/users/${BIA}`]: [json(200, userBody(BIA, "bia@example.com", { display_name: "Bia Souza" }))],
      "POST /console/api/flow/versions/5:publish": [tagged(200, flowBody({ in_force: 5 }), "flow-2")],
    });
    await user.click(await screen.findByRole("button", { name: en.flowPublish }));
    const dialog = await screen.findByRole("dialog");
    expect(await within(dialog).findByText(LOCKED_OUT.message)).toBeTruthy();
    expect(within(dialog).getByText(en.flowLockedOutTitle)).toBeTruthy();
    expect(await within(dialog).findByText("Bia Souza")).toBeTruthy();
    const confirm = within(dialog).getByRole("button", { name: en.flowPublish });
    expect(confirm.getAttribute("aria-disabled") === "true" || confirm.hasAttribute("disabled")).toBe(true);
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("acme")), "acme");
    await user.click(confirm);
    expect(await screen.findByText(en.flowPublished(5))).toBeTruthy();
    const published = sent.find((request) => request.method === "POST");
    expect(published?.path).toBe("/console/api/flow/versions/5:publish");
    expect(published?.body).toEqual({ digest: "digest-5" });
    expect(published?.ifMatch).toBe('"flow-1"');
    expect(published?.idempotencyKey).not.toBeNull();
  });

  it("is put in report-only at level 1 for 1 to 30 days, 7 unless changed, with the tag of the flow", async () => {
    const final = versionBody(5, { state: "final" });
    const { sent, user } = show("/tenants/acme/console/flow/versions/5", {
      "GET /console/api/me": [json(200, meBody(WRITER))],
      "GET /console/api/flow/versions/5": [tagged(200, final, "v5-1"), tagged(200, { ...final, in_report_only: true }, "v5-2")],
      "GET /console/api/flow/versions/5/report": [json(200, reportBody(5))],
      "GET /console/api/flow": [tagged(200, flowBody(), "flow-1")],
      "PUT /console/api/flow/report-only": [
        tagged(
          200,
          flowBody({ report_only: { version: 5, started_at: "2026-12-05T09:00:00Z", until: "2026-12-19T09:00:00Z" } }),
          "flow-2",
        ),
      ],
    });
    await user.click(await screen.findByRole("button", { name: en.flowRunReportOnly }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.flowReportOnlySignInsValue)).toBeTruthy();
    expect(within(dialog).getByText(en.flowReportOnlyVersionValue)).toBeTruthy();
    const days = within(dialog).getByLabelText(en.flowReportOnlyDays) as HTMLInputElement;
    expect(days.value).toBe("7");
    await user.clear(days);
    await user.type(days, "31");
    expect(within(dialog).getByText(en.flowReportOnlyDaysInvalid)).toBeTruthy();
    await user.clear(days);
    await user.type(days, "14");
    expect(within(dialog).getByText(en.daysCount(14))).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: en.flowRunReportOnly }));
    expect(await screen.findByText(en.flowReportOnlyStarted(5))).toBeTruthy();
    const started = sent.find((request) => request.method === "PUT");
    expect(started?.path).toBe("/console/api/flow/report-only");
    expect(started?.body).toEqual({ version: 5, days: 14 });
    expect(started?.ifMatch).toBe('"flow-1"');
    expect(await screen.findByRole("button", { name: en.flowEndReportOnly })).toBeTruthy();
  });

  it("is simulated for a described person, the results side by side, and the form says it changes nothing", async () => {
    const decision = (steps: unknown[], methods: string[], acr: string) => ({
      steps,
      alternatives: ["passkey"],
      outcome: "completes",
      methods,
      assurance: methods.length > 1 ? "phishing_resistant" : "single_factor",
      acr,
    });
    const { sent, user } = show("/tenants/acme/console/flow/versions/5", {
      "GET /console/api/me": [json(200, meBody(WRITER))],
      "GET /console/api/flow/versions/5": [tagged(200, versionBody(5, { state: "final" }), "v5-1")],
      "GET /console/api/flow/versions/5/report": [json(200, reportBody(5))],
      "GET /console/api/flow": [tagged(200, flowBody(), "flow-1")],
      "POST /console/api/flow/versions/5/simulations": [
        json(200, {
          results: [
            {
              case: 0,
              version: decision(
                [
                  { key: "identifier", decision: "performed" },
                  { key: "password", decision: "performed" },
                  { key: "second_factor", decision: "performed", options: ["webauthn", "totp"] },
                  { key: "enrollment", decision: "passed_over", because: "condition_false" },
                ],
                ["password", "webauthn"],
                "urn:hodor:acr:mfa",
              ),
              in_force: decision(
                [
                  { key: "identifier", decision: "performed" },
                  { key: "password", decision: "performed" },
                ],
                ["password"],
                "urn:hodor:acr:single-factor",
              ),
              differs: true,
            },
          ],
        }),
      ],
    });
    await user.click(await screen.findByRole("button", { name: en.flowSimulate }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.flowSimulateLead)).toBeTruthy();
    await user.click(within(dialog).getByRole("radio", { name: en.flowDescribePerson }));
    await user.click(within(dialog).getByRole("checkbox", { name: en.flowMeans["webauthn"] ?? "" }));
    await user.click(within(dialog).getByLabelText(en.flowAddressLabel));
    await user.paste("203.0.113.20");
    await user.click(within(dialog).getByRole("button", { name: en.flowSimulate }));
    expect(await screen.findByText(en.flowThisVersion(5))).toBeTruthy();
    expect(screen.getByText(en.flowInForceNamed(en.flowVersionName(4)))).toBeTruthy();
    expect(screen.getByText(en.flowDiffers)).toBeTruthy();
    expect(screen.getByText(en.flowSimulationChangedNothing)).toBeTruthy();
    expect(
      screen.getByText(
        en.flowStepPassedOver(en.flowAuthenticatorNames["enrollment"] ?? "", en.flowPassedOverBecause["condition_false"] ?? ""),
      ),
    ).toBeTruthy();
    expect(screen.getByText(new RegExp(en.flowOptionsOffered(["Security key", "Authenticator application"])))).toBeTruthy();
    expect(screen.getByText(/urn:hodor:acr:single-factor/)).toBeTruthy();
    expect(sent.find((request) => request.method === "POST")?.body).toEqual({
      cases: [{ person: { means: ["password", "webauthn"], groups: [] }, context: { address: "203.0.113.20" } }],
    });
  });
});
