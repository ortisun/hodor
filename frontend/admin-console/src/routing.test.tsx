// The screens of routing rules and domains, rendered against answers
// written as the server writes them. See docs/architecture/admin-console.md,
// "Screens", and docs/api/admin-api.md, "Routing rules" and "Domains".

import { cleanup, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { Failure } from "./client";
import { describe as say, LANGUAGES } from "./messages";
import { en } from "./messages/en";
import { ptBR } from "./messages/pt-BR";
import { show } from "./showing";
import { applicationBody, BILLING, empty, GOOGLE, json, meBody, problem, providerBody, tagged } from "./testing";

afterEach(cleanup);

const EXAMPLE_RULE = "0193f7a1-0000-7000-8000-000000000081";
const BILLING_RULE = "0193f7a1-0000-7000-8000-000000000082";
const OFFICE_RULE = "0193f7a1-0000-7000-8000-000000000083";
const CORPORATE = "0193f1c2-0000-7000-8000-00000000000b";
const EXAMPLE = "0193f4b0-0000-7000-8000-000000000091";
const PARTNER = "0193f4b0-0000-7000-8000-000000000092";
const LOST = "0193f4b0-0000-7000-8000-000000000093";

/** Everything the routing screens may read and change. */
const ROUTING = [
  "identity-providers:read",
  "identity-providers:write",
  "applications:read",
  "domains:read",
  "domains:write",
];

/** A routing rule, as the console interface writes one. */
function ruleBody(more: Record<string, unknown> = {}) {
  return {
    id: EXAMPLE_RULE,
    name: "Example's people",
    priority: 100,
    application_id: null,
    domains: ["example.com"],
    networks: [],
    providers: ["corporate"],
    own_ways: false,
    created_at: "2026-12-04T18:00:00Z",
    updated_at: "2026-12-04T18:00:00Z",
    ...more,
  };
}

/** A domain, as the console interface writes one: verified unless told otherwise. */
function domainBody(more: Record<string, unknown> = {}) {
  const name = typeof more["name"] === "string" ? more["name"] : "example.com";
  return {
    id: EXAMPLE,
    name,
    status: "verified",
    record: {
      type: "TXT",
      name: `_hodor-challenge.${name}`,
      value: "hodor-domain-verification=Xq3vT7w2Lr9pZ4mN8bK1cY6hJ0sD5fGa",
    },
    claimed_by: { kind: "user", id: "0193f0aa-0000-7000-8000-000000000001" },
    claimed_at: "2026-12-04T10:00:00Z",
    verified_at: "2026-12-04T10:20:00Z",
    last_check: { at: "2026-12-04T10:20:00Z", outcome: "found" },
    failing_since: null,
    lookup_failing_since: null,
    lost_at: null,
    next_check_at: "2026-12-05T10:20:00Z",
    ...more,
  };
}

const corporate = () =>
  providerBody({ id: CORPORATE, alias: "corporate", display_name: "Example Corp", issuer: "https://login.example.com" });
const providers = () => json(200, { items: [providerBody(), corporate()] });
const applications = () => json(200, { items: [applicationBody()] });
const partner = (more: Record<string, unknown> = {}) =>
  domainBody({
    id: PARTNER,
    name: "partner.example.net",
    status: "unverified",
    verified_at: null,
    last_check: { at: "2026-12-04T11:00:00Z", outcome: "record_missing" },
    next_check_at: null,
    ...more,
  });
const domains = () => json(200, { items: [partner(), domainBody()] });
/** The tenant's host read, as the console interface writes it: none, while hosts are offered. */
const noHost = () => json(200, { host: null, target: "tenants.hodor.test" });

/** The tenant's host on the domain example.com, as the console interface writes it. */
function hostBody() {
  return {
    host: {
      id: "0193f4b0-0000-7000-8000-0000000000a1",
      name: "example.com",
      domain_id: EXAMPLE,
      issuer: "https://example.com",
      discovery: "https://example.com/.well-known/openid-configuration",
      made_by: { kind: "user", id: "0193f0aa-0000-7000-8000-000000000001" },
      made_at: "2026-12-05T09:00:00Z",
    },
    target: "tenants.hodor.test",
  };
}

/** The reads of a screen beside the rule or the rules: the names, and the domains' states. */
const beside = () => ({
  "GET /console/api/identity-providers": [providers()],
  "GET /console/api/applications?limit=100": [applications()],
  "GET /console/api/domains": [domains()],
});

describe("routing rules", () => {
  it("are under Access and domains under Settings, for whoever may read them", async () => {
    show("/tenants/acme/console/routing-rules", {
      "GET /console/api/me": [json(200, meBody(ROUTING))],
      "GET /console/api/routing-rules": [json(200, { items: [] })],
      ...beside(),
    });
    expect(await screen.findByText(en.noRoutingRules)).toBeTruthy();
    expect(screen.getByRole("link", { name: en.routingRules }).getAttribute("href")).toBe("/tenants/acme/console/routing-rules");
    expect(screen.getByRole("link", { name: en.domains }).getAttribute("href")).toBe("/tenants/acme/console/domains");
    expect(screen.getByText(en.access)).toBeTruthy();
    expect(screen.getByText(en.settings)).toBeTruthy();
    cleanup();

    // Without the domains' permission, no Settings and no domains.
    show("/tenants/acme/console/routing-rules", {
      "GET /console/api/me": [json(200, meBody(["identity-providers:read"]))],
      "GET /console/api/routing-rules": [json(200, { items: [] })],
      "GET /console/api/identity-providers": [providers()],
    });
    await screen.findByText(en.noRoutingRules);
    expect(screen.queryByRole("link", { name: en.domains })).toBeNull();
    expect(screen.queryByRole("button", { name: en.addRoutingRule })).toBeNull();
  });

  it("are listed in the order they are tried, applications' first, a domain not held marked as routing nothing", async () => {
    show("/tenants/acme/console/routing-rules", {
      "GET /console/api/me": [json(200, meBody(ROUTING))],
      "GET /console/api/routing-rules": [
        json(200, {
          items: [
            ruleBody({ priority: 10, domains: ["example.com", "partner.example.net", "gone.example.org"] }),
            ruleBody({
              id: BILLING_RULE,
              name: "Billing from the office",
              priority: 200,
              application_id: BILLING,
              domains: [],
              networks: ["203.0.113.0/24", "2001:db8::/32"],
              providers: ["google", "corporate"],
              own_ways: true,
            }),
          ],
        }),
      ],
      ...beside(),
    });
    const rows = (await screen.findAllByRole("row")).slice(1);
    expect(rows.map((row) => within(row).getAllByRole("link")[0]?.textContent)).toEqual([
      "Billing from the office",
      "Example's people",
    ]);
    const [billing, example] = rows;
    if (billing === undefined || example === undefined) {
      throw new Error("two rows");
    }
    expect(within(billing).getByText("Billing")).toBeTruthy();
    expect(within(billing).getByText(en.routingAnyAddress)).toBeTruthy();
    expect(within(billing).getByText("2001:db8::/32")).toBeTruthy();
    expect(within(billing).getByText("Google, Example Corp")).toBeTruthy();
    expect(within(billing).getByText(en.ownWaysAllowed)).toBeTruthy();
    expect(within(example).getByText(en.routingEverySignIn)).toBeTruthy();
    expect(within(example).getByText(en.routingAnyNetwork)).toBeTruthy();
    expect(within(example).getByText(en.ownWaysRefused)).toBeTruthy();
    // The unverified domain and the one not claimed route nothing; the verified one routes.
    expect(within(example).getAllByText(en.routesNothing)).toHaveLength(2);
    expect(within(example).getByRole("link", { name: "Example's people" }).getAttribute("href")).toBe(
      `/tenants/acme/console/routing-rules/${EXAMPLE_RULE}`,
    );
  });

  it("show the identifier of an application to whoever may not read applications, and mark no domain they may not read", async () => {
    const { sent } = show("/tenants/acme/console/routing-rules", {
      "GET /console/api/me": [json(200, meBody(["identity-providers:read"]))],
      "GET /console/api/routing-rules": [json(200, { items: [ruleBody({ application_id: BILLING })] })],
      "GET /console/api/identity-providers": [providers()],
    });
    expect(await screen.findByTitle(BILLING)).toBeTruthy();
    expect(screen.queryByText(en.routesNothing)).toBeNull();
    expect(sent.some((request) => request.path.startsWith("/console/api/applications"))).toBe(false);
    expect(sent.some((request) => request.path.startsWith("/console/api/domains"))).toBe(false);
  });

  it("are added with a form that says whom the rule sends where, and that they lose Hodor's own ways", async () => {
    const { sent, go, user } = show("/tenants/acme/console/routing-rules", {
      "GET /console/api/me": [json(200, meBody(ROUTING))],
      "GET /console/api/routing-rules": [json(200, { items: [] })],
      ...beside(),
      "POST /console/api/routing-rules": [
        json(422, {
          code: "federation.routing_rule_invalid",
          status: 422,
          detail: "the provider nowhere is not one of the tenant's",
          request_id: "request-1",
        }),
        json(201, ruleBody({ id: OFFICE_RULE, name: "The office", application_id: BILLING })),
      ],
    });
    await screen.findByText(en.noRoutingRules);
    await user.click(screen.getByRole("button", { name: en.addRoutingRule }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.level(1), { exact: false })).toBeTruthy();
    const add = within(dialog).getByRole("button", { name: en.addRoutingRule });
    expect(add.getAttribute("aria-disabled")).toBe("true");

    await user.click(within(dialog).getByLabelText(en.nameLabel));
    await user.paste("The office");
    await user.click(within(dialog).getByRole("combobox", { name: en.routingApplicationLabel }));
    await user.click(await screen.findByRole("option", { name: "Billing" }));
    await user.click(within(dialog).getByLabelText(en.routingDomainsLabel));
    await user.paste("example.com\npartner.example.net");
    await user.click(within(dialog).getByLabelText(en.routingNetworksLabel));
    await user.paste("203.0.113.0/24");
    await user.click(within(dialog).getByLabelText(en.routingProvidersLabel));
    await user.paste("corporate\nnowhere");

    // Before its button, whom it sends where, and that they lose Hodor's own ways.
    expect(
      within(dialog).getByText(
        `${en.routingSends({
          domains: ["example.com", "partner.example.net"],
          application: "Billing",
          networks: ["203.0.113.0/24"],
          providers: ["Example Corp", "nowhere"],
        })} ${en.routingOwnWaysOff}`,
      ),
    ).toBeTruthy();
    expect(within(dialog).getByText(en.routingOwnWaysOff, { exact: false }).textContent).toContain(
      "People whose address is at example.com or partner.example.net, signing in to Billing, coming from 203.0.113.0/24, are sent to Example Corp or nowhere.",
    );

    await user.click(add);
    expect(
      await within(dialog).findByText(en.routingRuleRefused("the provider nowhere is not one of the tenant's")),
    ).toBeTruthy();
    const typed = within(dialog).getByLabelText(en.routingProvidersLabel);
    await user.clear(typed);
    await user.click(typed);
    await user.paste("corporate");
    await user.click(within(dialog).getByLabelText(en.ownWaysSwitch));
    expect(within(dialog).getByText(en.routingOwnWaysOn, { exact: false })).toBeTruthy();
    await user.click(add);

    await waitFor(() => expect(go).toHaveBeenCalledWith({ name: "routingRule", id: OFFICE_RULE }));
    const posted = sent.filter((request) => request.method === "POST");
    expect(posted.at(-1)?.body).toEqual({
      name: "The office",
      priority: 100,
      application_id: BILLING,
      domains: ["example.com", "partner.example.net"],
      networks: ["203.0.113.0/24"],
      providers: ["corporate"],
      own_ways: true,
    });
    expect(posted.at(-1)?.idempotencyKey).not.toBeNull();
    expect(posted[0]?.idempotencyKey).not.toBe(posted[1]?.idempotencyKey);
  });

  it("show one rule in a sentence and in its parts, each domain with its state and a link to its page", async () => {
    show(`/tenants/acme/console/routing-rules/${EXAMPLE_RULE}`, {
      "GET /console/api/me": [json(200, meBody(ROUTING))],
      [`GET /console/api/routing-rules/${EXAMPLE_RULE}`]: [
        tagged(200, ruleBody({ domains: ["example.com", "partner.example.net"], providers: ["corporate", "google"] }), "rule-1"),
      ],
      "GET /console/api/identity-providers": [json(200, { items: [providerBody({ status: "disabled" }), corporate()] })],
      "GET /console/api/applications?limit=100": [applications()],
      "GET /console/api/domains": [domains()],
    });
    expect(await screen.findByRole("heading", { name: "Example's people" })).toBeTruthy();
    expect(
      await screen.findByText(
        "People whose address is at example.com or partner.example.net are sent to Example Corp or Google. They can no longer sign in with a password, a passkey, or a code or a link by email.",
      ),
    ).toBeTruthy();
    expect(screen.getByRole("link", { name: "example.com" }).getAttribute("href")).toBe(`/tenants/acme/console/domains/${EXAMPLE}`);
    expect(screen.getByRole("link", { name: "partner.example.net" }).getAttribute("href")).toBe(
      `/tenants/acme/console/domains/${PARTNER}`,
    );
    expect(screen.getByText(en.domainStatuses["verified"] ?? "")).toBeTruthy();
    expect(screen.getByText(en.domainStatuses["unverified"] ?? "")).toBeTruthy();
    expect(screen.getAllByText(en.routesNothing)).toHaveLength(1);
    expect(screen.getByRole("link", { name: "Example Corp" }).getAttribute("href")).toBe(
      `/tenants/acme/console/identity-providers/${CORPORATE}`,
    );
    expect(screen.getByRole("link", { name: "Google" }).getAttribute("href")).toBe(`/tenants/acme/console/identity-providers/${GOOGLE}`);
    expect(screen.getByText(en.providerLeftOut)).toBeTruthy();
    expect(screen.getByText(en.routingEverySignIn)).toBeTruthy();
  });

  it("change with the tag of the rule shown, show the latest when someone changed it, and are removed with the name typed", async () => {
    const { sent, go, user } = show(`/tenants/acme/console/routing-rules/${EXAMPLE_RULE}`, {
      "GET /console/api/me": [json(200, meBody(ROUTING))],
      [`GET /console/api/routing-rules/${EXAMPLE_RULE}`]: [
        tagged(200, ruleBody(), "rule-1"),
        tagged(200, ruleBody({ priority: 50 }), "rule-2"),
      ],
      ...beside(),
      [`PUT /console/api/routing-rules/${EXAMPLE_RULE}`]: [
        problem(412, "request.precondition_failed"),
        tagged(200, ruleBody({ priority: 50, name: "Example's staff" }), "rule-3"),
      ],
      [`DELETE /console/api/routing-rules/${EXAMPLE_RULE}`]: [empty(204)],
    });
    await user.click(await screen.findByRole("button", { name: en.changeRoutingRule }));
    let dialog = await screen.findByRole("dialog");
    expect((within(dialog).getByLabelText(en.nameLabel) as HTMLInputElement).value).toBe("Example's people");
    expect((within(dialog).getByLabelText(en.routingDomainsLabel) as HTMLTextAreaElement).value).toBe("example.com");
    expect((within(dialog).getByLabelText(en.routingProvidersLabel) as HTMLTextAreaElement).value).toBe("corporate");
    expect(within(dialog).getByText(en.routingOwnWaysOff, { exact: false })).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: en.saveRoutingRule }));
    expect(await within(dialog).findByText(en.changedSinceOpened)).toBeTruthy();
    expect(sent.find((request) => request.method === "PUT")?.ifMatch).toBe('"rule-1"');
    await user.click(within(dialog).getByRole("button", { name: en.showLatest }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    await user.click(await screen.findByRole("button", { name: en.changeRoutingRule }));
    dialog = await screen.findByRole("dialog");
    expect((within(dialog).getByLabelText(en.priorityLabel) as HTMLInputElement).value).toBe("50");
    const name = within(dialog).getByLabelText(en.nameLabel);
    await user.clear(name);
    await user.click(name);
    await user.paste("Example's staff");
    await user.click(within(dialog).getByRole("button", { name: en.saveRoutingRule }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const put = sent.filter((request) => request.method === "PUT").at(-1);
    expect(put?.ifMatch).toBe('"rule-2"');
    expect(put?.body).toEqual({
      name: "Example's staff",
      priority: 50,
      application_id: null,
      domains: ["example.com"],
      networks: [],
      providers: ["corporate"],
      own_ways: false,
    });
    expect(await screen.findByRole("heading", { name: "Example's staff" })).toBeTruthy();

    await user.click(screen.getByRole("button", { name: en.removeRoutingRule }));
    const removing = await screen.findByRole("dialog");
    expect(within(removing).getByText(en.level(2), { exact: false })).toBeTruthy();
    expect(within(removing).getByText(en.removeRoutingRulePeopleValue)).toBeTruthy();
    const confirm = within(removing).getByRole("button", { name: en.removeRoutingRule });
    expect(confirm.getAttribute("aria-disabled")).toBe("true");
    await user.type(within(removing).getByLabelText(en.typeToConfirm("Example's staff")), "Example's staff");
    await user.click(confirm);
    await waitFor(() => expect(go).toHaveBeenCalledWith({ name: "routingRules" }));
    expect(sent.at(-1)).toMatchObject({ method: "DELETE", ifMatch: '"rule-3"' });
  });

  it("offer whoever may only read them nothing to change", async () => {
    show(`/tenants/acme/console/routing-rules/${EXAMPLE_RULE}`, {
      "GET /console/api/me": [json(200, meBody(["identity-providers:read"]))],
      [`GET /console/api/routing-rules/${EXAMPLE_RULE}`]: [json(200, ruleBody())],
      "GET /console/api/identity-providers": [providers()],
    });
    expect(await screen.findByRole("heading", { name: "Example's people" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.changeRoutingRule })).toBeNull();
    expect(screen.queryByRole("button", { name: en.removeRoutingRule })).toBeNull();
  });

  it("say whom a rule sends where in Brazilian Portuguese", () => {
    expect(
      ptBR.routingSends({ domains: ["example.com"], application: "Billing", networks: [], providers: ["Example Corp", "Google"] }),
    ).toBe("As pessoas com endereço em example.com, que entram em Billing, são enviadas para Example Corp ou Google.");
    expect(en.routingSends({ domains: [], application: null, networks: [], providers: [] })).toBe(
      "Everyone who signs in is offered no provider.",
    );
  });
});

describe("domains", () => {
  it("are listed by name, with each one's state, its last check in words and its next check", async () => {
    show("/tenants/acme/console/domains", {
      "GET /console/api/me": [json(200, meBody(["domains:read"]))],
      "GET /console/api/host": [noHost()],
      "GET /console/api/domains": [
        json(200, {
          items: [
            partner(),
            domainBody({
              id: LOST,
              name: "lost.example.org",
              status: "failing",
              last_check: { at: "2026-12-04T12:00:00Z", outcome: "lookup_failed" },
            }),
            domainBody(),
          ],
        }),
      ],
    });
    const rows = (await screen.findAllByRole("row")).slice(1);
    expect(rows.map((row) => within(row).getByRole("link").textContent)).toEqual([
      "example.com",
      "lost.example.org",
      "partner.example.net",
    ]);
    expect(screen.getByText(en.checkOutcomes["found"] ?? "")).toBeTruthy();
    expect(screen.getByText(en.checkOutcomes["lookup_failed"] ?? "")).toBeTruthy();
    expect(screen.getByText(en.checkOutcomes["record_missing"] ?? "")).toBeTruthy();
    expect(screen.getByText(en.domainStatuses["failing"] ?? "")).toBeTruthy();
    expect(screen.getByText(en.checkedOnlyWhenAsked)).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.claimDomain })).toBeNull();
  });

  it("are claimed with a form, after which the domain's page shows its record; a refusal is said in words", async () => {
    const { sent, go, user } = show("/tenants/acme/console/domains", {
      "GET /console/api/me": [json(200, meBody(ROUTING))],
      "GET /console/api/host": [noHost()],
      "GET /console/api/domains": [json(200, { items: [] })],
      "POST /console/api/domains": [problem(409, "tenant.domain_taken"), json(201, partner({ last_check: null }))],
    });
    expect(await screen.findByText(en.noDomains)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.claimDomain }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.level(0), { exact: false })).toBeTruthy();
    await user.click(within(dialog).getByLabelText(en.nameLabel));
    await user.paste("partner.example.net");
    const claim = within(dialog).getByRole("button", { name: en.claimDomain });
    await user.click(claim);
    expect(await within(dialog).findByText(en.valueInvalid["tenant.domain_taken"] ?? "")).toBeTruthy();
    await user.click(claim);
    await waitFor(() => expect(go).toHaveBeenCalledWith({ name: "domain", id: PARTNER }));
    expect(sent.at(-1)?.body).toEqual({ name: "partner.example.net" });
  });

  it("show the record to publish with buttons that copy it, the state in words, and the rules that name it", async () => {
    show(`/tenants/acme/console/domains/${PARTNER}`, {
      "GET /console/api/me": [json(200, meBody(ROUTING))],
      "GET /console/api/host": [noHost()],
      [`GET /console/api/domains/${PARTNER}`]: [
        tagged(
          200,
          partner({
            status: "failing",
            failing_since: "2026-12-04T11:00:00Z",
            lookup_failing_since: "2026-12-04T12:00:00Z",
            next_check_at: "2026-12-04T13:00:00Z",
          }),
          "domain-1",
        ),
      ],
      "GET /console/api/routing-rules": [
        json(200, {
          items: [
            ruleBody({ domains: ["partner.example.net", "example.com"] }),
            ruleBody({ id: BILLING_RULE, name: "Billing from the office", domains: ["example.com"] }),
          ],
        }),
      ],
    });
    expect(await screen.findByRole("heading", { name: "partner.example.net" })).toBeTruthy();
    expect(screen.getByText(en.domainStateLeads["failing"] ?? "")).toBeTruthy();
    expect(screen.getByText("_hodor-challenge.partner.example.net")).toBeTruthy();
    expect(screen.getByText("hodor-domain-verification=Xq3vT7w2Lr9pZ4mN8bK1cY6hJ0sD5fGa")).toBeTruthy();
    expect(screen.getByRole("button", { name: en.copyRecordName })).toBeTruthy();
    expect(screen.getByRole("button", { name: en.copyRecordValue })).toBeTruthy();
    expect(screen.getByText(en.recordFailingSinceLabel)).toBeTruthy();
    expect(screen.getByText(en.lookupFailingSinceLabel)).toBeTruthy();
    expect(screen.queryByText(en.lostAtLabel)).toBeNull();
    expect(screen.getByText(en.checkOutcomes["record_missing"] ?? "")).toBeTruthy();
    expect((await screen.findByRole("link", { name: "Example's people" })).getAttribute("href")).toBe(
      `/tenants/acme/console/routing-rules/${EXAMPLE_RULE}`,
    );
    expect(screen.queryByRole("link", { name: "Billing from the office" })).toBeNull();
  });

  it("are verified now, with the tag of the domain shown, and what the check found is said in words", async () => {
    const { sent, user } = show(`/tenants/acme/console/domains/${PARTNER}`, {
      "GET /console/api/me": [json(200, meBody(ROUTING))],
      "GET /console/api/host": [noHost()],
      [`GET /console/api/domains/${PARTNER}`]: [tagged(200, partner(), "domain-1")],
      "GET /console/api/routing-rules": [json(200, { items: [] })],
      [`POST /console/api/domains/${PARTNER}:verify`]: [
        tagged(200, partner({ last_check: { at: "2026-12-04T12:00:00Z", outcome: "record_mismatch" } }), "domain-2"),
        tagged(
          200,
          partner({
            status: "verified",
            verified_at: "2026-12-04T12:05:00Z",
            last_check: { at: "2026-12-04T12:05:00Z", outcome: "found" },
            next_check_at: "2026-12-05T12:05:00Z",
          }),
          "domain-3",
        ),
      ],
    });
    expect(await screen.findByText(en.domainRulesNone)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.verifyDomain }));
    expect(
      (await screen.findAllByText(en.domainCheckFound("partner.example.net", en.checkOutcomes["record_mismatch"] ?? "")))
        .length,
    ).toBeGreaterThan(0);
    await user.click(screen.getByRole("button", { name: en.verifyDomain }));
    expect((await screen.findAllByText(en.domainVerified("partner.example.net"))).length).toBeGreaterThan(0);
    expect(screen.getByText(en.domainStateLeads["verified"] ?? "")).toBeTruthy();
    const verified = sent.filter((request) => request.path.endsWith(":verify"));
    expect(verified.map((request) => request.ifMatch)).toEqual(['"domain-1"', '"domain-2"']);
    expect(verified.every((request) => request.idempotencyKey !== null)).toBe(true);
  });

  it("are released at level 3, with the name typed in full", async () => {
    const { sent, go, user } = show(`/tenants/acme/console/domains/${EXAMPLE}`, {
      "GET /console/api/me": [json(200, meBody(ROUTING))],
      "GET /console/api/host": [noHost()],
      [`GET /console/api/domains/${EXAMPLE}`]: [tagged(200, domainBody(), "domain-1")],
      "GET /console/api/routing-rules": [json(200, { items: [ruleBody()] })],
      [`DELETE /console/api/domains/${EXAMPLE}`]: [empty(204)],
    });
    await user.click(await screen.findByRole("button", { name: en.releaseDomain }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.level(3), { exact: false })).toBeTruthy();
    expect(within(dialog).getByText(en.releaseDomainRoutingValue)).toBeTruthy();
    expect(within(dialog).getByText(en.releaseDomainOthersValue)).toBeTruthy();
    const release = within(dialog).getByRole("button", { name: en.releaseDomain });
    expect(release.getAttribute("aria-disabled")).toBe("true");
    await user.type(within(dialog).getByLabelText(en.typeToConfirm("example.com")), "example.com");
    await user.click(release);
    await waitFor(() => expect(go).toHaveBeenCalledWith({ name: "domains" }));
    expect(sent.at(-1)).toMatchObject({ method: "DELETE", ifMatch: '"domain-1"' });
  });

  it("offer whoever may only read them nothing to change, and no rules without the providers' permission", async () => {
    const { sent } = show(`/tenants/acme/console/domains/${EXAMPLE}`, {
      "GET /console/api/me": [json(200, meBody(["domains:read"]))],
      "GET /console/api/host": [noHost()],
      [`GET /console/api/domains/${EXAMPLE}`]: [json(200, domainBody())],
    });
    expect(await screen.findByRole("heading", { name: "example.com" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.verifyDomain })).toBeNull();
    expect(screen.queryByRole("button", { name: en.releaseDomain })).toBeNull();
    expect(screen.queryByText(en.domainRulesTitle)).toBeNull();
    expect(sent.some((request) => request.path.startsWith("/console/api/routing-rules"))).toBe(false);
  });

  it("show the tenant's host above them, its issuer and the name to point it at to copy, and mark it", async () => {
    show("/tenants/acme/console/domains", {
      "GET /console/api/me": [json(200, meBody(["domains:read"]))],
      "GET /console/api/host": [json(200, hostBody())],
      "GET /console/api/domains": [domains()],
    });
    expect(await screen.findByRole("heading", { name: en.hostTitle })).toBeTruthy();
    expect(screen.getByText("https://example.com")).toBeTruthy();
    expect(screen.getByText("https://example.com/.well-known/openid-configuration")).toBeTruthy();
    expect(screen.getByText("tenants.hodor.test")).toBeTruthy();
    expect(screen.getByRole("button", { name: en.copyIssuer })).toBeTruthy();
    expect(screen.getByRole("button", { name: en.copyTarget })).toBeTruthy();
    const rows = (await screen.findAllByRole("row")).slice(1);
    const hosted = rows.find((row) => within(row).queryByRole("link", { name: "example.com" }) !== null);
    expect(hosted && within(hosted).getByText(en.hostBadge)).toBeTruthy();
    // Whoever may only read the domains removes nothing.
    expect(screen.queryByRole("button", { name: en.removeHost })).toBeNull();
  });

  it("say when the installation offers no host, and offer none to make", async () => {
    show(`/tenants/acme/console/domains/${EXAMPLE}`, {
      "GET /console/api/me": [json(200, meBody(ROUTING))],
      "GET /console/api/host": [json(200, { host: null, target: null })],
      [`GET /console/api/domains/${EXAMPLE}`]: [json(200, domainBody())],
      "GET /console/api/routing-rules": [json(200, { items: [] })],
    });
    expect(await screen.findByText(en.domainIsNotHost)).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.makeHost })).toBeNull();
  });

  it("make a verified domain the tenant's host at level 3, saying it is a second issuer and keys are registered again", async () => {
    const { sent, user } = show(`/tenants/acme/console/domains/${EXAMPLE}`, {
      "GET /console/api/me": [json(200, meBody(ROUTING))],
      "GET /console/api/host": [tagged(200, { host: null, target: "tenants.hodor.test" }, "host-1"), json(200, hostBody())],
      [`GET /console/api/domains/${EXAMPLE}`]: [json(200, domainBody())],
      "GET /console/api/routing-rules": [json(200, { items: [] })],
      "PUT /console/api/host": [problem(409, "tenant.host_domain_not_verified"), json(200, hostBody())],
    });
    await user.click(await screen.findByRole("button", { name: en.makeHost }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.level(3), { exact: false })).toBeTruthy();
    expect(within(dialog).getByText(en.makeHostIssuerValue("https://example.com"))).toBeTruthy();
    expect(within(dialog).getByText(en.makeHostKeysValue)).toBeTruthy();
    expect(within(dialog).getByText(en.hostTargetLead("tenants.hodor.test"))).toBeTruthy();
    const make = within(dialog).getByRole("button", { name: en.makeHost });
    expect(make.getAttribute("aria-disabled")).toBe("true");
    await user.click(within(dialog).getByLabelText(en.typeToConfirm("example.com")));
    await user.paste("example.com");
    await user.click(make);
    expect(await within(dialog).findByText(en.valueInvalid["tenant.host_domain_not_verified"] ?? "")).toBeTruthy();
    await user.click(make);
    expect(await screen.findByText(en.domainIsHost)).toBeTruthy();
    const made = sent.filter((request) => request.method === "PUT");
    expect(made.at(-1)).toMatchObject({ path: "/console/api/host", body: { domain_id: EXAMPLE }, ifMatch: '"host-1"' });
    expect(screen.queryByRole("button", { name: en.makeHost })).toBeNull();
  });

  it("remove the tenant's host at level 3, with its name typed in full", async () => {
    const { sent, user } = show("/tenants/acme/console/domains", {
      "GET /console/api/me": [json(200, meBody(ROUTING))],
      "GET /console/api/host": [tagged(200, hostBody(), "host-2"), json(200, { host: null, target: "tenants.hodor.test" })],
      "GET /console/api/domains": [domains()],
      "DELETE /console/api/host": [empty(204)],
    });
    await user.click(await screen.findByRole("button", { name: en.removeHost }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.level(3), { exact: false })).toBeTruthy();
    expect(within(dialog).getByText(en.removeHostIssuerValue)).toBeTruthy();
    await user.click(within(dialog).getByLabelText(en.typeToConfirm("example.com")));
    await user.paste("example.com");
    await user.click(within(dialog).getByRole("button", { name: en.removeHost }));
    expect(await screen.findByText(en.hostNone)).toBeTruthy();
    expect(sent.find((request) => request.method === "DELETE")).toMatchObject({
      path: "/console/api/host",
      ifMatch: '"host-2"',
    });
  });
});

describe("the refusals of routing rules and domains", () => {
  it("are said in words in every language, a rule's with the part the server names", () => {
    const codes = [
      "federation.routing_rule_invalid",
      "federation.too_many_routing_rules",
      "federation.routing_rule_not_found",
      "federation.routing_rule_modified_concurrently",
      "tenant.domain_not_found",
      "tenant.domain_already_claimed",
      "tenant.domain_taken",
      "tenant.too_many_domains",
      "tenant.domain_changed",
      "tenant.domain_name_invalid",
    ];
    for (const language of LANGUAGES) {
      for (const code of codes) {
        expect(say(new Failure(code, 422, "request-7"), language), `${language.locale} ${code}`).not.toContain("request-7");
      }
      expect(say(new Failure("federation.routing_rule_invalid", 422, null, "priority"), language)).toBe(
        language.routingRuleRefused("priority"),
      );
    }
  });
});
