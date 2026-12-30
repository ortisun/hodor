// What a provider does after the first sign-in and when it is disabled,
// in its form and on its page: the automatic linking domains, the
// precedence of each field, the group mappings and the disable policy,
// and the run of a disable policy (Issue-184, Decision 0130).

import { act, cleanup, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Failure } from "./client";
import { describe as say, moment } from "./messages";
import { en } from "./messages/en";
import { show } from "./showing";
import { FINANCE, GOOGLE, json, meBody, namedBody, PAYABLES, providerBody } from "./testing";

afterEach(cleanup);

/** An administrator of providers who may read and change groups and read the tenant's domains. */
const MAPPER = ["identity-providers:read", "identity-providers:write", "groups:read", "groups:write", "domains:read"];
/** The same administrator, who may read groups but not change them. */
const READER = ["identity-providers:read", "identity-providers:write", "groups:read", "domains:read"];

const PROVIDER = `/console/api/identity-providers/${GOOGLE}`;
const PAGE = `/tenants/acme/console/identity-providers/${GOOGLE}`;
const STARTED = "2026-12-06T09:00:00Z";
/** A distinguished name, as a directory answers `memberOf`: pasted, not typed. */
const FINANCE_DN = "cn=finance-staff,ou=groups,ou=headquarters,dc=example,dc=com";

/** The tenant's domains: example.com held verified, partner.example.net only claimed. */
const domains = () =>
  json(200, {
    items: [
      {
        id: "0193f5a0-0000-7000-8000-000000000001",
        name: "example.com",
        status: "verified",
        record: { type: "TXT", name: "_hodor-challenge.example.com", value: "hodor-domain-verification=one" },
        claimed_at: "2026-12-04T10:00:00Z",
        verified_at: "2026-12-04T10:20:00Z",
        last_check: { at: "2026-12-04T10:20:00Z", outcome: "found" },
        failing_since: null,
        lookup_failing_since: null,
        lost_at: null,
        next_check_at: "2026-12-05T10:20:00Z",
      },
      {
        id: "0193f5a0-0000-7000-8000-000000000002",
        name: "partner.example.net",
        status: "unverified",
        record: { type: "TXT", name: "_hodor-challenge.partner.example.net", value: "hodor-domain-verification=two" },
        claimed_at: "2026-12-04T11:00:00Z",
        verified_at: null,
        last_check: null,
        failing_since: null,
        lookup_failing_since: null,
        lost_at: null,
        next_check_at: null,
      },
    ],
  });

/** Google, with a provider's lifecycle: two domains, a precedence, a mapping and its disable policy. */
const lifecycleBody = (more: Record<string, unknown> = {}) =>
  providerBody({
    automatic_linking_domains: ["example.com", "partner.example.net"],
    precedence: { given_name: "provider" },
    group_mappings: [{ claim: "groups", value: "finance-staff", group_id: FINANCE }],
    on_disable: "end_sessions",
    policy_run: null,
    custom_attributes: {},
    ...more,
  });

const run = (people: number) => ({ policy: "unlink", started_at: STARTED, people });

type User = ReturnType<typeof show>["user"];

/** Chooses an option of a selector of the dialog. */
async function choose(user: User, dialog: HTMLElement, label: string, option: string) {
  await user.click(within(dialog).getByRole("combobox", { name: label }));
  await user.click(await screen.findByRole("option", { name: option }));
}

/** Types a value by pasting it, which a long value needs to keep the test fast. */
async function paste(user: User, field: HTMLElement, value: string) {
  await user.click(field);
  await user.paste(value);
}

/** Opens the form that adds a provider, from the list of providers. */
async function adding(user: User) {
  await user.click(await screen.findByRole("button", { name: en.addProvider }));
  return screen.findByRole("dialog");
}

/** Which of the four parts the form shows. */
function parts(dialog: HTMLElement) {
  return {
    linking: within(dialog).queryByLabelText(en.automaticLinkingLabel) !== null,
    precedence: within(dialog).queryByRole("combobox", { name: en.precedenceName }) !== null,
    groups: within(dialog).queryByRole("button", { name: en.addMapping }) !== null,
    disable: within(dialog).queryByRole("radio", { name: en.disablePolicyNames["keep"] }) !== null,
  };
}

const list = (more: Record<string, Response[]> = {}) => ({
  "GET /console/api/me": [json(200, meBody(MAPPER))],
  "GET /console/api/identity-providers": [json(200, { items: [] })],
  "GET /console/api/domains": [domains()],
  ...more,
});

describe("the four parts of the provider's form", () => {
  it("are each present for the kinds that take them, and absent with the sentence that says why for the others", async () => {
    const { user } = show("/tenants/acme/console/identity-providers", list());
    const dialog = await adding(user);
    const every = { linking: true, precedence: true, groups: true, disable: true };

    expect(parts(dialog)).toEqual(every);
    for (const kind of ["ldap", "saml"]) {
      await choose(user, dialog, en.providerKindLabel, en.providerKindNames[kind] ?? kind);
      expect(parts(dialog), kind).toEqual(every);
    }

    await choose(user, dialog, en.providerKindLabel, en.providerKindNames["github"] ?? "");
    expect(parts(dialog)).toEqual({ ...every, groups: false });
    expect(within(dialog).getByText(en.groupMappingsAbsent["github"] ?? "")).toBeTruthy();

    await choose(user, dialog, en.providerKindLabel, en.providerKindNames["apple"] ?? "");
    expect(parts(dialog)).toEqual({ ...every, precedence: false, groups: false });
    expect(within(dialog).getByText(en.precedenceAppleAbsent)).toBeTruthy();
    expect(within(dialog).getByText(en.groupMappingsAbsent["apple"] ?? "")).toBeTruthy();

    for (const kind of ["facebook", "linkedin"]) {
      await choose(user, dialog, en.providerKindLabel, en.providerKindNames[kind] ?? kind);
      expect(parts(dialog), kind).toEqual({ ...every, linking: false, groups: false });
      expect(within(dialog).getByText(en.automaticLinkingAbsent[kind] ?? "")).toBeTruthy();
      expect(within(dialog).getByText(en.groupMappingsAbsent[kind] ?? "")).toBeTruthy();
    }

    await choose(user, dialog, en.providerKindLabel, en.providerKindNames["microsoft"] ?? "");
    expect(parts(dialog)).toEqual(every);
    await user.click(within(dialog).getByRole("switch", { name: en.microsoftAnyTenantSwitch }));
    expect(parts(dialog)).toEqual({ ...every, linking: false, groups: false });
    expect(within(dialog).getByText(en.automaticLinkingAbsent["microsoft_any"] ?? "")).toBeTruthy();
    expect(within(dialog).getByText(en.groupMappingsAbsent["microsoft_any"] ?? "")).toBeTruthy();
  });

  it("offers a row for each field GitHub gives and each custom attribute, and says when the provider replaces a person's change", async () => {
    const { user } = show("/tenants/acme/console/identity-providers", list());
    const dialog = await adding(user);
    await choose(user, dialog, en.providerKindLabel, en.providerKindNames["github"] ?? "");
    for (const label of [en.precedenceName, en.claimLabel("picture"), en.claimLabel("website")]) {
      expect(within(dialog).getByRole("combobox", { name: label })).toBeTruthy();
    }
    for (const label of [en.language, en.claimLabel("given_name"), en.claimLabel("address.formatted")]) {
      expect(within(dialog).queryByRole("combobox", { name: label })).toBeNull();
    }
    // Without the schema, the custom attribute is typed; it then has its row.
    await user.click(within(dialog).getAllByRole("button", { name: en.addPair })[0] as HTMLElement);
    await paste(user, within(dialog).getByLabelText(en.pairCustomAttribute(1)), "department");
    expect(within(dialog).queryByRole("combobox", { name: en.precedenceCustomAttribute("department") })).toBeNull();
    await paste(user, within(dialog).getByLabelText(en.pairFrom(1)), "company");
    expect(within(dialog).getByRole("combobox", { name: en.precedenceCustomAttribute("department") })).toBeTruthy();

    expect(within(dialog).queryByText(en.precedenceReplacesTheirs)).toBeNull();
    await choose(user, dialog, en.claimLabel("picture"), en.precedenceNames["provider"] ?? "");
    expect(within(dialog).getByText(en.precedenceReplacesTheirs)).toBeTruthy();
    expect(within(dialog).getByText(en.precedenceHint)).toBeTruthy();
  });

  it("offers a directory a row for each standard claim its attributes give, the parts of the address as one", async () => {
    const { user } = show("/tenants/acme/console/identity-providers", list());
    const dialog = await adding(user);
    await choose(user, dialog, en.providerKindLabel, en.providerKindNames["ldap"] ?? "");
    expect(within(dialog).getByRole("combobox", { name: en.precedenceName })).toBeTruthy();
    expect(within(dialog).queryByRole("combobox", { name: en.claimLabel("address.formatted") })).toBeNull();
    await user.click(within(dialog).getAllByRole("button", { name: en.addPair })[0] as HTMLElement);
    await choose(user, dialog, en.pairClaim(1), "address.locality");
    await paste(user, within(dialog).getByLabelText(en.pairFrom(1)), "l");
    expect(within(dialog).getByRole("combobox", { name: en.claimLabel("address.formatted") })).toBeTruthy();
    expect(within(dialog).queryByRole("combobox", { name: en.claimLabel("given_name") })).toBeNull();
    expect(within(dialog).queryByRole("combobox", { name: en.language })).toBeNull();
  });
});

describe("adding a provider with its lifecycle", () => {
  it("sends the domains, the precedence, the mappings and the disable policy, and marks a domain that links nothing yet", async () => {
    const { sent, go, user } = show(
      "/tenants/acme/console/identity-providers",
      list({ "POST /console/api/identity-providers": [json(201, lifecycleBody())] }),
    );
    const dialog = await adding(user);
    await paste(user, within(dialog).getByLabelText(en.aliasLabel), "google");
    await paste(user, within(dialog).getByLabelText(en.providerNameLabel), "Google");
    await paste(user, within(dialog).getByLabelText(en.issuerLabel), "https://accounts.google.com");
    await paste(user, within(dialog).getByLabelText(en.clientIdLabel), "1234.apps.googleusercontent.com");
    await paste(user, within(dialog).getByLabelText(en.clientSecretLabel), "the secret");

    await paste(user, within(dialog).getByLabelText(en.automaticLinkingLabel), "Example.com\npartner.example.net.\nexample.com");
    const marked = within(dialog).getByText(en.linksNothingYet).closest("li");
    expect(marked?.textContent).toContain("partner.example.net");
    expect(within(dialog).getAllByText(en.linksNothingYet)).toHaveLength(1);

    await choose(user, dialog, en.claimLabel("given_name"), en.precedenceNames["provider"] ?? "");
    await user.click(within(dialog).getByRole("button", { name: en.addMapping }));
    await paste(user, within(dialog).getByLabelText(en.mappingClaimLabel(1)), "groups");
    await paste(user, within(dialog).getByLabelText(en.mappingValueLabel(1)), FINANCE_DN);
    await paste(user, within(dialog).getByRole("combobox", { name: en.mappingGroupLabel(1) }), FINANCE);
    await user.click(await screen.findByRole("option", { name: FINANCE }));
    await user.click(within(dialog).getByRole("radio", { name: en.disablePolicyNames["end_sessions"] }));

    await user.click(within(dialog).getByRole("button", { name: en.addProvider }));
    await waitFor(() => expect(go).toHaveBeenCalledWith({ name: "provider", id: GOOGLE }));
    expect(sent.find((request) => request.method === "POST")?.body).toEqual({
      alias: "google",
      kind: "openid_connect",
      display_name: "Google",
      issuer: "https://accounts.google.com",
      client_id: "1234.apps.googleusercontent.com",
      client_secret: "the secret",
      scopes: ["openid", "email", "profile"],
      creates_users: true,
      trusts_email: false,
      custom_attributes: {},
      automatic_linking_domains: ["example.com", "partner.example.net"],
      precedence: { given_name: "provider" },
      group_mappings: [{ claim: "groups", value: FINANCE_DN, group_id: FINANCE }],
      on_disable: "end_sessions",
    });
  });

  it("never sends group mappings for someone who may not change groups", async () => {
    const { sent, user } = show(
      "/tenants/acme/console/identity-providers",
      list({
        "GET /console/api/me": [json(200, meBody(READER))],
        "POST /console/api/identity-providers": [json(201, lifecycleBody())],
      }),
    );
    const dialog = await adding(user);
    expect(within(dialog).queryByRole("button", { name: en.addMapping })).toBeNull();
    expect(within(dialog).getByText(en.groupMappingsReadOnly)).toBeTruthy();
    await paste(user, within(dialog).getByLabelText(en.aliasLabel), "google");
    await paste(user, within(dialog).getByLabelText(en.providerNameLabel), "Google");
    await paste(user, within(dialog).getByLabelText(en.issuerLabel), "https://accounts.google.com");
    await paste(user, within(dialog).getByLabelText(en.clientIdLabel), "1234");
    await paste(user, within(dialog).getByLabelText(en.clientSecretLabel), "the secret");
    await user.click(within(dialog).getByRole("button", { name: en.addProvider }));
    await waitFor(() => expect(sent.some((request) => request.method === "POST")).toBe(true));
    const body = sent.find((request) => request.method === "POST")?.body as Record<string, unknown>;
    expect(body).not.toHaveProperty("group_mappings");
    expect(body["on_disable"]).toBe("keep");
  });
});

describe("the page of a provider with its lifecycle", () => {
  it("shows the domains, the precedence, each group by name with a link, and the disable policy, and sends the mappings changed", async () => {
    const { sent, user } = show(PAGE, {
      "GET /console/api/me": [json(200, meBody(MAPPER))],
      [`GET ${PROVIDER}`]: [json(200, lifecycleBody())],
      "GET /console/api/domains": [domains(), domains()],
      [`GET /console/api/groups/${FINANCE}`]: [json(200, namedBody(FINANCE, "Finance"))],
      [`PATCH ${PROVIDER}`]: [json(200, lifecycleBody())],
    });
    const finance = await screen.findByRole("link", { name: "Finance" });
    expect(finance.getAttribute("href")).toBe(`/tenants/acme/console/groups/${FINANCE}`);
    expect(screen.getByText("finance-staff")).toBeTruthy();
    expect(screen.getByRole("link", { name: "example.com" })).toBeTruthy();
    expect(screen.getByText(en.linksNothingYet).closest("li")?.textContent).toContain("partner.example.net");
    expect(screen.getByText(en.precedenceNames["provider"] ?? "")).toBeTruthy();
    expect(screen.getByText(en.disablePolicyNames["end_sessions"] ?? "")).toBeTruthy();

    await user.click(screen.getByRole("button", { name: en.changeSettings }));
    const dialog = await screen.findByRole("dialog");
    expect((within(dialog).getByLabelText(en.mappingClaimLabel(1)) as HTMLInputElement).value).toBe("groups");
    const save = within(dialog).getByRole("button", { name: en.saveSettings });
    expect(save.getAttribute("aria-disabled")).toBe("true");
    await user.click(within(dialog).getByRole("button", { name: en.addMapping }));
    await paste(user, within(dialog).getByLabelText(en.mappingClaimLabel(2)), "memberOf");
    await paste(user, within(dialog).getByLabelText(en.mappingValueLabel(2)), FINANCE_DN);
    await paste(user, within(dialog).getByRole("combobox", { name: en.mappingGroupLabel(2) }), PAYABLES);
    await user.click(await screen.findByRole("option", { name: PAYABLES }));
    await user.click(save);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "PATCH")?.body).toEqual({
      group_mappings: [
        { claim: "groups", value: "finance-staff", group_id: FINANCE },
        { claim: "memberOf", value: FINANCE_DN, group_id: PAYABLES },
      ],
    });
  });

  it("shows the mappings read only to someone who may not change groups, and never sends them", async () => {
    const { sent, user } = show(PAGE, {
      "GET /console/api/me": [json(200, meBody(READER))],
      [`GET ${PROVIDER}`]: [json(200, lifecycleBody())],
      "GET /console/api/domains": [domains(), domains()],
      [`GET /console/api/groups/${FINANCE}`]: [json(200, namedBody(FINANCE, "Finance"))],
      [`PATCH ${PROVIDER}`]: [json(200, lifecycleBody({ on_disable: "unlink" }))],
    });
    await screen.findByRole("link", { name: "Finance" });
    await user.click(screen.getByRole("button", { name: en.changeSettings }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByRole("button", { name: en.addMapping })).toBeNull();
    expect(within(dialog).queryByLabelText(en.mappingClaimLabel(1))).toBeNull();
    expect(within(dialog).getByText("Finance")).toBeTruthy();
    expect(within(dialog).getByText(en.groupMappingsReadOnly)).toBeTruthy();
    await user.click(within(dialog).getByRole("radio", { name: en.disablePolicyNames["unlink"] }));
    await user.click(within(dialog).getByRole("button", { name: en.saveSettings }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "PATCH")?.body).toEqual({ on_disable: "unlink" });
  });

  it("says why Apple keeps nobody up to date and gives no group", async () => {
    show(PAGE, {
      "GET /console/api/me": [json(200, meBody(MAPPER))],
      [`GET ${PROVIDER}`]: [
        json(
          200,
          lifecycleBody({
            kind: "apple",
            precedence: {},
            group_mappings: [],
            automatic_linking_domains: [],
            apple: { team_id: "TEAM123456", key_id: "KEY1234567" },
          }),
        ),
      ],
      "GET /console/api/domains": [domains()],
    });
    expect(await screen.findByText(en.precedenceAppleAbsent)).toBeTruthy();
    expect(screen.getByText(en.groupMappingsAbsent["apple"] ?? "")).toBeTruthy();
    expect(screen.getByText(en.noAutomaticLinking)).toBeTruthy();
  });
});

describe("disabling a provider with a policy", () => {
  it("asks for the policy, the provider's own chosen, sends the one chosen, and shows its run", async () => {
    const { sent, user } = show(PAGE, {
      "GET /console/api/me": [json(200, meBody(MAPPER))],
      [`GET ${PROVIDER}`]: [json(200, lifecycleBody())],
      "GET /console/api/domains": [domains()],
      [`GET /console/api/groups/${FINANCE}`]: [json(200, namedBody(FINANCE, "Finance"))],
      [`POST ${PROVIDER}:disable`]: [json(200, lifecycleBody({ status: "disabled", policy_run: run(0) }))],
    });
    await user.click(await screen.findByRole("button", { name: en.disableProvider }));
    const dialog = await screen.findByRole("dialog");
    const own = within(dialog).getByRole("radio", { name: en.disablePolicyNames["end_sessions"] }) as HTMLInputElement;
    expect(own.checked).toBe(true);
    expect(within(dialog).getByText(en.disableEndsYours)).toBeTruthy();
    await user.click(within(dialog).getByRole("radio", { name: en.disablePolicyNames["unlink"] }));
    expect(within(dialog).getByText(en.disableLinksValues["unlink"] ?? "")).toBeTruthy();
    const confirm = within(dialog).getByRole("button", { name: en.disableProvider });
    expect(confirm.getAttribute("aria-disabled")).toBe("true");
    await paste(user, within(dialog).getByLabelText(en.typeToConfirm("google")), "google");
    await user.click(confirm);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "POST")?.body).toEqual({ policy: "unlink" });
    expect(
      screen.getByText(en.policyRunBanner(en.disablePolicyNames["unlink"] ?? "", moment(STARTED, en), 0)),
    ).toBeTruthy();
  });

  it("reads the run again every ten seconds, and takes the banner away when it ends", async () => {
    // The page sets its timer in an effect: effects are let run before the clock moves.
    const tick = async (milliseconds: number) => {
      await act(async () => undefined);
      await act(async () => {
        vi.advanceTimersByTime(milliseconds);
      });
    };
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const disabled = (policyRun: unknown) => json(200, lifecycleBody({ status: "disabled", group_mappings: [], policy_run: policyRun }));
      const { sent } = show(PAGE, {
        "GET /console/api/me": [json(200, meBody(MAPPER))],
        [`GET ${PROVIDER}`]: [disabled(run(100)), disabled(run(300)), disabled(null)],
        "GET /console/api/domains": [domains()],
      });
      const banner = (people: number) => en.policyRunBanner(en.disablePolicyNames["unlink"] ?? "", moment(STARTED, en), people);
      expect(await screen.findByText(banner(100))).toBeTruthy();
      await tick(10_000);
      expect(await screen.findByText(banner(300))).toBeTruthy();
      await tick(10_000);
      await waitFor(() => expect(screen.queryByText(banner(300))).toBeNull());
      await tick(30_000);
      expect(sent.filter((request) => request.path === PROVIDER)).toHaveLength(3);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("the refusals of a provider's lifecycle", () => {
  it("name the mapping by its place and the field of a precedence, in words", () => {
    expect(say(new Failure("federation.group_mappings_invalid", 422, null, "2"), en)).toBe(en.groupMappingRefused("2"));
    expect(say(new Failure("federation.group_mappings_invalid", 422), en)).toBe(
      en.valueInvalid["federation.group_mappings_invalid"],
    );
    expect(say(new Failure("federation.precedence_invalid", 422, null, "picture"), en)).toBe(en.precedenceRefused("picture"));
    expect(say(new Failure("federation.disable_policy_invalid", 422), en)).toBe(
      en.valueInvalid["federation.disable_policy_invalid"],
    );
    expect(say(new Failure("federation.automatic_linking_invalid", 422), en)).toBe(
      en.valueInvalid["federation.automatic_linking_invalid"],
    );
  });
});
