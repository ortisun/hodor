import { describe, expect, it } from "vitest";
import { Failure } from "./client";
import {
  clientBody,
  CLUSTER,
  meshTrustDomainBody,
  PROD,
  trustDomainBody,
  WEB,
  ACME,
  ANA,
  apiKeyBody,
  ASSISTANT,
  BILLING,
  deliveryBody,
  empty,
  endpointBody,
  EXPORT,
  HOOK,
  REPORTS_KEY,
  ROTATED_KEY,
  SET_ASIDE,
  workloadBody,
  ENGINEERING,
  FINANCE,
  GOOGLE,
  json,
  meBody,
  namedBody,
  PAYABLES,
  PLATFORM,
  problem,
  providerBody,
  scripted,
  tagged,
  unitBody,
  userBody,
  attributeBody,
  authorityBody,
  CLIENT_AUTHORITY,
  clientAuthorityBody,
  EMERGENCY,
  GRANT,
  grantBody,
  INTERMEDIATE,
  intermediateBody,
  KEY_VERSION,
  keyVersionBody,
  markBody,
  OLD_KEY_VERSION,
} from "./testing";

describe("the client of the console interface", () => {
  it("says nobody is there when the server knows no session", async () => {
    const { client } = scripted({ "GET /console/api/me": [problem(401, "console.not_authenticated")] });
    expect(await client.me()).toBeNull();
  });

  it("reads who is asking and what they may do", async () => {
    const { client } = scripted({ "GET /console/api/me": [json(200, meBody(["audit:read"], ["tenant_auditor"]))] });
    const me = await client.me();
    expect(me?.user.identifiers[0]?.value).toBe("ana@example.com");
    expect(me?.roles).toEqual(["tenant_auditor"]);
    expect(me?.permissions).toEqual(["audit:read"]);
    expect(me?.consoleSession).toEqual({
      state: "active",
      startedAt: "2026-11-21T14:03:11Z",
      until: "2026-11-22T02:03:11Z",
      idleSeconds: 900,
    });
  });

  it("reads a console session that ended, or that waits for a security key", async () => {
    const ended = { ...meBody(), console_session: { state: "reauthentication_required" } };
    const keyed = { ...meBody(), console_session: { state: "reauthentication_required", assurance: "phishing_resistant" } };
    const enrolling = { ...meBody(), console_session: { state: "enrollment_required" } };
    const { client } = scripted({ "GET /console/api/me": [json(200, ended), json(200, keyed), json(200, enrolling)] });
    expect((await client.me())?.consoleSession).toEqual({ state: "reauthenticationRequired", phishingResistant: false });
    expect((await client.me())?.consoleSession).toEqual({ state: "reauthenticationRequired", phishingResistant: true });
    expect((await client.me())?.consoleSession).toEqual({ state: "enrollmentRequired" });
  });

  it("tells a refusal that asks the person to prove who they are from one that signs them out", () => {
    expect(new Failure("console.step_up_required", 401).needsStepUp).toBe(true);
    expect(new Failure("console.step_up_required", 401).signedOut).toBe(false);
    expect(new Failure("console.reauthentication_required", 401).needsStepUp).toBe(true);
    expect(new Failure("console.not_authenticated", 401).signedOut).toBe(true);
    expect(new Failure("console.not_authenticated", 401).needsStepUp).toBe(false);
  });

  it("sends a refused request again after the person proves who they are, with the raised session's token", async () => {
    const raised = { ...meBody(), csrf_token: "token-after-the-step-up" };
    const { client, sent } = scripted({
      "GET /console/api/me": [json(200, meBody()), json(200, raised)],
      [`DELETE /console/api/users/${ANA}/factors/recovery-codes`]: [problem(401, "console.step_up_required"), empty(204)],
    });
    const reasons: (string | null)[] = [];
    client.handleStepUps(async (failure) => {
      reasons.push(failure.code);
      return true;
    });
    await client.me();
    await client.removeRecoveryCodes(ANA);
    expect(reasons).toEqual(["console.step_up_required"]);
    expect(sent.map((request) => `${request.method} ${request.path} ${request.csrfToken}`)).toEqual([
      "GET /console/api/me null",
      `DELETE /console/api/users/${ANA}/factors/recovery-codes token-of-the-session`,
      "GET /console/api/me null",
      `DELETE /console/api/users/${ANA}/factors/recovery-codes token-after-the-step-up`,
    ]);
  });

  it("sends a change with the tag of the read the screen showed, and keeps the tag the change answers", async () => {
    const { client, sent } = scripted({
      [`GET /console/api/clients/${WEB}`]: [tagged(200, clientBody(), "read-1")],
      [`PATCH /console/api/clients/${WEB}`]: [tagged(200, clientBody({ name: "Renamed" }), "after-1")],
      [`POST /console/api/clients/${WEB}/secrets`]: [
        tagged(201, { id: "s2", client_secret: "hodor_cs_new", expires_at: "2027-11-22T14:03:11Z" }, "after-2"),
      ],
    });
    await client.getClient(WEB);
    await client.changeClientSection(WEB, { requirePkce: true });
    await client.rotateSecret(WEB);
    expect(sent.map((request) => request.ifMatch)).toEqual([null, '"read-1"', '"after-1"']);
  });

  it("sends no tag for a resource it never read, nor with a creation", async () => {
    const { client, sent } = scripted({
      [`PATCH /console/api/clients/${WEB}`]: [json(200, clientBody())],
      "POST /console/api/applications": [json(201, { id: BILLING, name: "Billing", first_party: true, status: "enabled", created_at: "2026-11-22T14:03:11Z", updated_at: "2026-11-22T14:03:11Z" })],
    });
    await client.changeClientSection(WEB, { requirePkce: true });
    await client.addApplication({ name: "Billing", firstParty: true });
    expect(sent.map((request) => request.ifMatch)).toEqual([null, null]);
  });

  it("sends every POST with a key of its own, and the same key and tag again after a step-up", async () => {
    const { client, sent } = scripted({
      "GET /console/api/me": [json(200, meBody()), json(200, meBody())],
      [`GET /console/api/clients/${WEB}`]: [tagged(200, clientBody(), "read-1")],
      [`POST /console/api/clients/${WEB}:disable`]: [
        problem(401, "console.step_up_required"),
        tagged(200, clientBody({ status: "disabled" }), "after-1"),
      ],
      [`POST /console/api/clients/${WEB}:enable`]: [tagged(200, clientBody(), "after-2")],
    });
    client.handleStepUps(async () => true);
    await client.me();
    await client.getClient(WEB);
    await client.disableClient(WEB);
    await client.enableClient(WEB);
    const posts = sent.filter((request) => request.method === "POST");
    expect(posts.map((request) => request.ifMatch)).toEqual(['"read-1"', '"read-1"', '"after-1"']);
    const [first, again, other] = posts.map((request) => request.idempotencyKey);
    expect(first).toMatch(/^[0-9a-f-]{36}$/);
    expect(again).toBe(first);
    expect(other).not.toBe(first);
    expect(sent.filter((request) => request.method !== "POST").every((request) => request.idempotencyKey === null)).toBe(true);
  });

  it("removes the principal a client acts as when it is given empty, and leaves it when not given", async () => {
    const { client, sent } = scripted({
      [`GET /console/api/clients/${WEB}`]: [json(200, clientBody({ principal: EXPORT }))],
      [`PATCH /console/api/clients/${WEB}`]: [json(200, clientBody()), json(200, clientBody())],
    });
    const settings = await client.getClient(WEB);
    const base = {
      ...settings,
      introspectionAlgorithm: null,
      encryption: null,
      tlsSubject: null,
      secretLifetimeDays: null,
    };
    await client.changeClient(WEB, { ...base, principal: " " });
    expect((sent.at(-1)?.body as Record<string, unknown>)["principal"]).toBeNull();
    await client.changeClient(WEB, { ...base, principal: null });
    expect(sent.at(-1)?.body).not.toHaveProperty("principal");
  });

  it("says a change refused as stale, and does not send it again", async () => {
    const { client, sent } = scripted({
      [`GET /console/api/clients/${WEB}`]: [tagged(200, clientBody(), "read-1")],
      [`PATCH /console/api/clients/${WEB}`]: [problem(412, "request.precondition_failed")],
    });
    await client.getClient(WEB);
    const refused = await client.changeClientSection(WEB, { requirePkce: true }).catch((thrown: unknown) => thrown);
    expect(refused).toBeInstanceOf(Failure);
    expect((refused as Failure).stale).toBe(true);
    expect(sent).toHaveLength(2);
  });

  it("refuses to send a request the catalog does not name", async () => {
    const { client, sent } = scripted({});
    // Publishing is not an operation of the interface, so not of the catalog (Decision 0118).
    await expect(client.checkPolicyVersion(3, "publish" as "test")).rejects.toThrow(
      "not an operation of the console's catalog",
    );
    expect(sent).toHaveLength(0);
  });

  it("asks once for requests refused together, and lets the refusal through when the person gives up", async () => {
    const { client, sent } = scripted({
      "GET /console/api/me": [json(200, meBody())],
      "GET /console/api/users?limit=50": [
        problem(401, "console.reauthentication_required"),
        problem(401, "console.reauthentication_required"),
      ],
    });
    let asked = 0;
    client.handleStepUps(async () => {
      asked += 1;
      return false;
    });
    await client.me();
    const both = await Promise.allSettled([client.listUsers(), client.listUsers()]);
    expect(asked).toBe(1);
    expect(both.map((result) => result.status)).toEqual(["rejected", "rejected"]);
    expect(sent).toHaveLength(3);
  });

  it("lets a refusal through when nobody handles step-ups", async () => {
    const { client } = scripted({
      "GET /console/api/users?limit=50": [problem(401, "console.step_up_required")],
    });
    await expect(client.listUsers()).rejects.toMatchObject({ code: "console.step_up_required" });
  });

  it("runs a step-up with its own token, against the interaction interface", async () => {
    const { client, sent } = scripted({
      "GET /console/api/me": [json(200, meBody())],
      "POST /console/api/step-up": [
        json(200, { status: "pending", step: "password", csrf_token: "token-of-the-step-up" }),
        json(200, { status: "pending", step: "password", csrf_token: "token-of-the-second" }),
      ],
      "POST /interaction/sign-in/steps/password": [
        json(200, { status: "rejected", step: "password", attempts_left: 2, csrf_token: "token-of-the-step-up" }),
      ],
      "POST /interaction/sign-in/steps/totp": [json(200, { status: "completed" })],
      "DELETE /interaction/sign-in": [empty(204)],
    });
    await client.me();
    expect(await client.startStepUp()).toEqual({ status: "pending", step: "password", attemptsLeft: null });
    expect(await client.submitStepUp("password", { password: "wrong" })).toEqual({
      status: "rejected",
      step: "password",
      attemptsLeft: 2,
    });
    expect(await client.submitStepUp("totp", { code: "123456" })).toEqual({
      status: "completed",
      step: null,
      attemptsLeft: null,
    });
    // A completed step-up leaves nothing to cancel.
    await client.cancelStepUp();
    await client.startStepUp();
    await client.cancelStepUp();

    expect(sent.map((request) => `${request.method} ${request.path} ${request.csrfToken}`)).toEqual([
      "GET /console/api/me null",
      "POST /console/api/step-up token-of-the-session",
      "POST /interaction/sign-in/steps/password token-of-the-step-up",
      "POST /interaction/sign-in/steps/totp token-of-the-step-up",
      "POST /console/api/step-up token-of-the-session",
      "DELETE /interaction/sign-in token-of-the-second",
    ]);
  });

  it("sends the token of the session with what changes something, and only with that", async () => {
    const { client, sent } = scripted({
      "GET /console/api/me": [json(200, meBody())],
      "GET /console/api/users?limit=50": [json(200, { items: [] })],
      "POST /console/api/users": [json(201, userBody(ANA, "new@example.com"))],
      [`POST /console/api/users/${ANA}:suspend`]: [json(200, userBody(ANA, "new@example.com", { status: "suspended" }))],
      "DELETE /console/api/sessions/session-1": [empty(204)],
      "DELETE /interaction/session": [empty(204)],
    });
    await client.me();
    await client.listUsers();
    await client.createUser(" new@example.com ", "  ");
    await client.suspendUser(ANA, " left the company ");
    await client.endSession("session-1");
    await client.signOut();

    expect(sent.map((request) => [request.method, request.csrfToken])).toEqual([
      ["GET", null],
      ["GET", null],
      ["POST", "token-of-the-session"],
      ["POST", "token-of-the-session"],
      ["DELETE", "token-of-the-session"],
      ["DELETE", "token-of-the-session"],
    ]);
    // What was typed is sent without the spaces around it; an empty name is not sent.
    expect(sent[2]?.body).toEqual({ email: "new@example.com" });
    expect(sent[3]?.body).toEqual({ reason: "left the company" });
  });

  it("asks for the next page with the cursor it was given", async () => {
    const { client } = scripted({
      "GET /console/api/audit-records?limit=50": [json(200, { items: [], next_cursor: "42" })],
      "GET /console/api/audit-records?limit=50&cursor=42": [json(200, { items: [] })],
    });
    const first = await client.listAuditRecords();
    expect(first.nextCursor).toBe("42");
    expect((await client.listAuditRecords(undefined, first.nextCursor)).nextCursor).toBeNull();
  });

  it("turns a refusal into a failure with its code and request", async () => {
    const { client } = scripted({ "GET /console/api/users?limit=50": [problem(403, "admin.forbidden")] });
    const failure = await client.listUsers().catch((thrown: unknown) => thrown);
    expect(failure).toBeInstanceOf(Failure);
    expect(failure).toMatchObject({ code: "admin.forbidden", status: 403, requestId: "request-1" });
  });

  it("says so when the server cannot be reached", async () => {
    const { client } = scripted({
      "GET /console/api/users?limit=50": [
        () => {
          throw new TypeError("network");
        },
      ],
    });
    expect(await client.listUsers().catch((thrown: unknown) => thrown)).toMatchObject({ status: 0 });
  });

  it("does not make up what an answer lacks", async () => {
    const { client } = scripted({ [`GET /console/api/users/${ANA}`]: [json(200, { id: ANA })] });
    expect(await client.getUser(ANA).catch((thrown: unknown) => thrown)).toBeInstanceOf(Failure);
  });

  it("reads a deletion the person asked for, and exports only a document of the export's format", async () => {
    const exported = { export: "hodor.personal_data.v1", user: { id: ANA } };
    const { client, sent } = scripted({
      [`GET /console/api/users/${ANA}`]: [
        json(200, userBody(ANA, "ana@example.com", { deletion_due_at: "2026-12-18T12:00:00Z" })),
        json(200, userBody(ANA, "ana@example.com")),
      ],
      [`GET /console/api/users/${ANA}/export`]: [json(200, exported), json(200, [1, 2]), json(200, { export: "other" })],
    });
    expect((await client.getUser(ANA)).deletionDueAt).toBe("2026-12-18T12:00:00Z");
    expect((await client.getUser(ANA)).deletionDueAt).toBeNull();
    expect(JSON.parse(await client.exportUser(ANA))).toEqual(exported);
    expect(sent.at(-1)).toMatchObject({ method: "GET", path: `/console/api/users/${ANA}/export` });
    expect(await client.exportUser(ANA).catch((thrown: unknown) => thrown)).toBeInstanceOf(Failure);
    expect(await client.exportUser(ANA).catch((thrown: unknown) => thrown)).toBeInstanceOf(Failure);
  });

  it("adds a provider with its secret, and changes only what was changed", async () => {
    const { client, sent } = scripted({
      "GET /console/api/me": [json(200, meBody())],
      "POST /console/api/identity-providers": [json(201, providerBody())],
      [`PATCH /console/api/identity-providers/${GOOGLE}`]: [json(200, providerBody({ creates_users: false }))],
      [`PUT /console/api/identity-providers/${GOOGLE}/client-secret`]: [empty(204)],
      [`POST /console/api/identity-providers/${GOOGLE}:disable`]: [json(200, providerBody({ status: "disabled" }))],
    });
    await client.me();
    const added = await client.addProvider({
      alias: " google ",
      displayName: "Google",
      issuer: "https://accounts.google.com",
      clientId: "1234",
      clientSecret: "the secret",
      scopes: ["openid", "email"],
      createsUsers: true,
    });
    expect(added.callbackAddress).toContain("/providers/google/callback");
    expect(added.scopes).toEqual(["openid", "email", "profile"]);
    await client.changeProvider(GOOGLE, { createsUsers: false });
    await client.replaceClientSecret(GOOGLE, "another secret");
    expect((await client.disableProvider(GOOGLE)).status).toBe("disabled");

    expect(sent[1]?.body).toEqual({
      alias: "google",
      display_name: "Google",
      issuer: "https://accounts.google.com",
      client_id: "1234",
      client_secret: "the secret",
      scopes: ["openid", "email"],
      creates_users: true,
    });
    expect(sent[2]?.body).toEqual({ creates_users: false });
    expect(sent[3]?.body).toEqual({ client_secret: "another secret" });
    expect(sent.slice(1).every((request) => request.csrfToken === "token-of-the-session")).toBe(true);
  });

  it("names groups and their members, and sends a description only when there is one", async () => {
    const { client, sent } = scripted({
      "GET /console/api/me": [json(200, meBody())],
      "POST /console/api/groups": [json(201, namedBody(FINANCE, "finance"))],
      [`PATCH /console/api/groups/${FINANCE}`]: [
        json(200, namedBody(FINANCE, "finance", { description: "Who pays the bills" })),
      ],
      [`GET /console/api/groups/${FINANCE}/members?limit=50`]: [
        json(200, { items: [{ kind: "user", id: ANA }, { kind: "group", id: PAYABLES }], next_cursor: "2" }),
      ],
      [`POST /console/api/groups/${FINANCE}/members`]: [empty(204)],
      [`POST /console/api/groups/${FINANCE}/members:remove`]: [empty(204)],
      [`GET /console/api/users/${ANA}/groups`]: [json(200, { items: [{ id: FINANCE, direct: false }] })],
    });
    await client.me();
    expect((await client.createGroup({ name: " finance ", description: "  " })).description).toBeNull();
    expect((await client.changeGroup(FINANCE, { name: "finance", description: " Who pays the bills " })).description).toBe(
      "Who pays the bills",
    );
    const members = await client.listGroupMembers(FINANCE);
    expect(members.items).toEqual([
      { kind: "user", id: ANA },
      { kind: "group", id: PAYABLES },
    ]);
    expect(members.nextCursor).toBe("2");
    await client.addGroupMember(FINANCE, { kind: "group", id: ` ${PAYABLES} ` });
    await client.removeGroupMember(FINANCE, { kind: "user", id: ANA });
    expect(await client.groupsOfUser(ANA)).toEqual([{ id: FINANCE, direct: false }]);

    expect(sent[1]?.body).toEqual({ name: "finance" });
    expect(sent[2]?.body).toEqual({ name: "finance", description: "Who pays the bills" });
    expect(sent[4]?.body).toEqual({ kind: "group", id: PAYABLES });
    expect(sent[5]?.body).toEqual({ kind: "user", id: ANA });
  });

  it("manages service accounts and agents under their own paths, and their keys, shown once", async () => {
    const { client, sent } = scripted({
      "GET /console/api/me": [json(200, meBody())],
      "GET /console/api/agents?limit=50": [json(200, { items: [workloadBody(ASSISTANT, "Assistant", { kind: "agent" })] })],
      "POST /console/api/service-accounts": [json(201, workloadBody(EXPORT, "Nightly export"))],
      [`PATCH /console/api/service-accounts/${EXPORT}`]: [json(200, workloadBody(EXPORT, "Nightly export"))],
      [`POST /console/api/agents/${ASSISTANT}:disable`]: [
        json(200, workloadBody(ASSISTANT, "Assistant", { kind: "agent", status: "disabled" })),
      ],
      [`DELETE /console/api/service-accounts/${EXPORT}`]: [empty(204)],
      [`GET /console/api/service-accounts/${EXPORT}/api-keys`]: [
        json(200, { items: [apiKeyBody(REPORTS_KEY, "Reports", { api_key: "never kept" })] }),
      ],
      [`POST /console/api/service-accounts/${EXPORT}/api-keys`]: [
        json(201, { ...apiKeyBody(REPORTS_KEY, "Reports"), api_key: "hodor_ak_made" }),
      ],
      [`POST /console/api/agents/${ASSISTANT}/api-keys/${REPORTS_KEY}:rotate`]: [
        json(201, { ...apiKeyBody(ROTATED_KEY, "Reports"), api_key: "hodor_ak_rotated" }),
      ],
      [`DELETE /console/api/agents/${ASSISTANT}/api-keys/${REPORTS_KEY}`]: [empty(204)],
    });
    await client.me();
    const [agent] = (await client.listWorkloads("agent")).items;
    expect(agent?.kind).toBe("agent");
    expect(agent?.owners).toEqual([ANA]);
    await client.createWorkload("service_account", { name: " Nightly export ", owners: [ANA] });
    await client.changeWorkload("service_account", EXPORT, { name: "Nightly export", owners: [ANA] });
    expect((await client.disableWorkload("agent", ASSISTANT)).status).toBe("disabled");
    await client.deleteWorkload("service_account", EXPORT);
    const [listed] = await client.listApiKeys("service_account", EXPORT);
    // A key is never part of a listed key, even when an answer holds one.
    expect(listed).not.toHaveProperty("secret");
    expect(listed?.hint).toBe("…7c1e");
    const made = await client.createApiKey("service_account", EXPORT, {
      name: " Reports ",
      scopes: ["authz:evaluate"],
      applicationId: BILLING,
      lifetimeDays: 30,
    });
    expect(made.secret).toBe("hodor_ak_made");
    expect((await client.rotateApiKey("agent", ASSISTANT, REPORTS_KEY)).key.id).toBe(ROTATED_KEY);
    await client.revokeApiKey("agent", ASSISTANT, REPORTS_KEY);

    expect(sent[2]?.body).toEqual({ name: "Nightly export", owners: [ANA] });
    expect(sent[7]?.body).toEqual({
      name: "Reports",
      scopes: ["authz:evaluate"],
      application_id: BILLING,
      lifetime_days: 30,
    });
  });

  it("registers endpoints with their secret once, and filters deliveries by endpoint and status", async () => {
    const { client, sent } = scripted({
      "GET /console/api/me": [json(200, meBody())],
      "GET /console/api/webhook-event-types": [json(200, { items: ["identity.user_created", "session.started"] })],
      "POST /console/api/webhook-endpoints": [json(201, { endpoint: endpointBody(), secret: "whsec_made" })],
      [`PUT /console/api/webhook-endpoints/${HOOK}/subscriptions`]: [json(200, endpointBody())],
      [`POST /console/api/webhook-endpoints/${HOOK}:rotate-secret`]: [
        json(201, {
          endpoint: endpointBody({
            secrets: [
              { created_at: "2026-11-25T14:03:11Z", expires_at: null },
              { created_at: "2026-11-24T14:03:11Z", expires_at: "2026-11-26T14:03:11Z" },
            ],
          }),
          secret: "whsec_rotated",
        }),
      ],
      [`DELETE /console/api/webhook-endpoints/${HOOK}`]: [empty(204)],
      [`GET /console/api/webhook-deliveries?limit=50&endpoint_id=${HOOK}&status=set_aside`]: [
        json(200, { items: [deliveryBody({ payload: "never kept" })], next_cursor: "2" }),
      ],
      [`GET /console/api/webhook-deliveries?limit=50&cursor=2&endpoint_id=${HOOK}`]: [json(200, { items: [] })],
      [`POST /console/api/webhook-deliveries/${SET_ASIDE}:redeliver`]: [
        json(200, deliveryBody({ status: "pending", next_attempt_at: "2026-11-24T16:04:00Z", finished_at: null })),
      ],
    });
    await client.me();
    expect(await client.listEventTypes()).toEqual(["identity.user_created", "session.started"]);
    const registered = await client.registerEndpoint({
      url: " https://hooks.example.com/hodor ",
      description: "  ",
      eventTypes: ["session.started"],
    });
    expect(registered.secret).toBe("whsec_made");
    expect(registered.endpoint).not.toHaveProperty("secret");
    await client.replaceSubscriptions(HOOK, ["identity.user_created", "session.started"]);
    const rotated = await client.rotateEndpointSecret(HOOK);
    expect(rotated.endpoint.secrets.map((secret) => secret.expiresAt)).toEqual([null, "2026-11-26T14:03:11Z"]);
    await client.removeEndpoint(HOOK);
    const page = await client.listDeliveries(HOOK, "set_aside");
    expect(page.items[0]).not.toHaveProperty("payload");
    expect(page.items[0]?.lastResponseStatus).toBe(503);
    expect(page.nextCursor).toBe("2");
    expect((await client.listDeliveries(HOOK, null, "2")).items).toEqual([]);
    expect((await client.redeliver(SET_ASIDE)).status).toBe("pending");

    expect(sent[2]?.body).toEqual({ url: "https://hooks.example.com/hodor", event_types: ["session.started"] });
    expect(sent[3]?.body).toEqual({ event_types: ["identity.user_created", "session.started"] });
    expect(sent[4]?.body).toBeNull();
  });

  it("reads trust domains with their bundle summarized, and adds, replaces and removes them with each source", async () => {
    const BUNDLE = { keys: [] };
    const { client, sent } = scripted({
      "GET /console/api/me": [json(200, meBody())],
      "GET /console/api/trust-domains?limit=50": [
        json(200, { items: [trustDomainBody(), meshTrustDomainBody()], next_cursor: "2" }),
      ],
      [`GET /console/api/trust-domains/${PROD}`]: [json(200, trustDomainBody())],
      "POST /console/api/trust-domains": [
        json(201, trustDomainBody()),
        json(201, trustDomainBody({ source: "uploaded" })),
        json(201, meshTrustDomainBody()),
      ],
      [`PUT /console/api/trust-domains/${PROD}`]: [json(200, trustDomainBody())],
      [`DELETE /console/api/trust-domains/${CLUSTER}`]: [empty(204)],
    });
    await client.me();
    const page = await client.listTrustDomains();
    expect(page.nextCursor).toBe("2");
    expect(page.items[0]).toEqual({
      id: PROD,
      name: "prod.example.com",
      source: "bundle_endpoint",
      bundleEndpointUrl: "https://spire.example.com/bundle",
      // Counted, never kept: the console shows no key.
      bundle: { sequence: 12, refreshHint: 300, x509Authorities: 1, jwtAuthorities: 1 },
      bundleChangedAt: "2026-11-25T14:03:11Z",
      refresh: {
        fetchedAt: "2026-11-25T15:03:11Z",
        nextAt: "2026-11-25T15:08:11Z",
        failingSince: null,
        lastError: null,
      },
      createdAt: "2026-11-25T14:03:11Z",
      updatedAt: "2026-11-25T14:03:11Z",
    });
    expect(page.items[1]).toMatchObject({ source: "mesh", bundle: null, refresh: null, bundleEndpointUrl: null });
    expect((await client.getTrustDomain(PROD)).name).toBe("prod.example.com");
    await client.addTrustDomain(" prod.example.com ", {
      source: "bundle_endpoint",
      bundleEndpointUrl: " https://spire.example.com/bundle ",
    });
    await client.addTrustDomain("partner.example.com", { source: "uploaded", bundle: BUNDLE });
    await client.addTrustDomain("cluster.local", { source: "mesh" });
    await client.replaceTrustDomain(PROD, { source: "mesh" });
    await client.removeTrustDomain(CLUSTER);

    expect(sent[3]?.body).toEqual({
      name: "prod.example.com",
      source: "bundle_endpoint",
      bundle_endpoint_url: "https://spire.example.com/bundle",
    });
    expect(sent[4]?.body).toEqual({ name: "partner.example.com", source: "uploaded", bundle: BUNDLE });
    expect(sent[5]?.body).toEqual({ name: "cluster.local", source: "mesh" });
    // The name never changes, so a replacement does not carry it.
    expect(sent[6]?.body).toEqual({ source: "mesh" });
    expect(sent[7]?.method).toBe("DELETE");
  });

  it("reads and sends a client's workload identity and whether its tokens are bound to a certificate", async () => {
    const { client, sent } = scripted({
      "GET /console/api/me": [json(200, meBody())],
      [`GET /console/api/clients/${WEB}`]: [
        json(200, clientBody({ linkerd_identity: "web.shop.serviceaccount.identity.linkerd.cluster.local" })),
      ],
      [`PATCH /console/api/clients/${WEB}`]: [json(200, clientBody()), json(200, clientBody())],
    });
    await client.me();
    const found = await client.getClient(WEB);
    expect(found.linkerdIdentity).toBe("web.shop.serviceaccount.identity.linkerd.cluster.local");
    expect(found.spiffeId).toBeNull();
    expect(found.certificateBoundAccessTokens).toBe(false);
    expect(found.introspectionAlgorithm).toBe("ES256");
    const settings = {
      name: "Nightly export",
      authenticationMethod: "spiffe_x509",
      grantTypes: ["client_credentials"],
      redirectUris: [],
      postLogoutRedirectUris: [],
      frontchannelLogoutUri: null,
      frontchannelLogoutSessionRequired: true,
      allowedOrigins: ["https://export.example.com"],
      allowedScopes: [],
      authorizationDetailsTypes: null,
      principal: ` ${EXPORT} `,
      spiffeId: " spiffe://prod.example.com/ns/payroll/sa/nightly-export ",
      linkerdIdentity: null,
      certificateBoundAccessTokens: true,
      introspectionAlgorithm: "PS256",
      dpopBoundAccessTokens: false,
      requirePushedRequests: false,
      securityProfile: null,
      encryption: null,
      tlsSubject: null,
      secretLifetimeDays: null,
    };
    await client.changeClient(WEB, settings);
    // A client of a secret sends no principal nor identity, which leaves its principal as it is.
    await client.changeClient(WEB, {
      ...settings,
      authenticationMethod: "client_secret_basic",
      principal: null,
      spiffeId: null,
      certificateBoundAccessTokens: false,
      introspectionAlgorithm: null,
    });

    expect(sent[2]?.body).toEqual({
      name: "Nightly export",
      authentication_method: "spiffe_x509",
      grant_types: ["client_credentials"],
      redirect_uris: [],
      post_logout_redirect_uris: [],
      frontchannel_logout_uri: null,
      frontchannel_logout_session_required: false,
      allowed_origins: ["https://export.example.com"],
      allowed_scopes: [],
      principal: EXPORT,
      spiffe_id: "spiffe://prod.example.com/ns/payroll/sa/nightly-export",
      tls_client_certificate_bound_access_tokens: true,
      introspection_signed_response_alg: "PS256",
      dpop_bound_access_tokens: false,
      require_pushed_authorization_requests: false,
      security_profile: null,
    });
    expect(sent[3]?.body).not.toHaveProperty("principal");
    expect(sent[3]?.body).not.toHaveProperty("introspection_signed_response_alg");
    expect(sent[3]?.body).not.toHaveProperty("spiffe_id");
    expect(sent[3]?.body).not.toHaveProperty("linkerd_identity");
    // Without a list of types, a client's stay as they are.
    expect(sent[3]?.body).not.toHaveProperty("authorization_details_types");
  });

  it("reads and sends a client's DPoP binding, pushed requests, security profile and encryption", async () => {
    const { client, sent } = scripted({
      "GET /console/api/me": [json(200, meBody())],
      [`GET /console/api/clients/${WEB}`]: [
        json(
          200,
          clientBody({
            dpop_bound_access_tokens: true,
            require_pushed_authorization_requests: true,
            security_profile: "fapi2_security",
            allowed_origins: ["https://billing.example.com", "http://127.0.0.1:5173"],
            id_token_encrypted_response_alg: "RSA-OAEP-256",
            id_token_encrypted_response_enc: "A256GCM",
            userinfo_encrypted_response_alg: "ECDH-ES",
            userinfo_encrypted_response_enc: null,
            request_object_encryption_alg: "ECDH-ES",
            request_object_encryption_enc: "A128CBC-HS256",
          }),
        ),
        json(200, clientBody()),
      ],
      [`PATCH /console/api/clients/${WEB}`]: [json(200, clientBody())],
    });
    await client.me();
    const found = await client.getClient(WEB);
    expect(found.dpopBoundAccessTokens).toBe(true);
    expect(found.requirePushedRequests).toBe(true);
    expect(found.securityProfile).toBe("fapi2_security");
    expect(found.allowedOrigins).toEqual(["https://billing.example.com", "http://127.0.0.1:5173"]);
    expect(found.encryption).toEqual({
      id_token: { algorithm: "RSA-OAEP-256", content: "A256GCM" },
      // A content encryption the answer leaves out is the default.
      userinfo: { algorithm: "ECDH-ES", content: "A128CBC-HS256" },
      authorization: null,
      introspection: null,
      request_object: { algorithm: "ECDH-ES", content: "A128CBC-HS256" },
    });
    // A client that names none is bound to nothing, held to no profile and encrypted nothing.
    const plain = await client.getClient(WEB);
    expect(plain.dpopBoundAccessTokens).toBe(false);
    expect(plain.requirePushedRequests).toBe(false);
    expect(plain.securityProfile).toBeNull();
    expect(plain.allowedOrigins).toEqual([]);
    expect(Object.values(plain.encryption).every((each) => each === null)).toBe(true);

    await client.changeClient(WEB, {
      name: "Billing web site",
      authenticationMethod: "private_key_jwt",
      grantTypes: ["authorization_code"],
      redirectUris: ["https://billing.example.com/callback"],
      postLogoutRedirectUris: [],
      frontchannelLogoutUri: null,
      frontchannelLogoutSessionRequired: false,
      allowedOrigins: [],
      allowedScopes: ["openid"],
      authorizationDetailsTypes: ["payment_initiation"],
      principal: null,
      spiffeId: null,
      linkerdIdentity: null,
      certificateBoundAccessTokens: false,
      introspectionAlgorithm: "PS256",
      dpopBoundAccessTokens: true,
      requirePushedRequests: true,
      securityProfile: "fapi2_security",
      encryption: { ...found.encryption, userinfo: null },
      tlsSubject: null,
      secretLifetimeDays: null,
    });
    expect(sent.at(-1)?.body).toMatchObject({
      dpop_bound_access_tokens: true,
      require_pushed_authorization_requests: true,
      security_profile: "fapi2_security",
      id_token_encrypted_response_alg: "RSA-OAEP-256",
      id_token_encrypted_response_enc: "A256GCM",
      // One not encrypted is removed, its content encryption with it.
      userinfo_encrypted_response_alg: null,
      authorization_encrypted_response_alg: null,
      introspection_encrypted_response_alg: null,
      request_object_encryption_alg: "ECDH-ES",
      request_object_encryption_enc: "A128CBC-HS256",
      authorization_details_types: ["payment_initiation"],
    });
    expect(sent.at(-1)?.body).not.toHaveProperty("userinfo_encrypted_response_enc");
  });

  it("keeps the detail of a refusal, which names the rule a client breaks", async () => {
    const { client } = scripted({
      "GET /console/api/me": [json(200, meBody())],
      [`GET /console/api/clients/${WEB}`]: [
        json(422, {
          code: "oauth.client_security_profile_unkept",
          detail: "a client held to the FAPI 2.0 Security Profile requires pushed authorization requests",
        }),
      ],
    });
    await client.me();
    const failure = await client.getClient(WEB).catch((thrown: unknown) => thrown);
    expect(failure).toBeInstanceOf(Failure);
    expect((failure as Failure).detail).toBe(
      "a client held to the FAPI 2.0 Security Profile requires pushed authorization requests",
    );
  });

  it("reads the units, members and invitations of an organization, and never a link", async () => {
    const { client, sent } = scripted({
      "GET /console/api/me": [json(200, meBody())],
      [`GET /console/api/organizations/${ACME}/units`]: [
        json(200, { items: [unitBody(ENGINEERING, "Engineering", null), unitBody(PLATFORM, "Platform", ENGINEERING, "department")] }),
      ],
      [`PUT /console/api/organizations/${ACME}/units/${PLATFORM}`]: [json(200, unitBody(PLATFORM, "Platform", null))],
      [`PUT /console/api/organizations/${ACME}/members/${ANA}`]: [
        json(200, { user_id: ANA, unit_ids: [PLATFORM], added_at: "2026-11-23T14:03:11Z" }),
      ],
      [`GET /console/api/organizations/${ACME}/invitations`]: [
        json(200, {
          items: [
            {
              id: "invitation-1",
              email: "caio@example.com",
              unit_ids: [],
              created_at: "2026-11-23T14:03:11Z",
              expires_at: "2026-11-30T14:03:11Z",
              link: "https://auth.example/tenants/acme/account/accept-invitation#secret",
            },
          ],
        }),
      ],
      [`POST /console/api/organizations/${ACME}/invitations`]: [empty(202)],
    });
    await client.me();
    const units = await client.listUnits(ACME);
    expect(units.map((unit) => [unit.name, unit.parentId, unit.kind])).toEqual([
      ["Engineering", null, "unit"],
      ["Platform", ENGINEERING, "department"],
    ]);
    await client.changeUnit(ACME, PLATFORM, { parentId: null, name: " Platform ", kind: "unit" });
    expect((await client.putOrganizationMember(ACME, ANA, [PLATFORM])).unitIds).toEqual([PLATFORM]);
    const [invitation] = await client.listInvitations(ACME);
    // Only what the client knows is kept: anything else the answer holds is dropped.
    expect(invitation).toEqual({
      id: "invitation-1",
      email: "caio@example.com",
      unitIds: [],
      createdAt: "2026-11-23T14:03:11Z",
      expiresAt: "2026-11-30T14:03:11Z",
    });
    await client.invite(ACME, " caio@example.com ", [PLATFORM], "pt-BR");

    expect(sent[2]?.body).toEqual({ parent_id: null, name: "Platform", kind: "unit" });
    expect(sent[3]?.body).toEqual({ unit_ids: [PLATFORM] });
    expect(sent[5]?.body).toEqual({ email: "caio@example.com", unit_ids: [PLATFORM], locale: "pt-BR" });
  });
});

describe("an audit record's sequence", () => {
  /** A record as the server writes it, its sequence written as is: past 2^53, `JSON.stringify` would round it. */
  const written = (sequence: string) =>
    new Response(
      `{"items":[{"sequence":${sequence},"action":"identity.user_suspended","occurred_at":"2026-11-20T14:03:11Z",` +
        `"recorded_at":"2026-11-20T14:03:11Z","actor":{"kind":"system","id":null},"correlation_id":"c1",` +
        `"client":null,"address":null,"details":{},"previous_hash":"9a41","hash":"c07e"}]}`,
      { status: 200, headers: { "Content-Type": "application/json" } },
    );

  it("asks for the largest signed 64-bit sequence by every digit, and keeps it as text", async () => {
    const { client, sent } = scripted({
      "GET /console/api/audit-records?limit=1&cursor=9223372036854775806": [written("9223372036854775807")],
    });
    const record = await client.getAuditRecord("9223372036854775807");
    expect(sent[0]?.path).toBe("/console/api/audit-records?limit=1&cursor=9223372036854775806");
    expect(record?.sequence).toBe("9223372036854775807");
  });

  it("asks for a small sequence as it is", async () => {
    const { client } = scripted({
      "GET /console/api/audit-records?limit=1&cursor=0": [written("1")],
      "GET /console/api/audit-records?limit=1&cursor=41": [written("43")],
    });
    expect((await client.getAuditRecord("1"))?.sequence).toBe("1");
    // The log no longer has 42: the next record is another.
    expect(await client.getAuditRecord("42")).toBeNull();
  });
});

describe("security, directory and the tenant (Issue-175)", () => {
  it("changes a person with the tag of their read, sending only what was given and null for what is removed", async () => {
    const { client, sent } = scripted({
      [`GET /console/api/users/${ANA}`]: [tagged(200, userBody(ANA, "ana@example.com"), "v1")],
      [`PATCH /console/api/users/${ANA}`]: [tagged(200, userBody(ANA, "ana@example.com", { display_name: "Ana Souza" }), "v2")],
      [`PUT /console/api/users/${ANA}/claims`]: [tagged(200, userBody(ANA, "ana@example.com"), "v3")],
      [`PUT /console/api/users/${ANA}/attributes`]: [
        tagged(200, userBody(ANA, "ana@example.com", { attributes: { department: "Sales", badge_number: 4512 } }), "v4"),
      ],
    });
    await client.getUser(ANA);
    const changed = await client.changeUser(ANA, { displayName: " Ana Souza ", username: "" });
    expect(changed.displayName).toBe("Ana Souza");
    expect(sent[1]?.body).toEqual({ display_name: "Ana Souza", username: null });
    expect(sent[1]?.ifMatch).toBe('"v1"');

    await client.changeClaims(ANA, {
      claims: { given_name: "Ana", family_name: " ", "address.locality": "São Paulo", "address.country": "BR" },
      phoneNumberVerified: false,
    });
    expect(sent[2]?.body).toEqual({
      given_name: "Ana",
      address: { locality: "São Paulo", country: "BR" },
      phone_number_verified: false,
    });
    expect(sent[2]?.ifMatch).toBe('"v2"');

    const attributed = await client.changeAttributes(ANA, { department: "Sales", badge_number: 4512, nickname: " " });
    expect(sent[3]?.body).toEqual({ department: "Sales", badge_number: 4512 });
    expect(sent[3]?.ifMatch).toBe('"v3"');
    expect(attributed.attributes).toEqual({ department: "Sales", badge_number: 4512 });
  });

  it("sends a temporary password once, without a tag, and keeps nothing of it", async () => {
    const { client, sent } = scripted({ [`PUT /console/api/users/${ANA}/password`]: [empty(204)] });
    await client.givePassword(ANA, "correct horse battery staple");
    expect(sent[0]?.body).toEqual({ password: "correct horse battery staple" });
    expect(sent[0]?.ifMatch).toBeNull();
  });

  it("asks for a new address with an idempotency key and reads when the link expires", async () => {
    const { client, sent } = scripted({
      [`POST /console/api/users/${ANA}:change-email`]: [
        json(202, { email: "ana.souza@example.com", expires_at: "2026-12-05T10:00:00Z" }),
      ],
    });
    expect(await client.changeEmail(ANA, " ana.souza@example.com ")).toEqual({
      email: "ana.souza@example.com",
      expiresAt: "2026-12-05T10:00:00Z",
    });
    expect(sent[0]?.idempotencyKey).not.toBeNull();
  });

  it("searches users and groups by what was typed, ten at most", async () => {
    const { client, sent } = scripted({
      "GET /console/api/users?search=ana&limit=10": [
        json(200, { items: [userBody(ANA, "ana@example.com", { display_name: "Ana Silva" }), userBody(EMERGENCY, "e@example.com")] }),
      ],
      "GET /console/api/groups?search=fin%20ance&limit=10": [json(200, { items: [namedBody(FINANCE, "Finance")] })],
    });
    expect(await client.searchUsers(" ana ")).toEqual([
      { id: ANA, name: "Ana Silva", detail: "ana@example.com" },
      { id: EMERGENCY, name: "e@example.com", detail: null },
    ]);
    expect(await client.searchGroups("fin ance")).toEqual([{ id: FINANCE, name: "Finance", detail: null }]);
    expect(sent[1]?.path).toBe("/console/api/groups?search=fin%20ance&limit=10");
  });

  it("defines an attribute with only what its type takes, and replaces it with the tag of its read", async () => {
    const { client, sent } = scripted({
      "PUT /console/api/custom-attributes/badge_number": [
        json(201, attributeBody("badge_number", { type: "integer", max_length: null })),
        tagged(200, attributeBody("badge_number", { type: "integer", max_length: null, maximum: 9999 }), "a2"),
      ],
      "GET /console/api/custom-attributes/badge_number": [tagged(200, attributeBody("badge_number", { type: "integer" }), "a1")],
    });
    const settings = {
      displayName: "",
      type: "integer" as const,
      maxLength: null,
      allowedValues: null,
      minimum: 1,
      maximum: 99999,
      required: false,
      editableBy: "person" as const,
      scimAttribute: null,
    };
    await client.defineAttribute("badge_number", settings);
    expect(sent[0]?.body).toEqual({
      type: "integer",
      display_name: "badge_number",
      required: false,
      editable_by: "person",
      minimum: 1,
      maximum: 99999,
    });
    expect(sent[0]?.ifMatch).toBeNull();
    await client.getAttributeDefinition("badge_number");
    const replaced = await client.defineAttribute("badge_number", { ...settings, maximum: 9999 });
    expect(sent[2]?.ifMatch).toBe('"a1"');
    expect(replaced.maximum).toBe(9999);
  });

  it("reads a person who is not marked as no mark, and marks them with the tag of the mark", async () => {
    const { client, sent } = scripted({
      [`GET /console/api/users/${EMERGENCY}/break-glass`]: [
        problem(404, "identity.break_glass_account_not_found"),
        tagged(200, markBody({ uses: 2, last_used_at: "2026-12-04T11:00:00Z" }), "m1"),
      ],
      [`PUT /console/api/users/${EMERGENCY}/break-glass`]: [tagged(200, markBody(), "m2")],
    });
    expect(await client.getBreakGlass(EMERGENCY)).toBeNull();
    expect((await client.getBreakGlass(EMERGENCY))?.uses).toBe(2);
    const marked = await client.markBreakGlass(EMERGENCY, " Sealed again ");
    expect(sent[2]?.body).toEqual({ reason: "Sealed again" });
    expect(sent[2]?.ifMatch).toBe('"m1"');
    expect(marked.uses).toBe(0);
  });

  it("approves a support grant with its tag and an idempotency key", async () => {
    const { client, sent } = scripted({
      [`GET /console/api/support-grants/${GRANT}`]: [tagged(200, grantBody(), "g1")],
      [`POST /console/api/support-grants/${GRANT}:approve`]: [
        tagged(200, grantBody({ state: "active", answered_by: { kind: "user", id: ANA } }), "g2"),
      ],
    });
    await client.getSupportGrant(GRANT);
    const approved = await client.approveSupportGrant(GRANT);
    expect(approved.state).toBe("active");
    expect(approved.answeredBy).toEqual({ kind: "user", id: ANA });
    expect(sent[1]?.ifMatch).toBe('"g1"');
    expect(sent[1]?.idempotencyKey).not.toBeNull();
  });

  it("rotates and revokes keys with the tag of the key set", async () => {
    const { client, sent } = scripted({
      "GET /console/api/keys/sig": [tagged(200, { items: [keyVersionBody(KEY_VERSION)] }, "k1")],
      "POST /console/api/keys/sig:rotate": [json(200, keyVersionBody(KEY_VERSION, { algorithm: "RS256" }))],
      [`POST /console/api/keys/sig/versions/${OLD_KEY_VERSION}:revoke`]: [
        json(200, keyVersionBody(OLD_KEY_VERSION, { state: "revoked", revocation_reason: "leaked" })),
      ],
    });
    expect((await client.listKeyVersions("sig"))[0]?.provider).toBe("local");
    await client.rotateKeySet("sig", "RS256");
    expect(sent[1]?.body).toEqual({ algorithm: "RS256" });
    expect(sent[1]?.ifMatch).toBe('"k1"');
    const revoked = await client.revokeKeyVersion("sig", OLD_KEY_VERSION, " leaked ");
    expect(sent[2]?.body).toEqual({ reason: "leaked" });
    expect(revoked.revocationReason).toBe("leaked");
  });

  it("reads no authority as none, and creates one with only what was given", async () => {
    const { client, sent } = scripted({
      "GET /console/api/certificate-authority": [problem(404, "keys.authority_not_found")],
      "POST /console/api/certificate-authority": [
        json(201, authorityBody({ kind: "intermediate", state: "awaiting_certificate", certificate: null, certificate_signing_request: "CSR" })),
      ],
    });
    expect(await client.getCertificateAuthority()).toBeNull();
    const created = await client.createCertificateAuthority({
      kind: "intermediate",
      trustDomains: ["prod.example.com"],
      commonName: " ",
      lifetimeDays: 1826,
      intermediateLifetimeDays: null,
      uriConstraints: true,
      additionalDnsNames: [],
    });
    expect(sent[1]?.body).toEqual({ kind: "intermediate", trust_domains: ["prod.example.com"], uri_constraints: true });
    expect(created.certificateSigningRequest).toBe("CSR");
    expect(created.certificate).toBeNull();
  });

  it("withdraws an intermediate with the tag of its read", async () => {
    const { client, sent } = scripted({
      [`GET /console/api/certificate-authority/intermediates/${INTERMEDIATE}`]: [tagged(200, intermediateBody(), "i1")],
      [`POST /console/api/certificate-authority/intermediates/${INTERMEDIATE}:withdraw`]: [
        json(200, intermediateBody({ state: "withdrawn", withdrawal_reason: "rebuilt" })),
      ],
    });
    await client.getIntermediate(INTERMEDIATE);
    expect((await client.withdrawIntermediate(INTERMEDIATE, "rebuilt")).withdrawalReason).toBe("rebuilt");
    expect(sent[1]?.ifMatch).toBe('"i1"');
  });

  it("removes an authority for client certificates with the tag of its read", async () => {
    const { client, sent } = scripted({
      [`GET /console/api/client-certificate-authorities/${CLIENT_AUTHORITY}`]: [tagged(200, clientAuthorityBody(), "c1")],
      [`DELETE /console/api/client-certificate-authorities/${CLIENT_AUTHORITY}`]: [empty(204)],
    });
    expect((await client.getClientCertificateAuthority(CLIENT_AUTHORITY)).fingerprint).toBe("5f1c");
    await client.removeClientCertificateAuthority(CLIENT_AUTHORITY);
    expect(sent[1]?.ifMatch).toBe('"c1"');
  });

  it("reads and replaces the tenant's settings, each with the tag of its own read", async () => {
    const { client, sent } = scripted({
      "GET /console/api/session-policy": [tagged(200, { idle_timeout_seconds: 1800, absolute_timeout_seconds: 43200 }, "s1")],
      "PUT /console/api/session-policy": [json(200, { idle_timeout_seconds: 600, absolute_timeout_seconds: 43200 })],
      "GET /console/api/assurance-levels": [
        tagged(200, { levels: [{ acr: "urn:hodor:acr:mfa", requirement: "multi_factor" }] }, "l1"),
      ],
      "PUT /console/api/assurance-levels": [json(200, { levels: [{ acr: "urn:x", requirement: "phishing_resistant" }] })],
      "GET /console/api/request-limits": [
        tagged(
          200,
          { limits: [], in_force: [{ endpoint: "token", bound: "tenant", per_minute: 30000, ceiling: 30000 }] },
          "r1",
        ),
      ],
      "PUT /console/api/request-limits": [json(200, { limits: [{ endpoint: "token", bound: "address", per_minute: 100 }], in_force: [] })],
      "GET /console/api/retention": [tagged(200, { audit_records_days: null, sessions_days: null, sign_in_history_days: null, account_deletion_grace_days: 14 }, "t1")],
      "PUT /console/api/retention": [json(200, { audit_records_days: 365, sessions_days: null, sign_in_history_days: null, account_deletion_grace_days: 14 })],
    });
    expect(await client.getSessionPolicy()).toEqual({ idleSeconds: 1800, absoluteSeconds: 43200 });
    await client.changeSessionPolicy({ idleSeconds: 600, absoluteSeconds: 43200 });
    expect(sent[1]?.body).toEqual({ idle_timeout_seconds: 600, absolute_timeout_seconds: 43200 });
    expect(sent[1]?.ifMatch).toBe('"s1"');

    await client.getAssuranceLevels();
    expect(await client.changeAssuranceLevels([{ acr: " urn:x ", requirement: "phishing_resistant" }])).toEqual([
      { acr: "urn:x", requirement: "phishing_resistant" },
    ]);
    expect(sent[3]?.body).toEqual({ levels: [{ acr: "urn:x", requirement: "phishing_resistant" }] });
    expect(sent[3]?.ifMatch).toBe('"l1"');

    expect((await client.getRequestLimits()).inForce[0]).toEqual({
      endpoint: "token",
      bound: "tenant",
      perMinute: 30000,
      ceiling: 30000,
    });
    await client.changeRequestLimits([{ endpoint: "token", bound: "address", perMinute: 100 }]);
    expect(sent[5]?.body).toEqual({ limits: [{ endpoint: "token", bound: "address", per_minute: 100 }] });
    expect(sent[5]?.ifMatch).toBe('"r1"');

    expect(await client.getRetention()).toEqual({ auditRecordsDays: null, sessionsDays: null, signInHistoryDays: null, accountDeletionGraceDays: 14 });
    await client.changeRetention({ auditRecordsDays: 365, sessionsDays: null, signInHistoryDays: null, accountDeletionGraceDays: 14 });
    expect(sent[7]?.body).toEqual({ audit_records_days: 365, sessions_days: null, sign_in_history_days: null, account_deletion_grace_days: 14 });
    expect(sent[7]?.ifMatch).toBe('"t1"');
  });

  it("downloads an export as the text the server wrote, with its file name and where the next part starts", async () => {
    const lines = [
      `{"tenant":"acme","after":{"sequence":99,"hash":"5d1c"}}`,
      `{"sequence":100,"hash":"aa"}`,
      `{"end":true,"records":1,"last":{"sequence":100,"hash":"aa"},"next":9223372036854775807}`,
    ].join("\n");
    const { client, sent } = scripted({
      "GET /console/api/audit-records/export?from=100&to=200": [
        new Response(`${lines}\n`, {
          status: 200,
          headers: {
            "Content-Type": "application/x-ndjson",
            "Content-Disposition": 'attachment; filename="audit-acme-100-100.ndjson"',
          },
        }),
      ],
      "GET /console/api/audit-records/export": [problem(401, "console.step_up_required")],
    });
    const exported = await client.exportAuditLog("100", "200");
    expect(exported).toEqual({
      fileName: "audit-acme-100-100.ndjson",
      contents: `${lines}\n`,
      records: 1,
      next: "9223372036854775807",
    });
    expect(sent[0]?.ifMatch).toBeNull();
    await expect(client.exportAuditLog(null, null)).rejects.toMatchObject({ code: "console.step_up_required" });
  });

  it("reads the head of the chain and its anchor, sequences as text", async () => {
    const { client } = scripted({
      "GET /console/api/audit-chain": [
        new Response(
          `{"head":{"sequence":9007199254740993,"hash":"9a41"},"anchor":{"sequence":99,"hash":"5d1c","removed":99,"cut_at":"2026-12-01T03:00:00Z"}}`,
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      ],
    });
    expect(await client.getAuditChain()).toEqual({
      head: { sequence: "9007199254740993", hash: "9a41" },
      anchor: { sequence: "99", hash: "5d1c", removed: 99, cutAt: "2026-12-01T03:00:00Z" },
    });
  });

  it("adds a provider of each kind with only the fields its kind takes", async () => {
    const { client, sent } = scripted({
      "POST /console/api/identity-providers": [
        json(201, providerBody({ kind: "github" })),
        json(201, providerBody({ kind: "saml", saml: { single_sign_on_address: "https://login", certificate: "PEM" } })),
      ],
    });
    await client.addProvider({
      kind: "github",
      alias: "github",
      displayName: "GitHub",
      issuer: "",
      clientId: "Iv1.abc",
      clientSecret: "secret",
      scopes: ["read:user"],
      createsUsers: true,
    });
    expect(sent[0]?.body).toEqual({
      kind: "github",
      alias: "github",
      display_name: "GitHub",
      scopes: ["read:user"],
      creates_users: true,
      client_id: "Iv1.abc",
      client_secret: "secret",
    });
    const saml = await client.addProvider({
      kind: "saml",
      alias: "corp",
      displayName: "Corp",
      issuer: "https://idp.example.com",
      clientId: "",
      clientSecret: "",
      scopes: [],
      createsUsers: false,
      saml: { singleSignOnAddress: "https://login", certificate: "PEM", emailAttribute: "", nameAttribute: "", claimAttributes: {} },
      customAttributes: { department: "dept" },
    });
    expect(sent[1]?.body).toEqual({
      kind: "saml",
      alias: "corp",
      display_name: "Corp",
      scopes: [],
      creates_users: false,
      issuer: "https://idp.example.com",
      saml: { single_sign_on_address: "https://login", certificate: "PEM", claim_attributes: {} },
      custom_attributes: { department: "dept" },
    });
    expect(saml.saml?.singleSignOnAddress).toBe("https://login");
  });

  it("rotates an API key with a lifetime and an overlap, and an endpoint's secret with an overlap", async () => {
    const { client, sent } = scripted({
      [`POST /console/api/service-accounts/${EXPORT}/api-keys/${REPORTS_KEY}:rotate`]: [
        json(201, { ...apiKeyBody(ROTATED_KEY, "Nightly"), api_key: "hodor_sk_new" }),
      ],
      [`POST /console/api/webhook-endpoints/${HOOK}:rotate-secret`]: [json(200, { endpoint: endpointBody(), secret: "whsec_new" })],
    });
    await client.rotateApiKey("service_account", EXPORT, REPORTS_KEY, { lifetimeDays: 30, keepPreviousDays: 7 });
    expect(sent[0]?.body).toEqual({ lifetime_days: 30, keep_previous_days: 7 });
    await client.rotateEndpointSecret(HOOK, 48);
    expect(sent[1]?.body).toEqual({ overlap_hours: 48 });
  });
});
