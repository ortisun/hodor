import { describe, expect, it } from "vitest";
import { Client, Failure } from "./client";
import { empty, json, problem, scripted } from "./testing";

/** No answer at all: the server could not be reached. */
const unreachableAnswer = (): Response => {
  throw new TypeError("network");
};

describe("the client for the interaction interface", () => {
  it("sends the token of the last answer back with requests that change something", async () => {
    const { client, sent } = scripted({
      "POST /sign-in": [json(201, { status: "pending", step: "identifier", csrf_token: "first" })],
      "POST /sign-in/steps/identifier": [json(200, { status: "pending", step: "password", csrf_token: "second" })],
      "POST /sign-in/steps/password": [json(200, { status: "completed" })],
    });

    expect(await client.startSignIn()).toEqual({ status: "pending", step: "identifier", attemptsLeft: null });
    await client.submitIdentifier("ana@example.com");
    expect(await client.submitPassword("a password")).toEqual({
      status: "completed",
      step: null,
      attemptsLeft: null,
    });

    expect(sent.map((request) => request.csrfToken)).toEqual([null, "first", "second"]);
    expect(sent[1]?.body).toEqual({ identifier: "ana@example.com" });
    expect(sent[2]?.body).toEqual({ password: "a password" });
  });

  it("continues a completed sign-in only to this tenant's authorization endpoint", async () => {
    const answers = [
      "/tenants/acme/oauth2/authorize/resume",
      "https://attacker.example/tenants/acme/oauth2/authorize/resume",
      "//attacker.example/tenants/acme/oauth2/",
      "/tenants/globex/oauth2/authorize/resume",
      "/tenants/acme/account",
      "/tenants/acme/oauth2/authorize/resume?next=https://attacker.example",
    ].map((next) => json(200, { status: "completed", continue: next }));
    const count = answers.length;
    const { client } = scripted({ "POST /sign-in/steps/password": answers });
    const followed = [];
    for (let index = 0; index < count; index += 1) {
      followed.push((await client.submitPassword("a password")).continueTo ?? null);
    }
    expect(followed).toEqual(["/tenants/acme/oauth2/authorize/resume", null, null, null, null, null]);
  });

  it("continues nowhere from a sign-in that did not complete", async () => {
    const { client } = scripted({
      "POST /sign-in/steps/password": [
        json(200, { status: "rejected", step: "password", attempts_left: 3, csrf_token: "t", continue: "/tenants/acme/oauth2/authorize/resume" }),
      ],
    });
    expect((await client.submitPassword("a password")).continueTo).toBeUndefined();
  });

  it("reads a rejection as an answer, not as a failure", async () => {
    const { client } = scripted({
      "POST /sign-in/steps/password": [
        json(200, { status: "rejected", step: "password", attempts_left: 3, csrf_token: "t" }),
      ],
    });
    expect(await client.submitPassword("wrong")).toEqual({ status: "rejected", step: "password", attemptsLeft: 3 });
  });

  it("sends a code of an authenticator application to its step", async () => {
    const { client, sent } = scripted({
      "POST /sign-in/steps/totp": [json(200, { status: "completed" })],
    });
    expect(await client.submitTotp("123456")).toEqual({ status: "completed", step: null, attemptsLeft: null });
    expect(sent[0]?.body).toEqual({ code: "123456" });
  });

  it("reads the options of a step that is a choice, in their order, and keeps the step's own name", async () => {
    const { client } = scripted({
      "POST /sign-in/steps/password": [
        json(200, { status: "pending", step: "second_factor", options: ["webauthn", "totp", 7], csrf_token: "t" }),
      ],
      "POST /sign-in/steps/totp": [
        json(200, { status: "rejected", step: "second_factor", options: ["webauthn", "totp"], attempts_left: 2 }),
      ],
    });
    expect(await client.submitPassword("a password")).toEqual({
      status: "pending",
      step: "second_factor",
      attemptsLeft: null,
      options: ["webauthn", "totp"],
    });
    expect(await client.submitTotp("123456")).toEqual({
      status: "rejected",
      step: "second_factor",
      attemptsLeft: 2,
      options: ["webauthn", "totp"],
    });
  });

  it("sends a recovery code to its own route", async () => {
    const { client, sent } = scripted({
      "POST /sign-in/steps/recovery_code": [json(200, { status: "completed" })],
    });
    expect(await client.submitRecoveryCode("7K2M-QX9D-4HVN-R8TA")).toEqual({
      status: "completed",
      step: null,
      attemptsLeft: null,
    });
    expect(sent[0]?.body).toEqual({ code: "7K2M-QX9D-4HVN-R8TA" });
  });

  it("says there is no sign-in when the server knows none", async () => {
    const { client } = scripted({
      "GET /sign-in": [problem(404, "authentication.transaction_not_found")],
    });
    expect(await client.currentSignIn()).toBeNull();
  });

  it("says nobody is signed in on 401", async () => {
    const { client } = scripted({ "GET /session": [problem(401, "session.not_authenticated")] });
    expect(await client.session()).toBeNull();
  });

  it("signs out with the token the session answered with", async () => {
    const { client, sent } = scripted({
      "GET /session": [
        json(200, {
          user_id: "user",
          session_id: "session",
          signed_in_at: "2026-11-20T14:03:11Z",
          expires_at: "2026-11-20T14:33:11Z",
          csrf_token: "of-the-session",
        }),
      ],
      "DELETE /session": [empty(204)],
    });
    expect(await client.session()).toMatchObject({ userId: "user", signedInAt: "2026-11-20T14:03:11Z" });
    await client.signOut();
    expect(sent[1]?.csrfToken).toBe("of-the-session");
  });

  it("reads the frames of a sign-out, and only web addresses among them", async () => {
    const { client, sent } = scripted({
      "GET /signed-out": [
        json(200, {
          frames: [
            "https://payroll.example.com/fc?iss=x&sid=y",
            "javascript:alert(1)",
            42,
            "http://127.0.0.1:8080/fc?iss=x&sid=z",
          ],
        }),
        json(200, { frames: "nothing" }),
      ],
    });
    expect(await client.signedOutFrames()).toEqual([
      "https://payroll.example.com/fc?iss=x&sid=y",
      "http://127.0.0.1:8080/fc?iss=x&sid=z",
    ]);
    expect(sent[0]).toMatchObject({ method: "GET", path: "/signed-out" });
    expect(await client.signedOutFrames()).toEqual([]);
  });

  it("turns a problem document into a failure with its code, identifier and wait", async () => {
    const { client } = scripted({
      "POST /recovery": [problem(429, "authentication.too_many_attempts", { "Retry-After": "90" })],
    });
    const failure = await client.askToRecover("ana@example.com", "en").catch((thrown: unknown) => thrown);
    expect(failure).toBeInstanceOf(Failure);
    expect(failure).toMatchObject({
      code: "authentication.too_many_attempts",
      status: 429,
      requestId: "request-1",
      retryAfterSeconds: 90,
      unreachable: false,
    });
  });

  it("turns an answer that is not a problem document into a failure without a code", async () => {
    const { client } = scripted({
      "POST /registration": [new Response("<html>bad gateway</html>", { status: 502 })],
    });
    const failure = await client.askToRegister("ana@example.com", "en").catch((thrown: unknown) => thrown);
    expect(failure).toMatchObject({ code: null, status: 502 });
  });

  it("says the server is unreachable when no answer comes", async () => {
    const client = new Client("/tenants/acme", () => Promise.reject(new TypeError("network")));
    const failure = await client.startSignIn().catch((thrown: unknown) => thrown);
    expect(failure).toMatchObject({ unreachable: true });
  });

  it("refuses an answer about a sign-in that it cannot read", async () => {
    const { client } = scripted({ "POST /sign-in": [json(201, { status: "something-new" })] });
    await expect(client.startSignIn()).rejects.toBeInstanceOf(Failure);
  });

  it("sends the name only when one was given", async () => {
    const { client, sent } = scripted({
      "POST /registration/complete": [json(200, { status: "completed" }), json(200, { status: "completed" })],
    });
    await client.completeRegistration("token", "a password", "  ");
    await client.completeRegistration("token", "a password", " Ana ");
    expect(sent[0]?.body).toEqual({ token: "token", password: "a password" });
    expect(sent[1]?.body).toEqual({ token: "token", password: "a password", display_name: "Ana" });
  });

  it("reads the end of a registration or a recovery as a sign-in answer", async () => {
    const { client, sent } = scripted({
      "POST /registration/complete": [json(200, { status: "completed", continue: "/tenants/acme/oauth2/authorize/resume" })],
      "POST /recovery/complete": [
        json(200, { status: "pending", step: "totp", csrf_token: "of-the-sign-in" }),
        json(200, { status: "failed" }),
      ],
      "POST /sign-in/steps/totp": [json(200, { status: "completed" })],
    });
    expect(await client.completeRegistration("token", "a password", "")).toEqual({
      status: "completed",
      step: null,
      attemptsLeft: null,
      continueTo: "/tenants/acme/oauth2/authorize/resume",
    });
    expect(await client.resetPassword("token", "a password")).toEqual({
      status: "pending",
      step: "totp",
      attemptsLeft: null,
    });
    await client.submitTotp("123456");
    expect(sent[2]?.csrfToken).toBe("of-the-sign-in");
    expect((await client.resetPassword("token", "a password")).status).toBe("failed");
  });

  it("reads the person's sessions and their applications, skipping what it cannot read", async () => {
    const { client } = scripted({
      "GET /sessions": [
        json(200, {
          sessions: [
            {
              session_id: "s-1",
              current: true,
              started_at: "2026-12-01T10:00:00Z",
              last_activity_at: "2026-12-04T09:00:00Z",
              expires_at: "2026-12-05T10:00:00Z",
              address: "203.0.113.7",
              description: "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
              host: "login.acme.example",
              location: { country: "BR", region: "São Paulo" },
              applications: [{ client_id: "c-1", application: "Billing" }, { client_id: 7 }],
            },
            { session_id: "s-2" },
          ],
        }),
      ],
    });
    expect(await client.sessions()).toEqual([
      {
        sessionId: "s-1",
        current: true,
        startedAt: "2026-12-01T10:00:00Z",
        lastActivityAt: "2026-12-04T09:00:00Z",
        address: "203.0.113.7",
        description: "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
        host: "login.acme.example",
        location: "São Paulo, BR",
        applications: [{ clientId: "c-1", application: "Billing" }],
      },
    ]);
  });

  it("signs one application out of one session and ends the other sessions with the session's token", async () => {
    const { client, sent } = scripted({
      "GET /session": [
        json(200, {
          user_id: "u",
          session_id: "s-1",
          signed_in_at: "2026-12-04T09:00:00Z",
          expires_at: "2026-12-05T09:00:00Z",
          csrf_token: "of-the-session",
        }),
      ],
      "DELETE /sessions/s-1/applications/c%2F1": [empty(204)],
      "DELETE /sessions": [json(200, { ended: 2 })],
      "DELETE /sessions/s-2": [empty(204)],
    });
    await client.session();
    await client.signApplicationOut("s-1", "c/1");
    expect(await client.endOtherSessions()).toBe(2);
    await client.endSession("s-2");
    expect(sent.slice(1).map((request) => request.csrfToken)).toEqual([
      "of-the-session",
      "of-the-session",
      "of-the-session",
    ]);
  });

  it("reads the history of the person's consents", async () => {
    const { client } = scripted({
      "GET /consents/history": [
        json(200, {
          entries: [
            { client_id: "c-1", application: "Billing", action: "withdrawn", scopes: ["openid"], by: "administrator", at: "2026-12-01T10:12:40Z" },
            { client_id: "c-2", application: "", action: "given", scopes: [], by: "person", at: "2026-11-01T10:12:40Z" },
            { client_id: "c-3", action: "something-new", by: "person", at: "2026-11-01T10:12:40Z" },
          ],
        }),
      ],
    });
    expect(await client.consentHistory()).toEqual([
      { clientId: "c-1", application: "Billing", action: "withdrawn", by: "administrator", scopes: ["openid"], at: "2026-12-01T10:12:40Z" },
      { clientId: "c-2", application: "", action: "given", by: "person", scopes: [], at: "2026-11-01T10:12:40Z" },
    ]);
  });

  it("reads the links, begins one only toward a web address, and finishes it with what came back", async () => {
    const { client, sent } = scripted({
      "GET /links": [
        json(200, {
          links: [
            { id: "l-1", provider: "google", display_name: "Google", linked_at: "2026-11-02T09:15:00Z", last_used_at: "2026-12-03T18:40:12Z" },
            { id: "l-2" },
          ],
          providers: [{ alias: "github", display_name: "GitHub", kind: "github" }],
        }),
      ],
      "POST /links/github": [
        json(200, { redirect: "javascript:alert(1)" }),
        json(200, { redirect: "https://github.com/login/oauth/authorize?state=link-x" }),
      ],
      "POST /links/github/callback": [json(200, { status: "linked" })],
      "DELETE /links/l-1": [empty(204)],
    });
    expect(await client.links()).toEqual({
      links: [
        { id: "l-1", provider: "google", displayName: "Google", linkedAt: "2026-11-02T09:15:00Z", lastUsedAt: "2026-12-03T18:40:12Z" },
      ],
      providers: [{ alias: "github", displayName: "GitHub" }],
    });
    await expect(client.beginLink("github")).rejects.toBeInstanceOf(Failure);
    expect(await client.beginLink("github")).toBe("https://github.com/login/oauth/authorize?state=link-x");
    await client.finishLink("github", "link-x", { code: "the-code" });
    expect(sent[3]?.body).toEqual({ code: "the-code", state: "link-x" });
    await client.unlink("l-1");
  });

  describe("a person's data", () => {
    const session = () =>
      json(200, {
        user_id: "u",
        session_id: "s-1",
        signed_in_at: "2026-12-04T09:00:00Z",
        expires_at: "2026-12-05T09:00:00Z",
        csrf_token: "of-the-session",
      });
    const exported = '{"export":"hodor.personal_data.v1","user":{"id":"u"}}';
    const file = () =>
      new Response(exported, {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Content-Disposition": 'attachment; filename="hodor-acme-data.json"',
          "Cache-Control": "no-store",
        },
      });

    it("downloads the export as it was answered, with the session's token", async () => {
      const { client, sent } = scripted({ "GET /session": [session], "GET /data": [file] });
      await client.session();
      expect(await client.downloadData()).toBe(exported);
      expect(sent[1]).toMatchObject({ method: "GET", path: "/data", csrfToken: "of-the-session" });
    });

    it("refuses to save an answer that is not an export", async () => {
      const { client } = scripted({
        "GET /data": [
          () => new Response("<html></html>", { status: 200, headers: { "Content-Type": "text/html" } }),
          json(200, [1, 2]),
          json(200, { export: "something.else" }),
        ],
      });
      for (let attempt = 0; attempt < 3; attempt += 1) {
        await expect(client.downloadData()).rejects.toBeInstanceOf(Failure);
      }
    });

    it("says why a download was refused, by its code", async () => {
      const { client } = scripted({
        "GET /data": [problem(403, "authentication.recent_sign_in_required"), unreachableAnswer],
      });
      await expect(client.downloadData()).rejects.toMatchObject({
        code: "authentication.recent_sign_in_required",
        status: 403,
        requestId: "request-1",
      });
      await expect(client.downloadData()).rejects.toMatchObject({ status: 0 });
    });

    it("reads the tenant's grace, and refuses one out of range", async () => {
      const { client } = scripted({
        "GET /deletion": [
          json(200, { grace_days: 14 }),
          json(200, { grace_days: 0 }),
          json(200, { grace_days: 31 }),
          json(200, { grace_days: "14" }),
          json(200, { grace_days: 1.5 }),
        ],
      });
      expect(await client.deletionGrace()).toBe(14);
      expect(await client.deletionGrace()).toBe(0);
      for (let attempt = 0; attempt < 3; attempt += 1) {
        await expect(client.deletionGrace()).rejects.toBeInstanceOf(Failure);
      }
    });

    it("asks for the deletion with the token, and forgets the token once every session ended", async () => {
      const { client, sent } = scripted({
        "GET /session": [session],
        "POST /deletion": [json(202, { due_at: "2026-12-18T12:00:00Z" })],
        "GET /data": [problem(401, "session.not_authenticated")],
      });
      await client.session();
      expect(await client.requestDeletion("delete")).toBe("2026-12-18T12:00:00Z");
      expect(sent[1]).toMatchObject({ method: "POST", body: { confirmation: "delete" }, csrfToken: "of-the-session" });
      await expect(client.downloadData()).rejects.toMatchObject({ status: 401 });
      expect(sent[2]?.csrfToken).toBeNull();
    });

    it("refuses a deletion answer without when it is due", async () => {
      const { client } = scripted({ "POST /deletion": [json(202, {}), json(202, { due_at: "soon" })] });
      await expect(client.requestDeletion("delete")).rejects.toBeInstanceOf(Failure);
      await expect(client.requestDeletion("delete")).rejects.toBeInstanceOf(Failure);
    });
  });

  it("does not mind abandoning a sign-in that is already gone", async () => {
    const { client } = scripted({
      "DELETE /sign-in": [problem(404, "authentication.transaction_not_found")],
    });
    await expect(client.abandonSignIn()).resolves.toBeUndefined();
  });

  it("lists the providers a tenant offers, skipping what it cannot read", async () => {
    const { client } = scripted({
      "GET /sign-in/providers": [
        json(200, {
          providers: [
            { alias: "google", display_name: "Google", kind: "openid_connect" },
            { alias: 7 },
            "nonsense",
            { alias: "x" },
          ],
        }),
      ],
    });
    expect(await client.providers()).toEqual([{ alias: "google", displayName: "Google", isDirectory: false }]);
  });

  it("chooses a provider with the token of the sign-in and answers where to go", async () => {
    const { client, sent } = scripted({
      "POST /sign-in": [json(201, { status: "pending", step: "identifier", csrf_token: "token" })],
      "POST /sign-in/providers/google": [json(200, { redirect: "https://accounts.example.com/authorize?x=1" })],
    });
    await client.startSignIn();
    expect(await client.chooseProvider("google")).toBe("https://accounts.example.com/authorize?x=1");
    expect(sent[1]?.csrfToken).toBe("token");
  });

  it("refuses to be sent anywhere that is not an address of the web", async () => {
    for (const redirect of ["javascript:alert(1)", "data:text/html,x", "/relative", "", 42]) {
      const { client } = scripted({ "POST /sign-in/providers/google": [json(200, { redirect })] });
      await expect(client.chooseProvider("google"), String(redirect)).rejects.toBeInstanceOf(Failure);
    }
  });

  it("finishes with what the provider sent back", async () => {
    const { client, sent } = scripted({
      "POST /sign-in/providers/google/callback": [json(200, { status: "completed" })],
    });
    expect((await client.finishWithProvider("google", "the-state", { code: "the-code" })).status).toBe("completed");
    expect(sent[0]?.body).toEqual({ code: "the-code", state: "the-state" });
  });

  it("reads the provider whose identity waits to be linked, and only from an answer that goes on", async () => {
    const link = { provider: "google", display_name: "Google" };
    const { client } = scripted({
      "POST /sign-in/providers/google/callback": [
        json(200, { status: "rejected", step: "identifier", attempts_left: 4, csrf_token: "t", link }),
        json(200, { status: "rejected", step: "identifier", attempts_left: 3, csrf_token: "t", link: { provider: 7 } }),
        json(200, { status: "completed", link }),
      ],
    });
    expect((await client.finishWithProvider("google", "s", { code: "c" })).link).toEqual({
      provider: "google",
      displayName: "Google",
    });
    expect((await client.finishWithProvider("google", "s", { code: "c" })).link).toBeUndefined();
    expect((await client.finishWithProvider("google", "s", { code: "c" })).link).toBeUndefined();
  });

  it("sets up a second factor at the enrollment step and reads the recovery codes shown once", async () => {
    const { client, sent } = scripted({
      "GET /sign-in/steps/enrollment/kinds": [json(200, { kinds: ["passkey", "sms", "authenticator_application"] })],
      "POST /sign-in/steps/enrollment/options": [
        json(200, { kind: "authenticator_application", secret: "JBSWY3DP", uri: "otpauth://totp/a:b?secret=JBSWY3DP" }),
        json(200, { kind: "security_key", public_key: { challenge: "AA" } }),
      ],
      "POST /sign-in/steps/enrollment": [
        json(200, { status: "completed", recovery_codes: ["7K2M-QX9D-4HVN-R8TA", 7] }),
        json(200, { status: "pending", step: "enrollment", recovery_codes: [] }),
      ],
    });
    expect(await client.enrollmentKinds()).toEqual(["authenticator_application", "passkey"]);
    expect(await client.beginApplicationEnrollment()).toEqual({
      secret: "JBSWY3DP",
      uri: "otpauth://totp/a:b?secret=JBSWY3DP",
    });
    expect(await client.beginKeyEnrollment(false)).toEqual({ challenge: "AA" });
    expect(await client.finishApplicationEnrollment("123456")).toEqual({
      status: "completed",
      step: null,
      attemptsLeft: null,
      recoveryCodes: ["7K2M-QX9D-4HVN-R8TA"],
    });
    expect(
      await client.finishKeyEnrollment({ client_data: "Aw", attestation_object: "BA", transports: [] }, "  "),
    ).toEqual({ status: "pending", step: "enrollment", attemptsLeft: null });
    expect(sent.map((request) => request.body)).toEqual([
      null,
      { kind: "authenticator_application" },
      { kind: "security_key" },
      { code: "123456" },
      { client_data: "Aw", attestation_object: "BA", transports: [] },
    ]);
  });

  it("finishes a SAML sign-in with the receipt and no code", async () => {
    const { client, sent } = scripted({
      "POST /sign-in/providers/corp/callback": [json(200, { status: "completed" })],
    });
    expect((await client.finishWithProvider("corp", "the-state", { receipt: "the-receipt" })).status).toBe(
      "completed",
    );
    expect(sent[0]?.body).toEqual({ receipt: "the-receipt", state: "the-state" });
  });
  it("looks a device's code up and answers it with the session's token", async () => {
    const { client, sent } = scripted({
      "GET /session": [
        json(200, {
          user_id: "user",
          session_id: "session",
          signed_in_at: "2026-12-05T14:00:00Z",
          expires_at: "2026-12-05T14:30:00Z",
          csrf_token: "of-the-session",
        }),
      ],
      "POST /device": [
        json(200, {
          user_code: "WDJB-MJHT",
          application: "Living-room television",
          scopes: [
            { scope: "openid", kind: "openid" },
            { scope: "films:watch", kind: "resource", description: "Watch films", resource_server: "Films" },
          ],
          offline_access: true,
          expires_at: "2026-12-05T14:10:00Z",
        }),
        json(200, { application: "No code" }),
      ],
      "POST /device/answer": [json(200, { status: "approved" }), json(200, { status: "step_up" })],
    });
    await client.session();
    expect(await client.lookUpDevice("wdjb mjht")).toEqual({
      userCode: "WDJB-MJHT",
      application: "Living-room television",
      scopes: [
        { kind: "openid", scope: "openid" },
        { kind: "resource", scope: "films:watch", description: "Watch films", resourceServer: "Films" },
      ],
      authorizationDetails: [],
      offlineAccess: true,
      expiresAt: "2026-12-05T14:10:00Z",
    });
    expect(sent[1]).toMatchObject({ method: "POST", path: "/device", body: { user_code: "wdjb mjht" } });
    await expect(client.lookUpDevice("WDJB-MJHT")).rejects.toBeInstanceOf(Failure);
    expect(await client.answerDevice("WDJB-MJHT", "allow")).toBe("approved");
    expect(sent[3]).toMatchObject({
      path: "/device/answer",
      csrfToken: "of-the-session",
      body: { user_code: "WDJB-MJHT", decision: "allow" },
    });
    await expect(client.answerDevice("WDJB-MJHT", "deny")).rejects.toBeInstanceOf(Failure);
  });

  it("reads the tenant's description, loading nothing but its own logos and theme", async () => {
    const { client } = scripted({
      "GET /tenant": [
        json(200, {
          name: "Acme",
          registration: "closed",
          default_language: "pt-BR",
          sign_in_message: { en: "Use your Acme account.", "pt-BR": "Use a sua conta da Acme.", fr: 3 },
          logo: "/tenants/acme/branding/logos/4b1c.png",
          theme: "/tenants/acme/branding/theme/9f2a61c0d4b7e318.css",
        }),
        json(200, { name: "Acme", registration: "open", sign_in_message: {}, logo: null, theme: null }),
        json(200, { name: "Acme", logo: "https://elsewhere.example/logo.png", theme: "/tenants/globex/branding/theme/1.css" }),
        json(200, { name: "Acme", logo: "/tenants/acme/branding/../interaction/x", theme: "//elsewhere.example/tenants/acme/branding/x.css" }),
        json(200, { name: "" }),
      ],
    });
    expect(await client.tenantDescription()).toEqual({
      name: "Acme",
      registrationOpen: false,
      defaultLanguage: "pt-BR",
      signInMessage: { en: "Use your Acme account.", "pt-BR": "Use a sua conta da Acme." },
      logo: "/tenants/acme/branding/logos/4b1c.png",
      theme: "/tenants/acme/branding/theme/9f2a61c0d4b7e318.css",
    });
    expect(await client.tenantDescription()).toEqual({
      name: "Acme",
      registrationOpen: true,
      defaultLanguage: "en",
      signInMessage: {},
      logo: null,
      theme: null,
    });
    const elsewhere = await client.tenantDescription();
    expect([elsewhere.logo, elsewhere.theme]).toEqual([null, null]);
    const climbing = await client.tenantDescription();
    expect([climbing.logo, climbing.theme]).toEqual([null, null]);
    await expect(client.tenantDescription()).rejects.toBeInstanceOf(Failure);
  });

  it("on the tenant's own host asks and trusts the paths without the prefix", async () => {
    const asked: string[] = [];
    const client = new Client("", async (input) => {
      asked.push(typeof input === "string" ? input : input.toString());
      return json(200, {
        name: "Acme",
        registration: "closed",
        default_language: "en",
        logo: "/branding/logos/4b1c.png",
        theme: "/tenants/acme/branding/theme/9f2a61c0d4b7e318.css",
      });
    });
    const described = await client.tenantDescription();
    expect(asked).toEqual(["/interaction/tenant"]);
    // The host's own logo, and nothing under another tenant's prefix.
    expect([described.logo, described.theme]).toEqual(["/branding/logos/4b1c.png", null]);
  });

  it("reads the organization a request signs the person in for, with its logo only from this tenant", async () => {
    const asked = { application: "Portal", scopes: [{ scope: "openid", words: null }] };
    const { client } = scripted({
      "GET /consent": [
        json(200, { ...asked, organization: { name: "Acme Corporation", logo: "/tenants/acme/branding/logos/7d0e.png" } }),
        json(200, { ...asked, organization: { name: "Acme Corporation", logo: "https://elsewhere.example/a.png" } }),
        json(200, asked),
      ],
    });
    expect((await client.consentQuestion())?.organization).toEqual({
      name: "Acme Corporation",
      logo: "/tenants/acme/branding/logos/7d0e.png",
    });
    expect((await client.consentQuestion())?.organization).toEqual({ name: "Acme Corporation", logo: null });
    expect((await client.consentQuestion())?.organization).toBeNull();
  });

  it("reads the authorization details of a request as parts, keeping only what the pages can show as text", async () => {
    const { client } = scripted({
      "GET /consent": [
        json(200, {
          application: "Payments app",
          scopes: [],
          authorization_details: [
            {
              type: "payment_initiation",
              resource_server: "Payments",
              display: {
                en: {
                  name: "Payment",
                  summary: [
                    { text: "Pay " },
                    { value: "45.00" },
                    { text: " to " },
                    { value: null, missing: true },
                    { text: " for " },
                    { value: ["initiate", "status"] },
                    { value: { nested: "not shown" } },
                  ],
                },
                "pt-BR": { name: "Pagamento", summary: [{ text: "Pagar" }] },
                fr: { summary: [{ text: "Payer" }] },
              },
              members: [
                { pointer: "/instructedAmount/amount", value: "45.00" },
                { pointer: "/urgent", value: false },
                { pointer: "/nested", value: { not: "a scalar" } },
                { value: "no pointer" },
              ],
            },
            { type: "no_display", resource_server: "Payments", display: {}, members: [] },
            { resource_server: "Payments", display: { en: { name: "No type", summary: [] } } },
          ],
        }),
        json(200, { application: "Billing", scopes: [] }),
      ],
    });
    expect((await client.consentQuestion())?.authorizationDetails).toEqual([
      {
        type: "payment_initiation",
        resourceServer: "Payments",
        display: {
          en: {
            name: "Payment",
            summary: [
              { kind: "text", text: "Pay " },
              { kind: "value", value: "45.00" },
              { kind: "text", text: " to " },
              { kind: "missing" },
              { kind: "text", text: " for " },
              { kind: "value", value: ["initiate", "status"] },
            ],
          },
          "pt-BR": { name: "Pagamento", summary: [{ kind: "text", text: "Pagar" }] },
        },
        members: [
          { pointer: "/instructedAmount/amount", value: "45.00" },
          { pointer: "/urgent", value: false },
        ],
      },
    ]);
    // A request without details carries none.
    expect((await client.consentQuestion())?.authorizationDetails).toEqual([]);
  });

  describe("HOTP tokens, text messages and phone numbers", () => {
    it("sends one code of a token, or two in a row to bring it back in step", async () => {
      const { client, sent } = scripted({
        "POST /sign-in/steps/hotp": [json(200, { status: "completed" }), json(200, { status: "completed" })],
      });
      await client.submitHotp("123456");
      await client.submitHotp("123456", "654321");
      expect(sent.map((request) => request.body)).toEqual([
        { code: "123456" },
        { code: "123456", next_code: "654321" },
      ]);
    });

    it("asks for a text at the step and reads the end of the number it went to", async () => {
      const { client, sent } = scripted({
        "POST /sign-in/steps/text_message/send": [
          json(202, { status: "accepted", number_hint: "••78" }),
          json(202, { status: "accepted" }),
        ],
        "POST /sign-in/steps/text_message": [json(200, { status: "completed" })],
      });
      expect(await client.askTextMessage()).toBe("••78");
      expect(await client.askTextMessage()).toBeNull();
      await client.submitTextMessage("123456");
      expect(sent[0]?.body).toBeNull();
      expect(sent[2]?.body).toEqual({ code: "123456" });
    });

    it("asks for a code by text message to a number in the language of the page, and sends it", async () => {
      const { client, sent } = scripted({
        "POST /sign-in/steps/text_message_code/send": [json(202, { status: "accepted" })],
        "POST /sign-in/steps/text_message_code": [json(200, { status: "pending", step: "totp" })],
      });
      await client.askTextMessageCode("+55 11 91234-5678", "pt-BR");
      expect(await client.submitTextMessageCode("123456")).toEqual({ status: "pending", step: "totp", attemptsLeft: null });
      expect(sent.map((request) => request.body)).toEqual([
        { phone_number: "+55 11 91234-5678", locale: "pt-BR" },
        { code: "123456" },
      ]);
    });

    it("reads the token and the phone number among the factors, and whether the tenant says it uses numbers", async () => {
      const { client } = scripted({
        "GET /factors": [
          json(200, {
            authenticator_application: null,
            hotp: { in_use: true },
            phone_number: { hint: "••78", second_factor: true },
            phone_numbers: true,
            keys: [],
            recovery_codes: { remaining: 9 },
            second_factor_required: false,
            recent_sign_in_until: null,
          }),
          json(200, {
            authenticator_application: null,
            hotp: null,
            phone_number: null,
            keys: [],
            recovery_codes: { remaining: 0 },
            second_factor_required: false,
            recent_sign_in_until: null,
          }),
        ],
      });
      expect(await client.factors()).toMatchObject({
        hotp: { inUse: true },
        phoneNumber: { hint: "••78", secondFactor: true },
        phoneNumbersOffered: true,
      });
      expect(await client.factors()).toMatchObject({ hotp: null, phoneNumber: null, phoneNumbersOffered: null });
    });

    it("sets a token up, resynchronizes it and removes it", async () => {
      const { client, sent } = scripted({
        "POST /factors/hotp": [json(201, { secret: "JBSWY3DP", uri: "otpauth://hotp/a:b?secret=JBSWY3DP&counter=0" })],
        "POST /factors/hotp/confirmation": [json(200, { recovery_codes: ["7K2M-QX9D-4HVN-R8TA"] })],
        "POST /factors/hotp/resynchronization": [json(200, {})],
        "DELETE /factors/hotp": [empty(204)],
      });
      expect(await client.beginHotp()).toEqual({ secret: "JBSWY3DP", uri: "otpauth://hotp/a:b?secret=JBSWY3DP&counter=0" });
      expect(await client.confirmHotp("123456")).toEqual(["7K2M-QX9D-4HVN-R8TA"]);
      await client.resynchronizeHotp("123456", "654321");
      await client.removeHotp();
      expect(sent.map((request) => `${request.method} ${request.path}`)).toEqual([
        "POST /factors/hotp",
        "POST /factors/hotp/confirmation",
        "POST /factors/hotp/resynchronization",
        "DELETE /factors/hotp",
      ]);
      expect(sent[2]?.body).toEqual({ code: "123456", next_code: "654321" });
    });

    it("adds a phone number with the code texted to it, reading the codes of a first factor only when there are some", async () => {
      const { client, sent } = scripted({
        "POST /phone-number": [json(202, { status: "accepted" })],
        "POST /phone-number/confirmation": [
          json(200, { phone_number: "+5511912345678", second_factor: true, recovery_codes: ["7K2M-QX9D-4HVN-R8TA"] }),
          json(200, { phone_number: "+5511912345678", second_factor: false }),
          json(200, { second_factor: false }),
        ],
        "DELETE /phone-number": [empty(204)],
      });
      await client.askToAddPhoneNumber("+55 11 91234-5678", "en");
      expect(sent[0]?.body).toEqual({ phone_number: "+55 11 91234-5678", locale: "en" });
      expect(await client.confirmPhoneNumber("123456")).toEqual({
        phoneNumber: "+5511912345678",
        secondFactor: true,
        recoveryCodes: ["7K2M-QX9D-4HVN-R8TA"],
      });
      expect(await client.confirmPhoneNumber("123456")).toEqual({
        phoneNumber: "+5511912345678",
        secondFactor: false,
        recoveryCodes: null,
      });
      await expect(client.confirmPhoneNumber("123456")).rejects.toBeInstanceOf(Failure);
      await client.removePhoneNumber();
    });
  });
});
