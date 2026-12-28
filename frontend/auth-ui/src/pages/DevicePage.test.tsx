import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { type PageName, pathOf } from "../address";
import { en } from "../messages/en";
import { ptBR } from "../messages/pt-BR";
import { json, problem, scripted } from "../testing";
import { deviceEn, devicePtBR } from "./device-messages";
import { DevicePage, KEPT_CODE_KEY } from "./DevicePage";

afterEach(cleanup);
beforeEach(() => window.sessionStorage.clear());

const signedIn = () =>
  json(200, {
    user_id: "user",
    session_id: "session",
    signed_in_at: "2026-12-05T14:00:00Z",
    expires_at: "2026-12-05T14:30:00Z",
    csrf_token: "of-the-session",
  });

const television = () =>
  json(200, {
    user_code: "WDJB-MJHT",
    application: "Living-room television",
    scopes: [
      { scope: "openid", kind: "openid" },
      { scope: "films:watch", kind: "resource", description: "Watch films", resource_server: "Films" },
    ],
    offline_access: true,
    expires_at: "2026-12-05T14:10:00Z",
  });

function page(script: Parameters<typeof scripted>[0], userCode: string | null = null, text = en) {
  const { client, sent } = scripted(script);
  const go = vi.fn();
  const leave = vi.fn();
  const props = {
    tenant: "acme",
    base: "/tenants/acme",
    client,
    text,
    go,
    leave,
    path: (name: PageName) => pathOf("/tenants/acme", name),
    userCode,
  };
  return { props, sent, leave, user: userEvent.setup() };
}

const main = () => within(screen.getByRole("main"));

describe("the device page", () => {
  it("shows the authorization details of a device's request as the consent page does", async () => {
    const { props, user } = page({
      "GET /session": [signedIn()],
      "POST /device": [
        json(200, {
          user_code: "WDJB-MJHT",
          application: "Parking meter",
          scopes: [],
          authorization_details: [
            {
              type: "parking_payment",
              resource_server: "Parking",
              display: {
                en: { name: "Parking", summary: [{ text: "Pay for space " }, { value: null, missing: true }] },
                "pt-BR": { name: "Estacionamento", summary: [{ text: "Pagar a vaga " }, { value: "B12" }] },
              },
              members: [{ pointer: "/space", value: "B12" }],
            },
          ],
          offline_access: false,
          expires_at: "2026-12-05T14:10:00Z",
        }),
      ],
    }, "WDJB-MJHT");
    render(<DevicePage {...props} />);
    await user.click(await screen.findByRole("button", { name: deviceEn.continueLabel }));
    const card = await main().findByRole("region", { name: "Parking" });
    expect(card.querySelector(".auth-detail-summary")?.textContent).toBe(`Pay for space ${en.detailNotGiven}`);
    expect(within(card).getByText(en.detailServer("Parking"))).toBeTruthy();
    expect(card.querySelector(".auth-detail-members q")?.textContent).toBe("B12");
    expect(document.querySelector(".auth-consent-scopes")).toBeNull();
    expect(main().getByRole("button", { name: deviceEn.allow })).toBeTruthy();
  });

  it("sends a person who is not signed in to sign in, keeping the code for this tab", async () => {
    const { props, leave } = page({ "GET /session": [problem(401, "session.not_authenticated")] }, "WDJB-MJHT");
    render(<DevicePage {...props} />);
    await vi.waitFor(() => expect(leave).toHaveBeenCalledWith("/tenants/acme/account/sign-in?continue=device"));
    expect(window.sessionStorage.getItem(KEPT_CODE_KEY)).toBe("WDJB-MJHT");
  });

  it("fills the code kept while the person signed in, and answers nothing until a button is pressed", async () => {
    window.sessionStorage.setItem(KEPT_CODE_KEY, "WDJB-MJHT");
    const { props, sent, user } = page({
      "GET /session": [signedIn()],
      "POST /device": [television()],
      "POST /device/answer": [json(200, { status: "approved" })],
    });
    render(<DevicePage {...props} />);
    const field = await screen.findByLabelText(deviceEn.codeLabel);
    expect((field as HTMLInputElement).value).toBe("WDJB-MJHT");
    expect(window.sessionStorage.getItem(KEPT_CODE_KEY)).toBeNull();
    expect(sent.map((request) => request.path)).toEqual(["/session"]);

    await user.click(screen.getByRole("button", { name: deviceEn.continueLabel }));
    expect(await main().findByText(deviceEn.wantsToSignIn("Living-room television"))).toBeTruthy();
    expect(main().getByText(deviceEn.warning("WDJB-MJHT"))).toBeTruthy();
    expect(main().getByText(en.consentScopeOfResource("Watch films", "Films"))).toBeTruthy();
    expect(main().getByText(en.consentOffline)).toBeTruthy();
    expect(sent.map((request) => request.path)).toEqual(["/session", "/device"]);

    await user.click(screen.getByRole("button", { name: deviceEn.allow }));
    expect(await main().findByText(deviceEn.approved)).toBeTruthy();
    expect(sent.at(-1)).toMatchObject({
      path: "/device/answer",
      csrfToken: "of-the-session",
      body: { user_code: "WDJB-MJHT", decision: "allow" },
    });
    // The field again, empty, for another code.
    expect((screen.getByLabelText(deviceEn.codeLabel) as HTMLInputElement).value).toBe("");
  });

  it("says a device was refused after a denial", async () => {
    const { props, user } = page(
      {
        "GET /session": [signedIn()],
        "POST /device": [television()],
        "POST /device/answer": [json(200, { status: "denied" })],
      },
      "wdjb mjht",
    );
    render(<DevicePage {...props} />);
    await user.click(await screen.findByRole("button", { name: deviceEn.continueLabel }));
    await user.click(await screen.findByRole("button", { name: deviceEn.deny }));
    expect(await main().findByText(deviceEn.denied)).toBeTruthy();
  });

  it("says a code matches no device waiting, whatever the reason, and how long to wait after too many", async () => {
    const { props, user } = page({
      "GET /session": [signedIn()],
      "POST /device": [
        problem(404, "oauth.user_code_unknown"),
        problem(429, "request.too_many_requests", { "Retry-After": "40" }),
      ],
    });
    render(<DevicePage {...props} />);
    const field = await screen.findByLabelText(deviceEn.codeLabel);
    await user.click(screen.getByRole("button", { name: deviceEn.continueLabel }));
    expect(await main().findByText(deviceEn.codeEmpty)).toBeTruthy();

    await user.click(field);
    await user.paste("BCDF-GHJK");
    await user.click(screen.getByRole("button", { name: deviceEn.continueLabel }));
    expect(await main().findByText(deviceEn.codeUnknown)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: deviceEn.continueLabel }));
    expect(await main().findByText(deviceEn.tooMany(40))).toBeTruthy();
  });

  it("goes back to the field when the code was answered in the meantime", async () => {
    const { props, user } = page(
      {
        "GET /session": [signedIn()],
        "POST /device": [television()],
        "POST /device/answer": [problem(404, "oauth.user_code_unknown")],
      },
      "WDJB-MJHT",
    );
    render(<DevicePage {...props} />);
    await user.click(await screen.findByRole("button", { name: deviceEn.continueLabel }));
    await user.click(await screen.findByRole("button", { name: deviceEn.allow }));
    expect(await main().findByText(deviceEn.codeUnknown)).toBeTruthy();
    expect(screen.getByLabelText(deviceEn.codeLabel)).toBeTruthy();
  });

  it("speaks Brazilian Portuguese with the other pages", async () => {
    const { props } = page({ "GET /session": [signedIn()] }, null, ptBR);
    render(<DevicePage {...props} />);
    expect(await screen.findByLabelText(devicePtBR.codeLabel)).toBeTruthy();
    expect(screen.getByRole("button", { name: devicePtBR.continueLabel })).toBeTruthy();
  });

  it("has every word in both languages", () => {
    for (const words of [deviceEn, devicePtBR]) {
      for (const [name, value] of Object.entries(words)) {
        if (typeof value === "string") {
          expect(value.trim(), name).not.toBe("");
        }
      }
      expect(words.warning("WDJB-MJHT")).toContain("WDJB-MJHT");
      expect(words.tooMany(null)).not.toBe(words.tooMany(30));
      expect(words.tooMany(30)).not.toBe(words.tooMany(120));
    }
    expect(Object.keys(deviceEn).sort()).toEqual(Object.keys(devicePtBR).sort());
  });
});
