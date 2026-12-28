// The sign-in page at a step that is a choice among second factors (Issue-191).

import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { pathOf, type PageName } from "../address";
import { en } from "../messages/en";
import { ptBR } from "../messages/pt-BR";
import { json, problem, scripted } from "../testing";
import { SignInPage } from "./SignInPage";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const nobody = () => problem(401, "session.not_authenticated");

/** A sign-in that waits for the choice the tenant named `second_factor`, among `options`. */
const choice = (options: string[], extra: Record<string, unknown> = {}) =>
  json(200, { status: "pending", step: "second_factor", options, csrf_token: "token", ...extra });

function page(script: Parameters<typeof scripted>[0]) {
  const { client, sent } = scripted(script);
  const go = vi.fn();
  const props = {
    tenant: "acme",
    base: "/tenants/acme",
    client,
    text: en,
    go,
    leave: vi.fn(),
    path: (name: PageName) => pathOf("/tenants/acme", name),
  };
  return { props, sent, go, user: userEvent.setup() };
}

/** The names of the buttons the page shows, in the order it shows them. */
const buttonNames = () => screen.getAllByRole("button").map((button) => button.textContent ?? "");

describe("the sign-in page at a choice", () => {
  it("shows one button per option, in their order, and no unknown step", async () => {
    const { props } = page({ "GET /session": [nobody], "GET /sign-in": [choice(["webauthn", "totp"])] });
    render(<SignInPage {...props} notice={null} />);

    expect(await screen.findByText(en.choiceLead)).toBeTruthy();
    const names = buttonNames();
    const key = names.indexOf(en.choiceSecurityKey);
    const application = names.indexOf(en.choiceApplicationCode);
    expect(key).toBeGreaterThanOrEqual(0);
    expect(application).toBeGreaterThan(key);
    expect(screen.queryByText(en.unknownStep)).toBeNull();
    expect(screen.queryByLabelText(en.totpLabel, { exact: false })).toBeNull();

    cleanup();
    const reversed = page({ "GET /session": [nobody], "GET /sign-in": [choice(["totp", "webauthn"])] });
    render(<SignInPage {...reversed.props} notice={null} />);
    await screen.findByText(en.choiceLead);
    const again = buttonNames();
    expect(again.indexOf(en.choiceApplicationCode)).toBeLessThan(again.indexOf(en.choiceSecurityKey));
  });

  it("shows the code form when the code is chosen, submits it to its own step, and goes back to the options", async () => {
    const { props, sent, go, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [choice(["webauthn", "totp"])],
      "POST /sign-in/steps/totp": [
        choice(["webauthn", "totp"], { status: "rejected", attempts_left: 4 }),
        json(200, { status: "completed" }),
      ],
    });
    render(<SignInPage {...props} notice={null} />);

    await user.click(await screen.findByRole("button", { name: en.choiceApplicationCode }));
    const code = await screen.findByLabelText<HTMLInputElement>(en.totpLabel, { exact: false });
    await waitFor(() => expect(document.activeElement).toBe(code));
    expect(screen.queryByRole("button", { name: en.choiceSecurityKey })).toBeNull();

    // The way back shows the options again; nothing is sent by choosing.
    await user.click(screen.getByRole("button", { name: en.chooseAnotherWay }));
    expect(await screen.findByRole("button", { name: en.choiceSecurityKey })).toBeTruthy();
    expect(screen.getByRole("button", { name: en.choiceApplicationCode })).toBeTruthy();
    expect(screen.queryByLabelText(en.totpLabel, { exact: false })).toBeNull();
    expect(sent.some((request) => request.method === "POST")).toBe(false);

    await user.click(screen.getByRole("button", { name: en.choiceApplicationCode }));
    await user.type(await screen.findByLabelText(en.totpLabel, { exact: false }), "000000{Enter}");

    // A rejection keeps the person on the form of the option they chose.
    const alert = await within(screen.getByRole("main")).findByRole("alert");
    expect(alert.textContent).toBe(`${en.rejected} ${en.attemptsLeft(4)}`);
    const again = screen.getByLabelText<HTMLInputElement>(en.totpLabel, { exact: false });
    expect(again.value).toBe("");
    await user.type(again, "123456{Enter}");

    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    const codes = sent.filter((request) => request.path === "/sign-in/steps/totp");
    expect(codes.map((request) => request.body)).toEqual([{ code: "000000" }, { code: "123456" }]);
  });

  it("asks the security key's challenge at its own route when the key is chosen", async () => {
    const bytes = (...values: number[]) => new Uint8Array(values).buffer;
    const get = vi.fn().mockResolvedValue({
      rawId: bytes(1, 2),
      response: { clientDataJSON: bytes(3), authenticatorData: bytes(4), signature: bytes(5), userHandle: null },
    });
    vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
    Object.defineProperty(navigator, "credentials", { value: { get }, configurable: true });
    const { props, sent, go, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [choice(["webauthn", "totp"])],
      "POST /sign-in/steps/webauthn/options": [
        json(200, { public_key: { challenge: "AQI", rpId: "auth.example", allowCredentials: [] } }),
      ],
      "POST /sign-in/steps/webauthn": [json(200, { status: "completed" })],
    });
    render(<SignInPage {...props} notice={null} />);

    await user.click(await screen.findByRole("button", { name: en.choiceSecurityKey }));
    expect(await screen.findByText(en.securityKeyLead)).toBeTruthy();
    expect(screen.getByRole("button", { name: en.chooseAnotherWay })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.useSecurityKey }));

    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(get).toHaveBeenCalledOnce();
    expect(sent.map((request) => request.path)).toContain("/sign-in/steps/webauthn/options");
    expect(sent.at(-1)?.path).toBe("/sign-in/steps/webauthn");
  });

  it("stays on the security key, at the same choice, when the key gives no answer", async () => {
    const get = vi.fn().mockRejectedValue(new DOMException("cancelled", "NotAllowedError"));
    vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
    Object.defineProperty(navigator, "credentials", { value: { get }, configurable: true });
    const { props, sent, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [choice(["webauthn", "totp"])],
      "POST /sign-in/steps/webauthn/options": [json(200, { public_key: { challenge: "AQI", rpId: "auth.example" } })],
    });
    render(<SignInPage {...props} notice={null} />);

    await user.click(await screen.findByRole("button", { name: en.choiceSecurityKey }));
    await user.click(await screen.findByRole("button", { name: en.useSecurityKey }));
    expect(await screen.findByText(en.securityKeyNoAnswer)).toBeTruthy();
    expect(sent.some((request) => request.path === "/sign-in/steps/webauthn")).toBe(false);

    // The code is still there to try.
    await user.click(screen.getByRole("button", { name: en.chooseAnotherWay }));
    await user.click(await screen.findByRole("button", { name: en.choiceApplicationCode }));
    expect(await screen.findByLabelText(en.totpLabel, { exact: false })).toBeTruthy();
  });

  it("shows the form of the only option at once, with no buttons to choose", async () => {
    const { props } = page({ "GET /session": [nobody], "GET /sign-in": [choice(["totp"])] });
    render(<SignInPage {...props} notice={null} />);

    expect(await screen.findByLabelText(en.totpLabel, { exact: false })).toBeTruthy();
    expect(screen.queryByText(en.choiceLead)).toBeNull();
    expect(screen.queryByRole("button", { name: en.choiceApplicationCode })).toBeNull();
    expect(screen.queryByRole("button", { name: en.chooseAnotherWay })).toBeNull();
  });

  it("still offers a recovery code, from the options and from an option's form", async () => {
    const { props, sent, go, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [choice(["webauthn", "totp"])],
      "POST /sign-in/steps/recovery_code": [json(200, { status: "completed" })],
    });
    render(<SignInPage {...props} notice={null} />);

    await user.click(await screen.findByRole("button", { name: en.useRecoveryCode }));
    expect(await screen.findByLabelText(en.recoveryCodeLabel, { exact: false })).toBeTruthy();
    // Back to the options, since none was chosen yet.
    await user.click(screen.getByRole("button", { name: en.chooseAnotherWay }));
    await user.click(await screen.findByRole("button", { name: en.choiceApplicationCode }));

    // From the code of the application, and back to it.
    await user.click(await screen.findByRole("button", { name: en.useRecoveryCode }));
    await user.click(await screen.findByRole("button", { name: en.useAuthenticatorApplication }));
    expect(await screen.findByLabelText(en.totpLabel, { exact: false })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.useRecoveryCode }));

    await user.type(
      await screen.findByLabelText(en.recoveryCodeLabel, { exact: false }),
      "7K2M-QX9D-4HVN-R8TA{Enter}",
    );
    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(sent.at(-1)?.path).toBe("/sign-in/steps/recovery_code");
  });

  it("offers a code of a token and a code by text message, each with its own form and route", async () => {
    const accepted = () => json(202, { status: "accepted", number_hint: "••78" });
    const { props, sent, go, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [choice(["hotp", "text_message"])],
      "POST /sign-in/steps/text_message/send": [accepted],
      "POST /sign-in/steps/text_message": [json(200, { status: "completed" })],
    });
    render(<SignInPage {...props} notice={null} />);

    await user.click(await screen.findByRole("button", { name: en.choiceTokenCode }));
    expect(await screen.findByLabelText(en.hotpLabel, { exact: false })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.chooseAnotherWay }));

    // Choosing the text message sends nothing until the person asks for it.
    await user.click(await screen.findByRole("button", { name: en.choiceTextMessage }));
    const ask = await screen.findByRole("button", { name: en.textMessageAsk });
    expect(sent.some((request) => request.method === "POST")).toBe(false);
    await user.click(ask);
    expect(await screen.findByText(en.textMessageSentTo("78"))).toBeTruthy();
    await user.type(screen.getByLabelText(en.textMessageCodeLabel), "123456{Enter}");

    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(sent.at(-1)).toMatchObject({ path: "/sign-in/steps/text_message", body: { code: "123456" } });
  });

  it("names an option it has no words for, and does not guess at its form", async () => {
    const { props, user } = page({ "GET /session": [nobody], "GET /sign-in": [choice(["totp", "fingerprint"])] });
    render(<SignInPage {...props} notice={null} />);

    await user.click(await screen.findByRole("button", { name: en.choiceOther("fingerprint") }));
    expect(await screen.findByText(en.unknownStep)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.chooseAnotherWay }));
    expect(await screen.findByRole("button", { name: en.choiceApplicationCode })).toBeTruthy();
  });

  it("says the options in Brazilian Portuguese", async () => {
    const { props } = page({ "GET /session": [nobody], "GET /sign-in": [choice(["webauthn", "totp"])] });
    render(<SignInPage {...props} text={ptBR} notice={null} />);

    expect(await screen.findByText(ptBR.choiceLead)).toBeTruthy();
    expect(screen.getByRole("button", { name: ptBR.choiceSecurityKey })).toBeTruthy();
    expect(screen.getByRole("button", { name: ptBR.choiceApplicationCode })).toBeTruthy();
    expect(screen.getByRole("button", { name: ptBR.useRecoveryCode })).toBeTruthy();
  });
});
