// The pages of Issue-190: the HOTP step, codes by text message on the
// sign-in page, and the HOTP token and the phone number on the security
// page. See docs/architecture/hosted-pages.md.

import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { pathOf, type PageName } from "../address";
import { en } from "../messages/en";
import { ptBR } from "../messages/pt-BR";
import { empty, json, problem, scripted } from "../testing";
import { SecurityPage } from "./SecurityPage";
import { RESEND_AFTER_MS, SignInPage } from "./SignInPage";

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

const nobody = () => problem(401, "session.not_authenticated");
const pending = (step: string) => json(200, { status: "pending", step, csrf_token: "token" });
const rejected = (step: string) => json(200, { status: "rejected", step, attempts_left: 4, csrf_token: "token" });
const accepted = (fields: Record<string, unknown> = {}) => () => json(202, { status: "accepted", ...fields });
const offered = (alternatives: string[]) => () => json(200, { alternatives });
const alertShown = () => within(screen.getByRole("main")).findByRole("alert");

/** The words the page ties to a field through its `aria-describedby`, inside the page. */
function describing(field: HTMLElement): string[] {
  const page = screen.getByRole("main");
  return (field.getAttribute("aria-describedby") ?? "")
    .split(" ")
    .map((id) => document.getElementById(id))
    .filter((element) => element !== null && page.contains(element))
    .map((element) => element?.textContent?.trim() ?? "");
}

function page(script: Parameters<typeof scripted>[0], text = en) {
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
  };
  return { props, sent, go, leave, user: userEvent.setup() };
}

/** Lets the wait before another text pass, on a clock the test moves. */
async function waitForResend() {
  await act(async () => {
    vi.advanceTimersByTime(RESEND_AFTER_MS);
  });
}

describe("the HOTP step of the sign-in page", () => {
  it("asks for the token's code after the password, and offers two codes in a row once a code is rejected", async () => {
    const { props, sent, go, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [pending("password")],
      "POST /sign-in/steps/password": [pending("hotp")],
      "POST /sign-in/steps/hotp": [rejected("hotp"), json(200, { status: "completed" })],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.passwordLabel), "correct horse{Enter}");

    const code = await screen.findByLabelText<HTMLInputElement>(en.hotpLabel, { exact: false });
    expect(code.getAttribute("autocomplete")).toBe("one-time-code");
    expect(code.getAttribute("inputmode")).toBe("numeric");
    // Nothing to resynchronize before a code was refused.
    expect(screen.queryByRole("button", { name: en.hotpNotAccepted })).toBeNull();
    await user.type(code, "000000{Enter}");

    expect((await alertShown()).textContent).toContain(en.rejected);
    await user.click(screen.getByRole("button", { name: en.hotpNotAccepted }));
    expect(screen.getByText(en.hotpResynchronizeLead)).toBeTruthy();
    await user.type(screen.getByLabelText(en.hotpFirstCodeLabel), "123456");
    await user.type(screen.getByLabelText(en.hotpNextCodeLabel), "654321{Enter}");

    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(sent.at(-1)).toMatchObject({ path: "/sign-in/steps/hotp", body: { code: "123456", next_code: "654321" } });
  });

  it("goes back to one code, and lets a person who lost the token give a recovery code", async () => {
    const { props, sent, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [pending("hotp")],
      "POST /sign-in/steps/hotp": [rejected("hotp")],
      "POST /sign-in/steps/recovery_code": [json(200, { status: "completed" })],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.hotpLabel, { exact: false }), "000000{Enter}");
    await user.click(await screen.findByRole("button", { name: en.hotpNotAccepted }));
    await user.click(screen.getByRole("button", { name: en.hotpOneCode }));
    expect(screen.getByLabelText(en.hotpLabel, { exact: false })).toBeTruthy();
    expect(screen.queryByLabelText(en.hotpNextCodeLabel)).toBeNull();

    await user.click(screen.getByRole("button", { name: en.useRecoveryCode }));
    expect(await screen.findByRole("button", { name: en.useTokenCode })).toBeTruthy();
    await user.type(screen.getByLabelText(en.recoveryCodeLabel, { exact: false }), "7k2m-qx9d-4hvn-r8ta{Enter}");
    await waitFor(() => expect(sent.at(-1)?.path).toBe("/sign-in/steps/recovery_code"));
  });
});

describe("the text message step of the sign-in page", () => {
  it("sends nothing until the person asks, then shows the end of the number and signs in with the code", async () => {
    const { props, sent, go, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [pending("text_message")],
      "POST /sign-in/steps/text_message/send": [accepted({ number_hint: "••78" })],
      "POST /sign-in/steps/text_message": [json(200, { status: "completed" })],
    });
    render(<SignInPage {...props} notice={null} />);
    const ask = await screen.findByRole("button", { name: en.textMessageAsk });
    expect(screen.getByText(en.textMessageLead)).toBeTruthy();
    expect(screen.queryByLabelText(en.textMessageCodeLabel)).toBeNull();
    expect(sent.some((request) => request.path.startsWith("/sign-in/steps/text_message"))).toBe(false);

    await user.click(ask);
    expect(await screen.findByText(en.textMessageSentTo("78"))).toBeTruthy();
    const field = screen.getByLabelText(en.textMessageCodeLabel);
    expect(field.getAttribute("autocomplete")).toBe("one-time-code");
    expect(field.getAttribute("inputmode")).toBe("numeric");
    expect(sent.find((request) => request.path === "/sign-in/steps/text_message/send")).toMatchObject({
      body: null,
      csrfToken: "token",
    });
    await user.type(field, "123456{Enter}");

    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(sent.at(-1)).toMatchObject({ path: "/sign-in/steps/text_message", body: { code: "123456" } });
  });

  it("offers another code only after thirty seconds", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const { props, sent, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [pending("text_message")],
      "POST /sign-in/steps/text_message/send": [accepted({ number_hint: "••78" }), accepted({ number_hint: "••78" })],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.click(await screen.findByRole("button", { name: en.textMessageAsk }));
    await screen.findByLabelText(en.textMessageCodeLabel);
    expect(screen.queryByRole("button", { name: en.sendAnotherCode })).toBeNull();

    await waitForResend();
    await user.click(await screen.findByRole("button", { name: en.sendAnotherCode }));
    await waitFor(() =>
      expect(sent.filter((request) => request.path === "/sign-in/steps/text_message/send")).toHaveLength(2),
    );
    // The wait starts again.
    expect(screen.queryByRole("button", { name: en.sendAnotherCode })).toBeNull();
  });

  it("says how long to wait when too many texts were asked", async () => {
    const { props, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [pending("text_message")],
      "POST /sign-in/steps/text_message/send": [
        problem(429, "authentication.too_many_attempts", { "Retry-After": "60" }),
      ],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.click(await screen.findByRole("button", { name: en.textMessageAsk }));
    expect((await alertShown()).textContent).toBe(`${en.tooManyAttempts} ${en.tryAgainInMinutes(1)}`);
    expect(screen.queryByLabelText(en.textMessageCodeLabel)).toBeNull();
  });

  it("lets a person without their phone give a recovery code, and go back", async () => {
    const { props, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [pending("text_message")],
    });
    render(<SignInPage {...props} notice={null} />);
    await screen.findByRole("button", { name: en.textMessageAsk });
    await user.click(screen.getByRole("button", { name: en.useRecoveryCode }));
    expect(await screen.findByLabelText(en.recoveryCodeLabel, { exact: false })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.useTextMessageInstead }));
    expect(await screen.findByRole("button", { name: en.textMessageAsk })).toBeTruthy();
  });
});

describe("signing in with a code by text message", () => {
  it("texts the number typed in the identifier field, says the same whatever the number, and signs in", async () => {
    const { props, sent, go, user } = page({
      "GET /sign-in/alternatives": [offered(["passkey", "text_message_code"])],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/steps/text_message_code/send": [accepted()],
      "POST /sign-in/steps/text_message_code": [rejected("identifier"), json(200, { status: "completed" })],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.click(await screen.findByLabelText(en.identifierLabel));
    await user.paste("+55 11 91234-5678");
    await user.click(await screen.findByRole("button", { name: en.textMeACode }));

    expect(await screen.findByText(en.textMessageCodeSent)).toBeTruthy();
    expect(sent.find((request) => request.path === "/sign-in/steps/text_message_code/send")).toMatchObject({
      body: { phone_number: "+55 11 91234-5678", locale: "en" },
      csrfToken: "token",
    });
    const field = screen.getByLabelText(en.textMessageCodeLabel);
    expect(field.getAttribute("autocomplete")).toBe("one-time-code");
    await user.type(field, "000000{Enter}");
    // A rejected code shows the same form again.
    expect((await alertShown()).textContent).toContain(en.rejected);
    await user.type(await screen.findByLabelText(en.textMessageCodeLabel), "123456{Enter}");

    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(sent.at(-1)).toMatchObject({ path: "/sign-in/steps/text_message_code", body: { code: "123456" } });
  });

  it("asks for the number in a field of its own when what was typed is not one", async () => {
    const { props, sent, user } = page({
      "GET /sign-in/alternatives": [offered(["text_message_code"])],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/steps/text_message_code/send": [accepted()],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana");
    await user.click(await screen.findByRole("button", { name: en.textMeACode }));

    const number = await screen.findByLabelText(en.phoneNumberLabel);
    expect(number.getAttribute("type")).toBe("tel");
    expect(number.getAttribute("autocomplete")).toBe("tel");
    expect(sent.some((request) => request.path.startsWith("/sign-in/steps/text_message_code"))).toBe(false);
    await user.click(number);
    await user.paste("+351 912 345 678");
    await user.click(screen.getByRole("button", { name: en.textMeACode }));
    expect(await screen.findByText(en.textMessageCodeSent)).toBeTruthy();
    expect(sent.at(-1)?.body).toEqual({ phone_number: "+351 912 345 678", locale: "en" });
  });

  it("says next to the field that a number is malformed or of a country the tenant does not list", async () => {
    const { props, sent, user } = page({
      "GET /sign-in/alternatives": [offered(["text_message_code"])],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/steps/text_message_code/send": [
        problem(422, "identity.phone_number_invalid"),
        problem(422, "identity.phone_number_country_not_allowed"),
      ],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "+12");
    await user.click(await screen.findByRole("button", { name: en.textMeACode }));

    const number = await screen.findByLabelText<HTMLInputElement>(en.phoneNumberLabel);
    await waitFor(() => expect(describing(number)).toContain(en.phoneNumberInvalid));
    expect(number.value).toBe("+12");
    await user.clear(number);
    await user.click(number);
    await user.paste("+81 90 1234 5678");
    await user.click(screen.getByRole("button", { name: en.textMeACode }));
    await waitFor(() => expect(describing(screen.getByLabelText(en.phoneNumberLabel))).toContain(en.phoneNumberCountryNotAllowed));
    expect(screen.queryByText(en.textMessageCodeSent)).toBeNull();
    expect(sent.filter((request) => request.path === "/sign-in/steps/text_message_code/send")).toHaveLength(2);
  });

  it("offers another code after thirty seconds, and another number starts a new sign-in", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const { props, sent, user } = page({
      "GET /sign-in/alternatives": [offered(["text_message_code"])],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/steps/text_message_code/send": [accepted(), accepted()],
      "DELETE /sign-in": [empty(204)],
      "POST /sign-in": [pending("identifier")],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "+5511912345678");
    await user.click(await screen.findByRole("button", { name: en.textMeACode }));
    await screen.findByText(en.textMessageCodeSent);
    expect(screen.queryByRole("button", { name: en.sendAnotherCode })).toBeNull();
    await waitForResend();
    await user.click(await screen.findByRole("button", { name: en.sendAnotherCode }));
    await waitFor(() =>
      expect(sent.filter((request) => request.path === "/sign-in/steps/text_message_code/send")).toHaveLength(2),
    );

    await user.click(screen.getByRole("button", { name: en.useAnotherNumber }));
    expect(await screen.findByLabelText(en.identifierLabel)).toBeTruthy();
    expect(sent.some((request) => request.method === "DELETE" && request.path === "/sign-in")).toBe(true);
    expect(screen.queryByText(en.textMessageCodeSent)).toBeNull();
  });

  it("is not offered when the tenant does not offer it", async () => {
    const { props } = page({
      "GET /sign-in/alternatives": [offered(["email_code"])],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
    });
    render(<SignInPage {...props} notice={null} />);
    await screen.findByRole("button", { name: en.emailMeACode });
    expect(screen.queryByRole("button", { name: en.textMeACode })).toBeNull();
  });

  it("sends a phone number typed as the identifier as it was typed", async () => {
    const { props, sent, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/steps/identifier": [pending("password")],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.click(await screen.findByLabelText(en.identifierLabel));
    await user.paste("+55 11 91234-5678");
    await user.keyboard("{Enter}");
    await screen.findByLabelText(en.passwordLabel);
    expect(sent.at(-1)?.body).toEqual({ identifier: "+55 11 91234-5678" });
  });

  it("speaks Brazilian Portuguese", async () => {
    const { props, user } = page(
      {
        "GET /sign-in/alternatives": [offered(["text_message_code"])],
        "GET /session": [nobody],
        "GET /sign-in": [pending("identifier")],
        "POST /sign-in/steps/text_message_code/send": [accepted()],
      },
      ptBR,
    );
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(ptBR.identifierLabel), "+5511912345678");
    await user.click(await screen.findByRole("button", { name: ptBR.textMeACode }));
    expect(await screen.findByText(ptBR.textMessageCodeSent)).toBeTruthy();
  });
});

describe("the HOTP token and the phone number on the security page", () => {
  const signedIn = () =>
    json(200, {
      user_id: "u",
      session_id: "s",
      signed_in_at: "2026-11-20T14:03:11Z",
      expires_at: "2999-01-01T00:00:00Z",
      csrf_token: "session-token",
    });
  const factors = (overrides: Record<string, unknown> = {}) => () =>
    json(200, {
      authenticator_application: { in_use: false },
      hotp: { in_use: false },
      phone_number: null,
      phone_numbers: true,
      keys: [],
      recovery_codes: { remaining: 0 },
      second_factor_required: false,
      recent_sign_in_until: "2999-01-01T00:00:00Z",
      ...overrides,
    });
  const codes = Array.from({ length: 10 }, (_, index) => `7K2M-QX9D-4HVN-R8T${index}`);

  function securityPage(script: Parameters<typeof scripted>[0], text = en) {
    const opened = page(script, text);
    render(<SecurityPage {...opened.props} reauthenticate={vi.fn()} />);
    return opened;
  }

  it("sets up an HOTP token from its QR code and shows the recovery codes that come with it once", async () => {
    const { sent, user } = securityPage({
      "GET /session": [signedIn],
      "GET /factors": [factors(), factors(), factors({ hotp: { in_use: true }, recovery_codes: { remaining: 10 } })],
      "POST /factors/hotp": [
        json(201, {
          secret: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
          uri: "otpauth://hotp/acme:ana%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=acme&counter=0",
        }),
      ],
      "POST /factors/hotp/confirmation": [problem(422, "credential.hotp_code_wrong"), json(200, { recovery_codes: codes })],
    });
    expect(await screen.findByText(en.hotpNotInUse)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.setUpHotp }));
    expect(await screen.findByRole("img", { name: en.hotpQrLabel })).toBeTruthy();
    expect(screen.getByText("JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP")).toBeTruthy();

    await user.type(screen.getByLabelText(en.hotpLabel), "000000{Enter}");
    expect((await alertShown()).textContent).toContain(en.hotpCodeWrong);
    const field = screen.getByLabelText(en.hotpLabel);
    await user.clear(field);
    await user.type(field, "123 456{Enter}");
    expect(await screen.findByRole("heading", { name: en.codesTitle })).toBeTruthy();
    expect(sent.filter((request) => request.path === "/factors/hotp/confirmation").at(-1)).toMatchObject({
      body: { code: "123456" },
      csrfToken: "session-token",
    });
    await user.click(screen.getByRole("button", { name: en.codesKept }));
    expect(await screen.findByText(en.hotpInUse)).toBeTruthy();
  });

  it("resynchronizes the token with two codes in a row, and removes it after the person confirms", async () => {
    const { sent, user } = securityPage({
      "GET /session": [signedIn],
      "GET /factors": [
        factors({ hotp: { in_use: true } }),
        factors({ hotp: { in_use: true } }),
        factors({ hotp: { in_use: false } }),
      ],
      "POST /factors/hotp/resynchronization": [json(200, {})],
      "DELETE /factors/hotp": [empty(204)],
    });
    await user.click(await screen.findByRole("button", { name: en.resynchronizeHotp }));
    await user.type(screen.getByLabelText(en.hotpFirstCodeLabel), "123456");
    await user.type(screen.getByLabelText(en.hotpNextCodeLabel), "654321{Enter}");
    expect(await screen.findByText(en.hotpResynchronized)).toBeTruthy();
    expect(sent.find((request) => request.path === "/factors/hotp/resynchronization")?.body).toEqual({
      code: "123456",
      next_code: "654321",
    });

    await user.click(screen.getByRole("button", { name: en.removeHotp }));
    expect(screen.getByRole("heading", { name: en.removeTitle(en.theHotpToken) })).toBeTruthy();
    expect(screen.getByText(en.removeLastLead)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.removeKey(en.theHotpToken) }));
    expect(await screen.findByText(en.hotpNotInUse)).toBeTruthy();
    expect(sent.some((request) => request.method === "DELETE" && request.path === "/factors/hotp")).toBe(true);
  });

  it("shows no token card when the installation offers none", async () => {
    securityPage({ "GET /session": [signedIn], "GET /factors": [factors({ hotp: null })] });
    expect(await screen.findByText(en.phoneNone)).toBeTruthy();
    expect(screen.queryByRole("heading", { name: en.hotpHeading })).toBeNull();
  });

  it("warns before a number is added, texts it a code, and shows the codes of a first factor", async () => {
    const { sent, user } = securityPage({
      "GET /session": [signedIn],
      "GET /factors": [
        factors(),
        factors(),
        factors({ phone_number: { hint: "••78", second_factor: true }, recovery_codes: { remaining: 10 } }),
      ],
      "POST /phone-number": [accepted()],
      "POST /phone-number/confirmation": [
        problem(422, "authentication.phone_verification_code_wrong"),
        json(200, { phone_number: "+5511912345678", second_factor: true, recovery_codes: codes }),
      ],
    });
    await user.click(await screen.findByRole("button", { name: en.addPhoneNumber }));
    expect(screen.getByText(en.phoneWarning)).toBeTruthy();
    const number = screen.getByLabelText(en.phoneNumberLabel);
    expect(number.getAttribute("type")).toBe("tel");
    expect(number.getAttribute("autocomplete")).toBe("tel");
    await user.click(number);
    await user.paste("+55 11 91234-5678");
    await user.click(screen.getByRole("button", { name: en.textCodeToNumber }));

    expect(await screen.findByText(en.phoneCodeSent)).toBeTruthy();
    expect(sent.find((request) => request.path === "/phone-number")).toMatchObject({
      body: { phone_number: "+55 11 91234-5678", locale: "en" },
      csrfToken: "session-token",
    });
    await user.type(screen.getByLabelText(en.textMessageCodeLabel), "000000{Enter}");
    expect((await alertShown()).textContent).toContain(en.phoneVerificationCodeWrong);
    const code = screen.getByLabelText(en.textMessageCodeLabel);
    await user.clear(code);
    await user.type(code, "123456{Enter}");

    expect(await screen.findByRole("heading", { name: en.codesTitle })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.codesKept }));
    expect(await screen.findByText(`${en.phoneEnding("78")} ${en.phoneCountsAsSecondFactor}`)).toBeTruthy();
  });

  it("says next to the field what is wrong with the number, and asks again when the code is no longer good", async () => {
    const { user } = securityPage({
      "GET /session": [signedIn],
      "GET /factors": [factors(), factors(), factors(), factors()],
      "POST /phone-number": [problem(422, "identity.phone_number_country_not_allowed"), accepted()],
      "POST /phone-number/confirmation": [problem(404, "authentication.phone_verification_not_found")],
    });
    await user.click(await screen.findByRole("button", { name: en.addPhoneNumber }));
    await user.click(screen.getByLabelText(en.phoneNumberLabel));
    await user.paste("+81 90 1234 5678");
    await user.click(screen.getByRole("button", { name: en.textCodeToNumber }));
    await waitFor(() =>
      expect(describing(screen.getByLabelText(en.phoneNumberLabel))).toContain(en.phoneNumberCountryNotAllowed),
    );

    const number = screen.getByLabelText(en.phoneNumberLabel);
    await user.clear(number);
    await user.click(number);
    await user.paste("+5511912345678");
    await user.click(screen.getByRole("button", { name: en.textCodeToNumber }));
    await user.type(await screen.findByLabelText(en.textMessageCodeLabel), "123456{Enter}");
    expect((await alertShown()).textContent).toContain(en.phoneVerificationNotFound);
    expect(screen.getByLabelText(en.phoneNumberLabel)).toBeTruthy();
  });

  it("removes the number after the person confirms, and says when it is the last second factor", async () => {
    const withNumber = factors({ phone_number: { hint: "••78", second_factor: true }, second_factor_required: true });
    const { sent, user } = securityPage({
      "GET /session": [signedIn],
      "GET /factors": [withNumber, withNumber],
      "DELETE /phone-number": [problem(422, "authentication.last_second_factor")],
    });
    await user.click(await screen.findByRole("button", { name: en.removePhoneNumber }));
    expect(screen.getByRole("heading", { name: en.removeTitle(en.thePhoneNumber) })).toBeTruthy();
    expect(screen.getByText(en.removeLastLead)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.removeKey(en.thePhoneNumber) }));
    expect((await alertShown()).textContent).toContain(en.lastSecondFactor);
    expect(sent.some((request) => request.method === "DELETE" && request.path === "/phone-number")).toBe(true);
  });

  it("shows no phone card where the tenant does not use phone numbers, nor once it refuses one", async () => {
    securityPage({ "GET /session": [signedIn], "GET /factors": [factors({ phone_numbers: false })] });
    expect(await screen.findByText(en.hotpNotInUse)).toBeTruthy();
    expect(screen.queryByRole("heading", { name: en.phoneHeading })).toBeNull();
    cleanup();

    // A server that does not say shows the card until the tenant refuses.
    const unsaid = factors({ phone_numbers: undefined });
    const { user } = securityPage({
      "GET /session": [signedIn],
      "GET /factors": [unsaid, unsaid],
      "POST /phone-number": [problem(403, "authentication.method_not_offered")],
    });
    await user.click(await screen.findByRole("button", { name: en.addPhoneNumber }));
    await user.click(screen.getByLabelText(en.phoneNumberLabel));
    await user.paste("+5511912345678");
    await user.click(screen.getByRole("button", { name: en.textCodeToNumber }));
    expect((await alertShown()).textContent).toContain(en.methodNotOffered);
    expect(screen.queryByRole("heading", { name: en.phoneHeading })).toBeNull();
  });

  it("speaks Brazilian Portuguese", async () => {
    securityPage(
      {
        "GET /session": [signedIn],
        "GET /factors": [factors({ phone_number: { hint: "••78", second_factor: false } })],
      },
      ptBR,
    );
    expect(await screen.findByText(`${ptBR.phoneEnding("78")} ${ptBR.phoneSignsInOnly}`)).toBeTruthy();
    expect(screen.getByRole("heading", { name: ptBR.hotpHeading })).toBeTruthy();
  });
});
