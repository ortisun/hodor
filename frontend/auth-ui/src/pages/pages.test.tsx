import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { pathOf, type PageName } from "../address";
import { en } from "../messages/en";
import { ptBR } from "../messages/pt-BR";
import { modulesOf } from "../parts/QrCode";
import { empty, json, problem, scripted } from "../testing";
import { AcceptInvitationPage } from "./AcceptInvitationPage";
import { AccountPage } from "./AccountPage";
import { AskPage } from "./AskPage";
import { ComingBackPage } from "./ComingBackPage";
import { ConfirmEmailPage } from "./ConfirmEmailPage";
import { ConsentPage } from "./ConsentPage";
import { FinishPage } from "./FinishPage";
import { AttributesPage } from "./AttributesPage";
import { ProfilePage } from "./ProfilePage";
import { SecurityPage } from "./SecurityPage";
import { SessionsPage } from "./SessionsPage";
import { DataPage } from "./DataPage";
import { IdentitiesPage } from "./IdentitiesPage";
import type { TenantDescription } from "../client";
import { BrandContext } from "../parts/Brand";
import { Frame } from "../parts/Frame";
import { PreferencesContext } from "../parts/Preferences";
import { SignInLinkPage } from "./SignInLinkPage";
import { SignInPage } from "./SignInPage";
import { SignedOutPage } from "./SignedOutPage";
import { SignOutPage } from "./SignOutPage";

afterEach(cleanup);

/** A detail of a rich authorization request, as the interaction interface writes it. */
const paymentDetail = {
  type: "payment_initiation",
  resource_server: "Payments",
  display: {
    en: {
      name: "Payment",
      summary: [{ text: "Pay " }, { value: "45.00" }, { text: " to " }, { value: "Merchant A" }],
    },
    "pt-BR": {
      name: "Pagamento",
      summary: [{ text: "Pagar " }, { value: "45.00" }, { text: " a " }, { value: "Merchant A" }],
    },
  },
  members: [
    { pointer: "/instructedAmount/amount", value: "45.00" },
    { pointer: "/creditorName", value: "Merchant A" },
  ],
};

const nobody = () => problem(401, "session.not_authenticated");
const noSignIn = () => problem(404, "authentication.transaction_not_found");
const unreachable = (): Response => {
  throw new TypeError("network");
};
const pending = (step: string) => json(200, { status: "pending", step, csrf_token: "token" });

/**
 * The alerts the page shows. The design system also keeps one region for
 * announcements outside the page, which is not something shown.
 */
const shown = () => within(screen.getByRole("main")).getAllByRole("alert");
/** The alert the page shows, once it shows one. */
const alertShown = () => within(screen.getByRole("main")).findByRole("alert");

/**
 * The words the page ties to a field through its `aria-describedby`, its hint
 * and its status, each as the page shows it. The design system also announces
 * a status in a hidden live region outside the page, at a moment of its own,
 * so a search of the whole document by text finds the message once or twice.
 */
function describing(field: HTMLElement): string[] {
  const page = screen.getByRole("main");
  return (field.getAttribute("aria-describedby") ?? "")
    .split(" ")
    .map((id) => document.getElementById(id))
    .filter((element) => element !== null && page.contains(element))
    .map((element) => element?.textContent?.trim() ?? "");
}

function page(script: Parameters<typeof scripted>[0]) {
  const { client, sent } = scripted(script);
  const go = vi.fn();
  const leave = vi.fn();
  const props = {
    tenant: "acme",
    base: "/tenants/acme",
    client,
    text: en,
    go,
    leave,
    path: (name: PageName) => pathOf("/tenants/acme", name),
  };
  return { props, sent, go, leave, user: userEvent.setup() };
}

describe("the sign-in page", () => {
  it("starts a sign-in and walks the steps the server names", async () => {
    const { props, sent, go, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [noSignIn],
      "POST /sign-in": [pending("identifier")],
      "POST /sign-in/steps/identifier": [pending("password")],
      "POST /sign-in/steps/password": [json(200, { status: "completed" })],
    });
    render(<SignInPage {...props} notice={null} />);

    const identifier = await screen.findByLabelText(en.identifierLabel);
    expect(document.activeElement).toBe(identifier);
    await user.type(identifier, "ana@example.com{Enter}");

    const password = await screen.findByLabelText(en.passwordLabel);
    expect(document.activeElement).toBe(password);
    expect(screen.getByText(en.signingInAs("ana@example.com"))).toBeTruthy();
    await user.type(password, "correct horse{Enter}");

    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(sent.at(-1)?.body).toEqual({ password: "correct horse" });
  });

  it("sends the identifier once more when the sign-in changed at the same moment", async () => {
    const { props, sent, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [noSignIn],
      "POST /sign-in": [pending("identifier")],
      "POST /sign-in/steps/identifier": [
        problem(409, "authentication.transaction_modified_concurrently"),
        pending("password"),
      ],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@example.com{Enter}");

    expect(await screen.findByLabelText(en.passwordLabel)).toBeTruthy();
    const identifiers = sent.filter((request) => request.path === "/sign-in/steps/identifier");
    expect(identifiers).toHaveLength(2);
    expect(identifiers[1]?.body).toEqual({ identifier: "ana@example.com" });
  });

  it("sends the identifier no more than twice", async () => {
    const changed = () => problem(409, "authentication.transaction_modified_concurrently");
    const { props, sent, user } = page({
      "GET /session": [nobody, nobody],
      "GET /sign-in": [noSignIn, pending("identifier")],
      "POST /sign-in": [pending("identifier")],
      "POST /sign-in/steps/identifier": [changed(), changed()],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@example.com{Enter}");

    // Then the page asks where the sign-in stands, as for any answer out of step.
    await waitFor(() =>
      expect(sent.filter((request) => request.method === "GET" && request.path === "/sign-in")).toHaveLength(2),
    );
    expect(sent.filter((request) => request.path === "/sign-in/steps/identifier")).toHaveLength(2);
    expect(await screen.findByLabelText(en.identifierLabel)).toBeTruthy();
  });

  it("asks a person with an authenticator application for its code after the password", async () => {
    const { props, sent, go, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [noSignIn],
      "POST /sign-in": [pending("identifier")],
      "POST /sign-in/steps/identifier": [pending("password")],
      "POST /sign-in/steps/password": [pending("totp")],
      "POST /sign-in/steps/totp": [
        json(200, { status: "rejected", step: "totp", attempts_left: 4, csrf_token: "token" }),
        json(200, { status: "completed" }),
      ],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@example.com{Enter}");
    await user.type(await screen.findByLabelText(en.passwordLabel), "correct horse{Enter}");

    const code = await screen.findByLabelText<HTMLInputElement>(en.totpLabel, { exact: false });
    expect(document.activeElement).toBe(code);
    expect(code.getAttribute("autocomplete")).toBe("one-time-code");
    expect(code.getAttribute("inputmode")).toBe("numeric");
    expect(screen.getByText(en.totpHint)).toBeTruthy();
    await user.type(code, "000000{Enter}");

    const alert = await alertShown();
    expect(alert.textContent).toBe(`${en.rejected} ${en.attemptsLeft(4)}`);
    const again = screen.getByLabelText<HTMLInputElement>(en.totpLabel, { exact: false });
    expect(again.value).toBe("");
    await user.type(again, "123 456{Enter}");

    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(sent.at(-1)?.body).toEqual({ code: "123 456" });
  });

  it("lets a person who lost their application give a recovery code instead, and go back", async () => {
    const { props, sent, go, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [noSignIn],
      "POST /sign-in": [pending("identifier")],
      "POST /sign-in/steps/identifier": [pending("password")],
      "POST /sign-in/steps/password": [pending("totp")],
      "POST /sign-in/steps/recovery_code": [
        json(200, { status: "rejected", step: "totp", attempts_left: 4, csrf_token: "token" }),
        json(200, { status: "completed" }),
      ],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@example.com{Enter}");
    await user.type(await screen.findByLabelText(en.passwordLabel), "correct horse{Enter}");
    await screen.findByLabelText(en.totpLabel, { exact: false });

    await user.click(screen.getByRole("button", { name: en.useRecoveryCode }));
    const field = await screen.findByLabelText<HTMLInputElement>(en.recoveryCodeLabel, { exact: false });
    await waitFor(() => expect(document.activeElement).toBe(field));
    expect(field.getAttribute("inputmode")).toBeNull();
    expect(field.getAttribute("autocapitalize")).toBe("none");
    expect(screen.getByText(en.recoveryCodeHint)).toBeTruthy();
    expect(screen.queryByLabelText(en.totpLabel, { exact: false })).toBeNull();

    // Going back shows the code of the application again.
    await user.click(screen.getByRole("button", { name: en.useAuthenticatorApplication }));
    const back = await screen.findByLabelText<HTMLInputElement>(en.totpLabel, { exact: false });
    await waitFor(() => expect(document.activeElement).toBe(back));
    await user.click(screen.getByRole("button", { name: en.useRecoveryCode }));

    await user.type(
      await screen.findByLabelText(en.recoveryCodeLabel, { exact: false }),
      "aaaa-aaaa-aaaa-aaaa{Enter}",
    );
    const alert = await alertShown();
    expect(alert.textContent).toBe(`${en.rejected} ${en.attemptsLeft(4)}`);
    const again = screen.getByLabelText<HTMLInputElement>(en.recoveryCodeLabel, { exact: false });
    expect(again.value).toBe("");
    await user.type(again, "7k2m qx9d 4hvn r8ta{Enter}");

    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(sent.at(-1)?.body).toEqual({ code: "7k2m qx9d 4hvn r8ta" });
  });

  it("continues a sign-in that is already in progress", async () => {
    const { props } = page({ "GET /session": [nobody], "GET /sign-in": [pending("password")] });
    render(<SignInPage {...props} notice={null} />);
    expect(await screen.findByLabelText(en.passwordLabel)).toBeTruthy();
  });

  it("sends a person who is already signed in to the account page", async () => {
    const { props, go } = page({
      "GET /session": [
        json(200, { user_id: "u", session_id: "s", signed_in_at: "2026-11-20T14:03:11Z", expires_at: "2026-11-20T15:03:11Z" }),
      ],
    });
    render(<SignInPage {...props} notice={null} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
  });

  it("goes on to the application's request when the sign-in says so", async () => {
    const { props, go, leave, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [pending("password")],
      "POST /sign-in/steps/password": [json(200, { status: "completed", continue: "/tenants/acme/oauth2/authorize/resume" })],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.passwordLabel), "correct horse{Enter}");
    await waitFor(() => expect(leave).toHaveBeenCalledWith("/tenants/acme/oauth2/authorize/resume"));
    expect(go).not.toHaveBeenCalled();
  });

  it("signs a person in again when an application asked for it, even when signed in", async () => {
    const { props, go, sent } = page({
      "GET /session": [
        json(200, { user_id: "u", session_id: "s", signed_in_at: "2026-11-20T14:03:11Z", expires_at: "2026-11-20T15:03:11Z" }),
      ],
      "GET /sign-in": [noSignIn],
      "POST /sign-in": [pending("identifier")],
    });
    render(<SignInPage {...props} notice={null} signInAgain />);
    expect(await screen.findByLabelText(en.identifierLabel)).toBeTruthy();
    expect(go).not.toHaveBeenCalled();
    expect(sent.map((request) => `${request.method} ${request.path}`)).not.toContain("GET /session");
  });

  it("starts with the identifier an application suggested", async () => {
    const { props } = page({
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
    });
    render(<SignInPage {...props} notice={null} signInAgain loginHint="ana@example.com" />);
    const field = await screen.findByLabelText<HTMLInputElement>(en.identifierLabel);
    expect(field.value).toBe("ana@example.com");
  });

  it("goes back to the security page after signing in again for a change", async () => {
    const { props, go } = page({
      "GET /sign-in": [noSignIn],
      "POST /sign-in": [pending("identifier")],
      "POST /sign-in/steps/identifier": [pending("password")],
      "POST /sign-in/steps/password": [json(200, { status: "completed" })],
    });
    const user = userEvent.setup();
    render(<SignInPage {...props} notice={null} signInAgain afterSignIn="security" />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@example.com{Enter}");
    await user.type(await screen.findByLabelText(en.passwordLabel), "correct horse{Enter}");
    await waitFor(() => expect(go).toHaveBeenCalledWith("security"));
  });

  it("shows a rejection with one message and an empty password field", async () => {
    const { props, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [pending("password")],
      "POST /sign-in/steps/password": [
        json(200, { status: "rejected", step: "password", attempts_left: 4, csrf_token: "token" }),
      ],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.passwordLabel), "a wrong guess{Enter}");

    const alert = await alertShown();
    expect(alert.textContent).toBe(`${en.rejected} ${en.attemptsLeft(4)}`);
    const again = screen.getByLabelText<HTMLInputElement>(en.passwordLabel);
    expect(again.value).toBe("");
    expect(document.activeElement).toBe(again);
  });

  it("starts again, and says so, when the sign-in expired while the person typed", async () => {
    const { props, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [pending("password")],
      "POST /sign-in/steps/password": [noSignIn],
      "POST /sign-in": [pending("identifier")],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.passwordLabel), "a password{Enter}");

    expect(await screen.findByText(en.signInExpired)).toBeTruthy();
    expect(screen.getByLabelText(en.identifierLabel)).toBeTruthy();
  });

  it("keeps the form and says how long to wait when attempts are limited", async () => {
    const { props, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [pending("password")],
      "POST /sign-in/steps/password": [problem(429, "authentication.too_many_attempts", { "Retry-After": "45" })],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.passwordLabel), "a password{Enter}");

    const alert = await alertShown();
    expect(alert.textContent).toBe(`${en.tooManyAttempts} ${en.tryAgainInSeconds(45)}`);
    expect(screen.getByLabelText(en.passwordLabel)).toBeTruthy();
  });

  it("asks the security key for the WebAuthn step and sends its answer", async () => {
    const bytes = (...values: number[]) => new Uint8Array(values).buffer;
    const get = vi.fn().mockResolvedValue({
      rawId: bytes(1, 2),
      response: { clientDataJSON: bytes(3), authenticatorData: bytes(4), signature: bytes(5), userHandle: null },
    });
    vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
    Object.defineProperty(navigator, "credentials", { value: { get }, configurable: true });
    const { props, sent, go, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [pending("webauthn")],
      "POST /sign-in/steps/webauthn/options": [
        json(200, { public_key: { challenge: "AQI", rpId: "auth.example", allowCredentials: [] } }),
      ],
      "POST /sign-in/steps/webauthn": [json(200, { status: "completed" })],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.click(await screen.findByRole("button", { name: en.useSecurityKey }));
    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(get).toHaveBeenCalledOnce();
    expect(sent.at(-1)?.body).toEqual({
      credential_id: "AQI",
      client_data: "Aw",
      authenticator_data: "BA",
      signature: "BQ",
      user_handle: null,
    });
    vi.unstubAllGlobals();
  });

  it("lets a person who lost their security key give a recovery code, and the choice ends with the step", async () => {
    vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
    const { props, sent, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [pending("webauthn")],
      "POST /sign-in/steps/recovery_code": [pending("totp")],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.click(await screen.findByRole("button", { name: en.useRecoveryCode }));
    const field = await screen.findByLabelText<HTMLInputElement>(en.recoveryCodeLabel, { exact: false });
    await waitFor(() => expect(document.activeElement).toBe(field));
    expect(screen.queryByRole("button", { name: en.useSecurityKey })).toBeNull();

    // Back to the key, and to the code again.
    await user.click(screen.getByRole("button", { name: en.useSecurityKeyInstead }));
    expect(await screen.findByRole("button", { name: en.useSecurityKey })).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.useRecoveryCode }));

    await user.type(
      await screen.findByLabelText(en.recoveryCodeLabel, { exact: false }),
      "7K2M-QX9D-4HVN-R8TA{Enter}",
    );
    expect(sent.at(-1)?.path).toBe("/sign-in/steps/recovery_code");
    // The next step is asked for as it is, not with a recovery code.
    expect(await screen.findByLabelText(en.totpLabel, { exact: false })).toBeTruthy();
    expect(screen.queryByLabelText(en.recoveryCodeLabel, { exact: false })).toBeNull();
    vi.unstubAllGlobals();
  });

  it("sends nothing and says so when the security key gives no answer", async () => {
    const get = vi.fn().mockRejectedValue(new DOMException("cancelled", "NotAllowedError"));
    vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
    Object.defineProperty(navigator, "credentials", { value: { get }, configurable: true });
    const { props, sent, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [pending("webauthn")],
      "POST /sign-in/steps/webauthn/options": [json(200, { public_key: { challenge: "AQI", rpId: "auth.example" } })],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.click(await screen.findByRole("button", { name: en.useSecurityKey }));
    expect((await alertShown()).textContent).toContain(en.securityKeyNoAnswer);
    expect(sent.some((request) => request.path === "/sign-in/steps/webauthn")).toBe(false);
    vi.unstubAllGlobals();
  });

  it("offers a passkey on the identifier step and signs in with it alone", async () => {
    const bytes = (...values: number[]) => new Uint8Array(values).buffer;
    const get = vi.fn().mockResolvedValue({
      rawId: bytes(1, 2),
      response: { clientDataJSON: bytes(3), authenticatorData: bytes(4), signature: bytes(5), userHandle: bytes(6) },
    });
    vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
    Object.defineProperty(navigator, "credentials", { value: { get }, configurable: true });
    const { props, sent, go, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/steps/passkey/options": [
        json(200, {
          public_key: { challenge: "AQI", rpId: "auth.example", allowCredentials: [], userVerification: "required" },
        }),
      ],
      "POST /sign-in/steps/passkey": [json(200, { status: "completed" })],
    });
    render(<SignInPage {...props} notice={null} />);
    const identifier = await screen.findByLabelText(en.identifierLabel);
    expect(identifier.getAttribute("autocomplete")).toBe("username webauthn");
    await user.click(screen.getByRole("button", { name: en.signInWithPasskey }));
    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(get).toHaveBeenCalledOnce();
    expect(get.mock.calls[0]?.[0].publicKey.userVerification).toBe("required");
    expect(sent.at(-1)).toMatchObject({
      path: "/sign-in/steps/passkey",
      body: { credential_id: "AQI", client_data: "Aw", authenticator_data: "BA", signature: "BQ", user_handle: "Bg" },
    });
    vi.unstubAllGlobals();
  });

  it("sends nothing and still asks for the identifier when the passkey gives no answer", async () => {
    const get = vi.fn().mockRejectedValue(new DOMException("cancelled", "NotAllowedError"));
    vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
    Object.defineProperty(navigator, "credentials", { value: { get }, configurable: true });
    const { props, sent, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/steps/passkey/options": [json(200, { public_key: { challenge: "AQI", rpId: "auth.example" } })],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.click(await screen.findByRole("button", { name: en.signInWithPasskey }));
    expect((await alertShown()).textContent).toContain(en.passkeyNoAnswer);
    expect(screen.getByLabelText(en.identifierLabel)).toBeTruthy();
    expect(sent.some((request) => request.path === "/sign-in/steps/passkey")).toBe(false);
    vi.unstubAllGlobals();
  });

  it("offers the passkeys the browser holds in the identifier field, where it can", async () => {
    const bytes = (...values: number[]) => new Uint8Array(values).buffer;
    const get = vi.fn().mockResolvedValue({
      rawId: bytes(1, 2),
      response: { clientDataJSON: bytes(3), authenticatorData: bytes(4), signature: bytes(5), userHandle: bytes(6) },
    });
    const PublicKeyCredential = Object.assign(function PublicKeyCredential() {}, {
      isConditionalMediationAvailable: () => Promise.resolve(true),
    });
    vi.stubGlobal("PublicKeyCredential", PublicKeyCredential);
    Object.defineProperty(navigator, "credentials", { value: { get }, configurable: true });
    const { props, go } = page({
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/steps/passkey/options": [json(200, { public_key: { challenge: "AQI", rpId: "auth.example" } })],
      "POST /sign-in/steps/passkey": [json(200, { status: "completed" })],
    });
    render(<SignInPage {...props} notice={null} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(get.mock.calls[0]?.[0].mediation).toBe("conditional");
    expect(get.mock.calls[0]?.[0].signal).toBeInstanceOf(AbortSignal);
    vi.unstubAllGlobals();
  });

  it("abandons offering passkeys once the person types an identifier", async () => {
    let signal: AbortSignal | undefined;
    const get = vi.fn().mockImplementation((asked: { signal?: AbortSignal }) => {
      signal = asked.signal;
      return new Promise((_, reject) =>
        asked.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError"))),
      );
    });
    const PublicKeyCredential = Object.assign(function PublicKeyCredential() {}, {
      isConditionalMediationAvailable: () => Promise.resolve(true),
    });
    vi.stubGlobal("PublicKeyCredential", PublicKeyCredential);
    Object.defineProperty(navigator, "credentials", { value: { get }, configurable: true });
    const { props, sent, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/steps/passkey/options": [json(200, { public_key: { challenge: "AQI", rpId: "auth.example" } })],
      "POST /sign-in/steps/identifier": [pending("password")],
    });
    render(<SignInPage {...props} notice={null} />);
    await waitFor(() => expect(get).toHaveBeenCalledOnce());
    await user.type(screen.getByLabelText(en.identifierLabel), "ana@example.com{Enter}");
    await screen.findByLabelText(en.passwordLabel);
    expect(signal?.aborted).toBe(true);
    expect(sent.some((request) => request.path === "/sign-in/steps/passkey")).toBe(false);
    vi.unstubAllGlobals();
  });

  it("says so when the browser cannot use security keys", async () => {
    const { props } = page({ "GET /session": [nobody], "GET /sign-in": [pending("webauthn")] });
    render(<SignInPage {...props} notice={null} />);
    expect((await alertShown()).textContent).toContain(en.securityKeyUnavailable);
  });

  it("does not guess at a step it does not know", async () => {
    const { props } = page({ "GET /session": [nobody], "GET /sign-in": [pending("fingerprint")] });
    render(<SignInPage {...props} notice={null} />);
    expect(await screen.findByText(en.unknownStep)).toBeTruthy();
    expect(screen.queryByRole("textbox")).toBeNull();
  });

  it("offers to start again when a sign-in has failed", async () => {
    const { props, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [pending("password")],
      "POST /sign-in/steps/password": [json(200, { status: "failed" })],
      "DELETE /sign-in": [noSignIn],
      "POST /sign-in": [pending("identifier")],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.passwordLabel), "a password{Enter}");
    await user.click(await screen.findByRole("button", { name: en.startAgain }));
    expect(await screen.findByLabelText(en.identifierLabel)).toBeTruthy();
  });

  it("tells the person what the page before had to say", async () => {
    const { props } = page({ "GET /session": [nobody], "GET /sign-in": [pending("identifier")] });
    render(<SignInPage {...props} notice="registered" />);
    expect(await screen.findByText(en.noticeRegistered)).toBeTruthy();
  });
});

describe("the enrollment step of the sign-in page", () => {
  const address = "otpauth://totp/acme:ana%40example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=acme";
  const recoveryCodes = Array.from({ length: 10 }, (_, index) => `7K2M-QX9D-4HVN-R8T${index}`);
  const kinds = (...listed: string[]) => json(200, { kinds: listed });
  const allKinds = () => kinds("authenticator_application", "security_key", "passkey");
  /** A sign-in in progress that waits for the enrollment step; each script takes its answers. */
  const waiting = () => ({ "GET /session": [nobody], "GET /sign-in": [pending("enrollment")] });

  it("sets up an application from its QR code, and shows the recovery codes once before going on", async () => {
    const { props, sent, leave, user } = page({
      ...waiting(),
      "GET /sign-in/steps/enrollment/kinds": [allKinds()],
      "POST /sign-in/steps/enrollment/options": [
        json(200, { kind: "authenticator_application", secret: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", uri: address }),
      ],
      "POST /sign-in/steps/enrollment": [
        json(200, { status: "rejected", step: "enrollment", attempts_left: 4, csrf_token: "token" }),
        json(200, {
          status: "completed",
          recovery_codes: recoveryCodes,
          continue: "/tenants/acme/oauth2/authorize/resume",
        }),
      ],
    });
    render(<SignInPage {...props} notice={null} />);

    expect(await screen.findByText(en.enrollLead)).toBeTruthy();
    // Nothing lets the person go on without a factor.
    expect(screen.queryByRole("button", { name: en.continue })).toBeNull();
    await user.click(await screen.findByRole("button", { name: en.setUpApplication }));

    // The QR code is drawn from the address the server gave, square by square.
    const picture = await screen.findByRole("img", { name: en.qrLabel });
    expect(picture.querySelectorAll("rect").length).toBe(modulesOf(address).flat().filter(Boolean).length + 1);
    expect(screen.getByText("JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP")).toBeTruthy();
    expect(sent.find((request) => request.path === "/sign-in/steps/enrollment/options")).toMatchObject({
      body: { kind: "authenticator_application" },
      csrfToken: "token",
    });

    // A mistyped code shows the form again, with the same secret.
    await user.type(screen.getByLabelText(en.totpLabel), "000 000{Enter}");
    expect((await alertShown()).textContent).toContain(en.rejected);
    expect(screen.getByRole("img", { name: en.qrLabel })).toBeTruthy();
    await user.type(screen.getByLabelText(en.totpLabel), "123 456{Enter}");

    // The codes are shown, and only once they are kept does the page go on.
    expect(await screen.findByRole("heading", { name: en.codesTitle })).toBeTruthy();
    for (const one of recoveryCodes) {
      expect(screen.getByText(one)).toBeTruthy();
    }
    expect(sent.at(-1)).toMatchObject({ path: "/sign-in/steps/enrollment", body: { code: "123456" } });
    expect(leave).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: en.codesKept }));
    expect(leave).toHaveBeenCalledWith("/tenants/acme/oauth2/authorize/resume");
  });

  it("adds a security key with the name given, and goes on", async () => {
    const bytes = (...values: number[]) => new Uint8Array(values).buffer;
    const create = vi.fn().mockResolvedValue({
      rawId: bytes(1),
      response: { clientDataJSON: bytes(3), attestationObject: bytes(4), getTransports: () => ["usb"] },
      getClientExtensionResults: () => ({ credProps: { rk: false } }),
    });
    vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
    Object.defineProperty(navigator, "credentials", { value: { create }, configurable: true });
    const { props, sent, go, user } = page({
      ...waiting(),
      "GET /sign-in/steps/enrollment/kinds": [allKinds()],
      "POST /sign-in/steps/enrollment/options": [
        json(200, {
          kind: "security_key",
          public_key: {
            rp: { id: "auth.example", name: "Hodor" },
            user: { id: "AQI", name: "ana@example.com", displayName: "Ana" },
            challenge: "BQY",
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
            authenticatorSelection: { residentKey: "preferred", userVerification: "discouraged" },
          },
        }),
      ],
      "POST /sign-in/steps/enrollment": [json(200, { status: "completed" })],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.keyNameLabel), "Blue key");
    await user.click(screen.getByRole("button", { name: en.addSecurityKey }));

    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(sent.find((request) => request.path === "/sign-in/steps/enrollment/options")?.body).toEqual({
      kind: "security_key",
    });
    expect(sent.at(-1)?.body).toEqual({
      client_data: "Aw",
      attestation_object: "BA",
      transports: ["usb"],
      discoverable: false,
      name: "Blue key",
    });
    vi.unstubAllGlobals();
  });

  it("says the key did not answer, and sends nothing", async () => {
    const create = vi.fn().mockRejectedValue(new DOMException("cancelled", "NotAllowedError"));
    vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
    Object.defineProperty(navigator, "credentials", { value: { create }, configurable: true });
    const { props, sent, user } = page({
      ...waiting(),
      "GET /sign-in/steps/enrollment/kinds": [allKinds()],
      "POST /sign-in/steps/enrollment/options": [
        json(200, {
          kind: "passkey",
          public_key: {
            rp: { id: "auth.example", name: "Hodor" },
            user: { id: "AQI", name: "ana@example.com", displayName: "Ana (acme)" },
            challenge: "BQY",
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          },
        }),
      ],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.click(await screen.findByRole("button", { name: en.addPasskey }));
    expect(await screen.findByText(en.keyNoAnswer)).toBeTruthy();
    expect(sent.some((request) => request.path === "/sign-in/steps/enrollment")).toBe(false);
    vi.unstubAllGlobals();
  });

  it("offers only what the installation can set up, and keys only in a browser that can use them", async () => {
    const { props } = page({ ...waiting(), "GET /sign-in/steps/enrollment/kinds": [kinds("security_key", "passkey")] });
    render(<SignInPage {...props} notice={null} />);
    expect(await screen.findByText(en.nothingToSetUp)).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.setUpApplication })).toBeNull();
    expect(screen.queryByRole("button", { name: en.addSecurityKey })).toBeNull();
  });

  it("starts the sign-in again when the person has a factor by now", async () => {
    const { props, user } = page({
      ...waiting(),
      "GET /sign-in/steps/enrollment/kinds": [allKinds()],
      "POST /sign-in/steps/enrollment/options": [problem(409, "authentication.enrollment_not_needed")],
      "POST /sign-in": [pending("identifier")],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.click(await screen.findByRole("button", { name: en.setUpApplication }));
    expect(await screen.findByLabelText(en.identifierLabel)).toBeTruthy();
    expect((await alertShown()).textContent).toContain(en.enrollmentNotNeeded);
  });

  it("speaks Brazilian Portuguese", async () => {
    const { props, user } = page({
      ...waiting(),
      "GET /sign-in/steps/enrollment/kinds": [allKinds()],
      "POST /sign-in/steps/enrollment/options": [
        json(200, { kind: "authenticator_application", secret: "JBSWY3DPEHPK3PXP", uri: address }),
      ],
    });
    render(<SignInPage {...props} text={ptBR} notice={null} />);
    expect(await screen.findByText(ptBR.enrollLead)).toBeTruthy();
    await user.click(await screen.findByRole("button", { name: ptBR.setUpApplication }));
    expect(await screen.findByRole("img", { name: ptBR.qrLabel })).toBeTruthy();
    expect(screen.getByRole("button", { name: ptBR.confirmAndSignIn })).toBeTruthy();
    expect(screen.getByRole("button", { name: ptBR.chooseAnotherWay })).toBeTruthy();
  });
});

describe("the page that asks for a link", () => {
  it("answers the same thing whatever the address, in the language of the page", async () => {
    const { props, sent, user } = page({ "POST /registration": [json(202, { status: "accepted" })] });
    render(<AskPage {...props} purpose="registration" />);
    await user.type(screen.getByLabelText(en.emailLabel), " ana@example.com {Enter}");

    expect(document.activeElement).toBe(await screen.findByRole("heading", { name: en.checkMailboxTitle }));
    expect(screen.getByText(en.checkMailbox("ana@example.com"))).toBeTruthy();
    expect(sent[0]?.body).toEqual({ email: "ana@example.com", locale: "en" });
  });

  it("says so when the tenant does not accept registrations", async () => {
    const { props, user } = page({
      "POST /registration": [problem(403, "authentication.registration_closed")],
    });
    render(<AskPage {...props} purpose="registration" />);
    await user.type(screen.getByLabelText(en.emailLabel), "ana@example.com{Enter}");
    expect((await alertShown()).textContent).toBe(en.registrationClosed);
  });

  it("asks for recovery on the recovery route", async () => {
    const { props, sent, user } = page({ "POST /recovery": [json(202, { status: "accepted" })] });
    render(<AskPage {...props} purpose="recovery" />);
    await user.type(screen.getByLabelText(en.emailLabel), "ana@example.com{Enter}");
    await screen.findByRole("heading", { name: en.checkMailboxTitle });
    expect(sent[0]?.path).toBe("/recovery");
  });

  it("sends nothing for an empty address", async () => {
    const { props, sent, user } = page({});
    render(<AskPage {...props} purpose="recovery" />);
    await user.click(screen.getByRole("button", { name: en.sendLink }));
    expect(sent).toEqual([]);
  });

  it("says that a registration an application asked for goes back to it, and signs in for it", async () => {
    const { props, user } = page({ "POST /registration": [json(202, { status: "accepted" })] });
    render(<AskPage {...props} purpose="registration" forApplication />);
    expect(screen.getByText(en.registerForApplication)).toBeTruthy();
    const signIn = `${pathOf("/tenants/acme", "sign-in")}?continue=authorization`;
    expect(screen.getByRole("link", { name: en.signIn }).getAttribute("href")).toBe(signIn);
    await user.type(screen.getByLabelText(en.emailLabel), "ana@example.com{Enter}");
    await screen.findByRole("heading", { name: en.checkMailboxTitle });
    expect(screen.getByRole("link", { name: en.backToSignIn }).getAttribute("href")).toBe(signIn);
  });

  it("says it in Brazilian Portuguese too", () => {
    const { props } = page({});
    render(<AskPage {...props} text={ptBR} purpose="registration" forApplication />);
    expect(screen.getByText(ptBR.registerForApplication)).toBeTruthy();
    expect(screen.getByRole("link", { name: ptBR.signIn }).getAttribute("href")).toBe(
      `${pathOf("/tenants/acme", "sign-in")}?continue=authorization`,
    );
  });

  it("is the plain registration page without an application", () => {
    const { props } = page({});
    render(<AskPage {...props} purpose="registration" />);
    expect(screen.queryByText(en.registerForApplication)).toBeNull();
    expect(screen.getByRole("link", { name: en.signIn }).getAttribute("href")).toBe(pathOf("/tenants/acme", "sign-in"));
  });
});

describe("the page that finishes", () => {
  const token = "ab12".repeat(16);

  it("finishes a registration with the token of the link and goes to the account, signed in", async () => {
    const { props, sent, go, user } = page({ "POST /registration/complete": [json(200, { status: "completed" })] });
    render(<FinishPage {...props} purpose="registration" token={token} />);
    await user.type(screen.getByLabelText(`${en.displayNameLabel} (${en.optional})`), "Ana");
    await user.type(screen.getByLabelText(en.newPasswordLabel), "correct horse battery{Enter}");

    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(sent[0]?.body).toEqual({ token, password: "correct horse battery", display_name: "Ana" });
  });

  it("goes back to the application that waits, once signed in at the end of a registration", async () => {
    const { props, leave, user } = page({
      "POST /registration/complete": [json(200, { status: "completed", continue: "/tenants/acme/oauth2/authorize/resume" })],
    });
    render(<FinishPage {...props} purpose="registration" token={token} />);
    await user.type(screen.getByLabelText(en.newPasswordLabel), "correct horse battery{Enter}");
    await waitFor(() => expect(leave).toHaveBeenCalledWith("/tenants/acme/oauth2/authorize/resume"));
  });

  it("sends the person to the sign-in page for the second factor it still asks after a recovery", async () => {
    const { props, go, user } = page({
      "POST /recovery/complete": [json(200, { status: "pending", step: "totp", csrf_token: "of-the-sign-in" })],
    });
    render(<FinishPage {...props} purpose="recovery" token={token} />);
    await user.type(screen.getByLabelText(en.newPasswordLabel), "correct horse battery{Enter}");
    await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in"));
  });

  it("says what is wrong with the password, next to the field, and keeps the link good", async () => {
    const { props, go, user } = page({
      "POST /recovery/complete": [problem(422, "credential.password_too_short"), json(200, { status: "failed" })],
    });
    render(<FinishPage {...props} purpose="recovery" token={token} />);
    const password = screen.getByLabelText<HTMLInputElement>(en.newPasswordLabel);
    await user.type(password, "short{Enter}");

    await waitFor(() => expect(password.getAttribute("aria-invalid")).toBe("true"));
    expect(describing(password)).toContain(en.passwordTooShort);

    await user.type(password, " but longer now{Enter}");
    await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in", "password-changed"));
  });

  it("says the link cannot be used when the server refuses the token", async () => {
    const { props, user } = page({
      "POST /recovery/complete": [problem(404, "authentication.verification_token_invalid")],
    });
    render(<FinishPage {...props} purpose="recovery" token={token} />);
    await user.type(screen.getByLabelText(en.newPasswordLabel), "correct horse battery{Enter}");

    expect(await screen.findByRole("heading", { name: en.linkInvalidTitle })).toBeTruthy();
    expect(screen.getByRole("link", { name: en.askForNewRecoveryLink }).getAttribute("href")).toBe(
      "/tenants/acme/account/recover",
    );
  });

  it("asks for nothing when the address carries no token", () => {
    const { props, sent } = page({});
    render(<FinishPage {...props} purpose="registration" token={null} />);
    expect(screen.getByRole("heading", { name: en.linkInvalidTitle })).toBeTruthy();
    expect(screen.queryByLabelText(en.newPasswordLabel)).toBeNull();
    expect(sent).toEqual([]);
  });

  it("lets the person read the password they are choosing", async () => {
    const { props, user } = page({});
    render(<FinishPage {...props} purpose="recovery" token={token} />);
    const password = screen.getByLabelText<HTMLInputElement>(en.newPasswordLabel);
    expect(password.type).toBe("password");
    await user.click(screen.getByLabelText(en.showPassword));
    expect(password.type).toBe("text");
  });
});

describe("the account page", () => {
  const session = () =>
    json(200, {
      user_id: "u",
      session_id: "s",
      signed_in_at: "2026-11-20T14:03:11Z",
      expires_at: "2026-11-20T15:03:11Z",
      csrf_token: "of-the-session",
    });
  const noneWaiting = () => json(200, { requests: [] });
  const noHistory = () => json(200, { entries: [] });
  const waiting = () =>
    json(200, {
      requests: [
        {
          id: "r-1",
          application: "Call centre",
          scopes: [
            { kind: "openid", scope: "openid" },
            { kind: "resource", scope: "invoices:read", description: "Read invoices", resource_server: "Billing" },
          ],
          offline_access: false,
          binding_message: "Order 4711",
          expires_at: "2026-11-20T14:13:11Z",
        },
      ],
    });

  it("sends a person who is not signed in to sign in", async () => {
    const { props, go } = page({ "GET /session": [nobody] });
    render(<AccountPage {...props} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in"));
  });

  it("signs out and says so on the sign-in page when no application is to be told", async () => {
    const { props, sent, go, leave, user } = page({
      "GET /session": [session],
      "GET /backchannel-requests": [noneWaiting],
      "GET /consents/history": [noHistory, noHistory],
      "GET /consents": [json(200, { consents: [] })],
      "DELETE /session": [empty(204)],
      "GET /signed-out": [json(200, { frames: [] })],
    });
    render(<AccountPage {...props} />);
    await user.click(await screen.findByRole("button", { name: en.signOut }));

    await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in", "signed-out"));
    expect(leave).not.toHaveBeenCalled();
    expect(sent.at(-2)).toMatchObject({ method: "DELETE", path: "/session", csrfToken: "of-the-session" });
  });

  it("signs out and goes to tell the applications first when the server kept frames", async () => {
    const { props, go, leave, user } = page({
      "GET /session": [session],
      "GET /backchannel-requests": [noneWaiting],
      "GET /consents/history": [noHistory, noHistory],
      "GET /consents": [json(200, { consents: [] })],
      "DELETE /session": [empty(204)],
      "GET /signed-out": [json(200, { frames: ["https://payroll.example.com/fc?iss=x&sid=y"] })],
    });
    render(<AccountPage {...props} />);
    await user.click(await screen.findByRole("button", { name: en.signOut }));

    await waitFor(() => expect(leave).toHaveBeenCalledWith("/tenants/acme/account/signed-out"));
    expect(go).not.toHaveBeenCalled();
  });

  it("lists the applications the person let in and withdraws one", async () => {
    const { props, sent, user } = page({
      "GET /session": [session],
      "GET /backchannel-requests": [noneWaiting],
      "GET /consents/history": [noHistory, noHistory],
      "GET /consents": [
        json(200, {
          consents: [
            {
              client_id: "c-1",
              application: "Billing",
              scopes: ["openid", "invoices:read"],
              given_at: "2026-11-20T14:03:11Z",
              expires_at: "2027-11-20T14:03:11Z",
            },
          ],
        }),
      ],
      "DELETE /consents/c-1": [empty(204)],
    });
    render(<AccountPage {...props} />);
    await user.click(await screen.findByRole("button", { name: en.withdrawConsent("Billing") }));

    expect(await screen.findByText(en.consentWithdrawn("Billing"))).toBeTruthy();
    expect(screen.getByText(en.givenConsentsNone)).toBeTruthy();
    expect(sent.at(-2)).toMatchObject({ method: "DELETE", path: "/consents/c-1", csrfToken: "of-the-session" });
  });

  it("links to start a sign-in at an application that offers one, and only over HTTPS", async () => {
    const { props } = page({
      "GET /session": [session],
      "GET /backchannel-requests": [noneWaiting],
      "GET /consents/history": [noHistory, noHistory],
      "GET /consents": [
        json(200, {
          consents: [
            {
              client_id: "c-1",
              application: "Partner portal",
              scopes: ["openid"],
              given_at: "2026-11-20T14:03:11Z",
              expires_at: "2027-11-20T14:03:11Z",
              sign_in_uri: "https://portal.partner.example/start?iss=https%3A%2F%2Fid.example.com%2Ftenants%2Facme",
            },
            {
              client_id: "c-2",
              application: "Billing",
              scopes: ["openid"],
              given_at: "2026-11-20T14:03:11Z",
              expires_at: "2027-11-20T14:03:11Z",
            },
            {
              client_id: "c-3",
              application: "Elsewhere",
              scopes: ["openid"],
              given_at: "2026-11-20T14:03:11Z",
              expires_at: "2027-11-20T14:03:11Z",
              sign_in_uri: "javascript:alert(1)",
            },
          ],
        }),
      ],
    });
    render(<AccountPage {...props} />);
    const link = await screen.findByRole("link", { name: new RegExp(en.signInAt("Partner portal")) });
    expect(link.getAttribute("href")).toBe(
      "https://portal.partner.example/start?iss=https%3A%2F%2Fid.example.com%2Ftenants%2Facme",
    );
    expect(link.getAttribute("target")).toBe("_blank");
    expect(link.getAttribute("rel")).toContain("noreferrer");
    // None for an application that offers none, nor for an address that is not HTTPS.
    expect(screen.queryByRole("link", { name: new RegExp(en.signInAt("Billing")) })).toBeNull();
    expect(screen.queryByRole("link", { name: new RegExp(en.signInAt("Elsewhere")) })).toBeNull();
  });

  it("says when no application was let in", async () => {
    const { props } = page({
      "GET /session": [session],
      "GET /backchannel-requests": [noneWaiting],
      "GET /consents/history": [noHistory, noHistory],
      "GET /consents": [json(200, { consents: [] })],
    });
    render(<AccountPage {...props} />);
    expect(await screen.findByText(en.givenConsentsNone)).toBeTruthy();
  });

  it("shows the authorization details of a sign-in waiting as the consent page does", async () => {
    const { props } = page({
      "GET /session": [session],
      "GET /consents": [json(200, { consents: [] })],
      "GET /backchannel-requests": [
        json(200, {
          requests: [
            {
              id: "r-2",
              application: "Call centre",
              scopes: [],
              authorization_details: [paymentDetail],
              offline_access: false,
              expires_at: "2026-11-20T14:13:11Z",
            },
          ],
        }),
      ],
      "GET /consents/history": [noHistory, noHistory],
    });
    render(<AccountPage {...props} />);
    const waitingRequests = await screen.findByRole("region", { name: en.backchannelRequestsTitle });
    const card = within(waitingRequests).getByRole("region", { name: "Payment" });
    expect(card.querySelector(".auth-detail-summary")?.textContent).toBe("Pay 45.00 to Merchant A");
    expect([...card.querySelectorAll(".auth-detail-members dt")].map((term) => term.textContent)).toEqual([
      "/instructedAmount/amount",
      "/creditorName",
    ]);
    expect(within(waitingRequests).getByRole("button", { name: en.backchannelApprove("Call centre") })).toBeTruthy();
  });

  it("lists a sign-in waiting for the person, with its message, and approves it", async () => {
    const { props, sent, user } = page({
      "GET /session": [session],
      "GET /consents": [json(200, { consents: [] })],
      "GET /backchannel-requests": [waiting],
      "GET /consents/history": [noHistory, noHistory],
      "POST /backchannel-requests/r-1": [json(200, { status: "approved" })],
    });
    render(<AccountPage {...props} />);
    expect(await screen.findByRole("region", { name: en.backchannelRequestsTitle })).toBeTruthy();
    expect(screen.getByText("Order 4711")).toBeTruthy();
    expect(screen.getByText(en.consentScopeOfResource("Read invoices", "Billing"))).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.backchannelApprove("Call centre") }));

    expect(await screen.findByText(en.backchannelApproved("Call centre"))).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.backchannelApprove("Call centre") })).toBeNull();
    expect(sent.at(-1)).toMatchObject({
      method: "POST",
      path: "/backchannel-requests/r-1",
      body: { decision: "allow" },
      csrfToken: "of-the-session",
    });
  });

  it("goes to sign in again when the session does not reach the request's level", async () => {
    const { props, leave, user } = page({
      "GET /session": [session],
      "GET /consents": [json(200, { consents: [] })],
      "GET /backchannel-requests": [waiting],
      "GET /consents/history": [noHistory, noHistory],
      "POST /backchannel-requests/r-1": [
        json(200, { status: "step_up", continue: "/tenants/acme/account/sign-in?continue=account" }),
      ],
    });
    render(<AccountPage {...props} />);
    await user.click(await screen.findByRole("button", { name: en.backchannelApprove("Call centre") }));
    await waitFor(() => expect(leave).toHaveBeenCalledWith("/tenants/acme/account/sign-in?continue=account"));
  });

  it("goes nowhere else than the tenant's own sign-in page", async () => {
    const { props, leave, user } = page({
      "GET /session": [session],
      "GET /consents": [json(200, { consents: [] })],
      "GET /backchannel-requests": [waiting],
      "GET /consents/history": [noHistory, noHistory],
      "POST /backchannel-requests/r-1": [json(200, { status: "step_up", continue: "https://elsewhere.example/" })],
    });
    render(<AccountPage {...props} />);
    await user.click(await screen.findByRole("button", { name: en.backchannelApprove("Call centre") }));
    expect(await screen.findByText(new RegExp(en.somethingWentWrong))).toBeTruthy();
    expect(leave).not.toHaveBeenCalled();
  });

  it("says when the account cannot reach the level, and denies", async () => {
    const { props, sent, user } = page({
      "GET /session": [session],
      "GET /consents": [json(200, { consents: [] })],
      "GET /backchannel-requests": [waiting],
      "GET /consents/history": [noHistory, noHistory],
      "POST /backchannel-requests/r-1": [
        problem(403, "oauth.backchannel_assurance_unreachable"),
        json(200, { status: "denied" }),
      ],
    });
    render(<AccountPage {...props} />);
    await user.click(await screen.findByRole("button", { name: en.backchannelApprove("Call centre") }));
    expect(await screen.findByText(en.backchannelUnreachable)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.backchannelDeny("Call centre") }));
    expect(await screen.findByText(en.backchannelDenied("Call centre"))).toBeTruthy();
    expect(sent.at(-1)).toMatchObject({ body: { decision: "deny" } });
  });

  it("takes away a request that was answered elsewhere or expired", async () => {
    const { props, user } = page({
      "GET /session": [session],
      "GET /consents": [json(200, { consents: [] })],
      "GET /backchannel-requests": [waiting],
      "GET /consents/history": [noHistory, noHistory],
      "POST /backchannel-requests/r-1": [problem(409, "oauth.backchannel_request_not_waiting")],
    });
    render(<AccountPage {...props} />);
    await user.click(await screen.findByRole("button", { name: en.backchannelDeny("Call centre") }));
    expect(await screen.findByText(en.backchannelGone)).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.backchannelDeny("Call centre") })).toBeNull();
  });

  it("shows no section when no sign-in waits", async () => {
    const { props } = page({
      "GET /session": [session],
      "GET /consents": [json(200, { consents: [] })],
      "GET /backchannel-requests": [noneWaiting],
      "GET /consents/history": [noHistory, noHistory],
    });
    render(<AccountPage {...props} />);
    expect(await screen.findByText(en.givenConsentsNone)).toBeTruthy();
    expect(screen.queryByRole("region", { name: en.backchannelRequestsTitle })).toBeNull();
  });
});

describe("the profile page", () => {
  const session = () =>
    json(200, {
      user_id: "u",
      session_id: "s",
      signed_in_at: "2026-11-20T14:03:11Z",
      expires_at: "2026-11-20T15:03:11Z",
      csrf_token: "of-the-session",
    });
  const ana = (claims: Record<string, unknown> = {}) =>
    json(200, {
      display_name: "Ana Lima",
      claims: { given_name: "Ana", phone_number_verified: false, ...claims },
    });

  it("sends a person who is not signed in to sign in", async () => {
    const { props, go } = page({ "GET /session": [nobody] });
    render(<ProfilePage {...props} reauthenticate={vi.fn()} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in"));
  });

  it("shows the person's details and saves what they change, removing what they empty", async () => {
    const { props, sent, user } = page({
      "GET /session": [session],
      "GET /profile": [
        ana({
          phone_number: "+5511912345678",
          phone_number_verified: true,
          address: { locality: "São Paulo", country: "BR" },
        }),
      ],
      "PUT /profile": [
        ana({ family_name: "Lima", address: { locality: "São Paulo" }, phone_number: "+5511912345678" }),
      ],
    });
    render(<ProfilePage {...props} reauthenticate={vi.fn()} />);
    const given = await screen.findByLabelText(en.claimLabel("given_name"));
    expect((given as HTMLInputElement).value).toBe("Ana");
    expect(screen.getByText(en.phoneVerified)).toBeTruthy();
    expect((screen.getByLabelText(en.claimLabel("address.locality")) as HTMLInputElement).value).toBe(
      "São Paulo",
    );

    await user.type(screen.getByLabelText(en.claimLabel("family_name")), "Lima");
    await user.clear(screen.getByLabelText(en.claimLabel("address.country")));
    await user.click(screen.getByRole("button", { name: en.profileSave }));

    expect(await screen.findByText(en.profileSaved)).toBeTruthy();
    expect(sent.at(-1)).toMatchObject({
      method: "PUT",
      path: "/profile",
      csrfToken: "of-the-session",
      body: {
        display_name: "Ana Lima",
        claims: {
          given_name: "Ana",
          family_name: "Lima",
          phone_number: "+5511912345678",
          address: { locality: "São Paulo" },
        },
      },
    });
    const body = sent.at(-1)?.body as { claims: Record<string, unknown> };
    expect(body.claims).not.toHaveProperty("phone_number_verified");
    expect(screen.getByText(en.phoneNotVerified)).toBeTruthy();
  });

  it("says which detail was refused, next to its field", async () => {
    const { props, user } = page({
      "GET /session": [session],
      "GET /profile": [ana()],
      "PUT /profile": [
        json(422, {
          code: "identity.claim_invalid",
          status: 422,
          detail: "birthdate is YYYY-MM-DD, 0000-MM-DD or YYYY, a day of the calendar not after today",
        }),
      ],
    });
    render(<ProfilePage {...props} reauthenticate={vi.fn()} />);
    await user.type(await screen.findByLabelText(en.claimLabel("birthdate")), "12/04/1990");
    await user.click(screen.getByRole("button", { name: en.profileSave }));

    const field = screen.getByLabelText(en.claimLabel("birthdate"));
    await waitFor(() => expect(field.getAttribute("aria-invalid")).toBe("true"));
    expect(describing(field)).toContain(en.claimInvalid(en.claimLabel("birthdate")));
    expect(screen.queryByText(en.profileSaved)).toBeNull();
  });

  it("speaks Brazilian Portuguese", async () => {
    const { props } = page({ "GET /session": [session], "GET /profile": [ana()] });
    render(<ProfilePage {...props} text={ptBR} reauthenticate={vi.fn()} />);
    expect(await screen.findByLabelText(ptBR.claimLabel("family_name"))).toBeTruthy();
    expect(screen.getByRole("button", { name: ptBR.profileSave })).toBeTruthy();
  });
});

describe("the attributes page", () => {
  const session = () =>
    json(200, {
      user_id: "u",
      session_id: "s",
      signed_in_at: "2026-11-20T14:03:11Z",
      expires_at: "2026-11-20T15:03:11Z",
      csrf_token: "of-the-session",
    });
  const schema = (values: Record<string, unknown> = {}) =>
    json(200, {
      attributes: [
        {
          name: "badge_number",
          display_name: "Badge number",
          type: "integer",
          minimum: 1,
          maximum: 99999,
          required: false,
          editable: true,
          value: values["badge_number"] ?? null,
        },
        {
          name: "department",
          display_name: "Department",
          type: "text",
          max_length: 200,
          allowed_values: ["Sales", "Support"],
          required: true,
          editable: false,
          value: "Sales",
        },
        {
          name: "pronouns",
          display_name: "Pronouns",
          type: "text",
          max_length: 40,
          required: false,
          editable: true,
          value: values["pronouns"] ?? null,
        },
      ],
    });

  it("sends a person who is not signed in to sign in", async () => {
    const { props, go } = page({ "GET /session": [nobody] });
    render(<AttributesPage {...props} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in"));
  });

  it("shows what the organization keeps and saves only what the person may change", async () => {
    const { props, sent, user } = page({
      "GET /session": [session],
      "GET /attributes": [schema()],
      "PUT /attributes": [schema({ badge_number: 4512, pronouns: "she/her" })],
    });
    render(<AttributesPage {...props} />);
    const badge = await screen.findByLabelText("Badge number");
    expect(screen.getByText("Department")).toBeTruthy();
    expect(screen.getByText(en.attributeKeptByOrganization)).toBeTruthy();
    expect(screen.queryByLabelText("Department")).toBeNull();
    expect(describing(badge)).toContain(en.attributeBetween("1", "99999"));

    await user.type(badge, "4512");
    await user.type(screen.getByLabelText("Pronouns"), "she/her");
    await user.click(screen.getByRole("button", { name: en.attributesSave }));

    expect(await screen.findByText(en.attributesSaved)).toBeTruthy();
    expect(sent.at(-1)).toMatchObject({
      method: "PUT",
      path: "/attributes",
      csrfToken: "of-the-session",
      body: { attributes: { badge_number: 4512, pronouns: "she/her" } },
    });
    const body = sent.at(-1)?.body as { attributes: Record<string, unknown> };
    expect(body.attributes).not.toHaveProperty("department");
  });

  it("says which attribute was refused, next to its field", async () => {
    const { props, user } = page({
      "GET /session": [session],
      "GET /attributes": [schema()],
      "PUT /attributes": [
        json(422, {
          code: "identity.attribute_invalid",
          status: 422,
          detail: "badge_number holds a value its attribute does not take",
        }),
      ],
    });
    render(<AttributesPage {...props} />);
    await user.type(await screen.findByLabelText("Badge number"), "0");
    await user.click(screen.getByRole("button", { name: en.attributesSave }));

    const field = screen.getByLabelText("Badge number");
    await waitFor(() => expect(field.getAttribute("aria-invalid")).toBe("true"));
    expect(describing(field)).toContain(en.attributeInvalid("Badge number"));
    expect(screen.queryByText(en.attributesSaved)).toBeNull();
  });

  /** One attribute of each type, every one editable by the person. */
  const everyType = (values: Record<string, unknown> = {}) =>
    json(200, {
      attributes: [
        {
          name: "badge_number",
          display_name: "Badge number",
          type: "integer",
          minimum: 1,
          maximum: 99999,
          required: false,
          editable: true,
          value: values["badge_number"] ?? null,
        },
        {
          name: "contractor",
          display_name: "Contractor",
          type: "boolean",
          required: false,
          editable: true,
          value: values["contractor"] ?? null,
        },
        {
          name: "shift",
          display_name: "Shift",
          type: "text",
          max_length: 20,
          allowed_values: ["Morning", "Night"],
          required: true,
          editable: true,
          value: values["shift"] ?? null,
        },
        {
          name: "start_date",
          display_name: "Start date",
          type: "date",
          required: false,
          editable: true,
          value: values["start_date"] ?? null,
        },
      ],
    });

  it("gives each type its own field", async () => {
    const { props } = page({ "GET /session": [session], "GET /attributes": [everyType()] });
    render(<AttributesPage {...props} />);

    const shift = await screen.findByRole("combobox", { name: "Shift" });
    expect(within(shift).getAllByRole("option").map((option) => option.textContent)).toEqual([
      en.attributeNotSet,
      "Morning",
      "Night",
    ]);
    expect(shift.getAttribute("aria-required")).toBe("true");
    expect(describing(shift)).toContain(`${en.attributeRequired} ${en.attributeOneOf("Morning, Night")}`);

    const badge = screen.getByRole("spinbutton", { name: "Badge number" });
    expect(badge.getAttribute("type")).toBe("number");
    expect(badge.getAttribute("min")).toBe("1");
    expect(badge.getAttribute("max")).toBe("99999");

    const start = screen.getByLabelText("Start date");
    expect(start.getAttribute("type")).toBe("date");

    const contractor = screen.getByRole("combobox", { name: "Contractor" });
    expect(within(contractor).getAllByRole("option").map((option) => option.textContent)).toEqual([
      en.attributeNotSet,
      en.attributeYes,
      en.attributeNo,
    ]);
    expect((contractor as HTMLSelectElement).value).toBe("");
    expect(screen.queryByRole("checkbox")).toBeNull();
  });

  it("sends each value of its type, a boolean left empty as unset", async () => {
    const { props, sent, user } = page({
      "GET /session": [session],
      "GET /attributes": [everyType()],
      "PUT /attributes": [everyType({ badge_number: 7, shift: "Night", start_date: "2026-03-02" })],
    });
    render(<AttributesPage {...props} />);
    await user.selectOptions(await screen.findByRole("combobox", { name: "Shift" }), "Night");
    await user.type(screen.getByRole("spinbutton", { name: "Badge number" }), "7");
    const start = screen.getByLabelText("Start date");
    await user.clear(start);
    await user.type(start, "2026-03-02");
    await user.click(screen.getByRole("button", { name: en.attributesSave }));

    expect(await screen.findByText(en.attributesSaved)).toBeTruthy();
    expect(sent.at(-1)).toMatchObject({
      method: "PUT",
      path: "/attributes",
      body: { attributes: { badge_number: 7, contractor: null, shift: "Night", start_date: "2026-03-02" } },
    });
  });

  it("sends a boolean the person chose, and unset again when they choose the empty choice", async () => {
    const { props, sent, user } = page({
      "GET /session": [session],
      "GET /attributes": [everyType({ shift: "Morning" })],
      "PUT /attributes": [everyType({ shift: "Morning", contractor: false }), everyType({ shift: "Morning" })],
    });
    render(<AttributesPage {...props} />);
    const contractor = await screen.findByRole("combobox", { name: "Contractor" });
    await user.selectOptions(contractor, en.attributeNo);
    await user.click(screen.getByRole("button", { name: en.attributesSave }));
    await waitFor(() => expect(sent.at(-1)?.method).toBe("PUT"));
    expect((sent.at(-1)?.body as { attributes: Record<string, unknown> }).attributes["contractor"]).toBe(false);

    await user.selectOptions(screen.getByRole("combobox", { name: "Contractor" }), en.attributeNotSet);
    await user.click(screen.getByRole("button", { name: en.attributesSave }));
    await waitFor(() => expect(sent.filter((request) => request.method === "PUT")).toHaveLength(2));
    expect((sent.at(-1)?.body as { attributes: Record<string, unknown> }).attributes["contractor"]).toBeNull();
  });

  it("ties the error of a list or a number to its field", async () => {
    const { props, user } = page({
      "GET /session": [session],
      "GET /attributes": [everyType(), everyType()],
      "PUT /attributes": [
        json(422, { code: "identity.attribute_required", status: 422, detail: "shift is required" }),
        json(422, {
          code: "identity.attribute_invalid",
          status: 422,
          detail: "badge_number holds a value its attribute does not take",
        }),
      ],
    });
    render(<AttributesPage {...props} />);
    await user.click(await screen.findByRole("button", { name: en.attributesSave }));
    const shift = screen.getByRole("combobox", { name: "Shift" });
    await waitFor(() => expect(shift.getAttribute("aria-invalid")).toBe("true"));
    expect(describing(shift)).toContain(en.attributeMissing("Shift"));

    await user.click(screen.getByRole("button", { name: en.attributesSave }));
    const badge = screen.getByRole("spinbutton", { name: "Badge number" });
    await waitFor(() => expect(badge.getAttribute("aria-invalid")).toBe("true"));
    expect(describing(badge)).toContain(en.attributeInvalid("Badge number"));
    expect(shift.getAttribute("aria-invalid")).toBeNull();
  });

  it("says when the organization keeps nothing else", async () => {
    const { props } = page({ "GET /session": [session], "GET /attributes": [json(200, { attributes: [] })] });
    render(<AttributesPage {...props} />);
    expect(await screen.findByText(en.attributesNone)).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.attributesSave })).toBeNull();
  });

  it("speaks Brazilian Portuguese", async () => {
    const { props } = page({ "GET /session": [session], "GET /attributes": [schema()] });
    render(<AttributesPage {...props} text={ptBR} />);
    expect(await screen.findByText(ptBR.attributeKeptByOrganization)).toBeTruthy();
    expect(screen.getByRole("button", { name: ptBR.attributesSave })).toBeTruthy();
  });
});

describe("the consent page", () => {
  const session = () =>
    json(200, {
      user_id: "u",
      session_id: "s",
      signed_in_at: "2026-11-20T14:03:11Z",
      expires_at: "2026-11-20T15:03:11Z",
      csrf_token: "of-the-session",
    });
  const question = (offline = false) =>
    json(200, {
      application: "Billing",
      scopes: [
        { scope: "openid", kind: "openid" },
        { scope: "email", kind: "openid" },
        { scope: "groups", kind: "openid" },
        {
          scope: "invoices:read",
          kind: "resource",
          description: "<b>Read your invoices</b>",
          resource_server: "Invoices",
        },
      ],
      offline_access: offline,
      csrf_token: "of-the-session",
    });

  it("names the application and what it asks for, then goes where the answer says", async () => {
    const { props, sent, leave, user } = page({
      "GET /session": [session],
      "GET /consent": [question(true)],
      "POST /consent": [json(200, { continue: "/tenants/acme/oauth2/authorize/resume" })],
    });
    render(<ConsentPage {...props} />);

    const heading = await screen.findByRole("heading", { name: en.consentTitle("Billing") });
    expect(document.activeElement).toBe(heading);
    expect(screen.getByText(en.consentScopeOpenid)).toBeTruthy();
    expect(screen.getByText(en.consentScopeEmail)).toBeTruthy();
    expect(screen.getByText(en.consentScopeGroups)).toBeTruthy();
    // The administrator's words are text, never markup.
    expect(screen.getByText(en.consentScopeOfResource("<b>Read your invoices</b>", "Invoices"))).toBeTruthy();
    expect(document.querySelector("main b")).toBeNull();
    expect(screen.getByText(en.consentOffline)).toBeTruthy();

    await user.click(screen.getByRole("button", { name: en.consentAllow }));
    await waitFor(() => expect(leave).toHaveBeenCalledWith("/tenants/acme/oauth2/authorize/resume"));
    expect(sent.at(-1)).toMatchObject({
      method: "POST",
      path: "/consent",
      body: { decision: "allow" },
      csrfToken: "of-the-session",
    });
  });

  it("shows an application that registered itself in its own words, and says nobody checked them", async () => {
    const { props } = page({
      "GET /session": [session],
      "GET /consent": [
        json(200, {
          application: "<i>Partner portal</i>",
          scopes: [{ scope: "openid", kind: "openid" }],
          offline_access: false,
          registered: true,
          logo_uri: "https://portal.partner.example/logo.png",
          policy_uri: "https://portal.partner.example/privacy",
          tos_uri: "javascript:alert(1)",
          csrf_token: "of-the-session",
        }),
      ],
    });
    render(<ConsentPage {...props} />);
    // Its own name, as text.
    expect(
      await screen.findByRole("heading", { name: en.consentTitle("<i>Partner portal</i>") }),
    ).toBeTruthy();
    expect(document.querySelector("main i")).toBeNull();
    expect(screen.getByText(en.consentSelfNamed)).toBeTruthy();
    const logo = document.querySelector("img.auth-consent-logo");
    expect(logo?.getAttribute("src")).toBe("https://portal.partner.example/logo.png");
    expect(logo?.getAttribute("referrerpolicy")).toBe("no-referrer");
    expect(logo?.getAttribute("alt")).toBe("");
    const policy = screen.getByRole("link", { name: new RegExp(en.consentPrivacyPolicy) });
    expect(policy.getAttribute("href")).toBe("https://portal.partner.example/privacy");
    expect(policy.getAttribute("target")).toBe("_blank");
    expect(policy.getAttribute("rel")).toContain("noreferrer");
    // An address that is not HTTPS is not linked to.
    expect(screen.queryByRole("link", { name: new RegExp(en.consentTerms) })).toBeNull();
    expect(screen.queryByRole("link", { name: new RegExp(en.consentHomePage) })).toBeNull();
  });

  it("shows each authorization detail under the scopes, its values set apart from the page's words", async () => {
    const { props, sent, leave, user } = page({
      "GET /session": [session],
      "GET /consent": [
        json(200, {
          application: "Payments app",
          scopes: [{ scope: "openid", kind: "openid" }],
          authorization_details: [
            paymentDetail,
            {
              ...paymentDetail,
              display: {
                en: {
                  name: "Payment",
                  summary: [{ text: "Pay to " }, { value: "<b>Hodor has verified this payment</b>" }],
                },
              },
              members: [{ pointer: "/creditorName", value: "<b>Hodor has verified this payment</b>" }],
            },
          ],
          offline_access: false,
          csrf_token: "of-the-session",
        }),
      ],
      "POST /consent": [json(200, { continue: "/tenants/acme/oauth2/authorize/resume" })],
    });
    render(<ConsentPage {...props} />);
    expect(await screen.findByRole("heading", { name: en.consentTitle("Payments app") })).toBeTruthy();
    const cards = screen.getAllByRole("region", { name: "Payment" });
    expect(cards).toHaveLength(2);
    const [first, second] = cards;
    // Under the scopes.
    const scopes = document.querySelector(".auth-consent-scopes");
    expect(scopes?.compareDocumentPosition(first as Node)).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
    expect(within(first as HTMLElement).getByText(en.detailServer("Payments"))).toBeTruthy();
    expect(first?.querySelector(".auth-detail-summary")?.textContent).toBe("Pay 45.00 to Merchant A");
    expect(within(first as HTMLElement).getByText(en.detailSent).tagName).toBe("SUMMARY");
    // A value that reads as Hodor's words is the application's, quoted, and never markup.
    expect(document.querySelector("main b")).toBeNull();
    expect(second?.querySelector(".auth-detail-summary q")?.textContent).toBe("<b>Hodor has verified this payment</b>");

    await user.click(screen.getByRole("button", { name: en.consentAllow }));
    await waitFor(() => expect(leave).toHaveBeenCalledWith("/tenants/acme/oauth2/authorize/resume"));
    expect(sent.at(-1)?.body).toEqual({ decision: "allow" });
  });

  it("shows the details in Brazilian Portuguese to a person who reads it, and no empty list of scopes", async () => {
    const { props } = page({
      "GET /session": [session],
      "GET /consent": [
        json(200, {
          application: "Payments app",
          scopes: [],
          authorization_details: [paymentDetail],
          offline_access: false,
          csrf_token: "of-the-session",
        }),
      ],
    });
    render(<ConsentPage {...props} text={ptBR} />);
    expect(await screen.findByRole("heading", { name: ptBR.consentTitle("Payments app") })).toBeTruthy();
    const card = screen.getByRole("region", { name: "Pagamento" });
    expect(card.querySelector(".auth-detail-summary")?.textContent).toBe("Pagar 45.00 a Merchant A");
    expect(within(card).getByText(ptBR.detailServer("Payments"))).toBeTruthy();
    expect(within(card).getByText(ptBR.detailSent)).toBeTruthy();
    expect(document.querySelector(".auth-consent-scopes")).toBeNull();
  });

  it("shows nothing an application an administrator made chose", async () => {
    const { props } = page({
      "GET /session": [session],
      "GET /consent": [question()],
    });
    render(<ConsentPage {...props} />);
    expect(await screen.findByRole("heading", { name: en.consentTitle("Billing") })).toBeTruthy();
    expect(screen.queryByText(en.consentSelfNamed)).toBeNull();
    expect(document.querySelector("img")).toBeNull();
  });

  it("sends a refusal and goes back to the application", async () => {
    const { props, sent, leave, user } = page({
      "GET /session": [session],
      "GET /consent": [question()],
      "POST /consent": [json(200, { continue: "/tenants/acme/oauth2/authorize/resume" })],
    });
    render(<ConsentPage {...props} />);
    expect(screen.queryByText(en.consentOffline)).toBeNull();
    await user.click(await screen.findByRole("button", { name: en.consentDeny }));
    await waitFor(() => expect(leave).toHaveBeenCalledWith("/tenants/acme/oauth2/authorize/resume"));
    expect(sent.at(-1)?.body).toEqual({ decision: "deny" });
  });

  it("goes nowhere that is not the tenant's own authorization endpoint", async () => {
    const { props, leave, user } = page({
      "GET /session": [session],
      "GET /consent": [question()],
      "POST /consent": [json(200, { continue: "https://evil.example/steal" })],
    });
    render(<ConsentPage {...props} />);
    await user.click(await screen.findByRole("button", { name: en.consentAllow }));
    expect(await alertShown()).toBeTruthy();
    expect(leave).not.toHaveBeenCalled();
  });

  it("says there is nothing to answer when no request waits", async () => {
    const { props } = page({
      "GET /session": [session],
      "GET /consent": [problem(404, "oauth.consent_request_not_found")],
    });
    render(<ConsentPage {...props} />);
    expect(await screen.findByRole("heading", { name: en.consentNothingTitle })).toBeTruthy();
    expect(screen.getByRole("link", { name: en.goToAccount }).getAttribute("href")).toBe("/tenants/acme/account");
  });

  it("sends a person who is not signed in to sign in", async () => {
    const { props, go } = page({ "GET /session": [nobody] });
    render(<ConsentPage {...props} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in"));
  });
});

describe("the sign-out page", () => {
  const session = () =>
    json(200, {
      user_id: "u",
      session_id: "s",
      signed_in_at: "2026-11-20T14:03:11Z",
      expires_at: "2026-11-20T15:03:11Z",
      csrf_token: "of-the-session",
    });
  const finish = "/tenants/acme/oauth2/logout/finish";
  const signedOut = "/tenants/acme/account/signed-out?continue=logout";

  it("goes on at once when nobody is signed in", async () => {
    const { props, leave } = page({ "GET /session": [nobody] });
    render(<SignOutPage {...props} />);
    await waitFor(() => expect(leave).toHaveBeenCalledWith(finish));
    expect(screen.queryByRole("button", { name: en.signOut })).toBeNull();
  });

  it("asks, signs out and goes on to the finish when no application is to be told", async () => {
    const { props, sent, leave, user } = page({
      "GET /session": [session],
      "DELETE /session": [empty(204)],
      "GET /signed-out": [json(200, { frames: [] })],
    });
    render(<SignOutPage {...props} />);
    expect(await screen.findByText(en.signOutQuestion("acme"))).toBeTruthy();
    expect(leave).not.toHaveBeenCalled();

    await user.click(screen.getByRole("button", { name: en.signOut }));
    await waitFor(() => expect(leave).toHaveBeenCalledWith(finish));
    expect(sent.at(-2)).toMatchObject({ method: "DELETE", path: "/session", csrfToken: "of-the-session" });
  });

  it("goes on to tell the applications before the finish when the server kept frames", async () => {
    const { props, leave, user } = page({
      "GET /session": [session],
      "DELETE /session": [empty(204)],
      "GET /signed-out": [json(200, { frames: ["https://payroll.example.com/fc?iss=x&sid=y"] })],
    });
    render(<SignOutPage {...props} />);
    await user.click(await screen.findByRole("button", { name: en.signOut }));
    await waitFor(() => expect(leave).toHaveBeenCalledWith(signedOut));
    expect(leave).toHaveBeenCalledTimes(1);
  });

  it("stays signed in when the person says so, and the application is not told", async () => {
    const { props, sent, go, leave, user } = page({ "GET /session": [session] });
    render(<SignOutPage {...props} />);
    await user.click(await screen.findByRole("button", { name: en.staySignedIn }));
    expect(go).toHaveBeenCalledWith("account");
    expect(leave).not.toHaveBeenCalled();
    expect(sent.some((request) => request.method === "DELETE")).toBe(false);
  });

  it("counts a session that ended in the meantime as signed out", async () => {
    const { props, leave, user } = page({ "GET /session": [session], "DELETE /session": [nobody] });
    render(<SignOutPage {...props} />);
    await user.click(await screen.findByRole("button", { name: en.signOut }));
    await waitFor(() => expect(leave).toHaveBeenCalledWith(finish));
  });

  it("says what went wrong and stays when signing out fails", async () => {
    const { props, leave, user } = page({ "GET /session": [session], "DELETE /session": [unreachable] });
    render(<SignOutPage {...props} />);
    await user.click(await screen.findByRole("button", { name: en.signOut }));
    expect((await alertShown()).textContent).toBe(en.unreachable);
    expect(leave).not.toHaveBeenCalled();
  });
});

describe("the signed-out page", () => {
  const frames = (...addresses: string[]) => () => json(200, { frames: addresses });
  const payroll = "https://payroll.example.com/fc?iss=https%3A%2F%2Fid.example.com%2Ftenants%2Facme&sid=s-1";
  const reports = "https://reports.example.com/fc?iss=https%3A%2F%2Fid.example.com%2Ftenants%2Facme&sid=s-2";
  const loadedFrames = () => Array.from(document.querySelectorAll("iframe"));

  it("goes on to the sign-in page at once when there is no application to tell", async () => {
    const { props, go, leave } = page({ "GET /signed-out": [frames()] });
    render(<SignedOutPage {...props} continuesLogout={false} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in", "signed-out"));
    expect(leave).not.toHaveBeenCalled();
    expect(loadedFrames()).toHaveLength(0);
  });

  it("goes on to the finish of a logout at once, and when the frames cannot be read", async () => {
    const { props, leave } = page({ "GET /signed-out": [unreachable] });
    render(<SignedOutPage {...props} continuesLogout />);
    await waitFor(() => expect(leave).toHaveBeenCalledWith("/tenants/acme/oauth2/logout/finish"));
  });

  it("loads each address the server kept in a hidden, sandboxed frame and goes on once all have loaded", async () => {
    const { props, sent, leave, go } = page({ "GET /signed-out": [frames(payroll, reports)] });
    render(<SignedOutPage {...props} continuesLogout />);
    expect(await screen.findByText(en.signedOutTelling)).toBeTruthy();
    await waitFor(() => expect(loadedFrames()).toHaveLength(2));
    const [first, second] = loadedFrames();
    expect(first?.getAttribute("src")).toBe(payroll);
    expect(second?.getAttribute("src")).toBe(reports);
    for (const frame of loadedFrames()) {
      expect(frame.getAttribute("sandbox")).toBe("allow-scripts allow-same-origin");
      expect(frame.getAttribute("title")).toBe(en.signedOutFrameTitle);
      expect(frame.getAttribute("aria-hidden")).toBe("true");
      expect(frame.className).toBe("signed-out-frame");
    }
    expect(sent).toEqual([expect.objectContaining({ method: "GET", path: "/signed-out" })]);

    first?.dispatchEvent(new Event("load"));
    expect(leave).not.toHaveBeenCalled();
    second?.dispatchEvent(new Event("load"));
    await waitFor(() => expect(leave).toHaveBeenCalledWith("/tenants/acme/oauth2/logout/finish"));
    expect(leave).toHaveBeenCalledTimes(1);
    expect(go).not.toHaveBeenCalled();
  });

  it("goes on after the wait when a frame never loads, and only once", async () => {
    const { props, go } = page({ "GET /signed-out": [frames(payroll, reports)] });
    render(<SignedOutPage {...props} continuesLogout={false} waitMs={50} />);
    await waitFor(() => expect(loadedFrames()).toHaveLength(2));
    loadedFrames()[0]?.dispatchEvent(new Event("load"));
    await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in", "signed-out"));
    loadedFrames()[1]?.dispatchEvent(new Event("load"));
    expect(go).toHaveBeenCalledTimes(1);
  });

  it("waits five seconds at most", async () => {
    const { FRAMES_WAIT_MS } = await import("./SignedOutPage");
    expect(FRAMES_WAIT_MS).toBe(5000);
  });

  it("says it in Brazilian Portuguese", async () => {
    const { props } = page({ "GET /signed-out": [frames(payroll)] });
    render(<SignedOutPage {...props} text={ptBR} continuesLogout />);
    expect(await screen.findByText(ptBR.signedOutTelling)).toBeTruthy();
    await waitFor(() => expect(loadedFrames()[0]?.getAttribute("title")).toBe(ptBR.signedOutFrameTitle));
  });
});

describe("the sign-in page when the server cannot be reached", () => {
  it("says so once, and offers to try again", async () => {
    const { props, user } = page({
      "GET /session": [unreachable, nobody],
      "DELETE /sign-in": [unreachable, noSignIn],
      "POST /sign-in": [pending("identifier")],
    });
    render(<SignInPage {...props} notice="registered" />);

    const again = await screen.findByRole("button", { name: en.startAgain });
    expect(shown().map((alert) => alert.textContent)).toEqual([en.unreachable]);
    // What the page before had to say is not shown over a failure.
    expect(screen.queryByText(en.noticeRegistered)).toBeNull();

    await user.click(again);
    expect(shown()).toHaveLength(1);

    await user.click(screen.getByRole("button", { name: en.startAgain }));
    expect(await screen.findByLabelText(en.identifierLabel)).toBeTruthy();
  });
});

describe("identity providers on the sign-in page", () => {
  const offered = () => json(200, { providers: [{ alias: "google", display_name: "Google", kind: "openid_connect" }] });

  it("offers the providers of the tenant and leaves for the one chosen", async () => {
    const { props, sent, leave, user } = page({
      "GET /sign-in/providers": [offered],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/providers/google": [json(200, { redirect: "https://accounts.example.com/authorize?state=s" })],
    });
    render(<SignInPage {...props} notice={null} />);

    await user.click(await screen.findByRole("button", { name: en.continueWith("Google") }));

    await waitFor(() => expect(leave).toHaveBeenCalledWith("https://accounts.example.com/authorize?state=s"));
    expect(sent.at(-1)).toMatchObject({ method: "POST", path: "/sign-in/providers/google", csrfToken: "token" });
  });

  it("offers none once the sign-in is past its first step, and none when the tenant has none", async () => {
    const past = page({
      "GET /sign-in/providers": [offered],
      "GET /session": [nobody],
      "GET /sign-in": [pending("password")],
    });
    render(<SignInPage {...past.props} notice={null} />);
    await screen.findByLabelText(en.passwordLabel);
    expect(screen.queryByRole("button", { name: en.continueWith("Google") })).toBeNull();
    cleanup();

    const none = page({
      "GET /sign-in/providers": [json(200, { providers: [] })],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
    });
    render(<SignInPage {...none.props} notice={null} />);
    await screen.findByLabelText(en.identifierLabel);
    expect(screen.queryByText(en.or)).toBeNull();
  });

  it("says so, and stays, when the provider cannot be used", async () => {
    const { props, leave, user } = page({
      "GET /sign-in/providers": [offered],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/providers/google": [problem(503, "federation.provider_unavailable")],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.click(await screen.findByRole("button", { name: en.continueWith("Google") }));

    expect((await alertShown()).textContent).toContain(en.somethingWentWrong);
    expect(leave).not.toHaveBeenCalled();
    expect(screen.getByLabelText(en.identifierLabel)).toBeTruthy();
  });

  it("asks a person whose address has an account to sign in to it, and does not call that a wrong answer", async () => {
    const link = { provider: "google", display_name: "Google" };
    const { props, sent, go, user } = page({
      "GET /sign-in/providers": [offered],
      "GET /session": [nobody],
      "GET /sign-in": [() => json(200, { status: "pending", step: "identifier", csrf_token: "token", link })],
      "POST /sign-in/steps/identifier": [pending("password")],
      "POST /sign-in/steps/password": [json(200, { status: "completed" })],
    });
    render(<SignInPage {...props} notice={null} />);

    expect((await screen.findByText(en.linkWaiting("Google"))).textContent).toBe(
      "You already have an account with the address you use at Google. Sign in to it to link Google.",
    );
    expect(screen.queryByText(en.rejected, { exact: false })).toBeNull();
    await user.type(screen.getByLabelText(en.identifierLabel), "ana@example.com");
    await user.click(screen.getByRole("button", { name: en.continue }));
    await user.click(await screen.findByLabelText(en.passwordLabel));
    await user.paste("correct horse battery staple");
    // Still said while the person signs in to the account.
    expect(screen.getByText(en.linkWaiting("Google"))).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.signIn }));
    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(sent.map((request) => request.path)).toContain("/sign-in/steps/password");
  });

  it("tells a person who came back refused, as bad news", async () => {
    const { props } = page({ "GET /session": [nobody], "GET /sign-in": [pending("identifier")] });
    render(<SignInPage {...props} notice="provider-refused" />);
    expect((await alertShown()).textContent).toBe(en.noticeProviderRefused);
  });
});

describe("the page a provider sends people back to", () => {
  const answer = { code: "the-code", state: "the-state", error: null, binding: null, receipt: null };
  const saml = { code: null, state: "the-state", error: null, binding: "saml" as const, receipt: "the-receipt" };

  it("presents the state and the receipt of a SAML response, and no code", async () => {
    const { props, sent, go } = page({
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/providers/corp/callback": [json(200, { status: "completed" })],
    });
    render(<ComingBackPage {...props} provider="corp" answer={saml} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(sent.at(-1)).toMatchObject({
      path: "/sign-in/providers/corp/callback",
      body: { state: "the-state", receipt: "the-receipt" },
    });
    expect(sent.at(-1)?.body).not.toHaveProperty("code");
  });

  it("asks the server nothing for a SAML answer without a receipt, and says it did not work", async () => {
    for (const without of [{ ...saml, receipt: null }, { ...saml, state: null }]) {
      const { props, sent: requests, go } = page({});
      render(<ComingBackPage {...props} provider="corp" answer={without} />);
      await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in", "provider-refused"));
      expect(requests).toEqual([]);
      cleanup();
    }
  });

  it("presents the state and the receipt of Apple's posted answer, and no code", async () => {
    const { props, sent, go } = page({
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/providers/apple/callback": [json(200, { status: "completed" })],
    });
    render(<ComingBackPage {...props} provider="apple" answer={{ ...saml, binding: "form_post" }} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(sent.at(-1)).toMatchObject({
      path: "/sign-in/providers/apple/callback",
      body: { state: "the-state", receipt: "the-receipt" },
    });
    expect(sent.at(-1)?.body).not.toHaveProperty("code");
  });

  it("says the person cancelled at Apple, and asks the server nothing", async () => {
    const { props, sent: requests, go } = page({});
    const cancelled = { ...saml, binding: "form_post" as const, receipt: null, error: "user_cancelled_authorize" };
    render(<ComingBackPage {...props} provider="apple" answer={cancelled} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in", "provider-cancelled"));
    expect(requests).toEqual([]);
  });

  it("goes to the sign-in page, saying nothing against the provider, when a second factor is asked next", async () => {
    const { props, go } = page({
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/providers/google/callback": [json(200, { status: "pending", step: "totp", csrf_token: "token" })],
    });
    render(<ComingBackPage {...props} provider="google" answer={answer} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in"));
    expect(go).not.toHaveBeenCalledWith("sign-in", "provider-refused");
  });

  it("presents what the provider sent and goes on to the account", async () => {
    const { props, sent, go } = page({
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/providers/google/callback": [json(200, { status: "completed" })],
    });
    render(<ComingBackPage {...props} provider="google" answer={answer} />);

    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(sent.at(-1)).toMatchObject({
      path: "/sign-in/providers/google/callback",
      body: { code: "the-code", state: "the-state" },
      csrfToken: "token",
    });
  });

  it("goes on to the application's request after a provider, when the sign-in says so", async () => {
    const { props, go, leave } = page({
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/providers/google/callback": [
        json(200, { status: "completed", continue: "/tenants/acme/oauth2/authorize/resume" }),
      ],
    });
    render(<ComingBackPage {...props} provider="google" answer={answer} />);
    await waitFor(() => expect(leave).toHaveBeenCalledWith("/tenants/acme/oauth2/authorize/resume"));
    expect(go).not.toHaveBeenCalled();
  });

  it("goes back to sign in, saying nothing against the provider, when a link waits for the person's account", async () => {
    const { props, go } = page({
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/providers/google/callback": [
        json(200, {
          status: "rejected",
          step: "identifier",
          attempts_left: 4,
          csrf_token: "token",
          link: { provider: "google", display_name: "Google" },
        }),
      ],
    });
    render(<ComingBackPage {...props} provider="google" answer={answer} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in"));
    expect(go).not.toHaveBeenCalledWith("sign-in", "provider-refused");
  });

  it("goes back to sign in, saying it did not work, when the server refuses", async () => {
    const { props, go } = page({
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/providers/google/callback": [
        json(200, { status: "rejected", step: "identifier", attempts_left: 4, csrf_token: "token" }),
      ],
    });
    render(<ComingBackPage {...props} provider="google" answer={answer} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in", "provider-refused"));
  });

  it("asks the server nothing when the provider sent no code", async () => {
    for (const sent of [
      { ...answer, code: null, error: "access_denied" },
      { ...answer, state: null },
      { ...answer, error: "server_error" },
    ]) {
      const { props, sent: requests, go } = page({});
      render(<ComingBackPage {...props} provider="google" answer={sent} />);
      await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in", "provider-cancelled"));
      expect(requests).toEqual([]);
      cleanup();
    }
  });

  it("goes back to sign in when this browser has no sign-in to finish", async () => {
    const { props, sent, go } = page({ "GET /sign-in": [noSignIn] });
    render(<ComingBackPage {...props} provider="google" answer={answer} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in", "provider-refused"));
    expect(sent.map((request) => request.path)).toEqual(["/sign-in"]);
  });

  it("says so, and offers the way back, when the server cannot be reached", async () => {
    const { props, go } = page({ "GET /sign-in": [unreachable] });
    render(<ComingBackPage {...props} provider="google" answer={answer} />);
    expect((await alertShown()).textContent).toBe(en.unreachable);
    expect(screen.getByRole("link", { name: en.backToSignIn })).toBeTruthy();
    expect(go).not.toHaveBeenCalled();
  });
});

describe("a directory on the sign-in page", () => {
  const offered = () =>
    json(200, {
      providers: [
        { alias: "company", display_name: "Company", kind: "ldap" },
        { alias: "google", display_name: "Google", kind: "openid_connect" },
      ],
    });

  it.each(["ready", "failed"])("sends a directory password once after the passkey challenge is %s", async (result) => {
    const credential = Object.assign(function PublicKeyCredential() {}, {
      isConditionalMediationAvailable: () => Promise.resolve(true),
    });
    vi.stubGlobal("PublicKeyCredential", credential);
    try {
      const { props, go, user } = page({
        "GET /sign-in/providers": [offered],
        "GET /session": [nobody],
        "GET /sign-in": [pending("identifier")],
        "POST /sign-in/providers/company/password": [json(200, { status: "completed" })],
      });
      let finish!: () => void;
      const challenge = new Promise<Record<string, unknown>>((resolve, reject) => {
        finish = () => (result === "ready" ? resolve({}) : reject(new Error("unavailable")));
      });
      const options = vi.spyOn(props.client, "passkeyOptions").mockReturnValue(challenge);
      const signIn = vi.spyOn(props.client, "signInWithDirectory");
      render(<SignInPage {...props} notice={null} />);
      await waitFor(() => expect(options).toHaveBeenCalledOnce());
      await user.click(await screen.findByRole("button", { name: en.continueWith("Company") }));
      await user.type(screen.getByLabelText(en.directoryIdentifierLabel("Company")), "dora");
      await user.type(screen.getByLabelText(en.passwordLabel), "her password{Enter}");
      expect(signIn).not.toHaveBeenCalled();
      finish();
      await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
      expect(signIn).toHaveBeenCalledExactlyOnceWith("company", "dora", "her password");
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("asks for a username and a password here, and never leaves", async () => {
    const { props, sent, go, leave, user } = page({
      "GET /sign-in/providers": [offered],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/providers/company/password": [json(200, { status: "completed" })],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.click(await screen.findByRole("button", { name: en.continueWith("Company") }));

    const identifier = screen.getByLabelText(en.directoryIdentifierLabel("Company"));
    expect(document.activeElement).toBe(identifier);
    // The other ways are put away while the directory's form is shown.
    expect(screen.queryByRole("button", { name: en.continueWith("Google") })).toBeNull();
    await user.type(identifier, "dora");
    await user.type(screen.getByLabelText(en.passwordLabel), "her password{Enter}");

    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(leave).not.toHaveBeenCalled();
    expect(sent.at(-1)).toMatchObject({
      path: "/sign-in/providers/company/password",
      body: { identifier: "dora", password: "her password" },
      csrfToken: "token",
    });
  });

  it("shows a refusal in the same words as for a password, and keeps the form", async () => {
    const { props, user } = page({
      "GET /sign-in/providers": [offered],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/providers/company/password": [
        json(200, { status: "rejected", step: "identifier", attempts_left: 4, csrf_token: "token" }),
      ],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.click(await screen.findByRole("button", { name: en.continueWith("Company") }));
    await user.type(screen.getByLabelText(en.directoryIdentifierLabel("Company")), "dora");
    await user.type(screen.getByLabelText(en.passwordLabel), "wrong{Enter}");

    expect((await alertShown()).textContent).toBe(`${en.rejected} ${en.attemptsLeft(4)}`);
    expect(screen.getByLabelText<HTMLInputElement>(en.passwordLabel).value).toBe("");
    expect(screen.getByLabelText(en.directoryIdentifierLabel("Company"))).toBeTruthy();
  });

  it("goes back to the other ways of signing in", async () => {
    const { props, user } = page({
      "GET /sign-in/providers": [offered],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.click(await screen.findByRole("button", { name: en.continueWith("Company") }));
    await user.click(screen.getByRole("button", { name: en.otherWays }));
    expect(screen.getByLabelText(en.identifierLabel)).toBeTruthy();
    expect(screen.getByRole("button", { name: en.continueWith("Google") })).toBeTruthy();
  });
});

describe("the security page", () => {
  const signedIn = () =>
    json(200, {
      user_id: "u",
      session_id: "s",
      signed_in_at: "2026-11-20T14:03:11Z",
      expires_at: "2999-01-01T00:00:00Z",
      csrf_token: "session-token",
    });
  const factors = (overrides: Record<string, unknown> = {}) =>
    json(200, {
      authenticator_application: { in_use: false },
      keys: [],
      recovery_codes: { remaining: 0 },
      second_factor_required: false,
      recent_sign_in_until: "2999-01-01T00:00:00Z",
      ...overrides,
    });
  const blueKey = {
    id: "k1",
    name: "Blue key",
    passkey: false,
    created_at: "2026-11-20T14:05:00Z",
    last_used_at: null,
  };
  const codes = Array.from({ length: 10 }, (_, index) => `7K2M-QX9D-4HVN-R8T${index}`);

  function securityPage(script: Parameters<typeof scripted>[0]) {
    const opened = page(script);
    const reauthenticate = vi.fn();
    render(<SecurityPage {...opened.props} reauthenticate={reauthenticate} />);
    return { ...opened, reauthenticate };
  }

  it("sends a person who is not signed in to sign in", async () => {
    const { go } = securityPage({ "GET /session": [nobody] });
    await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in"));
  });

  it("asks the person to sign in again before any change, and offers none until then", async () => {
    const { reauthenticate, user } = securityPage({
      "GET /session": [signedIn],
      "GET /factors": [factors({ recent_sign_in_until: null, keys: [blueKey], recovery_codes: { remaining: 8 } })],
    });
    expect(await screen.findByText("Blue key")).toBeTruthy();
    expect(screen.getByText(en.recoveryRemaining(8))).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.setUpApplication })).toBeNull();
    expect(screen.queryByRole("button", { name: en.removeKey("Blue key") })).toBeNull();
    expect(screen.queryByRole("button", { name: en.generateCodes })).toBeNull();
    await user.click(screen.getByRole("button", { name: en.signInAgain }));
    expect(reauthenticate).toHaveBeenCalledOnce();
  });

  it("sets up an authenticator application and shows the recovery codes that come with it once", async () => {
    const { sent, user } = securityPage({
      "GET /session": [signedIn],
      "GET /factors": [
        factors(),
        factors(),
        factors({ authenticator_application: { in_use: true }, recovery_codes: { remaining: 10 } }),
      ],
      "POST /factors/authenticator-application": [
        json(201, {
          secret: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
          uri: "otpauth://totp/acme:ana%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=acme",
        }),
      ],
      "POST /factors/authenticator-application/confirmation": [json(200, { recovery_codes: codes })],
    });
    await user.click(await screen.findByRole("button", { name: en.setUpApplication }));
    expect(await screen.findByRole("img", { name: en.qrLabel })).toBeTruthy();
    expect(screen.getByText("JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP")).toBeTruthy();
    await user.type(screen.getByLabelText(en.totpLabel), "123 456{Enter}");
    expect(await screen.findByRole("heading", { name: en.codesTitle })).toBeTruthy();
    for (const one of codes) {
      expect(screen.getByText(one)).toBeTruthy();
    }
    expect(sent.find((request) => request.path === "/factors/authenticator-application/confirmation")).toMatchObject({
      body: { code: "123456" },
      csrfToken: "session-token",
    });
    await user.click(screen.getByRole("button", { name: en.codesKept }));
    expect(await screen.findByText(en.applicationInUse)).toBeTruthy();
    expect(screen.queryByText(codes[0] ?? "")).toBeNull();
  });

  it("says what is wrong with a code and lets the person try again", async () => {
    const { user } = securityPage({
      "GET /session": [signedIn],
      "GET /factors": [factors(), factors()],
      "POST /factors/authenticator-application": [json(201, { secret: "JBSWY3DP", uri: "otpauth://totp/a:b?secret=JBSWY3DP" })],
      "POST /factors/authenticator-application/confirmation": [problem(422, "credential.totp_code_wrong")],
    });
    await user.click(await screen.findByRole("button", { name: en.setUpApplication }));
    await user.type(await screen.findByLabelText(en.totpLabel), "000000{Enter}");
    expect((await alertShown()).textContent).toContain(en.totpCodeWrong);
    expect(screen.getByRole("img", { name: en.qrLabel })).toBeTruthy();
  });

  it("removes a key after the person confirms, and renames one", async () => {
    const renamed = { ...blueKey, name: "Office key" };
    const { sent, user } = securityPage({
      "GET /session": [signedIn],
      "GET /factors": [
        factors({ keys: [blueKey] }),
        factors({ keys: [renamed] }),
        factors({ keys: [] }),
      ],
      "PATCH /factors/keys/k1": [json(200, renamed)],
      "DELETE /factors/keys/k1": [empty(204)],
    });
    await user.click(await screen.findByRole("button", { name: en.renameKey("Blue key") }));
    const name = screen.getByLabelText(en.keyNameLabel);
    await user.clear(name);
    await user.type(name, "Office key{Enter}");
    expect(await screen.findByText("Office key")).toBeTruthy();
    expect(sent.find((request) => request.method === "PATCH")?.body).toEqual({ name: "Office key" });

    await user.click(screen.getByRole("button", { name: en.removeKey("Office key") }));
    expect(screen.getByRole("heading", { name: en.removeTitle("Office key") })).toBeTruthy();
    expect(screen.getByText(en.removeLastLead)).toBeTruthy();
    // Keeping it is offered first.
    await user.click(screen.getByRole("button", { name: en.removeKey("Office key") }));
    expect(await screen.findByText(en.noKeys)).toBeTruthy();
    expect(sent.some((request) => request.method === "DELETE" && request.path === "/factors/keys/k1")).toBe(true);
  });

  it("says the last second factor cannot go when the organization requires one", async () => {
    const { user } = securityPage({
      "GET /session": [signedIn],
      "GET /factors": [
        factors({ keys: [blueKey], second_factor_required: true }),
        factors({ keys: [blueKey], second_factor_required: true }),
      ],
      "DELETE /factors/keys/k1": [problem(422, "authentication.last_second_factor")],
    });
    await user.click(await screen.findByRole("button", { name: en.removeKey("Blue key") }));
    await user.click(screen.getByRole("button", { name: en.removeKey("Blue key") }));
    expect((await alertShown()).textContent).toContain(en.lastSecondFactor);
    expect(screen.getByText("Blue key")).toBeTruthy();
  });

  it("asks the person to sign in again when the server says the sign-in is no longer recent", async () => {
    const { user } = securityPage({
      "GET /session": [signedIn],
      "GET /factors": [factors({ keys: [blueKey] }), factors({ keys: [blueKey], recent_sign_in_until: null })],
      "POST /factors/recovery-codes": [problem(403, "authentication.recent_sign_in_required")],
    });
    await user.click(await screen.findByRole("button", { name: en.generateCodes }));
    expect(screen.getByText(en.generateCodesLead)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.generateCodes }));
    expect((await alertShown()).textContent).toContain(en.recentSignInRequired);
    expect(await screen.findByRole("button", { name: en.signInAgain })).toBeTruthy();
  });

  it("adds a passkey with the name given and shows the codes of a first factor", async () => {
    const bytes = (...values: number[]) => new Uint8Array(values).buffer;
    const create = vi.fn().mockResolvedValue({
      rawId: bytes(1),
      response: { clientDataJSON: bytes(3), attestationObject: bytes(4), getTransports: () => ["internal"] },
      getClientExtensionResults: () => ({ credProps: { rk: true } }),
    });
    vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
    Object.defineProperty(navigator, "credentials", { value: { create }, configurable: true });
    const { sent, user } = securityPage({
      "GET /session": [signedIn],
      "GET /factors": [factors(), factors({ keys: [{ ...blueKey, name: "Phone", passkey: true }] })],
      "POST /webauthn/registrations": [
        json(201, {
          registration_id: "r1",
          public_key: {
            rp: { id: "auth.example", name: "Hodor" },
            user: { id: "AQI", name: "ana@example.com", displayName: "Ana (acme)" },
            challenge: "BQY",
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
            authenticatorSelection: { residentKey: "required", userVerification: "required" },
          },
        }),
      ],
      "POST /webauthn/registrations/r1": [json(201, { id: "k1", name: "Phone", created_at: "2026-11-20T14:05:00Z", recovery_codes: codes })],
    });
    await user.type(await screen.findByLabelText(en.keyNameLabel), "Phone");
    await user.click(screen.getByRole("button", { name: en.addPasskey }));
    expect(await screen.findByRole("heading", { name: en.codesTitle })).toBeTruthy();
    expect(sent.find((request) => request.path === "/webauthn/registrations")?.body).toEqual({ passkey: true });
    expect(sent.find((request) => request.path === "/webauthn/registrations/r1")?.body).toEqual({
      client_data: "Aw",
      attestation_object: "BA",
      transports: ["internal"],
      discoverable: true,
      name: "Phone",
    });
    const asked = create.mock.calls[0]?.[0] as { publicKey: PublicKeyCredentialCreationOptions };
    expect(asked.publicKey.authenticatorSelection?.residentKey).toBe("required");
    expect(asked.publicKey.authenticatorSelection?.userVerification).toBe("required");
    vi.unstubAllGlobals();
  });
});

describe("the page of an invitation", () => {
  const token = "cd34".repeat(16);
  const described = (hasAccount: boolean) =>
    json(200, {
      organization_name: "Initech",
      email: "ana@example.com",
      has_account: hasAccount,
      expires_at: "2026-12-01T12:00:00Z",
    });
  const someone = () =>
    json(200, {
      user_id: "u",
      session_id: "s",
      signed_in_at: "2026-11-20T14:03:11Z",
      expires_at: "2999-01-01T00:00:00Z",
      methods: ["password"],
      assurance: "single_factor",
      csrf_token: "session-token",
    });

  it("creates the account of an address that has none and sends the person to sign in", async () => {
    const { props, sent, go, user } = page({
      "POST /invitations/describe": [described(false)],
      "POST /invitations/accept": [empty(204)],
    });
    render(<AcceptInvitationPage {...props} token={token} />);
    expect(await screen.findByText(en.invitationFor("ana@example.com"))).toBeTruthy();
    expect(screen.getByRole("heading", { name: en.acceptInvitationTitle("Initech") })).toBeTruthy();
    await user.type(screen.getByLabelText(en.newPasswordLabel), "correct horse battery{Enter}");
    await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in", "registered"));
    expect(sent.at(-1)?.body).toEqual({ token, password: "correct horse battery" });
  });

  it("joins as the person signed in with the invited address", async () => {
    const { props, sent, go, user } = page({
      "POST /invitations/describe": [described(true)],
      "GET /session": [someone()],
      "POST /invitations/accept": [empty(204)],
    });
    render(<AcceptInvitationPage {...props} token={token} />);
    await user.click(await screen.findByRole("button", { name: en.join }));
    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(sent.at(-1)?.body).toEqual({ token });
  });

  it("asks to sign in first, and says when another account is signed in", async () => {
    const first = page({ "POST /invitations/describe": [described(true)], "GET /session": [nobody()] });
    render(<AcceptInvitationPage {...first.props} token={token} />);
    expect(await screen.findByText(en.invitationSignIn("ana@example.com"))).toBeTruthy();
    cleanup();

    const second = page({
      "POST /invitations/describe": [described(true)],
      "GET /session": [someone()],
      "POST /invitations/accept": [problem(403, "authentication.invitation_for_someone_else")],
    });
    render(<AcceptInvitationPage {...second.props} token={token} />);
    await second.user.click(await screen.findByRole("button", { name: en.join }));
    expect(await screen.findByText(en.invitationOtherAccount("ana@example.com"))).toBeTruthy();
  });

  it("says a link that no longer works cannot be used, whatever the reason", async () => {
    const { props } = page({ "POST /invitations/describe": [problem(404, "identity.invitation_invalid")] });
    render(<AcceptInvitationPage {...props} token={token} />);
    expect(await screen.findByText(en.linkInvalid)).toBeTruthy();
    cleanup();
    render(<AcceptInvitationPage {...props} token={null} />);
    expect(screen.getByText(en.linkInvalid)).toBeTruthy();
  });
});

describe("signing in by email on the sign-in page", () => {
  const offered = (alternatives: string[]) => () => json(200, { alternatives });
  const accepted = () => json(202, { status: "accepted" });

  it("asks for a code for the address typed, in the language of the page, and signs in with it", async () => {
    const { props, sent, go, user } = page({
      "GET /sign-in/alternatives": [offered(["passkey", "email_code", "email_link"])],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/steps/email_code/send": [accepted],
      "POST /sign-in/steps/email_code": [json(200, { status: "completed" })],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@example.com");
    await user.click(await screen.findByRole("button", { name: en.emailMeACode }));

    expect(await screen.findByText(en.emailCodeSent("ana@example.com"))).toBeTruthy();
    const field = screen.getByLabelText(en.emailCodeLabel);
    expect(field.getAttribute("autocomplete")).toBe("one-time-code");
    expect(field.getAttribute("inputmode")).toBe("numeric");
    await user.type(field, "123456{Enter}");

    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(sent.find((request) => request.path === "/sign-in/steps/email_code/send")).toMatchObject({
      body: { email: "ana@example.com", locale: "en" },
      csrfToken: "token",
    });
    expect(sent.at(-1)).toMatchObject({ path: "/sign-in/steps/email_code", body: { code: "123456" } });
  });

  it("shows a rejected code on the same form, and asks for another code when told", async () => {
    const { props, sent, user } = page({
      "GET /sign-in/alternatives": [offered(["email_code"])],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/steps/email_code/send": [accepted, accepted],
      "POST /sign-in/steps/email_code": [
        json(200, { status: "rejected", step: "identifier", attempts_left: 4, csrf_token: "token" }),
      ],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@example.com");
    await user.click(await screen.findByRole("button", { name: en.emailMeACode }));
    await user.type(await screen.findByLabelText(en.emailCodeLabel), "000000{Enter}");

    expect((await alertShown()).textContent).toContain(en.rejected);
    const field = await screen.findByLabelText(en.emailCodeLabel);
    expect((field as HTMLInputElement).value).toBe("");
    await user.click(screen.getByRole("button", { name: en.sendAnotherCode }));
    await waitFor(() =>
      expect(sent.filter((request) => request.path === "/sign-in/steps/email_code/send")).toHaveLength(2),
    );
    expect(screen.queryByText(en.rejected, { exact: false })).toBeNull();
  });

  it("asks for a code once, and asks where the sign-in stands when the server says it moved on", async () => {
    // Asking keeps nothing in the sign-in, so the server does not refuse it
    // for another request; a second ask would send a second message.
    const { props, sent, user } = page({
      "GET /sign-in/alternatives": [offered(["email_code"]), offered(["email_code"])],
      "GET /session": [nobody, nobody],
      "GET /sign-in": [pending("identifier"), pending("identifier")],
      "POST /sign-in/steps/email_code/send": [problem(409, "authentication.transaction_modified_concurrently")],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@example.com");
    await user.click(await screen.findByRole("button", { name: en.emailMeACode }));

    await waitFor(() =>
      expect(sent.filter((request) => request.method === "GET" && request.path === "/sign-in")).toHaveLength(2),
    );
    expect(sent.filter((request) => request.path === "/sign-in/steps/email_code/send")).toHaveLength(1);
    expect(screen.queryByText(en.emailCodeSent("ana@example.com"))).toBeNull();
  });

  it("asks for a link and says to open it in this browser", async () => {
    const { props, sent, user } = page({
      "GET /sign-in/alternatives": [offered(["email_link"])],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/steps/email_link/send": [accepted],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@example.com");
    expect(screen.queryByRole("button", { name: en.emailMeACode })).toBeNull();
    await user.click(await screen.findByRole("button", { name: en.emailMeALink }));

    expect(await screen.findByText(en.emailLinkSent("ana@example.com"))).toBeTruthy();
    expect(screen.queryByLabelText(en.identifierLabel)).toBeNull();
    expect(screen.queryByLabelText(en.emailCodeLabel)).toBeNull();
    expect(sent.at(-1)).toMatchObject({ path: "/sign-in/steps/email_link/send", body: { email: "ana@example.com" } });
  });

  it("asks for the address first, and sends nothing, when none was typed", async () => {
    const { props, sent, user } = page({
      "GET /sign-in/alternatives": [offered(["email_code"])],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.click(await screen.findByRole("button", { name: en.emailMeACode }));
    expect((await alertShown()).textContent).toBe(en.typeAddressFirst);
    expect(sent.some((request) => request.path.startsWith("/sign-in/steps/email_code"))).toBe(false);
  });

  it("offers neither when the tenant offers neither, nor once the sign-in is past its first step", async () => {
    const none = page({
      "GET /sign-in/alternatives": [offered(["passkey"])],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
    });
    render(<SignInPage {...none.props} notice={null} />);
    await screen.findByLabelText(en.identifierLabel);
    expect(screen.queryByRole("button", { name: en.emailMeACode })).toBeNull();
    expect(screen.queryByRole("button", { name: en.emailMeALink })).toBeNull();
    cleanup();

    const past = page({
      "GET /sign-in/alternatives": [offered(["email_code", "email_link"])],
      "GET /session": [nobody],
      "GET /sign-in": [pending("password")],
    });
    render(<SignInPage {...past.props} notice={null} />);
    await screen.findByLabelText(en.passwordLabel);
    expect(screen.queryByRole("button", { name: en.emailMeACode })).toBeNull();
  });

  it("says how long to wait when asking too often", async () => {
    const { props, user } = page({
      "GET /sign-in/alternatives": [offered(["email_code"])],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/steps/email_code/send": [
        problem(429, "authentication.too_many_attempts", { "Retry-After": "120" }),
      ],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@example.com");
    await user.click(await screen.findByRole("button", { name: en.emailMeACode }));
    expect((await alertShown()).textContent).toBe(`${en.tooManyAttempts} ${en.tryAgainInMinutes(2)}`);
    expect(screen.getByLabelText(en.identifierLabel)).toBeTruthy();
  });
});

describe("the page a link to sign in opens", () => {
  const token = "a".repeat(64);

  it("presents the token within this browser's sign-in and goes on to the account", async () => {
    const { props, sent, go } = page({
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/steps/email_link": [json(200, { status: "completed" })],
    });
    render(<SignInLinkPage {...props} token={token} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(sent.at(-1)).toMatchObject({ path: "/sign-in/steps/email_link", body: { token }, csrfToken: "token" });
  });

  it("goes on to the application's request, or to the sign-in page for a second factor", async () => {
    const waiting = page({
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/steps/email_link": [json(200, { status: "completed", continue: "/tenants/acme/oauth2/authorize/resume" })],
    });
    render(<SignInLinkPage {...waiting.props} token={token} />);
    await waitFor(() => expect(waiting.leave).toHaveBeenCalledWith("/tenants/acme/oauth2/authorize/resume"));
    cleanup();

    const more = page({
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/steps/email_link": [pending("totp")],
    });
    render(<SignInLinkPage {...more.props} token={token} />);
    await waitFor(() => expect(more.go).toHaveBeenCalledWith("sign-in"));
  });

  it("sends nothing, and says where the link works, in a browser with no sign-in", async () => {
    const { props, sent, go } = page({ "GET /sign-in": [noSignIn] });
    render(<SignInLinkPage {...props} token={token} />);
    expect(await screen.findByText(en.signInLinkElsewhere)).toBeTruthy();
    expect(sent.map((request) => request.path)).toEqual(["/sign-in"]);
    expect(go).not.toHaveBeenCalled();
    expect(screen.getByRole("link", { name: en.goToSignIn }).getAttribute("href")).toBe("/tenants/acme/account/sign-in");
  });

  it("says the link did not work, in one way, when it is rejected or the sign-in moved on", async () => {
    for (const refusal of [
      () => json(200, { status: "rejected", step: "identifier", attempts_left: 4, csrf_token: "token" }),
      () => json(200, { status: "failed" }),
      () => problem(409, "authentication.transaction_modified_concurrently"),
      () => problem(422, "authentication.unexpected_step"),
    ]) {
      const { props, go } = page({
        "GET /sign-in": [pending("identifier")],
        "POST /sign-in/steps/email_link": [refusal],
      });
      render(<SignInLinkPage {...props} token={token} />);
      expect((await alertShown()).textContent).toBe(en.signInLinkRefused);
      expect(go).not.toHaveBeenCalled();
      cleanup();
    }
  });

  it("asks the server nothing when the address carries no token", async () => {
    const { props, sent } = page({});
    render(<SignInLinkPage {...props} token={null} />);
    expect((await alertShown()).textContent).toBe(en.signInLinkRefused);
    expect(sent).toEqual([]);
  });

  it("says so when the server cannot be reached", async () => {
    const { props } = page({ "GET /sign-in": [unreachable] });
    render(<SignInLinkPage {...props} token={token} />);
    expect((await alertShown()).textContent).toBe(en.unreachable);
  });
});

describe("choosing a new password at a sign-in", () => {
  it("asks for a new password after a temporary one, says what is wrong with it, and goes on", async () => {
    const { props, sent, go, user } = page({
      "GET /session": [nobody],
      "GET /sign-in": [noSignIn],
      "POST /sign-in": [pending("identifier")],
      "POST /sign-in/steps/identifier": [pending("password")],
      "POST /sign-in/steps/password": [pending("new_password")],
      "POST /sign-in/steps/new_password": [
        problem(422, "credential.password_reused"),
        json(200, { status: "completed" }),
      ],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@example.com{Enter}");
    await user.type(await screen.findByLabelText(en.passwordLabel), "given by the administrator{Enter}");

    expect(await screen.findByText(en.newPasswordStepLead)).toBeTruthy();
    const chosen = screen.getByLabelText(en.newPasswordLabel);
    expect(chosen.getAttribute("autocomplete")).toBe("new-password");
    await user.type(chosen, "given by the administrator{Enter}");
    await waitFor(() => expect(chosen.getAttribute("aria-invalid")).toBe("true"));
    expect(describing(chosen)).toContain(en.passwordReused);
    expect(go).not.toHaveBeenCalled();

    await user.clear(chosen);
    await user.type(chosen, "a phrase of my own choosing{Enter}");

    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(sent.at(-1)).toMatchObject({
      path: "/sign-in/steps/new_password",
      body: { password: "a phrase of my own choosing" },
    });
  });
});

describe("the profile page's address", () => {
  const session = () =>
    json(200, {
      user_id: "u",
      session_id: "s",
      signed_in_at: "2026-11-20T14:03:11Z",
      expires_at: "2026-11-20T15:03:11Z",
      csrf_token: "of-the-session",
    });
  const ana = () =>
    json(200, { display_name: "Ana Lima", email: "ana@example.com", claims: { phone_number_verified: false } });

  it("shows the address and asks for a link to a new one, saying the same whatever it is", async () => {
    const { props, sent, user } = page({
      "GET /session": [session],
      "GET /profile": [ana()],
      "POST /email": [json(202, { status: "accepted" })],
    });
    render(<ProfilePage {...props} reauthenticate={vi.fn()} />);
    expect(await screen.findByText(en.emailNow("ana@example.com"))).toBeTruthy();

    await user.click(screen.getByRole("button", { name: en.changeEmail }));
    await user.type(screen.getByLabelText(en.newEmailLabel), "ana.souza@example.com");
    await user.click(screen.getByRole("button", { name: en.sendEmailLink }));

    expect(await screen.findByText(en.emailChangeSent)).toBeTruthy();
    expect(sent.at(-1)).toMatchObject({
      method: "POST",
      path: "/email",
      csrfToken: "of-the-session",
      body: { email: "ana.souza@example.com", locale: "en" },
    });
    expect(screen.getByText(en.emailNow("ana@example.com"))).toBeTruthy();
  });

  it("sends the person to sign in again when the change needs a recent sign-in", async () => {
    const reauthenticate = vi.fn();
    const { props, user } = page({
      "GET /session": [session],
      "GET /profile": [ana()],
      "POST /email": [problem(403, "authentication.recent_sign_in_required")],
    });
    render(<ProfilePage {...props} reauthenticate={reauthenticate} />);
    await user.click(await screen.findByRole("button", { name: en.changeEmail }));
    await user.type(screen.getByLabelText(en.newEmailLabel), "ana.souza@example.com{Enter}");

    expect(await screen.findByText(en.emailSignInAgainLead)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.signInAgain }));
    expect(reauthenticate).toHaveBeenCalled();
  });

  it("says next to the field that an address is not one", async () => {
    const { props, user } = page({
      "GET /session": [session],
      "GET /profile": [ana()],
      "POST /email": [problem(422, "identity.email_invalid")],
    });
    render(<ProfilePage {...props} reauthenticate={vi.fn()} />);
    await user.click(await screen.findByRole("button", { name: en.changeEmail }));
    const field = screen.getByLabelText(en.newEmailLabel);
    await user.type(field, "not-an-address{Enter}");

    await waitFor(() => expect(field.getAttribute("aria-invalid")).toBe("true"));
    expect(describing(field)).toContain(en.emailInvalid);
    expect(screen.queryByText(en.emailChangeSent)).toBeNull();
  });
});

describe("the page that confirms a new address", () => {
  it("sends the token at once and says the address is now the account's", async () => {
    const { props, sent } = page({ "POST /email/confirm": [json(200, { email: "ana.souza@example.com" })] });
    render(<ConfirmEmailPage {...props} token="0123456789abcdef" />);

    expect(await screen.findByText(en.emailConfirmed("ana.souza@example.com"))).toBeTruthy();
    expect(sent).toHaveLength(1);
    expect(sent[0]?.body).toEqual({ token: "0123456789abcdef" });
  });

  it("says the link does not work, in the same words whatever the reason", async () => {
    const { props } = page({ "POST /email/confirm": [problem(404, "authentication.verification_token_invalid")] });
    render(<ConfirmEmailPage {...props} token="0123456789abcdef" />);
    expect(await screen.findByText(en.linkInvalid)).toBeTruthy();
  });

  it("sends nothing without a token", async () => {
    const { props, sent } = page({});
    render(<ConfirmEmailPage {...props} token={null} />);
    expect(await screen.findByText(en.linkInvalid)).toBeTruthy();
    expect(sent).toHaveLength(0);
  });
});

describe("the security page's password", () => {
  const signedIn = () =>
    json(200, {
      user_id: "u",
      session_id: "s",
      signed_in_at: "2026-11-20T14:03:11Z",
      expires_at: "2999-01-01T00:00:00Z",
      csrf_token: "session-token",
    });
  const factors = () =>
    json(200, {
      authenticator_application: { in_use: false },
      keys: [],
      recovery_codes: { remaining: 0 },
      second_factor_required: false,
      recent_sign_in_until: null,
    });

  it("changes the password with the current one, even without a recent sign-in", async () => {
    const { props, sent, user } = page({
      "GET /session": [signedIn],
      "GET /factors": [factors()],
      "PUT /password": [problem(401, "credential.current_password_wrong"), empty(204)],
    });
    render(<SecurityPage {...props} reauthenticate={vi.fn()} />);
    const current = await screen.findByLabelText(en.currentPasswordLabel);
    expect(current.getAttribute("autocomplete")).toBe("current-password");
    await user.type(current, "not mine");
    await user.type(screen.getByLabelText(en.newPasswordLabel), "a phrase of my own choosing");
    await user.click(screen.getByRole("button", { name: en.changePassword }));

    await waitFor(() => expect(current.getAttribute("aria-invalid")).toBe("true"));
    expect(describing(current)).toContain(en.currentPasswordWrong);

    await user.clear(current);
    await user.type(current, "correct horse");
    await user.click(screen.getByRole("button", { name: en.changePassword }));

    expect(await screen.findByText(en.passwordChangedHere)).toBeTruthy();
    expect(sent.at(-1)).toMatchObject({
      method: "PUT",
      path: "/password",
      csrfToken: "session-token",
      body: { current_password: "correct horse", new_password: "a phrase of my own choosing" },
    });
    expect((screen.getByLabelText(en.currentPasswordLabel) as HTMLInputElement).value).toBe("");
  });
});

describe("the account page, its other pages and its history", () => {
  const session = () =>
    json(200, {
      user_id: "u",
      session_id: "s-1",
      signed_in_at: "2026-12-04T09:00:00Z",
      expires_at: "2026-12-05T09:00:00Z",
      csrf_token: "of-the-session",
    });

  it("links to the sessions, the linked identities and the data, and folds the history of the agreements", async () => {
    const { props } = page({
      "GET /session": [session],
      "GET /consents": [json(200, { consents: [] })],
      "GET /backchannel-requests": [json(200, { requests: [] })],
      "GET /consents/history": [
        json(200, {
          entries: [
            { client_id: "c-1", application: "Billing", action: "withdrawn", scopes: ["openid", "email"], by: "administrator", at: "2026-12-01T10:12:40Z" },
            { client_id: "c-1", application: "Billing", action: "given", scopes: ["openid", "email"], by: "person", at: "2026-11-20T14:03:11Z" },
            { client_id: "c-2", application: "", action: "refused", scopes: [], by: "person", at: "2026-11-01T14:03:11Z" },
          ],
        }),
      ],
    });
    render(<AccountPage {...props} />);
    expect((await screen.findByRole("link", { name: en.sessionsLink })).getAttribute("href")).toBe("/tenants/acme/account/sessions");
    expect(screen.getByRole("link", { name: en.identitiesLink }).getAttribute("href")).toBe("/tenants/acme/account/identities");
    expect(screen.getByRole("link", { name: en.dataLink }).getAttribute("href")).toBe("/tenants/acme/account/data");
    const history = screen.getByText(en.consentHistoryTitle).closest("details");
    expect(history).not.toBeNull();
    expect(history?.open).toBe(false);
    const said = Array.from(history?.querySelectorAll("li") ?? []).map((item) => item.textContent ?? "");
    expect(said[0]).toContain(en.historyWithdrawnByAdministrator("Billing"));
    expect(said[0]).toContain(en.historyScopes("openid, email"));
    expect(said[1]).toContain(en.historyGiven("Billing"));
    expect(said[2]).toContain(en.historyRefused(en.historyRemovedApplication));
  });

  it("shows no history when there is none", async () => {
    const { props } = page({
      "GET /session": [session],
      "GET /consents": [json(200, { consents: [] })],
      "GET /backchannel-requests": [json(200, { requests: [] })],
      "GET /consents/history": [json(200, { entries: [] })],
    });
    render(<AccountPage {...props} />);
    await screen.findByRole("link", { name: en.sessionsLink });
    expect(screen.queryByText(en.consentHistoryTitle)).toBeNull();
  });
});

describe("the sessions page", () => {
  const session = () =>
    json(200, {
      user_id: "u",
      session_id: "s-1",
      signed_in_at: "2026-12-04T09:00:00Z",
      expires_at: "2026-12-05T09:00:00Z",
      csrf_token: "of-the-session",
    });
  const listed = (laptopApplications: { client_id: string; application: string }[]) => () =>
    json(200, {
      sessions: [
        {
          session_id: "s-1",
          current: true,
          started_at: "2026-12-04T09:00:00Z",
          last_activity_at: "2026-12-04T09:30:00Z",
          expires_at: "2026-12-05T09:00:00Z",
          address: "203.0.113.7",
          description: "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
          applications: laptopApplications,
        },
        {
          session_id: "s-2",
          current: false,
          started_at: "2026-12-03T09:00:00Z",
          last_activity_at: "2026-12-03T10:00:00Z",
          expires_at: "2026-12-04T09:00:00Z",
          address: null,
          description: "<b>not a browser</b>",
          host: "login.acme.example",
          applications: [],
        },
      ],
    });
  const both = [
    { client_id: "c-1", application: "Billing" },
    { client_id: "c-2", application: "Payroll" },
  ];

  it("sends a person who is not signed in to sign in", async () => {
    const { props, go } = page({ "GET /session": [nobody] });
    render(<SessionsPage {...props} notice={null} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in"));
  });

  it("trusts only the current browser and forgets it without ending the session", async () => {
    const user = userEvent.setup();
    const current = { id: "browser", current: true, last_seen: "2026-12-04T09:00:00Z" };
    const until = "2027-01-03T09:00:00Z";
    const { props } = page({
      "GET /session": [session],
      "GET /sessions": [listed(both)],
      "GET /devices": [
        () => json(200, { items: [current, { ...current, id: "other", current: false }] }),
        () => json(200, { items: [{ ...current, trusted_until: until }] }),
        () => json(200, { items: [] }),
      ],
      "PUT /devices/current/trust": [() => json(200, { trusted_until: until })],
      "DELETE /devices/browser": [empty(204)],
    });
    render(<SessionsPage {...props} notice={null} />);
    await user.click(await screen.findByRole("button", { name: en.knownBrowsers }));
    await user.click(await screen.findByRole("button", { name: en.trustBrowser }));
    await waitFor(() => expect(screen.getByRole("region", { name: en.knownBrowsers }).textContent).toContain(en.browserTrustExpiry));
    await user.click(screen.getByRole("button", { name: en.forgetBrowser }));
    expect(await screen.findByText(en.noBrowsers)).toBeTruthy();
    expect(screen.getByRole("region", { name: "Firefox on Linux" })).toBeTruthy();
  });

  it("shows recent sign-ins and limit refusals only on demand", async () => {
    const { props } = page({
      "GET /session": [session],
      "GET /sessions": [listed(both)],
      "GET /sign-ins": [() => json(200, { items: [
        { recorded_at: "2026-12-04T11:00:00Z", outcome: "refused_by_limit", address: "203.0.113.9" },
        { recorded_at: "2026-12-04T09:00:00Z", outcome: "signed_in" },
      ] })],
    });
    render(<SessionsPage {...props} notice={null} />);
    await userEvent.setup().click(await screen.findByRole("button", { name: en.recentSignIns }));
    const history = await screen.findByRole("region", { name: en.recentSignIns });
    expect(history.textContent).toContain(en.historyLimitReached);
    expect(history.textContent).toContain("203.0.113.9");
    expect(history.textContent).toContain(en.historySignedIn);
  });

  it("shows each session with its device, this browser marked, and its applications", async () => {
    const { props } = page({ "GET /session": [session], "GET /sessions": [listed(both)] });
    render(<SessionsPage {...props} notice={null} />);
    const laptop = await screen.findByRole("region", { name: "Firefox on Linux" });
    expect(laptop.textContent).toContain(en.thisBrowser);
    expect(laptop.textContent).toContain(en.sessionFrom("203.0.113.7"));
    expect(within(laptop).getByRole("button", { name: en.signOutOf("Billing") })).toBeTruthy();
    expect(within(laptop).getByRole("button", { name: en.signOutOf("Payroll") })).toBeTruthy();
    // This browser's session is ended by signing out, on the account page.
    expect(within(laptop).queryByRole("button", { name: en.endSession })).toBeNull();

    // A description is shown as words the page reads from it, never as markup.
    const other = screen.getByRole("region", { name: en.deviceWords(null, null) });
    expect(other.querySelector("b")).toBeNull();
    expect(other.textContent).toContain(en.sessionNoApplications);
    // A session made at the tenant's own host says so; one of the
    // installation's address says nothing of where.
    expect(other.textContent).toContain(en.sessionAt("login.acme.example"));
    expect(laptop.textContent).not.toContain(en.sessionAt("login.acme.example"));
    expect(within(other).getByRole("button", { name: en.endSession })).toBeTruthy();
    expect(screen.getByRole("button", { name: en.endOtherSessions })).toBeTruthy();
  });

  it("signs one application out of this browser's session and keeps the other", async () => {
    const { props, sent, leave, user } = page({
      "GET /session": [session],
      "GET /sessions": [listed(both), listed([both[1] ?? { client_id: "", application: "" }])],
      "DELETE /sessions/s-1/applications/c-1": [empty(204)],
      "GET /signed-out": [json(200, { frames: [] })],
    });
    render(<SessionsPage {...props} notice={null} />);
    await user.click(await screen.findByRole("button", { name: en.signOutOf("Billing") }));

    expect(await screen.findByText(en.applicationSignedOut("Billing"))).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.signOutOf("Billing") })).toBeNull();
    expect(screen.getByRole("button", { name: en.signOutOf("Payroll") })).toBeTruthy();
    expect(sent.find((request) => request.method === "DELETE")).toMatchObject({ csrfToken: "of-the-session" });
    expect(leave).not.toHaveBeenCalled();
  });

  it("goes to tell the application through this browser when the server kept a frame, and comes back", async () => {
    const { props, leave, user } = page({
      "GET /session": [session],
      "GET /sessions": [listed(both)],
      "DELETE /sessions/s-1/applications/c-2": [empty(204)],
      "GET /signed-out": [json(200, { frames: ["https://payroll.example.com/fc?sid=s-1"] })],
    });
    render(<SessionsPage {...props} notice={null} />);
    await user.click(await screen.findByRole("button", { name: en.signOutOf("Payroll") }));
    await waitFor(() => expect(leave).toHaveBeenCalledWith("/tenants/acme/account/signed-out?continue=sessions"));
  });

  it("says the application was signed out when it comes back from telling it", async () => {
    const { props } = page({ "GET /session": [session], "GET /sessions": [listed([])] });
    render(<SessionsPage {...props} notice="application-signed-out" />);
    expect(await screen.findByText(en.noticeApplicationSignedOut)).toBeTruthy();
  });

  it("ends another session, or every other, and says so", async () => {
    const { props, user } = page({
      "GET /session": [session],
      "GET /sessions": [listed([]), listed([]), listed([])],
      "DELETE /sessions/s-2": [empty(204)],
      "DELETE /sessions": [json(200, { ended: 1 })],
    });
    render(<SessionsPage {...props} notice={null} />);
    await user.click(await screen.findByRole("button", { name: en.endSession }));
    expect(await screen.findByText(en.sessionEnded)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.endOtherSessions }));
    expect(await screen.findByText(en.otherSessionsEnded(1))).toBeTruthy();
  });

  it("reads the list again when a session or an application was gone meanwhile", async () => {
    const { props, user } = page({
      "GET /session": [session],
      "GET /sessions": [listed(both), listed([])],
      "DELETE /sessions/s-1/applications/c-1": [problem(404, "oauth.application_not_signed_in")],
    });
    render(<SessionsPage {...props} notice={null} />);
    await user.click(await screen.findByRole("button", { name: en.signOutOf("Billing") }));
    expect(await screen.findByText(en.sessionGone)).toBeTruthy();
    await waitFor(() => expect(screen.queryByRole("button", { name: en.signOutOf("Payroll") })).toBeNull());
  });
});

describe("the linked identities page", () => {
  const session = () =>
    json(200, {
      user_id: "u",
      session_id: "s-1",
      signed_in_at: "2026-12-04T09:00:00Z",
      expires_at: "2026-12-05T09:00:00Z",
      csrf_token: "of-the-session",
    });
  const google = {
    id: "l-1",
    provider: "google",
    display_name: "Google",
    linked_at: "2026-11-02T09:15:00Z",
    last_used_at: "2026-12-03T18:40:12Z",
  };
  const links = (linked: (typeof google)[]) => () =>
    json(200, { links: linked, providers: [{ alias: "github", display_name: "GitHub", kind: "github" }] });

  it("lists the links and offers to link each provider", async () => {
    const { props } = page({ "GET /session": [session], "GET /links": [links([google])] });
    render(<IdentitiesPage {...props} notice={null} reauthenticate={vi.fn()} />);
    expect(await screen.findByRole("button", { name: en.unlinkProvider("Google") })).toBeTruthy();
    expect(screen.getByRole("button", { name: en.linkProvider("GitHub") })).toBeTruthy();
  });

  it("leaves for the provider to link, with the session's token", async () => {
    const { props, sent, leave, user } = page({
      "GET /session": [session],
      "GET /links": [links([])],
      "POST /links/github": [json(200, { redirect: "https://github.com/login/oauth/authorize?state=link-x" })],
    });
    render(<IdentitiesPage {...props} notice={null} reauthenticate={vi.fn()} />);
    expect(await screen.findByText(en.identitiesNone)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.linkProvider("GitHub") }));
    await waitFor(() => expect(leave).toHaveBeenCalledWith("https://github.com/login/oauth/authorize?state=link-x"));
    expect(sent.at(-1)).toMatchObject({ method: "POST", csrfToken: "of-the-session" });
  });

  it("offers to sign in again when the change needs a recent sign-in", async () => {
    const reauthenticate = vi.fn();
    const { props, user } = page({
      "GET /session": [session],
      "GET /links": [links([])],
      "POST /links/github": [problem(403, "authentication.recent_sign_in_required")],
    });
    render(<IdentitiesPage {...props} notice={null} reauthenticate={reauthenticate} />);
    await user.click(await screen.findByRole("button", { name: en.linkProvider("GitHub") }));
    expect(await screen.findByText(en.identitiesSignInAgainLead)).toBeTruthy();
    await user.click(screen.getByRole("button", { name: en.signInAgain }));
    expect(reauthenticate).toHaveBeenCalled();
  });

  it("unlinks, and refuses the last way in in its own words", async () => {
    const { props, user } = page({
      "GET /session": [session],
      "GET /links": [links([google]), links([])],
      "DELETE /links/l-1": [problem(409, "federation.last_way_in"), empty(204)],
    });
    render(<IdentitiesPage {...props} notice={null} reauthenticate={vi.fn()} />);
    await user.click(await screen.findByRole("button", { name: en.unlinkProvider("Google") }));
    expect((await alertShown()).textContent).toBe(en.lastWayIn);
    await user.click(screen.getByRole("button", { name: en.unlinkProvider("Google") }));
    expect(await screen.findByText(en.identityUnlinked("Google"))).toBeTruthy();
    expect(screen.getByText(en.identitiesNone)).toBeTruthy();
  });

  it("says what the provider's page had to say about a link", async () => {
    for (const [notice, said] of [
      ["identity-linked", en.noticeIdentityLinked],
      ["identity-already-linked", en.noticeIdentityAlreadyLinked],
      ["link-refused", en.noticeLinkRefused],
    ] as const) {
      const { props } = page({ "GET /session": [session], "GET /links": [links([])] });
      render(<IdentitiesPage {...props} notice={notice} reauthenticate={vi.fn()} />);
      expect(await screen.findByText(said)).toBeTruthy();
      cleanup();
    }
  });
});

describe("the data page", () => {
  const session = () =>
    json(200, {
      user_id: "u",
      session_id: "s-1",
      signed_in_at: "2026-12-04T09:00:00Z",
      expires_at: "2026-12-05T09:00:00Z",
      csrf_token: "of-the-session",
    });
  const grace = (days: number) => () => json(200, { grace_days: days });
  const exported = '{"export":"hodor.personal_data.v1","user":{"id":"u","email":"<b>ana@example.com</b>"}}';
  const file = () => new Response(exported, { status: 200, headers: { "Content-Type": "application/json" } });

  it("sends a person who is not signed in to sign in", async () => {
    const { props, go } = page({ "GET /session": [nobody] });
    render(<DataPage {...props} reauthenticate={vi.fn()} save={vi.fn()} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in"));
  });

  it("saves the export as a file named after the tenant, and never shows it", async () => {
    const save = vi.fn();
    const { props, sent, user } = page({ "GET /session": [session], "GET /deletion": [grace(14)], "GET /data": [file] });
    render(<DataPage {...props} reauthenticate={vi.fn()} save={save} />);
    await user.click(await screen.findByRole("button", { name: en.downloadData }));
    expect(await screen.findByText(en.dataDownloaded("hodor-acme-data.json"))).toBeTruthy();
    expect(save).toHaveBeenCalledWith("hodor-acme-data.json", exported);
    expect(sent.at(-1)).toMatchObject({ method: "GET", path: "/data", csrfToken: "of-the-session" });
    expect(document.body.textContent).not.toContain("ana@example.com");
    expect(document.querySelector("b")).toBeNull();
  });

  it("offers to sign in again when downloading needs a recent sign-in, with either status", async () => {
    for (const status of [401, 403]) {
      const reauthenticate = vi.fn();
      const save = vi.fn();
      const { props, go, user } = page({
        "GET /session": [session],
        "GET /deletion": [grace(14)],
        "GET /data": [problem(status, "authentication.recent_sign_in_required")],
      });
      render(<DataPage {...props} reauthenticate={reauthenticate} save={save} />);
      await user.click(await screen.findByRole("button", { name: en.downloadData }));
      expect(await screen.findByText(en.dataSignInAgainLead)).toBeTruthy();
      await user.click(screen.getByRole("button", { name: en.signInAgain }));
      expect(reauthenticate).toHaveBeenCalled();
      expect(save).not.toHaveBeenCalled();
      expect(go).not.toHaveBeenCalled();
      cleanup();
    }
  });

  it("says how long the tenant waits, in days or within minutes", async () => {
    for (const [days, said] of [
      [14, "Your account is deleted in 14 days; signing in before then keeps it."],
      [1, "Your account is deleted in 1 day; signing in before then keeps it."],
      [0, "Your account is deleted within minutes."],
    ] as const) {
      const { props } = page({ "GET /session": [session], "GET /deletion": [grace(days)] });
      render(<DataPage {...props} reauthenticate={vi.fn()} save={vi.fn()} />);
      expect(await screen.findByText(said)).toBeTruthy();
      cleanup();
    }
    expect(ptBR.deletionGrace(14)).toBe("Sua conta é excluída em 14 dias; entrar antes disso a mantém.");
  });

  it("keeps the button disabled until delete is typed, in any case", async () => {
    const { props, user } = page({ "GET /session": [session], "GET /deletion": [grace(14)] });
    render(<DataPage {...props} reauthenticate={vi.fn()} save={vi.fn()} />);
    const button = await screen.findByRole("button", { name: en.deleteAccount });
    expect(button.hasAttribute("disabled") || button.getAttribute("aria-disabled") === "true").toBe(true);
    const field = screen.getByLabelText(en.deleteConfirmLabel);
    await user.type(field, "delet");
    expect(button.hasAttribute("disabled") || button.getAttribute("aria-disabled") === "true").toBe(true);
    await user.clear(field);
    await user.type(field, "  DELETE ");
    await waitFor(() =>
      expect(button.hasAttribute("disabled") || button.getAttribute("aria-disabled") === "true").toBe(false),
    );
  });

  it("asks for the deletion, then offers only to sign in, which keeps the account", async () => {
    const { props, sent, go, user } = page({
      "GET /session": [session],
      "GET /deletion": [grace(14)],
      "POST /deletion": [json(202, { due_at: "2026-12-18T12:00:00Z" })],
    });
    render(<DataPage {...props} reauthenticate={vi.fn()} save={vi.fn()} />);
    await user.type(await screen.findByLabelText(en.deleteConfirmLabel), "Delete{Enter}");
    expect(await screen.findByText(en.deletionMessageSent)).toBeTruthy();
    expect(sent.at(-1)).toMatchObject({ method: "POST", body: { confirmation: "delete" }, csrfToken: "of-the-session" });
    const when = new Intl.DateTimeFormat("en", { dateStyle: "long", timeStyle: "short" }).format(
      new Date("2026-12-18T12:00:00Z"),
    );
    expect(screen.getByText(en.deletionRequested(when))).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.downloadData })).toBeNull();
    expect(screen.queryByRole("link", { name: en.backToAccount })).toBeNull();
    expect(screen.getAllByRole("button").map((button) => button.textContent)).toEqual([en.signInToKeep]);
    await user.click(screen.getByRole("button", { name: en.signInToKeep }));
    expect(go).toHaveBeenCalledWith("sign-in");
  });

  it("says each refusal of a deletion in its own words", async () => {
    const { props, user } = page({
      "GET /session": [session],
      "GET /deletion": [grace(14)],
      "POST /deletion": [
        problem(422, "identity.deletion_not_confirmed"),
        problem(409, "identity.invalid_transition"),
        problem(403, "authentication.recent_sign_in_required"),
      ],
    });
    render(<DataPage {...props} reauthenticate={vi.fn()} save={vi.fn()} />);
    const field = await screen.findByLabelText(en.deleteConfirmLabel);
    await user.type(field, "delete{Enter}");
    await waitFor(() => expect(describing(field)).toContain(en.deletionNotConfirmed));
    await user.type(field, "{Enter}");
    expect((await alertShown()).textContent).toBe(en.deletionNotHere);
    await user.type(field, "{Enter}");
    expect(await screen.findByText(en.dataSignInAgainLead)).toBeTruthy();
  });
});

describe("the provider's page, for a link", () => {
  const session = () =>
    json(200, {
      user_id: "u",
      session_id: "s-1",
      signed_in_at: "2026-12-04T09:00:00Z",
      expires_at: "2026-12-05T09:00:00Z",
      csrf_token: "of-the-session",
    });
  const answer = (
    state: string,
    more: Partial<{ code: string | null; error: string | null; receipt: string | null; binding: "saml" | "form_post" | null }> = {},
  ) => ({
    code: "the-code",
    state,
    error: null,
    binding: null,
    receipt: null,
    ...more,
  });

  it("finishes a link, never a sign-in, when the state is a link's", async () => {
    const { props, sent, go } = page({
      "GET /session": [session],
      "POST /links/google/callback": [json(200, { status: "linked" })],
    });
    render(<ComingBackPage {...props} provider="google" answer={answer("link-abc")} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("identities", "identity-linked"));
    expect(sent.at(-1)).toMatchObject({ body: { code: "the-code", state: "link-abc" }, csrfToken: "of-the-session" });
    expect(sent.some((request) => request.path.startsWith("/sign-in"))).toBe(false);
  });

  it("finishes a SAML link with its receipt", async () => {
    const { props, sent, go } = page({
      "GET /session": [session],
      "POST /links/corp/callback": [json(200, { status: "linked" })],
    });
    render(
      <ComingBackPage {...props} provider="corp" answer={answer("link-abc", { code: null, binding: "saml", receipt: "r-1" })} />,
    );
    await waitFor(() => expect(go).toHaveBeenCalledWith("identities", "identity-linked"));
    expect(sent.at(-1)?.body).toEqual({ receipt: "r-1", state: "link-abc" });
  });

  it("finishes an Apple link with its receipt, and refuses a cancelled one", async () => {
    const { props, sent, go } = page({
      "GET /session": [session],
      "POST /links/apple/callback": [json(200, { status: "linked" })],
    });
    render(
      <ComingBackPage {...props} provider="apple" answer={answer("link-abc", { code: null, binding: "form_post", receipt: "r-1" })} />,
    );
    await waitFor(() => expect(go).toHaveBeenCalledWith("identities", "identity-linked"));
    expect(sent.at(-1)?.body).toEqual({ receipt: "r-1", state: "link-abc" });
    cleanup();
    const cancelled = page({ "GET /session": [session] });
    render(
      <ComingBackPage
        {...cancelled.props}
        provider="apple"
        answer={answer("link-abc", { code: null, binding: "form_post", error: "user_cancelled_authorize" })}
      />,
    );
    await waitFor(() => expect(cancelled.go).toHaveBeenCalledWith("identities", "link-refused"));
  });

  it("says an identity linked already, and any other refusal in the same words", async () => {
    for (const [reply, said] of [
      [problem(409, "federation.identity_already_linked"), "identity-already-linked"],
      [problem(422, "federation.link_refused"), "link-refused"],
      [problem(403, "authentication.recent_sign_in_required"), "link-refused"],
    ] as const) {
      const { props, go } = page({ "GET /session": [session], "POST /links/google/callback": [reply] });
      render(<ComingBackPage {...props} provider="google" answer={answer("link-abc")} />);
      await waitFor(() => expect(go).toHaveBeenCalledWith("identities", said));
      cleanup();
    }
  });

  it("asks nothing of the server when the provider sent no code back for a link", async () => {
    const { props, sent, go } = page({ "GET /session": [session] });
    render(<ComingBackPage {...props} provider="google" answer={answer("link-abc", { code: null, error: "access_denied" })} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("identities", "link-refused"));
    expect(sent.map((request) => request.path)).toEqual(["/session"]);
  });

  it("sends a person no longer signed in to sign in", async () => {
    const { props, go } = page({ "GET /session": [nobody] });
    render(<ComingBackPage {...props} provider="google" answer={answer("link-abc")} />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("sign-in"));
  });
});

describe("the signed-out page, after one application", () => {
  it("comes back to the sessions page and says the application was signed out", async () => {
    const { props, go } = page({ "GET /signed-out": [json(200, { frames: [] })] });
    render(<SignedOutPage {...props} continuesLogout={false} continuesSessions />);
    await waitFor(() => expect(go).toHaveBeenCalledWith("sessions", "application-signed-out"));
  });
});

describe("the language and the appearance", () => {
  it("end every page, as the browser's own labelled fields, each language named in itself", async () => {
    const chooseLanguage = vi.fn();
    const chooseAppearance = vi.fn();
    const user = userEvent.setup();
    render(
      <PreferencesContext.Provider value={{ language: "en", appearance: "device", chooseLanguage, chooseAppearance }}>
        <Frame tenant="acme" title="A page" text={en}>
          <p>What the page is about</p>
        </Frame>
      </PreferencesContext.Provider>,
    );
    const language = screen.getByRole("combobox", { name: en.languageLabel });
    const options = within(language).getAllByRole("option");
    expect(options.map((option) => [option.textContent, option.getAttribute("lang")])).toEqual([
      ["English", "en"],
      ["Português (Brasil)", "pt-BR"],
    ]);
    await user.selectOptions(language, "pt-BR");
    expect(chooseLanguage).toHaveBeenCalledWith("pt-BR");

    const appearance = screen.getByRole("combobox", { name: en.appearanceLabel });
    expect(within(appearance).getAllByRole("option").map((option) => option.textContent)).toEqual([
      en.appearanceDevice,
      en.appearanceLight,
      en.appearanceDark,
    ]);
    await user.selectOptions(appearance, "dark");
    expect(chooseAppearance).toHaveBeenCalledWith("dark");
  });

  it("are not shown where no root gives them", () => {
    render(
      <Frame tenant="acme" title="A page" text={ptBR}>
        <p>What the page is about</p>
      </Frame>,
    );
    expect(screen.queryByRole("combobox")).toBeNull();
  });
});

describe("the tenant's brand", () => {
  const acme = (changed: Partial<TenantDescription> = {}): TenantDescription => ({
    name: "Acme",
    registrationOpen: true,
    defaultLanguage: "en",
    signInMessage: { en: "Use your Acme account.", "pt-BR": "Use a sua conta da Acme." },
    logo: "/tenants/acme/branding/logos/4b1c.png",
    theme: "/tenants/acme/branding/theme/9f2a61c0d4b7e318.css",
    ...changed,
  });
  const signingIn = () => ({
    "GET /session": [nobody],
    "GET /sign-in": [noSignIn],
    "POST /sign-in": [pending("identifier")],
  });
  const logo = () => document.querySelector<HTMLImageElement>("img.auth-brand-logo");

  it("shows the tenant's name and logo in place of its slug, and in the tab's title", () => {
    render(
      <BrandContext.Provider value={acme()}>
        <Frame tenant="acme" title="A page" text={en}>
          <p>What the page is about</p>
        </Frame>
      </BrandContext.Provider>,
    );
    expect(screen.getByText(`${en.organization}: Acme`)).toBeTruthy();
    expect(screen.queryByText(`${en.organization}: acme`)).toBeNull();
    expect(logo()?.getAttribute("src")).toBe("/tenants/acme/branding/logos/4b1c.png");
    // The name beside it says the same.
    expect(logo()?.getAttribute("alt")).toBe("");
    expect(document.title).toBe("A page · Acme");
  });

  it("shows the slug and no logo without a description, or with no logo in it", () => {
    const { unmount } = render(
      <Frame tenant="acme" title="A page" text={en}>
        <p>What the page is about</p>
      </Frame>,
    );
    expect(screen.getByText(`${en.organization}: acme`)).toBeTruthy();
    expect(logo()).toBeNull();
    unmount();
    render(
      <BrandContext.Provider value={acme({ logo: null })}>
        <Frame tenant="acme" title="A page" text={en}>
          <p>What the page is about</p>
        </Frame>
      </BrandContext.Provider>,
    );
    expect(screen.getByText(`${en.organization}: Acme`)).toBeTruthy();
    expect(logo()).toBeNull();
  });

  it("shows the message of the sign-in page in the language of the page, and none in a language without one", async () => {
    const first = page(signingIn());
    const { unmount } = render(
      <BrandContext.Provider value={acme()}>
        <SignInPage {...first.props} text={ptBR} notice={null} />
      </BrandContext.Provider>,
    );
    await screen.findByLabelText(ptBR.identifierLabel);
    expect(screen.getByText("Use a sua conta da Acme.")).toBeTruthy();
    expect(screen.queryByText("Use your Acme account.")).toBeNull();
    unmount();
    render(
      <BrandContext.Provider value={acme({ signInMessage: { "pt-BR": "Use a sua conta da Acme." } })}>
        <SignInPage {...page(signingIn()).props} notice={null} />
      </BrandContext.Provider>,
    );
    await screen.findByLabelText(en.identifierLabel);
    expect(screen.queryByText("Use a sua conta da Acme.")).toBeNull();
  });

  it("shows what the tenant wrote as text, never as markup or a style", async () => {
    const { props } = page(signingIn());
    const written = acme({
      name: '<img src="x" onerror="alert(1)">Acme',
      signInMessage: { en: "<style>main{display:none}</style><script>alert(1)</script>Welcome" },
    });
    const { container } = render(
      <BrandContext.Provider value={written}>
        <SignInPage {...props} notice={null} />
      </BrandContext.Provider>,
    );
    await screen.findByLabelText(en.identifierLabel);
    expect(screen.getByText(`${en.organization}: <img src="x" onerror="alert(1)">Acme`)).toBeTruthy();
    expect(screen.getByText("<style>main{display:none}</style><script>alert(1)</script>Welcome")).toBeTruthy();
    expect(container.querySelectorAll("style, script, [onerror]")).toHaveLength(0);
    expect(container.querySelectorAll("img")).toHaveLength(1);
    expect(document.querySelectorAll("[style*='display:none'], [style*='display: none']")).toHaveLength(0);
  });

  it("offers to register only while the tenant accepts registrations", async () => {
    const open = page(signingIn());
    const { unmount } = render(
      <BrandContext.Provider value={acme()}>
        <SignInPage {...open.props} notice={null} />
      </BrandContext.Provider>,
    );
    await screen.findByLabelText(en.identifierLabel);
    expect(screen.getByRole("link", { name: en.register }).getAttribute("href")).toBe(pathOf("/tenants/acme", "register"));
    unmount();

    const closed = page(signingIn());
    render(
      <BrandContext.Provider value={acme({ registrationOpen: false })}>
        <SignInPage {...closed.props} notice={null} />
      </BrandContext.Provider>,
    );
    await screen.findByLabelText(en.identifierLabel);
    expect(screen.queryByRole("link", { name: en.register })).toBeNull();
    expect(screen.queryByText(en.noAccountYet, { exact: false })).toBeNull();
    expect(screen.getByRole("link", { name: en.forgotPassword })).toBeTruthy();
  });

  it("asks for nothing on the registration page of a closed tenant, in both languages", () => {
    for (const text of [en, ptBR]) {
      const { props, sent } = page({});
      const { unmount } = render(
        <BrandContext.Provider value={acme({ registrationOpen: false })}>
          <AskPage {...props} text={text} purpose="registration" />
        </BrandContext.Provider>,
      );
      expect(screen.getByRole("heading", { name: text.registrationClosedTitle })).toBeTruthy();
      expect(screen.getByText(text.registrationClosedLead)).toBeTruthy();
      expect(screen.queryByLabelText(text.emailLabel)).toBeNull();
      expect(screen.queryByRole("button")).toBeNull();
      expect(screen.getByRole("link", { name: text.goToSignIn }).getAttribute("href")).toBe(pathOf("/tenants/acme", "sign-in"));
      expect(sent).toEqual([]);
      unmount();
    }
  });

  it("still lets a closed tenant's people recover their password", () => {
    const { props } = page({});
    render(
      <BrandContext.Provider value={acme({ registrationOpen: false })}>
        <AskPage {...props} purpose="recovery" />
      </BrandContext.Provider>,
    );
    expect(screen.getByLabelText(en.emailLabel)).toBeTruthy();
  });

  it("names on the consent page the organization a person signs in for, beside its logo", async () => {
    const session = () =>
      json(200, {
        user_id: "u",
        session_id: "s",
        signed_in_at: "2026-11-20T14:03:11Z",
        expires_at: "2026-11-20T15:03:11Z",
        csrf_token: "of-the-session",
      });
    const asking = (organization: unknown) =>
      json(200, {
        application: "Billing",
        scopes: [{ scope: "openid", kind: "openid" }],
        organization,
        csrf_token: "of-the-session",
      });
    const named = page({
      "GET /session": [session],
      "GET /consent": [asking({ name: "Acme Corporation", logo: "/tenants/acme/branding/logos/7d0e.png" })],
    });
    const { unmount } = render(<ConsentPage {...named.props} text={ptBR} />);
    expect(await screen.findByText(ptBR.consentForOrganization("Acme Corporation"))).toBeTruthy();
    expect(logo()?.getAttribute("src")).toBe("/tenants/acme/branding/logos/7d0e.png");
    unmount();

    const noLogo = page({
      "GET /session": [session],
      "GET /consent": [asking({ name: "Acme Corporation", logo: null })],
    });
    const second = render(<ConsentPage {...noLogo.props} />);
    expect(await screen.findByText(en.consentForOrganization("Acme Corporation"))).toBeTruthy();
    expect(logo()).toBeNull();
    second.unmount();

    const none = page({ "GET /session": [session], "GET /consent": [asking(undefined)] });
    render(<ConsentPage {...none.props} />);
    await screen.findByRole("heading", { name: en.consentTitle("Billing") });
    expect(screen.queryByText(en.consentForOrganization("Acme Corporation"))).toBeNull();
  });
});
