// The sign-in page follows the route of the tenant's routing rules, as
// docs/architecture/hosted-pages.md, "Being sent to one's organization's
// provider", says; registration and recovery say when an address belongs
// to an organization that signs its people in with its own provider.

import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { domainHintOf, pathOf, type PageName } from "../address";
import { en } from "../messages/en";
import { ptBR } from "../messages/pt-BR";
import { json, problem, scripted } from "../testing";
import { AskPage } from "./AskPage";
import { SignInPage } from "./SignInPage";

afterEach(cleanup);

const nobody = () => problem(401, "session.not_authenticated");
const pending = (step: string) => json(200, { status: "pending", step, csrf_token: "token" });
const notOffered = () => problem(403, "authentication.method_not_offered");

const CORPORATE = { alias: "corporate", display_name: "Example Corp", kind: "openid_connect" };
const PARTNER = { alias: "partner", display_name: "Partner Inc", kind: "saml" };
const GOOGLE = { alias: "google", display_name: "Google", kind: "openid_connect" };
const DIRECTORY = { alias: "directory", display_name: "Company directory", kind: "ldap" };

/** A route, as the server writes one. */
function route(fields: { routed?: boolean; providers?: unknown[]; own_ways?: boolean; by_address?: boolean } = {}) {
  return json(200, { routed: false, providers: [GOOGLE], own_ways: true, by_address: false, ...fields });
}

/** The tenant's default before an address, under a rule that names a domain. */
const byAddress = () => route({ by_address: true });
/** The route of an address the rules send to one provider without Hodor's own ways. */
const toCorporate = () => route({ routed: true, providers: [CORPORATE], own_ways: false, by_address: true });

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

/** The requests of the page about routes, in order. */
const routes = (sent: ReturnType<typeof page>["sent"]) =>
  sent.filter((request) => request.path === "/sign-in/route").map((request) => [request.method, request.body]);

describe("the sign-in page before an address", () => {
  it("offers the route's providers in place of the tenant's, and the page as it was when Hodor's own ways are allowed", async () => {
    const { props, sent, leave, user } = page({
      "GET /sign-in/route": [route({ routed: true, providers: [PARTNER, CORPORATE], own_ways: true })],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/providers/partner": [json(200, { redirect: "https://partner.example.com/sso" })],
    });
    render(<SignInPage {...props} notice={null} />);

    expect(await screen.findByLabelText(en.identifierLabel)).toBeTruthy();
    const offered = await screen.findAllByRole("button", { name: /^Continue with / });
    expect(offered.map((button) => button.textContent)).toEqual([
      en.continueWith("Partner Inc"),
      en.continueWith("Example Corp"),
    ]);
    // The tenant's list is not asked for: the route names what is offered.
    expect(sent.some((request) => request.path === "/sign-in/providers")).toBe(false);

    await user.click(screen.getByRole("button", { name: en.continueWith("Partner Inc") }));
    await waitFor(() => expect(leave).toHaveBeenCalledWith("https://partner.example.com/sso"));
  });

  it("offers the tenant's providers when the route cannot be had", async () => {
    const { props } = page({
      "GET /sign-in/route": [problem(503, "something.down")],
      "GET /sign-in/providers": [json(200, { providers: [GOOGLE] })],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
    });
    render(<SignInPage {...props} notice={null} />);
    expect(await screen.findByRole("button", { name: en.continueWith("Google") })).toBeTruthy();
    expect(screen.getByLabelText(en.identifierLabel)).toBeTruthy();
  });

  it("shows the providers alone when the route allows no own way and asks for no address", async () => {
    vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
    const { props, leave, user } = page({
      "GET /sign-in/alternatives": [json(200, { alternatives: ["passkey", "email_code", "email_link"] })],
      "GET /sign-in/route": [route({ routed: true, providers: [CORPORATE], own_ways: false })],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/providers/corporate": [json(200, { redirect: "https://corp.example.com/authorize" })],
    });
    render(<SignInPage {...props} notice={null} />);

    const corporate = await screen.findByRole("button", { name: en.continueWith("Example Corp") });
    expect(screen.queryByRole("textbox")).toBeNull();
    for (const label of [en.signInWithPasskey, en.emailMeACode, en.emailMeALink, en.continue]) {
      expect(screen.queryByRole("button", { name: label })).toBeNull();
    }
    expect(screen.queryByText(en.or)).toBeNull();
    await user.click(corporate);
    await waitFor(() => expect(leave).toHaveBeenCalledWith("https://corp.example.com/authorize"));
    vi.unstubAllGlobals();
  });

  it("says the organization's sign-in is not available when the route offers nothing", async () => {
    const { props } = page({
      "GET /sign-in/route": [route({ routed: true, providers: [], own_ways: false })],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
    });
    render(<SignInPage {...props} notice={null} />);
    expect((await screen.findByRole("alert")).textContent).toBe(en.organizationSignInUnavailable);
    expect(screen.queryByRole("textbox")).toBeNull();
  });

  it("asks only for an email address, with no password, passkey or code, when the route allows no own way and asks for an address", async () => {
    vi.stubGlobal("PublicKeyCredential", function PublicKeyCredential() {});
    const { props, sent, leave, user } = page({
      "GET /sign-in/alternatives": [json(200, { alternatives: ["passkey", "email_code"] })],
      "GET /sign-in/route": [route({ routed: true, providers: [GOOGLE], own_ways: false, by_address: true })],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/route": [toCorporate()],
      "POST /sign-in/providers/corporate": [json(200, { redirect: "https://corp.example.com/authorize" })],
    });
    render(<SignInPage {...props} notice={null} />);

    const field = await screen.findByLabelText(en.emailLabel);
    expect(screen.queryByLabelText(en.identifierLabel)).toBeNull();
    expect(field.getAttribute("autocomplete")).toBe("email");
    expect(screen.queryByRole("button", { name: en.signInWithPasskey })).toBeNull();
    expect(screen.queryByRole("button", { name: en.emailMeACode })).toBeNull();
    expect(screen.getByRole("button", { name: en.continueWith("Google") })).toBeTruthy();

    await user.type(field, "ana@example.com{Enter}");
    await waitFor(() => expect(leave).toHaveBeenCalledWith("https://corp.example.com/authorize"));
    expect(routes(sent)).toEqual([
      ["GET", null],
      ["POST", { address: "ana@example.com" }],
    ]);
    expect(sent.some((request) => request.path === "/sign-in/steps/identifier")).toBe(false);
    vi.unstubAllGlobals();
  });
});

describe("the sign-in page with an address typed", () => {
  it("asks for the route of the address before it submits the identifier, and goes on to the password when nothing routes it", async () => {
    const { props, sent, user } = page({
      "GET /sign-in/route": [byAddress()],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/route": [route({ by_address: true })],
      "POST /sign-in/steps/identifier": [pending("password")],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@elsewhere.example{Enter}");

    expect(await screen.findByLabelText(en.passwordLabel)).toBeTruthy();
    const asked = sent.findIndex((request) => request.method === "POST" && request.path === "/sign-in/route");
    const submitted = sent.findIndex((request) => request.path === "/sign-in/steps/identifier");
    expect(sent[asked]).toMatchObject({ body: { address: "ana@elsewhere.example" }, csrfToken: "token" });
    expect(asked).toBeLessThan(submitted);
  });

  it("submits the identifier without asking when no rule names a domain", async () => {
    const { props, sent, user } = page({
      "GET /sign-in/route": [route()],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/steps/identifier": [pending("password")],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@example.com{Enter}");
    expect(await screen.findByLabelText(en.passwordLabel)).toBeTruthy();
    expect(routes(sent)).toEqual([["GET", null]]);
  });

  it("goes on to the password when the route allows Hodor's own ways and offers no provider", async () => {
    const { props, user } = page({
      "GET /sign-in/route": [byAddress()],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/route": [route({ routed: true, providers: [], own_ways: true, by_address: true })],
      "POST /sign-in/steps/identifier": [pending("password")],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@example.com{Enter}");
    expect(await screen.findByLabelText(en.passwordLabel)).toBeTruthy();
  });

  it("chooses the one provider at once, saying so, when the route allows no own way", async () => {
    const { props, sent, leave, user } = page({
      "GET /sign-in/route": [byAddress()],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/route": [toCorporate()],
      "POST /sign-in/providers/corporate": [json(200, { redirect: "https://corp.example.com/authorize" })],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@example.com{Enter}");

    await waitFor(() => expect(leave).toHaveBeenCalledWith("https://corp.example.com/authorize"));
    expect(screen.getByText(en.takingYouTo("Example Corp"))).toBeTruthy();
    expect(screen.queryByLabelText(en.identifierLabel)).toBeNull();
    expect(sent.some((request) => request.path === "/sign-in/steps/identifier")).toBe(false);
  });

  it("shows a directory's form, the address filled in as the username, when the route's one provider is a directory", async () => {
    const { props, sent, go, user } = page({
      "GET /sign-in/route": [byAddress()],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/route": [route({ routed: true, providers: [DIRECTORY], own_ways: false, by_address: true })],
      "POST /sign-in/providers/directory/password": [json(200, { status: "completed" })],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@example.com{Enter}");

    const username = await screen.findByLabelText<HTMLInputElement>(en.directoryIdentifierLabel("Company directory"));
    expect(username.value).toBe("ana@example.com");
    await user.type(screen.getByLabelText(en.passwordLabel), "correct horse{Enter}");
    await waitFor(() => expect(go).toHaveBeenCalledWith("account"));
    expect(sent.at(-1)?.body).toEqual({ identifier: "ana@example.com", password: "correct horse" });
  });

  it("offers a choice of several providers, a password when the route allows it, and another address", async () => {
    const { props, sent, user } = page({
      "GET /sign-in/route": [byAddress()],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/route": [
        route({ routed: true, providers: [CORPORATE, PARTNER], own_ways: true, by_address: true }),
        route({ routed: true, providers: [CORPORATE, PARTNER], own_ways: false, by_address: true }),
      ],
    });
    render(<SignInPage {...props} notice={null} />);
    const field = await screen.findByLabelText(en.identifierLabel);
    await user.type(field, "ana@example.com{Enter}");

    expect(await screen.findByText(en.organizationSignsYouInWith)).toBeTruthy();
    expect(screen.queryByLabelText(en.identifierLabel)).toBeNull();
    expect(screen.getByRole("button", { name: en.continueWith("Example Corp") })).toBeTruthy();
    // The tenant's providers before an address are not offered beside the organization's.
    expect(screen.queryByRole("button", { name: en.continueWith("Google") })).toBeNull();

    // Another address goes back to the field, with what was typed.
    await user.click(screen.getByRole("button", { name: en.useAnotherIdentifier }));
    const again = await screen.findByLabelText<HTMLInputElement>(en.identifierLabel);
    expect(again.value).toBe("ana@example.com");
    await user.type(again, "{Enter}");

    // The second route allows no own way: no password is offered.
    await screen.findByText(en.organizationSignsYouInWith);
    expect(screen.queryByRole("button", { name: en.continueWithPassword })).toBeNull();
    expect(routes(sent)).toHaveLength(3);
    expect(sent.some((request) => request.path === "/sign-in/steps/identifier")).toBe(false);
  });

  it("goes on with a password from the choice when the route allows it", async () => {
    const { props, sent, user } = page({
      "GET /sign-in/route": [byAddress()],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/route": [route({ routed: true, providers: [CORPORATE], own_ways: true, by_address: true })],
      "POST /sign-in/steps/identifier": [pending("password")],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@example.com{Enter}");

    await user.click(await screen.findByRole("button", { name: en.continueWithPassword }));
    expect(await screen.findByLabelText(en.passwordLabel)).toBeTruthy();
    expect(sent.at(-1)).toMatchObject({ path: "/sign-in/steps/identifier", body: { identifier: "ana@example.com" } });
  });

  it("says the organization's sign-in is not available, and offers another address, when the route offers nothing", async () => {
    const { props, sent, user } = page({
      "GET /sign-in/route": [byAddress()],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/route": [route({ routed: true, providers: [], own_ways: false, by_address: true })],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@example.com{Enter}");

    expect((await screen.findByRole("alert")).textContent).toBe(en.organizationSignInUnavailable);
    expect(sent.some((request) => request.path === "/sign-in/steps/identifier")).toBe(false);
    await user.click(screen.getByRole("button", { name: en.useAnotherIdentifier }));
    expect(await screen.findByLabelText(en.identifierLabel)).toBeTruthy();
    expect(screen.queryByText(en.organizationSignInUnavailable)).toBeNull();
  });

  it("asks for the route again and follows it when the identifier step is refused for it", async () => {
    // The rules changed while the page was open: it did not know the tenant routes by address.
    const { props, sent, leave, user } = page({
      "GET /sign-in/route": [route()],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/steps/identifier": [notOffered()],
      "POST /sign-in/route": [toCorporate()],
      "POST /sign-in/providers/corporate": [json(200, { redirect: "https://corp.example.com/authorize" })],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@example.com{Enter}");

    await waitFor(() => expect(leave).toHaveBeenCalledWith("https://corp.example.com/authorize"));
    expect(routes(sent).at(-1)).toEqual(["POST", { address: "ana@example.com" }]);
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("says the refusal when the route asked again sends the address nowhere else", async () => {
    const { props, user } = page({
      "GET /sign-in/route": [route()],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/steps/identifier": [notOffered()],
      "POST /sign-in/route": [route()],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@example.com{Enter}");
    expect((await screen.findByRole("alert")).textContent).toBe(en.methodNotOffered);
  });

  it("says the organization signs the person in with its own provider when a code by email is refused, and follows the route", async () => {
    const { props, sent, user } = page({
      "GET /sign-in/alternatives": [json(200, { alternatives: ["email_code"] })],
      "GET /sign-in/route": [route()],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/steps/email_code/send": [notOffered()],
      "POST /sign-in/route": [route({ routed: true, providers: [CORPORATE, PARTNER], own_ways: false, by_address: true })],
    });
    render(<SignInPage {...props} notice={null} />);
    await user.type(await screen.findByLabelText(en.identifierLabel), "ana@example.com");
    await user.click(await screen.findByRole("button", { name: en.emailMeACode }));

    expect(await screen.findByText(en.organizationOwnProvider)).toBeTruthy();
    expect(screen.getByText(en.organizationSignsYouInWith)).toBeTruthy();
    expect(screen.getByRole("button", { name: en.continueWith("Partner Inc") })).toBeTruthy();
    expect(routes(sent).at(-1)).toEqual(["POST", { address: "ana@example.com" }]);
    expect(screen.queryByText(en.emailCodeLabel)).toBeNull();
  });

  it("speaks Brazilian Portuguese", async () => {
    const { props, user } = page({
      "GET /sign-in/route": [byAddress()],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/route": [route({ routed: true, providers: [CORPORATE], own_ways: true, by_address: true })],
    });
    render(<SignInPage {...props} text={ptBR} notice={null} />);
    await user.type(await screen.findByLabelText(ptBR.identifierLabel), "ana@example.com{Enter}");
    expect(await screen.findByText(ptBR.organizationSignsYouInWith)).toBeTruthy();
    expect(screen.getByRole("button", { name: ptBR.continueWithPassword })).toBeTruthy();
  });
});

describe("the sign-in page with a hint", () => {
  it("follows the route of a domain hint at once to its one provider", async () => {
    const { props, sent, leave } = page({
      "GET /sign-in/route": [route()],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/route": [toCorporate()],
      "POST /sign-in/providers/corporate": [json(200, { redirect: "https://corp.example.com/authorize" })],
    });
    render(<SignInPage {...props} notice={null} signInAgain domainHint="example.com" />);

    await waitFor(() => expect(leave).toHaveBeenCalledWith("https://corp.example.com/authorize"));
    expect(screen.getByText(en.takingYouTo("Example Corp"))).toBeTruthy();
    expect(routes(sent)).toEqual([
      ["GET", null],
      ["POST", { domain: "example.com" }],
    ]);
  });

  it("asks for the route of a login hint when the tenant routes by address, and shows the form when it is not one provider alone", async () => {
    const { props, sent, leave } = page({
      "GET /sign-in/route": [byAddress()],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/route": [route({ routed: true, providers: [CORPORATE, PARTNER], own_ways: false, by_address: true })],
    });
    render(<SignInPage {...props} notice={null} signInAgain loginHint="ana@example.com" />);

    const field = await screen.findByLabelText<HTMLInputElement>(en.identifierLabel);
    expect(field.value).toBe("ana@example.com");
    await waitFor(() => expect(routes(sent)).toEqual([["GET", null], ["POST", { address: "ana@example.com" }]]));
    expect(screen.queryByText(en.organizationSignsYouInWith)).toBeNull();
    expect(leave).not.toHaveBeenCalled();
  });

  it("follows a login hint at once to the one provider of its route", async () => {
    const { props, leave } = page({
      "GET /sign-in/route": [byAddress()],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/route": [toCorporate()],
      "POST /sign-in/providers/corporate": [json(200, { redirect: "https://corp.example.com/authorize" })],
    });
    render(<SignInPage {...props} notice={null} signInAgain loginHint="ana@example.com" />);
    await waitFor(() => expect(leave).toHaveBeenCalledWith("https://corp.example.com/authorize"));
  });

  it("asks nothing about a login hint when no rule names a domain", async () => {
    const { props, sent } = page({
      "GET /sign-in/route": [route()],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
    });
    render(<SignInPage {...props} notice={null} signInAgain loginHint="ana@example.com" />);
    const field = await screen.findByLabelText<HTMLInputElement>(en.identifierLabel);
    expect(field.value).toBe("ana@example.com");
    expect(routes(sent)).toEqual([["GET", null]]);
  });

  it("shows the form when the hint's route cannot be had", async () => {
    const { props, leave } = page({
      "GET /sign-in/route": [route()],
      "GET /session": [nobody],
      "GET /sign-in": [pending("identifier")],
      "POST /sign-in/route": [problem(429, "authentication.too_many_attempts")],
    });
    render(<SignInPage {...props} notice={null} signInAgain domainHint="example.com" />);
    expect(await screen.findByLabelText(en.identifierLabel)).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(leave).not.toHaveBeenCalled();
  });

  it("reads a domain hint that is a domain, and ignores one that is not", () => {
    expect(domainHintOf("?domain_hint=Example.COM.")).toBe("example.com");
    expect(domainHintOf("?continue=authorization&domain_hint=xn--bcher-kva.example")).toBe("xn--bcher-kva.example");
    for (const search of [
      "?continue=authorization",
      "?domain_hint=",
      "?domain_hint=localhost",
      "?domain_hint=203.0.113.9",
      "?domain_hint=ana%40example.com",
      "?domain_hint=-example.com",
      "?domain_hint=exa_mple.com",
      `?domain_hint=${"a".repeat(64)}.com`,
      `?domain_hint=${`${"a".repeat(60)}.`.repeat(5)}com`,
    ]) {
      expect(domainHintOf(search), search).toBeNull();
    }
  });
});

describe("registration and recovery for an organization's people", () => {
  it("say the organization signs the person in with its own provider, with a link to sign in", async () => {
    for (const purpose of ["registration", "recovery"] as const) {
      const { props, user } = page({
        [`POST /${purpose}`]: [notOffered()],
      });
      render(<AskPage {...props} purpose={purpose} />);
      await user.type(screen.getByLabelText(en.emailLabel), "ana@example.com{Enter}");

      expect(await screen.findByText(en.organizationOwnProvider)).toBeTruthy();
      const main = screen.getByRole("main");
      expect(within(main).getByRole("link", { name: en.goToSignIn }).getAttribute("href")).toBe("/tenants/acme/account/sign-in");
      expect(screen.queryByRole("heading", { name: en.checkMailboxTitle })).toBeNull();
      cleanup();
    }
  });

  it("says it in Brazilian Portuguese too", async () => {
    const { props, user } = page({ "POST /registration": [notOffered()] });
    render(<AskPage {...props} text={ptBR} purpose="registration" />);
    await user.type(screen.getByLabelText(ptBR.emailLabel), "ana@example.com{Enter}");
    expect(await screen.findByText(ptBR.organizationOwnProvider)).toBeTruthy();
    expect(screen.getByRole("link", { name: ptBR.goToSignIn })).toBeTruthy();
  });
});
