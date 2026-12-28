import { cleanup, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { en } from "./messages/en";
import { isLanguageTag, writtenTag } from "./screens/MessagesScreen";
import { show } from "./showing";
import { empty, json, meBody, problem, tagged } from "./testing";

afterEach(cleanup);

const MESSAGES = ["messages:read", "messages:write"];
const PREVIEW = "0193f4a0-0000-7000-8000-000000000101";
const PREVIEW_ADDRESS = `/tenants/acme/console/api/message-previews/${PREVIEW}`;

const templates = () => ({
  items: [
    {
      template: "email_verification",
      variables: ["link", "tenant_name", "expires_at"],
      required: ["link"],
      languages: ["pt-BR"],
      built_in_languages: ["en", "pt-BR"],
    },
    {
      template: "password_changed",
      variables: ["tenant_name"],
      required: [],
      languages: [],
      built_in_languages: ["en", "pt-BR"],
    },
  ],
});

const BUILT_IN_BODY =
  "Hello,\n\nSomeone, hopefully you, used this address to create an account at {{tenant_name}}.\n\n[Confirm your address]({{link}})\n\nThe link stops working on {{expires_at}}.\n";

const versionBody = (more: Record<string, unknown> = {}) => ({
  template: "email_verification",
  language: "en",
  source: "built_in",
  subject: "Confirm your email address for {{tenant_name}}",
  body: BUILT_IN_BODY,
  changed_at: null,
  ...more,
});

const previewBody = (more: Record<string, unknown> = {}) => ({
  subject: "Confirm your email address for Acme",
  text: "Hello,\n\nConfirm your address\nhttps://login.example.com/tenants/acme/account/verify#token=preview\n",
  html: "<!DOCTYPE html><html lang=\"en\"><body>Hello</body></html>",
  html_address: PREVIEW_ADDRESS,
  ...more,
});

const senderBody = (more: Record<string, unknown> = {}) => ({
  display_name: "Acme",
  address: "no-reply@acme.example",
  domain: "acme.example",
  in_use: true,
  not_in_use_because: null,
  changed_at: "2026-12-06T10:00:00Z",
  ...more,
});

/** The screen of messages, with no sender unless the script says otherwise. */
const messages = (permissions: string[], script: Record<string, Response[]> = {}) => ({
  "GET /console/api/me": [json(200, meBody(permissions))],
  "GET /console/api/message-templates": [json(200, templates())],
  "GET /console/api/message-sender": [problem(404, "notification.sender_not_found")],
  ...script,
});

/** Whether a button cannot be pressed. */
function disabled(button: HTMLElement): boolean {
  return button.hasAttribute("disabled") || button.getAttribute("aria-disabled") === "true";
}

/** Replaces what a field holds with a value pasted whole. */
async function pasteInto(user: ReturnType<typeof show>["user"], field: HTMLElement, value: string) {
  await user.clear(field);
  await user.click(field);
  if (value !== "") {
    await user.paste(value);
  }
}

const open = (language: string, template = "email_verification") =>
  `${en.messageTemplateNames[template] ?? template}: ${en.openLanguage(language)}`;

/** The editor of a version, once it shows the version. */
async function editor(language: string, template = "email_verification"): Promise<HTMLElement> {
  const name = en.versionTitle(en.messageTemplateNames[template] ?? template, language);
  const section = await screen.findByRole("region", { name });
  await within(section).findByLabelText(en.subjectLabel);
  return section;
}

describe("the screen of messages", () => {
  it("lists each template with the tenant's languages and Hodor's", async () => {
    const { sent } = show("/tenants/acme/console/messages", messages(MESSAGES));
    expect(await screen.findByRole("link", { name: en.messagesTitle })).toBeTruthy();
    expect(await screen.findByText(en.messageTemplateNames["email_verification"] ?? "")).toBeTruthy();
    expect(screen.getByText(en.noTenantLanguages)).toBeTruthy();
    expect(screen.getByRole("button", { name: open("pt-BR") })).toBeTruthy();
    expect(screen.getByRole("button", { name: open("en", "password_changed") })).toBeTruthy();
    expect(await screen.findByText(en.senderNone)).toBeTruthy();
    expect(sent.some((request) => request.method !== "GET")).toBe(false);
  });

  it("is not there for a person without messages:read", async () => {
    const { sent } = show("/tenants/acme/console/messages", {
      "GET /console/api/me": [json(200, meBody(["audit:read"]))],
    });
    expect(await screen.findByText(en.notFoundTitle)).toBeTruthy();
    expect(screen.queryByRole("link", { name: en.messagesTitle })).toBeNull();
    expect(sent.some((request) => request.path.startsWith("/console/api/message"))).toBe(false);
  });

  it("opens Hodor's own version, saves only what was previewed as it is, and previews again after an edit", async () => {
    const saved = versionBody({ source: "tenant", subject: "Confirm your address at {{tenant_name}}", changed_at: "2026-12-06T10:00:00Z" });
    const { sent, user } = show(
      "/tenants/acme/console/messages",
      messages(MESSAGES, {
        "GET /console/api/message-templates/email_verification/en": [tagged(200, versionBody(), "version-1")],
        "POST /console/api/message-templates/email_verification/en:preview": [
          json(200, previewBody()),
          json(200, previewBody({ subject: "Confirm your address at Acme" })),
        ],
        "PUT /console/api/message-templates/email_verification/en": [tagged(200, saved, "version-2")],
      }),
    );
    await user.click(await screen.findByRole("button", { name: open("en") }));
    const section = await editor("en");
    expect(within(section).getByText(en.versionBuiltIn)).toBeTruthy();
    expect(within(section).getByText(en.versionBuiltInLead)).toBeTruthy();
    expect(within(section).getByText("{{link}}, {{tenant_name}}, {{expires_at}}")).toBeTruthy();
    expect((within(section).getByLabelText(en.bodyLabel) as HTMLTextAreaElement).value).toBe(BUILT_IN_BODY);
    // Hodor's own cannot be removed: there is nothing of the tenant's.
    expect(within(section).queryByRole("button", { name: en.removeMessage })).toBeNull();

    const save = () => within(section).getByRole("button", { name: en.saveMessage });
    expect(disabled(save())).toBe(true);
    expect(within(section).getByText(en.saveNeedsPreview)).toBeTruthy();

    await user.click(within(section).getByRole("button", { name: en.previewMessage }));
    const frame = await within(section).findByTitle(en.previewFrameTitle);
    expect(frame.tagName).toBe("IFRAME");
    expect(frame.getAttribute("sandbox")).toBe("");
    expect(frame.getAttribute("src")).toBe(PREVIEW_ADDRESS);
    expect(within(section).getByText("Confirm your email address for Acme")).toBeTruthy();
    expect(within(section).getByLabelText(en.previewText).textContent).toContain("#token=preview");
    await waitFor(() => expect(disabled(save())).toBe(false));

    // An edit makes the preview stale: Save waits for another.
    await pasteInto(user, within(section).getByLabelText(en.subjectLabel), "Confirm your address at {{tenant_name}}");
    expect(disabled(save())).toBe(true);
    expect(within(section).getByText(en.previewStale)).toBeTruthy();
    await user.click(within(section).getByRole("button", { name: en.previewMessage }));
    await waitFor(() => expect(disabled(save())).toBe(false));

    await user.click(save());
    expect((await screen.findAllByText(en.messageSaved)).length).toBeGreaterThan(0);
    const previews = sent.filter((request) => request.method === "POST");
    expect(previews.map((request) => request.body)).toEqual([
      { subject: "Confirm your email address for {{tenant_name}}", body: BUILT_IN_BODY },
      { subject: "Confirm your address at {{tenant_name}}", body: BUILT_IN_BODY },
    ]);
    expect(previews.every((request) => request.idempotencyKey !== null)).toBe(true);
    const put = sent.find((request) => request.method === "PUT");
    expect(put?.ifMatch).toBe('"version-1"');
    expect(put?.body).toEqual({ subject: "Confirm your address at {{tenant_name}}", body: BUILT_IN_BODY });
    const after = await editor("en");
    expect(await within(after).findByText(en.versionTenant)).toBeTruthy();
  });

  it("shows a refusal with the line the server names, and keeps Save off", async () => {
    const detail = "line 3: an image is not allowed";
    const { user } = show(
      "/tenants/acme/console/messages",
      messages(MESSAGES, {
        "GET /console/api/message-templates/email_verification/en": [tagged(200, versionBody(), "version-1")],
        "POST /console/api/message-templates/email_verification/en:preview": [
          json(422, {
            type: "urn:hodor:error:notification.template_invalid",
            status: 422,
            code: "notification.template_invalid",
            detail,
            request_id: "request-1",
          }),
        ],
      }),
    );
    await user.click(await screen.findByRole("button", { name: open("en") }));
    const section = await editor("en");
    await pasteInto(user, within(section).getByLabelText(en.bodyLabel), "Hello\n\n![logo](https://example.net/a.png)\n");
    await user.click(within(section).getByRole("button", { name: en.previewMessage }));
    const refusal = await within(section).findByRole("alert");
    expect(refusal.textContent).toContain(
      en.serverReason(en.valueInvalid["notification.template_invalid"] ?? "", detail),
    );
    expect(disabled(within(section).getByRole("button", { name: en.saveMessage }))).toBe(true);
    expect(within(section).queryByTitle(en.previewFrameTitle)).toBeNull();
  });

  it("removes the tenant's version, going back to Hodor's own", async () => {
    const tenantVersion = versionBody({ language: "pt-BR", source: "tenant", changed_at: "2026-12-06T10:00:00Z" });
    const { sent, user } = show(
      "/tenants/acme/console/messages",
      messages(MESSAGES, {
        "GET /console/api/message-templates": [json(200, templates()), json(200, templates())],
        "GET /console/api/message-templates/email_verification/pt-BR": [
          tagged(200, tenantVersion, "version-1"),
          tagged(200, versionBody({ language: "pt-BR" }), "version-2"),
        ],
        "DELETE /console/api/message-templates/email_verification/pt-BR": [empty(204)],
      }),
    );
    await user.click(await screen.findByRole("button", { name: open("pt-BR") }));
    const section = await editor("pt-BR");
    expect(within(section).getByText(en.versionTenant)).toBeTruthy();
    await user.click(within(section).getByRole("button", { name: en.removeMessage }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(en.removeMessageLead("pt-BR"))).toBeTruthy();
    await user.click(within(dialog).getByRole("button", { name: en.removeMessage }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(sent.find((request) => request.method === "DELETE")?.ifMatch).toBe('"version-1"');
    expect(await within(await editor("pt-BR")).findByText(en.versionBuiltIn)).toBeTruthy();
  });

  it("opens a language nobody writes yet from what the tenant sends in English", async () => {
    const { user } = show(
      "/tenants/acme/console/messages",
      messages(MESSAGES, {
        "GET /console/api/message-templates/email_verification/fr-CA": [problem(404, "notification.template_not_found")],
        "GET /console/api/message-templates/email_verification/en": [tagged(200, versionBody(), "version-1")],
      }),
    );
    await user.click(
      await screen.findByRole("button", { name: `${en.messageTemplateNames["email_verification"] ?? ""}: ${en.openOtherLanguage}` }),
    );
    const dialog = await screen.findByRole("dialog");
    const field = within(dialog).getByLabelText(en.languageTagLabel);
    await pasteInto(user, field, "fr-ca-x");
    expect(disabled(within(dialog).getByRole("button", { name: en.openVersion }))).toBe(true);
    await pasteInto(user, field, "fr-ca");
    await user.click(within(dialog).getByRole("button", { name: en.openVersion }));
    const section = await editor("fr-CA");
    expect(within(section).getByText(en.versionNew)).toBeTruthy();
    expect((within(section).getByLabelText(en.subjectLabel) as HTMLInputElement).value).toBe(
      "Confirm your email address for {{tenant_name}}",
    );
  });

  it("shows a reader the versions with no way to preview, save or remove", async () => {
    const { sent, user } = show(
      "/tenants/acme/console/messages",
      messages(["messages:read"], {
        "GET /console/api/message-sender": [tagged(200, senderBody(), "sender-1")],
        "GET /console/api/message-templates/email_verification/pt-BR": [
          tagged(200, versionBody({ language: "pt-BR", source: "tenant", changed_at: "2026-12-06T10:00:00Z" }), "version-1"),
        ],
      }),
    );
    await user.click(await screen.findByRole("button", { name: open("pt-BR") }));
    const section = await editor("pt-BR");
    for (const label of [en.previewMessage, en.saveMessage, en.removeMessage]) {
      expect(within(section).queryByRole("button", { name: label })).toBeNull();
    }
    expect(screen.queryByRole("button", { name: en.changeSender })).toBeNull();
    expect(screen.queryByRole("button", { name: en.removeSender })).toBeNull();
    expect(sent.some((request) => request.method !== "GET")).toBe(false);
  });
});

describe("the sender", () => {
  it("says why a sender is not in use", async () => {
    show(
      "/tenants/acme/console/messages",
      messages(MESSAGES, {
        "GET /console/api/message-sender": [
          tagged(200, senderBody({ in_use: false, not_in_use_because: "domain_not_verified" }), "sender-1"),
        ],
      }),
    );
    expect(await screen.findByText("no-reply@acme.example")).toBeTruthy();
    expect(screen.getByText(en.senderNotInUse["domain_not_verified"] ?? "")).toBeTruthy();
  });

  it("is set at level 1, and a domain the tenant does not hold verified is refused", async () => {
    const { sent, user } = show(
      "/tenants/acme/console/messages",
      messages(MESSAGES, {
        "PUT /console/api/message-sender": [
          problem(422, "notification.sender_domain_not_verified"),
          tagged(200, senderBody(), "sender-1"),
        ],
      }),
    );
    await user.click(await screen.findByRole("button", { name: en.setSender }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByLabelText(en.typeToConfirm("acme"))).toBeNull();
    await pasteInto(user, within(dialog).getByLabelText(en.senderDisplayNameLabel), "Acme");
    await pasteInto(user, within(dialog).getByLabelText(en.senderAddressLabel), "no-reply@mail.acme.example");
    await user.click(within(dialog).getByRole("button", { name: en.saveSender }));
    expect((await within(dialog).findByRole("alert")).textContent).toContain(
      en.valueInvalid["notification.sender_domain_not_verified"] ?? "",
    );
    await pasteInto(user, within(dialog).getByLabelText(en.senderAddressLabel), "no-reply@acme.example");
    await user.click(within(dialog).getByRole("button", { name: en.saveSender }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(await screen.findByText(en.senderInUse)).toBeTruthy();
    expect(sent.filter((request) => request.method === "PUT").map((request) => request.body)).toEqual([
      { display_name: "Acme", address: "no-reply@mail.acme.example" },
      { display_name: "Acme", address: "no-reply@acme.example" },
    ]);
  });

  it("is removed with the tag of its read", async () => {
    const { sent, user } = show(
      "/tenants/acme/console/messages",
      messages(MESSAGES, {
        "GET /console/api/message-sender": [tagged(200, senderBody(), "sender-1")],
        "DELETE /console/api/message-sender": [empty(204)],
      }),
    );
    await user.click(await screen.findByRole("button", { name: en.removeSender }));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: en.removeSender }));
    expect(await screen.findByText(en.senderNone)).toBeTruthy();
    expect(sent.find((request) => request.method === "DELETE")?.ifMatch).toBe('"sender-1"');
  });
});

describe("language tags", () => {
  it("takes a language and an optional region, and writes them as the server keeps them", () => {
    expect(["es", "pt-BR", "fr-ca", "ast"].every(isLanguageTag)).toBe(true);
    expect(["", "e", "english", "pt-BRA", "pt_BR", "zh-Hant"].some(isLanguageTag)).toBe(false);
    expect(writtenTag(" FR-ca ")).toBe("fr-CA");
    expect(writtenTag("ES")).toBe("es");
  });
});
