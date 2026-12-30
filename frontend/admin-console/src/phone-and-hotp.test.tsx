// A person's phone number and HOTP token on their page (Issue-190): shown,
// never added by an administrator, and removed at level 2 with the address
// typed in full. See docs/architecture/admin-console.md, "The user page".

import { cleanup, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { en } from "./messages/en";
import { ptBR } from "./messages/pt-BR";
import { show } from "./showing";
import { BIA, json, meBody, userBody } from "./testing";

afterEach(cleanup);

const EVERY_PERMISSION = [
  "users:read",
  "users:write",
  "sessions:read",
  "sessions:revoke",
  "credentials:read",
  "credentials:write",
];

/** Bia's phone number, listed before her address and primary of its kind. */
const PHONE = { id: "0193f1c2-0000-7000-8000-0000000000aa", kind: "phone", value: "+5511912345678", verified: true, primary: true };
const ADDRESS = { id: "0193f1c2-0000-7000-8000-0000000000ab", kind: "email", value: "bia@example.com", verified: true, primary: true };

const bia = (identifiers: unknown[]) => () => json(200, userBody(BIA, "bia@example.com", { display_name: "Bia Souza", identifiers }));

const factors = (more: Record<string, unknown> = {}) => () =>
  json(200, {
    authenticator_application: { in_use: false },
    hotp: { in_use: true },
    phone_number: { hint: "••78", second_factor: true },
    keys: [],
    recovery_codes: { remaining: 8 },
    second_factor_required: true,
    ...more,
  });

function biasPage(permissions: string[], users: (() => Response)[], factorAnswers: (() => Response)[], more = {}) {
  return show(`/tenants/acme/console/users/${BIA}`, {
    "GET /console/api/me": [json(200, meBody(permissions))],
    [`GET /console/api/users/${BIA}`]: users.map((answer) => answer()),
    [`GET /console/api/users/${BIA}/sessions`]: [json(200, { items: [] })],
    [`GET /console/api/users/${BIA}/factors`]: factorAnswers.map((answer) => answer()),
    ...more,
  });
}

describe("a person's phone number and HOTP token", () => {
  it("are shown, the number verified among the identifiers, the token and the number among the second factors", async () => {
    biasPage(EVERY_PERMISSION, [bia([PHONE, ADDRESS])], [factors()]);
    expect(await screen.findByText("+5511912345678")).toBeTruthy();
    const identifiers = (await screen.findByRole("heading", { name: en.identifiers })).closest("div") as HTMLElement;
    expect(within(identifiers.parentElement as HTMLElement).getAllByText(en.verified).length).toBe(2);
    expect(await screen.findByText(en.hotpToken)).toBeTruthy();
    expect(screen.getByText("••78")).toBeTruthy();
    expect(screen.getByText(en.phoneCountsAsSecondFactor)).toBeTruthy();
    // The page names the person by their address, never by their number.
    expect(screen.getByRole("heading", { name: "Bia Souza" })).toBeTruthy();
    expect(screen.queryByText(en.phoneOnlyThePerson)).toBeNull();
  });

  it("has no form to add a number: the page says only the person adds one", async () => {
    biasPage(EVERY_PERMISSION, [bia([ADDRESS])], [factors({ phone_number: null, hotp: { in_use: false } })]);
    expect(await screen.findByText(en.phoneOnlyThePerson)).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.removePhoneNumber })).toBeNull();
    expect(screen.queryByRole("button", { name: /phone/i })).toBeNull();
    // Neither the application nor the token is set up.
    expect(await screen.findAllByText(en.notInUse)).toHaveLength(2);
    expect(screen.queryByRole("button", { name: en.removeHotp })).toBeNull();
  });

  it("says when the installation offers no HOTP token", async () => {
    biasPage(EVERY_PERMISSION, [bia([ADDRESS])], [factors({ phone_number: null, hotp: null })]);
    expect(await screen.findByText(en.noHotpOffered)).toBeTruthy();
  });

  it("removes the HOTP token at level 2, with the address typed in full, saying it was the last second factor", async () => {
    const { sent, user } = biasPage(
      EVERY_PERMISSION,
      [bia([PHONE, ADDRESS])],
      [factors({ phone_number: null }), factors({ phone_number: null, hotp: { in_use: false }, recovery_codes: { remaining: 0 } })],
      { [`DELETE /console/api/users/${BIA}/factors/hotp`]: [new Response(null, { status: 204 })] },
    );
    await user.click(await screen.findByRole("button", { name: en.removeHotp }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("heading", { name: en.removeHotp })).toBeTruthy();
    expect(within(dialog).getByText(en.level(2), { exact: false })).toBeTruthy();
    expect(within(dialog).getByText(en.removeConsequenceLast)).toBeTruthy();
    expect(within(dialog).getByText(en.removeConsequenceLocked)).toBeTruthy();
    const confirm = within(dialog).getByRole("button", { name: en.remove });
    expect(confirm.getAttribute("aria-disabled")).toBe("true");
    // The address, not the number that is listed first.
    await user.click(within(dialog).getByLabelText(en.typeToConfirm("bia@example.com")));
    await user.paste("bia@example.com");
    await user.click(confirm);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(await screen.findAllByText(en.notInUse)).toHaveLength(2);
    expect(screen.queryByRole("button", { name: en.removeHotp })).toBeNull();
    expect(sent.find((request) => request.method === "DELETE")?.path).toBe(`/console/api/users/${BIA}/factors/hotp`);
  });

  it("removes the phone number at level 2, saying only the person adds one again, and reads the person again", async () => {
    const { sent, user } = biasPage(
      EVERY_PERMISSION,
      [bia([PHONE, ADDRESS]), bia([ADDRESS])],
      [factors({ hotp: { in_use: false } }), factors({ hotp: { in_use: false }, phone_number: null })],
      { [`DELETE /console/api/users/${BIA}/phone-number`]: [new Response(null, { status: 204 })] },
    );
    await user.click(await screen.findByRole("button", { name: en.removePhoneNumber }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByRole("heading", { name: en.removePhoneNumber })).toBeTruthy();
    expect(within(dialog).getByText(en.level(2), { exact: false })).toBeTruthy();
    expect(within(dialog).getByText(en.removeConsequenceIdentifier)).toBeTruthy();
    expect(within(dialog).getByText(en.removeConsequenceAddsAgainValue)).toBeTruthy();
    // The number was the last second factor.
    expect(await within(dialog).findByText(en.removeConsequenceLast)).toBeTruthy();
    await user.click(within(dialog).getByLabelText(en.typeToConfirm("bia@example.com")));
    await user.paste("bia@example.com");
    await user.click(within(dialog).getByRole("button", { name: en.remove }));
    expect(await screen.findByText(en.phoneOnlyThePerson)).toBeTruthy();
    expect(screen.queryByText("+5511912345678")).toBeNull();
    expect(sent.find((request) => request.method === "DELETE")?.path).toBe(`/console/api/users/${BIA}/phone-number`);
  });

  it("says nothing of the last second factor when the number is not one", async () => {
    const { user } = biasPage(
      EVERY_PERMISSION,
      [bia([PHONE, ADDRESS])],
      [factors({ phone_number: { hint: "••78", second_factor: false } })],
    );
    expect(await screen.findByText(en.phoneSignsInOnly)).toBeTruthy();
    await user.click(await screen.findByRole("button", { name: en.removePhoneNumber }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByText(en.removeConsequenceLast)).toBeNull();
  });

  it("are offered for removal only to whoever may remove them", async () => {
    biasPage(["users:read", "sessions:read", "credentials:read"], [bia([PHONE, ADDRESS])], [factors()]);
    expect(await screen.findByText("••78")).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.removePhoneNumber })).toBeNull();
    expect(screen.queryByRole("button", { name: en.removeHotp })).toBeNull();
    cleanup();

    // The number is the person's, under users:write; the token a credential, under credentials:write.
    biasPage(["users:read", "users:write", "sessions:read", "credentials:read"], [bia([PHONE, ADDRESS])], [factors()]);
    expect(await screen.findByRole("button", { name: en.removePhoneNumber })).toBeTruthy();
    expect(screen.queryByRole("button", { name: en.removeHotp })).toBeNull();
  });
});

describe("the words of phone numbers and HOTP tokens", () => {
  it("exist in Brazilian Portuguese", () => {
    expect(ptBR.removePhoneNumber).not.toBe(en.removePhoneNumber);
    expect(ptBR.textMessagesTitle).not.toBe(en.textMessagesTitle);
    expect(ptBR.valueInvalid["identity.phone_number_not_found"]).toBeTruthy();
    expect(ptBR.valueInvalid["credential.hotp_not_found"]).toBeTruthy();
  });
});
