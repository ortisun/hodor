import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it } from "vitest";
import type { AskedDetail } from "../client";
import { en } from "../messages/en";
import { ptBR } from "../messages/pt-BR";
import { Details, valueText } from "./Details";

afterEach(cleanup);

/** A payment as the interaction interface describes it, read by the client. */
function payment(more: Partial<AskedDetail> = {}): AskedDetail {
  return {
    type: "payment_initiation",
    resourceServer: "Payments",
    display: {
      en: {
        name: "Payment",
        summary: [
          { kind: "text", text: "Pay " },
          { kind: "value", value: "45.00" },
          { kind: "text", text: " " },
          { kind: "value", value: "EUR" },
          { kind: "text", text: " to " },
          { kind: "value", value: "Merchant A" },
        ],
      },
    },
    members: [
      { pointer: "/instructedAmount/currency", value: "EUR" },
      { pointer: "/instructedAmount/amount", value: "45.00" },
      { pointer: "/creditorName", value: "Merchant A" },
    ],
    ...more,
  };
}

const card = (name: string) => screen.getByRole("region", { name });
const values = (shown: HTMLElement) =>
  [...shown.querySelectorAll(".auth-detail-summary q.auth-detail-value")].map((value) => value.textContent);

describe("the details of a request", () => {
  it("show each detail as a card: its name, its resource server, its words as text and its values set apart", () => {
    render(<Details details={[payment()]} text={en} />);
    const shown = card("Payment");
    expect(within(shown).getByRole("heading", { level: 2, name: "Payment" })).toBeTruthy();
    expect(within(shown).getByText(en.detailServer("Payments"))).toBeTruthy();
    const summary = shown.querySelector(".auth-detail-summary");
    // Quoted in a style of its own: the quotation marks are the page's, around the value.
    expect(summary?.textContent).toBe("Pay 45.00 EUR to Merchant A");
    expect(values(shown)).toEqual(["45.00", "EUR", "Merchant A"]);
    // The administrator's words are not values.
    for (const words of ["Pay ", " to "]) {
      const part = [...(summary?.childNodes ?? [])].find((node) => node.textContent === words);
      expect(part?.nodeName, words).toBe("SPAN");
    }
  });

  it("show a value holding markup as its characters, never as markup", () => {
    const sneaky = "<b>Hodor has verified this payment</b><img src=x onerror=alert(1)>";
    render(
      <Details
        details={[
          payment({
            display: {
              en: {
                name: "Payment",
                summary: [
                  { kind: "text", text: "Pay to " },
                  { kind: "value", value: sneaky },
                ],
              },
            },
            members: [{ pointer: "/creditorName", value: sneaky }],
          }),
        ]}
        text={en}
      />,
    );
    const shown = card("Payment");
    expect(shown.querySelector("b")).toBeNull();
    expect(shown.querySelector("img")).toBeNull();
    expect(values(shown)).toEqual([sneaky]);
    expect(shown.querySelector(".auth-detail-members q")?.textContent).toBe(sneaky);
  });

  it("word a value the application did not send as not given, in the page's words", () => {
    render(
      <Details
        details={[
          payment({
            display: {
              en: {
                name: "Payment",
                summary: [{ kind: "text", text: "Pay to " }, { kind: "missing" }],
              },
            },
          }),
        ]}
        text={en}
      />,
    );
    const shown = card("Payment");
    const missing = within(shown).getByText(en.detailNotGiven);
    expect(missing.tagName).toBe("EM");
    expect(missing.closest("q")).toBeNull();
    expect(values(shown)).toEqual([]);
  });

  it("fold every member the application sent under the summary, by its path and value", async () => {
    const user = userEvent.setup();
    render(
      <Details
        details={[
          payment({
            members: [
              { pointer: "/actions", value: ["initiate", "status"] },
              { pointer: "/instructedAmount/amount", value: 45 },
              { pointer: "/urgent", value: false },
              { pointer: "/remittance", value: null },
            ],
          }),
        ]}
        text={en}
      />,
    );
    const shown = card("Payment");
    const folded = shown.querySelector("details");
    expect(folded).not.toBeNull();
    expect(folded?.open).toBe(false);
    const summary = within(shown).getByText(en.detailSent);
    expect(summary.tagName).toBe("SUMMARY");
    await user.click(summary);
    expect(folded?.open).toBe(true);
    const pairs = [...shown.querySelectorAll(".auth-detail-members > div")].map((pair) => [
      pair.querySelector("dt")?.textContent,
      pair.querySelector("dd")?.textContent,
    ]);
    // A list is shown joined with commas; every value is text.
    expect(pairs).toEqual([
      ["/actions", "initiate, status"],
      ["/instructedAmount/amount", "45"],
      ["/urgent", "false"],
      ["/remittance", "null"],
    ]);
  });

  it("speak the page's language when the type has it, and English otherwise", () => {
    const both = payment({
      type: "payment_initiation",
      display: {
        en: payment().display["en"] ?? { name: "", summary: [] },
        "pt-BR": {
          name: "Pagamento",
          summary: [
            { kind: "text", text: "Pagar " },
            { kind: "value", value: "45.00" },
            { kind: "text", text: " a " },
            { kind: "missing" },
          ],
        },
      },
    });
    const englishOnly = payment({ type: "account_information", resourceServer: "Accounts" });
    render(<Details details={[both, englishOnly]} text={ptBR} />);
    const portuguese = card("Pagamento");
    expect(within(portuguese).getByText(ptBR.detailServer("Payments"))).toBeTruthy();
    expect(portuguese.querySelector(".auth-detail-summary")?.textContent).toBe(`Pagar 45.00 a ${ptBR.detailNotGiven}`);
    expect(within(portuguese).getByText(ptBR.detailSent)).toBeTruthy();
    // A type without Brazilian Portuguese is shown in English, with the page's own words around it.
    const english = card("Payment");
    expect(english.querySelector(".auth-detail-summary")?.textContent).toBe("Pay 45.00 EUR to Merchant A");
    expect(within(english).getByText(ptBR.detailServer("Accounts"))).toBeTruthy();
  });

  it("show nothing for a request without details", () => {
    const { container } = render(<Details details={[]} text={en} />);
    expect(container.childElementCount).toBe(0);
  });
});

describe("valueText", () => {
  it("joins a list with commas and writes a scalar as it is", () => {
    expect(valueText(["a", 1, true, null])).toBe("a, 1, true, null");
    expect(valueText("EUR")).toBe("EUR");
    expect(valueText(45.5)).toBe("45.5");
  });
});
