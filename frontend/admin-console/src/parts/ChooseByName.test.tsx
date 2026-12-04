import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { afterEach, describe, expect, it } from "vitest";
import type { Client } from "../client";
import { en } from "../messages/en";
import { ANA, EMERGENCY, json, scripted, userBody } from "../testing";
import { ChooseByName, type Chosen } from "./ChooseByName";

afterEach(cleanup);

function Field({ client, seen }: { client: Client; seen: (chosen: Chosen | null) => void }) {
  const [value, setValue] = useState<Chosen | null>(null);
  return (
    <ChooseByName
      kind="user"
      client={client}
      label="Person"
      value={value}
      onChange={(chosen) => {
        setValue(chosen);
        seen(chosen);
      }}
      text={en}
    />
  );
}

describe("choosing a person by name", () => {
  it("searches from two characters and keeps the identifier of the one chosen", async () => {
    const { client, sent } = scripted({
      "GET /console/api/users?search=an&limit=10": [
        json(200, { items: [userBody(ANA, "ana@example.com", { display_name: "Ana Silva" })] }),
      ],
    });
    let chosen: Chosen | null = null;
    const user = userEvent.setup();
    render(<Field client={client} seen={(value) => (chosen = value)} />);
    await user.type(screen.getByRole("combobox", { name: "Person" }), "a");
    expect(sent).toHaveLength(0);
    await user.type(screen.getByRole("combobox", { name: "Person" }), "n");
    await user.click(await screen.findByRole("option", { name: "Ana Silva (ana@example.com)" }));
    await waitFor(() => expect(chosen).toEqual({ id: ANA, label: "Ana Silva (ana@example.com)" }));
    expect(sent).toHaveLength(1);
  });

  it("takes an identifier pasted whole without asking the server", async () => {
    const { client, sent } = scripted({});
    let chosen: Chosen | null = null;
    const user = userEvent.setup();
    render(<Field client={client} seen={(value) => (chosen = value)} />);
    await user.click(screen.getByRole("combobox", { name: "Person" }));
    await user.paste(EMERGENCY.toUpperCase());
    await user.click(await screen.findByRole("option", { name: EMERGENCY }));
    await waitFor(() => expect(chosen).toEqual({ id: EMERGENCY, label: EMERGENCY }));
    expect(sent).toHaveLength(0);
  });
});
