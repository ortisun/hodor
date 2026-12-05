import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useCallback, useState } from "react";
import type { Client, Me, PolicySimulation, ResourceServer } from "../client";
import type { Messages } from "../messages";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { SettingsForm } from "../parts/SettingsForm";

/** The most inputs a simulation takes. */
const MOST_INPUTS = 100;

/** The inputs typed, when they are a JSON array of 1 to 100 objects; `null` otherwise. */
export function inputsIn(typed: string): unknown[] | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(typed);
  } catch {
    return null;
  }
  if (!Array.isArray(parsed) || parsed.length === 0 || parsed.length > MOST_INPUTS) {
    return null;
  }
  return parsed.every((input) => typeof input === "object" && input !== null && !Array.isArray(input)) ? parsed : null;
}

interface Props {
  client: Client;
  me: Me;
  number: number;
  onDone: (asked: PolicySimulation) => void;
  onClose: () => void;
  text: Messages;
}

/** Asks the worker to evaluate a version against inputs for one resource server, beside what is published. */
export function PolicySimulationForm({ client, me, number, onDone, onClose, text }: Props) {
  const mayServers = me.permissions.includes("applications:read");
  const load = useCallback(
    () => (mayServers ? client.listResourceServers() : Promise.resolve<ResourceServer[]>([])),
    [client, mayServers],
  );
  const [servers, again] = useLoaded<ResourceServer[]>(load);
  const [chosen, setServer] = useState("");
  // The first resource server, until the person chooses another.
  const server = chosen !== "" ? chosen : servers.state === "loaded" ? (servers.value[0]?.id ?? "") : "";
  const [typed, setTyped] = useState("");
  const inputs = inputsIn(typed);
  // Refused before it is sent: anything but an array of 1 to 100 objects.
  const refused = typed.trim() !== "" && inputs === null;

  return (
    <SettingsForm
      action="simulatePolicyVersion"
      title={text.simulateTitle(number)}
      lead={text.simulateLead}
      submitLabel={text.simulateVersion}
      ready={server !== "" && inputs !== null}
      onClose={onClose}
      text={text}
      onSubmit={async () => {
        if (inputs !== null) {
          onDone(await client.simulate(number, server, inputs));
        }
      }}
    >
      {servers.state === "loading" ? <Waiting text={text} /> : null}
      {servers.state === "failed" ? <Failed failure={servers.failure} again={again} text={text} /> : null}
      {servers.state === "loaded" ? (
        <Selector
          label={text.simulationServer}
          value={server}
          onChange={setServer}
          options={servers.value.map((found) => ({ value: found.id, label: found.audience }))}
          width="100%"
        />
      ) : null}
      <div className="console-editor">
        <TextArea
          label={text.simulationInputs}
          description={text.simulationInputsHint}
          value={typed}
          onChange={setTyped}
          status={refused ? { type: "error", message: text.simulationInputsInvalid } : undefined}
          rows={10}
          hasSpellCheck={false}
          autoComplete="off"
          width="100%"
        />
      </div>
    </SettingsForm>
  );
}
