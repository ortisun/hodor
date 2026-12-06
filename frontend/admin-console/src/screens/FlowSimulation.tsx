// Simulating a version of the sign-in flow: a form of cases, and the
// results of each case, the version beside the flow in force. A
// simulation changes nothing. See docs/architecture/admin-console.md,
// "The flow editor", and docs/api/admin-api.md, "Simulating".

import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Switch } from "@astryxdesign/core/Switch";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useState } from "react";
import {
  type Application,
  type Client,
  type FlowCase,
  type FlowDecision,
  type FlowSimulationResult,
  type FlowVersionName,
  SIMULATED_MEANS,
} from "../client";
import { type Messages, named } from "../messages";
import { type Chosen, ChooseByName } from "../parts/ChooseByName";
import { SettingsForm } from "../parts/SettingsForm";
import { authenticatorName, versionName } from "./flow";
import { freshId } from "./FlowCondition";

/** The most cases one simulation takes. */
const MOST_CASES = 20;

/** The choice of the application selector that stands for no application. */
const NO_APPLICATION = "none";

/** One case as it is filled in. */
interface Typed {
  id: number;
  who: "user" | "described";
  person: Chosen | null;
  means: string[];
  groups: Chosen[];
  application: string;
  address: string;
  acrValues: string;
  stepUp: boolean;
}

function newCase(): Typed {
  return {
    id: freshId(),
    who: "user",
    person: null,
    means: ["password"],
    groups: [],
    application: NO_APPLICATION,
    address: "",
    acrValues: "",
    stepUp: false,
  };
}

/** What a filled case sends, or `null` while it names nobody. */
export function caseOf(typed: Typed): FlowCase | null {
  const given = (value: string) => (value.trim() === "" ? null : value.trim());
  const context = {
    applicationId: typed.application === NO_APPLICATION ? null : given(typed.application),
    address: given(typed.address),
    acrValues: given(typed.acrValues),
    stepUp: typed.stepUp,
  };
  if (typed.who === "user") {
    return typed.person === null ? null : { person: { userId: typed.person.id }, context };
  }
  return { person: { means: typed.means, groups: typed.groups.map((group) => group.id) }, context };
}

/** What a case is called in its results: the person chosen, or the means described. */
function labelOf(typed: Typed, text: Messages): string {
  return typed.who === "user"
    ? (typed.person?.label ?? "")
    : text.flowDescribedPerson(typed.means.map((means) => named(text.flowMeans, means)));
}

/** A simulation's results, with what each case was called. */
export interface Simulated {
  results: FlowSimulationResult[];
  labels: string[];
  /** What was in force beside the version, as the screen read it. */
  inForce: FlowVersionName | null;
}

interface FormProps {
  client: Client;
  number: number;
  /** The tenant's applications, to choose one by name; `null` when the person may not read them, and its identifier is typed. */
  applications: readonly Application[] | null;
  inForce: FlowVersionName | null;
  onDone: (simulated: Simulated) => void;
  onClose: () => void;
  text: Messages;
}

/**
 * The cases of a simulation, 1 to 20: a person chosen by name, or
 * described by the means they have and their groups, and the context,
 * an application chosen by name, an address, the levels asked for and
 * whether it is a step-up. The form says a simulation changes nothing.
 */
export function FlowSimulationForm({ client, number, applications, inForce, onDone, onClose, text }: FormProps) {
  const [cases, setCases] = useState<Typed[]>(() => [newCase()]);
  const sent = cases.map(caseOf);
  const ready = sent.every((one) => one !== null);

  function change(id: number, changed: Partial<Typed>) {
    setCases((current) => current.map((one) => (one.id === id ? { ...one, ...changed } : one)));
  }

  return (
    <SettingsForm
      action="simulateFlowVersion"
      title={text.flowSimulateTitle(number)}
      lead={text.flowSimulateLead}
      submitLabel={text.flowSimulate}
      ready={ready}
      width={760}
      onClose={onClose}
      text={text}
      onSubmit={async () => {
        const filled = sent.filter((one): one is FlowCase => one !== null);
        const results = await client.simulateFlowVersion(number, filled);
        onDone({ results, labels: cases.map((one) => labelOf(one, text)), inForce });
      }}
    >
      {cases.map((one, index) => (
        <Card key={one.id} padding={3}>
          <div role="group" aria-label={text.flowCaseTitle(index + 1)}>
          <VStack gap={3}>
            <HStack justify="between" vAlign="center" gap={2} wrap="wrap">
              <Heading level={3}>{text.flowCaseTitle(index + 1)}</Heading>
              {cases.length > 1 ? (
                <Button
                  size="sm"
                  label={text.flowRemoveCase(index + 1)}
                  onClick={() => setCases((current) => current.filter((other) => other.id !== one.id))}
                />
              ) : null}
            </HStack>
            <RadioList
              label={text.flowPersonLabel}
              value={one.who}
              onChange={(who) => change(one.id, { who: who === "described" ? "described" : "user" })}
              size="sm"
            >
              <RadioListItem value="user" label={text.flowPersonOfTenant} />
              <RadioListItem value="described" label={text.flowDescribePerson} />
            </RadioList>
            {one.who === "user" ? (
              <ChooseByName
                kind="user"
                client={client}
                label={text.flowPersonChosen}
                value={one.person}
                onChange={(person) => change(one.id, { person })}
                text={text}
              />
            ) : (
              <VStack gap={2}>
                <CheckboxList label={text.flowMeansLabel} value={one.means} onChange={(means) => change(one.id, { means })}>
                  {SIMULATED_MEANS.map((means) => (
                    <CheckboxListItem key={means} value={means} label={named(text.flowMeans, means)} />
                  ))}
                </CheckboxList>
                {one.groups.length === 0 ? null : (
                  <ul className="console-flow-chosen">
                    {one.groups.map((group) => (
                      <li key={group.id}>
                        <HStack gap={2} vAlign="center">
                          <Text>{group.label}</Text>
                          <Button
                            size="sm"
                            variant="ghost"
                            label={text.flowRemoveNamed(group.label)}
                            onClick={() => change(one.id, { groups: one.groups.filter((other) => other.id !== group.id) })}
                          />
                        </HStack>
                      </li>
                    ))}
                  </ul>
                )}
                <ChooseByName
                  kind="group"
                  client={client}
                  label={text.flowAddGroup}
                  value={null}
                  onChange={(group) => {
                    if (group !== null && !one.groups.some((other) => other.id === group.id)) {
                      change(one.id, { groups: [...one.groups, group] });
                    }
                  }}
                  text={text}
                />
              </VStack>
            )}
            {applications === null ? (
              <TextInput
                label={text.flowApplicationIdentifier}
                description={text.flowNoApplicationHint}
                value={one.application === NO_APPLICATION ? "" : one.application}
                onChange={(application) => change(one.id, { application: application.trim() === "" ? NO_APPLICATION : application })}
                autoComplete="off"
                hasSpellCheck={false}
                width="100%"
              />
            ) : (
              <Selector
                label={text.flowApplicationLabel}
                value={one.application}
                onChange={(application) => change(one.id, { application })}
                options={[
                  { value: NO_APPLICATION, label: text.flowNoApplication },
                  ...applications.map((application) => ({ value: application.id, label: application.name })),
                ]}
                width="100%"
              />
            )}
            <HStack gap={3} wrap="wrap">
              <TextInput
                label={text.flowAddressLabel}
                value={one.address}
                onChange={(address) => change(one.id, { address })}
                placeholder="198.51.100.7"
                autoComplete="off"
                hasSpellCheck={false}
              />
              <TextInput
                label={text.flowLevelsLabel}
                description={text.flowLevelsHint}
                value={one.acrValues}
                onChange={(acrValues) => change(one.id, { acrValues })}
                autoComplete="off"
                autoCapitalize="none"
                hasSpellCheck={false}
              />
            </HStack>
            <Switch label={text.flowStepUpLabel} value={one.stepUp} onChange={(stepUp) => change(one.id, { stepUp })} />
          </VStack>
          </div>
        </Card>
      ))}
      {cases.length < MOST_CASES ? (
        <HStack>
          <Button label={text.flowAddCase} onClick={() => setCases((current) => [...current, newCase()])} />
        </HStack>
      ) : null}
    </SettingsForm>
  );
}

/** What one flow decided for a case: each step performed or passed over and why, and whether the sign-in completes. */
function Decision({ title, decision, text }: { title: string; decision: FlowDecision; text: Messages }) {
  const completes = decision.outcome === "completes";
  return (
    <VStack gap={2}>
      <Text type="label">{title}</Text>
      <Text>
        {completes
          ? text.flowCompletes(
              decision.methods.map((method) => authenticatorName(method, text)),
              decision.assurance === null ? null : named(text.flowAssurances, decision.assurance),
              decision.acr,
            )
          : text.flowCannotComplete(decision.because === null ? null : named(text.flowCannotCompleteBecause, decision.because))}
      </Text>
      <ol className="console-flow-decisions">
        {decision.steps.map((step, index) => (
          <li key={`${step.key}-${index}`}>
            {step.decision === "performed"
              ? text.flowStepPerformed(authenticatorName(step.key, text))
              : text.flowStepPassedOver(
                  authenticatorName(step.key, text),
                  step.because === null ? null : named(text.flowPassedOverBecause, step.because),
                )}
            {step.options.length === 0
              ? null
              : ` ${text.flowOptionsOffered(step.options.map((option) => authenticatorName(option, text)))}`}
          </li>
        ))}
      </ol>
      <Text color="secondary">
        {decision.alternatives.length === 0
          ? text.flowNoAlternativesOffered
          : text.flowAlternativesOffered(decision.alternatives.map((kind) => authenticatorName(kind, text)))}
      </Text>
    </VStack>
  );
}

/** The results of a simulation: for each case, the version's decisions and those of the flow in force side by side. */
export function SimulationResults({ number, simulated, text }: { number: number; simulated: Simulated; text: Messages }) {
  return (
    <VStack gap={3}>
      <Heading level={2}>{text.flowSimulationTitle}</Heading>
      <Text color="secondary">{text.flowSimulationChangedNothing}</Text>
      {simulated.results.map((result) => (
        <Card key={result.case} padding={4}>
          <VStack gap={3}>
            <HStack gap={2} vAlign="center" wrap="wrap">
              <Heading level={3}>
                {text.flowCaseResultTitle(result.case + 1, simulated.labels[result.case] ?? "")}
              </Heading>
              <Badge
                variant={result.differs ? "warning" : "neutral"}
                label={result.differs ? text.flowDiffers : text.flowSameDecisions}
              />
            </HStack>
            <div className="console-split">
              <Decision title={text.flowThisVersion(number)} decision={result.version} text={text} />
              <Decision
                title={
                  simulated.inForce === null ? text.flowInForceTitle : text.flowInForceNamed(versionName(simulated.inForce, text))
                }
                decision={result.inForce}
                text={text}
              />
            </div>
          </VStack>
        </Card>
      ))}
    </VStack>
  );
}
