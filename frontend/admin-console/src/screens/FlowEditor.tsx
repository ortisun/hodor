// The flow editor: a version of the sign-in flow edited with forms, not
// as text. See docs/architecture/admin-console.md, "The flow editor".

import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef, useState } from "react";
import {
  type Application,
  type Client,
  FLOW_ASSURANCES,
  FLOW_REQUIREMENTS,
  type Failure,
  type FlowAssurance,
  type FlowAuthenticators,
  type FlowDocument,
  type FlowProblem,
  type FlowRequirement,
} from "../client";
import { type Messages, named } from "../messages";
import { FormFailure } from "../parts/FormFailure";
import { asFailure } from "../parts/Loaded";
import { authenticatorName, type Naming, Problems, problemsByKey } from "./flow";
import { ConditionField, conditionOf, freshId, newPart, type Part, partOf } from "./FlowCondition";

/** What the selector of a new step offers for a choice of second factors. */
const CHOICE = "choice";

/** The name a new choice is given, as the guide names it, when no step has it yet. */
const CHOICE_KEY = "second_factor";

/** A step as the editor holds it, with a key of its own so that moving it keeps its fields. */
export interface EditedStep {
  id: number;
  authenticator: string | null;
  key: string;
  choice: string[];
  requirement: FlowRequirement;
  condition: Part | null;
  substitutes: string[];
}

/** What the editor holds: the document, its steps and conditions in the editor's own shape. */
export interface Edited {
  description: string;
  minimumAssurance: FlowAssurance;
  steps: EditedStep[];
  alternatives: string[];
}

/** The editor's state for a document. */
export function editedOf(document: FlowDocument): Edited {
  return {
    description: document.description,
    minimumAssurance: document.minimumAssurance,
    steps: document.steps.map((step) => ({
      id: freshId(),
      authenticator: step.authenticator,
      key: step.key ?? "",
      choice: step.choice,
      requirement: step.requirement,
      condition: step.condition === null ? null : partOf(step.condition),
      substitutes: step.substitutes,
    })),
    alternatives: document.alternatives,
  };
}

/** The document the editor's state writes: the whole of it, as the interface takes it. */
export function documentOf(edited: Edited): FlowDocument {
  return {
    description: edited.description,
    minimumAssurance: edited.minimumAssurance,
    steps: edited.steps.map((step) => ({
      authenticator: step.authenticator,
      key: step.authenticator === null ? step.key.trim() : null,
      choice: step.authenticator === null ? step.choice : [],
      requirement: step.requirement,
      condition: step.requirement === "conditional" && step.condition !== null ? conditionOf(step.condition) : null,
      substitutes: step.requirement === "required" ? [] : step.substitutes,
    })),
    alternatives: edited.alternatives,
  };
}

/** The checked boxes in the order they were checked: those kept first, as they were, then the new ones. */
function inOrderChecked(before: readonly string[], checked: readonly string[]): string[] {
  return [...before.filter((kind) => checked.includes(kind)), ...checked.filter((kind) => !before.includes(kind))];
}

interface Props {
  document: FlowDocument;
  authenticators: FlowAuthenticators;
  /** The problems of the report last read. */
  problems: readonly FlowProblem[];
  naming: Naming;
  applications: readonly Application[] | null;
  learn: (id: string, name: string) => void;
  client: Client;
  text: Messages;
  /** Saves the whole document. A failure it throws is shown in the editor, which keeps what was edited. */
  onSave: (document: FlowDocument) => Promise<void>;
  /** Shows the latest version when the save was refused because someone changed the draft since it was read. */
  onLatest: () => void;
}

/**
 * The editor of a draft: its description and minimum assurance, a card
 * for each step with its requirement, condition and substitutes and the
 * buttons that move and remove it, a card for each alternative, and what
 * may be added, only as `GET /flow/authenticators` allows. Each problem of
 * the report is shown on its step's card. Every control is a button, a
 * field or a list the keyboard reaches; a step moved keeps the focus on
 * the button that moved it.
 */
export function FlowEditor({ document, authenticators, problems, naming, applications, learn, client, text, onSave, onLatest }: Props) {
  const [edited, setEdited] = useState<Edited>(() => editedOf(document));
  const [adding, setAdding] = useState("");
  const [addingAlternative, setAddingAlternative] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);
  const list = useRef<HTMLOListElement>(null);
  // The button that moved a step, to give it the focus once the step is in its new place.
  const moved = useRef<{ id: number; direction: "up" | "down" } | null>(null);

  useLayoutEffect(() => {
    const done = moved.current;
    if (done === null || list.current === null) {
      return;
    }
    moved.current = null;
    const card = list.current.querySelector(`[data-step="${done.id}"]`);
    const same = card?.querySelector<HTMLButtonElement>(`[data-move="${done.direction}"] button`);
    const other = card?.querySelector<HTMLButtonElement>(`[data-move="${done.direction === "up" ? "down" : "up"}"] button`);
    // At the top or the bottom the button that moved it is off: the other one keeps the focus in the card.
    (same?.getAttribute("aria-disabled") === "true" || same?.disabled ? other : same)?.focus();
  });

  const { facts, members } = authenticators;
  const byKind = new Map(authenticators.authenticators.map((found) => [found.kind, found]));
  const used = new Set([
    ...edited.steps.flatMap((step) => (step.authenticator === null ? step.choice : [step.authenticator])),
    ...edited.alternatives,
  ]);
  const usable = (as: string) =>
    authenticators.authenticators.filter((found) => found.usedAs.includes(as) && found.offered).map((found) => found.kind);
  const newSteps = usable("step").filter((kind) => !used.has(kind));
  const choiceOffered = usable("option").length > 0;
  const newAlternatives = usable("alternative").filter((kind) => !used.has(kind));
  const notOffered = authenticators.authenticators.filter((found) => !found.offered);
  const byKey = problemsByKey(problems);

  function change(id: number, changed: Partial<EditedStep>) {
    setEdited((current) => ({
      ...current,
      steps: current.steps.map((step) => (step.id === id ? { ...step, ...changed } : step)),
    }));
  }

  function move(id: number, direction: "up" | "down") {
    setEdited((current) => {
      const at = current.steps.findIndex((step) => step.id === id);
      const to = direction === "up" ? at - 1 : at + 1;
      if (at < 0 || to < 0 || to >= current.steps.length) {
        return current;
      }
      const steps = [...current.steps];
      const [step] = steps.splice(at, 1);
      if (step !== undefined) {
        steps.splice(to, 0, step);
      }
      return { ...current, steps };
    });
    moved.current = { id, direction };
  }

  function addStep() {
    if (adding === "") {
      return;
    }
    const step: EditedStep =
      adding === CHOICE
        ? {
            id: freshId(),
            authenticator: null,
            key: edited.steps.some((other) => other.authenticator === null && other.key === CHOICE_KEY) ? "" : CHOICE_KEY,
            choice: [],
            requirement: "conditional",
            condition: newPart("fact", facts.includes("stronger_assurance_needed") ? ["stronger_assurance_needed"] : facts),
            substitutes: [],
          }
        : {
            id: freshId(),
            authenticator: adding,
            key: "",
            choice: [],
            requirement: "required",
            condition: null,
            substitutes: [],
          };
    setEdited((current) => ({ ...current, steps: [...current.steps, step] }));
    setAdding("");
  }

  async function save() {
    if (busy) {
      return;
    }
    setBusy(true);
    setFailure(null);
    try {
      await onSave(documentOf(edited));
    } catch (thrown) {
      setFailure(asFailure(thrown));
    } finally {
      setBusy(false);
    }
  }

  return (
    <VStack gap={5}>
      <VStack gap={3}>
        <TextArea
          label={text.flowDescriptionLabel}
          description={text.flowDescriptionHint}
          value={edited.description}
          onChange={(description) => setEdited((current) => ({ ...current, description }))}
          rows={2}
          maxLength={500}
          width="100%"
        />
        <RadioList
          label={text.flowMinimumAssurance}
          value={edited.minimumAssurance}
          onChange={(chosen) =>
            setEdited((current) => ({
              ...current,
              minimumAssurance: FLOW_ASSURANCES.find((assurance) => assurance === chosen) ?? "single_factor",
            }))
          }
          size="sm"
        >
          {FLOW_ASSURANCES.map((assurance) => (
            <RadioListItem
              key={assurance}
              value={assurance}
              label={named(text.flowAssurances, assurance)}
              description={named(text.flowAssuranceHints, assurance)}
            />
          ))}
        </RadioList>
      </VStack>

      <VStack gap={3}>
        <Heading level={2}>{text.flowStepsTitle}</Heading>
        <ol className="console-flow-steps" ref={list}>
          {edited.steps.map((step, index) => {
            const choice = step.authenticator === null;
            const requirements = choice ? FLOW_REQUIREMENTS.filter((requirement) => requirement !== "required") : FLOW_REQUIREMENTS;
            const options = [...new Set([...usable("option"), ...step.choice])];
            const substitutes = [...new Set([...usable("substitute"), ...step.substitutes])];
            const title = choice
              ? text.flowChoiceTitle(step.key, step.choice.map((option) => authenticatorName(option, text)))
              : authenticatorName(step.authenticator ?? "", text);
            return (
              <li key={step.id} data-step={step.id}>
                <Card padding={4}>
                  <VStack gap={3}>
                    <Heading level={3}>{text.flowStepTitle(index + 1, title)}</Heading>
                    {choice ? (
                      <>
                        <TextInput
                          label={text.flowChoiceNameLabel}
                          description={text.flowChoiceNameHint}
                          value={step.key}
                          onChange={(key) => change(step.id, { key })}
                          autoComplete="off"
                          autoCapitalize="none"
                          hasSpellCheck={false}
                          width="100%"
                        />
                        <CheckboxList
                          label={text.flowChoiceOptionsLabel}
                          description={text.flowChoiceOptionsHint}
                          value={step.choice}
                          onChange={(checked) => change(step.id, { choice: inOrderChecked(step.choice, checked) })}
                        >
                          {options.map((kind) => (
                            <CheckboxListItem key={kind} value={kind} label={authenticatorName(kind, text)} />
                          ))}
                        </CheckboxList>
                      </>
                    ) : null}
                    <Selector
                      label={text.flowRequirementLabel}
                      value={step.requirement}
                      onChange={(chosen) => {
                        const requirement = FLOW_REQUIREMENTS.find((each) => each === chosen) ?? "required";
                        change(step.id, {
                          requirement,
                          condition:
                            requirement === "conditional" ? (step.condition ?? newPart("fact", facts)) : step.condition,
                        });
                      }}
                      options={requirements.map((requirement) => ({
                        value: requirement,
                        label: named(text.flowRequirements, requirement),
                      }))}
                    />
                    {step.requirement === "conditional" && step.condition !== null ? (
                      <ConditionField
                        part={step.condition}
                        onChange={(condition) => change(step.id, { condition })}
                        facts={facts}
                        members={members}
                        applications={applications}
                        naming={naming}
                        learn={learn}
                        client={client}
                        text={text}
                      />
                    ) : null}
                    {step.requirement !== "required" && substitutes.length > 0 ? (
                      <CheckboxList
                        label={text.flowSubstitutesLabel}
                        description={text.flowSubstitutesHint}
                        value={step.substitutes}
                        onChange={(checked) => change(step.id, { substitutes: inOrderChecked(step.substitutes, checked) })}
                      >
                        {substitutes.map((kind) => (
                          <CheckboxListItem key={kind} value={kind} label={authenticatorName(kind, text)} />
                        ))}
                      </CheckboxList>
                    ) : null}
                    <Problems problems={byKey.get(choice ? step.key : (step.authenticator ?? "")) ?? []} text={text} />
                    <HStack gap={2} wrap="wrap">
                      <span data-move="up">
                        <Button
                          size="sm"
                          label={text.flowMoveUp}
                          isDisabled={index === 0}
                          onClick={() => move(step.id, "up")}
                        />
                      </span>
                      <span data-move="down">
                        <Button
                          size="sm"
                          label={text.flowMoveDown}
                          isDisabled={index === edited.steps.length - 1}
                          onClick={() => move(step.id, "down")}
                        />
                      </span>
                      <Button
                        size="sm"
                        variant="destructive"
                        label={text.flowRemoveStep(title)}
                        onClick={() =>
                          setEdited((current) => ({ ...current, steps: current.steps.filter((other) => other.id !== step.id) }))
                        }
                      />
                    </HStack>
                  </VStack>
                </Card>
              </li>
            );
          })}
        </ol>
        {newSteps.length > 0 || choiceOffered ? (
          <HStack gap={2} vAlign="end" wrap="wrap">
            <Selector
              label={text.flowNewStepLabel}
              value={adding}
              placeholder={text.flowChooseStep}
              onChange={setAdding}
              options={[
                ...newSteps.map((kind) => ({ value: kind, label: authenticatorName(kind, text) })),
                ...(choiceOffered ? [{ value: CHOICE, label: text.flowChoiceOfSecondFactors }] : []),
              ]}
            />
            <Button label={text.flowAddStep} isDisabled={adding === ""} onClick={addStep} />
          </HStack>
        ) : null}
        {notOffered.length === 0 ? null : (
          <Text color="secondary">
            {text.flowNotOfferedHere(
              notOffered.map((found) =>
                found.whyNot === null
                  ? authenticatorName(found.kind, text)
                  : `${authenticatorName(found.kind, text)} (${named(text.flowWhyNot, found.whyNot)})`,
              ),
            )}
          </Text>
        )}
      </VStack>

      <VStack gap={3}>
        <Heading level={2}>{text.flowAlternativesTitle}</Heading>
        {edited.alternatives.length === 0 ? <Text color="secondary">{text.flowNoAlternatives}</Text> : null}
        <ul className="console-flow-steps">
          {edited.alternatives.map((kind) => (
            <li key={kind}>
              <Card padding={3}>
                <VStack gap={2}>
                  <HStack justify="between" vAlign="center" gap={2} wrap="wrap">
                    <Text type="label">{authenticatorName(kind, text)}</Text>
                    <Button
                      size="sm"
                      variant="destructive"
                      label={text.flowRemoveAlternative(authenticatorName(kind, text))}
                      onClick={() =>
                        setEdited((current) => ({
                          ...current,
                          alternatives: current.alternatives.filter((other) => other !== kind),
                        }))
                      }
                    />
                  </HStack>
                  {byKind.get(kind)?.offered === false ? <Text color="secondary">{text.flowNotOffered}</Text> : null}
                  <Problems problems={byKey.get(kind) ?? []} text={text} />
                </VStack>
              </Card>
            </li>
          ))}
        </ul>
        {newAlternatives.length > 0 ? (
          <HStack gap={2} vAlign="end" wrap="wrap">
            <Selector
              label={text.flowNewAlternativeLabel}
              value={addingAlternative}
              placeholder={text.flowChooseStep}
              onChange={setAddingAlternative}
              options={newAlternatives.map((kind) => ({ value: kind, label: authenticatorName(kind, text) }))}
            />
            <Button
              label={text.flowAddAlternative}
              isDisabled={addingAlternative === ""}
              onClick={() => {
                if (addingAlternative !== "") {
                  setEdited((current) => ({ ...current, alternatives: [...current.alternatives, addingAlternative] }));
                  setAddingAlternative("");
                }
              }}
            />
          </HStack>
        ) : null}
      </VStack>

      <VStack gap={2}>
        <FormFailure failure={failure} onLatest={onLatest} text={text} />
        <HStack gap={2}>
          <Button variant="primary" label={text.flowSaveDraft} isLoading={busy} onClick={() => void save()} />
        </HStack>
        <Text color="secondary">{text.flowSaveHint}</Text>
      </VStack>
    </VStack>
  );
}

