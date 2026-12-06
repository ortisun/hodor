// The condition of a conditional step, built in place: a fact chosen from
// a list, applications and groups chosen by name, ranges of addresses one a
// line, and All of, Any of and Not to combine them, at most three levels
// deep, as the server allows. See docs/architecture/admin-console.md,
// "The flow editor", and docs/architecture/contexts/authentication.md,
// "Steps and authenticators".

import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useState } from "react";
import { isIdentifier } from "../address";
import { type Application, type Client, FLOW_COMBINERS, type FlowCondition } from "../client";
import { type Messages, named } from "../messages";
import { ChooseByName } from "../parts/ChooseByName";
import { linesIn } from "../parts/SettingsForm";
import { conditionSentence, type Naming } from "./flow";

/** The most levels of All of, Any of and Not one condition holds. */
export const MOST_COMBINED = 3;

let made = 0;

/** A key of its own for each part, so that removing one keeps the others' fields. */
export function freshId(): number {
  made += 1;
  return made;
}

/**
 * A part of a condition as the editor holds it: the ranges of addresses
 * as they were typed, one a line, so that a line can be started; the rest
 * as the document writes them.
 */
export type Part =
  | { id: number; kind: "fact"; fact: string }
  | { id: number; kind: "application_in" | "member_of"; values: string[] }
  | { id: number; kind: "address_in"; typed: string }
  | { id: number; kind: "all" | "any"; parts: Part[] }
  | { id: number; kind: "not"; part: Part };

/** A part as the editor holds it, from a condition of the document. */
export function partOf(condition: FlowCondition): Part {
  const id = freshId();
  switch (condition.kind) {
    case "fact":
      return { id, kind: "fact", fact: condition.fact };
    case "address_in":
      return { id, kind: "address_in", typed: condition.values.join("\n") };
    case "all":
    case "any":
      return { id, kind: condition.kind, parts: condition.parts.map(partOf) };
    case "not":
      return { id, kind: "not", part: partOf(condition.part) };
    default:
      return { id, kind: condition.kind, values: condition.values };
  }
}

/** The condition a part writes in the document. */
export function conditionOf(part: Part): FlowCondition {
  switch (part.kind) {
    case "fact":
      return { kind: "fact", fact: part.fact };
    case "address_in":
      return { kind: "address_in", values: linesIn(part.typed) };
    case "all":
    case "any":
      return { kind: part.kind, parts: part.parts.map(conditionOf) };
    case "not":
      return { kind: "not", part: conditionOf(part.part) };
    default:
      return { kind: part.kind, values: part.values };
  }
}

/** A new part of a kind: the first fact, an empty list, or a combination of one fact. */
export function newPart(kind: string, facts: readonly string[]): Part {
  const id = freshId();
  const fact = (): Part => ({ id: freshId(), kind: "fact", fact: facts[0] ?? "stronger_assurance_needed" });
  switch (kind) {
    case "application_in":
    case "member_of":
      return { id, kind, values: [] };
    case "address_in":
      return { id, kind, typed: "" };
    case "all":
    case "any":
      return { id, kind, parts: [fact()] };
    case "not":
      return { id, kind, part: fact() };
    default:
      return { ...fact(), id };
  }
}

interface Shared {
  /** The facts and the members the server says a condition may use. */
  facts: readonly string[];
  members: readonly string[];
  /** The tenant's applications, to choose them by name; `null` when the person may not read them, and identifiers are typed. */
  applications: readonly Application[] | null;
  naming: Naming;
  /** Remembers the name a group was chosen by. */
  learn: (id: string, name: string) => void;
  client: Client;
  text: Messages;
}

interface PartProps extends Shared {
  part: Part;
  /** What names this part: "Condition", "Part 2", "Condition that does not hold". */
  label: string;
  /** How many of All of, Any of and Not stand above it. */
  combined: number;
  onChange: (part: Part) => void;
  onRemove?: () => void;
}

/** One chosen application or group, and the button that takes it out. */
function Chosen({ name, onRemove, text }: { name: string; onRemove: () => void; text: Messages }) {
  return (
    <li>
      <HStack gap={2} vAlign="center">
        <Text>{name}</Text>
        <Button size="sm" variant="ghost" label={text.flowRemoveNamed(name)} onClick={onRemove} />
      </HStack>
    </li>
  );
}

/** Adds the identifier of an application typed whole, for a person who may not read applications. */
function TypedApplication({ onAdd, text }: { onAdd: (id: string) => void; text: Messages }) {
  const [typed, setTyped] = useState("");
  const ready = isIdentifier(typed.trim());
  return (
    <HStack gap={2} vAlign="end">
      <TextInput
        label={text.flowApplicationIdentifier}
        value={typed}
        onChange={setTyped}
        autoComplete="off"
        hasSpellCheck={false}
        width="100%"
      />
      <Button
        label={text.flowAddApplication}
        isDisabled={!ready}
        onClick={() => {
          onAdd(typed.trim().toLowerCase());
          setTyped("");
        }}
      />
    </HStack>
  );
}

/** One part of a condition and, for a combination, the parts it combines. */
function PartField({ part, label, combined, onChange, onRemove, ...shared }: PartProps) {
  const { facts, members, applications, naming, learn, client, text } = shared;
  const kinds = ["fact", ...members].filter(
    (kind) => combined < MOST_COMBINED || !(FLOW_COMBINERS as readonly string[]).includes(kind),
  );
  const below = combined + ((FLOW_COMBINERS as readonly string[]).includes(part.kind) ? 1 : 0);

  function add(id: string) {
    if (part.kind === "application_in" || part.kind === "member_of") {
      onChange({ ...part, values: part.values.includes(id) ? part.values : [...part.values, id] });
    }
  }

  return (
    <div className="console-condition" role="group" aria-label={label}>
      <VStack gap={2}>
        <HStack gap={2} vAlign="end" wrap="wrap">
          <Selector
            label={label}
            value={part.kind}
            onChange={(kind) => onChange(newPart(kind, facts))}
            options={kinds.map((kind) => ({ value: kind, label: named(text.flowConditionKinds, kind) }))}
          />
          {onRemove === undefined ? null : <Button size="sm" label={text.flowRemovePart(label)} onClick={onRemove} />}
        </HStack>
        {part.kind === "fact" ? (
          <Selector
            label={text.flowFactLabel}
            value={part.fact}
            onChange={(fact) => onChange({ ...part, fact })}
            options={(facts.includes(part.fact) ? facts : [...facts, part.fact]).map((fact) => ({
              value: fact,
              label: named(text.flowFacts, fact),
            }))}
          />
        ) : null}
        {part.kind === "address_in" ? (
          <TextArea
            label={text.flowRangesLabel}
            description={text.flowRangesHint}
            value={part.typed}
            onChange={(typed) => onChange({ ...part, typed })}
            rows={3}
            hasSpellCheck={false}
            autoComplete="off"
            width="100%"
          />
        ) : null}
        {part.kind === "application_in" ? (
          <VStack gap={2}>
            {part.values.length === 0 ? (
              <Text color="secondary">{text.flowNoApplicationsChosen}</Text>
            ) : (
              <ul className="console-flow-chosen">
                {part.values.map((id) => (
                  <Chosen
                    key={id}
                    name={naming.application(id)}
                    onRemove={() => onChange({ ...part, values: part.values.filter((other) => other !== id) })}
                    text={text}
                  />
                ))}
              </ul>
            )}
            {applications === null ? (
              <TypedApplication onAdd={add} text={text} />
            ) : (
              <Selector
                label={text.flowAddApplication}
                value=""
                placeholder={text.flowChooseApplication}
                onChange={add}
                options={applications
                  .filter((application) => !part.values.includes(application.id))
                  .map((application) => ({ value: application.id, label: application.name }))}
              />
            )}
          </VStack>
        ) : null}
        {part.kind === "member_of" ? (
          <VStack gap={2}>
            {part.values.length === 0 ? (
              <Text color="secondary">{text.flowNoGroupsChosen}</Text>
            ) : (
              <ul className="console-flow-chosen">
                {part.values.map((id) => (
                  <Chosen
                    key={id}
                    name={naming.group(id)}
                    onRemove={() => onChange({ ...part, values: part.values.filter((other) => other !== id) })}
                    text={text}
                  />
                ))}
              </ul>
            )}
            <ChooseByName
              kind="group"
              client={client}
              label={text.flowAddGroup}
              value={null}
              onChange={(chosen) => {
                if (chosen !== null) {
                  learn(chosen.id, chosen.label);
                  add(chosen.id);
                }
              }}
              text={text}
            />
          </VStack>
        ) : null}
        {part.kind === "all" || part.kind === "any" ? (
          <VStack gap={2}>
            {part.parts.map((inner, index) => (
              <PartField
                key={inner.id}
                {...shared}
                part={inner}
                label={text.flowPartLabel(index + 1)}
                combined={below}
                onChange={(changed) =>
                  onChange({ ...part, parts: part.parts.map((other) => (other.id === inner.id ? changed : other)) })
                }
                onRemove={() => onChange({ ...part, parts: part.parts.filter((other) => other.id !== inner.id) })}
              />
            ))}
            <HStack>
              <Button
                size="sm"
                label={text.flowAddPart}
                onClick={() => onChange({ ...part, parts: [...part.parts, newPart("fact", facts)] })}
              />
            </HStack>
          </VStack>
        ) : null}
        {part.kind === "not" ? (
          <PartField
            {...shared}
            part={part.part}
            label={text.flowNegatedLabel}
            combined={below}
            onChange={(changed) => onChange({ ...part, part: changed })}
          />
        ) : null}
      </VStack>
    </div>
  );
}

interface ConditionFieldProps extends Shared {
  part: Part;
  onChange: (part: Part) => void;
}

/** The condition of a step, with the sentence it reads as beneath its parts. */
export function ConditionField({ part, onChange, ...shared }: ConditionFieldProps) {
  return (
    <VStack gap={2}>
      <PartField {...shared} part={part} label={shared.text.flowConditionLabel} combined={0} onChange={onChange} />
      <Text color="secondary">
        {shared.text.flowWhen(conditionSentence(conditionOf(part), shared.naming, shared.text))}
      </Text>
    </VStack>
  );
}
