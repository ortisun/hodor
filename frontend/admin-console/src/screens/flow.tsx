// What the screens of the sign-in flow share: the names of authenticators
// and versions, a condition and a step in words, the problems of a report,
// and a version's document shown read-only. See
// docs/architecture/admin-console.md, "The flow editor", and
// docs/architecture/contexts/authentication.md, "Editing a tenant's flow".

import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Card } from "@astryxdesign/core/Card";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useState } from "react";
import type {
  Application,
  Client,
  FlowCondition,
  FlowDocument,
  FlowProblem,
  FlowStep,
  FlowVersion,
  FlowVersionName,
  Me,
} from "../client";
import { type Messages, named } from "../messages";
import { shortened } from "../parts/Identifier";
import { useIfAllowed } from "./routing";

/** An authenticator by its name in words; its kind when the console has none for it. */
export function authenticatorName(kind: string, text: Messages): string {
  return named(text.flowAuthenticatorNames, kind);
}

/** "The built-in flow", or "Version 4". */
export function versionName(version: FlowVersionName, text: Messages): string {
  return version === "built-in" ? text.flowBuiltIn : text.flowVersionName(version);
}

/** The key a step is known by: its authenticator's kind, or the name of its choice. */
export function keyOf(step: Pick<FlowStep, "authenticator" | "key">): string {
  return step.authenticator ?? step.key ?? "";
}

/** How the screens name the applications and groups a condition holds. */
export interface Naming {
  application: (id: string) => string;
  group: (id: string) => string;
}

/** The groups a condition names, at any depth. */
export function groupsIn(condition: FlowCondition | null): string[] {
  if (condition === null) {
    return [];
  }
  switch (condition.kind) {
    case "member_of":
      return condition.values;
    case "all":
    case "any":
      return condition.parts.flatMap(groupsIn);
    case "not":
      return groupsIn(condition.part);
    default:
      return [];
  }
}

/**
 * The names of the applications the person may read and of the groups a
 * document names: the identifier, shortened, of one the console cannot
 * name. A group chosen by name in the editor is remembered with `learn`.
 */
export function useNaming(
  client: Client,
  me: Me,
  document: FlowDocument | null,
): Naming & { applications: readonly Application[] | null; learn: (id: string, name: string) => void } {
  const loadApplications = useCallback(() => client.listApplications(), [client]);
  const applications = useIfAllowed(me, "applications:read", loadApplications);
  const [groups, setGroups] = useState<ReadonlyMap<string, string>>(new Map());
  const mayGroups = me.permissions.includes("groups:read");
  const wanted = document === null ? "" : [...new Set(document.steps.flatMap((step) => groupsIn(step.condition)))].join(" ");

  useEffect(() => {
    if (!mayGroups || wanted === "") {
      return undefined;
    }
    let current = true;
    for (const id of wanted.split(" ")) {
      client.getGroup(id).then(
        (group) => {
          if (current) {
            setGroups((known) => new Map(known).set(id, group.name));
          }
        },
        () => {
          // Without its name, the group is shown by its identifier.
        },
      );
    }
    return () => {
      current = false;
    };
  }, [client, mayGroups, wanted]);

  const learn = useCallback((id: string, name: string) => setGroups((known) => new Map(known).set(id, name)), []);
  return {
    applications,
    learn,
    application: (id) => applications?.find((application) => application.id === id)?.name ?? shortened(id),
    group: (id) => groups.get(id) ?? shortened(id),
  };
}

/** A condition in words, its parts combined as the document combines them. */
export function conditionSentence(condition: FlowCondition, naming: Naming, text: Messages): string {
  const inner = (part: FlowCondition) => {
    const said = conditionSentence(part, naming, text);
    // A combination inside another is put in brackets, so the sentence reads as the condition holds.
    return (part.kind === "all" || part.kind === "any") && part.parts.length > 1 ? `(${said})` : said;
  };
  switch (condition.kind) {
    case "fact":
      return named(text.flowFactSentences, condition.fact);
    case "application_in":
      return text.flowApplicationIn(condition.values.map(naming.application));
    case "address_in":
      return text.flowAddressIn(condition.values);
    case "member_of":
      return text.flowMemberOf(condition.values.map(naming.group));
    case "all":
      return condition.parts.length === 0 ? text.flowNothingYet : text.flowAllOfSentence(condition.parts.map(inner));
    case "any":
      return condition.parts.length === 0 ? text.flowNothingYet : text.flowAnyOfSentence(condition.parts.map(inner));
    case "not":
      return text.flowNotSentence(inner(condition.part));
  }
}

/** What a step is, in words: its authenticator, or its choice and its name. */
export function stepTitle(step: FlowStep, text: Messages): string {
  return step.authenticator !== null
    ? authenticatorName(step.authenticator, text)
    : text.flowChoiceTitle(step.key ?? "", step.choice.map((option) => authenticatorName(option, text)));
}

/** How a step is required, in words, with its condition. */
export function requirementSentence(step: FlowStep, naming: Naming, text: Messages): string {
  if (step.requirement === "conditional") {
    return step.condition === null
      ? text.flowConditionalWithout
      : text.flowWhen(conditionSentence(step.condition, naming, text));
  }
  return named(text.flowRequirementSentences, step.requirement);
}

/** The problems of a report by the key of the step or alternative they concern; those of the whole version under `""`. */
export function problemsByKey(problems: readonly FlowProblem[]): Map<string, FlowProblem[]> {
  const found = new Map<string, FlowProblem[]>();
  for (const problem of problems) {
    const key = problem.step ?? "";
    found.set(key, [...(found.get(key) ?? []), problem]);
  }
  return found;
}

/** The problems of one step or of the whole version, each in words, with the server's message beneath. */
export function Problems({ problems, text }: { problems: readonly FlowProblem[]; text: Messages }) {
  if (problems.length === 0) {
    return null;
  }
  return (
    <VStack gap={2}>
      {problems.map((problem, index) => (
        <Banner
          key={`${problem.code}-${index}`}
          status={problem.severity === "error" ? "error" : "warning"}
          title={`${named(text.flowSeverities, problem.severity)}: ${named(text.flowProblemCodes, problem.code)}`}
          description={problem.message === "" ? undefined : problem.message}
        />
      ))}
    </VStack>
  );
}

/** Whether a version is a draft or final, and whether it is in force or in report-only. */
export function VersionBadges({ version, text }: { version: FlowVersion; text: Messages }) {
  return (
    <HStack gap={1} wrap="wrap">
      <Badge variant={version.state === "draft" ? "neutral" : "info"} label={named(text.flowStates, version.state)} />
      {version.inForce ? <Badge variant="success" label={text.flowInForceBadge} /> : null}
      {version.inReportOnly ? <Badge variant="warning" label={text.flowInReportOnlyBadge} /> : null}
    </HStack>
  );
}

interface InWordsProps {
  document: FlowDocument;
  /** The report's problems, each shown on its step's card; `null` when no report is shown. */
  problems: readonly FlowProblem[] | null;
  naming: Naming;
  text: Messages;
}

/**
 * A version's document read-only: its description, its minimum assurance
 * with what it means, each step in order with its requirement, condition
 * and substitutes in words, and its alternatives, each with the problems
 * of the report that concern it.
 */
export function FlowInWords({ document, problems, naming, text }: InWordsProps) {
  const byKey = problemsByKey(problems ?? []);
  return (
    <VStack gap={4}>
      {document.description === "" ? null : <Text>{document.description}</Text>}
      <VStack gap={1}>
        <Text type="label">{text.flowMinimumAssurance}</Text>
        <Text>
          {named(text.flowAssurances, document.minimumAssurance)}. {named(text.flowAssuranceHints, document.minimumAssurance)}
        </Text>
      </VStack>
      <VStack gap={2}>
        <Heading level={3}>{text.flowStepsTitle}</Heading>
        <ol className="console-flow-steps">
          {document.steps.map((step, index) => (
            <li key={`${keyOf(step)}-${index}`}>
              <Card padding={3}>
                <VStack gap={1}>
                  <Text type="label">{text.flowStepTitle(index + 1, stepTitle(step, text))}</Text>
                  <Text>{requirementSentence(step, naming, text)}</Text>
                  {step.substitutes.length === 0 ? null : (
                    <Text color="secondary">
                      {text.flowSubstitutesSentence(step.substitutes.map((kind) => authenticatorName(kind, text)))}
                    </Text>
                  )}
                  <Problems problems={byKey.get(keyOf(step)) ?? []} text={text} />
                </VStack>
              </Card>
            </li>
          ))}
        </ol>
      </VStack>
      <VStack gap={2}>
        <Heading level={3}>{text.flowAlternativesTitle}</Heading>
        {document.alternatives.length === 0 ? (
          <Text color="secondary">{text.flowNoAlternatives}</Text>
        ) : (
          <ul className="console-flow-steps">
            {document.alternatives.map((kind) => (
              <li key={kind}>
                <Card padding={3}>
                  <VStack gap={1}>
                    <Text type="label">{authenticatorName(kind, text)}</Text>
                    <Problems problems={byKey.get(kind) ?? []} text={text} />
                  </VStack>
                </Card>
              </li>
            ))}
          </ul>
        )}
      </VStack>
    </VStack>
  );
}
