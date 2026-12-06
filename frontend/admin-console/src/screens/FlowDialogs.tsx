// The confirmations of the sign-in flow: publishing a version (level 3),
// rolling back (level 2), and starting or ending report-only (level 1).
// See docs/architecture/admin-console.md, "The dangerous action ladder"
// and "The flow editor".

import { Heading } from "@astryxdesign/core/Heading";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import type { Flow, FlowPublication, FlowReport, FlowVersion, FlowVersionName } from "../client";
import { Confirm, Consequence } from "../parts/Confirm";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { wholeIn } from "../parts/SettingsForm";
import { Problems, versionName } from "./flow";
import { NameOf, useNames } from "./names";
import type { ScreenProps } from "./shared";

/** The warning that names the administrators who could not sign in under a version. */
const LOCKED_OUT = "administrators_locked_out";

/** The fewest and the most days a version runs in report-only, and how many unless changed. */
export const REPORT_ONLY_DAYS = { least: 1, most: 30, usual: 7 } as const;

interface PublishProps extends Pick<ScreenProps, "client" | "tenant" | "me" | "text" | "go" | "path"> {
  version: FlowVersion;
  onClose: () => void;
  onDone: (flow: Flow) => void;
}

/**
 * Publishes a version: level 3. The report is read again as the dialog
 * opens, and its warnings and the administrators who could not sign in
 * under the version are shown before the tenant's slug is typed. It sends
 * the digest the screen read, with the tag of the flow.
 */
export function PublishDialog({ version, onClose, onDone, client, tenant, me, text, go, path }: PublishProps) {
  const number = version.number;
  const load = useCallback(() => client.getFlowReport(number), [client, number]);
  const [report, again] = useLoaded<FlowReport>(load);
  const known = useNames();
  const problems = report.state === "loaded" ? report.value.problems : [];
  const errors = problems.filter((problem) => problem.severity === "error");
  const warnings = problems.filter((problem) => problem.severity === "warning");
  const lockedOut = [...new Set(warnings.filter((problem) => problem.code === LOCKED_OUT).flatMap((problem) => problem.people))];

  return (
    <Confirm
      action="publishFlowVersion"
      title={text.flowPublishTitle(version.number)}
      confirmLabel={text.flowPublish}
      typed={tenant}
      ready={report.state === "loaded" && errors.length === 0}
      onConfirm={async () => onDone(await client.publishFlowVersion(version.number, version.digest))}
      onClose={onClose}
      text={text}
    >
      <ul className="console-facts">
        <Consequence what={text.flowPublishWho} value={text.flowPublishWhoValue} />
        <Consequence what={text.flowPublishRunning} value={text.flowPublishRunningValue} />
      </ul>
      {report.state === "loading" ? <Waiting text={text} /> : null}
      {report.state === "failed" ? <Failed failure={report.failure} again={again} text={text} /> : null}
      {report.state === "loaded" ? (
        <VStack gap={3}>
          {errors.length > 0 ? <Text>{text.flowCannotPublishErrors}</Text> : null}
          <Problems problems={errors} text={text} />
          <VStack gap={2}>
            <Heading level={3}>{text.flowWarningsTitle}</Heading>
            {warnings.length === 0 ? <Text color="secondary">{text.flowNoWarnings}</Text> : <Problems problems={warnings} text={text} />}
          </VStack>
          <VStack gap={2}>
            <Heading level={3}>{text.flowLockedOutTitle}</Heading>
            {lockedOut.length === 0 ? (
              <Text color="secondary">{text.flowNoneLockedOut}</Text>
            ) : (
              <ul className="console-flow-chosen">
                {lockedOut.map((id) => (
                  <li key={id}>
                    <NameOf of="user" id={id} known={known} client={client} me={me} text={text} go={go} path={path} />
                  </li>
                ))}
              </ul>
            )}
          </VStack>
        </VStack>
      ) : null}
    </Confirm>
  );
}

/** A version's name in the selector of a rollback, and back. */
function written(version: FlowVersionName): string {
  return version === "built-in" ? "built-in" : String(version);
}

function readBack(value: string): FlowVersionName {
  return value === "built-in" ? "built-in" : Number(value);
}

interface RollBackProps extends Pick<ScreenProps, "client" | "tenant" | "text"> {
  flow: Flow;
  /** The publications read, whose versions may be put back; `null` while they are not. */
  publications: readonly FlowPublication[] | null;
  onClose: () => void;
  onDone: (flow: Flow) => void;
}

/**
 * Rolls back: level 2, the tenant's slug typed. It names the version that
 * will be in force again, the one before the current publication unless
 * another that was in force, or the built-in flow, is chosen; the one
 * before is asked for with `{}`, as the interface puts it back itself.
 */
export function RollBackDialog({ client, tenant, text, flow, publications, onClose, onDone }: RollBackProps) {
  const before = flow.latestPublication?.previousVersion ?? "built-in";
  const choices = [
    ...new Set(
      [before, ...(publications ?? []).map((publication) => publication.version), "built-in" as const]
        .filter((version) => version !== flow.inForce)
        .map(written),
    ),
  ];
  const [chosen, setChosen] = useState(written(before === flow.inForce ? "built-in" : before));
  const target = readBack(chosen);

  return (
    <Confirm
      action="rollBackFlow"
      title={text.flowRollBackTitle}
      confirmLabel={text.flowRollBack}
      typed={tenant}
      onConfirm={async () => onDone(await client.rollBackFlow(chosen === written(before) ? null : target))}
      onClose={onClose}
      text={text}
    >
      <Selector
        label={text.flowRollBackToLabel}
        value={chosen}
        onChange={setChosen}
        options={choices.map((version) => ({ value: version, label: versionName(readBack(version), text) }))}
        width="100%"
      />
      <Text>{text.flowRollBackNames(versionName(target, text))}</Text>
      <ul className="console-facts">
        <Consequence what={text.flowRollBackInForce} value={versionName(flow.inForce, text)} />
      </ul>
    </Confirm>
  );
}

interface ReportOnlyProps extends Pick<ScreenProps, "client" | "text"> {
  number: number;
  onClose: () => void;
  onDone: (flow: Flow) => void;
}

/**
 * Puts a version in report-only: level 1. The dialog says what it records
 * for every sign-in of the tenant, for how many days, that it changes
 * none, and that the version can no longer be changed.
 */
export function ReportOnlyDialog({ client, text, number, onClose, onDone }: ReportOnlyProps) {
  const [typed, setTyped] = useState(String(REPORT_ONLY_DAYS.usual));
  const days = wholeIn(typed);
  const fits = days !== null && days >= REPORT_ONLY_DAYS.least && days <= REPORT_ONLY_DAYS.most;

  return (
    <Confirm
      action="startFlowReportOnly"
      title={text.flowReportOnlyTitle(number)}
      confirmLabel={text.flowRunReportOnly}
      isDestructive={false}
      ready={fits}
      onConfirm={async () => {
        if (days !== null) {
          onDone(await client.startFlowReportOnly(number, days));
        }
      }}
      onClose={onClose}
      text={text}
    >
      <TextInput
        label={text.flowReportOnlyDays}
        description={text.flowReportOnlyDaysHint}
        value={typed}
        onChange={setTyped}
        inputMode="numeric"
        status={typed.trim() !== "" && !fits ? { type: "error", message: text.flowReportOnlyDaysInvalid } : undefined}
        autoComplete="off"
      />
      <ul className="console-facts">
        <Consequence what={text.flowReportOnlyRecords} value={text.flowReportOnlyRecordsValue} />
        <Consequence what={text.flowReportOnlyHowLong} value={fits ? text.daysCount(days) : "—"} />
        <Consequence what={text.flowReportOnlySignIns} value={text.flowReportOnlySignInsValue} />
        <Consequence what={text.flowReportOnlyVersion} value={text.flowReportOnlyVersionValue} />
      </ul>
    </Confirm>
  );
}

/** Ends report-only: level 1. What was recorded is kept. */
export function EndReportOnlyDialog({ client, text, number, onClose, onDone }: Omit<ReportOnlyProps, "onDone"> & { onDone: () => void }) {
  return (
    <Confirm
      action="endFlowReportOnly"
      title={text.flowEndReportOnlyTitle(number)}
      confirmLabel={text.flowEndReportOnly}
      onConfirm={async () => {
        await client.endFlowReportOnly();
        onDone();
      }}
      onClose={onClose}
      text={text}
    >
      <ul className="console-facts">
        <Consequence what={text.flowEndReportOnlyRecording} value={text.flowEndReportOnlyRecordingValue} />
        <Consequence what={text.flowEndReportOnlyKept} value={text.flowEndReportOnlyKeptValue} />
      </ul>
    </Confirm>
  );
}
