import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import { may } from "../actions";
import type { Failure, Flow, FlowAuthenticators, FlowDocument, FlowReport, FlowVersion } from "../client";
import { type Messages, moment } from "../messages";
import { FormFailure } from "../parts/FormFailure";
import { asFailure, Failed, useLoaded, Waiting } from "../parts/Loaded";
import { FlowInWords, Problems, useNaming, VersionBadges, versionName } from "./flow";
import { EndReportOnlyDialog, PublishDialog, ReportOnlyDialog } from "./FlowDialogs";
import { FlowEditor } from "./FlowEditor";
import { FlowSimulationForm, type Simulated, SimulationResults } from "./FlowSimulation";
import { NameOf, useNames } from "./names";
import { follow, Page, type ScreenProps } from "./shared";

type Open = "simulate" | "publish" | "reportOnly" | "endReportOnly" | null;

/** What the report says in a line: valid, or how many errors and warnings it found. */
function ReportSummary({ report, text }: { report: FlowReport; text: Messages }) {
  const errors = report.problems.filter((problem) => problem.severity === "error").length;
  const warnings = report.problems.length - errors;
  return <Text>{errors === 0 && warnings === 0 ? text.flowReportClean : text.flowReportCounts(errors, warnings)}</Text>;
}

/**
 * One version of the sign-in flow. A draft is edited in the flow editor
 * by whoever may write the flow; a final version, or a draft for a
 * reader, is shown in words. Its report is read when the screen opens
 * and after every save, each problem on its step's card and those of the
 * whole version above the steps. It is simulated, run in report-only,
 * published, drafted from and, while a draft, removed here; publishing
 * and report-only are refused, and say why, while the report has errors.
 */
export function FlowVersionScreen({ number, ...props }: ScreenProps & { number: string }) {
  const { client, me, text, go, path, say } = props;
  const loadVersion = useCallback(() => client.getFlowVersion(number), [client, number]);
  const [version, againVersion, replaceVersion] = useLoaded<FlowVersion>(loadVersion);
  const loadReport = useCallback(() => client.getFlowReport(number), [client, number]);
  const [report, againReport] = useLoaded<FlowReport>(loadReport);
  // The flow's tag is what publishing and report-only send; it also says what is in force.
  const loadFlow = useCallback(() => client.getFlow(), [client]);
  const [flow, againFlow, replaceFlow] = useLoaded<Flow>(loadFlow);
  const mayWrite = may(me.permissions, "changeFlowVersion");
  const editing = mayWrite && version.state === "loaded" && version.value.state === "draft";
  const loadAuthenticators = useCallback(
    () => (editing ? client.flowAuthenticators() : Promise.resolve<FlowAuthenticators | null>(null)),
    [client, editing],
  );
  const [authenticators, againAuthenticators] = useLoaded<FlowAuthenticators | null>(loadAuthenticators);
  const document = version.state === "loaded" ? version.value.document : null;
  const naming = useNaming(client, me, document);
  const known = useNames();
  const [open, setOpen] = useState<Open>(null);
  const [simulated, setSimulated] = useState<Simulated | null>(null);
  const [asking, setAsking] = useState<"draft" | "remove" | null>(null);
  const [failure, setFailure] = useState<Failure | null>(null);
  // Counts the readings of the version that replace what the editor holds, such as the latest after a refusal.
  const [edition, setEdition] = useState(0);

  const above = (
    <Breadcrumbs variant="supporting">
      <BreadcrumbItem href={path({ name: "flow" })} onClick={(event) => follow(event, go, { name: "flow" })}>
        {text.flowScreenTitle}
      </BreadcrumbItem>
      <BreadcrumbItem>{text.flowVersionName(number)}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (version.state !== "loaded") {
    return (
      <Page title={text.flowVersionName(number)} above={above}>
        {version.state === "loading" ? <Waiting text={text} /> : null}
        {version.state === "failed" ? <Failed failure={version.failure} again={againVersion} text={text} /> : null}
      </Page>
    );
  }
  const shown = version.value;
  const errors = report.state === "loaded" ? report.value.problems.filter((problem) => problem.severity === "error") : [];
  const problems = report.state === "loaded" ? report.value.problems : null;
  const reportOnly = flow.state === "loaded" ? flow.value.reportOnly : null;
  const blocked = report.state !== "loaded" || errors.length > 0;

  async function save(saved: FlowDocument) {
    replaceVersion(await client.changeFlowVersion(shown.number, saved));
    say(text.flowSaved(shown.number));
    againReport();
  }

  async function draftFrom() {
    if (asking !== null) {
      return;
    }
    setAsking("draft");
    setFailure(null);
    try {
      const drafted = await client.draftFlowVersion({ from: shown.number });
      say(text.flowDrafted(drafted.number));
      go({ name: "flowVersion", number: String(drafted.number) });
    } catch (thrown) {
      setFailure(asFailure(thrown));
    }
    setAsking(null);
  }

  async function remove() {
    if (asking !== null) {
      return;
    }
    setAsking("remove");
    setFailure(null);
    try {
      await client.removeFlowVersion(shown.number);
      say(text.flowRemoved(shown.number));
      go({ name: "flow" });
    } catch (thrown) {
      setFailure(asFailure(thrown));
      setAsking(null);
    }
  }

  function readAgain() {
    againVersion();
    againReport();
    againFlow();
    setEdition((count) => count + 1);
  }

  return (
    <Page
      title={text.flowVersionName(number)}
      lead={shown.state === "draft" ? text.flowDraftLead : text.flowFinalLead}
      above={above}
      actions={
        mayWrite ? (
          <>
            <Button label={text.flowSimulate} onClick={() => setOpen("simulate")} />
            {shown.inReportOnly ? (
              <Button label={text.flowEndReportOnly} onClick={() => setOpen("endReportOnly")} />
            ) : !shown.inForce && reportOnly === null ? (
              <Button label={text.flowRunReportOnly} isDisabled={blocked} onClick={() => setOpen("reportOnly")} />
            ) : null}
            {shown.inForce ? null : (
              <Button
                variant="primary"
                label={text.flowPublish}
                isDisabled={blocked || flow.state !== "loaded"}
                onClick={() => setOpen("publish")}
              />
            )}
            <Button label={text.flowDraftFromThis} isLoading={asking === "draft"} onClick={() => void draftFrom()} />
            {shown.state === "draft" ? (
              <Button
                variant="destructive"
                label={text.flowRemoveDraft}
                isLoading={asking === "remove"}
                onClick={() => void remove()}
              />
            ) : null}
          </>
        ) : undefined
      }
    >
      <FormFailure failure={failure} text={text} />
      {mayWrite && errors.length > 0 && !shown.inForce ? (
        <Banner status="warning" title={text.flowBlockedByErrors} />
      ) : null}
      {flow.state === "failed" ? <Failed failure={flow.failure} again={againFlow} text={text} /> : null}

      <MetadataList>
        <MetadataListItem label={text.flowStateLabel}>
          <VersionBadges version={shown} text={text} />
        </MetadataListItem>
        {shown.inReportOnly && reportOnly !== null ? (
          <MetadataListItem label={text.flowReportOnlyUntil}>{moment(reportOnly.until, text)}</MetadataListItem>
        ) : null}
        <MetadataListItem label={text.flowDraftedFrom}>
          {shown.draftedFrom === null ? text.flowWrittenWhole : versionName(shown.draftedFrom, text)}
        </MetadataListItem>
        <MetadataListItem label={text.flowDraftedBy}>
          {shown.draftedBy === null ? text.flowBySystem : <NameOf of="user" id={shown.draftedBy} known={known} {...props} />}
        </MetadataListItem>
        <MetadataListItem label={text.flowDraftedAt}>{moment(shown.draftedAt, text)}</MetadataListItem>
        <MetadataListItem label={text.flowChangedAt}>{moment(shown.changedAt, text)}</MetadataListItem>
        <MetadataListItem label={text.flowDigest}>
          <span className="console-mono console-wrap">{shown.digest}</span>
        </MetadataListItem>
      </MetadataList>

      <VStack gap={3}>
        <Heading level={2}>{text.flowReportTitle}</Heading>
        {report.state === "loading" ? <Waiting text={text} /> : null}
        {report.state === "failed" ? <Failed failure={report.failure} again={againReport} text={text} /> : null}
        {report.state === "loaded" ? (
          <>
            <ReportSummary report={report.value} text={text} />
            {/* The problems of the whole version stand above the steps; the others are on their cards. */}
            <Problems problems={report.value.problems.filter((problem) => problem.step === null)} text={text} />
          </>
        ) : null}
      </VStack>

      {simulated === null ? null : <SimulationResults number={shown.number} simulated={simulated} text={text} />}

      {document === null ? null : editing ? (
        <VStack gap={3}>
          {authenticators.state === "loading" ? <Waiting text={text} /> : null}
          {authenticators.state === "failed" ? (
            <Failed failure={authenticators.failure} again={againAuthenticators} text={text} />
          ) : null}
          {authenticators.state === "loaded" && authenticators.value !== null ? (
            <FlowEditor
              key={edition}
              document={document}
              authenticators={authenticators.value}
              problems={problems ?? []}
              naming={naming}
              applications={naming.applications}
              learn={naming.learn}
              client={client}
              text={text}
              onSave={save}
              onLatest={readAgain}
            />
          ) : null}
        </VStack>
      ) : (
        <FlowInWords document={document} problems={problems} naming={naming} text={text} />
      )}

      {open === "simulate" ? (
        <FlowSimulationForm
          client={client}
          number={shown.number}
          applications={naming.applications}
          inForce={flow.state === "loaded" ? flow.value.inForce : null}
          text={text}
          onClose={() => setOpen(null)}
          onDone={(done) => {
            setOpen(null);
            setSimulated(done);
          }}
        />
      ) : null}
      {open === "publish" ? (
        <PublishDialog
          {...props}
          version={shown}
          onClose={() => setOpen(null)}
          onDone={(now) => {
            setOpen(null);
            replaceFlow(now);
            say(text.flowPublished(shown.number));
            againVersion();
            againReport();
          }}
        />
      ) : null}
      {open === "reportOnly" ? (
        <ReportOnlyDialog
          client={client}
          text={text}
          number={shown.number}
          onClose={() => setOpen(null)}
          onDone={(now) => {
            setOpen(null);
            replaceFlow(now);
            say(text.flowReportOnlyStarted(shown.number));
            againVersion();
          }}
        />
      ) : null}
      {open === "endReportOnly" ? (
        <EndReportOnlyDialog
          client={client}
          text={text}
          number={shown.number}
          onClose={() => setOpen(null)}
          onDone={() => {
            setOpen(null);
            say(text.flowReportOnlyEnded(shown.number));
            againFlow();
            againVersion();
          }}
        />
      ) : null}
    </Page>
  );
}

