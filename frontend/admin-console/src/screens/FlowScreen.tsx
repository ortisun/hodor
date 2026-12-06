import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { type FormEvent, useCallback, useState } from "react";
import { may } from "../actions";
import {
  type Failure,
  type Flow,
  FLOW_COMPARISONS,
  type FlowDocument,
  type FlowPublication,
  type FlowReportOnlyFilter,
  type FlowReportOnlyResults,
  type FlowVersion,
  type FlowVersionName,
  type Page as Paged,
} from "../client";
import { type Messages, moment, named } from "../messages";
import { Consequence } from "../parts/Confirm";
import { FormFailure } from "../parts/FormFailure";
import { asFailure, Failed, useLoaded, Waiting } from "../parts/Loaded";
import { authenticatorName, FlowInWords, type Naming, useNaming, VersionBadges, versionName } from "./flow";
import { RollBackDialog } from "./FlowDialogs";
import { NameOf, type Names, useNames } from "./names";
import { follow, Page, type ScreenProps } from "./shared";

const ALL = "all";

/** A list read a page at a time: the first page when the screen opens, the next on request. */
function usePaged<T>(load: (cursor: string | null) => Promise<Paged<T>>) {
  const first = useCallback(() => load(null), [load]);
  const [shown, again, replace] = useLoaded<Paged<T>>(first);
  const [more, setMore] = useState<{ busy: boolean; failure: Failure | null }>({ busy: false, failure: null });

  async function next() {
    if (shown.state !== "loaded" || more.busy || shown.value.nextCursor === null) {
      return;
    }
    const before = shown.value;
    setMore({ busy: true, failure: null });
    try {
      const found = await load(before.nextCursor);
      replace({ items: [...before.items, ...found.items], nextCursor: found.nextCursor });
      setMore({ busy: false, failure: null });
    } catch (thrown) {
      setMore({ busy: false, failure: asFailure(thrown) });
    }
  }

  return { shown, again, next, more };
}

/** The button that reads the next page, while there is one. */
function More({ next, more, cursor, text }: { next: () => Promise<void>; more: { busy: boolean; failure: Failure | null }; cursor: string | null; text: Messages }) {
  return (
    <>
      {more.failure !== null ? <Failed failure={more.failure} text={text} /> : null}
      {cursor !== null ? (
        <HStack justify="center">
          <Button label={text.loadMore} isLoading={more.busy} onClick={() => void next()} />
        </HStack>
      ) : null}
    </>
  );
}

/** A version's name, a link to its page when it is one of the tenant's. */
function VersionLink({ version, text, go, path }: { version: FlowVersionName; text: Messages } & Pick<ScreenProps, "go" | "path">) {
  if (version === "built-in") {
    return <>{text.flowBuiltIn}</>;
  }
  const screen = { name: "flowVersion" as const, number: String(version) };
  return (
    <Link href={path(screen)} onClick={(event) => follow(event, go, screen)}>
      {text.flowVersionName(version)}
    </Link>
  );
}

/** What is in force, its steps in words, read from the built-in flow or from the version. */
function InForce({ flow, naming, known, ...props }: { flow: Flow; naming: Naming; known: Names } & ScreenProps) {
  const { client, text } = props;
  const load = useCallback(
    (): Promise<FlowDocument> =>
      flow.inForce === "built-in"
        ? client.getBuiltInFlow()
        : client.getFlowVersion(flow.inForce).then((version) => version.document ?? Promise.reject(asFailure(null))),
    [client, flow.inForce],
  );
  const [document, again] = useLoaded<FlowDocument>(load);
  const latest = flow.latestPublication;
  return (
    <Card padding={4}>
      <VStack gap={3}>
        <Heading level={2}>{text.flowInForceTitle}</Heading>
        <Text>
          <VersionLink version={flow.inForce} text={text} go={props.go} path={props.path} />
          {flow.inForce === "built-in" ? ` ${text.flowBuiltInLead}` : null}
        </Text>
        {latest === null ? null : (
          <Text color="secondary">
            {latest.rollback ? text.flowRolledBackAt(moment(latest.publishedAt, text)) : text.flowPublishedAt(moment(latest.publishedAt, text))}{" "}
            {text.flowColumnPublishedBy}:{" "}
            {latest.publishedBy === null ? text.flowBySystem : <NameOf of="user" id={latest.publishedBy} known={known} {...props} />}
          </Text>
        )}
        {document.state === "loading" ? <Waiting text={text} /> : null}
        {document.state === "failed" ? <Failed failure={document.failure} again={again} text={text} /> : null}
        {document.state === "loaded" ? <FlowInWords document={document.value} problems={null} naming={naming} text={text} /> : null}
      </VStack>
    </Card>
  );
}

/** The filter of the records as chosen; `all` for any. */
interface Chosen {
  comparison: string;
  application: string;
}

/**
 * The version in report-only, its end, the summary of what it would have
 * decided and its records, newest first, a page at a time, filtered by
 * comparison and application.
 */
function ReportOnly({
  running,
  naming,
  known,
  ...props
}: { running: NonNullable<Flow["reportOnly"]>; naming: ReturnType<typeof useNaming>; known: Names } & ScreenProps) {
  const { client, text } = props;
  const [chosen, setChosen] = useState<Chosen>({ comparison: ALL, application: ALL });
  const [filter, setFilter] = useState<FlowReportOnlyFilter>({ comparison: null, applicationId: null });
  const load = useCallback(
    async (cursor: string | null): Promise<Paged<FlowReportOnlyResults["items"][number]> & { results: FlowReportOnlyResults }> => {
      const results = await client.flowReportOnlyResults(filter, cursor);
      return { items: results.items, nextCursor: results.nextCursor, results };
    },
    [client, filter],
  );
  const firstPage = useCallback(() => load(null), [load]);
  const [shown, again, replace] = useLoaded(firstPage);
  const [more, setMore] = useState<{ busy: boolean; failure: Failure | null }>({ busy: false, failure: null });

  async function next() {
    if (shown.state !== "loaded" || more.busy || shown.value.nextCursor === null) {
      return;
    }
    const before = shown.value;
    setMore({ busy: true, failure: null });
    try {
      const found = await load(before.nextCursor);
      replace({ ...before, items: [...before.items, ...found.items], nextCursor: found.nextCursor });
      setMore({ busy: false, failure: null });
    } catch (thrown) {
      setMore({ busy: false, failure: asFailure(thrown) });
    }
  }

  function apply(event: FormEvent) {
    event.preventDefault();
    setFilter({
      comparison: chosen.comparison === ALL ? null : chosen.comparison,
      applicationId: chosen.application === ALL || chosen.application.trim() === "" ? null : chosen.application.trim(),
    });
  }

  const methods = (kinds: string[]) => (kinds.length === 0 ? "—" : kinds.map((kind) => authenticatorName(kind, text)).join(", "));

  return (
    <Card padding={4}>
      <VStack gap={3}>
        <Heading level={2}>{text.flowReportOnlyTitleShort}</Heading>
        <Text>
          <VersionLink version={running.version} text={text} go={props.go} path={props.path} />{" "}
          {text.flowReportOnlyRunning(moment(running.startedAt, text), moment(running.until, text))}
        </Text>
        {shown.state === "loaded" ? (
          <ul className="console-facts" aria-label={text.flowSummaryLabel}>
            {FLOW_COMPARISONS.map((comparison) => (
              <Consequence
                key={comparison}
                what={named(text.flowComparisons, comparison)}
                value={String(shown.value.results.summary[comparison] ?? 0)}
              />
            ))}
          </ul>
        ) : null}
        <form noValidate onSubmit={apply}>
          <HStack gap={3} vAlign="end" wrap="wrap">
            <Selector
              label={text.flowComparisonFilter}
              value={chosen.comparison}
              onChange={(comparison) => setChosen((current) => ({ ...current, comparison }))}
              options={[
                { value: ALL, label: text.flowAnyComparison },
                ...FLOW_COMPARISONS.map((comparison) => ({ value: comparison, label: named(text.flowComparisons, comparison) })),
              ]}
            />
            {naming.applications === null ? (
              <TextInput
                label={text.flowApplicationIdentifier}
                value={chosen.application === ALL ? "" : chosen.application}
                onChange={(application) => setChosen((current) => ({ ...current, application }))}
                autoComplete="off"
                hasSpellCheck={false}
              />
            ) : (
              <Selector
                label={text.flowApplicationLabel}
                value={chosen.application}
                onChange={(application) => setChosen((current) => ({ ...current, application }))}
                options={[
                  { value: ALL, label: text.flowAnyApplication },
                  ...naming.applications.map((application) => ({ value: application.id, label: application.name })),
                ]}
              />
            )}
            <Button type="submit" label={text.filter} />
          </HStack>
        </form>
        {shown.state === "loading" ? <Waiting text={text} /> : null}
        {shown.state === "failed" ? <Failed failure={shown.failure} again={again} text={text} /> : null}
        {shown.state === "loaded" ? (
          <VStack gap={3}>
            <Table<{ id: string; record: FlowReportOnlyResults["items"][number] }>
              data={shown.value.items.map((record, index) => ({ id: `${record.transactionId}-${index}`, record }))}
              idKey="id"
              density="compact"
              emptyState={<EmptyState title={text.flowNoRecords} description={text.flowNoRecordsHint} isCompact />}
              columns={[
                { key: "when", header: text.flowColumnRecorded, renderCell: ({ record }) => moment(record.recordedAt, text) },
                {
                  key: "person",
                  header: text.flowColumnPerson,
                  renderCell: ({ record }) =>
                    record.userId === null ? "—" : <NameOf of="user" id={record.userId} known={known} {...props} />,
                },
                {
                  key: "application",
                  header: text.flowColumnApplication,
                  renderCell: ({ record }) => (record.applicationId === null ? text.flowNoApplication : naming.application(record.applicationId)),
                },
                { key: "asked", header: text.flowColumnAsked, renderCell: ({ record }) => methods(record.asked) },
                { key: "would", header: text.flowColumnWouldAsk, renderCell: ({ record }) => methods(record.wouldAsk) },
                {
                  key: "comparison",
                  header: text.flowColumnComparison,
                  renderCell: ({ record }) => (
                    <Badge
                      variant={record.comparison === "same" ? "neutral" : record.comparison === "cannot_complete" ? "error" : "warning"}
                      label={named(text.flowComparisons, record.comparison)}
                    />
                  ),
                },
              ]}
            />
            <More next={next} more={more} cursor={shown.value.nextCursor} text={text} />
          </VStack>
        ) : null}
      </VStack>
    </Card>
  );
}

/**
 * The tenant's sign-in flow: what is in force, the built-in flow or a
 * version, with its steps in words; the version in report-only with what
 * it would have decided; the publications and the versions, newest first.
 * Whoever may write the flow drafts a version from the built-in flow or
 * from one of the versions, and rolls back (docs/architecture/
 * admin-console.md, "Screens").
 */
export function FlowScreen(props: ScreenProps) {
  const { client, tenant, me, text, go, path, say } = props;
  const loadFlow = useCallback(() => client.getFlow(), [client]);
  const [flow, againFlow, replaceFlow] = useLoaded<Flow>(loadFlow);
  const loadPublications = useCallback((cursor: string | null) => client.listFlowPublications(cursor), [client]);
  const publications = usePaged<FlowPublication>(loadPublications);
  const loadVersions = useCallback((cursor: string | null) => client.listFlowVersions(cursor), [client]);
  const versions = usePaged<FlowVersion>(loadVersions);
  const naming = useNaming(client, me, null);
  const known = useNames();
  const [drafting, setDrafting] = useState<FlowVersionName | null>(null);
  const [failure, setFailure] = useState<Failure | null>(null);
  const [rollingBack, setRollingBack] = useState(false);
  // Counts the changes of what is in force, so that its steps are read again.
  const [turn, setTurn] = useState(0);
  const mayDraft = may(me.permissions, "draftFlowVersion");

  async function draft(from: FlowVersionName) {
    if (drafting !== null) {
      return;
    }
    setDrafting(from);
    setFailure(null);
    try {
      const drafted = await client.draftFlowVersion({ from });
      say(text.flowDrafted(drafted.number));
      go({ name: "flowVersion", number: String(drafted.number) });
    } catch (thrown) {
      setFailure(asFailure(thrown));
    }
    setDrafting(null);
  }

  return (
    <Page
      title={text.flowScreenTitle}
      lead={text.flowScreenLead}
      actions={
        <>
          {mayDraft ? (
            <Button
              variant="primary"
              label={text.flowDraftFromBuiltIn}
              isLoading={drafting === "built-in"}
              onClick={() => void draft("built-in")}
            />
          ) : null}
          {may(me.permissions, "rollBackFlow") && flow.state === "loaded" && flow.value.latestPublication !== null ? (
            <Button label={text.flowRollBack} onClick={() => setRollingBack(true)} />
          ) : null}
        </>
      }
    >
      <FormFailure failure={failure} text={text} />
      {flow.state === "loading" ? <Waiting text={text} /> : null}
      {flow.state === "failed" ? <Failed failure={flow.failure} again={againFlow} text={text} /> : null}
      {flow.state === "loaded" ? (
        <>
          <InForce key={`${String(flow.value.inForce)}-${turn}`} flow={flow.value} naming={naming} known={known} {...props} />
          {flow.value.reportOnly === null ? (
            <Text color="secondary">{text.flowNoReportOnly}</Text>
          ) : (
            <ReportOnly
              key={flow.value.reportOnly.version}
              running={flow.value.reportOnly}
              naming={naming}
              known={known}
              {...props}
            />
          )}
        </>
      ) : null}

      <VStack gap={3}>
        <Heading level={2}>{text.flowPublicationsTitle}</Heading>
        {publications.shown.state === "loading" ? <Waiting text={text} /> : null}
        {publications.shown.state === "failed" ? (
          <Failed failure={publications.shown.failure} again={publications.again} text={text} />
        ) : null}
        {publications.shown.state === "loaded" ? (
          <VStack gap={3}>
            <Table<{ id: string; publication: FlowPublication }>
              data={publications.shown.value.items.map((publication) => ({ id: String(publication.sequence), publication }))}
              idKey="id"
              density="compact"
              emptyState={<EmptyState title={text.flowNoPublications} description={text.flowNoPublicationsHint} isCompact />}
              columns={[
                {
                  key: "version",
                  header: text.flowColumnVersion,
                  renderCell: ({ publication }) => <VersionLink version={publication.version} text={text} go={go} path={path} />,
                },
                {
                  key: "previous",
                  header: text.flowColumnPrevious,
                  renderCell: ({ publication }) =>
                    publication.previousVersion === null ? "—" : versionName(publication.previousVersion, text),
                },
                {
                  key: "by",
                  header: text.flowColumnPublishedBy,
                  renderCell: ({ publication }) =>
                    publication.publishedBy === null ? (
                      text.flowBySystem
                    ) : (
                      <NameOf of="user" id={publication.publishedBy} known={known} {...props} />
                    ),
                },
                { key: "when", header: text.flowColumnWhen, renderCell: ({ publication }) => moment(publication.publishedAt, text) },
                {
                  key: "rollback",
                  header: text.flowColumnKind,
                  renderCell: ({ publication }) =>
                    publication.rollback ? <Badge variant="warning" label={text.flowRollbackBadge} /> : text.flowPublicationBadge,
                },
              ]}
            />
            <More
              next={publications.next}
              more={publications.more}
              cursor={publications.shown.value.nextCursor}
              text={text}
            />
          </VStack>
        ) : null}
      </VStack>

      <VStack gap={3}>
        <Heading level={2}>{text.flowVersionsTitle}</Heading>
        {versions.shown.state === "loading" ? <Waiting text={text} /> : null}
        {versions.shown.state === "failed" ? <Failed failure={versions.shown.failure} again={versions.again} text={text} /> : null}
        {versions.shown.state === "loaded" ? (
          <VStack gap={3}>
            <Table<{ id: string; version: FlowVersion }>
              data={versions.shown.value.items.map((version) => ({ id: String(version.number), version }))}
              idKey="id"
              density="compact"
              hasHover
              emptyState={<EmptyState title={text.flowNoVersions} description={text.flowNoVersionsHint} isCompact />}
              columns={[
                {
                  key: "number",
                  header: text.flowColumnVersion,
                  renderCell: ({ version }) => <VersionLink version={version.number} text={text} go={go} path={path} />,
                },
                { key: "state", header: text.flowStateLabel, renderCell: ({ version }) => <VersionBadges version={version} text={text} /> },
                {
                  key: "from",
                  header: text.flowDraftedFrom,
                  renderCell: ({ version }) =>
                    version.draftedFrom === null ? text.flowWrittenWhole : versionName(version.draftedFrom, text),
                },
                { key: "changed", header: text.flowChangedAt, renderCell: ({ version }) => moment(version.changedAt, text) },
                ...(mayDraft
                  ? [
                      {
                        key: "draft",
                        header: "",
                        align: "end" as const,
                        renderCell: ({ version }: { version: FlowVersion }) => (
                          <Button
                            variant="ghost"
                            size="sm"
                            label={text.flowDraftFromVersion(version.number)}
                            isLoading={drafting === version.number}
                            onClick={() => void draft(version.number)}
                          />
                        ),
                      },
                    ]
                  : []),
              ]}
            />
            <More next={versions.next} more={versions.more} cursor={versions.shown.value.nextCursor} text={text} />
          </VStack>
        ) : null}
      </VStack>

      {rollingBack && flow.state === "loaded" ? (
        <RollBackDialog
          client={client}
          tenant={tenant}
          text={text}
          flow={flow.value}
          publications={publications.shown.state === "loaded" ? publications.shown.value.items : null}
          onClose={() => setRollingBack(false)}
          onDone={(now) => {
            setRollingBack(false);
            replaceFlow(now);
            setTurn((count) => count + 1);
            say(text.flowRolledBack(versionName(now.inForce, text)));
            publications.again();
            versions.again();
          }}
        />
      ) : null}
    </Page>
  );
}

