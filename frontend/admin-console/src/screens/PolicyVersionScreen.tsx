import { Badge } from "@astryxdesign/core/Badge";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useClipboard } from "@astryxdesign/core/hooks";
import { Check, Copy } from "lucide-react";
import { useCallback, useState } from "react";
import { may } from "../actions";
import type { Failure, PolicyReport, PolicySimulation, PolicyVersion } from "../client";
import { type Messages, moment, named } from "../messages";
import { FormFailure } from "../parts/FormFailure";
import { asFailure, Failed, useLoaded, Waiting } from "../parts/Loaded";
import { PolicySimulationForm } from "./PolicySimulationForm";
import { StateBadge } from "./PoliciesScreen";
import { PolicyEditor } from "./PolicyEditor";
import { follow, Page, type ScreenProps } from "./shared";

/** The problems a check found and the tests that ran. */
function Report({ report, text }: { report: PolicyReport | null; text: Messages }) {
  if (report === null) {
    return <Text color="secondary">{text.noReport}</Text>;
  }
  return (
    <VStack gap={3}>
      {report.diagnostics.length > 0 ? (
        <VStack gap={2}>
          <Heading level={3}>{text.problemsTitle}</Heading>
          <Table<{ id: string; problem: PolicyReport["diagnostics"][number] }>
            data={report.diagnostics.map((problem, index) => ({ id: String(index), problem }))}
            idKey="id"
            density="compact"
            columns={[
              {
                key: "where",
                header: text.columnFileAndLine,
                renderCell: ({ problem }) => (
                  <span className="console-mono">{text.fileAndLine(problem.file, problem.row)}</span>
                ),
              },
              {
                key: "code",
                header: text.columnCode,
                renderCell: ({ problem }) => <span className="console-mono">{problem.code}</span>,
              },
              { key: "message", header: text.columnMessage, renderCell: ({ problem }) => problem.message },
            ]}
          />
        </VStack>
      ) : null}
      <VStack gap={2}>
        <Heading level={3}>{text.testsTitle}</Heading>
        {report.tests.length === 0 ? (
          <Text color="secondary">{text.noTestsRan}</Text>
        ) : (
          <Table<{ id: string; test: PolicyReport["tests"][number] }>
            data={report.tests.map((test, index) => ({ id: String(index), test }))}
            idKey="id"
            density="compact"
            columns={[
              {
                key: "test",
                header: text.columnTest,
                renderCell: ({ test }) => (
                  <span className="console-mono" title={test.package}>
                    {test.name}
                  </span>
                ),
              },
              {
                key: "result",
                header: text.columnResult,
                renderCell: ({ test }) => (
                  <VStack gap={1}>
                    <Badge variant={test.passed ? "green" : "red"} label={test.passed ? text.testPassed : text.testFailed} />
                    {test.error === null ? null : <span className="console-mono">{test.error}</span>}
                  </VStack>
                ),
              },
            ]}
          />
        )}
      </VStack>
    </VStack>
  );
}

/** An answer of a simulation, written as JSON, or undefined when no rule answered. */
function answer(value: unknown, text: Messages): string {
  return value === null || value === undefined ? text.undefinedAnswer : JSON.stringify(value);
}

/** A simulation: where it stands, and for each input the version's answer beside the published one. */
function Simulation({ simulation, text }: { simulation: PolicySimulation; text: Messages }) {
  return (
    <VStack gap={3}>
      <Heading level={2}>{text.simulationTitle}</Heading>
      <MetadataList>
        <MetadataListItem label={text.columnState}>{named(text.simulationStates, simulation.state)}</MetadataListItem>
        <MetadataListItem label={text.simulationServer}>
          <span className="console-mono">{simulation.namespace}</span>
        </MetadataListItem>
      </MetadataList>
      {simulation.state === "done" ? <Text>{text.comparedWith(simulation.comparedWith)}</Text> : null}
      <Report report={simulation.report} text={text} />
      {simulation.results.length === 0 ? (
        <Text color="secondary">{text.noResultsYet}</Text>
      ) : (
        <Table<{ id: string; result: PolicySimulation["results"][number] }>
          data={simulation.results.map((result) => ({ id: String(result.index), result }))}
          idKey="id"
          density="compact"
          columns={[
            { key: "input", header: text.columnInput, renderCell: ({ result }) => result.index },
            {
              key: "candidate",
              header: text.columnThisVersion,
              renderCell: ({ result }) => <span className="console-mono">{answer(result.candidate, text)}</span>,
            },
            {
              key: "published",
              header: text.columnPublished,
              renderCell: ({ result }) => <span className="console-mono">{answer(result.published, text)}</span>,
            },
            {
              key: "differs",
              header: text.columnDiffer,
              renderCell: ({ result }) => (result.differs ? <strong>{text.differs}</strong> : text.same),
            },
          ]}
        />
      )}
    </VStack>
  );
}

/** The command that publishes a tested version, to run where the key that signs bundles is kept (Decision 0118). */
function Publish({ tenant, number, text }: { tenant: string; number: number; text: Messages }) {
  const command = `hodor-cli policy publish --tenant ${tenant} --version ${number}`;
  const { copy, isCopied } = useClipboard();
  return (
    <Card padding={4}>
      <VStack gap={2}>
        <Heading level={2}>{text.publishTitle}</Heading>
        <Text color="secondary">{text.publishLead}</Text>
        <pre className="console-code">{command}</pre>
        <HStack>
          <Button
            label={isCopied ? text.copied : text.copyCommand}
            icon={<Icon icon={isCopied ? Check : Copy} />}
            onClick={() => void copy(command)}
          />
        </HStack>
      </VStack>
    </Card>
  );
}

type Open = "simulate" | "draft" | null;

/**
 * A policy version: its files, its state and report, and its
 * simulations. It is checked, tested and simulated here, each on the
 * worker's next pass, and read again on request: the console does not
 * ask by itself. It is published with hodor-cli only.
 */
export function PolicyVersionScreen({ number, client, tenant, me, text, go, path, say }: ScreenProps & { number: string }) {
  const load = useCallback(() => client.getPolicyVersion(number), [client, number]);
  const [version, again, replace] = useLoaded<PolicyVersion>(load);
  const [simulation, setSimulation] = useState<PolicySimulation | null>(null);
  const [asking, setAsking] = useState<"validate" | "test" | "read" | null>(null);
  const [failure, setFailure] = useState<Failure | null>(null);
  const [open, setOpen] = useState<Open>(null);

  const above = (
    <Breadcrumbs variant="supporting">
      <BreadcrumbItem href={path({ name: "policies" })} onClick={(event) => follow(event, go, { name: "policies" })}>
        {text.allPolicies}
      </BreadcrumbItem>
      <BreadcrumbItem>{text.versionName(number)}</BreadcrumbItem>
    </Breadcrumbs>
  );

  async function check(shown: PolicyVersion, what: "validate" | "test") {
    if (asking !== null) {
      return;
    }
    setAsking(what);
    setFailure(null);
    try {
      replace(await client.checkPolicyVersion(shown.number, what));
      say(what === "validate" ? text.checkAsked(shown.number) : text.testAsked(shown.number));
    } catch (thrown) {
      setFailure(asFailure(thrown));
    }
    setAsking(null);
  }

  async function readAgain() {
    if (asking !== null) {
      return;
    }
    setAsking("read");
    setFailure(null);
    try {
      const [found, simulated] = await Promise.all([
        client.getPolicyVersion(number),
        simulation === null ? Promise.resolve(null) : client.getSimulation(simulation.id),
      ]);
      replace(found);
      setSimulation(simulated);
    } catch (thrown) {
      setFailure(asFailure(thrown));
    }
    setAsking(null);
  }

  if (version.state !== "loaded") {
    return (
      <Page title={text.versionName(number)} above={above}>
        {version.state === "loading" ? <Waiting text={text} /> : null}
        {version.state === "failed" ? <Failed failure={version.failure} again={again} text={text} /> : null}
      </Page>
    );
  }
  const shown = version.value;
  const mayCheck = may(me.permissions, "checkPolicyVersion");

  return (
    <Page
      title={text.versionName(number)}
      lead={text.versionLead}
      above={above}
      actions={
        <>
          {mayCheck ? (
            <>
              <Button label={text.checkVersion} isLoading={asking === "validate"} onClick={() => void check(shown, "validate")} />
              <Button label={text.testVersion} isLoading={asking === "test"} onClick={() => void check(shown, "test")} />
            </>
          ) : null}
          {may(me.permissions, "simulatePolicyVersion") ? (
            <Button label={text.simulateVersion} onClick={() => setOpen("simulate")} />
          ) : null}
          <Button label={text.readAgain} isLoading={asking === "read"} onClick={() => void readAgain()} />
          {may(me.permissions, "draftPolicyVersion") ? (
            <Button label={text.draftFromVersion} onClick={() => setOpen("draft")} />
          ) : null}
        </>
      }
    >
      <FormFailure failure={failure} onLatest={again} text={text} />
      <MetadataList>
        <MetadataListItem label={text.columnState}>
          <StateBadge state={shown.state} text={text} />
        </MetadataListItem>
        <MetadataListItem label={text.columnWrittenBy}>{named(text.writers, shown.writtenBy)}</MetadataListItem>
        <MetadataListItem label={text.draftedAt}>{moment(shown.draftedAt, text)}</MetadataListItem>
        <MetadataListItem label={text.columnLastChanged}>{moment(shown.changedAt, text)}</MetadataListItem>
        <MetadataListItem label={text.digest}>
          <span className="console-mono console-wrap">{shown.digest}</span>
        </MetadataListItem>
      </MetadataList>

      {shown.state === "tested" ? <Publish tenant={tenant} number={shown.number} text={text} /> : null}

      <VStack gap={3}>
        <Heading level={2}>{text.reportTitle}</Heading>
        <Report report={shown.report} text={text} />
      </VStack>

      {simulation === null ? null : <Simulation simulation={simulation} text={text} />}

      <VStack gap={3}>
        <Heading level={2}>{text.filesTitle}</Heading>
        {shown.files.map((file) => (
          <VStack key={file.path} gap={1}>
            <Text type="label">
              <span className="console-mono">{file.path}</span>
            </Text>
            <pre className="console-code">{file.contents}</pre>
          </VStack>
        ))}
      </VStack>

      {open === "simulate" ? (
        <PolicySimulationForm
          client={client}
          me={me}
          number={shown.number}
          text={text}
          onClose={() => setOpen(null)}
          onDone={(asked) => {
            setOpen(null);
            setSimulation(asked);
          }}
        />
      ) : null}
      {open === "draft" ? (
        <PolicyEditor
          client={client}
          files={shown.files}
          text={text}
          onClose={() => setOpen(null)}
          onDone={(drafted) => {
            setOpen(null);
            say(text.drafted(drafted.number));
            go({ name: "policyVersion", number: String(drafted.number) });
          }}
        />
      ) : null}
    </Page>
  );
}
