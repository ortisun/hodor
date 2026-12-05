import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import { may } from "../actions";
import type { PolicyStatus, PolicyVersion } from "../client";
import { type Messages, moment, named } from "../messages";
import { Consequence } from "../parts/Confirm";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { PolicyEditor } from "./PolicyEditor";
import { follow, Page, type ScreenProps } from "./shared";

/** The badge of a version's state: tested is ready to publish, rejected needs a new version. */
export function StateBadge({ state, text }: { state: string; text: Messages }) {
  const variant = state === "tested" ? "green" : state === "rejected" ? "red" : state === "draft" ? undefined : "blue";
  return <Badge variant={variant} label={named(text.policyStates, state)} />;
}

/** What is published for Open Policy Agent, and whether every instance runs it. */
function Published({ status, text }: { status: PolicyStatus; text: Messages }) {
  return (
    <VStack gap={3}>
      <Heading level={2}>{text.publishedTitle}</Heading>
      <Text color="secondary">{text.publishedWithCli}</Text>
      {status.latest === null ? (
        <Text>{text.nothingPublishedYet}</Text>
      ) : (
        <Text>
          {text.publishedRevision(status.latest.revision, status.latest.version, moment(status.latest.publishedAt, text))}
        </Text>
      )}
      {status.pendingActivation ? <Banner status="warning" title={text.activationWaiting} /> : null}
      {status.instances.length === 0 ? (
        status.latest === null ? null : <Text color="secondary">{text.noInstances}</Text>
      ) : (
        <ul className="console-facts">
          {status.instances.map((instance) => (
            <Consequence
              key={instance.instance}
              what={instance.instance}
              value={
                <>
                  <span>
                    {instance.current
                      ? text.runsLatest
                      : instance.activeRevision === null
                        ? text.runsNothing
                        : text.runsRevision(instance.activeRevision)}
                  </span>
                  {instance.error === null ? null : (
                    <>
                      <br />
                      <span>{text.instanceError(instance.error)}</span>
                    </>
                  )}
                </>
              }
            />
          ))}
        </ul>
      )}
    </VStack>
  );
}

/** The tenant's policies for Open Policy Agent: what is published, and its versions, newest first. */
export function PoliciesScreen({ client, me, text, go, path, say }: ScreenProps) {
  const loadStatus = useCallback(() => client.policyStatus(), [client]);
  const [status, againStatus] = useLoaded<PolicyStatus>(loadStatus);
  const loadVersions = useCallback(() => client.listPolicyVersions(), [client]);
  const [versions, againVersions] = useLoaded<PolicyVersion[]>(loadVersions);
  const [drafting, setDrafting] = useState(false);

  return (
    <Page
      title={text.policiesScreenTitle}
      lead={text.policiesScreenLead}
      actions={
        may(me.permissions, "draftPolicyVersion") ? (
          <Button variant="primary" label={text.draftVersion} onClick={() => setDrafting(true)} />
        ) : undefined
      }
    >
      {status.state === "loading" ? <Waiting text={text} /> : null}
      {status.state === "failed" ? <Failed failure={status.failure} again={againStatus} text={text} /> : null}
      {status.state === "loaded" ? <Published status={status.value} text={text} /> : null}

      <VStack gap={3}>
        <Heading level={2}>{text.versionsTitle}</Heading>
        {versions.state === "loading" ? <Waiting text={text} /> : null}
        {versions.state === "failed" ? <Failed failure={versions.failure} again={againVersions} text={text} /> : null}
        {versions.state === "loaded" ? (
          <Table<{ id: string; version: PolicyVersion }>
            data={versions.value.map((version) => ({ id: String(version.number), version }))}
            idKey="id"
            density="compact"
            hasHover
            emptyState={<EmptyState title={text.noVersions} description={text.noVersionsHint} isCompact />}
            columns={[
              {
                key: "number",
                header: text.columnVersion,
                renderCell: ({ version }) => {
                  const screen = { name: "policyVersion" as const, number: String(version.number) };
                  return (
                    <Link href={path(screen)} onClick={(event) => follow(event, go, screen)}>
                      {text.versionName(version.number)}
                    </Link>
                  );
                },
              },
              { key: "state", header: text.columnState, renderCell: ({ version }) => <StateBadge state={version.state} text={text} /> },
              {
                key: "writer",
                header: text.columnWrittenBy,
                renderCell: ({ version }) => named(text.writers, version.writtenBy),
              },
              {
                key: "changed",
                header: text.columnLastChanged,
                renderCell: ({ version }) => moment(version.changedAt, text),
              },
            ]}
          />
        ) : null}
      </VStack>

      {drafting ? (
        <PolicyEditor
          client={client}
          files={[]}
          text={text}
          onClose={() => setDrafting(false)}
          onDone={(drafted) => {
            setDrafting(false);
            say(text.drafted(drafted.number));
            go({ name: "policyVersion", number: String(drafted.number) });
          }}
        />
      ) : null}
    </Page>
  );
}
