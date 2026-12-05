import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { DialogHeader } from "@astryxdesign/core/Dialog";
import { Dialog } from "../parts/Dialog";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { type FormEvent, useCallback, useState } from "react";
import { may } from "../actions";
import {
  type DecisionFilter,
  type DecisionLogSettings,
  type DecisionRecord,
  type Failure,
  NO_DECISION_FILTER,
  type Page as Paged,
  type ResourceServer,
} from "../client";
import { type Messages, moment, named } from "../messages";
import { Consequence } from "../parts/Confirm";
import { Identifier } from "../parts/Identifier";
import { asFailure, Failed, useLoaded, Waiting } from "../parts/Loaded";
import { DecisionLogForm } from "./DecisionLogForm";
import { Page, type ScreenProps } from "./shared";

const ALL = "all";

/** The filter as typed; empty for any. */
interface Typed {
  from: string;
  until: string;
  effect: string;
  namespace: string;
  subjectKind: "user" | "client";
  subjectId: string;
}

const NOTHING_TYPED: Typed = { from: "", until: "", effect: ALL, namespace: ALL, subjectKind: "user", subjectId: "" };

function filterOf(typed: Typed): DecisionFilter {
  const given = (value: string) => (value.trim() === "" ? null : value.trim());
  const subjectId = given(typed.subjectId);
  return {
    from: given(typed.from),
    to: given(typed.until),
    effect: typed.effect === ALL ? null : typed.effect,
    namespace: typed.namespace === ALL ? null : typed.namespace,
    subject: subjectId === null ? null : { kind: typed.subjectKind, id: subjectId },
  };
}

function EffectBadge({ effect, text }: { effect: string; text: Messages }) {
  const variant = effect === "allow" ? "green" : effect === "deny" ? "red" : "orange";
  return <Badge variant={variant} label={named(text.decisionEffects, effect)} />;
}

/** What the record keeps, as the settings say. */
function Kept({ settings, text }: { settings: DecisionLogSettings; text: Messages }) {
  return (
    <ul className="console-facts">
      <Consequence what={text.modeLabel} value={named(text.decisionModes, settings.mode)} />
      {settings.mode === "sampled" && settings.allowSamplePercent !== null ? (
        <Consequence what={text.sampleLabel} value={text.percent(settings.allowSamplePercent)} />
      ) : null}
      <Consequence
        what={text.masksLabel}
        value={settings.masks.length === 0 ? text.noMasks : <span className="console-mono">{settings.masks.join(", ")}</span>}
      />
      <Consequence what={text.retentionLabel} value={text.daysCount(settings.retentionDays)} />
    </ul>
  );
}

/** One decision, whole: what was asked, the answer, and the input the engine was given after the masks. */
function Whole({ record, onClose, text }: { record: DecisionRecord; onClose: () => void; text: Messages }) {
  return (
    <Dialog onOpenChange={onClose} width={680}>
      <DialogHeader title={text.decisionTitle} onOpenChange={onClose} />
      <VStack gap={4} padding={4}>
        <MetadataList>
          <MetadataListItem label={text.decisionIdentifier}>
            <Identifier value={record.id} text={text} />
          </MetadataListItem>
          <MetadataListItem label={text.decisionServer}>
            <span className="console-mono">{record.namespace}</span>
          </MetadataListItem>
          <MetadataListItem label={text.decisionSubject}>
            <span className="console-mono console-wrap">{record.subject}</span>
          </MetadataListItem>
          <MetadataListItem label={text.decisionAction}>
            <span className="console-mono">{record.action}</span>
          </MetadataListItem>
          <MetadataListItem label={text.decisionResource}>
            <span className="console-mono">{record.resource}</span>
          </MetadataListItem>
          <MetadataListItem label={text.decisionEffect}>
            <EffectBadge effect={record.effect} text={text} />
          </MetadataListItem>
          <MetadataListItem label={text.decisionReason}>
            <span className="console-mono">{record.reason}</span>
          </MetadataListItem>
          <MetadataListItem label={text.decisionEngine}>{record.engine ?? text.notGiven}</MetadataListItem>
          <MetadataListItem label={text.decisionPolicyVersion}>{record.policyVersion ?? text.notGiven}</MetadataListItem>
          <MetadataListItem label={text.decisionDecided}>{moment(record.decidedAt, text)}</MetadataListItem>
          <MetadataListItem label={text.decisionDuration}>{text.microseconds(record.durationMicroseconds)}</MetadataListItem>
        </MetadataList>
        <VStack gap={1}>
          <Text type="label">{text.decisionInput}</Text>
          <pre className="console-code">{JSON.stringify(record.input, null, 2)}</pre>
        </VStack>
        <VStack gap={1}>
          <Text type="label">{text.decisionMasked}</Text>
          {record.masked.length === 0 ? (
            <Text>{text.nothingMasked}</Text>
          ) : (
            <ul>
              {record.masked.map((mask) => (
                <li key={mask} className="console-mono">
                  {mask}
                </li>
              ))}
            </ul>
          )}
        </VStack>
      </VStack>
    </Dialog>
  );
}

/**
 * The record of decisions: filtered by time, effect, resource server and
 * subject, newest first, each whole on request, and the settings that say
 * what it keeps, changed at level 2.
 */
export function DecisionsScreen({ client, tenant, me, text, say }: ScreenProps) {
  const [typed, setTyped] = useState<Typed>(NOTHING_TYPED);
  const [filter, setFilter] = useState<DecisionFilter>(NO_DECISION_FILTER);
  const first = useCallback(() => client.listDecisions(filter), [client, filter]);
  const [decisions, again, replace] = useLoaded<Paged<DecisionRecord>>(first);
  const loadSettings = useCallback(() => client.getDecisionLog(), [client]);
  const [settings, againSettings, replaceSettings] = useLoaded<DecisionLogSettings>(loadSettings);
  const mayServers = me.permissions.includes("applications:read");
  const loadServers = useCallback(
    () => (mayServers ? client.listResourceServers().catch(() => []) : Promise.resolve<ResourceServer[]>([])),
    [client, mayServers],
  );
  const [servers] = useLoaded<ResourceServer[]>(loadServers);
  const [more, setMore] = useState<{ busy: boolean; failure: Failure | null }>({ busy: false, failure: null });
  const [viewing, setViewing] = useState<DecisionRecord | null>(null);
  const [changing, setChanging] = useState(false);
  const change = (changed: Partial<Typed>) => setTyped((current) => ({ ...current, ...changed }));

  function apply(event: FormEvent) {
    event.preventDefault();
    setFilter(filterOf(typed));
  }

  async function loadMore(shown: Paged<DecisionRecord>) {
    if (more.busy || shown.nextCursor === null) {
      return;
    }
    setMore({ busy: true, failure: null });
    try {
      const next = await client.listDecisions(filter, shown.nextCursor);
      replace({ items: [...shown.items, ...next.items], nextCursor: next.nextCursor });
      setMore({ busy: false, failure: null });
    } catch (thrown) {
      setMore({ busy: false, failure: asFailure(thrown) });
    }
  }

  const audiences = servers.state === "loaded" ? servers.value.map((server) => server.audience) : [];

  return (
    <Page title={text.decisionsScreenTitle} lead={text.decisionsLead}>
      <Card padding={4}>
        <VStack gap={3}>
          <HStack justify="between" vAlign="center" wrap="wrap" gap={3}>
            <Heading level={2}>{text.decisionLogTitle}</Heading>
            {may(me.permissions, "changeDecisionLog") ? (
              <Button label={text.changeDecisionLog} onClick={() => setChanging(true)} />
            ) : null}
          </HStack>
          {settings.state === "loading" ? <Waiting text={text} /> : null}
          {settings.state === "failed" ? <Failed failure={settings.failure} again={againSettings} text={text} /> : null}
          {settings.state === "loaded" ? <Kept settings={settings.value} text={text} /> : null}
        </VStack>
      </Card>

      <form noValidate onSubmit={apply}>
        <HStack gap={3} wrap="wrap" vAlign="end">
          <Selector
            label={text.filterEffect}
            value={typed.effect}
            onChange={(effect) => change({ effect })}
            options={[ALL, "allow", "deny", "indeterminate"].map((effect) => ({
              value: effect,
              label: named(text.decisionEffects, effect),
            }))}
          />
          <Selector
            label={text.filterServer}
            value={typed.namespace}
            onChange={(namespace) => change({ namespace })}
            options={[
              { value: ALL, label: text.anyServer },
              ...audiences.map((audience) => ({ value: audience, label: audience })),
            ]}
          />
          <Selector
            label={text.subjectKindLabel}
            value={typed.subjectKind}
            onChange={(kind) => change({ subjectKind: kind === "client" ? "client" : "user" })}
            options={["user", "client"].map((kind) => ({ value: kind, label: named(text.subjectKinds, kind) }))}
          />
          <TextInput
            label={text.subjectIdLabel}
            value={typed.subjectId}
            onChange={(subjectId) => change({ subjectId })}
            autoComplete="off"
            hasSpellCheck={false}
          />
          <TextInput
            label={text.filterFrom}
            placeholder={text.momentHint}
            value={typed.from}
            onChange={(from) => change({ from })}
            autoComplete="off"
            hasSpellCheck={false}
          />
          <TextInput
            label={text.filterUntil}
            placeholder={text.momentHint}
            value={typed.until}
            onChange={(until) => change({ until })}
            autoComplete="off"
            hasSpellCheck={false}
          />
          <Button type="submit" label={text.filter} />
        </HStack>
      </form>

      {decisions.state === "loading" ? <Waiting text={text} /> : null}
      {decisions.state === "failed" ? <Failed failure={decisions.failure} again={again} text={text} /> : null}
      {decisions.state === "loaded" ? (
        <VStack gap={4}>
          <Table<{ id: string; record: DecisionRecord }>
            data={decisions.value.items.map((record) => ({ id: record.id, record }))}
            idKey="id"
            density="compact"
            hasHover
            emptyState={
              <EmptyState title={text.noDecisionsRecorded} description={text.noDecisionsRecordedHint} isCompact />
            }
            columns={[
              {
                key: "when",
                header: text.columnDecidedWhen,
                renderCell: ({ record }) => moment(record.decidedAt, text),
              },
              {
                key: "effect",
                header: text.columnDecisionEffect,
                renderCell: ({ record }) => <EffectBadge effect={record.effect} text={text} />,
              },
              {
                key: "reason",
                header: text.columnDecisionReason,
                renderCell: ({ record }) => <span className="console-mono">{record.reason}</span>,
              },
              {
                key: "asked",
                header: text.columnDecisionAsked,
                renderCell: ({ record }) => (
                  <span className="console-mono">{`${record.subject} ${record.action} · ${record.namespace}`}</span>
                ),
              },
              {
                key: "view",
                header: "",
                align: "end",
                renderCell: ({ record }) => (
                  <Button variant="ghost" size="sm" label={text.viewDecision} onClick={() => setViewing(record)} />
                ),
              },
            ]}
          />
          {more.failure !== null ? <Failed failure={more.failure} text={text} /> : null}
          {decisions.value.nextCursor !== null ? (
            <HStack justify="center">
              <Button label={text.loadMore} isLoading={more.busy} onClick={() => void loadMore(decisions.value)} />
            </HStack>
          ) : null}
        </VStack>
      ) : null}

      {viewing !== null ? <Whole record={viewing} onClose={() => setViewing(null)} text={text} /> : null}

      {changing ? (
        <DecisionLogForm
          client={client}
          tenant={tenant}
          text={text}
          onClose={() => setChanging(false)}
          onLatest={() => {
            setChanging(false);
            againSettings();
          }}
          onDone={(saved) => {
            setChanging(false);
            replaceSettings(saved);
            say(text.decisionLogSaved);
          }}
        />
      ) : null}
    </Page>
  );
}
