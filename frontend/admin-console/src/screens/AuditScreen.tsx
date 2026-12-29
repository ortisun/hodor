import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { DialogHeader } from "@astryxdesign/core/Dialog";
import { Dialog } from "../parts/Dialog";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { AuditDate } from "../parts/AuditDate";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { type FormEvent, useCallback, useEffect, useState } from "react";
import { may } from "../actions";
import { isWholeNumber } from "../address";
import {
  type AuditChain,
  type AuditFilter,
  type AuditRecord,
  type Client,
  type Failure,
  NO_AUDIT_FILTER,
  type Page as Paged,
} from "../client";
import { moment, type Messages } from "../messages";
import { download } from "../parts/download";
import { Identifier } from "../parts/Identifier";
import { asFailure, Failed, useLoaded, Waiting } from "../parts/Loaded";
import { SettingsForm } from "../parts/SettingsForm";
import { Page, type ScreenProps } from "./shared";

type Row = { id: string; record: AuditRecord };

function Actor({ record, text }: { record: AuditRecord; text: Messages }) {
  const kinds: Record<string, string> = { system: text.actorSystem, anonymous: text.actorAnonymous };
  return record.actor.id === null ? (
    <Text>{kinds[record.actor.kind] ?? record.actor.kind}</Text>
  ) : (
    <Identifier value={record.actor.id} text={text} />
  );
}

/** The text fields of the filter, each sent when something is typed in it. */
const TYPED = ["actor", "action", "target", "client", "address"] as const;
type Typed = Record<(typeof TYPED)[number], string> & { since: string; until: string; order: "newest" | "oldest" };

const NOTHING_TYPED: Typed = {
  actor: "",
  action: "",
  target: "",
  client: "",
  address: "",
  since: "",
  until: "",
  order: "oldest",
};

function filterOf(typed: Typed): AuditFilter {
  const given = (value: string) => (value.trim() === "" ? null : value.trim());
  return {
    actor: given(typed.actor),
    action: given(typed.action),
    target: given(typed.target),
    client: given(typed.client),
    address: given(typed.address),
    since: given(typed.since),
    until: given(typed.until),
    newestFirst: typed.order === "newest",
  };
}

/** The filters of the audit log: who, what, about whom, through which client, from where and when, in either order. */
function Filters({ apply, text }: { apply: (filter: AuditFilter) => void; text: Messages }) {
  const [typed, setTyped] = useState<Typed>(NOTHING_TYPED);
  const labels: Record<(typeof TYPED)[number], { label: string; hint?: string }> = {
    actor: { label: text.auditActor, hint: text.auditActorHint },
    action: { label: text.auditAction, hint: text.auditActionHint },
    target: { label: text.auditTarget },
    client: { label: text.auditClient },
    address: { label: text.auditAddress, hint: text.auditAddressHint },
  };

  function recent(days: number) {
    const now = new Date();
    const start = new Date(now);
    if (days === 0) {
      start.setUTCHours(0, 0, 0, 0);
    } else {
      start.setUTCDate(start.getUTCDate() - days);
    }
    setTyped({ ...typed, since: start.toISOString(), until: now.toISOString() });
  }

  function send(event: FormEvent) {
    event.preventDefault();
    apply(filterOf(typed));
  }

  return (
    <form className="console-audit" noValidate onSubmit={send}>
      <div className="console-audit-fields">
        {TYPED.map((name) => (
          <TextInput
            key={name}
            label={labels[name].label}
            placeholder={labels[name].hint}
            width="100%"
            value={typed[name]}
            onChange={(value) => setTyped((current) => ({ ...current, [name]: value }))}
            autoComplete="off"
            autoCapitalize="none"
            hasSpellCheck={false}
          />
        ))}
      </div>
      <div className="console-dates">
        {(["since", "until"] as const).map((name) => (
          <AuditDate
            key={name}
            text={text}
            label={name === "since" ? text.auditSince : text.auditUntil}
            value={typed[name]}
            onChange={(value) => setTyped((current) => ({ ...current, [name]: value }))}
          />
        ))}
        <HStack gap={1} wrap="wrap">
          <Button size="sm" label={text.dayToday} onClick={() => recent(0)} />
          <Button size="sm" label={text.pastDay} onClick={() => recent(1)} />
          <Button size="sm" label={text.pastWeek} onClick={() => recent(7)} />
        </HStack>
      </div>
      <div className="console-period">
        <fieldset>
          <legend>{text.auditOrder}</legend>
          {(["oldest", "newest"] as const).map((order) => (
            <label key={order}>
              <input
                type="radio"
                name="order"
                checked={typed.order === order}
                onChange={() => setTyped({ ...typed, order })}
              />
              {order === "oldest" ? text.oldestFirst : text.newestFirst}
            </label>
          ))}
        </fieldset>
        <HStack justify="end" gap={2}>
          <Button variant="ghost" label={text.clearFilters} onClick={() => setTyped(NOTHING_TYPED)} />
          <Button type="submit" variant="primary" label={text.filter} />
        </HStack>
      </div>
    </form>
  );
}

/**
 * The end of the tenant's chain and the anchor of its last cut by
 * retention, to compare with what an export ends with.
 */
function ChainCard({ client, text }: { client: Client; text: Messages }) {
  const [loading, again] = useLoaded<AuditChain>(useCallback(() => client.getAuditChain(), [client]));
  return (
    <section>
      <Card>
        <VStack gap={3}>
          <VStack gap={1}>
            <Heading level={2}>{text.auditChainTitle}</Heading>
            <Text type="supporting" color="secondary">
              {text.auditChainLead}
            </Text>
          </VStack>
          {loading.state === "loading" ? <Waiting text={text} /> : null}
          {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
          {loading.state === "loaded" ? (
            <MetadataList>
              <MetadataListItem label={text.chainHead}>{loading.value.head.sequence}</MetadataListItem>
              <MetadataListItem label={text.chainHeadHash}>
                <span className="console-mono console-wrap">{loading.value.head.hash}</span>
              </MetadataListItem>
              <MetadataListItem label={text.chainAnchor}>
                {loading.value.anchor === null
                  ? text.chainNeverCut
                  : text.chainAnchorValue(
                      loading.value.anchor.sequence,
                      loading.value.anchor.removed,
                      moment(loading.value.anchor.cutAt, text),
                    )}
              </MetadataListItem>
              {loading.value.anchor === null ? null : (
                <MetadataListItem label={text.chainAnchorHash}>
                  <span className="console-mono console-wrap">{loading.value.anchor.hash}</span>
                </MetadataListItem>
              )}
            </MetadataList>
          ) : null}
        </VStack>
      </Card>
    </section>
  );
}

/** Whether a sequence typed is empty or one the server takes. */
function sequenceOrNothing(typed: string): boolean {
  return typed.trim() === "" || isWholeNumber(typed.trim());
}

/**
 * Exports a run of the chain to a file: the one action of the console
 * that reads, of level 2, the tenant's slug typed (Decision 0120). The
 * sequences stay text: past 2^53 a JavaScript number is not exact.
 */
function ExportForm({
  client,
  tenant,
  onDone,
  onClose,
  text,
}: {
  client: Client;
  tenant: string;
  onDone: (message: string) => void;
  onClose: () => void;
  text: Messages;
}) {
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const valid = sequenceOrNothing(from) && sequenceOrNothing(to);
  const given = (typed: string) => (typed.trim() === "" ? null : typed.trim());
  return (
    <SettingsForm
      action="exportAuditLog"
      title={text.exportTitle}
      lead={text.exportLead}
      submitLabel={text.exportSubmit}
      typed={tenant}
      ready={valid}
      onSubmit={async () => {
        const exported = await client.exportAuditLog(given(from), given(to));
        download(exported.contents, exported.fileName, "application/x-ndjson");
        onDone(
          exported.next === null
            ? text.exportDone(exported.records, exported.fileName)
            : `${text.exportDone(exported.records, exported.fileName)} ${text.exportNext(exported.next)}`,
        );
      }}
      onClose={onClose}
      text={text}
    >
      <TextInput
        label={text.exportFromLabel}
        description={text.exportFromHint}
        value={from}
        onChange={setFrom}
        autoComplete="off"
        inputMode="numeric"
      />
      <TextInput
        label={text.exportToLabel}
        description={text.exportToHint}
        value={to}
        onChange={setTo}
        autoComplete="off"
        inputMode="numeric"
      />
      {valid ? null : <Banner status="error" title={text.exportNotNumber} />}
    </SettingsForm>
  );
}

/**
 * The audit log, a page at a time. With `opened`, the sequence of a record
 * its address names, that record is read and shown whole when the screen
 * opens; closing it goes back to the audit log.
 */
export function AuditScreen({ client, tenant, me, text, go, opened }: ScreenProps & { opened?: string }) {
  const [exporting, setExporting] = useState(false);
  const [exported, setExported] = useState<string | null>(null);
  const [filter, setFilter] = useState<AuditFilter>(NO_AUDIT_FILTER);
  const first = useCallback(() => client.listAuditRecords(filter), [client, filter]);
  const [loading, again, replace] = useLoaded<Paged<AuditRecord>>(first);
  const [more, setMore] = useState<{ busy: boolean; failure: Failure | null }>({ busy: false, failure: null });
  const [viewing, setViewing] = useState<AuditRecord | null>(null);
  const [missing, setMissing] = useState<Failure | "gone" | null>(null);

  useEffect(() => {
    if (opened === undefined) {
      return undefined;
    }
    let current = true;
    client.getAuditRecord(opened).then(
      (found) => {
        if (current) {
          if (found === null) {
            setMissing("gone");
          } else {
            setViewing(found);
          }
        }
      },
      (thrown: unknown) => {
        if (current) {
          setMissing(asFailure(thrown));
        }
      },
    );
    return () => {
      current = false;
    };
  }, [client, opened]);

  function close() {
    setViewing(null);
    if (opened !== undefined) {
      go({ name: "audit" });
    }
  }

  async function loadMore(shown: Paged<AuditRecord>) {
    if (more.busy || shown.nextCursor === null) {
      return;
    }
    setMore({ busy: true, failure: null });
    try {
      const next = await client.listAuditRecords(filter, shown.nextCursor);
      replace({ items: [...shown.items, ...next.items], nextCursor: next.nextCursor });
      setMore({ busy: false, failure: null });
    } catch (thrown) {
      setMore({ busy: false, failure: asFailure(thrown) });
    }
  }

  return (
    <Page
      title={text.auditRecords}
      lead={text.auditLead}
      actions={
        may(me.permissions, "exportAuditLog") ? (
          <Button label={text.exportAuditLog} onClick={() => setExporting(true)} />
        ) : undefined
      }
    >
      {exported === null ? null : <Banner status="success" title={exported} role="status" />}
      <Filters apply={setFilter} text={text} />
      {missing === "gone" && opened !== undefined ? (
        <Banner status="info" title={text.recordNotFound(opened)} role="status" />
      ) : null}
      {missing !== null && missing !== "gone" ? <Failed failure={missing} text={text} /> : null}
      {loading.state === "loading" ? <Waiting text={text} /> : null}
      {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
      {loading.state === "loaded" ? (
        <VStack gap={4}>
          <div className="console-audit-results">
            <Table<Row>
              data={loading.value.items.map((record) => ({ id: String(record.sequence), record }))}
              idKey="id"
              density="compact"
              hasHover
              emptyState={<EmptyState title={text.noRecords} description={text.noRecordsHint} isCompact />}
              columns={[
                {
                  key: "sequence",
                  header: text.columnSequence,
                  width: { type: "pixel", value: 96 },
                  renderCell: ({ record }) => record.sequence,
                },
                {
                  key: "action",
                  header: text.columnAction,
                  // The longest action is read whole.
                  width: { type: "pixel", value: 360 },
                  renderCell: ({ record }) => <span className="console-mono console-whole">{record.action}</span>,
                },
                {
                  key: "actor",
                  header: text.columnActor,
                  renderCell: ({ record }) => <Actor record={record} text={text} />,
                },
                {
                  key: "occurred",
                  header: text.columnOccurred,
                  renderCell: ({ record }) => moment(record.occurredAt, text),
                },
                {
                  key: "view",
                  header: "",
                  align: "end",
                  renderCell: ({ record }) => (
                    <Button variant="ghost" size="sm" label={text.viewRecord} onClick={() => setViewing(record)} />
                  ),
                },
              ]}
            />
          </div>
          {more.failure !== null ? <Failed failure={more.failure} text={text} /> : null}
          {loading.value.nextCursor !== null ? (
            <HStack justify="center">
              <Button label={text.loadMore} isLoading={more.busy} onClick={() => void loadMore(loading.value)} />
            </HStack>
          ) : null}
        </VStack>
      ) : null}

      {exporting ? (
        <ExportForm
          client={client}
          tenant={tenant}
          onDone={(message) => {
            setExporting(false);
            setExported(message);
          }}
          onClose={() => setExporting(false)}
          text={text}
        />
      ) : null}

      <ChainCard client={client} text={text} />
      {viewing !== null ? (
        <Dialog onOpenChange={close} width={640}>
          <DialogHeader title={text.recordTitle(viewing.sequence)} onOpenChange={close} />
          <VStack gap={4} padding={4}>
            <MetadataList>
              <MetadataListItem label={text.columnAction}>
                <span className="console-mono">{viewing.action}</span>
              </MetadataListItem>
              <MetadataListItem label={text.columnActor}>
                <Actor record={viewing} text={text} />
              </MetadataListItem>
              <MetadataListItem label={text.columnOccurred}>{moment(viewing.occurredAt, text)}</MetadataListItem>
              <MetadataListItem label={text.recorded}>{moment(viewing.recordedAt, text)}</MetadataListItem>
              {viewing.client === null ? null : (
                <MetadataListItem label={text.recordClient}>
                  <span className="console-mono">{viewing.client}</span>
                </MetadataListItem>
              )}
              {viewing.address === null ? null : (
                <MetadataListItem label={text.recordAddress}>
                  <span className="console-mono">{viewing.address}</span>
                </MetadataListItem>
              )}
              <MetadataListItem label={text.correlation}>
                <Identifier value={viewing.correlationId} text={text} />
              </MetadataListItem>
            </MetadataList>
            <VStack gap={1}>
              <Text type="label">{text.details}</Text>
              <pre className="console-code">{JSON.stringify(viewing.details, null, 2)}</pre>
            </VStack>
            <VStack gap={1}>
              <Text type="label">{text.previousHash}</Text>
              <span className="console-mono console-wrap">{viewing.previousHash}</span>
            </VStack>
            <VStack gap={1}>
              <Text type="label">{text.hash}</Text>
              <span className="console-mono console-wrap">{viewing.hash}</span>
            </VStack>
          </VStack>
        </Dialog>
      ) : null}
    </Page>
  );
}
