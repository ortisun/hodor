import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { type FormEvent, useCallback, useEffect, useState } from "react";
import { type AuditFilter, type AuditRecord, type Failure, NO_AUDIT_FILTER, type Page as Paged } from "../client";
import { moment, type Messages } from "../messages";
import { Identifier } from "../parts/Identifier";
import { asFailure, Failed, useLoaded, Waiting } from "../parts/Loaded";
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
const TYPED = ["actor", "action", "target", "client", "address", "since", "until"] as const;
type Typed = Record<(typeof TYPED)[number], string> & { order: "newest" | "oldest" };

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
    since: { label: text.auditSince, hint: text.momentHint },
    until: { label: text.auditUntil, hint: text.momentHint },
  };

  function send(event: FormEvent) {
    event.preventDefault();
    apply(filterOf(typed));
  }

  return (
    <form noValidate onSubmit={send}>
      <HStack gap={3} wrap="wrap" vAlign="end">
        {TYPED.map((name) => (
          <TextInput
            key={name}
            label={labels[name].label}
            placeholder={labels[name].hint}
            value={typed[name]}
            onChange={(value) => setTyped((current) => ({ ...current, [name]: value }))}
            autoComplete="off"
            autoCapitalize="none"
            hasSpellCheck={false}
          />
        ))}
        <Selector
          label={text.auditOrder}
          value={typed.order}
          onChange={(order) => setTyped((current) => ({ ...current, order: order === "newest" ? "newest" : "oldest" }))}
          options={[
            { value: "newest", label: text.newestFirst },
            { value: "oldest", label: text.oldestFirst },
          ]}
        />
        <Button type="submit" label={text.filter} />
      </HStack>
    </form>
  );
}

/**
 * The audit log, a page at a time. With `opened`, the sequence of a record
 * its address names, that record is read and shown whole when the screen
 * opens; closing it goes back to the audit log.
 */
export function AuditScreen({ client, text, go, opened }: ScreenProps & { opened?: number }) {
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
    <Page title={text.auditRecords} lead={text.auditLead}>
      <Filters apply={setFilter} text={text} />
      {missing === "gone" && opened !== undefined ? (
        <Banner status="info" title={text.recordNotFound(opened)} role="status" />
      ) : null}
      {missing !== null && missing !== "gone" ? <Failed failure={missing} text={text} /> : null}
      {loading.state === "loading" ? <Waiting text={text} /> : null}
      {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
      {loading.state === "loaded" ? (
        <VStack gap={4}>
          <Table<Row>
            data={loading.value.items.map((record) => ({ id: String(record.sequence), record }))}
            idKey="id"
            density="compact"
            hasHover
            emptyState={<EmptyState title={text.noRecords} description={text.noRecordsHint} isCompact />}
            columns={[
              { key: "sequence", header: text.columnSequence, width: { type: "pixel", value: 96 }, renderCell: ({ record }) => record.sequence },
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
          {more.failure !== null ? <Failed failure={more.failure} text={text} /> : null}
          {loading.value.nextCursor !== null ? (
            <HStack justify="center">
              <Button label={text.loadMore} isLoading={more.busy} onClick={() => void loadMore(loading.value)} />
            </HStack>
          ) : null}
        </VStack>
      ) : null}

      {viewing !== null ? (
        <Dialog isOpen onOpenChange={close} width={640}>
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
