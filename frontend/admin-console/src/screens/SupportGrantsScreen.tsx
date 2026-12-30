import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { DialogHeader } from "@astryxdesign/core/Dialog";
import { Dialog } from "../parts/Dialog";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import { may } from "../actions";
import type { Actor, Failure, SupportGrant } from "../client";
import { moment, named, type Messages } from "../messages";
import { Confirm, Consequence } from "../parts/Confirm";
import { Identifier } from "../parts/Identifier";
import { asFailure, Failed, useLoaded, Waiting } from "../parts/Loaded";
import { Page, type ScreenProps } from "./shared";

/** The grants as the screen lists them: those that wait first, then the others, newest first as the server answers. */
export function inOrder(grants: SupportGrant[]): SupportGrant[] {
  return [...grants.filter((grant) => grant.state === "requested"), ...grants.filter((grant) => grant.state !== "requested")];
}

const TONE: Record<string, "warning" | "success" | "neutral" | "error"> = {
  requested: "warning",
  active: "success",
  denied: "neutral",
  ended: "neutral",
  expired: "neutral",
};

function askedBy(grant: SupportGrant, text: Messages): string {
  return grant.requestedBy.name ?? text.grantSomeone;
}

function ActorShown({ actor, text }: { actor: Actor; text: Messages }) {
  const kinds: Record<string, string> = { system: text.actorSystem, anonymous: text.actorAnonymous };
  return actor.id === null ? <Text>{kinds[actor.kind] ?? actor.kind}</Text> : <Identifier value={actor.id} text={text} />;
}

/** Each permission of a grant in words. */
function Permissions({ grant, text }: { grant: SupportGrant; text: Messages }) {
  return (
    <ul className="console-facts">
      {grant.scope.map((permission) => (
        <li key={permission}>{named(text.supportPermissions, permission)}</li>
      ))}
    </ul>
  );
}

type Row = { id: string; grant: SupportGrant };
type Open = "approve" | "deny" | "end" | null;

/**
 * The support grants platform administrators asked of the tenant: those
 * that wait first, each read whole before it is approved, denied or ended
 * (docs/architecture/admin-console.md, "Break-glass accounts and support
 * grants in the console").
 */
export function SupportGrantsScreen({ client, tenant, me, text, say }: ScreenProps) {
  const [loading, again, replace] = useLoaded<SupportGrant[]>(useCallback(() => client.listSupportGrants(), [client]));
  const [viewing, setViewing] = useState<SupportGrant | null>(null);
  const [reading, setReading] = useState<{ busy: boolean; failure: Failure | null }>({ busy: false, failure: null });
  const [open, setOpen] = useState<Open>(null);
  /** When Approve was chosen: the grant would be in force from about then. */
  const [approvingAt, setApprovingAt] = useState(0);

  async function view(grant: SupportGrant) {
    setReading({ busy: true, failure: null });
    try {
      setViewing(await client.getSupportGrant(grant.id));
      setReading({ busy: false, failure: null });
    } catch (thrown) {
      setReading({ busy: false, failure: asFailure(thrown) });
    }
  }

  function answered(grant: SupportGrant, message: string) {
    setViewing(grant);
    setOpen(null);
    if (loading.state === "loaded") {
      replace(loading.value.map((one) => (one.id === grant.id ? grant : one)));
    }
    say(message);
  }

  const waiting = loading.state === "loaded" ? loading.value.filter((grant) => grant.state === "requested").length : 0;
  const writes = may(me.permissions, "denySupportGrant");

  return (
    <Page title={text.supportGrants} lead={text.supportGrantsLead}>
      {loading.state === "loading" ? <Waiting text={text} /> : null}
      {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
      {reading.failure !== null ? <Failed failure={reading.failure} text={text} /> : null}
      {waiting > 0 ? <Banner status="warning" title={text.grantWaiting(waiting)} role="status" /> : null}
      {loading.state === "loaded" ? (
        <Table<Row>
          data={inOrder(loading.value).map((grant) => ({ id: grant.id, grant }))}
          idKey="id"
          hasHover
          emptyState={<EmptyState title={text.noSupportGrants} description={text.noSupportGrantsHint} isCompact />}
          columns={[
            { key: "asked", header: text.columnAskedBy, renderCell: ({ grant }) => askedBy(grant, text) },
            {
              key: "reason",
              header: text.columnReason,
              renderCell: ({ grant }) => (
                <VStack gap={1}>
                  <Text>{grant.reason}</Text>
                  <Text type="supporting" color="secondary">
                    {grant.scope.map((permission) => named(text.supportPermissions, permission)).join(", ")} ·{" "}
                    {text.grantMinutes(grant.minutes)}
                  </Text>
                </VStack>
              ),
            },
            {
              key: "state",
              header: text.columnState,
              renderCell: ({ grant }) => (
                <Badge variant={TONE[grant.state] ?? "neutral"} label={named(text.supportGrantStates, grant.state)} />
              ),
            },
            { key: "when", header: text.columnAsked, renderCell: ({ grant }) => moment(grant.requestedAt, text) },
            {
              key: "view",
              header: "",
              align: "end",
              renderCell: ({ grant }) => (
                <Button
                  variant="ghost"
                  size="sm"
                  label={text.viewGrant}
                  isLoading={reading.busy}
                  onClick={() => void view(grant)}
                />
              ),
            },
          ]}
        />
      ) : null}

      {viewing !== null && open === null ? (
        <Dialog onOpenChange={() => setViewing(null)} width={640}>
          <DialogHeader title={text.grantTitle} onOpenChange={() => setViewing(null)} />
          <VStack gap={4} padding={4}>
            <MetadataList>
              <MetadataListItem label={text.columnState}>
                <Badge variant={TONE[viewing.state] ?? "neutral"} label={named(text.supportGrantStates, viewing.state)} />
              </MetadataListItem>
              <MetadataListItem label={text.grantAskedBy}>{askedBy(viewing, text)}</MetadataListItem>
              <MetadataListItem label={text.grantReason}>{viewing.reason}</MetadataListItem>
              <MetadataListItem label={text.grantScope}>
                <Permissions grant={viewing} text={text} />
              </MetadataListItem>
              <MetadataListItem label={text.grantLasts}>{text.grantMinutes(viewing.minutes)}</MetadataListItem>
              <MetadataListItem label={text.grantRequestedAt}>{moment(viewing.requestedAt, text)}</MetadataListItem>
              {viewing.answeredAt === null ? null : (
                <MetadataListItem label={text.grantAnswered}>
                  <HStack gap={2} vAlign="center">
                    <Text>{moment(viewing.answeredAt, text)}</Text>
                    {viewing.answeredBy === null ? null : <ActorShown actor={viewing.answeredBy} text={text} />}
                  </HStack>
                </MetadataListItem>
              )}
              {viewing.expiresAt === null ? null : (
                <MetadataListItem label={text.grantExpiresAt}>{moment(viewing.expiresAt, text)}</MetadataListItem>
              )}
              {viewing.endedAt === null ? null : (
                <MetadataListItem label={text.grantEnded}>
                  <HStack gap={2} vAlign="center">
                    <Text>{moment(viewing.endedAt, text)}</Text>
                    {viewing.endedBy === null ? null : <ActorShown actor={viewing.endedBy} text={text} />}
                  </HStack>
                </MetadataListItem>
              )}
            </MetadataList>
            {writes && (viewing.state === "requested" || viewing.state === "active") ? (
              <HStack gap={2} justify="end">
                {viewing.state === "requested" ? (
                  <>
                    <Button label={text.denyGrant} onClick={() => setOpen("deny")} />
                    {may(me.permissions, "approveSupportGrant") ? (
                      <Button
                        variant="primary"
                        label={text.approveGrant}
                        onClick={() => {
                          setApprovingAt(Date.now());
                          setOpen("approve");
                        }}
                      />
                    ) : null}
                  </>
                ) : (
                  <Button variant="destructive" label={text.endGrant} onClick={() => setOpen("end")} />
                )}
              </HStack>
            ) : null}
          </VStack>
        </Dialog>
      ) : null}

      {viewing !== null && open === "approve" ? (
        <Confirm
          action="approveSupportGrant"
          title={text.approveGrantTitle}
          confirmLabel={text.approveGrantConfirm}
          typed={tenant}
          isDestructive={false}
          text={text}
          onClose={() => setOpen(null)}
          onConfirm={async () => answered(await client.approveSupportGrant(viewing.id), text.grantApproved)}
        >
          <ul className="console-facts">
            <Consequence what={text.approveWho} value={askedBy(viewing, text)} />
            <Consequence
              what={text.approveWhat}
              value={viewing.scope.map((permission) => named(text.supportPermissions, permission)).join(", ")}
            />
            <Consequence
              what={text.approveUntil}
              value={moment(new Date(approvingAt + viewing.minutes * 60_000).toISOString(), text)}
            />
            <Consequence what={text.approveRecorded} value={text.approveRecordedValue} />
          </ul>
        </Confirm>
      ) : null}
      {viewing !== null && open === "deny" ? (
        <Confirm
          action="denySupportGrant"
          title={text.denyGrantTitle}
          confirmLabel={text.denyGrantConfirm}
          text={text}
          onClose={() => setOpen(null)}
          onConfirm={async () => answered(await client.denySupportGrant(viewing.id), text.grantDenied)}
        >
          <ul className="console-facts">
            <Consequence what={text.denyWhat} value={text.denyValue} />
          </ul>
        </Confirm>
      ) : null}
      {viewing !== null && open === "end" ? (
        <Confirm
          action="endSupportGrant"
          title={text.endGrantTitle}
          confirmLabel={text.endGrantConfirm}
          text={text}
          onClose={() => setOpen(null)}
          onConfirm={async () => answered(await client.endSupportGrant(viewing.id), text.grantEndedSaid)}
        >
          <ul className="console-facts">
            <Consequence what={text.endWhat} value={text.endValue} />
          </ul>
        </Confirm>
      ) : null}
    </Page>
  );
}
