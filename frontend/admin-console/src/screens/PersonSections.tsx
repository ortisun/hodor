import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { type ReactNode, useCallback, useState } from "react";
import { may } from "../actions";
import type { AttributeDefinition, BreakGlassMark, Client, Consent, Me, User } from "../client";
import { type Messages, moment } from "../messages";
import { Confirm } from "../parts/Confirm";
import { Identifier } from "../parts/Identifier";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { AttributesForm, shownValue } from "./PersonForms";

// The sections of a person's page that a workload does not have: their
// custom attributes, their consents and the mark of a break-glass account.
// See docs/architecture/admin-console.md, "A person's page".

interface SectionProps {
  user: User;
  client: Client;
  me: Me;
  who: string;
  /** What the person types to confirm an action of level 2. */
  typed: string;
  text: Messages;
  say: (message: string) => void;
}

/** A card with its title, the button that opens its form, and what it shows. */
function Section({ title, action, children }: { title: string; action?: ReactNode; children: ReactNode }) {
  return (
    <Card>
      <VStack gap={3}>
        <HStack justify="between" vAlign="center" wrap="wrap" gap={3}>
          <Heading level={2}>{title}</Heading>
          {action}
        </HStack>
        {children}
      </VStack>
    </Card>
  );
}

/** The person's values of the tenant's custom attributes, by their display names. */
export function PersonAttributes({
  user,
  client,
  me,
  who,
  text,
  say,
  onChanged,
  onLatest,
}: SectionProps & { onChanged: (user: User) => void; onLatest: () => void }) {
  const [definitions, again] = useLoaded<AttributeDefinition[]>(
    useCallback(() => client.allAttributeDefinitions(), [client]),
  );
  const [open, setOpen] = useState(false);
  const shown = definitions.state === "loaded" ? definitions.value.filter((one) => user.attributes[one.name] !== undefined) : [];
  return (
    <Section
      title={text.customAttributes}
      action={
        may(me.permissions, "changeAttributes") && definitions.state === "loaded" && definitions.value.length > 0 ? (
          <Button label={text.personChange} onClick={() => setOpen(true)} />
        ) : null
      }
    >
      {definitions.state === "loading" ? <Waiting text={text} /> : null}
      {definitions.state === "failed" ? <Failed failure={definitions.failure} again={again} text={text} /> : null}
      {definitions.state === "loaded" ? (
        definitions.value.length === 0 ? (
          <Text color="secondary">{text.noAttributesDefined}</Text>
        ) : shown.length === 0 ? (
          <Text color="secondary">{text.noAttributeValues}</Text>
        ) : (
          <MetadataList>
            {shown.map((definition) => (
              <MetadataListItem key={definition.name} label={definition.displayName}>
                {shownValue(user.attributes[definition.name] ?? "", text)}
              </MetadataListItem>
            ))}
          </MetadataList>
        )
      ) : null}
      {open && definitions.state === "loaded" ? (
        <AttributesForm
          user={user}
          client={client}
          who={who}
          definitions={definitions.value}
          onLatest={() => {
            setOpen(false);
            onLatest();
          }}
          onClose={() => setOpen(false)}
          onSaved={(changed) => {
            onChanged(changed);
            setOpen(false);
            say(text.attributesChanged(who));
          }}
          text={text}
        />
      ) : null}
    </Section>
  );
}

type ConsentRow = { id: string; consent: Consent };

/** The consents the person gave that stand, each withdrawn on its own. */
export function PersonConsents({ user, client, me, text, say }: SectionProps) {
  const [consents, again] = useLoaded<Consent[]>(useCallback(() => client.listConsents(user.id), [client, user.id]));
  const [withdrawing, setWithdrawing] = useState<Consent | null>(null);
  return (
    <Section title={text.consents}>
      {consents.state === "loading" ? <Waiting text={text} /> : null}
      {consents.state === "failed" ? <Failed failure={consents.failure} again={again} text={text} /> : null}
      {consents.state === "loaded" ? (
        <Table<ConsentRow>
          data={consents.value.map((consent) => ({ id: consent.clientId, consent }))}
          idKey="id"
          emptyState={<EmptyState title={text.noConsents} description={text.noConsentsHint} isCompact />}
          columns={[
            { key: "application", header: text.columnApplication, renderCell: ({ consent }) => consent.application },
            { key: "scopes", header: text.columnScopes, renderCell: ({ consent }) => consent.scopes.join(" ") },
            { key: "given", header: text.columnGiven, renderCell: ({ consent }) => moment(consent.givenAt, text) },
            {
              key: "expires",
              header: text.columnExpires,
              renderCell: ({ consent }) => (consent.expiresAt === null ? text.never : moment(consent.expiresAt, text)),
            },
            {
              key: "withdraw",
              header: "",
              align: "end",
              renderCell: ({ consent }) =>
                may(me.permissions, "withdrawConsent") ? (
                  <Button size="sm" label={text.withdraw} onClick={() => setWithdrawing(consent)} />
                ) : null,
            },
          ]}
        />
      ) : null}
      {withdrawing !== null ? (
        <Confirm
          action="withdrawConsent"
          title={text.withdrawConsentTitle(withdrawing.application)}
          confirmLabel={text.withdrawConsentButton}
          onClose={() => setWithdrawing(null)}
          onConfirm={async () => {
            await client.withdrawConsent(user.id, withdrawing.clientId);
            setWithdrawing(null);
            say(text.consentWithdrawn(withdrawing.application));
            again();
          }}
          text={text}
        >
          <Text>{text.withdrawConsentLead(withdrawing.application)}</Text>
        </Confirm>
      ) : null}
    </Section>
  );
}

/** Who did something, as an audit record names its actor. */
function ActorShown({ kind, id, text }: { kind: string; id: string | null; text: Messages }) {
  return id === null ? <>{kind}</> : (
    <HStack gap={1} vAlign="center">
      <Text>{kind}</Text>
      <Identifier value={id} text={text} />
    </HStack>
  );
}

/** A mark of a break-glass account, as the page of the person and the list show it. */
export function MarkShown({ mark, text }: { mark: BreakGlassMark; text: Messages }) {
  return (
    <VStack gap={3}>
      {mark.uses > 0 ? <Banner status="warning" title={text.breakGlassUsed(mark.uses)} /> : null}
      <MetadataList>
        <MetadataListItem label={text.breakGlassReasonLabel}>{mark.reason}</MetadataListItem>
        <MetadataListItem label={text.breakGlassMarkedAt}>{moment(mark.markedAt, text)}</MetadataListItem>
        <MetadataListItem label={text.breakGlassMarkedBy}>
          <ActorShown kind={mark.markedBy.kind} id={mark.markedBy.id} text={text} />
        </MetadataListItem>
        <MetadataListItem label={text.breakGlassUses}>{mark.uses}</MetadataListItem>
        {mark.firstUsedAt !== null ? (
          <MetadataListItem label={text.breakGlassFirstUse}>{moment(mark.firstUsedAt, text)}</MetadataListItem>
        ) : null}
        {mark.lastUsedAt !== null ? (
          <MetadataListItem label={text.breakGlassLastUse}>{moment(mark.lastUsedAt, text)}</MetadataListItem>
        ) : null}
      </MetadataList>
    </VStack>
  );
}

/** What a dialog of a mark does: mark a person, mark them again, or take the mark away. */
export type Marking = "mark" | "again" | "unmark";

interface MarkDialogProps {
  marking: Marking;
  /** Whom; `null` until a person is chosen, for marking from the list. */
  userId: string | null;
  who: string;
  /** What is typed to confirm; `null` until a person is chosen. */
  typed: string | null;
  client: Client;
  /** Fields of its own above the reason, such as the choice of a person. */
  children?: ReactNode;
  /** The reason it starts with, when marking again. */
  reason?: string;
  onDone: (mark: BreakGlassMark | null) => void;
  onClose: () => void;
  text: Messages;
}

/**
 * Marks a person as a break-glass account, marks them again, or takes the
 * mark away, each of level 2. It reads the mark first, so that the change
 * is sent with the tag of what it changes.
 */
export function MarkDialog({ marking, userId, who, typed, client, children, reason: given = "", onDone, onClose, text }: MarkDialogProps) {
  const [reason, setReason] = useState(given);
  const unmarking = marking === "unmark";
  const reasonFits = reason.trim().length >= 1 && reason.trim().length <= 500;
  return (
    <Confirm
      action={unmarking ? "unmarkBreakGlass" : "markBreakGlass"}
      title={marking === "mark" ? text.markTitle(who) : marking === "again" ? text.markAgainTitle(who) : text.unmarkTitle(who)}
      confirmLabel={unmarking ? text.unmarkButton : text.markButton}
      typed={typed ?? ""}
      ready={userId !== null && typed !== null && (unmarking || reasonFits)}
      isDestructive={unmarking}
      onClose={onClose}
      onConfirm={async () => {
        if (userId === null) {
          return;
        }
        await client.getBreakGlass(userId);
        if (unmarking) {
          await client.unmarkBreakGlass(userId);
          onDone(null);
        } else {
          onDone(await client.markBreakGlass(userId, reason));
        }
      }}
      text={text}
    >
      <Text>{marking === "mark" ? text.markLead : marking === "again" ? text.markAgainLead : text.unmarkLead}</Text>
      {children}
      {unmarking ? null : (
        <TextArea
          label={text.breakGlassReasonLabel}
          description={text.breakGlassReasonHint}
          value={reason}
          onChange={setReason}
          rows={3}
          width="100%"
        />
      )}
    </Confirm>
  );
}

/** Whether the person is a break-glass account, and the actions on the mark. */
export function PersonBreakGlass({ user, client, me, who, typed, text, say }: SectionProps) {
  const [mark, again, replace] = useLoaded<BreakGlassMark | null>(
    useCallback(() => client.getBreakGlass(user.id), [client, user.id]),
  );
  const [marking, setMarking] = useState<Marking | null>(null);
  const mayMark = may(me.permissions, "markBreakGlass");
  const mayUnmark = may(me.permissions, "unmarkBreakGlass");
  const current = mark.state === "loaded" ? mark.value : null;
  return (
    <Section
      title={text.breakGlassTitle}
      action={
        mark.state === "loaded" ? (
          <HStack gap={2}>
            {current === null && mayMark ? <Button label={text.markBreakGlass} onClick={() => setMarking("mark")} /> : null}
            {current !== null && current.uses > 0 && mayMark ? (
              <Button label={text.markAgain} onClick={() => setMarking("again")} />
            ) : null}
            {current !== null && mayUnmark ? (
              <Button variant="destructive" label={text.unmarkBreakGlass} onClick={() => setMarking("unmark")} />
            ) : null}
          </HStack>
        ) : null
      }
    >
      {mark.state === "loading" ? <Waiting text={text} /> : null}
      {mark.state === "failed" ? <Failed failure={mark.failure} again={again} text={text} /> : null}
      {mark.state === "loaded" ? (
        current === null ? <Text color="secondary">{text.breakGlassNotMarked}</Text> : <MarkShown mark={current} text={text} />
      ) : null}
      {marking !== null ? (
        <MarkDialog
          marking={marking}
          userId={user.id}
          who={who}
          typed={typed}
          client={client}
          reason={marking === "again" ? (current?.reason ?? "") : ""}
          onClose={() => setMarking(null)}
          onDone={(done) => {
            replace(done);
            setMarking(null);
            say(done === null ? text.breakGlassUnmarked(who) : text.breakGlassMarked(who));
          }}
          text={text}
        />
      ) : null}
    </Section>
  );
}
