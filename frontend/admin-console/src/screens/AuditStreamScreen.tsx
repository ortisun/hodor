import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import { may } from "../actions";
import type { AuditStream } from "../client";
import { moment, named } from "../messages";
import { Confirm, Consequence } from "../parts/Confirm";
import { Identifier } from "../parts/Identifier";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { ShownOnce } from "../parts/ShownOnce";
import { AuditStreamBadge } from "./AuditStreamsScreen";
import { RotateSecretDialog } from "./WebhookScreen";
import { follow, Page, type ScreenProps } from "./shared";

type Open = "retry" | "rotate" | "remove" | null;

/**
 * One audit stream: what it is, how its delivery goes, a failing one with
 * its last error and since when, and for JSON lines the secrets that sign
 * it now. Tried now, its secret rotated, or removed; its address and
 * format never change.
 */
export function AuditStreamScreen({ id, client, me, text, go, path, say }: ScreenProps & { id: string }) {
  const [loading, again, replace] = useLoaded<AuditStream>(useCallback(() => client.getAuditStream(id), [client, id]));
  const [open, setOpen] = useState<Open>(null);
  // A new secret, until the person has kept it.
  const [secret, setSecret] = useState<string | null>(null);
  const close = () => setOpen(null);

  const above = (
    <Breadcrumbs variant="supporting">
      <BreadcrumbItem href={path({ name: "auditStreams" })} onClick={(event) => follow(event, go, { name: "auditStreams" })}>
        {text.auditStreams}
      </BreadcrumbItem>
      <BreadcrumbItem>{text.auditStreamTitle}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (loading.state !== "loaded") {
    return (
      <Page title={text.auditStreamTitle} above={above}>
        {loading.state === "loading" ? <Waiting text={text} /> : <Failed failure={loading.failure} again={again} text={text} />}
      </Page>
    );
  }

  const shown = loading.value;
  const signed = shown.format === "json_lines";

  return (
    <Page
      title={text.auditStreamTitle}
      above={above}
      lead={<span className="console-mono console-wrap">{shown.address}</span>}
      actions={
        <>
          {may(me.permissions, "retryAuditStream") ? (
            <Button label={text.retryAuditStream} onClick={() => setOpen("retry")} />
          ) : null}
          {signed && may(me.permissions, "rotateAuditStreamSecret") ? (
            <Button label={text.rotateAuditStreamSecret} onClick={() => setOpen("rotate")} />
          ) : null}
          {may(me.permissions, "removeAuditStream") ? (
            <Button variant="destructive" label={text.removeAuditStream} onClick={() => setOpen("remove")} />
          ) : null}
        </>
      }
    >
      {shown.status === "failing" ? (
        <Banner
          status="error"
          title={text.auditStreamFailingTitle(shown.failingSince === null ? "—" : moment(shown.failingSince, text))}
          description={text.auditStreamFailingLead}
        />
      ) : null}

      <Card>
        <VStack gap={3}>
          <Heading level={2}>{text.settings}</Heading>
          <MetadataList>
            <MetadataListItem label={text.identifierLabel}>
              <Identifier value={shown.id} whole text={text} />
            </MetadataListItem>
            <MetadataListItem label={text.auditStreamFormatLabel}>
              {named(text.auditStreamFormats, shown.format)}
            </MetadataListItem>
            <MetadataListItem label={text.auditStreamAddressLabel}>
              <span className="console-mono console-wrap">{shown.address}</span>
            </MetadataListItem>
            <MetadataListItem label={text.descriptionLabel}>{shown.description ?? text.noDescription}</MetadataListItem>
            {shown.format === "syslog" ? (
              <MetadataListItem label={text.auditStreamAuthorityLabel}>
                {shown.certificateAuthority === null ? (
                  text.auditStreamAuthorityNone
                ) : (
                  <pre className="console-mono console-wrap">{shown.certificateAuthority}</pre>
                )}
              </MetadataListItem>
            ) : null}
            <MetadataListItem label={text.created}>{moment(shown.createdAt, text)}</MetadataListItem>
            <MetadataListItem label={text.changed}>{moment(shown.updatedAt, text)}</MetadataListItem>
          </MetadataList>
          <Text type="supporting" color="secondary">
            {text.auditStreamNeverChanges}
          </Text>
        </VStack>
      </Card>

      <Card>
        <VStack gap={3}>
          <VStack gap={1}>
            <Heading level={2}>{text.auditStreamDeliveryTitle}</Heading>
            <Text type="supporting" color="secondary">
              {text.auditStreamDeliveryLead}
            </Text>
          </VStack>
          <MetadataList>
            <MetadataListItem label={text.columnStatus}>
              <AuditStreamBadge stream={shown} text={text} />
            </MetadataListItem>
            <MetadataListItem label={text.auditStreamPlaceLabel}>
              <span className="console-mono">{shown.place}</span>
            </MetadataListItem>
            <MetadataListItem label={text.auditStreamAttemptsLabel}>{shown.attempts}</MetadataListItem>
            <MetadataListItem label={text.auditStreamNextAttemptLabel}>
              {shown.nextAttemptAt === null ? text.auditStreamNotDue : moment(shown.nextAttemptAt, text)}
            </MetadataListItem>
            {shown.lastError === null ? null : (
              <MetadataListItem label={text.auditStreamLastErrorLabel}>
                <span className="console-mono console-wrap">{shown.lastError}</span>
              </MetadataListItem>
            )}
            {shown.failingSince === null ? null : (
              <MetadataListItem label={text.auditStreamFailingSinceLabel}>{moment(shown.failingSince, text)}</MetadataListItem>
            )}
            <MetadataListItem label={text.auditStreamLastDeliveredLabel}>
              {shown.lastDeliveredAt === null ? text.neverDelivered : moment(shown.lastDeliveredAt, text)}
            </MetadataListItem>
          </MetadataList>
        </VStack>
      </Card>

      {signed ? (
        <Card>
          <VStack gap={3}>
            <VStack gap={1}>
              <Heading level={2}>{text.signingSecretsTitle}</Heading>
              <Text type="supporting" color="secondary">
                {text.signingSecretsLead}
              </Text>
            </VStack>
            {shown.secrets.map((kept) => (
              <Text key={kept.createdAt}>
                {text.signingSince(moment(kept.createdAt, text))} ·{" "}
                {kept.expiresAt === null ? text.signingCurrent : text.signingUntil(moment(kept.expiresAt, text))}
              </Text>
            ))}
          </VStack>
        </Card>
      ) : null}

      {open === "retry" ? (
        <Confirm
          action="retryAuditStream"
          title={text.retryAuditStreamTitle}
          confirmLabel={text.retryAuditStream}
          isDestructive={false}
          text={text}
          onClose={close}
          onConfirm={async () => {
            replace(await client.retryAuditStream(shown.id));
            close();
            say(text.auditStreamRetried);
          }}
        >
          <Text>{text.retryAuditStreamLead}</Text>
        </Confirm>
      ) : null}

      {open === "rotate" ? (
        <RotateSecretDialog
          url={shown.address}
          action="rotateAuditStreamSecret"
          title={text.rotateAuditStreamSecretTitle}
          confirmLabel={text.rotateAuditStreamSecret}
          text={text}
          onClose={close}
          rotate={async (overlapHours) => {
            const made = await client.rotateAuditStreamSecret(shown.id, overlapHours);
            replace(made.auditStream);
            close();
            setSecret(made.secret);
          }}
        />
      ) : null}

      {open === "remove" ? (
        <Confirm
          action="removeAuditStream"
          title={text.removeAuditStreamTitle}
          confirmLabel={text.removeAuditStream}
          typed={shown.address}
          text={text}
          onClose={close}
          onConfirm={async () => {
            await client.removeAuditStream(shown.id);
            close();
            say(text.auditStreamRemoved);
            go({ name: "auditStreams" });
          }}
        >
          <ul className="console-facts">
            <Consequence what={text.removeAuditStreamWhat} value={text.removeAuditStreamValue} />
            {signed ? <Consequence what={text.removeAuditStreamSecretsWhat} value={text.removeAuditStreamSecretsValue} /> : null}
          </ul>
        </Confirm>
      ) : null}

      {secret !== null ? (
        <ShownOnce
          secret={secret}
          title={text.signingSecretShownOnceTitle}
          lead={text.signingSecretShownOnceLead}
          label={text.signingSecretLabel}
          text={text}
          onClose={() => {
            // Forgotten as the dialog closes.
            setSecret(null);
          }}
        />
      ) : null}
    </Page>
  );
}
