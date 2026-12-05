import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { Plus } from "lucide-react";
import { useCallback, useState } from "react";
import { may } from "../actions";
import type { AuditStream, AuditStreamFormat, AuditStreamSettings, SignedAuditStream } from "../client";
import { moment, named, type Messages } from "../messages";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { SettingsForm } from "../parts/SettingsForm";
import { ShownOnce } from "../parts/ShownOnce";
import { follow, Page, type ScreenProps } from "./shared";

/** A stream's status: a failing one in red, with since when. */
export function AuditStreamBadge({ stream, text }: { stream: AuditStream; text: Messages }) {
  return (
    <VStack gap={0}>
      <span>
        <Badge
          variant={stream.status === "failing" ? "error" : "success"}
          label={named(text.auditStreamStatus, stream.status)}
        />
      </span>
      {stream.status === "failing" && stream.failingSince !== null ? (
        <Text type="supporting" color="secondary">
          {text.failingSinceShort(moment(stream.failingSince, text))}
        </Text>
      ) : null}
    </VStack>
  );
}

/** The tenant's audit streams, oldest first, at most five, and the form that makes one. */
export function AuditStreamsScreen({ client, me, tenant, text, go, path, say }: ScreenProps) {
  const [loading, again] = useLoaded<AuditStream[]>(useCallback(() => client.listAuditStreams(), [client]));
  const [making, setMaking] = useState(false);
  // A new stream of JSON lines and its secret, until the person has kept it.
  const [made, setMade] = useState<SignedAuditStream | null>(null);

  function open(id: string) {
    say(text.auditStreamMade);
    go({ name: "auditStream", id });
  }

  return (
    <Page
      title={text.auditStreams}
      lead={text.auditStreamsLead}
      actions={
        may(me.permissions, "makeAuditStream") ? (
          <Button
            variant="primary"
            label={text.makeAuditStream}
            icon={<Icon icon={Plus} />}
            onClick={() => setMaking(true)}
          />
        ) : null
      }
    >
      {loading.state === "loading" ? <Waiting text={text} /> : null}
      {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
      {loading.state === "loaded" ? (
        <Table<{ id: string; stream: AuditStream }>
          data={loading.value.map((stream) => ({ id: stream.id, stream }))}
          idKey="id"
          hasHover
          emptyState={<EmptyState title={text.noAuditStreams} description={text.noAuditStreamsHint} isCompact />}
          columns={[
            {
              key: "address",
              header: text.columnAddress,
              renderCell: ({ stream }) => {
                const screen = { name: "auditStream", id: stream.id } as const;
                return (
                  <VStack gap={0}>
                    <Link href={path(screen)} onClick={(event) => follow(event, go, screen)}>
                      <span className="console-mono console-wrap">{stream.address}</span>
                    </Link>
                    {stream.description === null ? null : (
                      <Text type="supporting" color="secondary">
                        {stream.description}
                      </Text>
                    )}
                  </VStack>
                );
              },
            },
            {
              key: "format",
              header: text.columnFormat,
              renderCell: ({ stream }) => <Text>{named(text.auditStreamFormats, stream.format)}</Text>,
            },
            {
              key: "status",
              header: text.columnStatus,
              renderCell: ({ stream }) => <AuditStreamBadge stream={stream} text={text} />,
            },
            {
              key: "place",
              header: text.columnPlace,
              renderCell: ({ stream }) => <span className="console-mono">{stream.place}</span>,
            },
            {
              key: "delivered",
              header: text.columnLastDelivered,
              renderCell: ({ stream }) => (
                <Text color="secondary">
                  {stream.lastDeliveredAt === null ? text.neverDelivered : moment(stream.lastDeliveredAt, text)}
                </Text>
              ),
            },
          ]}
        />
      ) : null}

      {making ? (
        <AuditStreamForm
          tenant={tenant}
          text={text}
          onClose={() => setMaking(false)}
          submit={async (settings) => {
            const answer = await client.makeAuditStream(settings);
            setMaking(false);
            if (answer.secret === null) {
              open(answer.auditStream.id);
            } else {
              setMade(answer);
            }
          }}
        />
      ) : null}

      {made !== null && made.secret !== null ? (
        <ShownOnce
          secret={made.secret}
          title={text.signingSecretShownOnceTitle}
          lead={text.signingSecretShownOnceLead}
          label={text.signingSecretLabel}
          text={text}
          onClose={() => {
            // Forgotten as the dialog closes; the stream's page never shows it.
            const id = made.auditStream.id;
            setMade(null);
            open(id);
          }}
        />
      ) : null}
    </Page>
  );
}

/**
 * Making a stream: its format, address, description and, for syslog, its
 * own certificate authority. Of level 2: every record written from now on
 * leaves Hodor for the address, so the tenant's slug is typed first.
 */
function AuditStreamForm({
  tenant,
  submit,
  onClose,
  text,
}: {
  tenant: string;
  submit: (settings: AuditStreamSettings) => Promise<void>;
  onClose: () => void;
  text: Messages;
}) {
  const [format, setFormat] = useState<AuditStreamFormat>("syslog");
  const [address, setAddress] = useState("");
  const [description, setDescription] = useState("");
  const [certificateAuthority, setCertificateAuthority] = useState("");
  return (
    <SettingsForm
      action="makeAuditStream"
      title={text.makeAuditStreamTitle}
      submitLabel={text.makeAuditStreamSubmit}
      typed={tenant}
      ready={address.trim() !== ""}
      onSubmit={() => submit({ format, address, description, certificateAuthority })}
      onClose={onClose}
      text={text}
    >
      <Selector
        label={text.auditStreamFormatLabel}
        description={named(text.auditStreamFormatHints, format)}
        value={format}
        onChange={(value: string) => setFormat(value === "json_lines" ? "json_lines" : "syslog")}
        options={(["syslog", "json_lines"] as const).map((value) => ({
          value,
          label: named(text.auditStreamFormats, value),
        }))}
        width="100%"
      />
      <TextInput
        label={text.auditStreamAddressLabel}
        description={named(text.auditStreamAddressHints, format)}
        value={address}
        onChange={setAddress}
        autoComplete="off"
        autoCapitalize="none"
        hasSpellCheck={false}
        width="100%"
      />
      <TextArea
        label={`${text.descriptionLabel} (${text.optional})`}
        value={description}
        onChange={setDescription}
        rows={2}
        width="100%"
      />
      {format === "syslog" ? (
        <TextArea
          label={`${text.auditStreamAuthorityLabel} (${text.optional})`}
          description={text.auditStreamAuthorityHint}
          value={certificateAuthority}
          onChange={setCertificateAuthority}
          rows={5}
          width="100%"
        />
      ) : null}
      <Text color="secondary">{text.makeAuditStreamConsequence}</Text>
    </SettingsForm>
  );
}
