import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useClipboard } from "@astryxdesign/core/hooks";
import { Check, Copy, Plus } from "lucide-react";
import { useCallback, useState } from "react";
import { may } from "../actions";
import type { Domain, HostRead } from "../client";
import { moment, named, type Messages } from "../messages";
import { Confirm, Consequence } from "../parts/Confirm";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { SettingsForm } from "../parts/SettingsForm";
import { follow, Page, type ScreenProps } from "./shared";

type Row = { id: string; domain: Domain };

/** A value to publish or give, whole, in the mono family, with a button that copies it. */
export function Copyable({ value, label, text }: { value: string; label: string; text: Messages }) {
  const { copy, isCopied } = useClipboard();
  return (
    <HStack gap={1} vAlign="center" wrap="wrap">
      <span className="console-mono console-wrap">{value}</span>
      <IconButton
        variant="ghost"
        size="sm"
        label={isCopied ? text.copied : label}
        icon={<Icon icon={isCopied ? Check : Copy} />}
        onClick={() => void copy(value)}
      />
    </HStack>
  );
}

/**
 * The tenant's host: its name, its issuer and discovery, the name to point
 * it at with a `CNAME` record, each to copy, and removing it; or that it
 * has none, or that the installation offers none.
 */
function HostCard({
  hostRead,
  mayRemove,
  remove,
  text,
}: {
  hostRead: HostRead;
  mayRemove: boolean;
  remove: () => void;
  text: Messages;
}) {
  const { host, target } = hostRead;
  return (
    <Card>
      <VStack gap={3}>
        <HStack justify="between" vAlign="center" wrap="wrap" gap={2}>
          <VStack gap={1}>
            <Heading level={2}>{text.hostTitle}</Heading>
            <Text type="supporting" color="secondary">
              {text.hostLead}
            </Text>
          </VStack>
          {host !== null && mayRemove ? <Button variant="destructive" label={text.removeHost} onClick={remove} /> : null}
        </HStack>
        {host === null ? (
          <Text color="secondary">{target === null ? text.hostsNotOffered : text.hostNone}</Text>
        ) : (
          <MetadataList>
            <MetadataListItem label={text.hostNameLabel}>
              <span className="console-mono">{host.name}</span>
            </MetadataListItem>
            <MetadataListItem label={text.hostIssuerLabel}>
              <Copyable value={host.issuer} label={text.copyIssuer} text={text} />
            </MetadataListItem>
            <MetadataListItem label={text.hostDiscoveryLabel}>
              <span className="console-mono console-wrap">{host.discovery}</span>
            </MetadataListItem>
            <MetadataListItem label={text.hostMadeAtLabel}>{moment(host.madeAt, text)}</MetadataListItem>
          </MetadataList>
        )}
        {target !== null ? (
          <MetadataList>
            <MetadataListItem label={text.hostTargetLabel}>
              <VStack gap={0}>
                <Copyable value={target} label={text.copyTarget} text={text} />
                <Text type="supporting" color="secondary">
                  {text.hostTargetLead(target)}
                </Text>
              </VStack>
            </MetadataListItem>
          </MetadataList>
        ) : null}
      </VStack>
    </Card>
  );
}

/** The state of a domain, as a badge: verified, failing while it still routes, or unverified. */
export function DomainStatus({ domain, text }: { domain: Domain; text: Messages }) {
  const variant = domain.status === "verified" ? "success" : domain.status === "failing" ? "warning" : "neutral";
  return <Badge variant={variant} label={named(text.domainStatuses, domain.status)} />;
}

/** What the last check of a domain found, in words, and when; or that it was never checked. */
export function LastCheck({ domain, text }: { domain: Domain; text: Messages }) {
  if (domain.lastCheck === null) {
    return <Text color="secondary">{text.neverChecked}</Text>;
  }
  return (
    <VStack gap={0}>
      <Text>{named(text.checkOutcomes, domain.lastCheck.outcome)}</Text>
      <Text type="supporting" color="secondary">
        {text.checkedAt(moment(domain.lastCheck.at, text))}
      </Text>
    </VStack>
  );
}

/** When the worker checks a domain next; an unverified one only when someone verifies it. */
export function nextCheck(domain: Domain, text: Messages): string {
  return domain.nextCheckAt === null ? text.checkedOnlyWhenAsked : moment(domain.nextCheckAt, text);
}

/**
 * The tenant's verified domains, by name: each one's state, what its last
 * check found in words, and when it is checked next, the tenant's host
 * marked; above them the host, with its issuer and the name to point it
 * at. Claiming one opens its page, which shows the record to publish.
 */
export function DomainsScreen({ client, me, text, go, path, say }: ScreenProps) {
  const load = useCallback(() => client.listDomains(), [client]);
  const [loading, again] = useLoaded<Domain[]>(load);
  const [hosting, hostAgain] = useLoaded<HostRead>(useCallback(() => client.getHost(), [client]));
  const [claiming, setClaiming] = useState(false);
  const [removing, setRemoving] = useState(false);
  const [name, setName] = useState("");
  const hostRead = hosting.state === "loaded" ? hosting.value : null;
  const hostDomain = hostRead?.host?.domainId ?? null;

  return (
    <Page
      title={text.domains}
      lead={text.domainsLead}
      actions={
        may(me.permissions, "claimDomain") ? (
          <Button
            variant="primary"
            label={text.claimDomain}
            icon={<Icon icon={Plus} />}
            onClick={() => {
              setName("");
              setClaiming(true);
            }}
          />
        ) : null
      }
    >
      {hostRead !== null ? (
        <HostCard
          hostRead={hostRead}
          mayRemove={may(me.permissions, "removeHost")}
          remove={() => setRemoving(true)}
          text={text}
        />
      ) : null}
      {hosting.state === "failed" ? <Failed failure={hosting.failure} again={hostAgain} text={text} /> : null}
      {loading.state === "loading" ? <Waiting text={text} /> : null}
      {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
      {loading.state === "loaded" ? (
        <Table<Row>
          data={[...loading.value]
            .sort((one, other) => (one.name < other.name ? -1 : one.name > other.name ? 1 : 0))
            .map((domain) => ({ id: domain.id, domain }))}
          idKey="id"
          hasHover
          emptyState={<EmptyState title={text.noDomains} description={text.noDomainsHint} isCompact />}
          columns={[
            {
              key: "name",
              header: text.columnName,
              renderCell: ({ domain }) => {
                const screen = { name: "domain", id: domain.id } as const;
                return (
                  <HStack gap={2} vAlign="center" wrap="wrap">
                    <Link href={path(screen)} onClick={(event) => follow(event, go, screen)}>
                      <span className="console-mono">{domain.name}</span>
                    </Link>
                    {domain.id === hostDomain ? <Badge variant="cyan" label={text.hostBadge} /> : null}
                  </HStack>
                );
              },
            },
            {
              key: "state",
              header: text.columnState,
              renderCell: ({ domain }) => <DomainStatus domain={domain} text={text} />,
            },
            {
              key: "check",
              header: text.columnLastCheck,
              renderCell: ({ domain }) => <LastCheck domain={domain} text={text} />,
            },
            {
              key: "next",
              header: text.columnNextCheck,
              renderCell: ({ domain }) => <Text color="secondary">{nextCheck(domain, text)}</Text>,
            },
          ]}
        />
      ) : null}

      {removing && hostRead?.host ? (
        <Confirm
          action="removeHost"
          title={text.removeHostTitle(hostRead.host.name)}
          confirmLabel={text.removeHost}
          typed={hostRead.host.name}
          text={text}
          onClose={() => setRemoving(false)}
          onConfirm={async () => {
            const removed = hostRead.host?.name ?? "";
            await client.removeHost();
            setRemoving(false);
            hostAgain();
            say(text.hostRemoved(removed));
          }}
        >
          <ul className="console-facts">
            <Consequence what={text.removeHostIssuer} value={text.removeHostIssuerValue} />
            <Consequence what={text.removeHostSessions} value={text.removeHostSessionsValue} />
          </ul>
        </Confirm>
      ) : null}

      {claiming ? (
        <SettingsForm
          action="claimDomain"
          title={text.claimDomainTitle}
          lead={text.claimDomainLead}
          submitLabel={text.claimDomain}
          ready={name.trim() !== ""}
          onClose={() => setClaiming(false)}
          text={text}
          onSubmit={async () => {
            const claimed = await client.claimDomain(name);
            setClaiming(false);
            say(text.domainClaimed(claimed.name));
            go({ name: "domain", id: claimed.id });
          }}
        >
          <TextInput
            label={text.nameLabel}
            description={text.domainNameHint}
            value={name}
            onChange={setName}
            autoComplete="off"
            autoCapitalize="none"
            hasSpellCheck={false}
            hasAutoFocus
            width="100%"
          />
        </SettingsForm>
      ) : null}
    </Page>
  );
}
