import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { Plus } from "lucide-react";
import { useCallback, useState } from "react";
import { may } from "../actions";
import type { Domain } from "../client";
import { moment, named, type Messages } from "../messages";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { SettingsForm } from "../parts/SettingsForm";
import { follow, Page, type ScreenProps } from "./shared";

type Row = { id: string; domain: Domain };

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
 * check found in words, and when it is checked next. Claiming one opens its
 * page, which shows the record to publish.
 */
export function DomainsScreen({ client, me, text, go, path, say }: ScreenProps) {
  const load = useCallback(() => client.listDomains(), [client]);
  const [loading, again] = useLoaded<Domain[]>(load);
  const [claiming, setClaiming] = useState(false);
  const [name, setName] = useState("");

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
                  <Link href={path(screen)} onClick={(event) => follow(event, go, screen)}>
                    <span className="console-mono">{domain.name}</span>
                  </Link>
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
