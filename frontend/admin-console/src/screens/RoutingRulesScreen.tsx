import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Plus } from "lucide-react";
import { useCallback, useState } from "react";
import { may } from "../actions";
import type { RoutingRule } from "../client";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { Identifier } from "../parts/Identifier";
import { RoutingRuleForm } from "./RoutingRuleForm";
import { applicationName, domainsByName, inOrderTried, providerName, routes, useIfAllowed } from "./routing";
import { follow, Page, type ScreenProps } from "./shared";

type Row = { id: string; rule: RoutingRule };

/**
 * The tenant's routing rules, in the order they are tried: the rules of
 * applications first, then the tenant's. A domain the tenant does not hold
 * verified is marked as routing nothing, when the person may read the
 * domains; an application is named when they may read applications.
 */
export function RoutingRulesScreen({ client, me, text, go, path, say }: ScreenProps) {
  const load = useCallback(() => client.listRoutingRules(), [client]);
  const [loading, again] = useLoaded<RoutingRule[]>(load);
  const providers = useIfAllowed(me, "identity-providers:read", useCallback(() => client.listProviders(), [client]));
  const applications = useIfAllowed(me, "applications:read", useCallback(() => client.listApplications(), [client]));
  const domains = domainsByName(useIfAllowed(me, "domains:read", useCallback(() => client.listDomains(), [client])));
  const [adding, setAdding] = useState(false);

  return (
    <Page
      title={text.routingRules}
      lead={text.routingRulesLead}
      actions={
        may(me.permissions, "addRoutingRule") ? (
          <Button variant="primary" label={text.addRoutingRule} icon={<Icon icon={Plus} />} onClick={() => setAdding(true)} />
        ) : null
      }
    >
      {loading.state === "loading" ? <Waiting text={text} /> : null}
      {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
      {loading.state === "loaded" ? (
        <Table<Row>
          data={inOrderTried(loading.value).map((rule) => ({ id: rule.id, rule }))}
          idKey="id"
          hasHover
          emptyState={<EmptyState title={text.noRoutingRules} description={text.noRoutingRulesHint} isCompact />}
          columns={[
            {
              key: "name",
              header: text.columnName,
              renderCell: ({ rule }) => {
                const screen = { name: "routingRule", id: rule.id } as const;
                return (
                  <Link href={path(screen)} onClick={(event) => follow(event, go, screen)}>
                    {rule.name}
                  </Link>
                );
              },
            },
            {
              key: "priority",
              header: text.columnPriority,
              renderCell: ({ rule }) => <Text>{String(rule.priority)}</Text>,
            },
            {
              key: "application",
              header: text.columnApplication,
              renderCell: ({ rule }) =>
                rule.applicationId === null ? (
                  <Text color="secondary">{text.routingEverySignIn}</Text>
                ) : applications === null ? (
                  <Identifier value={rule.applicationId} text={text} />
                ) : (
                  <Text>{applicationName(rule.applicationId, applications)}</Text>
                ),
            },
            {
              key: "domains",
              header: text.columnDomains,
              renderCell: ({ rule }) =>
                rule.domains.length === 0 ? (
                  <Text color="secondary">{text.routingAnyAddress}</Text>
                ) : (
                  <VStack gap={1} hAlign="start">
                    {rule.domains.map((name) => (
                      <HStack key={name} gap={2} wrap="wrap" vAlign="center">
                        <span className="console-mono">{name}</span>
                        {domains !== null && !routes(domains.get(name)) ? (
                          <Badge variant="warning" label={text.routesNothing} />
                        ) : null}
                      </HStack>
                    ))}
                  </VStack>
                ),
            },
            {
              key: "networks",
              header: text.columnNetworks,
              renderCell: ({ rule }) =>
                rule.networks.length === 0 ? (
                  <Text color="secondary">{text.routingAnyNetwork}</Text>
                ) : (
                  <VStack gap={0}>
                    {rule.networks.map((network) => (
                      <span key={network} className="console-mono">
                        {network}
                      </span>
                    ))}
                  </VStack>
                ),
            },
            {
              key: "providers",
              header: text.columnProviders,
              renderCell: ({ rule }) => (
                <Text color={rule.providers.length === 0 ? "secondary" : undefined}>
                  {rule.providers.length === 0
                    ? text.routingNoProvider
                    : rule.providers.map((alias) => providerName(alias, providers)).join(", ")}
                </Text>
              ),
            },
            {
              key: "ownWays",
              header: text.columnOwnWays,
              renderCell: ({ rule }) => (
                <Badge
                  variant={rule.ownWays ? "neutral" : "info"}
                  label={rule.ownWays ? text.ownWaysAllowed : text.ownWaysRefused}
                />
              ),
            },
          ]}
        />
      ) : null}

      {adding ? (
        <RoutingRuleForm
          current={null}
          providers={providers}
          applications={applications}
          text={text}
          onClose={() => setAdding(false)}
          submit={async (settings) => {
            const added = await client.addRoutingRule(settings);
            setAdding(false);
            say(text.routingRuleAdded(added.name));
            go({ name: "routingRule", id: added.id });
          }}
        />
      ) : null}
    </Page>
  );
}
