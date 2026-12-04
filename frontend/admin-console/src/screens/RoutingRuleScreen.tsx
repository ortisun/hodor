import { Badge } from "@astryxdesign/core/Badge";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import { may } from "../actions";
import type { RoutingRule } from "../client";
import { moment } from "../messages";
import { Confirm, Consequence } from "../parts/Confirm";
import { Identifier } from "../parts/Identifier";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { RoutingRuleForm } from "./RoutingRuleForm";
import { applicationName, domainsByName, DomainState, providerName, sentenceOf, useIfAllowed } from "./routing";
import { follow, Page, type ScreenProps } from "./shared";

type Open = "change" | "remove" | null;

/**
 * One routing rule: what it matches and what it chooses, in a sentence and
 * in its parts, each domain with its state and a link to its page; change
 * it, remove it.
 */
export function RoutingRuleScreen({ id, client, me, text, go, path, say }: ScreenProps & { id: string }) {
  const load = useCallback(() => client.getRoutingRule(id), [client, id]);
  const [loading, again, replace] = useLoaded<RoutingRule>(load);
  const providers = useIfAllowed(me, "identity-providers:read", useCallback(() => client.listProviders(), [client]));
  const applications = useIfAllowed(me, "applications:read", useCallback(() => client.listApplications(), [client]));
  const domains = domainsByName(useIfAllowed(me, "domains:read", useCallback(() => client.listDomains(), [client])));
  const [open, setOpen] = useState<Open>(null);
  const close = () => setOpen(null);

  const above = (
    <Breadcrumbs variant="supporting">
      <BreadcrumbItem href={path({ name: "routingRules" })} onClick={(event) => follow(event, go, { name: "routingRules" })}>
        {text.routingRules}
      </BreadcrumbItem>
      <BreadcrumbItem>{text.routingRuleTitle}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (loading.state !== "loaded") {
    return (
      <Page title={text.routingRuleTitle} above={above}>
        {loading.state === "loading" ? <Waiting text={text} /> : <Failed failure={loading.failure} again={again} text={text} />}
      </Page>
    );
  }

  const rule = loading.value;
  const application = rule.applicationId;

  return (
    <Page
      title={rule.name}
      above={above}
      lead={sentenceOf(rule, providers, applications, text)}
      actions={
        may(me.permissions, "replaceRoutingRule") ? (
          <>
            <Button label={text.changeRoutingRule} onClick={() => setOpen("change")} />
            <Button variant="destructive" label={text.removeRoutingRule} onClick={() => setOpen("remove")} />
          </>
        ) : null
      }
    >
      <Card>
        <VStack gap={3}>
          <Heading level={2}>{text.routingMatchesTitle}</Heading>
          <MetadataList>
            <MetadataListItem label={text.identifierLabel}>
              <Identifier value={rule.id} whole text={text} />
            </MetadataListItem>
            <MetadataListItem label={text.priorityLabel}>{String(rule.priority)}</MetadataListItem>
            <MetadataListItem label={text.routingApplicationLabel}>
              {application === null ? (
                <Text color="secondary">{text.routingEverySignIn}</Text>
              ) : applications === null ? (
                <Identifier value={application} text={text} />
              ) : (
                <Link
                  href={path({ name: "application", id: application })}
                  onClick={(event) => follow(event, go, { name: "application", id: application })}
                >
                  {applicationName(application, applications)}
                </Link>
              )}
            </MetadataListItem>
            <MetadataListItem label={text.routingDomainsLabel}>
              {rule.domains.length === 0 ? (
                <Text color="secondary">{text.routingAnyAddress}</Text>
              ) : (
                <VStack as="ul" gap={2} hAlign="start">
                  {rule.domains.map((name) => {
                    const found = domains?.get(name);
                    return (
                      <HStack as="li" key={name} gap={2} wrap="wrap" vAlign="center">
                        {found === undefined ? (
                          <span className="console-mono">{name}</span>
                        ) : (
                          <Link
                            href={path({ name: "domain", id: found.id })}
                            onClick={(event) => follow(event, go, { name: "domain", id: found.id })}
                          >
                            <span className="console-mono">{name}</span>
                          </Link>
                        )}
                        {domains === null ? null : <DomainState domain={found} text={text} />}
                      </HStack>
                    );
                  })}
                </VStack>
              )}
            </MetadataListItem>
            <MetadataListItem label={text.routingNetworksLabel}>
              {rule.networks.length === 0 ? (
                <Text color="secondary">{text.routingAnyNetwork}</Text>
              ) : (
                <VStack gap={0}>
                  {rule.networks.map((network) => (
                    <span key={network} className="console-mono">
                      {network}
                    </span>
                  ))}
                </VStack>
              )}
            </MetadataListItem>
            <MetadataListItem label={text.created}>{moment(rule.createdAt, text)}</MetadataListItem>
            <MetadataListItem label={text.changed}>{moment(rule.updatedAt, text)}</MetadataListItem>
          </MetadataList>
        </VStack>
      </Card>

      <Card>
        <VStack gap={3}>
          <Heading level={2}>{text.routingChoosesTitle}</Heading>
          <MetadataList>
            <MetadataListItem label={text.routingProvidersLabel}>
              {rule.providers.length === 0 ? (
                <Text color="secondary">{text.routingNoProvider}</Text>
              ) : (
                <VStack as="ol" gap={2} hAlign="start">
                  {rule.providers.map((alias) => {
                    const found = providers?.find((provider) => provider.alias === alias);
                    return (
                      <HStack as="li" key={alias} gap={2} wrap="wrap" vAlign="center">
                        {found === undefined ? (
                          <span className="console-mono">{alias}</span>
                        ) : (
                          <Link
                            href={path({ name: "provider", id: found.id })}
                            onClick={(event) => follow(event, go, { name: "provider", id: found.id })}
                          >
                            {providerName(alias, providers)}
                          </Link>
                        )}
                        {found !== undefined && found.status !== "enabled" ? (
                          <Badge variant="warning" label={text.providerLeftOut} />
                        ) : null}
                      </HStack>
                    );
                  })}
                </VStack>
              )}
            </MetadataListItem>
            <MetadataListItem label={text.ownWaysLabel}>
              <VStack gap={0}>
                <Text>{rule.ownWays ? text.ownWaysAllowed : text.ownWaysRefused}</Text>
                <Text type="supporting" color="secondary">
                  {rule.ownWays ? text.routingOwnWaysOn : text.routingOwnWaysOff}
                </Text>
              </VStack>
            </MetadataListItem>
          </MetadataList>
        </VStack>
      </Card>

      {open === "change" ? (
        <RoutingRuleForm
          current={rule}
          providers={providers}
          applications={applications}
          text={text}
          onClose={close}
          onLatest={() => {
            close();
            again();
          }}
          submit={async (settings) => {
            const changed = await client.replaceRoutingRule(rule.id, settings);
            replace(changed);
            close();
            say(text.routingRuleChanged(changed.name));
          }}
        />
      ) : null}

      {open === "remove" ? (
        <Confirm
          action="removeRoutingRule"
          title={text.removeRoutingRuleTitle(rule.name)}
          confirmLabel={text.removeRoutingRule}
          typed={rule.name}
          text={text}
          onClose={close}
          onConfirm={async () => {
            await client.removeRoutingRule(rule.id);
            close();
            say(text.routingRuleRemoved(rule.name));
            go({ name: "routingRules" });
          }}
        >
          <ul className="console-facts">
            <Consequence what={text.removeRoutingRulePeople} value={text.removeRoutingRulePeopleValue} />
          </ul>
        </Confirm>
      ) : null}
    </Page>
  );
}
