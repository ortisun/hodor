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
import type { Domain, Failure, HostRead } from "../client";
import { moment, named } from "../messages";
import { Confirm, Consequence } from "../parts/Confirm";
import { FormFailure } from "../parts/FormFailure";
import { Identifier } from "../parts/Identifier";
import { asFailure, Failed, useLoaded, Waiting } from "../parts/Loaded";
import { Copyable, DomainStatus, LastCheck, nextCheck } from "./DomainsScreen";
import { useIfAllowed } from "./routing";
import { follow, Page, type ScreenProps } from "./shared";

/**
 * One domain: the `TXT` record to publish, its name and value each with a
 * button that copies it; its state and its checks in words; the routing
 * rules that name it; whether it is the tenant's host. Verify it now,
 * release it, make it the tenant's host.
 */
export function DomainScreen({ id, client, me, text, go, path, say }: ScreenProps & { id: string }) {
  const load = useCallback(() => client.getDomain(id), [client, id]);
  const [loading, again, replace] = useLoaded<Domain>(load);
  const [hosting, hostAgain] = useLoaded<HostRead>(useCallback(() => client.getHost(), [client]));
  const [making, setMaking] = useState(false);
  const rules = useIfAllowed(me, "identity-providers:read", useCallback(() => client.listRoutingRules(), [client]));
  const [verifying, setVerifying] = useState<{ busy: boolean; failure: Failure | null }>({ busy: false, failure: null });
  const [releasing, setReleasing] = useState(false);

  const above = (
    <Breadcrumbs variant="supporting">
      <BreadcrumbItem href={path({ name: "domains" })} onClick={(event) => follow(event, go, { name: "domains" })}>
        {text.domains}
      </BreadcrumbItem>
      <BreadcrumbItem>{text.domainTitle}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (loading.state !== "loaded") {
    return (
      <Page title={text.domainTitle} above={above}>
        {loading.state === "loading" ? <Waiting text={text} /> : <Failed failure={loading.failure} again={again} text={text} />}
      </Page>
    );
  }

  const shown = loading.value;
  const naming = rules?.filter((rule) => rule.domains.includes(shown.name)) ?? null;
  const hostRead = hosting.state === "loaded" ? hosting.value : null;
  const isHost = hostRead?.host?.domainId === shown.id;
  // A host is made only on a verified domain, by an installation that offers hosts.
  const mayMakeHost =
    may(me.permissions, "makeHost") && hostRead !== null && hostRead.target !== null && !isHost && shown.status === "verified";

  async function verify() {
    if (verifying.busy) {
      return;
    }
    setVerifying({ busy: true, failure: null });
    try {
      const checked = await client.verifyDomain(shown.id);
      replace(checked);
      setVerifying({ busy: false, failure: null });
      const outcome = checked.lastCheck?.outcome ?? null;
      say(
        outcome === "found"
          ? text.domainVerified(checked.name)
          : text.domainCheckFound(checked.name, outcome === null ? text.neverChecked : named(text.checkOutcomes, outcome)),
      );
    } catch (thrown) {
      setVerifying({ busy: false, failure: asFailure(thrown) });
    }
  }

  return (
    <Page
      title={shown.name}
      above={above}
      lead={named(text.domainStateLeads, shown.status)}
      actions={
        may(me.permissions, "verifyDomain") ? (
          <>
            <Button variant="primary" label={text.verifyDomain} isLoading={verifying.busy} onClick={() => void verify()} />
            {mayMakeHost ? <Button variant="secondary" label={text.makeHost} onClick={() => setMaking(true)} /> : null}
            <Button variant="destructive" label={text.releaseDomain} onClick={() => setReleasing(true)} />
          </>
        ) : null
      }
    >
      <FormFailure
        failure={verifying.failure}
        onLatest={() => {
          setVerifying({ busy: false, failure: null });
          again();
        }}
        text={text}
      />

      <Card>
        <VStack gap={3}>
          <VStack gap={1}>
            <Heading level={2}>{text.domainRecordTitle}</Heading>
            <Text type="supporting" color="secondary">
              {text.recordLead}
            </Text>
          </VStack>
          <MetadataList>
            <MetadataListItem label={text.recordTypeLabel}>
              <span className="console-mono">{shown.record.type}</span>
            </MetadataListItem>
            <MetadataListItem label={text.recordNameLabel}>
              <Copyable value={shown.record.name} label={text.copyRecordName} text={text} />
            </MetadataListItem>
            <MetadataListItem label={text.recordValueLabel}>
              <Copyable value={shown.record.value} label={text.copyRecordValue} text={text} />
            </MetadataListItem>
          </MetadataList>
        </VStack>
      </Card>

      <Card>
        <VStack gap={3}>
          <HStack justify="between" vAlign="center" wrap="wrap" gap={2}>
            <Heading level={2}>{text.domainStateTitle}</Heading>
            <DomainStatus domain={shown} text={text} />
          </HStack>
          <MetadataList>
            <MetadataListItem label={text.identifierLabel}>
              <Identifier value={shown.id} whole text={text} />
            </MetadataListItem>
            <MetadataListItem label={text.claimedAtLabel}>{moment(shown.claimedAt, text)}</MetadataListItem>
            {shown.verifiedAt !== null ? (
              <MetadataListItem label={text.verifiedAtLabel}>{moment(shown.verifiedAt, text)}</MetadataListItem>
            ) : null}
            <MetadataListItem label={text.lastCheckLabel}>
              <LastCheck domain={shown} text={text} />
            </MetadataListItem>
            {shown.failingSince !== null ? (
              <MetadataListItem label={text.recordFailingSinceLabel}>{moment(shown.failingSince, text)}</MetadataListItem>
            ) : null}
            {shown.lookupFailingSince !== null ? (
              <MetadataListItem label={text.lookupFailingSinceLabel}>
                {moment(shown.lookupFailingSince, text)}
              </MetadataListItem>
            ) : null}
            {shown.lostAt !== null ? (
              <MetadataListItem label={text.lostAtLabel}>{moment(shown.lostAt, text)}</MetadataListItem>
            ) : null}
            <MetadataListItem label={text.nextCheckLabel}>{nextCheck(shown, text)}</MetadataListItem>
            {hostRead !== null ? (
              <MetadataListItem label={text.domainIsHostLabel}>
                {isHost ? text.domainIsHost : text.domainIsNotHost}
              </MetadataListItem>
            ) : null}
          </MetadataList>
        </VStack>
      </Card>

      {naming !== null ? (
        <Card>
          <VStack gap={3}>
            <Heading level={2}>{text.domainRulesTitle}</Heading>
            {naming.length === 0 ? (
              <Text color="secondary">{text.domainRulesNone}</Text>
            ) : (
              <VStack as="ul" gap={2} hAlign="start">
                {naming.map((rule) => (
                  <li key={rule.id}>
                    <Link
                      href={path({ name: "routingRule", id: rule.id })}
                      onClick={(event) => follow(event, go, { name: "routingRule", id: rule.id })}
                    >
                      {rule.name}
                    </Link>
                  </li>
                ))}
              </VStack>
            )}
          </VStack>
        </Card>
      ) : null}

      {making && hostRead !== null ? (
        <Confirm
          action="makeHost"
          title={text.makeHostTitle(shown.name)}
          confirmLabel={text.makeHost}
          typed={shown.name}
          isDestructive={false}
          text={text}
          onClose={() => setMaking(false)}
          onConfirm={async () => {
            const made = await client.makeHost(shown.id);
            setMaking(false);
            hostAgain();
            say(text.hostMade(made.host?.name ?? shown.name));
          }}
        >
          <ul className="console-facts">
            <Consequence what={text.makeHostIssuer} value={text.makeHostIssuerValue(`https://${shown.name}`)} />
            <Consequence what={text.makeHostKeys} value={text.makeHostKeysValue} />
            {hostRead.host !== null ? (
              <Consequence what={text.makeHostReplaces} value={text.makeHostReplacesValue(hostRead.host.name)} />
            ) : null}
          </ul>
          {hostRead.target !== null ? (
            <Text type="supporting" color="secondary">
              {text.hostTargetLead(hostRead.target)}
            </Text>
          ) : null}
        </Confirm>
      ) : null}

      {releasing ? (
        <Confirm
          action="releaseDomain"
          title={text.releaseDomainTitle(shown.name)}
          confirmLabel={text.releaseDomain}
          typed={shown.name}
          text={text}
          onClose={() => setReleasing(false)}
          onConfirm={async () => {
            await client.releaseDomain(shown.id);
            setReleasing(false);
            say(text.domainReleased(shown.name));
            go({ name: "domains" });
          }}
        >
          <ul className="console-facts">
            <Consequence what={text.releaseDomainRouting} value={text.releaseDomainRoutingValue} />
            <Consequence what={text.releaseDomainOthers} value={text.releaseDomainOthersValue} />
          </ul>
        </Confirm>
      ) : null}
    </Page>
  );
}
