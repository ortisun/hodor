import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { type MouseEvent, useCallback, useEffect, useState } from "react";
import { may } from "../actions";
import type { DisablePolicy, Provider } from "../client";
import { moment, named } from "../messages";
import { Confirm, Consequence } from "../parts/Confirm";
import { Identifier } from "../parts/Identifier";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { ProviderForm } from "./ProviderForm";
import {
  AbsentPart,
  DisablePolicyField,
  groupsAbsence,
  linkingAbsence,
  MappingLine,
  PolicyRunBanner,
  precedenceRows,
  takesPrecedence,
} from "./ProviderLifecycle";
import { ProviderStatus } from "./ProvidersScreen";
import { domainsByName, routes, useIfAllowed } from "./routing";
import { follow, Page, type ScreenProps } from "./shared";

/** How often a page with a disable policy being applied reads the provider again, in milliseconds. */
const POLICY_RUN_REFRESH = 10_000;

type Open = "change" | "secret" | "disable" | "enable" | null;

export function ProviderScreen({ id, client, me, text, go, path, say }: ScreenProps & { id: string }) {
  const load = useCallback(() => client.getProvider(id), [client, id]);
  const [loading, again, replace] = useLoaded<Provider>(load);
  const [open, setOpen] = useState<Open>(null);
  const [secret, setSecret] = useState("");
  // Apple's key comes from a file, with the identifier Apple gave it.
  const [keyFile, setKeyFile] = useState<File | null>(null);
  const [keyId, setKeyId] = useState("");
  // The disable policy of this time: the provider's own unless changed in the dialog.
  const [policy, setPolicy] = useState<DisablePolicy>("keep");
  const domains = domainsByName(useIfAllowed(me, "domains:read", useCallback(() => client.listDomains(), [client])));

  // The names of the groups the mappings give, read once for each group.
  const groupIds =
    loading.state === "loaded" ? [...new Set(loading.value.groupMappings.map((mapping) => mapping.groupId))].sort().join(" ") : "";
  const groupNames = useIfAllowed(
    me,
    "groups:read",
    useCallback(async () => {
      const names = new Map<string, string>();
      for (const groupId of groupIds.split(" ").filter((one) => one !== "")) {
        // A group removed since keeps its identifier.
        await client.getGroup(groupId).then(
          (group) => names.set(groupId, group.name),
          () => undefined,
        );
      }
      return names;
    }, [client, groupIds]),
  );

  // While a disable policy is being applied, the page reads the provider again every ten seconds.
  const running = loading.state === "loaded" && loading.value.policyRun !== null;
  useEffect(() => {
    if (!running) {
      return undefined;
    }
    const timer = setInterval(() => {
      client.getProvider(id).then(replace, () => undefined);
    }, POLICY_RUN_REFRESH);
    return () => clearInterval(timer);
  }, [running, client, id, replace]);

  function back(event: MouseEvent) {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) {
      return;
    }
    event.preventDefault();
    go({ name: "providers" });
  }

  function close() {
    setOpen(null);
    // A secret that was typed and not sent is forgotten, and so is a key read from a file.
    setSecret("");
    setKeyFile(null);
    setKeyId("");
  }

  function chooseKeyFile(chosen: File | File[] | null) {
    const file = Array.isArray(chosen) ? (chosen[0] ?? null) : chosen;
    setKeyFile(file);
    setSecret("");
    if (file !== null) {
      void file.text().then(setSecret);
    }
  }

  const above = (
    <Breadcrumbs variant="supporting">
      <BreadcrumbItem href={path({ name: "providers" })} onClick={back}>
        {text.providers}
      </BreadcrumbItem>
      <BreadcrumbItem>{text.providerTitle}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (loading.state !== "loaded") {
    return (
      <Page title={text.providerTitle} above={above}>
        {loading.state === "loading" ? (
          <Waiting text={text} />
        ) : (
          <Failed failure={loading.failure} again={again} text={text} />
        )}
      </Page>
    );
  }

  const provider = loading.value;
  const mayChange = may(me.permissions, "changeProvider");
  const mayReplace = may(me.permissions, "replaceClientSecret");
  const directory = provider.kind === "ldap";
  const saml = provider.kind === "saml";
  const apple = provider.kind === "apple";
  // A SAML provider has no secret; a directory's is the password Hodor binds with, and Apple's is its private key.
  const hasSecret = !saml;
  const enabled = provider.status === "enabled";
  const anyTenant = provider.microsoft?.anyTenant ?? false;
  const linkingWhyNot = linkingAbsence(provider.kind, anyTenant);
  const groupsWhyNot = groupsAbsence(provider.kind, anyTenant);
  const pairs = (mapping: Record<string, string>) =>
    Object.keys(mapping).length === 0 ? (
      <Text color="secondary">{text.noPairs}</Text>
    ) : (
      <MetadataList>
        {Object.entries(mapping).map(([name, from]) => (
          <MetadataListItem key={name} label={name}>
            <span className="console-mono">{from}</span>
          </MetadataListItem>
        ))}
      </MetadataList>
    );

  return (
    <Page
      title={provider.displayName}
      above={above}
      lead={<ProviderStatus status={provider.status} text={text} />}
      actions={
        mayChange ? (
          <>
            <Button label={text.changeSettings} onClick={() => setOpen("change")} />
            {hasSecret && mayReplace ? (
              <Button
                label={directory ? text.replaceDirectoryPassword : apple ? text.replaceAppleKey : text.replaceSecret}
                onClick={() => setOpen("secret")}
              />
            ) : null}
            {enabled ? (
              <Button
                variant="destructive"
                label={text.disableProvider}
                onClick={() => {
                  setPolicy(provider.onDisable);
                  setOpen("disable");
                }}
              />
            ) : (
              <Button variant="primary" label={text.enableProvider} onClick={() => setOpen("enable")} />
            )}
          </>
        ) : null
      }
    >
      {provider.policyRun !== null ? <PolicyRunBanner run={provider.policyRun} text={text} /> : null}

      {provider.callbackAddress !== null ? (
        <Card>
          <VStack gap={2} hAlign="start">
            <Heading level={2}>{text.callbackAddress}</Heading>
            <Identifier value={provider.callbackAddress} whole text={text} />
            <Text type="supporting" color="secondary">
              {text.callbackAddressHint}
            </Text>
          </VStack>
        </Card>
      ) : null}

      {provider.metadataAddress !== null ? (
        <Card>
          <VStack gap={2} hAlign="start">
            <Heading level={2}>{text.metadataAddress}</Heading>
            <Identifier value={provider.metadataAddress} whole text={text} />
            <Text type="supporting" color="secondary">
              {text.metadataAddressHint}
            </Text>
          </VStack>
        </Card>
      ) : null}

      {provider.directory !== null ? (
        <Card>
          <VStack gap={3}>
            <Heading level={2}>{text.directorySearch}</Heading>
            <MetadataList>
              <MetadataListItem label={text.directoryBase}>
                <span className="console-mono console-wrap">{provider.directory.base}</span>
              </MetadataListItem>
              <MetadataListItem label={text.directoryFilter}>
                <span className="console-mono console-wrap">{provider.directory.filter}</span>
              </MetadataListItem>
              <MetadataListItem label={text.subjectAttributeLabel}>
                <span className="console-mono">{provider.directory.subjectAttribute}</span>
              </MetadataListItem>
              <MetadataListItem label={text.emailAttributeLabel}>
                <span className="console-mono">{provider.directory.emailAttribute}</span>
              </MetadataListItem>
              <MetadataListItem label={text.nameAttributeLabel}>
                <span className="console-mono">{provider.directory.nameAttribute}</span>
              </MetadataListItem>
            </MetadataList>
          </VStack>
        </Card>
      ) : null}

      {provider.saml !== null ? (
        <Card>
          <VStack gap={3}>
            <Heading level={2}>{text.providerKindNames["saml"]}</Heading>
            <MetadataList>
              <MetadataListItem label={text.singleSignOnLabel}>
                <span className="console-wrap">{provider.saml.singleSignOnAddress}</span>
              </MetadataListItem>
              <MetadataListItem label={text.emailAttributeLabel}>
                <span className="console-mono">{provider.saml.emailAttribute}</span>
              </MetadataListItem>
              <MetadataListItem label={text.nameAttributeLabel}>
                <span className="console-mono">{provider.saml.nameAttribute}</span>
              </MetadataListItem>
              <MetadataListItem label={text.samlCertificateLabel}>
                <pre className="console-mono console-wrap">{provider.saml.certificate}</pre>
              </MetadataListItem>
            </MetadataList>
          </VStack>
        </Card>
      ) : null}

      {provider.apple !== null ? (
        <Card>
          <VStack gap={3}>
            <Heading level={2}>{named(text.providerKindNames, "apple")}</Heading>
            <MetadataList>
              <MetadataListItem label={text.appleTeamIdLabel}>
                <span className="console-mono">{provider.apple.teamId}</span>
              </MetadataListItem>
              <MetadataListItem label={text.appleKeyIdLabel}>
                <span className="console-mono">{provider.apple.keyId}</span>
              </MetadataListItem>
            </MetadataList>
          </VStack>
        </Card>
      ) : null}

      {provider.microsoft !== null ? (
        <Card>
          <VStack gap={3}>
            <Heading level={2}>{text.microsoftTenantsLabel}</Heading>
            {provider.microsoft.anyTenant ? (
              <>
                <Text>{text.microsoftAnyTenant}</Text>
                <Text type="supporting" color="secondary">
                  {text.microsoftAnyTenantWarning}
                </Text>
              </>
            ) : (
              <ul className="console-facts">
                {provider.microsoft.allowedTenants.map((tenant) => (
                  <li key={tenant} className="console-mono">
                    {tenant}
                  </li>
                ))}
              </ul>
            )}
          </VStack>
        </Card>
      ) : null}

      {provider.directory !== null || provider.saml !== null ? (
        <Card>
          <VStack gap={3}>
            <Heading level={2}>{text.claimAttributesTitle}</Heading>
            {pairs(provider.directory?.claimAttributes ?? provider.saml?.claimAttributes ?? {})}
          </VStack>
        </Card>
      ) : null}

      <Card>
        <VStack gap={3}>
          <Heading level={2}>{text.customAttributesTitle}</Heading>
          {pairs(provider.customAttributes)}
        </VStack>
      </Card>

      <Card>
        <VStack gap={3}>
          {linkingWhyNot !== null ? (
            <AbsentPart title={text.automaticLinkingTitle} why={named(text.automaticLinkingAbsent, linkingWhyNot)} />
          ) : (
            <>
              <Heading level={2}>{text.automaticLinkingTitle}</Heading>
              {provider.automaticLinkingDomains.length === 0 ? (
                <Text color="secondary">{text.noAutomaticLinking}</Text>
              ) : (
                <>
                  <VStack as="ul" gap={1} hAlign="start">
                    {provider.automaticLinkingDomains.map((name) => {
                      const found = domains?.get(name);
                      return (
                        <HStack as="li" key={name} gap={2} vAlign="center">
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
                          {domains !== null && !routes(found) ? <Badge variant="warning" label={text.linksNothingYet} /> : null}
                        </HStack>
                      );
                    })}
                  </VStack>
                  {domains !== null && provider.automaticLinkingDomains.some((name) => !routes(domains.get(name))) ? (
                    <Text type="supporting" color="secondary">
                      {text.linksNothingYetHint}
                    </Text>
                  ) : null}
                </>
              )}
            </>
          )}
        </VStack>
      </Card>

      <Card>
        <VStack gap={3}>
          {takesPrecedence(provider.kind) ? (
            <>
              <Heading level={2}>{text.precedenceTitle}</Heading>
              <MetadataList>
                {precedenceRows(provider, null, text).map(([label, chosen]) => (
                  <MetadataListItem key={label} label={label}>
                    {chosen}
                  </MetadataListItem>
                ))}
              </MetadataList>
              <Text type="supporting" color="secondary">
                {text.precedenceHint}
              </Text>
            </>
          ) : (
            <AbsentPart title={text.precedenceTitle} why={text.precedenceAppleAbsent} />
          )}
        </VStack>
      </Card>

      <Card>
        <VStack gap={3}>
          {groupsWhyNot !== null ? (
            <AbsentPart title={text.groupMappingsTitle} why={named(text.groupMappingsAbsent, groupsWhyNot)} />
          ) : (
            <>
              <Heading level={2}>{text.groupMappingsTitle}</Heading>
              {provider.groupMappings.length === 0 ? (
                <Text color="secondary">{text.noPairs}</Text>
              ) : (
                <VStack as="ul" gap={1} hAlign="start">
                  {provider.groupMappings.map((mapping, row) => (
                    <MappingLine
                      key={row}
                      mapping={mapping}
                      groupNames={groupNames}
                      href={path({ name: "group", id: mapping.groupId })}
                      onFollow={(event) => follow(event, go, { name: "group", id: mapping.groupId })}
                      text={text}
                    />
                  ))}
                </VStack>
              )}
            </>
          )}
        </VStack>
      </Card>

      <Card>
        <VStack gap={3}>
          <Heading level={2}>{text.settings}</Heading>
          <MetadataList>
            <MetadataListItem label={text.aliasLabel}>
              <span className="console-mono">{provider.alias}</span>
            </MetadataListItem>
            <MetadataListItem label={text.kindLabel}>{named(text.providerKindNames, provider.kind)}</MetadataListItem>
            <MetadataListItem
              label={
                directory
                  ? text.directoryAddressLabel
                  : saml
                    ? text.samlIssuerLabel
                    : provider.kind === "github"
                      ? text.githubIssuerLabel
                      : text.issuerLabel
              }
            >
              <span className="console-wrap">{provider.issuer}</span>
            </MetadataListItem>
            {saml ? null : (
              <MetadataListItem
                label={directory ? text.directoryBindLabel : apple ? text.appleServicesIdLabel : text.clientIdLabel}
              >
                <span className="console-mono console-wrap">{provider.clientId}</span>
              </MetadataListItem>
            )}
            {hasSecret ? (
              <MetadataListItem
                label={directory ? text.directoryPasswordLabel : apple ? text.appleKeyLabel : text.clientSecretLabel}
              >
                {directory ? text.directoryPasswordSet : apple ? text.appleKeySet : text.clientSecretSet}
              </MetadataListItem>
            ) : null}
            {directory || saml ? null : (
              <MetadataListItem label={text.scopesLabel}>
                <span className="console-mono">{provider.scopes.join(" ")}</span>
              </MetadataListItem>
            )}
            <MetadataListItem label={text.columnCreatesUsers}>
              {provider.createsUsers ? text.createsUsersOn(provider.displayName) : text.createsUsersOff(provider.displayName)}
            </MetadataListItem>
            <MetadataListItem label={text.trustsEmailLabel}>
              {provider.trustsEmail ? text.trustsEmailYes : text.trustsEmailNo}
            </MetadataListItem>
            <MetadataListItem label={text.onDisableTitle}>
              <VStack gap={0}>
                <Text>{named(text.disablePolicyNames, provider.onDisable)}</Text>
                <Text type="supporting" color="secondary">
                  {named(text.disablePolicyHints, provider.onDisable)}
                </Text>
              </VStack>
            </MetadataListItem>
            <MetadataListItem label={text.created}>{moment(provider.createdAt, text)}</MetadataListItem>
            <MetadataListItem label={text.changed}>{moment(provider.updatedAt, text)}</MetadataListItem>
          </MetadataList>
        </VStack>
      </Card>

      {open === "change" ? (
        <ProviderForm
          adding={false}
          current={provider}
          client={client}
          me={me}
          groupNames={groupNames}
          text={text}
          onClose={close}
          onDone={(changed) => {
            replace(changed);
            close();
            say(text.providerChanged(changed.displayName));
          }}
        />
      ) : null}

      {open === "secret" && apple ? (
        <Confirm
          action="replaceClientSecret"
          title={text.replaceAppleKeyTitle(provider.displayName)}
          confirmLabel={text.replaceAppleKey}
          ready={secret !== "" && keyId.trim() !== ""}
          isDestructive={false}
          text={text}
          onClose={close}
          onConfirm={async () => {
            // The key and its identifier go together, in one request.
            await client.replaceClientSecret(provider.id, secret, keyId);
            close();
            say(text.appleKeyReplaced);
            again();
          }}
        >
          <Text>{text.replaceAppleKeyLead}</Text>
          <TextInput
            label={text.appleKeyIdLabel}
            description={text.appleKeyIdHint}
            value={keyId}
            onChange={setKeyId}
            autoComplete="off"
            autoCapitalize="none"
            hasSpellCheck={false}
            hasAutoFocus
            width="100%"
          />
          <FileInput
            label={text.newAppleKeyLabel}
            description={text.appleKeyHint}
            accept=".p8"
            value={keyFile}
            onChange={chooseKeyFile}
            width="100%"
          />
        </Confirm>
      ) : null}

      {open === "secret" && !apple ? (
        <Confirm
          action="replaceClientSecret"
          title={
            directory ? text.replaceDirectoryPasswordTitle(provider.displayName) : text.replaceSecretTitle(provider.displayName)
          }
          confirmLabel={directory ? text.replaceDirectoryPassword : text.replaceSecret}
          ready={secret !== ""}
          isDestructive={false}
          text={text}
          onClose={close}
          onConfirm={async () => {
            await client.replaceClientSecret(provider.id, secret);
            close();
            say(directory ? text.directoryPasswordReplaced : text.secretReplaced);
            again();
          }}
        >
          <Text>{directory ? text.replaceDirectoryPasswordLead : text.replaceSecretLead}</Text>
          <TextInput
            label={directory ? text.newDirectoryPasswordLabel : text.newClientSecretLabel}
            description={directory ? text.directoryPasswordHint : text.clientSecretHint}
            type="password"
            value={secret}
            onChange={setSecret}
            autoComplete="off"
            hasSpellCheck={false}
            hasAutoFocus
            width="100%"
          />
        </Confirm>
      ) : null}

      {open === "disable" ? (
        <Confirm
          action="disableProvider"
          title={text.disableProviderTitle(provider.displayName)}
          confirmLabel={text.disableProvider}
          typed={provider.alias}
          text={text}
          onClose={close}
          onConfirm={async () => {
            replace(await client.disableProvider(provider.id, policy));
            close();
            say(text.providerDisabled(provider.displayName));
          }}
        >
          <DisablePolicyField label={text.disablePolicyLabel} value={policy} onChange={setPolicy} text={text} />
          <ul className="console-facts">
            <Consequence what={text.disableConsequenceOffered} value={text.disableConsequenceOfferedValue} />
            <Consequence what={text.disableConsequenceSignIn} value={text.disableConsequenceSignInValue} />
            <Consequence what={text.disableConsequenceSessions} value={named(text.disableSessionsValues, policy)} />
            <Consequence what={text.disableConsequenceLinks} value={named(text.disableLinksValues, policy)} />
            <Consequence what={text.disableConsequenceAccounts} value={text.disableConsequenceAccountsValue} />
          </ul>
          {policy === "keep" ? null : <Banner status="warning" title={text.disableEndsYours} />}
        </Confirm>
      ) : null}

      {open === "enable" ? (
        <Confirm
          action="enableProvider"
          title={text.enableProviderTitle(provider.displayName)}
          confirmLabel={text.enableProvider}
          isDestructive={false}
          text={text}
          onClose={close}
          onConfirm={async () => {
            replace(await client.enableProvider(provider.id));
            close();
            say(text.providerEnabled(provider.displayName));
          }}
        >
          <Text>{text.enableProviderLead}</Text>
        </Confirm>
      ) : null}
    </Page>
  );
}
