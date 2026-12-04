import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { type MouseEvent, useCallback, useState } from "react";
import { may } from "../actions";
import type { Provider } from "../client";
import { moment, named } from "../messages";
import { Confirm, Consequence } from "../parts/Confirm";
import { Identifier } from "../parts/Identifier";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { ProviderForm } from "./ProviderForm";
import { ProviderStatus } from "./ProvidersScreen";
import { Page, type ScreenProps } from "./shared";

type Open = "change" | "secret" | "disable" | "enable" | null;

export function ProviderScreen({ id, client, me, text, go, path, say }: ScreenProps & { id: string }) {
  const load = useCallback(() => client.getProvider(id), [client, id]);
  const [loading, again, replace] = useLoaded<Provider>(load);
  const [open, setOpen] = useState<Open>(null);
  const [secret, setSecret] = useState("");

  function back(event: MouseEvent) {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) {
      return;
    }
    event.preventDefault();
    go({ name: "providers" });
  }

  function close() {
    setOpen(null);
    // A secret that was typed and not sent is forgotten.
    setSecret("");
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
  // A SAML provider has no secret; a directory's is the password Hodor binds with.
  const hasSecret = !saml;
  const enabled = provider.status === "enabled";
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
                label={directory ? text.replaceDirectoryPassword : text.replaceSecret}
                onClick={() => setOpen("secret")}
              />
            ) : null}
            {enabled ? (
              <Button variant="destructive" label={text.disableProvider} onClick={() => setOpen("disable")} />
            ) : (
              <Button variant="primary" label={text.enableProvider} onClick={() => setOpen("enable")} />
            )}
          </>
        ) : null
      }
    >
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
              <MetadataListItem label={directory ? text.directoryBindLabel : text.clientIdLabel}>
                <span className="console-mono console-wrap">{provider.clientId}</span>
              </MetadataListItem>
            )}
            {hasSecret ? (
              <MetadataListItem label={directory ? text.directoryPasswordLabel : text.clientSecretLabel}>
                {directory ? text.directoryPasswordSet : text.clientSecretSet}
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
          mayReadAttributes={me.permissions.includes("users:read")}
          text={text}
          onClose={close}
          onDone={(changed) => {
            replace(changed);
            close();
            say(text.providerChanged(changed.displayName));
          }}
        />
      ) : null}

      {open === "secret" ? (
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
            replace(await client.disableProvider(provider.id));
            close();
            say(text.providerDisabled(provider.displayName));
          }}
        >
          <ul className="console-facts">
            <Consequence what={text.disableConsequenceOffered} value={text.disableConsequenceOfferedValue} />
            <Consequence what={text.disableConsequenceSignIn} value={text.disableConsequenceSignInValue} />
            <Consequence what={text.disableConsequenceAccounts} value={text.disableConsequenceAccountsValue} />
          </ul>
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
