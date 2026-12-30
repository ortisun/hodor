import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { DialogHeader } from "@astryxdesign/core/Dialog";
import { Dialog } from "../parts/Dialog";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { type FormEvent, type MouseEvent, useCallback, useState } from "react";
import { may } from "../actions";
import { ENCRYPTED, type ApplicationClient } from "../client";
import { describe, moment, named, type Messages } from "../messages";
import { Confirm, Ladder } from "../parts/Confirm";
import { Identifier } from "../parts/Identifier";
import { asFailure, Failed, useLoaded, Waiting } from "../parts/Loaded";
import { RoleAssignments } from "./RoleAssignments";
import { wholeIn } from "../parts/SettingsForm";
import { ShownOnce } from "../parts/ShownOnce";
import { ClaimMappers } from "./ClaimMappers";
import { ClientForm } from "./ClientForm";
import { ClientSections } from "./ClientSections";
import { PrincipalOf } from "./names";
import { ProviderStatus } from "./ProvidersScreen";
import { Page, type ScreenProps } from "./shared";

type Open =
  | { what: "change" | "rotate" | "disable" | "enable" | "key" }
  | { what: "revoke"; secretId: string }
  | { what: "remove"; kid: string }
  | null;

/** The form that adds a public key: the JSON Web Key as pasted. */
function KeyForm({
  submit,
  onClose,
  text,
}: {
  submit: (jwk: unknown) => Promise<void>;
  onClose: () => void;
  text: Messages;
}) {
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);

  async function send(event: FormEvent) {
    event.preventDefault();
    if (busy || typed.trim() === "") {
      return;
    }
    let jwk: unknown;
    try {
      jwk = JSON.parse(typed);
    } catch {
      setFailure(text.keyNotJson);
      return;
    }
    setBusy(true);
    setFailure(null);
    try {
      await submit(jwk);
    } catch (thrown) {
      setFailure(describe(asFailure(thrown), text));
      setBusy(false);
    }
  }

  return (
    <Dialog onOpenChange={onClose} width={600} purpose="form">
      <DialogHeader title={text.addKey} subtitle={<Ladder action="addKey" text={text} />} />
      <form noValidate onSubmit={(event) => void send(event)}>
        <VStack gap={4} padding={4}>
          {failure !== null ? <Banner status="error" title={failure} role="alert" /> : null}
          <TextArea
            label={text.keyLabel}
            description={text.keyHint}
            value={typed}
            onChange={setTyped}
            rows={8}
            width="100%"
          />
          <HStack gap={2} justify="end">
            <Button label={text.cancel} onClick={onClose} />
            <Button type="submit" variant="primary" label={text.addKey} isDisabled={typed.trim() === ""} isLoading={busy} />
          </HStack>
        </VStack>
      </form>
    </Dialog>
  );
}

export function ClientScreen({ id, client, me, text, go, path, say }: ScreenProps & { id: string }) {
  const load = useCallback(() => client.getClient(id), [client, id]);
  const [loading, again, replace] = useLoaded<ApplicationClient>(load);
  const [open, setOpen] = useState<Open>(null);
  // A new secret, until the person has kept it.
  const [secret, setSecret] = useState<string | null>(null);
  // How long a new secret lives, and how long the previous one keeps working, in days.
  const [lifetimeDays, setLifetimeDays] = useState("365");
  const [keepDays, setKeepDays] = useState("7");

  function follow(event: MouseEvent, screen: Parameters<typeof go>[0]) {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) {
      return;
    }
    event.preventDefault();
    go(screen);
  }

  const crumbs = (found: ApplicationClient | null) => (
    <Breadcrumbs variant="supporting">
      <BreadcrumbItem href={path({ name: "applications" })} onClick={(event) => follow(event, { name: "applications" })}>
        {text.applications}
      </BreadcrumbItem>
      {found !== null ? (
        <BreadcrumbItem
          href={path({ name: "application", id: found.applicationId })}
          onClick={(event) => follow(event, { name: "application", id: found.applicationId })}
        >
          {text.applicationTitle}
        </BreadcrumbItem>
      ) : null}
      <BreadcrumbItem>{text.clientTitle}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (loading.state !== "loaded") {
    return (
      <Page title={text.clientTitle} above={crumbs(null)}>
        {loading.state === "loading" ? (
          <Waiting text={text} />
        ) : (
          <Failed failure={loading.failure} again={again} text={text} />
        )}
      </Page>
    );
  }

  const found = loading.value;
  const mayChange = may(me.permissions, "changeClient");
  const enabled = found.status === "enabled";
  const usesSecret = found.principal === null && (found.authenticationMethod === "client_secret_basic" || found.authenticationMethod === "client_secret_post");
  // Any confidential client may have keys: of any use with
  // `private_key_jwt`, of `use` `enc` otherwise, for encrypted answers.
  const usesKeys = found.type === "confidential";
  const close = () => setOpen(null);
  // Reads the client again without leaving the page: what it shows below stays as it is meanwhile.
  const refresh = () => void client.getClient(found.id).then(replace, () => again());
  const lifetime = wholeIn(lifetimeDays);
  const keep = wholeIn(keepDays);
  const rotationReady = lifetime !== null && lifetime >= 1 && lifetime <= 730 && keep !== null && keep <= 30;

  return (
    <Page
      title={found.name}
      above={crumbs(found)}
      lead={<ProviderStatus status={found.status} text={text} />}
      actions={
        mayChange ? (
          <>
            <Button label={text.changeSettings} onClick={() => setOpen({ what: "change" })} />
            {enabled ? (
              <Button variant="destructive" label={text.disableClient} onClick={() => setOpen({ what: "disable" })} />
            ) : (
              <Button variant="primary" label={text.enableClient} onClick={() => setOpen({ what: "enable" })} />
            )}
          </>
        ) : null
      }
    >
      <Card>
        <VStack gap={2} hAlign="start">
          <Heading level={2}>{text.clientIdentifier}</Heading>
          <Identifier value={found.id} whole text={text} />
        </VStack>
      </Card>

      <Card>
        <VStack gap={3}>
          <Heading level={2}>{text.generalTitle}</Heading>
          {found.principal !== null && found.spiffeId === null ? (
            <Banner status="warning" title={text.workloadSpiffeRequired} />
          ) : null}
          <MetadataList>
            <MetadataListItem label={text.clientTypeLabel}>{named(text.clientTypes, found.type)}</MetadataListItem>
            <MetadataListItem label={text.methodLabel}>{named(text.methods, found.authenticationMethod)}</MetadataListItem>
            <MetadataListItem label={text.grantsLabel}>
              <VStack gap={1}>
                {found.grantTypes.map((grant) => (
                  <span key={grant}>{named(text.grants, grant)}</span>
                ))}
              </VStack>
            </MetadataListItem>
            <MetadataListItem label={text.redirectUrisLabel}>
              <VStack gap={1}>
                {found.redirectUris.map((address) => (
                  <span key={address} className="console-mono console-wrap">
                    {address}
                  </span>
                ))}
              </VStack>
            </MetadataListItem>
            {found.postLogoutRedirectUris.length > 0 ? (
              <MetadataListItem label={text.postLogoutRedirectUrisLabel}>
                <VStack gap={1}>
                  {found.postLogoutRedirectUris.map((address) => (
                    <span key={address} className="console-mono console-wrap">
                      {address}
                    </span>
                  ))}
                </VStack>
              </MetadataListItem>
            ) : null}
            {found.frontchannelLogoutUri !== null ? (
              <MetadataListItem label={text.frontchannelLogoutUriLabel}>
                <VStack gap={1}>
                  <span className="console-mono console-wrap">{found.frontchannelLogoutUri}</span>
                  <Text type="supporting" color="secondary">
                    {text.frontchannelLogoutUriHint}
                  </Text>
                </VStack>
              </MetadataListItem>
            ) : null}
            {found.allowedOrigins.length > 0 ? (
              <MetadataListItem label={text.allowedOriginsLabel}>
                <VStack gap={1}>
                  {found.allowedOrigins.map((origin) => (
                    <span key={origin} className="console-mono console-wrap">
                      {origin}
                    </span>
                  ))}
                </VStack>
              </MetadataListItem>
            ) : null}
            <MetadataListItem label={text.allowedScopesLabel}>
              <span className="console-mono">{found.allowedScopes.join(" ")}</span>
            </MetadataListItem>
            {found.principal !== null ? (
              <MetadataListItem label={text.principalLabel}>
                <PrincipalOf id={found.principal} client={client} me={me} text={text} go={go} path={path} />
              </MetadataListItem>
            ) : null}
            {found.spiffeId !== null ? (
              <MetadataListItem label={text.spiffeIdLabel}>
                <span className="console-mono console-wrap">{found.spiffeId}</span>
              </MetadataListItem>
            ) : null}
            {found.linkerdIdentity !== null ? (
              <MetadataListItem label={text.linkerdIdentityLabel}>
                <span className="console-mono console-wrap">{found.linkerdIdentity}</span>
              </MetadataListItem>
            ) : null}
            {found.tlsSubject !== null ? (
              <MetadataListItem label={named(text.subjectMembers, found.tlsSubject.member)}>
                <span className="console-mono console-wrap">{found.tlsSubject.value}</span>
              </MetadataListItem>
            ) : null}
            <MetadataListItem label={text.certificateBoundTitle}>
              {found.certificateBoundAccessTokens ? text.certificateBound : text.certificateNotBound}
            </MetadataListItem>
            {found.type === "public" ? null : (
              <MetadataListItem label={text.introspectionAlgorithmLabel}>
                <span className="console-mono">{found.introspectionAlgorithm}</span>
              </MetadataListItem>
            )}
            <MetadataListItem label={text.dpopBoundTitle}>
              {found.dpopBoundAccessTokens ? text.dpopBound : text.dpopNotBound}
            </MetadataListItem>
            {found.grantTypes.includes("authorization_code") ? (
              <MetadataListItem label={text.pushedRequestsTitle}>
                {found.requirePushedRequests ? text.pushedRequired : text.pushedNotRequired}
              </MetadataListItem>
            ) : null}
            {found.type === "public" ? null : (
              <MetadataListItem label={text.securityProfileLabel}>
                {named(text.securityProfiles, found.securityProfile ?? "none")}
              </MetadataListItem>
            )}
            {found.type === "public"
              ? null
              : ENCRYPTED.map((what) => {
                  const chosen = found.encryption[what];
                  return (
                    <MetadataListItem key={what} label={text.encryptionLabel(named(text.encryptionKinds, what))}>
                      {chosen === null ? (
                        text.notEncrypted
                      ) : (
                        <span className="console-mono">{`${chosen.algorithm}, ${chosen.content}`}</span>
                      )}
                    </MetadataListItem>
                  );
                })}
            <MetadataListItem label={text.created}>{moment(found.createdAt, text)}</MetadataListItem>
            <MetadataListItem label={text.changed}>{moment(found.updatedAt, text)}</MetadataListItem>
          </MetadataList>
        </VStack>
      </Card>

      <ClientSections
        found={found}
        text={text}
        mayChange={mayChange}
        latest={refresh}
        save={async (change) => {
          const changed = await client.changeClientSection(found.id, change);
          replace(changed);
          say(text.clientChanged(changed.name));
        }}
      />

      <ClaimMappers found={found} client={client} me={me} text={text} say={say} />

      {usesSecret || found.secrets.length > 0 ? (
        <Card>
          <VStack gap={3}>
            <HStack justify="between" vAlign="center">
              <Heading level={2}>{text.secrets}</Heading>
              {usesSecret && may(me.permissions, "rotateSecret") ? (
                <Button label={text.rotateSecret} onClick={() => setOpen({ what: "rotate" })} />
              ) : null}
            </HStack>
            {found.secrets.map((kept) => (
              <HStack key={kept.id} justify="between" vAlign="center" wrap="wrap" gap={2}>
                <VStack gap={0}>
                  <Identifier value={kept.id} text={text} />
                  <Text type="supporting" color="secondary">
                    {text.secretCreated(moment(kept.createdAt, text))} · {text.secretExpires(moment(kept.expiresAt, text))}
                  </Text>
                </VStack>
                {may(me.permissions, "revokeSecret") ? (
                  <Button
                    variant="destructive"
                    size="sm"
                    label={text.revokeSecret}
                    onClick={() => setOpen({ what: "revoke", secretId: kept.id })}
                  />
                ) : null}
              </HStack>
            ))}
          </VStack>
        </Card>
      ) : (
        <Text color="secondary">{text.noSecrets}</Text>
      )}

      {usesKeys ? (
        <Card>
          <VStack gap={3}>
            <HStack justify="between" vAlign="center">
              <Heading level={2}>{text.keys}</Heading>
              {may(me.permissions, "addKey") ? <Button label={text.addKey} onClick={() => setOpen({ what: "key" })} /> : null}
            </HStack>
            {found.keys.length === 0 ? <Text color="secondary">{text.noKeys}</Text> : null}
            {found.keys.map((key) => (
              <HStack key={key.kid} justify="between" vAlign="center" wrap="wrap" gap={2}>
                <VStack gap={0}>
                  <span className="console-mono">{key.kid}</span>
                  <Text type="supporting" color="secondary">
                    {String(key.jwk["kty"] ?? "")} {String(key.jwk["crv"] ?? "")} · {moment(key.addedAt, text)}
                  </Text>
                </VStack>
                {may(me.permissions, "removeKey") ? (
                  <Button size="sm" label={text.removeKey} onClick={() => setOpen({ what: "remove", kid: key.kid })} />
                ) : null}
              </HStack>
            ))}
          </VStack>
        </Card>
      ) : null}

      {open?.what === "change" ? (
        <ClientForm
          client={client}
          current={found}
          text={text}
          onClose={close}
          submit={async (_type, settings) => {
            const changed = await client.changeClient(found.id, settings);
            replace(changed);
            close();
            say(text.clientChanged(changed.name));
          }}
        />
      ) : null}

      {open?.what === "rotate" ? (
        <Confirm
          action="rotateSecret"
          title={text.rotateSecretTitle(found.name)}
          confirmLabel={text.rotateSecret}
          typed={found.name}
          ready={rotationReady}
          text={text}
          onClose={close}
          onConfirm={async () => {
            const made = await client.rotateSecret(found.id, lifetime ?? 365, keep ?? 7);
            close();
            setSecret(made.secret);
            refresh();
          }}
        >
          <Text>{text.rotateSecretLead}</Text>
          <TextInput
            label={text.newSecretLifetimeLabel}
            description={text.secretLifetimeHint}
            value={lifetimeDays}
            onChange={setLifetimeDays}
            autoComplete="off"
            width="100%"
          />
          <TextInput
            label={text.keepPreviousLabel}
            description={text.keepPreviousHint}
            value={keepDays}
            onChange={setKeepDays}
            autoComplete="off"
            width="100%"
          />
        </Confirm>
      ) : null}

      {open?.what === "revoke" ? (
        <Confirm
          action="revokeSecret"
          title={text.revokeSecretTitle(found.name)}
          confirmLabel={text.revokeSecret}
          typed={found.name}
          text={text}
          onClose={close}
          onConfirm={async () => {
            await client.revokeSecret(found.id, open.secretId);
            close();
            say(text.secretRevoked);
            refresh();
          }}
        >
          <Text>{text.revokeSecretLead}</Text>
        </Confirm>
      ) : null}

      {open?.what === "key" ? (
        <KeyForm
          text={text}
          onClose={close}
          submit={async (jwk) => {
            const changed = await client.addKey(found.id, jwk);
            replace(changed);
            close();
            const kid = (jwk as Record<string, unknown>)["kid"];
            say(text.keyAdded(typeof kid === "string" ? kid : ""));
          }}
        />
      ) : null}

      {open?.what === "remove" ? (
        <Confirm
          action="removeKey"
          title={text.removeKeyTitle(open.kid)}
          confirmLabel={text.removeKey}
          text={text}
          onClose={close}
          onConfirm={async () => {
            await client.removeKey(found.id, open.kid);
            close();
            say(text.keyRemoved(open.kid));
            refresh();
          }}
        >
          <Text>{text.removeKeyLead}</Text>
        </Confirm>
      ) : null}

      {open?.what === "disable" ? (
        <Confirm
          action="disableClient"
          title={text.disableClientTitle(found.name)}
          confirmLabel={text.disableClient}
          typed={found.name}
          text={text}
          onClose={close}
          onConfirm={async () => {
            replace(await client.disableClient(found.id));
            close();
            say(text.clientDisabled(found.name));
          }}
        >
          <Text>{text.disableClientLead}</Text>
        </Confirm>
      ) : null}

      {open?.what === "enable" ? (
        <Confirm
          action="enableClient"
          title={text.enableClientTitle(found.name)}
          confirmLabel={text.enableClient}
          isDestructive={false}
          text={text}
          onClose={close}
          onConfirm={async () => {
            replace(await client.enableClient(found.id));
            close();
            say(text.clientEnabled(found.name));
          }}
        >
          <Text>{text.enableClientLead}</Text>
        </Confirm>
      ) : null}

      {me.permissions.includes("roles:read") ? (
        <Card padding={5}>
          <RoleAssignments kind="client" id={id} client={client} me={me} text={text} say={say} />
        </Card>
      ) : null}

      {secret !== null ? (
        <ShownOnce
          secret={secret}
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
