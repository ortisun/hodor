import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { DialogHeader } from "@astryxdesign/core/Dialog";
import { Dialog } from "../parts/Dialog";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Switch } from "@astryxdesign/core/Switch";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useClipboard } from "@astryxdesign/core/hooks";
import { Check, Copy, Plus } from "lucide-react";
import { useCallback, useState } from "react";
import { may } from "../actions";
import type { CertificateAuthority, Failure, Intermediate, NewAuthority, Page as Paged } from "../client";
import { moment, named, type Messages } from "../messages";
import { Confirm, Consequence } from "../parts/Confirm";
import { Identifier } from "../parts/Identifier";
import { asFailure, Failed, useLoaded, Waiting } from "../parts/Loaded";
import { linesIn, SettingsForm, wholeIn } from "../parts/SettingsForm";
import { Page, type ScreenProps } from "./shared";

/** A certificate, a chain or a request in PEM, shown whole with the button that copies it. */
export function Pem({ label, value, copyLabel, text }: { label: string; value: string; copyLabel: string; text: Messages }) {
  const { copy, isCopied } = useClipboard();
  return (
    <VStack gap={1}>
      <Text type="supporting" color="secondary">
        {label}
      </Text>
      <pre className="console-code" aria-label={label}>
        {value}
      </pre>
      <HStack>
        <Button
          size="sm"
          label={isCopied ? text.copied : copyLabel}
          icon={<Icon icon={isCopied ? Check : Copy} />}
          onClick={() => void copy(value)}
        />
      </HStack>
    </VStack>
  );
}

/** Each certificate of a text of PEM, in order. */
export function certificatesIn(typed: string): string[] {
  return typed.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];
}

/** A whole number typed, `null` when nothing was typed, `undefined` when what was typed is not one. */
function optionalWhole(typed: string): number | null | undefined {
  if (typed.trim() === "") {
    return null;
  }
  return wholeIn(typed) ?? undefined;
}

type Open = "create" | "install" | "remove" | "sign" | null;

/**
 * The tenant's certificate authority, offered only when the installation
 * turns it on: created as a root or an intermediate, its certificate
 * installed when it is an intermediate, removed, and the intermediates it
 * signs for the tenant's meshes, each shown whole and withdrawn. Nothing
 * of a key is ever shown. See docs/architecture/admin-console.md, "The
 * certificate authority".
 */
export function CertificateAuthorityScreen({ client, tenant, me, text, say }: ScreenProps) {
  const [loading, again] = useLoaded<CertificateAuthority | null>(
    useCallback(() => client.getCertificateAuthority(), [client]),
  );
  const [open, setOpen] = useState<Open>(null);
  const [chosen, setChosen] = useState<string | null>(null);
  const [turn, setTurn] = useState(0);
  const close = () => setOpen(null);
  const refreshIntermediates = () => setTurn((count) => count + 1);

  if (loading.state !== "loaded") {
    return (
      <Page title={text.certificateAuthority} lead={text.authorityLead}>
        {loading.state === "loading" ? <Waiting text={text} /> : <Failed failure={loading.failure} again={again} text={text} />}
      </Page>
    );
  }

  const authority = loading.value;
  const awaiting = authority !== null && authority.state === "awaiting_certificate";
  const active = authority !== null && authority.state === "active";

  return (
    <Page
      title={text.certificateAuthority}
      lead={text.authorityLead}
      actions={
        authority === null ? null : (
          <>
            {awaiting && may(me.permissions, "installAuthorityCertificate") ? (
              <Button variant="primary" label={text.installAuthorityCertificate} onClick={() => setOpen("install")} />
            ) : null}
            {active && may(me.permissions, "signIntermediate") ? (
              <Button
                variant="primary"
                label={text.signIntermediate}
                icon={<Icon icon={Plus} />}
                onClick={() => setOpen("sign")}
              />
            ) : null}
            {may(me.permissions, "removeCertificateAuthority") ? (
              <Button variant="destructive" label={text.removeAuthority} onClick={() => setOpen("remove")} />
            ) : null}
          </>
        )
      }
    >
      {authority === null ? (
        <Card>
          <EmptyState
            title={text.noAuthority}
            description={text.noAuthorityHint}
            actions={
              may(me.permissions, "createCertificateAuthority") ? (
                <Button variant="primary" label={text.createAuthority} onClick={() => setOpen("create")} />
              ) : undefined
            }
          />
        </Card>
      ) : (
        <AuthorityCard authority={authority} text={text} />
      )}

      {awaiting && authority.certificateSigningRequest !== null ? (
        <Card>
          <VStack gap={3}>
            <Heading level={2}>{text.authorityAwaiting}</Heading>
            <Text color="secondary">{text.authorityAwaitingLead}</Text>
            <Pem
              label={text.authorityRequestLabel}
              value={authority.certificateSigningRequest}
              copyLabel={text.copyRequest}
              text={text}
            />
          </VStack>
        </Card>
      ) : null}

      {active ? (
        <Intermediates key={turn} client={client} text={text} onChoose={setChosen} />
      ) : null}

      {open === "create" ? (
        <CreateForm
          text={text}
          onClose={close}
          submit={async (asked) => {
            await client.createCertificateAuthority(asked);
            close();
            say(text.authorityCreated);
            again();
          }}
        />
      ) : null}
      {open === "install" ? (
        <InstallForm
          tenant={tenant}
          text={text}
          onClose={close}
          submit={async (certificate, chain) => {
            await client.installAuthorityCertificate(certificate, chain);
            close();
            say(text.authorityCertificateInstalled);
            again();
          }}
        />
      ) : null}
      {open === "remove" && authority !== null ? (
        <Confirm
          action="removeCertificateAuthority"
          title={text.removeAuthorityTitle}
          confirmLabel={text.removeAuthorityConfirm}
          typed={authority.commonName}
          text={text}
          onClose={close}
          onConfirm={async () => {
            await client.removeCertificateAuthority();
            close();
            say(text.authorityRemoved);
            again();
          }}
        >
          <ul className="console-facts">
            <Consequence what={text.removeAuthorityDomains} value={text.removeAuthorityDomainsValue} />
            <Consequence what={text.removeAuthorityWorkloads} value={text.removeAuthorityWorkloadsValue} />
          </ul>
        </Confirm>
      ) : null}
      {open === "sign" && authority !== null ? (
        <SignForm
          bound={authority.intermediateLifetimeDays}
          text={text}
          onClose={close}
          submit={async (request, lifetimeDays) => {
            const signed = await client.signIntermediate(request, lifetimeDays);
            close();
            say(text.intermediateSigned);
            refreshIntermediates();
            setChosen(signed.id);
          }}
        />
      ) : null}
      {chosen !== null ? (
        <IntermediateDialog
          id={chosen}
          client={client}
          mayWithdraw={may(me.permissions, "withdrawIntermediate")}
          text={text}
          onClose={() => setChosen(null)}
          onWithdrawn={() => {
            setChosen(null);
            say(text.intermediateWithdrawn);
            refreshIntermediates();
          }}
        />
      ) : null}
    </Page>
  );
}

/** What the authority is: its kind and state, trust domains, key, certificate and constraints. */
function AuthorityCard({ authority, text }: { authority: CertificateAuthority; text: Messages }) {
  return (
    <Card>
      <VStack gap={3}>
        <HStack justify="between" vAlign="center" wrap="wrap" gap={2}>
          <Heading level={2}>{authority.commonName}</Heading>
          <HStack gap={2}>
            {authority.forDevelopment ? <Badge variant="warning" label={text.authorityForDevelopment} /> : null}
            <Badge
              variant={authority.state === "active" ? "success" : "warning"}
              label={named(text.authorityStates, authority.state)}
            />
          </HStack>
        </HStack>
        <MetadataList>
          <MetadataListItem label={text.identifierLabel}>
            <Identifier value={authority.id} whole text={text} />
          </MetadataListItem>
          <MetadataListItem label={text.authorityKindLabelShown}>{named(text.authorityKinds, authority.kind)}</MetadataListItem>
          <MetadataListItem label={text.authorityTrustDomainsLabel}>
            <span className="console-mono">{authority.trustDomains.join(", ")}</span>
          </MetadataListItem>
          <MetadataListItem label={text.authorityKeyLabel}>
            {text.authorityKeyValue(authority.key.algorithm, authority.key.provider)}
          </MetadataListItem>
          {authority.lifetimeDays !== null ? (
            <MetadataListItem label={text.authorityLifetimeLabel}>{String(authority.lifetimeDays)}</MetadataListItem>
          ) : null}
          <MetadataListItem label={text.authorityIntermediateLifetimeLabel}>
            {text.intermediateLifetimeValue(authority.intermediateLifetimeDays)}
          </MetadataListItem>
          {authority.notBefore !== null && authority.notAfter !== null ? (
            <MetadataListItem label={text.authorityValidityLabel}>
              {text.validity(moment(authority.notBefore, text), moment(authority.notAfter, text))}
            </MetadataListItem>
          ) : null}
          {authority.serialNumber !== null ? (
            <MetadataListItem label={text.authoritySerialLabel}>
              <span className="console-mono console-wrap">{authority.serialNumber}</span>
            </MetadataListItem>
          ) : null}
          {authority.certificateSha256 !== null ? (
            <MetadataListItem label={text.authorityFingerprintLabel}>
              <span className="console-mono console-wrap">{authority.certificateSha256}</span>
            </MetadataListItem>
          ) : null}
          {authority.bundleEndpoint !== null ? (
            <MetadataListItem label={text.authorityBundleLabel}>
              <span className="console-mono console-wrap">{authority.bundleEndpoint}</span>
            </MetadataListItem>
          ) : null}
          <MetadataListItem label={text.authorityConstraintsLabel}>
            <VStack gap={0}>
              <Text>
                {authority.uriConstraints ? text.permittedUris(authority.permittedUris.join(", ")) : text.noUriConstraints}
              </Text>
              <Text>{text.permittedDnsNames(authority.permittedDnsNames.join(", "))}</Text>
              {authority.excludedIpRanges.length > 0 ? (
                <Text>{text.excludedIpRanges(authority.excludedIpRanges.join(", "))}</Text>
              ) : null}
            </VStack>
          </MetadataListItem>
          <MetadataListItem label={text.created}>{moment(authority.createdAt, text)}</MetadataListItem>
        </MetadataList>
        {authority.certificate !== null ? (
          <Pem
            label={text.authorityCertificateLabel}
            value={authority.certificate}
            copyLabel={text.copyCertificate}
            text={text}
          />
        ) : null}
        {authority.chain.length > 0 ? (
          <Pem
            label={text.authorityChainLabel}
            value={authority.chain.join("\n")}
            copyLabel={text.copyChain}
            text={text}
          />
        ) : null}
      </VStack>
    </Card>
  );
}

/** The intermediates the authority signed, newest first, a page at a time. */
function Intermediates({
  client,
  text,
  onChoose,
}: {
  client: ScreenProps["client"];
  text: Messages;
  onChoose: (id: string) => void;
}) {
  const [loading, again, replace] = useLoaded<Paged<Intermediate>>(useCallback(() => client.listIntermediates(), [client]));
  const [more, setMore] = useState<{ busy: boolean; failure: Failure | null }>({ busy: false, failure: null });

  async function loadMore(shown: Paged<Intermediate>) {
    if (more.busy || shown.nextCursor === null) {
      return;
    }
    setMore({ busy: true, failure: null });
    try {
      const next = await client.listIntermediates(shown.nextCursor);
      replace({ items: [...shown.items, ...next.items], nextCursor: next.nextCursor });
      setMore({ busy: false, failure: null });
    } catch (thrown) {
      setMore({ busy: false, failure: asFailure(thrown) });
    }
  }

  return (
    <section>
      <Card>
        <VStack gap={3}>
          <VStack gap={1}>
            <Heading level={2}>{text.intermediatesTitle}</Heading>
            <Text type="supporting" color="secondary">
              {text.intermediatesLead}
            </Text>
          </VStack>
          {loading.state === "loading" ? <Waiting text={text} /> : null}
          {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
          {loading.state === "loaded" ? (
            <VStack gap={3}>
              <Table<{ id: string; intermediate: Intermediate }>
                data={loading.value.items.map((intermediate) => ({ id: intermediate.id, intermediate }))}
                idKey="id"
                hasHover
                emptyState={<EmptyState title={text.noIntermediates} description={text.noIntermediatesHint} isCompact />}
                columns={[
                  {
                    key: "subject",
                    header: text.columnSubject,
                    renderCell: ({ intermediate }) => (
                      <Link
                        href="#"
                        onClick={(event) => {
                          event.preventDefault();
                          onChoose(intermediate.id);
                        }}
                      >
                        <span className="console-mono">{intermediate.subject}</span>
                      </Link>
                    ),
                  },
                  {
                    key: "state",
                    header: text.columnStatus,
                    renderCell: ({ intermediate }) => (
                      <Badge
                        variant={intermediate.state === "active" ? "success" : "neutral"}
                        label={named(text.intermediateStates, intermediate.state)}
                      />
                    ),
                  },
                  {
                    key: "validity",
                    header: text.columnValidity,
                    renderCell: ({ intermediate }) => <Text>{moment(intermediate.notAfter, text)}</Text>,
                  },
                  {
                    key: "signed",
                    header: text.columnSigned,
                    renderCell: ({ intermediate }) => <Text color="secondary">{moment(intermediate.signedAt, text)}</Text>,
                  },
                ]}
              />
              {more.failure !== null ? <Failed failure={more.failure} text={text} /> : null}
              {loading.value.nextCursor !== null ? (
                <HStack justify="center">
                  <Button label={text.loadMore} isLoading={more.busy} onClick={() => void loadMore(loading.value)} />
                </HStack>
              ) : null}
            </VStack>
          ) : null}
        </VStack>
      </Card>
    </section>
  );
}

/** One intermediate, read whole with its tag, and the confirmation that withdraws it. */
function IntermediateDialog({
  id,
  client,
  mayWithdraw,
  text,
  onClose,
  onWithdrawn,
}: {
  id: string;
  client: ScreenProps["client"];
  mayWithdraw: boolean;
  text: Messages;
  onClose: () => void;
  onWithdrawn: () => void;
}) {
  const [loading, again] = useLoaded<Intermediate>(useCallback(() => client.getIntermediate(id), [client, id]));
  const [withdrawing, setWithdrawing] = useState(false);
  const [reason, setReason] = useState("");

  if (withdrawing && loading.state === "loaded") {
    const shown = loading.value;
    const length = reason.trim().length;
    return (
      <Confirm
        action="withdrawIntermediate"
        title={text.withdrawIntermediateTitle}
        confirmLabel={text.withdrawIntermediateConfirm}
        typed={shown.subject}
        ready={length >= 1 && length <= 200}
        text={text}
        onClose={() => setWithdrawing(false)}
        onConfirm={async () => {
          await client.withdrawIntermediate(shown.id, reason);
          onWithdrawn();
        }}
      >
        <ul className="console-facts">
          <Consequence what={text.withdrawIntermediateSameKey} value={text.withdrawIntermediateSameKeyValue} />
          <Consequence what={text.withdrawIntermediateWorkloads} value={text.withdrawIntermediateWorkloadsValue} />
        </ul>
        <Banner status="warning" title={text.withdrawIntermediateForGood} />
        <TextInput
          label={text.reasonLabel}
          description={text.revokeReasonHint}
          value={reason}
          onChange={setReason}
          autoComplete="off"
          width="100%"
        />
      </Confirm>
    );
  }

  return (
    <Dialog onOpenChange={onClose} width={720} purpose="form">
      <DialogHeader title={loading.state === "loaded" ? loading.value.subject : text.intermediateTitle} />
      <VStack gap={4} padding={4}>
        {loading.state === "loading" ? <Waiting text={text} /> : null}
        {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
        {loading.state === "loaded" ? <IntermediateWhole intermediate={loading.value} text={text} /> : null}
        <HStack gap={2} justify="end">
          {loading.state === "loaded" && loading.value.state === "active" && mayWithdraw ? (
            <Button variant="destructive" label={text.withdrawIntermediate} onClick={() => setWithdrawing(true)} />
          ) : null}
          <Button label={text.closeShown} onClick={onClose} />
        </HStack>
      </VStack>
    </Dialog>
  );
}

function IntermediateWhole({ intermediate, text }: { intermediate: Intermediate; text: Messages }) {
  const names = [...intermediate.uris, ...intermediate.dnsNames];
  return (
    <VStack gap={3}>
      <MetadataList>
        <MetadataListItem label={text.identifierLabel}>
          <Identifier value={intermediate.id} whole text={text} />
        </MetadataListItem>
        <MetadataListItem label={text.columnStatus}>{named(text.intermediateStates, intermediate.state)}</MetadataListItem>
        {intermediate.withdrawnAt !== null ? (
          <MetadataListItem label={text.intermediateWithdrawnLabel}>
            {text.intermediateWithdrawnValue(moment(intermediate.withdrawnAt, text), intermediate.withdrawalReason ?? "")}
          </MetadataListItem>
        ) : null}
        <MetadataListItem label={text.intermediateNamesLabel}>
          <span className="console-mono console-wrap">{names.join(", ")}</span>
        </MetadataListItem>
        <MetadataListItem label={text.authorityConstraintsLabel}>
          <VStack gap={0}>
            <Text>{text.permittedDnsNames(intermediate.permittedDnsNames.join(", "))}</Text>
            {intermediate.excludedDnsNames.length > 0 ? (
              <Text>{text.excludedDnsNames(intermediate.excludedDnsNames.join(", "))}</Text>
            ) : null}
            {intermediate.excludedIpRanges.length > 0 ? (
              <Text>{text.excludedIpRanges(intermediate.excludedIpRanges.join(", "))}</Text>
            ) : null}
          </VStack>
        </MetadataListItem>
        <MetadataListItem label={text.authorityValidityLabel}>
          {text.validity(moment(intermediate.notBefore, text), moment(intermediate.notAfter, text))}
        </MetadataListItem>
        <MetadataListItem label={text.authoritySerialLabel}>
          <span className="console-mono console-wrap">{intermediate.serialNumber}</span>
        </MetadataListItem>
        <MetadataListItem label={text.authorityFingerprintLabel}>
          <span className="console-mono console-wrap">{intermediate.certificateSha256}</span>
        </MetadataListItem>
        <MetadataListItem label={text.intermediatePublicKeyLabel}>
          <span className="console-mono console-wrap">{intermediate.publicKeySha256}</span>
        </MetadataListItem>
        <MetadataListItem label={text.columnSigned}>{moment(intermediate.signedAt, text)}</MetadataListItem>
      </MetadataList>
      <Pem label={text.authorityCertificateLabel} value={intermediate.certificate} copyLabel={text.copyCertificate} text={text} />
      {intermediate.chain.length > 0 ? (
        <Pem
          label={text.intermediateChainLabel}
          value={intermediate.chain.join("\n")}
          copyLabel={text.copyChain}
          text={text}
        />
      ) : null}
    </VStack>
  );
}

function CreateForm({
  text,
  onClose,
  submit,
}: {
  text: Messages;
  onClose: () => void;
  submit: (asked: NewAuthority) => Promise<void>;
}) {
  const [kind, setKind] = useState<"root" | "intermediate">("root");
  const [domains, setDomains] = useState("");
  const [commonName, setCommonName] = useState("");
  const [lifetime, setLifetime] = useState("");
  const [intermediateLifetime, setIntermediateLifetime] = useState("");
  const [uriConstraints, setUriConstraints] = useState(true);
  const [dnsNames, setDnsNames] = useState("");
  const trustDomains = linesIn(domains);
  const additional = linesIn(dnsNames);
  const lifetimeDays = kind === "root" ? optionalWhole(lifetime) : null;
  const intermediateLifetimeDays = optionalWhole(intermediateLifetime);
  const ready =
    trustDomains.length >= 1 &&
    trustDomains.length <= 10 &&
    additional.length <= 10 &&
    commonName.trim().length <= 64 &&
    lifetimeDays !== undefined &&
    intermediateLifetimeDays !== undefined;
  return (
    <SettingsForm
      action="createCertificateAuthority"
      title={text.createAuthority}
      submitLabel={text.createAuthorityConfirm}
      ready={ready}
      onSubmit={() =>
        submit({
          kind,
          trustDomains,
          commonName: commonName.trim() === "" ? null : commonName.trim(),
          lifetimeDays: lifetimeDays ?? null,
          intermediateLifetimeDays: intermediateLifetimeDays ?? null,
          uriConstraints,
          additionalDnsNames: additional,
        })
      }
      onClose={onClose}
      text={text}
    >
      <Selector
        label={text.authorityKindLabel}
        description={named(text.authorityKindHints, kind)}
        value={kind}
        onChange={(value) => setKind(value === "intermediate" ? "intermediate" : "root")}
        options={(["root", "intermediate"] as const).map((value) => ({ value, label: named(text.authorityKinds, value) }))}
      />
      <TextArea
        label={text.authorityTrustDomainsLabel}
        description={text.authorityTrustDomainsHint}
        value={domains}
        onChange={setDomains}
        rows={3}
        width="100%"
      />
      <TextInput
        label={`${text.authorityCommonNameLabel} (${text.optional})`}
        description={text.authorityCommonNameHint}
        value={commonName}
        onChange={setCommonName}
        autoComplete="off"
        width="100%"
      />
      {kind === "root" ? (
        <TextInput
          label={`${text.authorityLifetimeLabel} (${text.optional})`}
          description={text.authorityLifetimeHint}
          value={lifetime}
          onChange={setLifetime}
          autoComplete="off"
          width="50%"
        />
      ) : null}
      <TextInput
        label={`${text.authorityIntermediateLifetimeLabel} (${text.optional})`}
        description={text.authorityIntermediateLifetimeHint}
        value={intermediateLifetime}
        onChange={setIntermediateLifetime}
        autoComplete="off"
        width="50%"
      />
      <Switch
        label={text.authorityUriConstraintsLabel}
        description={text.authorityUriConstraintsHint}
        value={uriConstraints}
        onChange={setUriConstraints}
      />
      <TextArea
        label={`${text.authorityDnsNamesLabel} (${text.optional})`}
        description={text.authorityDnsNamesHint}
        value={dnsNames}
        onChange={setDnsNames}
        rows={2}
        width="100%"
      />
      {uriConstraints ? null : <Banner status="warning" title={text.authorityUnconstrainedWarning} />}
      <Text color="secondary">{kind === "root" ? text.authorityCreateRoot : text.authorityCreateIntermediate}</Text>
    </SettingsForm>
  );
}

function InstallForm({
  tenant,
  text,
  onClose,
  submit,
}: {
  tenant: string;
  text: Messages;
  onClose: () => void;
  submit: (certificate: string, chain: string[]) => Promise<void>;
}) {
  const [certificate, setCertificate] = useState("");
  const [chain, setChain] = useState("");
  return (
    <SettingsForm
      action="installAuthorityCertificate"
      title={text.installAuthorityCertificate}
      lead={text.installAuthorityCertificateLead}
      submitLabel={text.installAuthorityCertificateConfirm}
      typed={tenant}
      ready={certificate.trim() !== ""}
      onSubmit={() => submit(certificate, certificatesIn(chain))}
      onClose={onClose}
      text={text}
    >
      <TextArea
        label={text.authorityCertificateLabel}
        description={text.authorityCertificateHint}
        value={certificate}
        onChange={setCertificate}
        rows={6}
        width="100%"
      />
      <TextArea
        label={`${text.authorityChainLabel} (${text.optional})`}
        description={text.authorityChainHint}
        value={chain}
        onChange={setChain}
        rows={4}
        width="100%"
      />
    </SettingsForm>
  );
}

function SignForm({
  bound,
  text,
  onClose,
  submit,
}: {
  bound: number;
  text: Messages;
  onClose: () => void;
  submit: (request: string, lifetimeDays: number | null) => Promise<void>;
}) {
  const [request, setRequest] = useState("");
  const [lifetime, setLifetime] = useState("");
  const lifetimeDays = optionalWhole(lifetime);
  return (
    <SettingsForm
      action="signIntermediate"
      title={text.signIntermediate}
      submitLabel={text.signIntermediateConfirm}
      ready={request.trim() !== "" && lifetimeDays !== undefined}
      onSubmit={() => submit(request, lifetimeDays ?? null)}
      onClose={onClose}
      text={text}
    >
      <TextArea
        label={text.intermediateRequestLabel}
        description={text.intermediateRequestHint}
        value={request}
        onChange={setRequest}
        rows={6}
        width="100%"
      />
      <TextInput
        label={`${text.intermediateLifetimeLabel} (${text.optional})`}
        description={text.intermediateLifetimeHint(bound)}
        value={lifetime}
        onChange={setLifetime}
        autoComplete="off"
        width="50%"
      />
    </SettingsForm>
  );
}
