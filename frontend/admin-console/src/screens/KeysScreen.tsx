import { Badge, type BadgeVariant } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Selector } from "@astryxdesign/core/Selector";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import { may } from "../actions";
import { KEY_SETS, type KeySet, type KeyVersion } from "../client";
import { moment, named, type Messages } from "../messages";
import { Confirm } from "../parts/Confirm";
import { Identifier } from "../parts/Identifier";
import { Failed, type Loading, useLoaded, Waiting } from "../parts/Loaded";
import { SettingsForm } from "../parts/SettingsForm";
import { Page, type ScreenProps } from "./shared";

/** The algorithms a key set rotates to, the first the one the server chooses unless told. */
const ALGORITHMS: Record<"sig" | "enc", readonly string[]> = {
  sig: ["ES256", "RS256", "PS256", "EdDSA"],
  enc: ["RSA-OAEP-256", "ECDH-ES"],
};

const STATE_VARIANTS: Record<string, BadgeVariant> = {
  pending: "info",
  active: "success",
  retiring: "warning",
  retired: "neutral",
  revoked: "error",
};

type Open = { kind: "rotate"; set: "sig" | "enc" } | { kind: "revoke"; set: KeySet; version: KeyVersion } | null;

/** Whether a version may still be revoked: one revoked or retired already signs nothing. */
function revocable(version: KeyVersion): boolean {
  return version.state !== "revoked" && version.state !== "retired";
}

/** When a version was made, activated, started retiring and ended, as far as it went. */
function Times({ version, text }: { version: KeyVersion; text: Messages }) {
  const lines = [
    text.keyCreatedAt(moment(version.createdAt, text)),
    version.activatedAt === null ? null : text.keyActivatedAt(moment(version.activatedAt, text)),
    version.retiringAt === null ? null : text.keyRetiringAt(moment(version.retiringAt, text)),
    version.retireAfter === null || version.retiredAt !== null ? null : text.keyRetireAfter(moment(version.retireAfter, text)),
    version.retiredAt === null ? null : text.keyRetiredAt(moment(version.retiredAt, text)),
    version.revokedAt === null
      ? null
      : text.keyVersionRevokedAt(moment(version.revokedAt, text), version.revocationReason ?? ""),
  ].filter((line): line is string => line !== null);
  return (
    <VStack gap={0}>
      {lines.map((line) => (
        <Text key={line} type="supporting" color="secondary">
          {line}
        </Text>
      ))}
    </VStack>
  );
}

interface KeySetCardProps {
  set: KeySet;
  loading: Loading<KeyVersion[]>;
  again: () => void;
  onRotate?: () => void;
  onRevoke?: (version: KeyVersion) => void;
  text: Messages;
}

/** One key set: its versions, newest first, with what may be done to them. */
function KeySetCard({ set, loading, again, onRotate, onRevoke, text }: KeySetCardProps) {
  const title = named(text.keySets, set);
  return (
    <section>
      <Card>
        <VStack gap={3}>
          <HStack justify="between" vAlign="center" wrap="wrap" gap={3}>
            <VStack gap={1}>
              <Heading level={2}>{title}</Heading>
              <Text type="supporting" color="secondary">
                {named(text.keySetLeads, set)}
              </Text>
            </VStack>
            {onRotate !== undefined && loading.state === "loaded" ? (
              <Button label={text.rotateKeySet} onClick={onRotate} />
            ) : null}
          </HStack>
          {loading.state === "loading" ? <Waiting text={text} /> : null}
          {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
          {loading.state === "loaded" ? (
            <Table<{ id: string; version: KeyVersion }>
              data={loading.value.map((version) => ({ id: version.id, version }))}
              idKey="id"
              emptyState={<EmptyState title={text.noKeyVersions} description={text.noKeyVersionsHint} isCompact />}
              columns={[
                {
                  key: "id",
                  header: text.columnKeyIdentifier,
                  renderCell: ({ version }) => <Identifier value={version.id} text={text} />,
                },
                { key: "algorithm", header: text.columnAlgorithm, renderCell: ({ version }) => <Text>{version.algorithm}</Text> },
                {
                  key: "state",
                  header: text.columnKeyState,
                  renderCell: ({ version }) => (
                    <Badge variant={STATE_VARIANTS[version.state] ?? "neutral"} label={named(text.keyStates, version.state)} />
                  ),
                },
                { key: "provider", header: text.columnKeyProvider, renderCell: ({ version }) => <Text>{version.provider}</Text> },
                { key: "times", header: text.columnKeyTimes, renderCell: ({ version }) => <Times version={version} text={text} /> },
                {
                  key: "actions",
                  header: "",
                  renderCell: ({ version }) =>
                    onRevoke !== undefined && revocable(version) ? (
                      <Button size="sm" variant="destructive" label={text.revokeKeyVersion} onClick={() => onRevoke(version)} />
                    ) : null,
                },
              ]}
            />
          ) : null}
        </VStack>
      </Card>
    </section>
  );
}

/**
 * The tenant's keys: the signing, encryption and data key sets, each with
 * its versions and nothing of a key. A key set rotates by itself; the
 * screen rotates one at once, and revokes a version that must no longer
 * be trusted, each confirmed with the tenant's slug typed. See
 * docs/architecture/admin-console.md, "Signing keys".
 */
export function KeysScreen({ client, tenant, me, text, say }: ScreenProps) {
  const [sig, againSig] = useLoaded<KeyVersion[]>(useCallback(() => client.listKeyVersions("sig"), [client]));
  const [enc, againEnc] = useLoaded<KeyVersion[]>(useCallback(() => client.listKeyVersions("enc"), [client]));
  const [data, againData] = useLoaded<KeyVersion[]>(useCallback(() => client.listKeyVersions("data"), [client]));
  const loadings: Record<KeySet, [Loading<KeyVersion[]>, () => void]> = {
    sig: [sig, againSig],
    enc: [enc, againEnc],
    data: [data, againData],
  };
  const [open, setOpen] = useState<Open>(null);
  const close = () => setOpen(null);
  const mayRotate = may(me.permissions, "rotateKeySet");
  const mayRevoke = may(me.permissions, "revokeKeyVersion");

  return (
    <Page title={text.signingKeys} lead={text.keysLead}>
      {KEY_SETS.map((set) => {
        const [loading, again] = loadings[set];
        return (
          <KeySetCard
            key={set}
            set={set}
            loading={loading}
            again={again}
            onRotate={mayRotate && set !== "data" ? () => setOpen({ kind: "rotate", set }) : undefined}
            onRevoke={mayRevoke ? (version) => setOpen({ kind: "revoke", set, version }) : undefined}
            text={text}
          />
        );
      })}

      {open?.kind === "rotate" ? (
        <RotateForm
          set={open.set}
          tenant={tenant}
          text={text}
          onClose={close}
          submit={async (algorithm) => {
            const activated = await client.rotateKeySet(open.set, algorithm);
            close();
            loadings[open.set][1]();
            say(text.keySetRotated(activated.algorithm));
          }}
        />
      ) : null}
      {open?.kind === "revoke" ? (
        <RevokeConfirm
          set={open.set}
          version={open.version}
          tenant={tenant}
          text={text}
          onClose={close}
          revoke={async (reason) => {
            await client.revokeKeyVersion(open.set, open.version.id, reason);
            close();
            loadings[open.set][1]();
            say(text.keyVersionRevoked);
          }}
        />
      ) : null}
    </Page>
  );
}

function RotateForm({
  set,
  tenant,
  text,
  onClose,
  submit,
}: {
  set: "sig" | "enc";
  tenant: string;
  text: Messages;
  onClose: () => void;
  submit: (algorithm: string) => Promise<void>;
}) {
  const algorithms = ALGORITHMS[set];
  const [algorithm, setAlgorithm] = useState(algorithms[0] ?? "");
  return (
    <SettingsForm
      action="rotateKeySet"
      title={text.rotateKeySetTitle(named(text.keySets, set))}
      lead={text.rotateKeySetLead}
      submitLabel={text.rotateKeySetConfirm}
      typed={tenant}
      onSubmit={() => submit(algorithm)}
      onClose={onClose}
      text={text}
    >
      <Selector
        label={text.keyAlgorithmLabel}
        value={algorithm}
        onChange={setAlgorithm}
        options={algorithms.map((value) => ({ value, label: value }))}
      />
    </SettingsForm>
  );
}

function RevokeConfirm({
  set,
  version,
  tenant,
  text,
  onClose,
  revoke,
}: {
  set: KeySet;
  version: KeyVersion;
  tenant: string;
  text: Messages;
  onClose: () => void;
  revoke: (reason: string) => Promise<void>;
}) {
  const [reason, setReason] = useState("");
  const length = reason.trim().length;
  return (
    <Confirm
      action="revokeKeyVersion"
      title={text.revokeKeyVersionTitle}
      confirmLabel={text.revokeKeyVersionConfirm}
      typed={tenant}
      ready={length >= 1 && length <= 200}
      onConfirm={() => revoke(reason)}
      onClose={onClose}
      text={text}
    >
      <VStack gap={1}>
        <Text type="supporting" color="secondary">
          {named(text.keySets, set)} · {version.algorithm}
        </Text>
        <Identifier value={version.id} whole text={text} />
      </VStack>
      {set === "sig" ? <Text>{text.revokeKeyVersionLead}</Text> : null}
      {version.state === "active" ? <Banner status="warning" title={text.revokeActiveWarning} /> : null}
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
