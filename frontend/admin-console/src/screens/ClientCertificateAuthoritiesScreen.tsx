import { Button } from "@astryxdesign/core/Button";
import { DialogHeader } from "@astryxdesign/core/Dialog";
import { Dialog } from "../parts/Dialog";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { Plus } from "lucide-react";
import { useCallback, useState } from "react";
import { may } from "../actions";
import type { ClientCertificateAuthority } from "../client";
import { moment, type Messages } from "../messages";
import { Confirm, Consequence } from "../parts/Confirm";
import { Identifier } from "../parts/Identifier";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { SettingsForm } from "../parts/SettingsForm";
import { Pem } from "./CertificateAuthorityScreen";
import { Page, type ScreenProps } from "./shared";

type Row = { id: string; authority: ClientCertificateAuthority };

/**
 * The authorities whose certificates may authenticate a client of
 * `tls_client_auth` with a subject value, at most 20: added from a
 * certificate, each read whole with its tag, and removed with its name
 * typed. See docs/architecture/admin-console.md, "Authorities for client
 * certificates".
 */
export function ClientCertificateAuthoritiesScreen({ client, me, text, say }: ScreenProps) {
  const [loading, again] = useLoaded<ClientCertificateAuthority[]>(
    useCallback(() => client.listClientCertificateAuthorities(), [client]),
  );
  const [adding, setAdding] = useState(false);
  const [chosen, setChosen] = useState<string | null>(null);

  return (
    <Page
      title={text.clientCertificateAuthorities}
      lead={text.clientAuthoritiesLead}
      actions={
        may(me.permissions, "addClientCertificateAuthority") ? (
          <Button variant="primary" label={text.addClientAuthority} icon={<Icon icon={Plus} />} onClick={() => setAdding(true)} />
        ) : null
      }
    >
      {loading.state === "loading" ? <Waiting text={text} /> : null}
      {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
      {loading.state === "loaded" ? (
        <Table<Row>
          data={loading.value.map((authority) => ({ id: authority.id, authority }))}
          idKey="id"
          hasHover
          emptyState={<EmptyState title={text.noClientAuthorities} description={text.noClientAuthoritiesHint} isCompact />}
          columns={[
            {
              key: "name",
              header: text.columnName,
              renderCell: ({ authority }) => (
                <Link
                  href="#"
                  onClick={(event) => {
                    event.preventDefault();
                    setChosen(authority.id);
                  }}
                >
                  {authority.name}
                </Link>
              ),
            },
            {
              key: "subject",
              header: text.columnSubject,
              renderCell: ({ authority }) => <span className="console-mono console-wrap">{authority.subject}</span>,
            },
            {
              key: "issuer",
              header: text.columnIssuer,
              renderCell: ({ authority }) => <span className="console-mono console-wrap">{authority.issuer}</span>,
            },
            {
              key: "validity",
              header: text.authorityValidityLabel,
              renderCell: ({ authority }) => (
                <Text>{text.validity(moment(authority.notBefore, text), moment(authority.notAfter, text))}</Text>
              ),
            },
            {
              key: "fingerprint",
              header: text.columnFingerprint,
              renderCell: ({ authority }) => <Identifier value={authority.fingerprint} text={text} />,
            },
          ]}
        />
      ) : null}

      {adding ? (
        <AddForm
          text={text}
          onClose={() => setAdding(false)}
          submit={async (name, certificate) => {
            const added = await client.addClientCertificateAuthority(name, certificate);
            setAdding(false);
            say(text.clientAuthorityAdded(added.name));
            again();
          }}
        />
      ) : null}
      {chosen !== null ? (
        <AuthorityDialog
          id={chosen}
          client={client}
          mayRemove={may(me.permissions, "removeClientCertificateAuthority")}
          text={text}
          onClose={() => setChosen(null)}
          onRemoved={(name) => {
            setChosen(null);
            say(text.clientAuthorityRemoved(name));
            again();
          }}
        />
      ) : null}
    </Page>
  );
}

function AddForm({
  text,
  onClose,
  submit,
}: {
  text: Messages;
  onClose: () => void;
  submit: (name: string, certificate: string) => Promise<void>;
}) {
  const [name, setName] = useState("");
  const [certificate, setCertificate] = useState("");
  const length = name.trim().length;
  return (
    <SettingsForm
      action="addClientCertificateAuthority"
      title={text.addClientAuthority}
      submitLabel={text.addClientAuthorityConfirm}
      ready={length >= 1 && length <= 200 && certificate.trim() !== ""}
      onSubmit={() => submit(name, certificate)}
      onClose={onClose}
      text={text}
    >
      <TextInput
        label={text.nameLabel}
        description={text.clientAuthorityNameHint}
        value={name}
        onChange={setName}
        autoComplete="off"
        width="100%"
      />
      <TextArea
        label={text.clientAuthorityCertificateLabel}
        description={text.clientAuthorityCertificateHint}
        value={certificate}
        onChange={setCertificate}
        rows={6}
        width="100%"
      />
      <Text color="secondary">{text.clientAuthorityAddLead}</Text>
    </SettingsForm>
  );
}

/** One authority, read whole with its tag, and the confirmation that removes it. */
function AuthorityDialog({
  id,
  client,
  mayRemove,
  text,
  onClose,
  onRemoved,
}: {
  id: string;
  client: ScreenProps["client"];
  mayRemove: boolean;
  text: Messages;
  onClose: () => void;
  onRemoved: (name: string) => void;
}) {
  const [loading, again] = useLoaded<ClientCertificateAuthority>(
    useCallback(() => client.getClientCertificateAuthority(id), [client, id]),
  );
  const [removing, setRemoving] = useState(false);

  if (removing && loading.state === "loaded") {
    const shown = loading.value;
    return (
      <Confirm
        action="removeClientCertificateAuthority"
        title={text.removeClientAuthorityTitle(shown.name)}
        confirmLabel={text.removeClientAuthorityConfirm}
        typed={shown.name}
        text={text}
        onClose={() => setRemoving(false)}
        onConfirm={async () => {
          await client.removeClientCertificateAuthority(shown.id);
          onRemoved(shown.name);
        }}
      >
        <ul className="console-facts">
          <Consequence what={text.removeClientAuthorityClients} value={text.removeClientAuthorityClientsValue} />
        </ul>
      </Confirm>
    );
  }

  return (
    <Dialog onOpenChange={onClose} width={720} purpose="form">
      <DialogHeader title={loading.state === "loaded" ? loading.value.name : text.clientAuthorityTitle} />
      <VStack gap={4} padding={4}>
        {loading.state === "loading" ? <Waiting text={text} /> : null}
        {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
        {loading.state === "loaded" ? (
          <VStack gap={3}>
            <MetadataList>
              <MetadataListItem label={text.identifierLabel}>
                <Identifier value={loading.value.id} whole text={text} />
              </MetadataListItem>
              <MetadataListItem label={text.columnSubject}>
                <span className="console-mono console-wrap">{loading.value.subject}</span>
              </MetadataListItem>
              <MetadataListItem label={text.columnIssuer}>
                <span className="console-mono console-wrap">{loading.value.issuer}</span>
              </MetadataListItem>
              <MetadataListItem label={text.authorityValidityLabel}>
                {text.validity(moment(loading.value.notBefore, text), moment(loading.value.notAfter, text))}
              </MetadataListItem>
              <MetadataListItem label={text.authorityFingerprintLabel}>
                <span className="console-mono console-wrap">{loading.value.fingerprint}</span>
              </MetadataListItem>
              <MetadataListItem label={text.created}>{moment(loading.value.addedAt, text)}</MetadataListItem>
            </MetadataList>
            <Pem
              label={text.clientAuthorityCertificateLabel}
              value={loading.value.certificate}
              copyLabel={text.copyCertificate}
              text={text}
            />
          </VStack>
        ) : null}
        <HStack gap={2} justify="end">
          {loading.state === "loaded" && mayRemove ? (
            <Button variant="destructive" label={text.removeClientAuthority} onClick={() => setRemoving(true)} />
          ) : null}
          <Button label={text.closeShown} onClick={onClose} />
        </HStack>
      </VStack>
    </Dialog>
  );
}
