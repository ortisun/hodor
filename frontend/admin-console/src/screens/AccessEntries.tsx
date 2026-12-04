import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Table } from "@astryxdesign/core/Table";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { type FormEvent, useCallback, useState } from "react";
import { may } from "../actions";
import { isIdentifier } from "../address";
import type {
  AccessEntry,
  AccessEntryFilter,
  Client,
  DeclaredPermission,
  Failure,
  Me,
  Page as Paged,
  PrincipalKind,
  ResourceServer,
} from "../client";
import { moment, named, type Messages } from "../messages";
import { Confirm, Consequence } from "../parts/Confirm";
import { asFailure, Failed, useLoaded, Waiting } from "../parts/Loaded";
import { SettingsForm } from "../parts/SettingsForm";
import { Section } from "./ResourceServerSection";

const KINDS: PrincipalKind[] = ["user", "client", "group"];
const ANY: AccessEntryFilter = { resourceKind: null, resourceId: null, principal: null };

interface Props {
  server: ResourceServer;
  client: Client;
  me: Me;
  text: Messages;
  say: (message: string) => void;
}

/** A principal's kind and identifier, as typed in a form. */
function PrincipalFields({
  kind,
  setKind,
  id,
  setId,
  text,
}: {
  kind: PrincipalKind;
  setKind: (kind: PrincipalKind) => void;
  id: string;
  setId: (id: string) => void;
  text: Messages;
}) {
  return (
    <>
      <RadioList label={text.principalKindLabel} value={kind} onChange={(value) => setKind(value as PrincipalKind)} size="sm">
        {KINDS.map((value) => (
          <RadioListItem key={value} value={value} label={named(text.principalKinds, value)} />
        ))}
      </RadioList>
      <TextInput
        label={text.principalIdentifierLabel}
        value={id}
        onChange={setId}
        autoComplete="off"
        autoCapitalize="none"
        hasSpellCheck={false}
        width="100%"
      />
      {id.trim() !== "" && !isIdentifier(id.trim()) ? (
        <Banner status="error" title={text.notAnIdentifier} role="alert" />
      ) : null}
    </>
  );
}

/**
 * The access control list of a resource server, oldest first, a page at a
 * time, narrowed by resource and by principal. An entry is read before it
 * is removed, so that the removal carries the tag of what was shown.
 */
export function AccessEntries({ server, client, me, text, say }: Props) {
  const [filter, setFilter] = useState<AccessEntryFilter>(ANY);
  const load = useCallback(() => client.listAccessEntries(server.id, filter), [client, server.id, filter]);
  const [loading, again, replace] = useLoaded<Paged<AccessEntry>>(load);
  const [more, setMore] = useState<{ busy: boolean; failure: Failure | null }>({ busy: false, failure: null });
  const [resource, setResource] = useState("");
  const [kind, setKind] = useState<PrincipalKind>("user");
  const [principal, setPrincipal] = useState("");
  const [granting, setGranting] = useState(false);
  const [removing, setRemoving] = useState<AccessEntry | null>(null);
  const [reading, setReading] = useState<{ id: string | null; failure: Failure | null }>({ id: null, failure: null });

  async function loadMore(shown: Paged<AccessEntry>) {
    if (more.busy || shown.nextCursor === null) {
      return;
    }
    setMore({ busy: true, failure: null });
    try {
      const next = await client.listAccessEntries(server.id, filter, shown.nextCursor);
      replace({ items: [...shown.items, ...next.items], nextCursor: next.nextCursor });
      setMore({ busy: false, failure: null });
    } catch (thrown) {
      setMore({ busy: false, failure: asFailure(thrown) });
    }
  }

  function narrow(event: FormEvent) {
    event.preventDefault();
    const id = principal.trim();
    if (id !== "" && !isIdentifier(id)) {
      return;
    }
    setFilter({
      resourceKind: null,
      resourceId: resource.trim() === "" ? null : resource.trim(),
      principal: id === "" ? null : { kind, id: id.toLowerCase() },
    });
  }

  async function remove(entry: AccessEntry) {
    setReading({ id: entry.id, failure: null });
    try {
      setRemoving(await client.getAccessEntry(entry.id));
      setReading({ id: null, failure: null });
    } catch (thrown) {
      setReading({ id: null, failure: asFailure(thrown) });
    }
  }

  return (
    <Section
      title={text.accessListTitle}
      actions={
        may(me.permissions, "grantAccess") ? (
          <Button label={text.grantAccess} onClick={() => setGranting(true)} />
        ) : undefined
      }
    >
      <form noValidate onSubmit={narrow}>
        <HStack gap={3} vAlign="end" wrap="wrap">
          <TextInput
            label={text.resourceIdentifierLabel}
            value={resource}
            onChange={setResource}
            autoComplete="off"
            autoCapitalize="none"
            hasSpellCheck={false}
          />
          <VStack gap={2}>
            <PrincipalFields kind={kind} setKind={setKind} id={principal} setId={setPrincipal} text={text} />
          </VStack>
          <Button type="submit" label={text.filterEntries} />
        </HStack>
      </form>
      {reading.failure !== null ? <Failed failure={reading.failure} text={text} /> : null}
      {loading.state === "loading" ? <Waiting text={text} /> : null}
      {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
      {loading.state === "loaded" ? (
        <VStack gap={4}>
          <Table<{ id: string; entry: AccessEntry }>
            data={loading.value.items.map((entry) => ({ id: entry.id, entry }))}
            idKey="id"
            emptyState={<EmptyState title={text.noAccessEntries} description={text.noAccessEntriesHint} isCompact />}
            columns={[
              {
                key: "permission",
                header: text.columnPermission,
                renderCell: ({ entry }) => <span className="console-mono">{entry.permission}</span>,
              },
              {
                key: "resource",
                header: text.columnResource,
                renderCell: ({ entry }) => <span className="console-mono">{entry.resourceId}</span>,
              },
              {
                key: "principal",
                header: text.columnPrincipal,
                renderCell: ({ entry }) => (
                  <span className="console-mono">
                    {text.principalShown(named(text.principalKinds, entry.principal.kind), entry.principal.id)}
                  </span>
                ),
              },
              { key: "granted", header: text.columnWhen, renderCell: ({ entry }) => moment(entry.grantedAt, text) },
              {
                key: "remove",
                header: "",
                align: "end",
                renderCell: ({ entry }) =>
                  may(me.permissions, "removeAccessEntry") ? (
                    <Button
                      size="sm"
                      label={text.remove}
                      isLoading={reading.id === entry.id}
                      onClick={() => void remove(entry)}
                    />
                  ) : null,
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

      {granting ? (
        <GrantForm
          server={server}
          client={client}
          text={text}
          onClose={() => setGranting(false)}
          onDone={(entry) => {
            setGranting(false);
            say(text.accessGranted(entry.permission, entry.resourceId));
            again();
          }}
        />
      ) : null}

      {removing !== null ? (
        <Confirm
          action="removeAccessEntry"
          title={text.removeEntryTitle}
          confirmLabel={text.removeTheEntry}
          text={text}
          onClose={() => setRemoving(null)}
          onConfirm={async () => {
            await client.removeAccessEntry(removing.id);
            setRemoving(null);
            say(text.entryRemoved);
            again();
          }}
        >
          <ul className="console-facts">
            <Consequence what={text.columnPermission} value={removing.permission} />
            <Consequence what={text.columnResource} value={removing.resourceId} />
            <Consequence
              what={text.columnPrincipal}
              value={text.principalShown(named(text.principalKinds, removing.principal.kind), removing.principal.id)}
            />
            <Consequence what={text.removeEntryConsequence} value={text.removeEntryConsequenceValue} />
          </ul>
        </Confirm>
      ) : null}
    </Section>
  );
}

/** Lets one principal do what a permission the resource server declares says to one resource. */
function GrantForm({
  server,
  client,
  text,
  onDone,
  onClose,
}: {
  server: ResourceServer;
  client: Client;
  text: Messages;
  onDone: (entry: AccessEntry) => void;
  onClose: () => void;
}) {
  const load = useCallback(() => client.listPermissions(server.id), [client, server.id]);
  const [permissions, again] = useLoaded<DeclaredPermission[]>(load);
  const [chosen, setChosen] = useState<string | null>(null);
  const [resource, setResource] = useState("");
  const [kind, setKind] = useState<PrincipalKind>("user");
  const [id, setId] = useState("");
  const declared = permissions.state === "loaded" ? permissions.value : [];
  const permission = chosen ?? declared[0]?.name ?? null;

  return (
    <SettingsForm
      action="grantAccess"
      title={text.grantAccessTitle(server.audience)}
      submitLabel={text.grantAccess}
      ready={permission !== null && resource.trim() !== "" && isIdentifier(id.trim())}
      text={text}
      onClose={onClose}
      onSubmit={async () => {
        if (permission === null) {
          return;
        }
        onDone(
          await client.grantAccess(server.id, {
            permission,
            resourceId: resource,
            principal: { kind, id: id.trim().toLowerCase() },
          }),
        );
      }}
    >
      {permissions.state === "loading" ? <Waiting text={text} /> : null}
      {permissions.state === "failed" ? <Failed failure={permissions.failure} again={again} text={text} /> : null}
      {permissions.state === "loaded" && permission === null ? (
        <Banner status="info" title={text.noPermissionsHint} />
      ) : null}
      {permission !== null ? (
        <Selector
          label={text.permissionNameLabel}
          value={permission}
          onChange={setChosen}
          options={declared.map((candidate) => ({ value: candidate.name, label: candidate.name }))}
          width="100%"
        />
      ) : null}
      <TextInput
        label={text.resourceIdentifierLabel}
        value={resource}
        onChange={setResource}
        autoComplete="off"
        autoCapitalize="none"
        hasSpellCheck={false}
        width="100%"
      />
      <PrincipalFields kind={kind} setKind={setKind} id={id} setId={setId} text={text} />
    </SettingsForm>
  );
}
