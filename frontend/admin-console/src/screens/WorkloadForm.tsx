import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { DialogHeader } from "@astryxdesign/core/Dialog";
import { Dialog } from "../parts/Dialog";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { X } from "lucide-react";
import { type FormEvent, useEffect, useState } from "react";
import type { Client, Workload, WorkloadKind, WorkloadSettings } from "../client";
import { describe, type Messages } from "../messages";
import { ChooseByName, type Chosen } from "../parts/ChooseByName";
import { Ladder } from "../parts/Confirm";
import { shortened } from "../parts/Identifier";
import { asFailure } from "../parts/Loaded";
import { nameOf } from "./UsersScreen";

/** The lines of a field, each trimmed, the empty ones left out. */
export function linesOf(typed: string): string[] {
  return typed
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "");
}

interface Props {
  kind: WorkloadKind;
  /** The workload being changed; `null` to create one. */
  current: Workload | null;
  /** Searches the tenant's users, and names the owners a workload has. */
  client: Client;
  /** Whether the person may read users: the owners it has are named, and otherwise shown by identifier. */
  mayReadUsers: boolean;
  submit: (settings: WorkloadSettings) => Promise<Workload>;
  onDone: (saved: Workload) => void;
  onClose: () => void;
  text: Messages;
}

/**
 * The form of a service account or an agent: its name and its owners,
 * each chosen by name (docs/architecture/admin-console.md, "Choosing by
 * name"). Creating is level 0; changing says, before its button, that its
 * clients, keys and roles stay as they are.
 */
export function WorkloadForm({ kind, current, client, mayReadUsers, submit, onDone, onClose, text }: Props) {
  const [name, setName] = useState(current?.name ?? "");
  const [owners, setOwners] = useState<Chosen[]>(
    current?.owners.map((owner) => ({ id: owner, label: shortened(owner) })) ?? [],
  );
  // The field that adds an owner starts empty again after each one chosen.
  const [adding, setAdding] = useState(0);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const listed = owners.map((owner) => owner.id);
  const filled = name.trim() !== "" && listed.length > 0;

  // The owners it has are named once the server says who they are.
  useEffect(() => {
    if (!mayReadUsers || current === null) {
      return;
    }
    let open = true;
    for (const owner of current.owners) {
      client.getUser(owner).then(
        (user) => {
          if (open) {
            setOwners((now) => now.map((one) => (one.id === owner ? { id: owner, label: nameOf(user, text) } : one)));
          }
        },
        () => {
          // Without its name, the owner stays shown by identifier.
        },
      );
    }
    return () => {
      open = false;
    };
  }, [client, current, mayReadUsers, text]);

  function choose(chosen: Chosen | null) {
    if (chosen !== null && !owners.some((owner) => owner.id === chosen.id)) {
      setOwners([...owners, chosen]);
    }
    setAdding((count) => count + 1);
  }
  const action = current === null ? "createWorkload" : "changeWorkload";
  const title =
    current === null ? ofKind(kind, text.createWorkloadTitle) : text.changeWorkloadTitle(current.name);

  async function send(event: FormEvent) {
    event.preventDefault();
    if (busy || !filled) {
      return;
    }
    setBusy(true);
    setMessage(null);
    try {
      onDone(await submit({ name, owners: listed }));
    } catch (thrown) {
      setMessage(describe(asFailure(thrown), text));
      setBusy(false);
    }
  }

  return (
    <Dialog onOpenChange={onClose} width={560} purpose="form">
      <DialogHeader title={title} subtitle={<Ladder action={action} text={text} />} />
      <form noValidate onSubmit={(event) => void send(event)}>
        <VStack gap={4} padding={4}>
          {message !== null ? <Banner status="error" title={message} role="alert" /> : null}
          <TextInput
            label={text.nameLabel}
            value={name}
            onChange={setName}
            autoComplete="off"
            hasAutoFocus
            width="100%"
          />
          <VStack gap={1}>
            <Text>{text.ownersChosen}</Text>
            {owners.length === 0 ? <Text color="secondary">{text.noOwnersChosen}</Text> : null}
            <ul className="console-facts">
              {owners.map((owner) => (
                <li key={owner.id} className="console-fact">
                  <span>{owner.label}</span>
                  <IconButton
                    variant="ghost"
                    size="sm"
                    label={text.removeOwner(owner.label)}
                    icon={<Icon icon={X} />}
                    onClick={() => setOwners(owners.filter((one) => one.id !== owner.id))}
                  />
                </li>
              ))}
            </ul>
          </VStack>
          <ChooseByName
            key={adding}
            kind="user"
            client={client}
            label={text.ownerChoiceLabel}
            value={null}
            onChange={choose}
            text={text}
          />
          {current !== null ? <Text color="secondary">{text.workloadKept(current.name)}</Text> : null}
          <HStack gap={2} justify="end">
            <Button label={text.cancel} onClick={onClose} />
            <Button
              type="submit"
              variant="primary"
              label={current === null ? ofKind(kind, text.createWorkload) : text.saveWorkload}
              isDisabled={!filled}
              isLoading={busy}
            />
          </HStack>
        </VStack>
      </form>
    </Dialog>
  );
}

/** The copy of one kind of workload, from a pair of both. */
export function ofKind<T>(kind: WorkloadKind, pair: { service_account: T; agent: T }): T {
  return pair[kind];
}
