import { Button } from "@astryxdesign/core/Button";
import { DialogHeader } from "@astryxdesign/core/Dialog";
import { Dialog } from "./Dialog";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { type FormEvent, type ReactNode, useState } from "react";
import { ACTIONS, type ActionName } from "../actions";
import type { Failure } from "../client";
import type { Messages } from "../messages";
import { Ladder } from "./Confirm";
import { FormFailure } from "./FormFailure";
import { asFailure } from "./Loaded";

interface Props {
  /** The action, as the catalog names it: its level decides what the form asks before it saves. */
  action: ActionName;
  title: string;
  lead?: ReactNode;
  /** The button that saves, a verb that names the result. */
  submitLabel: string;
  /** At level 2 and above: the name the person types before saving, such as the tenant's slug. */
  typed?: string;
  /** Whether what the form asks for has been given. */
  ready?: boolean;
  /** Saves. A failure it throws is shown in the form, which stays open with what was typed. */
  onSubmit: () => Promise<void>;
  /** Shows the latest when the change was refused because someone changed it since it was read. */
  onLatest?: () => void;
  onClose: () => void;
  text: Messages;
  /** The fields. */
  children: ReactNode;
  width?: number;
}

/**
 * The form of a set of settings, or of one entry of a list: a dialog with
 * its level, its fields, why a change was refused, and a button that
 * saves. At level 2 and above it asks for a name to be typed first, as a
 * confirmation does (docs/design/design-system.md, section 6.2). Every
 * form of the console that changes settings uses it; see
 * docs/architecture/admin-console.md, "How a screen is built".
 */
export function SettingsForm({
  action,
  title,
  lead,
  submitLabel,
  typed,
  ready = true,
  onSubmit,
  onLatest,
  onClose,
  text,
  children,
  width = 600,
}: Props) {
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);
  const [name, setName] = useState("");
  const mustType = ACTIONS[action].level >= 2 && typed !== undefined;
  const allowed = ready && (!mustType || name.trim() === typed);

  async function send(event: FormEvent) {
    event.preventDefault();
    if (busy || !allowed) {
      return;
    }
    setBusy(true);
    setFailure(null);
    try {
      await onSubmit();
    } catch (thrown) {
      setFailure(asFailure(thrown));
    } finally {
      // A form that stays open after saving, or that refused before sending, may be used again.
      setBusy(false);
    }
  }

  return (
    <Dialog onOpenChange={onClose} width={width} purpose="form">
      <DialogHeader title={title} subtitle={<Ladder action={action} typed={mustType} text={text} />} />
      <form noValidate onSubmit={(event) => void send(event)}>
        <VStack gap={4} padding={4}>
          <FormFailure failure={failure} onLatest={onLatest} text={text} />
          {lead === undefined ? null : (
            <Text type="supporting" color="secondary">
              {lead}
            </Text>
          )}
          {children}
          {mustType ? (
            <TextInput
              label={text.typeToConfirm(typed)}
              value={name}
              onChange={setName}
              autoComplete="off"
              autoCapitalize="none"
              hasSpellCheck={false}
              width="100%"
            />
          ) : null}
          <HStack gap={2} justify="end">
            <Button label={text.cancel} onClick={onClose} />
            <Button type="submit" variant="primary" label={submitLabel} isDisabled={!allowed} isLoading={busy} />
          </HStack>
        </VStack>
      </form>
    </Dialog>
  );
}

/** Lines typed in a text area, without the empty ones. */
export function linesIn(typed: string): string[] {
  return typed
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "");
}

/** A whole number typed, or `null` when what was typed is not one. */
export function wholeIn(typed: string): number | null {
  const trimmed = typed.trim();
  return /^[0-9]+$/.test(trimmed) ? Number(trimmed) : null;
}
