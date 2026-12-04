import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { type KeyboardEvent, useLayoutEffect, useRef, useState } from "react";
import type { Client, PolicyFile, PolicyVersion } from "../client";
import type { Messages } from "../messages";
import { SettingsForm } from "../parts/SettingsForm";

interface Props {
  client: Client;
  /** The files it starts from: those of a version, or one empty file. */
  files: PolicyFile[];
  onDone: (drafted: PolicyVersion) => void;
  onClose: () => void;
  text: Messages;
}

/** One file of the editor, with a key of its own so that removing one keeps the others' fields. */
interface Edited extends PolicyFile {
  key: number;
}

/**
 * The policy editor: a text area per file, in a fixed-width font, without
 * spelling correction, where Tab inserts two spaces. Saving drafts the
 * tenant's next version from the files; nothing reaches a decision until
 * it is published with hodor-cli (docs/architecture/admin-console.md,
 * "The policy editor").
 */
export function PolicyEditor({ client, files, onDone, onClose, text }: Props) {
  const [edited, setEdited] = useState<Edited[]>(() =>
    (files.length === 0 ? [{ path: "", contents: "" }] : files).map((file, key) => ({ ...file, key })),
  );
  const next = useRef(edited.length);
  // Where the caret goes once a Tab's spaces are in the text.
  const caret = useRef<{ area: HTMLTextAreaElement; at: number } | null>(null);
  const ready = edited.every((file) => file.path.trim() !== "");

  useLayoutEffect(() => {
    if (caret.current !== null) {
      caret.current.area.setSelectionRange(caret.current.at, caret.current.at);
      caret.current = null;
    }
  });

  function change(key: number, changed: Partial<PolicyFile>) {
    setEdited((current) => current.map((file) => (file.key === key ? { ...file, ...changed } : file)));
  }

  function indent(key: number, event: KeyboardEvent<HTMLDivElement>) {
    const area = event.target;
    if (event.key !== "Tab" || event.shiftKey || !(area instanceof HTMLTextAreaElement)) {
      return;
    }
    event.preventDefault();
    const { selectionStart, selectionEnd, value } = area;
    caret.current = { area, at: selectionStart + 2 };
    change(key, { contents: `${value.slice(0, selectionStart)}  ${value.slice(selectionEnd)}` });
  }

  return (
    <SettingsForm
      action="draftPolicyVersion"
      title={text.draftVersion}
      lead={text.editorLead}
      submitLabel={text.saveDraft}
      ready={ready}
      width={880}
      onClose={onClose}
      text={text}
      onSubmit={async () => {
        onDone(await client.draftPolicyVersion(edited.map(({ path, contents }) => ({ path, contents }))));
      }}
    >
      {edited.map((file) => (
        <VStack key={file.key} gap={2}>
          <HStack gap={2} vAlign="end">
            <TextInput
              label={text.filePath}
              value={file.path}
              onChange={(path) => change(file.key, { path })}
              autoComplete="off"
              autoCapitalize="none"
              hasSpellCheck={false}
              width="100%"
            />
            {edited.length > 1 ? (
              <Button
                label={text.removeFile}
                onClick={() => setEdited((current) => current.filter((other) => other.key !== file.key))}
              />
            ) : null}
          </HStack>
          <div className="console-editor" onKeyDown={(event) => indent(file.key, event)}>
            <TextArea
              label={text.fileContents}
              description={text.fileContentsHint}
              value={file.contents}
              onChange={(contents) => change(file.key, { contents })}
              rows={14}
              hasSpellCheck={false}
              autoComplete="off"
              width="100%"
            />
          </div>
        </VStack>
      ))}
      <HStack>
        <Button
          label={text.addFile}
          onClick={() => {
            const key = next.current;
            next.current += 1;
            setEdited((current) => [...current, { key, path: "", contents: "" }]);
          }}
        />
      </HStack>
    </SettingsForm>
  );
}
