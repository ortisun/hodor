import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { DialogHeader } from "@astryxdesign/core/Dialog";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { type FormEvent, useCallback, useState } from "react";
import { may } from "../actions";
import {
  type Client,
  Failure,
  type MessagePreview,
  type MessageSender,
  type MessageTemplate,
  type MessageTemplateVersion,
} from "../client";
import { moment, named, type Messages } from "../messages";
import { Confirm, Ladder } from "../parts/Confirm";
import { Dialog } from "../parts/Dialog";
import { FormFailure } from "../parts/FormFailure";
import { asFailure, Failed, useLoaded, Waiting } from "../parts/Loaded";
import { SettingsForm } from "../parts/SettingsForm";
import { SettingCard } from "./OAuthSettingsScreen";
import { Page, type ScreenProps } from "./shared";

/** A language tag as the server takes it: `es`, `pt-BR`, `fr-CA`. Read in either case. */
const LANGUAGE_TAG = /^[a-z]{2,3}(-[a-z]{2})?$/i;

/** Whether a typed language is a tag the server takes. */
export function isLanguageTag(typed: string): boolean {
  return LANGUAGE_TAG.test(typed.trim());
}

/** A typed tag as the server keeps it: the language in lowercase, the region in uppercase. */
export function writtenTag(typed: string): string {
  const [language = "", region] = typed.trim().split("-");
  return region === undefined ? language.toLowerCase() : `${language.toLowerCase()}-${region.toUpperCase()}`;
}

/** The languages a template is written in, the tenant's and Hodor's together, in order of tag. */
export function languagesOf(template: MessageTemplate): string[] {
  return [...new Set([...template.languages, ...template.builtInLanguages])].sort();
}

/** A version opened in the editor. `new` when nobody writes the language yet. */
interface Opened {
  template: MessageTemplate;
  language: string;
}

type Row = { id: string; template: MessageTemplate };

/**
 * The tenant's messages: each template with the languages of the tenant's
 * versions and of Hodor's own, a version open in an editor beside its
 * preview, and the tenant's sender in a card. Save is enabled only once
 * what is on the screen was previewed as it is; the HTML is shown in a
 * frame that runs no script, from an answer of its own
 * (docs/architecture/admin-console.md, the screen `/messages`, and
 * Decision 0132).
 */
export function MessagesScreen({ client, me, text, say }: ScreenProps) {
  const load = useCallback(() => client.listMessageTemplates(), [client]);
  const [loading, again] = useLoaded<MessageTemplate[]>(load);
  const [opened, setOpened] = useState<Opened | null>(null);
  const [asking, setAsking] = useState<MessageTemplate | null>(null);

  return (
    <Page title={text.messagesTitle} lead={text.messagesLead}>
      <SenderCard client={client} me={me} text={text} say={say} />
      {loading.state === "loading" ? <Waiting text={text} /> : null}
      {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
      {loading.state === "loaded" ? (
        <Table<Row>
          data={loading.value.map((template) => ({ id: template.template, template }))}
          idKey="id"
          columns={[
            {
              key: "template",
              header: text.columnTemplate,
              renderCell: ({ template }) => (
                <VStack gap={0}>
                  <Text>{named(text.messageTemplateNames, template.template)}</Text>
                  <Text type="supporting" color="secondary">
                    <span className="console-mono">{template.template}</span>
                  </Text>
                </VStack>
              ),
            },
            {
              key: "tenant",
              header: text.columnTenantLanguages,
              renderCell: ({ template }) =>
                template.languages.length === 0 ? (
                  <Text color="secondary">{text.noTenantLanguages}</Text>
                ) : (
                  <span className="console-mono">{template.languages.join(", ")}</span>
                ),
            },
            {
              key: "hodor",
              header: text.columnHodorLanguages,
              renderCell: ({ template }) => <span className="console-mono">{template.builtInLanguages.join(", ")}</span>,
            },
            {
              key: "open",
              header: text.columnOpen,
              renderCell: ({ template }) => (
                <HStack gap={1} wrap="wrap">
                  {languagesOf(template).map((language) => (
                    <Button
                      key={language}
                      size="sm"
                      label={`${named(text.messageTemplateNames, template.template)}: ${text.openLanguage(language)}`}
                      onClick={() => setOpened({ template, language })}
                    >
                      {language}
                    </Button>
                  ))}
                  <Button
                    size="sm"
                    label={`${named(text.messageTemplateNames, template.template)}: ${text.openOtherLanguage}`}
                    onClick={() => setAsking(template)}
                  >
                    {text.openOtherLanguage}
                  </Button>
                </HStack>
              ),
            },
          ]}
        />
      ) : null}
      {opened !== null ? (
        <VersionEditor
          key={`${opened.template.template}/${opened.language}`}
          client={client}
          permissions={me.permissions}
          opened={opened}
          onChanged={again}
          onClose={() => setOpened(null)}
          text={text}
          say={say}
        />
      ) : null}
      {asking !== null ? (
        <OtherLanguage
          template={asking}
          onOpen={(language) => {
            setAsking(null);
            setOpened({ template: asking, language });
          }}
          onClose={() => setAsking(null)}
          text={text}
        />
      ) : null}
    </Page>
  );
}

/** Asks for the tag of a language the tenant has not written yet. */
function OtherLanguage({
  template,
  onOpen,
  onClose,
  text,
}: {
  template: MessageTemplate;
  onOpen: (language: string) => void;
  onClose: () => void;
  text: Messages;
}) {
  const [typed, setTyped] = useState("");
  const ready = isLanguageTag(typed);
  function open(event: FormEvent) {
    event.preventDefault();
    if (ready) {
      onOpen(writtenTag(typed));
    }
  }
  return (
    <Dialog onOpenChange={onClose} width={520} purpose="form">
      <DialogHeader title={text.otherLanguageTitle(named(text.messageTemplateNames, template.template))} />
      <form noValidate onSubmit={open}>
        <VStack gap={4} padding={4}>
          <Text type="supporting" color="secondary">
            {text.otherLanguageLead}
          </Text>
          <TextInput
            label={text.languageTagLabel}
            value={typed}
            onChange={setTyped}
            autoComplete="off"
            autoCapitalize="none"
            hasSpellCheck={false}
            hasAutoFocus
            width="100%"
          />
          <HStack gap={2} justify="end">
            <Button label={text.cancel} onClick={onClose} />
            <Button type="submit" variant="primary" label={text.openVersion} isDisabled={!ready} />
          </HStack>
        </VStack>
      </form>
    </Dialog>
  );
}

/** What the editor holds, and where it came from: the tenant, Hodor, or nobody yet. */
type Loaded = MessageTemplateVersion & { isNew: boolean };

/** The version of a language, or, when nobody writes it yet, what the tenant sends in English to start from. */
async function versionOf(client: Client, template: string, language: string): Promise<Loaded> {
  try {
    return { ...(await client.getMessageTemplate(template, language)), isNew: false };
  } catch (thrown) {
    if (!(thrown instanceof Failure) || thrown.code !== "notification.template_not_found" || language === "en") {
      throw thrown;
    }
    const english = await client.getMessageTemplate(template, "en");
    return { ...english, language, source: "built_in", changedAt: null, isNew: true };
  }
}

/** A version in the editor of its subject and body, beside its preview. */
function VersionEditor({
  client,
  permissions,
  opened,
  onChanged,
  onClose,
  text,
  say,
}: {
  client: Client;
  permissions: readonly string[];
  opened: Opened;
  onChanged: () => void;
  onClose: () => void;
  text: Messages;
  say: (message: string) => void;
}) {
  const name = opened.template.template;
  const load = useCallback(() => versionOf(client, name, opened.language), [client, name, opened.language]);
  const [loading, again, replace] = useLoaded<Loaded>(load);
  const title = text.versionTitle(named(text.messageTemplateNames, name), opened.language);

  return (
    <section aria-label={title}>
      <Card>
        <VStack gap={3}>
          <HStack justify="between" vAlign="center" wrap="wrap" gap={3}>
            <Heading level={2}>{title}</Heading>
            <Button label={text.closeVersion} onClick={onClose} />
          </HStack>
          {loading.state === "loading" ? <Waiting text={text} /> : null}
          {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
          {loading.state === "loaded" ? (
            <Editing
              key={loading.value.changedAt ?? loading.value.source}
              client={client}
              permissions={permissions}
              template={opened.template}
              version={loading.value}
              onSaved={(saved) => {
                replace({ ...saved, isNew: false });
                onChanged();
                say(text.messageSaved);
              }}
              onRemoved={() => {
                onChanged();
                say(text.messageRemoved);
                if (opened.template.builtInLanguages.includes(loading.value.language)) {
                  again();
                } else {
                  onClose();
                }
              }}
              text={text}
            />
          ) : null}
        </VStack>
      </Card>
    </section>
  );
}

/** The subject and the body written, and what was last previewed of them. */
function Editing({
  client,
  permissions,
  template,
  version,
  onSaved,
  onRemoved,
  text,
}: {
  client: Client;
  permissions: readonly string[];
  template: MessageTemplate;
  version: Loaded;
  onSaved: (saved: MessageTemplateVersion) => void;
  onRemoved: () => void;
  text: Messages;
}) {
  const [subject, setSubject] = useState(version.subject);
  const [body, setBody] = useState(version.body);
  const [preview, setPreview] = useState<{ subject: string; body: string; shown: MessagePreview } | null>(null);
  const [busy, setBusy] = useState<"preview" | "save" | null>(null);
  const [failure, setFailure] = useState<Failure | null>(null);
  const [removing, setRemoving] = useState(false);
  const writes = may(permissions, "saveMessageTemplate");
  const previewed = preview !== null && preview.subject === subject && preview.body === body;
  const name = template.template;

  async function run(which: "preview" | "save") {
    if (busy !== null) {
      return;
    }
    setBusy(which);
    setFailure(null);
    try {
      if (which === "preview") {
        const shown = await client.previewMessageTemplate(name, version.language, { subject, body });
        setPreview({ subject, body, shown });
      } else {
        onSaved(await client.saveMessageTemplate(name, version.language, { subject, body }));
      }
    } catch (thrown) {
      setFailure(asFailure(thrown));
      if (which === "preview") {
        setPreview(null);
      }
    } finally {
      setBusy(null);
    }
  }

  const lead =
    version.source === "tenant"
      ? version.changedAt === null
        ? null
        : text.versionChangedAt(moment(version.changedAt, text))
      : version.isNew
        ? text.versionNewLead
        : text.versionBuiltInLead;

  return (
    <VStack gap={3}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Badge
          variant={version.source === "tenant" ? "success" : "neutral"}
          label={version.source === "tenant" ? text.versionTenant : version.isNew ? text.versionNew : text.versionBuiltIn}
        />
        {lead === null ? null : (
          <Text type="supporting" color="secondary">
            {lead}
          </Text>
        )}
      </HStack>
      <FormFailure failure={failure} text={text} />
      <div className="console-split">
        <VStack gap={3}>
          <TextInput
            label={text.subjectLabel}
            description={text.subjectHint}
            value={subject}
            onChange={setSubject}
            isReadOnly={!writes}
            autoComplete="off"
            width="100%"
          />
          <div className="console-message-body">
            <TextArea
              label={text.bodyLabel}
              description={text.bodyHint}
              value={body}
              onChange={setBody}
              isReadOnly={!writes}
              rows={16}
              autoComplete="off"
              width="100%"
            />
          </div>
          <MetadataList>
            <MetadataListItem label={text.variablesLabel}>
              <span className="console-mono">{template.variables.map((variable) => `{{${variable}}}`).join(", ")}</span>
            </MetadataListItem>
            <MetadataListItem label={text.requiredLabel}>
              {template.required.length === 0 ? (
                text.requiredNone
              ) : (
                <span className="console-mono">{template.required.map((variable) => `{{${variable}}}`).join(", ")}</span>
              )}
            </MetadataListItem>
          </MetadataList>
          {writes ? (
            <VStack gap={2}>
              <Ladder action="saveMessageTemplate" text={text} />
              <HStack gap={2} wrap="wrap">
                {may(permissions, "previewMessageTemplate") ? (
                  <Button label={text.previewMessage} isLoading={busy === "preview"} onClick={() => void run("preview")} />
                ) : null}
                <Button
                  variant="primary"
                  label={text.saveMessage}
                  isDisabled={!previewed}
                  isLoading={busy === "save"}
                  onClick={() => void run("save")}
                />
                {version.source === "tenant" && may(permissions, "removeMessageTemplate") ? (
                  <Button label={text.removeMessage} onClick={() => setRemoving(true)} />
                ) : null}
              </HStack>
              {previewed ? null : (
                <Text type="supporting" color="secondary">
                  {text.saveNeedsPreview}
                </Text>
              )}
            </VStack>
          ) : null}
        </VStack>
        <PreviewShown preview={preview?.shown ?? null} stale={preview !== null && !previewed} text={text} />
      </div>
      {removing ? (
        <Confirm
          action="removeMessageTemplate"
          title={text.removeMessageTitle}
          confirmLabel={text.removeMessage}
          onClose={() => setRemoving(false)}
          onConfirm={async () => {
            await client.removeMessageTemplate(name, version.language);
            setRemoving(false);
            onRemoved();
          }}
          text={text}
        >
          <Text>{text.removeMessageLead(version.language)}</Text>
        </Confirm>
      ) : null}
    </VStack>
  );
}

/** The last preview: its subject, its HTML in a frame that runs no script, and its text. */
function PreviewShown({ preview, stale, text }: { preview: MessagePreview | null; stale: boolean; text: Messages }) {
  return (
    <VStack gap={3}>
      <VStack gap={1}>
        <Heading level={3}>{text.previewTitle}</Heading>
        <Text type="supporting" color="secondary">
          {text.previewLead}
        </Text>
      </VStack>
      {preview === null ? (
        <Text color="secondary">{text.previewNone}</Text>
      ) : (
        <>
          {stale ? <Banner status="warning" title={text.previewStale} /> : null}
          <MetadataList>
            <MetadataListItem label={text.previewSubject}>{preview.subject}</MetadataListItem>
          </MetadataList>
          <Text type="label">{text.previewHtml}</Text>
          {preview.htmlAddress === null ? (
            <Text color="secondary">{text.previewFrameNone}</Text>
          ) : (
            // An empty sandbox: the frame runs no script, submits nothing and has an origin of its own.
            <iframe className="console-message-frame" sandbox="" src={preview.htmlAddress} title={text.previewFrameTitle} />
          )}
          <Text type="label">{text.previewText}</Text>
          <pre tabIndex={0} className="console-code console-message-text" aria-label={text.previewText}>
            {preview.text}
          </pre>
        </>
      )}
    </VStack>
  );
}

type SenderOpen = "change" | "remove" | null;

/** The tenant's sender in a card: whether it is in use and why not, set, changed and removed. */
function SenderCard({
  client,
  me,
  text,
  say,
}: {
  client: Client;
  me: ScreenProps["me"];
  text: Messages;
  say: (message: string) => void;
}) {
  const [loading, again, replace] = useLoaded<MessageSender | null>(useCallback(() => client.getMessageSender(), [client]));
  const [open, setOpen] = useState<SenderOpen>(null);
  const close = () => setOpen(null);
  return (
    <>
      <SettingCard
        title={text.senderTitle}
        lead={text.senderLead}
        loading={loading}
        again={again}
        shown={(sender) => (
          <VStack gap={3}>
            {sender === null ? (
              <Text>{text.senderNone}</Text>
            ) : (
              <MetadataList>
                <MetadataListItem label={text.senderDisplayNameLabel}>{sender.displayName}</MetadataListItem>
                <MetadataListItem label={text.senderAddressLabel}>
                  <span className="console-mono">{sender.address}</span>
                </MetadataListItem>
                <MetadataListItem label={text.senderInUseLabel}>
                  {sender.inUse ? text.senderInUse : named(text.senderNotInUse, sender.notInUseBecause ?? "")}
                </MetadataListItem>
                <MetadataListItem label={text.senderChangedAt}>{moment(sender.changedAt, text)}</MetadataListItem>
              </MetadataList>
            )}
            {may(me.permissions, "setMessageSender") ? (
              <HStack gap={2} wrap="wrap">
                <Button label={sender === null ? text.setSender : text.changeSender} onClick={() => setOpen("change")} />
                {sender !== null && may(me.permissions, "removeMessageSender") ? (
                  <Button label={text.removeSender} onClick={() => setOpen("remove")} />
                ) : null}
              </HStack>
            ) : null}
          </VStack>
        )}
        text={text}
      />
      {open === "change" && loading.state === "loaded" ? (
        <SenderForm
          current={loading.value}
          submit={async (displayName, address) => {
            replace(await client.setMessageSender(displayName, address));
            close();
            say(text.senderSaved);
          }}
          onLatest={() => {
            again();
            close();
          }}
          onClose={close}
          text={text}
        />
      ) : null}
      {open === "remove" ? (
        <Confirm
          action="removeMessageSender"
          title={text.removeSender}
          confirmLabel={text.removeSender}
          onClose={close}
          onConfirm={async () => {
            await client.removeMessageSender();
            close();
            replace(null);
            say(text.senderRemoved);
          }}
          text={text}
        >
          <Text>{text.removeSenderLead}</Text>
        </Confirm>
      ) : null}
    </>
  );
}

function SenderForm({
  current,
  submit,
  onLatest,
  onClose,
  text,
}: {
  current: MessageSender | null;
  submit: (displayName: string, address: string) => Promise<void>;
  onLatest: () => void;
  onClose: () => void;
  text: Messages;
}) {
  const [displayName, setDisplayName] = useState(current?.displayName ?? "");
  const [address, setAddress] = useState(current?.address ?? "");
  return (
    <SettingsForm
      action="setMessageSender"
      title={current === null ? text.setSender : text.changeSender}
      lead={text.senderFormLead}
      submitLabel={text.saveSender}
      ready={displayName.trim() !== "" && address.trim() !== ""}
      onSubmit={() => submit(displayName, address)}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
    >
      <TextInput
        label={text.senderDisplayNameLabel}
        description={text.senderDisplayNameHint}
        value={displayName}
        onChange={setDisplayName}
        autoComplete="off"
        hasAutoFocus
        width="100%"
      />
      <TextInput
        label={text.senderAddressLabel}
        description={text.senderAddressHint}
        value={address}
        onChange={setAddress}
        autoComplete="off"
        autoCapitalize="none"
        hasSpellCheck={false}
        width="100%"
      />
    </SettingsForm>
  );
}
