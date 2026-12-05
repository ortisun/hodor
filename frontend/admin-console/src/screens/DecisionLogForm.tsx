import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useState } from "react";
import type { Client, DecisionLogSettings } from "../client";
import type { Messages } from "../messages";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { linesIn, SettingsForm, wholeIn } from "../parts/SettingsForm";

const MODES = ["full", "sampled", "deny_only", "off"] as const;

interface Props {
  client: Client;
  tenant: string;
  onDone: (saved: DecisionLogSettings) => void;
  /** Shows the latest settings, when someone changed them since the form read them. */
  onLatest: () => void;
  onClose: () => void;
  text: Messages;
}

/** The fields of the form, as typed. */
interface Typed {
  mode: string;
  share: string;
  masks: string;
  days: string;
}

function typedOf(settings: DecisionLogSettings): Typed {
  return {
    mode: settings.mode,
    share: settings.allowSamplePercent === null ? "" : String(settings.allowSamplePercent),
    masks: settings.masks.join("\n"),
    days: String(settings.retentionDays),
  };
}

/**
 * The settings of the record of decisions, an action of level 2: the form
 * reads them when it opens, so that the change carries the tag of what
 * the person saw, and asks for the tenant's slug before it saves.
 */
export function DecisionLogForm({ client, tenant, onDone, onLatest, onClose, text }: Props) {
  const load = useCallback(() => client.getDecisionLog(), [client]);
  const [settings, again] = useLoaded<DecisionLogSettings>(load);
  const [changed, setTyped] = useState<Typed | null>(null);
  // What was read, until the person changes it.
  const typed = changed ?? (settings.state === "loaded" ? typedOf(settings.value) : null);

  const share = typed === null ? null : wholeIn(typed.share);
  const days = typed === null ? null : wholeIn(typed.days);
  const sampled = typed?.mode === "sampled";
  const shareValid = !sampled || (share !== null && share >= 1 && share <= 99);
  const daysValid = days !== null && days >= 1 && days <= 400;
  const change = (part: Partial<Typed>) => setTyped(typed === null ? null : { ...typed, ...part });

  return (
    <SettingsForm
      action="changeDecisionLog"
      title={text.decisionLogFormTitle}
      lead={text.decisionLogLead}
      submitLabel={text.saveDecisionLog}
      typed={tenant}
      ready={typed !== null && shareValid && daysValid}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
      onSubmit={async () => {
        if (typed === null || days === null) {
          return;
        }
        onDone(
          await client.changeDecisionLog({
            mode: typed.mode,
            allowSamplePercent: sampled ? share : null,
            masks: linesIn(typed.masks),
            retentionDays: days,
          }),
        );
      }}
    >
      {settings.state === "loading" ? <Waiting text={text} /> : null}
      {settings.state === "failed" ? <Failed failure={settings.failure} again={again} text={text} /> : null}
      {typed === null ? null : (
        <>
          <RadioList label={text.modeLabel} value={typed.mode} onChange={(mode) => change({ mode })} size="sm">
            {MODES.map((mode) => (
              <RadioListItem key={mode} value={mode} label={text.decisionModes[mode] ?? mode} />
            ))}
          </RadioList>
          {sampled ? (
            <TextInput
              label={text.sampleLabel}
              description={text.sampleHint}
              value={typed.share}
              onChange={(value) => change({ share: value })}
              autoComplete="off"
              width="100%"
            />
          ) : null}
          <TextArea
            label={text.masksLabel}
            description={text.masksHint}
            value={typed.masks}
            onChange={(value) => change({ masks: value })}
            rows={4}
            hasSpellCheck={false}
            autoComplete="off"
            width="100%"
          />
          <TextInput
            label={text.retentionLabel}
            description={text.retentionHint}
            value={typed.days}
            onChange={(value) => change({ days: value })}
            autoComplete="off"
            width="100%"
          />
        </>
      )}
    </SettingsForm>
  );
}
