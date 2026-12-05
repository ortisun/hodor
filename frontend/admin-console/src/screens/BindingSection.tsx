import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Switch } from "@astryxdesign/core/Switch";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useState } from "react";
import { may } from "../actions";
import type { Binding, BindingSettings, Client, Me, ResourceServer } from "../client";
import { named, type Messages } from "../messages";
import { Confirm, Consequence } from "../parts/Confirm";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { linesIn, SettingsForm, wholeIn } from "../parts/SettingsForm";
import { Section } from "./ResourceServerSection";

interface Props {
  server: ResourceServer;
  client: Client;
  me: Me;
  text: Messages;
  say: (message: string) => void;
}

/**
 * The engine that answers for a resource server: its binding, read with
 * the page so that a change carries the tag of what is shown. Without
 * one, every decision about the resource server is denied.
 */
export function BindingSection({ server, client, me, text, say }: Props) {
  const load = useCallback(() => client.getBinding(server.id), [client, server.id]);
  const [loading, again, replace] = useLoaded<Binding | null>(load);
  const [open, setOpen] = useState<"bind" | "unbind" | null>(null);
  const bound = loading.state === "loaded" ? loading.value : null;
  const mayBind = may(me.permissions, "bind");

  return (
    <Section
      title={text.bindingSectionTitle}
      actions={
        loading.state !== "loaded" ? undefined : (
          <>
            {mayBind ? (
              <Button label={bound === null ? text.bindToEngine : text.changeBinding} onClick={() => setOpen("bind")} />
            ) : null}
            {bound !== null && may(me.permissions, "unbind") ? (
              <Button label={text.unbind} onClick={() => setOpen("unbind")} />
            ) : null}
          </>
        )
      }
    >
      {loading.state === "loading" ? <Waiting text={text} /> : null}
      {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
      {loading.state === "loaded" && bound === null ? <Text color="secondary">{text.notBound}</Text> : null}
      {bound !== null ? (
        <MetadataList>
          <MetadataListItem label={text.engineLabel}>{named(text.engines, bound.engine)}</MetadataListItem>
          <MetadataListItem label={text.columnTimeLimit}>{text.milliseconds(bound.timeLimitMilliseconds)}</MetadataListItem>
          <MetadataListItem label={text.columnFailOpen}>
            {bound.failOpenActions.length === 0 ? (
              text.failsClosed
            ) : (
              <Badge variant="orange" label={bound.failOpenActions.join(", ")} />
            )}
          </MetadataListItem>
          {bound.sensitive ? <MetadataListItem label={text.sensitiveShown}>✓</MetadataListItem> : null}
          {bound.trustAsserted ? <MetadataListItem label={text.trustAssertedShown}>✓</MetadataListItem> : null}
        </MetadataList>
      ) : null}

      {open === "bind" ? (
        <BindingForm
          server={server}
          current={bound}
          client={client}
          text={text}
          onClose={() => setOpen(null)}
          onLatest={() => {
            setOpen(null);
            again();
          }}
          onDone={(saved) => {
            replace(saved);
            setOpen(null);
            say(text.bindingSaved(server.audience));
          }}
        />
      ) : null}

      {open === "unbind" ? (
        <Confirm
          action="unbind"
          title={text.unbindTitle(server.audience)}
          confirmLabel={text.unbind}
          typed={server.audience}
          text={text}
          onClose={() => setOpen(null)}
          onConfirm={async () => {
            await client.unbind(server.id);
            replace(null);
            setOpen(null);
            say(text.unbound(server.audience));
          }}
        >
          <ul className="console-facts">
            <Consequence what={text.unbindConsequence} value={text.unbindConsequenceValue} />
          </ul>
        </Confirm>
      ) : null}
    </Section>
  );
}

const ENGINES: BindingSettings["engine"][] = ["native", "open_policy_agent"];

/** The form of a binding: its engine, its time limit and what it does when the engine fails. */
function BindingForm({
  server,
  current,
  client,
  text,
  onDone,
  onLatest,
  onClose,
}: {
  server: ResourceServer;
  current: Binding | null;
  client: Client;
  text: Messages;
  onDone: (saved: Binding) => void;
  onLatest: () => void;
  onClose: () => void;
}) {
  const [engine, setEngine] = useState<BindingSettings["engine"]>(
    current?.engine === "open_policy_agent" ? "open_policy_agent" : "native",
  );
  const [limit, setLimit] = useState(String(current?.timeLimitMilliseconds ?? 200));
  const [sensitive, setSensitive] = useState(current?.sensitive ?? false);
  const [trustAsserted, setTrustAsserted] = useState(current?.trustAsserted ?? false);
  const [failOpen, setFailOpen] = useState((current?.failOpenActions ?? []).join("\n"));
  const milliseconds = wholeIn(limit);
  const inRange = milliseconds !== null && milliseconds >= 1 && milliseconds <= 5000;
  const actions = linesIn(failOpen);

  return (
    <SettingsForm
      action="bind"
      title={text.bindingFormTitle(server.audience)}
      submitLabel={text.saveBinding}
      ready={inRange}
      text={text}
      onClose={onClose}
      onLatest={onLatest}
      onSubmit={async () => {
        onDone(
          await client.bind(server.id, {
            engine,
            timeLimitMilliseconds: milliseconds ?? 200,
            sensitive,
            failOpenActions: actions,
            trustAsserted,
          }),
        );
      }}
    >
      <RadioList
        label={text.engineLabel}
        value={engine}
        onChange={(value) => setEngine(value === "open_policy_agent" ? "open_policy_agent" : "native")}
        size="sm"
      >
        {ENGINES.map((value) => (
          <RadioListItem key={value} value={value} label={named(text.engines, value)} />
        ))}
      </RadioList>
      <TextInput
        label={text.timeLimitLabel}
        description={text.timeLimitHint}
        value={limit}
        onChange={setLimit}
        inputMode="numeric"
        autoComplete="off"
        width="100%"
      />
      {inRange ? null : <Banner status="error" title={text.timeLimitOutOfRange} role="alert" />}
      <Switch label={text.sensitiveLabel} value={sensitive} onChange={setSensitive} />
      <Text type="supporting" color="secondary">
        {text.sensitiveHint}
      </Text>
      <Switch label={text.trustAssertedLabel} value={trustAsserted} onChange={setTrustAsserted} />
      <Text type="supporting" color="secondary">
        {text.trustAssertedHint}
      </Text>
      <TextArea
        label={text.failOpenLabel}
        description={text.failOpenHint}
        value={failOpen}
        onChange={setFailOpen}
        rows={3}
        width="100%"
      />
      {actions.length === 0 ? null : <Banner status="warning" title={text.failOpenWarning} />}
    </SettingsForm>
  );
}
