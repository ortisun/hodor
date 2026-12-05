import { Selector } from "@astryxdesign/core/Selector";
import { Switch } from "@astryxdesign/core/Switch";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import type { Application, Provider, RoutingRule, RoutingRuleSettings } from "../client";
import type { Messages } from "../messages";
import { linesIn, SettingsForm, wholeIn } from "../parts/SettingsForm";
import { sentenceOf } from "./routing";

/** The choice of the application selector that stands for every sign-in of the tenant. */
const EVERY_SIGN_IN = "every-sign-in";

interface Props {
  /** The rule replaced; `null` to add one. */
  current: RoutingRule | null;
  /** The tenant's providers, for their names; `null` when they cannot be read. */
  providers: readonly Provider[] | null;
  /** The tenant's applications, to choose one by name; `null` when they cannot be read, and the identifier is typed. */
  applications: readonly Application[] | null;
  /** Adds or replaces. A failure it throws is shown and the form stays open. */
  submit: (settings: RoutingRuleSettings) => Promise<void>;
  /** Shows the latest when the change was refused because someone changed the rule since it was read. */
  onLatest?: () => void;
  onClose: () => void;
  text: Messages;
}

/**
 * Adds a routing rule, or replaces every part of one. Level 1: before its
 * button the form says whom the rule sends where and, when Hodor's own
 * ways are off, that those people can no longer sign in with them. Every
 * rule of a part is the server's.
 */
export function RoutingRuleForm({ current, providers, applications, submit, onLatest, onClose, text }: Props) {
  const [name, setName] = useState(current?.name ?? "");
  const [priority, setPriority] = useState(String(current?.priority ?? 100));
  const [application, setApplication] = useState(current?.applicationId ?? "");
  const [domains, setDomains] = useState(current?.domains.join("\n") ?? "");
  const [networks, setNetworks] = useState(current?.networks.join("\n") ?? "");
  const [aliases, setAliases] = useState(current?.providers.join("\n") ?? "");
  const [ownWays, setOwnWays] = useState(current?.ownWays ?? false);

  const settings: RoutingRuleSettings = {
    name,
    priority: wholeIn(priority) ?? 0,
    applicationId: application.trim() === "" ? null : application.trim(),
    domains: linesIn(domains),
    networks: linesIn(networks),
    providers: linesIn(aliases),
    ownWays,
  };
  // An application the tenant no longer has is still offered, as the rule names it.
  const known = applications === null || current?.applicationId == null || applications.some((each) => each.id === current.applicationId);
  const offered = [
    { value: EVERY_SIGN_IN, label: text.routingEverySignInOption },
    ...(applications ?? []).map((each) => ({ value: each.id, label: each.name })),
    ...(known || current?.applicationId == null ? [] : [{ value: current.applicationId, label: current.applicationId }]),
  ];

  return (
    <SettingsForm
      action={current === null ? "addRoutingRule" : "replaceRoutingRule"}
      title={current === null ? text.addRoutingRuleTitle : text.changeRoutingRuleTitle(current.name)}
      submitLabel={current === null ? text.addRoutingRule : text.saveRoutingRule}
      ready={name.trim() !== "" && wholeIn(priority) !== null}
      onSubmit={() => submit(settings)}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
      width={640}
    >
      <TextInput
        label={text.nameLabel}
        description={text.routingNameHint}
        value={name}
        onChange={setName}
        autoComplete="off"
        hasAutoFocus
        width="100%"
      />
      <TextInput
        label={text.priorityLabel}
        description={text.priorityHint}
        value={priority}
        onChange={setPriority}
        inputMode="numeric"
        autoComplete="off"
        width="100%"
      />
      {applications === null ? (
        <TextInput
          label={text.routingApplicationIdLabel}
          description={`${text.routingApplicationHint} ${text.routingApplicationIdHint}`}
          value={application}
          onChange={setApplication}
          autoComplete="off"
          autoCapitalize="none"
          hasSpellCheck={false}
          width="100%"
        />
      ) : (
        <Selector
          label={text.routingApplicationLabel}
          description={text.routingApplicationHint}
          value={application === "" ? EVERY_SIGN_IN : application}
          onChange={(chosen) => setApplication(chosen === EVERY_SIGN_IN ? "" : chosen)}
          options={offered}
          width="100%"
        />
      )}
      <TextArea
        label={text.routingDomainsLabel}
        description={text.routingDomainsHint}
        value={domains}
        onChange={setDomains}
        rows={3}
        width="100%"
      />
      <TextArea
        label={text.routingNetworksLabel}
        description={text.routingNetworksHint}
        value={networks}
        onChange={setNetworks}
        rows={3}
        width="100%"
      />
      <TextArea
        label={text.routingProvidersLabel}
        description={
          providers === null || providers.length === 0
            ? text.routingProvidersHintNone
            : text.routingProvidersHint(providers.map((each) => `${each.alias} (${each.displayName})`).join(", "))
        }
        value={aliases}
        onChange={setAliases}
        rows={3}
        width="100%"
      />
      <Switch label={text.ownWaysSwitch} description={text.ownWaysHint} value={ownWays} onChange={setOwnWays} />
      <Text color="secondary">{sentenceOf(settings, providers, applications, text)}</Text>
    </SettingsForm>
  );
}
