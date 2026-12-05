// The claim mappers of a client: the claims it adds to the client's
// tokens. A mapper is read again when its form or its removal opens, so
// that the change sends the tag of what the person sees (Decision 0118).

import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import { may } from "../actions";
import type { ApplicationClient, ClaimMapper, ClaimMapperSettings, Client, Failure, Me } from "../client";
import { named, type Messages } from "../messages";
import { Confirm } from "../parts/Confirm";
import { FormFailure } from "../parts/FormFailure";
import { asFailure, Failed, useLoaded, Waiting } from "../parts/Loaded";
import { SettingsForm } from "../parts/SettingsForm";

const TARGETS = ["id_token", "access_token", "userinfo"] as const;
const SOURCES = ["attribute", "custom_attribute", "groups", "group_member", "organization", "constant"] as const;
/** The attributes of a person a claim may take its value from. */
const ATTRIBUTES = [
  "display_name",
  "username",
  "email",
  "email_verified",
  "locale",
  "given_name",
  "family_name",
  "middle_name",
  "nickname",
  "profile",
  "picture",
  "website",
  "gender",
  "birthdate",
  "zoneinfo",
  "phone_number",
  "phone_number_verified",
  "address",
] as const;
/** The value of the scope selector that means any scope. */
const ANY_SCOPE = "any-scope";

/** The constant as typed, or `undefined` when it is not JSON or is null. */
function constantIn(typed: string): unknown {
  try {
    const value: unknown = JSON.parse(typed);
    return value === null ? undefined : value;
  } catch {
    return undefined;
  }
}

/** Where a mapper's value comes from, in words. */
function sourceOf(mapper: ClaimMapper, text: Messages): string {
  const { source } = mapper;
  const kind = named(text.claimSources, source.kind);
  switch (source.kind) {
    case "attribute":
    case "custom_attribute":
      return `${kind}: ${source.attribute ?? ""}`;
    case "group_member":
      return `${kind}: ${source.groupId ?? ""}`;
    case "organization":
      return `${kind}: ${named(text.organizationAttributes, source.attribute ?? "")}`;
    case "constant":
      return `${kind}: ${JSON.stringify(source.value)}`;
    default:
      return kind;
  }
}

function ClaimMapperForm({
  current,
  scopes,
  submit,
  onLatest,
  onClose,
  text,
}: {
  current: ClaimMapper | null;
  scopes: string[];
  submit: (settings: ClaimMapperSettings) => Promise<void>;
  onLatest: () => void;
  onClose: () => void;
  text: Messages;
}) {
  const [claim, setClaim] = useState(current?.claim ?? "");
  const [targets, setTargets] = useState<string[]>(current?.targets ?? ["id_token"]);
  const [scope, setScope] = useState(current?.scope ?? ANY_SCOPE);
  const [kind, setKind] = useState(current?.source.kind ?? "attribute");
  const [attribute, setAttribute] = useState(
    current?.source.kind === "attribute" ? (current.source.attribute ?? "display_name") : "display_name",
  );
  const [custom, setCustom] = useState(current?.source.kind === "custom_attribute" ? (current.source.attribute ?? "") : "");
  const [group, setGroup] = useState(current?.source.groupId ?? "");
  const [organization, setOrganization] = useState(
    current?.source.kind === "organization" ? (current.source.attribute ?? "id") : "id",
  );
  const [constant, setConstant] = useState(
    current?.source.kind === "constant" ? JSON.stringify(current.source.value) : "",
  );
  const value = constantIn(constant);
  const sourceReady =
    (kind !== "custom_attribute" || custom.trim() !== "") &&
    (kind !== "group_member" || group.trim() !== "") &&
    (kind !== "constant" || value !== undefined);
  const ready = claim.trim() !== "" && targets.length > 0 && sourceReady;
  // A scope the client no longer may ask for is still shown, so that it can be seen and changed.
  const offeredScopes = scope === ANY_SCOPE || scopes.includes(scope) ? scopes : [...scopes, scope];

  return (
    <SettingsForm
      action={current === null ? "addClaimMapper" : "changeClaimMapper"}
      title={current === null ? text.addClaimMapper : text.changeClaimMapperTitle(current.claim)}
      submitLabel={text.saveClaimMapper}
      ready={ready}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
      onSubmit={() =>
        submit({
          claim,
          targets: TARGETS.filter((target) => targets.includes(target)),
          scope: scope === ANY_SCOPE ? null : scope,
          source: {
            kind,
            attribute:
              kind === "attribute" ? attribute : kind === "custom_attribute" ? custom : kind === "organization" ? organization : null,
            groupId: kind === "group_member" ? group : null,
            value: kind === "constant" ? value : null,
          },
        })
      }
    >
      <TextInput
        label={text.claimNameLabel}
        value={claim}
        onChange={setClaim}
        autoComplete="off"
        autoCapitalize="none"
        hasSpellCheck={false}
        width="100%"
      />
      <CheckboxList label={text.claimTargetsLabel} value={targets} onChange={setTargets}>
        {TARGETS.map((target) => (
          <CheckboxListItem key={target} value={target} label={named(text.claimTargets, target)} />
        ))}
      </CheckboxList>
      <Selector
        label={text.claimScopeLabel}
        value={scope}
        onChange={setScope}
        options={[{ value: ANY_SCOPE, label: text.anyScope }, ...offeredScopes.map((each) => ({ value: each, label: each }))]}
        width="100%"
      />
      <RadioList label={text.claimSourceLabel} value={kind} onChange={setKind} size="sm">
        {SOURCES.map((source) => (
          <RadioListItem key={source} value={source} label={named(text.claimSources, source)} />
        ))}
      </RadioList>
      {kind === "attribute" ? (
        <Selector
          label={text.claimAttributeLabel}
          value={attribute}
          onChange={setAttribute}
          options={ATTRIBUTES.map((each) => ({ value: each, label: each }))}
          width="100%"
        />
      ) : null}
      {kind === "custom_attribute" ? (
        <TextInput
          label={text.customAttributeLabel}
          value={custom}
          onChange={setCustom}
          autoComplete="off"
          autoCapitalize="none"
          hasSpellCheck={false}
          width="100%"
        />
      ) : null}
      {kind === "group_member" ? (
        <TextInput
          label={text.groupIdentifierLabel}
          value={group}
          onChange={setGroup}
          autoComplete="off"
          autoCapitalize="none"
          hasSpellCheck={false}
          width="100%"
        />
      ) : null}
      {kind === "organization" ? (
        <Selector
          label={text.organizationAttributeLabel}
          value={organization}
          onChange={setOrganization}
          options={["id", "name"].map((each) => ({ value: each, label: named(text.organizationAttributes, each) }))}
          width="100%"
        />
      ) : null}
      {kind === "constant" ? (
        <TextArea
          label={text.constantLabel}
          description={text.constantHint}
          value={constant}
          onChange={setConstant}
          status={constant.trim() !== "" && value === undefined ? { type: "error", message: text.constantNotJson } : undefined}
          rows={3}
          width="100%"
        />
      ) : null}
    </SettingsForm>
  );
}

type Open = { what: "add" } | { what: "change" | "remove"; mapper: ClaimMapper } | null;

export function ClaimMappers({
  found,
  client,
  me,
  text,
  say,
}: {
  found: ApplicationClient;
  client: Client;
  me: Me;
  text: Messages;
  say: (message: string) => void;
}) {
  const load = useCallback(() => client.listClaimMappers(found.id), [client, found.id]);
  const [loading, again] = useLoaded<ClaimMapper[]>(load);
  const [open, setOpen] = useState<Open>(null);
  const [reading, setReading] = useState<string | null>(null);
  const [failure, setFailure] = useState<Failure | null>(null);
  const close = () => setOpen(null);

  /** Reads a mapper as it is now, then opens what was asked for it. */
  async function readThen(what: "change" | "remove", mapper: ClaimMapper) {
    setReading(mapper.id);
    setFailure(null);
    try {
      setOpen({ what, mapper: await client.getClaimMapper(found.id, mapper.id) });
    } catch (thrown) {
      setFailure(asFailure(thrown));
    } finally {
      setReading(null);
    }
  }

  const latest = () => {
    close();
    again();
  };

  return (
    <section aria-label={text.claimMappersTitle}>
      <Card>
        <VStack gap={3}>
          <HStack justify="between" vAlign="center">
            <Heading level={2}>{text.claimMappersTitle}</Heading>
            {may(me.permissions, "addClaimMapper") ? (
              <Button label={text.addClaimMapper} onClick={() => setOpen({ what: "add" })} />
            ) : null}
          </HStack>
          <FormFailure failure={failure} text={text} />
          {loading.state === "loading" ? <Waiting text={text} /> : null}
          {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
          {loading.state === "loaded" && loading.value.length === 0 ? (
            <Text color="secondary">{text.noClaimMappers}</Text>
          ) : null}
          {loading.state === "loaded"
            ? loading.value.map((mapper) => (
                <HStack key={mapper.id} justify="between" vAlign="center" wrap="wrap" gap={2}>
                  <VStack gap={0}>
                    <span className="console-mono">{mapper.claim}</span>
                    <Text type="supporting" color="secondary">
                      {mapper.targets.map((target) => named(text.claimTargets, target)).join(", ")} ·{" "}
                      {sourceOf(mapper, text)}
                      {mapper.scope === null ? "" : ` · ${text.claimScopeShown(mapper.scope)}`}
                    </Text>
                  </VStack>
                  <HStack gap={2}>
                    {may(me.permissions, "changeClaimMapper") ? (
                      <Button
                        size="sm"
                        label={text.changeSection}
                        isLoading={reading === mapper.id && open === null}
                        onClick={() => void readThen("change", mapper)}
                      />
                    ) : null}
                    {may(me.permissions, "removeClaimMapper") ? (
                      <Button size="sm" label={text.remove} onClick={() => void readThen("remove", mapper)} />
                    ) : null}
                  </HStack>
                </HStack>
              ))
            : null}
        </VStack>
      </Card>

      {open?.what === "add" || open?.what === "change" ? (
        <ClaimMapperForm
          current={open.what === "change" ? open.mapper : null}
          scopes={found.allowedScopes}
          text={text}
          onClose={close}
          onLatest={latest}
          submit={async (settings) => {
            const saved =
              open.what === "change"
                ? await client.changeClaimMapper(found.id, open.mapper.id, settings)
                : await client.addClaimMapper(found.id, settings);
            close();
            say(text.claimMapperSaved(saved.claim));
            again();
          }}
        />
      ) : null}

      {open?.what === "remove" ? (
        <Confirm
          action="removeClaimMapper"
          title={text.removeClaimMapperTitle(open.mapper.claim)}
          confirmLabel={text.removeClaimMapper}
          text={text}
          onClose={close}
          onConfirm={async () => {
            await client.removeClaimMapper(found.id, open.mapper.id);
            close();
            say(text.claimMapperRemoved(open.mapper.claim));
            again();
          }}
        >
          <Text>{text.removeClaimMapperLead}</Text>
        </Confirm>
      ) : null}
    </section>
  );
}
