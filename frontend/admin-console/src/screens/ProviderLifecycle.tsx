// What a provider does after the first sign-in and when it is disabled,
// as its form asks it and its page shows it: the automatic linking
// domains, the precedence of each field, the group mappings and the
// disable policy, and the run of a disable policy in progress. See
// docs/architecture/admin-console.md, "Identity providers of every kind",
// and Decision 0130.

import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Link } from "@astryxdesign/core/Link";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { Plus, X } from "lucide-react";
import { memo, type MouseEvent, type ReactNode } from "react";
import {
  type AttributeDefinition,
  CLAIMS,
  type Client,
  DISABLE_POLICIES,
  type DisablePolicy,
  type Domain,
  type GroupMapping,
  type PolicyRun,
  type Precedence,
  PRECEDENCES,
  type Provider,
} from "../client";
import { moment, named, type Messages } from "../messages";
import { ChooseByName, type Chosen } from "../parts/ChooseByName";
import { routes } from "./routing";

/** The most group mappings a provider has. */
export const MOST_GROUP_MAPPINGS = 50;

/**
 * Why a provider of this kind links no account by itself, as a key of
 * `automaticLinkingAbsent`; `null` when it may. Anybody registers any
 * address at Facebook and LinkedIn, and any organization at Microsoft
 * gives its people any address.
 */
export function linkingAbsence(kind: string, anyTenant: boolean): string | null {
  if (kind === "facebook" || kind === "linkedin") return kind;
  if (kind === "microsoft" && anyTenant) return "microsoft_any";
  return null;
}

/**
 * Why a provider of this kind gives no group, as a key of
 * `groupMappingsAbsent`; `null` when it may: OpenID Connect, Microsoft
 * listing its organizations, a directory and SAML.
 */
export function groupsAbsence(kind: string, anyTenant: boolean): string | null {
  if (kind === "github" || kind === "facebook" || kind === "linkedin" || kind === "apple") return kind;
  if (kind === "microsoft" && anyTenant) return "microsoft_any";
  return null;
}

/** Apple gives the name only once, so it keeps nobody up to date. */
export function takesPrecedence(kind: string): boolean {
  return kind !== "apple";
}

/** The standard claims a precedence names, the parts of the address together as `address`. */
const PRECEDENCE_CLAIMS = [
  "given_name",
  "middle_name",
  "family_name",
  "nickname",
  "gender",
  "birthdate",
  "zoneinfo",
  "profile",
  "picture",
  "website",
  "phone_number",
  "address",
];

/** How a custom attribute is named in a precedence. */
const CUSTOM_ATTRIBUTE_FIELD = "custom_attributes.";

/**
 * The fields of a person a provider of this kind gives, in the order the
 * console shows them: what its precedence may name. A directory and a
 * SAML provider give the standard claims their claim attributes name;
 * every kind but Apple gives the custom attributes it fills. The email
 * address is never one.
 */
export function precedenceFields(kind: string, claimAttributes: Record<string, string>, customAttributes: string[]): string[] {
  let fields: string[];
  switch (kind) {
    case "openid_connect":
    case "microsoft":
    case "linkedin":
      fields = ["name", "locale", ...PRECEDENCE_CLAIMS];
      break;
    case "github":
      fields = ["name", "picture", "website"];
      break;
    case "facebook":
      fields = ["name"];
      break;
    case "ldap":
    case "saml": {
      const given = new Set(Object.keys(claimAttributes).map((claim) => (claim.startsWith("address.") ? "address" : claim)));
      fields = ["name", ...PRECEDENCE_CLAIMS.filter((claim) => given.has(claim))];
      break;
    }
    default:
      return [];
  }
  return [...fields, ...customAttributes.map((name) => `${CUSTOM_ATTRIBUTE_FIELD}${name}`)];
}

/** What the console calls a field of a precedence. */
export function precedenceLabel(field: string, text: Messages, definitions: readonly AttributeDefinition[] | null): string {
  if (field === "name") return text.precedenceName;
  if (field === "locale") return text.language;
  if (field === "address") return text.claimLabel("address.formatted");
  if (field.startsWith(CUSTOM_ATTRIBUTE_FIELD)) {
    const name = field.slice(CUSTOM_ATTRIBUTE_FIELD.length);
    const shown = definitions?.find((definition) => definition.name === name)?.displayName ?? name;
    return text.precedenceCustomAttribute(shown);
  }
  return (CLAIMS as readonly string[]).includes(field) ? text.claimLabel(field) : field;
}

/**
 * Whether the person changes this field themselves on their account
 * page: their name and every standard claim, and a custom attribute
 * editable by them. Unknown for a custom attribute when the schema cannot
 * be read.
 */
export function personEdits(field: string, definitions: readonly AttributeDefinition[] | null): boolean {
  if (field === "locale") return false;
  if (field.startsWith(CUSTOM_ATTRIBUTE_FIELD)) {
    const name = field.slice(CUSTOM_ATTRIBUTE_FIELD.length);
    return definitions?.find((definition) => definition.name === name)?.editableBy === "person";
  }
  return true;
}

/**
 * The precedence a form sends: the choice of each field the provider
 * gives, the fields it no longer gives left out, and `once`, which a
 * field left out is, never written.
 */
export function precedenceOf(choices: Record<string, Precedence>, fields: readonly string[]): Record<string, Precedence> {
  const sent: Record<string, Precedence> = {};
  for (const field of fields) {
    const chosen = choices[field];
    if (chosen !== undefined && chosen !== "once") {
      sent[field] = chosen;
    }
  }
  return sent;
}

/** Whether two precedences say the same, `once` and a field left out being one. */
export function samePrecedence(one: Record<string, Precedence>, other: Record<string, Precedence>): boolean {
  const written = (precedence: Record<string, Precedence>) =>
    Object.entries(precedence)
      .filter(([, chosen]) => chosen !== "once")
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([field, chosen]) => `${field}=${chosen}`)
      .join(" ");
  return written(one) === written(other);
}

/**
 * The domain names typed, one a line: lowercased, without a final dot,
 * each once, as the server keeps them.
 */
export function domainsOf(typed: string): string[] {
  const names = typed
    .split(/[\s,]+/)
    .map((name) => name.trim().toLowerCase().replace(/\.$/, ""))
    .filter((name) => name !== "");
  return [...new Set(names)];
}

/** A group mapping as the form edits it: the group chosen by name, or not yet. */
export interface MappingRow {
  claim: string;
  value: string;
  group: Chosen | null;
}

/** The rows of a provider's mappings, each group by its name when it is known. */
export function rowsOf(mappings: readonly GroupMapping[], groupNames: ReadonlyMap<string, string> | null): MappingRow[] {
  return mappings.map((mapping) => ({
    claim: mapping.claim,
    value: mapping.value,
    group: { id: mapping.groupId, label: groupNames?.get(mapping.groupId) ?? mapping.groupId },
  }));
}

/** The mappings the rows make: a row without its claim, its value or its group is left out. The value is kept exactly. */
export function mappingsOf(rows: readonly MappingRow[]): GroupMapping[] {
  return rows.flatMap((row) =>
    row.claim.trim() === "" || row.value === "" || row.group === null
      ? []
      : [{ claim: row.claim.trim(), value: row.value, groupId: row.group.id }],
  );
}

/** Whether two lists of mappings are the same, in the same order. */
export function sameMappings(one: readonly GroupMapping[], other: readonly GroupMapping[]): boolean {
  return (
    one.length === other.length &&
    one.every((mapping, index) => {
      const that = other[index];
      return that !== undefined && mapping.claim === that.claim && mapping.value === that.value && mapping.groupId === that.groupId;
    })
  );
}

/** A part of the provider's form or page: its heading, then what it holds. */
function Part({ title, hint, children }: { title: string; hint?: string; children: ReactNode }) {
  return (
    <VStack gap={2}>
      <Heading level={3}>{title}</Heading>
      {hint === undefined ? null : (
        <Text type="supporting" color="secondary">
          {hint}
        </Text>
      )}
      {children}
    </VStack>
  );
}

/** A part a kind does not take, with the sentence that says why. */
export function AbsentPart({ title, why }: { title: string; why: string }) {
  return (
    <Part title={title}>
      <Text color="secondary">{why}</Text>
    </Part>
  );
}

/** Each domain named, with a mark beside the ones the tenant does not hold verified; nothing when they cannot be read. */
export function LinkingMarks({
  names,
  domains,
  text,
}: {
  names: readonly string[];
  domains: ReadonlyMap<string, Domain> | null;
  text: Messages;
}) {
  if (domains === null || !names.some((name) => !routes(domains.get(name)))) {
    return null;
  }
  return (
    <VStack gap={1}>
      <VStack as="ul" gap={1} hAlign="start">
        {names
          .filter((name) => !routes(domains.get(name)))
          .map((name) => (
            <HStack as="li" key={name} gap={2} vAlign="center">
              <span className="console-mono">{name}</span>
              <Badge variant="warning" label={text.linksNothingYet} />
            </HStack>
          ))}
      </VStack>
      <Text type="supporting" color="secondary">
        {text.linksNothingYetHint}
      </Text>
    </VStack>
  );
}

/** The automatic linking domains of the form: one a line, with the marks of those that link nothing yet. */
// Kept from rendering again while another field of the form is typed in.
export const AutomaticLinkingField = memo(function AutomaticLinkingField({
  value,
  onChange,
  domains,
  text,
}: {
  value: string;
  onChange: (typed: string) => void;
  domains: ReadonlyMap<string, Domain> | null;
  text: Messages;
}) {
  return (
    <Part title={text.automaticLinkingTitle}>
      <TextArea
        label={text.automaticLinkingLabel}
        description={text.automaticLinkingHint}
        value={value}
        onChange={onChange}
        rows={3}
        width="100%"
      />
      <LinkingMarks names={domainsOf(value)} domains={domains} text={text} />
    </Part>
  );
});

/** A row for each field the provider gives, with who wins it, and what each choice does. */
// Kept from rendering again while another field of the form is typed in.
export const PrecedenceField = memo(function PrecedenceField({
  fields,
  choices,
  onChange,
  definitions,
  text,
}: {
  fields: readonly string[];
  choices: Record<string, Precedence>;
  onChange: (choices: Record<string, Precedence>) => void;
  definitions: readonly AttributeDefinition[] | null;
  text: Messages;
}) {
  const options = PRECEDENCES.map((value) => ({ value, label: named(text.precedenceNames, value) }));
  return (
    <Part title={text.precedenceTitle} hint={text.precedenceLead}>
      {fields.map((field) => {
        const chosen = choices[field] ?? "once";
        return (
          <VStack key={field} gap={1}>
            <Selector
              label={precedenceLabel(field, text, definitions)}
              value={chosen}
              onChange={(value: string) =>
                onChange({ ...choices, [field]: PRECEDENCES.find((known) => known === value) ?? "once" })
              }
              options={options}
              width="100%"
            />
            {chosen === "provider" && personEdits(field, definitions) ? (
              <Text type="supporting" color="secondary">
                {text.precedenceReplacesTheirs}
              </Text>
            ) : null}
          </VStack>
        );
      })}
      <Text type="supporting" color="secondary">
        {text.precedenceHint}
      </Text>
    </Part>
  );
});

/** One mapping as a line: the claim, the value, and the group it gives, a link to it when there is a way there. */
export function MappingLine({
  mapping,
  groupNames,
  href,
  onFollow,
  text,
}: {
  mapping: GroupMapping;
  groupNames: ReadonlyMap<string, string> | null;
  href?: string;
  onFollow?: (event: MouseEvent) => void;
  text: Messages;
}) {
  const name = groupNames?.get(mapping.groupId);
  return (
    <HStack as="li" gap={2} wrap="wrap" vAlign="center">
      <span className="console-mono">{mapping.claim}</span>
      <span aria-hidden="true">=</span>
      <span className="console-mono console-wrap">{mapping.value}</span>
      <Text color="secondary">{text.mappingGives}</Text>
      {name !== undefined && href !== undefined ? (
        <Link href={href} onClick={onFollow}>
          {name}
        </Link>
      ) : (
        <span className={name === undefined ? "console-mono" : undefined}>{name ?? mapping.groupId}</span>
      )}
    </HStack>
  );
}

/**
 * The group mappings of the form: each the claim, the exact value and a
 * group chosen by name. Shown read only to someone who may not change
 * groups, whose form never sends them.
 */
// Kept from rendering again while another field of the form is typed in.
export const GroupMappingsField = memo(function GroupMappingsField({
  rows,
  onChange,
  mayChange,
  client,
  groupNames,
  text,
}: {
  rows: MappingRow[];
  onChange: (rows: MappingRow[]) => void;
  mayChange: boolean;
  client: Client;
  groupNames: ReadonlyMap<string, string> | null;
  text: Messages;
}) {
  if (!mayChange) {
    const mappings = mappingsOf(rows);
    return (
      <Part title={text.groupMappingsTitle} hint={text.groupMappingsHint}>
        {mappings.length === 0 ? (
          <Text color="secondary">{text.noPairs}</Text>
        ) : (
          <VStack as="ul" gap={1} hAlign="start">
            {mappings.map((mapping, row) => (
              <MappingLine key={row} mapping={mapping} groupNames={groupNames} text={text} />
            ))}
          </VStack>
        )}
        <Text type="supporting" color="secondary">
          {text.groupMappingsReadOnly}
        </Text>
      </Part>
    );
  }
  const set = (row: number, changed: Partial<MappingRow>) =>
    onChange(rows.map((current, index) => (index === row ? { ...current, ...changed } : current)));
  return (
    <Part title={text.groupMappingsTitle} hint={text.groupMappingsHint}>
      {rows.length === 0 ? <Text color="secondary">{text.noPairs}</Text> : null}
      {rows.map((row, index) => (
        // A mapping is known by its place: two may be empty yet.
        <VStack key={index} gap={2}>
          <HStack gap={2} vAlign="end">
            <TextInput
              label={text.mappingClaimLabel(index + 1)}
              value={row.claim}
              onChange={(claim) => set(index, { claim })}
              autoComplete="off"
              autoCapitalize="none"
              hasSpellCheck={false}
              width="45%"
            />
            <TextInput
              label={text.mappingValueLabel(index + 1)}
              value={row.value}
              onChange={(value) => set(index, { value })}
              autoComplete="off"
              autoCapitalize="none"
              hasSpellCheck={false}
              width="45%"
            />
            <IconButton
              variant="ghost"
              label={text.removeMapping(index + 1)}
              icon={<Icon icon={X} />}
              onClick={() => onChange(rows.filter((_, other) => other !== index))}
            />
          </HStack>
          <ChooseByName
            kind="group"
            client={client}
            label={text.mappingGroupLabel(index + 1)}
            value={row.group}
            onChange={(group) => set(index, { group })}
            text={text}
          />
        </VStack>
      ))}
      <HStack>
        <Button
          size="sm"
          label={text.addMapping}
          icon={<Icon icon={Plus} />}
          isDisabled={rows.length >= MOST_GROUP_MAPPINGS}
          onClick={() => onChange([...rows, { claim: "", value: "", group: null }])}
        />
      </HStack>
    </Part>
  );
});

/** The three disable policies, each with what happens to the people linked to the provider. */
// Kept from rendering again while another field of the form is typed in.
export const DisablePolicyField = memo(function DisablePolicyField({
  label,
  value,
  onChange,
  text,
}: {
  label: string;
  value: DisablePolicy;
  onChange: (policy: DisablePolicy) => void;
  text: Messages;
}) {
  return (
    <RadioList
      label={label}
      value={value}
      onChange={(chosen) => onChange(DISABLE_POLICIES.find((policy) => policy === chosen) ?? "keep")}
      size="sm"
    >
      {DISABLE_POLICIES.map((policy) => (
        <RadioListItem
          key={policy}
          value={policy}
          label={named(text.disablePolicyNames, policy)}
          description={named(text.disablePolicyHints, policy)}
        />
      ))}
    </RadioList>
  );
});

/** The run of a disable policy in progress: which, since when, and how many people it reached. */
export function PolicyRunBanner({ run, text }: { run: PolicyRun; text: Messages }) {
  return (
    <Banner
      status="info"
      title={text.policyRunBanner(named(text.disablePolicyNames, run.policy), moment(run.startedAt, text), run.people)}
      description={text.policyRunHint}
    />
  );
}

/** What a page shows of a provider's precedence: each field it gives, with who wins it. */
export function precedenceRows(
  provider: Provider,
  definitions: readonly AttributeDefinition[] | null,
  text: Messages,
): [string, string][] {
  const claims = provider.directory?.claimAttributes ?? provider.saml?.claimAttributes ?? {};
  return precedenceFields(provider.kind, claims, Object.keys(provider.customAttributes)).map((field) => [
    precedenceLabel(field, text, definitions),
    named(text.precedenceNames, provider.precedence[field] ?? "once"),
  ]);
}
