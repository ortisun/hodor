import { Selector } from "@astryxdesign/core/Selector";
import { Switch } from "@astryxdesign/core/Switch";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import {
  type AttributeDefinition,
  type AttributeValue,
  CLAIMS,
  type Client,
  type EmailChange,
  type User,
} from "../client";
import { type Messages, moment } from "../messages";
import { SettingsForm } from "../parts/SettingsForm";

// The forms of a person's page: their profile, their address, a temporary
// password, their standard claims and their custom attributes. See
// docs/architecture/admin-console.md, "A person's page".

interface PersonFormProps {
  user: User;
  client: Client;
  /** What the person types to confirm an action of level 2: their address, or their identifier. */
  typed: string;
  who: string;
  onLatest: () => void;
  onClose: () => void;
  text: Messages;
}

/** The person's username, when they have one. */
export function usernameOf(user: User): string | null {
  return user.identifiers.find((identifier) => identifier.kind === "username")?.value ?? null;
}

/** The display name, the language and the username; only what changed is sent. */
export function ChangePersonForm({
  user,
  client,
  who,
  onLatest,
  onClose,
  onSaved,
  text,
}: Omit<PersonFormProps, "typed"> & { onSaved: (user: User) => void }) {
  const [displayName, setDisplayName] = useState(user.displayName ?? "");
  const [locale, setLocale] = useState(user.locale ?? "");
  const before = usernameOf(user) ?? "";
  const [username, setUsername] = useState(before);
  return (
    <SettingsForm
      action="changeUser"
      title={text.personChangeTitle(who)}
      lead={text.personChangeLead}
      submitLabel={text.personSave}
      ready={displayName.trim().length <= 200}
      onSubmit={async () => {
        const change: Parameters<Client["changeUser"]>[1] = {};
        if (displayName.trim() !== (user.displayName ?? "")) change.displayName = displayName;
        if (locale.trim() !== (user.locale ?? "")) change.locale = locale;
        if (username.trim() !== before) change.username = username;
        onSaved(Object.keys(change).length === 0 ? user : await client.changeUser(user.id, change));
      }}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
    >
      <TextInput
        label={text.displayNameLabel}
        description={text.personDisplayNameHint}
        value={displayName}
        onChange={setDisplayName}
        autoComplete="off"
        width="100%"
      />
      <TextInput
        label={text.language}
        description={text.personLocaleHint}
        value={locale}
        onChange={setLocale}
        autoComplete="off"
        autoCapitalize="none"
        width="50%"
      />
      <TextInput
        label={text.usernameLabel}
        description={text.usernameHint}
        value={username}
        onChange={setUsername}
        autoComplete="off"
        autoCapitalize="none"
        hasSpellCheck={false}
        width="100%"
      />
    </SettingsForm>
  );
}

/** A link to a new address; nothing changes until the person follows it. */
export function ChangeEmailForm({
  user,
  client,
  typed,
  who,
  onClose,
  onSent,
  text,
}: Omit<PersonFormProps, "onLatest"> & { onSent: (change: EmailChange) => void }) {
  const [email, setEmail] = useState("");
  return (
    <SettingsForm
      action="changeEmail"
      title={text.changeEmailTitle(who)}
      lead={text.changeEmailLead}
      submitLabel={text.sendLink}
      typed={typed}
      ready={email.trim().includes("@")}
      onSubmit={async () => onSent(await client.changeEmail(user.id, email))}
      onClose={onClose}
      text={text}
    >
      <TextInput
        type="email"
        label={text.newEmailLabel}
        value={email}
        onChange={setEmail}
        autoComplete="off"
        autoCapitalize="none"
        hasSpellCheck={false}
        width="100%"
      />
    </SettingsForm>
  );
}

/** What is said once the link was sent. */
export function emailSent(change: EmailChange, text: Messages): string {
  return text.emailLinkSent(change.email, moment(change.expiresAt, text));
}

/**
 * A temporary password, typed twice in fields that hide it. It lives in
 * this form only: sent once, and forgotten when the form closes.
 */
export function PasswordForm({ user, client, typed, who, onClose, onGiven, text }: Omit<PersonFormProps, "onLatest"> & { onGiven: () => void }) {
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");
  const differ = again !== "" && password !== again;
  return (
    <SettingsForm
      action="givePassword"
      title={text.givePasswordTitle(who)}
      lead={text.givePasswordLead}
      submitLabel={text.givePasswordButton}
      typed={typed}
      ready={password !== "" && password === again}
      onSubmit={async () => {
        await client.givePassword(user.id, password);
        onGiven();
      }}
      onClose={onClose}
      text={text}
    >
      <TextInput
        type="password"
        label={text.temporaryPasswordLabel}
        value={password}
        onChange={setPassword}
        autoComplete="new-password"
        width="100%"
      />
      <TextInput
        type="password"
        label={text.temporaryPasswordAgainLabel}
        value={again}
        onChange={setAgain}
        autoComplete="new-password"
        status={differ ? { type: "error", message: text.passwordsDiffer } : undefined}
        width="100%"
      />
    </SettingsForm>
  );
}

/** Every standard claim, a field left empty removing it, and whether the telephone number is verified. */
export function ClaimsForm({
  user,
  client,
  who,
  onLatest,
  onClose,
  onSaved,
  text,
}: Omit<PersonFormProps, "typed"> & { onSaved: (user: User) => void }) {
  const [claims, setClaims] = useState<Record<string, string>>(() => Object.fromEntries(user.claims));
  const [verified, setVerified] = useState(user.phoneNumberVerified);
  return (
    <SettingsForm
      action="changeClaims"
      title={text.changeClaimsTitle(who)}
      lead={text.changeClaimsLead}
      submitLabel={text.saveClaims}
      onSubmit={async () => onSaved(await client.changeClaims(user.id, { claims, phoneNumberVerified: verified }))}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
      width={680}
    >
      {CLAIMS.map((claim) => (
        <TextInput
          key={claim}
          label={text.claimLabel(claim)}
          value={claims[claim] ?? ""}
          onChange={(value) => setClaims((current) => ({ ...current, [claim]: value }))}
          autoComplete="off"
          width="100%"
        />
      ))}
      <Switch label={text.phoneVerifiedLabel} value={verified} onChange={setVerified} />
    </SettingsForm>
  );
}

const DATE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;
const WHOLE = /^-?[0-9]+$/;
const YES = "yes";
const NO = "no";
const NONE = "";

/** A value as a form field holds it: a text, `yes` or `no` for a boolean, empty for none. */
export function typedOf(value: AttributeValue | undefined): string {
  if (value === undefined) {
    return NONE;
  }
  if (typeof value === "boolean") {
    return value ? YES : NO;
  }
  return String(value);
}

/** Whether a value typed fits its attribute's type and bounds; an empty one fits unless it is required. */
export function fits(definition: AttributeDefinition, typed: string): boolean {
  const trimmed = typed.trim();
  if (trimmed === "") {
    return !definition.required;
  }
  switch (definition.type) {
    case "integer": {
      if (!WHOLE.test(trimmed)) {
        return false;
      }
      const number = Number(trimmed);
      return (
        Number.isSafeInteger(number) &&
        (definition.minimum === null || number >= definition.minimum) &&
        (definition.maximum === null || number <= definition.maximum)
      );
    }
    case "date":
      return DATE.test(trimmed);
    case "boolean":
      return trimmed === YES || trimmed === NO;
    case "text":
      return trimmed.length <= (definition.maxLength ?? 200);
  }
}

/** A value typed as the interface takes it; `null` for none. */
export function valueOf(definition: AttributeDefinition, typed: string): AttributeValue | null {
  const trimmed = typed.trim();
  if (trimmed === "") {
    return null;
  }
  switch (definition.type) {
    case "integer":
      return Number(trimmed);
    case "boolean":
      return trimmed === YES;
    default:
      return trimmed;
  }
}

/** A person's value of an attribute, in words. */
export function shownValue(value: AttributeValue, text: Messages): string {
  return typeof value === "boolean" ? (value ? text.oauthYes : text.oauthNo) : String(value);
}

/** The field of one attribute, of its type: a text, a whole number, a choice, a date. */
function AttributeField({
  definition,
  value,
  onChange,
  text,
}: {
  definition: AttributeDefinition;
  value: string;
  onChange: (value: string) => void;
  text: Messages;
}) {
  const label = definition.required ? text.attributeRequiredMark(definition.displayName) : definition.displayName;
  const none = { value: NONE, label: text.attributeNone };
  if (definition.type === "boolean") {
    return (
      <Selector
        label={label}
        value={value}
        onChange={onChange}
        options={[
          ...(definition.required ? [] : [none]),
          { value: YES, label: text.oauthYes },
          { value: NO, label: text.oauthNo },
        ]}
      />
    );
  }
  if (definition.type === "text" && definition.allowedValues !== null) {
    return (
      <Selector
        label={label}
        value={value}
        onChange={onChange}
        options={[...(definition.required ? [] : [none]), ...definition.allowedValues.map((allowed) => ({ value: allowed, label: allowed }))]}
      />
    );
  }
  const description =
    definition.type === "integer"
      ? text.attributeWholeHint(definition.minimum, definition.maximum)
      : definition.type === "date"
        ? text.attributeDateHint
        : text.attributeTextHint(definition.maxLength ?? 200);
  return (
    <TextInput
      label={label}
      description={description}
      value={value}
      onChange={onChange}
      inputMode={definition.type === "integer" ? "numeric" : undefined}
      status={fits(definition, value) || value.trim() === "" ? undefined : { type: "error", message: description }}
      autoComplete="off"
      width="100%"
    />
  );
}

/** Every attribute of the schema, a field of its type each; one left empty removes its value. */
export function AttributesForm({
  user,
  client,
  who,
  definitions,
  onLatest,
  onClose,
  onSaved,
  text,
}: Omit<PersonFormProps, "typed"> & { definitions: AttributeDefinition[]; onSaved: (user: User) => void }) {
  const [values, setValues] = useState<Record<string, string>>(() =>
    Object.fromEntries(definitions.map((definition) => [definition.name, typedOf(user.attributes[definition.name])])),
  );
  return (
    <SettingsForm
      action="changeAttributes"
      title={text.changeAttributesTitle(who)}
      lead={text.changeAttributesLead}
      submitLabel={text.saveAttributes}
      ready={definitions.every((definition) => fits(definition, values[definition.name] ?? ""))}
      onSubmit={async () => {
        const sent: Record<string, AttributeValue> = {};
        for (const definition of definitions) {
          const value = valueOf(definition, values[definition.name] ?? "");
          if (value !== null) {
            sent[definition.name] = value;
          }
        }
        onSaved(await client.changeAttributes(user.id, sent));
      }}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
    >
      {definitions.length === 0 ? <Text color="secondary">{text.noAttributesDefined}</Text> : null}
      {definitions.map((definition) => (
        <AttributeField
          key={definition.name}
          definition={definition}
          value={values[definition.name] ?? ""}
          onChange={(value) => setValues((current) => ({ ...current, [definition.name]: value }))}
          text={text}
        />
      ))}
    </SettingsForm>
  );
}
