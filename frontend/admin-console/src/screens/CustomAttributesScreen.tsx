import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Selector } from "@astryxdesign/core/Selector";
import { Switch } from "@astryxdesign/core/Switch";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useState } from "react";
import { may } from "../actions";
import { ATTRIBUTE_TYPES, type AttributeDefinition, type AttributeSettings, type AttributeType, type Client } from "../client";
import { type Messages, named } from "../messages";
import { Confirm } from "../parts/Confirm";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { linesIn, SettingsForm } from "../parts/SettingsForm";
import { Page, type ScreenProps } from "./shared";

// The tenant's schema of custom attributes: a table of its attributes, a
// form that defines one or changes it, and their removal. See
// docs/architecture/admin-console.md, "Custom attributes".

const NAME = /^[a-z][a-z0-9_]{0,63}$/;
const WHOLE = /^-?[0-9]+$/;
/** The attributes of SCIM's enterprise extension an attribute may be read from. */
const SCIM_ATTRIBUTES = ["employeeNumber", "costCenter", "organization", "division", "department"] as const;
const NO_SCIM = "";

type Row = { id: string; definition: AttributeDefinition };

/** A whole number typed, or `null` for nothing; `undefined` for something that is not one. */
function boundOf(typed: string): number | null | undefined {
  const trimmed = typed.trim();
  if (trimmed === "") {
    return null;
  }
  return WHOLE.test(trimmed) && Number.isSafeInteger(Number(trimmed)) ? Number(trimmed) : undefined;
}

export function CustomAttributesScreen({ client, me, text, say }: ScreenProps) {
  const [schema, again] = useLoaded<AttributeDefinition[]>(useCallback(() => client.allAttributeDefinitions(), [client]));
  /** The form open: `null` for a new attribute, the attribute read again for a change. */
  const [editing, setEditing] = useState<{ current: AttributeDefinition | null } | null>(null);
  const [removing, setRemoving] = useState<AttributeDefinition | null>(null);
  const [reading, setReading] = useState<string | null>(null);
  const mayDefine = may(me.permissions, "defineAttribute");
  const mayRemove = may(me.permissions, "removeAttribute");

  async function change(definition: AttributeDefinition) {
    // The form starts from a read of the attribute, whose tag the change sends.
    setReading(definition.name);
    try {
      setEditing({ current: await client.getAttributeDefinition(definition.name) });
    } catch {
      again();
    } finally {
      setReading(null);
    }
  }

  return (
    <Page
      title={text.customAttributes}
      lead={text.customAttributesLead}
      actions={mayDefine ? <Button variant="primary" label={text.defineAttribute} onClick={() => setEditing({ current: null })} /> : null}
    >
      <Card>
        {schema.state === "loading" ? <Waiting text={text} /> : null}
        {schema.state === "failed" ? <Failed failure={schema.failure} again={again} text={text} /> : null}
        {schema.state === "loaded" ? (
          <Table<Row>
            data={schema.value.map((definition) => ({ id: definition.name, definition }))}
            idKey="id"
            emptyState={<EmptyState title={text.noAttributes} description={text.noAttributesHint} isCompact />}
            columns={[
              {
                key: "name",
                header: text.columnName,
                renderCell: ({ definition }) => <span className="console-mono">{definition.name}</span>,
              },
              { key: "display", header: text.columnDisplayName, renderCell: ({ definition }) => definition.displayName },
              {
                key: "type",
                header: text.columnType,
                renderCell: ({ definition }) => named(text.attributeTypes, definition.type),
              },
              {
                key: "required",
                header: text.columnRequired,
                renderCell: ({ definition }) => (definition.required ? <Badge label={text.oauthYes} /> : text.oauthNo),
              },
              {
                key: "editable",
                header: text.columnEditableBy,
                renderCell: ({ definition }) => named(text.editableByNames, definition.editableBy),
              },
              {
                key: "actions",
                header: "",
                align: "end",
                renderCell: ({ definition }) => (
                  <HStack gap={2} justify="end">
                    {mayDefine ? (
                      <Button
                        size="sm"
                        label={text.personChange}
                        isLoading={reading === definition.name}
                        onClick={() => void change(definition)}
                      />
                    ) : null}
                    {mayRemove ? <Button size="sm" label={text.remove} onClick={() => setRemoving(definition)} /> : null}
                  </HStack>
                ),
              },
            ]}
          />
        ) : null}
      </Card>

      {editing !== null ? (
        <AttributeForm
          client={client}
          current={editing.current}
          onLatest={() => {
            setEditing(null);
            again();
          }}
          onClose={() => setEditing(null)}
          onSaved={(saved) => {
            setEditing(null);
            say(text.attributeSaved(saved.displayName));
            again();
          }}
          text={text}
        />
      ) : null}

      {removing !== null ? (
        <Confirm
          action="removeAttribute"
          title={text.removeAttributeTitle(removing.displayName)}
          confirmLabel={text.removeAttributeButton}
          typed={removing.name}
          onClose={() => setRemoving(null)}
          onConfirm={async () => {
            await client.getAttributeDefinition(removing.name);
            await client.removeAttribute(removing.name);
            setRemoving(null);
            say(text.attributeRemoved(removing.displayName));
            again();
          }}
          text={text}
        >
          <Text>{text.removeAttributeLead}</Text>
        </Confirm>
      ) : null}
    </Page>
  );
}

interface AttributeFormProps {
  client: Client;
  /** The attribute changed, read with its tag; `null` to define a new one. */
  current: AttributeDefinition | null;
  onLatest: () => void;
  onClose: () => void;
  onSaved: (saved: AttributeDefinition) => void;
  text: Messages;
}

/**
 * The definition of an attribute: its name and its type when it is new,
 * which never change after, and what each type takes.
 */
export function AttributeForm({ client, current, onLatest, onClose, onSaved, text }: AttributeFormProps) {
  const [name, setName] = useState(current?.name ?? "");
  const [displayName, setDisplayName] = useState(current?.displayName ?? "");
  const [type, setType] = useState<AttributeType>(current?.type ?? "text");
  const [maxLength, setMaxLength] = useState(current?.maxLength === null || current === null ? "" : String(current.maxLength));
  const [allowed, setAllowed] = useState((current?.allowedValues ?? []).join("\n"));
  const [minimum, setMinimum] = useState(current?.minimum === null || current === null ? "" : String(current.minimum));
  const [maximum, setMaximum] = useState(current?.maximum === null || current === null ? "" : String(current.maximum));
  const [required, setRequired] = useState(current?.required ?? false);
  const [editableBy, setEditableBy] = useState<"person" | "administrators">(current?.editableBy ?? "administrators");
  const [scim, setScim] = useState(current?.scimAttribute ?? NO_SCIM);

  const length = boundOf(maxLength);
  const least = boundOf(minimum);
  const most = boundOf(maximum);
  const values = linesIn(allowed);
  const ready =
    NAME.test(name.trim()) &&
    displayName.trim().length <= 100 &&
    (type !== "text" || (length !== undefined && (length === null || (length >= 1 && length <= 200)) && values.length <= 50)) &&
    (type !== "integer" || (least !== undefined && most !== undefined && (least === null || most === null || least <= most)));

  function settings(): AttributeSettings {
    return {
      displayName,
      type,
      maxLength: type === "text" ? (length ?? null) : null,
      allowedValues: type === "text" && values.length > 0 ? values : null,
      minimum: type === "integer" ? (least ?? null) : null,
      maximum: type === "integer" ? (most ?? null) : null,
      required,
      editableBy,
      scimAttribute: scim === NO_SCIM ? null : scim,
    };
  }

  return (
    <SettingsForm
      action="defineAttribute"
      title={current === null ? text.defineAttribute : text.changeAttributeTitle(current.displayName)}
      submitLabel={text.saveAttribute}
      ready={ready}
      onSubmit={async () => onSaved(await client.defineAttribute(name, settings()))}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
    >
      {current === null ? (
        <>
          <TextInput
            label={text.attributeNameLabel}
            description={text.attributeNameHint}
            value={name}
            onChange={setName}
            autoComplete="off"
            autoCapitalize="none"
            hasSpellCheck={false}
            width="100%"
          />
          <Selector
            label={text.attributeTypeLabel}
            description={text.attributeTypeHint}
            value={type}
            onChange={(chosen) => setType(chosen as AttributeType)}
            options={ATTRIBUTE_TYPES.map((value) => ({ value, label: named(text.attributeTypes, value) }))}
          />
        </>
      ) : null}
      <TextInput
        label={text.attributeDisplayNameLabel}
        description={text.attributeDisplayNameHint}
        value={displayName}
        onChange={setDisplayName}
        autoComplete="off"
        width="100%"
      />
      {type === "text" ? (
        <>
          <TextInput
            label={text.maxLengthLabel}
            description={text.maxLengthHint}
            value={maxLength}
            onChange={setMaxLength}
            inputMode="numeric"
            autoComplete="off"
            width="50%"
          />
          <TextArea
            label={text.allowedValuesLabel}
            description={text.allowedValuesHint}
            value={allowed}
            onChange={setAllowed}
            rows={4}
            width="100%"
          />
        </>
      ) : null}
      {type === "integer" ? (
        <HStack gap={3}>
          <TextInput
            label={text.minimumLabel}
            description={text.boundHint}
            value={minimum}
            onChange={setMinimum}
            autoComplete="off"
            width="50%"
          />
          <TextInput
            label={text.maximumLabel}
            description={text.boundHint}
            value={maximum}
            onChange={setMaximum}
            autoComplete="off"
            width="50%"
          />
        </HStack>
      ) : null}
      <Switch label={text.attributeRequiredLabel} value={required} onChange={setRequired} />
      <Selector
        label={text.editableByLabel}
        value={editableBy}
        onChange={(chosen) => setEditableBy(chosen === "person" ? "person" : "administrators")}
        options={[
          { value: "administrators", label: named(text.editableByNames, "administrators") },
          { value: "person", label: named(text.editableByNames, "person") },
        ]}
      />
      <Selector
        label={text.scimAttributeLabel}
        description={text.scimAttributeHint}
        value={scim}
        onChange={setScim}
        options={[{ value: NO_SCIM, label: text.scimNone }, ...SCIM_ATTRIBUTES.map((value) => ({ value, label: value }))]}
      />
      {current !== null ? <Banner status="info" title={text.attributeBoundsWarning} /> : null}
    </SettingsForm>
  );
}
