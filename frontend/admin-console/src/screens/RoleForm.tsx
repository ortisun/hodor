import { Banner } from "@astryxdesign/core/Banner";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import type { Client, ResourceServer, RoleDefinition } from "../client";
import type { Messages } from "../messages";
import { linesIn, SettingsForm } from "../parts/SettingsForm";

/** A role as the console names it: `<audience>#<role>`. */
export function reference(role: { namespace: string; name: string }): string {
  return `${role.namespace}#${role.name}`;
}

/** A role's permissions as the form writes them: one a line, `name` or `name if condition`. */
export function permissionLines(role: RoleDefinition): string {
  return role.permissions
    .map((held) => (held.condition === null ? held.name : `${held.name} if ${held.condition}`))
    .join("\n");
}

/** Reads the form's lines back. The server checks every name and condition. */
export function readPermissionLines(lines: string): RoleDefinition["permissions"] {
  return linesIn(lines).map((line) => {
    const at = line.indexOf(" if ");
    return at < 0
      ? { name: line, condition: null }
      : { name: line.slice(0, at).trim(), condition: line.slice(at + 4).trim() };
  });
}

/** Reads the included roles, one a line as `<audience>#<role>`; the first line that is not one, when there is. */
export function readIncludes(lines: string): { includes: RoleDefinition["includes"]; wrong: string | null } {
  const includes: RoleDefinition["includes"] = [];
  for (const line of linesIn(lines)) {
    const at = line.lastIndexOf("#");
    if (at <= 0 || at === line.length - 1 || /\s/.test(line)) {
      return { includes, wrong: line };
    }
    includes.push({ namespace: line.slice(0, at), name: line.slice(at + 1) });
  }
  return { includes, wrong: null };
}

interface Props {
  client: Client;
  /** The resource server the role is of. */
  server: Pick<ResourceServer, "id" | "audience">;
  /** The role as it was read when the form opened; `null` to define one. */
  current: RoleDefinition | null;
  text: Messages;
  onDone: (role: RoleDefinition) => void;
  onLatest: () => void;
  onClose: () => void;
}

/**
 * The form of a role: its name, given once, its description, its
 * permissions with their conditions, and the roles it includes. A role
 * that exists is read when the form opens, so that the change carries the
 * tag of what the form shows.
 */
export function RoleForm({ client, server, current, text, onDone, onLatest, onClose }: Props) {
  const [name, setName] = useState(current?.name ?? "");
  const [description, setDescription] = useState(current?.description ?? "");
  const [permissions, setPermissions] = useState(current === null ? "" : permissionLines(current));
  const [includes, setIncludes] = useState(current === null ? "" : current.includes.map(reference).join("\n"));
  // What is wrong is said as it is typed, and nothing is sent until it is right.
  const { wrong } = readIncludes(includes);

  return (
    <SettingsForm
      action="defineRole"
      title={current === null ? text.defineRoleTitle(server.audience) : text.editRoleTitle(reference(current))}
      submitLabel={text.saveRole}
      ready={name.trim() !== "" && wrong === null}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
      width={640}
      onSubmit={async () => {
        const read = readIncludes(includes);
        const role: RoleDefinition = {
          namespace: server.audience,
          name: name.trim(),
          description: description.trim(),
          permissions: readPermissionLines(permissions),
          includes: read.includes,
        };
        await client.defineRole(server.id, role);
        onDone(role);
      }}
    >
      {wrong === null ? null : <Banner status="error" title={text.roleIncludesInvalid(wrong)} role="alert" />}
      <TextInput
        label={text.roleNameLabel}
        value={name}
        onChange={setName}
        isDisabled={current !== null}
        autoComplete="off"
        autoCapitalize="none"
        hasSpellCheck={false}
        hasAutoFocus={current === null}
        width="100%"
      />
      <TextInput label={text.roleDescriptionLabel} value={description} onChange={setDescription} width="100%" />
      <TextArea
        label={text.rolePermissionsLabel}
        description={text.rolePermissionsHint}
        value={permissions}
        onChange={setPermissions}
        rows={6}
        width="100%"
      />
      <TextArea
        label={text.roleIncludesLabel}
        description={text.roleIncludesHint}
        value={includes}
        onChange={setIncludes}
        rows={3}
        width="100%"
      />
    </SettingsForm>
  );
}
