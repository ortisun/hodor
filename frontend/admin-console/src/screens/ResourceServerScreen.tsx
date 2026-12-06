import { Badge } from "@astryxdesign/core/Badge";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import { may } from "../actions";
import type { DeclaredPermission, Failure, ResourceServer, RoleDefinition } from "../client";
import { Confirm, Consequence } from "../parts/Confirm";
import { asFailure, Failed, useLoaded, Waiting } from "../parts/Loaded";
import { SettingsForm } from "../parts/SettingsForm";
import { AccessEntries } from "./AccessEntries";
import { Section } from "./ResourceServerSection";
import { BindingSection } from "./BindingSection";
import { DetailsTypes } from "./DetailsTypes";
import { ResourceServerForm } from "./ResourceServerForm";
import { permissionLines, reference, RoleForm } from "./RoleForm";
import { follow, Page, type ScreenProps } from "./shared";

/**
 * One resource server: what it is, the permissions it declares, its roles,
 * the engine that answers for it, its access control list and its types
 * of authorization details. See
 * docs/architecture/admin-console.md, "Resource servers and roles".
 */
export function ResourceServerScreen({ id, client, me, text, go, path, say }: ScreenProps & { id: string }) {
  const load = useCallback(() => client.getResourceServer(id), [client, id]);
  const [loading, again, replace] = useLoaded<ResourceServer>(load);
  const [changing, setChanging] = useState(false);
  const props = { client, me, text, say };

  const above = (
    <Breadcrumbs variant="supporting">
      <BreadcrumbItem
        href={path({ name: "authorization" })}
        onClick={(event) => follow(event, go, { name: "authorization" })}
      >
        {text.rolesAndPermissions}
      </BreadcrumbItem>
      <BreadcrumbItem>{text.resourceServerPageTitle}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (loading.state !== "loaded") {
    return (
      <Page title={text.resourceServerPageTitle} above={above}>
        {loading.state === "loading" ? (
          <Waiting text={text} />
        ) : (
          <Failed failure={loading.failure} again={again} text={text} />
        )}
      </Page>
    );
  }
  const server = loading.value;

  return (
    <Page
      title={server.name}
      above={above}
      lead={<span className="console-mono console-wrap">{server.audience}</span>}
      actions={
        may(me.permissions, "changeResourceServer") ? (
          <Button label={text.changeResourceServer} onClick={() => setChanging(true)} />
        ) : null
      }
    >
      <Card>
        <MetadataList>
          <MetadataListItem label={text.audienceLabel}>
            <span className="console-mono console-wrap">{server.audience}</span>
          </MetadataListItem>
          <MetadataListItem label={text.resourceServerApplication}>
            <Link
              href={path({ name: "application", id: server.applicationId })}
              onClick={(event) => follow(event, go, { name: "application", id: server.applicationId })}
            >
              <span className="console-mono">{server.applicationId}</span>
            </Link>
          </MetadataListItem>
          <MetadataListItem label={text.definedScopesLabel}>
            {server.scopes.length === 0 ? text.noScopes : server.scopes.map((scope) => scope.name).join(", ")}
          </MetadataListItem>
        </MetadataList>
      </Card>

      {me.permissions.includes("roles:read") ? (
        <>
          <Permissions server={server} {...props} />
          <Roles server={server} {...props} />
        </>
      ) : null}
      {me.permissions.includes("bindings:read") ? <BindingSection server={server} {...props} /> : null}
      {me.permissions.includes("access-entries:read") ? <AccessEntries server={server} {...props} /> : null}
      {me.permissions.includes("applications:read") ? <DetailsTypes server={server} {...props} /> : null}

      {changing ? (
        <ResourceServerForm
          current={server}
          text={text}
          submit={(_, name, scopes) => client.changeResourceServer(server.id, name, scopes)}
          onClose={() => setChanging(false)}
          onDone={(saved) => {
            replace(saved);
            setChanging(false);
            say(text.resourceServerSaved(saved.name));
          }}
        />
      ) : null}
    </Page>
  );
}

type PartProps = Pick<ScreenProps, "client" | "me" | "text" | "say"> & { server: ResourceServer };

/** The permissions a resource server declares, each written `resource:action`. */
function Permissions({ server, client, me, text, say }: PartProps) {
  const load = useCallback(() => client.listPermissions(server.id), [client, server.id]);
  const [loading, again] = useLoaded<DeclaredPermission[]>(load);
  const [declaring, setDeclaring] = useState(false);
  const [removing, setRemoving] = useState<DeclaredPermission | null>(null);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");

  return (
    <Section
      title={text.permissionsTitle}
      actions={
        may(me.permissions, "declarePermission") ? (
          <Button label={text.declarePermission} onClick={() => setDeclaring(true)} />
        ) : undefined
      }
    >
      {loading.state === "loading" ? <Waiting text={text} /> : null}
      {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
      {loading.state === "loaded" ? (
        <Table<{ id: string; permission: DeclaredPermission }>
          data={loading.value.map((permission) => ({ id: permission.name, permission }))}
          idKey="id"
          emptyState={<EmptyState title={text.noPermissions} description={text.noPermissionsHint} isCompact />}
          columns={[
            {
              key: "name",
              header: text.columnPermission,
              renderCell: ({ permission }) => <span className="console-mono">{permission.name}</span>,
            },
            { key: "description", header: text.columnDescription, renderCell: ({ permission }) => permission.description },
            {
              key: "remove",
              header: "",
              align: "end",
              renderCell: ({ permission }) =>
                may(me.permissions, "removePermission") ? (
                  <Button size="sm" label={text.remove} onClick={() => setRemoving(permission)} />
                ) : null,
            },
          ]}
        />
      ) : null}

      {declaring ? (
        <SettingsForm
          action="declarePermission"
          title={text.declarePermissionTitle(server.audience)}
          submitLabel={text.declare}
          ready={name.trim() !== ""}
          text={text}
          onClose={() => setDeclaring(false)}
          onSubmit={async () => {
            const declared = await client.declarePermission(server.id, name.trim(), description);
            setDeclaring(false);
            setName("");
            setDescription("");
            say(text.permissionDeclared(declared.name));
            again();
          }}
        >
          <TextInput
            label={text.permissionNameLabel}
            description={text.permissionNameHint}
            value={name}
            onChange={setName}
            autoComplete="off"
            autoCapitalize="none"
            hasSpellCheck={false}
            hasAutoFocus
            width="100%"
          />
          <TextInput
            label={text.permissionDescriptionLabel}
            value={description}
            onChange={setDescription}
            width="100%"
          />
        </SettingsForm>
      ) : null}

      {removing !== null ? (
        <Confirm
          action="removePermission"
          title={text.removePermissionTitle(removing.name)}
          confirmLabel={text.removeThePermission}
          typed={removing.name}
          text={text}
          onClose={() => setRemoving(null)}
          onConfirm={async () => {
            await client.removePermission(server.id, removing.name);
            setRemoving(null);
            say(text.permissionRemoved(removing.name));
            again();
          }}
        >
          <ul className="console-facts">
            <Consequence what={text.removePermissionConsequence} value={text.removePermissionConsequenceValue} />
          </ul>
        </Confirm>
      ) : null}
    </Section>
  );
}

type Editing = { kind: "define" } | { kind: "change"; role: RoleDefinition } | null;

/** The roles of a resource server, each read again when its form opens. */
function Roles({ server, client, me, text, say }: PartProps) {
  const load = useCallback(
    () => client.listRoles().then((roles) => roles.filter((role) => role.namespace === server.audience)),
    [client, server.audience],
  );
  const [loading, again] = useLoaded<RoleDefinition[]>(load);
  const [editing, setEditing] = useState<Editing>(null);
  const [opening, setOpening] = useState<string | null>(null);
  const [removing, setRemoving] = useState<RoleDefinition | null>(null);
  const [failure, setFailure] = useState<Failure | null>(null);

  async function change(role: RoleDefinition) {
    setOpening(role.name);
    setFailure(null);
    try {
      // The form shows the role as it is now, and its change carries this read's tag.
      setEditing({ kind: "change", role: await client.getRole(server.id, role.name) });
    } catch (thrown) {
      setFailure(asFailure(thrown));
    } finally {
      setOpening(null);
    }
  }

  return (
    <Section
      title={text.rolesOfServerTitle}
      actions={
        may(me.permissions, "defineRole") ? (
          <Button label={text.defineRole} onClick={() => setEditing({ kind: "define" })} />
        ) : undefined
      }
    >
      {failure !== null ? <Failed failure={failure} text={text} /> : null}
      {loading.state === "loading" ? <Waiting text={text} /> : null}
      {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
      {loading.state === "loaded" ? (
        <Table<{ id: string; role: RoleDefinition }>
          data={loading.value.map((role) => ({ id: role.name, role }))}
          idKey="id"
          emptyState={<EmptyState title={text.noRolesOfServer} isCompact />}
          columns={[
            {
              key: "role",
              header: text.columnRole,
              renderCell: ({ role }) => (
                <VStack gap={1}>
                  <span className="console-mono">{role.name}</span>
                  {role.description === "" ? null : (
                    <Text type="supporting" color="secondary">
                      {role.description}
                    </Text>
                  )}
                </VStack>
              ),
            },
            {
              key: "permissions",
              header: text.columnPermissions,
              renderCell: ({ role }) => (
                <span className="console-mono console-wrap">{permissionLines(role) || "—"}</span>
              ),
            },
            {
              key: "includes",
              header: text.columnIncludes,
              renderCell: ({ role }) =>
                role.includes.length === 0 ? "—" : (
                  <VStack gap={1}>
                    {role.includes.map((included) => (
                      <Badge key={reference(included)} label={reference(included)} />
                    ))}
                  </VStack>
                ),
            },
            {
              key: "actions",
              header: "",
              align: "end",
              renderCell: ({ role }) => (
                <HStack gap={2} justify="end">
                  {may(me.permissions, "defineRole") ? (
                    <Button
                      size="sm"
                      label={text.editRole}
                      isLoading={opening === role.name}
                      onClick={() => void change(role)}
                    />
                  ) : null}
                  {may(me.permissions, "removeRole") ? (
                    <Button size="sm" label={text.remove} onClick={() => setRemoving(role)} />
                  ) : null}
                </HStack>
              ),
            },
          ]}
        />
      ) : null}

      {editing !== null ? (
        <RoleForm
          client={client}
          server={server}
          current={editing.kind === "change" ? editing.role : null}
          text={text}
          onClose={() => setEditing(null)}
          onLatest={() => {
            setEditing(null);
            again();
          }}
          onDone={(role) => {
            setEditing(null);
            say(text.roleSaved(reference(role)));
            again();
          }}
        />
      ) : null}

      {removing !== null ? (
        <Confirm
          action="removeRole"
          title={text.removeRoleTitle(reference(removing))}
          confirmLabel={text.removeTheRole}
          typed={removing.name}
          text={text}
          onClose={() => setRemoving(null)}
          onConfirm={async () => {
            await client.removeRole(server.id, removing.name);
            setRemoving(null);
            say(text.roleRemoved(reference(removing)));
            again();
          }}
        >
          <ul className="console-facts">
            <Consequence what={text.removeRoleConsequence} value={text.removeRoleConsequenceValue} />
          </ul>
        </Confirm>
      ) : null}
    </Section>
  );
}
