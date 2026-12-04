import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import { may } from "../actions";
import type { Binding, Failure, ResourceServer, RoleDefinition } from "../client";
import { named } from "../messages";
import { Confirm, Consequence } from "../parts/Confirm";
import { asFailure, Failed, useLoaded, Waiting } from "../parts/Loaded";
import { GiveRoleForm } from "./GiveRoleForm";
import { reference, RoleForm } from "./RoleForm";
import { follow, Page, type ScreenProps } from "./shared";

/**
 * Roles and permissions: the tenant's resource servers, each a link to its
 * page, their roles and the engine of each, and giving a role. Policies and
 * the record of decisions have screens of their own.
 */
export function AuthorizationScreen({ client, me, text, go, path, say }: ScreenProps) {
  const loadRoles = useCallback(
    () => Promise.all([client.listRoles(), client.listResourceServers()]),
    [client],
  );
  const [roles, againRoles] = useLoaded<[RoleDefinition[], ResourceServer[]]>(loadRoles);
  const mayBindings = me.permissions.includes("bindings:read");
  const loadBindings = useCallback(
    () => (mayBindings ? client.listBindings() : Promise.resolve<Binding[]>([])),
    [client, mayBindings],
  );
  const [bindings, againBindings] = useLoaded<Binding[]>(loadBindings);
  const [editing, setEditing] = useState<{ role: RoleDefinition; server: ResourceServer } | null>(null);
  const [opening, setOpening] = useState<{ role: string | null; failure: Failure | null }>({ role: null, failure: null });
  const [unbinding, setUnbinding] = useState<Binding | null>(null);
  const [giving, setGiving] = useState(false);

  const servers = roles.state === "loaded" ? roles.value[1] : [];
  const serverOf = (namespace: string) => servers.find((server) => server.audience === namespace) ?? null;

  async function change(role: RoleDefinition, server: ResourceServer) {
    setOpening({ role: reference(role), failure: null });
    try {
      // The form shows the role as it is now, and its change carries this read's tag.
      setEditing({ role: await client.getRole(server.id, role.name), server });
      setOpening({ role: null, failure: null });
    } catch (thrown) {
      setOpening({ role: null, failure: asFailure(thrown) });
    }
  }

  return (
    <Page
      title={text.authorization}
      lead={text.authorizationLead}
      actions={may(me.permissions, "giveRole") ? <Button label={text.giveRole} onClick={() => setGiving(true)} /> : null}
    >
      <VStack gap={6}>
        <VStack gap={3}>
          <Heading level={2}>{text.resourceServersTitle}</Heading>
          {roles.state === "loading" ? <Waiting text={text} /> : null}
          {roles.state === "failed" ? <Failed failure={roles.failure} again={againRoles} text={text} /> : null}
          {roles.state === "loaded" ? (
            <Table<{ id: string; server: ResourceServer }>
              data={servers.map((server) => ({ id: server.id, server }))}
              idKey="id"
              emptyState={
                <EmptyState title={text.noResourceServers} description={text.noResourceServersHint} isCompact />
              }
              columns={[
                {
                  key: "audience",
                  header: text.columnAudience,
                  renderCell: ({ server }) => (
                    <Link
                      href={path({ name: "resourceServer", id: server.id })}
                      onClick={(event) => follow(event, go, { name: "resourceServer", id: server.id })}
                    >
                      <span className="console-mono">{server.audience}</span>
                    </Link>
                  ),
                },
                { key: "name", header: text.columnName, renderCell: ({ server }) => server.name },
              ]}
            />
          ) : null}
        </VStack>

        <VStack gap={3}>
          <Heading level={2}>{text.rolesTitle}</Heading>
          {opening.failure !== null ? <Failed failure={opening.failure} text={text} /> : null}
          {roles.state === "loaded" ? (
            <Table<{ id: string; role: RoleDefinition }>
              data={roles.value[0].map((role) => ({ id: reference(role), role }))}
              idKey="id"
              emptyState={<EmptyState title={text.noRoles} description={text.noRolesHint} isCompact />}
              columns={[
                {
                  key: "role",
                  header: text.columnRole,
                  renderCell: ({ role }) => <span className="console-mono">{reference(role)}</span>,
                },
                {
                  key: "permissions",
                  header: text.columnPermissions,
                  renderCell: ({ role }) => (
                    <VStack gap={1}>
                      {role.permissions.map((held) => (
                        <Text key={held.name}>
                          <span className="console-mono">{held.name}</span>
                          {held.condition === null ? null : (
                            <Text type="supporting" color="secondary">
                              {" "}
                              {text.conditionShown(held.condition)}
                            </Text>
                          )}
                        </Text>
                      ))}
                    </VStack>
                  ),
                },
                {
                  key: "includes",
                  header: text.columnIncludes,
                  renderCell: ({ role }) => role.includes.map(reference).join(", ") || "—",
                },
                {
                  key: "edit",
                  header: "",
                  renderCell: ({ role }) => {
                    const server = serverOf(role.namespace);
                    return server !== null && may(me.permissions, "defineRole") ? (
                      <Button
                        label={text.editRole}
                        isLoading={opening.role === reference(role)}
                        onClick={() => void change(role, server)}
                      />
                    ) : null;
                  },
                },
              ]}
            />
          ) : null}
        </VStack>

        {mayBindings ? (
          <VStack gap={3}>
            <Heading level={2}>{text.bindingsTitle}</Heading>
            {bindings.state === "loading" ? <Waiting text={text} /> : null}
            {bindings.state === "failed" ? <Failed failure={bindings.failure} again={againBindings} text={text} /> : null}
            {bindings.state === "loaded" ? (
              <Table<{ id: string; binding: Binding }>
                data={bindings.value.map((binding) => ({ id: binding.namespace, binding }))}
                idKey="id"
                emptyState={<EmptyState title={text.noBindings} description={text.noBindingsHint} isCompact />}
                columns={[
                  {
                    key: "namespace",
                    header: text.columnResourceServer,
                    renderCell: ({ binding }) => <span className="console-mono">{binding.namespace}</span>,
                  },
                  {
                    key: "engine",
                    header: text.columnEngine,
                    renderCell: ({ binding }) => named(text.engines, binding.engine),
                  },
                  {
                    key: "limit",
                    header: text.columnTimeLimit,
                    renderCell: ({ binding }) => text.milliseconds(binding.timeLimitMilliseconds),
                  },
                  {
                    key: "open",
                    header: text.columnFailOpen,
                    renderCell: ({ binding }) =>
                      binding.failOpenActions.length === 0 ? (
                        text.failsClosed
                      ) : (
                        <Badge variant="orange" label={binding.failOpenActions.join(", ")} />
                      ),
                  },
                  {
                    key: "remove",
                    header: "",
                    renderCell: ({ binding }) =>
                      may(me.permissions, "unbind") && serverOf(binding.namespace) !== null ? (
                        <Button label={text.unbind} onClick={() => setUnbinding(binding)} />
                      ) : null,
                  },
                ]}
              />
            ) : null}
          </VStack>
        ) : null}
      </VStack>

      {editing !== null ? (
        <RoleForm
          client={client}
          server={editing.server}
          current={editing.role}
          text={text}
          onClose={() => setEditing(null)}
          onLatest={() => {
            setEditing(null);
            againRoles();
          }}
          onDone={(role) => {
            setEditing(null);
            say(text.roleSaved(reference(role)));
            againRoles();
          }}
        />
      ) : null}

      {giving ? (
        <GiveRoleForm
          client={client}
          me={me}
          principal={null}
          text={text}
          onClose={() => setGiving(false)}
          onDone={(given) => {
            setGiving(false);
            say(text.roleGiven(reference(given.role)));
          }}
        />
      ) : null}

      {unbinding !== null ? (
        <Confirm
          action="unbind"
          title={text.unbindTitle(unbinding.namespace)}
          confirmLabel={text.unbind}
          typed={unbinding.namespace}
          text={text}
          onClose={() => setUnbinding(null)}
          onConfirm={async () => {
            const server = serverOf(unbinding.namespace);
            if (server === null) {
              return;
            }
            await client.unbind(server.id);
            setUnbinding(null);
            say(text.unbound(unbinding.namespace));
            againBindings();
          }}
        >
          <ul className="console-facts">
            <Consequence what={text.unbindConsequence} value={text.unbindConsequenceValue} />
          </ul>
        </Confirm>
      ) : null}
    </Page>
  );
}
