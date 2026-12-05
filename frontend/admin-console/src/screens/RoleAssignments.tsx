import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Table } from "@astryxdesign/core/Table";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import { may } from "../actions";
import type { Client, Me, PrincipalKind, RoleAssignment } from "../client";
import type { Messages } from "../messages";
import { moment } from "../messages";
import { Confirm, Consequence } from "../parts/Confirm";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { GiveRoleForm } from "./GiveRoleForm";

/** The roles a user, a client or a group holds, each of which can be taken away; and a role given to them. */
export function RoleAssignments({
  kind,
  id,
  client,
  me,
  text,
  say,
}: {
  kind: PrincipalKind;
  id: string;
  client: Client;
  me: Me;
  text: Messages;
  say: (message: string) => void;
}) {
  const load = useCallback(() => client.listAssignments(kind, id), [client, kind, id]);
  const [held, again] = useLoaded<RoleAssignment[]>(load);
  const [revoking, setRevoking] = useState<RoleAssignment | null>(null);
  const [giving, setGiving] = useState(false);
  const name = (assignment: RoleAssignment) => `${assignment.role.namespace}#${assignment.role.name}`;

  return (
    <VStack gap={3}>
      <HStack justify="between" vAlign="center">
        <Heading level={2}>{text.heldRolesTitle}</Heading>
        {may(me.permissions, "giveRole") ? <Button label={text.giveRole} onClick={() => setGiving(true)} /> : null}
      </HStack>
      {held.state === "loading" ? <Waiting text={text} /> : null}
      {held.state === "failed" ? <Failed failure={held.failure} again={again} text={text} /> : null}
      {held.state === "loaded" ? (
        <Table<{ id: string; assignment: RoleAssignment }>
          data={held.value.map((assignment) => ({
            id: `${name(assignment)} ${assignment.applicationId ?? ""} ${assignment.organizationId ?? ""}`,
            assignment,
          }))}
          idKey="id"
          emptyState={<EmptyState title={text.noHeldRoles} isCompact />}
          columns={[
            {
              key: "role",
              header: text.columnRole,
              renderCell: ({ assignment }) => <span className="console-mono">{name(assignment)}</span>,
            },
            {
              key: "where",
              header: text.columnWhere,
              renderCell: ({ assignment }) =>
                assignment.applicationId !== null
                  ? text.oneApplication(assignment.applicationId)
                  : assignment.organizationId !== null
                    ? text.oneOrganization(assignment.organizationId)
                    : text.wholeTenant,
            },
            {
              key: "until",
              header: text.columnUntil,
              renderCell: ({ assignment }) =>
                assignment.validUntil === null ? "—" : moment(assignment.validUntil, text),
            },
            {
              key: "revoke",
              header: "",
              renderCell: ({ assignment }) =>
                may(me.permissions, "revokeRole") ? (
                  <Button label={text.revokeRole} onClick={() => setRevoking(assignment)} />
                ) : null,
            },
          ]}
        />
      ) : null}

      {giving ? (
        <GiveRoleForm
          client={client}
          me={me}
          principal={{ kind, id }}
          text={text}
          onClose={() => setGiving(false)}
          onDone={(given) => {
            setGiving(false);
            say(text.roleGiven(name(given)));
            again();
          }}
        />
      ) : null}

      {revoking !== null ? (
        <Confirm
          action="revokeRole"
          title={text.revokeRoleTitle(name(revoking))}
          confirmLabel={text.revokeRole}
          typed={revoking.role.name}
          text={text}
          onClose={() => setRevoking(null)}
          onConfirm={async () => {
            await client.revokeAssignment(revoking);
            setRevoking(null);
            say(text.roleRevoked(name(revoking)));
            again();
          }}
        >
          <ul className="console-facts">
            <Consequence what={text.revokeConsequence} value={text.revokeConsequenceValue} />
          </ul>
        </Confirm>
      ) : null}
    </VStack>
  );
}
