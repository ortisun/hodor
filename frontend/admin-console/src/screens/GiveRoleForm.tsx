import { Banner } from "@astryxdesign/core/Banner";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import { isIdentifier } from "../address";
import type { Application, Client, Me, PrincipalKind, RoleAssignment, RoleDefinition } from "../client";
import type { Messages } from "../messages";
import { ChooseByName, type Chosen } from "../parts/ChooseByName";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { SettingsForm } from "../parts/SettingsForm";
import { reference } from "./RoleForm";

const KINDS: PrincipalKind[] = ["user", "client", "group"];

/** The resource server of Hodor's own roles: a role of it makes an administrator of the tenant. */
const ADMINISTRATION = "hodor:admin";

/** A moment typed, as the interface writes one; `""` for none, `null` when what was typed is not one. */
function momentIn(typed: string): string | null {
  const trimmed = typed.trim();
  if (trimmed === "") {
    return "";
  }
  const read = new Date(trimmed);
  return Number.isNaN(read.getTime()) ? null : read.toISOString();
}

interface Props {
  client: Client;
  me: Me;
  /** Who gets the role, when the form is opened from their page; `null` to ask. */
  principal: { kind: PrincipalKind; id: string } | null;
  text: Messages;
  onDone: (given: RoleAssignment) => void;
  onClose: () => void;
}

/**
 * Gives a role to a user or a group, chosen by name, or to a client, by
 * its identifier (Decision 0120): for the whole tenant, one
 * application or one organization, from and until a time. An action of
 * level 3, so the role's name is typed before it is given (Decision 0118).
 */
export function GiveRoleForm({ client, me, principal, text, onDone, onClose }: Props) {
  const mayApplications = me.permissions.includes("applications:read");
  const load = useCallback(
    () =>
      Promise.all([
        client.listRoles(),
        mayApplications ? client.listApplications().catch(() => [] as Application[]) : Promise.resolve<Application[]>([]),
      ]),
    [client, mayApplications],
  );
  const [loaded, again] = useLoaded<[RoleDefinition[], Application[]]>(load);
  const [kind, setKind] = useState<PrincipalKind>(principal?.kind ?? "user");
  // A client's identifier, typed; a user or a group, chosen by name.
  const [id, setId] = useState(principal?.id ?? "");
  const [named, setNamed] = useState<Chosen | null>(null);
  const [chosen, setChosen] = useState<string | null>(null);
  const [where, setWhere] = useState("tenant");
  const [application, setApplication] = useState<string | null>(null);
  const [organization, setOrganization] = useState("");
  const [from, setFrom] = useState("");
  const [until, setUntil] = useState("");

  const roles = loaded.state === "loaded" ? loaded.value[0] : [];
  const applications = loaded.state === "loaded" ? loaded.value[1] : [];
  const role = roles.find((candidate) => reference(candidate) === chosen) ?? roles[0] ?? null;
  const applicationId = application ?? applications[0]?.id ?? null;
  const validFrom = momentIn(from);
  const validUntil = momentIn(until);
  const principalId = principal !== null || kind === "client" ? id.trim().toLowerCase() : (named?.id ?? "");
  const wrongPrincipal = principal === null && kind === "client" && id.trim() !== "" && !isIdentifier(id.trim());
  const wrongOrganization = organization.trim() !== "" && !isIdentifier(organization.trim());
  const ready =
    role !== null &&
    isIdentifier(principalId) &&
    validFrom !== null &&
    validUntil !== null &&
    (where !== "application" || applicationId !== null) &&
    (where !== "organization" || isIdentifier(organization.trim()));

  return (
    <SettingsForm
      action="giveRole"
      title={text.giveRoleTitle}
      submitLabel={text.giveTheRole}
      typed={role?.name}
      ready={ready}
      onClose={onClose}
      text={text}
      onSubmit={async () => {
        if (role === null) {
          return;
        }
        onDone(
          await client.giveRole({
            principal: { kind, id: principalId },
            role: { namespace: role.namespace, name: role.name },
            applicationId: where === "application" ? applicationId : null,
            organizationId: where === "organization" ? organization.trim().toLowerCase() : null,
            validFrom: validFrom === "" ? null : validFrom,
            validUntil: validUntil === "" ? null : validUntil,
          }),
        );
      }}
    >
      {loaded.state === "loading" ? <Waiting text={text} /> : null}
      {loaded.state === "failed" ? <Failed failure={loaded.failure} again={again} text={text} /> : null}
      {principal === null ? (
        <>
          <RadioList
            label={text.principalKindLabel}
            value={kind}
            onChange={(value) => {
              setKind(value as PrincipalKind);
              setNamed(null);
            }}
            size="sm"
          >
            {KINDS.map((value) => (
              <RadioListItem key={value} value={value} label={text.principalKinds[value] ?? value} />
            ))}
          </RadioList>
          {kind === "client" ? (
            <TextInput
              label={text.principalIdentifierLabel}
              value={id}
              onChange={setId}
              autoComplete="off"
              autoCapitalize="none"
              hasSpellCheck={false}
              width="100%"
            />
          ) : (
            <ChooseByName
              key={kind}
              kind={kind}
              client={client}
              label={kind === "user" ? text.principalUserLabel : text.principalGroupLabel}
              value={named}
              onChange={setNamed}
              text={text}
            />
          )}
          {wrongPrincipal ? <Banner status="error" title={text.notAnIdentifier} role="alert" /> : null}
        </>
      ) : null}
      {loaded.state === "loaded" && role === null ? <Text color="secondary">{text.noRoleToGive}</Text> : null}
      {role !== null ? (
        <Selector
          label={text.roleChoiceLabel}
          value={reference(role)}
          onChange={setChosen}
          options={roles.map((candidate) => ({
            value: reference(candidate),
            label: text.roleChoice(candidate.name, candidate.namespace),
          }))}
          width="100%"
        />
      ) : null}
      <RadioList label={text.columnWhere} value={where} onChange={setWhere} size="sm">
        <RadioListItem value="tenant" label={text.wholeTenant} />
        <RadioListItem value="application" label={text.oneApplicationChoice} />
        <RadioListItem value="organization" label={text.oneOrganizationChoice} />
      </RadioList>
      {where === "application" && applicationId !== null ? (
        <Selector
          label={text.applicationChoiceLabel}
          value={applicationId}
          onChange={setApplication}
          options={applications.map((candidate) => ({ value: candidate.id, label: candidate.name }))}
          width="100%"
        />
      ) : null}
      {where === "organization" ? (
        <>
          <TextInput
            label={text.organizationIdentifierLabel}
            value={organization}
            onChange={setOrganization}
            autoComplete="off"
            autoCapitalize="none"
            hasSpellCheck={false}
            width="100%"
          />
          {wrongOrganization ? <Banner status="error" title={text.notAnIdentifier} role="alert" /> : null}
        </>
      ) : null}
      <TextInput label={text.validFromLabel} description={text.validityHint} value={from} onChange={setFrom} width="100%" />
      <TextInput label={text.columnUntil} description={text.validityHint} value={until} onChange={setUntil} width="100%" />
      {validFrom === null || validUntil === null ? (
        <Banner status="error" title={text.momentNotRead} role="alert" />
      ) : null}
      <VStack gap={1}>
        <Text>{text.giveRoleNotice}</Text>
        {role?.namespace === ADMINISTRATION ? <Banner status="warning" title={text.giveAdministratorRoleNotice} /> : null}
      </VStack>
    </SettingsForm>
  );
}
