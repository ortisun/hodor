import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { type MouseEvent, useCallback, useState } from "react";
import { may } from "../actions";
import type { Failure, PersonFactors, PersonKey, Session, User } from "../client";
import { moment, named } from "../messages";
import { Confirm, Consequence } from "../parts/Confirm";
import { saveFile } from "../parts/download";
import { FormFailure } from "../parts/FormFailure";
import { RoleAssignments } from "./RoleAssignments";
import { Identifier } from "../parts/Identifier";
import { asFailure, Failed, useLoaded, Waiting } from "../parts/Loaded";
import { ChangeEmailForm, ChangePersonForm, ClaimsForm, emailSent, PasswordForm } from "./PersonForms";
import { PersonAttributes, PersonBreakGlass, PersonConsents } from "./PersonSections";
import { Page, type ScreenProps } from "./shared";
import { UserGroups, UserOrganizations } from "./UserMemberships";
import { nameOf, StatusBadge } from "./UsersScreen";

type Row = { id: string; session: Session };
type KeyRow = { id: string; key: PersonKey };

/** The form or the dialog of the person that is open. */
type Open = "change" | "email" | "password" | "claims" | "reactivate" | "remove";

/** What is being removed from a person, when the dialog is open. */
type Removing =
  | { kind: "application" }
  | { kind: "hotp" }
  | { kind: "phone" }
  | { kind: "key"; key: PersonKey }
  | { kind: "codes" };

export function UserScreen({ id, client, tenant, me, text, go, path, say }: ScreenProps & { id: string }) {
  const loadUser = useCallback(() => client.getUser(id), [client, id]);
  const [user, againUser, replaceUser] = useLoaded<User>(loadUser);
  const maySeeSessions = me.permissions.includes("sessions:read");
  const loadSessions = useCallback(
    () => (maySeeSessions ? client.listSessions(id) : Promise.resolve([])),
    [client, id, maySeeSessions],
  );
  const [sessions, againSessions] = useLoaded<Session[]>(loadSessions);
  const maySeeFactors = me.permissions.includes("credentials:read");
  const loadFactors = useCallback(
    () =>
      maySeeFactors
        ? client.listFactors(id)
        : Promise.resolve<PersonFactors>({
            authenticatorApplication: null,
            hotp: null,
            phoneNumber: null,
            keys: [],
            recoveryCodesRemaining: 0,
            secondFactorRequired: false,
          }),
    [client, id, maySeeFactors],
  );
  const [factors, againFactors] = useLoaded<PersonFactors>(loadFactors);
  const [removing, setRemoving] = useState<Removing | null>(null);
  const [suspending, setSuspending] = useState(false);
  const [reason, setReason] = useState("");
  const [devicesFor, setDevicesFor] = useState<string | null>(null);
  const [historyFor, setHistoryFor] = useState<string | null>(null);
  const [ending, setEnding] = useState<Session | null>(null);
  const [downloading, setDownloading] = useState(false);
  const [downloadFailure, setDownloadFailure] = useState<Failure | null>(null);
  const mayExport = me.permissions.includes("users:export");

  /**
   * Saves everything kept about the person, for an administrator who
   * answers the person's request. A sign-in of the last five minutes is
   * asked for by the client's step-up, and the request sent again after it.
   */
  async function downloadData() {
    if (downloading) {
      return;
    }
    setDownloading(true);
    setDownloadFailure(null);
    try {
      const file = `hodor-${tenant}-${id}.json`;
      saveFile(file, await client.exportUser(id));
      say(text.userDataDownloaded(file));
    } catch (thrown) {
      setDownloadFailure(asFailure(thrown));
    } finally {
      setDownloading(false);
    }
  }
  const [open, setOpen] = useState<Open | null>(null);

  function back(event: MouseEvent) {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) {
      return;
    }
    event.preventDefault();
    go({ name: "users" });
  }

  const above = (
    <Breadcrumbs variant="supporting">
      <BreadcrumbItem href={path({ name: "users" })} onClick={back}>
        {text.users}
      </BreadcrumbItem>
      <BreadcrumbItem>{text.userTitle}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (user.state !== "loaded") {
    return (
      <Page title={text.userTitle} above={above}>
        {user.state === "loading" ? <Waiting text={text} /> : <Failed failure={user.failure} again={againUser} text={text} />}
      </Page>
    );
  }

  const shown = user.value;
  const who = nameOf(shown, text);
  // What the person types to confirm: the address, or the identifier when there is none. A phone
  // number is primary of its own kind, and never what is typed.
  const typed =
    shown.identifiers.find((identifier) => identifier.primary && identifier.kind !== "phone")?.value ?? shown.id;
  const active = sessions.state === "loaded" ? sessions.value : [];
  const shownFactors = factors.state === "loaded" ? factors.value : null;
  const secondFactors =
    shownFactors === null
      ? 0
      : (shownFactors.authenticatorApplication?.inUse === true ? 1 : 0) +
        (shownFactors.hotp?.inUse === true ? 1 : 0) +
        (shownFactors.phoneNumber?.secondFactor === true ? 1 : 0) +
        shownFactors.keys.length;
  const mayRemove = may(me.permissions, "removeFactor");
  const phone = shown.identifiers.find((identifier) => identifier.kind === "phone") ?? null;
  // Whether the thing removed is one of the person's second factors, for the consequences.
  const removesASecondFactor =
    removing !== null &&
    removing.kind !== "codes" &&
    (removing.kind !== "phone" || shownFactors?.phoneNumber?.secondFactor === true);
  // The forms of a person's page are a person's: a workload's changes are on its own screen.
  const person = shown.kind === "human" && shown.status !== "deleted";
  const self = shown.id === me.user.id;
  const close = () => setOpen(null);
  const latest = () => {
    close();
    againUser();
  };
  const changed = (message: string) => (user: User) => {
    replaceUser(user);
    close();
    say(message);
  };

  return (
    <Page
      title={who}
      above={above}
      lead={<StatusBadge status={shown.status} text={text} />}
      actions={
        <HStack gap={2} wrap="wrap">
          {mayExport ? (
            <Button
              label={text.downloadUserData}
              isLoading={downloading}
              onClick={() => void downloadData()}
            />
          ) : null}
          {person && may(me.permissions, "changeUser") ? (
            <Button label={text.personChange} onClick={() => setOpen("change")} />
          ) : null}
          {person && may(me.permissions, "changeEmail") ? (
            <Button label={text.changeEmail} onClick={() => setOpen("email")} />
          ) : null}
          {person && may(me.permissions, "givePassword") ? (
            <Button label={text.givePassword} onClick={() => setOpen("password")} />
          ) : null}
          {person &&
          may(me.permissions, "reactivateUser") &&
          (shown.status === "suspended" || shown.status === "deactivated") ? (
            <Button label={text.reactivateUser} onClick={() => setOpen("reactivate")} />
          ) : null}
          {may(me.permissions, "suspendUser") && shown.status === "active" && !self ? (
            <Button variant="destructive" label={text.suspendUser} onClick={() => setSuspending(true)} />
          ) : null}
          {person && may(me.permissions, "removeUser") && !self ? (
            <Button variant="destructive" label={text.removeUser} onClick={() => setOpen("remove")} />
          ) : null}
        </HStack>
      }
    >
      {shown.status === "suspended" && shown.statusReason !== null ? (
        <Banner status="warning" title={text.suspendedBecause(shown.statusReason)} />
      ) : null}
      {shown.deletionDueAt !== null ? (
        <Banner status="warning" title={text.deletionAskedFor(moment(shown.deletionDueAt, text))} />
      ) : null}
      <FormFailure failure={downloadFailure} text={text} />

      <div className="console-split">
        <Card>
          <VStack gap={3}>
            <Heading level={2}>{text.profile}</Heading>
            <MetadataList>
              <MetadataListItem label={text.identifierLabel}>
                <Identifier value={shown.id} whole text={text} />
              </MetadataListItem>
              <MetadataListItem label={text.kind}>{named(text.kinds, shown.kind)}</MetadataListItem>
              <MetadataListItem label={text.displayNameLabel}>{shown.displayName ?? text.unnamed}</MetadataListItem>
              <MetadataListItem label={text.language}>{shown.locale ?? "—"}</MetadataListItem>
              <MetadataListItem label={text.created}>{moment(shown.createdAt, text)}</MetadataListItem>
              <MetadataListItem label={text.changed}>{moment(shown.updatedAt, text)}</MetadataListItem>
            </MetadataList>
          </VStack>
        </Card>

        <Card>
          <VStack gap={3}>
            <HStack justify="between" vAlign="center" wrap="wrap" gap={3}>
              <Heading level={2}>{text.standardClaims}</Heading>
              {person && may(me.permissions, "changeClaims") ? (
                <Button label={text.personChange} onClick={() => setOpen("claims")} />
              ) : null}
            </HStack>
            {shown.claims.length === 0 ? (
              <Text color="secondary">{text.noStandardClaims}</Text>
            ) : (
              <MetadataList>
                {shown.claims.map(([claim, value]) => (
                  <MetadataListItem key={claim} label={text.claimLabel(claim)}>
                    {claim === "phone_number" ? (
                      <HStack gap={2} vAlign="center" wrap="wrap">
                        <Text>{value}</Text>
                        <Badge
                          variant={shown.phoneNumberVerified ? "success" : "warning"}
                          label={shown.phoneNumberVerified ? text.verified : text.notVerified}
                        />
                      </HStack>
                    ) : (
                      value
                    )}
                  </MetadataListItem>
                ))}
              </MetadataList>
            )}
          </VStack>
        </Card>

        <Card>
          <VStack gap={3}>
            <Heading level={2}>{text.identifiers}</Heading>
            {shown.identifiers.map((identifier) => (
              <HStack key={identifier.id} gap={2} vAlign="center" wrap="wrap">
                {identifier.kind === "phone" ? <Text weight="semibold">{text.phoneNumber}</Text> : null}
                <Text>{identifier.value}</Text>
                <Badge
                  variant={identifier.verified ? "success" : "warning"}
                  label={identifier.verified ? text.verified : text.notVerified}
                />
                {identifier.primary ? <Badge label={text.primary} /> : null}
                {identifier.kind === "phone" && person && may(me.permissions, "removePhoneNumber") ? (
                  <Button size="sm" label={text.removePhoneNumber} onClick={() => setRemoving({ kind: "phone" })} />
                ) : null}
              </HStack>
            ))}
            {person && phone === null ? (
              <Text type="supporting" color="secondary">
                {text.phoneOnlyThePerson}
              </Text>
            ) : null}
          </VStack>
        </Card>
      </div>

      {person ? (
        <>
          <PersonAttributes
            user={shown}
            client={client}
            me={me}
            who={who}
            typed={typed}
            text={text}
            say={say}
            onChanged={replaceUser}
            onLatest={againUser}
          />
          <PersonConsents user={shown} client={client} me={me} who={who} typed={typed} text={text} say={say} />
          <PersonBreakGlass user={shown} client={client} me={me} who={who} typed={typed} text={text} say={say} />
        </>
      ) : null}

      {maySeeSessions ? (
        <Card>
          <VStack gap={3}>
            <Heading level={2}>{text.sessions}</Heading>
            {sessions.state === "loading" ? <Waiting text={text} /> : null}
            {sessions.state === "failed" ? <Failed failure={sessions.failure} again={againSessions} text={text} /> : null}
            {sessions.state === "loaded" ? (
              <Table<Row>
                data={active.map((session) => ({ id: session.sessionId, session }))}
                idKey="id"
                emptyState={<EmptyState title={text.noSessions} description={text.noSessionsHint} isCompact />}
                columns={[
                  {
                    key: "device",
                    header: text.columnDevice,
                    renderCell: ({ session }) => session.description ?? text.unknownDevice,
                  },
                  {
                    key: "address",
                    header: text.columnAddress,
                    renderCell: ({ session }) => <span className="console-mono">{[session.address, session.location].filter(Boolean).join(" · ") || "—"}</span>,
                  },
                  {
                    key: "started",
                    header: text.columnStarted,
                    renderCell: ({ session }) => moment(session.startedAt, text),
                  },
                  {
                    key: "last",
                    header: text.columnLastActivity,
                    renderCell: ({ session }) => moment(session.lastActivityAt, text),
                  },
                  {
                    key: "end",
                    header: "",
                    align: "end",
                    renderCell: ({ session }) =>
                      may(me.permissions, "endSession") ? (
                        <Button size="sm" label={text.endSession} onClick={() => setEnding(session)} />
                      ) : null,
                  },
                ]}
              />
            ) : null}
            {devicesFor === id ? (
              <Browsers key={id} client={client} id={id} text={text} mayForget={may(me.permissions, "forgetBrowser")} />
            ) : (
              <Button label={text.knownBrowsers} onClick={() => setDevicesFor(id)} />
            )}
            {historyFor === id ? (
              <RecentSignIns key={id} client={client} id={id} text={text} />
            ) : (
              <Button label={text.recentSignIns} onClick={() => setHistoryFor(id)} />
            )}
          </VStack>
        </Card>
      ) : null}

      {maySeeFactors ? (
        <Card>
          <VStack gap={3}>
            <Heading level={2}>{text.factors}</Heading>
            {factors.state === "loading" ? <Waiting text={text} /> : null}
            {factors.state === "failed" ? <Failed failure={factors.failure} again={againFactors} text={text} /> : null}
            {shownFactors !== null ? (
              <VStack gap={3}>
                {shownFactors.secondFactorRequired ? <Badge variant="info" label={text.secondFactorRequired} /> : null}
                <HStack gap={2} vAlign="center" wrap="wrap">
                  <Text weight="semibold">{text.authenticatorApplication}</Text>
                  {shownFactors.authenticatorApplication === null ? (
                    <Text color="secondary">{text.noFactorsOffered}</Text>
                  ) : (
                    <>
                      <Badge
                        variant={shownFactors.authenticatorApplication.inUse ? "success" : "neutral"}
                        label={shownFactors.authenticatorApplication.inUse ? text.inUse : text.notInUse}
                      />
                      {shownFactors.authenticatorApplication.inUse && mayRemove ? (
                        <Button size="sm" label={text.remove} onClick={() => setRemoving({ kind: "application" })} />
                      ) : null}
                    </>
                  )}
                </HStack>
                <HStack gap={2} vAlign="center" wrap="wrap">
                  <Text weight="semibold">{text.hotpToken}</Text>
                  {shownFactors.hotp === null ? (
                    <Text color="secondary">{text.noHotpOffered}</Text>
                  ) : (
                    <>
                      <Badge
                        variant={shownFactors.hotp.inUse ? "success" : "neutral"}
                        label={shownFactors.hotp.inUse ? text.inUse : text.notInUse}
                      />
                      {shownFactors.hotp.inUse && mayRemove ? (
                        <Button size="sm" label={text.removeHotp} onClick={() => setRemoving({ kind: "hotp" })} />
                      ) : null}
                    </>
                  )}
                </HStack>
                {shownFactors.phoneNumber !== null ? (
                  <HStack gap={2} vAlign="center" wrap="wrap">
                    <Text weight="semibold">{text.phoneNumber}</Text>
                    <Text>{shownFactors.phoneNumber.hint}</Text>
                    <Badge
                      variant={shownFactors.phoneNumber.secondFactor ? "success" : "neutral"}
                      label={
                        shownFactors.phoneNumber.secondFactor ? text.phoneCountsAsSecondFactor : text.phoneSignsInOnly
                      }
                    />
                  </HStack>
                ) : null}
                <Table<KeyRow>
                  data={shownFactors.keys.map((key) => ({ id: key.id, key }))}
                  idKey="id"
                  emptyState={<EmptyState title={text.noPersonKeys} description={text.noPersonKeysHint} isCompact />}
                  columns={[
                    { key: "name", header: text.columnKey, renderCell: ({ key }) => key.name },
                    {
                      key: "kind",
                      header: text.columnKind,
                      renderCell: ({ key }) => (key.passkey ? text.passkey : text.securityKey),
                    },
                    { key: "added", header: text.columnAdded, renderCell: ({ key }) => moment(key.createdAt, text) },
                    {
                      key: "used",
                      header: text.columnLastUsed,
                      renderCell: ({ key }) => (key.lastUsedAt === null ? text.never : moment(key.lastUsedAt, text)),
                    },
                    {
                      key: "remove",
                      header: "",
                      align: "end",
                      renderCell: ({ key }) =>
                        mayRemove ? (
                          <Button size="sm" label={text.remove} onClick={() => setRemoving({ kind: "key", key })} />
                        ) : null,
                    },
                  ]}
                />
                <HStack gap={2} vAlign="center" wrap="wrap">
                  <Text weight="semibold">{text.recoveryCodes}</Text>
                  <Text>{text.recoveryCodesLeft(shownFactors.recoveryCodesRemaining)}</Text>
                  {shownFactors.recoveryCodesRemaining > 0 && mayRemove ? (
                    <Button size="sm" label={text.remove} onClick={() => setRemoving({ kind: "codes" })} />
                  ) : null}
                </HStack>
              </VStack>
            ) : null}
          </VStack>
        </Card>
      ) : null}

      {me.permissions.includes("roles:read") ? (
        <Card padding={5}>
          <RoleAssignments kind="user" id={id} client={client} me={me} text={text} say={say} />
        </Card>
      ) : null}

      {me.permissions.includes("groups:read") ? (
        <Card>
          <UserGroups id={id} client={client} me={me} text={text} go={go} path={path} />
        </Card>
      ) : null}

      {me.permissions.includes("organizations:read") ? (
        <Card>
          <UserOrganizations id={id} client={client} me={me} text={text} go={go} path={path} />
        </Card>
      ) : null}

      {removing !== null && (shownFactors !== null || removing.kind === "phone") ? (
        <Confirm
          action={removing.kind === "phone" ? "removePhoneNumber" : "removeFactor"}
          title={
            removing.kind === "application"
              ? text.removeApplicationTitle
              : removing.kind === "hotp"
                ? text.removeHotp
                : removing.kind === "phone"
                  ? text.removePhoneNumber
                  : removing.kind === "key"
                    ? text.removePersonKeyTitle(removing.key.name)
                    : text.removeCodesTitle
          }
          confirmLabel={text.remove}
          typed={typed}
          text={text}
          onClose={() => setRemoving(null)}
          onConfirm={async () => {
            if (removing.kind === "application") {
              await client.removeAuthenticatorApplication(shown.id);
            } else if (removing.kind === "hotp") {
              await client.removeHotp(shown.id);
            } else if (removing.kind === "phone") {
              await client.removePhoneNumber(shown.id);
              againUser();
            } else if (removing.kind === "key") {
              await client.removePersonKey(shown.id, removing.key.id);
            } else {
              await client.removeRecoveryCodes(shown.id);
            }
            setRemoving(null);
            say(text.factorRemoved);
            againFactors();
          }}
        >
          <ul className="console-facts">
            {removing.kind === "phone" ? (
              <>
                <Consequence what={text.removeConsequenceIdentifier} value={text.removeConsequenceUseValue} />
                <Consequence what={text.removeConsequenceAddsAgain} value={text.removeConsequenceAddsAgainValue} />
              </>
            ) : removing.kind !== "codes" ? (
              <Consequence what={text.removeConsequenceUse} value={text.removeConsequenceUseValue} />
            ) : null}
            {removesASecondFactor && shownFactors !== null && secondFactors === 1 ? (
              <Consequence what={text.removeConsequenceLast} value={shownFactors.recoveryCodesRemaining} />
            ) : null}
            {removesASecondFactor && shownFactors !== null && secondFactors === 1 && shownFactors.secondFactorRequired ? (
              <Consequence what={text.removeConsequenceLocked} value={text.removeConsequenceLockedValue} />
            ) : null}
            <Consequence what={text.removeConsequenceSessions} value={text.removeConsequenceSessionsValue} />
          </ul>
        </Confirm>
      ) : null}

      {suspending ? (
        <Confirm
          action="suspendUser"
          title={text.suspendTitle(who)}
          confirmLabel={text.suspendUser}
          typed={typed}
          ready={reason.trim() !== ""}
          text={text}
          onClose={() => setSuspending(false)}
          onConfirm={async () => {
            replaceUser(await client.suspendUser(shown.id, reason));
            setSuspending(false);
            setReason("");
            say(text.userSuspended(who));
            againSessions();
          }}
        >
          <ul className="console-facts">
            <Consequence what={text.suspendConsequenceSignIn} value={text.suspendConsequenceSignInValue} />
            {maySeeSessions && sessions.state === "loaded" ? (
              <Consequence what={text.suspendConsequenceSessions} value={active.length} />
            ) : null}
            <Consequence what={text.suspendConsequenceUndo} value={text.suspendConsequenceUndoValue} />
          </ul>
          <TextInput
            label={text.reasonLabel}
            description={text.reasonHint}
            value={reason}
            onChange={setReason}
            autoComplete="off"
            hasAutoFocus
            width="100%"
          />
        </Confirm>
      ) : null}

      {open === "change" ? (
        <ChangePersonForm
          user={shown}
          client={client}
          who={who}
          onLatest={latest}
          onClose={close}
          onSaved={changed(text.personChanged(who))}
          text={text}
        />
      ) : null}
      {open === "email" ? (
        <ChangeEmailForm
          user={shown}
          client={client}
          typed={typed}
          who={who}
          onClose={close}
          onSent={(change) => {
            close();
            say(emailSent(change, text));
          }}
          text={text}
        />
      ) : null}
      {open === "password" ? (
        <PasswordForm
          user={shown}
          client={client}
          typed={typed}
          who={who}
          onClose={close}
          onGiven={() => {
            close();
            say(text.passwordGiven(who));
            againSessions();
          }}
          text={text}
        />
      ) : null}
      {open === "claims" ? (
        <ClaimsForm
          user={shown}
          client={client}
          who={who}
          onLatest={latest}
          onClose={close}
          onSaved={changed(text.claimsChanged(who))}
          text={text}
        />
      ) : null}
      {open === "reactivate" ? (
        <Confirm
          action="reactivateUser"
          title={text.reactivateTitle(who)}
          confirmLabel={text.reactivateUser}
          isDestructive={false}
          onClose={close}
          onConfirm={async () => changed(text.userReactivated(who))(await client.reactivateUser(shown.id))}
          text={text}
        >
          <Text>{text.reactivateLead}</Text>
        </Confirm>
      ) : null}
      {open === "remove" ? (
        <Confirm
          action="removeUser"
          title={text.removeUserTitle(who)}
          confirmLabel={text.removeUserButton}
          typed={typed}
          onClose={close}
          onConfirm={async () => {
            await client.removeUser(shown.id);
            close();
            say(text.userRemoved(who));
            go({ name: "users" });
          }}
          text={text}
        >
          <ul className="console-facts">
            <Consequence what={text.removeUserErased} value={text.removeUserErasedValue} />
            <Consequence what={text.removeUserSessions} value={text.removeUserSessionsValue} />
            <Consequence what={text.removeUserUndo} value={text.removeUserUndoValue} />
          </ul>
        </Confirm>
      ) : null}

      {ending !== null ? (
        <Confirm
          action="endSession"
          title={text.endSessionTitle}
          confirmLabel={text.endSession}
          text={text}
          onClose={() => setEnding(null)}
          onConfirm={async () => {
            await client.endSession(ending.sessionId);
            setEnding(null);
            say(text.sessionEnded);
            againSessions();
          }}
        >
          <Text>{text.endSessionLead(ending.description ?? text.unknownDevice)}</Text>
        </Confirm>
      ) : null}
    </Page>
  );
}

function Browsers({ client, id, text, mayForget }: Pick<ScreenProps, "client" | "text"> & { id: string; mayForget: boolean }) {
  const load = useCallback(() => client.devices(id), [client, id]);
  const [devices, again] = useLoaded(load);
  const [forgetting, setForgetting] = useState<string | null>(null);
  if (devices.state === "loading") return <Waiting text={text} />;
  if (devices.state === "failed") return <Failed failure={devices.failure} again={again} text={text} />;
  return (
    <VStack gap={2}>
      <Heading level={3}>{text.knownBrowsers}</Heading>
      {devices.value.length === 0 ? <Text>{text.noBrowsers}</Text> : null}
      {devices.value.map((item) => (
        <VStack key={item.id} gap={1}>
          <Text>{item.description ?? text.unknownDevice} · {moment(item.lastSeen, text)}</Text>
          {item.trustedUntil ? <Text color="secondary">{text.browserTrustExpiry} {moment(item.trustedUntil, text)}</Text> : null}
          {mayForget ? <Button size="sm" label={text.forgetBrowser} onClick={() => setForgetting(item.id)} /> : null}
        </VStack>
      ))}
      {forgetting !== null ? (
        <Confirm
          action="forgetBrowser"
          title={text.forgetBrowser}
          confirmLabel={text.forgetBrowser}
          text={text}
          onClose={() => setForgetting(null)}
          onConfirm={async () => {
            await client.forgetBrowser(id, forgetting);
            setForgetting(null);
            again();
          }}
        >
          <Text>{text.forgetBrowserHelp}</Text>
        </Confirm>
      ) : null}
    </VStack>
  );
}

function RecentSignIns({ client, id, text }: Pick<ScreenProps, "client" | "text"> & { id: string }) {
  const load = useCallback(() => client.signIns(id), [client, id]);
  const [history, again] = useLoaded(load);
  if (history.state === "loading") return <Waiting text={text} />;
  if (history.state === "failed") return <Failed failure={history.failure} again={again} text={text} />;
  return (
    <VStack gap={2}>
      <Heading level={3}>{text.recentSignIns}</Heading>
      {history.value.length === 0 ? <Text>{text.noRecentSignIns}</Text> : null}
      {history.value.map((entry, index) => {
        const label = entry.outcome === "signed_in" ? text.historySignedIn
          : entry.outcome === "stepped_up" ? text.historySteppedUp : text.historyRefused;
        return (
          <VStack key={`${entry.recordedAt}-${index}`} gap={1}>
            <Text>{moment(entry.recordedAt, text)} · {label}</Text>
            <Text color="secondary">{[entry.description ?? text.unknownDevice, entry.address, entry.location, entry.host].filter(Boolean).join(" · ")}</Text>
          </VStack>
        );
      })}
    </VStack>
  );
}
