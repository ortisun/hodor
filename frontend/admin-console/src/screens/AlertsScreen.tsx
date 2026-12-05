import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Switch } from "@astryxdesign/core/Switch";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import { may } from "../actions";
import type { Alert, Alerts } from "../client";
import { named, type Messages } from "../messages";
import { Failed, useLoaded, Waiting } from "../parts/Loaded";
import { linesIn, SettingsForm } from "../parts/SettingsForm";
import { SeverityMark } from "./PostureScreen";
import { Page, type ScreenProps } from "./shared";

/** The most security contacts a tenant names. */
const MOST_CONTACTS = 10;

/**
 * The tenant's security contacts and its five alerts, each on or off,
 * read with their tag and replaced whole from one form of level 2.
 */
export function AlertsScreen({ client, me, tenant, text, say }: ScreenProps) {
  const [loading, again, replace] = useLoaded<Alerts>(useCallback(() => client.getAlerts(), [client]));
  const [changing, setChanging] = useState(false);

  return (
    <Page
      title={text.securityAlerts}
      lead={text.securityAlertsLead}
      actions={
        may(me.permissions, "changeAlerts") && loading.state === "loaded" ? (
          <Button label={text.changeAlerts} onClick={() => setChanging(true)} />
        ) : null
      }
    >
      {loading.state === "loading" ? <Waiting text={text} /> : null}
      {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
      {loading.state === "loaded" ? (
        <>
          <Card>
            <VStack gap={3}>
              <VStack gap={1}>
                <Heading level={2}>{text.securityContactsTitle}</Heading>
                <Text type="supporting" color="secondary">
                  {text.securityContactsLead}
                </Text>
              </VStack>
              {loading.value.securityContacts.length === 0 ? (
                <EmptyState title={text.noSecurityContacts} description={text.noSecurityContactsHint} isCompact />
              ) : (
                <ul className="console-facts">
                  {loading.value.securityContacts.map((contact) => (
                    <li key={contact} className="console-mono console-wrap">
                      {contact}
                    </li>
                  ))}
                </ul>
              )}
            </VStack>
          </Card>
          <Card>
            <VStack gap={3}>
              <VStack gap={1}>
                <Heading level={2}>{text.alertsTitle}</Heading>
                <Text type="supporting" color="secondary">
                  {text.alertsLead}
                </Text>
              </VStack>
              <Table<{ id: string; alert: Alert }>
                data={loading.value.alerts.map((alert) => ({ id: alert.alert, alert }))}
                idKey="id"
                columns={[
                  {
                    key: "alert",
                    header: text.columnAlert,
                    renderCell: ({ alert }) => (
                      <VStack gap={0}>
                        <Text>{named(text.alertNames, alert.alert)}</Text>
                        <span className="console-mono">{alert.alert}</span>
                      </VStack>
                    ),
                  },
                  {
                    key: "severity",
                    header: text.columnSeverity,
                    renderCell: ({ alert }) => <SeverityMark severity={alert.severity} text={text} />,
                  },
                  {
                    key: "raised",
                    header: text.columnRaisedBy,
                    renderCell: ({ alert }) => <span className="console-mono">{alert.eventType}</span>,
                  },
                  {
                    key: "state",
                    header: text.columnAlertState,
                    renderCell: ({ alert }) => <AlertState on={alert.on} text={text} />,
                  },
                ]}
              />
            </VStack>
          </Card>
        </>
      ) : null}

      {changing && loading.state === "loaded" ? (
        <AlertsForm
          current={loading.value}
          tenant={tenant}
          text={text}
          onClose={() => setChanging(false)}
          onLatest={() => {
            again();
            setChanging(false);
          }}
          submit={async (contacts, turnedOff) => {
            replace(await client.changeAlerts(contacts, turnedOff));
            setChanging(false);
            say(text.alertsSaved);
          }}
        />
      ) : null}
    </Page>
  );
}

function AlertState({ on, text }: { on: boolean; text: Messages }) {
  return <Badge variant={on ? "success" : "neutral"} label={on ? text.alertOn : text.alertOff} />;
}

/**
 * The contacts, one a line, and a switch for each alert. Of level 2: a
 * contact removed or an alert turned off silences it, so the tenant's slug
 * is typed before it saves.
 */
function AlertsForm({
  current,
  tenant,
  submit,
  onLatest,
  onClose,
  text,
}: {
  current: Alerts;
  tenant: string;
  submit: (contacts: string[], turnedOff: string[]) => Promise<void>;
  onLatest: () => void;
  onClose: () => void;
  text: Messages;
}) {
  const [contacts, setContacts] = useState(current.securityContacts.join("\n"));
  const [on, setOn] = useState<Record<string, boolean>>(
    Object.fromEntries(current.alerts.map((alert) => [alert.alert, alert.on])),
  );
  const given = linesIn(contacts);
  const fits = given.length <= MOST_CONTACTS;
  return (
    <SettingsForm
      action="changeAlerts"
      title={text.changeAlertsTitle}
      submitLabel={text.saveAlerts}
      typed={tenant}
      ready={fits}
      onSubmit={() =>
        submit(
          given,
          current.alerts.filter((alert) => on[alert.alert] === false).map((alert) => alert.alert),
        )
      }
      onLatest={onLatest}
      onClose={onClose}
      text={text}
    >
      <TextArea
        label={text.securityContactsLabel}
        description={fits ? text.securityContactsHint : text.securityContactsTooMany}
        value={contacts}
        onChange={setContacts}
        rows={4}
        width="100%"
      />
      <VStack gap={2}>
        <Text type="supporting" color="secondary">
          {text.alertsOnLabel}
        </Text>
        {current.alerts.map((alert) => (
          <HStack key={alert.alert} gap={3} vAlign="center" wrap="wrap">
            <Switch
              label={named(text.alertNames, alert.alert)}
              value={on[alert.alert] === true}
              onChange={(value: boolean) => setOn({ ...on, [alert.alert]: value })}
            />
            <SeverityMark severity={alert.severity} text={text} />
          </HStack>
        ))}
      </VStack>
      <Text color="secondary">{text.changeAlertsConsequence}</Text>
    </SettingsForm>
  );
}
