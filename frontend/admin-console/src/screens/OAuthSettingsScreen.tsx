import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Switch } from "@astryxdesign/core/Switch";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { type ReactNode, useCallback, useState } from "react";
import { type ActionName, may } from "../actions";
import type { BackchannelSettings, DpopSettings, PushedRequestsSettings, SessionManagementSettings } from "../client";
import { named, type Messages } from "../messages";
import { Failed, type Loading, useLoaded, Waiting } from "../parts/Loaded";
import { SettingsForm, wholeIn } from "../parts/SettingsForm";
import { Page, type ScreenProps } from "./shared";

const ASSURANCES = ["single_factor", "multi_factor", "phishing_resistant"] as const;
const NO_SERVICE = "none";

/** Whether a whole number typed is within its bounds. */
export function within(typed: string, least: number, most: number): boolean {
  const number = wholeIn(typed);
  return number !== null && number >= least && number <= most;
}

interface SettingCardProps<T> {
  title: string;
  lead: string;
  loading: Loading<T>;
  again: () => void;
  /** Opens the form; left out for someone who may not change it. */
  onChange?: () => void;
  shown: (value: T) => ReactNode;
  text: Messages;
}

/**
 * A card of a document of settings read on its own: its title, what it
 * holds, and the button that opens its form. The screens of the tenant's
 * settings are made of these, one per document.
 */
export function SettingCard<T>({ title, lead, loading, again, onChange, shown, text }: SettingCardProps<T>) {
  return (
    <section>
      <Card>
        <VStack gap={3}>
          <HStack justify="between" vAlign="center" wrap="wrap" gap={3}>
            <VStack gap={1}>
              <Heading level={2}>{title}</Heading>
              <Text type="supporting" color="secondary">
                {lead}
              </Text>
            </VStack>
            {onChange !== undefined && loading.state === "loaded" ? (
              <Button label={text.oauthChange} onClick={onChange} />
            ) : null}
          </HStack>
          {loading.state === "loading" ? <Waiting text={text} /> : null}
          {loading.state === "failed" ? <Failed failure={loading.failure} again={again} text={text} /> : null}
          {loading.state === "loaded" ? shown(loading.value) : null}
        </VStack>
      </Card>
    </section>
  );
}

/** Yes or No. */
export function yesOrNo(value: boolean, text: Messages): string {
  return value ? text.oauthYes : text.oauthNo;
}

type Open = "pushed" | "dpop" | "session" | "backchannel" | null;

/**
 * The tenant's OAuth settings: pushed authorization requests, DPoP nonces,
 * session management and backchannel authentication, each a document read
 * with its tag and replaced whole from its own form.
 */
export function OAuthSettingsScreen({ client, tenant, me, text, say }: ScreenProps) {
  const [pushed, againPushed, replacePushed] = useLoaded<PushedRequestsSettings>(
    useCallback(() => client.getPushedRequests(), [client]),
  );
  const [dpop, againDpop, replaceDpop] = useLoaded<DpopSettings>(useCallback(() => client.getDpop(), [client]));
  const [session, againSession, replaceSession] = useLoaded<SessionManagementSettings>(
    useCallback(() => client.getSessionManagement(), [client]),
  );
  const [backchannel, againBackchannel, replaceBackchannel] = useLoaded<BackchannelSettings>(
    useCallback(() => client.getBackchannelAuthentication(), [client]),
  );
  const [open, setOpen] = useState<Open>(null);
  const close = () => setOpen(null);
  const opener = (action: ActionName, which: Exclude<Open, null>) =>
    may(me.permissions, action) ? () => setOpen(which) : undefined;
  const saved = <T,>(replace: (value: T) => void) => (value: T) => {
    replace(value);
    close();
    say(text.oauthSaved);
  };
  const latest = (again: () => void) => () => {
    again();
    close();
  };

  return (
    <Page title={text.oauthSettings} lead={text.oauthSettingsLead}>
      <SettingCard
        title={text.oauthPushedTitle}
        lead={text.oauthPushedLead}
        loading={pushed}
        again={againPushed}
        onChange={opener("changePushedRequests", "pushed")}
        text={text}
        shown={(value) => (
          <MetadataList>
            <MetadataListItem label={text.oauthPushedLifetimeLabel}>{text.oauthSeconds(value.lifetimeSeconds)}</MetadataListItem>
            <MetadataListItem label={text.oauthPushedRequiredLabel}>{yesOrNo(value.required, text)}</MetadataListItem>
          </MetadataList>
        )}
      />
      <SettingCard
        title={text.oauthDpopTitle}
        lead={text.oauthDpopLead}
        loading={dpop}
        again={againDpop}
        onChange={opener("changeDpop", "dpop")}
        text={text}
        shown={(value) => (
          <MetadataList>
            <MetadataListItem label={text.oauthDpopNoncesLabel}>{yesOrNo(value.noncesRequired, text)}</MetadataListItem>
          </MetadataList>
        )}
      />
      <SettingCard
        title={text.oauthSessionManagementTitle}
        lead={text.oauthSessionManagementLead}
        loading={session}
        again={againSession}
        onChange={opener("changeSessionManagement", "session")}
        text={text}
        shown={(value) => (
          <MetadataList>
            <MetadataListItem label={text.oauthSessionManagementLabel}>{yesOrNo(value.enabled, text)}</MetadataListItem>
          </MetadataList>
        )}
      />
      <SettingCard
        title={text.oauthBackchannelTitle}
        lead={text.oauthBackchannelLead}
        loading={backchannel}
        again={againBackchannel}
        onChange={opener("changeBackchannelAuthentication", "backchannel")}
        text={text}
        shown={(value) => (
          <MetadataList>
            <MetadataListItem label={text.oauthBackchannelEnabledLabel}>{yesOrNo(value.enabled, text)}</MetadataListItem>
            <MetadataListItem label={text.oauthBackchannelLifetimeLabel}>
              {text.oauthSeconds(value.lifetimeSeconds)}
            </MetadataListItem>
            <MetadataListItem label={text.oauthBackchannelIntervalLabel}>
              {text.oauthSeconds(value.intervalSeconds)}
            </MetadataListItem>
            <MetadataListItem label={text.oauthApprovalAssuranceLabel}>
              {named(text.oauthAssurances, value.approvalAssurance)}
            </MetadataListItem>
            <MetadataListItem label={text.oauthEmailLabel}>{yesOrNo(value.email, text)}</MetadataListItem>
            <MetadataListItem label={text.oauthDeviceServiceLabel}>
              {value.deviceServiceAssurance === null
                ? text.oauthNoDeviceService
                : named(text.oauthAssurances, value.deviceServiceAssurance)}
            </MetadataListItem>
          </MetadataList>
        )}
      />

      {open === "pushed" && pushed.state === "loaded" ? (
        <PushedForm
          current={pushed.value}
          tenant={tenant}
          submit={(settings) => client.changePushedRequests(settings).then(saved(replacePushed))}
          onLatest={latest(againPushed)}
          onClose={close}
          text={text}
        />
      ) : null}
      {open === "dpop" && dpop.state === "loaded" ? (
        <DpopForm
          current={dpop.value}
          tenant={tenant}
          submit={(settings) => client.changeDpop(settings).then(saved(replaceDpop))}
          onLatest={latest(againDpop)}
          onClose={close}
          text={text}
        />
      ) : null}
      {open === "session" && session.state === "loaded" ? (
        <SessionForm
          current={session.value}
          submit={(settings) => client.changeSessionManagement(settings).then(saved(replaceSession))}
          onLatest={latest(againSession)}
          onClose={close}
          text={text}
        />
      ) : null}
      {open === "backchannel" && backchannel.state === "loaded" ? (
        <BackchannelForm
          current={backchannel.value}
          tenant={tenant}
          submit={(settings) => client.changeBackchannelAuthentication(settings).then(saved(replaceBackchannel))}
          onLatest={latest(againBackchannel)}
          onClose={close}
          text={text}
        />
      ) : null}
    </Page>
  );
}

interface FormProps<T> {
  current: T;
  submit: (settings: T) => Promise<void>;
  onLatest: () => void;
  onClose: () => void;
  text: Messages;
}

/** A field of a whole number of seconds, with its bounds. */
function SecondsField({
  label,
  value,
  onChange,
  least,
  most,
  text,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  least: number;
  most: number;
  text: Messages;
}) {
  return (
    <TextInput
      label={label}
      description={text.oauthBetween(least, most)}
      value={value}
      onChange={onChange}
      autoComplete="off"
      width="50%"
    />
  );
}

function PushedForm({ current, tenant, submit, onLatest, onClose, text }: FormProps<PushedRequestsSettings> & { tenant: string }) {
  const [lifetime, setLifetime] = useState(String(current.lifetimeSeconds));
  const [required, setRequired] = useState(current.required);
  return (
    <SettingsForm
      action="changePushedRequests"
      title={text.oauthPushedTitle}
      submitLabel={text.oauthSavePushed}
      typed={tenant}
      ready={within(lifetime, 10, 600)}
      onSubmit={() => submit({ lifetimeSeconds: wholeIn(lifetime) ?? 0, required })}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
    >
      <SecondsField
        label={text.oauthPushedLifetimeLabel}
        value={lifetime}
        onChange={setLifetime}
        least={10}
        most={600}
        text={text}
      />
      <Switch label={text.oauthPushedRequiredLabel} value={required} onChange={setRequired} />
      {current.required && !required ? <Banner status="warning" title={text.oauthPushedOffWarning} /> : null}
    </SettingsForm>
  );
}

function DpopForm({ current, tenant, submit, onLatest, onClose, text }: FormProps<DpopSettings> & { tenant: string }) {
  const [required, setRequired] = useState(current.noncesRequired);
  return (
    <SettingsForm
      action="changeDpop"
      title={text.oauthDpopTitle}
      submitLabel={text.oauthSaveDpop}
      typed={tenant}
      onSubmit={() => submit({ noncesRequired: required })}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
    >
      <Switch label={text.oauthDpopNoncesLabel} value={required} onChange={setRequired} />
      {current.noncesRequired && !required ? <Banner status="warning" title={text.oauthDpopOffWarning} /> : null}
    </SettingsForm>
  );
}

function SessionForm({ current, submit, onLatest, onClose, text }: FormProps<SessionManagementSettings>) {
  const [enabled, setEnabled] = useState(current.enabled);
  return (
    <SettingsForm
      action="changeSessionManagement"
      title={text.oauthSessionManagementTitle}
      submitLabel={text.oauthSaveSessionManagement}
      onSubmit={() => submit({ enabled })}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
    >
      <Switch label={text.oauthSessionManagementLabel} value={enabled} onChange={setEnabled} />
    </SettingsForm>
  );
}

function BackchannelForm({ current, tenant, submit, onLatest, onClose, text }: FormProps<BackchannelSettings> & { tenant: string }) {
  const [enabled, setEnabled] = useState(current.enabled);
  const [lifetime, setLifetime] = useState(String(current.lifetimeSeconds));
  const [interval, setPollInterval] = useState(String(current.intervalSeconds));
  const [approval, setApproval] = useState(current.approvalAssurance);
  const [email, setEmail] = useState(current.email);
  const [service, setService] = useState(current.deviceServiceAssurance ?? NO_SERVICE);
  const assurances = ASSURANCES.map((value) => ({ value, label: named(text.oauthAssurances, value) }));
  return (
    <SettingsForm
      action="changeBackchannelAuthentication"
      title={text.oauthBackchannelTitle}
      submitLabel={text.oauthSaveBackchannel}
      typed={tenant}
      ready={within(lifetime, 10, 600) && within(interval, 5, 60)}
      onSubmit={() =>
        submit({
          enabled,
          lifetimeSeconds: wholeIn(lifetime) ?? 0,
          intervalSeconds: wholeIn(interval) ?? 0,
          approvalAssurance: approval,
          email,
          deviceServiceAssurance: service === NO_SERVICE ? null : service,
        })
      }
      onLatest={onLatest}
      onClose={onClose}
      text={text}
    >
      <Switch label={text.oauthBackchannelEnabledLabel} value={enabled} onChange={setEnabled} />
      <SecondsField
        label={text.oauthBackchannelLifetimeLabel}
        value={lifetime}
        onChange={setLifetime}
        least={10}
        most={600}
        text={text}
      />
      <SecondsField
        label={text.oauthBackchannelIntervalLabel}
        value={interval}
        onChange={setPollInterval}
        least={5}
        most={60}
        text={text}
      />
      <Selector label={text.oauthApprovalAssuranceLabel} value={approval} onChange={setApproval} options={assurances} />
      <Switch label={text.oauthEmailLabel} value={email} onChange={setEmail} />
      <Selector
        label={text.oauthDeviceServiceLabel}
        value={service}
        onChange={setService}
        options={[{ value: NO_SERVICE, label: text.oauthNoDeviceService }, ...assurances]}
      />
    </SettingsForm>
  );
}
