import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Switch } from "@astryxdesign/core/Switch";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { type ReactNode, useCallback, useState } from "react";
import { type ActionName, may } from "../actions";
import {
  type AdministratorSessions,
  type AssuranceLevel,
  BOUNDS,
  BRAND_LANGUAGES,
  type Branding,
  type BreachedPasswords,
  type Client,
  type EmailSignIn,
  LIMITED_ENDPOINTS,
  type PasswordPolicy,
  type Permission,
  type RequestLimit,
  type RequestLimits,
  REQUIREMENTS,
  type Retention,
  type SessionLimit,
  type SessionPolicy,
  type TextMessages,
  type Theme,
  type ThemeColors,
} from "../client";
import { lifetime, named, type Messages } from "../messages";
import { useLoaded } from "../parts/Loaded";
import { ChooseLogo, LogoShown, RemoveLogo, Swatch, WRITTEN_COLOR } from "../parts/Logo";
import { SettingsForm, wholeIn } from "../parts/SettingsForm";
import { SettingCard, within, yesOrNo } from "./OAuthSettingsScreen";
import { Page, type ScreenProps } from "./shared";

/**
 * The permissions that read a card of the screen: any one of them opens
 * it, and it shows the cards the person may read.
 */
export const SETTINGS_READS: readonly Permission[] = [
  "users:read",
  "assurance-levels:read",
  "applications:read",
  "audit:read",
  "branding:read",
];

/** The limited endpoints that have no bound per client. */
const WITHOUT_CLIENT_BOUND = new Set([
  "authorization_api",
  "interaction",
  "identity_provider",
  "device_verification",
]);

/** Whether a limited endpoint has the bound. */
export function hasBound(endpoint: string, bound: string): boolean {
  return bound !== "client" || !WITHOUT_CLIENT_BOUND.has(endpoint);
}

interface FormProps<T> {
  current: T;
  tenant: string;
  submit: (value: T) => Promise<void>;
  onLatest: () => void;
  onClose: () => void;
  text: Messages;
}

interface SettingProps<T> {
  client: Client;
  me: ScreenProps["me"];
  tenant: string;
  text: Messages;
  say: (message: string) => void;
  title: string;
  lead: string;
  /** Reads the document; a function of the module, so that it stays the same between renders. */
  read: (client: Client) => Promise<T>;
  /** Saves it and answers it as it is now. */
  save: (client: Client, value: T) => Promise<T>;
  action: ActionName;
  shown: (value: T) => ReactNode;
  Form: (props: FormProps<T>) => ReactNode;
}

/**
 * One document of the tenant's settings: its card, read with its tag, and
 * the form that replaces it whole. Shown only to someone who may read it;
 * its Change only to someone who may take its action.
 */
function Setting<T>({ client, me, tenant, text, say, title, lead, read, save, action, shown, Form }: SettingProps<T>) {
  const [loading, again, replace] = useLoaded<T>(useCallback(() => read(client), [client, read]));
  const [open, setOpen] = useState(false);
  const close = () => setOpen(false);
  return (
    <>
      <SettingCard
        title={title}
        lead={lead}
        loading={loading}
        again={again}
        onChange={may(me.permissions, action) ? () => setOpen(true) : undefined}
        shown={shown}
        text={text}
      />
      {open && loading.state === "loaded" ? (
        <Form
          current={loading.value}
          tenant={tenant}
          submit={async (value) => {
            replace(await save(client, value));
            close();
            say(text.settingsSaved);
          }}
          onLatest={() => {
            again();
            close();
          }}
          onClose={close}
          text={text}
        />
      ) : null}
    </>
  );
}

// What each card reads and saves, written once here so that they stay the same between renders.
const readPassword = (client: Client) => client.getPasswordPolicy();
const savePassword = (client: Client, value: PasswordPolicy) => client.changePasswordPolicy(value);
const readBreached = (client: Client) => client.getBreachedPasswords();
const saveBreached = (client: Client, value: BreachedPasswords) => client.changeBreachedPasswords(value);
const readSessionLimit = (client: Client) => client.getSessionLimit();
const saveSessionLimit = (client: Client, value: SessionLimit) => client.changeSessionLimit(value);
const readSession = (client: Client) => client.getSessionPolicy();
const saveSession = (client: Client, value: SessionPolicy) => client.changeSessionPolicy(value);
const readSecondFactor = (client: Client) => client.getSecondFactorRequired();
const saveSecondFactor = (client: Client, value: boolean) => client.changeSecondFactorRequired(value);
const readRegistration = (client: Client) => client.getRegistrationOpen();
const saveRegistration = (client: Client, value: boolean) => client.changeRegistrationOpen(value);
const readEmail = (client: Client) => client.getEmailSignIn();
const saveEmail = (client: Client, value: EmailSignIn) => client.changeEmailSignIn(value);
/** The text message policy, with whether the tenant requires a second factor, which its form warns about. */
type TextMessagesCard = { policy: TextMessages; secondFactorRequired: boolean };
const readTexts = async (client: Client): Promise<TextMessagesCard> => {
  const [policy, secondFactorRequired] = await Promise.all([client.getTextMessages(), client.getSecondFactorRequired()]);
  return { policy, secondFactorRequired };
};
const saveTexts = async (client: Client, value: TextMessagesCard): Promise<TextMessagesCard> => ({
  policy: await client.changeTextMessages(value.policy),
  secondFactorRequired: value.secondFactorRequired,
});
const readAdministrators = (client: Client) => client.getAdministratorSessions();
const saveAdministrators = (client: Client, value: AdministratorSessions) => client.changeAdministratorSessions(value);
const readLevels = (client: Client) => client.getAssuranceLevels();
const saveLevels = (client: Client, value: AssuranceLevel[]) => client.changeAssuranceLevels(value);
const readScim = (client: Client) => client.getScimDeprovisioning();
const saveScim = (client: Client, value: "deactivate" | "delete") => client.changeScimDeprovisioning(value);
const readLimits = (client: Client) => client.getRequestLimits();
const saveLimits = (client: Client, value: RequestLimits) => client.changeRequestLimits(value.limits);
const readRetention = (client: Client) => client.getRetention();
const saveRetention = (client: Client, value: Retention) => client.changeRetention(value);

/**
 * The tenant's settings: one card for each document the person may read,
 * each with its own form, as the OAuth settings are (Decision 0120).
 */
export function SettingsScreen({ client, tenant, me, text, say }: ScreenProps) {
  const holds = (permission: Permission) => me.permissions.includes(permission);
  const common = { client, me, tenant, text, say };
  return (
    <Page title={text.tenantSettings} lead={text.tenantSettingsLead}>
      {holds("users:read") ? (
        <>
          <Setting<PasswordPolicy>
            {...common}
            title={text.passwordPolicyTitle}
            lead={text.passwordPolicyLead}
            read={readPassword}
            save={savePassword}
            action="changePasswordPolicy"
            shown={(value) => (
              <MetadataList>
                <MetadataListItem label={text.passwordMinLabel}>{text.characters(value.minLength)}</MetadataListItem>
                <MetadataListItem label={text.passwordMaxLabel}>{text.characters(value.maxLength)}</MetadataListItem>
                <MetadataListItem label={text.passwordHistoryLabel}>
                  {text.previousPasswords(value.historyDepth)}
                </MetadataListItem>
              </MetadataList>
            )}
            Form={PasswordForm}
          />
          <Setting<BreachedPasswords>
            {...common}
            title={text.breachedTitle}
            lead={text.breachedLead}
            read={readBreached}
            save={saveBreached}
            action="changeBreachedPasswords"
            shown={(value) => (
              <MetadataList>
                <MetadataListItem label={text.breachedRejectLabel}>{yesOrNo(value.reject, text)}</MetadataListItem>
                <MetadataListItem label={text.breachedUnreachableLabel}>
                  {named(text.breachedUnreachable, value.whenUnreachable)}
                </MetadataListItem>
              </MetadataList>
            )}
            Form={BreachedForm}
          />
          <Setting<SessionLimit>
            {...common}
            title={text.sessionLimitTitle}
            lead={text.sessionLimitLead}
            read={readSessionLimit}
            save={saveSessionLimit}
            action="changeSessionLimit"
            shown={(value) => (
              <MetadataList>
                <MetadataListItem label={text.sessionLimitMaximum}>
                  {value.maximum ?? text.sessionUnlimited}
                </MetadataListItem>
                {value.maximum !== null ? (
                  <MetadataListItem label={text.sessionLimitAction}>
                    {value.refuseNew ? text.refuseNewSession : text.endOldestSession}
                  </MetadataListItem>
                ) : null}
              </MetadataList>
            )}
            Form={SessionLimitForm}
          />
          <Setting<SessionPolicy>
            {...common}
            title={text.sessionPolicyTitle}
            lead={text.sessionPolicyLead}
            read={readSession}
            save={saveSession}
            action="changeSessionPolicy"
            shown={(value) => (
              <MetadataList>
                <MetadataListItem label={text.sessionIdleLabel}>{lifetime(value.idleSeconds, text)}</MetadataListItem>
                <MetadataListItem label={text.sessionAbsoluteLabel}>
                  {lifetime(value.absoluteSeconds, text)}
                </MetadataListItem>
              </MetadataList>
            )}
            Form={SessionForm}
          />
          <Setting<boolean>
            {...common}
            title={text.secondFactorTitle}
            lead={text.secondFactorLead}
            read={readSecondFactor}
            save={saveSecondFactor}
            action="changeSecondFactorPolicy"
            shown={(value) => (
              <MetadataList>
                <MetadataListItem label={text.secondFactorLabel}>{yesOrNo(value, text)}</MetadataListItem>
              </MetadataList>
            )}
            Form={SecondFactorForm}
          />
          <Setting<boolean>
            {...common}
            title={text.registrationTitle}
            lead={text.registrationLead}
            read={readRegistration}
            save={saveRegistration}
            action="changeRegistrationPolicy"
            shown={(value) => (
              <MetadataList>
                <MetadataListItem label={text.registrationLabel}>{yesOrNo(value, text)}</MetadataListItem>
              </MetadataList>
            )}
            Form={RegistrationForm}
          />
          <Setting<EmailSignIn>
            {...common}
            title={text.emailSignInTitle}
            lead={text.emailSignInLead}
            read={readEmail}
            save={saveEmail}
            action="changeEmailSignIn"
            shown={(value) => (
              <MetadataList>
                <MetadataListItem label={text.emailCodeLabel}>{yesOrNo(value.code, text)}</MetadataListItem>
                <MetadataListItem label={text.emailLinkLabel}>{yesOrNo(value.link, text)}</MetadataListItem>
              </MetadataList>
            )}
            Form={EmailForm}
          />
          <Setting<TextMessagesCard>
            {...common}
            title={text.textMessagesTitle}
            lead={text.textMessagesLead}
            read={readTexts}
            save={saveTexts}
            action="changeTextMessages"
            shown={({ policy }) => (
              <MetadataList>
                <MetadataListItem label={text.phoneNumbersLabel}>{yesOrNo(policy.phoneNumbers, text)}</MetadataListItem>
                <MetadataListItem label={text.textSignInLabel}>{yesOrNo(policy.signIn, text)}</MetadataListItem>
                <MetadataListItem label={text.textSecondFactorLabel}>{yesOrNo(policy.secondFactor, text)}</MetadataListItem>
                <MetadataListItem label={text.countriesLabel}>
                  {policy.countries.length === 0 ? text.noCountries : policy.countries.map((country) => `+${country}`).join(", ")}
                </MetadataListItem>
              </MetadataList>
            )}
            Form={TextMessagesForm}
          />
          <Setting<AdministratorSessions>
            {...common}
            title={text.administratorSessionsTitle}
            lead={text.administratorSessionsLead}
            read={readAdministrators}
            save={saveAdministrators}
            action="changeAdministratorSessions"
            shown={(value) => (
              <MetadataList>
                <MetadataListItem label={text.administratorIdleLabel}>{text.minutes(value.idleMinutes)}</MetadataListItem>
                <MetadataListItem label={text.administratorKeyLabel}>
                  {yesOrNo(value.phishingResistantRequired, text)}
                </MetadataListItem>
              </MetadataList>
            )}
            Form={AdministratorsForm}
          />
          <Setting<"deactivate" | "delete">
            {...common}
            title={text.scimTitle}
            lead={text.scimLead}
            read={readScim}
            save={saveScim}
            action="changeScimDeprovisioning"
            shown={(value) => (
              <MetadataList>
                <MetadataListItem label={text.scimLabel}>{named(text.scimDeprovisioning, value)}</MetadataListItem>
              </MetadataList>
            )}
            Form={ScimForm}
          />
        </>
      ) : null}
      {holds("assurance-levels:read") ? (
        <Setting<AssuranceLevel[]>
          {...common}
          title={text.assuranceTitle}
          lead={text.assuranceLead}
          read={readLevels}
          save={saveLevels}
          action="changeAssuranceLevels"
          shown={(levels) => (
            <MetadataList>
              {levels.map((level) => (
                <MetadataListItem key={level.acr} label={named(text.requirements, level.requirement)}>
                  <span className="console-mono">{level.acr}</span>
                </MetadataListItem>
              ))}
            </MetadataList>
          )}
          Form={LevelsForm}
        />
      ) : null}
      {holds("applications:read") ? (
        <Setting<RequestLimits>
          {...common}
          title={text.limitsTitle}
          lead={text.limitsLead}
          read={readLimits}
          save={saveLimits}
          action="changeRequestLimits"
          shown={(value) => <LimitsShown value={value} text={text} />}
          Form={LimitsForm}
        />
      ) : null}
      {holds("branding:read") ? <BrandSetting {...common} /> : null}
      {holds("audit:read") ? (
        <Setting<Retention>
          {...common}
          title={text.retentionTitle}
          lead={text.retentionLead}
          read={readRetention}
          save={saveRetention}
          action="changeRetention"
          shown={(value) => (
            <MetadataList>
              <MetadataListItem label={text.retentionAuditLabel}>
                {value.auditRecordsDays === null ? text.keptForever : text.days(value.auditRecordsDays)}
              </MetadataListItem>
              <MetadataListItem label={text.retentionSessionsLabel}>
                {value.sessionsDays === null ? text.keptAsInstallation : text.days(value.sessionsDays)}
              </MetadataListItem>
              <MetadataListItem label={text.retentionHistoryLabel}>
                {value.signInHistoryDays === null ? text.keptAsInstallation : text.days(value.signInHistoryDays)}
              </MetadataListItem>
              <MetadataListItem label={text.retentionGraceLabel}>{text.days(value.accountDeletionGraceDays)}</MetadataListItem>
            </MetadataList>
          )}
          Form={RetentionForm}
        />
      ) : null}
    </Page>
  );
}

/** A field of a whole number, with its bounds said under it. */
function WholeField({
  label,
  value,
  onChange,
  description,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  description: string;
}) {
  return <TextInput label={label} description={description} value={value} onChange={onChange} autoComplete="off" width="50%" />;
}

function PasswordForm({ current, tenant, submit, onLatest, onClose, text }: FormProps<PasswordPolicy>) {
  const [least, setLeast] = useState(String(current.minLength));
  const [most, setMost] = useState(String(current.maxLength));
  const [history, setHistory] = useState(String(current.historyDepth));
  const minLength = wholeIn(least) ?? 0;
  const maxLength = wholeIn(most) ?? 0;
  const historyDepth = wholeIn(history) ?? 0;
  const ready = within(least, 8, 128) && within(most, Math.max(minLength, 8), 1024) && within(history, 0, 24);
  const weaker = ready && (minLength < current.minLength || historyDepth < current.historyDepth);
  return (
    <SettingsForm
      action="changePasswordPolicy"
      title={text.passwordPolicyTitle}
      submitLabel={text.savePasswordPolicy}
      typed={tenant}
      ready={ready}
      onSubmit={() => submit({ minLength, maxLength, historyDepth })}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
    >
      <WholeField label={text.passwordMinLabel} value={least} onChange={setLeast} description={text.oauthBetween(8, 128)} />
      <WholeField
        label={text.passwordMaxLabel}
        value={most}
        onChange={setMost}
        description={text.passwordMaxHint(Math.max(minLength, 8))}
      />
      <WholeField label={text.passwordHistoryLabel} value={history} onChange={setHistory} description={text.oauthBetween(0, 24)} />
      {weaker ? <Banner status="warning" title={text.passwordWeakerWarning} /> : null}
    </SettingsForm>
  );
}

function BreachedForm({ current, tenant, submit, onLatest, onClose, text }: FormProps<BreachedPasswords>) {
  const [reject, setReject] = useState(current.reject);
  const [whenUnreachable, setWhenUnreachable] = useState(current.whenUnreachable);
  return (
    <SettingsForm
      action="changeBreachedPasswords"
      title={text.breachedTitle}
      submitLabel={text.saveBreached}
      typed={tenant}
      onSubmit={() => submit({ reject, whenUnreachable })}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
    >
      <Switch label={text.breachedRejectLabel} value={reject} onChange={setReject} />
      <Selector
        label={text.breachedUnreachableLabel}
        value={whenUnreachable}
        onChange={(value) => setWhenUnreachable(value === "refuse" ? "refuse" : "allow")}
        options={["allow", "refuse"].map((value) => ({ value, label: named(text.breachedUnreachable, value) }))}
      />
      {current.reject && !reject ? <Banner status="warning" title={text.breachedOffWarning} /> : null}
    </SettingsForm>
  );
}

/** Thirty days, the longest a session may last, in hours. */
const LONGEST_SESSION_HOURS = 720;

function SessionLimitForm({ current, tenant, submit, onLatest, onClose, text }: FormProps<SessionLimit>) {
  const [limited, setLimited] = useState(current.maximum !== null);
  const [count, setCount] = useState(String(current.maximum ?? 1));
  const [refuse, setRefuse] = useState(current.refuseNew);
  return (
    <SettingsForm
      action="changeSessionLimit"
      title={text.sessionLimitTitle}
      submitLabel={text.saveSessionLimit}
      typed={tenant}
      ready={!limited || within(count, 1, 100)}
      onSubmit={() => submit({ maximum: limited ? wholeIn(count) : null, refuseNew: refuse })}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
    >
      <Switch label={text.sessionLimitEnabled} value={limited} onChange={setLimited} />
      {limited ? (
        <>
          <WholeField label={text.sessionLimitMaximum} value={count} onChange={setCount}
            description={text.oauthBetween(1, 100)} />
          <Switch label={text.refuseNewSession} value={refuse} onChange={setRefuse} />
          <Banner status="warning" title={refuse ? text.refusalWarning : text.endOldestSession} />
        </>
      ) : null}
    </SettingsForm>
  );
}

function SessionForm({ current, tenant, submit, onLatest, onClose, text }: FormProps<SessionPolicy>) {
  const [idle, setIdle] = useState(String(Math.max(1, Math.round(current.idleSeconds / 60))));
  const [absolute, setAbsolute] = useState(String(Math.max(1, Math.round(current.absoluteSeconds / 3600))));
  const hours = wholeIn(absolute) ?? 0;
  const ready = within(absolute, 1, LONGEST_SESSION_HOURS) && within(idle, 1, hours * 60);
  return (
    <SettingsForm
      action="changeSessionPolicy"
      title={text.sessionPolicyTitle}
      submitLabel={text.saveSessionPolicy}
      typed={tenant}
      ready={ready}
      onSubmit={() => submit({ idleSeconds: (wholeIn(idle) ?? 0) * 60, absoluteSeconds: hours * 3600 })}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
    >
      <WholeField
        label={text.sessionIdleLabel}
        value={idle}
        onChange={setIdle}
        description={text.sessionIdleHint(Math.max(hours, 1) * 60)}
      />
      <WholeField
        label={text.sessionAbsoluteLabel}
        value={absolute}
        onChange={setAbsolute}
        description={text.oauthBetween(1, LONGEST_SESSION_HOURS)}
      />
    </SettingsForm>
  );
}

function SecondFactorForm({ current, tenant, submit, onLatest, onClose, text }: FormProps<boolean>) {
  const [required, setRequired] = useState(current);
  return (
    <SettingsForm
      action="changeSecondFactorPolicy"
      title={text.secondFactorTitle}
      submitLabel={text.saveSecondFactor}
      typed={tenant}
      onSubmit={() => submit(required)}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
    >
      <Switch label={text.secondFactorLabel} value={required} onChange={setRequired} />
      {current && !required ? <Banner status="warning" title={text.secondFactorOffWarning} /> : null}
    </SettingsForm>
  );
}

function RegistrationForm({ current, tenant, submit, onLatest, onClose, text }: FormProps<boolean>) {
  const [open, setOpen] = useState(current);
  return (
    <SettingsForm
      action="changeRegistrationPolicy"
      title={text.registrationTitle}
      submitLabel={text.saveRegistration}
      typed={tenant}
      onSubmit={() => submit(open)}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
    >
      <Switch label={text.registrationLabel} value={open} onChange={setOpen} />
      {!current && open ? <Banner status="warning" title={text.registrationOpenWarning} /> : null}
    </SettingsForm>
  );
}

function EmailForm({ current, submit, onLatest, onClose, text }: FormProps<EmailSignIn>) {
  const [code, setCode] = useState(current.code);
  const [link, setLink] = useState(current.link);
  return (
    <SettingsForm
      action="changeEmailSignIn"
      title={text.emailSignInTitle}
      submitLabel={text.saveEmailSignIn}
      onSubmit={() => submit({ code, link })}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
    >
      <Switch label={text.emailCodeLabel} value={code} onChange={setCode} />
      <Switch label={text.emailLinkLabel} value={link} onChange={setLink} />
    </SettingsForm>
  );
}

/** The most country calling codes a tenant lists. */
const MOST_COUNTRIES = 50;

/**
 * Whether the countries are ones the server takes: each a country calling
 * code of one to three digits, given once, at most fifty, and at least one
 * while phone numbers are on.
 */
export function countriesReady(countries: readonly string[], phoneNumbers: boolean): boolean {
  const codes = countries.map((country) => country.trim());
  return (
    codes.length <= MOST_COUNTRIES &&
    (!phoneNumbers || codes.length >= 1) &&
    codes.every((code) => /^[1-9][0-9]{0,2}$/.test(code)) &&
    new Set(codes).size === codes.length
  );
}

function TextMessagesForm({ current, tenant, submit, onLatest, onClose, text }: FormProps<TextMessagesCard>) {
  const before = current.policy;
  const [phoneNumbers, setPhoneNumbers] = useState(before.phoneNumbers);
  const [signIn, setSignIn] = useState(before.signIn && before.phoneNumbers);
  const [secondFactor, setSecondFactor] = useState(before.secondFactor && before.phoneNumbers);
  const [countries, setCountries] = useState<string[]>(before.countries);
  const ready = countriesReady(countries, phoneNumbers);
  // Turning phone numbers off turns both uses off: the server refuses a use without them.
  const choosePhoneNumbers = (on: boolean) => {
    setPhoneNumbers(on);
    if (!on) {
      setSignIn(false);
      setSecondFactor(false);
    }
  };
  return (
    <SettingsForm
      action="changeTextMessages"
      title={text.textMessagesTitle}
      submitLabel={text.saveTextMessages}
      typed={tenant}
      ready={ready}
      onSubmit={() =>
        submit({
          policy: { phoneNumbers, signIn, secondFactor, countries: countries.map((country) => country.trim()) },
          secondFactorRequired: current.secondFactorRequired,
        })
      }
      onLatest={onLatest}
      onClose={onClose}
      text={text}
      width={640}
    >
      <Switch label={text.phoneNumbersLabel} value={phoneNumbers} onChange={choosePhoneNumbers} />
      <Switch
        label={text.textSignInLabel}
        value={signIn}
        onChange={setSignIn}
        isDisabled={!phoneNumbers}
        disabledMessage={text.usesNeedPhoneNumbers}
      />
      <Switch
        label={text.textSecondFactorLabel}
        value={secondFactor}
        onChange={setSecondFactor}
        isDisabled={!phoneNumbers}
        disabledMessage={text.usesNeedPhoneNumbers}
      />
      {countries.map((country, index) => (
        <HStack key={index} gap={2} vAlign="end" wrap="wrap">
          <TextInput
            label={text.countryLabel}
            description={text.countryHint}
            value={country}
            onChange={(typed) => setCountries((all) => all.map((one, at) => (at === index ? typed : one)))}
            autoComplete="off"
            inputMode="numeric"
          />
          <Button
            variant="ghost"
            label={text.removeCountry}
            onClick={() => setCountries((all) => all.filter((_, at) => at !== index))}
          />
        </HStack>
      ))}
      {countries.length < MOST_COUNTRIES ? (
        <HStack>
          <Button label={text.addCountry} onClick={() => setCountries((all) => [...all, ""])} />
        </HStack>
      ) : null}
      {ready ? null : (
        <Text type="supporting" color="secondary">
          {text.countriesRule}
        </Text>
      )}
      {!before.signIn && signIn ? <Banner status="warning" title={text.textSignInOnWarning} /> : null}
      {current.secondFactorRequired && before.secondFactor && !secondFactor ? (
        <Banner status="warning" title={text.textSecondFactorOffWarning} />
      ) : null}
    </SettingsForm>
  );
}

function AdministratorsForm({ current, tenant, submit, onLatest, onClose, text }: FormProps<AdministratorSessions>) {
  const [idle, setIdle] = useState(String(current.idleMinutes));
  const [required, setRequired] = useState(current.phishingResistantRequired);
  return (
    <SettingsForm
      action="changeAdministratorSessions"
      title={text.administratorSessionsTitle}
      submitLabel={text.saveAdministratorSessions}
      lead={text.administratorSessionsNow}
      typed={tenant}
      ready={within(idle, 5, 15)}
      onSubmit={() => submit({ idleMinutes: wholeIn(idle) ?? 0, phishingResistantRequired: required })}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
    >
      <WholeField label={text.administratorIdleLabel} value={idle} onChange={setIdle} description={text.oauthBetween(5, 15)} />
      <Switch label={text.administratorKeyLabel} value={required} onChange={setRequired} />
      {current.phishingResistantRequired && !required ? (
        <Banner status="warning" title={text.administratorKeyOffWarning} />
      ) : null}
    </SettingsForm>
  );
}

function ScimForm({ current, submit, onLatest, onClose, text }: FormProps<"deactivate" | "delete">) {
  const [chosen, setChosen] = useState(current);
  return (
    <SettingsForm
      action="changeScimDeprovisioning"
      title={text.scimTitle}
      submitLabel={text.saveScim}
      onSubmit={() => submit(chosen)}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
    >
      <Selector
        label={text.scimLabel}
        value={chosen}
        onChange={(value) => setChosen(value === "delete" ? "delete" : "deactivate")}
        options={["deactivate", "delete"].map((value) => ({ value, label: named(text.scimDeprovisioning, value) }))}
      />
      {current !== "delete" && chosen === "delete" ? <Banner status="warning" title={text.scimDeleteWarning} /> : null}
    </SettingsForm>
  );
}

/** Whether one to three levels each have a name of their own, without spaces, and a requirement of their own. */
export function levelsReady(levels: AssuranceLevel[]): boolean {
  const names = levels.map((level) => level.acr.trim());
  return (
    levels.length >= 1 &&
    levels.length <= 3 &&
    names.every((name) => name !== "" && name.length <= 255 && /^[\x21-\x7e]+$/.test(name)) &&
    new Set(names).size === names.length &&
    new Set(levels.map((level) => level.requirement)).size === levels.length
  );
}

function LevelsForm({ current, tenant, submit, onLatest, onClose, text }: FormProps<AssuranceLevel[]>) {
  const [levels, setLevels] = useState<AssuranceLevel[]>(current);
  const ready = levelsReady(levels);
  const change = (index: number, level: Partial<AssuranceLevel>) =>
    setLevels((all) => all.map((one, at) => (at === index ? { ...one, ...level } : one)));
  const requirements = REQUIREMENTS.map((value) => ({ value, label: named(text.requirements, value) }));
  return (
    <SettingsForm
      action="changeAssuranceLevels"
      title={text.assuranceTitle}
      submitLabel={text.saveAssurance}
      typed={tenant}
      ready={ready}
      onSubmit={() => submit(levels)}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
      width={720}
    >
      {levels.map((level, index) => (
        <HStack key={index} gap={2} vAlign="end" wrap="wrap">
          <TextInput
            label={text.assuranceNameLabel}
            description={text.assuranceNameHint}
            value={level.acr}
            onChange={(acr) => change(index, { acr })}
            autoComplete="off"
            autoCapitalize="none"
            hasSpellCheck={false}
          />
          <Selector
            label={text.assuranceRequirementLabel}
            value={level.requirement}
            onChange={(requirement) =>
              change(index, { requirement: REQUIREMENTS.find((value) => value === requirement) ?? "single_factor" })
            }
            options={requirements}
          />
          {levels.length > 1 ? (
            <Button
              variant="ghost"
              label={text.removeLevel}
              onClick={() => setLevels((all) => all.filter((_, at) => at !== index))}
            />
          ) : null}
        </HStack>
      ))}
      {levels.length < 3 ? (
        <HStack>
          <Button
            label={text.addLevel}
            onClick={() =>
              setLevels((all) => [
                ...all,
                { acr: "", requirement: REQUIREMENTS.find((value) => !all.some((one) => one.requirement === value)) ?? "single_factor" },
              ])
            }
          />
        </HStack>
      ) : null}
      {ready ? null : (
        <Text type="supporting" color="secondary">
          {text.levelsDistinct}
        </Text>
      )}
    </SettingsForm>
  );
}

type LimitRow = { id: string; limit: RequestLimit & { ceiling: number } };

function LimitsShown({ value, text }: { value: RequestLimits; text: Messages }) {
  return (
    <VStack gap={3}>
      <Text type="label">{text.limitsOwn}</Text>
      {value.limits.length === 0 ? (
        <Text type="supporting" color="secondary">
          {text.noOwnLimits}
        </Text>
      ) : (
        <MetadataList>
          {value.limits.map((limit) => (
            <MetadataListItem
              key={`${limit.endpoint}/${limit.bound}`}
              label={`${named(text.limitedEndpoints, limit.endpoint)} · ${named(text.bounds, limit.bound)}`}
            >
              {limit.perMinute}
            </MetadataListItem>
          ))}
        </MetadataList>
      )}
      <Text type="label">{text.limitsInForce}</Text>
      <Table<LimitRow>
        data={value.inForce.map((limit) => ({ id: `${limit.endpoint}/${limit.bound}`, limit }))}
        idKey="id"
        density="compact"
        columns={[
          { key: "endpoint", header: text.columnEndpoint, renderCell: ({ limit }) => named(text.limitedEndpoints, limit.endpoint) },
          { key: "bound", header: text.columnBound, renderCell: ({ limit }) => named(text.bounds, limit.bound) },
          { key: "count", header: text.columnPerMinute, align: "end", renderCell: ({ limit }) => limit.perMinute },
          { key: "ceiling", header: text.columnCeiling, align: "end", renderCell: ({ limit }) => limit.ceiling },
        ]}
      />
    </VStack>
  );
}

type TypedLimit = { endpoint: string; bound: string; count: string };

/** Whether each endpoint and bound is given once, a bound the endpoint has, with a count from 1 to 1,000,000. */
export function limitsReady(limits: TypedLimit[]): boolean {
  const keys = limits.map((limit) => `${limit.endpoint}/${limit.bound}`);
  return (
    new Set(keys).size === keys.length &&
    limits.every((limit) => hasBound(limit.endpoint, limit.bound) && within(limit.count, 1, 1_000_000))
  );
}

function LimitsForm({ current, submit, onLatest, onClose, text }: FormProps<RequestLimits>) {
  const [limits, setLimits] = useState<TypedLimit[]>(
    current.limits.map((limit) => ({ endpoint: limit.endpoint, bound: limit.bound, count: String(limit.perMinute) })),
  );
  const change = (index: number, limit: Partial<TypedLimit>) =>
    setLimits((all) => all.map((one, at) => (at === index ? { ...one, ...limit } : one)));
  const ready = limitsReady(limits);
  return (
    <SettingsForm
      action="changeRequestLimits"
      title={text.limitsTitle}
      lead={text.limitsLead}
      submitLabel={text.saveLimits}
      ready={ready}
      onSubmit={() =>
        submit({
          limits: limits.map((limit) => ({ endpoint: limit.endpoint, bound: limit.bound, perMinute: wholeIn(limit.count) ?? 0 })),
          inForce: current.inForce,
        })
      }
      onLatest={onLatest}
      onClose={onClose}
      text={text}
      width={760}
    >
      {limits.length === 0 ? (
        <Text type="supporting" color="secondary">
          {text.noOwnLimits}
        </Text>
      ) : null}
      {limits.map((limit, index) => (
        <HStack key={index} gap={2} vAlign="end" wrap="wrap">
          <Selector
            label={text.limitEndpointLabel}
            value={limit.endpoint}
            onChange={(endpoint) =>
              change(index, { endpoint, bound: hasBound(endpoint, limit.bound) ? limit.bound : "tenant" })
            }
            options={LIMITED_ENDPOINTS.map((value) => ({ value, label: named(text.limitedEndpoints, value) }))}
          />
          <Selector
            label={text.limitBoundLabel}
            value={limit.bound}
            onChange={(bound) => change(index, { bound })}
            options={BOUNDS.filter((bound) => hasBound(limit.endpoint, bound)).map((value) => ({
              value,
              label: named(text.bounds, value),
            }))}
          />
          <TextInput
            label={text.limitCountLabel}
            value={limit.count}
            onChange={(count) => change(index, { count })}
            autoComplete="off"
          />
          <Button
            variant="ghost"
            label={text.removeLimit}
            onClick={() => setLimits((all) => all.filter((_, at) => at !== index))}
          />
        </HStack>
      ))}
      <HStack>
        <Button
          label={text.addLimit}
          onClick={() => setLimits((all) => [...all, { endpoint: "token", bound: "address", count: "" }])}
        />
      </HStack>
      {ready ? null : (
        <Text type="supporting" color="secondary">
          {text.limitsDistinct}
        </Text>
      )}
    </SettingsForm>
  );
}

/** Whether a retention keeps records for less time than another: forever is the longest. */
function shorter(given: number | null, before: number | null): boolean {
  return given !== null && (before === null || given < before);
}

function RetentionForm({ current, tenant, submit, onLatest, onClose, text }: FormProps<Retention>) {
  const [forever, setForever] = useState(current.auditRecordsDays === null);
  const [auditDays, setAuditDays] = useState(current.auditRecordsDays === null ? "365" : String(current.auditRecordsDays));
  const [installation, setInstallation] = useState(current.sessionsDays === null);
  const [sessionDays, setSessionDays] = useState(current.sessionsDays === null ? "30" : String(current.sessionsDays));
  const [historyDefault, setHistoryDefault] = useState(current.signInHistoryDays === null);
  const [historyDays, setHistoryDays] = useState(String(current.signInHistoryDays ?? 90));
  const signInHistoryDays = historyDefault ? null : wholeIn(historyDays);
  const [graceDays, setGraceDays] = useState(String(current.accountDeletionGraceDays));
  const auditRecordsDays = forever ? null : wholeIn(auditDays);
  const sessionsDays = installation ? null : wholeIn(sessionDays);
  const accountDeletionGraceDays = wholeIn(graceDays);
  const ready =
    (forever || within(auditDays, 30, 3650)) &&
    (installation || within(sessionDays, 0, 3650)) &&
    (historyDefault || within(historyDays, 1, 3650)) &&
    within(graceDays, 0, 30);
  const cuts =
    ready && (shorter(auditRecordsDays, current.auditRecordsDays) || shorter(sessionsDays, current.sessionsDays) ||
      shorter(signInHistoryDays, current.signInHistoryDays));
  return (
    <SettingsForm
      action="changeRetention"
      title={text.retentionTitle}
      submitLabel={text.saveRetention}
      typed={tenant}
      ready={ready}
      onSubmit={() => submit({ auditRecordsDays, sessionsDays, signInHistoryDays, accountDeletionGraceDays: accountDeletionGraceDays ?? 0 })}
      onLatest={onLatest}
      onClose={onClose}
      text={text}
    >
      <Switch label={text.retentionAuditForever} value={forever} onChange={setForever} />
      {forever ? null : (
        <WholeField
          label={text.retentionAuditLabel}
          value={auditDays}
          onChange={setAuditDays}
          description={text.oauthBetween(30, 3650)}
        />
      )}
      <Switch label={text.retentionSessionsInstallation} value={installation} onChange={setInstallation} />
      {installation ? null : (
        <WholeField
          label={text.retentionSessionsLabel}
          value={sessionDays}
          onChange={setSessionDays}
          description={text.oauthBetween(0, 3650)}
        />
      )}
      <Switch label={text.retentionHistoryInstallation} value={historyDefault} onChange={setHistoryDefault} />
      {historyDefault ? null : (
        <WholeField
          label={text.retentionHistoryLabel}
          value={historyDays}
          onChange={setHistoryDays}
          description={text.oauthBetween(1, 3650)}
        />
      )}
      <WholeField
        label={text.retentionGraceLabel}
        value={graceDays}
        onChange={setGraceDays}
        description={text.oauthBetween(0, 30)}
      />
      {cuts ? <Banner status="warning" title={text.retentionShorterWarning} /> : null}
    </SettingsForm>
  );
}

/** The colors of the Hodor theme, which a tenant's own colors start from (`../hodor-theme`). */
const HODOR_THEME: Theme = {
  light: { accent: "#007b92", textOnAccent: "#ffffff", accentText: "#005f71" },
  dark: { accent: "#007b92", textOnAccent: "#ffffff", accentText: "#6fc8df" },
};

/** The longest message of the sign-in page, in characters. */
const LONGEST_MESSAGE = 300;

/** Whether a message is one the server takes: at most 300 characters, on one line; empty for none. */
function messageReady(message: string): boolean {
  return [...message.trim()].length <= LONGEST_MESSAGE && !/[\n\r]/.test(message);
}

/** Whether every color of a theme is written `#rrggbb`. */
export function themeWritten(theme: Theme): boolean {
  return [theme.light, theme.dark].every((colors) =>
    [colors.accent, colors.textOnAccent, colors.accentText].every((color) => WRITTEN_COLOR.test(color.trim())),
  );
}

/** A theme as typed, each color without the spaces around it and in lowercase. */
function themeAsTyped(theme: Theme): Theme {
  const clean = (colors: ThemeColors): ThemeColors => ({
    accent: colors.accent.trim().toLowerCase(),
    textOnAccent: colors.textOnAccent.trim().toLowerCase(),
    accentText: colors.accentText.trim().toLowerCase(),
  });
  return { light: clean(theme.light), dark: clean(theme.dark) };
}

/** The six colors of a theme, each beside its sample. */
function ThemeShown({ theme, text }: { theme: Theme; text: Messages }) {
  return (
    <MetadataList>
      {(["light", "dark"] as const).map((appearance) =>
        (
          [
            ["accent", text.brandAccentLabel],
            ["textOnAccent", text.brandTextOnAccentLabel],
            ["accentText", text.brandAccentTextLabel],
          ] as const
        ).map(([key, label]) => (
          <MetadataListItem
            key={`${appearance}/${key}`}
            label={`${appearance === "light" ? text.brandLight : text.brandDark} · ${label}`}
          >
            <HStack gap={2} vAlign="center">
              <Swatch color={theme[appearance][key]} />
              <span className="console-mono">{theme[appearance][key]}</span>
            </HStack>
          </MetadataListItem>
        )),
      )}
    </MetadataList>
  );
}

type BrandOpen = "change" | "chooseLogo" | "removeLogo" | null;

/**
 * The tenant's brand: its card, read with its tag, the form that replaces
 * it whole, and the logo, chosen and removed from the card (Decision 0129).
 */
function BrandSetting({ client, me, tenant, text, say }: Omit<SettingProps<Branding>, "title" | "lead" | "read" | "save" | "action" | "shown" | "Form">) {
  const [loading, again, replace] = useLoaded<Branding>(useCallback(() => client.getBranding(), [client]));
  const [open, setOpen] = useState<BrandOpen>(null);
  const close = () => setOpen(null);
  return (
    <>
      <SettingCard
        title={text.brandTitle}
        lead={text.brandLead}
        loading={loading}
        again={again}
        onChange={may(me.permissions, "changeBranding") ? () => setOpen("change") : undefined}
        shown={(brand) => (
          <VStack gap={3}>
            <MetadataList>
              <MetadataListItem label={text.brandNameLabel}>{brand.name}</MetadataListItem>
              <MetadataListItem label={text.brandLanguageLabel}>
                {named(text.brandLanguages, brand.defaultLanguage)}
              </MetadataListItem>
              {BRAND_LANGUAGES.map((language) => (
                <MetadataListItem key={language} label={text.brandMessageLabel(named(text.brandLanguages, language))}>
                  {brand.signInMessage[language] ?? text.brandNoMessage}
                </MetadataListItem>
              ))}
              <MetadataListItem label={text.brandColorsLabel}>
                {brand.theme === null ? text.brandHodorColors : text.brandOwnColors}
              </MetadataListItem>
              <MetadataListItem label={text.logoLabel}>
                <LogoShown logo={brand.logo} owner={brand.name} text={text} />
              </MetadataListItem>
            </MetadataList>
            {brand.theme === null ? null : <ThemeShown theme={brand.theme} text={text} />}
            {may(me.permissions, "setLogo") ? (
              <HStack gap={2} wrap="wrap">
                <Button label={text.chooseLogo} onClick={() => setOpen("chooseLogo")} />
                {brand.logo !== null && may(me.permissions, "removeLogo") ? (
                  <Button label={text.removeLogo} onClick={() => setOpen("removeLogo")} />
                ) : null}
              </HStack>
            ) : null}
          </VStack>
        )}
        text={text}
      />
      {open === "change" && loading.state === "loaded" ? (
        <BrandForm
          current={loading.value}
          tenant={tenant}
          submit={async (value) => {
            replace(await client.changeBranding(value));
            close();
            say(text.brandSaved);
          }}
          onLatest={() => {
            again();
            close();
          }}
          onClose={close}
          text={text}
        />
      ) : null}
      {open === "chooseLogo" ? (
        <ChooseLogo
          action="setLogo"
          title={text.chooseLogoTitle}
          send={async (png) => {
            await client.setLogo(png);
            close();
            say(text.logoSet);
            again();
          }}
          onClose={close}
          text={text}
        />
      ) : null}
      {open === "removeLogo" ? (
        <RemoveLogo
          action="removeLogo"
          title={text.removeLogoTitle}
          remove={async () => {
            await client.removeLogo();
            close();
            say(text.logoRemoved);
            again();
          }}
          onClose={close}
          text={text}
        />
      ) : null}
    </>
  );
}

/** One appearance's three colors, each a field beside its sample. */
function ColorFields({
  title,
  colors,
  onChange,
  text,
}: {
  title: string;
  colors: ThemeColors;
  onChange: (colors: ThemeColors) => void;
  text: Messages;
}) {
  const fields = [
    ["accent", text.brandAccentLabel],
    ["textOnAccent", text.brandTextOnAccentLabel],
    ["accentText", text.brandAccentTextLabel],
  ] as const;
  return (
    <VStack gap={2}>
      <Text type="label">{title}</Text>
      {fields.map(([key, label]) => (
        <HStack key={key} gap={2} vAlign="end">
          <TextInput
            label={label}
            value={colors[key]}
            onChange={(value) => onChange({ ...colors, [key]: value })}
            autoComplete="off"
            autoCapitalize="none"
            hasSpellCheck={false}
            width="50%"
          />
          <Swatch color={colors[key].trim()} />
        </HStack>
      ))}
    </VStack>
  );
}

function BrandForm({ current, submit, onLatest, onClose, text }: FormProps<Branding>) {
  const [name, setName] = useState(current.name);
  const [defaultLanguage, setDefaultLanguage] = useState(current.defaultLanguage);
  const [messages, setMessages] = useState<Record<string, string>>(() =>
    Object.fromEntries(BRAND_LANGUAGES.map((language) => [language, current.signInMessage[language] ?? ""])),
  );
  const [own, setOwn] = useState(current.theme !== null);
  const [theme, setTheme] = useState<Theme>(current.theme ?? HODOR_THEME);
  const nameLength = [...name.trim()].length;
  const messagesReady = Object.values(messages).every(messageReady);
  const colorsReady = !own || themeWritten(theme);
  const ready = nameLength >= 1 && nameLength <= 100 && messagesReady && colorsReady;
  return (
    <SettingsForm
      action="changeBranding"
      title={text.brandTitle}
      lead={text.brandNextPage}
      submitLabel={text.saveBrand}
      ready={ready}
      onSubmit={() =>
        submit({
          name: name.trim(),
          defaultLanguage,
          signInMessage: Object.fromEntries(
            Object.entries(messages)
              .map(([language, message]) => [language, message.trim()] as const)
              .filter(([, message]) => message !== ""),
          ),
          theme: own ? themeAsTyped(theme) : null,
          logo: current.logo,
        })
      }
      onLatest={onLatest}
      onClose={onClose}
      text={text}
      width={720}
    >
      <TextInput label={text.brandNameLabel} description={text.brandNameHint} value={name} onChange={setName} width="100%" />
      <Selector
        label={text.brandLanguageLabel}
        description={text.brandLanguageHint}
        value={defaultLanguage}
        onChange={setDefaultLanguage}
        options={BRAND_LANGUAGES.map((value) => ({ value, label: named(text.brandLanguages, value) }))}
      />
      {BRAND_LANGUAGES.map((language) => (
        <TextInput
          key={language}
          label={text.brandMessageLabel(named(text.brandLanguages, language))}
          description={text.brandMessageHint}
          value={messages[language] ?? ""}
          onChange={(message) => setMessages((all) => ({ ...all, [language]: message }))}
          width="100%"
        />
      ))}
      {messagesReady ? null : (
        <Text type="supporting" color="secondary">
          {text.brandMessageTooLong}
        </Text>
      )}
      <Switch label={text.brandUseOwnColors} value={own} onChange={setOwn} />
      {own ? (
        <>
          <Text type="supporting" color="secondary">
            {text.brandColorsHint}
          </Text>
          <HStack gap={4} wrap="wrap" vAlign="start">
            <ColorFields
              title={text.brandLight}
              colors={theme.light}
              onChange={(light) => setTheme((all) => ({ ...all, light }))}
              text={text}
            />
            <ColorFields
              title={text.brandDark}
              colors={theme.dark}
              onChange={(dark) => setTheme((all) => ({ ...all, dark }))}
              text={text}
            />
          </HStack>
          {colorsReady ? null : (
            <Text type="supporting" color="secondary">
              {text.brandColorsWritten}
            </Text>
          )}
        </>
      ) : null}
    </SettingsForm>
  );
}
