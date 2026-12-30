// The sections of a client's page besides its general settings: each
// shows what the client has, and its Change button opens a form that
// changes that section's settings alone. See
// docs/architecture/admin-console.md, "The sections of a client".

import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Switch } from "@astryxdesign/core/Switch";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { type ReactNode, useState } from "react";
import type { ApplicationClient, ClientChange, ExchangeRule } from "../client";
import { lifetime, named, type Messages } from "../messages";
import { linesIn, SettingsForm, wholeIn } from "../parts/SettingsForm";

export const BACKCHANNEL_GRANT = "urn:openid:params:grant-type:ciba";
export const DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code";
export const EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
export const JWT_BEARER_GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/** The response types any client may be given. */
const RESPONSE_TYPES = ["code", "id_token", "code id_token", "none"] as const;
/** Those that return an access token through the browser: only with the mark. */
const BROWSER_TOKEN_TYPES = ["token", "id_token token", "code token", "code id_token token"] as const;
const SIGNING_ALGORITHMS = ["ES256", "RS256", "PS256", "EdDSA"] as const;
const REQUEST_ALGORITHMS = ["ES256", "RS256", "PS256"] as const;
/** The value of a selector that means none chosen: any key, or plain JSON. */
const NONE = "none-chosen";
/** The request object algorithm that means unsigned only. */
const UNSIGNED = "none";

interface SectionProps {
  found: ApplicationClient;
  text: Messages;
  /** Whether the person may change the client. */
  mayChange: boolean;
  /** Saves a change of the section; a failure it throws is shown in the form. */
  save: (change: ClientChange) => Promise<void>;
  /** Shows the client as it is now, after a change refused because someone changed it. */
  latest: () => void;
}

/** Words separated by spaces. */
function words(typed: string): string[] {
  return typed
    .split(/\s+/)
    .map((word) => word.trim())
    .filter((word) => word !== "");
}

function Mono({ value }: { value: string }) {
  return <span className="console-mono console-wrap">{value}</span>;
}

function Lines({ values, text }: { values: string[]; text: Messages }) {
  return values.length === 0 ? (
    <span>{text.notSet}</span>
  ) : (
    <VStack gap={1}>
      {values.map((value) => (
        <Mono key={value} value={value} />
      ))}
    </VStack>
  );
}

/**
 * A section of a client's page: its title, what it holds, and the button
 * that opens its form, for those who may change the client.
 */
function Section({
  title,
  mayChange,
  form,
  children,
  text,
}: {
  title: string;
  mayChange: boolean;
  form: (close: () => void) => ReactNode;
  children: ReactNode;
  text: Messages;
}) {
  const [open, setOpen] = useState(false);
  return (
    <section aria-label={title}>
      <Card>
        <VStack gap={3}>
          <HStack justify="between" vAlign="center">
            <Heading level={2}>{title}</Heading>
            {mayChange ? <Button label={text.changeSection} onClick={() => setOpen(true)} /> : null}
          </HStack>
          {children}
        </VStack>
      </Card>
      {open ? form(() => setOpen(false)) : null}
    </section>
  );
}

/** The response types, the mark for access tokens through the browser, PKCE, the subject and the defaults of a sign-in. */
function SignInForm({ found, text, save, latest, close }: SectionProps & { close: () => void }) {
  const [types, setTypes] = useState<string[]>(found.responseTypes);
  const [marked, setMarked] = useState(found.browserAccessTokens !== null);
  const [markScopes, setMarkScopes] = useState((found.browserAccessTokens?.scopes ?? []).join(" "));
  const [pkce, setPkce] = useState(found.requirePkce);
  const [subject, setSubject] = useState(found.subjectType);
  const [sector, setSector] = useState(found.sectorIdentifierUri ?? "");
  const [maxAge, setMaxAge] = useState(found.defaultMaxAge === null ? "" : String(found.defaultMaxAge));
  const [acr, setAcr] = useState(found.defaultAcrValues.join(" "));
  const [authTime, setAuthTime] = useState(found.requireAuthTime);
  const offered: readonly string[] = marked ? [...RESPONSE_TYPES, ...BROWSER_TOKEN_TYPES] : RESPONSE_TYPES;
  const chosen = offered.filter((type) => types.includes(type));
  const age = maxAge.trim() === "" ? null : wholeIn(maxAge);
  const ageRight = maxAge.trim() === "" || age !== null;

  return (
    <SettingsForm
      action="changeClient"
      title={text.signInTitle}
      submitLabel={text.saveSignIn}
      ready={chosen.length > 0 && ageRight}
      onLatest={() => {
        close();
        latest();
      }}
      onClose={close}
      text={text}
      onSubmit={async () => {
        await save({
          responseTypes: chosen,
          // The mark is sent when it is given or taken away, never otherwise.
          ...(marked || found.browserAccessTokens !== null
            ? { browserAccessTokens: marked ? { scopes: words(markScopes) } : null }
            : {}),
          requirePkce: pkce,
          subjectType: subject,
          sectorIdentifierUri: subject === "pairwise" && sector.trim() !== "" ? sector : null,
          defaultMaxAge: age,
          defaultAcrValues: words(acr),
          requireAuthTime: authTime,
        });
        close();
      }}
    >
      <VStack gap={1}>
        <Switch label={text.browserAccessTokensLabel} value={marked} onChange={setMarked} />
        <Text type="supporting" color="secondary">
          {text.browserAccessTokensHint}
        </Text>
      </VStack>
      {marked ? (
        <TextInput
          label={text.browserAccessTokensScopesLabel}
          description={text.browserAccessTokensScopesHint}
          value={markScopes}
          onChange={setMarkScopes}
          autoComplete="off"
          autoCapitalize="none"
          hasSpellCheck={false}
          width="100%"
        />
      ) : null}
      <CheckboxList label={text.responseTypesLabel} value={chosen} onChange={setTypes}>
        {offered.map((type) => (
          <CheckboxListItem key={type} value={type} label={type} />
        ))}
      </CheckboxList>
      <Switch label={text.requirePkceLabel} value={pkce} onChange={setPkce} />
      <RadioList label={text.subjectTypeLabel} value={subject} onChange={setSubject} size="sm">
        {["public", "pairwise"].map((value) => (
          <RadioListItem key={value} value={value} label={named(text.subjectTypes, value)} />
        ))}
      </RadioList>
      {subject === "pairwise" ? (
        <TextInput
          label={text.sectorIdentifierUriLabel}
          description={text.sectorIdentifierUriHint}
          value={sector}
          onChange={setSector}
          autoComplete="off"
          autoCapitalize="none"
          hasSpellCheck={false}
          width="100%"
        />
      ) : null}
      <TextInput
        label={text.defaultMaxAgeLabel}
        value={maxAge}
        onChange={setMaxAge}
        status={ageRight ? undefined : { type: "error", message: text.notAWholeNumber }}
        autoComplete="off"
        width="100%"
      />
      <TextInput
        label={text.defaultAcrValuesLabel}
        description={text.defaultAcrValuesHint}
        value={acr}
        onChange={setAcr}
        autoComplete="off"
        autoCapitalize="none"
        hasSpellCheck={false}
        width="100%"
      />
      <Switch label={text.requireAuthTimeLabel} value={authTime} onChange={setAuthTime} />
    </SettingsForm>
  );
}

function SignInSection(props: SectionProps) {
  const { found, text } = props;
  const mark = found.browserAccessTokens;
  return (
    <Section
      title={text.signInTitle}
      mayChange={props.mayChange}
      text={text}
      form={(close) => <SignInForm {...props} close={close} />}
    >
      <MetadataList>
        <MetadataListItem label={text.responseTypesLabel}>
          <Lines values={found.responseTypes} text={text} />
        </MetadataListItem>
        <MetadataListItem label={text.browserAccessTokensTitle}>
          {mark === null ? text.browserAccessTokensNotMarked : text.browserAccessTokensMarked(mark.scopes.join(" "))}
        </MetadataListItem>
        <MetadataListItem label={text.pkceLabel}>
          {found.requirePkce ? text.pkceRequired : text.pkceNotRequired}
        </MetadataListItem>
        <MetadataListItem label={text.subjectTypeLabel}>{named(text.subjectTypes, found.subjectType)}</MetadataListItem>
        {found.sectorIdentifierUri !== null ? (
          <MetadataListItem label={text.sectorIdentifierUriLabel}>
            <Mono value={found.sectorIdentifierUri} />
          </MetadataListItem>
        ) : null}
        <MetadataListItem label={text.defaultMaxAgeLabel}>
          {found.defaultMaxAge === null ? text.notSet : text.secondsCount(found.defaultMaxAge)}
        </MetadataListItem>
        <MetadataListItem label={text.defaultAcrValuesLabel}>
          {found.defaultAcrValues.length === 0 ? text.notSet : <Mono value={found.defaultAcrValues.join(" ")} />}
        </MetadataListItem>
        <MetadataListItem label={text.requireAuthTimeLabel}>
          {found.requireAuthTime ? text.authTimeNeeded : text.authTimeNotNeeded}
        </MetadataListItem>
      </MetadataList>
    </Section>
  );
}

/** The algorithms of its answers and its request objects, its request object addresses and its key set address. */
function SignaturesForm({ found, text, save, latest, close }: SectionProps & { close: () => void }) {
  const [idToken, setIdToken] = useState(found.idTokenAlgorithm);
  const [userinfo, setUserinfo] = useState(found.userinfoAlgorithm ?? NONE);
  const [authorization, setAuthorization] = useState(found.authorizationAlgorithm);
  const [requestObject, setRequestObject] = useState(found.requestObjectAlgorithm ?? NONE);
  const [requestUris, setRequestUris] = useState(found.requestUris.join("\n"));
  const [jwksUri, setJwksUri] = useState(found.jwksUri ?? "");
  const confidential = found.type === "confidential";
  const algorithms = SIGNING_ALGORITHMS.map((algorithm) => ({ value: algorithm, label: algorithm }));

  return (
    <SettingsForm
      action="changeClient"
      title={text.signaturesTitle}
      submitLabel={text.saveSignatures}
      onLatest={() => {
        close();
        latest();
      }}
      onClose={close}
      text={text}
      onSubmit={async () => {
        await save({
          idTokenAlgorithm: idToken,
          userinfoAlgorithm: userinfo === NONE ? null : userinfo,
          authorizationAlgorithm: authorization,
          requestObjectAlgorithm: requestObject === NONE ? null : requestObject,
          requestUris: linesIn(requestUris),
          // A public client has no key set to publish: it sends none.
          ...(confidential ? { jwksUri: jwksUri.trim() === "" ? null : jwksUri } : {}),
        });
        close();
      }}
    >
      <Selector label={text.idTokenAlgorithmLabel} value={idToken} onChange={setIdToken} options={algorithms} width="100%" />
      <Selector
        label={text.userinfoAlgorithmLabel}
        value={userinfo}
        onChange={setUserinfo}
        options={[{ value: NONE, label: text.plainJson }, ...algorithms]}
        width="100%"
      />
      <Selector
        label={text.authorizationAlgorithmLabel}
        value={authorization}
        onChange={setAuthorization}
        options={algorithms}
        width="100%"
      />
      <Selector
        label={text.requestObjectAlgorithmLabel}
        value={requestObject}
        onChange={setRequestObject}
        options={[
          { value: NONE, label: text.anyOfItsKeys },
          ...REQUEST_ALGORITHMS.map((algorithm) => ({ value: algorithm, label: algorithm })),
          { value: UNSIGNED, label: text.unsignedOnly },
        ]}
        width="100%"
      />
      <TextArea
        label={text.requestUrisLabel}
        description={text.requestUrisHint}
        value={requestUris}
        onChange={setRequestUris}
        rows={3}
        width="100%"
      />
      {confidential ? (
        <TextInput
          label={text.jwksUriLabel}
          description={text.jwksUriHint}
          value={jwksUri}
          onChange={setJwksUri}
          autoComplete="off"
          autoCapitalize="none"
          hasSpellCheck={false}
          width="100%"
        />
      ) : null}
    </SettingsForm>
  );
}

function SignaturesSection(props: SectionProps) {
  const { found, text } = props;
  const requestObject =
    found.requestObjectAlgorithm === null
      ? text.anyOfItsKeys
      : found.requestObjectAlgorithm === UNSIGNED
        ? text.unsignedOnly
        : found.requestObjectAlgorithm;
  return (
    <Section
      title={text.signaturesTitle}
      mayChange={props.mayChange}
      text={text}
      form={(close) => <SignaturesForm {...props} close={close} />}
    >
      <MetadataList>
        <MetadataListItem label={text.idTokenAlgorithmLabel}>
          <Mono value={found.idTokenAlgorithm} />
        </MetadataListItem>
        <MetadataListItem label={text.userinfoAlgorithmLabel}>
          {found.userinfoAlgorithm === null ? text.plainJson : <Mono value={found.userinfoAlgorithm} />}
        </MetadataListItem>
        <MetadataListItem label={text.authorizationAlgorithmLabel}>
          <Mono value={found.authorizationAlgorithm} />
        </MetadataListItem>
        <MetadataListItem label={text.requestObjectAlgorithmLabel}>{requestObject}</MetadataListItem>
        <MetadataListItem label={text.requestUrisLabel}>
          <Lines values={found.requestUris} text={text} />
        </MetadataListItem>
        {found.type === "confidential" ? (
          <MetadataListItem label={text.jwksUriLabel}>
            {found.jwksUri === null ? text.notSet : <Mono value={found.jwksUri} />}
          </MetadataListItem>
        ) : null}
      </MetadataList>
    </Section>
  );
}

function BackchannelLogoutForm({ found, text, save, latest, close }: SectionProps & { close: () => void }) {
  const [address, setAddress] = useState(found.backchannelLogoutUri ?? "");
  const [session, setSession] = useState(found.backchannelLogoutSessionRequired);
  const given = address.trim() !== "";
  return (
    <SettingsForm
      action="changeClient"
      title={text.backchannelLogoutTitle}
      submitLabel={text.saveBackchannelLogout}
      onLatest={() => {
        close();
        latest();
      }}
      onClose={close}
      text={text}
      onSubmit={async () => {
        await save({
          backchannelLogoutUri: given ? address : null,
          backchannelLogoutSessionRequired: given && session,
        });
        close();
      }}
    >
      <TextInput
        label={text.backchannelLogoutUriLabel}
        description={text.backchannelLogoutUriHint}
        value={address}
        onChange={setAddress}
        autoComplete="off"
        autoCapitalize="none"
        hasSpellCheck={false}
        width="100%"
      />
      {given ? <Switch label={text.backchannelLogoutSessionRequiredLabel} value={session} onChange={setSession} /> : null}
    </SettingsForm>
  );
}

function BackchannelLogoutSection(props: SectionProps) {
  const { found, text } = props;
  return (
    <Section
      title={text.backchannelLogoutTitle}
      mayChange={props.mayChange}
      text={text}
      form={(close) => <BackchannelLogoutForm {...props} close={close} />}
    >
      {found.backchannelLogoutUri === null ? (
        <Text color="secondary">{text.notSet}</Text>
      ) : (
        <MetadataList>
          <MetadataListItem label={text.backchannelLogoutUriLabel}>
            <Mono value={found.backchannelLogoutUri} />
          </MetadataListItem>
          <MetadataListItem label={text.backchannelLogoutSessionRequiredLabel}>
            {found.backchannelLogoutSessionRequired ? text.sidRequired : text.sidNotRequired}
          </MetadataListItem>
        </MetadataList>
      )}
    </Section>
  );
}

function TokenLifetimesForm({ found, text, save, latest, close }: SectionProps & { close: () => void }) {
  const policy = found.tokenPolicy;
  const [access, setAccess] = useState(String(policy.accessTokenSeconds));
  const [idToken, setIdToken] = useState(String(policy.idTokenSeconds));
  const [refresh, setRefresh] = useState(String(policy.refreshTokenSeconds));
  const [idle, setIdle] = useState(String(policy.refreshIdleSeconds));
  const [consent, setConsent] = useState(String(policy.consentSeconds));
  const fields: [string, string, (typed: string) => void][] = [
    [text.accessTokenSecondsLabel, access, setAccess],
    [text.idTokenSecondsLabel, idToken, setIdToken],
    [text.refreshTokenSecondsLabel, refresh, setRefresh],
    [text.refreshIdleSecondsLabel, idle, setIdle],
    [text.consentSecondsLabel, consent, setConsent],
  ];
  const ready = fields.every(([, typed]) => wholeIn(typed) !== null);
  return (
    <SettingsForm
      action="changeClient"
      title={text.tokenLifetimes}
      submitLabel={text.saveTokenLifetimes}
      ready={ready}
      onLatest={() => {
        close();
        latest();
      }}
      onClose={close}
      text={text}
      onSubmit={async () => {
        await save({
          tokenPolicy: {
            accessTokenSeconds: wholeIn(access) ?? 0,
            idTokenSeconds: wholeIn(idToken) ?? 0,
            refreshTokenSeconds: wholeIn(refresh) ?? 0,
            refreshIdleSeconds: wholeIn(idle) ?? 0,
            consentSeconds: wholeIn(consent) ?? 0,
          },
        });
        close();
      }}
    >
      {fields.map(([label, typed, setTyped]) => (
        <TextInput
          key={label}
          label={label}
          value={typed}
          onChange={setTyped}
          status={wholeIn(typed) === null ? { type: "error", message: text.notAWholeNumber } : undefined}
          autoComplete="off"
          width="100%"
        />
      ))}
    </SettingsForm>
  );
}

function TokenLifetimesSection(props: SectionProps) {
  const { found, text } = props;
  const policy = found.tokenPolicy;
  return (
    <Section
      title={text.tokenLifetimes}
      mayChange={props.mayChange}
      text={text}
      form={(close) => <TokenLifetimesForm {...props} close={close} />}
    >
      <MetadataList>
        <MetadataListItem label={text.accessTokenLifetime}>{lifetime(policy.accessTokenSeconds, text)}</MetadataListItem>
        <MetadataListItem label={text.idTokenLifetime}>{lifetime(policy.idTokenSeconds, text)}</MetadataListItem>
        <MetadataListItem label={text.refreshTokenLifetime}>{lifetime(policy.refreshTokenSeconds, text)}</MetadataListItem>
        <MetadataListItem label={text.refreshIdleLifetime}>{lifetime(policy.refreshIdleSeconds, text)}</MetadataListItem>
        <MetadataListItem label={text.consentLifetime}>{lifetime(policy.consentSeconds, text)}</MetadataListItem>
      </MetadataList>
    </Section>
  );
}

function BackchannelAuthenticationForm({ found, text, save, latest, close }: SectionProps & { close: () => void }) {
  const [mode, setMode] = useState(found.backchannelDeliveryMode ?? "poll");
  const [endpoint, setEndpoint] = useState(found.backchannelNotificationEndpoint ?? "");
  const [signing, setSigning] = useState(found.backchannelSigningAlgorithm ?? NONE);
  const notified = mode !== "poll";
  return (
    <SettingsForm
      action="changeClient"
      title={text.backchannelAuthenticationTitle}
      submitLabel={text.saveBackchannelAuthentication}
      ready={!notified || endpoint.trim() !== ""}
      onLatest={() => {
        close();
        latest();
      }}
      onClose={close}
      text={text}
      onSubmit={async () => {
        await save({
          backchannelDeliveryMode: mode,
          backchannelNotificationEndpoint: notified ? endpoint : null,
          backchannelSigningAlgorithm: signing === NONE ? null : signing,
        });
        close();
      }}
    >
      <RadioList label={text.deliveryModeLabel} value={mode} onChange={setMode} size="sm">
        {["poll", "ping", "push"].map((value) => (
          <RadioListItem
            key={value}
            value={value}
            label={named(text.deliveryModes, value)}
            description={named(text.deliveryModeHints, value)}
          />
        ))}
      </RadioList>
      {notified ? (
        <TextInput
          label={text.notificationEndpointLabel}
          description={text.notificationEndpointHint}
          value={endpoint}
          onChange={setEndpoint}
          autoComplete="off"
          autoCapitalize="none"
          hasSpellCheck={false}
          width="100%"
        />
      ) : null}
      <Selector
        label={text.backchannelSigningLabel}
        value={signing}
        onChange={setSigning}
        options={[
          { value: NONE, label: text.anyOfItsKeysShort },
          ...REQUEST_ALGORITHMS.map((algorithm) => ({ value: algorithm, label: algorithm })),
        ]}
        width="100%"
      />
    </SettingsForm>
  );
}

function BackchannelAuthenticationSection(props: SectionProps) {
  const { found, text } = props;
  return (
    <Section
      title={text.backchannelAuthenticationTitle}
      mayChange={props.mayChange}
      text={text}
      form={(close) => <BackchannelAuthenticationForm {...props} close={close} />}
    >
      <MetadataList>
        <MetadataListItem label={text.deliveryModeLabel}>
          {found.backchannelDeliveryMode === null ? text.notSet : named(text.deliveryModes, found.backchannelDeliveryMode)}
        </MetadataListItem>
        {found.backchannelNotificationEndpoint !== null ? (
          <MetadataListItem label={text.notificationEndpointLabel}>
            <Mono value={found.backchannelNotificationEndpoint} />
          </MetadataListItem>
        ) : null}
        <MetadataListItem label={text.backchannelSigningLabel}>
          {found.backchannelSigningAlgorithm === null ? (
            text.anyOfItsKeysShort
          ) : (
            <Mono value={found.backchannelSigningAlgorithm} />
          )}
        </MetadataListItem>
      </MetadataList>
    </Section>
  );
}

/** Rules as typed, one per line, `<subject audience> => <audience>`; `null` when a line is not one. */
export function rulesIn(typed: string): ExchangeRule[] | null {
  const rules: ExchangeRule[] = [];
  for (const line of linesIn(typed)) {
    const [subjectAudience, audience, ...more] = line.split("=>").map((part) => part.trim());
    if (subjectAudience === undefined || audience === undefined || subjectAudience === "" || audience === "" || more.length > 0) {
      return null;
    }
    rules.push({ subjectAudience, audience });
  }
  return rules;
}

function TokenExchangeForm({ found, text, save, latest, close }: SectionProps & { close: () => void }) {
  const [typed, setTyped] = useState(
    found.exchangeRules.map((rule) => `${rule.subjectAudience} => ${rule.audience}`).join("\n"),
  );
  const rules = rulesIn(typed);
  return (
    <SettingsForm
      action="changeClient"
      title={text.tokenExchangeTitle}
      submitLabel={text.saveExchangeRules}
      ready={rules !== null}
      onLatest={() => {
        close();
        latest();
      }}
      onClose={close}
      text={text}
      onSubmit={async () => {
        await save({ exchangeRules: rules ?? [] });
        close();
      }}
    >
      <TextArea
        label={text.exchangeRulesLabel}
        description={text.exchangeRulesHint}
        value={typed}
        onChange={setTyped}
        status={rules === null ? { type: "error", message: text.exchangeRulesInvalid } : undefined}
        rows={4}
        width="100%"
      />
    </SettingsForm>
  );
}

function TokenExchangeSection(props: SectionProps) {
  const { found, text } = props;
  return (
    <Section
      title={text.tokenExchangeTitle}
      mayChange={props.mayChange}
      text={text}
      form={(close) => <TokenExchangeForm {...props} close={close} />}
    >
      {found.exchangeRules.length === 0 ? (
        <Text color="secondary">{text.noExchangeRules}</Text>
      ) : (
        <VStack gap={1}>
          {found.exchangeRules.map((rule) => (
            <Mono key={`${rule.subjectAudience} ${rule.audience}`} value={`${rule.subjectAudience} => ${rule.audience}`} />
          ))}
        </VStack>
      )}
    </Section>
  );
}

/** What a client that registered itself named in its registration. Nothing of it is changed here. */
function RegistrationSection({ found, text }: { found: ApplicationClient; text: Messages }) {
  const named: [string, string | null][] = [
    [text.applicationTypeLabel, found.registration.applicationType],
    [text.clientUriLabel, found.registration.clientUri],
    [text.logoUriLabel, found.registration.logoUri],
    [text.policyUriLabel, found.registration.policyUri],
    [text.tosUriLabel, found.registration.tosUri],
    [text.initiateLoginUriLabel, found.registration.initiateLoginUri],
  ];
  return (
    <section aria-label={text.registrationTitle}>
      <Card>
        <VStack gap={3}>
          <Heading level={2}>{text.registrationTitle}</Heading>
          <MetadataList>
            {named.map(([label, value]) => (
              <MetadataListItem key={label} label={label}>
                {value === null ? text.notSet : <Mono value={value} />}
              </MetadataListItem>
            ))}
          </MetadataList>
        </VStack>
      </Card>
    </section>
  );
}

/** Every section of a client's page after its general settings, each where it applies. */
export function ClientSections(props: SectionProps) {
  const { found } = props;
  return (
    <>
      {found.registered ? <RegistrationSection found={found} text={props.text} /> : null}
      <SignInSection {...props} />
      <SignaturesSection {...props} />
      <BackchannelLogoutSection {...props} />
      <TokenLifetimesSection {...props} />
      {found.grantTypes.includes(BACKCHANNEL_GRANT) ? <BackchannelAuthenticationSection {...props} /> : null}
      {found.grantTypes.includes(EXCHANGE_GRANT) ? <TokenExchangeSection {...props} /> : null}
    </>
  );
}
