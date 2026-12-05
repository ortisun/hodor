import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Switch } from "@astryxdesign/core/Switch";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import { may } from "../actions";
import {
  type Application,
  type ClientRegistration,
  type ClientRegistrationSettings,
  Failure,
  type InitialAccessToken,
  type NewStatementIssuer,
  type StatementIssuer,
} from "../client";
import { moment, named, type Messages } from "../messages";
import { Confirm, Consequence } from "../parts/Confirm";
import { asFailure, Failed, useLoaded, Waiting } from "../parts/Loaded";
import { linesIn, SettingsForm, wholeIn } from "../parts/SettingsForm";
import { ShownOnce } from "../parts/ShownOnce";
import { SettingCard, within, yesOrNo } from "./OAuthSettingsScreen";
import { Page, type ScreenProps } from "./shared";

const WAYS = ["initial_access_token", "software_statement", "open"];
const GRANTS = ["authorization_code", "refresh_token", "urn:openid:params:grant-type:ciba"];
const RESPONSE_TYPES = ["code", "id_token", "code id_token", "none"];
const METHODS = ["client_secret_basic", "client_secret_post", "private_key_jwt", "none"];
const SUBJECT_TYPES = ["public", "pairwise"];
const NO_APPLICATION = "";

type Open =
  | { what: "settings" | "token" | "issuer" }
  | { what: "revoke"; token: InitialAccessToken }
  | { what: "remove"; issuer: StatementIssuer }
  | null;

/** The words of a list the server names, in the order the form offers them. */
function words(values: string[], names: Record<string, string>): string {
  return values.map((value) => named(names, value)).join(", ");
}

/**
 * Client registration: its settings, read with their tag and replaced
 * whole; the initial access tokens handed to developers, each shown once;
 * and the issuers of software statements the tenant trusts. An entry is
 * read again before it is revoked or removed, so that the change carries
 * the tag of what the person saw.
 */
export function ClientRegistrationScreen({ client, tenant, me, text, say }: ScreenProps) {
  const [settings, againSettings, replaceSettings] = useLoaded<ClientRegistration>(
    useCallback(() => client.getClientRegistration(), [client]),
  );
  const [applications] = useLoaded<Application[]>(useCallback(() => client.listApplications(), [client]));
  const [tokens, againTokens, replaceTokens] = useLoaded<InitialAccessToken[]>(
    useCallback(() => client.listInitialAccessTokens(), [client]),
  );
  const [issuers, againIssuers, replaceIssuers] = useLoaded<StatementIssuer[]>(
    useCallback(() => client.listStatementIssuers(), [client]),
  );
  const [open, setOpen] = useState<Open>(null);
  const [made, setMade] = useState<string | null>(null);
  const [reading, setReading] = useState<Failure | null>(null);
  const close = () => setOpen(null);
  const known = applications.state === "loaded" ? applications.value : [];
  const mayChange = may(me.permissions, "changeClientRegistration");

  async function readThen(read: () => Promise<Open>) {
    setReading(null);
    try {
      setOpen(await read());
    } catch (thrown) {
      setReading(asFailure(thrown));
    }
  }

  function applicationName(id: string | null): string {
    if (id === null) {
      return text.registrationNoApplication;
    }
    return known.find((application) => application.id === id)?.name ?? id;
  }

  return (
    <Page
      title={text.clientRegistration}
      lead={text.registrationLead}
    >
      {reading !== null ? <Failed failure={reading} text={text} /> : null}
      <SettingCard
        title={text.registrationSettingsTitle}
        lead={text.registrationPolicyTitle}
        loading={settings}
        again={againSettings}
        onChange={mayChange ? () => setOpen({ what: "settings" }) : undefined}
        text={text}
        shown={(value) => (
          <VStack gap={3}>
            {value.enabled ? (
              <Badge variant="success" label={text.registrationOn} />
            ) : (
              <Text color="secondary">{text.registrationOff}</Text>
            )}
            {value.enabled && value.ways.includes("open") ? (
              <Banner status="warning" title={text.registrationOpenWarning} />
            ) : null}
            <MetadataList>
              <MetadataListItem label={text.registrationApplicationLabel}>
                {applicationName(value.applicationId)}
              </MetadataListItem>
              <MetadataListItem label={text.registrationWaysLabel}>{words(value.ways, text.registrationWays)}</MetadataListItem>
              <MetadataListItem label={text.registrationMaxClientsLabel}>{value.maxClients}</MetadataListItem>
              <MetadataListItem label={text.registrationGrantsLabel}>{words(value.policy.grantTypes, text.grants)}</MetadataListItem>
              <MetadataListItem label={text.registrationResponseTypesLabel}>
                <span className="console-mono">{value.policy.responseTypes.join(", ")}</span>
              </MetadataListItem>
              <MetadataListItem label={text.registrationScopesLabel}>
                <span className="console-mono">{value.policy.scopes.join(" ")}</span>
              </MetadataListItem>
              <MetadataListItem label={text.registrationMethodsLabel}>{words(value.policy.methods, text.methods)}</MetadataListItem>
              <MetadataListItem label={text.registrationSubjectTypesLabel}>
                {words(value.policy.subjectTypes, text.registrationSubjectTypes)}
              </MetadataListItem>
              <MetadataListItem label={text.registrationHostsLabel}>
                {value.policy.hosts === null ? text.registrationAnyHost : value.policy.hosts.join(", ")}
              </MetadataListItem>
              <MetadataListItem label={text.registrationWithoutPkceLabel}>
                {yesOrNo(value.policy.confidentialWithoutPkce, text)}
              </MetadataListItem>
              <MetadataListItem label={text.changed}>
                {value.updatedAt === null ? text.registrationChanged : moment(value.updatedAt, text)}
              </MetadataListItem>
            </MetadataList>
          </VStack>
        )}
      />

      <section>
        <VStack gap={3}>
          <VStack gap={1}>
            <Heading level={2}>{text.registrationTokensTitle}</Heading>
            <Text type="supporting" color="secondary">
              {text.registrationTokensLead}
            </Text>
          </VStack>
          {may(me.permissions, "makeInitialAccessToken") ? (
            <div>
              <Button label={text.registrationMakeToken} onClick={() => setOpen({ what: "token" })} />
            </div>
          ) : null}
          {tokens.state === "loading" ? <Waiting text={text} /> : null}
          {tokens.state === "failed" ? <Failed failure={tokens.failure} again={againTokens} text={text} /> : null}
          {tokens.state === "loaded" ? (
            <Table<{ id: string; token: InitialAccessToken }>
              data={tokens.value.map((token) => ({ id: token.id, token }))}
              idKey="id"
              emptyState={<EmptyState title={text.registrationNoTokens} isCompact />}
              columns={[
                { key: "name", header: text.columnName, renderCell: ({ token }) => token.name },
                {
                  key: "hint",
                  header: text.registrationColumnHint,
                  renderCell: ({ token }) => <span className="console-mono">{token.hint}</span>,
                },
                {
                  key: "status",
                  header: text.columnStatus,
                  renderCell: ({ token }) => (
                    <Badge
                      variant={token.status === "active" ? "success" : "neutral"}
                      label={named(text.registrationTokenStatus, token.status)}
                    />
                  ),
                },
                {
                  key: "registrations",
                  header: text.registrationColumnRegistrations,
                  renderCell: ({ token }) => text.registrationCount(token.registrations, token.maxRegistrations),
                },
                {
                  key: "expires",
                  header: text.registrationColumnExpires,
                  renderCell: ({ token }) => moment(token.expiresAt, text),
                },
                {
                  key: "actions",
                  header: "",
                  renderCell: ({ token }) =>
                    token.status === "active" && may(me.permissions, "revokeInitialAccessToken") ? (
                      <Button
                        size="sm"
                        label={text.registrationRevoke}
                        onClick={() =>
                          void readThen(async () => ({
                            what: "revoke",
                            token: await client.getInitialAccessToken(token.id),
                          }))
                        }
                      />
                    ) : null,
                },
              ]}
            />
          ) : null}
        </VStack>
      </section>

      <section>
        <VStack gap={3}>
          <VStack gap={1}>
            <Heading level={2}>{text.registrationIssuersTitle}</Heading>
            <Text type="supporting" color="secondary">
              {text.registrationIssuersLead}
            </Text>
          </VStack>
          {may(me.permissions, "addSoftwareStatementIssuer") ? (
            <div>
              <Button label={text.registrationNameIssuer} onClick={() => setOpen({ what: "issuer" })} />
            </div>
          ) : null}
          {issuers.state === "loading" ? <Waiting text={text} /> : null}
          {issuers.state === "failed" ? <Failed failure={issuers.failure} again={againIssuers} text={text} /> : null}
          {issuers.state === "loaded" ? (
            <Table<{ id: string; issuer: StatementIssuer }>
              data={issuers.value.map((issuer) => ({ id: issuer.id, issuer }))}
              idKey="id"
              emptyState={<EmptyState title={text.registrationNoIssuers} isCompact />}
              columns={[
                {
                  key: "issuer",
                  header: text.registrationIssuerLabel,
                  renderCell: ({ issuer }) => <span className="console-mono console-wrap">{issuer.issuer}</span>,
                },
                { key: "name", header: text.columnName, renderCell: ({ issuer }) => issuer.name },
                {
                  key: "keys",
                  header: text.registrationKeysLabel,
                  renderCell: ({ issuer }) =>
                    issuer.jwksUri === null ? (
                      text.registrationKeysCount(issuer.keys.length)
                    ) : (
                      <span className="console-mono console-wrap">{issuer.jwksUri}</span>
                    ),
                },
                {
                  key: "actions",
                  header: "",
                  renderCell: ({ issuer }) =>
                    may(me.permissions, "removeSoftwareStatementIssuer") ? (
                      <Button
                        size="sm"
                        variant="destructive"
                        label={text.registrationRemoveIssuer}
                        onClick={() =>
                          void readThen(async () => ({
                            what: "remove",
                            issuer: await client.getStatementIssuer(issuer.id),
                          }))
                        }
                      />
                    ) : null,
                },
              ]}
            />
          ) : null}
        </VStack>
      </section>

      {open?.what === "settings" && settings.state === "loaded" ? (
        <RegistrationForm
          current={settings.value}
          applications={known.filter((application) => !application.firstParty)}
          tenant={tenant}
          submit={async (changed) => {
            replaceSettings(await client.changeClientRegistration(changed));
            close();
            say(text.oauthSaved);
          }}
          onLatest={() => {
            againSettings();
            close();
          }}
          onClose={close}
          text={text}
        />
      ) : null}

      {open?.what === "token" ? (
        <TokenForm
          submit={async (name, lifetimeHours, maxRegistrations) => {
            const answer = await client.makeInitialAccessToken(name, lifetimeHours, maxRegistrations);
            if (tokens.state === "loaded") {
              replaceTokens([answer.token, ...tokens.value]);
            }
            close();
            setMade(answer.secret);
          }}
          onClose={close}
          text={text}
        />
      ) : null}

      {made !== null ? (
        <ShownOnce
          secret={made}
          onClose={() => setMade(null)}
          title={text.registrationKeepToken}
          lead={text.registrationTokenOnceLead}
          label={text.registrationTokenLabel}
          text={text}
        />
      ) : null}

      {open?.what === "revoke" ? (
        <Confirm
          action="revokeInitialAccessToken"
          title={text.registrationRevokeTitle}
          confirmLabel={text.registrationRevokeButton}
          text={text}
          onClose={close}
          onConfirm={async () => {
            const { token } = open;
            await client.revokeInitialAccessToken(token.id);
            if (tokens.state === "loaded") {
              replaceTokens(
                tokens.value.map((kept) => (kept.id === token.id ? { ...kept, status: "revoked" } : kept)),
              );
            }
            close();
            say(text.registrationRevoked);
          }}
        >
          <VStack gap={2}>
            <ul className="console-facts">
              <Consequence what={text.registrationTokenNameLabel} value={open.token.name} />
              <Consequence
                what={text.registrationColumnRegistrations}
                value={text.registrationCount(open.token.registrations, open.token.maxRegistrations)}
              />
            </ul>
            <Text>{text.registrationRevokeLead}</Text>
          </VStack>
        </Confirm>
      ) : null}

      {open?.what === "issuer" ? (
        <IssuerForm
          submit={async (added) => {
            const issuer = await client.addStatementIssuer(added);
            if (issuers.state === "loaded") {
              replaceIssuers([...issuers.value, issuer]);
            }
            close();
          }}
          onClose={close}
          text={text}
        />
      ) : null}

      {open?.what === "remove" ? (
        <Confirm
          action="removeSoftwareStatementIssuer"
          title={text.registrationRemoveIssuerTitle}
          confirmLabel={text.registrationRemoveIssuerButton}
          text={text}
          onClose={close}
          onConfirm={async () => {
            const { issuer } = open;
            await client.removeStatementIssuer(issuer.id);
            if (issuers.state === "loaded") {
              replaceIssuers(issuers.value.filter((kept) => kept.id !== issuer.id));
            }
            close();
            say(text.registrationIssuerRemoved);
          }}
        >
          <VStack gap={2}>
            <ul className="console-facts">
              <Consequence what={text.registrationIssuerLabel} value={open.issuer.issuer} />
              <Consequence what={text.columnName} value={open.issuer.name} />
            </ul>
            <Text>{text.registrationRemoveIssuerLead}</Text>
          </VStack>
        </Confirm>
      ) : null}
    </Page>
  );
}

interface RegistrationFormProps {
  current: ClientRegistration;
  /** The applications registered clients may belong to: those that are not first party. */
  applications: Application[];
  tenant: string;
  submit: (settings: ClientRegistrationSettings) => Promise<void>;
  onLatest: () => void;
  onClose: () => void;
  text: Messages;
}

/** In the order the form offers them, so the document reads the same every time. */
function ordered(chosen: string[], order: string[]): string[] {
  return order.filter((value) => chosen.includes(value));
}

function RegistrationForm({ current, applications, tenant, submit, onLatest, onClose, text }: RegistrationFormProps) {
  const [enabled, setEnabled] = useState(current.enabled);
  const [application, setApplication] = useState(current.applicationId ?? NO_APPLICATION);
  const [ways, setWays] = useState(current.ways);
  const [most, setMost] = useState(String(current.maxClients));
  const [grants, setGrants] = useState(current.policy.grantTypes);
  const [responseTypes, setResponseTypes] = useState(current.policy.responseTypes);
  const [scopes, setScopes] = useState(current.policy.scopes.join(" "));
  const [methods, setMethods] = useState(current.policy.methods);
  const [subjectTypes, setSubjectTypes] = useState(current.policy.subjectTypes);
  const [hosts, setHosts] = useState((current.policy.hosts ?? []).join("\n"));
  const [withoutPkce, setWithoutPkce] = useState(current.policy.confidentialWithoutPkce);
  const scopeList = scopes.split(/\s+/).filter((scope) => scope !== "");
  const ready =
    within(most, 1, 1000) &&
    scopeList.length > 0 &&
    (!enabled || (application !== NO_APPLICATION && ways.length > 0));
  const hostList = linesIn(hosts);

  return (
    <SettingsForm
      action="changeClientRegistration"
      title={text.clientRegistration}
      submitLabel={text.registrationSave}
      typed={tenant}
      ready={ready}
      width={680}
      onSubmit={() =>
        submit({
          enabled,
          applicationId: application === NO_APPLICATION ? null : application,
          ways: ordered(ways, WAYS),
          maxClients: wholeIn(most) ?? 0,
          policy: {
            grantTypes: ordered(grants, GRANTS),
            responseTypes: ordered(responseTypes, RESPONSE_TYPES),
            scopes: scopeList,
            methods: ordered(methods, METHODS),
            subjectTypes: ordered(subjectTypes, SUBJECT_TYPES),
            hosts: hostList.length === 0 ? null : hostList,
            confidentialWithoutPkce: withoutPkce,
          },
        })
      }
      onLatest={onLatest}
      onClose={onClose}
      text={text}
    >
      <Switch label={text.registrationEnabledLabel} value={enabled} onChange={setEnabled} />
      <Selector
        label={text.registrationApplicationLabel}
        description={text.registrationApplicationHint}
        value={application}
        onChange={setApplication}
        options={[
          { value: NO_APPLICATION, label: text.registrationNoApplication },
          ...applications.map((found) => ({ value: found.id, label: found.name })),
        ]}
      />
      <CheckboxList label={text.registrationWaysLabel} value={ways} onChange={setWays}>
        {WAYS.map((way) => (
          <CheckboxListItem key={way} value={way} label={named(text.registrationWays, way)} />
        ))}
      </CheckboxList>
      {ways.includes("open") ? <Banner status="warning" title={text.registrationOpenWarning} /> : null}
      <TextInput
        label={text.registrationMaxClientsLabel}
        description={text.oauthBetween(1, 1000)}
        value={most}
        onChange={setMost}
        autoComplete="off"
        width="50%"
      />
      <Heading level={3}>{text.registrationPolicyTitle}</Heading>
      <CheckboxList label={text.registrationGrantsLabel} value={grants} onChange={setGrants}>
        {GRANTS.map((grant) => (
          <CheckboxListItem key={grant} value={grant} label={named(text.grants, grant)} />
        ))}
      </CheckboxList>
      <CheckboxList label={text.registrationResponseTypesLabel} value={responseTypes} onChange={setResponseTypes}>
        {RESPONSE_TYPES.map((type) => (
          <CheckboxListItem key={type} value={type} label={type} />
        ))}
      </CheckboxList>
      <TextInput
        label={text.registrationScopesLabel}
        description={text.registrationScopesHint}
        value={scopes}
        onChange={setScopes}
        autoComplete="off"
        autoCapitalize="none"
        hasSpellCheck={false}
        width="100%"
      />
      <CheckboxList label={text.registrationMethodsLabel} value={methods} onChange={setMethods}>
        {METHODS.map((method) => (
          <CheckboxListItem key={method} value={method} label={named(text.methods, method)} />
        ))}
      </CheckboxList>
      <CheckboxList label={text.registrationSubjectTypesLabel} value={subjectTypes} onChange={setSubjectTypes}>
        {SUBJECT_TYPES.map((type) => (
          <CheckboxListItem key={type} value={type} label={named(text.registrationSubjectTypes, type)} />
        ))}
      </CheckboxList>
      <TextArea
        label={text.registrationHostsLabel}
        description={text.registrationHostsHint}
        value={hosts}
        onChange={setHosts}
        rows={3}
        width="100%"
      />
      <Switch label={text.registrationWithoutPkceLabel} value={withoutPkce} onChange={setWithoutPkce} />
    </SettingsForm>
  );
}

function TokenForm({
  submit,
  onClose,
  text,
}: {
  submit: (name: string, lifetimeHours: number, maxRegistrations: number) => Promise<void>;
  onClose: () => void;
  text: Messages;
}) {
  const [name, setName] = useState("");
  const [lifetime, setLifetime] = useState("168");
  const [registrations, setRegistrations] = useState("1");
  return (
    <SettingsForm
      action="makeInitialAccessToken"
      title={text.registrationMakeToken}
      submitLabel={text.registrationMakeTokenButton}
      ready={name.trim() !== "" && within(lifetime, 1, 2160) && within(registrations, 1, 1000)}
      onSubmit={() => submit(name.trim(), wholeIn(lifetime) ?? 0, wholeIn(registrations) ?? 0)}
      onClose={onClose}
      text={text}
    >
      <TextInput
        label={text.registrationTokenNameLabel}
        description={text.registrationTokenNameHint}
        value={name}
        onChange={setName}
        autoComplete="off"
        hasAutoFocus
        width="100%"
      />
      <TextInput
        label={text.registrationTokenLifetimeLabel}
        description={text.oauthBetween(1, 2160)}
        value={lifetime}
        onChange={setLifetime}
        autoComplete="off"
        width="50%"
      />
      <TextInput
        label={text.registrationTokenRegistrationsLabel}
        description={text.oauthBetween(1, 1000)}
        value={registrations}
        onChange={setRegistrations}
        autoComplete="off"
        width="50%"
      />
    </SettingsForm>
  );
}

const KEYS = "keys";
const ADDRESS = "address";

/** The keys typed, when they are a JSON array; `null` otherwise. */
function keysIn(typed: string): unknown[] | null {
  try {
    const parsed: unknown = JSON.parse(typed);
    return Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function IssuerForm({
  submit,
  onClose,
  text,
}: {
  submit: (added: NewStatementIssuer) => Promise<void>;
  onClose: () => void;
  text: Messages;
}) {
  const [issuer, setIssuer] = useState("");
  const [name, setName] = useState("");
  const [kind, setKind] = useState(KEYS);
  const [keys, setKeys] = useState("");
  const [address, setAddress] = useState("");
  const given = kind === KEYS ? keys.trim() !== "" : address.trim() !== "";

  return (
    <SettingsForm
      action="addSoftwareStatementIssuer"
      title={text.registrationNameIssuer}
      submitLabel={text.registrationNameIssuer}
      ready={issuer.trim() !== "" && name.trim() !== "" && given}
      onSubmit={async () => {
        if (kind === ADDRESS) {
          await submit({ issuer, name, keys: [], jwksUri: address });
          return;
        }
        const parsed = keysIn(keys);
        if (parsed === null) {
          // Refused here: the server is never sent what cannot be read.
          throw new Failure("console.software_statement_keys_unreadable", 422);
        }
        await submit({ issuer, name, keys: parsed, jwksUri: null });
      }}
      onClose={onClose}
      text={text}
    >
      <TextInput
        label={text.registrationIssuerLabel}
        description={text.registrationIssuerHint}
        value={issuer}
        onChange={setIssuer}
        autoComplete="off"
        autoCapitalize="none"
        hasSpellCheck={false}
        hasAutoFocus
        width="100%"
      />
      <TextInput
        label={text.registrationIssuerNameLabel}
        value={name}
        onChange={setName}
        autoComplete="off"
        width="100%"
      />
      <RadioList label={text.registrationKeysLabel} value={kind} onChange={setKind} size="sm">
        <RadioListItem value={KEYS} label={text.registrationPublicKeys} />
        <RadioListItem value={ADDRESS} label={text.registrationKeySetAddress} />
      </RadioList>
      {kind === KEYS ? (
        <TextArea
          label={text.registrationPublicKeysLabel}
          description={text.registrationPublicKeysHint}
          value={keys}
          onChange={setKeys}
          rows={6}
          width="100%"
        />
      ) : (
        <TextInput
          label={text.registrationKeySetAddressLabel}
          value={address}
          onChange={setAddress}
          autoComplete="off"
          autoCapitalize="none"
          hasSpellCheck={false}
          width="100%"
        />
      )}
    </SettingsForm>
  );
}
