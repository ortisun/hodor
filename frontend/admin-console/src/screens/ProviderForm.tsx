import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Selector } from "@astryxdesign/core/Selector";
import { Switch } from "@astryxdesign/core/Switch";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { Plus, X } from "lucide-react";
import { useCallback, useMemo, useState } from "react";
import {
  type AttributeDefinition,
  CLAIMS,
  type Client,
  type DisablePolicy,
  type Me,
  type NewProvider,
  type Precedence,
  type Provider,
  type ProviderChange,
  PROVIDER_KINDS,
  type ProviderKind,
} from "../client";
import { named, type Messages } from "../messages";
import { useLoaded } from "../parts/Loaded";
import { SettingsForm } from "../parts/SettingsForm";
import {
  AbsentPart,
  AutomaticLinkingField,
  DisablePolicyField,
  domainsOf,
  GroupMappingsField,
  groupsAbsence,
  linkingAbsence,
  type MappingRow,
  mappingsOf,
  precedenceFields,
  PrecedenceField,
  precedenceOf,
  rowsOf,
  sameMappings,
  samePrecedence,
  takesPrecedence,
} from "./ProviderLifecycle";
import { domainsByName, useIfAllowed } from "./routing";

/** The scopes as typed: words separated by spaces. */
export function scopesOf(typed: string): string[] {
  return typed.split(/\s+/).filter((scope) => scope !== "");
}

/** The scopes a kind asks for unless changed, as the server's own defaults. */
const DEFAULT_SCOPES: Record<ProviderKind, string> = {
  openid_connect: "openid email profile",
  github: "read:user user:email",
  apple: "name email",
  microsoft: "openid email profile",
  ldap: "",
  saml: "",
  facebook: "public_profile email",
  linkedin: "openid email profile",
};

/** The Microsoft tenant identifiers as typed: one a line, spaces and commas allowed between them. */
export function tenantsOf(typed: string): string[] {
  return typed
    .split(/[\s,]+/)
    .map((tenant) => tenant.trim().toLowerCase())
    .filter((tenant) => tenant !== "");
}

/** A list of pairs as a form edits it: each a name of the tenant's and a name of the provider's. */
export type Pairs = [string, string][];

/** The pairs of a mapping, in a stable order. */
export function pairsOf(mapping: Record<string, string>): Pairs {
  return Object.entries(mapping);
}

/** The mapping the pairs make: a line without both names is left out. */
export function mappingOf(pairs: Pairs): Record<string, string> {
  const mapping: Record<string, string> = {};
  for (const [name, from] of pairs) {
    if (name.trim() !== "" && from.trim() !== "") {
      mapping[name.trim()] = from.trim();
    }
  }
  return mapping;
}

function sameMapping(one: Record<string, string>, other: Record<string, string>): boolean {
  const keys = Object.keys(one);
  return keys.length === Object.keys(other).length && keys.every((key) => one[key] === other[key]);
}

interface PairsFieldProps {
  title: string;
  hint: string;
  pairs: Pairs;
  onChange: (pairs: Pairs) => void;
  /** The names the left side is chosen from; `null` when they are typed. */
  names: readonly string[] | null;
  nameLabel: (row: number) => string;
  text: Messages;
}

/**
 * A list of pairs a provider gives a new person: a standard claim, or one
 * of the tenant's custom attributes, from a claim or an attribute of the
 * provider. The left side is chosen among the names there are when they
 * are known, and typed otherwise.
 */
function PairsField({ title, hint, pairs, onChange, names, nameLabel, text }: PairsFieldProps) {
  const unused = names?.find((name) => !pairs.some(([taken]) => taken === name)) ?? "";
  const set = (row: number, pair: [string, string]) => onChange(pairs.map((current, index) => (index === row ? pair : current)));
  return (
    <VStack gap={2}>
      <Heading level={3}>{title}</Heading>
      <Text type="supporting" color="secondary">
        {hint}
      </Text>
      {pairs.length === 0 ? <Text color="secondary">{text.noPairs}</Text> : null}
      {pairs.map(([name, from], row) => (
        // A line is known by its place: two lines may name nothing yet.
        <HStack key={row} gap={2} vAlign="end">
          {names === null ? (
            <TextInput
              label={nameLabel(row + 1)}
              value={name}
              onChange={(value) => set(row, [value, from])}
              autoComplete="off"
              autoCapitalize="none"
              hasSpellCheck={false}
              width="45%"
            />
          ) : (
            <Selector
              label={nameLabel(row + 1)}
              value={name}
              onChange={(value: string) => set(row, [value, from])}
              options={[...new Set([...names, ...(name === "" ? [] : [name])])].map((candidate) => ({
                value: candidate,
                label: candidate,
              }))}
              width="45%"
            />
          )}
          <TextInput
            label={text.pairFrom(row + 1)}
            value={from}
            onChange={(value) => set(row, [name, value])}
            autoComplete="off"
            autoCapitalize="none"
            hasSpellCheck={false}
            width="45%"
          />
          <IconButton
            variant="ghost"
            label={text.removePair(row + 1)}
            icon={<Icon icon={X} />}
            onClick={() => onChange(pairs.filter((_, index) => index !== row))}
          />
        </HStack>
      ))}
      <HStack>
        <Button
          size="sm"
          label={text.addPair}
          icon={<Icon icon={Plus} />}
          isDisabled={names !== null && unused === ""}
          onClick={() => onChange([...pairs, [unused, ""]])}
        />
      </HStack>
    </VStack>
  );
}

type Props = {
  client: Client;
  /**
   * Who fills the form: whether they may read the tenant's schema of custom
   * attributes, to choose among them, its domains, to mark those that link
   * nothing yet, and whether they may change groups, without which the
   * group mappings are shown read only and never sent.
   */
  me: Me;
  /** The names of the groups the provider's mappings give, by identifier, when they could be read. */
  groupNames?: ReadonlyMap<string, string> | null;
  onDone: (provider: Provider) => void;
  onClose: () => void;
  text: Messages;
} & (
  | {
      /** Adds a provider: the kind and the alias are asked for, and the secret, once. */
      adding: true;
    }
  | {
      /** Changes a provider of its own kind: only what was changed is sent. */
      adding: false;
      current: Provider;
    }
);

/**
 * The form of an identity provider of any kind: OpenID Connect, GitHub,
 * Apple, Microsoft, a directory or SAML, each with the fields its kind takes (docs/architecture/
 * admin-console.md, "Identity providers of every kind"). Adding asks for
 * the kind first; changing keeps the alias, the kind and the secret, which
 * have their own ways. A secret or a directory's password is typed into a
 * field that hides it, or for Apple read from the `.p8` file chosen, sent
 * once, and forgotten. Every kind then has the parts of what the provider
 * does after the first sign-in and when it is disabled, each absent, with
 * the sentence that says why, for a kind that does not take it. Before
 * its button it says who will be able to sign in, which puts both actions
 * on level 1.
 */
export function ProviderForm(props: Props) {
  const { client, me, groupNames = null, text, onClose, onDone } = props;
  const mayReadAttributes = me.permissions.includes("users:read");
  const mayMapGroups = me.permissions.includes("groups:write");
  const current = props.adding ? null : props.current;
  const [kind, setKind] = useState<ProviderKind>(
    current === null ? "openid_connect" : ((PROVIDER_KINDS as readonly string[]).includes(current.kind) ? current.kind : "openid_connect") as ProviderKind,
  );
  const [alias, setAlias] = useState("");
  const [name, setName] = useState(current?.displayName ?? "");
  const [issuer, setIssuer] = useState(current?.issuer ?? "");
  const [clientId, setClientId] = useState(current?.clientId ?? "");
  const [secret, setSecret] = useState("");
  const [scopes, setScopes] = useState(current?.scopes.join(" ") ?? DEFAULT_SCOPES.openid_connect);
  const [createsUsers, setCreatesUsers] = useState(current?.createsUsers ?? true);
  const [trustsEmail, setTrustsEmail] = useState(current?.trustsEmail ?? false);
  const [base, setBase] = useState(current?.directory?.base ?? "");
  const [filter, setFilter] = useState(current?.directory?.filter ?? "");
  const [subjectAttribute, setSubjectAttribute] = useState(current?.directory?.subjectAttribute ?? "");
  const [emailAttribute, setEmailAttribute] = useState(
    current?.directory?.emailAttribute ?? current?.saml?.emailAttribute ?? "",
  );
  const [nameAttribute, setNameAttribute] = useState(current?.directory?.nameAttribute ?? current?.saml?.nameAttribute ?? "");
  const [signOn, setSignOn] = useState(current?.saml?.singleSignOnAddress ?? "");
  const [certificate, setCertificate] = useState(current?.saml?.certificate ?? "");
  const [claimPairs, setClaimPairs] = useState<Pairs>(
    pairsOf(current?.directory?.claimAttributes ?? current?.saml?.claimAttributes ?? {}),
  );
  const [customPairs, setCustomPairs] = useState<Pairs>(pairsOf(current?.customAttributes ?? {}));
  const [teamId, setTeamId] = useState(current?.apple?.teamId ?? "");
  const [keyId, setKeyId] = useState("");
  const [keyFile, setKeyFile] = useState<File | null>(null);
  const [tenants, setTenants] = useState(current?.microsoft?.allowedTenants.join("\n") ?? "");
  const [anyTenant, setAnyTenant] = useState(current?.microsoft?.anyTenant ?? false);
  const [linking, setLinking] = useState(current?.automaticLinkingDomains.join("\n") ?? "");
  const [choices, setChoices] = useState<Record<string, Precedence>>(current?.precedence ?? {});
  const [mappingRows, setMappingRows] = useState<MappingRow[]>(rowsOf(current?.groupMappings ?? [], groupNames));
  const [onDisable, setOnDisable] = useState<DisablePolicy>(current?.onDisable ?? "keep");

  /** Apple's key is read from the file chosen into the field the secret is kept in, and nowhere else. */
  function chooseKeyFile(chosen: File | File[] | null) {
    const file = Array.isArray(chosen) ? (chosen[0] ?? null) : chosen;
    setKeyFile(file);
    setSecret("");
    if (file !== null) {
      void file.text().then(setSecret);
    }
  }

  /** A provider that lets in any organization at Microsoft cannot vouch for an address. */
  function chooseAnyTenant(any: boolean) {
    setAnyTenant(any);
    if (any) {
      setTrustsEmail(false);
    }
  }

  // The tenant's custom attributes, to choose among; typed when they cannot be read.
  const [attributes] = useLoaded<AttributeDefinition[] | null>(
    useCallback(
      () => (mayReadAttributes ? client.allAttributeDefinitions() : Promise.resolve(null)),
      [client, mayReadAttributes],
    ),
  );
  const definitions = attributes.state === "loaded" ? attributes.value : null;
  const attributeNames =
    definitions !== null && definitions.length > 0 ? definitions.map((attribute) => attribute.name) : null;
  // The tenant's domains, to mark those that link nothing yet; no marks when they cannot be read.
  const readDomains = useIfAllowed(me, "domains:read", useCallback(() => client.listDomains(), [client]));
  const domains = useMemo(() => domainsByName(readDomains), [readDomains]);

  function chooseKind(chosen: ProviderKind) {
    // The scopes follow the kind while they are the default of the one before.
    if (scopes === DEFAULT_SCOPES[kind]) {
      setScopes(DEFAULT_SCOPES[chosen]);
    }
    // Facebook vouches for no address, and anybody registers any address at
    // Facebook and LinkedIn: the server refuses these switches for them.
    if (chosen === "facebook") setCreatesUsers(false);
    if (chosen === "facebook" || chosen === "linkedin") setTrustsEmail(false);
    setKind(chosen);
  }

  const directory = kind === "ldap";
  const saml = kind === "saml";
  const apple = kind === "apple";
  const microsoft = kind === "microsoft";
  const microsoftSettings = { allowedTenants: anyTenant ? [] : tenantsOf(tenants), anyTenant };
  const facebook = kind === "facebook";
  const linkedin = kind === "linkedin";
  const takesClaims = directory || saml;
  const directorySettings = {
    base,
    filter,
    subjectAttribute,
    emailAttribute,
    nameAttribute,
    claimAttributes: mappingOf(claimPairs),
  };
  const samlSettings = {
    singleSignOnAddress: signOn,
    certificate,
    emailAttribute,
    nameAttribute,
    claimAttributes: mappingOf(claimPairs),
  };

  // What the provider does after the first sign-in and when it is disabled.
  const linkingWhyNot = linkingAbsence(kind, microsoft && anyTenant);
  const groupsWhyNot = groupsAbsence(kind, microsoft && anyTenant);
  // The same list while the fields it follows are unchanged, so that the rows are not drawn again at each key.
  const fieldNames = takesPrecedence(kind)
    ? precedenceFields(kind, takesClaims ? mappingOf(claimPairs) : {}, Object.keys(mappingOf(customPairs))).join(" ")
    : "";
  const fields = useMemo(() => fieldNames.split(" ").filter((field) => field !== ""), [fieldNames]);
  const precedence = precedenceOf(choices, fields);
  const linkingDomains = linkingWhyNot === null ? domainsOf(linking) : [];
  const mappings = groupsWhyNot === null ? mappingsOf(mappingRows) : [];

  const change: ProviderChange = {};
  if (current !== null) {
    if (name.trim() !== current.displayName) change.displayName = name;
    if (issuer.trim() !== current.issuer) change.issuer = issuer;
    if (!saml && clientId.trim() !== current.clientId) change.clientId = clientId;
    if (!directory && !saml && scopesOf(scopes).join(" ") !== current.scopes.join(" ")) change.scopes = scopesOf(scopes);
    if (createsUsers !== current.createsUsers) change.createsUsers = createsUsers;
    if (trustsEmail !== current.trustsEmail) change.trustsEmail = trustsEmail;
    if (!sameMapping(mappingOf(customPairs), current.customAttributes)) change.customAttributes = mappingOf(customPairs);
    if (directory && current.directory !== null) {
      const was = current.directory;
      const changed: ProviderChange["directory"] = {};
      if (base.trim() !== was.base) changed.base = base;
      if (filter.trim() !== was.filter) changed.filter = filter;
      if (subjectAttribute.trim() !== was.subjectAttribute) changed.subjectAttribute = subjectAttribute;
      if (emailAttribute.trim() !== was.emailAttribute) changed.emailAttribute = emailAttribute;
      if (nameAttribute.trim() !== was.nameAttribute) changed.nameAttribute = nameAttribute;
      if (!sameMapping(mappingOf(claimPairs), was.claimAttributes)) changed.claimAttributes = mappingOf(claimPairs);
      if (Object.keys(changed).length > 0) change.directory = changed;
    }
    if (saml && current.saml !== null) {
      const was = current.saml;
      const changed: ProviderChange["saml"] = {};
      if (signOn.trim() !== was.singleSignOnAddress) changed.singleSignOnAddress = signOn;
      if (certificate.trim() !== was.certificate.trim()) changed.certificate = certificate;
      if (emailAttribute.trim() !== was.emailAttribute) changed.emailAttribute = emailAttribute;
      if (nameAttribute.trim() !== was.nameAttribute) changed.nameAttribute = nameAttribute;
      if (!sameMapping(mappingOf(claimPairs), was.claimAttributes)) changed.claimAttributes = mappingOf(claimPairs);
      if (Object.keys(changed).length > 0) change.saml = changed;
    }
    if (apple && current.apple !== null && teamId.trim() !== current.apple.teamId) change.apple = { teamId };
    if (
      microsoft &&
      current.microsoft !== null &&
      (anyTenant !== current.microsoft.anyTenant ||
        microsoftSettings.allowedTenants.join(" ") !== current.microsoft.allowedTenants.join(" "))
    ) {
      // The list is replaced whole.
      change.microsoft = microsoftSettings;
    }
    // A kind that takes none of a part sends it empty only to take away what it had.
    if (linkingDomains.join(" ") !== current.automaticLinkingDomains.join(" ")) change.automaticLinkingDomains = linkingDomains;
    if (takesPrecedence(kind) && !samePrecedence(precedence, current.precedence)) change.precedence = precedence;
    if (mayMapGroups && !sameMappings(mappings, current.groupMappings)) change.groupMappings = mappings;
    if (onDisable !== current.onDisable) change.onDisable = onDisable;
  }

  const given = (...values: string[]) => values.every((value) => value.trim() !== "");
  const filled = props.adding
    ? given(alias, name) &&
      (kind === "openid_connect"
        ? given(issuer, clientId, secret)
        : kind === "github" || facebook || linkedin
          ? given(clientId, secret)
          : apple
            ? given(clientId, teamId, keyId, secret)
            : microsoft
              ? given(clientId, secret) && (anyTenant || microsoftSettings.allowedTenants.length > 0)
              : directory
            ? given(issuer, clientId, secret, base, filter)
            : given(issuer, signOn, certificate))
    : Object.keys(change).length > 0;

  async function submit() {
    if (props.adding) {
      const added: NewProvider = {
        kind,
        alias,
        displayName: name,
        issuer,
        clientId: saml ? "" : clientId,
        clientSecret: saml ? "" : secret,
        scopes: directory || saml ? [] : scopesOf(scopes),
        createsUsers,
        trustsEmail,
        customAttributes: mappingOf(customPairs),
      };
      if (directory) added.directory = directorySettings;
      if (saml) added.saml = samlSettings;
      if (apple) added.apple = { teamId, keyId };
      if (microsoft) added.microsoft = microsoftSettings;
      if (linkingWhyNot === null) added.automaticLinkingDomains = linkingDomains;
      if (takesPrecedence(kind)) added.precedence = precedence;
      if (mayMapGroups && groupsWhyNot === null) added.groupMappings = mappings;
      added.onDisable = onDisable;
      const done = await client.addProvider(added);
      // The secret, or Apple's key, is not kept a moment longer than needed.
      setSecret("");
      setKeyFile(null);
      onDone(done);
    } else {
      onDone(await client.changeProvider(props.current.id, change));
    }
  }

  const shownName = name.trim() === "" ? (current?.displayName ?? alias.trim()) : name.trim();
  const field = (label: string, value: string, onChange: (value: string) => void, description?: string, focus = false) => (
    <TextInput
      label={label}
      description={description}
      value={value}
      onChange={onChange}
      autoComplete="off"
      autoCapitalize="none"
      hasSpellCheck={false}
      hasAutoFocus={focus}
      width="100%"
    />
  );
  const hidden = (label: string, description: string) => (
    <TextInput
      label={label}
      description={description}
      type="password"
      value={secret}
      onChange={setSecret}
      autoComplete="off"
      hasSpellCheck={false}
      width="100%"
    />
  );

  return (
    <SettingsForm
      action={props.adding ? "addProvider" : "changeProvider"}
      title={props.adding ? text.addProvider : text.changeSettingsTitle(current?.displayName ?? "")}
      submitLabel={props.adding ? text.addProvider : text.saveSettings}
      ready={filled}
      onSubmit={submit}
      onClose={onClose}
      text={text}
      width={640}
    >
      {props.adding ? (
        <>
          <Selector
            label={text.providerKindLabel}
            value={kind}
            onChange={(value: string) => chooseKind(value as ProviderKind)}
            options={PROVIDER_KINDS.map((value) => ({ value, label: named(text.providerKindNames, value) }))}
            width="100%"
          />
          <Text type="supporting" color="secondary">
            {named(text.providerKindHints, kind)}
          </Text>
          {field(text.aliasLabel, alias, setAlias, text.aliasHint, true)}
        </>
      ) : null}
      <TextInput
        label={text.providerNameLabel}
        value={name}
        onChange={setName}
        autoComplete="off"
        hasAutoFocus={!props.adding}
        width="100%"
      />

      {kind === "openid_connect" ? (
        <>
          {field(text.issuerLabel, issuer, setIssuer, text.issuerHint)}
          {field(text.clientIdLabel, clientId, setClientId, text.clientIdHint)}
          {props.adding ? hidden(text.clientSecretLabel, text.clientSecretHint) : null}
          {field(text.scopesLabel, scopes, setScopes, text.scopesHint)}
        </>
      ) : null}
      {kind === "github" ? (
        <>
          {field(text.githubIssuerLabel, issuer, setIssuer, text.githubIssuerHint)}
          {field(text.clientIdLabel, clientId, setClientId, text.githubClientIdHint)}
          {props.adding ? hidden(text.clientSecretLabel, text.clientSecretHint) : null}
          {field(text.scopesLabel, scopes, setScopes, text.githubScopesHint)}
        </>
      ) : null}
      {apple ? (
        <>
          {field(text.appleServicesIdLabel, clientId, setClientId, text.appleServicesIdHint)}
          {field(text.appleTeamIdLabel, teamId, setTeamId, text.appleTeamIdHint)}
          {props.adding ? (
            <>
              {field(text.appleKeyIdLabel, keyId, setKeyId, text.appleKeyIdHint)}
              <FileInput
                label={text.appleKeyLabel}
                description={text.appleKeyHint}
                accept=".p8"
                value={keyFile}
                onChange={chooseKeyFile}
                width="100%"
              />
            </>
          ) : null}
          {field(text.scopesLabel, scopes, setScopes, text.appleScopesHint)}
        </>
      ) : null}
      {microsoft ? (
        <>
          {field(text.clientIdLabel, clientId, setClientId, text.microsoftClientIdHint)}
          {props.adding ? hidden(text.clientSecretLabel, text.clientSecretHint) : null}
          {field(text.issuerLabel, issuer, setIssuer, text.microsoftIssuerHint)}
          {field(text.scopesLabel, scopes, setScopes, text.scopesHint)}
          <Switch label={text.microsoftAnyTenantSwitch} value={anyTenant} onChange={chooseAnyTenant} />
          {anyTenant ? (
            <Banner status="warning" title={text.microsoftAnyTenantWarning} />
          ) : (
            <TextArea
              label={text.microsoftTenantsLabel}
              description={text.microsoftTenantsHint}
              value={tenants}
              onChange={setTenants}
              rows={4}
              width="100%"
            />
          )}
        </>
      ) : null}
      {facebook || linkedin ? (
        <>
          {field(text.issuerLabel, issuer, setIssuer, facebook ? text.facebookIssuerHint : text.linkedinIssuerHint)}
          {field(text.clientIdLabel, clientId, setClientId, facebook ? text.facebookClientIdHint : text.linkedinClientIdHint)}
          {props.adding ? hidden(text.clientSecretLabel, text.clientSecretHint) : null}
          {field(text.scopesLabel, scopes, setScopes, facebook ? text.facebookScopesHint : text.scopesHint)}
        </>
      ) : null}
      {directory ? (
        <>
          {field(text.directoryAddressLabel, issuer, setIssuer, text.directoryAddressHint)}
          {field(text.directoryBindLabel, clientId, setClientId, text.directoryBindHint)}
          {props.adding ? hidden(text.directoryPasswordLabel, text.directoryPasswordHint) : null}
          {field(text.directoryBase, base, setBase, text.directoryBaseHint)}
          {field(text.directoryFilter, filter, setFilter, text.directoryFilterHint)}
          {field(text.subjectAttributeLabel, subjectAttribute, setSubjectAttribute, text.subjectAttributeHint)}
          {field(text.emailAttributeLabel, emailAttribute, setEmailAttribute, text.directoryEmailAttributeHint)}
          {field(text.nameAttributeLabel, nameAttribute, setNameAttribute, text.directoryNameAttributeHint)}
        </>
      ) : null}
      {saml ? (
        <>
          {field(text.samlIssuerLabel, issuer, setIssuer, text.samlIssuerHint)}
          {field(text.singleSignOnLabel, signOn, setSignOn, text.singleSignOnHint)}
          <TextArea
            label={text.samlCertificateLabel}
            description={props.adding ? text.samlCertificateHint : text.samlNewCertificateHint}
            value={certificate}
            onChange={setCertificate}
            rows={5}
            width="100%"
          />
          {field(text.emailAttributeLabel, emailAttribute, setEmailAttribute, text.samlEmailAttributeHint)}
          {field(text.nameAttributeLabel, nameAttribute, setNameAttribute, text.samlNameAttributeHint)}
        </>
      ) : null}

      {facebook ? null : <Switch label={text.createsUsersLabel} value={createsUsers} onChange={setCreatesUsers} />}
      {facebook || linkedin ? (
        <Text type="supporting" color="secondary">
          {facebook ? text.facebookCreatesNobody : text.linkedinTrustsNoAddress}
        </Text>
      ) : (
        <>
          <Switch
            label={text.trustsEmailSwitch}
            value={trustsEmail}
            onChange={setTrustsEmail}
            isDisabled={microsoft && anyTenant}
          />
          <Text type="supporting" color="secondary">
            {text.trustsEmailHint}
          </Text>
        </>
      )}
      {trustsEmail && shownName !== "" ? <Banner status="warning" title={text.trustsEmailWarning(shownName)} /> : null}

      {takesClaims ? (
        <PairsField
          title={text.claimAttributesTitle}
          hint={text.claimAttributesHint}
          pairs={claimPairs}
          onChange={setClaimPairs}
          names={CLAIMS}
          nameLabel={text.pairClaim}
          text={text}
        />
      ) : null}
      <PairsField
        title={text.customAttributesTitle}
        hint={text.customAttributesHint}
        pairs={customPairs}
        onChange={setCustomPairs}
        names={attributeNames}
        nameLabel={text.pairCustomAttribute}
        text={text}
      />

      {linkingWhyNot === null ? (
        <AutomaticLinkingField value={linking} onChange={setLinking} domains={domains} text={text} />
      ) : (
        <AbsentPart title={text.automaticLinkingTitle} why={named(text.automaticLinkingAbsent, linkingWhyNot)} />
      )}
      {takesPrecedence(kind) ? (
        <PrecedenceField fields={fields} choices={choices} onChange={setChoices} definitions={definitions} text={text} />
      ) : (
        <AbsentPart title={text.precedenceTitle} why={text.precedenceAppleAbsent} />
      )}
      {groupsWhyNot === null ? (
        <GroupMappingsField
          rows={mappingRows}
          onChange={setMappingRows}
          mayChange={mayMapGroups}
          client={client}
          groupNames={groupNames}
          text={text}
        />
      ) : (
        <AbsentPart title={text.groupMappingsTitle} why={named(text.groupMappingsAbsent, groupsWhyNot)} />
      )}
      <DisablePolicyField label={text.onDisableTitle} value={onDisable} onChange={setOnDisable} text={text} />

      {shownName !== "" ? (
        <Text color="secondary">{createsUsers ? text.createsUsersOn(shownName) : text.createsUsersOff(shownName)}</Text>
      ) : null}
    </SettingsForm>
  );
}
