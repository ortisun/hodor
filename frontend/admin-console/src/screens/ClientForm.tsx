import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { DialogHeader } from "@astryxdesign/core/Dialog";
import { Dialog } from "../parts/Dialog";
import { HStack } from "@astryxdesign/core/HStack";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector } from "@astryxdesign/core/Selector";
import { Switch } from "@astryxdesign/core/Switch";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { type FormEvent, useEffect, useState } from "react";
import { isIdentifier } from "../address";
import {
  DEFAULT_CONTENT_ENCRYPTION,
  ENCRYPTED,
  type ApplicationClient,
  type Client,
  type ClientSettings,
  type DetailsTypeChoice,
  type Encrypted,
  type Encryption,
  type Failure,
  TLS_SUBJECT_MEMBERS,
  type TlsSubjectMember,
} from "../client";
import { describe, named, type Messages } from "../messages";
import { Ladder } from "../parts/Confirm";
import { asFailure } from "../parts/Loaded";
import { scopesOf } from "./ProviderForm";

import { wholeIn } from "../parts/SettingsForm";
import { BACKCHANNEL_GRANT, DEVICE_GRANT, EXCHANGE_GRANT, JWT_BEARER_GRANT } from "./ClientSections";

const GRANTS = [
  "authorization_code",
  "refresh_token",
  "client_credentials",
  EXCHANGE_GRANT,
  BACKCHANNEL_GRANT,
  DEVICE_GRANT,
  JWT_BEARER_GRANT,
] as const;
/** The grants a public client is never offered: it proves nothing of itself. */
const CONFIDENTIAL_GRANTS: readonly string[] = ["client_credentials", EXCHANGE_GRANT, BACKCHANNEL_GRANT, JWT_BEARER_GRANT];
/** The grants of a client of a workload's identity: it acts as itself, or, for an agent, for someone else. */
const WORKLOAD_GRANTS: readonly string[] = ["client_credentials", EXCHANGE_GRANT];
/** The methods of a secret, which give a new client its first secret. */
const SECRET_METHODS: readonly string[] = ["client_secret_basic", "client_secret_post"];
/** How long a first secret lives unless changed, in days. */
const SECRET_DAYS = 365;
/** How Hodor may sign a client's introspection answers; the first unless chosen. */
const INTROSPECTION_ALGORITHMS = ["ES256", "RS256", "PS256", "EdDSA"] as const;
/** The security profiles a confidential client may be held to, after none. */
const SECURITY_PROFILES = [
  "none",
  "fapi2_security",
  "fapi2_message_signing",
  "fapi1_advanced",
  "fapi_ciba",
] as const;
/** How Hodor may encrypt an answer to a client's key. */
const ANSWER_ENCRYPTIONS = ["RSA-OAEP", "RSA-OAEP-256", "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A256KW"] as const;
/** How a client may encrypt its request objects: one of the tenant's two keys decrypts each. */
const REQUEST_OBJECT_ENCRYPTIONS = ["RSA-OAEP-256", "ECDH-ES"] as const;
/** The content encryptions, the default first. */
const CONTENT_ENCRYPTIONS = [DEFAULT_CONTENT_ENCRYPTION, "A256CBC-HS512", "A128GCM", "A256GCM"] as const;
/** The value of the selector that means not encrypted. */
const NOT_ENCRYPTED = "none";
const CONFIDENTIAL_METHODS = [
  "client_secret_basic",
  "client_secret_post",
  "private_key_jwt",
  "self_signed_tls_client_auth",
  "spiffe_jwt",
  "spiffe_x509",
  "tls_client_auth",
  "linkerd_identity",
] as const;

/**
 * The methods by which a client proves its workload's identity, given by
 * its mesh or SPIRE: such a client acts as a service account, asks only
 * for client credentials, and has no secret.
 */
const WORKLOAD_METHODS: readonly string[] = ["spiffe_jwt", "spiffe_x509", "tls_client_auth", "linkerd_identity"];

/**
 * Which identity a method binds the client to; `tls_client_auth` takes
 * any: a workload's, or a subject value of a certificate, for a client
 * that is no workload.
 */
type IdentityKind = "spiffe" | "linkerd" | "subject";

function identityOf(method: string, chosen: IdentityKind): IdentityKind | null {
  switch (method) {
    case "spiffe_jwt":
    case "spiffe_x509":
      return "spiffe";
    case "linkerd_identity":
      return "linkerd";
    case "tls_client_auth":
      return chosen;
    default:
      return null;
  }
}

/** Redirect addresses as typed: one per line, kept exactly as written otherwise. */
export function linesOf(typed: string): string[] {
  return typed
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "");
}

const NO_ENCRYPTION: Record<Encrypted, Encryption | null> = {
  id_token: null,
  userinfo: null,
  authorization: null,
  introspection: null,
  request_object: null,
};

/** The tenant's types of authorization details, as the form reads them when it opens. */
type Choices = { state: "loading" } | { state: "failed" } | { state: "loaded"; types: DetailsTypeChoice[] };

interface Props {
  /** Reads the tenant's types of authorization details for the client to choose among. */
  client: Client;
  /** The client being changed; `null` to create one. */
  current: ApplicationClient | null;
  /** Creates or changes; a failure it throws is shown and the form stays open. */
  submit: (type: string, settings: ClientSettings) => Promise<void>;
  onClose: () => void;
  text: Messages;
}

/**
 * The form of a client. The server checks every rule of a client; the
 * form keeps to what can be chosen, so that a public client is never
 * offered a secret, and a client of a workload's identity is offered only
 * client credentials and the identity its method takes.
 */
export function ClientForm({ client, current, submit, onClose, text }: Props) {
  const [type, setType] = useState(current?.type ?? "confidential");
  const [name, setName] = useState(current?.name ?? "");
  const [method, setMethod] = useState(current?.authenticationMethod ?? "client_secret_basic");
  const [grants, setGrants] = useState<string[]>(current?.grantTypes ?? ["authorization_code"]);
  const [redirects, setRedirects] = useState((current?.redirectUris ?? []).join("\n"));
  const [afterLogout, setAfterLogout] = useState((current?.postLogoutRedirectUris ?? []).join("\n"));
  const [frontchannel, setFrontchannel] = useState(current?.frontchannelLogoutUri ?? "");
  const [frontchannelSession, setFrontchannelSession] = useState(current?.frontchannelLogoutSessionRequired ?? false);
  const [origins, setOrigins] = useState((current?.allowedOrigins ?? []).join("\n"));
  const [scopes, setScopes] = useState((current?.allowedScopes ?? ["openid"]).join(" "));
  const [principal, setPrincipal] = useState(current?.principal ?? "");
  const [chosenIdentity, setChosenIdentity] = useState<IdentityKind>(
    current?.tlsSubject != null
      ? "subject"
      : current !== null && current.spiffeId === null && current.linkerdIdentity !== null
        ? "linkerd"
        : "spiffe",
  );
  const [member, setMember] = useState<TlsSubjectMember>(current?.tlsSubject?.member ?? "subject_dn");
  const [subjectValue, setSubjectValue] = useState(current?.tlsSubject?.value ?? "");
  const [secretDays, setSecretDays] = useState(String(SECRET_DAYS));
  const [spiffeId, setSpiffeId] = useState(current?.spiffeId ?? "");
  const [linkerdIdentity, setLinkerdIdentity] = useState(current?.linkerdIdentity ?? "");
  const [bound, setBound] = useState(current?.certificateBoundAccessTokens ?? false);
  const [introspection, setIntrospection] = useState(current?.introspectionAlgorithm ?? "ES256");
  const [dpop, setDpop] = useState(current?.dpopBoundAccessTokens ?? false);
  const [pushed, setPushed] = useState(current?.requirePushedRequests ?? false);
  const [profile, setProfile] = useState<string>(current?.securityProfile ?? "none");
  const [encryption, setEncryption] = useState<Record<Encrypted, Encryption | null>>(
    current?.encryption ?? NO_ENCRYPTION,
  );
  const had = current?.authorizationDetailsTypes ?? [];
  const [detailsTypes, setDetailsTypes] = useState<string[]>(had);
  const [choices, setChoices] = useState<Choices>({ state: "loading" });
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);
  const [notPrincipal, setNotPrincipal] = useState(false);
  // A client that registered itself is given no type: the server refuses one.
  const mayAskDetails = !(current?.registered ?? false);

  useEffect(() => {
    if (!mayAskDetails) {
      return;
    }
    let open = true;
    client.allDetailsTypes().then(
      (types) => {
        if (open) {
          setChoices({ state: "loaded", types });
        }
      },
      () => {
        if (open) {
          setChoices({ state: "failed" });
        }
      },
    );
    return () => {
      open = false;
    };
  }, [client, mayAskDetails]);

  // The tenant's types, and any the client has that the tenant no longer lists, so that none is dropped unseen.
  const offeredTypes: DetailsTypeChoice[] =
    choices.state === "loaded"
      ? [
          ...choices.types,
          ...had
            .filter((type) => !choices.types.some((choice) => choice.type === type))
            .map((type) => ({ type, name: type, resourceServer: "" })),
        ]
      : [];
  // Sent only once the tenant's types were read, and only when there is a list to give or one to take away.
  const sentTypes =
    mayAskDetails && choices.state === "loaded" && (detailsTypes.length > 0 || had.length > 0) ? detailsTypes : null;
  const isPublic = type === "public";
  const chosenMethod = isPublic ? "none" : method;
  const identity = identityOf(chosenMethod, chosenIdentity);
  // A client of a certificate's subject value is no workload.
  const ofWorkload = WORKLOAD_METHODS.includes(chosenMethod) && identity !== "subject";
  // Any other confidential client may act as a service account or an agent, if given one.
  const mayActAs = !isPublic && !ofWorkload;
  const firstSecret = current === null && SECRET_METHODS.includes(chosenMethod);
  const days = wholeIn(secretDays);
  const daysRight = !firstSecret || (days !== null && days >= 1 && days <= 730);
  // A client of a Linkerd identity has no certificate to bind its tokens to.
  const mayBind = chosenMethod !== "linkerd_identity";
  // An assertion speaks for whom it names: never for a client that acts as
  // a service account or an agent, nor under a security profile.
  const mayTradeAssertions = !isPublic && !ofWorkload && principal.trim() === "" && profile === "none";
  const offered = GRANTS.filter((grant) =>
    ofWorkload
      ? WORKLOAD_GRANTS.includes(grant)
      : !(isPublic && CONFIDENTIAL_GRANTS.includes(grant)) && (grant !== JWT_BEARER_GRANT || mayTradeAssertions),
  );
  const chosenGrants = offered.filter((grant) => grants.includes(grant));
  // Only a request for a code may be pushed.
  const mayPush = chosenGrants.includes("authorization_code");
  const filled =
    name.trim() !== "" &&
    chosenGrants.length > 0 &&
    (!ofWorkload || principal.trim() !== "") &&
    (identity !== "spiffe" || spiffeId.trim() !== "") &&
    (identity !== "linkerd" || linkerdIdentity.trim() !== "") &&
    (identity !== "subject" || subjectValue.trim() !== "") &&
    daysRight;

  function chooseEncryption(what: Encrypted, algorithm: string) {
    setEncryption((before) => ({
      ...before,
      [what]:
        algorithm === NOT_ENCRYPTED
          ? null
          : { algorithm, content: before[what]?.content ?? DEFAULT_CONTENT_ENCRYPTION },
    }));
  }

  function chooseContent(what: Encrypted, content: string) {
    setEncryption((before) => {
      const chosen = before[what];
      return chosen === null ? before : { ...before, [what]: { ...chosen, content } };
    });
  }

  function chooseMethod(chosen: string) {
    setMethod(chosen);
    if (WORKLOAD_METHODS.includes(chosen) && !(chosen === "tls_client_auth" && chosenIdentity === "subject")) {
      // A workload's client asks for client credentials.
      setGrants(["client_credentials"]);
    }
  }

  async function send(event: FormEvent) {
    event.preventDefault();
    if (busy || !filled) {
      return;
    }
    if ((ofWorkload || principal.trim() !== "") && !isIdentifier(principal.trim())) {
      setNotPrincipal(true);
      return;
    }
    setNotPrincipal(false);
    setBusy(true);
    setFailure(null);
    try {
      await submit(type, {
        name,
        authenticationMethod: chosenMethod,
        // Kept in the order the server documents them.
        grantTypes: chosenGrants,
        redirectUris: ofWorkload ? [] : linesOf(redirects),
        postLogoutRedirectUris: ofWorkload ? [] : linesOf(afterLogout),
        frontchannelLogoutUri: ofWorkload || frontchannel.trim() === "" ? null : frontchannel,
        frontchannelLogoutSessionRequired: frontchannelSession,
        allowedOrigins: linesOf(origins),
        allowedScopes: scopesOf(scopes),
        authorizationDetailsTypes: sentTypes,
        // Emptied, a client that acted as someone and is no workload sends an empty one, which
        // removes it; left empty, it sends none, which leaves its principal as it is.
        principal:
          ofWorkload || (mayActAs && principal.trim() !== "")
            ? principal
            : mayActAs && (current?.principal ?? null) !== null
              ? ""
              : null,
        spiffeId: identity === "spiffe" ? spiffeId : null,
        linkerdIdentity: identity === "linkerd" ? linkerdIdentity : null,
        tlsSubject: identity === "subject" ? { member, value: subjectValue } : null,
        // 365 days unless changed: then none is sent, and the server gives the same.
        secretLifetimeDays: firstSecret && days !== null && days !== SECRET_DAYS ? days : null,
        certificateBoundAccessTokens: mayBind && bound,
        // A public client may not introspect: it sends none.
        introspectionAlgorithm: isPublic ? null : introspection,
        dpopBoundAccessTokens: dpop,
        requirePushedRequests: mayPush && pushed,
        securityProfile: isPublic || profile === "none" ? null : profile,
        // A public client has no keys to encrypt to: it sends none.
        encryption: isPublic ? null : encryption,
      });
    } catch (thrown) {
      setFailure(asFailure(thrown));
      setBusy(false);
    }
  }

  return (
    <Dialog onOpenChange={onClose} width={640} purpose="form">
      <DialogHeader
        title={current === null ? text.addClient : text.changeSettingsTitle(current.name)}
        subtitle={<Ladder action={current === null ? "addClient" : "changeClient"} text={text} />}
      />
      <form noValidate onSubmit={(event) => void send(event)}>
        <VStack gap={4} padding={4}>
          {failure !== null ? <Banner status="error" title={describe(failure, text)} role="alert" /> : null}
          <TextInput
            label={text.clientNameLabel}
            value={name}
            onChange={setName}
            autoComplete="off"
            hasAutoFocus
            width="100%"
          />
          <VStack gap={1}>
            <Text>{text.clientTypeLabel}</Text>
            {current === null ? (
              <SegmentedControl label={text.clientTypeLabel} value={type} onChange={setType}>
                <SegmentedControlItem value="confidential" label={named(text.clientTypes, "confidential")} />
                <SegmentedControlItem value="public" label={named(text.clientTypes, "public")} />
              </SegmentedControl>
            ) : (
              <Text>{named(text.clientTypes, type)}</Text>
            )}
            <Text type="supporting" color="secondary">
              {current === null ? named(text.clientTypeHints, type) : text.clientTypeFixed}
            </Text>
          </VStack>
          {isPublic ? null : (
            <RadioList label={text.methodLabel} value={method} onChange={chooseMethod} size="sm">
              {CONFIDENTIAL_METHODS.map((value) => (
                <RadioListItem
                  key={value}
                  value={value}
                  label={named(text.methods, value)}
                  description={named(text.methodHints, value)}
                />
              ))}
            </RadioList>
          )}
          {ofWorkload ? (
            <>
              <Text color="secondary">{text.workloadMethodLead}</Text>
              <TextInput
                label={text.principalServiceAccountLabel}
                description={text.principalServiceAccountHint}
                value={principal}
                onChange={(typed) => {
                  setPrincipal(typed);
                  setNotPrincipal(false);
                }}
                status={notPrincipal ? { type: "error", message: text.principalNotAnIdentifier } : undefined}
                autoComplete="off"
                autoCapitalize="none"
                hasSpellCheck={false}
                width="100%"
              />
            </>
          ) : null}
          {chosenMethod === "tls_client_auth" ? (
            <VStack gap={1}>
              <Text>{text.identityKindLabel}</Text>
              <SegmentedControl
                label={text.identityKindLabel}
                value={chosenIdentity}
                onChange={(value) => setChosenIdentity(value === "linkerd" || value === "subject" ? value : "spiffe")}
              >
                <SegmentedControlItem value="spiffe" label={text.spiffeIdLabel} />
                <SegmentedControlItem value="linkerd" label={text.linkerdIdentityLabel} />
                <SegmentedControlItem value="subject" label={text.subjectValueChoice} />
              </SegmentedControl>
            </VStack>
          ) : null}
          {identity === "subject" ? (
            <>
              <Selector
                label={text.subjectMemberLabel}
                value={member}
                onChange={(value) =>
                  setMember(TLS_SUBJECT_MEMBERS.find((each) => each === value) ?? "subject_dn")
                }
                options={TLS_SUBJECT_MEMBERS.map((each) => ({ value: each, label: named(text.subjectMembers, each) }))}
                width="100%"
              />
              <TextInput
                label={text.subjectValueLabel}
                description={text.subjectValueHint}
                value={subjectValue}
                onChange={setSubjectValue}
                autoComplete="off"
                autoCapitalize="none"
                hasSpellCheck={false}
                width="100%"
              />
            </>
          ) : null}
          {mayActAs ? (
            <TextInput
              label={text.principalServiceAccountLabel}
              description={text.principalOptionalHint}
              value={principal}
              onChange={(typed) => {
                setPrincipal(typed);
                setNotPrincipal(false);
              }}
              status={notPrincipal ? { type: "error", message: text.principalNotAnIdentifier } : undefined}
              autoComplete="off"
              autoCapitalize="none"
              hasSpellCheck={false}
              width="100%"
            />
          ) : null}
          {firstSecret ? (
            <TextInput
              label={text.firstSecretLifetimeLabel}
              description={text.secretLifetimeHint}
              value={secretDays}
              onChange={setSecretDays}
              status={daysRight ? undefined : { type: "error", message: text.secretLifetimeHint }}
              autoComplete="off"
              width="100%"
            />
          ) : null}
          {identity === "spiffe" ? (
            <TextInput
              label={text.spiffeIdLabel}
              description={text.spiffeIdHint}
              value={spiffeId}
              onChange={setSpiffeId}
              autoComplete="off"
              autoCapitalize="none"
              hasSpellCheck={false}
              width="100%"
            />
          ) : null}
          {identity === "linkerd" ? (
            <TextInput
              label={text.linkerdIdentityLabel}
              description={text.linkerdIdentityHint}
              value={linkerdIdentity}
              onChange={setLinkerdIdentity}
              autoComplete="off"
              autoCapitalize="none"
              hasSpellCheck={false}
              width="100%"
            />
          ) : null}
          <CheckboxList label={text.grantsLabel} value={chosenGrants} onChange={setGrants}>
            {offered.map((grant) => (
              <CheckboxListItem key={grant} value={grant} label={named(text.grants, grant)} />
            ))}
          </CheckboxList>
          {chosenGrants.includes(JWT_BEARER_GRANT) ? (
            <Text type="supporting" color="secondary">
              {text.jwtBearerGrantHint}
            </Text>
          ) : null}
          {ofWorkload ? null : (
            <>
              <TextArea
                label={text.redirectUrisLabel}
                description={text.redirectUrisHint}
                value={redirects}
                onChange={setRedirects}
                rows={3}
                width="100%"
              />
              <TextArea
                label={text.postLogoutRedirectUrisLabel}
                description={text.postLogoutRedirectUrisHint}
                value={afterLogout}
                onChange={setAfterLogout}
                rows={2}
                width="100%"
              />
              <TextInput
                label={text.frontchannelLogoutUriLabel}
                description={text.frontchannelLogoutUriHint}
                value={frontchannel}
                onChange={setFrontchannel}
                autoComplete="off"
                autoCapitalize="none"
                hasSpellCheck={false}
                width="100%"
              />
              {frontchannel.trim() === "" ? null : (
                <Switch
                  label={text.frontchannelLogoutSessionRequiredLabel}
                  value={frontchannelSession}
                  onChange={setFrontchannelSession}
                />
              )}
            </>
          )}
          <TextArea
            label={text.allowedOriginsLabel}
            description={text.allowedOriginsHint}
            value={origins}
            onChange={setOrigins}
            rows={2}
            width="100%"
          />
          <TextInput
            label={text.allowedScopesLabel}
            description={text.allowedScopesHint}
            value={scopes}
            onChange={setScopes}
            autoComplete="off"
            autoCapitalize="none"
            hasSpellCheck={false}
            width="100%"
          />
          {mayAskDetails ? (
            <DetailsTypesField
              choices={choices}
              offered={offeredTypes}
              chosen={detailsTypes}
              onChange={setDetailsTypes}
              text={text}
            />
          ) : null}
          {isPublic ? null : (
            <VStack gap={1}>
              <Text>{text.introspectionAlgorithmLabel}</Text>
              <SegmentedControl
                label={text.introspectionAlgorithmLabel}
                value={introspection}
                onChange={setIntrospection}
              >
                {INTROSPECTION_ALGORITHMS.map((algorithm) => (
                  <SegmentedControlItem key={algorithm} value={algorithm} label={algorithm} />
                ))}
              </SegmentedControl>
              <Text type="supporting" color="secondary">
                {text.introspectionAlgorithmHint}
              </Text>
            </VStack>
          )}
          {mayBind ? (
            <VStack gap={1}>
              <Switch label={text.certificateBoundLabel} value={bound} onChange={setBound} />
              <Text type="supporting" color="secondary">
                {text.certificateBoundHint}
              </Text>
            </VStack>
          ) : null}
          <VStack gap={1}>
            <Switch label={text.dpopBoundLabel} value={dpop} onChange={setDpop} />
            <Text type="supporting" color="secondary">
              {text.dpopBoundHint}
            </Text>
          </VStack>
          {mayPush ? (
            <VStack gap={1}>
              <Switch label={text.pushedRequestsLabel} value={pushed} onChange={setPushed} />
              <Text type="supporting" color="secondary">
                {text.pushedRequestsHint}
              </Text>
            </VStack>
          ) : null}
          {isPublic ? null : (
            <RadioList label={text.securityProfileLabel} value={profile} onChange={setProfile} size="sm">
              {SECURITY_PROFILES.map((value) => (
                <RadioListItem
                  key={value}
                  value={value}
                  label={named(text.securityProfiles, value)}
                  description={named(text.securityProfileHints, value)}
                />
              ))}
            </RadioList>
          )}
          {isPublic ? null : (
            <VStack gap={2}>
              <Text>{text.encryptionTitle}</Text>
              <Text type="supporting" color="secondary">
                {text.encryptionLead}
              </Text>
              {ENCRYPTED.map((what) => {
                const kind = named(text.encryptionKinds, what);
                const chosen = encryption[what];
                const algorithms = what === "request_object" ? REQUEST_OBJECT_ENCRYPTIONS : ANSWER_ENCRYPTIONS;
                return (
                  <HStack key={what} gap={2}>
                    <Selector
                      label={text.encryptionLabel(kind)}
                      value={chosen?.algorithm ?? NOT_ENCRYPTED}
                      onChange={(value) => chooseEncryption(what, value)}
                      options={[
                        { value: NOT_ENCRYPTED, label: text.notEncrypted },
                        ...algorithms.map((algorithm) => ({ value: algorithm, label: algorithm })),
                      ]}
                      width="50%"
                    />
                    {chosen === null ? null : (
                      <Selector
                        label={text.contentEncryptionLabel(kind)}
                        value={chosen.content}
                        onChange={(value) => chooseContent(what, value)}
                        options={CONTENT_ENCRYPTIONS.map((content) => ({ value: content, label: content }))}
                        width="50%"
                      />
                    )}
                  </HStack>
                );
              })}
            </VStack>
          )}
          <HStack gap={2} justify="end">
            <Button label={text.cancel} onClick={onClose} />
            <Button
              type="submit"
              variant="primary"
              label={current === null ? text.addClient : text.saveClient}
              isDisabled={!filled}
              isLoading={busy}
            />
          </HStack>
        </VStack>
      </form>
    </Dialog>
  );
}

/**
 * The types of authorization details a client may ask for, chosen among
 * the tenant's, which the form gathers from the lists of its resource
 * servers. See docs/architecture/admin-console.md, "Types of
 * authorization details".
 */
function DetailsTypesField({
  choices,
  offered,
  chosen,
  onChange,
  text,
}: {
  choices: Choices;
  offered: DetailsTypeChoice[];
  chosen: string[];
  onChange: (chosen: string[]) => void;
  text: Messages;
}) {
  if (choices.state === "loading") {
    return null;
  }
  if (choices.state === "failed") {
    return (
      <VStack gap={1}>
        <Text>{text.detailsTypesChoiceLabel}</Text>
        <Text type="supporting" color="secondary">
          {text.detailsTypesNotRead}
        </Text>
      </VStack>
    );
  }
  if (offered.length === 0) {
    return (
      <VStack gap={1}>
        <Text>{text.detailsTypesChoiceLabel}</Text>
        <Text type="supporting" color="secondary">
          {text.noDetailsTypesToChoose}
        </Text>
      </VStack>
    );
  }
  return (
    <CheckboxList
      label={text.detailsTypesChoiceLabel}
      description={text.detailsTypesChoiceHint}
      value={chosen}
      onChange={onChange}
    >
      {offered.map((choice) => (
        <CheckboxListItem
          key={choice.type}
          value={choice.type}
          label={choice.resourceServer === "" ? choice.name : text.detailsTypeChoice(choice.name, choice.resourceServer)}
          description={<span className="console-mono">{choice.type}</span>}
        />
      ))}
    </CheckboxList>
  );
}
