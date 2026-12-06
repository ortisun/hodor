import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { type FormEvent, useEffect, useState } from "react";
import { type Enrollment, type Factors, Failure, type Key } from "../client";
import { describe, fieldProblem, type FieldProblem, phoneProblem } from "../messages";
import { Field, PasswordField } from "../parts/Field";
import { Form } from "../parts/Form";
import { Frame } from "../parts/Frame";
import { Notice } from "../parts/Notice";
import { QrCode } from "../parts/QrCode";
import { Action, Submit } from "../parts/Submit";
import { PageLink, Ways, Words } from "../parts/Words";
import { askToCreate, webAuthnAvailable } from "../webauthn";
import { asFailure, grouped, type PageProps } from "./shared";

interface SecurityPageProps extends PageProps {
  /** Sends the person to sign in again and come back here. */
  reauthenticate: () => void;
}

/** What the page shows besides the overview. */
type View =
  | { kind: "overview" }
  | { kind: "setting-up"; enrollment: Enrollment }
  | { kind: "setting-up-hotp"; enrollment: Enrollment }
  | { kind: "resynchronizing" }
  /** The number field, with the warning before a number is added. */
  | { kind: "adding-phone" }
  /** A code was texted to `number`; the person types it. */
  | { kind: "confirming-phone"; number: string }
  | { kind: "codes"; codes: string[] }
  | { kind: "removing"; what: "application" | "hotp" | "phone" | Key }
  | { kind: "generating" }
  | { kind: "renaming"; key: Key };

/** Whether changes are allowed now, by the time the server gave. */
function recent(factors: Factors): boolean {
  return factors.recentSignInUntil !== null && Date.parse(factors.recentSignInUntil) > Date.now();
}

/** How many second factors the person has: the application, the token, a phone number that counts, and the keys. */
function secondFactors(factors: Factors): number {
  return (
    (factors.authenticatorApplication?.inUse === true ? 1 : 0) +
    (factors.hotp?.inUse === true ? 1 : 0) +
    (factors.phoneNumber?.secondFactor === true ? 1 : 0) +
    factors.keys.length
  );
}

/** The digits of the end of a number, as the server writes it, such as `••78`. */
function ending(hint: string): string {
  return hint.replace(/\D/g, "");
}

/**
 * The person's password and second factors: their authenticator
 * application, security keys and passkeys, and recovery codes. The server
 * decides every rule; a change of factors it refuses for want of a recent
 * sign-in sends the person to sign in again. A change of password asks for
 * the current one instead.
 */
export function SecurityPage({ tenant, client, text, go, path, reauthenticate }: SecurityPageProps) {
  const [factors, setFactors] = useState<Factors | null>(null);
  const [view, setView] = useState<View>({ kind: "overview" });
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);
  const [done, setDone] = useState(false);
  const [code, setCode] = useState("");
  /** The second of two codes of an HOTP token, to bring it back in step. */
  const [nextCode, setNextCode] = useState("");
  const [phoneNumber, setPhoneNumber] = useState("");
  /** What is wrong with the number typed, said next to its field. */
  const [numberProblem, setNumberProblem] = useState<string | null>(null);
  /** The tenant refused phone numbers: the card is not shown again. */
  const [phoneRefused, setPhoneRefused] = useState(false);
  /** Something said in place of "done", once a change succeeded. */
  const [doneWords, setDoneWords] = useState<string | null>(null);
  const [keyName, setKeyName] = useState("");
  const [newName, setNewName] = useState("");
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [passwordProblem, setPasswordProblem] = useState<FieldProblem | null>(null);
  const [passwordChanged, setPasswordChanged] = useState(false);

  useEffect(() => {
    let current = true;
    // The session hands the client its CSRF token.
    client
      .session()
      .then(async (found) => {
        if (found === null) {
          go("sign-in");
          return;
        }
        const read = await client.factors();
        if (current) {
          setFactors(read);
        }
      })
      .catch((thrown: unknown) => {
        if (current) {
          setFailure(asFailure(thrown));
        }
      });
    return () => {
      current = false;
    };
  }, [client, go]);

  /** Runs a change; whatever it answers, the factors are read again. */
  async function change(action: () => Promise<View | null>) {
    if (busy) {
      return;
    }
    setBusy(true);
    setFailure(null);
    setDone(false);
    setDoneWords(null);
    try {
      const next = await action();
      if (next !== null) {
        setView(next);
        setDone(next.kind === "overview");
      }
      setFactors(await client.factors());
    } catch (thrown) {
      const failed = asFailure(thrown);
      // A refused removal shows the factors again with the reason; a code
      // or a name that was refused keeps its form, to be corrected.
      setView((before) => (before.kind === "removing" || before.kind === "generating" ? { kind: "overview" } : before));
      if (failed.code === "authentication.recent_sign_in_required") {
        setView({ kind: "overview" });
        setFactors(await client.factors().catch(() => factors));
      }
      if (failed.code === "authentication.method_not_offered") {
        // The tenant does not use phone numbers: the card goes.
        setPhoneRefused(true);
        setView({ kind: "overview" });
        setFailure(failed);
        return;
      }
      const aboutNumber = phoneProblem(failed, text);
      if (aboutNumber !== null) {
        setNumberProblem(aboutNumber);
        return;
      }
      if (failed.code === "authentication.phone_verification_not_found") {
        // Nothing waits any more: the number is asked again.
        setView({ kind: "adding-phone" });
      }
      setFailure(failed);
    } finally {
      setBusy(false);
    }
  }

  async function changePassword(event: FormEvent) {
    event.preventDefault();
    if (busy) {
      return;
    }
    setBusy(true);
    setFailure(null);
    setDone(false);
    setPasswordProblem(null);
    setPasswordChanged(false);
    try {
      await client.changePassword(currentPassword, newPassword);
      setCurrentPassword("");
      setNewPassword("");
      setPasswordChanged(true);
    } catch (thrown) {
      const failed = asFailure(thrown);
      const about = fieldProblem(failed, text);
      if (about?.field === "currentPassword" || about?.field === "password") {
        setPasswordProblem(about);
      } else if (failed.status === 401) {
        go("sign-in");
      } else {
        setFailure(failed);
      }
    } finally {
      setBusy(false);
    }
  }

  const shownCodes = (codes: string[] | null): View => (codes === null ? { kind: "overview" } : { kind: "codes", codes });

  function confirmApplication(event: FormEvent) {
    event.preventDefault();
    void change(async () => {
      const codes = await client.confirmAuthenticatorApplication(code.replace(/\s/g, ""));
      setCode("");
      return shownCodes(codes);
    });
  }

  function confirmHotp(event: FormEvent) {
    event.preventDefault();
    void change(async () => {
      const codes = await client.confirmHotp(code.replace(/\s/g, ""));
      setCode("");
      return shownCodes(codes);
    });
  }

  function resynchronize(event: FormEvent) {
    event.preventDefault();
    void change(async () => {
      await client.resynchronizeHotp(code.replace(/\s/g, ""), nextCode.replace(/\s/g, ""));
      setCode("");
      setNextCode("");
      setDoneWords(text.hotpResynchronized);
      return { kind: "overview" };
    });
  }

  /** Texts a code to the number typed. Asking again replaces the code. */
  function askPhoneCode(number: string) {
    setNumberProblem(null);
    void change(async () => {
      await client.askToAddPhoneNumber(number.trim(), text.locale);
      setCode("");
      return { kind: "confirming-phone", number: number.trim() };
    });
  }

  function confirmPhone(event: FormEvent) {
    event.preventDefault();
    void change(async () => {
      const added = await client.confirmPhoneNumber(code.replace(/\s/g, ""));
      setCode("");
      setPhoneNumber("");
      return shownCodes(added.recoveryCodes);
    });
  }

  function addKey(passkey: boolean) {
    void change(async () => {
      const begun = await client.beginKey(passkey);
      const registration = await askToCreate(begun.publicKey);
      if (registration === null) {
        setFailure(new Failure("credential.webauthn_registration_refused", 422));
        return null;
      }
      const name = keyName.trim() === "" ? (passkey ? text.defaultPasskeyName : text.defaultKeyName) : keyName;
      const codes = await client.finishKey(begun.registrationId, registration, name);
      setKeyName("");
      return shownCodes(codes);
    });
  }

  function rename(event: FormEvent, key: Key) {
    event.preventDefault();
    void change(async () => {
      await client.renameKey(key.id, newName);
      return { kind: "overview" };
    });
  }

  const title =
    view.kind === "codes"
      ? text.codesTitle
      : view.kind === "setting-up"
        ? text.setUpApplication
        : view.kind === "setting-up-hotp"
          ? text.setUpHotp
          : view.kind === "resynchronizing"
            ? text.resynchronizeHotp
            : view.kind === "adding-phone" || view.kind === "confirming-phone"
              ? text.addPhoneNumber
              : text.securityTitle;

  if (factors === null) {
    return (
      <Frame tenant={tenant} title={failure === null ? text.loading : text.securityTitle} text={text}>
        {failure !== null ? <Notice kind="danger">{describe(failure, text)}</Notice> : null}
      </Frame>
    );
  }

  const allowed = recent(factors);
  const lastFactor = secondFactors(factors) === 1;
  // Shown when the tenant says it uses phone numbers, or when the person has one; when the server does not say,
  // until the tenant refuses.
  const showsPhone =
    !phoneRefused &&
    (factors.phoneNumber !== null || factors.phoneNumbersOffered === true || factors.phoneNumbersOffered === null);
  const removedName = (what: "application" | "hotp" | "phone" | Key) =>
    what === "application"
      ? text.theApplication
      : what === "hotp"
        ? text.theHotpToken
        : what === "phone"
          ? text.thePhoneNumber
          : what.name;

  return (
    <Frame tenant={tenant} title={title} text={text}>
      {failure !== null ? <Notice kind="danger">{describe(failure, text)}</Notice> : null}
      {done && failure === null ? <Notice kind="success">{doneWords ?? text.changed}</Notice> : null}

      {view.kind === "codes" ? (
        <VStack gap={4}>
          <Words>{text.codesLead}</Words>
          <ul className="auth-codes" aria-label={text.codesTitle}>
            {view.codes.map((one) => (
              <li key={one}>
                <Text className="auth-code">{one}</Text>
              </li>
            ))}
          </ul>
          <Action
            variant="primary"
            label={text.codesKept}
            onClick={() => {
              setView({ kind: "overview" });
              setDone(true);
            }}
          />
        </VStack>
      ) : null}

      {view.kind === "setting-up" ? (
        <Form onSubmit={confirmApplication}>
          <Words>{text.setUpLead}</Words>
          <QrCode value={view.enrollment.uri} label={text.qrLabel} />
          <VStack gap={1}>
            <Text as="p" type="supporting" color="secondary">
              {text.secretLabel}
            </Text>
            <Text as="p" className="auth-code">
              {grouped(view.enrollment.secret)}
            </Text>
          </VStack>
          <Field
            label={text.totpLabel}
            hint={text.totpHint}
            name="code"
            autoComplete="one-time-code"
            inputMode="numeric"
            value={code}
            onChange={setCode}
          />
          <Submit label={text.confirmApplication} busy={busy} text={text} />
          <Action
            variant="ghost"
            label={text.cancel}
            onClick={() => {
              setCode("");
              setView({ kind: "overview" });
            }}
          />
        </Form>
      ) : null}

      {view.kind === "setting-up-hotp" ? (
        <Form onSubmit={confirmHotp}>
          <Words>{text.hotpSetUpLead}</Words>
          <QrCode value={view.enrollment.uri} label={text.hotpQrLabel} />
          <VStack gap={1}>
            <Text as="p" type="supporting" color="secondary">
              {text.secretLabel}
            </Text>
            <Text as="p" className="auth-code">
              {grouped(view.enrollment.secret)}
            </Text>
          </VStack>
          <Field
            label={text.hotpLabel}
            hint={text.hotpHint}
            name="code"
            autoComplete="one-time-code"
            inputMode="numeric"
            value={code}
            onChange={setCode}
          />
          <Submit label={text.confirmApplication} busy={busy} text={text} />
          <Action
            variant="ghost"
            label={text.cancel}
            onClick={() => {
              setCode("");
              setView({ kind: "overview" });
            }}
          />
        </Form>
      ) : null}

      {view.kind === "resynchronizing" ? (
        <Form onSubmit={resynchronize}>
          <Words>{text.hotpResynchronizeLead}</Words>
          <Field
            label={text.hotpFirstCodeLabel}
            name="code"
            autoComplete="one-time-code"
            inputMode="numeric"
            autoFocus
            value={code}
            onChange={setCode}
          />
          <Field
            label={text.hotpNextCodeLabel}
            name="next-code"
            autoComplete="off"
            inputMode="numeric"
            value={nextCode}
            onChange={setNextCode}
          />
          <Submit label={text.resynchronizeHotp} busy={busy} text={text} />
          <Action
            variant="ghost"
            label={text.cancel}
            onClick={() => {
              setCode("");
              setNextCode("");
              setView({ kind: "overview" });
            }}
          />
        </Form>
      ) : null}

      {view.kind === "adding-phone" ? (
        <Form
          onSubmit={(event) => {
            event.preventDefault();
            askPhoneCode(phoneNumber);
          }}
        >
          <Notice kind="warning">{text.phoneWarning}</Notice>
          <Field
            label={text.phoneNumberLabel}
            hint={text.phoneNumberHint}
            name="phone-number"
            type="tel"
            autoComplete="tel"
            autoFocus
            verbatim
            value={phoneNumber}
            error={numberProblem}
            onChange={setPhoneNumber}
          />
          <Submit label={text.textCodeToNumber} busy={busy} text={text} />
          <Action
            variant="ghost"
            label={text.cancel}
            onClick={() => {
              setNumberProblem(null);
              setView({ kind: "overview" });
            }}
          />
        </Form>
      ) : null}

      {view.kind === "confirming-phone" ? (
        <Form onSubmit={confirmPhone}>
          <Notice kind="info">{text.phoneCodeSent}</Notice>
          <Field
            label={text.textMessageCodeLabel}
            hint={text.textMessageCodeHint}
            name="code"
            autoComplete="one-time-code"
            inputMode="numeric"
            autoFocus
            verbatim
            value={code}
            onChange={setCode}
          />
          <Submit label={text.confirmPhoneNumber} busy={busy} text={text} />
          <Action variant="ghost" label={text.sendAnotherCode} busy={busy} onClick={() => askPhoneCode(view.number)} />
          <Action
            variant="ghost"
            label={text.useAnotherNumber}
            onClick={() => {
              setCode("");
              setView({ kind: "adding-phone" });
            }}
          />
        </Form>
      ) : null}

      {view.kind === "removing" || view.kind === "generating" ? (
        <VStack gap={4}>
          <Heading level={2}>
            {view.kind === "generating"
              ? text.generateCodes
              : text.removeTitle(removedName(view.what))}
          </Heading>
          <Words>{view.kind === "generating" ? text.generateCodesLead : text.removeLead}</Words>
          {view.kind === "removing" && lastFactor ? <Words>{text.removeLastLead}</Words> : null}
          <HStack gap={2} wrap="wrap">
            <Action label={text.keepIt} variant="primary" onClick={() => setView({ kind: "overview" })} />
            <Action
              label={view.kind === "generating" ? text.generateCodes : text.removeKey(removedName(view.what))}
              busy={busy}
              onClick={() =>
                void change(async () => {
                  if (view.kind === "generating") {
                    return shownCodes(await client.generateRecoveryCodes());
                  }
                  if (view.what === "application") {
                    await client.removeAuthenticatorApplication();
                  } else if (view.what === "hotp") {
                    await client.removeHotp();
                  } else if (view.what === "phone") {
                    await client.removePhoneNumber();
                  } else {
                    await client.removeKey(view.what.id);
                  }
                  return { kind: "overview" };
                })
              }
            />
          </HStack>
        </VStack>
      ) : null}

      {view.kind === "overview" || view.kind === "renaming" ? (
        <VStack gap={5}>
          {!allowed ? (
            <VStack gap={3}>
              <Notice kind="info">{text.signInAgainLead}</Notice>
              <Action variant="primary" label={text.signInAgain} onClick={reauthenticate} />
            </VStack>
          ) : null}

          {factors.authenticatorApplication !== null ? (
            <VStack as="section" gap={3}>
              <Heading level={2}>{text.applicationHeading}</Heading>
              <Words>{factors.authenticatorApplication.inUse ? text.applicationInUse : text.applicationNotInUse}</Words>
              {allowed ? (
                <VStack gap={2}>
                  <Action
                    label={factors.authenticatorApplication.inUse ? text.replaceApplication : text.setUpApplication}
                    busy={busy}
                    onClick={() =>
                      void change(async () => ({
                        kind: "setting-up",
                        enrollment: await client.beginAuthenticatorApplication(),
                      }))
                    }
                  />
                  {factors.authenticatorApplication.inUse ? (
                    <Action
                      variant="ghost"
                      label={text.removeApplication}
                      onClick={() => setView({ kind: "removing", what: "application" })}
                    />
                  ) : null}
                </VStack>
              ) : null}
            </VStack>
          ) : null}

          {factors.hotp !== null ? (
            <VStack as="section" gap={3}>
              <Heading level={2}>{text.hotpHeading}</Heading>
              <Words>{factors.hotp.inUse ? text.hotpInUse : text.hotpNotInUse}</Words>
              {allowed ? (
                <VStack gap={2}>
                  <Action
                    label={factors.hotp.inUse ? text.replaceHotp : text.setUpHotp}
                    busy={busy}
                    onClick={() =>
                      void change(async () => ({ kind: "setting-up-hotp", enrollment: await client.beginHotp() }))
                    }
                  />
                  {factors.hotp.inUse ? (
                    <>
                      <Action
                        variant="ghost"
                        label={text.resynchronizeHotp}
                        onClick={() => {
                          setCode("");
                          setNextCode("");
                          setView({ kind: "resynchronizing" });
                        }}
                      />
                      <Action
                        variant="ghost"
                        label={text.removeHotp}
                        onClick={() => setView({ kind: "removing", what: "hotp" })}
                      />
                    </>
                  ) : null}
                </VStack>
              ) : null}
            </VStack>
          ) : null}

          {showsPhone ? (
            <VStack as="section" gap={3}>
              <Heading level={2}>{text.phoneHeading}</Heading>
              {factors.phoneNumber === null ? (
                <Words>{text.phoneNone}</Words>
              ) : (
                <Words>
                  {text.phoneEnding(ending(factors.phoneNumber.hint))}{" "}
                  {factors.phoneNumber.secondFactor ? text.phoneCountsAsSecondFactor : text.phoneSignsInOnly}
                </Words>
              )}
              {allowed ? (
                <VStack gap={2}>
                  <Action
                    label={factors.phoneNumber === null ? text.addPhoneNumber : text.replacePhoneNumber}
                    onClick={() => {
                      setFailure(null);
                      setNumberProblem(null);
                      setView({ kind: "adding-phone" });
                    }}
                  />
                  {factors.phoneNumber !== null ? (
                    <Action
                      variant="ghost"
                      label={text.removePhoneNumber}
                      onClick={() => setView({ kind: "removing", what: "phone" })}
                    />
                  ) : null}
                </VStack>
              ) : null}
            </VStack>
          ) : null}

          <VStack as="section" gap={3}>
            <Heading level={2}>{text.keysHeading}</Heading>
            {factors.keys.length === 0 ? <Words>{text.noKeys}</Words> : null}
            {factors.keys.length > 0 ? (
              <VStack as="ul" gap={3} className="auth-keys">
                {factors.keys.map((key) => (
                  <li key={key.id}>
                    <VStack gap={1}>
                      <Text as="p" weight="semibold">
                        {key.name}
                      </Text>
                      <Text as="p" type="supporting" color="secondary">
                        {key.passkey ? text.keyKindPasskey : text.keyKindSecurityKey}.{" "}
                        {text.keyAdded(when(key.createdAt, text.locale))}{" "}
                        {key.lastUsedAt === null ? text.keyNeverUsed : text.keyLastUsed(when(key.lastUsedAt, text.locale))}
                      </Text>
                      {view.kind === "renaming" && view.key.id === key.id ? (
                        <Form onSubmit={(event) => rename(event, key)}>
                          <Field
                            label={text.keyNameLabel}
                            name="name"
                            autoComplete="off"
                            autoFocus
                            value={newName}
                            onChange={setNewName}
                          />
                          <Submit label={text.save} busy={busy} text={text} />
                          <Action variant="ghost" label={text.cancel} onClick={() => setView({ kind: "overview" })} />
                        </Form>
                      ) : allowed ? (
                        <HStack gap={2} wrap="wrap">
                          <Action
                            variant="ghost"
                            label={text.renameKey(key.name)}
                            onClick={() => {
                              setNewName(key.name);
                              setView({ kind: "renaming", key });
                            }}
                          />
                          <Action
                            variant="ghost"
                            label={text.removeKey(key.name)}
                            onClick={() => setView({ kind: "removing", what: key })}
                          />
                        </HStack>
                      ) : null}
                    </VStack>
                  </li>
                ))}
              </VStack>
            ) : null}
            {allowed && webAuthnAvailable() ? (
              <VStack gap={2}>
                <Field
                  label={text.keyNameLabel}
                  hint={text.keyNameHint}
                  name="key-name"
                  autoComplete="off"
                  value={keyName}
                  onChange={setKeyName}
                />
                <Action label={text.addSecurityKey} busy={busy} onClick={() => addKey(false)} />
                <Action label={text.addPasskey} busy={busy} onClick={() => addKey(true)} />
              </VStack>
            ) : null}
            {allowed && !webAuthnAvailable() ? <Words quiet>{text.securityKeyUnavailable}</Words> : null}
          </VStack>

          <VStack as="section" gap={3}>
            <Heading level={2}>{text.recoveryHeading}</Heading>
            <Words>
              {factors.recoveryCodesRemaining > 0
                ? text.recoveryRemaining(factors.recoveryCodesRemaining)
                : text.recoveryNone}
            </Words>
            {allowed && secondFactors(factors) > 0 ? (
              <Action label={text.generateCodes} onClick={() => setView({ kind: "generating" })} />
            ) : null}
          </VStack>

          <VStack as="section" gap={3}>
            <Heading level={2}>{text.passwordHeading}</Heading>
            {passwordChanged ? <Notice kind="success">{text.passwordChangedHere}</Notice> : null}
            <Words quiet>{text.passwordLead}</Words>
            <Form onSubmit={(event) => void changePassword(event)}>
              <PasswordField
                text={text}
                label={text.currentPasswordLabel}
                name="current-password"
                autoComplete="current-password"
                value={currentPassword}
                error={passwordProblem?.field === "currentPassword" ? passwordProblem.message : null}
                onChange={setCurrentPassword}
              />
              <PasswordField
                text={text}
                label={text.newPasswordLabel}
                hint={text.newPasswordHint}
                name="new-password"
                autoComplete="new-password"
                value={newPassword}
                error={passwordProblem?.field === "password" ? passwordProblem.message : null}
                onChange={setNewPassword}
              />
              <Submit label={text.changePassword} busy={busy} text={text} />
            </Form>
          </VStack>

          <Ways>
            <li>
              <PageLink href={path("account")}>{text.backToAccount}</PageLink>
            </li>
          </Ways>
        </VStack>
      ) : null}
    </Frame>
  );
}

function when(moment: string, locale: string): string {
  return new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" }).format(new Date(moment));
}
