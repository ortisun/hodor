import { Banner } from "@astryxdesign/core/Banner";
import { VStack } from "@astryxdesign/core/VStack";
import { type FormEvent, useEffect, useMemo, useState } from "react";
import { deviceSignInPath } from "../address";
import type { Failure, WaitingDevice } from "../client";
import { describe } from "../messages";
import { Details } from "../parts/Details";
import { Field } from "../parts/Field";
import { Form } from "../parts/Form";
import { Frame } from "../parts/Frame";
import { Notice } from "../parts/Notice";
import { Action, Submit } from "../parts/Submit";
import { Words } from "../parts/Words";
import { type DeviceMessages, deviceMessagesFor } from "./device-messages";
import { asFailure, type PageProps, wordsFor } from "./shared";

/** Where a code from the page's address waits while the person signs in: this tab alone. */
export const KEPT_CODE_KEY = "hodor.device.user_code";

/** The browser's session storage, or nothing when it refuses to give it. */
function tabStorage(): Storage | null {
  try {
    return window.sessionStorage;
  } catch {
    return null;
  }
}

function keep(code: string | null) {
  const storage = tabStorage();
  if (storage === null) {
    return;
  }
  try {
    if (code === null) {
      storage.removeItem(KEPT_CODE_KEY);
    } else {
      storage.setItem(KEPT_CODE_KEY, code);
    }
  } catch {
    // A full or refused storage only means the code is typed again.
  }
}

function kept(): string | null {
  try {
    return tabStorage()?.getItem(KEPT_CODE_KEY) ?? null;
  } catch {
    return null;
  }
}

/** The page's own words for a failure: a code that names nothing, too many codes, or anything else. */
function problemOf(failure: Failure, words: DeviceMessages, describeOther: (failure: Failure) => string): string {
  if (failure.code === "oauth.user_code_unknown") {
    return words.codeUnknown;
  }
  if (failure.code === "request.too_many_requests") {
    return words.tooMany(failure.retryAfterSeconds);
  }
  return describeOther(failure);
}

type View =
  | { kind: "loading" }
  | { kind: "typing" }
  | { kind: "asking"; waiting: WaitingDevice }
  | { kind: "answered"; status: "approved" | "denied" };

export interface DevicePageProps extends PageProps {
  /** The code the page's address carried, from the device's `verification_uri_complete`. */
  userCode: string | null;
}

/**
 * Where a person types the code a device without a keyboard shows, sees
 * what it is for, and allows or denies it. A code in the address is only
 * filled in: nothing is answered until a button is pressed.
 */
export function DevicePage({ tenant, base, client, text, leave, userCode }: DevicePageProps) {
  const words = useMemo(() => deviceMessagesFor(text.locale), [text.locale]);
  const [view, setView] = useState<View>({ kind: "loading" });
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);
  const [empty, setEmpty] = useState(false);

  useEffect(() => {
    let current = true;
    client.session().then(
      (found) => {
        if (!current) {
          return;
        }
        if (found === null) {
          // Kept for this tab while the person signs in, and filled in on
          // the way back.
          if (userCode !== null) {
            keep(userCode);
          }
          leave(deviceSignInPath(base));
          return;
        }
        const filled = userCode ?? kept();
        keep(null);
        setCode(filled ?? "");
        setView({ kind: "typing" });
      },
      (thrown: unknown) => {
        if (current) {
          setFailure(asFailure(thrown));
          setView({ kind: "typing" });
        }
      },
    );
    return () => {
      current = false;
    };
  }, [base, client, leave, userCode]);

  async function lookUp(event: FormEvent) {
    event.preventDefault();
    if (busy) {
      return;
    }
    if (code.trim() === "") {
      setEmpty(true);
      return;
    }
    setEmpty(false);
    setBusy(true);
    setFailure(null);
    try {
      setView({ kind: "asking", waiting: await client.lookUpDevice(code) });
    } catch (thrown) {
      setFailure(asFailure(thrown));
    }
    setBusy(false);
  }

  async function answer(waiting: WaitingDevice, decision: "allow" | "deny") {
    if (busy) {
      return;
    }
    setBusy(true);
    setFailure(null);
    try {
      const status = await client.answerDevice(waiting.userCode, decision);
      setCode("");
      setView({ kind: "answered", status });
    } catch (thrown) {
      const failed = asFailure(thrown);
      setFailure(failed);
      if (failed.code === "oauth.user_code_unknown") {
        // Answered or expired in the meantime: the field again.
        setView({ kind: "typing" });
      }
    }
    setBusy(false);
  }

  const notice =
    failure === null ? null : (
      <Notice kind="danger">{problemOf(failure, words, (other) => describe(other, text))}</Notice>
    );

  if (view.kind === "loading") {
    return (
      <Frame tenant={tenant} title={text.loading} text={text}>
        {notice}
      </Frame>
    );
  }

  if (view.kind === "asking") {
    const { waiting } = view;
    return (
      <Frame tenant={tenant} title={words.wantsToSignIn(waiting.application)} text={text}>
        {notice}
        <Banner status="warning" title={words.warning(waiting.userCode)} role="status" />
        <Words>{words.askedLead}</Words>
        {waiting.scopes.length === 0 && !waiting.offlineAccess ? null : (
          <ul className="auth-consent-scopes">
            {waiting.scopes.map((scope) => (
              <li key={scope.scope}>{wordsFor(scope, text)}</li>
            ))}
            {waiting.offlineAccess ? <li>{text.consentOffline}</li> : null}
          </ul>
        )}
        <Details details={waiting.authorizationDetails} text={text} />
        <VStack gap={3}>
          <Action
            label={busy ? text.working : words.allow}
            variant="primary"
            busy={busy}
            onClick={() => void answer(waiting, "allow")}
          />
          <Action label={words.deny} onClick={() => void answer(waiting, "deny")} />
        </VStack>
      </Frame>
    );
  }

  return (
    <Frame tenant={tenant} title={words.title} text={text}>
      {view.kind === "answered" ? (
        <Notice kind={view.status === "approved" ? "success" : "info"}>
          {view.status === "approved" ? words.approved : words.denied}
        </Notice>
      ) : null}
      {notice}
      <Words>{view.kind === "answered" ? words.anotherCode : words.lead}</Words>
      <Form onSubmit={(event) => void lookUp(event)}>
        <Field
          label={words.codeLabel}
          hint={words.codeHint}
          error={empty ? words.codeEmpty : null}
          name="user_code"
          autoComplete="one-time-code"
          autoFocus
          verbatim
          value={code}
          onChange={setCode}
        />
        <Submit label={words.continueLabel} busy={busy} text={text} />
      </Form>
    </Frame>
  );
}
