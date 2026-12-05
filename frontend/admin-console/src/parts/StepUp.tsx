import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { DialogHeader } from "@astryxdesign/core/Dialog";
import { Dialog } from "./Dialog";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { type FormEvent, useEffect, useState } from "react";
import { type Client, Failure, type StepUpAnswer } from "../client";
import { describe, type Messages } from "../messages";
import { askAuthenticator } from "../webauthn";

/** Why the person is asked to prove who they are again. */
export type StepUpReason = "idle" | "recent" | "key";

/** The reason a refusal of the console interface gives. */
export function reasonOf(failure: Failure | null): StepUpReason {
  if (failure?.code === "console.step_up_required") {
    return "recent";
  }
  return "idle";
}

interface StepUpProps {
  client: Client;
  text: Messages;
  reason: StepUpReason;
  /** Called once: `true` when the person proved who they are, `false` when they gave up. */
  onDone: (proven: boolean) => void;
  /** Signs out and goes to the sign-in page, for a person who cannot prove who they are here. */
  onSignOut: () => void;
}

/** What the dialog shows. */
type View =
  | { kind: "starting" }
  | { kind: "step"; step: string; rejectedWith: number | null }
  | { kind: "failed" }
  | { kind: "unreachable" }
  | { kind: "unknown" };

const RECOVERY = "recovery_code";

/**
 * The step-up the console runs in its own dialog, over the screen the
 * person is on: the password, the code of an authenticator application,
 * a security key or a passkey, or a recovery code, each submitted to the
 * interaction interface as the sign-in page would. See
 * docs/architecture/admin-console.md, "A step-up inside the console".
 */
export function StepUp({ client, text, reason, onDone, onSignOut }: StepUpProps) {
  const [view, setView] = useState<View>({ kind: "starting" });
  const [attempt, setAttempt] = useState(0);
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  function follow(answer: StepUpAnswer) {
    setValue("");
    switch (answer.status) {
      case "completed":
        onDone(true);
        return;
      case "failed":
        setView({ kind: "failed" });
        return;
      default: {
        const step = answer.step ?? "";
        const known = ["password", "totp", "webauthn", RECOVERY].includes(step);
        setView(
          known
            ? { kind: "step", step, rejectedWith: answer.status === "rejected" ? answer.attemptsLeft : null }
            : { kind: "unknown" },
        );
      }
    }
  }

  useEffect(() => {
    let current = true;
    client.startStepUp().then(
      (answer) => {
        if (current) {
          follow(answer);
        }
      },
      (thrown: unknown) => {
        if (!current) {
          return;
        }
        if (thrown instanceof Failure && thrown.code === "console.step_up_unreachable") {
          setView({ kind: "unreachable" });
        } else {
          setFailure(thrown instanceof Failure ? thrown : new Failure(null, 500));
          setView({ kind: "failed" });
        }
      },
    );
    return () => {
      current = false;
    };
    // `follow` only sets state: starting again is what `attempt` asks for.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [client, attempt]);

  async function submit(work: () => Promise<StepUpAnswer>) {
    if (busy) {
      return;
    }
    setBusy(true);
    setFailure(null);
    setNotice(null);
    try {
      follow(await work());
    } catch (thrown) {
      setFailure(thrown instanceof Failure ? thrown : new Failure(null, 500));
    } finally {
      setBusy(false);
    }
  }

  function onSubmit(event: FormEvent, step: string) {
    event.preventDefault();
    if (step === "password") {
      void submit(() => client.submitStepUp("password", { password: value }));
    } else if (step === "totp" || step === RECOVERY) {
      void submit(() => client.submitStepUp(step, { code: value.trim() }));
    }
  }

  async function askKey() {
    await submit(async () => {
      const options = await client.stepUpKeyOptions();
      const answer = await askAuthenticator(options);
      if (answer === null) {
        setNotice(text.keyNoAnswer);
        return { status: "pending", step: "webauthn", attemptsLeft: null };
      }
      return client.submitStepUp("webauthn", answer);
    });
  }

  function cancel() {
    void client.cancelStepUp().catch(() => undefined);
    onDone(false);
  }

  const lead =
    reason === "recent" ? text.stepUpRecent : reason === "key" ? text.stepUpKeyRequired : text.stepUpIdle;

  return (
    <Dialog onOpenChange={cancel} width={480} purpose="form">
      <DialogHeader title={text.stepUpTitle} subtitle={lead} />
      <VStack gap={4} padding={4}>
        {failure !== null ? <Banner status="error" title={describe(failure, text)} role="alert" /> : null}
        {notice !== null ? <Banner status="warning" title={notice} role="status" /> : null}
        {view.kind === "step" && view.rejectedWith !== null ? (
          <Banner status="error" title={text.stepUpRejected(view.rejectedWith)} role="alert" />
        ) : null}
        {view.kind === "starting" ? <Text>{text.loading}</Text> : null}
        {view.kind === "failed" ? (
          <>
            <Text>{text.stepUpFailed}</Text>
            <HStack gap={2} justify="end">
              <Button label={text.cancel} onClick={cancel} />
              <Button variant="primary" label={text.startAgain} onClick={() => {
                  setView({ kind: "starting" });
                  setFailure(null);
                  setAttempt((count) => count + 1);
                }} />
            </HStack>
          </>
        ) : null}
        {view.kind === "unreachable" || view.kind === "unknown" ? (
          <>
            <Text>{view.kind === "unreachable" ? text.stepUpUnreachable : text.stepUpUnknownStep}</Text>
            <HStack gap={2} justify="end">
              <Button label={text.cancel} onClick={cancel} />
              <Button variant="primary" label={text.signOutAndIn} onClick={onSignOut} />
            </HStack>
          </>
        ) : null}
        {view.kind === "step" && view.step === "webauthn" ? (
          <>
            <HStack gap={2} justify="end">
              <Button label={text.useRecoveryCode} onClick={() => setView({ kind: "step", step: RECOVERY, rejectedWith: null })} />
              <Button variant="primary" label={text.useKey} isLoading={busy} onClick={() => void askKey()} />
            </HStack>
            <HStack gap={2} justify="end">
              <Button label={text.cancel} onClick={cancel} />
            </HStack>
          </>
        ) : null}
        {view.kind === "step" && view.step !== "webauthn" ? (
          <form noValidate onSubmit={(event) => onSubmit(event, view.step)}>
            <VStack gap={4}>
              <TextInput
                key={view.step}
                type={view.step === "password" ? "password" : "text"}
                label={
                  view.step === "password"
                    ? text.stepUpPassword
                    : view.step === "totp"
                      ? text.stepUpCode
                      : text.stepUpRecoveryCode
                }
                value={value}
                onChange={setValue}
                autoComplete={view.step === "password" ? "current-password" : "one-time-code"}
                autoCapitalize="none"
                hasSpellCheck={false}
                hasAutoFocus
                width="100%"
              />
              <HStack gap={2} justify="end">
                {view.step === "totp" ? (
                  <Button label={text.useRecoveryCode} onClick={() => setView({ kind: "step", step: RECOVERY, rejectedWith: null })} />
                ) : null}
                <Button label={text.cancel} onClick={cancel} />
                <Button
                  variant="primary"
                  type="submit"
                  label={text.continueStepUp}
                  isDisabled={value.trim() === ""}
                  isLoading={busy}
                />
              </HStack>
            </VStack>
          </form>
        ) : null}
      </VStack>
    </Dialog>
  );
}
