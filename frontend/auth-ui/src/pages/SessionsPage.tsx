import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useState } from "react";
import type { NoticeName } from "../address";
import type { Failure, ListedSession, SignedInApplication } from "../client";
import { deviceOf } from "../device";
import { describe, type Messages } from "../messages";
import { Frame } from "../parts/Frame";
import { Notice } from "../parts/Notice";
import { Action } from "../parts/Submit";
import { PageLink, Ways, Words } from "../parts/Words";
import { asFailure, type PageProps } from "./shared";

interface SessionsPageProps extends PageProps {
  /** Something the page before had to say: that an application was signed out. */
  notice: NoticeName | null;
}

/** What the page last did, to say so. */
type Done =
  | { kind: "signed-out"; application: string }
  | { kind: "ended" }
  | { kind: "others-ended"; count: number }
  | { kind: "gone" };

/** The codes that mean "it was no longer there": the list is read again. */
const GONE = ["session.not_found", "oauth.application_not_signed_in"];

/**
 * The person's sessions, each with its device, address and times and the
 * applications signed in with it. The person signs one application out of
 * one session, ends another session, or ends every other session. This
 * browser's own session is ended by signing out, on the account page.
 */
export function SessionsPage({ tenant, base, client, text, go, leave, path, notice }: SessionsPageProps) {
  const [sessions, setSessions] = useState<ListedSession[] | null>(null);
  const [done, setDone] = useState<Done | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);

  const read = useCallback(async () => {
    setSessions(await client.sessions());
  }, [client]);

  useEffect(() => {
    let current = true;
    const load = async (): Promise<ListedSession[] | null> => {
      // Asking who is signed in also gives the token the changes need.
      if ((await client.session()) === null) {
        return null;
      }
      return client.sessions();
    };
    load().then(
      (found) => {
        if (!current) {
          return;
        }
        if (found === null) {
          go("sign-in");
        } else {
          setSessions(found);
        }
      },
      (thrown: unknown) => {
        if (current) {
          setFailure(asFailure(thrown));
        }
      },
    );
    return () => {
      current = false;
    };
  }, [client, go]);

  /** Runs a change, then reads the list again; a session or an application gone meanwhile is said so. */
  async function change(act: () => Promise<Done | "left">) {
    if (busy) {
      return;
    }
    setBusy(true);
    setFailure(null);
    setDone(null);
    try {
      const result = await act();
      if (result === "left") {
        return;
      }
      setDone(result);
      await read();
    } catch (thrown) {
      const failed = asFailure(thrown);
      if (failed.status === 401) {
        go("sign-in");
        return;
      }
      if (failed.code !== null && GONE.includes(failed.code)) {
        setDone({ kind: "gone" });
        await read().catch((again: unknown) => setFailure(asFailure(again)));
      } else {
        setFailure(failed);
      }
    } finally {
      setBusy(false);
    }
  }

  function signOutOf(session: ListedSession, application: SignedInApplication) {
    void change(async () => {
      await client.signApplicationOut(session.sessionId, application.clientId);
      if (session.current) {
        // The server kept a frame for the application when it has a
        // front-channel logout address: this browser loads it, then
        // comes back here.
        const frames = await client.signedOutFrames().catch((): string[] => []);
        if (frames.length > 0) {
          leave(`${base}/account/signed-out?continue=sessions`);
          return "left";
        }
      }
      return { kind: "signed-out", application: application.application };
    });
  }

  function end(session: ListedSession) {
    void change(async () => {
      await client.endSession(session.sessionId);
      return { kind: "ended" };
    });
  }

  function endOthers() {
    void change(async () => ({ kind: "others-ended", count: await client.endOtherSessions() }));
  }

  const told = notice === "application-signed-out" && done === null ? text.noticeApplicationSignedOut : null;
  const others = sessions?.filter((session) => !session.current).length ?? 0;

  return (
    <Frame tenant={tenant} title={sessions === null ? text.loading : text.sessionsTitle} text={text}>
      {failure !== null ? <Notice kind="danger">{describe(failure, text)}</Notice> : null}
      {told !== null ? <Notice kind="success">{told}</Notice> : null}
      {done !== null ? <DoneNotice done={done} text={text} /> : null}
      {sessions !== null ? (
        <>
          <Words quiet>{text.sessionsLead}</Words>
          <ul className="auth-sessions" aria-label={text.sessionsTitle}>
            {sessions.map((session) => (
              <SessionItem
                key={session.sessionId}
                session={session}
                text={text}
                busy={busy}
                signOutOf={(application) => signOutOf(session, application)}
                end={() => end(session)}
              />
            ))}
          </ul>
          {others > 0 ? <Action label={text.endOtherSessions} busy={busy} onClick={endOthers} /> : null}
          <Ways>
            <li>
              <PageLink href={path("account")}>{text.backToAccount}</PageLink>
            </li>
          </Ways>
        </>
      ) : null}
    </Frame>
  );
}

function DoneNotice({ done, text }: { done: Done; text: Messages }) {
  switch (done.kind) {
    case "signed-out":
      return <Notice kind="success">{text.applicationSignedOut(done.application)}</Notice>;
    case "ended":
      return <Notice kind="success">{text.sessionEnded}</Notice>;
    case "others-ended":
      return <Notice kind="success">{text.otherSessionsEnded(done.count)}</Notice>;
    case "gone":
      return <Notice kind="info">{text.sessionGone}</Notice>;
  }
}

interface SessionItemProps {
  session: ListedSession;
  text: Messages;
  busy: boolean;
  signOutOf: (application: SignedInApplication) => void;
  end: () => void;
}

/**
 * One session: its device, read from the browser's description and shown
 * as text, where it started from and when, and its applications.
 */
function SessionItem({ session, text, busy, signOutOf, end }: SessionItemProps) {
  const when = (moment: string) =>
    new Intl.DateTimeFormat(text.locale, { dateStyle: "long", timeStyle: "short" }).format(new Date(moment));
  const { browser, system } = deviceOf(session.description);
  const device = text.deviceWords(browser, system);
  const applicationsLabel = `${text.sessionApplications}: ${device}`;
  return (
    <li>
      <VStack as="section" gap={2} aria-label={device}>
        <Words>
          <strong>{device}</strong>
          {session.current ? ` · ${text.thisBrowser}` : null}
        </Words>
        {session.host !== null ? <Words quiet>{text.sessionAt(session.host)}</Words> : null}
        {session.address !== null ? <Words quiet>{text.sessionFrom(session.address)}</Words> : null}
        <Words quiet>{text.sessionStarted(when(session.startedAt))}</Words>
        <Words quiet>{text.sessionLastUsed(when(session.lastActivityAt))}</Words>
        {session.applications.length === 0 ? (
          <Words quiet>{text.sessionNoApplications}</Words>
        ) : (
          <ul className="auth-consent-scopes" aria-label={applicationsLabel}>
            {session.applications.map((application) => (
              <li key={application.clientId}>
                <VStack gap={2}>
                  <Words>{application.application}</Words>
                  <Action
                    label={text.signOutOf(application.application)}
                    variant="ghost"
                    busy={busy}
                    onClick={() => signOutOf(application)}
                  />
                </VStack>
              </li>
            ))}
          </ul>
        )}
        {session.current ? null : <Action label={text.endSession} variant="ghost" busy={busy} onClick={end} />}
      </VStack>
    </li>
  );
}
