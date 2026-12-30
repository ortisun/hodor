import { ChevronRight, Database, Link2, LogOut, MonitorSmartphone, ShieldCheck, Tags, UserRound } from "lucide-react";
import { Link } from "@astryxdesign/core/Link";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useState } from "react";
import type { BackchannelRequest, ConsentHistoryEntry, Failure, GivenConsent, Session } from "../client";
import { describe } from "../messages";
import { Details } from "../parts/Details";
import { Frame } from "../parts/Frame";
import { Notice } from "../parts/Notice";
import { Action } from "../parts/Submit";
import { Words } from "../parts/Words";
import type { Messages } from "../messages";
import { asFailure, type PageProps, wordsFor } from "./shared";

/** What the person last did with a backchannel request, to say so. */
type Answered = { application: string; decision: "approved" | "denied" };

/**
 * Where a signed-in person lands: who they are to the server, the sign-ins
 * waiting for their answer, the applications they let in, and the way out.
 */
export function AccountPage({ tenant, base, client, text, go, leave, path }: PageProps) {
  const [session, setSession] = useState<Session | null>(null);
  const [consents, setConsents] = useState<GivenConsent[]>([]);
  const [requests, setRequests] = useState<BackchannelRequest[]>([]);
  const [history, setHistory] = useState<ConsentHistoryEntry[]>([]);
  const [answered, setAnswered] = useState<Answered | null>(null);
  const [withdrawn, setWithdrawn] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);

  useEffect(() => {
    let current = true;
    const load = async (): Promise<[Session, GivenConsent[], BackchannelRequest[], ConsentHistoryEntry[]] | null> => {
      const found = await client.session();
      return found === null
        ? null
        : [found, await client.consents(), await client.backchannelRequests(), await client.consentHistory()];
    };
    load().then(
      (found) => {
        if (!current) {
          return;
        }
        if (found === null) {
          go("sign-in");
        } else {
          setSession(found[0]);
          setConsents(found[1]);
          setRequests(found[2]);
          setHistory(found[3]);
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

  async function signOut() {
    if (busy) {
      return;
    }
    setBusy(true);
    setFailure(null);
    try {
      await client.signOut();
      // When the server kept frames for this sign-out, the applications of
      // the session are told through the browser first, and that page then
      // goes on to the sign-in page; otherwise the person goes there at once.
      const frames = await client.signedOutFrames().catch((): string[] => []);
      if (frames.length > 0) {
        leave(`${base}/account/signed-out`);
      } else {
        go("sign-in", "signed-out");
      }
    } catch (thrown) {
      const failed = asFailure(thrown);
      if (failed.status === 401) {
        // The session ended in the meantime: the person is signed out already.
        go("sign-in", "signed-out");
      } else {
        setFailure(failed);
      }
    } finally {
      setBusy(false);
    }
  }

  async function withdraw(consent: GivenConsent) {
    if (busy) {
      return;
    }
    setBusy(true);
    setFailure(null);
    try {
      await client.withdrawConsent(consent.clientId);
      setConsents((listed) => listed.filter((other) => other.clientId !== consent.clientId));
      setWithdrawn(consent.application);
      // The withdrawal is the newest entry of the history now.
      setHistory(await client.consentHistory().catch(() => history));
    } catch (thrown) {
      setFailure(asFailure(thrown));
    } finally {
      setBusy(false);
    }
  }

  async function answer(request: BackchannelRequest, decision: "allow" | "deny") {
    if (busy) {
      return;
    }
    setBusy(true);
    setFailure(null);
    setAnswered(null);
    try {
      const reply = await client.answerBackchannelRequest(request.id, decision);
      if (reply.status === "step_up") {
        // The session must reach more first; the sign-in page comes back
        // here, where the request still waits to be approved again.
        leave(reply.continueTo);
        return;
      }
      setRequests((listed) => listed.filter((other) => other.id !== request.id));
      setAnswered({ application: request.application, decision: reply.status });
    } catch (thrown) {
      const failed = asFailure(thrown);
      if (failed.code === "oauth.backchannel_request_not_waiting") {
        setRequests((listed) => listed.filter((other) => other.id !== request.id));
      }
      setFailure(failed);
    } finally {
      setBusy(false);
    }
  }

  const since =
    session === null
      ? null
      : new Intl.DateTimeFormat(text.locale, { dateStyle: "long", timeStyle: "short" }).format(
          new Date(session.signedInAt),
        );

  return (
    <Frame tenant={tenant} title={session === null ? text.loading : text.accountTitle} text={text}>
      {failure !== null ? <Notice kind="danger">{describe(failure, text)}</Notice> : null}
      {since !== null ? (
        <>
          <Words quiet>{text.signedInSince(since)}</Words>
          <BackchannelRequests
            requests={requests}
            answered={answered}
            busy={busy}
            text={text}
            answer={(request, decision) => void answer(request, decision)}
          />
          <Consents
            consents={consents}
            withdrawn={withdrawn}
            busy={busy}
            text={text}
            withdraw={(consent) => void withdraw(consent)}
          />
          <History entries={history} text={text} />
          <ul className="auth-destinations">
            {([
              ["sessions", text.sessionsLink, MonitorSmartphone],
              ["identities", text.identitiesLink, Link2],
              ["profile", text.profileLink, UserRound],
              ["attributes", text.attributesLink, Tags],
              ["security", text.securityLink, ShieldCheck],
              ["data", text.dataLink, Database],
            ] as const).map(([page, label, Icon]) => (
              <li key={page}>
                <a href={path(page)}>
                  <Icon size={19} aria-hidden="true" />
                  {label}
                  <ChevronRight size={16} aria-hidden="true" />
                </a>
              </li>
            ))}
          </ul>
          <Action icon={LogOut} label={busy ? text.working : text.signOut} busy={busy} onClick={() => void signOut()} />
        </>
      ) : null}
    </Frame>
  );
}

interface ConsentsProps {
  consents: GivenConsent[];
  /** The application the person just withdrew, to say so. */
  withdrawn: string | null;
  busy: boolean;
  text: Messages;
  withdraw: (consent: GivenConsent) => void;
}

/**
 * The applications the person let into their account, each with a way to
 * withdraw it, and a link that starts a sign-in at one that offers it: the
 * address the server gave, opened in a new tab without a referrer.
 */
function Consents({ consents, withdrawn, busy, text, withdraw }: ConsentsProps) {
  const until = (moment: string) =>
    new Intl.DateTimeFormat(text.locale, { dateStyle: "long" }).format(new Date(moment));
  return (
    <VStack as="section" className="auth-apps" gap={1} aria-label={text.givenConsentsTitle}>
      <h2>{text.givenConsentsTitle}</h2>
      {withdrawn !== null ? <Notice kind="success">{text.consentWithdrawn(withdrawn)}</Notice> : null}
      {consents.length === 0 ? (
        <Words quiet>{text.givenConsentsNone}</Words>
      ) : (
        <ul className="auth-consent-scopes">
          {consents.map((consent) => (
            <li key={consent.clientId}>
              <VStack gap={2}>
                <Words>{text.givenConsent(consent.application, until(consent.expiresAt))}</Words>
                {consent.signInUri === null ? null : (
                  <Link href={consent.signInUri} hasUnderline isExternalLink newTabLabel={text.opensInNewTab}>
                    {text.signInAt(consent.application)}
                  </Link>
                )}
                <Action
                  label={text.withdrawConsent(consent.application)}
                  variant="ghost"
                  busy={busy}
                  onClick={() => withdraw(consent)}
                />
              </VStack>
            </li>
          ))}
        </ul>
      )}
    </VStack>
  );
}

/** What one entry of the history says happened. */
function happened(entry: ConsentHistoryEntry, text: Messages): string {
  const application = entry.application === "" ? text.historyRemovedApplication : entry.application;
  switch (entry.action) {
    case "given":
      return text.historyGiven(application);
    case "refused":
      return text.historyRefused(application);
    case "withdrawn":
      return entry.by === "administrator"
        ? text.historyWithdrawnByAdministrator(application)
        : text.historyWithdrawn(application);
  }
}

/**
 * The history of the person's agreements, folded in the browser's own
 * disclosure element, shown only when there is one. It is read only.
 */
function History({ entries, text }: { entries: ConsentHistoryEntry[]; text: Messages }) {
  if (entries.length === 0) {
    return null;
  }
  const when = (moment: string) =>
    new Intl.DateTimeFormat(text.locale, { dateStyle: "long", timeStyle: "short" }).format(new Date(moment));
  return (
    <details className="auth-history">
      <summary>{text.consentHistoryTitle}</summary>
      <ul className="auth-consent-scopes">
        {entries.map((entry, index) => (
          // The same client may have several entries at the same moment.
          <li key={`${index}-${entry.clientId}-${entry.at}`}>
            <VStack gap={1}>
              <Words>{happened(entry, text)}</Words>
              <Words quiet>{text.historyWhen(when(entry.at))}</Words>
              {entry.scopes.length === 0 ? null : <Words quiet>{text.historyScopes(entry.scopes.join(", "))}</Words>}
            </VStack>
          </li>
        ))}
      </ul>
    </details>
  );
}

interface BackchannelRequestsProps {
  requests: BackchannelRequest[];
  answered: Answered | null;
  busy: boolean;
  text: Messages;
  answer: (request: BackchannelRequest, decision: "allow" | "deny") => void;
}

/**
 * The sign-ins applications asked for through the backchannel, each with
 * what it asks, the message it shows, and "Approve" and "Deny". Shown only
 * when one waits or the person just answered one.
 */
function BackchannelRequests({ requests, answered, busy, text, answer }: BackchannelRequestsProps) {
  if (requests.length === 0 && answered === null) {
    return null;
  }
  const until = (moment: string) =>
    new Intl.DateTimeFormat(text.locale, { timeStyle: "short" }).format(new Date(moment));
  return (
    <VStack as="section" gap={3} aria-label={text.backchannelRequestsTitle}>
      <Words>{text.backchannelRequestsTitle}</Words>
      {answered !== null ? (
        <Notice kind="success">
          {answered.decision === "approved"
            ? text.backchannelApproved(answered.application)
            : text.backchannelDenied(answered.application)}
        </Notice>
      ) : null}
      <ul className="auth-consent-scopes">
        {requests.map((request) => (
          <li key={request.id}>
            <VStack gap={2}>
              <Words>{text.backchannelRequest(request.application, until(request.expiresAt))}</Words>
              {request.bindingMessage === null ? null : (
                <Words>
                  {text.backchannelBindingMessage} <strong>{request.bindingMessage}</strong>
                </Words>
              )}
              {request.scopes.length === 0 && !request.offlineAccess ? null : (
                <ul>
                  {request.scopes.map((scope) => (
                    <li key={scope.scope}>{wordsFor(scope, text)}</li>
                  ))}
                  {request.offlineAccess ? <li>{text.consentOffline}</li> : null}
                </ul>
              )}
              <Details details={request.authorizationDetails} text={text} />
              <Action
                label={text.backchannelApprove(request.application)}
                busy={busy}
                onClick={() => answer(request, "allow")}
              />
              <Action
                label={text.backchannelDeny(request.application)}
                variant="ghost"
                busy={busy}
                onClick={() => answer(request, "deny")}
              />
            </VStack>
          </li>
        ))}
      </ul>
    </VStack>
  );
}
