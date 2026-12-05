import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useState } from "react";
import type { NoticeName } from "../address";
import type { Failure, LinkedIdentity, Links } from "../client";
import { describe, type Messages } from "../messages";
import { Frame } from "../parts/Frame";
import { Notice } from "../parts/Notice";
import { Action } from "../parts/Submit";
import { PageLink, Ways, Words } from "../parts/Words";
import { asFailure, type PageProps } from "./shared";

interface IdentitiesPageProps extends PageProps {
  /** What the provider's callback page had to say about a link. */
  notice: NoticeName | null;
  /** Sends the person to sign in again and come back here. */
  reauthenticate: () => void;
}

/** What the page last did, to say so. */
type Done = { kind: "unlinked"; provider: string } | { kind: "gone" };

/** What the callback page said, and whether it is good news. */
function told(notice: NoticeName | null, text: Messages): { kind: "success" | "danger"; said: string } | null {
  switch (notice) {
    case "identity-linked":
      return { kind: "success", said: text.noticeIdentityLinked };
    case "identity-already-linked":
      return { kind: "danger", said: text.noticeIdentityAlreadyLinked };
    case "link-refused":
      return { kind: "danger", said: text.noticeLinkRefused };
    default:
      return null;
  }
}

/**
 * The identities of other providers linked to the person's account, each
 * with a way to unlink it, and a way to link another for each provider the
 * tenant offers. Both need a recent sign-in; the server says when one is
 * missing, and the page offers to sign in again and come back.
 */
export function IdentitiesPage({ tenant, client, text, go, leave, path, notice, reauthenticate }: IdentitiesPageProps) {
  const [links, setLinks] = useState<Links | null>(null);
  const [done, setDone] = useState<Done | null>(null);
  const [signInAgain, setSignInAgain] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);

  const read = useCallback(async () => {
    setLinks(await client.links());
  }, [client]);

  useEffect(() => {
    let current = true;
    const load = async (): Promise<Links | null> => {
      // Asking who is signed in also gives the token the changes need.
      if ((await client.session()) === null) {
        return null;
      }
      return client.links();
    };
    load().then(
      (found) => {
        if (!current) {
          return;
        }
        if (found === null) {
          go("sign-in");
        } else {
          setLinks(found);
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

  async function change(act: () => Promise<Done | "left">) {
    if (busy) {
      return;
    }
    setBusy(true);
    setFailure(null);
    setDone(null);
    setSignInAgain(false);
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
      } else if (failed.code === "authentication.recent_sign_in_required") {
        setSignInAgain(true);
      } else if (failed.code === "federation.link_not_found") {
        setDone({ kind: "gone" });
        await read().catch((again: unknown) => setFailure(asFailure(again)));
      } else {
        setFailure(failed);
      }
    } finally {
      setBusy(false);
    }
  }

  function link(alias: string) {
    void change(async () => {
      leave(await client.beginLink(alias));
      return "left";
    });
  }

  function unlink(identity: LinkedIdentity) {
    void change(async () => {
      await client.unlink(identity.id);
      return { kind: "unlinked", provider: identity.displayName };
    });
  }

  const before = done === null && failure === null && !signInAgain ? told(notice, text) : null;
  const day = (moment: string) => new Intl.DateTimeFormat(text.locale, { dateStyle: "long" }).format(new Date(moment));

  return (
    <Frame tenant={tenant} title={links === null ? text.loading : text.identitiesTitle} text={text}>
      {failure !== null ? <Notice kind="danger">{describe(failure, text)}</Notice> : null}
      {before !== null ? <Notice kind={before.kind}>{before.said}</Notice> : null}
      {done?.kind === "unlinked" ? <Notice kind="success">{text.identityUnlinked(done.provider)}</Notice> : null}
      {done?.kind === "gone" ? <Notice kind="info">{text.linkGone}</Notice> : null}
      {signInAgain ? (
        <>
          <Notice kind="info">{text.identitiesSignInAgainLead}</Notice>
          <Action variant="primary" label={text.signInAgain} onClick={reauthenticate} />
        </>
      ) : null}
      {links !== null ? (
        <>
          <Words quiet>{text.identitiesLead}</Words>
          {links.links.length === 0 ? (
            <Words quiet>{text.identitiesNone}</Words>
          ) : (
            <ul className="auth-consent-scopes" aria-label={text.identitiesTitle}>
              {links.links.map((identity) => (
                <li key={identity.id}>
                  <VStack gap={2}>
                    <Words>
                      {text.linkedIdentity(identity.displayName, day(identity.linkedAt), day(identity.lastUsedAt))}
                    </Words>
                    <Action
                      label={text.unlinkProvider(identity.displayName)}
                      variant="ghost"
                      busy={busy}
                      onClick={() => unlink(identity)}
                    />
                  </VStack>
                </li>
              ))}
            </ul>
          )}
          {links.providers.length === 0 ? (
            <Words quiet>{text.identitiesNoProviders}</Words>
          ) : (
            links.providers.map((provider) => (
              <Action
                key={provider.alias}
                label={text.linkProvider(provider.displayName)}
                busy={busy}
                onClick={() => link(provider.alias)}
              />
            ))
          )}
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
