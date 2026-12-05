import { Heading } from "@astryxdesign/core/Heading";
import { VStack } from "@astryxdesign/core/VStack";
import { type FormEvent, useEffect, useState } from "react";
import type { Failure } from "../client";
import { describe } from "../messages";
import { Field } from "../parts/Field";
import { Form } from "../parts/Form";
import { Frame } from "../parts/Frame";
import { Notice } from "../parts/Notice";
import { Action, Submit } from "../parts/Submit";
import { PageLink, Ways, Words } from "../parts/Words";
import { asFailure, type PageProps } from "./shared";

/** The word a person types to confirm their account's deletion, in every language. */
const CONFIRMATION = "delete";

/** Saves a file the page made, without showing it. */
export type Save = (name: string, contents: string) => void;

/**
 * Saves `contents` as a JSON file through the browser's own download. The
 * file is made in the page from the answer, which is never put in the page
 * as markup.
 */
export const saveFile: Save = (name, contents) => {
  const address = URL.createObjectURL(new Blob([contents], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = address;
  link.download = name;
  link.click();
  // The browser has read the address once the download started.
  setTimeout(() => URL.revokeObjectURL(address), 0);
};

interface DataPageProps extends PageProps {
  /** Sends the person to sign in again and come back here. */
  reauthenticate: () => void;
  /** Saves the downloaded file; the browser's download unless a test says otherwise. */
  save?: Save;
}

/** What the page last did, to say so. */
type Done = { kind: "downloaded"; file: string } | { kind: "deletion-requested"; dueAt: string };

/**
 * What the person may do with their data: download everything kept about
 * them as one file, and ask for their account's deletion, carried out after
 * the tenant's grace period unless they sign in before then. Both need a
 * recent sign-in; the server says when one is missing, and the page offers
 * to sign in again and come back. Asking for the deletion ends every
 * session of the person, this one included, so the page then offers only
 * to sign in, which keeps the account.
 */
export function DataPage({ tenant, client, text, go, path, reauthenticate, save = saveFile }: DataPageProps) {
  const [graceDays, setGraceDays] = useState<number | null>(null);
  const [done, setDone] = useState<Done | null>(null);
  const [typed, setTyped] = useState("");
  const [notConfirmed, setNotConfirmed] = useState(false);
  const [signInAgain, setSignInAgain] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);

  useEffect(() => {
    let current = true;
    const load = async (): Promise<number | null> => {
      // Asking who is signed in also gives the token that downloading and deleting need.
      if ((await client.session()) === null) {
        return null;
      }
      return client.deletionGrace();
    };
    load().then(
      (found) => {
        if (!current) {
          return;
        }
        if (found === null) {
          go("sign-in");
        } else {
          setGraceDays(found);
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

  async function act(what: () => Promise<Done>) {
    if (busy) {
      return;
    }
    setBusy(true);
    setFailure(null);
    setDone(null);
    setNotConfirmed(false);
    setSignInAgain(false);
    try {
      setDone(await what());
    } catch (thrown) {
      const failed = asFailure(thrown);
      // The code comes first: a missing recent sign-in may be answered with 401 too.
      if (failed.code === "authentication.recent_sign_in_required") {
        setSignInAgain(true);
      } else if (failed.code === "identity.deletion_not_confirmed") {
        setNotConfirmed(true);
      } else if (failed.status === 401) {
        go("sign-in");
      } else {
        setFailure(failed);
      }
    } finally {
      setBusy(false);
    }
  }

  function download() {
    void act(async () => {
      const file = `hodor-${tenant}-data.json`;
      save(file, await client.downloadData());
      return { kind: "downloaded", file };
    });
  }

  const confirmed = typed.trim().toLowerCase() === CONFIRMATION;

  function requestDeletion(event: FormEvent) {
    event.preventDefault();
    if (!confirmed) {
      setNotConfirmed(true);
      return;
    }
    void act(async () => ({ kind: "deletion-requested", dueAt: await client.requestDeletion(CONFIRMATION) }));
  }

  const moment = (when: string) =>
    new Intl.DateTimeFormat(text.locale, { dateStyle: "long", timeStyle: "short" }).format(new Date(when));

  if (done?.kind === "deletion-requested") {
    return (
      <Frame tenant={tenant} title={text.dataTitle} text={text}>
        <Notice kind="success">{text.deletionRequested(moment(done.dueAt))}</Notice>
        <Words>{text.deletionMessageSent}</Words>
        <Words>{text.deletionKeep}</Words>
        <Action variant="primary" label={text.signInToKeep} onClick={() => go("sign-in")} />
      </Frame>
    );
  }

  return (
    <Frame tenant={tenant} title={graceDays === null ? text.loading : text.dataTitle} text={text}>
      {failure !== null ? <Notice kind="danger">{describe(failure, text)}</Notice> : null}
      {done?.kind === "downloaded" ? <Notice kind="success">{text.dataDownloaded(done.file)}</Notice> : null}
      {signInAgain ? (
        <>
          <Notice kind="info">{text.dataSignInAgainLead}</Notice>
          <Action variant="primary" label={text.signInAgain} onClick={reauthenticate} />
        </>
      ) : null}
      {graceDays !== null ? (
        <>
          <VStack as="section" gap={3}>
            <Heading level={2}>{text.downloadHeading}</Heading>
            <Words quiet>{text.downloadLead}</Words>
            <Action label={text.downloadData} busy={busy} onClick={download} />
          </VStack>
          <VStack as="section" gap={3}>
            <Heading level={2}>{text.deleteHeading}</Heading>
            <Words quiet>{text.deleteLead}</Words>
            <Words>{text.deletionGrace(graceDays)}</Words>
            <Words quiet>{text.deleteSignsOut}</Words>
            <Form onSubmit={requestDeletion}>
              <Field
                label={text.deleteConfirmLabel}
                name="confirmation"
                autoComplete="off"
                verbatim
                error={notConfirmed ? text.deletionNotConfirmed : null}
                value={typed}
                onChange={(value) => {
                  setTyped(value);
                  setNotConfirmed(false);
                }}
              />
              <Submit label={text.deleteAccount} busy={busy} text={text} disabled={!confirmed} />
            </Form>
          </VStack>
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
