import { useEffect, useState } from "react";
import type { Failure } from "../client";
import { describe } from "../messages";
import { Frame } from "../parts/Frame";
import { Notice } from "../parts/Notice";
import { PageLink, Ways, Words } from "../parts/Words";
import { asFailure, type PageProps } from "./shared";

interface ConfirmEmailPageProps extends PageProps {
  /** The token of the link, from after `#`; `null` when the address has none. */
  token: string | null;
}

type View =
  | { kind: "working" }
  | { kind: "confirmed"; email: string }
  /** The link was used, expired, or never was one: said in the same words whatever the reason. */
  | { kind: "refused" }
  | { kind: "stopped"; failure: Failure };

/**
 * Where the link sent to a new address opens. It sends the token at once,
 * signed in or not and on any device, and says whether the address is now
 * the account's. It decides nothing.
 */
export function ConfirmEmailPage({ tenant, client, text, path, token }: ConfirmEmailPageProps) {
  const [view, setView] = useState<View>(token === null ? { kind: "refused" } : { kind: "working" });

  useEffect(() => {
    if (token === null) {
      return undefined;
    }
    let current = true;
    client.confirmEmail(token).then(
      (email) => {
        if (current) {
          setView({ kind: "confirmed", email });
        }
      },
      (thrown: unknown) => {
        if (!current) {
          return;
        }
        const failed = asFailure(thrown);
        // A link that does not work, or an address taken meanwhile: one answer.
        if (failed.status === 404 || failed.status === 409 || failed.status === 422) {
          setView({ kind: "refused" });
        } else {
          setView({ kind: "stopped", failure: failed });
        }
      },
    );
    return () => {
      current = false;
    };
  }, [client, token]);

  return (
    <Frame tenant={tenant} title={view.kind === "refused" ? text.linkInvalidTitle : text.confirmEmailTitle} text={text}>
      {view.kind === "working" ? (
        <Words quiet announced>
          {text.loading}
        </Words>
      ) : null}
      {view.kind === "confirmed" ? <Notice kind="success">{text.emailConfirmed(view.email)}</Notice> : null}
      {view.kind === "refused" ? <Notice kind="danger">{text.linkInvalid}</Notice> : null}
      {view.kind === "stopped" ? <Notice kind="danger">{describe(view.failure, text)}</Notice> : null}
      {view.kind !== "working" ? (
        <Ways>
          <li>
            <PageLink href={path("account")}>{text.backToAccount}</PageLink>
          </li>
        </Ways>
      ) : null}
    </Frame>
  );
}
