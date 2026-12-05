import { useEffect, useState } from "react";
import { LINK_MARK, type ProviderAnswer } from "../address";
import type { Client, Failure, ProviderProof } from "../client";
import { describe } from "../messages";
import { Frame } from "../parts/Frame";
import { Notice } from "../parts/Notice";
import { PageLink, Ways, Words } from "../parts/Words";
import { asFailure, type PageProps } from "./shared";

interface ComingBackPageProps extends PageProps {
  /** The alias of the provider that sent the person back. */
  provider: string;
  /** What the provider put in the address. */
  answer: ProviderAnswer;
}

/**
 * Finishes a link begun on the linked identities page, and answers what
 * that page is to say. A refusal of any kind other than an identity
 * linked already is said in the same words.
 */
async function finishLink(
  client: Client,
  provider: string,
  state: string,
  proof: ProviderProof | null,
): Promise<"identity-linked" | "identity-already-linked" | "link-refused" | "signed-out"> {
  // Asking who is signed in is what gives this page the token its request
  // needs: a link is finished by the session that began it.
  if ((await client.session()) === null) {
    return "signed-out";
  }
  if (proof === null) {
    return "link-refused";
  }
  try {
    await client.finishLink(provider, state, proof);
    return "identity-linked";
  } catch (thrown) {
    const failed = asFailure(thrown);
    if (failed.code === "federation.identity_already_linked") {
      return "identity-already-linked";
    }
    if (failed.status >= 400 && failed.status < 500 && failed.status !== 401) {
      return "link-refused";
    }
    throw thrown;
  }
}

/**
 * Where an identity provider sends a person back to. The page presents
 * what arrived in its address to the server, from Hodor's own origin, and
 * goes on to wherever the answer leads. It decides nothing. A state that
 * starts with `link-` is a link begun on the linked identities page, not
 * a sign-in.
 */
export function ComingBackPage({ tenant, client, text, go, leave, path, provider, answer }: ComingBackPageProps) {
  const [failure, setFailure] = useState<Failure | null>(null);
  const { code, state, error, binding, receipt } = answer;

  useEffect(() => {
    let current = true;
    const finish = async () => {
      if (state?.startsWith(LINK_MARK) === true) {
        const linking =
          binding !== null
            ? receipt === null || error !== null
              ? null
              : { receipt }
            : error !== null || code === null
              ? null
              : { code };
        const said = await finishLink(client, provider, state, linking);
        return said === "signed-out" ? () => go("sign-in") : () => go("identities", said);
      }
      let proof: { code: string } | { receipt: string };
      if (binding !== null) {
        // Apple posted that the person cancelled there, or could not go on.
        if (binding === "form_post" && error !== null) {
          return () => go("sign-in", "provider-cancelled");
        }
        // Hodor kept a SAML response or Apple's answer and sent this
        // browser here with a receipt for it. Without one, there is
        // nothing it could use.
        if (state === null || receipt === null) {
          return () => go("sign-in", "provider-refused");
        }
        proof = { receipt };
      } else {
        // The provider sent no code: the person cancelled there, or it refused.
        if (error !== null || code === null || state === null) {
          return () => go("sign-in", "provider-cancelled");
        }
        proof = { code };
      }
      // Asking where the sign-in stands is what gives this page the
      // token its request needs.
      if ((await client.currentSignIn()) === null) {
        return () => go("sign-in", "provider-refused");
      }
      const result = await client.finishWithProvider(provider, state, proof);
      // The provider was accepted and the sign-in asks for more, a second
      // factor: its page asks for it, with nothing to say against the provider.
      if (result.status === "pending") {
        return () => go("sign-in");
      }
      // An account has the address the provider vouched for: the sign-in
      // page asks the person to sign in to it, and says why.
      if (result.status === "rejected" && result.link !== undefined) {
        return () => go("sign-in");
      }
      if (result.status !== "completed") {
        return () => go("sign-in", "provider-refused");
      }
      const next = result.continueTo;
      return next === undefined ? () => go("account") : () => leave(next);
    };
    finish().then(
      (next) => {
        if (current) {
          next();
        }
      },
      (thrown: unknown) => {
        if (!current) {
          return;
        }
        const failed = asFailure(thrown);
        // The sign-in ended or moved on meanwhile: back to its page,
        // which finds out where things stand.
        if (failed.status === 404 || failed.status === 409 || failed.status === 422) {
          go("sign-in", "provider-refused");
        } else {
          setFailure(failed);
        }
      },
    );
    return () => {
      current = false;
    };
  }, [client, go, leave, provider, code, state, error, binding, receipt]);

  return (
    <Frame tenant={tenant} title={text.comingBackTitle} text={text}>
      {failure === null ? (
        <Words quiet announced>
          {text.loading}
        </Words>
      ) : (
        <>
          <Notice kind="danger">{describe(failure, text)}</Notice>
          <Ways>
            <li>
              <PageLink href={path("sign-in")}>{text.backToSignIn}</PageLink>
            </li>
          </Ways>
        </>
      )}
    </Frame>
  );
}
