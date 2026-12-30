import { Fingerprint, KeyRound, Mail, MessageSquare } from "lucide-react";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { type FormEvent, useCallback, useEffect, useRef, useState } from "react";
import type { NoticeName, PageName } from "../address";
import type {
  Client,
  Enrollment,
  EnrollmentKind,
  Failure,
  OfferedProvider,
  Route,
  SignInAnswer,
  WaitingLink,
} from "../client";
import { describe, fieldProblem, type Messages, phoneProblem } from "../messages";
import { useBrand } from "../parts/Brand";
import { Field, PasswordField } from "../parts/Field";
import { Form } from "../parts/Form";
import { Frame } from "../parts/Frame";
import { Notice } from "../parts/Notice";
import { QrCode } from "../parts/QrCode";
import { Action, Submit } from "../parts/Submit";
import { PageLink, Ways, Words } from "../parts/Words";
import { askAuthenticator, askToCreate, conditionalMediationAvailable, webAuthnAvailable } from "../webauthn";
import { asFailure, grouped, type PageProps } from "./shared";

type View =
  | { kind: "loading" }
  /**
   * The sign-in waits for a step. `shown` counts answers, so that each one gets a fresh form. `linked` says the
   * answer was a provider's identity that waits for the person to prove their account, not a wrong answer.
   * `options` are those of a step that is a choice, in their order; none for any other step.
   */
  | {
      kind: "step";
      step: string;
      options: string[];
      rejected: boolean;
      linked: boolean;
      attemptsLeft: number | null;
      shown: number;
    }
  | { kind: "ended" }
  /** Nothing could be shown at all. */
  | { kind: "stopped"; failure: Failure };

/** The codes that mean "this sign-in is gone": the page starts another. */
const GONE = ["authentication.transaction_not_found", "authentication.transaction_not_active"];
/** The codes that mean "the page and the server disagree about where the sign-in stands": the page asks again. */
const OUT_OF_STEP = [
  "authentication.unexpected_step",
  "authentication.transaction_modified_concurrently",
  "request.csrf_token_invalid",
];

/**
 * Sends an identifier, and sends it once more if the sign-in was changed by
 * another request at the same moment. That request is the page's own: while
 * the identifier step is shown, it asks for the passkey challenge, which
 * changes the sign-in. The first identifier was not taken, and sending an
 * identifier counts no attempt, so sending it again is safe.
 */
async function sendIdentifier(client: Client, identifier: string): Promise<SignInAnswer> {
  try {
    return await client.submitIdentifier(identifier);
  } catch (thrown) {
    if (asFailure(thrown).code === "authentication.transaction_modified_concurrently") {
      return client.submitIdentifier(identifier);
    }
    throw thrown;
  }
}

/** The refusal of a way in that the tenant's routing rules do not allow for the address given. */
const NOT_OFFERED = "authentication.method_not_offered";

/** What the route of an address asks the page to do instead of, or before, submitting it. */
type Following = "submit" | "one" | "choice" | "nothing";

/**
 * What the route of an address decides, as "Being sent to one's
 * organization's provider" says: a route no rule decided, or one that
 * allows Hodor's own ways and offers no provider, goes on to the password;
 * one provider without Hodor's own ways is chosen at once; several, or one
 * with Hodor's own ways, are shown; nothing at all is said.
 */
function following(route: Route): Following {
  if (!route.routed) {
    return "submit";
  }
  if (route.providers.length === 0) {
    return route.ownWays ? "submit" : "nothing";
  }
  return route.providers.length === 1 && !route.ownWays ? "one" : "choice";
}

/** The provider a route sends the person to at once, if it is that kind of route. */
function soleProvider(route: Route | null): OfferedProvider | null {
  return route !== null && following(route) === "one" ? (route.providers[0] ?? null) : null;
}

/** The answer that leaves the sign-in at its first step, for a page that shows something else there. */
const STAY: SignInAnswer = { status: "pending", step: "identifier", attemptsLeft: null };

/**
 * The route of an application's hint, asked once the sign-in waits for its
 * first step: of the `login_hint` when it is an address and the tenant
 * routes by address, which is what typing it would ask; otherwise of the
 * `domain_hint`. `null` when there is no hint to ask about, or no answer.
 */
async function hintedRoute(
  client: Client,
  opening: Promise<Route | null>,
  loginHint: string | null,
  domainHint: string | null,
): Promise<Route | null> {
  if (loginHint === null && domainHint === null) {
    return null;
  }
  try {
    const byAddress = (await opening)?.byAddress === true;
    if (loginHint !== null && byAddress && loginHint.includes("@")) {
      return await client.routeOf({ address: loginHint.trim() });
    }
    return domainHint === null ? null : await client.routeOf({ domain: domainHint });
  } catch {
    // A hint is a convenience: the page shows its form.
    return null;
  }
}

type Found =
  | { kind: "signed-in" }
  | { kind: "answer"; answer: SignInAnswer }
  | { kind: "stopped"; failure: Failure };

/**
 * Finds out where things stand: somebody is signed in, a sign-in is in
 * progress, or one is started. With `afresh`, starts one without asking.
 * With `signInAgain`, an application asked for a new sign-in: whoever is
 * signed in already does not count.
 */
async function findOut(client: Client, afresh: boolean, signInAgain: boolean): Promise<Found> {
  try {
    if (!afresh && !signInAgain && (await client.session()) !== null) {
      return { kind: "signed-in" };
    }
    let current: SignInAnswer | null = null;
    if (!afresh) {
      try {
        current = await client.currentSignIn();
      } catch (thrown) {
        if (!GONE.includes(asFailure(thrown).code ?? "")) {
          throw thrown;
        }
      }
    }
    return { kind: "answer", answer: current ?? (await client.startSignIn()) };
  } catch (thrown) {
    return { kind: "stopped", failure: asFailure(thrown) };
  }
}

/** What the page before had to say, and whether it is good news. */
function noticeText(notice: NoticeName | null, text: Messages): { kind: "success" | "danger"; said: string } | null {
  switch (notice) {
    case "registered":
      return { kind: "success", said: text.noticeRegistered };
    case "password-changed":
      return { kind: "success", said: text.noticePasswordChanged };
    case "signed-out":
      return { kind: "success", said: text.noticeSignedOut };
    case "provider-refused":
      return { kind: "danger", said: text.noticeProviderRefused };
    case "provider-cancelled":
      return { kind: "danger", said: text.noticeProviderCancelled };
    default:
      return null;
  }
}

interface SignInPageProps extends PageProps {
  notice: NoticeName | null;
  /** An application's request, or a change of factors, waits for this sign-in: sign in even when signed in. */
  signInAgain?: boolean;
  /** The identifier an application suggested: the field starts with it. */
  loginHint?: string | null;
  /** The domain of the person's organization an application named: the page asks for its route when it opens. */
  domainHint?: string | null;
  /** Where a completed sign-in goes when the answer names nowhere else. */
  afterSignIn?: PageName;
}

/** The steps a recovery code can stand in for, and the options of a choice this page has a form for. */
const SECOND_FACTORS = ["webauthn", "totp", "hotp", "text_message"];
/** The step at which a person whose organization requires a second factor, and who has none, sets one up. */
const ENROLLMENT = "enrollment";
/** The step at which a person who signed in with a temporary password chooses their own. */
const NEW_PASSWORD = "new_password";
/** The steps this page knows how to show. */
const KNOWN_STEPS = ["identifier", "password", "totp", "hotp", "text_message", "webauthn", ENROLLMENT, NEW_PASSWORD];
/** The person has a second factor by now: the sign-in starts again, to ask for it. */
const ENROLLMENT_NOT_NEEDED = "authentication.enrollment_not_needed";

/** How long after a text the page offers to send another, in milliseconds. */
export const RESEND_AFTER_MS = 30_000;

/** The digits of the end of a number, as the server writes it, such as `••78`. */
function ending(hint: string | null): string {
  return (hint ?? "").replace(/\D/g, "");
}

/** The words of the button that chooses an option of a choice; a kind without its own words is named. */
function optionLabel(kind: string, text: Messages): string {
  switch (kind) {
    case "webauthn":
      return text.choiceSecurityKey;
    case "totp":
      return text.choiceApplicationCode;
    case "hotp":
      return text.choiceTokenCode;
    case "text_message":
      return text.choiceTextMessage;
    default:
      return text.choiceOther(kind);
  }
}

/** The words of the way back from the recovery code form: to the factor it stood in for, or to the options. */
function backFromRecovery(factor: string | null, text: Messages): string {
  switch (factor) {
    case "webauthn":
      return text.useSecurityKeyInstead;
    case "totp":
      return text.useAuthenticatorApplication;
    case "hotp":
      return text.useTokenCode;
    case "text_message":
      return text.useTextMessageInstead;
    default:
      return text.chooseAnotherWay;
  }
}

/** A code or a link the person asked for by email, in place of the identifier and the password. */
interface ByEmail {
  method: "code" | "link";
  /** The address it was asked for, as typed. */
  address: string;
}

/**
 * Signing in. The page shows the form for the step the server names and
 * sends back what was typed; it decides nothing.
 */
export function SignInPage({
  tenant,
  client,
  text,
  go,
  leave,
  path,
  notice,
  signInAgain = false,
  loginHint = null,
  domainHint = null,
  afterSignIn = "account",
}: SignInPageProps) {
  const [view, setView] = useState<View>({ kind: "loading" });
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);
  const [expired, setExpired] = useState(false);
  const [identifier, setIdentifier] = useState(loginHint ?? "");
  const [password, setPassword] = useState("");
  /** What is wrong with the new password, said next to its field. */
  const [passwordProblem, setPasswordProblem] = useState<string | null>(null);
  const [code, setCode] = useState("");
  /** The second of two codes of an HOTP token, typed to bring it back in step. */
  const [nextCode, setNextCode] = useState("");
  /** Whether the person said their token's codes are not accepted, and gives two in a row. */
  const [resynchronizing, setResynchronizing] = useState(false);
  /** The code by text message asked for at the `text_message` step, with the end of the number it went to. */
  const [texted, setTexted] = useState<{ ending: string } | null>(null);
  /** Whether the tenant offers a code by text message in place of the identifier and the password. */
  const [byTextOffered, setByTextOffered] = useState(false);
  /** The number a code by text message was asked for, while the sign-in waits for its first step. */
  const [byText, setByText] = useState<{ number: string } | null>(null);
  /** The person asked for a code by text message without typing a number: its own field is shown. */
  const [needNumber, setNeedNumber] = useState(false);
  const [phoneNumber, setPhoneNumber] = useState("");
  /** What is wrong with the number typed, said next to its field. */
  const [numberProblem, setNumberProblem] = useState<string | null>(null);
  /** How many texts were asked for; each one waits before another is offered. */
  const [texts, setTexts] = useState(0);
  /** Whether another text may be asked for now. */
  const [resendReady, setResendReady] = useState(false);
  useEffect(() => {
    if (texts === 0) {
      return undefined;
    }
    const timer = setTimeout(() => setResendReady(true), RESEND_AFTER_MS);
    return () => clearTimeout(timer);
  }, [texts]);
  /** Whether the person chose to give a recovery code where the code of their application is asked. */
  const [recovering, setRecovering] = useState(false);
  /**
   * The option the person chose, when the step is a choice of several (Issue-191). Choosing is not answering:
   * they may choose another until the step is satisfied.
   */
  const [chosen, setChosen] = useState<string | null>(null);
  /** How many times the person switched between forms; the field shown after a switch takes the focus. */
  const [switches, setSwitches] = useState(0);
  const codeField = useRef<HTMLInputElement | null>(null);
  useEffect(() => {
    if (switches === 0) {
      return undefined;
    }
    // After the press that switched has been handled whole: the button keeps the focus otherwise.
    const timer = setTimeout(() => codeField.current?.focus(), 0);
    return () => clearTimeout(timer);
  }, [switches]);
  const switchTo = (recovery: boolean) => {
    setCode("");
    setNextCode("");
    setResynchronizing(false);
    setRecovering(recovery);
    setSwitches((count) => count + 1);
  };
  const [providers, setProviders] = useState<OfferedProvider[]>([]);
  /** The route of the sign-in before an address, once the server said; `null` without an answer, as without rules. */
  const [route, setRoute] = useState<Route | null>(null);
  /** What the route of the address typed shows in place of the field: a choice of providers, or nothing to offer. */
  const [addressed, setAddressed] = useState<{ kind: "choice"; route: Route } | { kind: "nothing" } | null>(null);
  /** The provider the route sends the person to at once, while the page leaves for it. */
  const [taking, setTaking] = useState<OfferedProvider | null>(null);
  /** A code or a link by email was refused because the person's organization signs them in with its own provider. */
  const [ownProvider, setOwnProvider] = useState(false);
  /** The directory the person chose to sign in through, if any. */
  const [directory, setDirectory] = useState<OfferedProvider | null>(null);
  /** The security key gave no answer the last time it was asked. */
  const [noAnswer, setNoAnswer] = useState(false);
  /** The passkey gave no answer the last time the person asked for it. */
  const [passkeyNoAnswer, setPasskeyNoAnswer] = useState(false);
  /** The conditional request that offers passkeys in the identifier field, while it waits. */
  const offering = useRef<AbortController | null>(null);
  // Aborting the browser prompt does not stop a challenge already updating the sign-in.
  const pendingChallenges = useRef(new Set<Promise<unknown>>());
  /** The ways to sign in by email the tenant offers. */
  const [byEmailOffered, setByEmailOffered] = useState<{ code: boolean; link: boolean }>({
    code: false,
    link: false,
  });
  /** What the person asked for by email, while the sign-in waits for its first step. */
  const [byEmail, setByEmail] = useState<ByEmail | null>(null);
  /** The person asked for a code or a link without typing an address. */
  const [needAddress, setNeedAddress] = useState(false);
  /** What can be set up at the enrollment step, once the server said. */
  const [kinds, setKinds] = useState<EnrollmentKind[] | null>(null);
  /** The authenticator application being set up at the enrollment step: its secret, shown once. */
  const [settingUp, setSettingUp] = useState<Enrollment | null>(null);
  const [keyName, setKeyName] = useState("");
  /** The key did not answer the last time it was asked to register. */
  const [keyNoAnswer, setKeyNoAnswer] = useState(false);
  /** Recovery codes made with a factor just set up, to keep before the page goes on, and the answer to go on with. */
  const [keeping, setKeeping] = useState<{ codes: string[]; then: SignInAnswer } | null>(null);
  /** The provider whose identity waits for the person to sign in to their account, in this sign-in. */
  const [linking, setLinking] = useState<WaitingLink | null>(null);

  const show = useCallback(
    (answer: SignInAnswer) => {
      if (answer.recoveryCodes !== undefined) {
        // Shown once: the person keeps them before the page goes on.
        const { recoveryCodes, ...then } = answer;
        setKeeping({ codes: recoveryCodes, then });
        return;
      }
      if (answer.status === "completed") {
        if (answer.continueTo === undefined) {
          go(afterSignIn);
        } else {
          leave(answer.continueTo);
        }
        return;
      }
      if (answer.status === "failed") {
        setView({ kind: "ended" });
        return;
      }
      if (answer.link !== undefined) {
        // The person proves the account with its own way in: the identifier form, not a directory's.
        setLinking(answer.link);
        setDirectory(null);
      }
      setView((before) => {
        // A choice made for one step does not carry over to the next.
        if (before.kind !== "step" || before.step !== (answer.step ?? "")) {
          setRecovering(false);
          setResynchronizing(false);
          setTexted(null);
          setChosen(null);
          setSettingUp(null);
          setKeyNoAnswer(false);
        }
        return {
          kind: "step",
          step: answer.step ?? "",
          rejected: answer.status === "rejected",
          linked: answer.link !== undefined,
          options: answer.options ?? [],
          attemptsLeft: answer.attemptsLeft,
          shown: before.kind === "step" ? before.shown + 1 : 0,
        };
      });
    },
    [go, leave, afterSignIn],
  );

  const apply = useCallback(
    (found: Found) => {
      if (found.kind === "signed-in") {
        go(afterSignIn);
      } else if (found.kind === "stopped") {
        setView({ kind: "stopped", failure: found.failure });
      } else {
        show(found.answer);
      }
    },
    [go, show, afterSignIn],
  );

  useEffect(() => {
    let current = true;
    // A tenant that offers none, or a list that cannot be had, shows none.
    client.alternatives().then(
      (offered) => {
        if (current) {
          setByEmailOffered({ code: offered.includes("email_code"), link: offered.includes("email_link") });
          setByTextOffered(offered.includes("text_message_code"));
        }
      },
      () => undefined,
    );
    // The route's providers are offered in place of the tenant's; a route that cannot be had is no rule at all.
    const opening = client.route().then(
      (found): Route | null => {
        if (current) {
          setRoute(found);
          setProviders(found.providers);
        }
        return found;
      },
      () => {
        client.providers().then(
          (offered) => {
            if (current) {
              setProviders(offered);
            }
          },
          () => undefined,
        );
        return null;
      },
    );
    void findOut(client, false, signInAgain).then(async (found) => {
      const atFirstStep =
        found.kind === "answer" && found.answer.status === "pending" && found.answer.step === "identifier";
      const hinted = atFirstStep ? await hintedRoute(client, opening, loginHint, domainHint) : null;
      if (!current) {
        return;
      }
      apply(found);
      // A hint is followed at once only to one provider without Hodor's own ways.
      const only = soleProvider(hinted);
      if (only === null) {
        return;
      }
      if (only.isDirectory) {
        setDirectory(only);
        return;
      }
      setTaking(only);
      try {
        leave(await client.chooseProvider(only.alias));
      } catch (thrown) {
        if (current) {
          setTaking(null);
          setFailure(asFailure(thrown));
        }
      }
    });
    return () => {
      current = false;
    };
  }, [client, apply, signInAgain, loginHint, domainHint, leave]);

  const open = async (afresh: boolean) => {
    if (afresh) {
      // A new sign-in never asked for anything.
      setByEmail(null);
      setByText(null);
      setNeedNumber(false);
    }
    apply(await findOut(client, afresh, signInAgain));
  };

  async function send(request: () => Promise<SignInAnswer>) {
    if (busy) {
      return;
    }
    setBusy(true);
    setFailure(null);
    setExpired(false);
    setPasswordProblem(null);
    try {
      const answer = await request();
      setPassword("");
      setCode("");
      setNextCode("");
      show(answer);
    } catch (thrown) {
      const failed = asFailure(thrown);
      const code = failed.code ?? "";
      if (GONE.includes(code)) {
        setPassword("");
        setCode("");
        setExpired(true);
        await open(true);
      } else if (OUT_OF_STEP.includes(code)) {
        setPassword("");
        setCode("");
        await open(false);
      } else if (code === ENROLLMENT_NOT_NEEDED) {
        setCode("");
        await open(true);
        setFailure(failed);
      } else if (fieldProblem(failed, text)?.field === "password") {
        // The sign-in still waits for a new password: another one is typed.
        setPasswordProblem(fieldProblem(failed, text)?.message ?? null);
      } else {
        setFailure(failed);
      }
    } finally {
      setBusy(false);
    }
  }

  /** Begins setting up an authenticator application: its QR code and its key are shown once. */
  async function beginApplication() {
    await send(async () => {
      setSettingUp(await client.beginApplicationEnrollment());
      return { status: "pending", step: ENROLLMENT, attemptsLeft: null };
    });
  }

  /**
   * Adds a security key or a passkey: begins its registration, then asks
   * the authenticator. When it makes nothing, nothing is sent and the
   * person tries again, which begins anew.
   */
  async function addKey(passkey: boolean) {
    setKeyNoAnswer(false);
    await send(async () => {
      const registration = await askToCreate(await client.beginKeyEnrollment(passkey));
      if (registration === null) {
        setKeyNoAnswer(true);
        return { status: "pending", step: ENROLLMENT, attemptsLeft: null };
      }
      const name = keyName.trim() === "" ? (passkey ? text.defaultPasskeyName : text.defaultKeyName) : keyName;
      return client.finishKeyEnrollment(registration, name);
    });
  }

  async function startAgain() {
    if (busy) {
      return;
    }
    setBusy(true);
    setFailure(null);
    setExpired(false);
    setPassword("");
    setCode("");
    setRecovering(false);
    setResynchronizing(false);
    setChosen(null);
    setByEmail(null);
    setByText(null);
    setNeedNumber(false);
    setNumberProblem(null);
    setTexted(null);
    setLinking(null);
    setNeedAddress(false);
    setAddressed(null);
    setTaking(null);
    setOwnProvider(false);
    try {
      await client.abandonSignIn();
      await open(true);
    } catch (thrown) {
      // Nothing can be shown but the reason, and the way to try once more.
      setView({ kind: "stopped", failure: asFailure(thrown) });
    } finally {
      setBusy(false);
    }
  }

  /** Chooses a provider, as its button does. Answers whether the page is leaving for it. */
  async function leaveFor(provider: OfferedProvider): Promise<boolean> {
    if (busy) {
      return false;
    }
    // Nobody leaves for a directory: its form is shown here.
    if (provider.isDirectory) {
      setFailure(null);
      setPassword("");
      setCode("");
      setAddressed(null);
      setDirectory(provider);
      return false;
    }
    setBusy(true);
    setFailure(null);
    setExpired(false);
    try {
      leave(await client.chooseProvider(provider.alias));
      return true;
    } catch (thrown) {
      const failed = asFailure(thrown);
      if (GONE.includes(failed.code ?? "")) {
        setExpired(true);
        await open(true);
      } else {
        setFailure(failed);
      }
      return false;
    } finally {
      setBusy(false);
    }
  }

  /**
   * Follows the route of an address: to its one provider at once, saying
   * so, or to its form when it is a directory, the address filled in as the
   * username; to the choice of its providers; or to the words that say
   * there is nothing to offer.
   */
  async function follow(found: Route) {
    switch (following(found)) {
      case "one": {
        const only = found.providers[0];
        if (only === undefined) {
          return;
        }
        if (!only.isDirectory) {
          setTaking(only);
        }
        if (!(await leaveFor(only))) {
          setTaking(null);
        }
        return;
      }
      case "choice":
        setAddressed({ kind: "choice", route: found });
        return;
      case "nothing":
        setAddressed({ kind: "nothing" });
        return;
      default:
        return;
    }
  }

  /**
   * Submits the identifier. A refusal because the tenant's rules do not
   * allow Hodor's own ways for it, which the page meets only when the
   * rules changed while it was open, asks for the route again: the route
   * found is kept in `asked` and the sign-in stays at its first step.
   */
  async function submitOrRoute(typed: string, asked: { route: Route | null }): Promise<SignInAnswer> {
    try {
      return await sendIdentifier(client, typed);
    } catch (thrown) {
      if (asFailure(thrown).code !== NOT_OFFERED) {
        throw thrown;
      }
      const found = await client.routeOf({ address: typed.trim() });
      if (following(found) === "submit") {
        throw thrown;
      }
      asked.route = found;
      return STAY;
    }
  }

  /**
   * Goes on from the first step with what was typed. When the tenant
   * routes by address, its route is asked first, and the identifier is
   * submitted only when the route goes on to the password.
   */
  async function continueFrom(typed: string, askFirst: boolean) {
    stopOffering();
    const asked: { route: Route | null } = { route: null };
    await send(async () => {
      if (askFirst) {
        const found = await client.routeOf({ address: typed.trim() });
        if (following(found) !== "submit") {
          asked.route = found;
          return STAY;
        }
      }
      return submitOrRoute(typed, asked);
    });
    if (asked.route !== null) {
      await follow(asked.route);
    }
  }

  /** Back to the field, from a choice of providers or a route that offers nothing. */
  function backToField() {
    setAddressed(null);
    setOwnProvider(false);
    setFailure(null);
  }

  /**
   * Asks for the challenge, then the authenticator. When the authenticator
   * gives no answer, nothing is submitted: the person tries again.
   */
  async function askSecurityKey() {
    setNoAnswer(false);
    // Without an answer the sign-in still waits for what it waited for: the key's own step, or a choice that offers it.
    const waiting: SignInAnswer =
      view.kind === "step"
        ? { status: "pending", step: view.step, attemptsLeft: null, options: view.options }
        : { status: "pending", step: "webauthn", attemptsLeft: null };
    await send(async () => {
      const answer = await askAuthenticator(await client.webAuthnOptions());
      if (answer === null) {
        setNoAnswer(true);
        return waiting;
      }
      return client.submitWebAuthn(answer);
    });
  }

  /** Stops offering passkeys in the identifier field. */
  function stopOffering() {
    offering.current?.abort();
    offering.current = null;
  }

  /**
   * Signs in with a passkey: asks for the challenge, then the authenticator.
   * When it gives no answer, nothing is submitted and the identifier is
   * still asked for.
   */
  async function askPasskey() {
    stopOffering();
    setPasskeyNoAnswer(false);
    await send(async () => {
      const answer = await askAuthenticator(await client.passkeyOptions());
      if (answer === null) {
        setPasskeyNoAnswer(true);
        return { status: "pending", step: "identifier", attemptsLeft: null };
      }
      return client.submitPasskey(answer);
    });
  }

  /**
   * Asks for a code or a link to be sent to the address typed. The answer
   * is the same whoever the address belongs to. Asked once: asking keeps
   * nothing in the sign-in, so the page's own request for the passkey
   * challenge, stopped first, never makes the server refuse it, and asking
   * again would send a second message.
   */
  async function askByEmail(method: "code" | "link") {
    const address = identifier.trim();
    if (address === "") {
      setNeedAddress(true);
      return;
    }
    if (busy) {
      return;
    }
    stopOffering();
    setNeedAddress(false);
    setBusy(true);
    setFailure(null);
    setExpired(false);
    try {
      await client.askByEmail(method, address, text.locale);
      setCode("");
      setByEmail({ method, address });
      // The rejection of an earlier code is not about this one.
      setView((before) => (before.kind === "step" ? { ...before, rejected: false, shown: before.shown + 1 } : before));
    } catch (thrown) {
      const failed = asFailure(thrown);
      const code = failed.code ?? "";
      if (GONE.includes(code)) {
        setExpired(true);
        await open(true);
      } else if (OUT_OF_STEP.includes(code)) {
        await open(false);
      } else if (code === NOT_OFFERED) {
        await routeRefused(address, failed);
      } else {
        setFailure(failed);
      }
    } finally {
      setBusy(false);
    }
  }

  /**
   * Asks for a text, and starts waiting before another is offered. A
   * refusal `refused` says nothing about is shown; one it handled is not.
   * Asking keeps nothing in the sign-in, so it is never sent twice.
   */
  async function askText(request: () => Promise<void>, refused: (failed: Failure) => boolean = () => false) {
    if (busy) {
      return;
    }
    setBusy(true);
    setFailure(null);
    setExpired(false);
    try {
      await request();
      setCode("");
      setResendReady(false);
      setTexts((count) => count + 1);
      // The rejection of an earlier code is not about this one.
      setView((before) => (before.kind === "step" ? { ...before, rejected: false, shown: before.shown + 1 } : before));
    } catch (thrown) {
      const failed = asFailure(thrown);
      const code = failed.code ?? "";
      if (GONE.includes(code)) {
        setExpired(true);
        await open(true);
      } else if (OUT_OF_STEP.includes(code)) {
        await open(false);
      } else if (!refused(failed)) {
        setFailure(failed);
      }
    } finally {
      setBusy(false);
    }
  }

  /** Texts a code to the person's own number, at the `text_message` step. Nothing is sent until they ask. */
  async function askTextMessage() {
    await askText(async () => {
      setTexted({ ending: ending(await client.askTextMessage()) });
    });
  }

  /**
   * Asks for a code by text message to the number typed, in place of the
   * identifier and the password. The answer is the same whoever the number
   * belongs to; a number that is not one, or of a country the tenant does
   * not list, is said next to its field, since that says nothing about
   * anyone.
   */
  async function askByText(typed: string) {
    const number = typed.trim();
    if (number === "") {
      setNeedNumber(true);
      setNumberProblem(text.phoneNumberInvalid);
      return;
    }
    stopOffering();
    setNumberProblem(null);
    await askText(
      async () => {
        await client.askTextMessageCode(number, text.locale);
        setByText({ number });
        setNeedNumber(false);
      },
      (failed) => {
        const problem = phoneProblem(failed, text);
        if (problem === null) {
          return false;
        }
        setPhoneNumber(number);
        setNeedNumber(true);
        setNumberProblem(problem);
        return true;
      },
    );
  }

  /** "Text me a code": with what was typed when it is a number, otherwise with a field of its own. */
  function textMeACode() {
    if (identifier.trim().startsWith("+")) {
      void askByText(identifier);
      return;
    }
    stopOffering();
    setFailure(null);
    setNumberProblem(null);
    setNeedNumber(true);
  }

  /**
   * A code or a link by email was refused for the address: when its route
   * sends it to the organization's provider, the page says so and follows
   * the route; otherwise it says that this way is not offered.
   */
  async function routeRefused(address: string, failed: Failure) {
    let found: Route;
    try {
      found = await client.routeOf({ address });
    } catch {
      setFailure(failed);
      return;
    }
    if (following(found) === "submit") {
      setFailure(failed);
      return;
    }
    setOwnProvider(true);
    await follow(found);
  }

  const enrolling = view.kind === "step" && view.step === ENROLLMENT;
  // What can be set up is read when the step is shown.
  useEffect(() => {
    if (!enrolling) {
      return undefined;
    }
    let current = true;
    client.enrollmentKinds().then(
      (listed) => {
        if (current) {
          setKinds(listed);
        }
      },
      () => {
        if (current) {
          setKinds([]);
        }
      },
    );
    return () => {
      current = false;
    };
  }, [enrolling, client]);

  const ownWays = route?.ownWays ?? true;
  const byAddress = route?.byAddress ?? false;
  const atFirstStep = view.kind === "step" && view.step === "identifier";
  const waitsByEmail = atFirstStep && byEmail !== null;
  /** The first step shows its field and the route's providers: nothing else stands in their place. */
  const plainFirstStep =
    atFirstStep &&
    directory === null &&
    byEmail === null &&
    byText === null &&
    !needNumber &&
    addressed === null &&
    taking === null;
  /** Hodor's own ways are offered: a field for an identifier or a username, a passkey, a code or a link by email. */
  const asksIdentifier = plainFirstStep && ownWays;
  /** The field is shown: for the identifier, or, when the route allows no own way, for the address whose route is asked. */
  const showsField = plainFirstStep && (ownWays || byAddress);
  const shownAt = view.kind === "step" ? view.shown : -1;
  /** The options of the choice the sign-in waits for; none when it waits for anything else. */
  const options = view.kind === "step" ? view.options : [];
  const choosing = options.length > 0;
  /** A step at which a second factor is asked for, which a recovery code can stand in for. */
  const atSecondFactor = view.kind === "step" && (choosing || SECOND_FACTORS.includes(view.step));
  /**
   * The second factor whose form is shown: the step's own kind, or, at a choice, the option chosen. A choice of
   * one option shows its form at once; a choice of several shows its options until one is chosen.
   */
  let factor: string | null = null;
  if (view.kind === "step" && atSecondFactor && !choosing) {
    factor = view.step;
  } else if (options.length === 1) {
    factor = options[0] ?? null;
  } else if (chosen !== null && options.includes(chosen)) {
    factor = chosen;
  }
  /** The way back to the options is offered only when there are others to go back to. */
  const severalOptions = options.length > 1;

  /** Chooses an option of a choice, or, with `null`, goes back to the options. Nothing is sent. */
  const choose = (kind: string | null) => {
    setChosen(kind);
    setCode("");
    setNoAnswer(false);
    setSwitches((count) => count + 1);
  };
  // Where the browser can, the passkeys it holds are offered in the
  // identifier field. The request is abandoned when the step is left.
  useEffect(() => {
    if (!asksIdentifier) {
      return undefined;
    }
    const controller = new AbortController();
    offering.current = controller;
    void (async () => {
      if (!(await conditionalMediationAvailable()) || controller.signal.aborted) {
        return;
      }
      try {
        const challenge = client.passkeyOptions();
        const pending = pendingChallenges.current;
        pending.add(challenge);
        const options = await challenge.finally(() => pending.delete(challenge));
        if (controller.signal.aborted) {
          return;
        }
        const answer = await askAuthenticator(options, navigator.credentials, {
          mediation: "conditional",
          signal: controller.signal,
        });
        if (answer !== null && !controller.signal.aborted) {
          offering.current = null;
          await send(() => client.submitPasskey(answer));
        }
      } catch {
        // Offering passkeys is a convenience: the identifier is still asked for.
      }
    })();
    return () => controller.abort();
    // `send` is the same procedure on every render; the request starts once per step shown.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [asksIdentifier, shownAt, client]);

  function submit(event: FormEvent, request: () => Promise<SignInAnswer>) {
    event.preventDefault();
    void send(request);
  }

  const told = noticeText(notice, text);
  const brand = useBrand();
  // The tenant's own words, in the language of the page, shown as text.
  const message = brand?.signInMessage[text.locale] ?? null;
  const registrationOpen = brand?.registrationOpen ?? true;

  if (keeping !== null) {
    return (
      <Frame tenant={tenant} title={text.signInTitle} text={text}>
        <VStack gap={4}>
          <Heading level={2}>{text.codesTitle}</Heading>
          <Words>{text.codesLead}</Words>
          <ul className="auth-codes" aria-label={text.codesTitle}>
            {keeping.codes.map((one) => (
              <li key={one}>
                <Text className="auth-code">{one}</Text>
              </li>
            ))}
          </ul>
          <Action
            variant="primary"
            label={text.codesKept}
            onClick={() => {
              const then = keeping.then;
              setKeeping(null);
              show(then);
            }}
          />
        </VStack>
      </Frame>
    );
  }

  const offersApplication = kinds?.includes("authenticator_application") === true;
  const offersKeys =
    webAuthnAvailable() && (kinds?.includes("security_key") === true || kinds?.includes("passkey") === true);

  return (
    <Frame tenant={tenant} title={text.signInTitle} text={text}>
      {message === null ? null : <Words quiet>{message}</Words>}
      {told !== null && view.kind !== "stopped" ? <Notice kind={told.kind}>{told.said}</Notice> : null}
      {expired ? <Notice kind="info">{text.signInExpired}</Notice> : null}
      {failure !== null ? <Notice kind="danger">{describe(failure, text)}</Notice> : null}

      {view.kind === "loading" ? (
        <Words quiet announced>
          {text.loading}
        </Words>
      ) : null}

      {view.kind === "stopped" ? (
        <>
          <Notice kind="danger">{describe(view.failure, text)}</Notice>
          <Action label={text.startAgain} onClick={() => void startAgain()} />
        </>
      ) : null}

      {view.kind === "ended" ? (
        <>
          <Notice kind="danger">{text.signInEnded}</Notice>
          <Action variant="primary" label={text.startAgain} onClick={() => void startAgain()} />
        </>
      ) : null}

      {linking !== null && view.kind === "step" ? (
        <Notice kind="info">{text.linkWaiting(linking.displayName)}</Notice>
      ) : null}

      {view.kind === "step" && view.rejected && !view.linked ? (
        <Notice kind="danger">
          {view.attemptsLeft !== null ? `${text.rejected} ${text.attemptsLeft(view.attemptsLeft)}` : text.rejected}
        </Notice>
      ) : null}

      {view.kind === "step" && view.step === "identifier" && directory !== null ? (
        <Form
          key={`directory-${view.shown}`}
          onSubmit={(event) =>
            submit(event, async () => {
              // Wait for the sign-in update, never for the authenticator. Do not replay a password.
              await Promise.allSettled(pendingChallenges.current);
              return client.signInWithDirectory(directory.alias, identifier, password);
            })
          }
        >
          <Field
            label={text.directoryIdentifierLabel(directory.displayName)}
            name="identifier"
            autoComplete="username"
            verbatim
            autoFocus
            value={identifier}
            onChange={setIdentifier}
          />
          <PasswordField
            text={text}
            label={text.passwordLabel}
            name="password"
            autoComplete="current-password"
            value={password}
            onChange={setPassword}
          />
          <Submit label={text.signIn} busy={busy} text={text} />
          <Action
            variant="ghost"
            label={text.otherWays}
            onClick={() => {
              setDirectory(null);
              setFailure(null);
              setPassword("");
              setCode("");
            }}
          />
        </Form>
      ) : null}

      {view.kind === "step" && waitsByEmail && byEmail.method === "code" ? (
        <Form key={`email-code-${view.shown}`} onSubmit={(event) => submit(event, () => client.submitEmailCode(code))}>
          <Notice kind="info">{text.emailCodeSent(byEmail.address)}</Notice>
          <Field
            label={text.emailCodeLabel}
            hint={text.emailCodeHint}
            name="email-code"
            autoComplete="one-time-code"
            inputMode="numeric"
            autoFocus
            verbatim
            value={code}
            onChange={setCode}
          />
          <Submit label={text.signIn} busy={busy} text={text} />
          <Action variant="ghost" label={text.sendAnotherCode} busy={busy} onClick={() => void askByEmail("code")} />
          <Action variant="ghost" label={text.useAnotherIdentifier} onClick={() => void startAgain()} />
        </Form>
      ) : null}

      {view.kind === "step" && waitsByEmail && byEmail.method === "link" ? (
        <>
          <Notice kind="info">{text.emailLinkSent(byEmail.address)}</Notice>
          <Ways>
            <li>
              <Action variant="ghost" label={text.sendAnotherLink} busy={busy} onClick={() => void askByEmail("link")} />
            </li>
            <li>
              <Action variant="ghost" label={text.useAnotherIdentifier} onClick={() => void startAgain()} />
            </li>
          </Ways>
        </>
      ) : null}

      {ownProvider && atFirstStep ? <Notice kind="info">{text.organizationOwnProvider}</Notice> : null}

      {atFirstStep && taking !== null ? (
        <Words announced>{text.takingYouTo(taking.displayName)}</Words>
      ) : null}

      {atFirstStep && taking === null && addressed?.kind === "choice" ? (
        <>
          <Words>{text.organizationSignsYouInWith}</Words>
          <Ways>
            {addressed.route.providers.map((provider) => (
              <li key={provider.alias}>
                <Action
                  icon={KeyRound}
                  label={text.continueWith(provider.displayName)}
                  busy={busy}
                  onClick={() => void leaveFor(provider)}
                />
              </li>
            ))}
            {addressed.route.ownWays ? (
              <li>
                <Action
                  label={text.continueWithPassword}
                  busy={busy}
                  onClick={() => {
                    setAddressed(null);
                    setOwnProvider(false);
                    void continueFrom(identifier, false);
                  }}
                />
              </li>
            ) : null}
            <li>
              <Action variant="ghost" label={text.useAnotherIdentifier} onClick={backToField} />
            </li>
          </Ways>
        </>
      ) : null}

      {atFirstStep && taking === null && addressed?.kind === "nothing" ? (
        <>
          <Notice kind="danger">{text.organizationSignInUnavailable}</Notice>
          <Action variant="ghost" label={text.useAnotherIdentifier} onClick={backToField} />
        </>
      ) : null}

      {plainFirstStep && !ownWays && !byAddress && providers.length === 0 ? (
        <Notice kind="danger">{text.organizationSignInUnavailable}</Notice>
      ) : null}

      {view.kind === "step" && showsField ? (
        <Form
          key={view.shown}
          onSubmit={(event) => {
            event.preventDefault();
            // A phone number has no domain to route by.
            void continueFrom(identifier, byAddress && !identifier.trim().startsWith("+"));
          }}
        >
          {passkeyNoAnswer && ownWays ? <Notice kind="danger">{text.passkeyNoAnswer}</Notice> : null}
          <Field
            label={ownWays ? text.identifierLabel : text.emailLabel}
            name="identifier"
            autoComplete={ownWays ? "username webauthn" : "email"}
            verbatim
            autoFocus
            value={identifier}
            onChange={setIdentifier}
          />
          {needAddress ? <Notice kind="danger">{text.typeAddressFirst}</Notice> : null}
          <Submit label={text.continue} busy={busy} text={text} />
          {ownWays && webAuthnAvailable() ? (
            <Action icon={Fingerprint} label={text.signInWithPasskey} busy={busy} onClick={() => void askPasskey()} />
          ) : null}
          {ownWays && byEmailOffered.code ? (
            <Action icon={Mail} label={text.emailMeACode} busy={busy} onClick={() => void askByEmail("code")} />
          ) : null}
          {ownWays && byEmailOffered.link ? (
            <Action icon={Mail} label={text.emailMeALink} busy={busy} onClick={() => void askByEmail("link")} />
          ) : null}
          {ownWays && byTextOffered ? <Action icon={MessageSquare} label={text.textMeACode} busy={busy} onClick={textMeACode} /> : null}
        </Form>
      ) : null}

      {view.kind === "step" && atFirstStep && needNumber && byText === null ? (
        <Form
          key={`phone-${view.shown}`}
          onSubmit={(event) => {
            event.preventDefault();
            void askByText(phoneNumber);
          }}
        >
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
          <Submit label={text.textMeACode} busy={busy} text={text} />
          <Action
            variant="ghost"
            label={text.otherWays}
            onClick={() => {
              setNeedNumber(false);
              setNumberProblem(null);
              setFailure(null);
            }}
          />
        </Form>
      ) : null}

      {view.kind === "step" && atFirstStep && byText !== null ? (
        <Form
          key={`text-message-code-${view.shown}`}
          onSubmit={(event) => submit(event, () => client.submitTextMessageCode(code))}
        >
          <Notice kind="info">{text.textMessageCodeSent}</Notice>
          <Field
            label={text.textMessageCodeLabel}
            hint={text.textMessageCodeHint}
            name="text-message-code"
            autoComplete="one-time-code"
            inputMode="numeric"
            autoFocus
            verbatim
            value={code}
            onChange={setCode}
          />
          <Submit label={text.signIn} busy={busy} text={text} />
          {resendReady ? (
            <Action variant="ghost" label={text.sendAnotherCode} busy={busy} onClick={() => void askByText(byText.number)} />
          ) : null}
          <Action variant="ghost" label={text.useAnotherNumber} onClick={() => void startAgain()} />
        </Form>
      ) : null}

      {plainFirstStep && providers.length > 0 ? (
        <>
          {showsField ? <p className="auth-divider">{text.or}</p> : null}
          <Ways>
            {providers.map((provider) => (
              <li key={provider.alias}>
                <Action
                  icon={KeyRound}
                  label={text.continueWith(provider.displayName)}
                  busy={busy}
                  onClick={() => void leaveFor(provider)}
                />
              </li>
            ))}
          </Ways>
        </>
      ) : null}

      {view.kind === "step" && view.step === "password" ? (
        <Form
          key={view.shown}
          onSubmit={(event) => submit(event, () => client.submitPassword(password))}
        >
          {identifier !== "" ? (
            <>
              <Words quiet>{text.signingInAs(identifier)}</Words>
              {/* Not shown and not reachable: it tells a password manager whose password this is. */}
              <input
                className="auth-hidden"
                type="text"
                name="identifier"
                autoComplete="username"
                value={identifier}
                readOnly
                tabIndex={-1}
                aria-hidden="true"
              />
            </>
          ) : null}
          <PasswordField
            text={text}
            label={text.passwordLabel}
            name="password"
            autoComplete="current-password"
            autoFocus
            value={password}
            onChange={setPassword}
          />
          <Submit label={text.signIn} busy={busy} text={text} />
          <Action variant="ghost" label={text.useAnotherIdentifier} onClick={() => void startAgain()} />
        </Form>
      ) : null}

      {view.kind === "step" && view.step === NEW_PASSWORD ? (
        <Form key={view.shown} onSubmit={(event) => submit(event, () => client.submitNewPassword(password))}>
          <Words>{text.newPasswordStepLead}</Words>
          {identifier !== "" ? (
            /* Not shown and not reachable: it tells a password manager whose password this is. */
            <input
              className="auth-hidden"
              type="text"
              name="identifier"
              autoComplete="username"
              value={identifier}
              readOnly
              tabIndex={-1}
              aria-hidden="true"
            />
          ) : null}
          <PasswordField
            text={text}
            label={text.newPasswordLabel}
            hint={text.newPasswordHint}
            name="new-password"
            autoComplete="new-password"
            autoFocus
            value={password}
            error={passwordProblem}
            onChange={setPassword}
          />
          <Submit label={text.chooseNewPassword} busy={busy} text={text} />
          <Action variant="ghost" label={text.startAgain} onClick={() => void startAgain()} />
        </Form>
      ) : null}

      {view.kind === "step" && atSecondFactor && !recovering && choosing && factor === null ? (
        <VStack gap={4}>
          {identifier !== "" ? <Words quiet>{text.signingInAs(identifier)}</Words> : null}
          <Words>{text.choiceLead}</Words>
          <Ways>
            {options.map((kind) => (
              <li key={kind}>
                <Action label={optionLabel(kind, text)} onClick={() => choose(kind)} />
              </li>
            ))}
          </Ways>
          <Action variant="ghost" label={text.useRecoveryCode} onClick={() => switchTo(true)} />
          <Action variant="ghost" label={text.useAnotherIdentifier} onClick={() => void startAgain()} />
        </VStack>
      ) : null}

      {view.kind === "step" && atSecondFactor && !recovering && factor !== null && !SECOND_FACTORS.includes(factor) ? (
        <>
          {/* An option this page has no form for: it says so rather than guess, and the others stay offered. */}
          <Notice kind="danger">{text.unknownStep}</Notice>
          {severalOptions ? <Action label={text.chooseAnotherWay} onClick={() => choose(null)} /> : null}
          <Action variant="ghost" label={text.useRecoveryCode} onClick={() => switchTo(true)} />
          <Action variant="ghost" label={text.startAgain} onClick={() => void startAgain()} />
        </>
      ) : null}

      {view.kind === "step" && atSecondFactor && recovering ? (
        <Form key={view.shown} onSubmit={(event) => submit(event, () => client.submitRecoveryCode(code))}>
          {identifier !== "" ? <Words quiet>{text.signingInAs(identifier)}</Words> : null}
          <Field
            label={text.recoveryCodeLabel}
            hint={text.recoveryCodeHint}
            name="recovery-code"
            autoComplete="off"
            autoFocus
            verbatim
            inputRef={codeField}
            value={code}
            onChange={setCode}
          />
          <Submit label={text.signIn} busy={busy} text={text} />
          <Action
            variant="ghost"
            label={backFromRecovery(factor, text)}
            onClick={() => switchTo(false)}
          />
          <Action variant="ghost" label={text.useAnotherIdentifier} onClick={() => void startAgain()} />
        </Form>
      ) : null}

      {view.kind === "step" && atSecondFactor && factor === "totp" && !recovering ? (
        <Form key={view.shown} onSubmit={(event) => submit(event, () => client.submitTotp(code))}>
          {identifier !== "" ? <Words quiet>{text.signingInAs(identifier)}</Words> : null}
          <Field
            label={text.totpLabel}
            hint={text.totpHint}
            name="code"
            autoComplete="one-time-code"
            inputMode="numeric"
            autoFocus
            verbatim
            inputRef={codeField}
            value={code}
            onChange={setCode}
          />
          <Submit label={text.signIn} busy={busy} text={text} />
          <Action
            variant="ghost"
            label={text.useRecoveryCode}
            onClick={() => switchTo(true)}
          />
          {severalOptions ? (
            <Action variant="ghost" label={text.chooseAnotherWay} onClick={() => choose(null)} />
          ) : null}
          <Action variant="ghost" label={text.useAnotherIdentifier} onClick={() => void startAgain()} />
        </Form>
      ) : null}

      {view.kind === "step" && atSecondFactor && factor === "hotp" && !recovering && !resynchronizing ? (
        <Form key={view.shown} onSubmit={(event) => submit(event, () => client.submitHotp(code))}>
          {identifier !== "" ? <Words quiet>{text.signingInAs(identifier)}</Words> : null}
          <Field
            label={text.hotpLabel}
            hint={text.hotpHint}
            name="code"
            autoComplete="one-time-code"
            inputMode="numeric"
            autoFocus
            verbatim
            inputRef={codeField}
            value={code}
            onChange={setCode}
          />
          <Submit label={text.signIn} busy={busy} text={text} />
          {view.rejected ? (
            <Action
              variant="ghost"
              label={text.hotpNotAccepted}
              onClick={() => {
                setCode("");
                setResynchronizing(true);
              }}
            />
          ) : null}
          <Action variant="ghost" label={text.useRecoveryCode} onClick={() => switchTo(true)} />
          {severalOptions ? (
            <Action variant="ghost" label={text.chooseAnotherWay} onClick={() => choose(null)} />
          ) : null}
          <Action variant="ghost" label={text.useAnotherIdentifier} onClick={() => void startAgain()} />
        </Form>
      ) : null}

      {view.kind === "step" && atSecondFactor && factor === "hotp" && !recovering && resynchronizing ? (
        <Form
          key={`resynchronize-${view.shown}`}
          onSubmit={(event) => submit(event, () => client.submitHotp(code, nextCode))}
        >
          <Words>{text.hotpResynchronizeLead}</Words>
          <Field
            label={text.hotpFirstCodeLabel}
            name="code"
            autoComplete="one-time-code"
            inputMode="numeric"
            autoFocus
            verbatim
            value={code}
            onChange={setCode}
          />
          <Field
            label={text.hotpNextCodeLabel}
            name="next-code"
            autoComplete="off"
            inputMode="numeric"
            verbatim
            value={nextCode}
            onChange={setNextCode}
          />
          <Submit label={text.signIn} busy={busy} text={text} />
          <Action
            variant="ghost"
            label={text.hotpOneCode}
            onClick={() => {
              setCode("");
              setNextCode("");
              setResynchronizing(false);
            }}
          />
          <Action variant="ghost" label={text.useRecoveryCode} onClick={() => switchTo(true)} />
        </Form>
      ) : null}

      {view.kind === "step" && atSecondFactor && factor === "text_message" && !recovering && texted === null ? (
        <Form
          key={`text-message-${view.shown}`}
          onSubmit={(event) => {
            event.preventDefault();
            void askTextMessage();
          }}
        >
          {identifier !== "" ? <Words quiet>{text.signingInAs(identifier)}</Words> : null}
          <Words>{text.textMessageLead}</Words>
          <Submit label={text.textMessageAsk} busy={busy} text={text} />
          <Action variant="ghost" label={text.useRecoveryCode} onClick={() => switchTo(true)} />
          {severalOptions ? (
            <Action variant="ghost" label={text.chooseAnotherWay} onClick={() => choose(null)} />
          ) : null}
          <Action variant="ghost" label={text.useAnotherIdentifier} onClick={() => void startAgain()} />
        </Form>
      ) : null}

      {view.kind === "step" && atSecondFactor && factor === "text_message" && !recovering && texted !== null ? (
        <Form key={view.shown} onSubmit={(event) => submit(event, () => client.submitTextMessage(code))}>
          <Notice kind="info">{text.textMessageSentTo(texted.ending)}</Notice>
          <Field
            label={text.textMessageCodeLabel}
            hint={text.textMessageCodeHint}
            name="code"
            autoComplete="one-time-code"
            inputMode="numeric"
            autoFocus
            verbatim
            inputRef={codeField}
            value={code}
            onChange={setCode}
          />
          <Submit label={text.signIn} busy={busy} text={text} />
          {resendReady ? (
            <Action variant="ghost" label={text.sendAnotherCode} busy={busy} onClick={() => void askTextMessage()} />
          ) : null}
          <Action variant="ghost" label={text.useRecoveryCode} onClick={() => switchTo(true)} />
          {severalOptions ? (
            <Action variant="ghost" label={text.chooseAnotherWay} onClick={() => choose(null)} />
          ) : null}
          <Action variant="ghost" label={text.useAnotherIdentifier} onClick={() => void startAgain()} />
        </Form>
      ) : null}

      {view.kind === "step" && atSecondFactor && factor === "webauthn" && !recovering ? (
        <Form
          key={view.shown}
          onSubmit={(event) => {
            event.preventDefault();
            void askSecurityKey();
          }}
        >
          {noAnswer ? <Notice kind="danger">{text.securityKeyNoAnswer}</Notice> : null}
          {webAuthnAvailable() ? (
            <>
              <Words>{text.securityKeyLead}</Words>
              <Submit label={text.useSecurityKey} busy={busy} text={text} />
            </>
          ) : (
            <Notice kind="danger">{text.securityKeyUnavailable}</Notice>
          )}
          <Action variant="ghost" label={text.useRecoveryCode} onClick={() => switchTo(true)} />
          {severalOptions ? (
            <Action variant="ghost" label={text.chooseAnotherWay} onClick={() => choose(null)} />
          ) : null}
          <Action variant="ghost" label={text.startAgain} onClick={() => void startAgain()} />
        </Form>
      ) : null}

      {enrolling && settingUp !== null ? (
        <Form
          key={`enrollment-${view.shown}`}
          onSubmit={(event) => submit(event, () => client.finishApplicationEnrollment(code.replace(/\s/g, "")))}
        >
          <Words>{text.setUpLead}</Words>
          <QrCode value={settingUp.uri} label={text.qrLabel} />
          <VStack gap={1}>
            <Text as="p" type="supporting" color="secondary">
              {text.secretLabel}
            </Text>
            <Text as="p" className="auth-code">
              {grouped(settingUp.secret)}
            </Text>
          </VStack>
          <Field
            label={text.totpLabel}
            hint={text.totpHint}
            name="code"
            autoComplete="one-time-code"
            inputMode="numeric"
            autoFocus
            verbatim
            value={code}
            onChange={setCode}
          />
          <Submit label={text.confirmAndSignIn} busy={busy} text={text} />
          <Action
            variant="ghost"
            label={text.chooseAnotherWay}
            onClick={() => {
              setCode("");
              setSettingUp(null);
            }}
          />
        </Form>
      ) : null}

      {enrolling && settingUp === null ? (
        <VStack gap={4}>
          <Words>{text.enrollLead}</Words>
          {kinds === null ? (
            <Words quiet announced>
              {text.loading}
            </Words>
          ) : null}
          {offersApplication ? (
            <Action
              variant="primary"
              label={text.setUpApplication}
              busy={busy}
              onClick={() => void beginApplication()}
            />
          ) : null}
          {offersKeys ? (
            <VStack gap={2}>
              <Words>{text.enrollKeysLead}</Words>
              {keyNoAnswer ? <Notice kind="danger">{text.keyNoAnswer}</Notice> : null}
              <Field
                label={text.keyNameLabel}
                hint={text.keyNameHint}
                name="key-name"
                autoComplete="off"
                value={keyName}
                onChange={setKeyName}
              />
              {kinds?.includes("security_key") === true ? (
                <Action label={text.addSecurityKey} busy={busy} onClick={() => void addKey(false)} />
              ) : null}
              {kinds?.includes("passkey") === true ? (
                <Action label={text.addPasskey} busy={busy} onClick={() => void addKey(true)} />
              ) : null}
            </VStack>
          ) : null}
          {kinds !== null && !offersApplication && !offersKeys ? (
            <Notice kind="danger">{text.nothingToSetUp}</Notice>
          ) : null}
          <Action variant="ghost" label={text.useAnotherIdentifier} onClick={() => void startAgain()} />
        </VStack>
      ) : null}

      {view.kind === "step" && !choosing && !KNOWN_STEPS.includes(view.step) ? (
        <>
          <Notice kind="danger">{text.unknownStep}</Notice>
          <Action label={text.startAgain} onClick={() => void startAgain()} />
        </>
      ) : null}

      <Ways>
        <li>
          <PageLink href={path("recover")}>{text.forgotPassword}</PageLink>
        </li>
        {registrationOpen ? (
          <li>
            {text.noAccountYet} <PageLink href={path("register")}>{text.register}</PageLink>
          </li>
        ) : null}
      </Ways>
    </Frame>
  );
}
