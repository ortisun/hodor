import { type NoticeName, type PageName, pathOf, type Place, type ProviderAnswer } from "./address";
import type { Client } from "./client";
import type { Messages } from "./messages";
import { AccountPage } from "./pages/AccountPage";
import { AskPage } from "./pages/AskPage";
import { ComingBackPage } from "./pages/ComingBackPage";
import { AcceptInvitationPage } from "./pages/AcceptInvitationPage";
import { ConfirmEmailPage } from "./pages/ConfirmEmailPage";
import { ConsentPage } from "./pages/ConsentPage";
import { FinishPage } from "./pages/FinishPage";
import { DataPage } from "./pages/DataPage";
import { DevicePage } from "./pages/DevicePage";
import { IdentitiesPage } from "./pages/IdentitiesPage";
import { AttributesPage } from "./pages/AttributesPage";
import { ProfilePage } from "./pages/ProfilePage";
import { SecurityPage } from "./pages/SecurityPage";
import { SessionsPage } from "./pages/SessionsPage";
import { SignInLinkPage } from "./pages/SignInLinkPage";
import { SignInPage } from "./pages/SignInPage";
import { SignedOutPage } from "./pages/SignedOutPage";
import { SignOutPage } from "./pages/SignOutPage";
import { Frame } from "./parts/Frame";
import { PageLink, Ways, Words } from "./parts/Words";

export interface AppProps {
  place: Place;
  client: Client;
  text: Messages;
  /** Something to tell the person, named by the page that sent them here. */
  notice: NoticeName | null;
  /** The token of a link from a message, when the address carries one. */
  token: string | null;
  go: (page: PageName, notice?: NoticeName) => void;
  /** Sends the browser to another site: an identity provider. */
  leave: (url: string) => void;
  /** What an identity provider put in the address, on the page it sends people back to. */
  providerAnswer: ProviderAnswer;
  /** An application's request, or a change of factors, waits for a new sign-in. */
  signInAgain?: boolean;
  /** An application's request waits for this person to register and sign in. */
  forApplication?: boolean;
  /** The identifier an application suggested, to fill the sign-in field. */
  loginHint?: string | null;
  /** The domain of the person's organization an application named, whose route the sign-in page asks for. */
  domainHint?: string | null;
  /** Where a completed sign-in goes when nothing else is said. */
  afterSignIn?: PageName;
  /** Sends the person to sign in again and come back to the security, the profile, the linked identities or the data page. */
  reauthenticate?: () => void;
  /** The signed-out page goes on to the finish of an application's request to sign out. */
  continuesLogout?: boolean;
  /** The signed-out page goes back to the sessions page, after one application was signed out. */
  continuesSessions?: boolean;
  /** The code a device's address carried, for the device page to fill in. */
  userCode?: string | null;
}

/** Shows the page the address names. */
export function App({
  place,
  client,
  text,
  notice,
  token,
  go,
  leave,
  providerAnswer,
  signInAgain = false,
  forApplication = false,
  loginHint = null,
  domainHint = null,
  afterSignIn = "account",
  reauthenticate = () => undefined,
  continuesLogout = false,
  continuesSessions = false,
  userCode = null,
}: AppProps) {
  const { tenant, base } = place;
  const page = { tenant, base, client, text, go, leave, path: (name: PageName) => pathOf(base, name) };

  switch (place.page) {
    case "sign-in":
      return (
        <SignInPage
          {...page}
          notice={notice}
          signInAgain={signInAgain}
          loginHint={loginHint}
          domainHint={domainHint}
          afterSignIn={afterSignIn}
        />
      );
    case "register":
      return <AskPage {...page} purpose="registration" forApplication={forApplication} />;
    case "recover":
      return <AskPage {...page} purpose="recovery" />;
    case "complete-registration":
      return <FinishPage {...page} purpose="registration" token={token} />;
    case "reset-password":
      return <FinishPage {...page} purpose="recovery" token={token} />;
    case "account":
      return <AccountPage {...page} />;
    case "sign-out":
      return <SignOutPage {...page} />;
    case "signed-out":
      return <SignedOutPage {...page} continuesLogout={continuesLogout} continuesSessions={continuesSessions} />;
    case "sessions":
      return <SessionsPage {...page} notice={notice} />;
    case "identities":
      return <IdentitiesPage {...page} notice={notice} reauthenticate={reauthenticate} />;
    case "security":
      return <SecurityPage {...page} reauthenticate={reauthenticate} />;
    case "profile":
      return <ProfilePage {...page} reauthenticate={reauthenticate} />;
    case "attributes":
      return <AttributesPage {...page} />;
    case "data":
      return <DataPage {...page} reauthenticate={reauthenticate} />;
    case "consent":
      return <ConsentPage {...page} />;
    case "device":
      return <DevicePage {...page} userCode={userCode} />;
    case "accept-invitation":
      return <AcceptInvitationPage {...page} token={token} />;
    case "sign-in-link":
      return <SignInLinkPage {...page} token={token} />;
    case "confirm-email":
      return <ConfirmEmailPage {...page} token={token} />;
    case "provider-callback":
      return <ComingBackPage {...page} provider={place.provider ?? ""} answer={providerAnswer} />;
    default:
      return (
        <Frame tenant={tenant} title={text.pageNotFoundTitle} text={text}>
          <Words>{text.pageNotFound}</Words>
          <Ways>
            <li>
              <PageLink href={pathOf(base, "sign-in")}>{text.goToSignIn}</PageLink>
            </li>
          </Ways>
        </Frame>
      );
  }
}
