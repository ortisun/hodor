import "@fontsource/ibm-plex-sans/latin-400.css";
import "@fontsource/ibm-plex-sans/latin-500.css";
import "@fontsource/ibm-plex-sans/latin-600.css";
import "@fontsource/ibm-plex-sans/latin-ext-400.css";
import "@fontsource/ibm-plex-sans/latin-ext-500.css";
import "@fontsource/ibm-plex-sans/latin-ext-600.css";
import "@astryxdesign/core/reset.css";
import "@astryxdesign/core/astryx.css";
import "./auth-ui.css";

import { Theme } from "@astryxdesign/core/theme";
import { useCallback, useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  continuationOf,
  continuesAuthorization,
  continuesDevice,
  domainHintOf,
  loginHintOf,
  type NoticeName,
  noticeOf,
  type PageName,
  pathOf,
  type Place,
  placeOf,
  providerAnswerOf,
  type ProviderAnswer,
  signedOutContinuation,
  signInAgainPath,
  tokenOf,
  uiLocalesOf,
  userCodeOf,
} from "./address";
import { App } from "./App";
import { defaultThemeSlug, themes } from "./astryx-themes";
import { describeTenant, loadTheme } from "./brand";
import { Client, type TenantDescription } from "./client";
import { chooseMessages, LANGUAGES } from "./messages";
import { BrandContext } from "./parts/Brand";
import { PreferencesContext, type PreferencesValue } from "./parts/Preferences";
import {
  type Appearance,
  LANGUAGE_KEY,
  MODE_KEY,
  modeOf,
  remember,
  type Remembered,
  rememberedAppearance,
  rememberedLanguage,
} from "./preferences";

/** The page a completed sign-in goes back to, when nothing else is said. */
function afterSignInOf(continuation: ReturnType<typeof continuationOf>, search: string): PageName {
  if (continuesDevice(search)) {
    return "device";
  }
  return continuation === "security" ||
    continuation === "profile" ||
    continuation === "identities" ||
    continuation === "data"
    ? continuation
    : "account";
}

/** The browser's local storage, or nothing when it refuses to give it. */
function storage(): Remembered | null {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

interface PagesProps {
  place: Place;
  client: Client;
  /** The tenant's description, when it could be read. */
  brand: TenantDescription | null;
  notice: NoticeName | null;
  token: string | null;
  providerAnswer: ProviderAnswer;
  /** The query string the page was opened with, read before anything is taken out of it. */
  search: string;
}

/**
 * The pages, in the language and the appearance chosen in this browser.
 * A chosen language comes before an application's `ui_locales` and the
 * browser's own languages, then the tenant's default language; until one
 * is chosen, the appearance follows the device.
 */
function Pages({ place, client, brand, notice, token, providerAnswer, search }: PagesProps) {
  const [chosenLanguage, setChosenLanguage] = useState(() =>
    rememberedLanguage(
      storage(),
      LANGUAGES.map((language) => language.locale),
    ),
  );
  const [appearance, setAppearance] = useState<Appearance>(() => rememberedAppearance(storage()));
  const text = useMemo(
    () =>
      chooseMessages(
        [...(chosenLanguage === null ? [] : [chosenLanguage]), ...uiLocalesOf(search), ...navigator.languages],
        brand?.defaultLanguage,
      ),
    [chosenLanguage, search, brand],
  );

  useEffect(() => {
    document.documentElement.lang = text.locale;
  }, [text]);

  const go = useCallback(
    (page: PageName, told?: NoticeName) => {
      window.location.assign(pathOf(place.base, page, told));
    },
    [place.base],
  );
  const leave = useCallback((url: string) => window.location.assign(url), []);

  const preferences = useMemo<PreferencesValue>(
    () => ({
      language: text.locale,
      appearance,
      chooseLanguage: (locale) => {
        setChosenLanguage(locale);
        remember(storage(), LANGUAGE_KEY, locale);
      },
      chooseAppearance: (chosen) => {
        setAppearance(chosen);
        remember(storage(), MODE_KEY, chosen);
      },
    }),
    [text, appearance],
  );

  const signedOutGoesTo = signedOutContinuation(search);
  return (
    <Theme theme={themes[defaultThemeSlug]} mode={modeOf(appearance)}>
      <BrandContext.Provider value={brand}>
        <PreferencesContext.Provider value={preferences}>
          <App
            place={place}
            client={client}
            text={text}
            notice={notice}
            token={token}
            go={go}
            leave={leave}
            providerAnswer={providerAnswer}
            signInAgain={continuationOf(search) !== null}
            forApplication={continuesAuthorization(search)}
            loginHint={loginHintOf(search)}
            domainHint={domainHintOf(search)}
            afterSignIn={afterSignInOf(continuationOf(search), search)}
            reauthenticate={() =>
              window.location.assign(
                signInAgainPath(
                  place.base,
                  place.page === "profile" || place.page === "identities" || place.page === "data"
                    ? place.page
                    : "security",
                ),
              )
            }
            continuesLogout={signedOutGoesTo === "logout"}
            continuesSessions={signedOutGoesTo === "sessions"}
            userCode={place.page === "device" ? userCodeOf(search) : null}
          />
        </PreferencesContext.Provider>
      </BrandContext.Provider>
    </Theme>
  );
}

const root = document.getElementById("root");
const place = placeOf(window.location.pathname, window.location.hostname);

// The server serves this application only at addresses `placeOf`
// understands; anything else is left as an empty page.
if (root !== null && place !== null) {
  const search = window.location.search;
  const notice = noticeOf(window.location.search);
  const providerAnswer = providerAnswerOf(window.location.search);
  // What a provider sent back is read once and taken out of the address,
  // so that the code stays out of the browser's history.
  const token = tokenOf(window.location.hash);
  // The token of a link to sign in, or to confirm a new address, is read
  // once and taken out of the address, so that it does not stay in the
  // browser's history.
  // A device's code is read once and taken out of the address: the page
  // fills its field in with it, and a reload does not offer it again.
  if (place.page === "sign-in-link" || place.page === "confirm-email" || place.page === "device") {
    window.history.replaceState(null, "", window.location.pathname);
  }
  if (notice !== null || place.page === "provider-callback") {
    // Said once: reloading the page does not say it again.
    window.history.replaceState(null, "", window.location.pathname + window.location.hash);
  }

  // The tenant's description comes first: the page shows the tenant as
  // its brand says from the start, in its theme's colors.
  const client = new Client(place.base);
  void describeTenant(client).then(async (brand) => {
    if (brand?.theme) {
      await loadTheme(brand.theme);
    }
    createRoot(root).render(
      <Pages
        place={place}
        client={client}
        brand={brand}
        notice={notice}
        token={token}
        providerAnswer={providerAnswer}
        search={search}
      />,
    );
  });
}
