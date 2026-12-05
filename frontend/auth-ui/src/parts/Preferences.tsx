import { createContext, useContext, useId } from "react";
import { LANGUAGES, type Messages } from "../messages";
import type { Appearance } from "../preferences";

/** The language and the appearance shown, and the ways to choose them. */
export interface PreferencesValue {
  /** The locale of the language shown. */
  language: string;
  appearance: Appearance;
  chooseLanguage: (locale: string) => void;
  chooseAppearance: (appearance: Appearance) => void;
}

/** Given by the root of the pages. Without it, a page shows no choice: a test of one page needs none. */
export const PreferencesContext = createContext<PreferencesValue | null>(null);

/**
 * The end of every page: the language and the appearance, in the browser's
 * own select fields, which the design system has no control for. A choice
 * is shown at once; nothing of it is sent to the server.
 */
export function PreferenceFields({ text }: { text: Messages }) {
  const preferences = useContext(PreferencesContext);
  const languageId = useId();
  const appearanceId = useId();
  if (preferences === null) {
    return null;
  }
  return (
    <div className="auth-preferences">
      <div className="auth-native-field">
        <label htmlFor={languageId}>{text.languageLabel}</label>
        <select
          id={languageId}
          name="language"
          value={preferences.language}
          onChange={(event) => preferences.chooseLanguage(event.target.value)}
        >
          {LANGUAGES.map((language) => (
            // Each language is named in itself.
            <option key={language.locale} value={language.locale} lang={language.locale}>
              {language.languageName}
            </option>
          ))}
        </select>
      </div>
      <div className="auth-native-field">
        <label htmlFor={appearanceId}>{text.appearanceLabel}</label>
        <select
          id={appearanceId}
          name="appearance"
          value={preferences.appearance}
          onChange={(event) => {
            const chosen = event.target.value;
            if (chosen === "device" || chosen === "light" || chosen === "dark") {
              preferences.chooseAppearance(chosen);
            }
          }}
        >
          <option value="device">{text.appearanceDevice}</option>
          <option value="light">{text.appearanceLight}</option>
          <option value="dark">{text.appearanceDark}</option>
        </select>
      </div>
    </div>
  );
}
