// What a browser remembers of the pages: the language and the appearance
// the person chose in it, in local storage, for every tenant of this host.
// Nothing of it is sent to the server. See Decision 0119 and
// docs/architecture/hosted-pages.md, "Language" and "Appearance".

/** The key under which the chosen language is kept. */
export const LANGUAGE_KEY = "hodor-pages-language";
/** The key under which the chosen appearance is kept. */
export const MODE_KEY = "hodor-pages-mode";

/** The appearance a person chooses: the device's, light or dark. */
export type Appearance = "device" | "light" | "dark";

/** The mode the design system is given: `system` follows the device, and its changes. */
export type Mode = "light" | "dark" | "system";

/** The part of `Storage` the pages use, so that a test can give its own. */
export interface Remembered {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

/** The language chosen in this browser, if one of `locales` was; `null` until then. */
export function rememberedLanguage(storage: Remembered | null, locales: readonly string[]): string | null {
  try {
    const kept = storage?.getItem(LANGUAGE_KEY) ?? null;
    return locales.find((locale) => locale === kept) ?? null;
  } catch {
    return null;
  }
}

/** The appearance chosen in this browser; the device's until one is. */
export function rememberedAppearance(storage: Remembered | null): Appearance {
  try {
    const kept = storage?.getItem(MODE_KEY) ?? null;
    return kept === "light" || kept === "dark" ? kept : "device";
  } catch {
    return "device";
  }
}

/** Keeps a choice. A browser that refuses keeps it for the page it was made on. */
export function remember(storage: Remembered | null, key: string, value: string): void {
  try {
    storage?.setItem(key, value);
  } catch {
    // The choice lasts for this page only.
  }
}

/** The mode to show: the one chosen, or the device's. */
export function modeOf(appearance: Appearance): Mode {
  return appearance === "device" ? "system" : appearance;
}
