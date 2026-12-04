import { describe, expect, it } from "vitest";
import {
  LANGUAGE_KEY,
  MODE_KEY,
  modeOf,
  remember,
  type Remembered,
  rememberedAppearance,
  rememberedLanguage,
} from "./preferences";

function storage(kept: Record<string, string> = {}): Remembered & { kept: Record<string, string> } {
  return {
    kept,
    getItem: (key) => kept[key] ?? null,
    setItem: (key, value) => {
      kept[key] = value;
    },
  };
}

const refusing: Remembered = {
  getItem: () => {
    throw new Error("refused");
  },
  setItem: () => {
    throw new Error("refused");
  },
};

describe("what the browser remembers of the pages", () => {
  it("keeps the language and the appearance under their own keys", () => {
    const kept = storage();
    remember(kept, LANGUAGE_KEY, "pt-BR");
    remember(kept, MODE_KEY, "dark");
    expect(kept.kept).toEqual({ "hodor-pages-language": "pt-BR", "hodor-pages-mode": "dark" });
    expect(rememberedLanguage(kept, ["en", "pt-BR"])).toBe("pt-BR");
    expect(rememberedAppearance(kept)).toBe("dark");
  });

  it("reads nothing it does not know, and nothing from a browser that refuses", () => {
    const odd = storage({ "hodor-pages-language": "fr", "hodor-pages-mode": "sepia" });
    expect(rememberedLanguage(odd, ["en", "pt-BR"])).toBeNull();
    expect(rememberedAppearance(odd)).toBe("device");
    expect(rememberedLanguage(refusing, ["en"])).toBeNull();
    expect(rememberedAppearance(refusing)).toBe("device");
    expect(() => remember(refusing, MODE_KEY, "dark")).not.toThrow();
    expect(rememberedLanguage(null, ["en"])).toBeNull();
  });

  it("follows the device until a mode is chosen", () => {
    expect(modeOf("device")).toBe("system");
    expect(modeOf("light")).toBe("light");
    expect(modeOf("dark")).toBe("dark");
  });
});
