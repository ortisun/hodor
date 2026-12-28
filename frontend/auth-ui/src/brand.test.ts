import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { describeTenant, loadTheme } from "./brand";
import { json, problem, scripted } from "./testing";

/** A file of the repository, from this directory. */
function file(path: string): string {
  return readFileSync(new URL(path, import.meta.url), "utf8");
}

/** The colors the server checks a theme against, as `branding.rs` writes them. */
function checkedBackgrounds(name: "LIGHT_BACKGROUNDS" | "DARK_BACKGROUNDS"): string[] {
  const source = file("../../../crates/tenant/src/domain/branding.rs");
  const constant = new RegExp(`pub const ${name}: \\[Color; \\d+\\] = \\[(.*?)\\];`, "s").exec(source);
  expect(constant, `${name} in branding.rs`).not.toBeNull();
  return [...(constant?.[1] ?? "").matchAll(/Color\(\[0x(\w\w), 0x(\w\w), 0x(\w\w)\]\)/g)].map(
    ([, red, green, blue]) => `#${red}${green}${blue}`.toLowerCase(),
  );
}

/** The backgrounds of the compiled Hodor theme, in one appearance. */
function themeBackgrounds(appearance: "light" | "dark"): string[] {
  const sheet = file("./themes/hodor/hodor.css");
  const found = [...sheet.matchAll(/--color-background-(?:surface|body|card|popover|muted): light-dark\((#\w{6}), (#\w{6})\)/g)];
  expect(found.length).toBeGreaterThan(0);
  return [...new Set(found.map(([, light, dark]) => (appearance === "light" ? light : dark)?.toLowerCase() ?? ""))];
}

describe("the tenant's brand on the pages", () => {
  it("checks a theme against the very backgrounds of the compiled Hodor theme", () => {
    expect(checkedBackgrounds("LIGHT_BACKGROUNDS").sort()).toEqual(themeBackgrounds("light").sort());
    expect(checkedBackgrounds("DARK_BACKGROUNDS").sort()).toEqual(themeBackgrounds("dark").sort());
  });

  it("adds the theme's sheet with a link element, never a style, and waits for it", async () => {
    const head = document.createElement("div");
    let loaded = false;
    const loading = loadTheme("/tenants/acme/branding/theme/9f2a61c0d4b7e318.css", head).then(() => {
      loaded = true;
    });
    const link = head.querySelector("link");
    expect(link?.rel).toBe("stylesheet");
    expect(link?.getAttribute("href")).toBe("/tenants/acme/branding/theme/9f2a61c0d4b7e318.css");
    expect(head.querySelectorAll("style")).toHaveLength(0);
    expect(head.querySelector("[style]")).toBeNull();
    await Promise.resolve();
    expect(loaded).toBe(false);
    link?.dispatchEvent(new Event("load"));
    await loading;
    expect(loaded).toBe(true);
  });

  it("shows the page without the brand when the sheet does not load", async () => {
    const head = document.createElement("div");
    const loading = loadTheme("/tenants/acme/branding/theme/9f2a61c0d4b7e318.css", head);
    head.querySelector("link")?.dispatchEvent(new Event("error"));
    await expect(loading).resolves.toBeUndefined();
  });

  it("shows the slug and Hodor's colors when the description cannot be read", async () => {
    const { client } = scripted({ "GET /tenant": [problem(503, "server.unavailable"), json(200, {})] });
    expect(await describeTenant(client)).toBeNull();
    expect(await describeTenant(client)).toBeNull();
  });
});
