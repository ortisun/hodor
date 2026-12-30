// What the pages do with the tenant's description before they are shown:
// read it, and add the style sheet of its theme. See
// docs/architecture/hosted-pages.md, "The tenant's brand", and Decision 0129.

import type { Client, TenantDescription } from "./client";

/**
 * The tenant's description, read before the page is shown; `null` when it
 * cannot be read, and the pages show the slug and Hodor's colors.
 */
export async function describeTenant(client: Client): Promise<TenantDescription | null> {
  try {
    return await client.tenantDescription();
  } catch {
    return null;
  }
}

/**
 * Adds the style sheet Hodor wrote from the tenant's theme with a link
 * element, never a style, and waits for it, so that the page is not shown
 * in Hodor's colors first. A sheet that does not load leaves them.
 */
export function loadTheme(href: string, into: HTMLElement = document.head): Promise<void> {
  return new Promise((resolve) => {
    const link = document.createElement("link");
    link.rel = "stylesheet";
    link.href = href;
    link.addEventListener("load", () => resolve());
    link.addEventListener("error", () => resolve());
    into.append(link);
  });
}
