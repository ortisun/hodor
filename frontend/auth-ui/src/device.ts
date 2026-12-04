// The device of a session, read from the browser's description kept when
// the session started. The page decides nothing by it: it only helps a
// person recognize their own devices. See docs/architecture/hosted-pages.md,
// "A person's sessions".

/** What a description says of a device, as far as the page can read it. */
export interface Device {
  browser: string | null;
  system: string | null;
}

/** Each browser by a part of its description, the first that matches winning. */
const BROWSERS: readonly [string, RegExp][] = [
  ["Edge", /\bEdg(?:e|A|iOS)?\//],
  ["Opera", /\b(?:OPR|Opera)\//],
  ["Firefox", /\b(?:Firefox|FxiOS)\//],
  ["Chrome", /\b(?:Chrome|CriOS)\//],
  ["Safari", /\bVersion\/[\d.]+.*\bSafari\//],
];

/**
 * Each system by a part of its description, the first that matches
 * winning. An iPhone says it is "like Mac OS X", and Android and ChromeOS
 * are Linux underneath, so those come before the systems they resemble.
 */
const SYSTEMS: readonly [string, RegExp][] = [
  ["Windows", /\bWindows\b/],
  ["iOS", /\b(?:iPhone|iPad|iPod)\b/],
  ["macOS", /\b(?:Macintosh|Mac OS X)\b/],
  ["Android", /\bAndroid\b/],
  ["ChromeOS", /\bCrOS\b/],
  ["Linux", /\bLinux\b/],
];

/** Reads the browser and the system of a description; either is `null` when none is recognized. */
export function deviceOf(description: string | null): Device {
  if (description === null) {
    return { browser: null, system: null };
  }
  const first = (known: readonly [string, RegExp][]) =>
    known.find(([, pattern]) => pattern.test(description))?.[0] ?? null;
  return { browser: first(BROWSERS), system: first(SYSTEMS) };
}
