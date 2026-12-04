import { describe, expect, it } from "vitest";
import { deviceOf } from "./device";

describe("deviceOf", () => {
  it("reads the browser and the system of the descriptions browsers send", () => {
    const read = (description: string) => {
      const { browser, system } = deviceOf(description);
      return `${browser ?? "?"} on ${system ?? "?"}`;
    };
    expect(read("Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0")).toBe("Firefox on Linux");
    expect(
      read("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.0.0"),
    ).toBe("Edge on Windows");
    expect(
      read("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 OPR/120.0.0.0"),
    ).toBe("Opera on macOS");
    expect(
      read("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15"),
    ).toBe("Safari on macOS");
    expect(
      read("Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1"),
    ).toBe("Safari on iOS");
    expect(
      read("Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Mobile Safari/537.36"),
    ).toBe("Chrome on Android");
    expect(
      read("Mozilla/5.0 (X11; CrOS x86_64 16181.61.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"),
    ).toBe("Chrome on ChromeOS");
  });

  it("recognizes nothing in what is not a browser's description", () => {
    expect(deviceOf(null)).toEqual({ browser: null, system: null });
    expect(deviceOf("curl/8.7.1")).toEqual({ browser: null, system: null });
    expect(deviceOf("<script>alert(1)</script>")).toEqual({ browser: null, system: null });
  });
});
