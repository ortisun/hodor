import { defineConfig, devices } from "@playwright/test";

// The browser tests drive the console as the image serves it, against a
// running stack: the server, the worker and the development mail server.
// See docs/architecture/admin-console.md, "Working on it".
export default defineConfig({
  testDir: "browser-tests",
  globalSetup: "./browser-tests/stack.ts",
  // One at a time: each test makes a tenant of its own with the
  // command-line tool, which runs in the stack one container at a time.
  workers: 1,
  fullyParallel: false,
  forbidOnly: process.env["CI"] !== undefined,
  retries: 0,
  timeout: 90_000,
  reporter: [["list"], ["html", { open: "never" }]],
  use: {
    baseURL: process.env["HODOR_URL"] ?? "http://localhost:8080",
    locale: "en-US",
    trace: "retain-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
