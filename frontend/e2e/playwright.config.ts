import { defineConfig, devices } from "@playwright/test";

/**
 * End-to-end tests against a running stack (`make dev` or `make up`), through
 * Caddy, with real email delivered to Mailpit.
 *
 *   make e2e
 *
 * Uses the system Chrome (channel "chrome"), so no browser download is needed.
 */
const portal = process.env.E2E_PORTAL_URL ?? "https://id.localhost";

export default defineConfig({
  testDir: ".",
  timeout: 60_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  retries: 0,
  reporter: [["list"]],
  use: {
    baseURL: portal,
    ignoreHTTPSErrors: true, // Caddy's local CA
    locale: "en-US",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  outputDir: "./test-results",
  projects: [
    { name: "chrome", use: { ...devices["Desktop Chrome"], channel: "chrome" } },
    { name: "mobile", use: { ...devices["Pixel 7"], channel: "chrome" }, grep: /@mobile/ },
  ],
});
