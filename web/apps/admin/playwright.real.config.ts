// End-to-end tests against a real gateway (`kelso-gateway serve` with a fresh database), started by the Go test
// TestWebAdminAgainstRealGateway (make e2e-real), which passes the origin and the rest through KELSO_E2E_* variables.
// The front serves https://localhost with a self-signed certificate; Chromium accepts exactly that key (its SPKI
// hash), so the page is a secure context and WebAuthn runs as it does in production.
import { defineConfig, devices } from "@playwright/test";

const spki = process.env.KELSO_E2E_SPKI;
if (!process.env.KELSO_E2E_REAL || !spki) throw new Error("run the real-gateway suite with make e2e-real (TestWebAdminAgainstRealGateway sets it up)");

export default defineConfig({
  testDir: "e2e-real",
  fullyParallel: false,
  workers: 1, // one gateway, one database
  forbidOnly: !!process.env.CI,
  retries: 0,
  reporter: "list",
  // Its own output dir, apart from the mock suite's (playwright.config.ts), which may run at the same time.
  outputDir: "test-results/real",
  timeout: 240_000,
  expect: { timeout: 15_000 },
  use: {
    trace: "retain-on-failure",
    bypassCSP: false,
    serviceWorkers: "block",
    launchOptions: { args: [`--ignore-certificate-errors-spki-list=${spki}`] },
  },
  projects: [{ name: "desktop", use: { ...devices["Desktop Chrome"] } }],
});
