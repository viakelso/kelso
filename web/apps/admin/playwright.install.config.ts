// The real-install suite (make e2e-install): scripts/e2e-install.sh builds the release, starts a systemd host
// container per distribution and runs this once for each, with the host in KELSO_E2E_* variables. The test launches
// its own Chromium once the installer has made the gateway's certificate (it accepts exactly that key).
import { defineConfig } from "@playwright/test";

if (!process.env.KELSO_E2E_INSTALL) throw new Error("run the install suite with make e2e-install (scripts/e2e-install.sh sets it up)");

export default defineConfig({
  testDir: "e2e-install",
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env.CI,
  retries: 0,
  reporter: "list",
  timeout: 30 * 60_000,
  expect: { timeout: 15_000 },
  outputDir: process.env.KELSO_E2E_WORK ? `${process.env.KELSO_E2E_WORK}/test-results` : undefined,
});
