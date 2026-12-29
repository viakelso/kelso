// The design review: every screen at 360 px and 1280 px, light and dark, with screenshots, axe, overflow, small
// targets and keyboard focus written to REVIEW_OUT (default review-out/). Not part of `pnpm e2e`: it reports, it
// doesn't fail. Run `pnpm build` first, then `pnpm exec playwright test -c playwright.review.config.ts`.
import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "e2e-review",
  globalSetup: "./e2e/global-setup.ts",
  fullyParallel: false,
  workers: 1, // one mock world
  retries: 0,
  reporter: "list",
  outputDir: "test-results/review", // apart from the other suites' (they empty their own when they start)
  timeout: 120_000,
  use: { bypassCSP: false, serviceWorkers: "block" },
  projects: [
    { name: "phone", use: { ...devices["Pixel 7"], viewport: { width: 360, height: 780 }, browserName: "chromium" } },
    { name: "desktop", use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 800 } } },
  ],
});
