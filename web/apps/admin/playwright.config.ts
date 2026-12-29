// End-to-end tests: the production build (dist/) behind the production security headers, against the MSW mock API,
// in Chromium with a CDP virtual authenticator. Run `pnpm build` first; `pnpm check` does.
import { defineConfig, devices } from "@playwright/test";

// KELSO_E2E_SLOW multiplies the time budgets. They are there to catch a hang: an idle machine runs the slowest test
// in about 6 s. make check runs the suite on a machine it oversubscribes on purpose (four lanes, the Go tests compiling
// at the same time), where an axe pass alone can take 4 s, and sets it to CHECK_E2E_SLOW (3). e2e/fixtures.ts has the
// same factor for the tests that set their own budget.
const slow = Number(process.env.KELSO_E2E_SLOW) || 1;

export default defineConfig({
  testDir: "e2e",
  globalSetup: "./e2e/global-setup.ts",
  fullyParallel: false, // a file's tests run in order, each on a fresh mock world
  // Each worker has its own mock server and world (e2e/fixtures.ts). KELSO_E2E_WORKERS sets how many: make check
  // runs the suite niced next to the Go tests, where the CPU the browsers get is a small share, and the fewer
  // browsers share it the sooner each test ends inside its timeout (the suite takes about as long either way).
  workers: process.env.KELSO_E2E_WORKERS ? Number(process.env.KELSO_E2E_WORKERS) : "50%",
  forbidOnly: !!process.env.CI,
  retries: 0,
  reporter: process.env.CI ? "line" : "list",
  // Its own output dir: Playwright empties outputDir when a run starts, and make check-changed runs this suite in the
  // web lane while the stack lane runs e2e-real (playwright.real.config.ts), each clearing the other's traces.
  outputDir: "test-results/mock",
  timeout: 30_000 * slow,
  expect: { timeout: 5_000 * slow },
  use: { trace: "retain-on-failure", bypassCSP: false, serviceWorkers: "block" },
  projects: [
    // The phone's layout, touch and user agent at a device pixel ratio of 1, not the Pixel 7's 2.625: nothing in the
    // admin depends on the ratio, and at 2.625 Chromium rasterises seven times the pixels in software, which made
    // the phone tests twice as slow as the desktop ones and the first to time out on a busy machine.
    { name: "phone", use: { ...devices["Pixel 7"], viewport: { width: 360, height: 780 }, deviceScaleFactor: 1, browserName: "chromium" } },
    { name: "desktop", use: { ...devices["Desktop Chrome"] } },
  ],
});
