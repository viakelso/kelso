// Shared fixtures, for the mock (e2e/) and the real gateway (e2e-real/, KELSO_E2E_REAL). Every test gets a page with a
// CDP virtual authenticator and a guard that fails the test on any CSP or Trusted Types violation, console error or
// uncaught exception; a mock test also gets a fresh mock world. Each worker of the mock suite serves the build with
// its own mock server (mockServer), so the workers' worlds are independent and the suite runs in parallel.
import { fileURLToPath } from "node:url";

import AxeBuilder from "@axe-core/playwright";
import { type CDPSession, expect, type Page, test as base } from "@playwright/test";

import { startMockServer } from "../mock/server";

/** slow is KELSO_E2E_SLOW, the factor on the time budgets (playwright.config.ts), for tests that set their own. */
export const slow = Number(process.env.KELSO_E2E_SLOW) || 1;

export const origin = () => {
  const o = process.env.KELSO_E2E_ORIGIN;
  if (!o) throw new Error("KELSO_E2E_ORIGIN is unset: the global setup did not run");
  return o;
};

export interface Exchange {
  method: string;
  path: string;
  requestBody: string;
  status: number;
  responseBody: string;
  background: boolean;
}
export interface MockLog {
  log: Exchange[];
  stepUps: { summary: string; requestHash: string }[];
  opened: string[];
  decidedTTL: number | null;
}

interface Fixtures {
  violations: string[];
  authenticator: { cdp: CDPSession; id: string };
  signedIn: Page;
  mockLog: () => Promise<MockLog>;
}

// Collected in the page: securitypolicyviolation fires for CSP and Trusted Types alike.
export const collector = () => {
  const w = window as unknown as { __violations: string[] };
  w.__violations = [];
  document.addEventListener("securitypolicyviolation", (e) => {
    w.__violations.push(`${e.effectiveDirective}: ${e.blockedURI} ${e.sample}`);
  });
};

interface WorkerFixtures {
  mockServer: string; // the worker's mock origin ("" against the real gateway)
  warm: boolean; // the worker's browser has loaded the build once
}

export const test = base.extend<Fixtures, WorkerFixtures>({
  // The worker's own loopback mock server for the production build (dist/), its origin in KELSO_E2E_ORIGIN: a worker
  // is a process of its own, so origin() reads this worker's. Against the real gateway the origin is the gateway's.
  mockServer: [
    async ({}, use) => {
      if (process.env.KELSO_E2E_REAL) return use("");
      const { server, origin } = await startMockServer(fileURLToPath(new URL("../dist", import.meta.url)));
      process.env.KELSO_E2E_ORIGIN = origin;
      await use(origin);
      await new Promise<void>((r) => server.close(() => r()));
    },
    { scope: "worker", auto: true },
  ],
  // A worker's first test used to pay for the worker's cold start inside its 30 s: launching Chromium, the first load
  // of the build (parsing and compiling the bundle) and the first axe run. On a loaded machine (make check runs the
  // suite next to the Go tests) that alone took 15-35 s, and the first test of every worker timed out while the rest
  // passed in a few seconds. The warm-up does that once per worker, under its own timeout, before any test starts.
  warm: [
    async ({ mockServer, browser }, use) => {
      if (mockServer) {
        const context = await browser.newContext();
        const page = await context.newPage();
        await page.goto(mockServer);
        await page.getByLabel("Enrol code").waitFor();
        await new AxeBuilder({ page }).withTags(["wcag2a"]).analyze();
        await context.close();
      }
      await use(true);
    },
    { scope: "worker", auto: true, timeout: 120_000 },
  ],
  baseURL: async ({}, use) => use(origin()),
  violations: async ({ page }, use) => {
    const found: string[] = [];
    if (!process.env.KELSO_E2E_REAL) await page.request.post(`${origin()}/__mock/reset`, { headers: { "Kelso-Client": "web-admin" } });
    await page.addInitScript(collector);
    page.on("console", (m) => {
      if (m.type() !== "error") return;
      const t = m.text();
      // Expected failures the page handles (a 4xx the UI shows) are logged by Chromium as resource errors.
      if (/Failed to load resource: the server responded with a status of 4\d\d/.test(t)) return;
      // A request Chromium abandoned because the host's network changed under it (a container started or stopped on
      // a shared machine adds and removes interfaces, and Chromium then fails the loads still connecting). Nothing
      // the page does causes it; what the page shows for a failed load is still checked by the test.
      if (t === "Failed to load resource: net::ERR_NETWORK_CHANGED") return;
      found.push(`console: ${t}`);
    });
    page.on("pageerror", (e) => found.push(`pageerror: ${e.message}`));
    await use(found);
    const inPage = await page.evaluate(() => (window as unknown as { __violations?: string[] }).__violations ?? []).catch(() => [] as string[]);
    found.push(...inPage);
    expect(found, "CSP, Trusted Types and runtime errors").toEqual([]);
  },
  authenticator: async ({ page }, use) => {
    const cdp = await page.context().newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
    });
    await use({ cdp, id: authenticatorId });
  },
  signedIn: async ({ page, violations, authenticator }, use) => {
    void violations;
    void authenticator;
    await page.goto("/");
    await enrol(page);
    await use(page);
  },
  mockLog: async ({ page }, use) => {
    await use(async () => (await (await page.request.get(`${origin()}/__mock/log`)).json()) as MockLog);
  },
});

export { expect };

/** enrol registers the first passkey with an enrol code (the mock's by default), which signs in. */
export async function enrol(page: Page, code = "ENR-MOCK-CODE"): Promise<void> {
  await page.getByLabel("Enrol code").fill(code);
  await page.getByLabel("Your name (optional)").fill("Owner");
  await page.getByLabel("Passkey name (optional)").fill("laptop");
  await page.getByRole("button", { name: "Register passkey and sign in" }).click();
  // The navigation's name is in the browser's language (lib/shell-i18n).
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
}

/** go navigates inside the app, as its links do, without reloading the page. */
export async function go(page: Page, path: string): Promise<void> {
  await page.evaluate((to) => {
    history.pushState(null, "", to);
    dispatchEvent(new PopStateEvent("popstate"));
  }, path);
}

/**
 * confirmStepUp checks the step-up dialog shows what is being confirmed, then confirms it with the passkey and waits
 * for the answer to the request it signed: the dialog closes as soon as the passkey answers, before that request is sent.
 */
export async function confirmStepUp(page: Page, title: string | RegExp, details?: (string | RegExp)[]): Promise<void> {
  const dialog = page.getByRole("dialog", { name: "Confirm with your passkey" });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText(title);
  const answered = page.waitForResponse(
    (r) => r.request().headers()["kelso-step-up"] !== undefined && !/use_dpop_nonce/.test(r.headers()["www-authenticate"] ?? ""),
  );
  answered.catch(() => {}); // a failure before the await below reports itself, not this wait
  await dialog.getByRole("button", { name: "Confirm with passkey" }).click();
  // A loosening: the gateway's lines (what the passkey signs) are shown in full, then signed with a second click.
  const sign = dialog.getByRole("button", { name: "Sign with passkey" });
  await expect.poll(async () => (await sign.isVisible()) || !(await dialog.isVisible())).toBe(true);
  if (await sign.isVisible()) {
    const shown = dialog.getByTestId("step-up-details");
    for (const d of details ?? []) await expect(shown).toContainText(d);
    await sign.click();
  } else if (details?.length) {
    throw new Error("the step-up showed no details from the gateway");
  }
  await expect(dialog).toBeHidden();
  await answered;
}

/** axe runs the WCAG 2.1 AA rules on the page as it is now and fails on any violation. */
export async function axe(page: Page, what: string): Promise<void> {
  const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  expect(
    r.violations.map((v) => `${v.id}: ${v.help} (${v.nodes.map((n) => n.target.join(" ")).join(", ")})`),
    `axe violations on ${what}`,
  ).toEqual([]);
}
