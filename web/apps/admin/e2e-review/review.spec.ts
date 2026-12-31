// Visits every screen in light and dark and records what a design review looks at (see playwright.review.config.ts).
import { mkdirSync, writeFileSync } from "node:fs";

import AxeBuilder from "@axe-core/playwright";
import type { Page } from "@playwright/test";

import { go, origin, test } from "../e2e/fixtures";

const out = process.env.REVIEW_OUT ?? "review-out";

const authorize =
  "/authorize?" +
  new URLSearchParams({
    response_type: "code", client_id: "kelso-cli", redirect_uri: "http://127.0.0.1:43123/callback", code_challenge: "a".repeat(43),
    code_challenge_method: "S256", state: "st-1", scope: "ops:read admin:audit", resource: "https://gw.test/v1", kelso_level: "top", dpop_jkt: "j".repeat(43),
  }).toString();

interface Screen {
  name: string;
  path?: string;
  ready?: (p: Page) => Promise<void>;
  more?: { name: string; ready: (p: Page) => Promise<void> }[];
}

const github = "con_bbbbbbbbbbbbbbbbbbbbbbbbbb";
const step = async (p: Page, n: number) => {
  const b = p.getByTestId("oauth-wizard").getByRole("button", { name: new RegExp(`^Step ${n}:`) });
  if ((await b.getAttribute("aria-expanded")) !== "true") await b.click();
};
const screens: Screen[] = [
  { name: "approvals", path: "/approvals" },
  { name: "approval-merge", path: "/approvals/apr_mergemergemergemergemerge" },
  { name: "approval-deceptive", path: "/approvals/apr_deceptivedeceptivedecept" },
  { name: "approval-done", path: "/approvals/apr_donedonedonedonedonedonedo" },
  { name: "health", path: "/health" },
  { name: "connections", path: "/connections" },
  { name: "connection-new", path: "/connections/new" },
  { name: "connection-github", path: `/connections/${github}` },
  { name: "connection-slack-pending", path: "/connections/con_slackslackslackslackslacks" },
  { name: "connection-gmail-disabled", path: "/connections/con_gmailgmailgmailgmailgmailg" },
  { name: "oauth-wizard", path: `/connections/${github}`, ready: async (p) => { await p.getByRole("button", { name: "Replace credential" }).click(); await step(p, 1); }, more: [
    { name: "oauth-wizard-2", ready: (p) => step(p, 2) },
    { name: "oauth-wizard-3", ready: (p) => step(p, 3) },
  ] },
  { name: "connection-unknown", path: "/connections/con_zzzzzzzzzzzzzzzzzzzzzzzzzz" },
  // A shared connection holding a person's token, which the workspace refuses (chat actors, person_token_shared).
  { name: "connection-person-shared", path: "/connections", ready: async (p) => {
    await p.request.post("/__mock/connection", { data: { id: github, health: "ok", account_label: "alex", account_kind: "person", account_context: "Acme" } });
    await go(p, `/connections/${github}`);
    await p.getByTestId("person-token-shared").waitFor();
  }, more: [
    { name: "connections-person-shared", ready: async (p) => { await go(p, "/connections"); await p.getByTestId("shared-person-setting").waitFor(); } },
  ] },
  { name: "brokers", path: "/brokers" },
  { name: "broker-pending", path: "/brokers/brk_pendingpendingpendingpend" },
  { name: "broker-active", path: "/brokers/brk_veyjl4yllhvfba2klxa5lzksmm" },
  { name: "apps", path: "/apps" },
  { name: "app-new", path: "/apps/new" },
  { name: "app-detail", path: "/apps/app_digestdigestdigestdigest" },
  { name: "policy", path: "/policy" },
  { name: "watches", path: "/watches" },
  { name: "subscriptions", path: "/subscriptions" },
  { name: "devices", path: "/devices" },
  { name: "device", path: "/device" },
  { name: "connect", path: "/connect" },
  { name: "audit", path: "/audit" },
  { name: "account", path: "/account" },
  { name: "consent", path: authorize },
  { name: "step-up", ready: async (p) => {
    const r = await p.request.post(`${origin()}/__mock/cli-step-up`, { data: { request: { workspace: "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", method: "POST", route: "/v1/admin/policies/{version}/activate", params: { version: "3" }, body: null, expected_version: '"v2"' }, summary: "Activate policy version 3" }, headers: { "Kelso-Client": "web-admin" } });
    await go(p, `/step-up/${((await r.json()) as { challenge_id: string }).challenge_id}`);
  } },
  { name: "cli-code", path: "/cli/code?code=abc123&state=st" },
  { name: "oauth-done-connected", path: "/oauth-done?result=connected" },
  { name: "oauth-done-refused", path: `/oauth-done?connection=${github}&result=refused&reason=oauth_client_rejected` },
  { name: "not-found", path: "/nope" },
];

async function measure(p: Page) {
  return p.evaluate(() => {
    const vw = document.documentElement.clientWidth;
    const desc = (e: Element) => {
      const t = (e.getAttribute("aria-label") ?? (e as HTMLElement).innerText ?? "").trim().replace(/\s+/g, " ").slice(0, 50);
      return `${e.tagName.toLowerCase()}${e.id ? "#" + e.id : ""}${e.getAttribute("data-testid") ? "[" + e.getAttribute("data-testid") + "]" : ""} "${t}"`;
    };
    const wide: string[] = [];
    for (const e of document.querySelectorAll("main *, header *")) {
      const r = e.getBoundingClientRect();
      if (r.width > 0 && r.right > vw + 1 && getComputedStyle(e).position !== "fixed") {
        // only report the outermost overflowing element of a chain
        if (!e.parentElement || e.parentElement.getBoundingClientRect().right <= vw + 1) wide.push(`${desc(e)} right=${Math.round(r.right)}`);
      }
    }
    const small: string[] = [];
    for (const e of document.querySelectorAll("a[href], button, input, select, textarea, summary, [role=button], [role=tab]")) {
      const r = e.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      const inline = e.tagName === "A" && getComputedStyle(e).display === "inline";
      if (!inline && (r.height < 24 || r.width < 24)) small.push(`${desc(e)} ${Math.round(r.width)}x${Math.round(r.height)}`);
    }
    return { scrollWidth: document.documentElement.scrollWidth, vw, wide, small };
  });
}

async function keyboard(p: Page) {
  await p.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
  await p.locator("body").focus();
  const seen: string[] = [];
  const noRing: string[] = [];
  for (let i = 0; i < 80; i++) {
    await p.keyboard.press("Tab");
    const f = await p.evaluate(() => {
      const e = document.activeElement as HTMLElement | null;
      if (!e || e === document.body) return null;
      const s = getComputedStyle(e);
      const ring = (s.outlineStyle !== "none" && parseFloat(s.outlineWidth) > 0) || (s.boxShadow !== "none" && s.boxShadow !== "");
      const r = e.getBoundingClientRect();
      const t = (e.getAttribute("aria-label") ?? e.innerText ?? (e as HTMLInputElement).name ?? "").trim().replace(/\s+/g, " ").slice(0, 40);
      return { d: `${e.tagName.toLowerCase()} "${t}"`, ring, visible: r.width > 0 && r.height > 0 };
    });
    if (!f) break;
    if (seen.includes(f.d) && seen.length > 3 && seen[0] === f.d) break;
    seen.push(f.d);
    if (!f.ring || !f.visible) noRing.push(`${f.d}${f.visible ? "" : " (invisible)"}`);
  }
  return { tabStops: seen.length, noRing };
}

// settle waits until no loading indicator is left (the pages poll, so the network is never idle).
async function settle(page: Page) {
  await page.waitForFunction(() => ![...document.querySelectorAll("[role=status]")].some((e) => /Loading/.test(e.textContent ?? "")), null, { timeout: 15_000 }).catch(() => {});
  await page.waitForTimeout(300);
}

async function shoot(page: Page, name: string, project: string) {
  const res: Record<string, unknown> = {};
  for (const scheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: scheme, reducedMotion: "reduce" });
    await page.waitForTimeout(150);
    await page.screenshot({ path: `${out}/shots/${name}-${project}-${scheme}.png`, fullPage: true });
    const a = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
    res[scheme] = a.violations.map((v) => `${v.id} (${v.impact}): ${v.nodes.slice(0, 4).map((n) => n.target.join(" ")).join(", ")}`);
  }
  res.layout = await measure(page);
  res.keyboard = await keyboard(page);
  mkdirSync(`${out}/report`, { recursive: true });
  writeFileSync(`${out}/report/${name}-${project}.json`, JSON.stringify(res, null, 2));
}

test.beforeEach(() => mkdirSync(`${out}/shots`, { recursive: true }));

test("sign-in", async ({ page, violations, authenticator }, info) => {
  void violations;
  void authenticator;
  await page.goto("/");
  await page.getByLabel("Enrol code").waitFor();
  await settle(page);
  await shoot(page, "sign-in", info.project.name);
});

for (const s of screens) {
  test(s.name, async ({ signedIn: page }, info) => {
    if (s.path?.startsWith("/authorize") || s.path?.startsWith("/oauth-done")) await page.goto(s.path);
    else if (s.path) await go(page, s.path);
    if (s.ready) await s.ready(page);
    await settle(page);
    await shoot(page, s.name, info.project.name);
    for (const m of s.more ?? []) {
      await m.ready(page);
      await settle(page);
      await shoot(page, m.name, info.project.name);
    }
  });
}
