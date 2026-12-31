// The design pass: every setup screen a solo owner walks (first run, home, approvals, connections and each connector's
// form and OAuth wizard, health, broker join, policy, apps, watches, devices, audit, account), at the project's width
// (360 px touch, 1280 px mouse), in the light and the dark theme. On each: axe (WCAG 2.1 AA), no sideways scroll and
// nothing wider than the screen, touch targets of at least 24 px (WCAG 2.2 target size, minimum) for the controls
// that stand alone, and a keyboard Tab walk in which every stop shows a focus ring. With DESIGN_PASS_SHOTS set to a
// directory, it also saves a full-page screenshot of each screen there (for before/after comparisons).
import { mkdirSync } from "node:fs";
import { join } from "node:path";

import { axe, confirmStepUp, enrol, expect, go, slow, test } from "./fixtures";
import type { Page, TestInfo } from "@playwright/test";

// Each screen starts on a fresh mock world (the violations fixture resets it), so the screens spread over the workers.
test.describe.configure({ mode: "parallel", timeout: 120_000 * slow });

const github = "con_bbbbbbbbbbbbbbbbbbbbbbbbbb";

/** settle waits until no "Loading …" status is on the page. */
async function settle(page: Page): Promise<void> {
  await expect(page.getByRole("status").filter({ hasText: /^Loading/ })).toHaveCount(0, { timeout: 10_000 });
  await page.evaluate(() => document.fonts.ready);
}

/** overflow lists what is wider than the screen: the page scrolling sideways, or an element past the right edge. */
async function overflow(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = [];
    const vw = document.documentElement.clientWidth;
    if (document.documentElement.scrollWidth > vw + 1) out.push(`page scrolls sideways (${document.documentElement.scrollWidth} > ${vw})`);
    for (const el of document.querySelectorAll<HTMLElement>("main *, header *")) {
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      // Inside a scroller of its own (a table or a code block that scrolls), being wider is the point.
      let p = el.parentElement;
      let scrolled = false;
      while (p && p !== document.body) {
        const s = getComputedStyle(p);
        if (s.overflowX === "auto" || s.overflowX === "scroll" || s.overflowX === "hidden" || s.overflowX === "clip") scrolled = true;
        p = p.parentElement;
      }
      if (!scrolled && r.right > vw + 1) out.push(`${el.tagName.toLowerCase()}${el.id ? "#" + el.id : ""}.${[...el.classList].slice(0, 3).join(".")} "${(el.textContent ?? "").trim().slice(0, 40)}" ends at ${Math.round(r.right)}`);
    }
    return out.slice(0, 10);
  });
}

/** targets lists the stand-alone controls smaller than 24 × 24 px. A link inside a sentence is exempt (WCAG 2.5.8). */
async function targets(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = [];
    for (const el of document.querySelectorAll<HTMLElement>("button, a[href], input:not([type=hidden]), select, textarea, summary, [role=button], [role=tab]")) {
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      if (getComputedStyle(el).display === "inline") continue; // in a sentence
      if (el.closest("[aria-hidden=true]") || el.classList.contains("sr-only")) continue;
      // A checkbox or radio with its label around it: the label is the target.
      const label = el.closest("label");
      const box = label && (el as HTMLInputElement).type?.match(/checkbox|radio/) ? label.getBoundingClientRect() : r;
      if (box.width < 24 || box.height < 24) out.push(`${el.tagName.toLowerCase()} "${(el.getAttribute("aria-label") ?? el.textContent ?? "").trim().slice(0, 40)}" ${Math.round(box.width)}×${Math.round(box.height)}`);
    }
    return out;
  });
}

/** tabWalk presses Tab through the page (up to 80 stops) and lists the stops with no visible focus indicator. */
async function tabWalk(page: Page): Promise<string[]> {
  await page.evaluate(() => {
    (document.activeElement as HTMLElement | null)?.blur();
    window.scrollTo(0, 0);
  });
  const out: string[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < 80; i++) {
    await page.keyboard.press("Tab");
    const s = await page.evaluate(async () => {
      const el = document.activeElement as HTMLElement | null;
      if (!el || el === document.body) return null;
      // A ring that eases in (transition-shadow) starts at no spread: read it once it has landed.
      await Promise.race([Promise.all(el.getAnimations().map((a) => a.finished.catch(() => undefined))), new Promise((r) => setTimeout(r, 1000))]);
      const cs = getComputedStyle(el);
      // A ring is an outline, or a box-shadow layer with a spread and a visible colour: a drop shadow (shadow-sm, which
      // buttons and fields have at rest) has no spread and doesn't count.
      const layers = cs.boxShadow === "none" ? [] : cs.boxShadow.split(/,(?![^(]*\))/);
      const spread = layers.some((l) => {
        if (/rgba\([^)]*,\s*0\)/.test(l)) return false; // transparent
        const px = l.replace(/rgba?\([^)]*\)|oklch\([^)]*\)|color\([^)]*\)/g, "").match(/-?[\d.]+px/g) ?? [];
        return parseFloat(px[3] ?? "0") > 0;
      });
      // outline-hidden is a transparent outline (for forced colours), not a ring.
      const outline = cs.outlineStyle !== "none" && parseFloat(cs.outlineWidth) > 0 && !/rgba\([^)]*,\s*0\)|transparent/.test(cs.outlineColor);
      const ring = outline || spread;
      const path = [] as string[];
      for (let e: Element | null = el; e && e !== document.body; e = e.parentElement) path.unshift(e.tagName + [...e.parentElement!.children].indexOf(e));
      return { key: path.join(">"), ring, name: `${el.tagName.toLowerCase()} "${(el.getAttribute("aria-label") ?? el.textContent ?? (el as HTMLInputElement).name ?? "").trim().slice(0, 40)}"` };
    });
    if (!s || seen.has(s.key)) break;
    seen.add(s.key);
    if (!s.ring) out.push(s.name);
  }
  return out;
}

interface Screen {
  name: string;
  /** Opens the screen on a signed-in page (or a fresh one, for signedOut). */
  open: (page: Page) => Promise<void>;
  signedOut?: boolean;
  fresh?: boolean;
}

const screens: Screen[] = [
  { name: "first-run-sign-in", signedOut: true, open: async (p) => void (await p.goto("/")) },
  { name: "home-fresh", fresh: true, open: async (p) => go(p, "/") },
  { name: "home", open: async (p) => go(p, "/") },
  { name: "approvals-fresh", fresh: true, open: async (p) => go(p, "/approvals") },
  { name: "approvals", open: async (p) => go(p, "/approvals") },
  { name: "approval-merge", open: async (p) => go(p, "/approvals/apr_mergemergemergemergemerge") },
  { name: "approval-batch", open: async (p) => go(p, "/approvals/batch?ids=apr_commentonecommentonecomm,apr_commenttwocommenttwocomm") },
  { name: "approval-denied", open: async (p) => go(p, "/approvals/apr_deniedslackdeniedslackde") },
  { name: "connections-fresh", fresh: true, open: async (p) => go(p, "/connections") },
  { name: "connections", open: async (p) => go(p, "/connections") },
  { name: "connection-new-fresh", fresh: true, open: async (p) => go(p, "/connections/new") },
  { name: "connection-new", open: async (p) => go(p, "/connections/new") },
  ...["atlassian", "github", "google", "slack"].map((c) => ({
    name: `connection-new-${c}`,
    open: async (p: Page) => {
      await go(p, "/connections/new");
      await p.getByLabel("Service").selectOption(c);
    },
  })),
  ...["github", "google", "slack"].map((c) => ({
    name: `connection-wizard-${c}`,
    open: async (p: Page) => {
      await go(p, "/connections/new");
      await p.getByLabel("Service").selectOption(c);
      await p.getByLabel("Label").fill(`my-${c}`);
      await p.getByRole("button", { name: "Create connection" }).click();
      await confirmStepUp(p, "Create a connection");
      await p.waitForURL(/\/connections\/con_/);
    },
  })),
  {
    // A self-hosted service: the owner confirms the exact host with a passkey before the connection exists (26).
    name: "connection-new-jira-confirm",
    open: async (p) => {
      await go(p, "/connections/new");
      await p.getByLabel("Service").selectOption("atlassian");
      await p.getByLabel("Host").fill("jira.example.com");
      await p.getByLabel("Label").fill("my-jira");
      await p.getByRole("button", { name: "Continue to confirmation" }).click();
      await expect(p.getByTestId("confirm-host")).toBeVisible();
    },
  },
  { name: "connection-github", open: async (p) => go(p, `/connections/${github}`) },
  { name: "connection-slack-pending", open: async (p) => go(p, "/connections/con_slackslackslackslackslacks") },
  { name: "connection-google-disabled", open: async (p) => go(p, "/connections/con_gmailgmailgmailgmailgmailg") },
  { name: "oauth-done-refused", open: async (p) => go(p, `/oauth-done?connection=${github}&result=refused&reason=account_pinned_elsewhere`) },
  { name: "health", open: async (p) => go(p, "/health") },
  { name: "health-fresh", fresh: true, open: async (p) => go(p, "/health") },
  { name: "brokers-fresh", fresh: true, open: async (p) => go(p, "/brokers") },
  { name: "brokers", open: async (p) => go(p, "/brokers") },
  {
    name: "broker-join-token",
    fresh: true,
    open: async (p) => {
      await go(p, "/brokers");
      await p.getByRole("button", { name: /^Join a broker/ }).first().click();
      await confirmStepUp(p, "Create a join token");
      await expect(p.getByTestId("join-token")).toBeVisible();
    },
  },
  { name: "broker-detail", open: async (p) => go(p, "/brokers/brk_veyjl4yllhvfba2klxa5lzksmm") },
  { name: "policy", open: async (p) => go(p, "/policy") },
  { name: "permissions", open: async (p) => go(p, "/settings/permissions") },
  {
    name: "permissions-service",
    open: async (p) => {
      await go(p, "/settings/permissions?connection=work-github");
      await expect(p.locator("[data-service=work-github]")).toHaveAttribute("open", "");
    },
  },
  { name: "apps", open: async (p) => go(p, "/apps") },
  { name: "apps-fresh", fresh: true, open: async (p) => go(p, "/apps") },
  { name: "app-new", open: async (p) => go(p, "/apps/new") },
  { name: "app", open: async (p) => go(p, "/apps/app_boardboardboardboardboard") },
  { name: "watches", open: async (p) => go(p, "/watches") },
  { name: "watches-fresh", fresh: true, open: async (p) => go(p, "/watches") },
  { name: "subscriptions", open: async (p) => go(p, "/subscriptions") },
  { name: "devices", open: async (p) => go(p, "/devices") },
  { name: "devices-fresh", fresh: true, open: async (p) => go(p, "/devices") },
  { name: "device", open: async (p) => go(p, "/device?user_code=WDJB-MJHT") },
  { name: "connect", open: async (p) => go(p, "/connect") },
  { name: "audit", open: async (p) => go(p, "/audit") },
  { name: "account", open: async (p) => go(p, "/account") },
];

const shots = process.env.DESIGN_PASS_SHOTS;

async function check(page: Page, info: TestInfo, name: string, scheme: "light" | "dark"): Promise<void> {
  await settle(page);
  // Colours ease between themes (transition-colors): let them land before anything reads them.
  await page.waitForTimeout(400);
  if (shots) {
    await page.evaluate(() => window.scrollTo(0, 0));
    const dir = join(shots, info.project.name, scheme);
    mkdirSync(dir, { recursive: true });
    await page.screenshot({ path: join(dir, `${name}.png`), fullPage: true });
  }
  await axe(page, `${name} (${scheme})`);
  expect.soft(await overflow(page), `${name} (${scheme}): wider than the screen`).toEqual([]);
  if (info.project.name === "phone") expect.soft(await targets(page), `${name} (${scheme}): touch targets under 24 px`).toEqual([]);
  if (scheme === "light" && info.project.name === "desktop") expect.soft(await tabWalk(page), `${name}: Tab stops without a focus ring`).toEqual([]);
}

function pass(s: Screen) {
  test(`design pass: ${s.name}`, async ({ page, violations, authenticator }, info) => {
    void violations;
    void authenticator;
    for (const scheme of ["light", "dark"] as const) {
      await page.emulateMedia({ colorScheme: scheme });
      if (scheme === "light") {
        if (s.fresh) await page.request.post("/__mock/fresh", { headers: { "Kelso-Client": "web-admin" } });
        if (s.signedOut) await s.open(page);
        else {
          await page.goto("/");
          await enrol(page);
          await s.open(page);
        }
      }
      await check(page, info, s.name, scheme);
    }
  });
}

for (const s of screens) pass(s);
