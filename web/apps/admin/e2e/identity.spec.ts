// Identity and confirmations in the web admin (ADR-0026, ADR-0027). The workspace's provider is the mock's
// page on a second origin (mock/server.ts startProvider), so a popup sent there loses its opener under the admin's
// COOP same-origin, as at a real provider, and comes back through the gateway's callback to /upstream/return.
import type { Page } from "@playwright/test";

import { axe, confirmStepUp, expect, go, origin, test } from "./fixtures";

const H = { "Kelso-Client": "web-admin" };

interface IdentityState {
  settings: { method: string; floor_passkey?: boolean; method_changed_at?: string };
  spent: { id: string; reference: string }[];
  identities: { id: string; subject: string }[];
  challenges: { id: string; purpose: string; status: string; floor: boolean; spent: boolean }[];
}

/** host sets the workspace around the identity pages, as the host command and the provider would. */
async function host(page: Page, b: Record<string, unknown>): Promise<void> {
  const r = await page.request.post(`${origin()}/__mock/identity`, { data: b, headers: H });
  expect(r.ok()).toBe(true);
}
async function state(page: Page): Promise<IdentityState> {
  return (await (await page.request.get(`${origin()}/__mock/identity`)).json()) as IdentityState;
}

/** upstreamMode switches the workspace to the provider (the host command) with the owner's links, and reloads. */
async function upstreamMode(page: Page, floor: boolean, links: string[] = ["owner-1"]): Promise<void> {
  await host(page, { settings: { method: "upstream", floor_passkey: floor } });
  for (const l of links) await host(page, { link: l });
  await page.reload();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
}

/** openProvider clicks the dialog's sign-in button and answers the popup it opened, checked to have no opener. */
async function openProvider(page: Page): Promise<Page> {
  const dialog = page.getByTestId("upstream-dialog");
  await expect(dialog).toHaveAttribute("data-phase", "ready");
  const opened = page.waitForEvent("popup");
  await dialog.getByRole("button", { name: "Sign in at your provider" }).click();
  const popup = await opened;
  await popup.getByRole("heading", { name: "Acme SSO" }).waitFor();
  expect(new URL(popup.url()).origin).not.toBe(origin());
  // COOP same-origin: once at the provider, the popup can't reach the page that opened it.
  expect(await popup.evaluate(() => window.opener === null)).toBe(true);
  await expect(page.getByTestId("upstream-waiting")).toBeVisible();
  return popup;
}

/** signIn signs in on the provider's page; the gateway's callback then ends at /upstream/return, which closes. */
async function signIn(popup: Page): Promise<void> {
  const closed = popup.waitForEvent("close").catch(() => undefined);
  await popup.getByRole("button", { name: /^Sign in as / }).click();
  await closed;
}

test("the settings can't switch to the provider without its trade-offs and the floor passkey choice", async ({ signedIn: page, mockLog }) => {
  await go(page, "/settings/identity");
  const card = page.getByTestId("confirmations-card");
  await expect(card.getByTestId("confirmations-now")).toContainText("passkey");
  await expect(card.getByTestId("tradeoffs")).toHaveCount(0);
  const ask = card.getByRole("button", { name: "Ask for this change" });
  // The settings in force: nothing to ask for, and they were read once.
  await expect(ask).toBeDisabled();
  expect((await mockLog()).log.filter((e) => e.method === "GET" && e.path === "/v1/admin/settings/confirmations")).toHaveLength(1);
  await card.getByTestId("method-upstream").click();
  // Every trade-off of ADR-0027 §6, by its key.
  await expect
    .poll(() => card.locator("[data-tradeoff]").evaluateAll((els) => els.map((e) => e.getAttribute("data-tradeoff"))))
    .toEqual(["provider_acts_as_user", "phishing", "provider_page", "quorum", "silent_sso", "outage", "evidence", "floor_choice"]);
  // The floor passkey is asked, with no default.
  await expect(card.getByTestId("floor-choice")).toBeVisible();
  await expect(card.locator('input[name="floor"]:checked')).toHaveCount(0);
  await expect(ask).toBeDisabled();
  await card.getByTestId("floor-on").click();
  await expect(ask).toBeDisabled();
  await card.locator('[data-key="tradeoffs-read"]').check();
  await expect(ask).toBeEnabled();
  // Password-only providers need the typed acknowledgement.
  await card.locator('[data-key="allow-password-only"]').check();
  await expect(ask).toBeDisabled();
  await card.getByLabel("Type “accept password-only sign-ins” to confirm").fill("accept password-only sign-ins");
  await expect(ask).toBeEnabled();
  await card.locator('[data-key="allow-password-only"]').uncheck();
  await axe(page, "sign-in and confirmations");

  // One owner: nobody else can approve it, so the host command is shown.
  await ask.click();
  await confirmStepUp(page, "Change how confirmations work");
  await expect(card.getByTestId("host-only")).toContainText("kelso-gateway admin confirmations set upstream --floor-passkey on");

  // A second admin: the change is held (202) for them, and nothing changes meanwhile.
  await host(page, { admins: 2 });
  await ask.click();
  await confirmStepUp(page, "Change how confirmations work");
  const held = card.getByTestId("held");
  await expect(held).toContainText("Waiting for a second owner or admin");
  await expect(held.getByRole("link", { name: "Open the approval" })).toHaveAttribute("href", /^\/approvals\/apr_/);
  expect((await state(page)).settings.method).toBe("passkey");
  await axe(page, "a held change");
});

test("a confirmation through the popup repeats the original request once and lands on the page that started it", async ({ signedIn: page, mockLog }) => {
  await upstreamMode(page, false, ["owner-1", "owner-2"]);
  // Every user sees the change for 7 days.
  await expect(page.getByTestId("method-notice")).toHaveAttribute("data-method", "upstream");
  await go(page, "/account");
  const card = page.getByTestId("identities-card");
  await expect(card.getByRole("button", { name: /^Unlink / })).toHaveCount(2);
  await card.getByRole("button", { name: "Unlink owner-2@idp.example" }).click();
  const dialog = page.getByTestId("upstream-dialog");
  await expect(dialog).toContainText("Unlink your identity at the provider");
  await expect(dialog).toContainText("owner-2");
  await axe(page, "the provider confirmation");
  const popup = await openProvider(page);
  await signIn(popup);
  await expect(dialog).toBeHidden();
  await expect(card.getByRole("button", { name: /^Unlink / })).toHaveCount(1);
  const { log } = await mockLog();
  const sent = log.filter((e) => e.method === "DELETE" && e.path.startsWith("/v1/me/identities/"));
  expect(sent.map((e) => e.status)).toEqual([204]);
  const st = await state(page);
  expect(st.spent).toHaveLength(1);
  expect(st.identities.map((i) => i.subject)).toEqual(["owner-1"]);
});

test("two confirmations in two tabs both complete, whichever the provider answers first", async ({ signedIn: page }) => {
  await upstreamMode(page, false, ["owner-1", "owner-2", "owner-3"]);
  await go(page, "/account");
  const other = await page.context().newPage();
  await other.goto(`${origin()}/account`);
  await page.getByRole("button", { name: "Unlink owner-2@idp.example" }).click();
  const first = await openProvider(page);
  await other.getByRole("button", { name: "Unlink owner-3@idp.example" }).click();
  const second = await openProvider(other);
  await signIn(second);
  await expect(other.getByTestId("upstream-dialog")).toBeHidden();
  await expect(page.getByTestId("upstream-waiting")).toBeVisible();
  await signIn(first);
  await expect(page.getByTestId("upstream-dialog")).toBeHidden();
  const st = await state(page);
  expect(st.spent).toHaveLength(2);
  expect(st.identities.map((i) => i.subject)).toEqual(["owner-1"]);
  await other.close();
});

test("a floor action asks for the passkey after the provider: an approval of a floor op", async ({ signedIn: page, mockLog }) => {
  await upstreamMode(page, true);
  await go(page, "/approvals/apr_mergemergemergemergemerge");
  const signs = page.getByRole("region", { name: "What you confirm" });
  await signs.scrollIntoViewIfNeeded();
  await page.getByRole("button", { name: "Approve at your identity provider" }).click();
  const dialog = page.getByTestId("upstream-dialog");
  await expect(dialog).toContainText("floor action");
  const popup = await openProvider(page);
  await signIn(popup);
  await expect(page.getByTestId("upstream-passkey")).toBeVisible();
  await axe(page, "the floor passkey half");
  await dialog.getByRole("button", { name: "Confirm with passkey" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByTestId("wait-result")).toContainText("Executed.");
  const { log } = await mockLog();
  expect(log.filter((e) => /^\/v1\/confirm\/cch_[a-z2-7]+\/passkey$/.test(e.path)).map((e) => e.status)).toEqual([200]);
  // The callback and the passkey half decided it: no passkey decision was sent.
  expect(log.some((e) => e.path.endsWith("/decision"))).toBe(false);
});

test("a CLI step-up is confirmed at the provider in the browser", async ({ signedIn: page }) => {
  await upstreamMode(page, false);
  const request = { workspace: "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", method: "POST", route: "/v1/admin/policies/{version}/activate", params: { version: "3" }, body: null, expected_version: '"v2"' };
  const r = await page.request.post(`${origin()}/__mock/cli-step-up`, { data: { request, summary: "Activate policy version 3" }, headers: H });
  const { challenge_id } = (await r.json()) as { challenge_id: string };
  await go(page, `/step-up/${challenge_id}`);
  await page.getByTestId("step-up-hand-off").getByRole("button", { name: "Confirm at your identity provider" }).click();
  await signIn(await openProvider(page));
  await expect(page.getByTestId("step-up-done")).toBeVisible();
  const st = await page.request.get(`${origin()}/__mock/cli-step-up/${challenge_id}`);
  const body = (await st.json()) as { deposited: boolean; confirmed: boolean };
  expect(body).toMatchObject({ confirmed: true, deposited: false });
});

test("a provider change naming new hosts asks to accept them, and the weakening waits for a second admin", async ({ signedIn: page }) => {
  await host(page, { admins: 2, discoveryHosts: ["idp.example", "login.idp.example"] });
  await go(page, "/settings/identity");
  const card = page.getByTestId("provider-card");
  await expect(card.getByTestId("pinned-hosts")).toContainText("idp.example");
  await card.getByRole("button", { name: "Change" }).click();
  await card.getByLabel("Name (optional)").fill("Acme sign-in");
  await card.getByRole("button", { name: "Save changes" }).click();
  await confirmStepUp(page, /Change identity provider/);
  const hosts = card.getByTestId("hosts-changed");
  await expect(hosts).toContainText("login.idp.example");
  await axe(page, "new provider hosts");
  await hosts.getByRole("button", { name: "Accept these hosts" }).click();
  await confirmStepUp(page, /Change identity provider/);
  await expect(card.getByTestId("held")).toContainText("Waiting for a second owner or admin");
});

test("in the provider method its issuer and client change only on the host, and it can't be removed", async ({ signedIn: page }) => {
  await upstreamMode(page, false);
  await go(page, "/settings/identity");
  const card = page.getByTestId("provider-card");
  await expect(card.getByRole("button", { name: "Remove" })).toBeDisabled();
  await card.getByRole("button", { name: "Change" }).click();
  await expect(card.getByLabel("Issuer")).toBeDisabled();
  await expect(card.getByLabel("Client id")).toBeDisabled();
  await expect(card.getByTestId("host-only-client")).toContainText("kelso-gateway admin upstream set");
  // A plain change is confirmed at the provider alone: floor_passkey is off.
  await card.getByLabel("Name (optional)").fill("Acme sign-in");
  await card.getByRole("button", { name: "Save changes" }).click();
  await signIn(await openProvider(page));
  await expect(card.getByTestId("provider-form")).toHaveCount(0);
  await expect(card).toContainText("Acme sign-in");
  await axe(page, "the provider in the provider method");
});

test("the method notice shows for 7 days after the change, not after", async ({ signedIn: page }) => {
  await host(page, { settings: { method: "upstream", floor_passkey: false }, changedAt: new Date(Date.now() - 8 * 86400e3).toISOString() });
  await page.reload();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
  await expect(page.getByTestId("method-notice")).toHaveCount(0);
  await host(page, { settings: { method: "passkey" } });
  await page.reload();
  const notice = page.getByTestId("method-notice");
  await expect(notice).toHaveAttribute("data-method", "passkey");
  await notice.getByRole("button", { name: "Dismiss" }).click();
  await expect(notice).toHaveCount(0);
  // Dismissed stays dismissed, until the method changes again.
  await page.reload();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
  await expect(page.getByTestId("method-notice")).toHaveCount(0);
  await host(page, { settings: { method: "upstream", floor_passkey: false } });
  await page.reload();
  await expect(page.getByTestId("method-notice")).toHaveAttribute("data-method", "upstream");
});

/** storedKey reads the session key record the page keeps, and whether its private key can be exported. */
async function storedKey(page: Page): Promise<{ present: boolean; extractable?: boolean; exported?: boolean }> {
  return page.evaluate(async () => {
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const r = indexedDB.open("kelso", 1);
      r.onupgradeneeded = () => {
        if (!r.result.objectStoreNames.contains("session-key")) r.result.createObjectStore("session-key");
      };
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    const v = await new Promise<unknown>((resolve, reject) => {
      const r = db.transaction("session-key", "readonly").objectStore("session-key").get("dpop");
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    db.close();
    if (!v) return { present: false };
    const k = (v as { privateKey: CryptoKey }).privateKey;
    let exported = true;
    try {
      await crypto.subtle.exportKey("jwk", k);
    } catch {
      exported = false;
    }
    return { present: true, extractable: k.extractable, exported };
  });
}

test("a sign-in at the provider keeps its session across a reload; a first passkey under the floor passkey is held; sign-out deletes the key", async ({ page, violations, authenticator }) => {
  void violations;
  void authenticator;
  await host(page, { settings: { method: "upstream", floor_passkey: true }, link: "owner-1" });
  await page.goto("/");
  // The enrol code card holds both of its uses: a passkey, or a link at the provider.
  await expect(page.getByRole("heading", { name: "Use an enrol code" })).toBeVisible();
  await axe(page, "sign-in with a provider");
  await page.getByRole("button", { name: "Sign in with your identity provider" }).click();
  await page.getByRole("heading", { name: "Acme SSO" }).waitFor();
  await page.getByRole("button", { name: "Sign in as owner-1" }).click();
  const nav = page.getByRole("navigation", { name: "Main" });
  await expect(nav).toBeVisible();
  expect(new URL(page.url()).origin).toBe(origin());
  expect(await storedKey(page)).toEqual({ present: true, extractable: false, exported: false });
  await page.reload();
  await expect(nav).toBeVisible();

  await go(page, "/account");
  await page.getByRole("button", { name: "Add a passkey" }).click();
  await expect(page.getByTestId("enrol-held")).toBeVisible();
  await axe(page, "a held first passkey");

  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  const provider = page.getByRole("button", { name: "Sign in with your identity provider" });
  await expect(provider).toBeVisible();
  expect(await storedKey(page)).toEqual({ present: false });

  // A sign-in at the provider comes back to the page asked for: an app's add-account link survives it.
  const link = "/connections/new?app=app_boardboardboardboardboard&connector=slack";
  await page.goto(link);
  await provider.click();
  await page.getByRole("button", { name: "Sign in as owner-1" }).click();
  await expect(page.getByTestId("app-link")).toContainText("Example app sent you here");
  expect(page.url()).toBe(origin() + link);
});

/** blockPopups makes window.open answer null, as a browser's popup blocker does. */
async function blockPopups(page: Page): Promise<void> {
  await page.addInitScript(() => {
    window.open = () => null;
  });
  await page.reload();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
}

/** inTab answers the blocked dialog: continue in this tab, sign in at the provider, and come back. */
async function inTab(page: Page): Promise<void> {
  const dialog = page.getByTestId("upstream-dialog");
  await dialog.getByRole("button", { name: "Sign in at your provider" }).click();
  await expect(dialog.getByTestId("upstream-blocked")).toContainText("Your browser blocked the sign-in window");
  await expect(dialog.getByRole("button", { name: "Try the window again" })).toBeVisible();
  await axe(page, "a blocked sign-in window");
  await dialog.getByRole("button", { name: "Continue in this tab" }).click();
  await page.getByRole("heading", { name: "Acme SSO" }).waitFor();
  await page.getByRole("button", { name: /^Sign in as / }).click();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
}

test("a blocked popup: a step-up continues in the tab, and its request is sent once when the tab is back", async ({ signedIn: page, mockLog }) => {
  await upstreamMode(page, false, ["owner-1", "owner-2"]);
  await go(page, "/account");
  await blockPopups(page);
  await page.getByRole("button", { name: "Unlink owner-2@idp.example" }).click();
  await inTab(page);
  expect(new URL(page.url()).pathname).toBe("/account");
  const dialog = page.getByTestId("upstream-dialog");
  await expect(dialog.getByTestId("upstream-done")).toBeVisible();
  await expect(dialog).toContainText("Unlink your identity at the provider");
  await dialog.getByRole("button", { name: "Close" }).click();
  await expect(page.getByTestId("identities-card").getByRole("button", { name: /^Unlink / })).toHaveCount(1);
  const { log } = await mockLog();
  expect(log.filter((e) => e.method === "DELETE" && e.path.startsWith("/v1/me/identities/")).map((e) => e.status)).toEqual([204]);
  expect((await state(page)).spent).toHaveLength(1);
  // Resumed once: a reload doesn't send it again.
  await page.reload();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
  await expect(page.getByTestId("upstream-dialog")).toHaveCount(0);
});

test("a blocked popup: a floor step-up asks for the passkey half when the tab is back, then sends its request", async ({ signedIn: page }) => {
  await upstreamMode(page, true);
  await go(page, "/settings/identity");
  await blockPopups(page);
  const card = page.getByTestId("provider-card");
  await card.getByRole("button", { name: "Change" }).click();
  await card.getByLabel("Name (optional)").fill("Acme sign-in");
  await card.getByRole("button", { name: "Save changes" }).click();
  await inTab(page);
  const dialog = page.getByTestId("upstream-dialog");
  await expect(dialog.getByTestId("upstream-passkey")).toBeVisible();
  await dialog.getByRole("button", { name: "Confirm with passkey" }).click();
  await expect(dialog.getByTestId("upstream-done")).toBeVisible();
  await axe(page, "a confirmation finished in the tab");
  await dialog.getByRole("button", { name: "Close" }).click();
  await expect(page.getByTestId("provider-card")).toContainText("Acme sign-in");
});

test("a blocked popup: a floor approval is decided by the provider and the passkey half when the tab is back", async ({ signedIn: page, mockLog }) => {
  await upstreamMode(page, true);
  await go(page, "/approvals/apr_mergemergemergemergemerge");
  await blockPopups(page);
  await page.getByRole("region", { name: "What you confirm" }).scrollIntoViewIfNeeded();
  await page.getByRole("button", { name: "Approve at your identity provider" }).click();
  await inTab(page);
  const dialog = page.getByTestId("upstream-dialog");
  await dialog.getByRole("button", { name: "Confirm with passkey" }).click();
  await expect(dialog.getByTestId("upstream-done")).toBeVisible();
  const { log } = await mockLog();
  expect(log.filter((e) => /^\/v1\/confirm\/cch_[a-z2-7]+\/passkey$/.test(e.path)).map((e) => e.status)).toEqual([200]);
});

test("a blocked popup: a CLI hand-off is confirmed in the tab", async ({ signedIn: page }) => {
  await upstreamMode(page, false);
  const request = { workspace: "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", method: "POST", route: "/v1/admin/policies/{version}/activate", params: { version: "3" }, body: null, expected_version: '"v2"' };
  const r = await page.request.post(`${origin()}/__mock/cli-step-up`, { data: { request, summary: "Activate policy version 3" }, headers: H });
  const { challenge_id } = (await r.json()) as { challenge_id: string };
  await go(page, `/step-up/${challenge_id}`);
  await blockPopups(page);
  await page.getByTestId("step-up-hand-off").getByRole("button", { name: "Confirm at your identity provider" }).click();
  await inTab(page);
  await expect(page.getByTestId("upstream-done")).toBeVisible();
  const st = await page.request.get(`${origin()}/__mock/cli-step-up/${challenge_id}`);
  expect(((await st.json()) as { confirmed: boolean }).confirmed).toBe(true);
});

test("a round trip the gateway refuses ends the wait at once with why, and the popup closes", async ({ signedIn: page }) => {
  await upstreamMode(page, false, ["owner-1", "owner-2"]);
  await go(page, "/account");
  await host(page, { failNext: "strength" });
  await page.getByRole("button", { name: "Unlink owner-2@idp.example" }).click();
  const popup = await openProvider(page);
  await signIn(popup); // the failure page tells this page and closes the popup
  await expect(page.getByRole("alert").filter({ hasText: "without the method this workspace asks for" })).toBeVisible({ timeout: 3000 });
  await expect(page.getByTestId("upstream-dialog")).toHaveCount(0);
  // Cancelling at the provider is said too.
  await page.reload();
  await page.getByRole("button", { name: "Unlink owner-2@idp.example" }).click();
  const again = await openProvider(page);
  const closed = again.waitForEvent("close").catch(() => undefined);
  await again.getByRole("button", { name: "Cancel" }).click();
  await closed;
  await expect(page.getByRole("alert").filter({ hasText: "ended the sign-in without signing you in" })).toBeVisible({ timeout: 3000 });
  expect((await state(page)).identities.map((i) => i.subject)).toEqual(["owner-1", "owner-2"]);
});

test("a sign-in the gateway refuses lands on a page that says why and links back", async ({ page }) => {
  await page.goto(`${origin()}/upstream/failed?reason=not_accepted&to=%2Fconnections`);
  const card = page.getByTestId("upstream-failed");
  await expect(card).toContainText("didn't accept the account");
  await expect(card.getByRole("link", { name: "Back to where you started" })).toHaveAttribute("href", "/connections");
  await axe(page, "the failure page");
  // A path off this origin is never linked.
  await page.goto(`${origin()}/upstream/failed?reason=nonsense&to=%2F%2Fevil.example%2F`);
  await expect(card).toContainText("couldn't accept your identity provider's answer");
  await expect(card.getByRole("link", { name: "Back to where you started" })).toHaveAttribute("href", "/");
});

test("a sign-in window closed before it reached the provider is a cancel, not a blocked popup", async ({ signedIn: page }) => {
  await upstreamMode(page, false, ["owner-1", "owner-2"]);
  await go(page, "/account");
  // Hold the begin until the window is closed, as a person closing it at once would.
  let release!: () => void;
  const held = new Promise<void>((r) => (release = r));
  await page.route("**/v1/auth/upstream/begin", async (route) => {
    await held;
    await route.continue();
  });
  await page.getByRole("button", { name: "Unlink owner-2@idp.example" }).click();
  const opened = page.waitForEvent("popup");
  await page.getByTestId("upstream-dialog").getByRole("button", { name: "Sign in at your provider" }).click();
  const popup = await opened;
  await popup.close();
  release();
  const dialog = page.getByTestId("upstream-dialog");
  await expect(dialog.getByTestId("upstream-closed")).toContainText("closed before it reached your provider");
  await expect(dialog).toHaveAttribute("data-phase", "ready");
  await expect(dialog.getByTestId("upstream-blocked")).toHaveCount(0);
  expect(new URL(page.url()).origin).toBe(origin());
  // It can start again from there.
  await signIn(await openProvider(page));
  await expect(dialog).toBeHidden();
});

test("an approval at the provider says before any typing that it records no comment", async ({ signedIn: page }) => {
  await upstreamMode(page, false);
  await go(page, "/approvals/apr_commentonecommentonecomm");
  const field = page.getByLabel("Reason or comment (optional)");
  await expect(field).toBeEmpty();
  await expect(page.getByText("An approval at your identity provider records no comment.")).toBeVisible();
  await field.fill("ship it");
  await expect(page.getByTestId("comment-not-recorded")).toBeVisible();
  await axe(page, "an approval at the provider with a comment");
});

test("adding a provider waits for a second admin, and its secret is set once it ran", async ({ signedIn: page }) => {
  await go(page, "/settings/identity");
  const card = page.getByTestId("provider-card");
  await card.getByRole("button", { name: "Remove" }).click();
  await page.getByRole("button", { name: "Remove provider" }).click();
  await confirmStepUp(page, /Remove identity provider/);
  const form = card.getByTestId("provider-form");
  await expect(form).toBeVisible();
  // An addition always waits for a second person and carries no secret.
  await expect(form.getByTestId("secret-held")).toContainText("set it once");
  await expect(form.getByLabel(/Client secret/)).toHaveCount(0);
  await form.getByLabel("Issuer").fill("https://idp.example");
  await form.getByLabel("Client id").fill("kelso-new");
  await form.getByRole("button", { name: "Add provider" }).click();
  await confirmStepUp(page, "Add an identity provider");
  await expect(card.getByTestId("host-only")).toContainText("kelso-gateway admin upstream set");
  await host(page, { admins: 2 });
  await form.getByRole("button", { name: "Add provider" }).click();
  await confirmStepUp(page, "Add an identity provider");
  await expect(card.getByTestId("held")).toContainText("Waiting for a second owner or admin");
  await expect(form).toHaveCount(0);
  await axe(page, "a held addition");
});

test("a new client waits for a second admin, and its secret can't go with it", async ({ signedIn: page }) => {
  await host(page, { admins: 2 });
  await go(page, "/settings/identity");
  const card = page.getByTestId("provider-card");
  await card.getByRole("button", { name: "Change" }).click();
  const secret = card.getByLabel("Client secret (empty keeps it)");
  await secret.fill("s3cret");
  await card.getByLabel("Client id").fill("kelso-other");
  await expect(card.getByTestId("pairwise-warning")).toBeVisible();
  await expect(card.getByTestId("secret-held")).toContainText("set it once");
  await expect(card.getByLabel(/Client secret/)).toHaveCount(0);
  await card.getByRole("button", { name: "Save changes" }).click();
  await confirmStepUp(page, /Change identity provider/);
  await expect(card.getByTestId("held")).toContainText("Waiting for a second owner or admin");
});

test("the return page is a bare card in a signed-in browser: no shell, no session, no API call", async ({ signedIn: page }) => {
  // As the popup is: another window of the signed-in browser, its session key in the shared IndexedDB.
  const popup = await page.context().newPage();
  // Only what this window asks: the signed-in page goes on with its own calls, at moments of its own.
  const asked: string[] = [];
  popup.on("request", (r) => {
    if (["fetch", "xhr"].includes(r.resourceType())) asked.push(`${r.method()} ${new URL(r.url()).pathname}`);
  });
  await popup.goto(`${origin()}/upstream/return?challenge=cch_aaaaaaaaaaaaaaaaaaaaaaaaaa`);
  await expect(popup.getByTestId("upstream-return")).toBeVisible();
  await expect(popup.getByRole("navigation", { name: "Main" })).toHaveCount(0);
  await expect(popup.getByRole("button", { name: /Sign out/ })).toHaveCount(0);
  await expect(popup.getByTestId("method-notice")).toHaveCount(0);
  await axe(popup, "the return page");
  await popup.waitForLoadState("networkidle");
  expect(asked, "calls of the return page, which would restore a session with GET /v1/me").toEqual([]);
  await popup.close();
});

test("a blocked popup: a change carrying a field the page may not keep (a secret) isn't continued in the tab, so it is never stored", async ({ signedIn: page }) => {
  await upstreamMode(page, false);
  await go(page, "/settings/identity");
  await blockPopups(page);
  const card = page.getByTestId("provider-card");
  await card.getByRole("button", { name: "Change" }).click();
  await card.getByLabel("Client secret (empty keeps it)").fill("n3w-s3cret");
  await card.getByRole("button", { name: "Save changes" }).click();
  const dialog = page.getByTestId("upstream-dialog");
  await dialog.getByRole("button", { name: "Sign in at your provider" }).click();
  await expect(dialog.getByTestId("upstream-blocked")).toContainText("confirmed only in a window");
  await expect(dialog.getByRole("button", { name: "Continue in this tab" })).toHaveCount(0);
  expect(await page.evaluate(() => JSON.stringify(sessionStorage))).not.toContain("n3w-s3cret");
});
