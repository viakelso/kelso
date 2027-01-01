// Health (22 Screens: Health): each connection's state, what the gateway knows about it, and one fix per issue.
import type { Page } from "@playwright/test";

import { axe, expect, go, origin, test } from "./fixtures";

const github = "con_bbbbbbbbbbbbbbbbbbbbbbbbbb";

/** setActivity replaces a connection's last call outcomes in the mock gateway. */
const setActivity = (page: Page, body: object) => page.request.post(`${origin()}/__mock/health`, { data: body, headers: { "Kelso-Client": "web-admin" } });

test("the health page shows each connection's state, facts and fixes", async ({ signedIn: page, mockLog }) => {
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Health" }).click();
  await expect(page.getByRole("heading", { name: "Health", level: 1 })).toBeVisible();
  await axe(page, "health");

  const tiles = page.getByRole("group", { name: "Show connections" });
  await expect(tiles.getByRole("button", { name: /^All/ })).toContainText("3");
  await expect(tiles.getByRole("button", { name: /^Needs attention/ })).toContainText("2");
  await expect(tiles.getByRole("button", { name: /^Inactive/ })).toContainText("1");

  // Both the pending connection and GitHub need attention; the disabled connection stays inactive.
  const cards = page.getByTestId("health-card");
  await expect(cards).toHaveCount(3);
  await expect(cards.first().getByRole("heading", { name: "team-slack" })).toBeVisible();
  const card = cards.filter({ has: page.getByRole("heading", { name: "work-github" }) });
  await expect(card).toHaveAttribute("data-state", "attention");
  await expect(card.getByRole("heading", { name: "work-github" })).toBeVisible();
  await expect(card.getByTestId("health-state")).toHaveText("Needs attention");
  const facts = card.getByTestId("health-facts");
  for (const s of ["working · octocat · signed in (OAuth)", "Last successful call", "policy_denied", "github.pull.merge@1", "no-merges", "1 failing", "unauthorized"]) await expect(facts).toContainText(s);

  // A denied call: the fix is a policy rule, with the command that explains the decision.
  const denied = card.locator('[data-testid="health-issue"][data-code="policy_denied"]');
  await expect(denied).toContainText("The policy denied the last call (github.pull.merge)");
  await expect(denied.getByRole("link", { name: "Draft the rule" })).toHaveAttribute("href", `/policy?draft=allow_op&connection=${github}&op=github.pull.merge`);
  await expect(denied.locator("[data-command]")).toHaveText("kelso policy explain --connection work-github --op github.pull.merge");

  // A failing event source: the fix is a check of the credential, run from here.
  const watch = card.locator('[data-testid="health-issue"][data-code="watch_failing"]');
  await watch.getByRole("button", { name: "Check the credential" }).click();
  await expect(watch.getByRole("button", { name: "Check the credential" })).toBeEnabled();
  const { log } = await mockLog();
  expect(log.some((x) => x.method === "POST" && x.path === `/v1/admin/connections/${github}/check` && x.status === 200)).toBe(true);

  // A pending connection needs somebody to review it; it is not merely inactive.
  await tiles.getByRole("button", { name: /^Needs attention/ }).click();
  await expect(cards).toHaveCount(2);
  await expect(page.locator('[data-code="pending"]').getByRole("link", { name: "Adopt it" })).toHaveAttribute("href", "/connections");
  // The inactive filter contains only the disabled connection.
  await tiles.getByRole("button", { name: /^Inactive/ }).click();
  await expect(tiles.getByRole("button", { name: /^Inactive/ })).toHaveAttribute("aria-pressed", "true");
  await expect(cards).toHaveCount(1);
  await expect(page.locator('[data-code="disabled"] [data-command]')).toHaveText("kelso-broker connection enable con_gmailgmailgmailgmailgmailg");
  await expect(page.locator('[data-code="pending"]')).toHaveCount(0);
  await axe(page, "health, inactive only");
  await tiles.getByRole("button", { name: /^Working/ }).click();
  await expect(page.getByText("No connection is working.")).toBeVisible();
});

test("a refused credential is failing, and its fix leads to signing in again or to pasting a new one", async ({ signedIn: page }) => {
  const at = new Date().toISOString();
  await setActivity(page, { connection: github, source: "oauth", last_ok_at: new Date(Date.now() - 3600e3).toISOString(), last_error: { at, code: "upstream_error", detail: "auth_invalid", op: "github.issue.list@1" } });
  await go(page, "/health");
  const card = page.getByTestId("health-card").first();
  await expect(card).toHaveAttribute("data-state", "failing");
  await expect(card.getByTestId("health-facts")).toContainText("refused by the service");
  const rejected = card.locator('[data-code="credential_rejected"]');
  await expect(rejected).toContainText("The service refused the credential");
  await axe(page, "health, failing");
  await rejected.getByRole("link", { name: "Sign in to the service again" }).click();
  await expect(page).toHaveURL(new RegExp(`/connections/${github}$`));

  // A pasted token can't be renewed by signing in: the fix is a new token, here or on the command line.
  await setActivity(page, { connection: github, source: "pasted", last_error: { at, code: "upstream_error", detail: "auth_invalid" } });
  await go(page, "/health");
  const repaste = page.locator('[data-code="credential_rejected"]');
  await expect(repaste.getByRole("link", { name: "Paste a new credential" })).toHaveAttribute("href", `/connections/${github}`);
  await expect(repaste.locator("[data-command]")).toHaveText("kelso connections credential work-github --rotate");
});

test("a sign-in the service no longer renews says why, from the setup guide, and how to sign in again", async ({ signedIn: page }) => {
  const at = new Date().toISOString();
  await setActivity(page, { connection: github, source: "oauth", last_ok_at: new Date(Date.now() - 3600e3).toISOString(), last_error: { at, code: "broker_refused", detail: "oauth_refresh_rejected", refusal: "oauth_refresh_rejected", op: "github.issue.list@1" } });
  await go(page, "/health");
  const card = page.getByTestId("health-card").first();
  await expect(card).toHaveAttribute("data-state", "failing");
  const expired = card.locator('[data-code="sign_in_expired"]');
  await expect(expired).toContainText("no longer renews this connection's sign-in");
  await expect(expired.getByTestId("health-issue-help")).toContainText("lapses after 6 months without use");
  await expect(expired.locator("[data-command]")).toHaveText("kelso connections oauth work-github");
  await expect(card.locator('[data-code="calls_failing"]')).toHaveCount(0);
  await axe(page, "health, sign-in expired");
  await expired.getByRole("link", { name: "Sign in to the service again" }).click();
  await expect(page).toHaveURL(new RegExp(`/connections/${github}$`));
});

test("a rate limit says until when, and the issue goes once a later call works", async ({ signedIn: page }) => {
  const until = new Date(Date.now() + 10 * 60e3).toISOString();
  await setActivity(page, { connection: github, source: "oauth", rate_limited_until: until, last_error: { at: new Date().toISOString(), code: "rate_limited", op: "github.issue.list@1" } });
  await go(page, "/health");
  const limited = page.locator('[data-code="rate_limited"]');
  await expect(limited.getByTestId("health-fix-text")).toContainText("Wait for the retry time (until");
  await expect(page.getByTestId("health-card").filter({ has: page.getByRole("heading", { name: "work-github" }) }).getByTestId("health-facts")).toContainText("calls are limited until");

  await setActivity(page, { connection: github, source: "oauth", last_ok_at: new Date(Date.now() + 1000).toISOString(), last_error: { at: new Date().toISOString(), code: "rate_limited" } });
  await page.getByRole("button", { name: "Refresh" }).click();
  await expect(limited).toHaveCount(0);
});

test.describe("a browser asking for Russian", () => {
  test.use({ locale: "ru-RU" });
  test("gets English: kelso ships English only, and the gateway is asked for it", async ({ signedIn: page, mockLog }) => {
    await go(page, "/health");
    const { log } = await mockLog();
    expect(log.some((x) => x.method === "GET" && x.path === "/v1/admin/connection-health?locale=en")).toBe(true);
    await expect(page.getByTestId("health-page")).toHaveAttribute("lang", "en");
    await expect(page.getByRole("heading", { level: 1, name: "Health" })).toBeVisible();
    await expect(page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Health" })).toBeVisible();
    await go(page, "/");
    await expect(page.getByTestId("home-page")).toHaveAttribute("lang", "en");
    await expect(page.getByTestId("home-health").getByRole("heading", { name: "Connection health" })).toBeVisible();
  });
});

test("codes read as words with the code kept, and the setup guide's help comes with the issue", async ({ signedIn: page }) => {
  const at = new Date().toISOString();
  await setActivity(page, { connection: github, source: "oauth", last_ok_at: new Date(Date.now() - 3600e3).toISOString(), last_error: { at, code: "broker_refused", detail: "oauth_refresh_rejected", refusal: "oauth_refresh_rejected", op: "github.issue.list@1" } });
  await go(page, "/health");
  const card = page.getByTestId("health-card").first();
  const err = card.getByTestId("health-last-error");
  await expect(err.getByTestId("health-last-error-code")).toHaveText("the broker refused it (broker_refused)");
  await expect(err.getByTestId("health-last-error-refusal")).toHaveText("· the service wouldn't renew the sign-in (oauth_refresh_rejected)");
  await expect(card.getByTestId("health-watch-reason")).toHaveText("— the service refused the credential (unauthorized)");
  const expired = card.locator('[data-code="sign_in_expired"]');
  await expect(expired).toContainText("The service no longer renews this connection's sign-in");
  await expect(expired.getByTestId("health-issue-help")).toContainText("lapses after 6 months without use");
  await expect(expired.locator("[data-command]")).toHaveText("kelso connections oauth work-github");
  await axe(page, "health, codes and help");
  // The longest lines (the watches summary, an issue's command and help) wrap inside the card on a phone.
  const wide = await page.evaluate(() => {
    const card = document.querySelector("[data-testid=health-card]")!.getBoundingClientRect();
    const inside = [...document.querySelectorAll("[data-testid=health-watches], [data-testid=health-issue]")].every((el) => el.getBoundingClientRect().right <= card.right + 1);
    return { page: document.documentElement.scrollWidth > document.documentElement.clientWidth + 1, inside };
  });
  expect(wide).toEqual({ page: false, inside: true });
});
