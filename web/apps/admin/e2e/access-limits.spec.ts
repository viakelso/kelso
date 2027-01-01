// The workspace's own limits on accesses (05 A workspace's own limits): whom a shorter time reaches is said before it is saved, and a
// longer one takes a confirmation.
import { axe, confirmStepUp, expect, go, test } from "./fixtures";

test("a shorter time names whom it reaches, and a longer one asks for the confirmation", async ({ signedIn: page, mockLog }) => {
  await go(page, "/settings/permissions");
  const card = page.getByTestId("access-limits");
  const idle = card.getByLabel("Longest time without use, in days");
  await expect(idle).toHaveValue("");
  await expect(card).toContainText("30 days, unless somebody keeps the access");
  await expect(card).toContainText("365 days");

  await idle.fill("0");
  await expect(card).toContainText("Whole days, from 1 to 18250, or nothing");
  await expect(card.getByRole("button", { name: "Save" })).toBeDisabled();

  await idle.fill("1");
  const effects = page.getByTestId("access-limits-effects");
  await expect(effects).toContainText("quarterly (yours); Bob Member: 2 accesses");
  await expect(effects).toContainText("used at least every day");
  await expect(effects).toContainText("agent, app or device that rests over a weekend");
  await axe(page, "a shorter limit on accesses");
  const puts = async () => (await mockLog()).log.filter((e) => e.method === "PUT" && e.path === "/v1/admin/settings/access-limits").length;
  expect(await puts()).toBe(0);
  await card.getByRole("button", { name: "Save", exact: true }).click();
  await expect(card.getByRole("status")).toHaveText("Saved.");
  await expect(idle).toHaveValue("1");

  await idle.fill("");
  await expect(effects).toContainText("This ends no access within the next 7 days.");
  await expect(effects).toContainText("What has ended doesn't come back");
  await card.getByRole("button", { name: "Save and confirm" }).click();
  await confirmStepUp(page, "1 day → none");
  await expect(card.getByRole("status")).toHaveText("Saved.");
  await page.reload();
  await expect(idle).toHaveValue("");
});

const route = "**/v1/admin/settings/access-limits";
const view = (idle: number, age: number, host = { idle_default_s: 30 * 86400, idle_max_s: 0, age_max_s: 0 }) => ({
  json: { workspace: { idle_max_s: idle * 86400, age_max_s: age * 86400 }, operator: host },
  headers: { ETag: `"${idle * 86400}-${age * 86400}"` },
});

// Somebody else saved first: the card loads what holds now and keeps only what this person entered, so that the field they didn't
// touch isn't put back to its old value.
test("after somebody else's change the card shows the new limits and keeps the draft", async ({ signedIn: page }) => {
  const sent: unknown[] = [];
  let now = view(60, 0);
  await page.route(route, async (r) => {
    if (r.request().method() === "GET") return r.fulfill(now);
    sent.push([r.request().headers()["if-match"], r.request().postDataJSON()]);
    if (sent.length > 1) return r.fulfill(now);
    now = view(40, 0);
    return r.fulfill({ status: 409, contentType: "application/problem+json", json: { type: "about:blank", title: "conflict", status: 409, code: "conflict", detail: "these limits changed; reload them" } });
  });
  await go(page, "/settings/permissions");
  const card = page.getByTestId("access-limits");
  const idle = card.getByLabel("Longest time without use, in days");
  const age = card.getByLabel("Longest time in all, in days");
  await expect(idle).toHaveValue("60");
  await age.fill("90");
  await card.getByRole("button", { name: "Save", exact: true }).click();
  await expect(card).toContainText("Somebody else changed these limits in the meantime");
  await expect(idle).toHaveValue("40");
  await expect(age).toHaveValue("90");
  await card.getByRole("button", { name: /^Save/ }).click();
  await expect.poll(() => sent.length).toBe(2);
  expect(sent[1]).toEqual([now.headers.ETag, { idle_max_s: 40 * 86400, age_max_s: 90 * 86400 }]);
});

test("Discard takes the message away with the draft", async ({ signedIn: page }) => {
  await go(page, "/settings/permissions");
  const card = page.getByTestId("access-limits");
  await page.route(route, (r) => (r.request().method() === "PUT" ? r.fulfill({ status: 429, contentType: "application/problem+json", json: { type: "about:blank", title: "rate limited", status: 429, code: "rate_limited" } }) : r.fallback()));
  await card.getByLabel("Longest time in all, in days").fill("90");
  await card.getByRole("button", { name: "Save", exact: true }).click();
  await expect(card.getByRole("alert")).toBeVisible();
  await card.getByRole("button", { name: "Discard" }).click();
  await expect(card.getByRole("alert")).toHaveCount(0);
});

// Whoever runs kelso allows less than the workspace had chosen: that field says so in days once it is changed, and the other one can
// be saved all the same.
test("a time beyond the host's is said at the field, and one that stays doesn't block the other", async ({ signedIn: page }) => {
  await page.route(route, (r) => (r.request().method() === "GET" ? r.fulfill(view(60, 0, { idle_default_s: 10 * 86400, idle_max_s: 20 * 86400, age_max_s: 0 })) : r.fallback()));
  await go(page, "/settings/permissions");
  const card = page.getByTestId("access-limits");
  const idle = card.getByLabel("Longest time without use, in days");
  await card.getByLabel("Longest time in all, in days").fill("90");
  await expect(card.getByRole("button", { name: "Save", exact: true })).toBeEnabled();
  await idle.fill("50");
  await expect(card).toContainText("At most 20 days: that is what whoever runs this kelso allows");
  await expect(card.getByRole("button", { name: /^Save/ })).toBeDisabled();
  await axe(page, "a limit beyond the host's");
});

test("a preview that failed can be asked for again", async ({ signedIn: page }) => {
  await go(page, "/settings/permissions");
  let fail = true;
  await page.route(`${route}/preview`, (r) => (fail ? r.fulfill({ status: 429, contentType: "application/problem+json", json: { type: "about:blank", title: "rate limited", status: 429, code: "rate_limited" } }) : r.fallback()));
  const card = page.getByTestId("access-limits");
  await card.getByLabel("Longest time in all, in days").fill("90");
  const again = card.getByRole("button", { name: "Try again" });
  await expect(again).toBeVisible();
  await expect(card.getByRole("button", { name: "Save", exact: true })).toBeDisabled();
  fail = false;
  await again.click();
  await expect(card).toContainText("This ends no access within the next 7 days.");
  await expect(card.getByRole("button", { name: "Save", exact: true })).toBeEnabled();
});

test("the summary of the permissions doesn't lie over the card", async ({ signedIn: page }) => {
  await go(page, "/settings/permissions");
  const card = page.getByTestId("access-limits");
  await card.evaluate((e) => e.scrollIntoView({ block: "start" }));
  const [summary, top] = await Promise.all([page.getByTestId("permissions-summary").boundingBox(), card.boundingBox()]);
  expect(summary!.y + summary!.height).toBeLessThanOrEqual(top!.y + 1);
});

test("under the two-person rule a longer time waits, and the card doesn't say that it is saved", async ({ signedIn: page }) => {
  await go(page, "/settings/permissions");
  const card = page.getByTestId("access-limits");
  const idle = card.getByLabel("Longest time without use, in days");
  const holding = (on: boolean) => page.evaluate((v) => fetch("/__mock/two-person", { method: "POST", body: JSON.stringify({ holding: v }) }), on);
  await idle.fill("20");
  await card.getByRole("button", { name: "Save", exact: true }).click();
  await expect(card.getByRole("status")).toHaveText("Saved.");
  await holding(true);
  await idle.fill("40");
  await card.getByRole("button", { name: "Save and confirm" }).click();
  await confirmStepUp(page, "20 days → 40 days");
  await expect(card.getByTestId("held")).toContainText("Nothing changes until another owner or admin approves it");
  await expect(card.getByRole("link", { name: "Open the approval" })).toHaveAttribute("href", /\/approvals\/apr_access$/);
  await expect(card.getByText("Saved.")).toHaveCount(0);
  await expect(idle).toHaveValue("20");
  await axe(page, "a longer limit on accesses that waits");
  // It still says so to whoever opens the page later.
  await page.reload();
  await expect(card.getByTestId("held")).toContainText("the longest time without use 40 days, in all none");
  // A shorter one goes ahead at once. What waited was asked against the old limits and can't take effect any more.
  await idle.fill("15");
  await card.getByRole("button", { name: "Save", exact: true }).click();
  await expect(card.getByRole("status")).toHaveText("Saved.");
  await expect(card.getByTestId("held")).toHaveCount(0);
  await holding(false);
});
