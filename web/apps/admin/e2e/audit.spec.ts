// Audit (22 Screens: Audit; 12 Verification): the admin pins the audit log keys, remembers the last verified
// checkpoint per gateway, and asks for a consistency proof on every later fetch. A rollback or fork is an alarm.
import type { Page } from "@playwright/test";

import { axe, expect, go, origin, test } from "./fixtures";

const control = (page: Page, body: object) => page.request.post(`${origin()}/__mock/audit`, { data: body, headers: { "Kelso-Client": "web-admin" } });

test("pins the keys, then proves every later checkpoint consistent with the stored one", async ({ signedIn: page, mockLog }) => {
  await go(page, "/audit");
  const status = page.getByTestId("audit-status");
  await expect(status).toContainText("Log verified up to entry 5");
  await expect(page.getByTestId("audit-first-pin")).toBeVisible();
  // The key id the CLI's first-use prompt tells people to compare with.
  await expect(page.getByTestId("audit-key-ids")).toContainText(/key id [0-9a-f]{8}/);
  await expect(page.getByTestId("audit-entries").locator("li")).toHaveCount(5);
  await axe(page, "audit");
  // Public anchors only: the pins and one signed checkpoint, under the gateway's origin.
  const stored = await page.evaluate(() => Object.keys(localStorage));
  expect(stored).toEqual([`kelso.audit.v1:${origin()}`]);

  await control(page, { append: 3 });
  await page.getByRole("button", { name: "Check again" }).click();
  await expect(status).toContainText("Log verified up to entry 8");
  await expect(status).toContainText("Proven to extend the checkpoint verified before (5 entries).");
  await expect(page.getByTestId("audit-first-pin")).toHaveCount(0);
  const { log } = await mockLog();
  expect(log.filter((e) => e.path.startsWith("/v1/audit/proofs/consistency")).map((e) => e.path)).toEqual(["/v1/audit/proofs/consistency?from=5&to=8"]);

  await page.getByRole("button", { name: "Check again" }).click();
  await expect(status).toContainText("The same tree as the checkpoint verified before (8 entries).");
});

for (const mode of ["rollback", "fork"] as const) {
  test(`a ${mode} is an alarm and the anchor stays`, async ({ signedIn: page }) => {
    await go(page, "/audit");
    await expect(page.getByTestId("audit-status")).toContainText("Log verified up to entry 5");
    const before = await page.evaluate(() => JSON.stringify(localStorage));
    await control(page, { mode });
    await page.getByRole("button", { name: "Check again" }).click();
    const alarm = page.getByTestId("audit-alarm");
    await expect(alarm).toHaveAttribute("data-code", mode);
    await expect(alarm).toContainText("Audit log alarm");
    await expect(page.getByTestId("audit-entries")).toHaveCount(0);
    expect(await page.evaluate(() => JSON.stringify(localStorage))).toBe(before);
    await axe(page, `audit ${mode}`);
  });
}

test("filters the entries by kind and by the days they were written in", async ({ signedIn: page, mockLog }) => {
  // The seeded entries are one a day for the four days before today, then one now (#1 to #5).
  const daysAgo = (n: number) => page.evaluate((n) => {
    const d = new Date(Date.now() - n * 86_400_000);
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  }, n);
  await go(page, "/audit");
  await expect(page.getByTestId("audit-entries").locator("li")).toHaveCount(5);
  const entries = page.getByTestId("audit-entries").locator("li");
  await page.getByLabel("From").fill(await daysAgo(3));
  await page.getByLabel("To").fill(await daysAgo(2));
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(page).toHaveURL(/\/audit\?since=\d{4}-\d{2}-\d{2}&until=\d{4}-\d{2}-\d{2}$/);
  await expect(page.getByRole("heading", { name: "Matching entries, oldest first" })).toBeVisible();
  await expect(entries).toHaveCount(2);
  await expect(entries.nth(0)).toContainText("#2");
  await expect(entries.nth(1)).toContainText("#3");
  await axe(page, "audit filtered");
  // The range goes to the gateway as instants: From's midnight to the midnight after To.
  const { log } = await mockLog();
  const asked = log.filter((e) => e.path.startsWith("/v1/audit/entries")).at(-1)!.path;
  const q = new URL(asked, origin()).searchParams;
  expect(Date.parse(q.get("until")!) - Date.parse(q.get("since")!)).toBeGreaterThanOrEqual(47 * 3600_000);
  expect(q.get("since_seq")).toBeNull();

  // The filters stay in the page's query.
  await page.reload();
  await expect(page.getByLabel("From")).toHaveValue(await daysAgo(3));
  await expect(entries).toHaveCount(2);

  await page.getByLabel("Kind").selectOption("admin");
  await page.getByLabel("From").fill(await daysAgo(1));
  await page.getByLabel("To").fill("");
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(entries).toHaveCount(2);
  await expect(entries.nth(0)).toContainText("#4");
  await expect(entries.nth(1)).toContainText("#5");

  // A From day after the To day is caught before any request.
  await page.getByLabel("To").fill(await daysAgo(2));
  await expect(page.getByRole("alert").filter({ hasText: "From is after To." })).toBeVisible();
  await expect(page.getByRole("button", { name: "Apply filters" })).toBeDisabled();
  await axe(page, "audit range error");

  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page).toHaveURL(/\/audit$/);
  await expect(page.getByRole("heading", { name: "Latest entries" })).toBeVisible();
  await expect(entries).toHaveCount(5);

  await go(page, "/audit?since=2001-01-01&until=2001-01-02");
  await expect(page.getByText("No entries match these filters.")).toBeVisible();
});

test("filters the entries by the connection they are about", async ({ signedIn: page, mockLog }) => {
  await control(page, {
    entries: [
      { kind: "call", entry: { what: "github call", connection: "con_bbbbbbbbbbbbbbbbbbbbbbbbbb" } },
      { kind: "call", entry: { what: "slack call", connection: "con_slackslackslackslackslacks" } },
    ],
  });
  await go(page, "/audit");
  const entries = page.getByTestId("audit-entries").locator("li");
  await expect(entries).toHaveCount(7);
  await page.getByLabel("Connection").selectOption({ label: "GitHub · work-github" });
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(page).toHaveURL(/\/audit\?connection=con_b{26}$/);
  // The seeded "connection created" entry and the call; not Slack's.
  await expect(entries).toHaveCount(2);
  await expect(entries.nth(1)).toContainText("github call");
  await expect(page.getByTestId("audit-entries")).not.toContainText("slack call");
  await axe(page, "audit by connection");
  const { log } = await mockLog();
  const asked = new URL(log.filter((e) => e.path.startsWith("/v1/audit/entries")).at(-1)!.path, origin()).searchParams;
  expect(asked.get("connection")).toBe("con_bbbbbbbbbbbbbbbbbbbbbbbbbb");
  // The connection's page links here; a malformed id in the query is dropped.
  await go(page, "/audit?connection=github%40work");
  await expect(page.getByRole("heading", { name: "Latest entries" })).toBeVisible();
  await expect(page.getByLabel("Connection")).toHaveValue("");
});

test("Load more pages through the filtered entries with the same filters", async ({ signedIn: page, mockLog }) => {
  // 55 system entries written now, past the page of 50; the seeded system entry (#1) is four days old.
  await control(page, { append: 55 });
  const today = await page.evaluate(() => {
    const d = new Date();
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  });
  await go(page, `/audit?kind=system&since=${today}`);
  const entries = page.getByTestId("audit-entries").locator("li");
  await expect(entries).toHaveCount(50);
  await expect(entries.nth(0)).toContainText("#6");
  await page.getByRole("button", { name: "Load more" }).click();
  await expect(entries).toHaveCount(55);
  await expect(entries.nth(54)).toContainText("#60");
  await expect(page.getByRole("button", { name: "Load more" })).toHaveCount(0);
  // The second page asks for the same kind and range, after the first page's last entry.
  const { log } = await mockLog();
  const asked = log.filter((e) => e.path.startsWith("/v1/audit/entries")).map((e) => new URL(e.path, origin()).searchParams);
  const first = asked.at(-2)!;
  const second = asked.at(-1)!;
  expect(second.get("since_seq")).toBe("55");
  for (const k of ["kind", "since", "until"]) expect(second.get(k)).toBe(first.get(k));
  expect(second.get("kind")).toBe("system");
  expect(second.get("since")).not.toBeNull();
});

test("the longest sentence, the first pin's warning, wraps inside the card", async ({ signedIn: page }) => {
  await go(page, "/audit");
  await expect(page.getByTestId("audit-first-pin")).toContainText("kelso audit verify");
  const wide = await page.evaluate(() => {
    const card = document.querySelector("[data-testid=audit-status]")!.getBoundingClientRect();
    const pin = document.querySelector("[data-testid=audit-first-pin]")!.getBoundingClientRect();
    return { page: document.documentElement.scrollWidth > document.documentElement.clientWidth + 1, pin: pin.right > card.right + 1 };
  });
  expect(wide).toEqual({ page: false, pin: false });
});

test("a refused call says whose limit it was and where it can be changed", async ({ signedIn: page }) => {
  await control(page, { entries: [
    { kind: "refusal", entry: { event: "call.refused", connection: "con_x", refusal: { code: "policy_denied", step: "decide", rule: "bots-never-write", layer: "workspace" } } },
    { kind: "refusal", entry: { event: "call.refused", chain: { root: "usr_someone_else" }, refusal: { code: "policy_denied", step: "decide", layer: "authorization" } } },
    { kind: "refusal", entry: { event: "call.refused", refusal: { code: "invalid_input", step: "describe" } } },
  ] });
  await go(page, "/audit");
  const entries = page.getByTestId("audit-entries").locator("li");
  await expect(entries).toHaveCount(8);
  await expect(entries.nth(0).getByTestId("decided-by")).toHaveCount(0);
  await expect(entries.nth(1).getByTestId("decided-by")).toContainText("Whoever gave it the access can give it a new login with more.");
  await expect(entries.nth(1).getByRole("link")).toHaveCount(0);
  await expect(entries.nth(2).getByTestId("decided-by")).toContainText("The workspace's permissions refused this. An owner or admin can change them.");
  await axe(page, "audit refusals");
  await entries.nth(2).getByRole("link", { name: "Open permissions" }).click();
  await expect(page).toHaveURL(/\/settings\/permissions$/);
});

test("entries show current names, with the ids one click away and no request per entry", async ({ signedIn: page, mockLog }) => {
  const agent = "agt_triagetriagetriagetriage";
  const entry = { event: "call.allowed", connection: "con_bbbbbbbbbbbbbbbbbbbbbbbbbb", chain: { root: "usr_unknownunknownunknownunkn", leaf: agent } };
  await control(page, { entries: Array.from({ length: 20 }, () => ({ kind: "call", entry })) });
  await go(page, "/audit");
  const last = page.getByTestId("audit-entries").locator("li").filter({ hasText: "triage (agent)" }).first();
  const fields = last.locator("dl");
  await expect(fields).toContainText("github@work-github");
  await expect(fields).toContainText('"leaf":"triage (agent)"');
  await expect(fields).toContainText('"root":"usr_unknownunknownunknownunkn"');
  await expect(fields).not.toContainText(agent);
  await last.getByText("Raw entry with ids").click();
  await expect(last.locator("details")).toContainText(agent);
  await expect(last.locator("details")).toContainText("con_bbbbbbbbbbbbbbbbbbbbbbbbbb");
  await axe(page, "audit names");
  const { log } = await mockLog();
  for (const list of ["/v1/me/devices", "/v1/admin/users", "/v1/admin/agents"]) expect(log.filter((e) => e.path.split("?")[0] === list).length, list).toBeLessThanOrEqual(2);
});
