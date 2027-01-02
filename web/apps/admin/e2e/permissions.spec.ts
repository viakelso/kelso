// What agents may do (30 Permission settings, 22 Agent permissions): the summary, the shortcuts with full access
// explained, the four categories, the protection against steering, the live account of what a draft changes, each
// service's actions by their catalog labels under Advanced, and saving: a tightening at once, a loosening with a
// passkey step-up bound to the settings and the version they replace. With PERMISSIONS_SHOTS set to a directory, it
// saves full-page screenshots at 1280 and 375 px, light and dark.
import { mkdirSync } from "node:fs";
import { join } from "node:path";

import type { Page } from "@playwright/test";

import { axe, confirmStepUp, expect, go, test } from "./fixtures";

const github = "con_bbbbbbbbbbbbbbbbbbbbbbbbbb";
const shots = process.env.PERMISSIONS_SHOTS;

async function open(page: Page, path = "/settings/permissions") {
  await go(page, path);
  await expect(page.getByTestId("permissions-summary")).toContainText("Agents");
}

const row = (page: Page, name: string) => page.getByRole("radiogroup", { name, exact: true });
const advanced = (page: Page) => page.locator("main details > summary").first();

test("the settings: summary, shortcuts, categories and each service's actions by their labels", async ({ signedIn: page }) => {
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Permissions" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "What agents may do" })).toBeVisible();
  await expect(page.getByTestId("permissions-summary")).toHaveText("Agents can read and make changes without asking. They ask you before they send and publish or take risky actions. 1 service has its own settings.");
  await expect(page.getByRole("radio", { name: /Balanced/ })).toHaveAttribute("aria-checked", "true");
  await expect(row(page, "Risky actions").getByRole("radio", { name: "Ask me" })).toHaveAttribute("aria-checked", "true");
  await expect(page.getByText("Delete, make changes that can't be undone, or give someone access")).toBeVisible();
  await expect(page.getByRole("switch", { name: /Protection against steering/ })).toHaveAttribute("aria-checked", "false");
  await expect(page.getByText(/^Partial protection\./)).toBeVisible();
  await axe(page, "permissions");

  await advanced(page).click();
  await expect(advanced(page)).toContainText("1 service has its own settings");
  const gh = page.locator("[data-service=work-github]");
  await gh.locator("summary").click();
  // The catalog's labels, each under its category: a per-action override shows its control, the rest follow the category.
  const comment = gh.locator('[data-action="Comment on issues"]');
  await expect(comment.getByRole("radio", { name: "Allowed" })).toHaveAttribute("aria-checked", "true");
  await expect(gh.locator('[data-category=write] [data-action="Label issues"]')).toContainText("as Write: Allowed");
  await expect(gh.locator('[data-category=high_risk] [data-action="Delete repositories"]')).toContainText("as Risky actions: Ask me");
  await axe(page, "permissions, a service open");
});

test("a tightening saves at once; the account of what changes names the actions", async ({ signedIn: page, mockLog }) => {
  await open(page);
  await row(page, "Write").getByRole("radio", { name: /^Forbid/ }).click();
  const changes = page.getByTestId("what-changes");
  await expect(changes).toContainText("Write: Allowed → Forbidden");
  await expect(changes).toContainText("Will be forbidden:");
  await expect(changes).toContainText("Label issues");
  await expect(changes).toContainText("This only tightens what agents may do");
  await expect(page.getByRole("radio", { name: /Balanced/ })).toHaveAttribute("aria-checked", "false");
  await expect(page.getByText("Custom", { exact: true })).toBeVisible();
  await page.getByTestId("save-bar").getByRole("button", { name: "Save", exact: true }).click();
  // Said where the button was, in view on a long page. With connections there is no next step to name.
  const bar = page.getByTestId("save-bar");
  await expect(bar.getByText("Saved as policy version 5.")).toBeInViewport();
  await expect(bar.getByRole("button")).toHaveCount(0);
  await expect(bar.getByRole("link")).toHaveCount(0);
  const put = (await mockLog()).log.filter((x) => x.method === "PUT" && x.path.startsWith("/v1/admin/permissions"));
  expect(put).toHaveLength(1);
  expect(put[0]!.status).toBe(200);
  expect(JSON.parse(put[0]!.requestBody)).toMatchObject({ write: "deny", outward: "ask" });
});

test("full access is explained, lists what will run without asking, and saves with a passkey", async ({ signedIn: page, mockLog }) => {
  await open(page);
  await page.getByRole("radio", { name: /Full access/ }).click();
  await expect(page.getByTestId("full-access-warning")).toContainText("it can't undo what an agent did");
  // So it is on the one broker here.
  await expect(page.getByTestId("full-access-warning")).toContainText("A new connection can still only read until changes are allowed on its broker");
  // Full access lets them through now; the page may not promise a refusal.
  await expect(page.getByTestId("full-access-warning")).not.toContainText("are refused");
  await expect(row(page, "Risky actions").getByRole("radio", { name: "Allowed" })).toHaveAttribute("aria-checked", "true");
  await expect(page.getByText("kelso can't undo what an agent deletes, pays or shares.")).toBeVisible();
  const changes = page.getByTestId("what-changes");
  await expect(changes).toContainText("Will run without asking:");
  await changes.getByRole("button", { name: /^and \d+ more$/ }).first().click();
  await expect(changes).toContainText("Delete repositories");
  await expect(changes).toContainText("saving asks for your passkey");
  // Whom it reaches without another question.
  await expect(changes.getByTestId("reached")).toContainText(/^Can use it at once: .*laptop.*triage, within what each of them was given\. Other members' agents and apps/);
  if (shots) await snap(page, "full-access-draft");
  await page.getByRole("button", { name: "Save with passkey" }).click();
  const dialog = page.getByRole("dialog", { name: "Confirm with your passkey" });
  await expect(dialog).toContainText("Risky actions");
  await expect(dialog).toContainText("Can use it at once");
  await expect(dialog).toContainText("triage");
  await expect(dialog).toContainText("Ask me → Allowed");
  await expect(dialog).toContainText("Agents can do anything your connected accounts can");
  await expect(dialog).toContainText("A new connection can still only read until changes are allowed on its broker");
  // Each change once: the page's own "from → to" stands behind the gateway's line.
  const signed = dialog.getByTestId("step-up-details");
  await expect(signed).toContainText("(Risky actions: Ask me → Allowed)");
  expect((await dialog.getByTestId("step-up-review").innerText()).split("Risky actions: Ask me → Allowed")).toHaveLength(2);
  // What the passkey signs: the gateway's every reason, under the page's own account.
  await confirmStepUp(page, "Change what agents may do", ["This loosens what agents may do:", "- Agents may take more risky actions.", '- Connection "work-github": action "github.repo.delete" has a less restrictive permission.' ]);
  await expect(page.getByText("Saved as policy version 5.")).toBeVisible();
  await expect(page.getByRole("radio", { name: /Full access/ })).toHaveAttribute("aria-checked", "true");
  const { log, stepUps } = await mockLog();
  const put = log.filter((x) => x.method === "PUT" && x.path.startsWith("/v1/admin/permissions"));
  expect(put.map((x) => x.status)).toEqual([200]);
  expect(stepUps.at(-1)?.summary).toContain("Risky actions: Ask me → Allowed");
});

test("settings that allow everything from before say what is held back, and one button opens it", async ({ signedIn: page, mockLog }) => {
  await open(page);
  const held = page.getByRole("region", { name: "Shortcuts" }).getByTestId("held-back");
  await expect(held).toHaveCount(0);
  await page.getByRole("radio", { name: /Full access/ }).click();
  await expect(held).toHaveCount(0);
  // Taken back under Advanced, as settings from before the four are.
  await advanced(page).click();
  const reach = page.getByTestId("reach").last();
  await reach.getByLabel("Far-reaching actions").selectOption("own_choice");
  await reach.getByLabel("A service's own tools").selectOption("pinned");
  await reach.getByLabel("Sign-in codes, links and keys").selectOption("hold");
  await expect(held).toHaveText(/^Still held back: actions a service marks as far-reaching, tools you haven't reviewed, sign-in codes, links and keys\./);
  await expect(page.getByRole("radio", { name: /Full access/ })).toHaveAttribute("aria-checked", "true");
  await held.getByRole("button", { name: "Allow these too" }).click();
  await expect(held).toHaveCount(0);
  await expect(page.getByTestId("what-changes")).toContainText("A service's own tools: Only the version you reviewed → Any version, reviewed or not");
  await expect(page.getByTestId("what-changes")).toContainText("Sign-in codes, links and keys: Held back → Reach the agent, marked");
  await page.getByRole("button", { name: "Save with passkey" }).click();
  await expect(page.getByRole("dialog", { name: "Confirm with your passkey" })).toContainText("Refused → Follow the categories");
  await confirmStepUp(page, "Change what agents may do");
  await expect(page.getByText("Saved as policy version 5.")).toBeVisible();
  const put = (await mockLog()).log.filter((x) => x.method === "PUT" && x.path.startsWith("/v1/admin/permissions"));
  expect(JSON.parse(put[0]!.requestBody)).toMatchObject({ marked: "follow", unknown: "allow", tool_definitions: "any", sensitive: "mark" });
});

test("the categories of a shortcut with the reach of full access are Custom, and the page says what reaches further", async ({ signedIn: page }) => {
  await open(page);
  const shortcuts = page.getByRole("region", { name: "Shortcuts" });
  await page.getByRole("radio", { name: /Full access/ }).click();
  for (const c of ["Outward", "Risky actions"]) await row(page, c).getByRole("radio", { name: "Ask me" }).click();
  await expect(shortcuts.getByTestId("reaches-further")).toHaveText("Reaches further than Balanced: actions a service marks as far-reaching, requests kelso doesn't recognise, tools you haven't reviewed, sign-in codes, links and keys.");
  await expect(page.getByRole("radio", { name: /Balanced/ })).toHaveAttribute("aria-checked", "false");
  await expect(shortcuts.getByText("Custom", { exact: true })).toBeVisible();
  await page.getByRole("radio", { name: /Balanced/ }).click();
  await expect(shortcuts.getByTestId("reaches-further")).toHaveCount(0);
  await expect(page.getByRole("radio", { name: /Balanced/ })).toHaveAttribute("aria-checked", "true");
});

test("a service with values of its own is named where the workspace's change", async ({ signedIn: page }) => {
  await open(page, "/settings/permissions?connection=work-github");
  const lines = page.getByTestId("not-reached");
  await expect(lines).toHaveCount(0);
  await page.locator("[data-service=work-github]").getByRole("radio", { name: /Full access/ }).click();
  // Under the categories and under the workspace's reach; tightening the workspace leaves the service open.
  await expect(lines).toHaveText(Array(2).fill("A change here doesn't reach github@work-github where it has its own values (see Per service)."));
  await page.getByRole("region", { name: "Shortcuts" }).getByRole("radio", { name: /Read only/ }).click();
  await expect(lines).toHaveCount(2);
  await expect(page.locator("[data-service=work-github]").getByRole("radio", { name: /Full access/ })).toHaveAttribute("aria-checked", "true");
});

test("cancelling the passkey keeps the draft; per-action overrides and per-service steering", async ({ signedIn: page, mockLog }) => {
  await open(page, "/settings/permissions?connection=work-github");
  const gh = page.locator("[data-service=work-github]");
  await expect(gh).toHaveAttribute("open", "");
  // Allow deleting repositories on this service only: a loosening.
  const del = gh.locator('[data-action="Delete repositories"]');
  await del.getByRole("button", { name: "Set" }).click();
  await del.getByRole("radio", { name: "Allowed" }).click();
  await expect(page.getByTestId("what-changes")).toContainText("Will run without asking:");
  await page.getByRole("button", { name: "Save with passkey" }).click();
  await page.getByRole("dialog", { name: "Confirm with your passkey" }).getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByTestId("save-bar")).toBeVisible();
  expect((await mockLog()).log.filter((x) => x.method === "PUT")).toHaveLength(0);

  // Back to its category, and the protection against steering on for this service: a tightening.
  await del.getByRole("button", { name: "Follow category" }).click();
  await gh.getByRole("radiogroup", { name: "Protection against steering" }).getByRole("radio", { name: "Ask", exact: true }).click();
  await page.getByTestId("save-bar").getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByText("Saved as policy version 5.")).toBeVisible();
  const put = (await mockLog()).log.filter((x) => x.method === "PUT");
  expect(JSON.parse(put[0]!.requestBody).services[github]).toMatchObject({ steering: "ask" });
});

test("the protection against steering: on saves at once, off again takes a passkey", async ({ signedIn: page }) => {
  await open(page);
  const sw = page.getByRole("switch", { name: /Protection against steering/ });
  await sw.click();
  await page.getByTestId("save-bar").getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByText("Saved as policy version 5.")).toBeVisible();
  await sw.click();
  await expect(page.getByTestId("what-changes")).toContainText("Protection against steering: Ask → Off");
  await page.getByRole("button", { name: "Save with passkey" }).click();
  await expect(page.getByRole("dialog", { name: "Confirm with your passkey" })).toContainText("Ask → Off");
  await confirmStepUp(page, "Change what agents may do");
  await expect(page.getByText("Saved as policy version 6.")).toBeVisible();
});

/** fresh makes the page see a workspace without a policy version, and returns the If-Match of each save. */
async function fresh(page: Page) {
  // The gateway answers version 0 with the ETag "none" until the first version, and takes that one back.
  let real = "";
  const sent: (string | undefined)[] = [];
  await page.route((u) => u.pathname === "/v1/admin/permissions", async (r) => {
    if (r.request().method() === "PUT") {
      sent.push(r.request().headers()["if-match"]);
      const put = await r.fetch({ headers: { ...r.request().headers(), "if-match": real } });
      return r.fulfill({ response: put, json: { ...(await put.json()), services: [] } });
    }
    const res = await r.fetch();
    real = res.headers()["etag"] ?? "";
    const body = { ...(await res.json()), version: 0, services: [], rules: [] };
    await r.fulfill({ status: 200, headers: { ...res.headers(), etag: '"none"' }, body: JSON.stringify(body) });
  });
  return sent;
}

test("before the first connection (no policy yet) the page shows the defaults, and what is chosen is saved", async ({ signedIn: page }) => {
  const sent = await fresh(page);
  await open(page);
  await expect(page.getByTestId("permissions-no-policy")).toContainText("Nobody has chosen yet, so the defaults apply.");
  await page.getByTestId("permissions-no-policy").getByRole("link", { name: "Add a connection" }).click();
  await expect(page).toHaveURL(/\/connections\/new$/);
  await page.goBack();
  await expect(page.getByTestId("permissions-no-policy")).toBeVisible();
  await axe(page, "permissions, no policy yet");
  await page.getByRole("radio", { name: /Read only/ }).click();
  await expect(page.getByTestId("what-changes")).not.toContainText("No action changes");
  await page.getByTestId("save-bar").getByRole("button", { name: /^Save/ }).click();
  await expect(page.getByText(/^Saved as policy version/)).toBeVisible();
  await expect(page.getByTestId("permissions-no-policy")).toHaveCount(0);
  expect(sent).toEqual(['"none"']);
});

test("before the first connection the defaults can be chosen as they are", async ({ signedIn: page, mockLog }) => {
  const sent = await fresh(page);
  await open(page);
  const bar = page.getByTestId("save-bar");
  await expect(bar).toContainText("Nobody has chosen yet");
  await expect(bar.getByRole("button", { name: "Discard" })).toHaveCount(0);
  await bar.getByRole("button", { name: "Keep these" }).click();
  await expect(bar.getByText(/^Saved as policy version/)).toBeInViewport();
  await expect(bar.getByRole("button")).toHaveCount(0);
  await axe(page, "permissions, the defaults kept");
  expect(sent).toEqual(['"none"']);
  const put = (await mockLog()).log.filter((x) => x.method === "PUT" && x.path.startsWith("/v1/admin/permissions"));
  expect(JSON.parse(put[0]!.requestBody)).toMatchObject({ read: "allow", write: "allow", outward: "ask", high_risk: "ask" });
  await bar.getByRole("link", { name: "Add a connection" }).click();
  await expect(page).toHaveURL(/\/connections\/new$/);
});

test("a save refused for another reason than a race says that reason", async ({ signedIn: page }) => {
  await page.route((u) => u.pathname === "/v1/admin/permissions", (r) =>
    r.request().method() === "PUT" ? r.fulfill({ status: 409, contentType: "application/problem+json", body: JSON.stringify({ code: "conflict", status: 409, title: "Conflict", detail: "personal connection notes can't keep its settings: too many rules" }) }) : r.continue(),
  );
  await open(page);
  await page.getByRole("radio", { name: /Read only/ }).click();
  const bar = page.getByTestId("save-bar");
  await bar.getByRole("button", { name: "Save", exact: true }).click();
  await expect(bar.getByRole("alert")).toHaveText("Personal connection notes can't keep its settings: too many rules.");
});

test("a save that somebody else was faster than says so beside the button", async ({ signedIn: page }) => {
  await page.route((u) => u.pathname === "/v1/admin/permissions", (r) =>
    r.request().method() === "PUT" ? r.fulfill({ status: 409, contentType: "application/problem+json", body: JSON.stringify({ code: "conflict", status: 409, title: "Conflict", detail: "If-Match does not match the active policy version" }) }) : r.continue(),
  );
  await open(page);
  await page.getByRole("radio", { name: /Read only/ }).click();
  const bar = page.getByTestId("save-bar");
  await bar.getByRole("button", { name: "Save", exact: true }).click();
  await expect(bar.getByRole("alert")).toHaveText("Someone changed this in the meantime. Reload and try again.");
  await expect(bar.getByRole("alert")).toBeInViewport();
  await expect(page.getByText("If-Match")).toHaveCount(0);
});

test("page words cannot stand in for missing gateway confirmation details", async ({ signedIn: page, mockLog }) => {
  await page.route("**/v1/auth/step-up/options*", async (route) => {
    const response = await route.fetch();
    const body = await response.json() as Record<string, unknown>;
    delete body.details;
    await route.fulfill({ response, json: body });
  });
  await open(page);
  await page.getByRole("radio", { name: /Full access/ }).click();
  await page.getByRole("button", { name: "Save with passkey" }).click();
  const dialog = page.getByRole("dialog", { name: "Confirm with your passkey" });
  await expect(dialog).toContainText("Risky actions");
  await expect(confirmStepUp(page, "Change what agents may do", ["Risky actions"])).rejects.toThrow("no details from the gateway");
  const { log } = await mockLog();
  expect(log.filter((x) => x.method === "PUT" && x.path.startsWith("/v1/admin/permissions"))).toHaveLength(0);
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
});

test("keyboard: the segmented controls move with the arrow keys", async ({ signedIn: page }) => {
  await open(page);
  const outward = row(page, "Outward");
  await outward.getByRole("radio", { name: "Ask me" }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(outward.getByRole("radio", { name: /^Forbid/ })).toHaveAttribute("aria-checked", "true");
  await expect(outward.getByRole("radio", { name: /^Forbid/ })).toBeFocused();
  await expect(page.getByTestId("what-changes")).toContainText("Outward: Ask me → Forbidden");
});

/** snap saves the page as it is now, light and dark, at the project's width; then at the other width. */
async function snap(page: Page, name: string) {
  const vp = page.viewportSize()!;
  for (const width of [1280, 375]) {
    await page.setViewportSize({ width, height: vp.height });
    for (const scheme of ["light", "dark"] as const) {
      await page.emulateMedia({ colorScheme: scheme });
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.waitForTimeout(300);
      const dir = join(shots!, `${width}`, scheme);
      mkdirSync(dir, { recursive: true });
      await page.screenshot({ path: join(dir, `${name}.png`), fullPage: true });
    }
  }
  await page.setViewportSize(vp);
  await page.emulateMedia({ colorScheme: null });
}

test("screenshots", async ({ signedIn: page }, info) => {
  test.skip(!shots || info.project.name !== "desktop", "PERMISSIONS_SHOTS unset");
  await open(page);
  await snap(page, "settings");
  await advanced(page).click();
  await page.locator("[data-service=work-github] summary").click();
  await snap(page, "advanced-github");
});
