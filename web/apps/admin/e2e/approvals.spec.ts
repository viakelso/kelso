// The approvals inbox and the approval page (22 Screens: Approvals inbox). The page decodes and checks the statement
// itself before the passkey signs it; the mock verifies the assertion against the recomputed challenge.
import { axe, expect, go, origin, slow, test } from "./fixtures";

// Most of these tests run axe on two or three views; at phone width under a loaded CPU one run takes up to 8 s, which
// is what timed out the phone runs of these tests before (the flow itself was done).
test.describe.configure({ timeout: 60_000 * slow });

test("approve one approval: the statement is shown, signed and executed", async ({ signedIn: page, mockLog }) => {
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Approvals" }).click();
  const list = page.getByRole("list", { name: "Approvals" });
  await expect(list.getByTestId(/^approval-apr_/)).toHaveCount(4);
  await axe(page, "approvals inbox");
  // A connection shows by its label, with its id beside it (labels need not be unique).
  await expect(list.getByTestId("approval-connection-id").first()).toContainText("con_");
  await list.getByRole("link", { name: "Merge PR acme/api#412 into main" }).click();

  const signs = page.getByRole("region", { name: "What your passkey signs" });
  await expect(signs).toBeVisible();
  await signs.scrollIntoViewIfNeeded();
  await expect(signs).toContainText("github.pull.merge@1");
  await expect(signs).toContainText("412");
  await axe(page, "approval");
  await page.getByLabel("Reason or comment (optional)").fill("ship it");
  await page.getByRole("button", { name: "Approve with passkey" }).click();
  await expect(page.getByTestId("wait-result")).toContainText("Executed.");
  const { log } = await mockLog();
  const decision = log.find((e) => e.path === "/v1/approvals/apr_mergemergemergemergemerge/decision");
  expect(decision?.status).toBe(200);
  expect(JSON.parse(decision!.requestBody)).toMatchObject({ verdict: "approve", comment: "ship it", preview_opened: true });
});

test("a requester gets a view link when somebody else must decide", async ({ signedIn: page }) => {
  const id = "apr_zzzzzzzzzzzzzzzzzzzzzzzzzz";
  const who = "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa";
  await page.request.post("/__mock/approval", {
    headers: { "Kelso-Client": "web-admin" },
    data: { id, op: "github.issue.update@1", summary: "A request for somebody else to decide", requester: { root: who, leaf: who, chain: [who] }, can_decide: false, can_decide_with_passkey: false },
  });
  await go(page, "/approvals");
  const row = page.getByTestId(`approval-${id}`);
  await expect(row.getByRole("link", { name: "Review and approve", exact: true })).toHaveCount(0);
  await row.getByRole("link", { name: "View request", exact: true }).click();
  await expect(page.getByTestId("approval")).toContainText("A request for somebody else to decide");
  await expect(page.getByRole("button", { name: "Approve with passkey", exact: true })).toHaveCount(0);
});

test("deny an approval without a passkey", async ({ signedIn: page }) => {
  await go(page, "/approvals/apr_commentonecommentonecomm");
  await page.getByRole("button", { name: "Deny" }).click();
  await expect(page.getByTestId("approval")).toContainText("denied");
  await expect(page.getByRole("button", { name: "Approve with passkey" })).toBeHidden();
});

test("an app's approval link: decided in a tab without an opener, then back to the app on its registered origin", async ({ signedIn: page }) => {
  await go(page, "/approve/apr_commentonecommentonecomm?return_to=" + encodeURIComponent("https://board.example/items/7"));
  expect(await page.evaluate(() => window.opener)).toBeNull();
  await expect(page.getByTestId("return-link")).toBeHidden();
  await page.getByRole("button", { name: "Deny" }).click();
  await expect(page.getByTestId("approval")).toContainText("denied");
  const back = page.getByTestId("return-link");
  await expect(back).toContainText("https://board.example");
  await expect(back.getByRole("button", { name: "Back to Board" })).toBeVisible();
  await axe(page, "approval with a way back");
});

test("a return_to off the app's registered origin is not offered", async ({ signedIn: page }) => {
  await go(page, "/approve/apr_commentonecommentonecomm?return_to=" + encodeURIComponent("https://evil.example/"));
  await expect(page.getByTestId("return-refused")).toBeVisible();
  await page.getByRole("button", { name: "Deny" }).click();
  await expect(page.getByTestId("approval")).toContainText("denied");
  await expect(page.getByTestId("return-link")).toBeHidden();
});

test("groups: groupable requests selected together are approved with one touch", async ({ signedIn: page, mockLog }) => {
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Approvals" }).click();
  await page.getByLabel("Select apr_commentonecommentonecomm for one-touch approval").check();
  await expect(page.getByLabel("Select apr_mergemergemergemergemerge for one-touch approval")).toHaveCount(0);
  await page.getByLabel("Select apr_commenttwocommenttwocomm for one-touch approval").check();
  await page.getByRole("button", { name: "Review 2 together" }).click();
  await expect(page.getByTestId("approval")).toHaveCount(2);
  const regions = page.getByRole("region", { name: "What your passkey signs" });
  await expect(regions).toHaveCount(2);
  for (const r of await regions.all()) await r.scrollIntoViewIfNeeded();
  await page.getByRole("button", { name: "Approve 2 with passkey" }).click();
  await expect(page.getByTestId("wait-result")).toHaveCount(2);
  await expect(page.getByTestId("wait-result").first()).toContainText("Executed.");
  const { log } = await mockLog();
  expect(log.filter((e) => e.path === "/v1/approvals/decisions" && e.status === 200)).toHaveLength(1);
});

test("deceptive text is revealed, not rendered", async ({ signedIn: page }) => {
  await go(page, "/approvals/apr_deceptivedeceptivedecept");
  const card = page.getByTestId("approval");
  // Escaped as the gateway and the CLI escape it: the gateway's display-escaped summary and the page's own escaping
  // of the signed statement agree, so Approve isn't held back by an inconsistency.
  await expect(card.locator("[data-escape]", { hasText: "\\u{202E}" }).first()).toBeVisible();
  await expect(card.locator("[data-escape]", { hasText: "\\u{0456}" }).first()).toBeVisible();
  await expect(card.getByText("Delete branch acme/api\\u{0456}:\\u{202E}niam")).toBeVisible();
  await expect(card).toContainText("bind.repo: 1 confusable");
  await expect(card).not.toContainText("the statement binds other targets");
  // The override never reaches the DOM as a live character.
  const raw = await card.evaluate((el) => el.textContent ?? "");
  expect(raw).not.toContain("\u202e"); // RIGHT-TO-LEFT OVERRIDE, escaped so the source holds no bidi control
  await axe(page, "deceptive approval");
});

test("requester names and ids remain other people's text in both approval views", async ({ signedIn: page }) => {
  const id = "apr_requesternamesrequesterna";
  const r = await page.request.post(`${origin()}/__mock/approval`, { data: {
    id, op: "github.issue.comment@1", summary: "Comment on an issue", requester: {
      root: "usr_namechosenbytheuser", leaf: "dev_namechosenbytheuser\u202e", chain: ["usr_namechosenbytheuser", "dev_namechosenbytheuser\u202e"],
      root_name: "<em>Ann</em>", leaf_name: "laptop\u202e", app: "app_namedbyitsowner", app_name: "<b>Example</b>",
    },
  } });
  expect(r.ok()).toBe(true);
  for (const path of ["/approvals", `/approvals/${id}`]) {
    await go(page, path);
    const facts = page.getByTestId(path === "/approvals" ? `approval-${id}` : "approval").getByTestId("approval-facts");
    await expect(facts.locator("q")).toHaveCount(3);
    await expect(facts.locator("q").nth(1)).toHaveText("<em>Ann</em>");
    await expect(facts.locator("q").nth(2)).toHaveText("<b>Example</b>");
    await expect(facts.locator("em, b")).toHaveCount(0);
    await expect(facts.getByTestId("requester-ids")).toContainText("dev_namechosenbytheuser");
    await expect(facts.getByTestId("requester-ids").locator("[data-escape]")).toBeVisible();
    expect(await facts.textContent()).not.toContain("\u202e");
  }
});

test("history lists decided approvals with their reasons, filtered from the URL", async ({ signedIn: page, mockLog }) => {
  await go(page, "/approvals");
  await page.getByRole("tab", { name: "History" }).click();
  await expect(page).toHaveURL(/tab=history/);
  const list = page.getByRole("list", { name: "Approvals" });
  await expect(list).toContainText("Comment on acme/web#9");
  await expect(list.getByRole("listitem").filter({ hasText: "Post in #general" })).toContainText("Not in #general, use #deploys.");
  await expect(list).not.toContainText("Merge PR acme/api#412");
  await axe(page, "approvals history");

  await page.getByLabel("Status").selectOption("denied");
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(page).toHaveURL(/status=denied/);
  await expect(page.getByTestId(/^history-/)).toHaveCount(1);
  await page.getByRole("button", { name: "Clear filters" }).click();

  await page.getByLabel("Operation", { exact: true }).fill("github.issue.comment");
  await page.getByLabel("Requester", { exact: true }).fill("dev_laptoplaptoplaptoplaptop");
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(page.getByTestId(/^history-/)).toHaveCount(1);
  await expect(page.getByTestId("history-apr_cancelledcancelledcancel")).toContainText("cancelled");
  const listed = (await mockLog()).log.filter((e) => e.path.startsWith("/v1/approvals?")).at(-1)!;
  expect(listed.path).toContain("op=github.issue.comment");
  expect(listed.path).toContain("requester=dev_laptoplaptoplaptoplaptop");

  // A reload keeps the filters; a day range with nothing in it says so.
  await page.reload();
  await expect(page.getByLabel("Operation", { exact: true })).toHaveValue("github.issue.comment");
  await go(page, "/approvals?tab=history&since=2001-01-01&until=2001-01-02");
  await expect(page.getByText("No decided requests match these filters.")).toBeVisible();
});

test("each waiting request says who asks, where, for what, what it writes and why it is risky", async ({ signedIn: page }) => {
  await go(page, "/approvals");
  const merge = page.getByTestId("approval-apr_mergemergemergemergemerge");
  const facts = merge.getByTestId("approval-facts");
  await expect(facts).toContainText("agent coding agent for Owner through Example app");
  await expect(facts.getByTestId("requester-ids")).toContainText("agt_codingagentcodingagentco · usr_");
  await expect(facts).toContainText("through Example app");
  await expect(facts).toContainText("work-github");
  await expect(facts).toContainText("github.pull.merge@1");
  await expect(facts).toContainText("number=412");
  await expect(merge.getByRole("list", { name: "Risk and screening" })).toContainText("a person decides");
  await expect(merge.getByTestId("risk-why")).toHaveText("Why it needs care: It can't be undone.");
  await expect(merge.getByRole("list", { name: "Risk and screening" })).toContainText("can't be undone");
  await expect(page.getByTestId("approval-apr_deceptivedeceptivedecept").getByRole("list", { name: "Risk and screening" })).toContainText("read outside content");
  await expect(page.getByTestId("approval-apr_deceptivedeceptivedecept").getByRole("list", { name: "Risk and screening" })).toContainText("hidden characters");
  // The write's content, without leaving the list.
  const comment = page.getByTestId("approval-apr_commentonecommentonecomm");
  await expect(comment.getByText("Fixed in #412, thanks for the report.")).toBeHidden();
  await comment.getByText("What it would write").click();
  await expect(comment.getByText("Fixed in #412, thanks for the report.")).toBeVisible();
  await axe(page, "approvals inbox with a preview open");
});

test("deny from the inbox with a reason; no passkey", async ({ signedIn: page, mockLog }) => {
  await go(page, "/approvals");
  const row = page.getByTestId("approval-apr_commenttwocommenttwocomm");
  await row.getByText("What it would write").click();
  await row.getByRole("button", { name: "Deny…" }).click();
  await row.getByLabel("Reason (optional)").fill("Not a duplicate.");
  await axe(page, "inbox deny form");
  await row.getByRole("button", { name: "Deny request" }).click();
  await expect(page.getByTestId("approval-apr_commenttwocommenttwocomm")).toHaveCount(0);
  await expect(page.getByTestId("inbox-notice")).toBeHidden();
  const { log, stepUps } = await mockLog();
  const d = log.find((e) => e.path === "/v1/approvals/apr_commenttwocommenttwocomm/decision")!;
  expect(JSON.parse(d.requestBody)).toMatchObject({ verdict: "deny", comment: "Not a duplicate.", preview_opened: true });
  expect(stepUps).toEqual([]);
});

test("groups: requests kept to one touch each are listed one by one, never selectable, and a hand-made batch is refused", async ({ signedIn: page, mockLog }) => {
  await go(page, "/approvals");
  await expect(page.getByLabel(/^Select apr_.* for one-touch approval$/)).toHaveCount(2);
  for (const x of ["apr_mergemergemergemergemerge", "apr_deceptivedeceptivedecept"]) await expect(page.getByLabel(`Select ${x} for one-touch approval`)).toHaveCount(0);
  await page.getByLabel("Select apr_commentonecommentonecomm for one-touch approval").check();
  await expect(page.getByRole("button", { name: "Review 1 together" })).toBeDisabled();
  await axe(page, "inbox with a selection");
  await page.getByTestId("batch-bar").getByRole("button", { name: "Clear" }).click();
  await expect(page.getByTestId("batch-bar")).toBeHidden();

  // The groups at a glance: the two comments in one group, the risky and the tainted request one by one.
  const groups = page.getByTestId("approval-groups");
  await expect(groups.getByRole("list", { name: "Groups" }).getByRole("listitem")).toHaveCount(1);
  const group = groups.getByRole("list", { name: "Groups" }).getByRole("listitem");
  await expect(group).toContainText("Comment on issue");
  await expect(group).toContainText("work-github · GitHub");
  await expect(group).toContainText("2 requests");
  // The name is made from the op id, which stays next to it.
  await expect(group).toContainText("github.issue.comment");
  await expect(groups.getByTestId("single-apr_mergemergemergemergemerge")).toContainText("github.pull.merge");
  await expect(groups.getByTestId("single-apr_mergemergemergemergemerge")).toContainText("a risky action");
  await expect(groups.getByTestId("single-apr_deceptivedeceptivedecept")).toContainText("asked after reading outside content");
  // "Approve all" says what it leaves out and why.
  await expect(groups.getByTestId("approve-all")).toHaveAccessibleDescription(/^Not included: 1 risky action and 1 asked after the agent read outside content\./);

  // "Approve all" reviews every groupable request; unticking one leaves it waiting, and the statement lists the rest.
  await groups.getByRole("button", { name: "Approve all 2…" }).click();
  await expect(page.getByTestId("approval")).toHaveCount(2);
  await expect(page.getByRole("button", { name: "Approve 2 with passkey" })).toBeVisible();
  await expect(page.getByTestId("batch-summary")).toContainText("2 × Comment on issue on work-github (GitHub) github.issue.comment");
  await page.getByLabel("Include apr_commenttwocommenttwocomm").uncheck();
  await expect(page.getByTestId("batch-summary")).toContainText("Ticked: 1 of 2 · 1 left out stays waiting");
  await expect(page.getByRole("region", { name: "What your passkey signs" })).toHaveCount(1);
  await page.getByRole("region", { name: "What your passkey signs" }).scrollIntoViewIfNeeded();
  await page.getByRole("button", { name: "Approve with passkey" }).click();
  await expect(page.getByTestId("wait-result")).toHaveCount(1);
  // The approved one no longer counts as left out: only the unticked one stays waiting.
  await expect(page.getByTestId("batch-summary")).toHaveText(/^Nothing is ticked · 1 left out stays waiting/);
  const { log } = await mockLog();
  expect(log.find((e) => e.path === "/v1/approvals/apr_commentonecommentonecomm/decision")?.status).toBe(200);
  expect(log.find((e) => e.path === "/v1/approvals/apr_commenttwocommenttwocomm/decision")).toBeUndefined();

  // A hand-made link can't put a request kept to one touch into a group: the gateway (here the mock) refuses it.
  await go(page, "/approvals/batch?ids=apr_commenttwocommenttwocomm,apr_deceptivedeceptivedecept");
  await expect(page.getByTestId("decision")).toContainText("approved on its own");
  await expect(page.getByRole("button", { name: "Approve 2 with passkey" })).toBeDisabled();
});

test("approve all: a part of a larger selection says so", async ({ signedIn: page }) => {
  await go(page, "/approvals/batch?ids=apr_commentonecommentonecomm,apr_commenttwocommenttwocomm&of=140");
  await expect(page.getByTestId("first-of")).toContainText("Approving the first 2 of 140");
});

test("keyboard: move, open, select and deny without the mouse", async ({ signedIn: page }) => {
  await go(page, "/approvals");
  await expect(page.getByTestId(/^approval-apr_/)).toHaveCount(4);
  await page.keyboard.press("?");
  await expect(page.getByTestId("shortcuts")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByTestId("shortcuts")).toBeHidden();
  const rows = page.locator("[data-approval-row]");
  await page.keyboard.press("j");
  await expect(rows.nth(0)).toBeFocused();
  await page.keyboard.press("j");
  await expect(rows.nth(1)).toBeFocused();
  const id = (await rows.nth(1).getAttribute("data-testid"))!.replace("approval-", "");
  await page.keyboard.press("d");
  const reason = page.getByTestId(`approval-${id}`).getByLabel("Reason (optional)");
  await expect(reason).toBeFocused();
  // Shortcuts leave a field alone.
  await reason.pressSequentially("jkx");
  await expect(reason).toHaveValue("jkx");
  await page.keyboard.press("Escape");
  await expect(reason).toBeHidden();
  await expect(rows.nth(1)).toBeFocused();
  await page.keyboard.press("k");
  await expect(rows.nth(0)).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/approvals\/apr_/);
});

test("live: a new request waits behind Show new, one decided elsewhere leaves with a notice", async ({ signedIn: page }) => {
  await go(page, "/approvals");
  const rows = page.getByTestId(/^approval-apr_/);
  await expect(rows).toHaveCount(4);
  const headers = { "Kelso-Client": "web-admin" };
  await page.request.post("/__mock/approval", { headers, data: { id: "apr_arrivedarrivedarrivedarr", op: "github.issue.comment@1", summary: "Comment on acme/api#415" } });
  await page.request.post("/__mock/approval/apr_mergemergemergemergemerge/deny", { headers });
  const show = page.getByRole("button", { name: "Show 1 new request" });
  await expect(show).toBeVisible({ timeout: 10_000 });
  await expect(page.getByTestId("inbox-notice")).toContainText("decided or ended elsewhere");
  await expect(rows).toHaveCount(3);
  await show.click();
  await expect(rows.first()).toHaveAttribute("data-testid", "approval-apr_arrivedarrivedarrivedarr");
  await expect(rows).toHaveCount(4);
});

test("an open approval page notices a decision made elsewhere", async ({ signedIn: page }) => {
  await go(page, "/approvals/apr_commentonecommentonecomm");
  await expect(page.getByRole("button", { name: "Approve with passkey" })).toBeVisible();
  await page.request.post("/__mock/approval/apr_commentonecommentonecomm/deny", { headers: { "Kelso-Client": "web-admin" } });
  await expect(page.getByTestId("decided-elsewhere")).toBeVisible({ timeout: 10_000 });
  await expect(page.getByRole("button", { name: "Approve with passkey" })).toBeHidden();
  // A request that was already decided when its page opened is just shown.
  await go(page, "/approvals/apr_donedonedonedonedonedonedo");
  await expect(page.getByTestId("approval")).toContainText("executed");
  await expect(page.getByTestId("decided-elsewhere")).toBeHidden();
});

test("a batch page: a request decided elsewhere drops out and the rest stay approvable", async ({ signedIn: page, mockLog }) => {
  await go(page, "/approvals/batch?ids=apr_commentonecommentonecomm,apr_commenttwocommenttwocomm");
  await expect(page.getByRole("button", { name: "Approve 2 with passkey" })).toBeVisible();
  await page.request.post("/__mock/approval/apr_commenttwocommenttwocomm/deny", { headers: { "Kelso-Client": "web-admin" } });
  await expect(page.getByTestId("decided-elsewhere")).toContainText("left out", { timeout: 10_000 });
  await expect(page.getByRole("region", { name: "What your passkey signs" })).toHaveCount(1);
  await page.getByRole("region", { name: "What your passkey signs" }).scrollIntoViewIfNeeded();
  await page.getByRole("button", { name: "Approve with passkey" }).click();
  await expect(page.getByTestId("wait-result")).toHaveCount(1);
  const { log } = await mockLog();
  expect(log.find((e) => e.path === "/v1/approvals/apr_commentonecommentonecomm/decision")?.status).toBe(200);
});

test("phone: what the passkey signs comes first, and Approve waits until it was on screen", async ({ signedIn: page }) => {
  await page.setViewportSize({ width: 360, height: 780 });
  await go(page, "/approvals/apr_mergemergemergemergemerge");
  const signs = page.getByRole("region", { name: "What your passkey signs" });
  const approve = page.getByRole("button", { name: "Approve with passkey" });
  await expect(signs).toBeVisible();
  // Nothing covers the statement: the decision bar is in the flow, after every statement.
  const s = (await signs.boundingBox())!;
  const b = (await approve.boundingBox())!;
  expect(b.y).toBeGreaterThan(s.y + s.height);
  expect(await page.evaluate(() => [...document.querySelectorAll("*")].filter((e) => ["sticky", "fixed"].includes(getComputedStyle(e).position) && e.closest("main")).length)).toBe(0);
  // Statement before the gateway's preview.
  const preview = (await page.getByTestId("approval").getByText("Merge PR acme/api#412 into main").first().boundingBox())!;
  expect(s.y).toBeLessThan(preview.y);
  if (s.y + s.height > 780) await expect(approve).toBeDisabled();
  await page.locator("[data-statement-end]").scrollIntoViewIfNeeded();
  await expect(approve).toBeEnabled();
  await axe(page, "approval at phone width");
});

test("inbox polls are background calls, so an open inbox doesn't keep the session alive", async ({ signedIn: page, mockLog }) => {
  const others = async () => (await mockLog()).log.filter((e) => e.background && !e.path.startsWith("/v1/approvals?")).map((e) => e.path);
  await expect.poll(others).toEqual(["/v1/me"]); // the home page, where a sign-in leads, looks once at what ends soon
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Approvals" }).click();
  await expect(page.getByRole("list", { name: "Approvals" }).getByTestId(/^approval-apr_/)).toHaveCount(4);
  await expect
    .poll(async () => (await mockLog()).log.filter((e) => e.path.startsWith("/v1/approvals?") && e.background).length, { timeout: 8000 })
    .toBeGreaterThan(0);
  const lists = (await mockLog()).log.filter((e) => e.path.startsWith("/v1/approvals?"));
  expect(lists[0]!.background).toBe(false); // the load the person asked for
  expect(await others()).toEqual(["/v1/me"]); // the inbox asks for nothing else
});

test("a workspace-level hold is approvable: its statement names the workspace as its target", async ({ signedIn: page }) => {
  const headers = { "Kelso-Client": "web-admin" };
  await page.request.post("/__mock/approval", { headers, data: { id: "apr_workspaceholdworkspacehol", op: "kelso.settings.idp@1", summary: "Change the identity provider", connection: "", connection_label: "", tier: "op", effects: [] } });
  await go(page, "/approvals/apr_workspaceholdworkspacehol");
  await page.locator("[data-statement-end]").scrollIntoViewIfNeeded();
  await expect(page.getByRole("button", { name: "Approve with passkey" })).toBeEnabled();
  await expect(page.getByTestId("approval")).not.toContainText("Not signing");
});

test("service choices keep their original positions and an unbound statement cannot be confirmed", async ({ signedIn: page, mockLog }) => {
  const id = "apr_servicequestionserviceque";
  await page.request.post("/__mock/approval", {
    headers: { "Kelso-Client": "web-admin" },
    data: { id, op: "github.issue.update@1", summary: "The service asks for a person's response", kind: "service", single_reason: "service", service_call: true, service_status: "pending",
      service_question: { continuation: "12".repeat(16), question_digest: "34".repeat(32), display_digest: "56".repeat(32), deadline: Date.now() + 3600000, local_timeout: false,
        questions: [{ message: "Allow? ![image](https://service.example/image)", accept_available: true, choices: [
          { index: 0, label: "Same answer", lifetime: "once", available: true },
          { index: 1, label: "Same answer", lifetime: "once", available: true },
          { index: 2, label: "Always allow", lifetime: "unknown", available: false, reason: "Connection settings permission is required." },
        ] }] } },
  });
  await go(page, `/approve/${id}`);
  const question = page.getByRole("region", { name: "The service's question" });
  await expect(question).toContainText("![image](https://service.example/image)");
  await expect(question.getByRole("link")).toHaveCount(0);
  await expect(question.getByRole("img")).toHaveCount(0);
  const choices = question.getByRole("radio");
  await expect(choices).toHaveCount(3);
  await expect(choices.nth(0)).not.toBeChecked();
  await expect(choices.nth(1)).not.toBeChecked();
  await expect(choices.nth(2)).toBeDisabled();
  expect((await mockLog()).log.filter((e) => e.path === "/v1/approvals/statements")).toHaveLength(0);
  await choices.nth(1).check();
  await expect.poll(async () => (await mockLog()).log.filter((e) => e.path === "/v1/approvals/statements").length).toBeGreaterThan(0);
  const builds = (await mockLog()).log.filter((e) => e.path === "/v1/approvals/statements");
  expect(JSON.parse(builds.at(-1)!.requestBody)).toMatchObject({ approvals: [id], service_answers: [{ action: "accept", choice: 1 }] });
  // The statement binds the digest of another shown question; the page must refuse to sign it.
  await expect(page.getByText("another displayed question")).toBeVisible();
  await expect(page.getByRole("button", { name: "Send this answer with passkey", exact: true })).toBeDisabled();
  await go(page, "/approvals");
  expect((await mockLog()).log.filter((e) => e.path === `/v1/approvals/${id}/decision`)).toHaveLength(0);
});

const asked = (message: string) => ({
  continuation: "12".repeat(16), question_digest: "34".repeat(32), display_digest: "", deadline: Date.now() + 3600000, local_timeout: false,
  questions: [{ message, accept_available: true, choices: [
    { index: 0, label: "Allow once", lifetime: "once", available: true },
    { index: 1, label: "Don't allow", lifetime: "once", available: true },
  ] }],
});

test("a service's question is answered, not approved, and the page says what was chosen", async ({ signedIn: page, mockLog }) => {
  const id = "apr_servicequestionserviceque";
  await page.request.post("/__mock/approval", {
    headers: { "Kelso-Client": "web-admin" },
    data: { id, op: "mcp.tool@1", tool: "send_message", tier: "mcp", effects: [], summary: "The service asks for a person's response: MCP gmail/send_message", kind: "service", single_reason: "service", service_call: true, service_status: "pending",
      service_question: asked("Send to ann\\u{2060}\\u{FF20}example.com?") },
  });
  await go(page, `/approve/${id}`);
  const card = page.getByTestId("approval");
  await expect(card.getByRole("heading").first()).toContainText("send_message");
  await expect(page.getByTestId("kelso-reading")).toContainText("Send to ann@example.com?");
  await expect(page.getByRole("button", { name: /Approve/ })).toHaveCount(0);
  await axe(page, "a service's question");
  await page.getByRole("radio").nth(1).check();
  const signs = page.getByRole("region", { name: "What your passkey signs" });
  await expect(signs).toContainText("2. “Don't allow”");
  await page.locator("[data-statement-end]").scrollIntoViewIfNeeded();
  await page.getByRole("button", { name: "Send this answer with passkey" }).click();
  await expect(page.getByTestId("wait-result")).toContainText("You answered: 2. “Don't allow”.");
  await expect(card).toContainText("answered");
  await expect(card).not.toContainText(/approved|completed/i);
  const sent = (await mockLog()).log.find((e) => e.path === `/v1/approvals/${id}/decision`)!;
  expect(sent.status).toBe(200);
  expect(JSON.parse(sent.requestBody)).toMatchObject({ verdict: "answer" });
  await go(page, "/approvals?tab=history");
  await expect(page.getByTestId(`history-${id}`)).toContainText("answered choice 2 by");
});

test("the service's question shows on the approved call's page without a reload", async ({ signedIn: page }) => {
  const id = "apr_callthatasksacallthatasks";
  const next = "apr_servicequestionserviceque";
  await page.request.post("/__mock/approval", { headers: { "Kelso-Client": "web-admin" }, data: { id, op: "github.issue.update@1", summary: "Update an issue", asks_next: next } });
  await go(page, `/approvals/${id}`);
  await page.locator("[data-statement-end]").scrollIntoViewIfNeeded();
  await page.getByRole("button", { name: "Approve with passkey" }).click();
  await expect(page.getByRole("link", { name: "Open the service's question" })).toHaveAttribute("href", new RegExp(`/approve/${next}$`), { timeout: 12_000 });
});
