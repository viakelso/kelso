// Policy (07 Policy model, 22 Screens): the active version with its rules by connection, the versions with a diff,
// the editor's check and lint fixes, the structured rule form, the policy test, save and activate with the passkey
// step-up when the version widens; a connection's explicit ops with the engine's coverage and their one-click narrow
// rule; Explain as a what-if caller against the active version and the draft; and the condition reference.
import { axe, confirmStepUp, expect, go, test } from "./fixtures";

const github = "con_bbbbbbbbbbbbbbbbbbbbbbbbbb";
const slack = "con_slackslackslackslackslacks";
const board = "app_boardboardboardboardboard";

test("the active version, the versions and a diff; activating a widening one takes a passkey", async ({ signedIn: page, mockLog }) => {
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Permissions" }).click();
  await page.getByRole("navigation", { name: "Permissions" }).getByRole("link", { name: "Policy rules" }).click();
  const active = page.getByTestId("policy-active");
  await expect(active).toContainText("Active: version 2");
  await expect(page.getByTestId("policy-group-workspace")).toContainText("no-raw-http");
  const gh = page.getByTestId("policy-group-github@work-github");
  await expect(gh).toContainText("shortcut approve-writes");
  await expect(gh).toContainText("board-labels");
  await expect(gh).toContainText(`principal.app: [${board}]`);
  await expect(page.getByTestId("policy-check")).toContainText("Valid.");
  // The mailbox lock line is on the page, in plain words.
  await expect(page.getByTestId("policy-lock-google@inbox")).toContainText("sign-in links, sign-in mail and one-time codes that kelso recognises are held back (mailbox: every mailbox)");
  await axe(page, "policy");
  await go(page, "/connections/con_gmailgmailgmailgmailgmailg");
  await expect(page.getByTestId("connection-locks")).toContainText("sign-in mail");
  await go(page, "/policy");

  const v3 = page.getByTestId("policy-version-3");
  await expect(v3).toContainText("widens");
  await v3.getByRole("button", { name: "Changes from active" }).click();
  const diff = v3.getByTestId("policy-diff");
  await expect(diff).toContainText("3 lines added, 0 removed");
  await expect(diff).toContainText("allow-github.search.issues");
  await expect(diff.getByTestId("policy-widening")).toContainText("rule allow-github.search.issues (allow) is new or less restrictive");
  await v3.getByRole("button", { name: "Activate with passkey" }).click();
  await confirmStepUp(page, "Activate policy version 3", ["This loosens what agents may do:", "rule allow-github.search.issues (allow) is new or less restrictive"]);
  await expect(active).toContainText("Active: version 3");
  const { stepUps, log } = await mockLog();
  expect(stepUps.at(-1)?.summary).toContain("Replaces: version 2");
  const act = log.find((x) => x.path.endsWith("/v1/admin/policies/3/activate"));
  expect(act?.status).toBe(200);

  // Rolling back to version 2 narrows it: no passkey.
  await page.getByTestId("policy-version-2").getByRole("button", { name: "Activate", exact: true }).click();
  await expect(active).toContainText("Active: version 2");
});

test("the editor shows the first error at its line, and a lint finding's fix", async ({ signedIn: page }) => {
  await go(page, "/policy");
  const src = page.getByTestId("policy-source");
  await expect(src).toHaveValue(/board-labels/);
  const base = await src.inputValue();
  await src.fill(base.replace("        outcome: allow\n", "        outcome: maybe\n"));
  const err = page.getByTestId("policy-error");
  await expect(err).toContainText("Line 15");
  await expect(err).toContainText("must be allow, ask or deny");
  await expect(page.getByRole("button", { name: "Save as a new version" })).toBeDisabled();

  // An app's name where its id belongs never matches: the finding offers the id.
  await src.fill(base.replace(board, "Example app"));
  const lint = page.getByTestId("policy-check").getByTestId("policy-lint");
  await expect(lint).toContainText("principal_app_name");
  await expect(lint).toContainText("line 14");
  await axe(page, "policy editor with findings");
  await lint.getByRole("button", { name: /Replace Example app with/ }).click();
  await expect(src).toHaveValue(base);
  await expect(page.getByTestId("policy-check")).toContainText("Valid.");
});

test("a connection's explicit op: add a narrow rule, test, save and activate it", async ({ signedIn: page, mockLog }) => {
  await go(page, `/connections/${github}`);
  const op = page.getByTestId("explicit-op-github.search.issues");
  await expect(op).toContainText("needs a rule");
  const reach = "from everything the account can read, also when your other rules allow only some repositories";
  await expect(page.getByTestId("explicit-ops")).toContainText(reach);
  await axe(page, "connection with explicit ops");
  await op.getByRole("link", { name: "Add rule" }).click();
  await expect(page).toHaveURL(/\/policy\?draft=allow_op&connection=con_b{26}&op=github.search.issues/);

  await expect(page.getByTestId("policy-added")).toContainText("allow-github.search.issues");
  const src = page.getByTestId("policy-source");
  await expect(src).toHaveValue(/- id: allow-github\.search\.issues\n {8}match: \{ tier: \[op\], op: \{ id: \[github\.search\.issues\] \} \}\n {8}outcome: allow/);
  await expect(page.getByTestId("policy-rule-form").getByLabel("Connection")).toHaveValue(github);
  await expect(page.getByTestId("policy-rule-form").getByLabel("Op")).toHaveValue("github.search.issues");
  await expect(page.getByTestId("policy-rule-form")).toContainText(reach);

  await page.getByRole("button", { name: "Test against recent decisions" }).click();
  const t = page.getByTestId("policy-test");
  await expect(t).toContainText("Replayed 120 recent decisions");
  await expect(t).toContainText("1 would change");
  await expect(t).toContainText("github.search.issues");

  await page.getByRole("button", { name: "Save as a new version" }).click();
  const saved = page.getByTestId("policy-saved");
  await expect(saved).toContainText("Saved as version 4");
  await expect(saved).toContainText("widens the active policy");
  await saved.getByRole("button", { name: "Activate with passkey" }).click();
  await confirmStepUp(page, "Activate policy version 4");
  await expect(page.getByTestId("policy-active")).toContainText("Active: version 4");
  const { log } = await mockLog();
  const draft = log.find((x) => x.path.endsWith("/v1/admin/policies/draft-rule"));
  expect(JSON.parse(draft!.requestBody)).toMatchObject({ connection: github, kind: "allow_op", op: "github.search.issues" });

  await go(page, `/connections/${github}`);
  const covered = page.getByTestId("explicit-op-github.search.issues");
  await expect(covered).toContainText("allowed or asked");
  await expect(covered).toContainText("connections.github@work-github.allow-github.search.issues: allow");
  await expect(covered.getByRole("link", { name: "Add rule" })).toHaveCount(0);
});

test("the rule form drafts a read-only rule for one app's calls", async ({ signedIn: page, mockLog }) => {
  await go(page, "/policy");
  const form = page.getByTestId("policy-rule-form");
  await form.getByLabel("Connection").selectOption(slack);
  await form.getByLabel("Rule").selectOption("read_only");
  await expect(form.getByLabel("Op")).toHaveCount(0);
  await form.getByLabel("Only for calls through").selectOption(board);
  await form.getByRole("button", { name: "Add to the draft" }).click();
  await expect(page.getByTestId("policy-added")).toContainText(`read-only-${board}`);
  await expect(page.getByTestId("policy-source")).toHaveValue(new RegExp(`${slack}:\\n {4}shortcut: read-only\\n {4}rules:\\n {6}- id: read-only-${board}`));
  const { log } = await mockLog();
  const draft = log.find((x) => x.path.endsWith("/v1/admin/policies/draft-rule"));
  expect(JSON.parse(draft!.requestBody)).toMatchObject({ connection: slack, kind: "read_only", app: board });
});

test("explain: which rule decides, as the admin or a what-if caller, against the active version or the draft", async ({ signedIn: page, mockLog }) => {
  await go(page, "/policy");
  const card = page.getByTestId("policy-explain");
  await card.getByLabel("Connection").selectOption(github);
  await expect(card.getByLabel("Op", { exact: true }).locator("option", { hasText: "github.search.issues (explicit)" })).toHaveCount(1);
  await card.getByLabel("Op", { exact: true }).selectOption("github.search.issues");
  await expect(card).toContainText("needs a rule");
  await card.getByRole("button", { name: "Explain" }).click();
  const out = page.getByTestId("policy-explanation");
  await expect(out.getByTestId("explain-outcome")).toHaveText("deny");
  await expect(out).toContainText("no rule matched");
  await expect(out).toContainText("explicit op");
  await axe(page, "policy explain");

  // A what-if caller: an app's agent. The input must be a JSON object before anything is sent.
  await card.getByLabel("Kind").selectOption("agent");
  await card.getByLabel("Through app").selectOption(board);
  await expect(out).toHaveCount(0); // an answer for other choices is not shown as this one's
  await card.getByLabel("Input (JSON, optional)").fill("[1]");
  await expect(card).toContainText("The input is a JSON object");
  await expect(card.getByRole("button", { name: "Explain" })).toBeDisabled();
  await card.getByLabel("Input (JSON, optional)").fill('{"q": "is:open"}');

  // Against the draft: add the narrow allow, then explain the same call against it.
  await expect(card.getByRole("radio", { name: "The draft" })).toBeDisabled();
  const form = page.getByTestId("policy-rule-form");
  await form.getByLabel("Connection").selectOption(github);
  await form.getByLabel("Op").fill("github.search.issues");
  await form.getByRole("button", { name: "Add to the draft" }).click();
  await expect(page.getByTestId("policy-added")).toContainText("allow-github.search.issues");
  await card.getByRole("radio", { name: "The draft" }).click();
  await card.getByRole("button", { name: "Explain" }).click();
  await expect(out.getByTestId("explain-outcome")).toHaveText("allow");
  await expect(out).toContainText("decided by connections.github@work-github.allow-github.search.issues");
  const { log } = await mockLog();
  const sent = JSON.parse(log.filter((x) => x.path.endsWith("/v1/policy/explain")).at(-1)!.requestBody);
  expect(sent).toMatchObject({ connection: github, op: "github.search.issues", principal: { kind: "agent", app: board }, input: { q: "is:open" } });
  expect(sent.source).toContain("allow-github.search.issues");
});

test("conditions: the reference, examples to try, a condition checked as it is typed, and the editor's pointer to it", async ({ signedIn: page }) => {
  await go(page, "/policy");
  const src = page.getByTestId("policy-source");
  await expect(src).toHaveValue(/board-labels/);
  const base = await src.inputValue();
  // A condition that doesn't compile points to the reference.
  await src.fill(base.replace("        outcome: allow\n", "        outcome: allow\n        when: principle.level == \"top\"\n"));
  const err = page.getByTestId("policy-error");
  await expect(err).toContainText("undeclared reference to 'principle'");
  await err.getByRole("button", { name: "See the condition reference" }).click();
  const help = page.getByTestId("policy-conditions");
  await expect(help).toBeVisible();
  await expect(help.getByRole("row", { name: /principal\.level/ })).toBeVisible();
  await help.getByLabel("Filter the variables").fill("taint");
  await expect(help.getByRole("row")).toHaveCount(2); // the header and session.taint
  await axe(page, "policy condition reference");

  const field = help.getByLabel("Try a condition");
  await field.fill("principal.level == ");
  await expect(help.getByTestId("condition-error")).toBeVisible();
  await field.fill('principal.level == "top"');
  await expect(help.getByTestId("condition-status")).toContainText("compiles");
  await help.getByRole("listitem").filter({ hasText: "Office hours, in a named zone" }).getByRole("button", { name: "Try" }).click();
  await expect(field).toHaveValue(/now\.getHours\("Europe\/Berlin"\)/);
  await expect(help.getByTestId("condition-status")).toContainText("compiles");
});
