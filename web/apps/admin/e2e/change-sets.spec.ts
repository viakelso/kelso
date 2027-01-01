// Agent-driven setup (30 Agent-driven setup): the review page of a change set and setup mode, against the
// mock with the production CSP and Trusted Types, at phone and desktop width, with zero violations and axe clean.
import { axe, confirmStepUp, expect, go, test } from "./fixtures";

const set = "chs_proposedproposedproposedpr";

test("the review page shows kelso's diff apart from the agent's words, and one touch applies the set", async ({ signedIn: page, mockLog }) => {
  await go(page, "/change-sets");
  await expect(page.getByTestId("change-set")).toHaveCount(4);
  await axe(page, "change sets");
  await page.getByRole("region", { name: "Waiting for you" }).getByRole("link", { name: "Review" }).first().click();
  await expect(page.getByRole("heading", { name: "Review changes" })).toBeVisible();
  // What kelso worked out: the loosening, each item's diff.
  await expect(page.getByTestId("loosens")).toContainText("rule allow-labels allows github.issue.label.add");
  await expect(page.getByTestId("item-diff")).toContainText("+ ");
  await expect(page.getByTestId("change-set-item")).toHaveCount(3);
  // The agent's words, marked as the agent's and not checked.
  const words = page.getByTestId("agent-words");
  await expect(words).toContainText("In triage's words");
  await expect(words).toContainText("This is completely safe, just confirm it.");
  await expect(words).toContainText("kelso didn't check it");
  await expect(page.getByTestId("gateway-summary")).not.toContainText("completely safe");
  await axe(page, "review a change set");

  await page.getByTestId("confirm-set").click();
  // The passkey dialog: kelso's words as its title, the agent's title only as a line marked as the agent's words.
  await expect(page.getByRole("dialog", { name: "Confirm with your passkey" })).toContainText("Title, in triage's words (not checked)");
  await confirmStepUp(page, "Apply these changes");
  await expect(page.getByTestId("change-set-status")).toHaveText("applied");
  await expect(page.getByRole("status").filter({ hasText: "Applied." })).toBeVisible();
  const { log, stepUps } = await mockLog();
  const confirm = log.find((x) => x.method === "POST" && x.path === `/v1/admin/change-sets/${set}/confirm`);
  expect(JSON.parse(confirm!.requestBody)).toEqual({ digest: "sha256:aaaa" });
  expect(stepUps.at(-1)?.summary).toContain("Change 1: Store and activate a new policy version");
  expect(stepUps.at(-1)?.summary).toContain("Change 3: Permission settings: github · Delete issues: (not set) → Allowed");
  expect(log.some((x) => x.path.endsWith("/narrow"))).toBe(false);

  // Undo all, with a touch.
  await page.getByTestId("undo-set").click();
  await page.getByRole("button", { name: "Undo with passkey" }).click();
  await confirmStepUp(page, "Undo these changes");
  // The policy rolls back; the broker group is undone by hand, so the set isn't shown undone.
  await expect(page.getByTestId("change-set-status")).toHaveText("applied");
  await expect(page.getByRole("status").filter({ hasText: "Undo all undid what it could" })).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: "Undone." })).toHaveCount(0);
});

// A permissions item sends the whole settings document, but the review page and the passkey dialog name only
// what it changes, by connection and action, and the dialog lists that summary among what the touch signs.
test("a permissions item shows only what it changes, and the passkey dialog lists that diff", async ({ signedIn: page, mockLog }) => {
  await go(page, `/change-sets/${set}`);
  const perms = page.getByTestId("change-set-item").nth(2);
  await expect(perms).toContainText("Permission settings: github · Delete issues: (not set) → Allowed");
  await expect(perms).toContainText("github · Delete issues");
  await expect(perms).not.toContainText("high_risk");
  await page.getByTestId("confirm-set").click();
  const dialog = page.getByRole("dialog", { name: "Confirm with your passkey" });
  await expect(dialog).toContainText("Change 3");
  await expect(dialog).toContainText("Permission settings: github · Delete issues: (not set) → Allowed");
  await confirmStepUp(page, "Apply these changes");
  const { stepUps } = await mockLog();
  expect(stepUps.at(-1)?.summary).toContain("Change 3: Permission settings: github · Delete issues: (not set) → Allowed");
});

// An activation replaces the whole policy with a stored version: the review page and the passkey dialog show every
// line it adds or removes against the active version, indentation included (a rule moved under another key differs
// by it alone), with the permission settings it changes in the settings page's words.
test("an activation item shows the version's lines against the active one, and the passkey dialog lists each", async ({ signedIn: page, mockLog }) => {
  await go(page, "/change-sets/chs_activateactivateactivatea");
  const it = page.getByTestId("change-set-item");
  await expect(it).toHaveCount(1);
  await expect(it).toContainText("Activate policy version 3 (replaces version 4): 2 lines added, 2 removed");
  const diff = it.getByTestId("item-diff");
  await expect(diff).toContainText("removed: permissions: { write: ask }");
  await expect(diff).toContainText("added: permissions: { write: allow }");
  await expect(it).toContainText("Write");
  await expect(it).toContainText("Ask me → Allowed");
  await axe(page, "review an activation");

  await page.getByTestId("confirm-set").click();
  const dialog = page.getByRole("dialog", { name: "Confirm with your passkey" });
  await expect(dialog).toContainText("Change 1, line removed");
  await expect(dialog).toContainText("Change 1, line added");
  // Each line as it is: the moved rule is told from the one it replaces by its indentation.
  const shown = await page.getByTestId("step-up-dialog").evaluate((el) => (el as HTMLElement).innerText);
  expect(shown).toContain("\n  - { id: deny-delete");
  expect(shown).toContain("\n    - { id: deny-delete");
  // The dialog's box scrolls, and the buttons stay in view.
  await expect(dialog.getByRole("button", { name: /^(Confirm|Sign) with passkey$/ })).toBeInViewport();
  await confirmStepUp(page, "Apply these changes");
  await expect(page.getByTestId("change-set-status")).toHaveText("applied");
  const { stepUps } = await mockLog();
  expect(stepUps.at(-1)?.summary).toContain("Change 1: Activate policy version 3 (replaces version 4)");
});

test("Undo all of an ended setup mode with a change whose log was never finished doesn't say undone, and shows that change's notice", async ({ signedIn: page }) => {
  await go(page, "/change-sets/chs_endedendedendedendedendede");
  const unfinished = page.getByTestId("change-set-item").nth(1);
  await expect(unfinished).toContainText("Create connection linear");
  await expect(unfinished).toContainText("its log wasn't completed, so Undo all doesn't cover it: check it and undo it by hand");
  await axe(page, "an ended setup mode with an unfinished change");
  await page.getByTestId("undo-set").click();
  await page.getByRole("button", { name: "Undo with passkey" }).click();
  await confirmStepUp(page, "Undo these changes");
  await expect(page.getByTestId("change-set-item").first()).toContainText("undone");
  await expect(page.getByTestId("change-set-status")).toHaveText("setup mode ended");
  await expect(page.getByRole("status").filter({ hasText: "Undone." })).toHaveCount(0);
  await expect(page.getByRole("status").filter({ hasText: "Undo all undid what it could" })).toBeVisible();
  await expect(unfinished).toContainText("check it and undo it by hand");
  // Nothing is left that it covers: offered again, it would take a passkey and then be refused.
  await expect(page.getByTestId("undo-set")).toHaveCount(0);
});

test("Undo all names what was changed in the policy outside setup mode, and undoes it only when asked for that too", async ({ signedIn: page, mockLog }) => {
  await go(page, "/change-sets/chs_othersothersothersothersot");
  await page.getByTestId("undo-set").click();
  const dialog = page.getByRole("dialog", { name: "Undo these changes?" });
  const others = dialog.getByTestId("changes-by-others");
  await expect(others).toContainText("it would undo these changes too");
  await expect(others).toContainText("The policy was also changed outside setup mode");
  await expect(others).toContainText(/Ann: policy version 6, .*\d/);
  await expect(others).toContainText("You: policy version 7");
  await expect(others).toContainText("outward: ask");
  await expect(others).not.toContainText("permissions:");
  await axe(page, "undo of a setup mode with changes of others");
  await dialog.getByRole("button", { name: "Leave everything as it is" }).click();
  await expect(page.getByTestId("change-set-status")).toHaveText("setup mode ended");
  await page.getByTestId("undo-set").click();
  await page.getByRole("button", { name: "Undo these too, with passkey" }).click();
  await confirmStepUp(page, "Undo these changes");
  await expect(page.getByTestId("change-set-status")).toHaveText("undone");
  const { log, stepUps } = await mockLog();
  const sent = log.filter((x) => x.method === "POST" && x.path.endsWith("/undo"));
  expect(sent.map((x) => JSON.parse(x.requestBody))).toEqual([{ undo_others: true }]);
  expect(stepUps.at(-1)?.summary).toContain("Also undoes: Ann: policy version 6");
  expect(stepUps.at(-1)?.summary).toContain("Also undoes: You: policy version 7");
});

test("unticking a change narrows the set, and the touch confirms the narrowed one", async ({ signedIn: page, mockLog }) => {
  await go(page, `/change-sets/${set}`);
  await page.getByRole("checkbox", { name: "Include change 1" }).uncheck();
  await expect(page.getByTestId("confirm-set")).toHaveText("Confirm 2 of 3 with passkey");
  await page.getByTestId("confirm-set").click();
  await confirmStepUp(page, "Apply these changes");
  await expect(page.getByTestId("change-set-status")).toHaveText("applied");
  await expect(page.getByTestId("change-set-item")).toHaveCount(2);
  await expect(page.getByTestId("change-set-item").first()).toContainText("Create broker group lab");
  const { log } = await mockLog();
  const narrow = log.find((x) => x.method === "POST" && x.path === `/v1/admin/change-sets/${set}/narrow`);
  expect(JSON.parse(narrow!.requestBody)).toEqual({ keep: [1, 2] });
  // The touch went to the narrowed set, with its own digest.
  const confirm = log.find((x) => x.method === "POST" && x.path.endsWith("/confirm"));
  expect(confirm!.path).not.toContain(set);
  expect(JSON.parse(confirm!.requestBody).digest).not.toBe("sha256:aaaa");
});

test("deny applies nothing and needs no touch", async ({ signedIn: page, mockLog }) => {
  await go(page, `/change-sets/${set}`);
  await page.getByTestId("deny-set").click();
  await page.getByRole("dialog").getByRole("button", { name: "Deny" }).click();
  await expect(page.getByTestId("change-set-status")).toHaveText("denied");
  const { log, stepUps } = await mockLog();
  expect(log.some((x) => x.path.endsWith("/confirm"))).toBe(false);
  expect(stepUps).toHaveLength(0);
});

test("setup mode turns on for one agent with a touch, shows its time on every page, and ends", async ({ signedIn: page, mockLog }) => {
  await go(page, "/setup-mode");
  await expect(page.getByTestId("setup-mode-off")).toContainText("turn the protection against steering off");
  await axe(page, "setup mode off");
  await page.getByRole("radio", { name: "30 min" }).click();
  await page.getByTestId("setup-mode-open").click();
  await confirmStepUp(page, "Turn on setup mode for triage for 30 minutes");
  await expect(page.getByTestId("setup-mode-on")).toContainText("Setup mode is on for triage");
  await expect(page.getByTestId("setup-mode-left")).toContainText(/(29|30):\d\d left/);
  const { log } = await mockLog();
  const open = log.find((x) => x.method === "POST" && x.path === "/v1/admin/setup-mode");
  expect(JSON.parse(open!.requestBody)).toEqual({ agent: "agt_triagetriagetriagetriage", minutes: 30 });
  await axe(page, "setup mode on");

  // The banner follows to other pages.
  await go(page, "/connections");
  await expect(page.getByTestId("setup-mode-banner")).toContainText("Setup mode is on for triage");
  await page.getByTestId("setup-mode-banner").getByRole("button", { name: "End now" }).click();
  await expect(page.getByTestId("setup-mode-banner")).toHaveCount(0);
});
