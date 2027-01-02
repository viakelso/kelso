// Team (14 Team mode, 29 Workspaces and teams): members and roles, invites, the leave procedure, the
// two-person rule's held answers, connection access and a personal connection's policy page, against the mock with
// the production CSP and Trusted Types, at phone and desktop width, with zero violations and axe clean.
import { axe, confirmStepUp, expect, go, origin, test } from "./fixtures";

const bob = "usr_eeeeeeeeeeeeeeeeeeeeeeeeee";
const ada = "usr_adaadaadaadaadaadaadaadaaa";
const bobMail = "con_bobmailbobmailbobmailbobma";
const github = "con_bbbbbbbbbbbbbbbbbbbbbbbbbb";

/** An agent of whoever is signed in, with an access of its own and a connection that it may only read. */
const offeredAgent = {
  id: "agt_sweepersweepersweepersweep", kind: "agent", name: "sweeper", parent: "me", created_at: "2026-12-01T00:00:00Z", level: "standard", scopes: ["ops:read", "ops:write", "catalog:read"],
  handover_named_connections: true, reach: "fixed", connections: [github], connection_labels: { [github]: "work-github" }, may: { [github]: ["read"] }, families: 1, access: { ends_at: "2031-03-04T05:06:07Z", unless_used: true, soon: false, until_ended: false },
};
const team = (page: import("@playwright/test").Page, b: Record<string, unknown>) => page.request.post(`${origin()}/__mock/team`, { data: b, headers: { "Kelso-Client": "web-admin" } });

test("an owner sees the members with their roles, and the team pages are axe clean", async ({ signedIn: page }) => {
  // The team is reached from the account (the header has no room for another area).
  await go(page, "/account");
  await page.getByRole("link", { name: "Team", exact: true }).click();
  await expect(page).toHaveURL(/\/team$/);
  await expect(page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Account" })).toHaveAttribute("aria-current", "page");
  await expect(page.getByRole("heading", { name: "Team", exact: true })).toBeVisible();
  const rows = page.getByTestId("team-member");
  await expect(rows).toHaveCount(5);
  const bobRow = rows.filter({ hasText: "Bob Member" });
  await expect(bobRow).toContainText("member");
  await expect(bobRow).toContainText(bob);
  await expect(rows.filter({ hasText: "Old Member" })).toContainText("Left");
  await expect(page.getByTestId("two-person")).toContainText("On");
  await axe(page, "team");
  await go(page, "/team/invites");
  await expect(page.getByTestId("invite-localhost")).toContainText("Nobody on another computer can open an invite");
  await expect(page.getByRole("heading", { name: "Invite someone" })).toBeVisible();
  await axe(page, "invites");
  await go(page, "/team/connections");
  await expect(page.getByTestId("connection-access")).toHaveCount(3);
  await axe(page, "connection access");
});

test("a new member finds Connect and Team from Home", async ({ signedIn: page }) => {
  await team(page, { viewer: "member" });
  let items: Record<string, unknown>[] = [];
  await page.route("**/v1/me/devices", (route) => route.fulfill({ json: { items } }));
  await page.goto("/");
  const start = page.getByTestId("home-connect");
  await expect(start).toBeVisible();
  await axe(page, "home for a new member");
  await start.getByRole("link", { name: "Connect a CLI or agent", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Connect a CLI or agent", exact: true })).toBeVisible();
  await go(page, "/");
  await start.getByRole("link", { name: "Team", exact: true }).click();
  await expect(page).toHaveURL(/\/team$/);
  await go(page, "/");
  for (const kind of ["device", "agent"]) {
    items = [];
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    await expect(start).toBeVisible();
    const at = new Date().toISOString();
    items = [{ id: `${kind === "device" ? "dev" : "agt"}_bbbbbbbbbbbbbbbbbbbbbbbbbb`, kind, name: "my client", created_at: at, level: "standard", scopes: ["ops:read"], families: 1 }];
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    await expect(start).toHaveCount(0);
  }
});

test("an invite link is shown once, carries the token in its fragment, and can be revoked", async ({ signedIn: page, mockLog }) => {
  await team(page, { twoPerson: "off" });
  await go(page, "/team/invites");
  await page.getByLabel("Role").selectOption("approver");
  await page.getByRole("button", { name: "Create invite link" }).click();
  await confirmStepUp(page, "Invite someone");
  const box = page.getByTestId("invite-link");
  await expect(box).toContainText("shown once");
  await expect(box).toContainText("bearer link");
  const url = await box.getByLabel("Invite link").inputValue();
  expect(url).toMatch(/\/invite#kelso_inv_inv_[a-z2-7]{26}_[A-Za-z0-9]{43}$/);
  await axe(page, "invite created");
  const token = url.split("#")[1]!;
  const { log } = await mockLog();
  // The token travels in bodies only: never in a path or a query.
  expect(log.some((x) => x.path.includes(token))).toBe(false);
  // The list never shows the token again.
  const open = page.getByTestId("invite").filter({ hasText: "approver" }).first();
  await expect(open).toContainText("Open");
  await expect(page.getByTestId("invites")).not.toContainText(token);
  await open.getByRole("button", { name: /Revoke/ }).click();
  await expect(page.getByTestId("invite").filter({ hasText: "approver" }).first()).toContainText("Revoked");
});

test("while the two-person rule holds, everybody joins as a member and a role of one's own waits for a second person", async ({ signedIn: page }) => {
  await go(page, "/team/invites");
  const role = page.getByLabel("Role");
  await expect(role.locator("option:not([disabled])")).toHaveText(["member"]);
  await expect(role).toHaveValue("member");
  await go(page, "/team");
  await page.getByTestId("team-member").filter({ hasText: "Owner" }).first().getByRole("button", { name: /Manage/ }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Give approver" }).click();
  await confirmStepUp(page, /Give .* the role approver/);
  await expect(page.getByTestId("held")).toContainText("Held for a second owner or admin");
});

/** inPages answers the list of connections in two pages; the last one holds one connection, changed by edit. */
async function inPages(page: import("@playwright/test").Page, edit: (c: Record<string, unknown>) => Record<string, unknown>) {
  await page.route(/\/v1\/connections(\?|$)/, async (route) => {
    const response = await route.fetch();
    const { items } = (await response.json()) as { items: Record<string, unknown>[] };
    const last = items.filter((c) => c.status === "active").at(-1)!;
    const json = new URL(route.request().url()).searchParams.has("cursor")
      ? { items: [edit(last)], complete: true }
      : { items: items.filter((c) => c !== last), complete: false, next: "con_next" };
    await route.fulfill({ response, json });
  });
}

test("inviting somebody says which connections they can't use because they are personal", async ({ signedIn: page }) => {
  await go(page, "/team/invites");
  await expect(page.getByRole("heading", { name: "Invite someone" })).toBeVisible();
  await expect(page.getByTestId("invite-personal")).toHaveCount(0);
  await team(page, { personal: true });
  await go(page, "/connections");
  await expect(page.getByTestId("personal-badge").first()).toHaveText("Personal");
  await go(page, "/team/invites");
  await expect(page.getByTestId("invite-personal")).toContainText(/^1 of the \d+ connections here is personal, so whoever joins can't use it: to share one, /);
  await team(page, { allPersonal: true });
  await go(page, "/connections");
  await expect(page.getByTestId("personal-badge")).not.toHaveCount(1);
  await go(page, "/team/invites");
  await expect(page.getByTestId("invite-personal")).toContainText("Every connection here is personal, so whoever joins can't use any of them");
  await axe(page, "invites beside personal connections");
  // A shared connection on a later page of the list counts too.
  await inPages(page, (c) => ({ ...c, scope: "shared" }));
  await page.reload();
  await expect(page.getByTestId("invite-personal")).toContainText(/^\d+ of the \d+ connections here (is|are) personal, so whoever joins can't use (it|them): to share one, /);
});

test("an agent can be given a connection from a later page of the list", async ({ signedIn: page }) => {
  await inPages(page, (c) => ({ ...c, label: "from-the-last-page" }));
  await go(page, "/connect");
  await expect(page.getByRole("checkbox", { name: "from-the-last-page", exact: true })).toBeVisible();
  await go(page, "/connections");
  await expect(page.getByText("from-the-last-page").first()).toBeVisible();
});

test("a member who can't open the permission settings reads what a new connection follows", async ({ signedIn: page }) => {
  await team(page, { viewer: "member" });
  await page.goto("/connections/new"); // a load, so that the page has the member's rights
  await page.getByLabel("Service").selectOption("github");
  await expect(page.getByTestId("workspace-explainer")).toContainText("The workspace's permissions now: Balanced");
  await expect(page.getByTestId("preset-as-workspace").getByRole("link")).toHaveCount(0);
});

test("an invite's lifetime is a preset or a custom value up to the workspace's, which an admin sets", async ({ signedIn: page, mockLog }) => {
  await go(page, "/team/invites");
  const setting = page.getByTestId("invite-lifetime");
  await expect(setting).toContainText("7 days");
  const open = page.getByLabel("Open for");
  await expect(open.locator("option")).toHaveText(["Workspace lifetime (7 days)", "1 day", "1 hour", "Custom…"]);
  // A custom value over the workspace's lifetime is refused on the page, before any request.
  await open.selectOption({ label: "Custom…" });
  await page.getByLabel("How long", { exact: true }).fill("8");
  await page.getByLabel("Unit", { exact: true }).selectOption("days");
  await expect(page.getByText("At most the workspace's invite lifetime, 7 days.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Create invite link" })).toBeDisabled();
  await page.getByLabel("How long", { exact: true }).fill("3");
  await axe(page, "custom invite lifetime");
  await page.getByRole("button", { name: "Create invite link" }).click();
  await confirmStepUp(page, "Invite someone");
  await expect(page.getByTestId("invite-link")).toBeVisible();
  // Shortening the workspace's lifetime goes ahead; lengthening it asks for the confirmation.
  await setting.getByRole("button", { name: "Change…" }).click();
  await setting.getByLabel("Invite lifetime", { exact: true }).fill("2");
  await setting.getByLabel("Lifetime unit", { exact: true }).selectOption("days");
  await setting.getByRole("button", { name: "Save" }).click();
  await expect(setting).toContainText("2 days");
  await expect(open.locator("option").first()).toHaveText("Workspace lifetime (2 days)");
  // While the two-person rule holds (two owners or admins), lengthening is held for the second one.
  await setting.getByRole("button", { name: "Change…" }).click();
  await setting.getByLabel("Invite lifetime", { exact: true }).fill("10");
  await setting.getByRole("button", { name: "Save" }).click();
  await confirmStepUp(page, "Change the team settings");
  await expect(setting.getByTestId("held")).toContainText("Held for a second owner or admin");
  await expect(setting).toContainText("2 days");
  // With the rule off it goes ahead.
  await team(page, { twoPerson: "off" });
  await page.reload();
  await setting.getByRole("button", { name: "Change…" }).click();
  await setting.getByLabel("Invite lifetime", { exact: true }).fill("10");
  await setting.getByRole("button", { name: "Save" }).click();
  await confirmStepUp(page, "Change the team settings");
  await expect(setting).toContainText("10 days");
  const { log } = await mockLog();
  const created = log.filter((x) => x.method === "POST" && x.path === "/v1/admin/invites");
  expect(created.map((x) => (JSON.parse(x.requestBody) as { ttl?: number }).ttl)).toEqual([3 * 86400]);
  const set = log.filter((x) => x.method === "PUT" && x.path === "/v1/admin/settings/team");
  expect(set.map((x) => [JSON.parse(x.requestBody) as unknown, x.status])).toEqual([
    [{ invite_ttl: 2 * 86400 }, 200],
    [{ invite_ttl: 10 * 86400 }, 202],
    [{ invite_ttl: 10 * 86400 }, 200],
  ]);
});

test("giving a member admin is held for a second owner or admin, and the approval says so", async ({ signedIn: page }) => {
  await go(page, "/team");
  await page.getByTestId("team-member").filter({ hasText: "Bob Member" }).getByRole("button", { name: /Manage/ }).click();
  const dialog = page.getByRole("dialog", { name: /Bob Member/ });
  await dialog.getByRole("button", { name: "Give admin" }).click();
  await confirmStepUp(page, /Give .* the role admin/);
  const held = page.getByTestId("held");
  await expect(held).toContainText("Held for a second owner or admin");
  await axe(page, "held role change");
  await held.getByRole("link", { name: "Open the approval" }).click();
  await expect(page.getByTestId("approval")).toContainText("Change a member");
  await expect(page.getByTestId("pending-reason")).toContainText("second owner or admin");
  // The requester can't decide their own held change: no decision bar.
  await expect(page.getByTestId("decision")).toHaveCount(0);
});

test("whoever asked for a held change takes it back, without a passkey", async ({ signedIn: page, mockLog }) => {
  await go(page, "/team");
  await page.getByTestId("team-member").filter({ hasText: "Bob Member" }).getByRole("button", { name: /Manage/ }).click();
  await page.getByRole("dialog", { name: /Bob Member/ }).getByRole("button", { name: "Give admin" }).click();
  await confirmStepUp(page, /Give .* the role admin/);
  await page.getByTestId("held").getByRole("link", { name: "Open the approval" }).click();
  const card = page.getByTestId("take-back");
  await expect(card).toContainText("You asked for this");
  await axe(page, "a held change of one's own");
  const before = (await mockLog()).stepUps;
  await card.getByRole("button", { name: "Take back" }).click();
  await expect(page.getByTestId("approval")).toContainText("cancelled");
  await expect(card).toHaveCount(0);
  await expect(page.getByTestId("decided-elsewhere")).toHaveCount(0);
  expect((await mockLog()).stepUps).toEqual(before);
});

test("a held change that somebody else asked for can't be taken back here", async ({ signedIn: page }) => {
  const id = "apr_someoneelsesomeoneelsesome";
  const who = "usr_someoneelsesomeoneelsesome";
  await page.request.post("/__mock/approval", {
    headers: { "Kelso-Client": "web-admin" },
    data: { id, op: "kelso.team.member@1", summary: "Give a member admin", connection: "", requester: { root: who, leaf: who, chain: [who] }, can_decide: false },
  });
  await go(page, `/approvals/${id}`);
  await expect(page.getByTestId("approval")).toContainText("pending");
  await expect(page.getByTestId("take-back")).toHaveCount(0);
});

test("removing a member names what will be revoked, steps up, and leaves them as left", async ({ signedIn: page, mockLog }) => {
  await team(page, { personal: true, twoPerson: "off" });
  await go(page, "/team");
  await page.getByTestId("team-member").filter({ hasText: "Bob Member" }).getByRole("button", { name: /Manage/ }).click();
  await page.getByRole("dialog", { name: /Bob Member/ }).getByRole("button", { name: "Remove from the workspace…" }).click();
  const leave = page.getByRole("dialog", { name: "Remove Bob Member?" });
  const list = leave.getByTestId("leave-consequences");
  await expect(list).toContainText("bob-mail");
  await expect(list).toContainText("Google");
  await expect(list).toContainText(/token|sign-ins/i);
  await expect(list).toContainText(/pending approvals/i);
  await axe(page, "remove dialog");
  await leave.getByRole("button", { name: "Remove with passkey" }).click();
  await confirmStepUp(page, /Remove user/);
  await expect(page.getByTestId("team-member").filter({ hasText: "Bob Member" })).toContainText("Left");
  const { log } = await mockLog();
  expect(log.some((x) => x.method === "DELETE" && x.path === `/v1/admin/users/${bob}` && x.status === 200)).toBe(true);
});

test("removing or disabling a member names the shared connections that go on with their account, and what stops", async ({ signedIn: page }) => {
  await team(page, { personal: true, twoPerson: "off" });
  await go(page, "/team");
  await page.getByTestId("team-member").filter({ hasText: "Bob Member" }).getByRole("button", { name: /Manage/ }).click();
  const manage = page.getByRole("dialog", { name: /Bob Member/ });
  await expect(manage.getByTestId("shared-accounts")).toContainText("Bob Member signed this in. If it is Bob Member's own account, connect another one; a team's or bot's account can stay.");
  // Whoever only changes a role isn't shown what disabling does, nor what nobody knows.
  const effects = manage.getByTestId("disable-effects");
  await expect(effects.getByTestId("shared-unknown")).toBeHidden();
  await effects.getByText("What disabling does").click();
  await expect(effects).toContainText("2 agents, 1 app, 1 personal connection, 1 watch");
  await expect(effects).toContainText("Watches stay paused until somebody resumes them.");
  await expect(effects).toContainText("Open invites they made (1) stop working for good.");
  await expect(effects.getByTestId("shared-unknown")).toBeVisible();
  await axe(page, "manage dialog with shared accounts");
  await manage.getByRole("button", { name: "Remove from the workspace…" }).click();
  const leave = page.getByRole("dialog", { name: "Remove Bob Member?" });
  const list = leave.getByTestId("leave-consequences");
  await expect(list).toContainText(/deploy-bot \(last used .*\), draft-bot \(never used\)/);
  await expect(list).toContainText("Board");
  await expect(list).toContainText("Requests of theirs that wait for a decision are cancelled: 2.");
  const shared = leave.getByTestId("shared-accounts");
  await expect(shared.getByRole("link", { name: "work-github" })).toBeVisible();
  await expect(shared.getByRole("link", { name: "connect another one" }).first()).toHaveAttribute("href", /\/connections\/new\?connector=github$/);
  // What nobody knows is folded behind its count, so it doesn't hide the connection that is known.
  const unknown = leave.getByTestId("shared-unknown");
  await expect(unknown.getByRole("link", { name: "team-slack" })).toBeHidden();
  await unknown.locator("summary").click();
  await expect(unknown.getByRole("link", { name: "team-slack" })).toBeVisible();
  await axe(page, "remove dialog with shared accounts");
});

test("a member can be removed when what it does to others can't be read", async ({ signedIn: page }) => {
  await team(page, { personal: true, twoPerson: "off", leavingFails: true });
  await go(page, "/team");
  await page.getByTestId("team-member").filter({ hasText: "Bob Member" }).getByRole("button", { name: /Manage/ }).click();
  await page.getByRole("dialog", { name: /Bob Member/ }).getByRole("button", { name: "Remove from the workspace…" }).click();
  const leave = page.getByRole("dialog", { name: "Remove Bob Member?" });
  await expect(leave.getByTestId("leave-consequences")).toContainText("bob-mail");
  await expect(leave.getByTestId("shared-accounts")).toHaveCount(0);
  await leave.getByRole("button", { name: "Remove with passkey" }).click();
  await confirmStepUp(page, /Remove user/);
  await expect(page.getByTestId("team-member").filter({ hasText: "Bob Member" })).toContainText("Left");
});

test("removing a member names the draft that could not be deleted", async ({ signedIn: page }) => {
  await team(page, { personal: true, twoPerson: "off" });
  await page.evaluate(async (id) => {
    await fetch("/__mock/connection", { method: "POST", body: JSON.stringify({ id, health: "ok", drafts: { waiting: 1, first_posts_at: "2031-03-04T05:06:07Z" } }) });
  }, bobMail);
  await go(page, "/team");
  await page.getByTestId("team-member").filter({ hasText: "Bob Member" }).getByRole("button", { name: /Manage/ }).click();
  await page.getByRole("dialog", { name: /Bob Member/ }).getByRole("button", { name: "Remove from the workspace…" }).click();
  await page.getByRole("dialog", { name: "Remove Bob Member?" }).getByRole("button", { name: "Remove with passkey" }).click();
  await confirmStepUp(page, /Remove user/);
  const done = page.getByRole("dialog", { name: "Bob Member was removed" });
  await expect(done.getByTestId("drafts-left")).toContainText("Q0KELSOLEFT in C0KELSOCHAN, posts on");
  await axe(page, "drafts left after a removal");
  await done.getByRole("button", { name: "Close", exact: true }).last().click();
  await expect(page.getByTestId("team-member").filter({ hasText: "Bob Member" })).toContainText("Left");
});

test("the last owner is told why they can't leave", async ({ signedIn: page }) => {
  await go(page, "/team");
  await page.getByRole("button", { name: "Leave this workspace…" }).click();
  const leave = page.getByRole("dialog", { name: /Leave/ });
  await expect(leave.getByTestId("leave-consequences")).toContainText(/signed-in CLIs and agents/);
  await leave.getByRole("button", { name: "Leave with passkey" }).click();
  await confirmStepUp(page, /Leave workspace/);
  await expect(leave.getByRole("alert")).toContainText("last owner");
});

test("turning the two-person rule off is held while it holds", async ({ signedIn: page }) => {
  await go(page, "/team");
  const card = page.getByTestId("two-person");
  await card.getByRole("button", { name: "Turn off…" }).click();
  await confirmStepUp(page, "Change the team settings");
  await expect(card.getByTestId("held")).toContainText("Held for a second owner or admin");
  await expect(card).toContainText("On");
});

test("with a second admin and no choice, the team page asks whether the two-person rule holds", async ({ signedIn: page }) => {
  await team(page, { twoPerson: "undecided" });
  await go(page, "/team");
  const card = page.getByTestId("two-person");
  const question = card.getByTestId("two-person-question");
  await expect(card).toContainText("Not decided");
  await expect(card.getByRole("button", { name: /^Turn / })).toHaveCount(0);
  await axe(page, "the two-person question");
  // Yes takes effect without a passkey.
  await question.getByRole("button", { name: "Yes, ask another one" }).click();
  await expect(card.getByRole("button", { name: "Turn off…" })).toBeVisible();
  await expect(question).toHaveCount(0);
  // No is confirmed, isn't held, and is an answer too.
  await team(page, { twoPerson: "undecided" });
  await page.reload();
  await question.getByRole("button", { name: "No, each decides alone…" }).click();
  await confirmStepUp(page, "Change the team settings");
  await expect(card.getByRole("button", { name: "Turn on" })).toBeVisible();
  await expect(question).toHaveCount(0);
  await expect(card.getByTestId("held")).toHaveCount(0);
});

test("a member's session renders no admin action", async ({ signedIn: page }) => {
  await team(page, { viewer: "member", personal: true });
  await page.reload();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
  await go(page, "/team");
  await expect(page.getByRole("heading", { name: "Team", exact: true })).toBeVisible();
  await expect(page.getByTestId("my-membership")).toContainText("member");
  for (const name of [/Manage/, "Create invite link", "Turn off…", /Revoke/, /Give /, /Remove/]) await expect(page.getByRole("button", { name })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Invites" })).toHaveCount(0);
  await expect(page.getByTestId("team-member")).toHaveCount(0);
  await axe(page, "team as a member");
  await go(page, "/team/connections");
  // Their own personal connection leads to their policy page; shared connections offer no member change.
  await expect(page.getByTestId("connection-access").filter({ hasText: "bob-mail" }).getByRole("link", { name: "Your permissions" })).toBeVisible();
  await expect(page.getByRole("link", { name: /Who may use/ })).toHaveCount(0);
  await go(page, "/audit");
  await expect(page.getByTestId("audit-scope")).toContainText("your own");
});

test("the owner of a personal connection edits its policy; a widening steps up", async ({ signedIn: page, mockLog }) => {
  await team(page, { viewer: "member", personal: true });
  await page.reload();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
  await go(page, `/connections/${bobMail}/policy`);
  await expect(page.getByRole("heading", { name: /bob-mail/ })).toBeVisible();
  const form = page.getByTestId("personal-policy");
  await expect(form.getByLabel("What agents may do")).toHaveValue("approve-writes");
  await axe(page, "personal policy");
  // Narrowing: no step-up.
  await form.getByLabel("What agents may do").selectOption("read-only");
  await form.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Saved" })).toBeVisible();
  // Widening: a step-up.
  await form.getByLabel("What agents may do").selectOption("trusted-writes");
  await form.getByRole("button", { name: "Save" }).click();
  // The laptop may use every connection, the agent only another one.
  const dialog = page.getByRole("dialog", { name: "Confirm with your passkey" });
  await expect(dialog).toContainText("Can use it at once");
  await expect(dialog).toContainText("laptop");
  await expect(dialog).not.toContainText("triage");
  await confirmStepUp(page, /Change your permissions for/);
  await expect(page.getByRole("status").filter({ hasText: "Saved" })).toBeVisible();
  const { log } = await mockLog();
  const puts = log.filter((x) => x.method === "PUT" && x.path === `/v1/connections/${bobMail}/policy`);
  // A narrowing goes without a step-up; a widening carries one from the start (no refused first try).
  expect(puts.map((x) => x.status)).toEqual([200, 200]);
  expect(puts.map((x) => (JSON.parse(x.requestBody) as { shortcut: string }).shortcut)).toEqual(["read-only", "trusted-writes"]);
});

test("an owner's full access from before says what is held back, and one button opens it", async ({ signedIn: page, mockLog }) => {
  await team(page, { viewer: "member", personal: true, fullBefore: true });
  await page.reload();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
  await go(page, `/connections/${bobMail}/policy`);
  const held = page.getByTestId("held-back");
  await expect(held).toContainText("requests kelso doesn't recognise");
  await held.getByRole("button", { name: "Allow these too" }).click();
  await confirmStepUp(page, /Change your permissions for/);
  await expect(page.getByRole("status").filter({ hasText: "Saved" })).toBeVisible();
  await expect(held).toHaveCount(0);
  const { log } = await mockLog();
  const puts = log.filter((x) => x.method === "PUT" && x.path === `/v1/connections/${bobMail}/policy`);
  expect(puts.map((x) => [x.status, JSON.parse(x.requestBody)])).toEqual([[200, { shortcut: "full-access", marked: "follow", unknown: "allow", tool_definitions: "any", sensitive: "mark", rules: [] }]]);
});

test("what an admin's setting holds back stays named after the owner opened the rest", async ({ signedIn: page }) => {
  await team(page, { viewer: "member", personal: true, fullBefore: true, pinned: true });
  await page.reload();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
  await go(page, `/connections/${bobMail}/policy`);
  await page.getByTestId("held-back").getByRole("button", { name: "Allow these too" }).click();
  await confirmStepUp(page, /Change your permissions for/);
  await expect(page.getByTestId("held-back-here")).toContainText("still holds them back: tools you haven't reviewed.");
  await expect(page.getByTestId("held-back")).toHaveCount(0);
});

test("a personal connection that keeps its settings says so; its owner follows the workspace again with one touch", async ({ signedIn: page, mockLog }) => {
  await team(page, { viewer: "member", personal: true, kept: true, loosened: true });
  await page.reload();
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
  await go(page, "/connections");
  await expect(page.getByTestId(`connection-${bobMail}`).getByTestId("keeps-settings-badge")).toContainText("keeps its settings");
  await go(page, `/connections/${bobMail}`);
  const notice = page.getByTestId("keeps-settings");
  await expect(notice).toContainText("Somebody else loosened the workspace's settings");
  await expect(notice).toContainText("Other changes was Ask first");
  await expect(notice).toContainText("loosened this for every connection, also for this one");
  await expect(notice).toContainText("rule ask-mails (ask)");
  await axe(page, "a connection that keeps its settings");
  await notice.getByRole("button", { name: "Follow the workspace again" }).click();
  // The laptop may use every connection, the agent only another one.
  const dialog = page.getByRole("dialog", { name: "Confirm with your passkey" });
  await expect(dialog).toContainText(/Can use it at once.*laptop.*, within what each of them was given/);
  await expect(dialog).not.toContainText("triage");
  await confirmStepUp(page, "Let bob-mail follow the workspace again", ["Other changes was Ask first"]);
  await expect(notice).toHaveCount(0);
  const { log } = await mockLog();
  expect(log.filter((x) => x.path === `/v1/connections/${bobMail}/policy/follow`).map((x) => [x.method, x.status])).toEqual([["POST", 200]]);
});

test("a loosening that a personal connection doesn't keep is named to its owner, who dismisses it without a step-up", async ({ signedIn: page }) => {
  await team(page, { viewer: "member", personal: true, loosened: true });
  await page.reload();
  await go(page, `/connections/${bobMail}/policy`);
  const notice = page.getByTestId("keeps-settings");
  await expect(notice).toContainText("rule ask-mails (ask)");
  await expect(notice.getByRole("button", { name: "Follow the workspace again" })).toHaveCount(0);
  await notice.getByRole("button", { name: "Got it" }).click();
  await expect(notice).toHaveCount(0);
  await expect(page.getByTestId("step-up-dialog")).toHaveCount(0);
});

test("a version that trusts more on another member's personal connection is offered for the shared ones, in one step", async ({ signedIn: page, mockLog }) => {
  await team(page, { personal: true });
  await go(page, "/policy");
  const src = page.getByTestId("policy-source");
  await expect(src).toHaveValue(/version: 1/);
  await src.fill((await src.inputValue()) + "trust:\n  connectors: { google: { domains: [corp.example] } }\n");
  await page.getByRole("button", { name: "Save as a new version" }).click();
  const no = page.getByTestId("policy-saved").getByTestId("policy-personal-refused");
  await expect(no).toContainText("personal connection google@bob-mail: trust.connectors.google.domains");
  await expect(page.getByTestId("policy-saved").getByRole("button", { name: "Activate with passkey" })).toBeDisabled();
  await axe(page, "a version refused for a personal connection");
  await no.getByRole("button", { name: "Activate for the shared connections only" }).click();
  await confirmStepUp(page, "Activate policy version 5");
  await expect(page.getByTestId("policy-active")).toContainText("Active: version 5");
  await expect(src).toHaveValue(/google: \{ shared: \{ domains: \[corp\.example\] \} \}/);
  const { log } = await mockLog();
  expect(log.filter((x) => /\/v1\/admin\/policies\/\d+\/activate$/.test(x.path)).map((x) => [x.path, x.status])).toEqual([["/v1/admin/policies/5/activate", 200]]);
});

test("loosening the workspace names another member's personal connection, which keeps its settings", async ({ signedIn: page }) => {
  await team(page, { personal: true });
  await go(page, "/settings/permissions");
  await page.getByRole("radiogroup", { name: "Outward", exact: true }).getByRole("radio", { name: "Allowed" }).click();
  const changes = page.getByTestId("what-changes");
  await expect(changes.getByTestId("keeps-settings")).toContainText("bob-mail");
  await page.getByTestId("save-bar").getByRole("button", { name: "Save with passkey" }).click();
  await expect(page.getByTestId("step-up-dialog")).toContainText("bob-mail");
  await confirmStepUp(page, "Change what agents may do");
  await expect(page.getByText(/^Saved as policy version/)).toBeVisible();
  // An admin sees that it keeps its settings, and has no button for it.
  await go(page, `/connections/${bobMail}`);
  await expect(page.getByTestId("personal-metadata").getByTestId("keeps-settings")).toContainText("Only its owner");
  await expect(page.getByRole("button", { name: "Follow the workspace again" })).toHaveCount(0);
});

test("an admin's view of another member's personal connection is metadata only: no policy edit, no preview", async ({ signedIn: page, mockLog }) => {
  await team(page, { personal: true });
  await go(page, `/connections/${bobMail}/policy`);
  const meta = page.getByTestId("personal-metadata");
  await expect(meta).toContainText("Bob Member");
  await expect(meta).toContainText("metadata");
  await expect(page.getByRole("button", { name: "Save" })).toHaveCount(0);
  const main = page.getByRole("main");
  await expect(main.getByRole("combobox")).toHaveCount(0);
  await expect(main.getByText(/preview/i)).toHaveCount(0);
  await axe(page, "personal connection, admin view");
  const { log } = await mockLog();
  // The page doesn't even ask for the member's entry.
  expect(log.some((x) => x.path === `/v1/connections/${bobMail}/policy`)).toBe(false);
  await go(page, "/team/connections");
  const row = page.getByTestId("connection-access").filter({ hasText: "bob-mail" });
  await expect(row).toContainText("Personal");
  await expect(row).toContainText("Bob Member");
  await expect(row.getByRole("link", { name: /Who may use/ })).toHaveCount(0);
});

test("an admin's page for a member's personal connection is metadata, with disable and remove for offboarding", async ({ signedIn: page, mockLog }) => {
  await team(page, { personal: true });
  await go(page, `/connections/${bobMail}`);
  const meta = page.getByTestId("personal-metadata");
  await expect(meta).toContainText("Bob Member");
  await expect(meta).toContainText("metadata");
  const main = page.getByRole("main");
  // Nothing of the owner's: no credential, sign-in, rename, check, ceiling, refresh or held mail.
  for (const name of [/Set up the credential/, /paste a token/i, /^Rename/, /Check now/, /Sign in/, /Narrow/, /Refresh/]) await expect(main.getByRole("button", { name })).toHaveCount(0);
  await expect(main.getByRole("textbox")).toHaveCount(0);
  await expect(page.getByTestId("offboarding")).toContainText("Bob Member sees");
  await axe(page, "a member's personal connection, admin view");
  await main.getByRole("button", { name: "Disable" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Disable" }).click();
  await expect(meta).toContainText("disabled");
  const { log } = await mockLog();
  expect(log.filter((x) => x.path.startsWith(`/v1/admin/connections/${bobMail}/`)).map((x) => [x.method, x.path.split("/").pop(), x.status])).toEqual([["POST", "disable", 200]]);
  // The gateway's rule, in the mock as at the gateway: anything else is the owner's.
  const r = await page.request.post(`${origin()}/v1/admin/connections/${bobMail}/rename`, { data: { label: "mine" }, headers: { "Kelso-Client": "web-admin" } });
  expect(r.status()).not.toBe(200);
});

test("who may use a shared connection: narrowing needs no step-up, widening does", async ({ signedIn: page, mockLog }) => {
  await go(page, `/connections/${github}/members`);
  const form = page.getByTestId("members-form");
  await expect(form.getByRole("radio", { name: /Everyone in the workspace/ })).toBeChecked();
  await axe(page, "connection members");
  await form.getByRole("radio", { name: /Only the people chosen/ }).check();
  await form.getByRole("checkbox", { name: /Owner/ }).check();
  await form.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Saved" })).toBeVisible();
  await form.getByRole("checkbox", { name: /Ada Admin/ }).check();
  await form.getByRole("button", { name: "Save" }).click();
  await confirmStepUp(page, /Change who may use/);
  await expect(page.getByRole("status").filter({ hasText: "Saved" })).toBeVisible();
  const { log } = await mockLog();
  const puts = log.filter((x) => x.method === "PUT" && x.path === `/v1/admin/connections/${github}/members`);
  expect(puts.map((x) => JSON.parse(x.requestBody) as unknown)).toEqual([
    { everyone: false, users: ["usr_dddddddddddddddddddddddddd"] },
    { everyone: false, users: ["usr_dddddddddddddddddddddddddd", ada] },
  ]);
});

const nightly = "agt_nightlynightlynightlynight";

test("an agent of the workspace gets the usable name that the form shows", async ({ signedIn: page, mockLog }) => {
  await go(page, "/team/agents");
  const make = page.getByTestId("make-workspace-agent");
  await make.getByLabel("Agent name").fill("Night shift");
  await expect(make.getByText("The agent will be called Night-shift.")).toBeVisible();
  await make.getByRole("checkbox", { name: "work-github", exact: true }).check();
  await make.getByRole("button", { name: "Make it with passkey" }).click();
  await confirmStepUp(page, "Make an agent of the workspace");
  await expect(page.getByTestId("agent-login")).toContainText("Login for Night-shift");
  const { log, stepUps } = await mockLog();
  const made = log.filter((x) => x.method === "POST" && x.path === "/v1/admin/agents");
  expect(made.length).toBeGreaterThan(0);
  for (const x of made) expect(JSON.parse(x.requestBody)).toMatchObject({ name: "Night-shift" });
  expect(stepUps.at(-1)?.summary).toContain("Night-shift");
});

test("an owner makes an agent of the workspace, sees which rules about roles hold for it, changes what it reaches and ends it", async ({ signedIn: page, mockLog }) => {
  await team(page, { roleRule: "no-merge-for-members" });
  await go(page, "/team");
  await page.getByRole("navigation", { name: "Team" }).getByRole("link", { name: "Agents of the workspace" }).click();
  await expect(page.getByText("The workspace has no agents of its own.")).toBeVisible();
  const make = page.getByTestId("make-workspace-agent");
  await make.getByLabel("Agent name").fill("nightly");
  // Without a choice of connections nothing can be made, and the page says nothing of rules yet.
  const button = make.getByRole("button", { name: "Make it with passkey" });
  await expect(button).toBeDisabled();
  await expect(page.getByTestId("held-role-rules")).toHaveCount(0);
  await make.getByRole("checkbox", { name: "work-github", exact: true }).check();
  await make.getByRole("checkbox", { name: "Read only: work-github" }).check();
  await expect(make.getByTestId("held-role-rules")).toContainText("no-merge-for-members (refuses) on work-github");
  await axe(page, "agents of the workspace, making one");
  await button.click();
  await confirmStepUp(page, "Make an agent of the workspace");
  const issued = page.getByTestId("agent-login");
  await expect(issued).toContainText("This is shown once");
  await expect(issued).toContainText("work-github (read only)");
  await issued.getByRole("button", { name: "Done" }).click();
  const card = page.getByTestId("workspace-agent");
  await expect(card).toContainText("work-github (read only)");
  await expect(page.getByTestId("held-role-rules").first()).toContainText("for nightly");
  await axe(page, "agents of the workspace");

  await card.getByRole("button", { name: "Connections of nightly" }).click();
  const dialog = page.getByRole("dialog", { name: "Connections of nightly" });
  await expect(dialog.getByRole("checkbox", { name: "Read only: work-github" })).toBeChecked();
  await dialog.getByRole("radio", { name: /Every shared connection/ }).check();
  await dialog.getByRole("button", { name: "Save" }).click();
  await confirmStepUp(page, "Give an agent more connections or rights");
  await expect(card).toContainText("every shared one, also those made later");

  // Taking away asks for no passkey: a second step-up would stand in front of the card.
  await card.getByRole("button", { name: "Connections of nightly" }).click();
  await dialog.getByRole("radio", { name: "Only these" }).check();
  await dialog.getByRole("checkbox", { name: "work-github", exact: true }).check();
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(card).not.toContainText("every shared one");

  await card.getByRole("button", { name: "New key for nightly" }).click();
  await page.getByRole("dialog", { name: "A new key for nightly?" }).getByRole("button", { name: "Take the old key away" }).click();
  await confirmStepUp(page, "Give an agent a new key");
  await page.getByRole("dialog").getByRole("button", { name: "Done" }).click();
  await expect(card).toContainText("waits for its new key");

  await card.getByRole("button", { name: "End nightly" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "End agent" }).click();
  await expect(card).toHaveCount(0);

  const { log } = await mockLog();
  const sent = log.filter((x) => x.path.startsWith("/v1/admin/agents") && x.method !== "GET" && !x.path.endsWith("/rules") && x.status < 300).map((x) => [x.method, x.requestBody ? (JSON.parse(x.requestBody) as unknown) : undefined]);
  expect(sent).toHaveLength(5);
  expect(sent[0]![1]).toMatchObject({ name: "nightly", connections: [github], may: { [github]: ["read"] } });
  expect(sent[1]![1]).toEqual({ every_shared: true });
});

test("an agent of the workspace whose access has ended comes back with a new key", async ({ signedIn: page }) => {
  await team(page, { agent: "quarterly", agentEnded: true, roleRule: "members-only", roleOutcome: "allow" });
  await go(page, "/team/agents");
  const card = page.getByTestId("workspace-agent");
  await expect(card).toContainText("A new key brings it back.");
  await expect(page.getByTestId("held-role-rules").first()).toContainText("they open nothing for agents of the workspace");
  await card.getByRole("button", { name: "New key for quarterly" }).click();
  const dialog = page.getByRole("dialog", { name: "A new key for quarterly?" });
  await expect(dialog).toContainText("the same connections and rights");
  await dialog.getByRole("button", { name: "Bring it back" }).click();
  await confirmStepUp(page, "Give an agent a new key");
  await page.getByRole("dialog").getByRole("button", { name: "Done" }).click();
  await expect(card).toContainText("waits for its new key");
});

test("the watches of an agent of the workspace go on once an owner says so, and its end says what stays", async ({ signedIn: page }) => {
  await team(page, { agent: "nightly" });
  await go(page, "/team/agents");
  const card = page.getByTestId("workspace-agent");
  const id = (await card.getAttribute("data-id"))!;
  const watch = { id: "wat_nightlynightlynightlynig", connection: github, kind: "github.issue.changed", events: ["issue.updated"], subscription: "sub_nightlynightlynightlynig", status: "active", owner: id, created_at: new Date().toISOString() };
  expect((await page.request.post(`${origin()}/__mock/signed-in`, { data: { watches: [watch] } })).ok()).toBe(true);
  await card.getByRole("button", { name: "New key for nightly" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Its watches, until you let each go on");
  await dialog.getByRole("button", { name: "Take the old key away" }).click();
  await confirmStepUp(page, "Give an agent a new key");
  await dialog.getByRole("button", { name: "Done" }).click();

  await go(page, "/watches");
  const w = page.locator(`[data-id=${watch.id}]`);
  await expect(w).toContainText("nightly");
  await team(page, { keyIn: true });
  await w.getByRole("button", { name: /go on/ }).click();
  await expect(w).toHaveAttribute("data-status", "active");

  await go(page, "/team/agents");
  await card.getByRole("button", { name: "End nightly" }).click();
  await expect(dialog).toContainText("its watches and subscriptions");
  await expect(dialog.getByTestId("agent-drafts")).toContainText("2 drafts that it made stay");
  await dialog.getByRole("button", { name: "End agent" }).click();
  await go(page, "/watches");
  await expect(w).toHaveCount(0);
});

test("an agent with every shared connection says which ones leave it out", async ({ signedIn: page }) => {
  await team(page, { agent: "nightly", onlyBobs: github });
  await go(page, "/team/agents");
  const card = page.getByTestId("workspace-agent");
  await card.getByRole("button", { name: /onnections/ }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("radio", { name: /Every shared connection/ }).check();
  await dialog.getByRole("button", { name: /passkey|Save/ }).click();
  await confirmStepUp(page, /onnections/);
  await expect(card).toContainText("but not work-github: their list of who may use them doesn't name it");
});

test("an owner hands an agent of their own over, and sees the code although it leaves their list", async ({ signedIn: page, mockLog }) => {
  await go(page, "/devices");
  // One that only holds a lent access has nothing of its own to hand over.
  await expect(page.getByRole("button", { name: "Hand over triage" })).toHaveCount(0);
  await page.request.post(`${origin()}/__mock/signed-in`, { data: { items: [offeredAgent] } });
  await page.reload();
  const card = page.getByTestId("signed-in").filter({ hasText: "sweeper" });
  const hand = card.getByRole("button", { name: "Hand over sweeper" });
  const dialog = page.getByRole("dialog", { name: "Hand sweeper over to the workspace?" });
  await team(page, { handoverWarning: "Rule own-person no longer holds. To keep it, use of: workspace or a rule for the agent." });
  await hand.click();
  await expect(dialog.getByTestId("handover-policy-rules")).toContainText("own-person");
  await expect(dialog.getByRole("checkbox", { name: "work-github", exact: true })).toBeChecked();
  await expect(dialog.getByRole("checkbox", { name: "Read only: work-github" })).toBeChecked();
  await expect(dialog).toContainText("kelso doesn't tell them, so you do.");
  await axe(page, "offering an agent");
  await dialog.getByRole("button", { name: "Offer it with passkey" }).click();
  await confirmStepUp(page, "Offer an agent to the workspace", ["Agent: sweeper", "Connection: work-github", "where it may only read", "own-person"]);
  const open = card.getByTestId("open-offer");
  await expect(open).toContainText("You offer it to the workspace, with work-github (read only)");
  await expect(hand).toHaveCount(0);
  await axe(page, "an offered agent");
  await open.getByRole("button", { name: "Take it back: the offer of sweeper" }).click();
  await expect(open).toHaveCount(0);

  await hand.click();
  await dialog.getByRole("checkbox", { name: "Accept it for the workspace right away" }).check();
  await dialog.getByLabel("Its name from then on").fill("weekly");
  await dialog.getByRole("button", { name: "Hand it over with passkey" }).click();
  await confirmStepUp(page, "Hand an agent over to the workspace", ["from now on weekly"]);
  const done = page.getByRole("dialog", { name: "sweeper belongs to the workspace now" });
  await expect(done.getByTestId("new-key-code")).toContainText("BCDF-GHJK");
  await expect(card).toHaveCount(0);
  await done.getByRole("button", { name: "Done" }).click();
  await go(page, "/team/agents");
  await expect(page.getByTestId("workspace-agent")).toContainText("weekly");

  const { log } = await mockLog();
  const sent = log.filter((x) => x.path.endsWith("/offer") && x.status < 300).map((x) => [x.method, x.requestBody ? (JSON.parse(x.requestBody) as unknown) : undefined]);
  const choice = { connections: [github], may: { [github]: ["read"] } };
  expect(sent).toEqual([["POST", choice], ["DELETE", undefined], ["POST", { ...choice, accept: true, name: "weekly" }]]);
});

test("a member offers an agent, and can't accept it themselves", async ({ signedIn: page }) => {
  await team(page, { viewer: "member" });
  await page.request.post(`${origin()}/__mock/signed-in`, { data: { items: [offeredAgent] } });
  await page.reload();
  await go(page, "/devices");
  await page.getByRole("button", { name: "Hand over sweeper" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("button", { name: "Offer it with passkey" })).toBeVisible();
  await expect(dialog).toContainText("whoever accepts sees which rules change");
  await expect(dialog.getByTestId("handover-policy-rules")).toHaveCount(0);
  await expect(dialog.getByTestId("handover-action-limits")).toBeVisible();
  await dialog.getByRole("radio", { name: "Every shared connection, also those made later" }).check();
  await expect(dialog.getByRole("button", { name: "Offer it with passkey" })).toBeDisabled();
  await dialog.getByRole("radio", { name: "Only these", exact: true }).check();
  await expect(dialog.getByRole("button", { name: "Offer it with passkey" })).toBeEnabled();
  await expect(dialog.getByRole("checkbox", { name: "Accept it for the workspace right away" })).toHaveCount(0);
});

test("an owner accepts or declines what a colleague offers, and names whom to ask about it", async ({ signedIn: page, mockLog }) => {
  await team(page, { offer: true, personal: true, handoverWarning: "Rule former-person no longer holds. To keep it, use of: workspace or a rule for agent deploy-bot." });
  // Removing the person would end the offer, so the removal says it.
  await go(page, "/team");
  await page.getByTestId("team-member").filter({ hasText: "Bob Member" }).getByRole("button", { name: /Manage/ }).click();
  await page.getByRole("dialog", { name: /Bob Member/ }).getByRole("button", { name: "Remove from the workspace…" }).click();
  const ends = page.getByTestId("leave-consequences");
  await expect(ends).toContainText("They offer deploy-bot to the workspace, and nobody has accepted yet.");
  await expect(ends).toContainText("only if they hand it over to the workspace before");
  await page.getByRole("dialog").getByRole("button", { name: "Cancel" }).click();

  await go(page, "/team/agents");
  const offer = page.getByTestId("agent-offer");
  await expect(offer).toContainText("Bob Member's agent");
  await expect(offer).toContainText("work-github (read only)");
  await expect(offer.getByTestId("handover-policy-rules")).toContainText("former-person");
  await axe(page, "an offer to the workspace");
  await offer.getByRole("button", { name: "Decline deploy-bot" }).click();
  await expect(offer).toHaveCount(0);
  await expect(page.getByTestId("workspace-agent")).toHaveCount(0);

  await team(page, { offer: true, roleRule: "members-only" });
  await page.reload();
  await offer.getByRole("button", { name: "Accept deploy-bot" }).click();
  const dialog = page.getByRole("dialog", { name: "Accept deploy-bot for the workspace?" });
  await expect(dialog.getByTestId("held-role-rules")).toContainText("members-only");
  await expect(dialog.getByTestId("handover-policy-rules")).toContainText("of: workspace");
  await axe(page, "accepting an agent");
  await dialog.getByRole("button", { name: "Accept with passkey" }).click();
  await confirmStepUp(page, "Accept an agent for the workspace", ["offered by Bob Member", "Connection: work-github", "where it may only read", "former-person"]);
  const done = page.getByRole("dialog", { name: "deploy-bot belongs to the workspace now" });
  await expect(done.getByTestId("new-key-code")).toContainText("BCDF-GHJK");
  await done.getByRole("button", { name: "Done" }).click();
  await expect(offer).toHaveCount(0);

  const card = page.getByTestId("workspace-agent");
  await card.getByRole("button", { name: "Change whom to ask about deploy-bot" }).click();
  await card.getByLabel("Who to ask about deploy-bot").selectOption("Ada Admin");
  await card.getByRole("button", { name: "Save" }).click();
  await expect(card).toContainText("Ada Admin");
  const { log } = await mockLog();
  expect(log.filter((x) => /agent-offers\/.*(accept|decline)$/.test(x.path) && x.status < 300)).toHaveLength(2);
});

test("whom a change names and whom it replaces read it on Home", async ({ signedIn: page }) => {
  await team(page, { agent: "nightly", personal: true });
  const card = page.getByTestId("workspace-agent");
  const ask = async (who: string) => {
    await go(page, "/team/agents");
    await card.getByRole("button", { name: "Change whom to ask about nightly" }).click();
    await card.getByLabel("Who to ask about nightly").selectOption(who);
    await card.getByRole("button", { name: "Save" }).click();
    await expect(card).toContainText(who);
  };
  const news = page.getByTestId("asked-about-news");
  await ask("Bob Member");
  await team(page, { viewer: "member" });
  await go(page, "/");
  await page.reload();
  await expect(news).toContainText("You are the person to ask about nightly now.");
  await expect(news.getByRole("link")).toHaveCount(0); // a member has no page of theirs to go to
  await axe(page, "home with news of an agent");
  await go(page, "/devices");
  await expect(page.getByTestId("asked-about")).toContainText("nightly");
  await axe(page, "devices with an agent of the workspace");

  await team(page, { viewer: "owner" });
  await page.reload();
  await ask("Ada Admin");
  await team(page, { viewer: "member" });
  await go(page, "/");
  await page.reload();
  await expect(news).toContainText("People ask Ada Admin about nightly now, no longer you.");
  await go(page, "/devices");
  await expect(page.getByRole("heading", { name: "CLIs" }).or(page.getByText("Nothing is signed in as you."))).toBeVisible();
  await expect(page.getByTestId("asked-about")).toHaveCount(0);
});

test("disabling or removing a member names the agents of the workspace that need somebody else to ask", async ({ signedIn: page }) => {
  await team(page, { agent: "nightly", personal: true, asksBob: true });
  await go(page, "/team");
  const member = page.getByTestId("team-member").filter({ hasText: "Bob Member" });
  await member.getByRole("button", { name: /Manage/ }).click();
  await page.getByRole("dialog", { name: /Bob Member/ }).getByText("What disabling does").click();
  await expect(page.getByTestId("disable-effects")).toContainText("nightly, which belongs to the workspace and goes on");
  await page.getByRole("dialog", { name: /Bob Member/ }).getByRole("button", { name: "Remove from the workspace…" }).click();
  await expect(page.getByTestId("leave-consequences")).toContainText("Name somebody else under Agents of the workspace.");
  await page.getByRole("dialog").getByRole("button", { name: "Cancel" }).click();
});

test("an agent whose person to ask was removed says so until somebody else is named", async ({ signedIn: page }) => {
  await team(page, { agent: "nightly", responsibleGone: true });
  await go(page, "/team/agents");
  const card = page.getByTestId("workspace-agent");
  await expect(card.getByTestId("responsible-inactive")).toContainText("name somebody else");
  await card.getByRole("button", { name: "Change whom to ask about nightly" }).click();
  await card.getByLabel("Who to ask about nightly").selectOption("Bob Member");
  await card.getByRole("button", { name: "Save" }).click();
  await expect(card).toContainText("Bob Member");
  await expect(card.getByTestId("responsible-inactive")).toHaveCount(0);
});

test("somebody alone in a workspace sees nothing of its own agents, unless there are some", async ({ signedIn: page }) => {
  await team(page, { alone: true });
  await page.reload();
  await go(page, "/connect");
  await expect(page.getByLabel("Agent name")).toBeVisible();
  await expect(page.getByTestId("outlasts-hint")).toHaveCount(0);
  await go(page, "/team");
  const tabs = page.getByRole("navigation", { name: "Team" });
  await expect(tabs.getByRole("link", { name: "Invites" })).toBeVisible();
  await expect(tabs.getByRole("link", { name: "Agents of the workspace" })).toHaveCount(0);
  await team(page, { agent: "nightly" });
  await page.reload();
  await expect(tabs.getByRole("link", { name: "Agents of the workspace" })).toBeVisible();
});

test("whoever makes an own agent beside colleagues reads what outlasts a person", async ({ signedIn: page }) => {
  await go(page, "/connect");
  const hint = page.getByTestId("outlasts-hint");
  await expect(hint.getByRole("link", { name: "Agents of the workspace" })).toBeVisible();
  // A member can't make one, so the page names who can.
  await team(page, { viewer: "member", agent: "nightly" });
  await page.reload();
  await expect(hint).toContainText("an owner or admin does that");
  await expect(hint.getByRole("link")).toHaveCount(0);
  await go(page, "/team/agents");
  await expect(page.getByText("Owners and admins look after these agents.")).toBeVisible();
  await expect(page.getByTestId("workspace-agent")).toHaveCount(0);
});

test("a list of who may use a connection names agents of the workspace, and says which one it leaves out", async ({ signedIn: page, mockLog }) => {
  await team(page, { agent: "nightly" });
  await go(page, `/connections/${github}/members`);
  const form = page.getByTestId("members-form");
  await form.getByRole("radio", { name: /Only the people chosen/ }).check();
  await form.getByRole("checkbox", { name: /Owner/ }).check();
  await expect(form.getByTestId("members-cut")).toContainText("nightly was given this connection");
  await form.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Saved" })).toBeVisible();
  await form.getByRole("checkbox", { name: "nightly" }).check();
  await expect(form.getByTestId("members-cut")).toHaveCount(0);
  await axe(page, "connection members with an agent");
  await form.getByRole("button", { name: "Save" }).click();
  await confirmStepUp(page, /Change who may use/);
  await expect(page.getByRole("status").filter({ hasText: "Saved" })).toBeVisible();
  const { log } = await mockLog();
  const puts = log.filter((x) => x.method === "PUT" && x.path.endsWith("/members"));
  expect(puts.map((x) => (JSON.parse(x.requestBody) as { agents: string[] }).agents)).toEqual([[], [nightly]]);
});

test("a connection shared with others is marked for an owner, not offered to their agents, and hidden from a member", async ({ signedIn: page }) => {
  await team(page, { onlyBobs: github });
  await go(page, "/connections");
  await expect(page.getByTestId(`connection-${github}`).getByTestId("no-access-badge")).toHaveText("Not yours to use");
  await expect(page.getByTestId("no-access-badge")).toHaveCount(1);
  await go(page, `/connections/${github}`);
  await expect(page.getByTestId("no-access")).toContainText("You and your agents can't use it");
  await axe(page, "a connection the viewer can't use");
  await go(page, "/connect");
  await expect(page.getByLabel("Agent name")).toBeVisible();
  await expect(page.getByRole("checkbox", { name: "team-slack", exact: true })).toBeVisible();
  await expect(page.getByRole("checkbox", { name: "work-github", exact: true })).toHaveCount(0);
  // Bob, who is on its list, sees it without the mark; with nobody but the owner on it, he doesn't see it.
  await team(page, { viewer: "member" });
  await go(page, "/connections");
  await expect(page.getByTestId(`connection-${github}`)).toBeVisible();
  await expect(page.getByTestId("no-access-badge")).toHaveCount(0);
  await team(page, { onlyOwners: github });
  await go(page, "/devices");
  await go(page, "/connections");
  await expect(page.getByTestId("connection-con_slackslackslackslackslacks")).toBeVisible();
  await expect(page.getByTestId(`connection-${github}`)).toHaveCount(0);
});
