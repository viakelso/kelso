// Home (22 Screens: Home): whether everything works and what needs the owner, each area linking to its page.
import { axe, confirmStepUp, expect, go, origin, test } from "./fixtures";

test("home: what needs the owner, area by area, with links to each page", async ({ signedIn: page }) => {
  await expect(page.getByRole("heading", { name: "Home", level: 1 })).toBeVisible();
  const home = page.getByRole("link", { name: "kelso home" });
  await expect(home).toHaveAttribute("aria-current", "page");
  const verdict = page.getByTestId("home-verdict");
  await expect(verdict).toContainText(/\d+ things need you/);

  // Approvals: the four waiting, the oldest named and one tap away.
  const tiles = page.getByRole("group", { name: "At a glance" }).getByTestId("home-tile");
  await expect(tiles).toHaveCount(4);
  await expect(tiles.filter({ hasText: "Approvals waiting" })).toContainText("4");
  const approvals = page.getByTestId("home-approvals");
  await expect(approvals).toContainText("4 waiting");
  await expect(approvals.getByTestId("home-oldest")).toContainText("Comment on acme/api#413");

  // Health: issues with their fixes.
  const issues = page.getByTestId("home-health").getByTestId("home-issue");
  await expect(issues.first()).toBeVisible();

  // Brokers: online, with where credentials live; a new one waits for the SAS comparison.
  const brokers = page.getByTestId("home-brokers");
  await expect(brokers.getByTestId("home-broker")).toHaveAttribute("data-online", "true");
  await expect(brokers.getByTestId("home-broker")).toContainText("credentials on the host");
  await expect(brokers.getByTestId("home-broker-facts")).toContainText("managed from the admin");
  await expect(brokers.getByTestId("home-broker-pending")).toContainText("asks to join");

  // Watches: failing first, then slow, then paused by something other than the owner.
  const watches = page.getByTestId("home-watches").getByTestId("home-watch");
  await expect(watches).toHaveCount(3);
  await expect(watches.nth(0)).toHaveAttribute("data-level", "failing");
  // A code reads as words with the code kept beside them.
  await expect(watches.nth(0)).toContainText("the service refused the credential (unauthorized)");
  await expect(watches.nth(1)).toHaveAttribute("data-level", "degraded");
  await expect(watches.nth(2)).toContainText("its connection is disabled");

  // Session: the time left, live from the session's deadline.
  await expect(page.getByTestId("home-session-left")).toHaveText(/^\d+ (s|min|h)/);
  await axe(page, "home");

  // Recent changes: notable entries of the last 7 days only, newest first; a policy that widens access says so.
  const changes = page.getByTestId("home-changes").getByTestId("home-change");
  await expect(changes).toHaveCount(2);
  // The card's subtitle stays short; how far back it reads is said under the list.
  await expect(page.getByTestId("home-changes-reach")).toHaveText("The 6 newest at most; the audit log has every entry.");
  const auditRead = page.waitForRequest((r) => new URL(r.url()).pathname === "/v1/audit/entries");
  await page.request.post(`${origin()}/__mock/audit`, {
    headers: { "Kelso-Client": "web-admin" },
    data: {
      entries: [
        { kind: "admin", entry: { event: "connection.created", label: "work-mail", outcome: "clipped" } },
        { kind: "config", entry: { event: "policy.activated", version: 7, widening: true } },
        { kind: "admin", entry: { event: "connection.checked", connection: "con_bbbbbbbbbbbbbbbbbbbbbbbbbb" } },
        { kind: "admin", entry: { event: "connection.credential_rotate", connection: "con_bbbbbbbbbbbbbbbbbbbbbbbbbb", label: "work-github", outcome: "ok" } },
        { kind: "admin", entry: { event: "connection.credential_put", connection: "con_bbbbbbbbbbbbbbbbbbbbbbbbbb", label: "work-github", outcome: "credential_rejected" } },
      ],
    },
  });
  await page.getByRole("button", { name: "Refresh" }).click();
  const since = Date.parse(new URL((await auditRead).url()).searchParams.get("since") ?? "");
  expect(Math.abs(Date.now() - 7 * 86_400_000 - since)).toBeLessThan(60_000);
  await expect(changes).toHaveCount(6);
  await expect(changes.nth(0)).toContainText("Credential stored · work-github");
  await expect(changes.nth(0)).toContainText("failed");
  await expect(changes.nth(1)).toContainText("Credential rotated · work-github");
  await expect(changes.nth(1)).not.toContainText("failed");
  await expect(changes.nth(2)).toContainText("Policy activated · version 7");
  await expect(changes.nth(2)).toContainText("widens access");
  // The broker made it within its own limits: that is no failure.
  await expect(changes.nth(3)).toHaveText(/Connection created · work-mail$/);

  // Every area links to its page.
  await approvals.getByTestId("home-oldest").getByRole("link").click();
  await expect(page).toHaveURL(/\/approvals\/apr_commentonecommentonecomm$/);
  await go(page, "/");
  await brokers.getByRole("link", { name: "Compare the code and approve" }).click();
  await expect(page).toHaveURL(/\/brokers\/brk_pendingpendingpendingpend$/);
  await go(page, "/");
  await page.getByTestId("home-watches").getByRole("link", { name: /Open Watches/ }).click();
  await expect(page.getByRole("heading", { name: "Watches", level: 1 })).toBeVisible();
  await go(page, "/");
  await tiles.filter({ hasText: "Connections needing you" }).click();
  await expect(page.getByRole("heading", { name: "Health", level: 1 })).toBeVisible();
  await expect(home).not.toHaveAttribute("aria-current", "page");
  // The wordmark leads home from any page.
  await home.click();
  await expect(page.getByRole("heading", { name: "Home", level: 1 })).toBeVisible();
});

test("home: an area the role can't read says so; the others still show", async ({ signedIn: page }) => {
  await page.route("**/v1/admin/brokers*", (r) => r.fulfill({ status: 403, contentType: "application/problem+json", body: JSON.stringify({ type: "about:blank", title: "Forbidden", status: 403, code: "insufficient_scope" }) }));
  await page.getByRole("button", { name: "Refresh" }).click();
  await expect(page.getByTestId("home-brokers")).toContainText("Your role can't see this.");
  await expect(page.getByRole("group", { name: "At a glance" }).getByTestId("home-tile")).toHaveCount(3);
  await expect(page.getByTestId("home-approvals")).toContainText("4 waiting");
  await axe(page, "home without brokers");
});

test("home: a role without the scopes doesn't ask for those areas", async ({ signedIn: page }) => {
  // The owner's first load settles before the session becomes an approver's.
  await expect(page.getByTestId("home-changes").getByTestId("home-change").first()).toBeVisible();
  // An approver's web session (gateway authn.ScopesFor): it decides approvals and reads its own events.
  await page.route("**/v1/me", async (r) => {
    const res = await r.fetch();
    await r.fulfill({ response: res, json: { ...(await res.json()), roles: ["approver"], scopes: ["approvals:decide", "approvals:wait", "events:read"] } });
  });
  const asked: string[] = [];
  page.on("request", (r) => {
    const u = new URL(r.url());
    if (/^\/v1\/(admin\/(brokers|connection-health)|audit\/)/.test(u.pathname)) asked.push(u.pathname);
  });
  await page.reload();
  await expect(page.getByRole("heading", { name: "Home", level: 1 })).toBeVisible();
  await expect(page.getByTestId("home-approvals")).toContainText("4 waiting");
  for (const area of ["health", "brokers", "changes"]) await expect(page.getByTestId(`home-${area}`)).toContainText("Your role can't see this.");
  await expect(page.getByTestId("home-watches")).not.toContainText("Your role can't see this.");
  await expect(page.getByRole("group", { name: "At a glance" }).getByTestId("home-tile")).toHaveCount(2);
  await page.getByRole("button", { name: "Refresh" }).click();
  await expect(page.getByTestId("home-approvals")).toContainText("4 waiting");
  expect(asked).toEqual([]);
  await axe(page, "home for an approver");
});

test("home: watches past what the home reads say so instead of undercounting", async ({ signedIn: page }) => {
  // Every page has one failing watch and another page after it: the home stops at its bound of 5 pages.
  let n = 0;
  await page.route("**/v1/watches*", (r) => {
    n++;
    const w = { id: `cch_${String(n).padStart(26, "0")}`, kind: "github.issues", status: "active", source_status: "failing", source_reason: "unauthorized" };
    return r.fulfill({ json: { items: [w], complete: false, next: `c${n}` } });
  });
  await page.getByRole("button", { name: "Refresh" }).click();
  const tile = page.getByRole("group", { name: "At a glance" }).getByTestId("home-tile").filter({ hasText: "Watches with problems" });
  await expect(tile).toContainText("5+");
  await expect(page.getByTestId("home-watches-more")).toContainText("Only the first 5 watches were read");
  expect(n).toBe(5);
});

test("home on a fresh install: the setup steps lead, each linking to where it is done", async ({ signedIn: page }) => {
  await page.request.post("/__mock/fresh", { headers: { "Kelso-Client": "web-admin" } });
  let version = 0; // no policy yet
  await page.route((u) => u.pathname === "/v1/admin/permissions", async (r) => {
    const res = await r.fetch();
    await r.fulfill({ response: res, json: { ...(await res.json()), version, services: [] } });
  });
  await go(page, "/account"); // the home read the seeded world when it opened: leave and come back
  await go(page, "/");
  const setup = page.getByTestId("home-setup");
  // A broker of this computer comes by itself; who joins one elsewhere asks for the steps.
  const steps = page.getByRole("button", { name: "Show the setup steps" });
  await steps.click();
  await expect(setup).toBeVisible();
  await expect(page.getByTestId("home-verdict")).toHaveCount(0);
  // Recovery is available on Account, but is not offered before a connection works.
  for (const id of ["broker", "connection", "credential", "permissions", "agent"]) await expect(setup.getByTestId(`setup-${id}`)).toHaveAttribute("data-state", "todo");
  await expect(setup.getByTestId("setup-broker")).toHaveAttribute("aria-current", "step");
  // The choice comes before the first connection, which would complete it.
  expect(await setup.getByRole("listitem").evaluateAll((xs) => xs.map((x) => x.getAttribute("data-testid")))).toEqual(["broker", "permissions", "connection", "credential", "agent"].map((id) => `setup-${id}`));
  await expect(page.getByTestId("home-recovery-key")).toHaveCount(0);
  await expect(setup).toContainText("0 of 5 steps done");
  await axe(page, "home with the setup steps");
  // A step that isn't the current one links to its page by its title.
  await expect(setup.getByRole("link", { name: "Choose what agents may do" })).toHaveAttribute("href", "/settings/permissions");
  await expect(setup.getByRole("link", { name: "Connect an agent or app" })).toHaveAttribute("href", "/connect");
  // Somebody chose what agents may do before the first connection: that step is done.
  version = 1;
  await go(page, "/account");
  await go(page, "/");
  await steps.click();
  await expect(setup.getByTestId("setup-permissions")).toHaveAttribute("data-state", "done");
  await setup.getByRole("link", { name: "Join a broker" }).click();
  await expect(page).toHaveURL(/\/brokers$/);
  // The empty list says what a broker is and creates the token in place.
  await page.getByRole("button", { name: "Create a join token" }).click();
  await confirmStepUp(page, "Create a join token");
  await expect(page.getByTestId("join-next")).toContainText("Waiting for approval");
  // With no broker, a new connection has no service to offer, and says where to go.
  await go(page, "/connections/new");
  await expect(page.getByTestId("no-connectors")).toContainText("join one first");
});

test("home: the installer's broker is awaited without a wait for the next refresh", async ({ signedIn: page }) => {
  await page.request.post("/__mock/fresh", { headers: { "Kelso-Client": "web-admin" } });
  const at = new Date().toISOString();
  let broker: Record<string, unknown> = { id: "brk_new", name: "this computer", group: "bgr_x", status: "pending", connected: true, created_at: at };
  await page.route((u) => u.pathname === "/v1/admin/brokers", (r) => r.fulfill({ json: { items: [broker] } }));
  await go(page, "/account");
  await go(page, "/");
  const step = page.getByTestId("home-setup").getByTestId("setup-broker");
  // The card that leads the way is there at once, and the same one stays: nothing takes its place.
  const card = page.getByTestId("home-first-account");
  await expect(card.getByTestId("home-finishing")).toContainText("The installer on kelso's computer starts and approves it by itself");
  await expect(card.getByRole("button", { name: "Connect an account for my agent" })).toBeDisabled();
  await expect(page.getByTestId("home-setup")).toHaveCount(0);
  await expect(page.getByTestId("home-broker-pending").getByRole("link")).toHaveClass(/border-input/); // not the page's main button
  await axe(page, "home while the installer finishes");
  // Approved, not connected yet: still the same card.
  broker = { ...broker, status: "active", connected: false };
  await page.waitForResponse((r) => new URL(r.url()).pathname === "/v1/admin/brokers");
  await expect(card.getByTestId("home-finishing")).toBeVisible();
  // Who has the broker elsewhere gets the steps.
  await card.getByRole("button", { name: "Show the setup steps" }).click();
  await expect(step).toBeVisible();
  broker = { ...broker, connected: true, version: "v1" };
  // Well before the 30 seconds of the ordinary refresh, Home goes on to the first account.
  const first = page.getByTestId("home-first-account");
  await expect(first).toBeVisible({ timeout: 10_000 });
  await expect(first.getByRole("link", { name: "Connect an account for my agent" })).toHaveAttribute("href", "/connections/new?for_agent=1");
  await expect(first.getByTestId("home-finishing")).toHaveCount(0);
});

test("home says what is in force once the setup is over", async ({ signedIn: page }) => {
  await go(page, "/account");
  await go(page, "/");
  const line = page.getByTestId("home-permissions");
  await expect(line).toContainText(/^What agents may do: (Read only|Ask for changes|Balanced|Full access|your own settings)\./);
  const named = (await line.locator("span").textContent())!;
  await line.getByRole("link", { name: "Change" }).click();
  await expect(page).toHaveURL(/\/settings\/permissions$/);
  if (named !== "your own settings") await expect(page.getByRole("radio", { name: new RegExp(`^${named}`) })).toBeChecked();
});

// The broker of a fresh install isn't even listed yet, and the gateway may answer slower than Home asks.
test("home: a broker not listed yet is awaited too, also when the gateway answers slowly", async ({ signedIn: page }) => {
  await page.request.post("/__mock/fresh", { headers: { "Kelso-Client": "web-admin" } });
  let items: unknown[] = [];
  let wait = 0;
  await page.route((u) => u.pathname === "/v1/admin/brokers", async (r) => {
    const json = { items };
    await new Promise((done) => setTimeout(done, wait));
    await r.fulfill({ json });
  });
  await go(page, "/account");
  await go(page, "/");
  await expect(page.getByTestId("home-finishing")).toBeVisible();
  items = [{ id: "brk_new", name: "this computer", group: "bgr_x", status: "active", connected: true, version: "v1", created_at: new Date().toISOString() }];
  wait = 4_500;
  await expect(page.getByTestId("home-first-account")).toBeVisible({ timeout: 15_000 });
});

test("home: a broker that stays away is awaited for two minutes, then at the ordinary pace", async ({ signedIn: page }) => {
  await page.clock.install();
  await page.request.post("/__mock/fresh", { headers: { "Kelso-Client": "web-admin" } });
  let asked = 0;
  await page.route((u) => u.pathname === "/v1/admin/brokers", (r) => {
    asked++;
    return r.fulfill({ json: { items: [{ id: "brk_off", name: "this computer", group: "bgr_x", status: "active", connected: false, created_at: new Date().toISOString() }] } });
  });
  await go(page, "/account");
  await go(page, "/");
  await expect(page.getByTestId("home-finishing")).toBeVisible();
  const askedIn = async (seconds: number) => {
    const before = asked;
    for (let s = 0; s < seconds; s += 3) {
      await page.clock.runFor(3_000);
      await page.evaluate(() => fetch("/v1/admin/brokers")); // each answer arrives before the next look
      asked--;
    }
    await page.clock.setSystemTime(new Date()); // the gateway refuses a proof from the future
    return asked - before;
  };
  expect(await askedIn(30)).toBeGreaterThanOrEqual(8);
  for (const s of [30, 30, 33]) await askedIn(s);
  expect(await askedIn(60)).toBeLessThanOrEqual(3);
});

test("home: a pending connection waits for review and still needs somebody", async ({ signedIn: page }) => {
  await page.route((u) => u.pathname === "/v1/admin/connection-health", async (route) => {
    const response = await route.fetch();
    const data = await response.json() as { items: { issues: { code: string }[] }[] };
    await route.fulfill({ response, json: { ...data, items: data.items.filter((r) => r.issues.some((i) => i.code === "pending")) } });
  });
  await page.route((u) => u.pathname === "/v1/admin/recovery-key", async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, json: { ...(await response.json()), set: true } });
  });
  await page.route((u) => u.pathname === "/v1/admin/permissions", async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, json: { ...(await response.json()), version: 1 } });
  });
  await go(page, "/devices");
  await go(page, "/");
  const setup = page.getByTestId("home-setup");
  await expect(setup.getByTestId("setup-connection")).toHaveAttribute("data-state", "waiting");
  await expect(setup.getByTestId("setup-credential")).toHaveAttribute("data-state", "todo");
  await expect(setup.getByTestId("setup-permissions")).toHaveAttribute("data-state", "done");
  await expect(setup.getByRole("link", { name: "Review waiting connections" })).toHaveAttribute("href", "/connections");
  await expect(page.getByTestId("home-verdict")).toHaveCount(0);
  const issue = page.getByTestId("home-health").getByTestId("home-issue").filter({ hasText: "team-slack" });
  await expect(issue).toBeVisible();
  await expect(issue.getByRole("link", { name: "Adopt it" })).toHaveAttribute("href", "/connections");
  await axe(page, "home with only a pending connection");
});

test("home: the setup steps follow the gateway, can be hidden in this browser and shown again", async ({ signedIn: page }) => {
  // Keep the first-client step open while working connections trigger the separate recovery reminder.
  await page.route((u) => ["/v1/me/devices", "/v1/admin/apps"].includes(u.pathname), (route) => route.fulfill({ json: { items: [] } }));
  await page.route((u) => u.pathname === "/v1/admin/connection-health", async (route) => {
    const response = await route.fetch();
    const data = await response.json() as { items: { credential: { state: string } }[] };
    await route.fulfill({ response, json: { ...data, items: data.items.slice(0, 1).map((r) => ({ ...r, state: "ok", credential: { ...r.credential, state: "ok" }, issues: [] })) } });
  });
  await page.route((u) => u.pathname === "/v1/admin/permissions", async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, json: { ...(await response.json()), version: 0 } });
  });
  await page.reload();
  const setup = page.getByTestId("home-setup");
  await expect(setup.getByTestId("setup-agent")).toHaveAttribute("aria-current", "step");
  for (const id of ["broker", "connection", "credential"]) await expect(setup.getByTestId(`setup-${id}`)).toHaveAttribute("data-state", "done");
  // Nobody chose what agents may do: the step says what is in force, and isn't called done.
  await expect(setup.getByTestId("setup-permissions")).toHaveAttribute("data-state", "preset");
  await expect(setup.getByTestId("setup-permissions")).toContainText(/Nobody chose yet\. Now: .+\./);
  await expect(setup.getByTestId("setup-permissions").getByRole("link", { name: "Change" })).toHaveAttribute("href", "/settings/permissions");
  await expect(setup).toContainText("3 of 5 steps done");
  await expect(page.getByTestId("home-verdict")).toBeVisible();
  await page.getByTestId("home-recovery-key").getByRole("link", { name: "Save the recovery key" }).click();
  await expect(page).toHaveURL(/\/account#recovery-key$/);

  await go(page, "/");
  await setup.getByTestId("home-setup-hide").click();
  await expect(setup).toHaveCount(0);
  // Hiding setup does not dismiss the independent recovery reminder.
  await expect(page.getByTestId("home-recovery-key")).toBeVisible();
  await page.reload();
  await expect(page.getByRole("heading", { name: "Home" })).toBeVisible();
  await expect(page.getByTestId("home-setup-show")).toBeVisible();
  await expect(setup).toHaveCount(0);
  await page.getByTestId("home-setup-show").click();
  await expect(setup).toBeVisible();
});

test("home: an access that ends soon is named, and keeping it takes it off", async ({ signedIn: page }) => {
  await go(page, "/");
  const soon = page.getByTestId("ending-soon");
  await expect(soon).toContainText("Example app");
  await expect(soon).toContainText("unless it is used before");
  await axe(page, "home with an access that ends soon");
  await soon.getByRole("button", { name: "Keep it: Example app" }).click();
  await expect(soon).toHaveCount(0);
});

test("home: what ended says why and how to go on, until it is dismissed", async ({ signedIn: page }) => {
  const names = ["quarterly", "one-job", "third", "fourth"];
  const r = await page.request.post(`${origin()}/__mock/signed-in`, {
    data: { ended: names.map((name, i) => ({ holder: i === 2 ? "app_third" : `agt_${name}`, name, ended_at: new Date(Date.now() - 3 * 86400e3).toISOString(), reason: i === 1 ? "authorization_expired" : "authorization_inactive" })) },
    headers: { "Kelso-Client": "web-admin" },
  });
  expect(r.ok()).toBe(true);
  await go(page, "/devices");
  await go(page, "/");
  const ended = page.getByTestId("ended");
  await expect(ended.getByRole("listitem").filter({ hasText: "quarterly" })).toContainText("not used for a while");
  await expect(ended.getByRole("listitem").filter({ hasText: "one-job" })).toContainText("the longest time this gateway or your workspace allows");
  await expect(ended.getByRole("listitem").filter({ hasText: "third" })).toContainText("Connect the app again");
  await expect(ended.getByText("fourth")).toBeHidden();
  await ended.getByText("1 more").click();
  await expect(ended.getByText("fourth")).toBeVisible();
  await axe(page, "home with accesses that ended");
  await ended.getByRole("button", { name: "Dismiss" }).click();
  await expect(ended).toHaveCount(0);
  await page.reload();
  await expect(page.getByRole("heading", { name: "Home" })).toBeVisible();
  await expect(page.getByTestId("ending-soon")).toBeVisible();
  await expect(ended).toHaveCount(0);
});

test("home: an agent of the workspace near an end is not told to take a new key before it", async ({ signedIn: page }) => {
  const end = { unless_used: false, soon: true, until_ended: false };
  const at = (h: number) => new Date(Date.now() + h * 3600e3).toISOString();
  const ending = async (list: object[]) => expect((await page.request.post(`${origin()}/__mock/signed-in`, { data: { ending: list }, headers: { "Kelso-Client": "web-admin" } })).ok()).toBe(true);
  await ending([
    { holder: "agt_chosen", name: "chosen", of_workspace: true, access: { ...end, ends_at: at(1), chosen: true, limited_by: "person" } },
    { holder: "agt_longest", name: "longest", of_workspace: true, access: { ...end, ends_at: at(2), limited_by: "workspace" } },
  ]);
  await go(page, "/");
  await page.reload();
  const soon = page.getByTestId("ending-soon");
  const chosen = soon.getByRole("listitem").filter({ hasText: "chosen (agent of the workspace)" });
  await expect(chosen.getByRole("button", { name: "Take this end off: chosen" })).toBeVisible();
  await expect(chosen).not.toContainText("new key");
  await expect(soon.getByRole("listitem").filter({ hasText: "longest (agent" })).toContainText("Once it has ended, not before, give it a new key");
  await ending([]); // the other tests share this world
});

test("home: an end that comes near while the page is open is named, with what to do after a fixed one", async ({ signedIn: page }) => {
  await page.clock.install();
  await go(page, "/devices"); // home is open already, with its timer on the clock from before
  await expect(page.getByTestId("signed-in").first()).toBeVisible();
  await go(page, "/");
  const soon = page.getByTestId("ending-soon");
  const nextLook = async () => {
    await page.clock.runFor(31_000);
    await page.clock.setSystemTime(new Date()); // the gateway refuses a proof from the future
  };
  await expect(soon).toContainText("Example app");
  await expect(soon).not.toContainText("one-job");
  const r = await page.request.post(`${origin()}/__mock/signed-in`, {
    data: {
      items: [
        {
          id: "agt_onejobonejobonejobonejobon",
          kind: "agent",
          name: "one-job",
          created_at: new Date().toISOString(),
          level: "standard",
          scopes: ["ops:read"],
          families: 1,
          access: { ends_at: new Date(Date.now() + 600e3).toISOString(), unless_used: false, soon: true, until_ended: false, limited_by: "operator" },
        },
      ],
    },
    headers: { "Kelso-Client": "web-admin" },
  });
  expect(r.ok()).toBe(true);
  await nextLook();
  await expect(soon).toContainText("one-job");
  await expect(soon).toContainText("kelso-gateway admin access-limits show");
  await axe(page, "home with an access that ends used or not");
  // More than three: the nearest three, and a way to all.
  const many = await page.request.post(`${origin()}/__mock/signed-in`, {
    data: {
      items: ["a", "b", "c"].map((x, i) => ({
        id: `agt_${x.repeat(26)}`,
        kind: "agent",
        name: `helper-${x}`,
        created_at: new Date().toISOString(),
        level: "standard",
        scopes: ["ops:read"],
        families: 1,
        access: { ends_at: new Date(Date.now() + (i + 1) * 3600e3).toISOString(), unless_used: true, soon: true, until_ended: false },
      })),
    },
    headers: { "Kelso-Client": "web-admin" },
  });
  expect(many.ok()).toBe(true);
  await nextLook();
  await expect(soon.getByRole("listitem")).toHaveCount(3);
  await expect(soon).toContainText("helper-b");
  await expect(soon).not.toContainText("helper-c");
  await expect(soon.getByRole("link", { name: "1 more app" })).toBeVisible();
  await soon.getByRole("link", { name: "1 more device or agent" }).click();
  await expect(page.getByTestId("signed-in").nth(1)).toContainText("one-job");
  await go(page, "/");
  await soon.getByRole("link", { name: "Make a new login for the agent." }).click();
  await expect(page).toHaveURL(/\/connect$/);
});


test("recovery is offered after a connection works, then persists until its owner puts it away", async ({ signedIn: page, violations }) => {
  let working = false;
  let unavailable = false;
  await page.route((u) => u.pathname === "/v1/admin/connection-health", async (route) => {
    if (unavailable) return route.fulfill({ status: 503, json: { code: "unavailable", title: "Unavailable" } });
    const response = await route.fetch();
    const data = await response.json() as { items: { state: string; issues: unknown[] }[] };
    await route.fulfill({ response, json: { ...data, items: data.items.slice(0, 1).map((r) => ({ ...r, state: working ? "ok" : "failing", issues: [] })) } });
  });
  await go(page, "/account");
  await expect(page.getByTestId("recovery-key").getByRole("button", { name: "Make a recovery key" })).toBeVisible();
  await page.evaluate(() => {
    for (const key of Object.keys(localStorage)) if (key.startsWith("kelso.recovery-reminder.")) localStorage.removeItem(key);
  });
  await go(page, "/");
  const reminder = page.getByTestId("home-recovery-key");
  await expect(reminder).toHaveCount(0);
  await expect(page.getByTestId("setup-recovery")).toHaveCount(0);
  working = true;
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(reminder).toBeVisible();
  await expect(reminder).toContainText("Without it, a lost gateway host can't be restored from backup.");
  await axe(page, "recovery reminder after the first working connection");
  working = false;
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(reminder).toBeVisible();
  unavailable = true;
  await go(page, "/approvals");
  await expect(reminder).toBeVisible();
  await page.reload();
  await expect(reminder).toBeVisible();
  await reminder.getByRole("button", { name: "Put this reminder away", exact: true }).click();
  await expect(reminder).toHaveCount(0);
  await page.reload();
  await expect(reminder).toHaveCount(0);
  await go(page, "/account");
  await expect(page.getByTestId("recovery-key").getByRole("button", { name: "Make a recovery key" })).toBeVisible();
  expect(new Set(violations.splice(0))).toEqual(new Set(["console: Failed to load resource: the server responded with a status of 503 (Service Unavailable)"]));
});
