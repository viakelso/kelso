// Devices and Connect a CLI or agent (22 Screens): the signed-in CLIs and agents with revoke, the code entry, the
// login command with the gateway identity, the CLI downloads with checksums, and an agent login shown once.
import { axe, confirmStepUp, enrol, expect, go, origin, test } from "./fixtures";

test("devices lists CLIs and agents; signing out a CLI removes its agents", async ({ signedIn: page }) => {
  await go(page, "/devices");
  const items = page.getByTestId("signed-in");
  await expect(items).toHaveCount(2);
  const laptop = page.locator("[data-id=dev_laptoplaptoplaptoplaptop]");
  await expect(laptop).toContainText("203.0.113.7");
  await expect(laptop).toContainText("Read through connections");
  await expect(items.filter({ hasText: "triage" })).toContainText("github");
  await axe(page, "devices");
  await laptop.getByRole("button", { name: "Sign out laptop" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("1 agent(s) are removed with it");
  await dialog.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByText("Nothing is signed in as you.")).toBeVisible();
});

// Where an agent was registered follows from its parent: a CLI by its name, or by its id when it has none
// (never as the web), and the person's own id is the web admin.
test("devices says under which CLI an agent was registered, and which came from the web", async ({ signedIn: page }) => {
  const now = new Date().toISOString();
  const later = new Date(Date.now() + 3600e3).toISOString();
  const base = { created_at: now, last_used_at: now, level: "standard", scopes: ["ops:read"], expires_at: later, families: 1 };
  const r = await page.request.post(`${origin()}/__mock/signed-in`, {
    data: {
      items: [
        { ...base, id: "dev_namelessnamelessnameless", kind: "device", name: "" },
        { ...base, id: "agt_fromclifromclifromclifro", kind: "agent", name: "nightly", parent: "dev_namelessnamelessnameless" },
        { ...base, id: "agt_fromwebfromwebfromwebfro", kind: "agent", name: "reviewer", parent: "me" },
        { ...base, id: "agt_closedclosedclosedclosed", kind: "agent", name: "closed", parent: "me", stopped: true },
        { ...base, id: "agt_yearlyyearlyyearlyyearly", kind: "agent", name: "yearly", parent: "me", access: { ends_at: new Date(Date.now() + 40 * 86400e3).toISOString(), unless_used: false, soon: false, until_ended: false, limited_by: "workspace" } },
        { ...base, id: "agt_onejobonejobonejobonejob", kind: "agent", name: "one job", parent: "me", access: { ends_at: new Date(Date.now() + 50 * 86400e3).toISOString(), unless_used: false, soon: false, until_ended: false, chosen: true, limited_by: "person" } },
        { ...base, id: "agt_maximummaximummaximummax", kind: "agent", name: "quarterly", parent: "me", access: { ends_at: new Date(Date.now() + 3 * 86400e3).toISOString(), unless_used: true, soon: true, until_ended: true, limited_by: "workspace", idle_limit_s: 10 * 86400 } },
      ],
    },
  });
  expect(r.ok()).toBe(true);
  await go(page, "/devices");
  await expect(page.locator("[data-id=agt_triagetriagetriagetriage]")).toContainText("under laptop");
  const nightly = page.locator("[data-id=agt_fromclifromclifromclifro]");
  await expect(nightly).toContainText("under dev_namelessnamelessnameless");
  await expect(nightly).not.toContainText("registered from the web");
  await expect(page.locator("[data-id=agt_fromwebfromwebfromwebfro]")).toContainText("registered from the web");
  // One whose work session was closed shows no end as if it still worked, and can be removed.
  const closed = page.locator("[data-id=agt_closedclosedclosedclosed]");
  await expect(closed).toContainText("It has stopped");
  await expect(closed).not.toContainText("in 1");
  await expect(closed.getByRole("button", { name: "Remove closed" })).toBeVisible();
  // The one that ends soon is on top, and one that is kept and ends all the same says why.
  const quarterly = page.getByTestId("signed-in").filter({ hasText: /under|registered/ }).first();
  await expect(quarterly).toContainText("quarterly");
  await expect(quarterly).toContainText("not past the longest time that your workspace allows");
  await expect(quarterly).toContainText("after 10 days without use");
  await expect(page.locator("[data-id=agt_yearlyyearlyyearlyyearly]")).toContainText("It is the longest your workspace allows");
  // The button's name starts with what it shows (the check below finds one that doesn't).
  await expect(page.getByRole("button", { name: "Take this end off: one job" })).toHaveText("Take this end off");
  await axe(page, "devices with agents from the CLI and the web");
});

// A login limited to nothing isn't one without a limit, and a connection the person can't use any more has only its id.
test("devices names what a login reaches, also when that is nothing", async ({ signedIn: page }) => {
  const now = new Date().toISOString();
  const base = { kind: "agent", parent: "me", created_at: now, last_used_at: now, level: "standard", scopes: ["ops:read"], expires_at: new Date(Date.now() + 3600e3).toISOString(), families: 1 };
  const gone = "con_gonegonegonegonegonegonego";
  const r = await page.request.post(`${origin()}/__mock/signed-in`, {
    data: {
      items: [
        { ...base, id: "agt_everythingeverythingever", name: "free" },
        { ...base, id: "agt_nothingnothingnothingnot", name: "cut-off", connections: [] },
        { ...base, id: "agt_unreadableunreadableunre", name: "newer", connections: [], limits_unreadable: true },
        { ...base, id: "agt_onereadableonereadableon", name: "half", connections: ["con_x"], connection_labels: { con_x: "work" }, limits_unreadable: true },
        { ...base, id: "agt_someofthemsomeofthemsome", name: "partly", connections: ["con_x", gone], connection_labels: { con_x: "work" } },
      ],
    },
  });
  expect(r.ok()).toBe(true);
  await go(page, "/devices");
  await expect(page.locator("[data-id=agt_everythingeverythingever]")).toContainText("all you can use");
  // One whose limits this gateway can't read is refused: it reaches nothing, for another reason than a login limited to nothing.
  const newer = page.locator("[data-id=agt_unreadableunreadableunre]");
  await expect(newer).toContainText("doesn't know the limits stored for this login and refuses it");
  await expect(newer).not.toContainText("all you can use");
  await expect(newer).not.toContainText("it reaches no connection");
  await expect(page.locator("[data-id=agt_onereadableonereadableon]")).toContainText("work. This gateway doesn't know the limits stored for one of its logins");
  const none = page.locator("[data-id=agt_nothingnothingnothingnot]");
  await expect(none).toContainText("it reaches no connection");
  await expect(none).not.toContainText("all you can use");
  await expect(none.getByRole("link", { name: "Give the agent a new login" })).toHaveAttribute("href", /\/connect$/);
  await expect(page.locator("[data-id=agt_someofthemsomeofthemsome]")).toContainText(`work, ${gone} (you can't use it now)`);
  await axe(page, "devices with limited logins");
});

test("an API-only agent login does not offer MCP client commands", async ({ signedIn: page }) => {
  await go(page, "/connect");
  await page.getByLabel("Agent name").fill("API bot");
  await page.getByRole("radio", { name: /All connections you can use/ }).check();
  await page.getByLabel("For", { exact: true }).selectOption("api");
  await page.getByRole("button", { name: "Create login with passkey" }).click();
  await confirmStepUp(page, "Give an agent a login");
  await expect(page.getByTestId("agent-login")).toBeVisible();
  await expect(page.getByTestId("agent-mcp-clients")).toHaveCount(0);
  await expect(page.getByTestId("agent-login")).toContainText("KELSO_CONFIG_DIR=~/.config/kelso-agent-api-bot kelso call");
});

test("an agent login for picked connections asks, says and lists them by name", async ({ signedIn: page, mockLog }) => {
  await go(page, "/connect");
  await page.getByLabel("Agent name").fill("Picky bot");
  await expect(page.getByText("The agent will be called Picky-bot.")).toBeVisible();
  await page.getByRole("checkbox", { name: "work-github", exact: true }).check();
  await page.getByRole("button", { name: "Create login with passkey" }).click();
  await confirmStepUp(page, "Give an agent a login");
  await expect(page.getByTestId("agent-login")).toContainText("Connections: work-github.");
  const clients = page.getByTestId("agent-mcp-clients");
  await expect(clients.locator("[data-command]")).toHaveText([
    'claude mcp add --scope user kelso --env KELSO_CONFIG_DIR="$HOME/.config/kelso-agent-picky-bot" --transport stdio -- kelso mcp',
    'codex mcp add kelso --env KELSO_CONFIG_DIR="$HOME/.config/kelso-agent-picky-bot" -- kelso mcp',
  ]);
  await expect(clients.getByRole("button", { name: "Copy the Claude Code command", exact: true })).toBeVisible();
  await expect(clients.getByRole("button", { name: "Copy the codex command", exact: true })).toBeVisible();
  const { stepUps } = await mockLog();
  expect(stepUps.at(-1)?.summary).toContain("Connections: work-github");
  await page.getByTestId("agent-login").getByRole("button", { name: "Done" }).click();
  await go(page, "/devices");
  await expect(page.getByTestId("signed-in").filter({ hasText: "Picky-bot" })).toContainText("Connectionswork-github");
});

// What the person chose beside a connection has to be what is sent, asked and listed; the connection without a choice has no limit.
test("an agent login is limited on one connection, and the confirmation and the list say so", async ({ signedIn: page, mockLog }) => {
  await go(page, "/connect");
  await page.getByLabel("Agent name").fill("Half bot");
  await page.getByRole("radio", { name: /^All connections you can use/ }).check();
  await expect(page.getByTestId("agent-exactly")).toBeHidden();
  await page.getByRole("button", { name: "Limit what it may do on some of them" }).click();
  await expect(page.getByTestId("agent-exactly")).toContainText(/exactly these \d+ connections\. Ones you add later aren't included/);
  await expect(page.getByRole("combobox", { name: /^What it may do on / }).first()).toBeFocused();
  const limit = page.getByRole("combobox", { name: "What it may do on work-github" });
  await expect(limit).toHaveValue("everything");
  await limit.selectOption("choose");
  const ticks = page.getByRole("group", { name: "What it may do on work-github" });
  await ticks.getByRole("checkbox", { name: "Reads" }).uncheck();
  await expect(ticks).toContainText("It gets only the outcome of each change");
  await ticks.getByRole("checkbox", { name: "Writes", exact: true }).uncheck();
  await expect(page.getByRole("button", { name: "Create login with passkey" })).toBeDisabled();
  await expect(ticks.getByRole("checkbox", { name: "Risky actions" })).not.toBeChecked();
  await expect(ticks.getByRole("checkbox", { name: "Writes other people see" })).toHaveAccessibleDescription("post, comment, send");
  await expect(ticks).toContainText("delete, can't be undone, money or access");
  await axe(page, "a login with a limit on one connection");
  await limit.selectOption("read");
  const all = page.getByRole("radio", { name: /^All connections you can use/ });
  await all.check();
  await expect(page.getByTestId("agent-limits-off")).toBeVisible();
  await page.getByRole("radio", { name: "Only these" }).check();
  await expect(page.getByTestId("agent-limits-off")).toBeHidden();
  await page.getByRole("button", { name: "Create login with passkey" }).click();
  await confirmStepUp(page, "Give an agent a login");
  await expect(page.getByTestId("agent-login")).toContainText("work-github (only reads)");
  const { log, stepUps } = await mockLog();
  expect(stepUps.at(-1)?.summary).toContain("work-github: only reads");
  expect(stepUps.at(-1)?.summary.match(/only reads/g)).toHaveLength(1);
  const sent = JSON.parse(log.find((x) => x.method === "POST" && x.path.endsWith("/login"))!.requestBody);
  expect(Object.values(sent.may)).toEqual([["read"]]);
  expect(sent.connections).toContain(Object.keys(sent.may)[0]);
  expect(sent.scopes).toContain("ops:write");
  await page.getByTestId("agent-login").getByRole("button", { name: "Done" }).click();
  // The next agent starts from nothing: a connection that stays ticked without its limit would be wider than what was chosen.
  await expect(page.getByRole("checkbox", { name: "work-github", exact: true })).not.toBeChecked();
  await go(page, "/devices");
  await expect(page.getByTestId("signed-in").filter({ hasText: "Half-bot" })).toContainText("work-github (only reads)");
});

// An older gateway ignores a limit it doesn't know, and makes a login that may do everything.
for (const removable of [true, false]) {
  test(`a login made without the limit that was chosen is not given out${removable ? "" : ", and an agent that can't be removed is named"}`, async ({ signedIn: page, violations }) => {
    const removed: string[] = [];
    let login = "";
    await page.route("**/v1/agents/*/login", async (r) => {
      const answer = await r.fetch();
      if (answer.status() !== 201) return r.fulfill({ response: answer });
      const { may, ...json } = (await answer.json()) as { may?: object; agent: { id: string } };
      expect(may).toBeDefined();
      login = json.agent.id;
      return r.fulfill({ response: answer, json });
    });
    await page.route("**/v1/agents/*", (r) => {
      if (r.request().method() !== "DELETE") return r.fallback();
      removed.push(new URL(r.request().url()).pathname);
      return removable ? r.fallback() : r.fulfill({ status: 503, contentType: "application/problem+json", json: { type: "about:blank", title: "transient", status: 503, code: "transient" } });
    });
    await go(page, "/connect");
    await page.getByLabel("Agent name").fill("Dropped bot");
    await page.getByRole("checkbox", { name: "work-github", exact: true }).check();
    await page.getByRole("combobox", { name: "What it may do on work-github" }).selectOption("read");
    await page.getByRole("button", { name: "Create login with passkey" }).click();
    await confirmStepUp(page, "Give an agent a login");
    const error = page.getByRole("alert").filter({ hasText: "doesn't know limits for single connections" });
    await expect(error).toBeVisible();
    await expect(page.getByTestId("agent-login")).toHaveCount(0);
    await expect(page.getByRole("button", { name: /^Download kelso-agent-/ })).toHaveCount(0);
    expect(login).not.toBe("");
    expect(new Set(removed)).toEqual(new Set([`/v1/agents/${login}`]));
    if (removable) await expect(error).not.toContainText("couldn't be removed");
    else await expect(error).toContainText("The agent “Dropped-bot” couldn't be removed again and has that login: remove it on Devices.");
    await go(page, "/devices");
    await expect(page.getByTestId("signed-in").filter({ hasText: "Dropped-bot" })).toHaveCount(removable ? 0 : 1);
    // The refused removal, which Chromium logs for each try.
    if (!removable) expect(new Set(violations.splice(0))).toEqual(new Set(["console: Failed to load resource: the server responded with a status of 503 (Service Unavailable)"]));
  });
}

test("an agent that may only read gets no right to change things, on all connections too", async ({ signedIn: page, mockLog }) => {
  await go(page, "/connect");
  await page.getByLabel("Agent name").fill("Reader bot");
  await page.getByRole("radio", { name: /^All connections you can use/ }).check();
  await page.getByRole("radio", { name: "only read" }).check();
  await page.getByRole("button", { name: "Create login with passkey" }).click();
  await confirmStepUp(page, "Give an agent a login");
  await expect(page.getByTestId("agent-login")).toBeVisible();
  const { log, stepUps } = await mockLog();
  expect(stepUps.at(-1)?.summary).toContain("It may: only read");
  const sent = JSON.parse(log.find((x) => x.method === "POST" && x.path.endsWith("/login"))!.requestBody);
  expect(sent.scopes).not.toContain("ops:write");
  expect(sent.scopes).toContain("ops:read");
  expect(sent.may).toBeUndefined();
  expect(sent.connections).toBeUndefined();
});

test("an agent that can't even read isn't confirmed as one that only reads", async ({ signedIn: page, mockLog }) => {
  await go(page, "/connect");
  await page.getByLabel("Agent name").fill("Waiting bot");
  await page.getByRole("radio", { name: /^All connections you can use/ }).check();
  await page.getByRole("radio", { name: "only read" }).check();
  await page.getByRole("checkbox", { name: /^Read through connections/ }).uncheck();
  await page.getByRole("button", { name: "Create login with passkey" }).click();
  await confirmStepUp(page, "Give an agent a login");
  await expect(page.getByTestId("agent-login")).toBeVisible();
  const { stepUps } = await mockLog();
  expect(stepUps.at(-1)?.summary).toContain("It may: neither read nor change anything");
});

test("the code entry on devices opens the confirm page", async ({ signedIn: page }) => {
  await go(page, "/devices");
  await page.getByLabel("Code").fill("wdjb-mjht");
  await page.getByRole("button", { name: "Look up" }).click();
  await expect(page).toHaveURL(/\/device\?user_code=WDJB-MJHT$/);
  await expect(page.getByLabel("Code")).toHaveValue("WDJB-MJHT");
});

test("connect shows the login command with the gateway identity and the downloads", async ({ signedIn: page }) => {
  await go(page, "/connect");
  // Pairing an agent comes first; the person's own sign-in is optional.
  const pair = page.getByTestId("connect-pair").locator("[data-command]");
  await expect(pair).toHaveText(/^kelso agent pair --out ~\/\.config\/kelso-agent-my-agent --gateway https?:\/\/\S+ --gateway-identity kelso-gw:[a-z2-7]{52} -- my-agent$/);
  const cmd = page.locator("[data-command]").nth(1);
  await expect(cmd).toContainText(/^kelso login --gateway https?:\/\/\S+ --gateway-identity kelso-gw:[a-z2-7]{52}$/);
  const dl = page.getByRole("link", { name: /Download/ }).first();
  await expect(dl).toHaveAttribute("href", /^\/downloads\/cli\/(linux|darwin)_(amd64|arm64)\/kelso$/);
  await expect(page.getByText(/[0-9a-f]{64}/).first()).toBeVisible();
  await expect(page.getByTestId("licences").getByRole("link", { name: "THIRD_PARTY_NOTICES.txt" })).toHaveAttribute("href", "/downloads/cli/licenses/THIRD_PARTY_NOTICES.txt");
  await expect(page.getByTestId("checksum-scope")).toContainText("they catch a broken download, not a gateway that serves something else");
  await axe(page, "connect");
});

test("connect says where the CLI is when the gateway offers no builds", async ({ signedIn: page }) => {
  await page.route((u) => u.pathname === "/v1/downloads/cli", (r) => r.fulfill({ json: { items: [] } }));
  await go(page, "/connect");
  await expect(page.getByText("This gateway offers no builds for other computers.")).toBeVisible();
  await expect(page.getByText("the installer put it beside the installation and printed its path")).toBeVisible();
});

test("with the CLI's path from the gateway every command starts with it", async ({ page, violations, authenticator }) => {
  void violations;
  void authenticator;
  await page.route("**/v1/me", async (route) => {
    const r = await route.fetch();
    await route.fulfill({ response: r, json: { ...((await r.json()) as object), install: { compose: true, private_ca: true, cli: "/home/me/kelso/kelso" } } });
  });
  await page.goto("/connect");
  await enrol(page);
  await go(page, "/connect");
  const commands = page.locator("[data-command]");
  await expect(commands.nth(0)).toHaveText(/^\/home\/me\/kelso\/kelso agent pair /);
  await expect(commands.nth(1)).toHaveText(/^\/home\/me\/kelso\/kelso login /);
  await expect(page.getByText(/Run it in kelso's install folder/)).toHaveCount(0);
  await go(page, "/connections/con_bbbbbbbbbbbbbbbbbbbbbbbbbb?for_agent=1");
  await expect(page.getByTestId("first-agent-command")).toHaveText(/^\/home\/me\/kelso\/kelso agent pair /);
  await expect(page.getByTestId("first-agent")).not.toContainText("isn't found");
  for (const command of await page.getByTestId("agent-mcp-clients").locator("[data-command]").allTextContents()) expect(command).toMatch(/ -- \/home\/me\/kelso\/kelso mcp$/);
});

test("with Compose a fresh enrolment and sign-in give working host commands without a reload", async ({ page, violations, authenticator }) => {
  void violations;
  void authenticator;
  await page.route("**/v1/me", async (route) => {
    const r = await route.fetch();
    await route.fulfill({ response: r, json: { ...((await r.json()) as object), install: { compose: true, private_ca: true } } });
  });
  await page.goto("/connect");
  await enrol(page);
  for (const freshSignIn of [false, true]) {
    if (freshSignIn) {
      await page.getByRole("button", { name: "Sign out" }).click();
      await page.getByRole("button", { name: "Sign in with a passkey" }).click();
      await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
    }
    await go(page, "/connect");
    await expect(page.locator("[data-command]").nth(1)).toContainText(/^kelso login /);
    await go(page, "/brokers");
    await page.getByRole("link", { name: /^brk_/ }).first().click();
    await expect(page.getByText("./kelso-broker manage show", { exact: true })).toBeVisible();
    await expect(page.getByText(/Run it in kelso's install folder/).first()).toBeVisible();
  }
});

for (const signingIn of [false, true]) {
  test(`a failed session read after ${signingIn ? "sign-in" : "enrolment"} continues without another ceremony`, async ({ page, violations, authenticator }) => {
    void violations;
    void authenticator;
    let unavailable = !signingIn;
    await page.route("**/v1/me", async (route) => {
      if (unavailable) {
        await route.fulfill({ status: 503, contentType: "application/problem+json", json: { code: "internal", status: 503, title: "Unavailable", type: "about:blank" } });
        return;
      }
      const r = await route.fetch();
      await route.fulfill({ response: r, json: { ...((await r.json()) as object), install: { compose: true, private_ca: true } } });
    });
    await page.goto("/connect");
    await enrol(page);
    if (signingIn) {
      await page.getByRole("button", { name: "Sign out" }).click();
      unavailable = true;
      await page.getByRole("button", { name: "Sign in with a passkey" }).click();
    }
    await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
    await go(page, "/brokers");
    await page.getByRole("link", { name: /^brk_/ }).first().click();
    await expect(page.getByText("kelso-broker manage show", { exact: true })).toBeVisible();
    await expect(page.getByText("./kelso-broker manage show", { exact: true })).toBeVisible();
    unavailable = false;
    await expect(page.getByText("kelso-broker manage show", { exact: true })).toBeHidden({ timeout: 15_000 });
    await expect(page.getByText("./kelso-broker manage show", { exact: true })).toBeVisible();
    expect(new Set(violations.splice(0))).toEqual(new Set(["console: Failed to load resource: the server responded with a status of 503 (Service Unavailable)"]));
  });
}

test("devices shows when this browser's session ends and what a copied profile could do until then", async ({ signedIn: page }) => {
  await go(page, "/devices");
  const card = page.getByTestId("this-browser");
  await expect(card).toContainText(/Ends.*active or not/);
  await expect(card).toContainText("Idle limit");
  await expect(card).toContainText("signs out after 2 h without activity");
  await expect(card).toContainText("ask for your passkey");
  await expect(card.getByRole("button", { name: "Sign out everywhere" })).toBeVisible();
});

test("raw calls without the right to change things are named as reading only", async ({ signedIn: page }) => {
  await go(page, "/connect");
  const note = page.getByText("Reading only: raw calls");
  await page.getByRole("checkbox", { name: /Raw HTTP calls/ }).check();
  await expect(note).toBeHidden();
  await page.getByRole("radio", { name: "only read" }).check();
  await expect(note).toBeVisible();
  await page.getByRole("checkbox", { name: /Raw HTTP calls/ }).uncheck();
  await expect(note).toBeHidden();
});

test("an agent login is made with a passkey and shown once, as a file to import", async ({ signedIn: page, mockLog }) => {
  await go(page, "/connect");
  await page.getByLabel("Agent name").fill("Review bot");
  await page.getByRole("radio", { name: /All connections you can use/ }).check();
  // What happens when nobody chooses is checked, beside the choice for an agent that works rarely.
  const end = page.getByTestId("agent-end");
  await expect(end).toContainText("After 30 days without use. After 365 days in any case.");
  await expect(end.getByRole("radio", { name: /When it isn't used/ })).toBeChecked();
  await expect(end.getByRole("radio", { name: /Only when I end it/ })).toBeVisible();
  await end.getByRole("radio", { name: /At a time I choose/ }).check();
  await page.getByLabel("Login ends after").selectOption("24h");
  await page.getByRole("button", { name: "Create login with passkey" }).click();
  await confirmStepUp(page, "Give an agent a login");
  const issued = page.getByTestId("agent-login");
  await expect(issued).toContainText("This is shown once");
  await expect(issued.locator("[data-command]").first()).toHaveText("kelso agent import kelso-agent-review-bot.json --out ~/.config/kelso-agent-review-bot");
  const download = page.waitForEvent("download");
  await issued.getByRole("button", { name: /Download kelso-agent-review-bot.json/ }).click();
  const file = await download;
  const text = await (await file.createReadStream()).toArray();
  const login = JSON.parse(Buffer.concat(text).toString()) as { format: string; key: string; refresh_tokens: Record<string, string>; gateway_identity: string };
  expect(login.format).toBe("kelso-agent-login/1");
  expect(login.gateway_identity).toMatch(/^kelso-gw:/);
  expect(Object.keys(login.refresh_tokens).sort()).toEqual(["/mcp", "/v1"]);
  expect(login.key.length).toBeGreaterThan(100);
  // The page kept nothing: no key or token in browser storage.
  const stored = await page.evaluate(() => JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }));
  expect(stored).not.toContain("kelso_rt_");
  const { stepUps } = await mockLog();
  expect(stepUps.at(-1)?.summary).toContain("Connections: all you can use");
  await issued.getByRole("button", { name: "Done" }).click();
  await go(page, "/devices");
  await expect(page.getByTestId("signed-in").filter({ hasText: "Review-bot" })).toBeVisible();
});

test("a login that is shown once doesn't wait for its end to be known", async ({ signedIn: page }) => {
  await go(page, "/connect");
  let answer = () => {};
  const held = new Promise<void>((r) => (answer = r));
  await page.route("**/v1/me/devices", async (r) => {
    await held;
    await r.continue();
  });
  await page.getByLabel("Agent name").fill("Slow answer");
  await page.getByRole("radio", { name: /All connections you can use/ }).check();
  await page.getByRole("button", { name: "Create login with passkey" }).click();
  await confirmStepUp(page, "Give an agent a login");
  const issued = page.getByTestId("agent-login");
  await expect(issued.getByRole("button", { name: /Download kelso-agent-slow-answer.json/ })).toBeVisible();
  await expect(issued).toContainText("The Devices page shows when it ends.");
  answer();
  await expect(issued).toContainText("unless it is used before");
});

test("a chosen end is taken off an agent's login with a confirmation that names the agent", async ({ signedIn: page, mockLog }) => {
  await go(page, "/connect");
  await page.getByLabel("Agent name").fill("One day");
  await page.getByRole("radio", { name: /All connections you can use/ }).check();
  await page.getByTestId("agent-end").getByRole("radio", { name: /At a time I choose/ }).check();
  await page.getByLabel("Login ends after").selectOption("24h");
  await page.getByRole("button", { name: "Create login with passkey" }).click();
  await confirmStepUp(page, "Give an agent a login");
  await page.getByTestId("agent-login").getByRole("button", { name: "Done" }).click();
  await go(page, "/devices");
  const ends = page.getByTestId("signed-in").filter({ hasText: "One-day" }).getByTestId("access-end");
  await ends.getByRole("button", { name: "Take this end off: One-day" }).click();
  await confirmStepUp(page, "Take the chosen end off a login");
  await expect(ends).toContainText("unless it is used before");
  await expect(ends.getByRole("button", { name: "Take this end off: One-day" })).toHaveCount(0);
  const { stepUps } = await mockLog();
  expect(stepUps.at(-1)?.summary).toContain("One-day");
  // No other access has an end that its person chose.
  await expect(page.getByRole("button", { name: /^Take this end off/ })).toHaveCount(0);
  await axe(page, "devices without a chosen end");
});

test("keeping an access until its person ends it takes a confirmation, and letting it end again doesn't", async ({ signedIn: page, mockLog }) => {
  await go(page, "/devices");
  const laptop = page.locator("[data-id=dev_laptoplaptoplaptoplaptop]");
  const ends = laptop.getByTestId("access-end");
  await expect(ends).toContainText("unless it is used before");
  // Its end is a month away: nothing to keep once. The agent beside it was only lent an access.
  await expect(ends.getByRole("button", { name: "Keep it: laptop" })).toHaveCount(0);
  await expect(page.locator("[data-id=agt_triagetriagetriagetriage]").getByTestId("access-end")).toHaveCount(0);
  await ends.getByRole("button", { name: "Keep until I end it: laptop" }).click();
  await confirmStepUp(page, "Keep an access until you end it");
  await expect(ends).toContainText("When you end it");
  const { stepUps, log } = await mockLog();
  expect(stepUps.at(-1)?.summary).toContain("Access of: laptop");
  expect(log.filter((x) => x.path.startsWith("/v1/me/accesses/")).map((x) => x.method)).toContain("PUT");
  await axe(page, "devices with a kept access");
  await ends.getByRole("button", { name: "End it when unused: laptop" }).click();
  await expect(ends).toContainText("unless it is used before");
  expect((await mockLog()).stepUps).toHaveLength(stepUps.length);
});

test("an agent login can be kept until its person ends it, and names no other end", async ({ signedIn: page, mockLog }) => {
  await go(page, "/connect");
  await page.getByLabel("Agent name").fill("Quarterly report");
  await page.getByRole("radio", { name: /All connections you can use/ }).check();
  await page.getByRole("radio", { name: /Only when I end it/ }).check();
  await expect(page.getByLabel("Login ends after")).toHaveCount(0);
  await axe(page, "connect with a kept login");
  await page.getByRole("button", { name: "Create login with passkey" }).click();
  await confirmStepUp(page, "Give an agent a login");
  await expect(page.getByTestId("agent-login")).toContainText("Ends: When you end it.");
  const { stepUps, log } = await mockLog();
  expect(stepUps.at(-1)?.summary).toContain("Ends: only when you end it, or at a maximum of this gateway or your workspace");
  const sent = JSON.parse(log.find((x) => x.method === "POST" && x.path.endsWith("/login"))!.requestBody) as Record<string, unknown>;
  expect(sent.until_ended).toBe(true);
  expect(sent).not.toHaveProperty("ttl");
});

// Before the confirmation the page says what a new key ends and what it leaves; then it shows the code with the whole command. What
// the agent had set up waits until its person lets it go on, which works once the agent has its key.
test("a new key for an agent, and its watches afterwards", async ({ signedIn: page }) => {
  const now = new Date().toISOString();
  const agent = { id: "agt_nightlynightlynightlynig", kind: "agent", name: "Nightly job", parent: "me", created_at: now, last_used_at: now, level: "standard", scopes: ["ops:read", "events:watch"], families: 1, access: { unless_used: false, soon: false, until_ended: true } };
  const watch = { id: "wat_nightlynightlynightlynig", connection: "con_gone", kind: "github.issue.changed", events: ["issue.updated"], subscription: "sub_nightlynightlynightlynig", status: "active", owner: agent.id, created_at: now };
  const seed = (data: object) => page.request.post(`${origin()}/__mock/signed-in`, { data });
  expect((await seed({ items: [agent], watches: [watch] })).ok()).toBe(true);
  await go(page, "/devices");
  const card = page.locator(`[data-id=${agent.id}]`);
  await expect(page.locator("[data-id=agt_triagetriagetriagetriage]").getByRole("button", { name: /New key/ })).toHaveCount(0); // it was only lent an access
  await card.getByRole("button", { name: "New key for Nightly job" }).click();
  const dialog = page.getByRole("dialog", { name: /Nightly job/ });
  await expect(dialog).toContainText("Stops at once");
  await expect(dialog).toContainText("Its watches, until you let each go on");
  await expect(dialog).toContainText("When its access ends");
  await axe(page, "a new key, before the confirmation");
  await dialog.getByRole("button", { name: "Take the old key away" }).click();
  await confirmStepUp(page, "Give an agent a new key");
  await expect(dialog).toContainText("BCDF-GHJK");
  await expect(dialog.locator("[data-command]")).toHaveText(
    new RegExp(`^kelso agent key ${agent.id} --out ~/\\.config/kelso-agent-nightly-job --gateway ${origin()} --gateway-identity kelso-gw:\\w+$`),
  );
  await axe(page, "a new key, with the code");
  await dialog.getByRole("button", { name: "Done" }).click();
  await expect(card).toContainText("waits for its new key");
  await expect(card.getByRole("button", { name: "New code for Nightly job" })).toBeVisible();

  await go(page, "/watches");
  const w = page.locator(`[data-id=${watch.id}]`);
  await expect(w).toContainText("Nightly job");
  await expect(w.getByTestId("watch-paused")).toContainText("Delete it if you don't");
  await w.getByRole("button", { name: /go on/ }).click();
  await expect(page.getByRole("alert").filter({ hasText: "enter its code" })).toBeVisible();
  expect((await seed({ items: [agent] })).ok()).toBe(true); // the machine has entered the code
  await w.getByRole("button", { name: /go on/ }).click();
  await expect(w).toHaveAttribute("data-status", "active");
});

test("stating that no AI agent uses a sign-in takes a confirmation, and taking it back doesn't", async ({ signedIn: page, mockLog }) => {
  await go(page, "/devices");
  const who = page.locator("[data-id=dev_laptoplaptoplaptoplaptop]").getByTestId("without-agent");
  await expect(who).toContainText("May be an AI agent");
  await expect(page.locator("[data-id=agt_triagetriagetriagetriage]").getByTestId("without-agent")).toHaveCount(0);
  const before = (await mockLog()).stepUps.length;
  await who.getByRole("button", { name: "No AI agent uses it: laptop" }).click();
  await confirmStepUp(page, "State that no AI agent or model is behind a sign-in");
  await expect(who).toContainText("No AI agent or model, as you stated");
  expect((await mockLog()).stepUps).toHaveLength(before + 1);
  await who.getByRole("button", { name: "Take back that no AI agent uses it: laptop" }).click();
  await expect(who).toContainText("May be an AI agent");
  expect((await mockLog()).stepUps).toHaveLength(before + 1);
});

// Somebody who has no bundle isn't asked about one when they give an agent a login.
test("the login form says nothing about bundles to somebody who has none", async ({ signedIn: page }) => {
  await go(page, "/connect");
  await expect(page.getByRole("checkbox", { name: "work-github", exact: true })).toBeVisible();
  await expect(page.getByText(/bundle/i)).toHaveCount(0);
});

test("a bundle is saved on Devices, and an agent's login gets its connections as they are then", async ({ signedIn: page, mockLog }) => {
  await go(page, "/devices");
  await page.getByRole("button", { name: "New bundle" }).click();
  const edit = page.getByRole("dialog");
  await edit.getByLabel("Name").fill("work");
  await expect(edit.getByRole("button", { name: "Save bundle" })).toBeDisabled(); // empty, it could be taken for everything
  await edit.getByRole("checkbox", { name: "work-github" }).check();
  await axe(page, "a new bundle");
  await edit.getByRole("button", { name: "Save bundle" }).click();
  await expect(page.getByTestId("bundle")).toContainText("work-github");

  await go(page, "/connect");
  await page.getByLabel("Agent name").fill("Bundle bot");
  const create = page.getByRole("button", { name: "Create login with passkey" });
  await expect(create).toBeDisabled();
  await page.getByTestId("agent-bundles").getByRole("checkbox", { name: "work" }).check();
  await expect(page.getByRole("checkbox", { name: "work-github", exact: true })).toBeChecked();
  await expect(page.getByTestId("agent-sum")).toContainText("It can use: work-github.");
  await expect(page.getByRole("radio", { name: /Stays as it is/ })).toBeChecked();
  await axe(page, "a login from a bundle");
  await create.click();
  await confirmStepUp(page, "Give an agent a login");
  await page.getByTestId("agent-login").getByRole("button", { name: "Done" }).click();
  const { log, stepUps } = await mockLog();
  expect(stepUps.at(-1)?.summary).toContain("Connections: work-github");
  // The passkey covers the connections themselves: a bundle that changes meanwhile changes nothing of what was shown.
  const sent = JSON.parse(log.find((x) => x.method === "POST" && x.path.endsWith("/login"))!.requestBody);
  expect(sent.connections).toHaveLength(1);
  expect(sent.connections[0]).toMatch(/^con_/);

  await go(page, "/devices");
  await expect(page.getByTestId("signed-in").filter({ hasText: "Bundle-bot" })).toContainText("work-github (made from work, as it was then)");
  const bundle = page.getByTestId("bundle");
  await expect(bundle).toContainText("Agents made from it: Bundle-bot");
  await bundle.getByRole("button", { name: "Edit work" }).click();
  await expect(edit).toContainText("Agents that got a copy keep what they have");
  await edit.getByRole("button", { name: "Cancel" }).click();
  await bundle.getByRole("button", { name: "Delete work" }).click();
  await edit.getByRole("button", { name: "Delete bundle" }).click();
  await expect(bundle).toHaveCount(0);
  await expect(page.getByTestId("signed-in").filter({ hasText: "Bundle-bot" })).toContainText("work-github");
});

test("a login that follows its bundle gets what is added after a passkey, loses what is taken out, and is named before a deletion", async ({ signedIn: page, mockLog }) => {
  await go(page, "/devices");
  await page.getByRole("button", { name: "New bundle" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name").fill("work");
  await dialog.getByRole("checkbox", { name: "work-github" }).check();
  await dialog.getByRole("button", { name: "Save bundle" }).click();
  await expect(page.getByTestId("bundle")).toBeVisible();

  await go(page, "/connect");
  await page.getByLabel("Agent name").fill("Follower");
  await page.getByTestId("agent-bundles").getByRole("checkbox", { name: "work" }).check();
  // A limit on what the bundle holds can't go along, so the page takes the choice away and says so.
  const limit = page.getByLabel(/work-github/).and(page.locator("select"));
  await expect(limit).toBeVisible();
  await page.getByRole("radio", { name: /Follows its bundle/ }).check();
  await expect(limit).toHaveCount(0);
  await expect(page.getByTestId("agent-follow-limits")).toContainText("can't be limited one by one");
  await expect(page.getByTestId("agent-sum")).toContainText("It can use: work-github (in work now), and what you add there later.");
  await axe(page, "a login that follows a bundle");
  await page.getByRole("button", { name: "Create login with passkey" }).click();
  await confirmStepUp(page, "Give an agent a login");
  await page.getByTestId("agent-login").getByRole("button", { name: "Done" }).click();
  // Sent as a copy beside the bundle, the connection would stay when it is taken out.
  const { log, stepUps } = await mockLog();
  const sent = JSON.parse(log.find((x) => x.method === "POST" && x.path.endsWith("/login"))!.requestBody);
  expect(sent.connections).toBeUndefined();
  expect(sent.follow).toEqual([{ bundle: expect.stringMatching(/^bdl_/), version: 1 }]);
  expect(stepUps.at(-1)?.summary).toContain("and what you add there later");

  await go(page, "/devices");
  const login = page.getByTestId("signed-in").filter({ hasText: "Follower" });
  const bundle = page.getByTestId("bundle");
  await expect(login).toContainText("work-github (follows work");
  await expect(bundle).toContainText("Followed by: Follower");

  // Adding is confirmed once and names who gets it; taking out asks nothing.
  const before = stepUps.length;
  await bundle.getByRole("button", { name: "Edit work" }).click();
  const other = dialog.getByRole("checkbox").and(dialog.locator(":not(:checked)")).first();
  await other.check();
  await dialog.getByRole("button", { name: "Save bundle" }).click();
  await confirmStepUp(page, "Add to a bundle that logins follow");
  await expect(dialog).toHaveCount(0);
  const confirmed = (await mockLog()).stepUps;
  expect(confirmed).toHaveLength(before + 1);
  expect(confirmed.at(-1)?.summary).toContain("Reaches at once: Follower, and what these have lent to others");
  await bundle.getByRole("button", { name: "Edit work" }).click();
  await dialog.getByRole("checkbox", { name: "work-github" }).uncheck();
  await dialog.getByRole("button", { name: "Save bundle" }).click();
  await expect(dialog).toHaveCount(0);
  await page.reload();
  await expect(login).toContainText("(follows work");
  await expect(login).not.toContainText("work-github");
  expect((await mockLog()).stepUps).toHaveLength(before + 1);

  await bundle.getByRole("button", { name: "Delete work" }).click();
  await expect(dialog.getByRole("listitem")).toContainText(["(then reaches nothing)"]);
  await axe(page, "deleting a bundle that a login follows");
  await dialog.getByRole("button", { name: "Delete bundle" }).click();
  await expect(bundle).toHaveCount(0);
  await page.reload();
  await expect(login).toContainText("it reaches no connection");
});

test("what a bundle holds but nobody can use now is named and not given", async ({ signedIn: page }) => {
  const at = new Date().toISOString();
  const gone = { connection: "con_gonegonegonegonegonegonego", state: "removed" };
  const base = { version: 1, agents: [], followers: [], created_at: at, updated_at: at };
  const r = await page.request.post(`${origin()}/__mock/bundles`, {
    data: { items: [{ ...base, id: "bdl_oldoldoldoldoldoldoldoldol", name: "old", entries: [gone] }] },
  });
  expect(r.ok()).toBe(true);
  await go(page, "/connect");
  const old = page.getByTestId("agent-bundles");
  await expect(old).toContainText("nothing in it can be used now");
  await expect(old.getByRole("checkbox")).toBeDisabled();
  await go(page, "/devices");
  await expect(page.getByTestId("bundle")).toContainText("con_gonegonegonegonegonegonego (removed)");
});

// Taking away needs no passkey, and giving back does; the page sends the whole list, so what nobody touched must still be in it.
test("an agent's limits change on Devices: less at once, more with the passkey", async ({ signedIn: page, mockLog }) => {
  await go(page, "/connect");
  await page.getByLabel("Agent name").fill("Changed bot");
  await page.getByRole("checkbox", { name: "work-github" }).check();
  await page.getByRole("checkbox", { name: "team-slack" }).check();
  await page.getByRole("button", { name: "Create login with passkey" }).click();
  await confirmStepUp(page, "Give an agent a login");
  await page.getByTestId("agent-login").getByRole("button", { name: "Done" }).click();
  await go(page, "/devices");
  const card = page.getByTestId("signed-in").filter({ hasText: "Changed-bot" });
  const form = card.getByTestId("agent-limits");
  const puts = async () => (await mockLog()).log.filter((x) => x.method === "PUT" && x.path.endsWith("/limits")).map((x) => JSON.parse(x.requestBody));

  await card.getByRole("button", { name: "Change what Changed-bot may do" }).click();
  await expect(form.getByRole("button", { name: "Save" })).toBeDisabled();
  await form.getByRole("combobox", { name: "What it may do on work-github" }).selectOption("read");
  await axe(page, "the limits of an agent");
  const before = (await mockLog()).stepUps.length;
  await form.getByRole("button", { name: "Save" }).click();
  await expect(card).toContainText("work-github (only reads)");
  await expect(form).toBeHidden();
  expect((await mockLog()).stepUps).toHaveLength(before);
  const [less] = await puts();
  expect(less.connections).toHaveLength(2);
  expect(Object.values(less.may)).toEqual([["read"]]);
  expect(less.read_only).toBe(false);

  await card.getByRole("button", { name: "Change what Changed-bot may do" }).click();
  await form.getByRole("radio", { name: /^All connections you can use/ }).check();
  await form.getByRole("radio", { name: "only read" }).check();
  await form.getByRole("button", { name: "Save" }).click();
  await confirmStepUp(page, "Let an agent do more");
  await expect(card).toContainText("all you can use, also ones added later");
  const { stepUps } = await mockLog();
  expect(stepUps.at(-1)?.summary).toContain("work-github (only reads)");
  expect(stepUps.at(-1)?.summary).toContain("only reads: all connections you can use");
  expect((await puts()).at(-1)).toEqual({ read_only: true });
});

// Only what it has can be taken: another connection, or all of them, would be refused.
test("connections can be taken from an agent that follows a bundle, and none is offered", async ({ signedIn: page, mockLog }) => {
  await go(page, "/connect");
  await page.getByLabel("Agent name").fill("Following bot");
  await page.getByRole("checkbox", { name: "work-github" }).check();
  await page.getByRole("checkbox", { name: "team-slack" }).check();
  await page.getByRole("button", { name: "Create login with passkey" }).click();
  await confirmStepUp(page, "Give an agent a login");
  await page.getByTestId("agent-login").getByRole("button", { name: "Done" }).click();
  let now: { connections?: string[] } = {};
  await page.route("**/v1/agents/*/limits", async (r) => {
    if (r.request().method() !== "GET") return r.fallback();
    const response = await r.fetch();
    now = (await response.json()) as typeof now;
    await r.fulfill({ response, json: { ...now, following: true, follows: [{ id: "bdl_workworkworkworkworkworkwo", name: "work" }] } });
  });
  await go(page, "/devices");
  const card = page.getByTestId("signed-in").filter({ hasText: "Following-bot" });
  const form = card.getByTestId("agent-limits");
  await card.getByRole("button", { name: "Change what Following-bot may do" }).click();
  await expect(form.getByTestId("agent-limits-follows")).toContainText("It follows work and reaches the connections below. Here you can take connections from this agent");
  await expect(form.getByRole("checkbox")).toHaveCount(2);
  await expect(form.getByRole("radio", { name: "All connections you can use" })).toHaveCount(0);
  await axe(page, "the limits of an agent that follows a bundle");
  await form.getByRole("checkbox", { name: "team-slack" }).uncheck();
  await form.getByRole("button", { name: "Save" }).click();
  await expect(form).toBeHidden();
  const put = (await mockLog()).log.filter((x) => x.method === "PUT" && x.path.endsWith("/limits")).at(-1);
  const sent = JSON.parse(put!.requestBody) as { connections: string[] };
  expect(sent).toEqual({ read_only: false, connections: [expect.any(String)] });
  expect(now.connections).toHaveLength(2);
  expect(now.connections).toContain(sent.connections[0]);
});

test("a login that began to follow while the deletion was open is shown before the bundle goes", async ({ signedIn: page }) => {
  const at = new Date().toISOString();
  const base = { version: 1, agents: [], created_at: at, updated_at: at, id: "bdl_workworkworkworkworkworkwo", name: "work", entries: [{ connection: "con_mail", label: "mail", state: "usable" }, { connection: "con_wiki", label: "wiki", state: "usable" }] };
  const put = async (followers: unknown[]) => expect((await page.request.post(`${origin()}/__mock/bundles`, { data: { items: [{ ...base, followers }] } })).ok()).toBe(true);
  await put([]);
  await go(page, "/devices");
  const dialog = page.getByRole("dialog");
  await page.getByRole("button", { name: "Delete work" }).click();
  await expect(dialog).not.toContainText("These follow it");
  await put([
    { id: "agt_late", name: "Late", only_this: true, loses: ["con_mail", "con_wiki"] },
    { id: "agt_both", name: "Both", only_this: false, loses: ["con_wiki"] },
  ]);
  await dialog.getByRole("button", { name: "Delete bundle" }).click();
  await expect(dialog.getByRole("listitem")).toHaveText(["Late: mail, wiki (then reaches nothing)", "Both: wiki"]);
  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect(page.getByTestId("bundle")).toHaveCount(1);
  await axe(page, "a deletion whose followers changed");
  await dialog.getByRole("button", { name: "Delete bundle" }).click();
  await expect(page.getByTestId("bundle")).toHaveCount(0);
});

test("a container address is what the gateway saw, not a device identity", async ({ signedIn: page }) => {
  await page.route("**/v1/device-authorizations/WDJB-MJHT", async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, json: { ...(await response.json()), client_address: "172.21.0.1" } });
  });
  await go(page, "/device?user_code=WDJB-MJHT");
  await page.getByRole("button", { name: "Look up", exact: true }).click();
  const request = page.getByTestId("device-request");
  await expect(request).toContainText("Address seen by gateway");
  await expect(request).toContainText("172.21.0.1");
  await expect(request.getByTestId("address-hint")).toContainText("container or proxy");
  await expect(request.getByTestId("address-hint")).toContainText("does not identify a computer or person");
  await expect(request.getByTestId("address-hint")).toContainText("Confirm only a code you just started yourself");
  await axe(page, "a device request seen through a container");
});

// A read-only edit of a paired agent must keep its own-account selector, rather than silently widening to shared accounts.
test("changing a paired agent to read-only preserves personal reach", async ({ signedIn: page, mockLog }) => {
  const now = new Date().toISOString();
  await page.request.post(`${origin()}/__mock/signed-in`, { data: { items: [{
    id: "agt_pairedpairedpairedpairedpa", kind: "agent", name: "paired-bot", parent: "me", created_at: now,
    level: "standard", scopes: ["ops:read", "ops:write", "catalog:read", "approvals:wait"], families: 1, reach: "personal",
    access: { ends_at: new Date(Date.now() + 30 * 86400e3).toISOString(), unless_used: true, soon: false, until_ended: false },
  }] } });
  await go(page, "/devices");
  const card = page.getByTestId("signed-in").filter({ hasText: "paired-bot" });
  await card.getByRole("button", { name: "Change what paired-bot may do" }).click();
  const form = card.getByTestId("agent-limits");
  await expect(form.getByRole("radio", { name: "All of my own accounts, later ones too" })).toBeChecked();
  await form.getByRole("radio", { name: "only read", exact: true }).check();
  await form.getByRole("button", { name: "Save" }).click();
  await expect(form).toBeHidden();
  const put = (await mockLog()).log.filter((x) => x.method === "PUT" && x.path.endsWith("/limits")).at(-1);
  expect(JSON.parse(put!.requestBody)).toEqual({ read_only: true, personal_only: true });
  expect((await mockLog()).stepUps).toHaveLength(0);
  await expect(card).toContainText("all of your own accounts, later ones too");
});
