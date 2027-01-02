// Connections (22 Screens: Connections): sealed token entry, OAuth start, adopt, disable, remove, narrow the ceiling.
// The token-entry test pastes a canary and proves it leaves the browser only sealed to the broker key.
import { createHash } from "node:crypto";

import { canary, githubPAT } from "../mock/canary";
import { mockIssuer } from "../mock/issuer";
import { axe, confirmStepUp, expect, go, test } from "./fixtures";

const github = "con_bbbbbbbbbbbbbbbbbbbbbbbbbb";

/**
 * encodings lists the forms a leaked secret could take in a request, response or page: raw, base64 and base64url
 * (at each of the three byte alignments, so a secret embedded mid-blob is found too), hex, percent-encoded and
 * JSON-escaped. The comparison is case-insensitive, which also covers upper-case hex and percent escapes.
 */
function encodings(secret: string): string[] {
  const b = Buffer.from(secret, "utf8");
  const out = new Set<string>([secret, b.toString("hex"), [...b].map((x) => "%" + x.toString(16).padStart(2, "0")).join(""), encodeURIComponent(secret), JSON.stringify(secret).slice(1, -1)]);
  for (let shift = 0; shift < 3; shift++) {
    const padded = Buffer.concat([Buffer.alloc(shift), b]);
    for (const enc of ["base64", "base64url"] as const) {
      const s = padded.toString(enc).replace(/=+$/, "");
      // Drop the characters that depend on the padding bytes and on the bytes after the secret.
      out.add(s.slice(Math.ceil((shift * 4) / 3) + (shift ? 1 : 0), s.length - 4));
    }
  }
  return [...out].filter((f) => f.length >= 16);
}

for (const [reason, detail] of [
  ["broker_state_unknown", "kelso doesn't know this connection's app-use state yet; check whether its broker is connected"],
  ["app_not_verified", "the app behind this connection isn't known"],
  ["own_app_not_enabled", "reading a whole history through an app of your own isn't open here; whoever runs kelso can open it"],
] as const) {
  test(`whole histories show the API's reason: ${reason}`, async ({ signedIn: page }) => {
    await page.route(`**/v1/connections/${github}`, async (route) => {
      const response = await route.fetch();
      const connection = await response.json();
      await route.fulfill({ response, json: { ...connection, abilities: { history: { possible: true, permitted: false, reason, detail } } } });
    });
    await go(page, `/connections/${github}`);
    await expect(page.getByTestId("connection-history")).toHaveText(detail);
  });
}

test("the connection explains Socket Mode availability before a watch is tried", async ({ signedIn: page }) => {
  const detail = "Socket Mode events are not available in a broker pool yet; polling watches retain their documented gaps. No connection setting enables Socket Mode events here.";
  await page.route(`**/v1/connections/${github}`, async (route) => {
    const response = await route.fetch();
    const connection = await response.json();
    await route.fulfill({ response, json: { ...connection, abilities: { socket_mode_events: { possible: false, permitted: false, reason: "socket_mode_unavailable_in_pool", detail } } } });
  });
  await go(page, `/connections/${github}`);
  await expect(page.getByTestId("connection-socket-mode-events")).toHaveText(detail);
});

test("the connection names the service's rule about AI agents and the next step before a call is refused", async ({ signedIn: page }) => {
  const agents = {
    provider: "Demo", url: "https://demo.example/terms", from: "2027-02-01T00:00:00Z", in_force: false, way: "api", signed_in: false,
    api_only: [{ op: "demo.file.get", title: "Get a file" }], watches: ["demo.mail.received"], raw_requests: true,
    detail: "From 2027-02-01 on, Demo lets AI agents in only by its MCP servers.", next_step: "An admin has to sign in.",
  };
  await page.route(`**/v1/connections/${github}`, async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, json: { ...(await response.json()), abilities: { agents } } });
  });
  await go(page, `/connections/${github}`);
  const row = page.getByTestId("connection-agents");
  await expect(row).toContainText(agents.detail);
  await expect(row).toContainText("From then on agents can't use what kelso has only by the API: Get a file, the watch demo.mail.received, raw requests.");
  await expect(page.getByTestId("connection-agents-next")).toHaveText("The sign-in for agents is missing. An admin has to sign in.");
});

test("the new-connection form names the reach of a workspace with full access", async ({ signedIn: page }) => {
  await go(page, "/settings/permissions");
  await page.getByRole("radio", { name: /Full access/ }).click();
  await page.getByRole("button", { name: "Save with passkey" }).click();
  await confirmStepUp(page, "Change what agents may do");
  await expect(page.getByText(/^Saved as policy version/)).toBeVisible();
  await go(page, "/connections/new");
  await page.getByLabel("Service").selectOption("github");
  await expect(page.getByTestId("workspace-explainer")).toContainText(/How far Allowed reaches: Requests kelso doesn't recognise: .+; A service's own tools: Any version, reviewed or not; Sign-in codes, links and keys: Reach the agent, marked\./);
});

test("list and the new-connection form", async ({ signedIn: page }) => {
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Connections" }).click();
  const list = page.getByRole("list", { name: "Connections" });
  await expect(list).toContainText("work-github");
  await expect(list).toContainText("team-slack");
  await axe(page, "connections");
  await page.getByRole("link", { name: "New connection" }).click();
  await expect(page.getByLabel("Service")).toBeVisible();
  // The permission shortcut is explained with the connector's own ops, category by category, and who decides.
  await page.getByLabel("Service").selectOption("github");
  const explain = page.getByTestId("preset-explainer");
  // Without a choice the connection follows the workspace, and nothing is said about a shortcut.
  await expect(page.getByTestId("preset-as-workspace")).toContainText("what the workspace's permissions say");
  await expect(explain).toHaveCount(0);
  // What the workspace's permissions do now is said in place, with the service's own ops.
  const inherited = page.getByTestId("workspace-explainer");
  await expect(inherited).toContainText("The workspace's permissions now: Balanced");
  await expect(inherited).not.toContainText("How far Allowed reaches");
  await expect(inherited.getByTestId("preset-tier-write")).toContainText("Runs");
  await expect(inherited.getByTestId("preset-tier-outward")).toContainText("Comment on an issue or pull request");
  await expect(inherited.getByTestId("preset-tier-outward")).toContainText("Asks the owner");
  await page.getByLabel("Permission shortcut").selectOption("trusted-writes");
  await expect(explain).toContainText("under trusted-writes with github");
  await page.getByLabel("Permission shortcut").selectOption("approve-writes");
  await expect(explain.getByTestId("preset-tier-read")).toContainText("Runs");
  await expect(explain.getByTestId("preset-tier-read")).toContainText("Get a file at a ref"); // the first reads by id
  await expect(explain.getByTestId("preset-tier-write")).toContainText("Assign people to an issue or pull request");
  await expect(explain.getByTestId("preset-tier-write")).toContainText("Asks the owner");
  await expect(explain.getByTestId("preset-tier-outward")).toContainText("Comment on an issue or pull request");
  await expect(explain.getByTestId("preset-tier-outward")).toContainText("Asks the owner");
  await expect(explain.getByTestId("preset-tier-high_risk")).toContainText("Merge a pull request");
  await expect(explain.getByTestId("preset-tier-high_risk")).toContainText("Asks the owner, with a passkey");
  await expect(explain.getByTestId("preset-tier-high_risk")).toContainText("Approve a pull request");
  // The cross-repository search is explicit: no permission setting allows it, so it isn't listed among the reads that run.
  await expect(explain.getByTestId("preset-tier-explicit")).toContainText("Search the account's issues and pull requests");
  await expect(explain.getByTestId("preset-tier-explicit")).toContainText("Needs a rule");
  await expect(explain.getByTestId("preset-tier-read")).not.toContainText("Search the account's issues");
  await page.getByLabel("Permission shortcut").selectOption("reviewer-assisted");
  await expect(explain.getByTestId("preset-tier-outward")).toContainText("Asks a reviewer");
  await expect(explain.getByTestId("preset-tier-high_risk")).toContainText("never a reviewer agent");
  await page.getByLabel("Permission shortcut").selectOption("read-only");
  await expect(explain.getByTestId("preset-tier-outward")).toContainText("Refused");
  await page.getByLabel("Permission shortcut").selectOption("full-access");
  await expect(explain.getByTestId("preset-tier-high_risk")).toContainText("Runs");
  await expect(explain.getByTestId("preset-tier-explicit")).toContainText("Runs"); // full access alone reaches it
  await axe(page, "new connection");
  // Jira's ops read by their titles too (the connector's own, as the gateway's registry serves them), not their ids.
  await page.getByLabel("Service").selectOption("atlassian");
  await expect(explain).toContainText(/Assign an issue|Comment on an issue|Change an issue.s status/);
  await expect(explain).not.toContainText("atlassian.jira.issue.");
});

test("each connection says whether agents can use it, and what they may do in the service's own action names", async ({ signedIn: page }) => {
  await go(page, "/connections");
  await expect(page.getByTestId(`connection-${github}`)).toContainText("GitHub · octocat");
  const card = page.getByTestId(`connection-${github}`);
  await expect(card).toContainText("Agents can use it within its permissions.");
  // One state per card, what the broker lets it do, and the name agents use for it.
  await expect(card.getByTestId("connection-state")).toHaveText("Ready");
  await expect(card.getByTestId("connection-access")).toHaveText("Read and write");
  await expect(card.getByTestId("connection-ref")).toHaveText("github@work-github");
  await expect(page.getByTestId("connection-con_slackslackslackslackslacks")).toContainText("waiting for you to adopt it");
  await expect(page.getByTestId("connection-con_slackslackslackslackslacks").getByTestId("connection-state")).toHaveText("Pending");
  await expect(page.getByTestId("connection-con_gmailgmailgmailgmailgmailg")).toContainText("Disabled: agents can't use it.");
  // What needs the owner comes first; what is off comes last.
  await expect.poll(() => page.locator("[data-testid^=connection-con_]").evaluateAll((els) => els.map((e) => e.getAttribute("data-state")))).toEqual(["pending", "ready", "disabled"]);
  await expect(page.getByTestId("connections-need-you")).toHaveText("1 connection needs you.");
  await page.getByTestId(`connection-${github}`).click();
  const glance = page.getByTestId("at-a-glance");
  await expect(glance.getByTestId("state-line")).toHaveText("Agents can use it within its permissions.");
  await expect(glance.getByTestId("glance-access")).toContainText("Read and write");
  await expect(glance.getByTestId("glance-ref")).toHaveText("github@work-github");
  const may = page.getByTestId("agents-may-do");
  // The ceiling lets github.issue.* and github.pull.* through: a pull request merge is in, deleting a repository is not.
  await expect(may.getByTestId("may-high_risk").getByRole("list")).toContainText("Merge a pull request");
  await expect(may.getByTestId("may-high_risk").getByRole("list")).not.toContainText("Delete a repository");
  await expect(may.getByTestId("may-high_risk")).toContainText("1 more blocked by the ceiling.");
  await expect(page.getByLabel("Access")).toHaveValue("read_write");
  await expect(page.getByLabel("Access").locator("option:checked")).toHaveText("Read and write");
  await axe(page, "connection with what agents may do");
});

test("a read-only connection says writes are blocked and how to widen; a refused credential leads to reconnecting", async ({ signedIn: page }) => {
  await go(page, "/connections/new");
  await page.getByLabel("Service").selectOption("github");
  // A label in use is said at the field, before any passkey.
  await page.getByLabel("Label").fill("work-github");
  await expect(page.getByTestId("label-taken")).toHaveText("Another connection is labelled work-github. Pick another label, for example work-github-2.");
  await expect(page.getByLabel("Label")).toHaveAttribute("aria-invalid", "true");
  await expect(page.getByRole("button", { name: "Create connection" })).toBeDisabled();
  await page.getByLabel("Label").fill("work");
  await expect(page.getByText("Agents name the connection github@work")).toBeVisible();
  await page.getByRole("button", { name: "Create connection" }).click();
  await confirmStepUp(page, "Create a connection");
  const glance = page.getByTestId("at-a-glance");
  await expect(glance.getByTestId("connection-state")).toHaveText("No credential");
  await expect(glance.getByRole("link", { name: "Set up the credential" })).toHaveAttribute("href", "#credential");
  // The broker made it read only: say so, and no "Runs" beside writes it blocks. The command that widens it comes once there is
  // an account: run before, the broker would refuse the sign-in on this page.
  await expect(glance.getByTestId("glance-access")).toContainText("Read only");
  await expect(glance.getByTestId("glance-not-open")).toHaveText(
    "Closed for this connection: changes, file uploads, requests kelso doesn't recognise, the service's own tools.",
  );
  await expect(glance.getByTestId("glance-widen-later")).toHaveText("Connect the account first; then this page shows how to open it for changes.");
  await expect(page.getByTestId("ceiling-widen-later")).toBeVisible();
  await expect(page.getByText(/kelso-broker ceiling apply/)).toHaveCount(0);
  const may = page.getByTestId("agents-may-do");
  await expect(may.getByTestId("may-write").getByTestId("blocked-by-ceiling")).toBeVisible();
  await expect(may.getByTestId("may-write")).not.toContainText("Runs");
  await expect(may.getByTestId("may-write")).toContainText("None while the connection is read only");
  await axe(page, "a fresh read-only connection");
  const fresh = page.url().match(/con_\w+/)![0];
  await page.evaluate(async (id) => {
    await fetch("/__mock/connection", { method: "POST", body: JSON.stringify({ id, health: "ok", account_id: "7", account_label: "octocat" }) });
  }, fresh);
  await go(page, "/connections");
  await go(page, `/connections/${fresh}`);
  const widen = glance.getByTestId("glance-widen");
  await expect(widen).toContainText("To open them, run this on the computer where kelso's broker runs:");
  await expect(widen.locator("[data-command]")).toHaveText(`kelso-broker ceiling apply --connection ${fresh} --allow-changes`);
  const copy = (await widen.getByRole("button", { name: "Copy" }).boundingBox())!;
  expect(copy.width, "Copy stays on one line on a phone").toBeGreaterThan(copy.height);
  await expect(widen).toContainText("so that somebody who breaks into the gateway can't open it");
  await expect(page.getByTestId("ceiling-widen")).toContainText("This opens changes, file uploads, requests kelso doesn't recognise and the service's own tools.");
  await widen.getByText("More about this command").click();
  await expect(widen.getByText("docker compose exec broker /usr/local/bin/kelso")).toBeVisible();
  await axe(page, "how to open a connection");
  // Settings that allow no changes need nothing opened.
  await page.route("**/v1/admin/permissions*", async (r) => {
    const res = await r.fetch();
    const view = (await res.json()) as { services: { permissions: Record<string, string> }[] };
    for (const s of view.services) Object.assign(s.permissions, { write: "deny", outward: "deny", high_risk: "deny" });
    await r.fulfill({ response: res, json: view });
  });
  await go(page, "/connections");
  await go(page, `/connections/${fresh}`);
  await expect(glance.getByTestId("glance-not-open")).toHaveText("The permissions allow no changes, so nothing needs opening.");
  await expect(widen).toHaveCount(0);
  await page.unroute("**/v1/admin/permissions*");
  // Once it is open, nothing on the page speaks of opening.
  await page.evaluate(async (id) => {
    await fetch("/__mock/connection", { method: "POST", body: JSON.stringify({ id, health: "ok", opened: true }) });
  }, fresh);
  await go(page, "/connections");
  await go(page, `/connections/${fresh}`);
  await expect(glance.getByTestId("glance-access")).toContainText("Read and write");
  await expect(page.getByText(/ceiling apply|how to open it/)).toHaveCount(0);

  // The service refuses the stored credential: the state says reconnect, and the credential form is open.
  await go(page, `/connections/${github}`);
  await page.evaluate(async (id) => {
    await fetch("/__mock/connection", { method: "POST", body: JSON.stringify({ id, health: "failing", health_code: "account_probe_failed" }) });
  }, github);
  await go(page, "/connections");
  await go(page, `/connections/${github}`);
  await expect(glance.getByTestId("connection-state")).toHaveText("Credential refused");
  await expect(glance.getByRole("link", { name: "Reconnect" })).toHaveAttribute("href", "#credential");
  await expect(page.getByText("The service refused the stored credential. Sign in again, or paste a new token")).toBeVisible();
  await ownApp(page);
  await expect(page.getByTestId("setup-oauth_app")).toBeVisible();
  await go(page, "/connections");
  await expect(page.locator("[data-testid^=connection-con_]").first()).toHaveAttribute("data-state", "reconnect");
  await axe(page, "connections with one to reconnect");
});

test("a pasted token leaves the browser only sealed to the broker", async ({ signedIn: page, mockLog }) => {
  const token = githubPAT("e2e");
  const requests: string[] = [];
  page.on("request", (r) => requests.push(`${r.url()}\n${r.postData() ?? ""}\n${JSON.stringify(r.headers())}`));
  await go(page, `/connections/${github}`);
  await page.getByRole("button", { name: "Replace credential" }).click();
  // GitHub takes both: the token, one step, leads; the sign-in with an app of one's own is a click away.
  await expect(page.getByRole("heading", { name: "Paste a token", exact: true })).toBeVisible();
  await expect(page.getByTestId("oauth-wizard")).toBeHidden();
  await expect(page.getByText(/compromised gateway that protects nothing/)).toBeVisible();
  await step(page, 2);
  await expect(page.getByText(`kelso-broker credential set --connection ${github} --slot app --kind app --client-id CLIENT_ID`)).toBeVisible();
  // The slot comes from the connector's manifest: GitHub takes a token in one place, so there is nothing to choose.
  await expect(page.getByLabel("What the token is for")).toHaveCount(0);
  await expect(page.getByText(`kelso-broker credential set --connection ${github} --slot default`, { exact: true })).toBeVisible();
  await axe(page, "connection");

  await page.getByLabel("Token").fill(token);
  await page.getByRole("button", { name: "Seal and store with passkey" }).click();
  await confirmStepUp(page, /Rotate a credential|Store a credential/);
  await expect(page.getByText("Stored for octocat.")).toBeVisible();
  // Stored: the credential card folds back to the connected state, with Replace to open it again.
  await expect(page.getByTestId("credential-stored")).toContainText("Stored for octocat.");
  await expect(page.getByLabel("Token")).toHaveCount(0);
  await expect(page.getByTestId("setup-oauth_app")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Replace credential" })).toBeVisible();

  const { log, opened } = await mockLog();
  expect(opened).toContain(createHash("sha256").update(token).digest("base64url"));
  const put = log.find((e) => e.path === `/v1/admin/connections/${github}/credentials`);
  expect(put?.status).toBe(200);
  expect(JSON.parse(put!.requestBody)).toMatchObject({ slot: "default", broker: expect.stringMatching(/^brk_/) as unknown });

  // The plaintext is nowhere, raw or encoded: requests and responses (the log includes the step-up options, whose
  // summary the passkey dialog showed), the step-up summaries themselves, the DOM, storage and the URL.
  const { stepUps } = await mockLog();
  const leaks = [...log.flatMap((e) => [e.path, e.requestBody, e.responseBody]), ...stepUps.map((s) => s.summary), ...requests, await page.content(), page.url()];
  const storage = await page.evaluate(() => JSON.stringify({ l: { ...localStorage }, s: { ...sessionStorage }, c: document.cookie }));
  leaks.push(storage);
  for (const s of leaks) for (const form of encodings(token)) expect(s.toLowerCase()).not.toContain(form.toLowerCase());
  await page.getByRole("button", { name: "Replace credential" }).click();
  await expect(page.getByLabel("Token")).toHaveValue("");
});

test("a token typed for another server stays here, and the form shows the new one and asks again", async ({ signedIn: page, mockLog }) => {
  const token = githubPAT("moved");
  // The connection moved after the form showed where it goes.
  let moved = false;
  await page.route(`**/v1/admin/connections/${github}/seal-target?*`, async (route) => {
    const res = await route.fetch();
    const body = (await res.json()) as { destination: string[] };
    if (!moved) body.destination = body.destination.map((l) => l.replace("api.github.com", "old.example.org"));
    await route.fulfill({ response: res, json: body });
  });
  await go(page, `/connections/${github}`);
  await page.getByRole("button", { name: "Replace credential" }).click();
  await expect(page.getByTestId("sealed-for-default")).toContainText("https://old.example.org/");
  await page.getByLabel("Token").fill(token);
  moved = true;
  await page.getByRole("button", { name: "Seal and store with passkey" }).click();
  await expect(page.getByText(/so nothing was sent. Check the server shown now, then enter it again/)).toBeVisible();
  await expect(page.getByTestId("sealed-for-default")).toContainText("https://api.github.com/");
  await expect(page.getByTestId("sealed-for-default")).toContainText("For files it also sends it to: https://uploads.github.com/");
  await expect(page.getByLabel("Token")).toHaveValue("");
  expect((await mockLog()).log.some((e) => e.path.endsWith("/credentials"))).toBe(false);

  await page.getByLabel("Token").fill(token);
  await page.getByRole("button", { name: "Seal and store with passkey" }).click();
  await confirmStepUp(page, /Rotate a credential|Store a credential/);
  await expect(page.getByText("Stored for octocat.")).toBeVisible();
});

test("a token that took too long to store is confirmed once more, and not typed again", async ({ signedIn: page, mockLog, violations }) => {
  const token = githubPAT("late");
  let late = true;
  await page.route(`**/v1/admin/connections/${github}/credentials`, async (route) => {
    if (!late) return route.continue();
    late = false;
    await route.fulfill({ status: 502, contentType: "application/problem+json", body: JSON.stringify({ type: "about:blank", title: "broker_refused", status: 502, code: "broker_refused", refusal: "entry_ended" }) });
  });
  await go(page, `/connections/${github}`);
  await page.getByRole("button", { name: "Replace credential" }).click();
  await page.getByLabel("Token").fill(token);
  await page.getByRole("button", { name: "Seal and store with passkey" }).click();
  await confirmStepUp(page, /Rotate a credential|Store a credential/, undefined, /You don't have to type it again\./);
  await confirmStepUp(page, /Rotate a credential|Store a credential/);
  await expect(page.getByText("Stored for octocat.")).toBeVisible();
  expect((await mockLog()).opened).toContain(createHash("sha256").update(token).digest("base64url"));
  // A broker's refusal is a 502, which Chromium logs.
  expect(violations.splice(0)).toEqual(["console: Failed to load resource: the server responded with a status of 502 (Bad Gateway)"]);
});

test("a broker that isn't connected is said before a token is typed", async ({ signedIn: page, violations }) => {
  await page.route(`**/v1/admin/connections/${github}/seal-target?*`, (route) =>
    route.fulfill({ status: 503, contentType: "application/problem+json", body: JSON.stringify({ type: "about:blank", title: "broker_unavailable", status: 503, code: "broker_unavailable", detail: "The broker is offline." }) }),
  );
  await go(page, `/connections/${github}`);
  await page.getByRole("button", { name: "Replace credential" }).click();
  await expect(page.getByText("The broker is not connected right now.").last()).toBeVisible();
  await expect(page.getByLabel("Token")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Seal and store with passkey" })).toBeDisabled();
  expect(new Set(violations.splice(0))).toEqual(new Set(["console: Failed to load resource: the server responded with a status of 503 (Service Unavailable)"]));
});

test("the OAuth app's client id and secret leave the browser only sealed together; the token form never takes the app slot", async ({ signedIn: page, mockLog }) => {
  const secret = canary("appsecret");
  const requests: string[] = [];
  page.on("request", (r) => requests.push(`${r.url()}\n${r.postData() ?? ""}`));
  // With a second place for a token there is a choice; the slot of the sign-in's token endpoint is none.
  await page.route(`**/v1/connections/${github}`, async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, json: { ...((await response.json()) as object), credential_slots: ["app", "default", "mcp", "oauth"] } });
  });
  await go(page, `/connections/${github}`);
  await page.getByRole("button", { name: "Replace credential" }).click();
  // The token form offers the token slots only; a page tampered into sending the app slot refuses before sealing.
  await expect(page.getByLabel("What the token is for").locator("option")).toHaveText(["This connection's account (default)", "The service's MCP server (mcp)"]);
  await page.getByLabel("What the token is for").evaluate((el) => {
    const o = document.createElement("option");
    o.value = o.text = "app";
    el.appendChild(o);
  });
  await page.getByLabel("What the token is for").selectOption("app");
  await page.getByLabel("Token", { exact: true }).fill(secret);
  await page.getByRole("button", { name: "Seal and store with passkey" }).click();
  await expect(page.getByText("The OAuth app's secret goes in the OAuth app form, with its client id.")).toBeVisible();
  expect((await mockLog()).log.some((e) => e.path.endsWith("/credentials"))).toBe(false);

  // The OAuth app form, in the wizard's step 2: the trade-off in one line, the stricter host command next to it.
  await step(page, 2);
  const app = page.getByTestId("app-credential");
  await expect(app).toContainText("it never leaves that host, which is stricter");
  await app.getByLabel("Client ID").fill("Iv1.web");
  await app.getByLabel("Client secret").fill(secret);
  await axe(page, "OAuth app form");
  await app.getByRole("button", { name: "Store the OAuth app with passkey" }).click();
  await confirmStepUp(page, "Set the OAuth app");
  await expect(app).toContainText("The broker stored the OAuth app (client ID Iv1.web)");
  await expect(app).toContainText("The sign-in uses the OAuth app with client ID Iv1.web");

  const { log, opened, stepUps } = await mockLog();
  expect(opened).toContain(createHash("sha256").update(secret).digest("base64url"));
  const put = log.find((e) => e.path === `/v1/admin/connections/${github}/credentials`);
  expect(JSON.parse(put!.requestBody)).toMatchObject({ slot: "app", op: "put" });
  const leaks = [...log.flatMap((e) => [e.path, e.requestBody, e.responseBody]), ...stepUps.map((x) => x.summary), ...requests, await page.content(), page.url()];
  for (const x of leaks) for (const form of encodings(secret)) expect(x.toLowerCase()).not.toContain(form.toLowerCase());
});

test("a connected account leads: connected as, checked when, health; Check now probes; the guide folds under Replace", async ({ signedIn: page, mockLog }) => {
  await go(page, `/connections/${github}`);
  const line = page.getByTestId("health-line");
  await expect(line).toContainText("connected as octocat");
  await expect(line).toContainText("checked 2 h ago");
  await expect(line).toContainText("ok");
  await expect(page.getByTestId("setup-oauth_app")).toHaveCount(0);
  // A check the broker is slow to answer says what it waits for, and that a silent broker is reported offline.
  let release = () => {};
  const held = new Promise<void>((r) => (release = r));
  await page.route(`**/v1/admin/connections/${github}/check`, async (route) => {
    await held;
    await route.continue();
  });
  await page.getByRole("button", { name: "Check now" }).click();
  await expect(page.getByTestId("check-slow")).toContainText("A broker that doesn't answer within 25 seconds is reported offline.", { timeout: 6000 });
  release();
  await expect(line).toContainText("checked just now");
  await expect(page.getByTestId("check-slow")).toHaveCount(0);
  await page.unroute(`**/v1/admin/connections/${github}/check`);
  // Its calls and changes are one link away: the Audit page filtered to this connection.
  await expect(page.getByTestId("connection-activity")).toHaveAttribute("href", `/audit?connection=${github}`);
  const { log } = await mockLog();
  expect(log.some((e) => e.method === "POST" && e.path === `/v1/admin/connections/${github}/check`)).toBe(true);
  await page.getByRole("button", { name: "Replace credential" }).click();
  await ownApp(page);
  await expect(page.getByTestId("setup-oauth_app")).toBeVisible();
  await axe(page, "connection health");

  // A connection without a credential says what "unknown" means and shows the guide at once.
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Connections" }).click();
  await page.getByRole("link", { name: "New connection" }).click();
  await page.getByLabel("Service").selectOption("github");
  await page.getByLabel("Label").fill("fresh");
  await page.getByRole("button", { name: "Create connection" }).click();
  await confirmStepUp(page, "Create a connection");
  await expect(page.getByTestId("health-line")).toContainText("not checked yet");
  await expect(page.getByText("Not checked yet.")).toBeVisible();
  await ownApp(page);
  await expect(page.getByTestId("setup-oauth_app")).toBeVisible();
  // Check now stays (a credential set on the broker host is only seen after one) and says why it would fail now.
  await expect(page.getByRole("button", { name: "Check now" })).toHaveAccessibleDescription(/No credential yet, so a check would fail/);
  await page.getByRole("button", { name: "Check now" }).click();
  await expect(page.getByTestId("health-line")).toContainText("failed");
  await expect(page.getByText("no credential is stored in the slot yet")).toBeVisible();
  // Once checked, the result explains itself: the hint goes.
  await expect(page.getByTestId("check-before-credential")).toHaveCount(0);
});

test("Check now waits as long as the gateway's check timeout and a margin, then says the gateway didn't answer", async ({ signedIn: page }) => {
  await page.clock.install();
  // The gateway's --check-timeout, from the workspace settings: 2 s here, so the page waits 17 s, well short of the
  // fixed 40 s it once waited.
  await page.route("**/v1/admin/workspace-settings", (route) => route.fulfill({ json: { shared_person_accounts: false, check_timeout_ms: 2000 } }));
  await page.route(`**/v1/admin/connections/${github}/check`, () => {}); // a gateway that never answers
  // The page reads the timeout when it opens: Check now waits on it once the settings have come.
  const settings = page.waitForResponse("**/v1/admin/workspace-settings");
  await go(page, `/connections/${github}`);
  await settings;
  await page.getByRole("button", { name: "Check now" }).click();
  await page.clock.runFor(5_000);
  await expect(page.getByTestId("check-slow")).toContainText("within 2 seconds");
  await page.clock.runFor(11_500);
  await expect(page.getByText("The gateway didn't answer the check.")).toHaveCount(0);
  await page.clock.runFor(1_000);
  await expect(page.getByText("The gateway didn't answer the check.")).toBeVisible();
});

test("OAuth start names the service host before leaving", async ({ signedIn: page }) => {
  await go(page, `/connections/${github}`);
  await page.getByRole("button", { name: "Replace credential" }).click();
  // The callback URL the OAuth app must register is this gateway's configured origin (discovery's issuer), not the
  // name this page was opened by, shown before the sign-in starts.
  await step(page, 1);
  await expect(page.getByText(`${mockIssuer}/oauth/callback`)).toBeVisible();
  await expect(page.getByText(`${new URL(page.url()).origin}/oauth/callback`)).toHaveCount(0);
  await step(page, 3);
  await page.getByRole("button", { name: "Sign in again" }).click();
  await confirmStepUp(page, "Connect an account with OAuth");
  await expect(page.getByRole("button", { name: "Continue to github.example" })).toBeVisible();
  // What the sign-in asks for, whatever the connection's ceiling, and that kelso goes on limiting the connection.
  await expect(page.getByTestId("sign-in-asks")).toHaveText(
    "It asks for: repo, read:org. Whatever it grants, kelso still limits this connection to its ceiling and your permission settings.",
  );
});

/** ownApp opens the sign-in with an OAuth app of one's own, where the token leads. */
async function ownApp(page: import("@playwright/test").Page) {
  await expect(page.getByTestId("oauth-wizard")).toBeAttached();
  const way = page.getByTestId("sign-in-way");
  if ((await way.count()) && (await way.getAttribute("open")) === null) await way.locator("summary").first().click();
  await expect(page.getByTestId("oauth-wizard")).toBeVisible();
}

/** step opens the setup wizard's step n (an accordion: opening one closes the others). */
async function step(page: import("@playwright/test").Page, n: 1 | 2 | 3) {
  await ownApp(page);
  const b = page.getByTestId("oauth-wizard").getByRole("button", { name: new RegExp(`^Step ${n}:`) });
  if ((await b.getAttribute("aria-expanded")) !== "true") await b.click();
  await expect(b).toHaveAttribute("aria-expanded", "true");
}

// The service's page, played by a route: it answers the authorize URL with a redirect to this gateway's callback (the
// mock's stands in for the gateway's; see conformance), which goes on to /oauth-done.
async function serviceAnswers(page: import("@playwright/test").Page, done: string) {
  await page.context().route("https://github.example/**", (r) => r.fulfill({ status: 303, headers: { Location: new URL(done, page.url()).href } }));
}

for (const way of ["same tab", "closed first tab", "popup"] as const) {
  test(`pairing stays available after provider sign-in: ${way}`, async ({ signedIn: page }) => {
    await page.context().route((u) => u.pathname === "/v1/me/devices", (r) => r.fulfill({ json: { items: [] } }));
    await go(page, `/connections/${github}?for_agent=1`);
    await page.getByRole("button", { name: "Replace credential" }).click();
    await step(page, 3);
    let release = () => {};
    if (way === "closed first tab") {
      const callback = new URL(`/oauth/callback?connection=${github}&result=connected`, page.url()).href;
      const held = new Promise<void>((done) => { release = done; });
      await page.context().route("https://github.example/**", async (r) => {
        await held;
        await r.fulfill({ status: 303, headers: { Location: callback } });
      });
    } else await serviceAnswers(page, `/oauth/callback?connection=${github}&result=connected`);
    try {
      await page.getByRole("button", { name: "Sign in again" }).click();
      await confirmStepUp(page, "Connect an account with OAuth");
      if (way === "same tab") {
        await page.getByRole("button", { name: "Use this tab instead" }).click();
        await page.waitForURL(`**/connections/${github}?oauth=connected`);
        await expect(page.getByTestId("first-agent-command")).toBeVisible();
      } else {
        const opened = page.waitForEvent("popup");
        await page.getByRole("button", { name: "Continue to github.example" }).click();
        const popup = await opened;
        if (way === "closed first tab") {
          await page.close();
          release();
          await popup.waitForURL(`**/connections/${github}?oauth=connected`);
          await expect(popup.getByTestId("first-agent-command")).toBeVisible();
        } else {
          await expect(page.getByTestId("oauth-outcome")).toContainText("Account connected");
          await expect.poll(() => popup.isClosed()).toBe(true);
          await expect(page.getByTestId("first-agent-command")).toBeVisible();
        }
      }
    } finally { release(); }
  });
}

test("OAuth in a new window: the result window tells this tab and closes; the page shows the result", async ({ signedIn: page }) => {
  await go(page, `/connections/${github}`);
  await page.getByRole("button", { name: "Replace credential" }).click();
  await step(page, 3);
  await serviceAnswers(page, `/oauth/callback?connection=${github}&result=connected`);
  await page.getByRole("button", { name: "Sign in again" }).click();
  await confirmStepUp(page, "Connect an account with OAuth");
  const popup = page.waitForEvent("popup");
  await page.getByRole("button", { name: "Continue to github.example" }).click();
  const w = await popup;
  await expect(page.getByTestId("oauth-outcome")).toContainText("Account connected");
  await expect.poll(() => w.isClosed()).toBe(true);
  await expect(page.getByTestId("oauth-waiting")).toHaveCount(0);
  expect(page.url()).toContain(`/connections/${github}`);
});

test("OAuth in this tab: the result comes back to the connection's page; a denial offers Try again", async ({ signedIn: page }) => {
  await go(page, `/connections/${github}`);
  await page.getByRole("button", { name: "Replace credential" }).click();
  await step(page, 3);
  await serviceAnswers(page, `/oauth/callback?connection=${github}&result=denied`);
  await page.getByRole("button", { name: "Sign in again" }).click();
  await confirmStepUp(page, "Connect an account with OAuth");
  await page.getByRole("button", { name: "Use this tab instead" }).click();
  await page.waitForURL(`**/connections/${github}?oauth=denied`);
  const banner = page.getByTestId("oauth-outcome");
  await expect(banner).toContainText("Sign-in not allowed");
  await banner.getByRole("button", { name: "Try again" }).click();
  await confirmStepUp(page, "Connect an account with OAuth");
  await expect(page.getByRole("button", { name: "Continue to github.example" })).toBeVisible();
  await expect(banner).toHaveCount(0);
});

test("OAuth in this tab: a connected result shows once the connection was checked since the sign-in began", async ({ signedIn: page }) => {
  await go(page, `/connections/${github}`);
  await page.getByRole("button", { name: "Replace credential" }).click();
  await step(page, 3);
  await serviceAnswers(page, `/oauth/callback?connection=${github}&result=connected`);
  await page.getByRole("button", { name: "Sign in again" }).click();
  await confirmStepUp(page, "Connect an account with OAuth");
  await page.getByRole("button", { name: "Use this tab instead" }).click();
  await page.waitForURL(`**/connections/${github}?oauth=connected`);
  await expect(page.getByTestId("oauth-outcome")).toContainText("Account connected as octocat");
});

test("OAuth in a new window that never reports back: the page learns the result from the gateway's record of the sign-in", async ({ signedIn: page, mockLog }) => {
  await go(page, `/connections/${github}`);
  await page.getByRole("button", { name: "Replace credential" }).click();
  await step(page, 3);
  // The service shows its own page and the window never comes back to this gateway's result page.
  await page.context().route("https://github.example/**", (r) => r.fulfill({ status: 200, contentType: "text/html", body: "<title>Sign in</title>" }));
  await page.getByRole("button", { name: "Sign in again" }).click();
  await confirmStepUp(page, "Connect an account with OAuth");
  const popup = page.waitForEvent("popup");
  await page.getByRole("button", { name: "Continue to github.example" }).click();
  await popup;
  await expect(page.getByTestId("oauth-waiting")).toBeVisible();
  // The service's answer reaches the gateway by another way (a browser on another device, a window that lost this tab).
  await page.request.get(`/oauth/callback?connection=${github}&result=denied&reason=redirect_uri_mismatch`, { maxRedirects: 0 });
  const banner = page.getByTestId("oauth-outcome");
  await expect(banner).toContainText("The service stopped the sign-in");
  await expect(page.getByTestId("oauth-waiting")).toHaveCount(0);
  await expect(page.getByTestId("wizard-create").getByTestId("trouble-redirect_uri_mismatch")).toBeVisible();
  const { log } = await mockLog();
  expect(log.some((e) => e.method === "GET" && /\/v1\/admin\/connections\/con_\w+\/oauth\/oaf_[\w-]{22}$/.test(e.path))).toBe(true);
});

test("a link that says connected, without a sign-in this tab started, claims nothing", async ({ signedIn: page }) => {
  await go(page, `/connections/${github}?oauth=connected`);
  await expect(page.getByRole("heading", { name: "work-github" })).toBeVisible();
  await expect(page.getByTestId("oauth-outcome")).toHaveCount(0);
  await go(page, `/oauth-done?connection=${github}&result=connected`);
  await page.waitForURL(`**/connections/${github}?oauth=connected`);
  await expect(page.getByRole("heading", { name: "work-github" })).toBeVisible();
  await expect(page.getByTestId("oauth-outcome")).toHaveCount(0);
  await go(page, "/oauth-done?result=connected");
  await expect(page.getByTestId("oauth-done")).toContainText("The service sent you back");
  await expect(page.getByTestId("oauth-done")).not.toContainText("Account connected");
});

test("a refusal names the reason and the host command; a callback with no connection shows the result in place", async ({ signedIn: page }) => {
  await go(page, `/oauth-done?connection=${github}&result=refused&reason=account_pinned_elsewhere`);
  await page.waitForURL(`**/connections/${github}?oauth=refused&reason=account_pinned_elsewhere`);
  const banner = page.getByTestId("oauth-outcome");
  await expect(banner).toContainText("already connected on another connection");
  await expect(banner.getByText(`kelso-broker connection set ${github} --allow-shared-account=true`)).toBeVisible();
  await axe(page, "a refused sign-in");

  await go(page, "/oauth-done?result=error&reason=oauth_state_unknown");
  const done = page.getByTestId("oauth-done");
  await expect(done).toContainText("Sign-in did not complete");
  await expect(done).toContainText("older than 10 minutes");
  await expect(done.getByRole("link", { name: "Try again from Connections" })).toBeVisible();
  // Only known codes are explained; nothing from the address is shown as text.
  await axe(page, "the sign-in result page");
  await go(page, "/oauth-done?result=error&reason=%3Cb%3Ex%3C%2Fb%3E");
  await expect(page.getByTestId("oauth-done")).toContainText("The gateway could not finish the sign-in.");
  await expect(page.getByTestId("oauth-done")).not.toContainText("<b>");
});

test("a connection shows its connector's setup guide: links, this gateway's callback URL, the scopes, the commands", async ({ signedIn: page }) => {
  await go(page, "/connections/con_slackslackslackslackslacks");
  const origin = mockIssuer;
  // The credential card shows once the connection created at the broker is adopted.
  await page.getByLabel("Permission shortcut").selectOption("approve-writes");
  await expect(page.getByTestId("preset-tier-outward")).toContainText("slack.dm.message.post");
  await page.getByRole("button", { name: "Adopt with passkey" }).click();
  await confirmStepUp(page, "Adopt a connection created at the broker");
  await ownApp(page);
  await expect(page.getByTestId("oauth-wizard").getByRole("radio", { name: "As a bot: sign in with your own Slack app" })).toBeChecked();
  const oauth = page.getByTestId("setup-oauth_app");
  await expect(oauth.getByRole("link", { name: /api\.slack\.com\/apps/ })).toHaveAttribute("href", "https://api.slack.com/apps");
  await expect(oauth.getByRole("link", { name: /api\.slack\.com\/apps/ })).toHaveAttribute("rel", "noopener noreferrer");
  await expect(oauth.getByText(`${origin}/oauth/callback`)).toBeVisible();
  // Each value has a copy button.
  await expect(oauth.getByRole("button", { name: /copy/i }).first()).toBeVisible();
  await expect(oauth.getByText("channels:read groups:read channels:history groups:history chat:write")).toBeVisible();
  await step(page, 2);
  await expect(oauth.getByText("kelso-broker credential set --connection con_slackslackslackslackslacks --slot app --kind app --client-id CLIENT_ID")).toBeVisible();
  await step(page, 3);
  await expect(oauth).toContainText("When it worked:");
  // The token path, folded under the wizard: which token, where it is, and the broker host's command for it; the
  // scopes come along too.
  const token = page.getByTestId("setup-token");
  await expect(token).toContainText("xoxb-");
  await expect(token.getByText("channels:read groups:read channels:history groups:history chat:write")).toBeVisible();
  await expect(token.getByText("kelso-broker credential set --connection con_slackslackslackslackslacks --slot default")).toBeVisible();
  await axe(page, "setup guide");

  // GitHub asks for the gateway's address as the homepage too, and its token path is a personal access token.
  await go(page, `/connections/${github}`);
  await page.getByRole("button", { name: "Replace credential" }).click();
  await step(page, 1);
  await expect(page.getByTestId("setup-oauth_app").getByText(origin, { exact: true })).toBeVisible();
  await expect(page.getByTestId("setup-pat").getByRole("link", { name: /personal-access-tokens/ })).toBeVisible();
});

test("the setup wizard walks a fresh connection through: create the app, give the broker its client, test the sign-in", async ({ signedIn: page, mockLog }) => {
  await go(page, "/connections");
  await page.getByRole("link", { name: "New connection" }).click();
  await page.getByLabel("Service").selectOption("github");
  await page.getByLabel("Label").fill("fresh");
  await page.getByRole("button", { name: "Create connection" }).click();
  await confirmStepUp(page, "Create a connection");
  const wizard = page.getByTestId("oauth-wizard");
  await ownApp(page);
  await expect(wizard.getByRole("heading", { name: "Set up sign-in with GitHub" })).toBeVisible();

  // Step 1 opens first: the console page, this gateway's exact callback URL with a copy button, the scopes.
  const create = page.getByTestId("wizard-create");
  await expect(create).toHaveAttribute("data-state", "current");
  await expect(create.getByRole("link", { name: /github\.com\/settings\/applications\/new/ })).toHaveAttribute("href", "https://github.com/settings/applications/new");
  await expect(create.getByText(`${mockIssuer}/oauth/callback`)).toBeVisible();
  await expect(create.getByRole("button", { name: /copy/i }).first()).toBeVisible();
  await axe(page, "setup wizard, step 1");
  await create.getByRole("button", { name: "I've created the app: continue" }).click();
  await expect(create).toHaveAttribute("data-state", "done");

  // Step 2: the client ID and secret, sealed to the broker; the secret is never shown again.
  const app = page.getByTestId("wizard-app");
  await expect(app).toHaveAttribute("data-state", "current");
  await app.getByLabel("Client ID").fill("Iv1.fresh");
  await app.getByLabel("Client secret").fill(canary("wizardsecret"));
  await app.getByRole("button", { name: "Store the OAuth app with passkey" }).click();
  await confirmStepUp(page, "Set the OAuth app");
  await expect(app).toHaveAttribute("data-state", "done");
  await expect(app).toContainText("The broker holds client ID Iv1.fresh");
  await expect(app.getByLabel("Client secret")).toHaveValue("");
  await app.getByRole("button", { name: "Continue to the sign-in" }).click();

  // Step 3 runs the round trip. The service says the redirect URL is not registered: the wizard goes back to step 1
  // and says what to fix there.
  const test3 = page.getByTestId("wizard-test");
  const id = new URL(page.url()).pathname.split("/").pop()!;
  await serviceAnswers(page, `/oauth/callback?connection=${id}&result=denied&reason=redirect_uri_mismatch`);
  await test3.getByRole("button", { name: "Test the sign-in" }).click();
  await confirmStepUp(page, "Connect an account with OAuth");
  await page.getByRole("button", { name: "Use this tab instead" }).click();
  await page.waitForURL(/oauth=denied&reason=redirect_uri_mismatch/);
  await expect(page.getByTestId("oauth-outcome")).toContainText("The service stopped the sign-in");
  await expect(create).toHaveAttribute("data-state", "done");
  await expect(create.getByRole("button", { name: /^Step 1:/ })).toHaveAttribute("aria-expanded", "true");
  const card = create.getByTestId("trouble-redirect_uri_mismatch");
  await expect(card).toContainText("Redirect URI is not this gateway's callback URL");
  await axe(page, "setup wizard, a redirect mismatch");

  // Signed in again, the broker's code exchange says the client secret is wrong: step 2.
  await serviceAnswers(page, `/oauth/callback?connection=${id}&result=refused&reason=oauth_client_rejected`);
  await step(page, 3);
  await test3.getByRole("button", { name: "Test the sign-in" }).click();
  await confirmStepUp(page, "Connect an account with OAuth");
  await page.getByRole("button", { name: "Use this tab instead" }).click();
  await page.waitForURL(/oauth=refused&reason=oauth_client_rejected/);
  await expect(page.getByTestId("wizard-app").getByRole("button", { name: /^Step 2:/ })).toHaveAttribute("aria-expanded", "true");
  await expect(page.getByTestId("wizard-app").getByTestId("trouble-oauth_client_rejected")).toContainText("client secret");

  // Every way it can go wrong at this service, under one fold.
  const all = page.getByTestId("wizard-troubleshooting");
  await all.locator("summary").click();
  for (const code of ["redirect_uri_mismatch", "oauth_redirect_mismatch", "no_return", "oauth_client_rejected", "access_denied", "scopes_missing"]) await expect(all.getByTestId(`trouble-${code}`)).toBeVisible();
  const { log } = await mockLog();
  expect(log.find((e) => e.path.endsWith("/oauth") && e.method === "POST")?.requestBody).toContain('"variant":"oauth_app"');
});

test("the wizard waits with a hint for a service that shows its own error page; fewer scopes granted is a warning", async ({ signedIn: page }) => {
  await go(page, `/connections/${github}`);
  await page.getByRole("button", { name: "Replace credential" }).click();
  await step(page, 3);
  await page.context().route("https://github.example/**", (r) => r.fulfill({ status: 200, contentType: "text/html", body: "<title>Error</title><p>The redirect_uri is not associated with this application.</p>" }));
  await page.getByRole("button", { name: "Sign in again" }).click();
  await confirmStepUp(page, "Connect an account with OAuth");
  const popup = page.waitForEvent("popup");
  await page.getByRole("button", { name: "Continue to github.example" }).click();
  const w = await popup;
  await expect(page.getByTestId("oauth-waiting")).toBeVisible();
  await expect(page.getByTestId("wizard-no-return")).toContainText("If GitHub shows an error page");
  await axe(page, "setup wizard, waiting");
  await w.close();
  await page.getByRole("button", { name: "Stop waiting" }).click();

  await page.context().unroute("https://github.example/**");
  await serviceAnswers(page, `/oauth/callback?connection=${github}&result=connected&reason=scopes_missing`);
  await page.getByRole("button", { name: "Sign in again" }).click();
  await confirmStepUp(page, "Connect an account with OAuth");
  await page.getByRole("button", { name: "Use this tab instead" }).click();
  await page.waitForURL(/oauth=connected&reason=scopes_missing/);
  const banner = page.getByTestId("oauth-outcome");
  await expect(banner).toContainText("Account connected, with fewer permissions than needed");
  await expect(page.getByTestId("wizard-create").getByTestId("trouble-scopes_missing")).toBeVisible();
});

test("a service with several kinds of sign-in: the wizard asks which, and the sign-in starts that one", async ({ signedIn: page, mockLog }) => {
  await go(page, "/connections/con_slackslackslackslackslacks");
  await page.getByLabel("Permission shortcut").selectOption("approve-writes");
  await page.getByRole("button", { name: "Adopt with passkey" }).click();
  await confirmStepUp(page, "Adopt a connection created at the broker");
  const wizard = page.getByTestId("oauth-wizard");
  await ownApp(page);
  await wizard.getByText("As you, read only: sign in as yourself (a user token)").click();
  await expect(wizard.getByRole("radio", { name: "As you, read only: sign in as yourself (a user token)" })).toBeChecked();
  await expect(page.getByTestId("setup-oauth_user_read")).toBeVisible();
  await expect(page.getByTestId("setup-oauth_user_read")).toContainText("User Token Scopes");
  await axe(page, "setup wizard, variant choice");
  await step(page, 3);
  await page.getByRole("button", { name: "Test the sign-in" }).click();
  await confirmStepUp(page, "Connect an account with OAuth");
  await expect(page.getByRole("button", { name: "Continue to github.example" })).toBeVisible();
  const { log } = await mockLog();
  expect(log.find((e) => e.path.endsWith("/oauth") && e.method === "POST")?.requestBody).toContain('"variant":"oauth_user_read"');
});

test("signing in again keeps the kind the connection has, and another kind is a choice the page names", async ({ signedIn: page, mockLog }) => {
  await go(page, "/connections");
  await page.evaluate(async (id) => {
    await fetch("/__mock/connection", { method: "POST", body: JSON.stringify({ id, health: "ok", connector: "linear", access: "read", app_client_id: "lin.mock", credentials: [{ slot: "default", kind: "oauth2", variant: "oauth_app_read" }] }) });
  }, github);
  await go(page, `/connections/${github}`);
  await page.getByRole("button", { name: "Replace credential" }).click();
  const readOnly = page.getByRole("radio", { name: /read only/ });
  await expect(readOnly).toBeChecked();
  await expect(page.getByTestId("oauth-wizard").locator("label", { has: readOnly })).toContainText("In use now");
  await step(page, 3);
  await page.getByRole("button", { name: "Sign in again" }).click();
  await confirmStepUp(page, "Connect an account with OAuth");
  const asks = page.getByTestId("sign-in-asks");
  await expect(asks).toContainText("read only, the one this connection has now.");
  await expect(asks).not.toContainText("more than was granted");
  await expect(asks).toContainText("kelso lets this connection only read, until its broker's operator allows more.");

  await page.getByRole("radio", { name: "Sign in with your own Linear OAuth application", exact: true }).check({ force: true });
  await step(page, 3);
  await page.getByRole("button", { name: "Sign in again" }).click();
  await confirmStepUp(page, "Connect an account with OAuth");
  await expect(asks).toContainText("this changes the kind; until now it is");
  await expect(asks).toContainText("That is more than was granted last time.");
  const { log } = await mockLog();
  const asked = log.filter((e) => e.path.endsWith("/oauth") && e.method === "POST").map((e) => (JSON.parse(e.requestBody ?? "{}") as { variant?: string }).variant);
  expect(asked).toEqual(["oauth_app_read", "oauth_app"]);
});

test("when the kind of the present sign-in isn't known, signing in again waits for a choice", async ({ signedIn: page, mockLog }) => {
  const inbox = "con_gmailgmailgmailgmailgmailg";
  await go(page, "/connections");
  await page.evaluate(async (id) => {
    await fetch("/__mock/connection", { method: "POST", body: JSON.stringify({ id, health: "ok", status: "active", account_id: "1", account_label: "alex", app_client_id: "goog.mock", credentials: [{ slot: "default", kind: "oauth2" }] }) });
  }, inbox);
  await go(page, `/connections/${inbox}`);
  const card = page.getByTestId("connection-refresh");
  await card.getByRole("button", { name: "Update with passkey" }).click();
  await confirmStepUp(page, "Update a connection to its connector's defaults");
  await card.getByRole("button", { name: "Sign in again" }).click();
  await expect(page.getByTestId("kind-unknown")).toContainText("Choose the one to sign in with");
  const wizard = page.getByTestId("oauth-wizard");
  for (const r of await wizard.getByRole("radio").all()) await expect(r).not.toBeChecked();
  await step(page, 3);
  const start = page.getByTestId("wizard-test").getByRole("button", { name: /^(Sign in again|Test the sign-in)$/ });
  await expect(start).toBeDisabled();
  await axe(page, "setup wizard, unknown kind");
  // Hide ends the choice, and the button that opened the card opens it again.
  await page.getByRole("button", { name: "Hide", exact: true }).click();
  await expect(wizard).toHaveCount(0);
  await card.getByRole("button", { name: "Sign in again" }).click();
  await step(page, 3);
  await expect(start).toBeDisabled();
  await wizard.getByRole("radio").nth(1).check({ force: true });
  await expect(start).toBeEnabled();
  const { log } = await mockLog();
  expect(log.filter((e) => e.path.endsWith("/oauth") && e.method === "POST")).toEqual([]);
});

test("rename a connection with a passkey; the old label stays reserved", async ({ signedIn: page, mockLog }) => {
  await go(page, "/connections/work-github");
  const field = page.getByLabel("Label", { exact: true });
  const button = page.getByRole("button", { name: "Rename with passkey" });
  await expect(button).toBeDisabled();
  await field.fill("Bad Label");
  await expect(button).toBeDisabled();
  await field.fill("gh-work");
  // What a rename does to policies, tokens and the old label, before the passkey.
  await expect(page.getByTestId("rename-effects")).toContainText("stays reserved");
  await axe(page, "rename");
  await button.click();
  await confirmStepUp(page, "Rename a connection");
  await expect(page.getByRole("heading", { level: 1, name: "gh-work" })).toBeVisible();
  await expect(page).toHaveURL(new RegExp(`/connections/${github}$`));
  const { stepUps } = await mockLog();
  expect(stepUps.at(-1)?.summary).toContain("From: work-github");
  expect(stepUps.at(-1)?.summary).toContain("To: gh-work");
  // Another connection can't take the retired label.
  await go(page, "/connections/con_gmailgmailgmailgmailgmailg");
  await page.getByLabel("Label", { exact: true }).fill("work-github");
  await page.getByRole("button", { name: "Rename with passkey" }).click();
  await confirmStepUp(page, "Rename a connection");
  await expect(page.getByText(/stays reserved; choose another/)).toBeVisible();
});

test("narrow the ceiling; widening is only a command", async ({ signedIn: page, mockLog }) => {
  await go(page, `/connections/${github}`);
  await page.getByRole("button", { name: "Replace credential" }).click();
  await expect(page.getByText(`kelso-broker ceiling apply --connection ${github} --allow-changes`)).toBeVisible();
  await page.getByRole("checkbox", { name: "github.pull.*" }).uncheck();
  await page.getByLabel("burst").fill("5");
  await page.getByRole("button", { name: "Narrow ceiling" }).click();
  await expect(page.getByRole("checkbox", { name: "github.pull.*" })).toHaveCount(0);
  const { log } = await mockLog();
  const narrow = log.find((e) => e.method === "POST" && e.path.endsWith("/ceiling"));
  expect(narrow?.status).toBe(200);
  expect(JSON.parse(narrow!.requestBody)).toMatchObject({ ops: ["github.issue.*"], rate: { burst: 5 } });
});

test("disable shows the local re-enable command; remove needs step-up", async ({ signedIn: page }) => {
  await go(page, `/connections/${github}`);
  await page.getByRole("button", { name: "Replace credential" }).click();
  await page.getByRole("button", { name: "Disable" }).click();
  const dialog = page.getByRole("dialog", { name: "Disable work-github?" });
  await expect(dialog).toBeVisible();
  await axe(page, "disable dialog");
  await dialog.getByRole("button", { name: "Disable" }).click();
  await expect(page.getByText("To re-enable, run on the broker host:")).toBeVisible();
  await expect(page.getByText(`kelso-broker connection enable ${github}`)).toBeVisible();

  await page.getByRole("button", { name: "Remove with passkey" }).click();
  await confirmStepUp(page, "Remove a connection");
  await expect(page.getByText("The connection is removed from the gateway")).toBeVisible();
  await expect(page.getByText(`kelso-broker connection delete --connection ${github}`)).toBeVisible();

  // The removed connection's page still says its account stays pinned until the host deletes it, with the command.
  await go(page, `/connections/${github}`);
  await expect(page.getByText("its service account stays pinned to it")).toBeVisible();
  await expect(page.getByText(`kelso-broker connection delete --connection ${github}`)).toBeVisible();
  await expect(page.getByRole("button", { name: "Remove with passkey" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Disable" })).toHaveCount(0);
});

test("disabling says how many drafts wait; removing names the one that is left", async ({ signedIn: page }) => {
  await go(page, "/connections");
  await page.evaluate(async (id) => {
    await fetch("/__mock/connection", { method: "POST", body: JSON.stringify({ id, health: "ok", drafts: { waiting: 3, first_posts_at: "2031-03-04T05:06:07Z" } }) });
  }, github);
  await go(page, `/connections/${github}`);
  await page.getByRole("button", { name: "Disable" }).click();
  const dialog = page.getByRole("dialog", { name: "Disable work-github?" });
  await expect(dialog.getByTestId("drafts-waiting")).toContainText("3 drafts kelso made with it wait at the service");
  await expect(dialog.getByTestId("drafts-waiting")).toContainText("2031");
  await dialog.getByRole("button", { name: "Disable" }).click();
  await expect(page.getByTestId("drafts-waiting")).toContainText("enable it again before that");
  await page.getByRole("button", { name: "Remove with passkey" }).click();
  await confirmStepUp(page, "Remove a connection");
  await expect(page.getByTestId("drafts-deleted")).toContainText("2 drafts kelso made with it were deleted");
  await expect(page.getByTestId("drafts-left")).toContainText("Q0KELSOLEFT in C0KELSOCHAN, posts on");
  await axe(page, "drafts left");
});

test("a draft that waits because the workspace rests isn't called one that failed", async ({ signedIn: page }) => {
  await go(page, "/connections");
  await page.evaluate(async (id) => {
    await fetch("/__mock/connection", { method: "POST", body: JSON.stringify({ id, health: "ok", drafts_tried: "workspace_deleting", drafts: { waiting: 1, first_posts_at: "2031-03-04T05:06:07Z" } }) });
  }, github);
  await go(page, `/connections/${github}`);
  await page.getByRole("button", { name: "Remove with passkey" }).click();
  await confirmStepUp(page, "Remove a connection");
  await expect(page.getByTestId("drafts-left")).toContainText("kelso can't delete it now and does it later");
  await expect(page.getByTestId("drafts-left")).toContainText("once the workspace's deletion is final, or after a restore");
  await expect(page.getByTestId("drafts-left")).not.toContainText("could not be deleted");
});

test("while drafts are still deleted, removing says that the broker hasn't stopped the connection, and offers to", async ({ signedIn: page }) => {
  await go(page, "/connections");
  await page.evaluate(async (id) => {
    await fetch("/__mock/connection", { method: "POST", body: JSON.stringify({ id, health: "ok", drafts_tried: "timeout", drafts: { waiting: 1, first_posts_at: "2031-03-04T05:06:07Z" } }) });
  }, github);
  await go(page, `/connections/${github}`);
  await expect(page.getByText("Disable the connection: its broker stops it at once")).toBeVisible();
  await page.getByRole("button", { name: "Remove with passkey" }).click();
  await confirmStepUp(page, "Remove a connection");
  await expect(page.getByText("Its broker hasn't disabled it yet")).toBeVisible();
  await expect(page.getByText("its broker has disabled it")).toHaveCount(0);
  await expect(page.getByTestId("drafts-left")).toContainText("kelso goes on deleting it");
  // The page says so too when it is opened again, and Disable still works there.
  await go(page, `/connections/${github}`);
  await expect(page.getByText("Its broker hasn't disabled it yet")).toBeVisible();
  await axe(page, "removed, the broker not told");
  await page.getByRole("button", { name: "Disable" }).click();
  const dialog = page.getByRole("dialog", { name: "Disable work-github?" });
  await expect(dialog).toContainText("are then not deleted");
  await dialog.getByRole("button", { name: "Disable" }).click();
  await expect(page.getByText("its broker has disabled it")).toBeVisible();
  await expect(page.getByRole("button", { name: "Disable" })).toHaveCount(0);
});

test("a connection deleted on the broker's host says so, and offers no command that would fail there", async ({ signedIn: page }) => {
  await go(page, "/connections");
  await page.evaluate(async (id) => {
    await fetch("/__mock/connection", { method: "POST", body: JSON.stringify({ id, health: "ok", deleted_at_broker: true, drafts: { waiting: 3, first_posts_at: "2031-03-04T05:06:07Z" } }) });
  }, github);
  await go(page, `/connections/${github}`);
  // Still active: it says so already, and nowhere asks for a command the gateway left out.
  await expect(page.getByText("Its broker has no such connection any more")).toBeVisible();
  await expect(page.getByText("run on the broker host")).toHaveCount(0);
  await expect(page.getByText("the gateway didn't supply the command")).toHaveCount(0);
  await axe(page, "active, deleted on the host");
  await page.getByRole("button", { name: "Disable" }).click();
  await page.getByRole("dialog", { name: "Disable work-github?" }).getByRole("button", { name: "Disable" }).click();
  await expect(page.getByText("It can't be enabled again")).toBeVisible();
  await expect(page.getByTestId("drafts-waiting")).toContainText("unless someone deletes it there");
  await expect(page.getByTestId("drafts-waiting")).not.toContainText("enable it again");
  await expect(page.getByText("kelso-broker connection enable")).toHaveCount(0);
  await page.getByRole("button", { name: "Remove with passkey" }).click();
  await confirmStepUp(page, "Remove a connection");
  await expect(page.getByText("its broker has no such connection any more")).toBeVisible();
  await expect(page.getByText("kelso-broker connection delete")).toHaveCount(0);
  await axe(page, "removed, deleted on the host");
});

test("adopt a connection created at the broker", async ({ signedIn: page, mockLog }) => {
  await go(page, "/connections/con_slackslackslackslackslacks");
  // It starts as the workspace, and says the broker keeps it read only until widened there.
  await expect(page.getByLabel("Permission shortcut")).toHaveValue("");
  await expect(page.getByTestId("adopt-access")).toContainText("Read only");
  await expect(page.getByTestId("adopt-widen-later")).toHaveText("Connect the account first; then this page shows how to open it for changes.");
  await expect(page.getByTestId("adopt-widen")).toHaveCount(0);
  await axe(page, "adopt");
  // Shared or personal, the choice the passkey confirms, is in the dialog and in what the passkey signs.
  await expect(page.getByLabel("Shared or personal")).toHaveValue("shared");
  await page.getByRole("button", { name: "Adopt with passkey" }).click();
  await expect(page.getByTestId("step-up-review").getByRole("listitem").filter({ hasText: /^Shared or personal:/ })).toHaveText("Shared or personal: shared");
  await confirmStepUp(page, "Adopt a connection created at the broker", ["Shared: the workspace's members may use it, as the policy allows."]);
  await expect(page.getByRole("button", { name: "Adopt with passkey" })).toBeHidden();
  await expect(page.getByRole("heading", { name: "Paste a token", exact: true })).toBeVisible();
  // The adoption names the broker record shown, so a record the broker host replaced since isn't adopted.
  const { log } = await mockLog();
  const adoption = log.find((e) => e.path.endsWith("/adopt") && e.method === "POST")!;
  expect(JSON.parse(adoption.requestBody)).toMatchObject({ scope: "shared" });
  expect(adoption.requestBody).toContain(
    '"record":"9d3b6a0c1e7f4a2b8c5d0e6f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b"');
});

// Chat actors on the connection page: a person's Slack account says it acts as you, and what it sends is governed by
// "Send as you" too, which a reviewer never confirms, whatever the outward row says under reviewer-assisted.
const slack = "con_slackslackslackslackslacks";
const asPerson = async (page: import("@playwright/test").Page, preset: string) => {
  await go(page, "/connections");
  await page.evaluate(
    async ([id, preset]) => {
      await fetch("/__mock/connection", { method: "POST", body: JSON.stringify({ id, health: "healthy", status: "active", account_label: "alex", account_kind: "person", account_context: "Acme", access: "read_write", preset_hint: preset, owner: "me" }) });
    },
    [slack, preset],
  );
  await go(page, `/connections/${slack}`);
};

test("a person's chat account: acts as you, and Send as you on the outward row", async ({ signedIn: page }) => {
  await asPerson(page, "reviewer-assisted");
  await expect(page.getByTestId("account-who")).toHaveText("acts as you: alex in Acme");
  await expect(page.getByTestId("page-account")).toHaveText("Slack · acts as you: alex in Acme");
  const outward = page.getByTestId("agents-may-do").getByTestId("may-outward");
  await expect(outward).toContainText("Asks a reviewer");
  await expect(outward.getByTestId("may-send-as-you")).toContainText("Sent as you:");
  await expect(outward.getByTestId("may-send-as-you")).toContainText("Asks the owner, with a passkey");
  await axe(page, "a person's chat connection");
  await go(page, "/connections");
  await expect(page.getByTestId(`connection-${slack}`)).toContainText("acts as you: alex in Acme");
});

test("alone, adopting starts at personal, as a new connection does", async ({ signedIn: page }) => {
  await page.request.post("/__mock/team", { data: { alone: true }, headers: { "Kelso-Client": "web-admin" } });
  await go(page, `/connections/${slack}`);
  await expect(page.getByLabel("Shared or personal")).toHaveValue("personal");
  await expect(page.getByTestId("workspace-explainer")).toContainText("with slack");
  await page.getByLabel("Shared or personal").selectOption("shared");
  await page.getByRole("button", { name: "Adopt with passkey" }).click();
  await confirmStepUp(page, "Adopt a connection created at the broker", ["Shared: the workspace's members may use it, as the policy allows."]);
});

test("without the list that names the default, adopting asks for shared or personal", async ({ signedIn: page, mockLog }) => {
  await page.route("**/v1/catalog/connectors", (route) => route.fulfill({ status: 429, json: { code: "rate_limited", detail: "too many requests" } }));
  await go(page, `/connections/${slack}`);
  const choice = page.getByLabel("Shared or personal");
  await expect(choice).toHaveValue("");
  await expect(page.getByRole("button", { name: "Adopt with passkey" })).toBeEnabled();
  await expect(page.getByText("Shared: the gateway's members may use it, as the policy allows. Personal: only you")).toBeVisible();
  await page.getByRole("button", { name: "Adopt with passkey" }).click();
  await expect(choice).toBeFocused();
  await expect(page.getByTestId("step-up-dialog")).toHaveCount(0);
  expect((await mockLog()).log.some((e) => e.path.endsWith("/adopt"))).toBe(false);
  await axe(page, "adopting without a default");
  await choice.selectOption("personal");
  await page.getByRole("button", { name: "Adopt with passkey" }).click();
  await confirmStepUp(page, "Adopt a connection created at the broker", ["Personal: only you, and agents acting for you, may use it."]);
});

/** created is the body of the last create the page sent. */
const created = (log: { method: string; path: string; requestBody: string }[]) =>
  JSON.parse(log.filter((e) => e.method === "POST" && e.path === "/v1/admin/connections").at(-1)!.requestBody) as Record<string, unknown>;

test("the only member's new connection is personal without a question, and follows the workspace", async ({ signedIn: page, mockLog }) => {
  await page.request.post("/__mock/team", { data: { alone: true }, headers: { "Kelso-Client": "web-admin" } });
  await go(page, "/connections/new");
  await page.getByLabel("Service").selectOption("github");
  await page.getByLabel("Label").fill("mine");
  await expect(page.getByTestId("scope-alone")).toContainText("Only you and the agents acting for you");
  await expect(page.getByLabel("Shared or personal")).toHaveCount(0);
  await axe(page, "new connection in a workspace of one");
  await page.getByRole("button", { name: "Create connection" }).click();
  await expect(page.getByTestId("step-up-dialog")).toContainText("As the workspace");
  await confirmStepUp(page, "Create a connection", ["Personal: only you, and agents acting for you, may use it."]);
  await expect(page.getByRole("heading", { name: "mine" })).toBeVisible();
  const body = created((await mockLog()).log);
  expect(body.scope).toBe("personal");
  expect(body).not.toHaveProperty("shortcut");
});

test("the only member can still share a new connection; with more members the form asks", async ({ signedIn: page, mockLog }) => {
  await go(page, "/connections/new");
  await expect(page.getByLabel("Shared or personal")).toHaveValue("shared");
  await expect(page.getByTestId("scope-alone")).toHaveCount(0);
  await page.request.post("/__mock/team", { data: { alone: true }, headers: { "Kelso-Client": "web-admin" } });
  await go(page, "/connections");
  await go(page, "/connections/new");
  await page.getByLabel("Service").selectOption("github");
  await page.getByLabel("Label").fill("ours");
  await page.getByRole("button", { name: "Share it instead" }).click();
  await expect(page.getByLabel("Shared or personal")).toHaveValue("shared");
  await page.getByRole("button", { name: "Create connection" }).click();
  await confirmStepUp(page, "Create a connection", ["Shared: the workspace's members may use it, as the policy allows."]);
  await expect(page.getByRole("heading", { name: "ours" })).toBeVisible();
  expect(created((await mockLog()).log).scope).toBe("shared");
});

test("the forms name shortcuts as the settings page does", async ({ signedIn: page }) => {
  await go(page, "/connections/new");
  // No service is chosen for the person, and nothing is asked about one before.
  await expect(page.getByLabel("Service").locator("option:checked")).toHaveText("Choose a service");
  const sc = page.getByLabel("Permission shortcut");
  await expect(sc).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Create connection" })).toBeDisabled();
  await page.getByLabel("Service").selectOption("github");
  await expect(page.getByLabel("Label")).toHaveValue("github-account");
  await expect(sc.locator("option:checked")).toHaveText("As the workspace");
  await expect(sc.locator("option[value=trusted-writes]")).toHaveText("Balanced (trusted-writes), default");
  await expect(sc.locator("option[value=read-only]")).toHaveText("Read only (read-only)");
});

test("the longest health line, a broker offline with a long account, wraps inside the card", async ({ signedIn: page }) => {
  await page.evaluate(async (id) => {
    await fetch("/__mock/connection", { method: "POST", body: JSON.stringify({ id, health: "offline", account_label: "Alice.Tester.With.A.Long.Name@example.com" }) });
  }, github);
  await go(page, "/connections");
  await go(page, `/connections/${github}`);
  await expect(page.getByTestId("health-line")).toBeVisible();
  const wide = await page.evaluate(() => {
    const card = document.querySelector("[data-testid=connection-details]")!.getBoundingClientRect();
    const line = document.querySelector("[data-testid=health-line]")!.getBoundingClientRect();
    return { page: document.documentElement.scrollWidth > document.documentElement.clientWidth + 1, line: line.right > card.right + 1 };
  });
  expect(wide).toEqual({ page: false, line: false });
});

test("a connection created under an older connector version is updated to its defaults with a passkey", async ({ signedIn: page, mockLog }) => {
  const inbox = "con_gmailgmailgmailgmailgmailg";
  await go(page, `/connections/${inbox}`);
  const card = page.getByTestId("connection-refresh");
  await expect(card).toContainText("1.6.0 → 1.7.0");
  await expect(card.getByTestId("refresh-added")).toContainText("https://www.googleapis.com/drive/v3/");
  await expect(card).toContainText("drive.readonly");
  await axe(page, "connection refresh");
  await card.getByRole("button", { name: "Update with passkey" }).click();
  await confirmStepUp(page, "Update a connection to its connector's defaults");
  await expect(card.getByTestId("refresh-done")).toBeVisible();
  await expect(card.getByTestId("refresh-up-to-date")).toBeVisible();
  await expect(page.getByTestId("connection-fence")).toContainText("https://www.googleapis.com/drive/v3/");
  const { log } = await mockLog();
  expect(log.filter((e) => e.method === "POST" && e.path === `/v1/admin/connections/${inbox}/refresh`).at(-1)?.status).toBe(200);
});

// A connector whose MCP server takes only its own sign-in offers it on the connection's page; the sign-in
// names the slot in its step-up and goes to the server's sign-in page.
test("MCP server sign-in: the card begins the sign-in for the server's own slot", async ({ signedIn: page }) => {
  await page.request.post("/__mock/connection", { headers: { "Kelso-Client": "web-admin" }, data: { id: github, health: "ok", mcp_sign_in_slot: "mcp" } });
  await go(page, `/connections/${github}`);
  const card = page.getByTestId("mcp-sign-in");
  await expect(card).toContainText("has a sign-in of its own");
  await expect(card.getByTestId("mcp-slot-status")).toHaveText("Not signed in: the mcp slot is empty.");
  await card.getByRole("button", { name: "Sign in to the MCP server" }).click();
  await confirmStepUp(page, "Sign in to the service's MCP server");
  await expect(card.getByRole("button", { name: "Continue to mcp.example" })).toBeVisible();
  await expect(card.getByTestId("sign-in-asks")).toContainText("It names no permissions: the service decides what it grants.");
  await expect(page.locator("#credential").getByRole("button", { name: "Continue to mcp.example" })).toHaveCount(0);
  await axe(page, "connection page with an MCP sign-in");
});

// A connection from before its connector had a slot can't be given it, and the broker would only refuse: the page says
// what comes first, and asks neither for a place to seal to nor for the tools behind that slot.
test("an older connection says that its connector is updated first", async ({ signedIn: page, mockLog }) => {
  const headers = { "Kelso-Client": "web-admin" };
  await page.request.post("/__mock/connection", { headers, data: { id: github, health: "ok", opened: true, mcp_sign_in_slot: "mcp", update_first: { slots: ["mcp", "mcp_app"], tools: true } } });
  await go(page, `/connections/${github}`);
  for (const card of ["mcp-sign-in", "vendor-tools"]) {
    await expect(page.getByTestId(card).getByTestId("update-first")).toContainText("Update the connector first");
  }
  await expect(page.getByRole("button", { name: "Sign in to the MCP server" })).toHaveCount(0);
  await page.getByTestId("vendor-tools").getByRole("link", { name: "Go to Connector updates" }).click();
  await expect(page.getByTestId("connection-refresh")).toBeInViewport();
  const asked = (await mockLog()).log.filter((e) => e.path.endsWith("/mcp/tools") || (e.path.includes("seal-target") && e.path.includes("mcp")));
  expect(asked).toEqual([]);
  await axe(page, "a connection that waits for its connector's update");
});
