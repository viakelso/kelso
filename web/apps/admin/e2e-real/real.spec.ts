// The web admin against a real gateway (kelso-gateway serve, a fresh database, the real kelso-broker and kelso
// binaries), set up by TestWebAdminAgainstRealGateway. One test walks the main flows in order, because each needs
// the state the previous one made and a reload signs out (the DPoP key lives in page memory):
// enrol, sign-out and sign-in, a broker joining (SAS typed from its output), connection create with step-up, a CLI
// device sign-in approved here, an op call the CLI makes held for approval and decided here, the audit view, an app's
// consent with an account added to it later, and a member's own connection.
// The broker reaches a loopback fake of the GitHub API (its end-to-end hook, KELSO_E2E_SERVICES): a GitHub write
// resolves the repository's id through a declared read before it is held, so without a credential it is refused
// target_unresolved, and with one the fake sees only that read until the write is approved.
// Along the way it checks what only a real server shows: background polls carry Kelso-Background: 1 and the CSRF
// header, and a proof refused with use_dpop_nonce is retried and succeeds.
import { generateKeyPairSync } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";

import type { Page } from "@playwright/test";

import { axe, confirmStepUp, enrol, expect, go, test } from "../e2e/fixtures";
import { env, Proc, workDir } from "./procs";

interface Seen {
  method: string;
  path: string;
  status: number;
  wwwAuthenticate: string;
  headers: Record<string, string>;
}

// githubSeen lists the requests the fake GitHub API answered so far, as "METHOD PATH".
const githubSeen = (): string[] => readFileSync(env("KELSO_E2E_GITHUB_LOG"), "utf8").split("\n").filter(Boolean);

const nav = (page: Page, name: string) => page.getByRole("navigation", { name: "Main" }).getByRole("link", { name, exact: true }).click();

test("main flows against kelso-gateway serve", async ({ page, violations, authenticator }) => {
  void violations;
  void authenticator;
  test.setTimeout(240_000);
  const seen: Seen[] = [];
  page.on("response", (r) => {
    const u = new URL(r.url());
    if (!u.pathname.startsWith("/v1/")) return;
    const req = r.request();
    seen.push({ method: req.method(), path: u.pathname + u.search, status: r.status(), wwwAuthenticate: r.headers()["www-authenticate"] ?? "", headers: req.headers() });
    // A refusal other than the nonce challenge is printed with its problem body, to tell a client bug from a server one.
    if (r.status() >= 400 && !/use_dpop_nonce/.test(r.headers()["www-authenticate"] ?? "")) {
      r.text().then(
        (b) => console.log(`${req.method()} ${u.pathname} -> ${r.status()}: ${b.slice(0, 500)}`),
        () => undefined,
      );
    }
  });
  const procs: Proc[] = [];
  try {
    await test.step("enrol the owner's passkey with the code init printed", async () => {
      await page.goto("/");
      await enrol(page, env("KELSO_E2E_ENROL_CODE"));
      await axe(page, "inbox (real)");
    });

    await test.step("pair an agent before any personal CLI sign-in, with its own local key", async () => {
      const home = workDir("pairing-home");
      const personal = `${home}/personal-cli`;
      const agent = `${home}/agent`;
      const agentEnv = { HOME: home, XDG_CONFIG_HOME: home, KELSO_CONFIG_DIR: personal, KELSO_KEYSTORE: "file" };
      const pair = new Proc("kelso", ["agent", "pair", "first-agent", "--out", agent, "--gateway", env("KELSO_E2E_ORIGIN"), "--gateway-identity", env("KELSO_E2E_GATEWAY_IDENTITY"), "--tls-binding-only", "--no-browser", "--no-prompts"], { env: agentEnv });
      procs.push(pair);
      const code = (await pair.waitFor(/Confirm code (\S+) at/))[1]!;
      const fingerprint = (await pair.waitFor(/Compare this key fingerprint in the browser: (\S+)/))[1]!;
      await go(page, `/device?agent=1&user_code=${encodeURIComponent(code)}`);
      await page.getByRole("button", { name: "Look up" }).click();
      const request = page.getByTestId("device-request");
      await expect(request.getByRole("radio", { name: "All of my own accounts, later ones too", exact: true })).toBeChecked();
      await expect(request).toContainText(fingerprint);
      await request.getByRole("button", { name: /Pair this agent/ }).click();
      await confirmStepUp(page, "Give this agent its own login", ["Agent: \"first-agent\"", `Key fingerprint: ${fingerprint}`, "Accounts: all of your own accounts, later ones too; no workspace accounts or other people's accounts"]);
      await pair.done();
      expect(existsSync(`${personal}/tokens.json`)).toBe(false);
      const me = JSON.parse(await new Proc("kelso", ["whoami", "--json"], { env: { ...agentEnv, KELSO_CONFIG_DIR: agent } }).done()) as { kind: string; principal: string };
      expect(me.kind).toBe("agent");
      expect(me.principal).toMatch(/^agt_/);
      await nav(page, "Devices");
      await expect(page.getByTestId("signed-in").filter({ hasText: "first-agent" })).toContainText("all of your own accounts, later ones too");
      await expect(page.locator('[data-testid="signed-in"][data-id^="dev_"]')).toHaveCount(0);
      await go(page, "/");
    });

    await test.step("the recovery key: made in the browser, its public half set once with step-up (ADR-0045)", async () => {
      // An owner can choose recovery on Account before connecting an account; first run does not require it.
      await expect(page.getByTestId("home-recovery-key")).toHaveCount(0);
      await nav(page, "Account");
      const card = page.getByTestId("recovery-key");
      await card.getByRole("button", { name: "Make a recovery key" }).click();
      await expect(card.getByTestId("recovery-key-value")).toHaveText(/^kelso-recovery-v1-[a-z2-7]{52}$/);
      await card.getByLabel(/I saved the recovery key somewhere safe/).check();
      await card.getByRole("button", { name: "Set the recovery key with passkey" }).click();
      await confirmStepUp(page, "Set the recovery key");
      await expect(card.getByTestId("recovery-key-fingerprint")).toHaveText(/^[a-z2-7]{4}(-[a-z2-7]{4}){3}$/);
      await expect(card.getByTestId("recovery-key-value")).toHaveCount(0);
    });

    await test.step("sign out and sign in with the passkey", async () => {
      await page.getByRole("button", { name: "Sign out", exact: true }).click();
      await page.getByRole("button", { name: "Sign in with a passkey" }).click();
      await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
    });

    const brokerDir = workDir("broker");
    // Only the broker talks to the fake GitHub API: its hook maps api.github.com there, and it trusts the fake's
    // certificate.
    const brokerEnv = { KELSO_E2E_SERVICES: env("KELSO_E2E_GITHUB_SERVICES"), SSL_CERT_FILE: env("KELSO_E2E_GITHUB_CA") };
    await test.step("a broker joins: join token with step-up, the SAS typed from its output", async () => {
      await nav(page, "Brokers");
      await page.getByLabel("New group name").fill("home");
      await page.getByRole("button", { name: "Create group" }).click();
      // init made the default group; the new one's button appears when the list reloads (one button per group).
      await page.getByRole("button", { name: "Join a broker to home", exact: true }).click();
      await confirmStepUp(page, "Create a join token");
      const shown = (await page.getByTestId("join-token").innerText()).match(/kelso-broker join [^\n]+/);
      expect(shown, "the join command").not.toBeNull();
      const args = shown![0].trim().split(/\s+/).slice(1);
      const join = new Proc("kelso-broker", ["--state-dir", brokerDir, ...args, "--binding-only"]);
      procs.push(join);
      const sas = (await join.waitFor(/SAS:\s+(\S+)/))[1]!;
      await nav(page, "Approvals");
      await nav(page, "Brokers");
      const pending = page.getByTestId("pending-broker");
      await expect(pending).toBeVisible();
      // The card names what is being approved: the address the broker registered from, as the gateway saw it.
      await expect(pending.getByTestId("pending-broker-facts")).toContainText("127.0.0.1");
      await pending.getByLabel("Code printed on the broker host (SAS)").fill(sas);
      await pending.getByRole("button", { name: "Approve with passkey" }).click();
      await confirmStepUp(page, "Approve this broker");
      await join.done();
      // The broker's local operator widens what connections created from the gateway may get (the UI only narrows).
      const shownSettings = JSON.parse(await new Proc("kelso-broker", ["--state-dir", brokerDir, "settings", "show"]).done()) as Record<string, unknown>;
      const settings = (shownSettings.settings ?? shownSettings) as { creation_cap: { access: string } };
      settings.creation_cap.access = "read_write";
      await new Proc("kelso-broker", ["--state-dir", brokerDir, "settings", "apply"], { stdin: JSON.stringify(settings) }).done();
      procs.push(new Proc("kelso-broker", ["--state-dir", brokerDir, "run"], { env: brokerEnv }));
    });

    await test.step("create a connection with step-up", async () => {
      await expect(async () => {
        await nav(page, "Approvals");
        await nav(page, "Connections");
        await page.getByRole("link", { name: "New connection" }).click();
        // The broker joined the group "home"; the form starts on the first group, init's default.
        await page.getByLabel("Broker group").selectOption({ label: "home" });
        await expect(page.getByLabel("Service").locator("option", { hasText: "github" })).toHaveCount(1, { timeout: 2000 });
      }).toPass({ timeout: 60_000 });
      await page.getByLabel("Service").selectOption({ label: (await page.getByLabel("Service").locator("option", { hasText: "github" }).innerText()).trim() });
      await page.getByLabel("Label").fill("work-github");
      await page.getByLabel("Permission shortcut").selectOption("approve-writes");
      await page.getByRole("button", { name: "Create connection" }).click();
      await confirmStepUp(page, "Create a connection");
      // Created: the admin opens the new connection, which has no credential yet (the broker holds none, so nothing
      // reaches the service until its operator sets one).
      await expect(page.getByRole("heading", { level: 1, name: "work-github" })).toBeVisible();
    });

    const cliHome = workDir("cli");
    // The CLI's own config directory: a sign-in without a terminal is only for a KELSO_CONFIG_DIR outside the user
    // config's profiles/ (the sandbox and CI path, 24 Signing in again).
    const cliEnv = { HOME: cliHome, XDG_CONFIG_HOME: cliHome, KELSO_CONFIG_DIR: `${cliHome}/kelso-ci`, KELSO_KEYSTORE: "file" };
    await test.step("a CLI device signs in; the device code is approved here with step-up", async () => {
      const login = new Proc("kelso", ["login", "--gateway", env("KELSO_E2E_ORIGIN"), "--gateway-identity", env("KELSO_E2E_GATEWAY_IDENTITY"), "--tls-binding-only", "--no-browser"], { env: cliEnv });
      procs.push(login);
      const code = (await login.waitFor(/confirm code (\S+) at/))[1]!;
      await go(page, `/device?user_code=${encodeURIComponent(code)}`);
      await page.getByRole("button", { name: "Look up" }).click();
      await page.getByTestId("device-request").getByRole("button", { name: "Approve with passkey" }).click();
      await confirmStepUp(page, "Sign in a device");
      await login.done();
    });

    const input = { owner: "acme", name: "api", number: 7, body: "Fixed in C:\\build\\out, thanks\u200b" };
    const comment = () => new Proc("kelso", ["call", "github.issue.comment.create", "--account", "work-github", "--input", JSON.stringify(input)], { env: cliEnv });
    await test.step("without a credential the broker can't resolve the repository: the write is refused, not held", async () => {
      const call = comment();
      procs.push(call);
      expect(await call.exited, call.out).not.toBe(0);
      expect(call.out).toContain("target_unresolved");
      // The refusal says which lookup failed and where: the broker, which holds no credential for it.
      expect(call.out).toContain("the lookup github.repo.get@1 was refused by the broker");
      expect(call.out).not.toMatch(/apr_[a-z2-7]{26}/);
      expect(githubSeen(), "nothing reached the service").toEqual([]);
    });

    await test.step("the broker's operator sets a token on the connection", async () => {
      const list = JSON.parse(await new Proc("kelso-broker", ["--state-dir", brokerDir, "connection", "list"]).done()) as { id: string; connector: string }[];
      // The broker holds one connection, the GitHub one created here (the label is the gateway's).
      const con = list.find((c) => c.connector === "github");
      expect(con, JSON.stringify(list)).toBeTruthy();
      await new Proc("kelso-broker", ["--state-dir", brokerDir, "credential", "set", "--connection", con!.id], { env: brokerEnv, stdin: "e2e-token-not-a-secret\n" }).done();
    });

    let approval = "";
    await test.step("the CLI's write is held for approval and approved here", async () => {
      const call = comment();
      procs.push(call);
      await call.exited;
      approval = (call.out.match(/apr_[a-z2-7]{26}/) ?? [""])[0];
      expect(approval, `the call is held for approval:\n${call.out}`).not.toBe("");
      // Held: the service saw the repository lookup (and the identity probe of the token), never the comment.
      const held = githubSeen();
      expect(held).toContain("GET /repos/acme/api");
      for (const r of held) expect(["GET /user", "GET /repos/acme/api"], `before approval the service saw ${r}`).toContain(r);

      await nav(page, "Approvals");
      const list = page.getByRole("list", { name: "Approvals" });
      await expect(list.locator("[data-approval-row]")).toHaveCount(1);
      // Stay on the inbox long enough for one background poll.
      await expect.poll(() => seen.filter((s) => s.method === "GET" && s.path.startsWith("/v1/approvals") && s.headers["kelso-background"] === "1").length, { timeout: 15_000 }).toBeGreaterThan(0);
      await list.getByRole("link").first().click();
      const signs = page.getByRole("region", { name: "What your passkey signs" });
      await signs.scrollIntoViewIfNeeded();
      await expect(signs).toContainText("github.issue.comment.create@1");
      await expect(signs).toContainText("acme");
      // The gateway's display-escaped preview: the zero-width space and the backslashes are visible escapes.
      const preview = page.getByTestId("approval-preview");
      await expect(preview.locator("[data-escape]", { hasText: "\\u{200B}" }).first()).toBeVisible();
      await expect(page.getByText("the statement binds other targets")).toHaveCount(0);
      await axe(page, "approval (real)");
      await page.getByRole("button", { name: "Approve with passkey" }).click();
      await expect.poll(() => seen.find((s) => s.method === "POST" && s.path === `/v1/approvals/${approval}/decision`)?.status, { timeout: 30_000 }).toBe(200);
      // Approved: the broker now sends the comment.
      await expect.poll(githubSeen, { timeout: 30_000 }).toContain("POST /repos/acme/api/issues/7/comments");
    });

    await test.step("the audit view pins the log keys and proves the next checkpoint consistent", async () => {
      await nav(page, "Audit");
      const status = page.getByTestId("audit-status");
      await expect(status).toContainText(/Log verified up to entry \d+/, { timeout: 30_000 });
      await expect(page.getByTestId("audit-first-pin")).toBeVisible();
      await expect(page.getByTestId("audit-entries").locator("li").first()).toBeVisible();
      await axe(page, "audit (real)");
      const first = Number((await status.innerText()).match(/up to entry (\d+)/)![1]);
      // More entries (a sign-out and sign-in would lose the page; a passkey list read is not audited, a deny is).
      await expect(async () => {
        await page.getByRole("button", { name: "Check again" }).click();
        await expect(status).toContainText(/Proven to extend the checkpoint verified before|The same tree/);
      }).toPass({ timeout: 60_000 });
      await expect(page.getByTestId("audit-alarm")).toHaveCount(0);
      const consistency = seen.filter((s) => s.path.startsWith("/v1/audit/proofs/consistency"));
      for (const c of consistency) expect(c.status).toBe(200);
      if ((await status.innerText()).includes("Proven")) expect(consistency.length).toBeGreaterThan(0);
      expect(first).toBeGreaterThan(0);
    });

    await test.step("polls are background calls with the CSRF header; a DPoP nonce refusal is retried", async () => {
      const polls = seen.filter((s) => s.headers["kelso-background"] === "1");
      expect(polls.length).toBeGreaterThan(0);
      for (const p of polls) {
        expect(p.method).toBe("GET");
        expect(p.headers["kelso-client"]).toBe("web-admin");
        expect(p.headers["dpop"]).toBeTruthy();
      }
      // Every other API call carries the CSRF header too.
      for (const s of seen) expect(s.headers["kelso-client"], `${s.method} ${s.path}`).toBe("web-admin");
      const refused = seen.findIndex((s) => s.status === 401 && /use_dpop_nonce/.test(s.wwwAuthenticate));
      expect(refused, "the gateway asked for a DPoP nonce at least once").toBeGreaterThanOrEqual(0);
      const r = seen[refused]!;
      expect(seen.slice(refused + 1).some((s) => s.method === r.method && s.path === r.path && s.status < 400), `the ${r.method} ${r.path} retry succeeded`).toBe(true);
    });

    await test.step("an app connected once gets an account added later, by its add-account link (27)", async () => {
      await page.route("https://board.example/**", (r) => r.fulfill({ contentType: "text/html", body: "<title>board</title>" }));
      await go(page, "/apps/new");
      await page.getByLabel("Name").fill("Board");
      await page.getByLabel("Redirect URIs").fill("https://board.example/callback");
      await page.getByRole("radio", { name: /Paste the key set/ }).check();
      const jwk = generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" });
      await page.getByLabel("Public key set (JSON)").fill(JSON.stringify({ keys: [{ ...jwk, kid: "board-1" }] }));
      await page.getByRole("checkbox", { name: /Read through connections/ }).check();
      await page.getByTestId("app-automation").getByRole("radio", { name: /Interactive/ }).check();
      await page.getByRole("button", { name: "Register with passkey" }).click();
      await confirmStepUp(page, "Register an app");
      await expect(page.getByRole("heading", { level: 1, name: "Board" })).toBeVisible();
      const app = new URL(page.url()).pathname.split("/").pop()!;

      const request = new URLSearchParams({ response_type: "code", client_id: app, redirect_uri: "https://board.example/callback", code_challenge: "a".repeat(43), code_challenge_method: "S256", state: "s1", scope: "ops:read", resource: `${env("KELSO_E2E_ORIGIN")}/v1` });
      await go(page, `/authorize?${request.toString()}`);
      const rules = page.getByTestId("consent-rules");
      await expect(rules.getByRole("checkbox", { name: "GitHub" })).not.toBeChecked();
      await page.getByRole("button", { name: /^Allow/ }).click();
      await confirmStepUp(page, "Sign in a client");
      await page.waitForURL("https://board.example/callback?**");
      expect(new URL(page.url()).searchParams.get("code")).toBeTruthy();

      // The app sends the user back to kelso; a user who has signed out keeps the link through the passkey sign-in.
      const link = new URLSearchParams({ app, connector: "github", return_to: "https://board.example/accounts" });
      await page.goto(`${env("KELSO_E2E_ORIGIN")}/`);
      await page.getByRole("button", { name: "Sign out", exact: true }).click();
      await expect(page.getByRole("button", { name: "Sign in with a passkey" })).toBeVisible();
      await page.goto(`${env("KELSO_E2E_ORIGIN")}/connections/new?${link.toString()}`);
      await page.getByRole("button", { name: "Sign in with a passkey" }).click();
      await expect(page.getByTestId("app-link")).toContainText("Board sent you here to add an account.");
      await expect(page.getByLabel("Service")).toHaveValue("github");
      await page.getByLabel("Label").fill("second-github");
      await page.getByRole("button", { name: "Create connection" }).click();
      await confirmStepUp(page, "Create a connection");
      const item = page.getByTestId("app-access-item");
      await expect(item).toContainText("can't use it");
      await item.getByRole("button", { name: "Let Board use it" }).click();
      await confirmStepUp(page, "Let an app use a connection", ['App "Board" may use the github connection "second-github".']);
      await expect(item).toContainText("may use it");
      await axe(page, "add-account link (real)");
      const con = new URL(page.url()).pathname.split("/").pop()!;
      // It counts as connected only once it has an account, which the broker's operator gives it here.
      const access = page.getByTestId("app-access");
      await expect(access).toContainText("it has no account yet");
      await new Proc("kelso-broker", ["--state-dir", brokerDir, "credential", "set", "--connection", con], { env: brokerEnv, stdin: "e2e-second-token-not-a-secret\n" }).done();
      await expect(async () => {
        await page.reload();
        await expect(access).toContainText("may use it", { timeout: 5000 });
        await expect(access).not.toContainText("it has no account yet", { timeout: 1000 });
      }).toPass({ timeout: 60_000 });
      await page.getByRole("button", { name: "Back to Board" }).click();
      await page.waitForURL("https://board.example/accounts?**");
      expect(page.url()).toBe(`https://board.example/accounts?connection=${con}&result=connected`);

      // With a rule the next one joins by itself: the creation's own step-up names the app.
      await page.goto(`${env("KELSO_E2E_ORIGIN")}/apps`);
      const card = page.getByTestId("connected-app");
      await card.getByLabel("Let Board use more").selectOption("rule:github");
      await card.getByRole("button", { name: "Allow" }).click();
      await confirmStepUp(page, "Let an app use connections you add later", ["every github connection you add later"]);
      // Its list of rules, not the card: the dropdown offers the same words before anything is saved.
      await expect(card.getByRole("list", { name: "Connections you add later" })).toContainText("every new GitHub connection");
      await page.goto(`${env("KELSO_E2E_ORIGIN")}/connections/new?${link.toString()}`);
      await expect(page.getByTestId("app-joins")).toContainText("Board may use this one");
      await page.getByLabel("Label").fill("third-github");
      await page.getByRole("button", { name: "Create connection" }).click();
      await confirmStepUp(page, "Create a connection", ['App "Board" may use it too, by your rule for github.']);
      await expect(page.getByTestId("app-access-item")).toContainText("may use it");
      const joined = new URL(page.url()).pathname.split("/").pop()!;
      await page.getByRole("button", { name: "Back to Board" }).click();
      await page.waitForURL("https://board.example/accounts?**");
      expect(page.url()).toBe(`https://board.example/accounts?connection=${joined}&result=pending`);
    });

    await test.step("a plain member adds a personal connection, with only what a member may read", async () => {
      await page.goto(`${env("KELSO_E2E_ORIGIN")}/team/invites`);
      await page.getByLabel("Role").selectOption("member");
      await page.getByRole("button", { name: "Create invite link" }).click();
      await confirmStepUp(page, "Invite someone");
      const invite = await page.getByTestId("invite-link").getByLabel("Invite link").inputValue();
      await page.getByRole("button", { name: "Sign out", exact: true }).click();
      await expect(page.getByRole("button", { name: "Sign in with a passkey" })).toBeVisible();
      await page.goto(invite);
      await page.getByRole("radio", { name: /I'm new here/ }).check();
      await page.getByLabel("Your name").fill("Mo Member");
      await page.getByRole("button", { name: "Join with a new passkey" }).click();
      await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
      const from = seen.length;
      await go(page, "/connections/new?connector=github");
      await expect(page.getByLabel("Service")).toHaveValue("github");
      await expect(page.getByLabel("Shared or personal").getByRole("option")).toHaveText(["personal"]);
      await expect(page.getByRole("alert")).toHaveCount(0);
      await page.getByLabel("Label").fill("mo-github");
      await page.getByRole("button", { name: "Create connection" }).click();
      await confirmStepUp(page, "Create a connection");
      await expect(page.getByTestId("page-account")).toBeVisible();
      await expect(page.getByTestId("connection-details")).toContainText("personal");
      await expect(page.getByRole("alert")).toHaveCount(0);
      expect(seen.slice(from).filter((s) => s.status === 403).map((s) => `${s.method} ${s.path}`)).toEqual([]);
    });
  } finally {
    for (const p of procs) p.kill();
  }
});
