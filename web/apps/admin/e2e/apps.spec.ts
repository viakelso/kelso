// Apps, consent connections, watches and subscriptions (ADR-0031, 23 Events and watches), against the mock
// with the production CSP and Trusted Types, at phone and desktop width, with zero violations and axe clean.
import { axe, confirmStepUp, enrol, expect, go, test } from "./fixtures";

const board = "app_boardboardboardboardboard";

test("registering an app needs automation, asks for the floor with agents:mint, and steps up", async ({ signedIn: page, mockLog }) => {
  await go(page, "/apps");
  await expect(page.getByTestId("registered-app")).toHaveCount(2);
  await axe(page, "apps");
  await page.getByRole("link", { name: "Register an app" }).click();
  await page.getByLabel("Name").fill("Triage bot");
  await page.getByLabel("Redirect URIs").fill("https://triage.example/callback");
  await page.getByLabel("Key set URL", { exact: true }).fill("https://triage.example/jwks.json");
  await page.getByRole("checkbox", { name: /Read through connections/ }).check();
  await page.getByRole("checkbox", { name: /\(agents:mint\)/ }).check();
  // automation has no default and the floor appears, unset, once agents:mint is ticked.
  const automation = page.getByTestId("app-automation");
  await expect(automation.getByRole("radio", { checked: true })).toHaveCount(0);
  await expect(automation).toContainText("writes under the app's own token never meet the taint");
  await expect(page.getByLabel("Agent taint floor")).toHaveValue("");
  await axe(page, "register an app");
  await page.getByRole("button", { name: "Register with passkey" }).click();
  await expect(page.getByText("Choose how the app works. There is no default.")).toBeVisible();
  await expect(page.getByText("Choose the taint agents of this app start with.")).toBeVisible();
  await expect(page.getByText(/Give agents tokens needs the Tokens for its agents grant/)).toBeVisible();
  let { log } = await mockLog();
  expect(log.some((x) => x.method === "POST" && x.path === "/v1/admin/apps")).toBe(false);

  await automation.getByRole("radio", { name: /Interactive/ }).check();
  await page.getByLabel("Agent taint floor").selectOption("base");
  await expect(page.getByTestId("app-floor")).toContainText("The usual choice");
  await page.getByRole("checkbox", { name: /Tokens for its agents/ }).check();
  await page.getByRole("button", { name: "Register with passkey" }).click();
  await confirmStepUp(page, "Register an app");
  await expect(page.getByRole("heading", { name: "Triage bot" })).toBeVisible();
  await expect(page.getByTestId("app-automation-value")).toContainText("Interactive");
  await expect(page.getByTestId("app-floor-value")).toHaveText("base");
  const got = await mockLog();
  expect(got.stepUps.at(-1)?.summary).toContain("Automation: interactive; Who is behind it: may be an AI agent; Agent taint floor: base");
  log = got.log;
  const reg = JSON.parse(log.find((x) => x.method === "POST" && x.path === "/v1/admin/apps")!.requestBody) as Record<string, unknown>;
  expect(reg).toMatchObject({ name: "Triage bot", automation: "interactive", mint_taint_floor: "base", jwks_url: "https://triage.example/jwks.json" });
});

test("a pasted private key never leaves the page", async ({ signedIn: page, mockLog }) => {
  await go(page, "/apps/new");
  await page.getByRole("radio", { name: /Paste the key set/ }).check();
  await page.getByLabel("Public key set (JSON)").fill('{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k","x":"AA","d":"c2VjcmV0LWNhbmFyeQ"}]}');
  await page.getByRole("button", { name: "Register with passkey" }).click();
  await expect(page.getByText(/holds a private or symmetric key/)).toBeVisible();
  const { log } = await mockLog();
  expect(JSON.stringify(log)).not.toContain("c2VjcmV0LWNhbmFyeQ");
});

test("an app's summary keeps room for its values beside its labels; only the user id is PlainText", async ({ signedIn: page }) => {
  await go(page, `/apps/${board}`);
  const summary = page.getByTestId("app-summary");
  await expect(summary).toContainText("Interactive");
  // The labels take at most 40% of the card, so each value keeps the rest, on a phone too.
  const squeezed = await summary.evaluate((el) => {
    const w = el.getBoundingClientRect().width;
    return [...el.querySelectorAll("dd")].filter((dd) => dd.getBoundingClientRect().width < w * 0.4).length;
  });
  expect(squeezed).toBe(0);
  // Only the user id goes through PlainText: the words around it raise no mixed-script warning.
  await expect(page.getByTestId("app-automation-value")).toContainText("(set by usr_");
  await expect(page.getByTestId("app-automation-value")).not.toContainText("mixed scripts");
});

test("a change steps up only when it loosens the app", async ({ signedIn: page, mockLog }) => {
  await go(page, `/apps/${board}`);
  await expect(page.getByTestId("app-summary")).toContainText("Interactive");
  // Narrowing (interactive to automated, a higher floor) sends no step-up.
  await page.getByRole("button", { name: "Change", exact: true }).click();
  await page.getByTestId("app-automation").getByRole("radio", { name: /Automated/ }).check();
  await page.getByLabel("Agent taint floor").selectOption("high");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Changed." })).toBeVisible();
  await expect(page.getByTestId("app-floor-value")).toHaveText("high");
  expect((await mockLog()).stepUps).toHaveLength(0);
  // Widening (automated to interactive, a lower floor) asks for the passkey and names why.
  await page.getByRole("button", { name: "Change", exact: true }).click();
  await page.getByTestId("app-automation").getByRole("radio", { name: /Interactive/ }).check();
  await expect(page.getByText("Changing an automated app to interactive loosens it")).toBeVisible();
  await page.getByLabel("Agent taint floor").selectOption("none");
  await expect(page.getByText("Lowering the floor loosens the app")).toBeVisible();
  await axe(page, "change an app");
  await page.getByRole("button", { name: "Save" }).click();
  await confirmStepUp(page, "Change app Example app");
  await expect(page.getByRole("status").filter({ hasText: "Changed with your passkey." })).toBeVisible();
  const { stepUps, log } = await mockLog();
  expect(stepUps).toHaveLength(1);
  expect(stepUps[0]!.summary).toContain("Loosens: automation: automated to interactive; mint_taint_floor lowered");
  const patches = log.filter((x) => x.method === "PATCH");
  expect(patches.map((x) => x.status)).toEqual([200, 200]);
  expect(JSON.parse(patches[1]!.requestBody)).toEqual({ automation: "interactive", mint_taint_floor: "none" });
});

test("granting agents:mint on an existing app asks for the floor and sends it, even none", async ({ signedIn: page, mockLog }) => {
  await go(page, "/apps/app_digestdigestdigestdigest");
  await page.getByRole("button", { name: "Change", exact: true }).click();
  await page.getByRole("checkbox", { name: /\(agents:mint\)/ }).check();
  await page.getByRole("checkbox", { name: /Tokens for its agents/ }).check();
  // The floor starts unset: no pre-filled none.
  await expect(page.getByLabel("Agent taint floor")).toHaveValue("");
  await page.getByRole("button", { name: /^Save/ }).click();
  await expect(page.getByText("Choose the taint agents of this app start with.")).toBeVisible();
  expect((await mockLog()).log.some((x) => x.method === "PATCH")).toBe(false);
  await page.getByLabel("Agent taint floor").selectOption("none");
  await axe(page, "grant agents:mint");
  await page.getByRole("button", { name: /^Save/ }).click();
  await confirmStepUp(page, "Change app Nightly digest");
  await expect(page.getByTestId("app-floor-value")).toHaveText("none");
  const patch = (await mockLog()).log.find((x) => x.method === "PATCH")!;
  expect(patch.status).toBe(200);
  expect(JSON.parse(patch.requestBody)).toMatchObject({ mint_taint_floor: "none", scopes: expect.arrayContaining(["agents:mint"]) as unknown });
});

test("turning client approvals on steps up and grants approvals:decide; lowering the age doesn't", async ({ signedIn: page, mockLog }) => {
  await go(page, `/apps/${board}`);
  await expect(page.getByTestId("app-client-approvals-value")).toContainText("off");
  await page.getByRole("button", { name: "Change", exact: true }).click();
  await page.getByRole("checkbox", { name: /signed_approval_decisions/ }).check();
  await page.getByRole("checkbox", { name: /approvals:read_all/ }).check();
  await page.getByLabel(/approval_max_age/).fill("600");
  await expect(page.getByText("Turning client approvals on loosens the app")).toBeVisible();
  await expect(page.getByText("A longer approval age loosens the app")).toBeVisible();
  await axe(page, "client approvals");
  await page.getByRole("button", { name: /^Save/ }).click();
  await confirmStepUp(page, "Change app Example app");
  await expect(page.getByTestId("app-client-approvals-value")).toContainText("every approval the person may decide");
  await expect(page.getByTestId("app-client-approvals-value")).toContainText("600 s");
  let { stepUps, log } = await mockLog();
  expect(stepUps).toHaveLength(1);
  expect(stepUps[0]!.summary).toContain("signed_approval_decisions turned on; approval_max_age raised");
  const first = log.filter((x) => x.method === "PATCH");
  expect(JSON.parse(first[0]!.requestBody)).toMatchObject({ signed_approval_decisions: true, approval_max_age: 600, scopes: expect.arrayContaining(["approvals:decide", "approvals:read_all"]) as unknown });
  // A shorter age narrows: no step-up.
  await page.getByRole("button", { name: "Change", exact: true }).click();
  await page.getByLabel(/approval_max_age/).fill("60");
  await page.getByRole("button", { name: /^Save/ }).click();
  await expect(page.getByTestId("app-client-approvals-value")).toContainText("60 s");
  ({ stepUps, log } = await mockLog());
  expect(stepUps).toHaveLength(1);
  expect(log.filter((x) => x.method === "PATCH").map((x) => x.status)).toEqual([200, 200]);
});

test("disabling an app deletes its watches and subscriptions", async ({ signedIn: page }) => {
  await go(page, `/apps/${board}`);
  await expect(page.locator("[data-testid=watch][data-status=active]")).toHaveCount(2);
  await expect(page.getByTestId("subscription")).toHaveCount(1);
  await page.getByRole("button", { name: "Disable" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Disable app" }).click();
  await expect(page.getByTestId("app-summary")).toContainText("disabled");
  await page.reload();
  await expect(page.getByText("No subscriptions.")).toBeVisible();
  await expect(page.getByTestId("watch")).toHaveCount(0);
});

test("a revoked app disappears from the user's apps and its watches are gone", async ({ signedIn: page }) => {
  await go(page, "/apps");
  const connected = page.getByTestId("connected-app");
  await expect(connected).toHaveCount(2);
  const boardCard = page.locator(`[data-testid=connected-app][data-id=${board}]`);
  await expect(boardCard).toContainText("work-github");
  await expect(boardCard).toContainText("team-slack");
  await expect(boardCard).toContainText("Give agents tokens");
  // Its access ends in days unless it is used: keeping it once needs no confirmation and moves the end.
  await boardCard.getByRole("button", { name: "Keep it: Example app" }).click();
  await expect(boardCard.getByTestId("access-end")).toContainText(/in\s30\s*d/);
  await expect(boardCard.getByRole("button", { name: "Keep it: Example app" })).toHaveCount(0);
  await boardCard.getByRole("button", { name: "Revoke Example app" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("its watches and subscriptions on your behalf are deleted");
  await dialog.getByRole("button", { name: "Revoke" }).click();
  await expect(connected).toHaveCount(1);
  await expect(boardCard).toHaveCount(0);
  await go(page, "/watches");
  await expect(page.getByTestId("watch")).toHaveCount(2); // another app's
  await expect(page.getByRole("region", { name: "Watches of Example app" })).toHaveCount(0);
});

test("watches show status, cadence, latency cap, last batch and gaps, per app or per user", async ({ signedIn: page }) => {
  await go(page, "/watches");
  await expect(page.getByTestId("watch")).toHaveCount(4);
  const gh = page.locator("[data-id=wat_boardgithubboardgithubboa]");
  await expect(gh).toContainText("github.issue.changed");
  await expect(gh).toContainText("work-github");
  await expect(gh).toContainText("within 1 min");
  await expect(gh).toContainText("every 15 s to 1 min");
  await expect(gh.getByTestId("watch-use")).toHaveText("may be an AI agent");
  await expect(gh.getByTestId("watch-last-batch")).toContainText("ago");
  await expect(gh.getByTestId("watch-last-gap")).toContainText("changes may have been missed");
  const slack = page.locator("[data-id=wat_boardslackboardslackboar]");
  await expect(slack).toContainText("source degraded");
  await expect(slack.getByTestId("watch-source")).toContainText("the service asked to slow down (retry_after)");
  await expect(slack.getByTestId("watch-source")).toContainText("about 2 min, over the 30 s cap");
  const digest = page.locator("[data-id=wat_digestgithubdigestgithub]");
  await expect(digest.getByTestId("watch-source")).toContainText("the service refused the credential (unauthorized)");
  await expect(page.getByRole("region", { name: "Watches of Example app" })).toBeVisible();
  await axe(page, "watches");
  await page.getByLabel("Group by").selectOption("user");
  await expect(page.getByTestId("watch-group")).toHaveCount(2);
  await expect(page.getByTestId("watch-group").first()).toContainText("you");
  // Pause and delete.
  await gh.getByRole("button", { name: /Pause watch github.issue.changed/ }).click();
  await expect(gh).toHaveAttribute("data-status", "paused");
  await expect(gh.getByTestId("watch-paused")).toContainText("paused by its owner or an admin");
  await gh.getByRole("button", { name: /Delete watch github.issue.changed/ }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete watch" }).click();
  await expect(page.getByTestId("watch")).toHaveCount(3);
});

test("subscriptions show their owner, backlog and stream, and can be deleted", async ({ signedIn: page }) => {
  await go(page, "/subscriptions");
  await expect(page.getByTestId("subscription")).toHaveCount(3);
  const s = page.locator("[data-id=sub_boardboardboardboardboard]");
  await expect(s).toContainText("stream open");
  await expect(s.getByTestId("subscription-backlog")).toHaveText("3 unacknowledged (kept 72 h at most)");
  await expect(page.locator("[data-id=sub_digestdigestdigestdigest]")).toContainText("2 dead letters after 50 deliveries");
  await axe(page, "subscriptions");
  await s.getByRole("button", { name: "Delete subscription board" }).click();
  await expect(page.getByRole("dialog")).toContainText("its queued events are gone at once");
  await page.getByRole("dialog").getByRole("button", { name: "Delete subscription" }).click();
  await expect(page.getByTestId("subscription")).toHaveCount(2);
});

test("the connection page shows a degraded source and what real time needs", async ({ signedIn: page }) => {
  await go(page, "/connections/con_slackslackslackslackslacks");
  const card = page.getByTestId("connection-watches");
  await expect(card.getByTestId("stream-note")).toContainText("Real time needs the stream credential; without it, messages arrive within 30 s.");
  await expect(card.getByTestId("stream-note")).toContainText("within about 2 min");
  await expect(card.getByTestId("connection-source-state")).toContainText("A source is degraded");
  await axe(page, "connection with watches");
  await go(page, "/connections/con_bbbbbbbbbbbbbbbbbbbbbbbbbb");
  await expect(page.getByTestId("connection-source-state")).toContainText("A source is failing");
  await expect(page.getByTestId("stream-note")).toHaveCount(0);
});

const appQuery = (scope = "ops:read events:watch agents:mint") =>
  "/authorize?" +
  new URLSearchParams({
    response_type: "code",
    client_id: board,
    redirect_uri: "https://board.example/callback",
    code_challenge: "a".repeat(43),
    code_challenge_method: "S256",
    state: "st-9",
    scope,
    resource: "https://gw.test/v1",
  }).toString();

test("the consent page says that an app its person keeps stays kept, and nothing of the kind for another", async ({ signedIn: page }) => {
  await go(page, appQuery());
  await expect(page.getByTestId("consent-request")).toContainText("Example app");
  await expect(page.getByTestId("consent-connections")).toBeVisible();
  await expect(page.getByText("You keep this app until you end it.")).toHaveCount(0);
  await go(page, "/apps");
  const card = page.locator(`[data-testid=connected-app][data-id=${board}]`);
  await card.getByRole("button", { name: "Keep until I end it: Example app" }).click();
  await confirmStepUp(page, "Keep an access until you end it");
  await expect(card.getByTestId("access-end")).toContainText("When you end it");
  await go(page, appQuery());
  await expect(page.getByText("You keep this app until you end it.")).toBeVisible();
  await axe(page, "consent of a kept app");
});

test("the consent page can't grant a connection the user unticked", async ({ page, violations, authenticator, mockLog }) => {
  void violations;
  void authenticator;
  // The app's redirect leaves for another origin: answer it here so the test sees where the browser was sent.
  await page.route("https://board.example/**", (r) => r.fulfill({ status: 200, contentType: "text/plain", body: "back at the app" }));
  await page.goto(appQuery());
  await enrol(page);
  const req = page.getByTestId("consent-request");
  await expect(req).toContainText("Example app");
  // Scopes in plain words, with the raw scope beside them.
  await expect(req.getByTestId("consent-scopes")).toContainText("Give agents tokens");
  await expect(req.getByTestId("consent-scopes")).toContainText("Watch connections it may read for new events.");
  const list = req.getByTestId("consent-connections");
  const github = list.getByRole("checkbox", { name: /work-github/ });
  const slack = list.getByRole("checkbox", { name: /team-slack/ });
  await expect(github).toBeChecked();
  await expect(slack).toBeChecked();
  await axe(page, "app consent");
  await slack.uncheck();
  await req.getByRole("button", { name: "Allow with passkey" }).click();
  await expect(page.getByRole("dialog", { name: "Confirm with your passkey" })).toContainText("Connections: work-github");
  await confirmStepUp(page, "Sign in a client");
  await page.waitForURL(/board\.example\/callback\?/);
  expect(new URL(page.url()).searchParams.get("code")).toBe("mock-code");
  const { consent, log, stepUps } = (await mockLog()) as Awaited<ReturnType<typeof mockLog>> & { consent?: { app: string; connections: string[] } };
  expect(consent).toEqual({ app: board, connections: ["con_bbbbbbbbbbbbbbbbbbbbbbbbbb"], rules: [] });
  const sent = JSON.parse(log.find((x) => x.path === "/v1/auth/authorize/decision")!.requestBody) as { connections: string[] };
  expect(sent.connections).toEqual(["con_bbbbbbbbbbbbbbbbbbbbbbbbbb"]);
  expect(stepUps.at(-1)?.summary).toContain("Connections: work-github");
  expect(stepUps.at(-1)?.summary).not.toContain("team-slack");
});

test("unticking every connection grants none", async ({ page, violations, authenticator, mockLog }) => {
  void violations;
  void authenticator;
  await page.route("https://board.example/**", (r) => r.fulfill({ status: 200, contentType: "text/plain", body: "back at the app" }));
  await page.goto(appQuery("ops:read"));
  await enrol(page);
  const list = page.getByTestId("consent-connections");
  // Wait for the offered connections before collecting them: all() doesn't wait.
  await expect(list.getByRole("checkbox", { checked: true })).toHaveCount(2);
  for (const c of await list.getByRole("checkbox").all()) await c.uncheck();
  await expect(list).toContainText("the app can't sign in");
  await page.getByRole("button", { name: "Allow with passkey" }).click();
  await expect(page.getByRole("dialog", { name: "Confirm with your passkey" })).toContainText("Connections: none");
  await confirmStepUp(page, "Sign in a client");
  await page.waitForURL(/board\.example\/callback\?/);
  const { consent } = (await mockLog()) as Awaited<ReturnType<typeof mockLog>> & { consent?: { connections: string[] } };
  expect(consent?.connections).toEqual([]);
});
