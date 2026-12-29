// Grant rules and the add-account link (27 Connection grant rules for apps), against the mock with the production CSP
// and Trusted Types, at phone and desktop width, with zero violations and axe clean.
import { githubPAT } from "../mock/canary";
import { axe, confirmStepUp, expect, go, type MockLog, origin, test } from "./fixtures";

const board = "app_boardboardboardboardboard";
const github = "con_bbbbbbbbbbbbbbbbbbbbbbbbbb";
const back = "https://board.example/accounts?tab=1";
const link = (q: Record<string, string>) => `/connections/new?${new URLSearchParams({ app: board, connector: "slack", ...q }).toString()}`;
const sent = (l: MockLog, method: string) => l.log.filter((x) => x.method === method && x.path.startsWith("/v1/me/apps/")).map((x) => x.path);

/** appPage plays the app's own page, so the way back can be followed. */
async function appPage(page: import("@playwright/test").Page) {
  await page.route("https://board.example/**", (r) => r.fulfill({ contentType: "text/html", body: "<title>board</title>" }));
}

/** connect stores a token on the connection whose page is open. */
async function connect(page: import("@playwright/test").Page) {
  const paste = page.getByTestId("paste-token");
  await page.getByText("Or paste a token instead").click();
  await paste.getByLabel("Token").fill(githubPAT("link"));
  await paste.getByRole("button", { name: "Seal and store with passkey" }).click();
  await confirmStepUp(page, /Rotate a credential|Store a credential/);
}

test("the add-account link: create, one confirmation, and back to the app with the connection", async ({ signedIn: page, mockLog }) => {
  await appPage(page);
  await go(page, link({ return_to: back }));
  await expect(page.getByTestId("app-link")).toContainText("Example app sent you here to add an account.");
  await expect(page.getByLabel("Service")).toHaveValue("slack");
  await axe(page, "add-account link");
  await page.getByLabel("Label").fill("second-slack");
  await page.getByRole("button", { name: "Create" }).click();
  await confirmStepUp(page, "Create a connection");
  const card = page.getByTestId("app-access");
  await expect(card).toContainText("Example app sent you here to add an account.");
  await expect(card.locator(`[data-id="${board}"]`)).toContainText("can't use it");
  await axe(page, "connection page after an add-account link");
  // Creating it gave the app nothing: the app gets it only with this confirmation.
  expect(sent(await mockLog(), "PUT")).toEqual([]);
  await card.getByRole("button", { name: "Let Example app use it" }).click();
  await confirmStepUp(page, "Let an app use a connection");
  await expect(card.locator(`[data-id="${board}"]`)).toContainText("may use it");
  expect((await mockLog()).stepUps.at(-1)?.summary).toContain("App: Example app; Connection: slack@second-slack");
  const id = new URL(page.url()).pathname.split("/").pop()!;
  // The app may use it, but it has no account yet: that isn't connected.
  await expect(card).toContainText("it has no account yet");
  await connect(page);
  await expect(card).not.toContainText("it has no account yet");
  await card.getByRole("button", { name: "Back to Example app" }).click();
  await page.waitForURL("https://board.example/**");
  expect(page.url()).toBe(`${back}&connection=${id}&result=connected`);
});

test("the add-account link: leaving without adding says cancelled; another origin and an unknown app get no way back", async ({ signedIn: page }) => {
  await go(page, link({ return_to: "https://evil.example/" }));
  await expect(page.getByTestId("return-refused")).toBeVisible();
  await expect(page.getByTestId("app-return")).toHaveCount(0);
  await go(page, link({ app: "app_unknownunknownunknown", return_to: back }));
  await expect(page.getByTestId("app-link")).toContainText("isn't one you connected");
  await expect(page.getByTestId("app-return")).toHaveCount(0);
  await appPage(page);
  await go(page, link({ return_to: back }));
  await page.getByRole("button", { name: "Back to Example app" }).click();
  await page.waitForURL("https://board.example/**");
  expect(page.url()).toBe(`${back}&result=cancelled`);
});

test("the add-account link: a connection the app may use without an account goes back as pending, by the step or by a rule", async ({ signedIn: page }) => {
  await appPage(page);
  const leave = async (label: string) => {
    await page.getByLabel("Label").fill(label);
    await page.getByRole("button", { name: "Create" }).click();
    await confirmStepUp(page, "Create a connection");
    return async () => {
      await expect(page.getByTestId("app-access")).toContainText("Example app may use this connection, but it has no account yet");
      const id = new URL(page.url()).pathname.split("/").pop()!;
      await page.getByRole("button", { name: "Back to Example app" }).click();
      await page.waitForURL("https://board.example/**");
      expect(page.url()).toBe(`${back}&connection=${id}&result=pending`);
    };
  };
  await go(page, link({ return_to: back }));
  const byStep = await leave("by-step");
  await page.getByRole("button", { name: "Let Example app use it" }).click();
  await confirmStepUp(page, "Let an app use a connection");
  await byStep();

  await page.goto(`${origin()}/apps`);
  const app = page.locator(`[data-testid="connected-app"][data-id="${board}"]`);
  await app.getByLabel("Let Example app use more").selectOption("rule:slack");
  await app.getByRole("button", { name: "Allow" }).click();
  await confirmStepUp(page, "Let an app use connections you add later");
  await expect(app.getByRole("list", { name: "Connections you add later" })).toContainText("every new Slack connection");
  await go(page, link({ return_to: back }));
  await (await leave("by-rule"))();
});

test("the add-account link: a service no broker offers is said and nothing else is picked", async ({ signedIn: page }) => {
  await go(page, link({ connector: "nosuch", return_to: back }));
  await expect(page.getByTestId("not-offered")).toContainText("nosuch was asked for");
  await expect(page.getByLabel("Service")).toHaveValue("");
  await axe(page, "a service that isn't offered");
  await page.getByLabel("Service").selectOption("slack");
  await expect(page.getByLabel("Service")).toHaveValue("slack");
});

test("a rule set on the Apps page adds a new connection to the app without asking again", async ({ signedIn: page, mockLog }) => {
  await go(page, "/apps");
  const app = page.locator(`[data-testid="connected-app"][data-id="${board}"]`);
  await app.getByLabel("Let Example app use more").selectOption("rule:slack");
  await app.getByRole("button", { name: "Allow" }).click();
  await confirmStepUp(page, "Let an app use connections you add later");
  await expect(app.getByRole("list", { name: "Connections you add later" })).toContainText("every new Slack connection");
  await axe(page, "apps with a rule");
  await go(page, "/connections/new?connector=slack");
  await expect(page.getByTestId("app-joins").filter({ hasText: "Example app" })).toBeVisible();
  await page.getByLabel("Label").fill("third-slack");
  await page.getByRole("button", { name: "Create" }).click();
  await confirmStepUp(page, "Create a connection");
  await expect(page.getByTestId("app-access").locator(`[data-id="${board}"]`)).toContainText("may use it");
  // Taking the rule or a connection away needs no passkey.
  const before = (await mockLog()).stepUps.length;
  await go(page, "/apps");
  await app.getByRole("button", { name: "Stop Example app using every new Slack connection" }).click();
  await expect(app.getByRole("list", { name: "Connections you add later" })).toContainText("none");
  await app.getByRole("button", { name: "Stop Example app using third-slack" }).click();
  await expect(app.getByRole("list", { name: "Connections", exact: true })).not.toContainText("third-slack");
  const log = await mockLog();
  expect(log.stepUps).toHaveLength(before);
  expect(sent(log, "DELETE")).toHaveLength(2);
});

test("the connection page takes a connection away from an app at once", async ({ signedIn: page }) => {
  await go(page, `/connections/${github}`);
  const item = page.getByTestId("app-access").locator(`[data-id="${board}"]`);
  await item.getByRole("button", { name: "Remove: stop Example app using this connection" }).click();
  await expect(item).toContainText("can't use it");
});

test("the consent page offers rules, none ticked at first, and names them in the step-up", async ({ signedIn: page, mockLog }) => {
  const q = new URLSearchParams({ response_type: "code", client_id: board, redirect_uri: "https://board.example/callback", code_challenge: "c".repeat(43), code_challenge_method: "S256", state: "s", scope: "ops:read", resource: `${new URL(page.url()).origin}/v1` });
  await appPage(page);
  await go(page, `/authorize?${q.toString()}`);
  const rules = page.getByTestId("consent-rules");
  await expect(rules.getByRole("checkbox", { checked: true })).toHaveCount(0);
  await rules.getByRole("checkbox", { name: "GitHub" }).check();
  await axe(page, "consent rules");
  await page.getByRole("button", { name: /^Allow/ }).click();
  await confirmStepUp(page, "Sign in a client");
  await page.waitForURL("https://board.example/**");
  const got = (await mockLog()) as MockLog & { consent?: { rules: string[] } };
  expect(got.consent?.rules).toEqual(["github"]);
  expect(got.stepUps.at(-1)?.summary).toContain("Added later: every new GitHub connection");
});

test("a plain member adds a personal connection by the add-account link, with only what a member may read", async ({ signedIn: page, mockLog }) => {
  // Leave the owner's Home first: what it is still loading would be answered as the member's.
  await page.goto("about:blank");
  await page.request.post(`${origin()}/__mock/team`, { data: { viewer: "member" }, headers: { "Kelso-Client": "web-admin" } });
  await appPage(page);
  await page.goto(link({ return_to: back }));
  await expect(page.getByTestId("app-link")).toContainText("Example app sent you here to add an account.");
  await expect(page.getByLabel("Service")).toHaveValue("slack");
  expect(await page.getByLabel("Service").getByRole("option").count()).toBeGreaterThan(1);
  await expect(page.getByLabel("Shared or personal").getByRole("option")).toHaveText(["personal"]);
  await expect(page.getByRole("alert")).toHaveCount(0);
  await axe(page, "add-account link as a member");
  await page.getByLabel("Label").fill("my-slack");
  await page.getByRole("button", { name: "Create" }).click();
  await confirmStepUp(page, "Create a connection");
  await expect(page.getByTestId("page-account")).toBeVisible();
  const card = page.getByTestId("app-access");
  await card.getByRole("button", { name: "Let Example app use it" }).click();
  await confirmStepUp(page, "Let an app use a connection");
  await connect(page);
  await expect(card).not.toContainText("it has no account yet");
  await expect(page.getByRole("alert")).toHaveCount(0);
  await axe(page, "a member's new connection");
  const id = new URL(page.url()).pathname.split("/").pop()!;
  await card.getByRole("button", { name: "Back to Example app" }).click();
  await page.waitForURL("https://board.example/**");
  expect(page.url()).toBe(`${back}&connection=${id}&result=connected`);
  const { log } = await mockLog();
  const made = log.find((x) => x.method === "POST" && x.path === "/v1/admin/connections" && x.status === 201)!;
  expect((JSON.parse(made.requestBody) as { scope: string }).scope).toBe("personal");
  // The page asks for nothing that a member is refused.
  expect(log.filter((x) => x.status === 403).map((x) => `${x.method} ${x.path}`)).toEqual([]);
});

test("a member of a gateway without services is sent to an admin, not to a page they can't open", async ({ signedIn: page }) => {
  await page.route("**/v1/catalog/connectors", (r) => r.fulfill({ json: { items: [], broker_groups: [{ id: "bgr_empty", name: "default", confirmation_required: false }] } }));
  await go(page, "/connections/new");
  await expect(page.getByTestId("no-connectors").getByRole("link", { name: "Go to Brokers" })).toBeVisible();
  await page.request.post(`${origin()}/__mock/team`, { data: { viewer: "member" }, headers: { "Kelso-Client": "web-admin" } });
  await page.goto("/connections/new");
  await expect(page.getByTestId("no-connectors")).toContainText("Ask an owner or admin");
  await expect(page.getByTestId("no-connectors").getByRole("link")).toHaveCount(0);
});
