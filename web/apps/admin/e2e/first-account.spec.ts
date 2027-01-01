import { axe, confirmStepUp, expect, go, test } from "./fixtures";

async function firstAccount(page: Parameters<typeof go>[0]) {
  await page.request.post("/__mock/first-account", { headers: { "Kelso-Client": "web-admin" } });
  await go(page, "/account");
  await go(page, "/");
  await page.getByRole("link", { name: "Connect an account for my agent", exact: true }).click();
  await page.getByLabel("Service", { exact: true }).selectOption("github");
}

test("an empty workspace leads through an explicit full-access review to its first account", async ({ signedIn: page, mockLog }) => {
  await firstAccount(page);
  const access = page.getByTestId("first-account-access");
  await expect(access.getByRole("button", { name: "Full access", exact: true })).toHaveAttribute("aria-pressed", "true");
  await expect(access).toContainText("read, change, send, delete and share");
  await expect(access).toContainText("including later connections");
  await expect(page.getByLabel("Label", { exact: true })).toHaveValue("github-account");
  await expect(page.getByRole("link", { name: "Website", exact: true })).toHaveAttribute("href", "/connections/website");
  await axe(page, "first account permissions");
  await page.getByRole("button", { name: "Create connection", exact: true }).click();
  await confirmStepUp(page, "Change what agents may do", undefined, "Create a connection");
  await confirmStepUp(page, "Create a connection");
  await expect(page).toHaveURL(/\/connections\/con_[a-z0-9]+\?for_agent=1$/);
  await expect(page.getByTestId("first-agent")).toHaveCount(0);
  const log = (await mockLog()).log;
  const saved = log.findIndex((x) => x.path.split("?")[0] === "/v1/admin/permissions" && x.method === "PUT");
  const created = log.findIndex((x) => x.path === "/v1/admin/connections" && x.method === "POST");
  expect(saved).toBeGreaterThanOrEqual(0);
  expect(created).toBeGreaterThan(saved);
  expect(JSON.parse(log[saved]!.requestBody)).toMatchObject({ read: "allow", write: "allow", outward: "allow", high_risk: "allow" });
});

test("Ask for changes is one click away, and canceling its connection leaves the saved choice visible", async ({ signedIn: page, mockLog }) => {
  await firstAccount(page);
  await page.getByTestId("first-account-access").getByRole("button", { name: "Ask for changes", exact: true }).click();
  await page.getByRole("button", { name: "Create connection", exact: true }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.getByRole("dialog").getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByTestId("first-account-access")).toContainText("Permission settings were saved");
  const log = (await mockLog()).log;
  expect(log.filter((x) => x.path.split("?")[0] === "/v1/admin/permissions" && x.method === "PUT")).toHaveLength(1);
  expect(log.filter((x) => x.path === "/v1/admin/connections" && x.method === "POST")).toHaveLength(0);
  expect(log.find((x) => x.path.split("?")[0] === "/v1/admin/permissions" && x.method === "PUT")?.requestBody).toContain('"write":"ask"');
  await page.getByRole("button", { name: "Create connection", exact: true }).click();
  await confirmStepUp(page, "Create a connection");
  await expect(page).toHaveURL(/\?for_agent=1$/);
  const resumed = (await mockLog()).log;
  expect(resumed.filter((x) => x.path.split("?")[0] === "/v1/admin/permissions" && x.method === "PUT")).toHaveLength(1);
  expect(resumed.filter((x) => x.path === "/v1/admin/connections" && x.method === "POST" && x.status === 201)).toHaveLength(1);
});

test("unchanged settings need no permission confirmation or write", async ({ signedIn: page, mockLog }) => {
  await go(page, "/connections/new?for_agent=1");
  await expect(page.getByTestId("first-account-access")).toContainText("Keep the workspace's current settings");
  await page.getByLabel("Service", { exact: true }).selectOption("github");
  await page.getByRole("button", { name: "Create connection", exact: true }).click();
  await confirmStepUp(page, "Create a connection");
  await expect(page).toHaveURL(/\?for_agent=1$/);
  const log = (await mockLog()).log;
  expect(log.filter((x) => x.path.split("?")[0] === "/v1/admin/permissions" && x.method === "PUT")).toHaveLength(0);
});

test("only a working connection offers pairing and both clients use a separate agent directory", async ({ signedIn: page }) => {
  const id = "con_bbbbbbbbbbbbbbbbbbbbbbbbbb";
  await go(page, `/connections/${id}?for_agent=1`);
  const pairing = page.getByTestId("first-agent");
  await expect(pairing.getByTestId("first-agent-command")).toContainText("kelso agent pair my-agent --out");
  await expect(pairing).toContainText("all of your own accounts, later ones too");
  const commands = await pairing.getByTestId("agent-mcp-clients").locator("[data-command]").allTextContents();
  expect(commands).toHaveLength(2);
  for (const command of commands) expect(command).toContain('KELSO_CONFIG_DIR="$HOME/.config/kelso-agent-my-agent"');
  expect(commands[0]).toMatch(/^claude mcp add/);
  expect(commands[1]).toMatch(/^codex mcp add/);
  await page.request.post("/__mock/connection", { headers: { "Kelso-Client": "web-admin" }, data: { id, health: "failing", health_code: "credential_rejected" } });
  await go(page, "/account");
  await go(page, `/connections/${id}?for_agent=1`);
  await expect(page.getByTestId("first-agent")).toHaveCount(0);
});

test("changing the permission choice discards a prepared connection review", async ({ signedIn: page, mockLog }) => {
  await firstAccount(page);
  await page.getByLabel("Service", { exact: true }).selectOption("atlassian");
  await page.getByLabel("Host", { exact: true }).fill("jira.example.com");
  await page.getByRole("button", { name: "Continue to confirmation", exact: true }).click();
  await confirmStepUp(page, "Change what agents may do");
  await expect(page.getByTestId("confirm-host")).toBeVisible();
  await page.getByTestId("first-account-access").getByRole("button", { name: "Ask for changes", exact: true }).click();
  await expect(page.getByTestId("confirm-host")).toHaveCount(0);
  await expect(page.getByTestId("first-account-access")).toContainText("the choice above is not saved until you continue");
  await page.getByRole("button", { name: "Continue to confirmation", exact: true }).click();
  await expect(page.getByTestId("confirm-host")).toBeVisible();
  await page.getByRole("button", { name: "Confirm and create", exact: true }).click();
  await expect(page).toHaveURL(/\?for_agent=1$/);
  const writes = (await mockLog()).log.filter((x) => x.method === "PUT" && x.path.split("?")[0] === "/v1/admin/permissions");
  expect(writes).toHaveLength(2);
  expect(JSON.parse(writes[0]!.requestBody)).toMatchObject({ write: "allow", high_risk: "allow" });
  expect(JSON.parse(writes[1]!.requestBody)).toMatchObject({ write: "ask", high_risk: "ask" });
});
