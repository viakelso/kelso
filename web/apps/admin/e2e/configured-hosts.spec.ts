// Configured hosts (26 Owner-confirmed connections): the new-connection form asks the connector's host, shows where
// the credential will be sent, creates a provider's site with the step-up, and a self-hosted one with an owner
// confirmation decoded from the statement's own bytes.
import { axe, confirmStepUp, expect, go, test } from "./fixtures";

test("a provider's site is created with the step-up", async ({ signedIn: page, mockLog }) => {
  await go(page, "/connections/new");
  await page.getByLabel("Service").selectOption("atlassian");
  const host = page.getByLabel("Host");
  await expect(host).toBeVisible();
  await host.fill("acme.atlassian.net");
  await expect(page.getByTestId("sends-to")).toContainText("https://acme.atlassian.net/rest/api/2/");
  await expect(page.getByTestId("sends-to")).toContainText("run by the service's provider");
  await page.getByLabel("Label").fill("jira-cloud");
  await axe(page, "new connection with a host");
  await page.getByRole("button", { name: "Create connection" }).click();
  // The dialog names the host as the form does, beside the other capitalised labels.
  await expect(page.getByRole("dialog", { name: "Confirm with your passkey" })).toContainText(/Host:\s*acme\.atlassian\.net/);
  await confirmStepUp(page, "Create a connection");
  await expect(page.getByTestId("connection-fence")).toContainText("https://acme.atlassian.net/rest/api/2/");
  await expect(page.getByText(/^Fixed for this connection: another host is a new connection/)).toBeVisible();
  const creates = (await mockLog()).log.filter((x) => x.method === "POST" && x.path === "/v1/admin/connections");
  expect(JSON.parse(creates.at(-1)!.requestBody)).toMatchObject({ connector: "atlassian", config: { host: "acme.atlassian.net" } });
  expect(creates.at(-1)!.requestBody).not.toContain("confirmation");
});

test("a self-hosted server is confirmed with the owner's passkey", async ({ signedIn: page, mockLog }) => {
  await go(page, "/connections/new");
  await page.getByLabel("Service").selectOption("atlassian");
  await page.getByLabel("Host").fill("jira.example.com");
  await expect(page.getByTestId("sends-to")).toContainText("https://jira.example.com/rest/api/2/");
  await expect(page.getByTestId("sends-to")).toContainText("you confirm this exact host with your passkey");
  await page.getByLabel("Label").fill("jira-dc");
  await page.getByRole("button", { name: "Continue to confirmation" }).click();
  const confirm = page.getByTestId("confirm-host");
  await expect(confirm).toContainText("jira.example.com");
  await expect(confirm).toContainText("https://jira.example.com/rest/api/2/");
  // The whole ceiling the passkey confirms, not only the access level.
  await expect(confirm.getByTestId("confirm-ceiling-operations")).not.toBeEmpty();
  await expect(confirm.getByTestId("confirm-ceiling-raw-http")).not.toBeEmpty();
  await expect(confirm.getByTestId("confirm-ceiling-mcp")).not.toBeEmpty();
  await expect(confirm.getByTestId("confirm-ceiling-rate")).toContainText("burst");
  await axe(page, "owner confirmation");
  await page.getByRole("button", { name: "Confirm and create" }).click();
  await expect(page.getByTestId("connection-fence")).toContainText("https://jira.example.com/rest/api/2/");
  const log = (await mockLog()).log;
  const create = log.filter((x) => x.method === "POST" && x.path === "/v1/admin/connections").at(-1)!;
  expect(create.status).toBe(201);
  expect(JSON.parse(create.requestBody)).toMatchObject({ config: { host: "jira.example.com" }, confirmation: { statement: expect.any(String) } });
});

test("a statement for another host is refused before the passkey is asked", async ({ signedIn: page }) => {
  // The gateway (here, a tampered answer) offers a statement for another host than the one typed.
  await page.route("**/v1/admin/connections/confirmation", async (r) => {
    const res = await r.fetch({ postData: r.request().postData()!.replace("jira.example.com", "evil.example.com") });
    await r.fulfill({ response: res });
  });
  await go(page, "/connections/new");
  await page.getByLabel("Service").selectOption("atlassian");
  await page.getByLabel("Host").fill("jira.example.com");
  await page.getByLabel("Label").fill("jira-dc");
  await page.getByRole("button", { name: "Continue to confirmation" }).click();
  await expect(page.getByText("the statement is for another connection than the one entered")).toBeVisible();
  await expect(page.getByTestId("confirm-host")).toHaveCount(0);
});

test("a connector's settings are asked with their defaults and need no confirmation", async ({ signedIn: page, mockLog }) => {
  // Google's fence takes no config, but its manifest declares sizing settings (09 Connection settings).
  await go(page, "/connections/new");
  await page.getByLabel("Service").selectOption("google");
  const items = page.getByLabel("max_items", { exact: true });
  // None of them has to be seen for a first connection.
  await expect(items).toBeHidden();
  await page.getByText("Advanced settings").click();
  await expect(items).toBeVisible();
  await expect(items).toHaveAttribute("placeholder", "100");
  await expect(page.getByLabel("max_body_chars", { exact: true })).toHaveAttribute("placeholder", "200000");
  await expect(page.getByTestId("sends-to")).toHaveCount(0);
  await items.fill("0");
  await expect(items).toHaveAttribute("aria-invalid", "true");
  await items.fill("500");
  await page.getByLabel("Label").fill("mail-big");
  await axe(page, "new connection with settings");
  await page.getByRole("button", { name: "Create connection" }).click();
  await expect(page.getByRole("dialog", { name: "Confirm with your passkey" })).toContainText(/max_items:\s*500/);
  await confirmStepUp(page, "Create a connection");
  const creates = (await mockLog()).log.filter((x) => x.method === "POST" && x.path === "/v1/admin/connections");
  expect(JSON.parse(creates.at(-1)!.requestBody)).toMatchObject({ connector: "google", config: { max_items: "500" } });
  expect(Object.keys(JSON.parse(creates.at(-1)!.requestBody).config)).toEqual(["max_items"]);
  expect(creates.at(-1)!.requestBody).not.toContain("confirmation");
});

test("that one app serves agents too is stated by a box that starts unticked", async ({ signedIn: page, mockLog }) => {
  await go(page, "/connections/new");
  await page.getByLabel("Service").selectOption("google");
  const box = page.getByRole("checkbox", { name: "one_app" });
  await page.getByText("Advanced settings").click();
  await expect(box).not.toBeChecked();
  await expect(box).toHaveAccessibleDescription(/marked at Google for use by an AI agent/);
  await page.getByLabel("Label").fill("mail-one");
  await box.check();
  await box.uncheck();
  await box.check();
  await axe(page, "new connection with a statement");
  await page.getByRole("button", { name: "Create connection" }).click();
  await confirmStepUp(page, "Create a connection");
  const creates = (await mockLog()).log.filter((x) => x.method === "POST" && x.path === "/v1/admin/connections");
  expect(JSON.parse(creates.at(-1)!.requestBody).config).toEqual({ one_app: "yes" });
  // A setting that is no part of an address says nothing about the host.
  await expect(page.getByText("one_app", { exact: true })).toBeVisible();
  await expect(page.getByText(/^Fixed for this connection/)).toHaveCount(0);
});
