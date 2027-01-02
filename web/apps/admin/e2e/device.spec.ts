// Device confirm (22 Screens: Device confirm): the code from the verification URI, approve with step-up, deny without.
import { githubID } from "../mock/ids";
import { axe, confirmStepUp, enrol, expect, go, origin, test } from "./fixtures";

test("approve a device code with step-up, arriving from the verification URI", async ({ page, violations, authenticator, mockLog }) => {
  void violations;
  void authenticator;
  await page.goto("/device?user_code=wdjb-mjht");
  await enrol(page);
  await expect(page.getByLabel("Code")).toHaveValue("WDJB-MJHT");
  await page.getByRole("button", { name: "Look up" }).click();
  const req = page.getByTestId("device-request");
  await expect(req).toContainText("kelso-cli");
  await expect(req).toContainText("Read through connections");
  await expect(req).toContainText("ops:read");
  await axe(page, "device confirm");
  await req.getByRole("button", { name: "Approve with passkey" }).click();
  await confirmStepUp(page, "Sign in a device");
  await expect(req).toContainText("Approved. Go back to your terminal");
  const { stepUps } = await mockLog();
  expect(stepUps[0]?.summary).toContain("Code: WDJB-MJHT");
});

test("deny a device code", async ({ signedIn: page }) => {
  await go(page, "/device");
  await page.getByLabel("Code").fill("wdjb mjht".replace(" ", "-"));
  await page.getByRole("button", { name: "Look up" }).click();
  await page.getByTestId("device-request").getByRole("button", { name: "Deny" }).click();
  await expect(page.getByTestId("device-request")).toContainText("This request is denied.");
});

test("an unknown code shows an error", async ({ signedIn: page }) => {
  await go(page, "/device");
  await page.getByLabel("Code").fill("ZZZZ-ZZZZ");
  await page.getByRole("button", { name: "Look up" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
});

test("narrow the scopes before approving; the step-up and the grant carry only what stays ticked", async ({ signedIn: page, mockLog }) => {
  await go(page, "/device?user_code=WDJB-MJHT");
  await page.getByRole("button", { name: "Look up" }).click();
  const req = page.getByTestId("device-request");
  await req.getByRole("checkbox", { name: /Change things through connections/ }).uncheck();
  await req.getByRole("checkbox", { name: /Wait for its own approvals/ }).uncheck();
  await req.getByRole("button", { name: "Approve narrowed access" }).click();
  await confirmStepUp(page, "Sign in a device");
  await expect(req).toContainText("Approved. Go back to your terminal");
  await expect(req).toContainText("Granted access");
  await expect(req).not.toContainText("ops:write");
  const { stepUps, log } = await mockLog();
  expect(stepUps.at(-1)?.summary).toContain("ops:read catalog:read");
  const decision = log.find((e) => e.path.endsWith("/decision") && e.status === 200);
  expect(JSON.parse(decision!.requestBody).scopes).toEqual(["ops:read", "catalog:read"]);
});

// Pairing names are somebody else's text, and personal reach must not silently include shared accounts.
for (const reach of ["personal", "connection", "all"] as const) {
  test(`pair an agent with explicit ${reach} reach`, async ({ signedIn: page, mockLog }) => {
    await page.request.post(`${origin()}/__mock/agent-pairing`, { data: {
      user_code: "PAIR-CODE", client_id: "kelso-cli", status: "pending", scopes: ["ops:read", "ops:write", "catalog:read", "approvals:wait"], expires_at: new Date(Date.now() + 600_000).toISOString(),
      pairing: { id: "agt_pair", name: 'kelso "trusted"', machine: '<b>my laptop</b>', jkt: "pairing-key-fingerprint", connection: githubID },
    } });
    await go(page, "/device?user_code=PAIR-CODE&agent=1");
    await page.getByRole("button", { name: "Look up" }).click();
    const req = page.getByTestId("device-request");
    await expect(req).toContainText('kelso "trusted"');
    await expect(req).toContainText("<b>my laptop</b>");
    await expect(req.locator("b")).toHaveCount(0);
    await expect(req.getByTestId("outlasts-hint")).toContainText("This agent is yours and ends when you leave the workspace.");
    await expect(req.getByRole("radio", { name: "All of my own accounts, later ones too", exact: true })).toBeChecked();
    if (reach === "connection") await req.getByRole("radio", { name: /Only this account:/ }).check();
    if (reach === "all") await req.getByRole("radio", { name: /Include workspace accounts/ }).check();
    await req.getByRole("button", { name: /Pair this agent/ }).click();
    await confirmStepUp(page, "Give this agent its own login", ["Key fingerprint: pairing-key-fingerprint", reach === "personal" ? "Accounts: all of your own accounts, later ones too; no workspace accounts or other people's accounts" : reach === "all" ? "Accounts: every account you can use, including workspace accounts and other people's accounts, later ones too" : "Account: only this account"]);
    await expect(req).toContainText("Approved. Go back to your terminal: the command finishes there, and asks about Claude Code and codex");
    // The code's end is no end of the login, and the client that carried the request is not its heading.
    await expect(req).not.toContainText("expires");
    await expect(req).not.toContainText("kelso-cli");
    const { log } = await mockLog();
    const decision = log.filter((e) => e.path.endsWith("/decision") && e.status === 200).at(-1);
    expect(JSON.parse(decision!.requestBody).pairing).toEqual({ reach });
  });
}

test("end an agent pairing that somebody else started without a passkey prompt", async ({ signedIn: page, mockLog }) => {
  await page.request.post(`${origin()}/__mock/agent-pairing`, { data: {
    user_code: "PAIR-CODE", client_id: "kelso-cli", status: "pending", scopes: ["ops:read"], expires_at: new Date(Date.now() + 600_000).toISOString(),
    pairing: { id: "agt_pair", name: "stranger", machine: "another computer", jkt: "pairing-key-fingerprint" },
  } });
  await go(page, "/device?user_code=PAIR-CODE&agent=1");
  await page.getByRole("button", { name: "Look up" }).click();
  await page.getByRole("button", { name: "This wasn’t me", exact: true }).click();
  await expect(page.getByTestId("device-request")).toContainText("This request is denied.");
  expect((await mockLog()).stepUps).toHaveLength(0);
});
