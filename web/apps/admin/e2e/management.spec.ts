// Broker management modes and locks (27): the admin follows what the broker host chose. A fully locked connection
// shows the host's commands instead of the credential form, a read-only lock shows its maximum, a local broker's
// connection without an account takes its first credential on the host; a confirmed group sends a new connection to
// the owner's passkey confirmation; a passkey the broker pins is named before and after it is removed.
import { axe, confirmStepUp, expect, go, origin, test } from "./fixtures";

const github = "con_bbbbbbbbbbbbbbbbbbbbbbbbbb";

const manage = (page: import("@playwright/test").Page, body: Record<string, unknown>) =>
  page.request.post(`${origin()}/__mock/management`, { data: body, headers: { "Kelso-Client": "web-admin" } });

test("a connection fully locked on the broker host shows the host's commands, not the credential form", async ({ signedIn: page }) => {
  await manage(page, { lock: github, full: true });
  await go(page, `/connections/${github}`);
  await expect(page.getByTestId("locked-badge")).toHaveText("locked on the broker host");
  const locked = page.getByTestId("locked");
  await expect(locked).toContainText(`kelso-broker lock clear ${github}`);
  await expect(locked).toContainText(`kelso-broker credential set --connection ${github}`);
  await expect(page.getByLabel("Token")).toHaveCount(0);
  await axe(page, "locked connection");
  // Disabling still works.
  await page.getByRole("button", { name: "Disable" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Disable" }).click();
  await expect(page.getByText("To re-enable, run on the broker host:")).toBeVisible();
});

test("a read-only lock shows its maximum and leaves the credential form", async ({ signedIn: page }) => {
  await manage(page, { lock: github });
  await go(page, `/connections/${github}`);
  await expect(page.getByTestId("locked-badge")).toHaveText("locked at most: read-only, no raw HTTP, no MCP");
  await expect(page.getByTestId("locked")).toHaveCount(0);
});

test("a local broker re-authorises a pinned account here; a connection without one takes its first credential on the host", async ({ signedIn: page }) => {
  await manage(page, { mode: "local" });
  await go(page, `/connections/${github}`);
  await expect(page.getByTestId("locked")).toHaveCount(0);
  await manage(page, { unpin: github });
  await page.reload();
  const locked = page.getByTestId("locked");
  await expect(locked).toContainText(`kelso-broker credential set --connection ${github}`);
  await expect(locked).toContainText("kelso-broker manage set remote");
  await expect(page.getByLabel("Token")).toHaveCount(0);
  await axe(page, "local broker, first credential");
});

test("a confirmed broker takes a new connection with the owner's passkey", async ({ signedIn: page, mockLog }) => {
  await manage(page, { mode: "confirmed" });
  await go(page, "/connections/new");
  await page.getByLabel("Service").selectOption("github");
  await expect(page.getByTestId("confirm-only")).toContainText("kelso-broker manage set");
  await page.getByLabel("Label").fill("gh-confirmed");
  await page.getByRole("button", { name: "Continue to confirmation" }).click();
  const confirm = page.getByTestId("confirm-host");
  await expect(confirm).toContainText("gh-confirmed");
  await page.getByRole("button", { name: "Confirm and create" }).click();
  await expect(page.getByRole("heading", { name: "gh-confirmed" })).toBeVisible();
  const create = (await mockLog()).log.filter((x) => x.method === "POST" && x.path === "/v1/admin/connections").at(-1)!;
  expect(create.status).toBe(201);
  expect(JSON.parse(create.requestBody)).toMatchObject({ connector: "github", confirmation: { statement: expect.any(String) } });
});

test("a local broker's refusal says the host creates connections", async ({ signedIn: page }) => {
  await manage(page, { mode: "local" });
  await go(page, "/connections/new");
  await page.getByLabel("Service").selectOption("github");
  await page.getByLabel("Label").fill("gh-local");
  await page.getByRole("button", { name: "Create connection" }).click();
  await confirmStepUp(page, "Create a connection");
  await expect(page.getByText(/the broker host manages this itself.*kelso-broker connection add/)).toBeVisible();
});

test("the broker page shows the management mode", async ({ signedIn: page }) => {
  await manage(page, { mode: "local" });
  await go(page, "/brokers");
  await expect(page.getByText("managed on its host")).toBeVisible();
  await page.getByText("managed on its host").locator("xpath=ancestor::li").getByRole("link").click();
  await expect(page.getByTestId("management-mode")).toContainText("the admin may only narrow, disable and re-authorise");
  await expect(page.getByText("kelso-broker manage show")).toBeVisible();
});

test("a pinned passkey names its broker before and after removal", async ({ signedIn: page, authenticator }) => {
  // A second passkey (as in the account test), then the broker pins both.
  const { authenticatorId: phone } = await authenticator.cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "usb", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  await go(page, "/account");
  await page.getByLabel("New passkey name").fill("phone");
  await page.getByRole("button", { name: "Add a passkey" }).click();
  await expect(page.getByRole("dialog", { name: "Confirm with your passkey" })).toBeVisible();
  const first = (await authenticator.cdp.send("WebAuthn.getCredentials", { authenticatorId: authenticator.id })).credentials[0]!;
  await authenticator.cdp.send("WebAuthn.addCredential", { authenticatorId: phone, credential: { credentialId: first.credentialId, isResidentCredential: false, rpId: first.rpId, privateKey: first.privateKey, signCount: first.signCount } });
  await confirmStepUp(page, "Add a passkey to your account");
  await expect(page.getByText(/^phone/)).toBeVisible();
  await manage(page, { pinAll: true });
  await page.reload();
  await expect(page.getByText(/^pinned by /).first()).toBeVisible();
  await page.getByRole("button", { name: "Remove passkey phone" }).click();
  const warning = page.getByTestId("remove-passkey-warning");
  await expect(warning).toContainText("Pinned by: ");
  await expect(warning).toContainText("kelso-broker approvers clear");
  await axe(page, "remove a pinned passkey");
  await warning.getByRole("button", { name: "Remove with passkey" }).click();
  await confirmStepUp(page, "Remove a passkey from your account");
  const steps = page.getByTestId("unpin-steps");
  await expect(steps).toContainText("These brokers still pin it as an owner approver");
  await expect(steps).toContainText("kelso-broker approvers show");
});
