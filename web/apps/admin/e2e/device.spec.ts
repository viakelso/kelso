// Device confirm (22 Screens: Device confirm): the code from the verification URI, approve with step-up, deny without.
import { axe, confirmStepUp, enrol, expect, go, test } from "./fixtures";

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
  await expect(req).toContainText("This request is approved.");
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
  await expect(req).toContainText("This request is approved.");
  await expect(req).toContainText("Granted access");
  await expect(req).not.toContainText("ops:write");
  const { stepUps, log } = await mockLog();
  expect(stepUps.at(-1)?.summary).toContain("ops:read catalog:read");
  const decision = log.find((e) => e.path.endsWith("/decision") && e.status === 200);
  expect(JSON.parse(decision!.requestBody).scopes).toEqual(["ops:read", "catalog:read"]);
});
