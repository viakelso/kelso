// Consent for /oauth2/authorize (05 Authorization server): `kelso login --admin` sends the browser here with the
// request as the query. After sign-in the page shows the client, the device the request is bound to, resource, level
// and scopes; allowing takes a passkey step-up and returns to the client with a code, denying returns with
// access_denied.
import { axe, confirmStepUp, enrol, expect, go, test } from "./fixtures";

const query = (redirect: string, jkt = "j".repeat(43), extra: Record<string, string> = {}) =>
  "/authorize?" +
  new URLSearchParams({
    response_type: "code",
    client_id: "kelso-cli",
    redirect_uri: redirect,
    code_challenge: "a".repeat(43),
    code_challenge_method: "S256",
    state: "st-1",
    scope: "ops:read admin:audit",
    resource: "https://gw.test/v1",
    kelso_level: "top",
    dpop_jkt: jkt,
    ...extra,
  }).toString();

test("allow a top-level sign-in with step-up, arriving from /oauth2/authorize", async ({ page, violations, authenticator, mockLog, baseURL }) => {
  void violations;
  void authenticator;
  await page.goto(query(`${baseURL}/callback-test`));
  await enrol(page);
  const req = page.getByTestId("consent-request");
  await expect(req).toContainText("kelso CLI");
  await expect(req).toContainText("Only continue if you ran kelso login --admin or kelso browser setup yourself");
  await expect(req).toContainText("admin:audit");
  await expect(req).toContainText("top");
  await expect(req).toContainText("https://gw.test/v1");
  await expect(req.getByTestId("consent-device")).toHaveText("laptop");
  await axe(page, "consent");
  await req.getByRole("button", { name: "Allow with passkey" }).click();
  await confirmStepUp(page, "Sign in a client");
  await page.waitForURL(/\/callback-test\?/);
  const u = new URL(page.url());
  expect(u.searchParams.get("code")).toBe("mock-code");
  expect(u.searchParams.get("state")).toBe("st-1");
  const { stepUps } = await mockLog();
  expect(stepUps[0]?.summary).toContain("Scopes: ops:read admin:audit");
});

test("deny a sign-in", async ({ signedIn: page, baseURL }) => {
  await go(page, query(`${baseURL}/callback-test`));
  await page.getByTestId("consent-request").getByRole("button", { name: "Deny" }).click();
  await page.waitForURL(/\/callback-test\?/);
  expect(new URL(page.url()).searchParams.get("error")).toBe("access_denied");
});

test("a loopback request bound to a key that is none of the user's devices can't be allowed", async ({ signedIn: page }) => {
  await go(page, query("http://127.0.0.1:5/callback", "k".repeat(43)));
  await expect(page.getByTestId("consent-request")).toContainText("access_denied");
  await expect(page.getByRole("button", { name: "Allow with passkey" })).toHaveCount(0);
});

test("an unknown client shows an error and no way to allow", async ({ signedIn: page }) => {
  await go(page, query("http://127.0.0.1:5/cb").replace("client_id=kelso-cli", "client_id=other"));
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("button", { name: "Allow with passkey" })).toHaveCount(0);
});

test("a remote sign-in warns, shows where the device started it, and needs the terminal's check typed in", async ({ signedIn: page, baseURL, mockLog }) => {
  await go(page, query(`${baseURL}/cli/code`, "j".repeat(43), { kelso_ticket: "mock-ticket", state: "s".repeat(43), kelso_ttl: "10800" }));
  const req = page.getByTestId("consent-request");
  // The length the command asked for (--ttl 3h) is the one preselected, and the step-up names it.
  await expect(req.getByTestId("consent-session")).toHaveValue("10800");
  await expect(req.getByTestId("consent-session-hint")).toContainText("The command asked for 3 h");
  // The red warning names the length the code would hand over, and follows the choice.
  await expect(req.getByTestId("consent-remote-warning")).toContainText("gets admin access for 3 h");
  await req.getByTestId("consent-session").selectOption("900");
  await expect(req.getByTestId("consent-remote-warning")).toContainText("gets admin access for 15 min");
  await req.getByTestId("consent-session").selectOption("10800");
  await expect(req.getByTestId("consent-remote-warning")).toContainText("only if you ran kelso login --admin --remote or kelso browser setup yourself");
  await expect(req.getByTestId("consent-remote-warning")).toContainText("Never confirm a link someone sent you");
  await expect(req.getByTestId("consent-asked-from")).toContainText("198.51.100.4");
  // The page never shows the check: the user reads it only from the terminal.
  await expect(req).not.toContainText("K7Q-M2X");
  await expect(page.locator("body")).not.toContainText("K7Q");
  await expect(req.getByTestId("consent-device-age")).toContainText("new device");
  await axe(page, "consent remote");
  await page.evaluate(() => ((window as unknown as { __kept?: number }).__kept = 1));
  const allow = req.getByRole("button", { name: "Allow with passkey" });
  await expect(allow).toBeDisabled();
  await req.getByLabel("Type the check your terminal shows").fill("k7q m2y");
  await expect(allow).toBeDisabled();
  await expect(req.getByTestId("consent-check-status")).toContainText("Doesn't match");
  await expect(req).not.toContainText("K7Q-M2X");
  await req.getByLabel("Type the check your terminal shows").fill("k7q m2x");
  await expect(req.getByTestId("consent-check-status")).toContainText("Matches");
  await allow.click();
  await confirmStepUp(page, "Sign in a client");
  // The code page opens in the app, without a reload or a second sign-in.
  await expect(page.getByTestId("cli-code")).toContainText(`${"m".repeat(43)}.${"s".repeat(43)}`);
  expect(await page.evaluate(() => (window as unknown as { __kept?: number }).__kept)).toBe(1);
  const { stepUps, decidedTTL } = await mockLog();
  expect(stepUps[0]?.summary).toContain("Check: K7Q-M2X");
  expect(stepUps[0]?.summary).toContain("Session: 3 h");
  expect(decidedTTL).toBe(10800);
});

test("a remote sign-in without the device's ticket can't be allowed", async ({ signedIn: page, baseURL }) => {
  await go(page, query(`${baseURL}/cli/code`));
  await expect(page.getByTestId("consent-request")).toContainText("access_denied");
  await expect(page.getByRole("button", { name: "Allow with passkey" })).toHaveCount(0);
});

test("the admin session's length is chosen on the page, up to the cap, and the step-up names it", async ({ page, violations, authenticator, mockLog, baseURL }) => {
  void violations;
  void authenticator;
  await page.goto(query(`${baseURL}/callback-test`, "j".repeat(43), { kelso_ttl: "3600" }));
  await enrol(page);
  const req = page.getByTestId("consent-request");
  const session = req.getByTestId("consent-session");
  await expect(session).toHaveValue("3600");
  await expect(session.locator("option")).toHaveText(["15 min (default)", "1 h", "8 h"]);
  await axe(page, "consent with a session length");
  await session.selectOption("28800");
  await req.getByRole("button", { name: "Allow with passkey" }).click();
  await confirmStepUp(page, "Sign in a client");
  await page.waitForURL(/\/callback-test\?/);
  const { stepUps, decidedTTL } = await mockLog();
  expect(stepUps[0]?.summary).toContain("Session: 8 h");
  expect(decidedTTL).toBe(28800);
});
