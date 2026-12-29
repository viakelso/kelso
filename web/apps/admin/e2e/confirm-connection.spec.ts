// Owner confirmations from the CLI (28): `kelso connections create` for a self-hosted host prints the statement with
// a check code and the link /confirm-connection/<id>. The page decodes the statement from its own bytes, refuses
// options over another challenge, asks for the terminal's check code, and deposits the passkey assertion.
import { axe, expect, go, origin, test } from "./fixtures";

async function cliConfirmation(page: import("@playwright/test").Page, over: Record<string, unknown> = {}): Promise<{ challenge_id: string; check_code: string }> {
  const r = await page.request.post(`${origin()}/__mock/cli-confirmation`, { data: over, headers: { "Kelso-Client": "web-admin" } });
  return (await r.json()) as { challenge_id: string; check_code: string };
}

test("a CLI's connection is confirmed with the passkey after the terminal's check code", async ({ signedIn: page }) => {
  const { challenge_id: id, check_code: code } = await cliConfirmation(page);
  await go(page, `/confirm-connection/${id}`);
  const card = page.getByTestId("confirm-connection");
  await expect(card).toContainText("jira-dc");
  await expect(card).toContainText("jira.example.com");
  await expect(card).toContainText("https://jira.example.com/rest/api/2/");
  await expect(card.getByTestId("confirm-ceiling-operations")).not.toBeEmpty();
  await expect(card.getByTestId("confirm-ceiling-raw-http")).not.toBeEmpty();
  await expect(card.getByTestId("confirm-ceiling-mcp")).not.toBeEmpty();
  await expect(card.getByTestId("confirm-ceiling-rate")).toContainText("burst");
  // The page never shows the code: the person types the one their terminal shows.
  await expect(card).not.toContainText(code);
  const button = card.getByRole("button", { name: "Confirm with passkey" });
  await expect(button).toBeDisabled();
  await page.getByLabel("Check code from your terminal").fill(code === "AAA-AAA" ? "BBB-BBB" : "AAA-AAA");
  await expect(page.getByTestId("confirm-connection-code-wrong")).toBeVisible();
  await expect(button).toBeDisabled();
  await page.getByLabel("Check code from your terminal").fill(code.toLowerCase().replace("-", ""));
  await expect(page.getByTestId("confirm-connection-code-wrong")).toHaveCount(0);
  await axe(page, "connection confirmation hand-off");
  await button.click();
  await expect(page.getByTestId("confirm-connection-done")).toBeVisible();
  const st = await page.request.get(`${origin()}/__mock/cli-confirmation/${id}`);
  expect(((await st.json()) as { deposited: boolean }).deposited).toBe(true);
  // Deposited once: the link now leads nowhere.
  await page.reload();
  await expect(page.getByTestId("confirm-connection-missing")).toBeVisible();
});

test("options over another challenge are refused before anything is shown to sign", async ({ signedIn: page }) => {
  const { challenge_id: id } = await cliConfirmation(page, { tamper: true });
  await go(page, `/confirm-connection/${id}`);
  await expect(page.getByTestId("confirm-connection-mismatch")).toBeVisible();
  await expect(page.getByTestId("confirm-connection")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Confirm with passkey" })).toHaveCount(0);
});

test("an unknown hand-off says there is nothing to confirm", async ({ signedIn: page }) => {
  await go(page, "/confirm-connection/cch_nonexistentnonexistentnon");
  await expect(page.getByTestId("confirm-connection-missing")).toBeVisible();
});
