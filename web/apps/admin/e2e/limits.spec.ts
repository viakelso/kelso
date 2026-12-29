// Workspace limits (23 Limit settings): each limit shows its value and default; one a principal nears or reaches is
// marked, its principals listed, and the watches page warns; an admin raises it with a passkey and puts it back.
import { axe, confirmStepUp, expect, go, test } from "./fixtures";

test("a watch limit near and reached is highlighted, raised with a passkey and put back to its default", async ({ signedIn: page }) => {
  await page.evaluate(() => fetch("/__mock/limits", { method: "POST", body: JSON.stringify({ watches_per_principal: 430, subscriptions_per_principal: 20 }) }));
  await go(page, "/connections");
  const card = page.getByTestId("limit-settings");
  await expect(card).toBeVisible();
  const watches = card.locator('[data-setting="watches_per_principal"]');
  await expect(watches).toHaveAttribute("data-state", "near");
  await expect(watches.getByTestId("limit-state")).toHaveText("Near the limit");
  await expect(watches.getByTestId("limit-value")).toHaveText("500, the default");
  await expect(watches.getByTestId("limit-near")).toContainText("usr_owner via app_board: 430 of 500");
  const subs = card.locator('[data-setting="subscriptions_per_principal"]');
  await expect(subs).toHaveAttribute("data-state", "reached");
  await expect(subs.getByTestId("limit-state")).toHaveText("At the limit");
  await expect(card.locator('[data-setting="watches_per_workspace"]')).toHaveAttribute("data-state", "ok");
  await axe(page, "workspace limits");

  await watches.getByLabel("New value: Watches per principal").fill("1000");
  await watches.getByTestId("limit-save").click();
  await confirmStepUp(page, "Change a workspace limit");
  await expect(watches.getByTestId("limit-value")).toHaveText("1000 (default 500)");
  await expect(watches).toHaveAttribute("data-state", "ok");
  await watches.getByTestId("limit-default").click();
  await confirmStepUp(page, "Change a workspace limit");
  await expect(watches.getByTestId("limit-value")).toHaveText("500, the default");

  // The watches and subscriptions pages warn while one of theirs is near or reached.
  await go(page, "/watches");
  await expect(page.getByTestId("limit-notice")).toContainText("Watches per principal is near or at its limit");
  await go(page, "/subscriptions");
  await expect(page.getByTestId("limit-notice")).toContainText("Subscriptions per principal is near or at its limit");
  await page.evaluate(() => fetch("/__mock/limits", { method: "POST", body: JSON.stringify({}) }));
  await go(page, "/watches");
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await expect(page.getByTestId("limit-notice")).toHaveCount(0);
});

test("raising an approval limit while the two-person rule holds waits for a second owner or admin", async ({ signedIn: page }) => {
  await page.evaluate(() => fetch("/__mock/two-person", { method: "POST", body: JSON.stringify({ holding: true }) }));
  await go(page, "/connections");
  const pending = page.getByTestId("limit-settings").locator('[data-setting="pending_approvals_per_principal"]');
  await expect(pending.getByTestId("limit-value")).toHaveText("20, the default");
  await pending.getByLabel("New value: Pending approvals per requester").fill("40");
  await pending.getByTestId("limit-save").click();
  await confirmStepUp(page, "Change a workspace limit");
  await expect(pending.getByTestId("limit-held")).toContainText("Held for a second owner or admin (approval apr_limits)");
  await expect(pending.getByTestId("limit-value")).toHaveText("20, the default");
  // Lowering one goes ahead at once.
  await pending.getByLabel("New value: Pending approvals per requester").fill("10");
  await pending.getByTestId("limit-save").click();
  await confirmStepUp(page, "Change a workspace limit");
  await expect(pending.getByTestId("limit-value")).toHaveText("10 (default 20)");
  await expect(pending.getByTestId("limit-held")).toHaveCount(0);
  await page.evaluate(() => fetch("/__mock/two-person", { method: "POST", body: JSON.stringify({ holding: false }) }));
});
