// Approval notifications (ADR-0054) on the Account screen: the bot token goes once to the gateway, staged, and is
// never shown again nor part of the request the step-up signs; the card shows only a hint; the test and turning off need no step-up.
import { axe, confirmStepUp, expect, go, test } from "./fixtures";

const token = "4242424242:KELSOCANARY_notify_0123456789abcdef";

test("the user sets Telegram notifications, tests them and turns them off", async ({ signedIn: page, mockLog }) => {
  await go(page, "/account");
  const card = page.getByRole("heading", { name: "Approval notifications" }).locator("xpath=ancestor::*[contains(@class,'rounded')][1]");
  await expect(card).toContainText("Not set up");
  await card.getByLabel("Channel").selectOption("telegram");
  await card.getByLabel("Bot token").fill(token);
  await card.getByLabel("Chat id").fill("123456789");
  await expect(card.getByLabel("Content")).toHaveValue("minimal");
  // The follow-up on Telegram is a quiet edit of the last message, not a new alert: the card says so.
  await expect(card.getByTestId("notify-follow-hint")).toContainText("edits its last message in place, without a new alert");
  await axe(page, "the notification settings");
  await card.getByRole("button", { name: "Save with passkey" }).click();
  await confirmStepUp(page, "Change approval notifications");
  await expect(card.getByTestId("notify-status")).toContainText("Telegram chat …6789");
  await expect(card.getByLabel("Bot token")).toHaveCount(0);
  await expect(page.getByText(token)).toHaveCount(0);

  await card.getByRole("button", { name: "Send a test notification" }).click();
  await expect(card.getByRole("status")).toContainText("Test sent");
  // The card shows the test; "Last sent" is the last approval notification, which a test isn't.
  const status = card.getByTestId("notify-status");
  await expect(status).toContainText("Last test");
  await expect(status).toContainText("Last delivered");
  await expect(status).toContainText("Last sentnever");

  // The token went to the gateway once, staged, and never came back; the stepped-up PUT named only the staged id.
  const { log } = await mockLog();
  const stages = log.filter((x) => x.method === "POST" && x.path === "/v1/me/notifications/destinations");
  expect(stages.map((x) => x.status)).toEqual([201]);
  expect(JSON.parse(stages[0]!.requestBody)).toEqual({ kind: "telegram", telegram: { bot_token: token, chat_id: "123456789" } });
  const staged = JSON.parse(stages[0]!.responseBody) as { id: string };
  const puts = log.filter((x) => x.method === "PUT" && x.path === "/v1/me/notifications");
  expect(puts.map((x) => x.status)).toEqual([200]);
  expect(JSON.parse(puts[0]!.requestBody)).toEqual({ destination: staged.id });
  expect(log.filter((x) => x.requestBody.includes("KELSOCANARY")).map((x) => x.path)).toEqual(["/v1/me/notifications/destinations"]);
  expect(log.filter((x) => x.responseBody.includes("KELSOCANARY"))).toEqual([]);
  expect(log.filter((x) => x.method === "POST" && x.path === "/v1/me/notifications/test").map((x) => x.status)).toEqual([204]);

  await card.getByRole("button", { name: "Turn off and forget" }).click();
  await expect(card).toContainText("Not set up");
});

test("a webhook's signing secret is shown once", async ({ signedIn: page }) => {
  await go(page, "/account");
  const card = page.getByRole("heading", { name: "Approval notifications" }).locator("xpath=ancestor::*[contains(@class,'rounded')][1]");
  await card.getByLabel("Channel").selectOption("webhook");
  await card.getByLabel("URL").fill("https://hooks.example.org/kelso");
  await card.getByLabel("Content").selectOption("names");
  await card.getByRole("button", { name: "Save with passkey" }).click();
  await confirmStepUp(page, "Change approval notifications");
  await expect(card.getByTestId("webhook-secret")).toContainText("whsec_");
  await expect(card.getByTestId("notify-status")).toContainText("webhook hooks.example.org");
  await page.reload();
  await go(page, "/account");
  await expect(page.getByText(/whsec_/)).toHaveCount(0);
});
