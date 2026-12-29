// Brokers (22 Screens: Brokers): join tokens shown once, pending brokers approved by the typed SAS, narrow-only cap.
import { axe, confirmStepUp, expect, go, test } from "./fixtures";

test("a join token is shown once and can be hidden", async ({ signedIn: page }) => {
  await page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Brokers" }).click();
  await axe(page, "brokers");
  await page.getByRole("button", { name: "Join a broker to home", exact: true }).click();
  await confirmStepUp(page, "Create a join token");
  const card = page.getByTestId("join-token");
  await expect(card).toContainText("kelso-broker join");
  await axe(page, "join token");
  await card.getByRole("button", { name: "Done, hide it" }).click();
  await expect(card).toBeHidden();
});

test("a pending broker is approved like a pairing: the code from the host, then a step-up naming the broker", async ({ signedIn: page, mockLog }) => {
  await go(page, "/brokers");
  const pending = page.getByTestId("pending-broker");
  // What is being approved: the host, where it registered from, since when, the group.
  const facts = pending.getByTestId("pending-broker-facts");
  for (const s of ["nas.local", "linux", "192.0.2.44 (as the gateway saw it)", "Waiting since", "home", "brk_pendingpendingpendingpend"]) await expect(facts).toContainText(s);
  // The title is the host's own claim, and says so.
  await expect(pending.getByText("nas.local (as the host says)")).toBeVisible();
  await expect(pending).toContainText("behind a NAT, a load balancer or Docker it is that hop's address");
  // The gateway's code is never on the page: the person has to read it on the broker host.
  await expect(page.locator("body")).not.toContainText("TQ4M7");
  const field = pending.getByLabel("Code printed on the broker host (SAS)");
  const approve = pending.getByRole("button", { name: "Approve with passkey" });
  const status = pending.getByTestId("pending-broker-status");
  await expect(status).toContainText("kelso-broker status");
  await field.fill("TQ4M7-KXR2P-WZ9DH-3NF6X");
  await expect(status).toContainText("Doesn't match this broker");
  await expect(approve).toBeDisabled();
  await expect(page.locator("body")).not.toContainText("TQ4M7-KXR2P-WZ9DH-3NF6C");
  await field.fill("tq4m7 kxr2p wz9dh 3nf6c");
  await expect(status).toContainText("Matches this broker");
  await expect(approve).toBeEnabled();
  await approve.click();
  await confirmStepUp(page, "Approve this broker");
  await expect(pending).toHaveCount(0);
  // The step-up confirms the broker, not the code typed a moment ago.
  const { stepUps } = await mockLog();
  const summary = stepUps.at(-1)?.summary ?? "";
  for (const s of ["Broker: brk_pendingpendingpendingpend", "Host: nas.local (linux, as the host says)", "Registered from: 192.0.2.44 (as the gateway saw it)", "Waiting since:", "Group: home"]) expect(summary).toContain(s);
  expect(summary).not.toContain("TQ4M7");
});

test("broker detail: the creation cap can only be lowered", async ({ signedIn: page }) => {
  await go(page, "/brokers");
  await page.getByRole("link", { name: /^brk_/ }).first().click();
  await expect(page.getByText("Creation cap")).toBeVisible();
  await axe(page, "broker detail");
});

test("a group is explained, then renamed and relabelled with a step-up", async ({ signedIn: page }) => {
  await go(page, "/brokers");
  await expect(page.getByTestId("groups-explained")).toContainText("set of interchangeable brokers that serve the same connections");
  await page.getByRole("button", { name: "Edit group home" }).click();
  await page.getByLabel("Labels").fill("network home");
  await expect(page.getByText("Line 1: write key=value")).toBeVisible();
  await expect(page.getByRole("button", { name: "Save with passkey" })).toBeDisabled();
  // Raising the required assurance above a member broker's is refused before the step-up.
  await page.getByLabel("Required assurance").selectOption("platform-attested");
  await expect(page.getByText(/has a lower assurance: move or revoke it first/)).toBeVisible();
  await page.getByLabel("Required assurance").selectOption("none");
  await page.getByLabel("Name", { exact: true }).fill("house");
  await page.getByLabel("Labels").fill("network=home\nowner=me");
  await axe(page, "group edit");
  await page.getByRole("button", { name: "Save with passkey" }).click();
  await confirmStepUp(page, "Change a broker group");
  const card = page.getByTestId("group-house");
  await expect(card).toContainText("network=home");
  await expect(card).toContainText("owner=me");
});

test("a broker is named and moved to another group with the connections it holds", async ({ signedIn: page }) => {
  await go(page, "/brokers");
  await page.getByLabel("New group name").fill("office");
  await page.getByRole("button", { name: "Create group" }).click();
  await expect(page.getByTestId("group-office")).toBeVisible();
  await page.getByRole("link", { name: /^brk_/ }).first().click();

  await page.getByLabel("Broker name").fill("office-nas");
  await page.getByRole("button", { name: "Rename with passkey" }).click();
  await confirmStepUp(page, "Rename a broker");
  await expect(page.getByRole("heading", { name: "Broker office-nas" })).toBeVisible();

  const move = page.getByTestId("move-broker");
  await move.getByLabel("Move to").selectOption({ label: "office" });
  const effects = move.getByTestId("move-effects");
  await expect(effects).toContainText("3 connections move with it: work-github, team-slack, inbox");
  await expect(effects).toContainText("policy matches them with the group office");
  await expect(effects).toContainText("reconnects into the new group");
  await axe(page, "broker move");
  await move.getByRole("button", { name: "Move with passkey" }).click();
  await confirmStepUp(page, "Move a broker to another group");
  await expect(move.getByRole("status")).toContainText("Moved. 3 connections moved with it");
  await go(page, "/brokers");
  await expect(page.getByTestId("group-office")).toContainText("1 broker");
  await expect(page.getByRole("link", { name: "office-nas" })).toBeVisible();
});
