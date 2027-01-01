import { axe, confirmStepUp, expect, go, test } from "./fixtures";

test("make a profile with one worker, manage it and see unconfirmed deletion", async ({ signedIn: page, mockLog }) => {
  await go(page, "/browser-profiles");
  await page.getByLabel("Name", { exact: true }).fill("shop");
  await expect(page.getByText("Worker: home")).toBeVisible();
  await expect(page.getByText(/With Full access your agents can open it without asking/)).toBeVisible();
  await axe(page, "new browser profile");
  await page.getByRole("button", { name: "Create profile", exact: true }).click();
  await confirmStepUp(page, "Create a browser profile");
  await expect(page.getByRole("heading", { level: 1, name: "shop" })).toBeVisible();
  await expect(page.getByText(/kelso browser open shop --purpose/)).toBeVisible();
  let log = await mockLog();
  const made = log.log.find((r) => r.method === "POST" && r.path === "/v1/browser-profiles" && r.status === 201);
  expect(JSON.parse(made!.requestBody)).toEqual({ label: "shop", shared: false });
  expect(JSON.parse(made!.responseBody).hosts).toEqual(["*"]);
  const touches = log.stepUps.length;
  await page.getByRole("button", { name: "Pause", exact: true }).click();
  await expect(page.getByRole("button", { name: "Resume", exact: true })).toBeVisible();
  expect((await mockLog()).stepUps).toHaveLength(touches);
  await page.getByRole("button", { name: "Resume", exact: true }).click();
  await confirmStepUp(page, "Change browser profile");
  await expect(page.getByRole("button", { name: "Pause", exact: true })).toBeVisible();
  await page.getByLabel("Name", { exact: true }).fill("store");
  await page.getByRole("button", { name: "Rename", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "store" })).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  await axe(page, "browser profile on a phone");
  await page.getByRole("button", { name: "Delete profile", exact: true }).click();
  await expect(page.getByText(/This cannot be undone/)).toBeVisible();
  log = await mockLog();
  expect(log.log.filter((r) => r.method === "DELETE" && r.path.startsWith("/v1/browser-profiles/"))).toHaveLength(0);
  await page.getByRole("button", { name: "Delete profile and request data removal", exact: true }).click();
  await confirmStepUp(page, "Delete browser profile");
  await expect(page.getByRole("status")).toContainText("Data deletion is unconfirmed");
  await expect(page.getByRole("button", { name: "Retry data deletion", exact: true })).toBeVisible();
});

test("an absent worker names the setup that exists and makes nothing", async ({ signedIn: page, mockLog }) => {
  await page.request.post("/__mock/browser-profiles", { data: { workers: [] } });
  await go(page, "/browser-profiles");
  await expect(page.getByText("kelso browser setup", { exact: true })).toBeVisible();
  await page.getByLabel("Name", { exact: true }).fill("shop");
  await expect(page.getByRole("button", { name: "Create profile", exact: true })).toBeDisabled();
  expect((await mockLog()).stepUps).toHaveLength(0);
});

test("an uncertain provider browser requires the shown run and a warning before release", async ({ signedIn: page, mockLog }) => {
  const id = "con_uncertainuncertainuncertai";
  await page.request.post("/__mock/browser-profiles", { data: { items: [{ id, label: "shop", scope: "personal", worker: "", worker_name: "", status: "active", hosts: [], can_manage: true, can_release: true, deletion_failed: false, uncertain: [{ run: "run_one", since: "2027-01-01T00:00:00Z", reason: "provider did not answer" }] }] } });
  await go(page, `/browser-profiles/${id}`);
  await page.getByRole("button", { name: "Review manual release", exact: true }).click();
  await expect(page.getByText(/Two browsers can overwrite or mix/)).toBeVisible();
  expect((await mockLog()).stepUps).toHaveLength(0);
  await page.getByRole("button", { name: "Accept risk and release", exact: true }).click();
  await confirmStepUp(page, "Release uncertain browser profile");
  await expect(page.getByText(/Already released by/)).toBeVisible();
  const r = (await mockLog()).log.find((r) => r.path.endsWith("/release") && r.status === 200);
  expect(JSON.parse(r!.requestBody)).toEqual({ run: "run_one", accept_risk: true });
});
