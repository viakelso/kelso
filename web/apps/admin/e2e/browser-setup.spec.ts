import { axe, confirmStepUp, expect, go, test } from "./fixtures";

test("Website is one opt-in line; without a worker it carries the gateway into setup", async ({ signedIn: page }) => {
  await page.request.post("/__mock/browser-profiles", { data: { workers: [] } });
  await go(page, "/connections");
  await expect(page.getByRole("link", { name: "Website", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Browser profiles", exact: true })).toHaveCount(0);
  await expect(page.getByText(/Linux machine with Docker/)).toHaveCount(0);
  await page.getByRole("link", { name: "Website", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Website accounts" })).toBeVisible();
  await expect(page.getByText(/A browser worker needs a Linux machine with Docker/)).toBeVisible();
  await expect(page.locator("[data-command]")).toContainText(/^kelso browser setup --gateway https?:\/\/\S+ --gateway-identity kelso-gw:[a-z2-7]{52}/);
  await expect(page.getByText(/--source DIR/)).toBeVisible();
  await expect(page.getByLabel("Name", { exact: true })).toHaveCount(0);
  await axe(page, "website setup on a phone or desktop");
});

test("setup's worker selection reaches the profile and its existing sign-in controls", async ({ signedIn: page, mockLog }) => {
  const chosen = "brh_secondsecondsecondsecondse";
  await page.request.post("/__mock/browser-profiles", { data: { workers: [
    { id: "brh_homehomehomehomehomehomeho", name: "home", scope: "personal" },
    { id: chosen, name: "office", scope: "shared", operator: "colleague" },
  ] } });
  await go(page, `/connections/website?worker=${chosen}`);
  await expect(page.getByLabel("Worker", { exact: true })).toHaveValue(chosen);
  await expect(page.getByText(/Recorded worker operator: colleague/)).toBeVisible();
  await page.getByLabel("Name", { exact: true }).fill("shop");
  await page.getByRole("button", { name: "Connect website", exact: true }).click();
  await expect(page.getByTestId("step-up-review")).toContainText("All public sites");
  await confirmStepUp(page, "Create a browser profile");
  await expect(page.getByRole("button", { name: "Start sign-in", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Website accounts", exact: true })).toBeVisible();
  const request = (await mockLog()).log.find((x) => x.method === "POST" && x.path === "/v1/browser-profiles");
  expect(JSON.parse(request!.requestBody)).toEqual({ label: "shop", shared: false, worker: chosen });
  const created = JSON.parse(request!.responseBody) as { id: string; label: string; owner: string };
  await page.route(`**/v1/connections/${created.id}`, (route) => route.fulfill({ json: { ...created, connector: "browser", status: "active", scope: "personal", health: "unknown" } }));
  await go(page, `/connections/${created.id}`);
  await expect(page.getByRole("button", { name: "Start sign-in", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Paste a token", exact: true })).toHaveCount(0);
});
