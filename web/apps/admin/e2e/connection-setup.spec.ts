// A new connection has an account still to connect, before its service's own tools can be listed.
import { axe, expect, go, test } from "./fixtures";

const github = "con_bbbbbbbbbbbbbbbbbbbbbbbbbb";

test("a new connection explains the missing account before loading tools", async ({ signedIn: page, violations }) => {
  await page.request.post("/__mock/connection", {
    headers: { "Kelso-Client": "web-admin" }, data: { id: github, health: "unknown", opened: true },
  });
  await page.route(`**/v1/connections/${github}`, async (route) => {
    const response = await route.fetch();
    const c = await response.json() as Record<string, unknown>;
    delete c.account_id;
    delete c.account_label;
    await route.fulfill({ response, json: c });
  });
  let ready = false;
  await page.route(`**/v1/connections/${github}/mcp/tools`, async (route) => {
    if (!ready) {
      await route.fulfill({ status: 403, contentType: "application/problem+json", json: { type: "about:blank", title: "Broker refused", code: "broker_refused", status: 403, refusal: "credential_missing" } });
      return;
    }
    await route.fulfill({ json: { connection: github, tools: [], servers: [], complete: true } });
  });
  await go(page, `/connections/${github}`);
  const tools = page.getByTestId("vendor-tools");
  await expect(tools).toBeVisible();
  await expect(tools.getByRole("alert")).toHaveCount(0);
  await expect(tools.getByTestId("tools-need-account")).toContainText("Connect this account above");
  await axe(page, "a connection before its account is connected");
  expect(violations).toEqual([]);
  ready = true;
  await tools.getByRole("button", { name: "Load tools again", exact: true }).click();
  await expect(tools).toContainText("The server lists no tools.");
  await expect(tools.getByTestId("tools-need-account")).toHaveCount(0);
});
