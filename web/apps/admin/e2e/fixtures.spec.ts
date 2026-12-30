// The fixtures' own behaviour: a page that lost a file because the host's network changed is loaded again, and only then.
import { expect, test } from "./fixtures";
import type { Page } from "@playwright/test";

/** failStyles fails the first n requests for the stylesheet with error and counts them all. */
async function failStyles(page: Page, n: number, error: string): Promise<() => number> {
  let asked = 0;
  await page.route("**/*.css", (route) => (asked++ < n ? route.abort(error) : route.continue()));
  return () => asked;
}

const styled = (page: Page) => page.evaluate(() => getComputedStyle(document.body).margin === "0px"); // the browser's own is 8px

test("a stylesheet lost to a change of the host's network is loaded again", async ({ page, violations }) => {
  const asked = await failStyles(page, 1, "internetdisconnected");
  await page.goto("/");
  expect(asked()).toBe(2);
  expect(await styled(page)).toBe(true);
  expect(violations).toEqual([]);
});

test("a stylesheet lost twice fails the load and names the cause", async ({ page }) => {
  await failStyles(page, 2, "internetdisconnected");
  await expect(page.goto("/")).rejects.toThrow(/network changed during both loads.*\.css/);
});

test("any other failed load is not repeated", async ({ page }) => {
  const asked = await failStyles(page, 1, "connectionrefused");
  await page.goto("/");
  expect(asked()).toBe(1);
  expect(await styled(page)).toBe(false);
});
