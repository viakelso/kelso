// The header stays on one line from 1024 px up; on a phone it is not sticky, so it scrolls away with the page.
import { expect, test } from "./fixtures";

for (const width of [1024, 1280]) {
  test(`header on one line at ${width}`, async ({ signedIn: page }) => {
    await page.setViewportSize({ width, height: 800 });
    const h = await page.locator("header").boundingBox();
    expect(h!.height).toBeLessThan(64);
  });
}

test("on a phone the header scrolls away with the page", async ({ signedIn: page }) => {
  await page.setViewportSize({ width: 360, height: 780 });
  expect(await page.locator("header").evaluate((e) => getComputedStyle(e).position)).toBe("static");
  await page.setViewportSize({ width: 800, height: 780 });
  expect(await page.locator("header").evaluate((e) => getComputedStyle(e).position)).toBe("sticky");
});
