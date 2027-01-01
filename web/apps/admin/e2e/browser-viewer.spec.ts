import { readFileSync } from "node:fs";

import { expect, test } from "./fixtures";

test("the opaque viewer decodes pictures, clears admission and sends phone or desktop input without API access", async ({ page, violations }, testInfo) => {
  void violations;
  await page.goto("/");
  await page.waitForLoadState("networkidle");
  const historyLength = await page.evaluate(() => history.length);
  await page.addInitScript(() => { history.replaceState = () => { throw new DOMException("opaque history", "SecurityError"); }; });
  const id = "brv_viewerviewerviewerviewervi";
  const secret = "KELSOCANARY_viewer_first_message_only";
  const messages: { secret?: string; ack?: string; input?: { key?: { keysym: number; down: boolean }; pointer?: { button?: number; down?: boolean } } }[] = [];
  const apiRequests: string[] = [];
  page.on("request", (r) => { if (new URL(r.url()).pathname.startsWith("/v1/")) apiRequests.push(r.url()); });
  await page.routeWebSocket(`**/v1/browser-viewers/${id}/socket`, (socket) => {
    socket.onMessage((raw) => {
      const message = JSON.parse(String(raw)) as (typeof messages)[number];
      messages.push(message);
      if (message.secret) {
        expect(message.secret).toBe(secret);
        socket.send(JSON.stringify({ control: true, ends_at: "2030-01-01T00:15:00Z" }));
        const jpeg = Buffer.from(readFileSync(new URL("./viewer-picture.txt", import.meta.url), "utf8"), "base64");
        const picture = Buffer.alloc(16 + jpeg.length);
        picture.writeUInt32BE(2, 0); picture.writeUInt32BE(2, 4); picture.writeBigUInt64BE(1n, 8);
        jpeg.copy(picture, 16);
        socket.send(picture);
      }
    });
  });
  const response = await page.goto(`/browser-view/${id}#${secret}`);
  expect(response?.headers()["content-security-policy"]).toContain("sandbox allow-scripts;");
  await expect(page.getByRole("status")).toHaveText("Live. You control this browser.");
  await expect(page).toHaveURL(new RegExp(`/browser-view/${id}#?$`));
  expect(await page.evaluate(() => window.origin)).toBe("null");
  expect(await page.evaluate(() => history.length)).toBe(historyLength + 1);
  expect(await page.evaluate(() => { try { sessionStorage.setItem("viewer", "no"); return false; } catch { return true; } })).toBe(true);
  await expect.poll(() => messages.some((m) => m.ack === "1")).toBe(true);
  const screen = page.locator("#screen");
  await expect(screen).toHaveAttribute("width", "2");
  if (testInfo.project.name === "phone") await screen.tap();
  else await screen.click();
  await expect.poll(() => messages.some((m) => m.input?.pointer?.button === 1 && m.input.pointer.down)).toBe(true);
  await page.getByRole("button", { name: "Address", exact: true }).click();
  await expect.poll(() => messages.some((m) => m.input?.key?.keysym === 108 && m.input.key.down)).toBe(true);
  await expect(page.getByLabel("Type into the browser")).toHaveAttribute("inputmode", "url");
  await page.getByRole("button", { name: "Keyboard", exact: true }).click();
  await page.getByLabel("Type into the browser").fill("k");
  await expect.poll(() => messages.some((m) => m.input?.key?.keysym === 107 && m.input.key.down)).toBe(true);
  await expect(page.getByLabel("Type into the browser")).toHaveValue("");
  expect(messages.filter((m) => m.secret)).toHaveLength(1);
  expect(apiRequests).toEqual([]);
});
