// The script of kelso's connect page (src/connect-page), as the gateway embeds it, in a real browser and under the page's own
// Content-Security-Policy. The page here has the parts of connect_page.html that the script uses; the gateway's
// TestConnectPageHasWhatItsScriptNeeds keeps the two alike.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { b64url, brokerkey, hpke } from "@kelso/sdk-ts";
import { expect, type Page, type Request, test } from "@playwright/test";

const script = readFileSync(new URL("../../../../gateway/internal/httpapi/connect_page.js", import.meta.url), "utf8");
const origin = "https://kelso.test";
const path = "/connect/wsp_1/cse_1";
const secret = "tok-SECRET-1234567890";
const raw = async (k: CryptoKey) => new Uint8Array(await crypto.subtle.exportKey("raw", k));

const html = (servers: string, what: string) => `<!doctype html><html lang="en"><meta charset="utf-8"><title>Connect</title><h1>Connect</h1>
<form method="post" autocomplete="off" id="seal" data-servers='${servers}' data-what="${what}"><input type="hidden" name="do" value="submit">
<input type="hidden" name="try" value="try-1"><input type="hidden" name="sealed"><label for="secret">Access token</label>
<input id="secret" type="password" required disabled autocomplete="off"><p id="fault" role="alert"></p>
<button class="primary" disabled>Connect</button></form><script>${script}</script></html>`;

interface World {
  target: Record<string, unknown>;
  open: (sealed: string) => Promise<string>;
  sent: string[];
  reads: number;
  prepare: number; // the status of do=prepare
}

async function serve(page: Page, what = "token", servers = ["https://chat.example.com/"]): Promise<World> {
  const identity = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const sealing = (await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"])) as CryptoKeyPair;
  const identityPub = await raw(identity.publicKey);
  const sealingPub = await raw(sealing.publicKey);
  const number = new Uint8Array(16).fill(9);
  const destination = ["config host=chat.example.com", "connector mattermost 1", ...servers.map((s) => `fence default ${s}`)];
  const broker = await brokerkey.brokerIDFromKey(identityPub);
  const w: World = {
    target: {
      suite: hpke.suiteName, broker, identity_pub: b64url.encode(identityPub), sealing_pub: b64url.encode(sealingPub),
      sealing_pub_sig: b64url.encode(new Uint8Array(await crypto.subtle.sign("Ed25519", identity.privateKey, brokerkey.sealingKeyMessage(sealingPub)))),
      workspace: "wsp_1", connection: "con_1", slot: "default", number: b64url.encode(number), destination,
    },
    open: async (sealed) => new TextDecoder().decode(await hpke.open(sealing.privateKey, sealingPub, hpke.info(number, "wsp_1", broker, "con_1", "default", ...destination), b64url.decode(sealed))),
    sent: [], reads: 0, prepare: 200,
  };
  const hash = createHash("sha256").update(script).digest("base64");
  await page.route("**/*", async (route) => {
    const r: Request = route.request();
    if (new URL(r.url()).origin !== origin || new URL(r.url()).pathname !== path) return route.abort();
    w.sent.push(r.url() + " " + (r.postData() ?? ""));
    if (r.method() === "POST" && new URLSearchParams(r.postData()!).get("do") === "prepare")
      return route.fulfill({ status: w.prepare, contentType: "application/json", body: JSON.stringify(w.prepare === 200 ? w.target : {}) });
    w.reads++;
    return route.fulfill({
      contentType: "text/html; charset=utf-8", body: r.method() === "POST" ? "<h1>Taken</h1>" : html(JSON.stringify(servers), what),
      headers: { "Content-Security-Policy": `default-src 'none'; script-src 'sha256-${hash}'; connect-src 'self'; form-action 'self' https:; frame-ancestors 'none'; base-uri 'none'`, "Cache-Control": "no-store" },
    });
  });
  return w;
}

const field = (page: Page) => page.getByLabel("Access token");

test("sends the token only encrypted for the broker, with the keyboard alone", async ({ page }) => {
  const w = await serve(page);
  await page.addInitScript(() => {
    const submit = HTMLFormElement.prototype.submit;
    HTMLFormElement.prototype.submit = function (this: HTMLFormElement) {
      sessionStorage.setItem("field when sent", JSON.stringify(this.querySelector<HTMLInputElement>("#secret")!.value));
      submit.call(this);
    };
  });
  await page.goto(origin + path);
  await expect(field(page)).toBeEnabled();
  await field(page).focus();
  await page.keyboard.insertText(` ${secret}\n`);
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Taken" })).toBeVisible();
  expect(w.sent.join("\n")).not.toContain(secret);
  expect(await page.evaluate(() => sessionStorage.getItem("field when sent"))).toBe('""');
  const form = new URLSearchParams(w.sent.at(-1)!.split(" ")[1]);
  expect([...form.keys()].sort()).toEqual(["do", "sealed", "try"]);
  expect(await w.open(form.get("sealed")!)).toBe(secret);
  await page.goBack();
  await expect(field(page)).toBeEnabled();
  await expect(field(page)).toHaveValue("");
  await expect(page.locator('input[name="sealed"]')).toHaveValue("");
});

test("sends a password as it was typed, for both servers of a mailbox", async ({ page }) => {
  const w = await serve(page, "password", ["imap://imap.example.com:993", "submission://smtp.example.com:465"]);
  await page.goto(origin + path);
  const typed = " pässwörd mit Leerzeichen 🔑 ";
  await field(page).fill(typed);
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Taken" })).toBeVisible();
  expect(decodeURIComponent(w.sent.join("\n").replaceAll("+", " "))).not.toContain(typed.trim());
  expect(await w.open(new URLSearchParams(w.sent.at(-1)!.split(" ")[1]).get("sealed")!)).toBe(typed);
});

test("seals nothing for a server that the page didn't show", async ({ page }) => {
  const w = await serve(page);
  w.target["destination"] = ["config host=evil.example", "connector mattermost 1", "fence default https://evil.example/"];
  await page.goto(origin + path);
  await field(page).fill(secret);
  await page.getByRole("button").click();
  await expect(page.getByRole("alert")).toContainText("The server that this goes to has changed");
  expect(w.sent).toHaveLength(2); // the page, and the question where to
  await expect(page.getByRole("button", { name: "Connect" })).toBeEnabled();
});

test("reads the page again when the session went on without it, and waits out a gateway that can't answer", async ({ page }) => {
  const w = await serve(page);
  await page.goto(origin + path);
  w.prepare = 503;
  await field(page).fill(secret);
  await page.getByRole("button").click();
  await expect(page.getByRole("alert")).toContainText("Nothing was sent");
  await expect(field(page)).toHaveValue(secret);
  w.prepare = 409;
  await page.getByRole("button").click();
  await expect.poll(() => w.reads).toBe(2);
  expect(page.url()).toBe(`${origin}${path}?again`); // where the page says that the token wasn't used
  await expect(field(page)).toHaveValue("");
  expect(w.sent.join("\n")).not.toContain(secret);
});

// Chromium keeps no page with no-store for its back button, so the events of a browser that does are made here.
test("leaves nothing in a page that is kept for the back button", async ({ page }) => {
  const w = await serve(page);
  await page.goto(origin + path);
  await field(page).fill(secret);
  await page.locator('input[name="sealed"]').evaluate((e: HTMLInputElement) => { e.value = "ciphertext"; });
  await page.evaluate(() => { dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true })); });
  await expect(field(page)).toHaveValue("");
  await expect(page.locator('input[name="sealed"]')).toHaveValue("");
  await page.evaluate(() => { dispatchEvent(new PageTransitionEvent("pageshow", { persisted: false })); });
  expect(w.reads).toBe(1);
  await page.evaluate(() => { dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true })); });
  await expect.poll(() => w.reads).toBe(2);
});

test("keeps the field off in a browser that can't encrypt", async ({ page }) => {
  await serve(page);
  await page.addInitScript(() => {
    Object.defineProperty(crypto.subtle, "generateKey", { value: () => Promise.reject(new DOMException("no", "NotSupportedError")) });
  });
  await page.goto(origin + path);
  await expect(page.getByRole("alert")).toContainText("This browser can't encrypt the token");
  await expect(field(page)).toBeDisabled();
  await expect(page.getByRole("button")).toBeDisabled();
});
