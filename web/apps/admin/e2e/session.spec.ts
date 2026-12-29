// The web session across reloads, links and tabs (22 Browser storage): the DPoP key is a non-extractable
// CryptoKey in IndexedDB, deleted on sign-out and when a load finds the session over.
import type { Page } from "@playwright/test";

import { expect, origin, test } from "./fixtures";

/** storedKey reads the session key record the page keeps, and whether its private key can be exported. */
async function storedKey(page: Page): Promise<{ present: boolean; extractable?: boolean; exported?: boolean }> {
  return page.evaluate(async () => {
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const r = indexedDB.open("kelso", 1);
      r.onupgradeneeded = () => {
        if (!r.result.objectStoreNames.contains("session-key")) r.result.createObjectStore("session-key");
      };
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    const v = await new Promise<unknown>((resolve, reject) => {
      const r = db.transaction("session-key", "readonly").objectStore("session-key").get("dpop");
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    db.close();
    if (!v) return { present: false };
    const k = (v as { privateKey: CryptoKey }).privateKey;
    let exported = true;
    try {
      await crypto.subtle.exportKey("jwk", k);
    } catch {
      exported = false;
    }
    return { present: true, extractable: k.extractable, exported };
  });
}

const nav = (page: Page) => page.getByRole("navigation", { name: "Main" });
const signInButton = (page: Page) => page.getByRole("button", { name: "Sign in with a passkey" });

test("a reload, a typed address and a second tab keep the session; the key can't be exported", async ({ signedIn: page }) => {
  expect(await storedKey(page)).toEqual({ present: true, extractable: false, exported: false });

  await page.reload();
  await expect(nav(page)).toBeVisible();
  await expect(signInButton(page)).toHaveCount(0);

  await page.goto("/connections");
  await expect(page.getByRole("heading", { name: "Connections", level: 1 })).toBeVisible();

  const second = await page.context().newPage();
  await second.goto(`${origin()}/audit`);
  await expect(second.getByRole("heading", { name: "Audit log" })).toBeVisible();
  await second.close();
});

test("sign-out deletes the key, and a reload then shows the sign-in page", async ({ signedIn: page }) => {
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(signInButton(page)).toBeVisible();
  expect(await storedKey(page)).toEqual({ present: false });
  await page.reload();
  await expect(signInButton(page)).toBeVisible();
});

test("sign-out in one tab signs out the others", async ({ signedIn: page }) => {
  const second = await page.context().newPage();
  await second.goto(`${origin()}/connections`);
  await expect(nav(second)).toBeVisible();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(signInButton(second)).toBeVisible();
  await second.close();
});

test("a load after the gateway ended the session signs out and deletes the key", async ({ signedIn: page }) => {
  await page.request.post(`${origin()}/__mock/end-sessions`, { headers: { "Kelso-Client": "web-admin" } });
  await page.reload();
  await expect(signInButton(page)).toBeVisible();
  expect(await storedKey(page)).toEqual({ present: false });
});

test("sign-out leaves a newer key another tab stored since", async ({ signedIn: page }) => {
  // Another tab signed in after this one and stored its own key: this tab's sign-out must not delete it.
  const newer = await page.evaluate(async () => {
    const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"])) as CryptoKeyPair;
    const pub = await crypto.subtle.exportKey("jwk", pair.publicKey);
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const r = indexedDB.open("kelso", 1);
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    await new Promise<void>((resolve, reject) => {
      const t = db.transaction("session-key", "readwrite");
      t.objectStore("session-key").put({ privateKey: pair.privateKey, jwk: { kty: "EC", crv: "P-256", x: pub.x, y: pub.y } }, "dpop");
      t.oncomplete = () => resolve();
      t.onerror = () => reject(t.error);
    });
    db.close();
    return pub.x;
  });
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(signInButton(page)).toBeVisible();
  const kept = await page.evaluate(async () => {
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const r = indexedDB.open("kelso", 1);
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    const v = await new Promise<unknown>((resolve, reject) => {
      const r = db.transaction("session-key", "readonly").objectStore("session-key").get("dpop");
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    db.close();
    return (v as { jwk?: { x?: string } } | undefined)?.jwk?.x;
  });
  expect(kept).toBe(newer);
});

test("while a sign-out waits for the key store, no request leaves without a proof", async ({ signedIn: page }) => {
  await page.goto("/approvals");
  await expect(nav(page)).toBeVisible();
  const unproven: string[] = [];
  page.on("request", (r) => {
    if (new URL(r.url()).pathname.startsWith("/v1/") && !r.headers()["dpop"]) unproven.push(r.url());
  });
  // Another transaction keeps the key store busy, so deleting the key waits for it.
  await page.evaluate(async () => {
    const w = window as unknown as { release?: () => void };
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const r = indexedDB.open("kelso", 1);
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    let held = true;
    w.release = () => (held = false);
    const s = db.transaction("session-key", "readwrite").objectStore("session-key");
    const spin = () => {
      s.get("dpop").onsuccess = () => (held ? spin() : db.close());
    };
    spin();
  });
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(signInButton(page)).toBeVisible();
  // The screens are gone though the key is still being deleted; focus and visibility changes start polls at once.
  await page.evaluate(() => {
    window.dispatchEvent(new Event("focus"));
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await page.evaluate(() => (window as unknown as { release: () => void }).release());
  await expect.poll(() => storedKey(page)).toEqual({ present: false });
  expect(unproven).toEqual([]);
});

test("a sign-out the gateway doesn't confirm signs out here and says so", async ({ signedIn: page }) => {
  await page.route("**/v1/auth/sign-out", (r) => r.fulfill({ status: 429, contentType: "application/problem+json", body: JSON.stringify({ type: "x", title: "Too many requests", status: 429, code: "rate_limited" }) }));
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(signInButton(page)).toBeVisible();
  await expect(page.getByText("the gateway did not confirm it")).toBeVisible();
  expect(await storedKey(page)).toEqual({ present: false });
});
