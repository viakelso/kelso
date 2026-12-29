// The recovery key handed over in the web admin (ADR-0045): made in the browser, shown once with copy and download,
// set only after "I saved it" and a step-up, never sent or shown again; the home leads there until one is set.
import { readFile } from "node:fs/promises";

import { axe, confirmStepUp, enrol, expect, go, test } from "./fixtures";

test("the owner makes the recovery key, saves it, and the gateway gets only the public half", async ({ signedIn: page, mockLog }) => {
  // Every request the page makes, to the gateway or anywhere else (analytics, error reports), with its URL and body.
  const sent: string[] = [];
  page.on("request", (r) => sent.push(`${r.method()} ${r.url()}\n${r.postData() ?? ""}`));
  // Right after enrolment, the home leads to it: the first of the setup steps.
  const prompt = page.getByTestId("home-setup").getByTestId("setup-recovery");
  await expect(prompt).toContainText("Save the gateway's recovery key");
  await axe(page, "home with the recovery key prompt");
  await prompt.getByRole("link", { name: "Save the recovery key" }).click();
  await expect(page).toHaveURL(/\/account#recovery-key$/);

  const card = page.getByTestId("recovery-key");
  await card.getByRole("button", { name: "Make a recovery key" }).click();
  const value = card.getByTestId("recovery-key-value");
  await expect(value).toHaveText(/^kelso-recovery-v1-[a-z2-7]{52}$/);
  const key = (await value.textContent())!;
  const fp = (await card.getByTestId("recovery-key-new").locator("code").nth(1).textContent())!;
  expect(fp).toMatch(/^[a-z2-7]{4}(-[a-z2-7]{4}){3}$/);
  await axe(page, "the new recovery key");

  // The download says what the key is and how to restore, with the key on its one line that isn't a comment.
  const [download] = await Promise.all([page.waitForEvent("download"), card.getByRole("button", { name: "Download" }).click()]);
  expect(download.suggestedFilename()).toBe(`kelso-recovery-key-${fp}.txt`);
  const text = await readFile((await download.path())!, "utf8");
  expect(text.split("\n").filter((l) => l.trim() && !l.startsWith("#"))).toEqual([key]);
  expect(text).toContain(`Fingerprint  ${fp}`);
  expect(text).toContain("kelso-gateway keys restore");

  // Nothing is sent before "I saved it".
  const set = card.getByRole("button", { name: "Set the recovery key with passkey" });
  await expect(set).toBeDisabled();
  await card.getByLabel(/I saved the recovery key somewhere safe/).check();
  await set.click();
  await confirmStepUp(page, "Set the recovery key");
  await expect(card.getByTestId("recovery-key-done")).toContainText(fp);
  await expect(card.getByTestId("recovery-key-fingerprint")).toHaveText(fp);
  await expect(card.getByTestId("recovery-key-value")).toHaveCount(0);
  await expect(page.getByText(key)).toHaveCount(0);
  await axe(page, "the recovery key set");

  // The private half never left the page: only the public half went to the gateway, once.
  const { log } = await mockLog();
  expect(log.some((x) => x.requestBody.includes(key.slice("kelso-recovery-v1-".length)) || x.responseBody.includes(key))).toBe(false);
  const puts = log.filter((x) => x.method === "PUT" && x.path === "/v1/admin/recovery-key");
  expect(puts.map((x) => x.status)).toEqual([200]);
  expect(JSON.parse(puts[0]!.requestBody)).toEqual({ public_key: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/) });
  const secret = key.slice("kelso-recovery-v1-".length);
  expect(sent.length).toBeGreaterThan(0);
  // The private half in its other encodings too: base64url (as a JWK's d), base64 and hex.
  const raw = base32Decode(secret);
  expect(raw.length).toBe(32);
  const forms = [secret, secret.toUpperCase(), raw.toString("base64url"), raw.toString("base64").replace(/=+$/, ""), raw.toString("hex")];
  expect(sent.filter((x) => forms.some((f) => x.includes(f)))).toEqual([]);
  // Nor did it stay in the browser's storage.
  const stored = await page.evaluate(() => JSON.stringify({ ...localStorage }) + JSON.stringify({ ...sessionStorage }));
  expect(stored).not.toContain(key);

  // Set once: the home stops asking, and the card offers only the host's replacement.
  await go(page, "/");
  await expect(page.getByRole("heading", { name: "Home" })).toBeVisible();
  await expect(page.getByTestId("home-recovery-key")).toHaveCount(0);
  await expect(page.getByTestId("home-setup")).toHaveCount(0);
  await go(page, "/account");
  await expect(card.getByRole("button", { name: "Make a recovery key" })).toHaveCount(0);
  await expect(card).toContainText("kelso-gateway recovery-key new --replace");
});

test("a key that is discarded is never sent", async ({ signedIn: page, mockLog }) => {
  await go(page, "/account");
  const card = page.getByTestId("recovery-key");
  await card.getByRole("button", { name: "Make a recovery key" }).click();
  await expect(card.getByTestId("recovery-key-value")).toBeVisible();
  // A browser that refuses the clipboard says so instead of a Copy button that does nothing.
  await page.evaluate(() => {
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: () => Promise.reject(new DOMException("denied", "NotAllowedError")) } });
  });
  await card.getByRole("button", { name: "Copy" }).click();
  await expect(card.getByTestId("recovery-key-copy-failed")).toContainText("select it above and copy it");
  await card.getByRole("button", { name: "Discard" }).click();
  await expect(card.getByTestId("recovery-key-value")).toHaveCount(0);
  await expect(card.getByRole("button", { name: "Make a recovery key" })).toBeVisible();
  const { log } = await mockLog();
  expect(log.filter((x) => x.path === "/v1/admin/recovery-key" && x.method !== "GET")).toEqual([]);
});

test("a key set elsewhere meanwhile: the one shown was not set, and the owner is told to discard it", async ({ signedIn: page }) => {
  await go(page, "/account");
  const card = page.getByTestId("recovery-key");
  await card.getByRole("button", { name: "Make a recovery key" }).click();
  await expect(card.getByTestId("recovery-key-value")).toBeVisible();
  await page.route("**/v1/admin/recovery-key", (r) =>
    r.request().method() === "PUT"
      ? r.fulfill({
          status: 409,
          contentType: "application/problem+json",
          body: JSON.stringify({ type: "about:blank", title: "Conflict", status: 409, code: "conflict", detail: "a recovery key is set; replace it on the gateway's host: kelso-gateway recovery-key new --replace" }),
        })
      : r.fallback(),
  );
  await card.getByLabel(/I saved the recovery key somewhere safe/).check();
  await card.getByRole("button", { name: "Set the recovery key with passkey" }).click();
  await confirmStepUp(page, "Set the recovery key");
  await expect(card.getByTestId("recovery-key-raced")).toContainText("was not set");
  await expect(card.getByTestId("recovery-key-raced")).toContainText("Discard the copy or download you saved");
  await expect(card.getByTestId("recovery-key-value")).toHaveCount(0);
  await expect(card.getByTestId("recovery-key-done")).toHaveCount(0);
  await axe(page, "a recovery key set elsewhere meanwhile");
});

test("a browser without X25519 is sent to the host command", async ({ page, violations, authenticator }) => {
  void violations;
  void authenticator;
  await page.addInitScript(() => {
    const gen = crypto.subtle.generateKey.bind(crypto.subtle);
    crypto.subtle.generateKey = ((alg: AlgorithmIdentifier, ...rest: [boolean, KeyUsage[]]) =>
      (typeof alg === "object" && alg.name === "X25519" ? Promise.reject(new DOMException("unsupported", "NotSupportedError")) : gen(alg as never, ...rest))) as typeof crypto.subtle.generateKey;
  });
  await page.goto("/");
  await enrol(page);
  await go(page, "/account");
  const card = page.getByTestId("recovery-key");
  await expect(card.getByTestId("recovery-key-unsupported")).toContainText("kelso-gateway recovery-key new");
  await expect(card.getByRole("button", { name: "Make a recovery key" })).toHaveCount(0);
});

/** base32Decode reads lowercase RFC 4648 base32 without padding. */
function base32Decode(s: string): Buffer {
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const c of s) {
    acc = (acc << 5) | "abcdefghijklmnopqrstuvwxyz234567".indexOf(c);
    bits += 5;
    if (bits >= 8) {
      out.push((acc >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}
