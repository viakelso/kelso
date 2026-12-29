/* eslint-disable no-restricted-syntax -- this file provokes the sinks the CSP and Trusted Types guard, to prove the browser refuses them. */
// The served page enforces the production CSP and Trusted Types: the headers are present, and the sinks they guard
// refuse at runtime. Violations here are provoked on purpose, so this file collects them itself.
import { collector, expect, origin, test } from "./fixtures";

test("production headers and enforced Trusted Types", async ({ page }) => {
  await page.addInitScript(collector);
  const res = await page.goto(origin() + "/");
  const csp = res!.headers()["content-security-policy"] ?? "";
  expect(csp).toContain("require-trusted-types-for 'script'");
  expect(csp).toContain("trusted-types kelso");
  // eval is refused by the missing 'unsafe-eval'; DevTools evaluation is exempt from it, so this checks the policy.
  expect(csp).not.toMatch(/unsafe-eval|unsafe-inline/);
  expect(res!.headers()["x-content-type-options"]).toBe("nosniff");
  await expect(page.getByRole("button", { name: "Sign in with a passkey" })).toBeVisible();

  const probes = await page.evaluate(() => {
    const out: Record<string, string> = {};
    const tryIt = (name: string, f: () => void) => {
      try {
        f();
        out[name] = "allowed";
      } catch (e) {
        out[name] = e instanceof Error ? e.name : "threw";
      }
    };
    const div = document.createElement("div");
    tryIt("innerHTML", () => (div.innerHTML = "<b>x</b>"));
    tryIt("script.src", () => (document.createElement("script").src = "https://example.com/x.js"));
    tryIt("policy:other", () => (window as unknown as { trustedTypes: { createPolicy(n: string, r: object): unknown } }).trustedTypes.createPolicy("other", {}));
    return out;
  });
  expect(probes).toEqual({ innerHTML: "TypeError", "script.src": "TypeError", "policy:other": "TypeError" });

  // The collector the other tests rely on for "zero violations" does see these.
  const seen = await page.evaluate(() => (window as unknown as { __violations: string[] }).__violations);
  expect(seen.some((v) => v.startsWith("require-trusted-types-for"))).toBe(true);
  expect(seen.some((v) => v.startsWith("trusted-types"))).toBe(true);

  // A runtime <style> is blocked by style-src 'self': its rules don't apply.
  const applied = await page.evaluate(async () => {
    const s = document.createElement("style");
    s.textContent = "body { outline: 7px solid red }";
    document.head.append(s);
    await new Promise((r) => setTimeout(r, 50));
    return getComputedStyle(document.body).outlineWidth;
  });
  expect(applied).not.toBe("7px");
  const after = await page.evaluate(() => (window as unknown as { __violations: string[] }).__violations);
  expect(after.some((v) => v.startsWith("style-src"))).toBe(true);
});
