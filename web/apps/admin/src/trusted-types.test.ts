import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { installPolicy, policyName, rules } from "./trusted-types";

const origin = "https://kelso.example.org";

describe("trusted types policy", () => {
  it("refuses HTML and script sinks", () => {
    const p = rules(origin);
    expect(() => p.createHTML("<img src=x onerror=alert(1)>")).toThrow();
    expect(() => p.createScript("alert(1)")).toThrow();
  });

  it("allows only same-origin asset script URLs", () => {
    const p = rules(origin);
    expect(p.createScriptURL("/assets/index-abc.js")).toBe(`${origin}/assets/index-abc.js`);
    expect(() => p.createScriptURL("https://evil.example/assets/x.js")).toThrow();
    expect(() => p.createScriptURL("/api/x.js")).toThrow();
    expect(() => p.createScriptURL(["javascript", "alert(1)"].join(":"))).toThrow();
  });

  it("registers the policy the CSP names", () => {
    const names: string[] = [];
    installPolicy({ trustedTypes: { createPolicy: (n) => names.push(n) }, location: { origin } });
    expect(names).toEqual([policyName]);
    const headers = JSON.parse(readFileSync(new URL("../security-headers.json", import.meta.url), "utf8")) as Record<string, string>;
    expect(headers["Content-Security-Policy"]).toContain(`trusted-types ${policyName}`);
    expect(headers["Content-Security-Policy"]).toContain("require-trusted-types-for 'script'");
  });
});
