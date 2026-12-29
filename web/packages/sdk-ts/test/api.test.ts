import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { routes } from "../src/api";

const spec = readFileSync(new URL("../../../../api/openapi/kelso.v1.yaml", import.meta.url), "utf8");

// operations maps operationId to [METHOD, path] by walking the paths section of the OpenAPI document.
function operations(): Map<string, [string, string]> {
  const out = new Map<string, [string, string]>();
  let path = "";
  let method = "";
  for (const line of spec.split("\n")) {
    const p = /^ {2}(\/[^:]*):\s*$/.exec(line);
    if (p) path = p[1]!;
    const m = /^ {4}(get|post|put|patch|delete):\s*$/.exec(line);
    if (m) method = m[1]!.toUpperCase();
    const o = /^ {6}operationId:\s*(\w+)/.exec(line);
    if (o) out.set(o[1]!, [method, path]);
    if (/^components:/.test(line)) break;
  }
  return out;
}

describe("routes", () => {
  it("every route the admin calls is the OpenAPI operation of that id", () => {
    const ops = operations();
    for (const [id, [method, route]] of Object.entries(routes)) {
      expect(ops.get(id), id).toEqual([method, route]);
    }
  });

  it("every step-up operation in the OpenAPI document is called with a step-up signer", () => {
    const stepUp = new Set<string>();
    let id = "";
    for (const line of spec.split("\n")) {
      const o = /^ {6}operationId:\s*(\w+)/.exec(line);
      if (o) id = o[1]!;
      if (line.includes('$ref: "#/components/parameters/StepUpHeader"') && id) stepUp.add(id);
    }
    const src = readFileSync(new URL("../src/api.ts", import.meta.url), "utf8");
    for (const id of stepUp) {
      if (!(id in routes)) continue;
      expect(new RegExp(`"${id}",[^\\n]*stepUp`).test(src), id).toBe(true);
    }
  });
});
