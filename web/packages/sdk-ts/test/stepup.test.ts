import { createHash } from "node:crypto";
import fc from "fast-check";
import { describe, expect, it } from "vitest";

import { decode } from "../src/b64url";
import type { JSONValue } from "../src/jcs";
import { bindTarget, boundHash, canonicalTarget, encodeStepUp, requestHash, stepUpParams, type StepUpTarget, StepUpTargetError } from "../src/stepup";
import { type StepUpVectors, testvector } from "./helpers";

const target: StepUpTarget = {
  workspace: "wsp_wwwwwwwwwwwwwwwwwwwwwwwwww",
  method: "POST",
  route: "/v1/admin/connections/{connection}/credentials",
  params: { connection: "con_bbbbbbbbbbbbbbbbbbbbbbbbbb" },
  body: { slot: "token", op: "put", broker: "brk_veyjl4yllhvfba2klxa5lzksmm", sealed: "AAEC" },
  expected_version: null,
};

describe("step-up request hash", () => {
  // api/testvectors/stepup.json (sdk/go StepUpRequestHash): the gateway's step-up check must reproduce it too.
  it.each(testvector<StepUpVectors>("stepup.json").vectors.map((v) => [v.name, v] as const))("vector %s", async (_, v) => {
    const t: StepUpTarget = { workspace: v.workspace, method: v.method, route: v.route, params: v.params, body: (v.body ?? null) as JSONValue, expected_version: v.expected_version ?? null };
    expect(canonicalTarget(await bindTarget(t))).toBe(v.jcs);
    expect(await requestHash(t)).toBe(v.request_hash);
    expect(createHash("sha256").update(v.jcs).digest("base64url")).toBe(v.request_hash);
  });

  // A writeOnly value is bound by its digest at its position in the route's schema: the bound form holds no secret, a
  // hand-off showing it hashes to the request hash, and another secret gives another hash. The same name elsewhere
  // is kept.
  it("write-only values are bound by digest", async () => {
    const idp = (secret: string): StepUpTarget => ({
      ...target,
      method: "PUT",
      route: "/v1/admin/identity-providers/{idp}",
      params: { idp: "idp_x" },
      body: { client_id: "kelso", client_secret: secret, list: [{ client_secret: "pl4in" }] },
    });
    const bound = await bindTarget(idp("s3cr3t"));
    const shown = canonicalTarget(bound);
    expect(shown).not.toContain("s3cr3t");
    expect(shown.match(/"sha256:/g)?.length).toBe(1);
    expect(shown).toContain('"client_secret":"pl4in"');
    expect(await boundHash(bound)).toBe(await requestHash(idp("s3cr3t")));
    expect(await requestHash(idp("other"))).not.toBe(await requestHash(idp("s3cr3t")));
    const digest = createHash("sha256").update(JSON.stringify("s3cr3t")).digest("base64url");
    expect((bound.body as { client_secret: string }).client_secret).toBe("sha256:" + digest);
  });

  // A free-form object keeps every key: a personal policy's rule matching args.url is hashed and shown as it is.
  it("a policy's rules are not digested", async () => {
    const policy: StepUpTarget = {
      ...target,
      method: "PUT",
      route: "/v1/connections/{connection}/policy",
      params: { connection: "con_x" },
      body: { rules: [{ match: { args: { url: "https://hooks.example.org/allowed", token: "t" } }, verdict: "allow" }] },
    };
    const shown = canonicalTarget(await bindTarget(policy));
    expect(shown).toContain('"url":"https://hooks.example.org/allowed"');
    expect(shown).not.toContain("sha256:");
  });

  it("params: path and query by name; collisions and lists are refused, not joined", () => {
    expect(stepUpParams({ version: "pv_1" }, { dry_run: true, skip: undefined })).toEqual({ version: "pv_1", dry_run: "true" });
    expect(() => stepUpParams({ connection: "con_a" }, { connection: "con_b" })).toThrow(StepUpTargetError);
    expect(() => stepUpParams({}, { status: ["a", "b"] })).toThrow(StepUpTargetError);
    expect(() => stepUpParams({}, { status: ["a,b"] })).toThrow(StepUpTargetError);
  });

  it("refuses a lower-case method instead of normalising it", () => {
    expect(() => canonicalTarget({ ...target, method: "post" })).toThrow(StepUpTargetError);
  });

  it("refuses a target without its workspace", () => {
    expect(() => canonicalTarget({ ...target, workspace: "" })).toThrow(StepUpTargetError);
  });

  it("is independent of member order, and changes with any bound value", async () => {
    const h = await requestHash(target);
    const reordered: StepUpTarget = { ...target, body: { sealed: "AAEC", broker: "brk_veyjl4yllhvfba2klxa5lzksmm", op: "put", slot: "token" } };
    expect(await requestHash(reordered)).toBe(h);
    for (const t of [
      { ...target, workspace: "wsp_other" },
      { ...target, method: "DELETE" },
      { ...target, route: "/v1/admin/connections/{connection}/remove" },
      { ...target, params: { connection: "con_other" } },
      { ...target, body: { ...(target.body as object), sealed: "AAED" } },
      { ...target, body: null },
      { ...target, expected_version: '"3"' },
    ]) {
      expect(await requestHash(t)).not.toBe(h);
    }
  });

  it("property: two targets hash equal only when their canonical forms are equal", async () => {
    await fc.assert(
      fc.asyncProperty(fc.jsonValue(), fc.jsonValue(), async (x, y) => {
        const [a, b] = [x as JSONValue, y as JSONValue];
        const ta = { ...target, body: a };
        const tb = { ...target, body: b };
        expect((await requestHash(ta)) === (await requestHash(tb))).toBe(canonicalTarget(ta) === canonicalTarget(tb));
      }),
      { numRuns: 200 },
    );
  });

  it("the header is base64url of the canonical assertion JSON", () => {
    const a = { challenge_id: "cch_1", credential_id: "Y3JlZA", authenticator_data: "YWQ", client_data_json: "Y2Rq", signature: "c2ln" };
    const h = encodeStepUp(a);
    expect(h).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(JSON.parse(new TextDecoder().decode(decode(h)))).toEqual(a);
  });
});
