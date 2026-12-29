import fc from "fast-check";
import { describe, expect, it } from "vitest";

import { decode } from "../src/b64url";
import { advance, checkOrigin, KeyPins, mergePins, parseCheckpoint, TlogError, verifyConsistency, vkeyHash } from "../src/tlog";
import { testvector, type TlogVectors } from "./helpers";

const v = testvector<TlogVectors>("tlog.json");
const hashes = (h: string[]) => h.map((x) => decode(x));

describe("audit log checks (api/testvectors/tlog.json, cli/cmd/audit)", () => {
  it.each(v.notes.map((n) => [n.name, n] as const))("note %s", async (_, n) => {
    const pins = await KeyPins.create(n.origin, n.pins);
    const got = await pins.open(n.signed).then(
      (o) => o,
      (e: unknown) => {
        expect(e).toBeInstanceOf(TlogError);
        return undefined;
      },
    );
    expect(got !== undefined).toBe(n.ok);
    if (got) {
      expect(got.size).toBe(n.size ?? 0);
      expect(Buffer.from(got.root).toString("base64url")).toBe(n.root);
      expect(got.signers.map((h) => h.toString(16).padStart(8, "0"))).toEqual(n.signers ?? []);
      expect(got.other.length).toBe(n.other ?? 0);
    }
  });

  it.each(v.consistency.map((c) => [c.name, c] as const))("consistency %s", async (_, c) => {
    const ok = await verifyConsistency(c.from, c.to, decode(c.from_root), decode(c.to_root), hashes(c.hashes)).then(
      () => true,
      (e: unknown) => {
        expect(e).toBeInstanceOf(TlogError);
        return false;
      },
    );
    expect(ok).toBe(c.ok);
  });

  it.each(v.merge.map((m) => [m.name, m] as const))("merge %s", async (_, m) => {
    const got = await mergePins(m.pinned_origin, m.pinned ?? [], m.origin, m.served, m.stored).then(
      (r) => r,
      (e: unknown) => {
        expect(e).toBeInstanceOf(TlogError);
        return undefined;
      },
    );
    expect(got !== undefined).toBe(m.ok);
    if (got) {
      expect(got.pins).toEqual(m.pins);
      expect([got.change.first, got.change.added.length, got.change.narrowed.length]).toEqual([m.first ?? false, m.added ?? 0, m.narrowed ?? 0]);
    }
  });

  it.each(v.advance.map((a) => [a.name, a] as const))("advance %s", async (_, a) => {
    const pins = await KeyPins.create(v.origin, a.pins);
    let asked = false;
    const got = await advance(pins, a.stored, a.fetched, async () => {
      asked = true;
      return hashes(a.proof ?? []);
    }).then(
      (r) => r,
      (e: unknown) => {
        expect(e).toBeInstanceOf(TlogError);
        expect((e as TlogError).code).toBe(a.error);
        return undefined;
      },
    );
    expect(got !== undefined).toBe(a.ok);
    if (a.proof) expect(asked).toBe(true);
    if (got) {
      expect(got.proven).toBe(a.proven ?? false);
      expect(got.next).toBe(a.next);
    }
  });

  it("checks the origin against the gateway and the workspace", () => {
    expect(() => checkOrigin("gw.test:8443/t/wsp_a", "https://gw.test:8443", "wsp_a")).not.toThrow();
    expect(() => checkOrigin("gw.test/t/wsp_a", "https://gw.test:8443", "wsp_a")).not.toThrow();
    expect(() => checkOrigin("gw.test/t/wsp_b", "https://gw.test", "wsp_a")).toThrow(TlogError);
    expect(() => checkOrigin("evil.test/t/wsp_a", "https://gw.test", "wsp_a")).toThrow(TlogError);
  });

  it("fuzz: hostile notes, checkpoints and proofs only ever raise TlogError", async () => {
    const pins = await KeyPins.create(v.origin, [{ vkey: v.keys.a!, from: 0 }]);
    const base = v.notes[0]!.signed;
    await fc.assert(
      fc.asyncProperty(fc.string({ unit: "binary", maxLength: 300 }), fc.nat(base.length), async (junk, at) => {
        for (const s of [junk, base.slice(0, at) + junk + base.slice(at)]) {
          await pins.open(s).catch((e: unknown) => expect(e).toBeInstanceOf(TlogError));
          try {
            parseCheckpoint(s);
          } catch (e) {
            expect(e).toBeInstanceOf(TlogError);
          }
        }
      }),
      { numRuns: 300 },
    );
    await fc.assert(
      fc.asyncProperty(fc.integer({ min: -2, max: 2 ** 53 }), fc.integer({ min: -2, max: 2 ** 53 }), fc.array(fc.uint8Array({ minLength: 0, maxLength: 33 }), { maxLength: 6 }), async (from, to, proof) => {
        await verifyConsistency(from, to, new Uint8Array(32), new Uint8Array(32), proof).catch((e: unknown) => expect(e).toBeInstanceOf(TlogError));
      }),
      { numRuns: 300 },
    );
  });
});

describe("vkeyHash", () => {
  it("is the key hash field, also when the base64 key holds '+' (as cli/cmd/audit.KeyHash)", () => {
    expect(vkeyHash("gw.test/wsp_x+0a1b2c3d+AQ+b/c+d=")).toBe("0a1b2c3d");
    expect(vkeyHash("gw.test/wsp_x+0a1b2c3d+AQID")).toBe("0a1b2c3d");
    expect(vkeyHash("nokey")).toBe("");
    expect(vkeyHash("name+onlyhash")).toBe("");
  });
});
