import fc from "fast-check";
import { describe, expect, it } from "vitest";

import { CBORError, type CBORValue, decode, encode } from "../src/cbor";
import { hex } from "./helpers";

const value: fc.Arbitrary<CBORValue> = fc.letrec<{ v: CBORValue }>((tie) => ({
  v: fc.oneof(
    { depthSize: "small" },
    fc.maxSafeNat(),
    fc.integer({ min: -1e15, max: -1 }),
    fc.string(),
    fc.uint8Array().map((b) => Uint8Array.from(b)),
    fc.constantFrom(true, false, null),
    fc.array(tie("v"), { maxLength: 5 }),
    fc.dictionary(fc.string({ maxLength: 8 }), tie("v"), { maxKeys: 5 }).map((o) => new Map(Object.entries(o)) as CBORValue),
  ),
})).v;

function normalise(v: CBORValue): unknown {
  if (v instanceof Map) return Object.fromEntries([...v.entries()].map(([k, x]) => [k, normalise(x)]).sort((a, b) => ((a[0] as string) < (b[0] as string) ? -1 : 1)));
  if (Array.isArray(v)) return v.map(normalise);
  if (v instanceof Uint8Array) return { bytes: Buffer.from(v).toString("hex") };
  return v;
}

describe("CBOR", () => {
  it("decodes RFC 8949 Appendix A examples in the accepted subset", () => {
    const cases: [string, unknown][] = [
      ["00", 0],
      ["17", 23],
      ["1818", 24],
      ["1903e8", 1000],
      ["1a000f4240", 1000000],
      ["1b000000e8d4a51000", 1000000000000],
      ["20", -1],
      ["3863", -100],
      ["f4", false],
      ["f5", true],
      ["f6", null],
      ["4401020304", { bytes: "01020304" }],
      ["6449455446", "IETF"],
      ["62c3bc", "ü"],
      ["83010203", [1, 2, 3]],
      ["a201020304", undefined], // integer keys: refused below
      ["a26161016162820203", { a: 1, b: [2, 3] }],
    ];
    for (const [h, want] of cases) {
      if (want === undefined) expect(() => decode(hex(h))).toThrow(CBORError);
      else expect(normalise(decode(hex(h)))).toEqual(want);
    }
  });

  it.each([
    ["non-shortest uint", "1817"],
    ["non-shortest length", "5801ff"],
    ["indefinite array", "9f01ff"],
    ["indefinite text", "7f6161ff"],
    ["tag", "c11a514b67b0"],
    ["float", "f93c00"],
    ["undefined", "f7"],
    ["keys out of order", "a2616201616101"],
    ["duplicate keys", "a2616101616102"],
    ["trailing bytes", "0000"],
    ["truncated", "62c3"],
    ["invalid UTF-8", "62c328"],
    ["length beyond input", "5bffffffffffffffff"],
    ["integer beyond 2^53", "1b0020000000000000"],
    ["reserved additional info", "1c"],
    ["huge array header", "9b0000000100000000"],
  ])("refuses %s", (_, h) => {
    expect(() => decode(hex(h))).toThrow(CBORError);
  });

  it("refuses nesting beyond the limit", () => {
    const deep = new Uint8Array(40).fill(0x81);
    expect(() => decode(Uint8Array.from([...deep, 0]))).toThrow(/too deep/);
  });

  it("property: encode is deterministic and decode inverts it", () => {
    fc.assert(
      fc.property(value, (v) => {
        const b = encode(v);
        const d = decode(b);
        expect(normalise(d)).toEqual(normalise(v));
        expect(encode(d)).toEqual(b);
      }),
    );
  });

  it("fuzz: arbitrary bytes never crash, and anything accepted re-encodes to the same bytes", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 64 }), (b) => {
        let v: CBORValue;
        try {
          v = decode(b);
        } catch (e) {
          expect(e).toBeInstanceOf(CBORError);
          return;
        }
        expect(encode(v)).toEqual(b);
      }),
      { numRuns: 20000 },
    );
  });

  it("fuzz: mutations of valid encodings are either refused or canonical", () => {
    fc.assert(
      fc.property(value, fc.nat(), fc.integer({ min: 1, max: 255 }), (v, at, x) => {
        const b = encode(v);
        const m = Uint8Array.from(b);
        m[at % m.length]! ^= x;
        try {
          expect(encode(decode(m))).toEqual(m);
        } catch (e) {
          expect(e).toBeInstanceOf(CBORError);
        }
      }),
      { numRuns: 5000 },
    );
  });
});
