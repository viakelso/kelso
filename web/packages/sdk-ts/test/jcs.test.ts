import fc from "fast-check";
import { describe, expect, it } from "vitest";

import { canonicalize, compareUTF16, JCSError } from "../src/jcs";

describe("JCS (RFC 8785)", () => {
  it("serialises numbers as ECMAScript does (RFC 8785 §3.2.2.3 samples)", () => {
    const cases: [number, string][] = [
      [0, "0"],
      [-0, "0"],
      [1e30, "1e+30"],
      [1e-7, "1e-7"],
      [0.000001, "0.000001"],
      [333333333.3333332, "333333333.3333332"],
      [4.5, "4.5"],
      [2e-3, "0.002"],
      [1e21, "1e+21"],
      [9007199254740991, "9007199254740991"],
    ];
    for (const [n, want] of cases) expect(canonicalize(n)).toBe(want);
  });

  it("sorts members by UTF-16 code units (RFC 8785 §3.2.3 example)", () => {
    const v = { "€": "Euro Sign", "\r": "Carriage Return", "דּ": "Hebrew Letter Dalet With Dagesh", "1": "One", "😀": "Emoji: Grinning Face", "\u0080": "Control", "ö": "Latin Small Letter O With Diaeresis" };
    // Object.keys would put the integer-like key first; read the order from the text.
    const keys = [...canonicalize(v).matchAll(/"((?:[^"\\]|\\.)*)":"/g)].map((m) => JSON.parse(`"${m[1]}"`) as string);
    expect(keys).toEqual(["\r", "1", "\u0080", "ö", "€", "😀", "דּ"]);
  });

  it("matches the RFC 8785 §3.2.2 example", () => {
    const input = JSON.parse('{"numbers":[333333333.33333329,1E30,4.50,2e-3,0.000000000000000000000000001],"string":"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/","literals":[null,true,false]}');
    expect(canonicalize(input)).toBe('{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}');
  });

  it("refuses values JSON can't carry", () => {
    for (const v of [NaN, Infinity, () => 1, new Date(), "\ud800", { "\udc00": 1 }]) expect(() => canonicalize(v)).toThrow(JCSError);
    const cyc: Record<string, unknown> = {};
    cyc.self = cyc;
    expect(() => canonicalize(cyc)).toThrow(JCSError);
  });

  it("property: canonical form is independent of member order and a fixed point", () => {
    fc.assert(
      fc.property(fc.jsonValue(), (v) => {
        const c = canonicalize(v);
        expect(canonicalize(JSON.parse(c))).toBe(c);
        if (v && typeof v === "object" && !Array.isArray(v)) {
          const rev = Object.fromEntries(Object.entries(v).reverse());
          expect(canonicalize(rev)).toBe(c);
        }
      }),
    );
  });

  it("compareUTF16 is a total order consistent with code units", () => {
    fc.assert(
      fc.property(fc.string(), fc.string(), (a, b) => {
        expect(Math.sign(compareUTF16(a, b)) + Math.sign(compareUTF16(b, a))).toBe(0);
        if (a === b) expect(compareUTF16(a, b)).toBe(0);
      }),
    );
  });
});
