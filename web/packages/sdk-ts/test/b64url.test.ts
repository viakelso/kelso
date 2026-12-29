import fc from "fast-check";
import { describe, expect, it } from "vitest";

import { Base64urlError, decode, encode } from "../src/b64url";

describe("base64url", () => {
  it("matches Node's encoder and round-trips", () => {
    fc.assert(
      fc.property(fc.uint8Array({ maxLength: 200 }), (b) => {
        const s = encode(b);
        expect(s).toBe(Buffer.from(b).toString("base64url"));
        expect(decode(s)).toEqual(b);
      }),
    );
  });

  it.each([
    ["padding", "AA=="],
    ["standard alphabet", "a+/b"],
    ["bad length", "AAAAA"],
    ["non-zero trailing bits", "AB"],
    ["non-ASCII", "AAé"],
    ["space", "AA AA"],
  ])("refuses %s", (_, s) => {
    expect(() => decode(s)).toThrow(Base64urlError);
  });

  it("never echoes the input in errors", () => {
    const secret = "KELSOCANARY=";
    try {
      decode(secret);
    } catch (e) {
      expect(String(e)).not.toContain("KELSOCANARY");
    }
  });

  it("fuzz: arbitrary strings either decode canonically or throw Base64urlError", () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 64 }), (s) => {
        try {
          expect(encode(decode(s))).toBe(s);
        } catch (e) {
          expect(e).toBeInstanceOf(Base64urlError);
        }
      }),
      { numRuns: 2000 },
    );
  });
});
