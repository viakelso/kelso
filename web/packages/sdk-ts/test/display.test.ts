import fc from "fast-check";
import { describe, expect, it } from "vitest";

import { escapeForDisplay, escapeLine, lookalikeCodePoints, tokens } from "../src/display";
import { type DisplayVectors, hex, testvector } from "./helpers";

const vectors = testvector<DisplayVectors>("display.json");

describe("display escaping", () => {
  // api/testvectors/display.json (screen.EscapeForDisplay and screen.EscapeLine): byte for byte the gateway's.
  it.each(vectors.vectors.map((v) => [v.name, v] as const))("vector %s", (_, v) => {
    const d = escapeForDisplay(hex(v.input));
    expect([d.text, d.hidden, d.confusables]).toEqual([v.display, v.display_hidden, v.display_confusables]);
    const l = escapeLine(hex(v.input));
    expect([l.text, l.hidden, l.confusables]).toEqual([v.line, v.line_hidden, v.line_confusables]);
  });

  it("uses the gateway's look-alike set", () => {
    expect(lookalikeCodePoints()).toEqual(vectors.lookalikes.map((h) => parseInt(h, 16)));
  });

  it("strings: lone surrogates escape as U+FFFD, as after a Go JSON decode", () => {
    expect(escapeLine("a\ud800b").text).toBe("a\ufffdb");
    expect(escapeLine("acme/apі").text).toBe("acme/ap\\u{0456}");
  });

  it("property: injective, and no hidden character, newline or tab survives a line", () => {
    const seen = new Map<string, string>();
    fc.assert(
      fc.property(fc.string({ unit: "binary", maxLength: 40 }), (s) => {
        const raw = new TextDecoder().decode(new TextEncoder().encode(s));
        const out = escapeLine(raw).text;
        expect(out).not.toMatch(/[\p{Cc}\p{Cf}\u2028\u2029]/u);
        const prev = seen.get(out);
        if (prev !== undefined) expect(prev).toBe(raw);
        seen.set(out, raw);
      }),
      { numRuns: 3000 },
    );
  });

  it("tokens splits escapes, backslashes and text; joining gives the escaped text back", () => {
    const out = escapeLine("C:\\\u200b\nа b").text;
    const ts = tokens(out);
    expect(ts).toEqual([{ text: "C:" }, { backslash: true }, { escape: "\\u{200B}", codePoint: 0x200b }, { escape: "\\u{000A}", codePoint: 0x0a }, { text: "а b" }]);
    // A backslash that can't start an escape is shown as it is (an IMAP flag), and stays text.
    expect(escapeLine("\\Flagged \\Seen").text).toBe("\\Flagged \\Seen");
    expect(tokens("\\Seen")).toEqual([{ text: "\\Seen" }]);
    expect(tokens("\\x{FF}")).toEqual([{ escape: "\\x{FF}", byte: 0xff }]);
    fc.assert(
      fc.property(fc.string({ unit: "binary", maxLength: 40 }), (s) => {
        const e = escapeForDisplay(s).text;
        expect(tokens(e).map((t) => ("text" in t ? t.text : "backslash" in t ? "\\\\" : t.escape)).join("")).toBe(e);
      }),
    );
  });
});
