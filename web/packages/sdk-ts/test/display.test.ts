import fc from "fast-check";
import { describe, expect, it } from "vitest";

import { escapeForDisplay, escapeLine, lookalikeCodePoints, readable, tokens } from "../src/display";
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

describe("readable", () => {
  it("leaves out harmless invisible characters and shows fullwidth ones as usual", () => {
    expect(readable(escapeForDisplay("Send to ann\u2060\uff20\u200bexample.com?").text)).toEqual({ text: "Send to ann@example.com?", invisible: 2, wide: 1 });
  });
  it("leaves out a joiner or a variation selector only between ASCII characters", () => {
    for (const c of ["\u00ad", "\u200c", "\u200d", "\ufe0f"]) {
      expect(readable(escapeForDisplay(`ann${c}@example.com`).text)).toEqual({ text: "ann@example.com", invisible: 1, wide: 0 });
      for (const s of [`می${c}خواهم`, `a${c}é`, `é${c}a`, `a${c}`]) expect(readable(escapeForDisplay(`ann\u2060@example.com ${s}`).text)).toBeNull();
    }
    for (const emoji of ["\u{1f469}\u200d\u{1f4bb}", "\u2764\ufe0f", "1\ufe0f\u20e3"]) expect(readable(escapeForDisplay(`ann\u2060 ${emoji} x`).text)).toBeNull();
  });
  it("gives no reading where nothing would change", () => {
    for (const s of ["Send to ann@example.com?", "C:\\Seen \\\\ \\u{2060}"]) expect(readable(escapeForDisplay(s).text)).toBeNull();
  });
  it("gives no reading of a text that could mislead", () => {
    for (const bad of ["\u202e", "\u2066", "\u200e", "\u0001", "\u{e0041}", "p\u0430y", "\u3164"]) expect(readable(escapeForDisplay(`ann\u2060 ${bad} x`).text)).toBeNull();
    expect(readable(escapeForDisplay(new Uint8Array([0x61, 0xe2, 0x81, 0xa0, 0xff])).text)).toBeNull();
    // A look-alike that only the reading would join to Latin letters.
    expect(readable(escapeForDisplay("p\u2060\u0430\u2060y").text)).toBeNull();
  });
  it("keeps what a service writes as an escape an escape", () => {
    const r = readable(escapeForDisplay("\\u{202E}\u2060\uff3cu{200B}").text)!;
    expect(r).toEqual({ text: "\\\\u{202E}\\\\u{200B}", invisible: 1, wide: 1 });
    expect(tokens(r.text).some((t) => "escape" in t)).toBe(false);
  });
});
