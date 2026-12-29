import { display } from "@kelso/sdk-ts";
import { render } from "@testing-library/react";
import fc from "fast-check";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { mixedScripts, mixedWords, PlainText, segments, truncate } from "../src/security/plain-text";

const join = (segs: ReturnType<typeof segments>) => segs.map((g) => ("text" in g ? g.text : "backslash" in g ? "\\\\" : "escape" in g ? g.escape : g.unusual)).join("");

describe("PlainText", () => {
  it("renders markup as text, never as HTML", () => {
    const html = renderToStaticMarkup(<PlainText text={'<img src=x onerror="alert(1)"><script>x</script>[link](javascript:x)'} />);
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<script");
    expect(html).not.toContain("<a ");
    expect(html).toContain("&lt;img");
  });

  it("escapes raw text as the gateway does and highlights the escapes", () => {
    const { container } = render(<PlainText text={"acme/api\u202egnp.exe\u200b"} />);
    expect(container.textContent).toBe("acme/api\\u{202E}gnp.exe\\u{200B}");
    const tokens = [...container.querySelectorAll("[data-escape]")].map((e) => [e.textContent, e.getAttribute("title")]);
    expect(tokens).toEqual([
      ["\\u{202E}", "U+202E RIGHT-TO-LEFT OVERRIDE"],
      ["\\u{200B}", "U+200B ZERO WIDTH SPACE"],
    ]);
  });

  it("shows display-escaped API text as it came, and a backslash stays distinct from an escape", () => {
    const { container } = render(<PlainText escaped={"C:\\\\u{200B} \\u{200B}"} />);
    expect(container.textContent).toBe("C:\\\\u{200B} \\u{200B}");
    expect(container.querySelectorAll("[data-escape]")).toHaveLength(1);
    expect(container.querySelectorAll("[data-backslash]")).toHaveLength(1);
  });

  it("single-line text escapes newlines; multiline keeps them", () => {
    expect(render(<PlainText text={"main\nrepo"} />).container.textContent).toBe("main\\u{000A}repo");
    expect(render(<PlainText text={"main\nrepo"} multiline />).container.textContent).toBe("main\nrepo");
  });

  it("escapes Latin mixed with Cyrillic look-alikes, and flags mixed scripts", () => {
    expect(mixedScripts("acme/apі")).toBe(true); // Cyrillic і
    expect(mixedScripts("acme/api")).toBe(false);
    const { container } = render(<PlainText text="acme/apі привет" />);
    expect(container.querySelector("[data-escape]")?.textContent).toBe("\\u{0456}");
    expect(container.querySelector("[data-mixed-scripts]")).not.toBeNull();
  });

  it("per word, a sentence in one script naming identifiers in another isn't flagged; a word that mixes them is", () => {
    const ru = "- Сервис work-github: действие github.repo.delete мягче, чем было";
    expect(mixedScripts(ru)).toBe(true);
    expect(mixedWords(ru)).toBe(false);
    expect(mixedWords("- Сервис wоrk-github: действие github.repo.delete мягче")).toBe(true); // Cyrillic о in the label
    expect(mixedWords("Правило «writes» (allow) новое")).toBe(false);
    expect(render(<PlainText text={ru} perWord />).container.querySelector("[data-mixed-scripts]")).toBeNull();
    expect(render(<PlainText text={ru} />).container.querySelector("[data-mixed-scripts]")).not.toBeNull();
  });

  it("highlights unusual spaces the escaping leaves alone, without changing the text", () => {
    const { container } = render(<PlainText text={"a\u00a0b"} />);
    expect(container.querySelector("[data-unusual-char]")?.getAttribute("title")).toBe("U+00A0 NO-BREAK SPACE");
    expect(container.textContent).toBe("a\u00a0b");
  });

  it("cuts long values with a show-all control that still renders text, never inside an escape", () => {
    const { getByRole, container } = render(<PlainText text={"x".repeat(50)} max={10} />);
    expect(container.textContent).toContain("x".repeat(10) + "…");
    getByRole("button", { name: /Show all \(50 characters\)/ }).click();
    expect(truncate(segments("ab\\u{200B}cd"), 4)).toEqual({ segs: [{ text: "ab" }], cut: true });
    expect(truncate(segments("😀😀😀"), 2)).toEqual({ segs: [{ text: "😀😀" }], cut: true });
  });

  it("property: segments keep the escaped text, and no hidden character reaches a text run", () => {
    fc.assert(
      fc.property(fc.string({ unit: "binary", maxLength: 80 }), (s) => {
        const e = display.escapeLine(s).text;
        const segs = segments(e);
        expect(join(segs)).toBe(e);
        for (const g of segs) if ("text" in g) expect(g.text).not.toMatch(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
      }),
      { numRuns: 2000 },
    );
  });
});
