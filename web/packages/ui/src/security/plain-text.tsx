// Untrusted text is always rendered as text (22 Untrusted text): never Markdown, never HTML, never a link. Hidden
// and look-alike characters are made visible (04 Approver deception) with the gateway's own display escaping
// (sdk display: screen.EscapeForDisplay and EscapeLine, pinned by api/testvectors/display.json), so the browser shows
// exactly the text the CLI shows: "\u{200B}" for a zero-width space, "\u{0456}" for a Cyrillic "і" in a Latin word,
// "\x{FF}" for an invalid byte, and "\\" for a backslash where one could read as the start of an escape (a
// backslash anywhere else, as in "\Seen", is shown as it is). Escapes are highlighted. Text the API already escaped
// ("display-escaped" fields) is shown as it came; raw values (statement fields, ids, labels) are escaped here.
// Unusual spaces and unassigned or private-use characters, which the escaping leaves alone, are highlighted too.
// Long values are cut, with a control that shows the rest, still as text.

import { display } from "@kelso/sdk-ts";
import { useId, useState } from "react";

import { cn } from "../lib";

/** Segment is a run of ordinary text, a backslash, an escape, or one unusual (unescaped) character. */
export type Segment = { text: string } | { backslash: true } | { escape: string; title: string; codePoint?: number } | { unusual: string; title: string };

const names: Record<number, string> = {
  0x0009: "TAB",
  0x000a: "LINE FEED",
  0x000d: "CARRIAGE RETURN",
  0x001b: "ESCAPE",
  0x00a0: "NO-BREAK SPACE",
  0x00ad: "SOFT HYPHEN",
  0x061c: "ARABIC LETTER MARK",
  0x200b: "ZERO WIDTH SPACE",
  0x200c: "ZERO WIDTH NON-JOINER",
  0x200d: "ZERO WIDTH JOINER",
  0x200e: "LEFT-TO-RIGHT MARK",
  0x200f: "RIGHT-TO-LEFT MARK",
  0x2028: "LINE SEPARATOR",
  0x2029: "PARAGRAPH SEPARATOR",
  0x202a: "LEFT-TO-RIGHT EMBEDDING",
  0x202b: "RIGHT-TO-LEFT EMBEDDING",
  0x202c: "POP DIRECTIONAL FORMATTING",
  0x202d: "LEFT-TO-RIGHT OVERRIDE",
  0x202e: "RIGHT-TO-LEFT OVERRIDE",
  0x2060: "WORD JOINER",
  0x2066: "LEFT-TO-RIGHT ISOLATE",
  0x2067: "RIGHT-TO-LEFT ISOLATE",
  0x2068: "FIRST STRONG ISOLATE",
  0x2069: "POP DIRECTIONAL ISOLATE",
  0xfeff: "ZERO WIDTH NO-BREAK SPACE",
};

const hexCP = (cp: number) => "U+" + cp.toString(16).toUpperCase().padStart(4, "0");
const describe = (cp: number) => (names[cp] ? `${hexCP(cp)} ${names[cp]}` : hexCP(cp));

// Characters the escaping leaves as they are but that still deserve a second look: spaces other than U+0020,
// private-use and unassigned code points, and invisible combining marks. Rendering only: the text stays the same.
const unusualRE = /[\p{Zs}\p{Co}\p{Cn}឴឵᠋-᠍᠏]/u;

/** segments splits an escaped text into what PlainText renders. Joining the segments' text gives it back. */
export function segments(escaped: string): Segment[] {
  const out: Segment[] = [];
  for (const t of display.tokens(escaped)) {
    if ("backslash" in t) out.push(t);
    else if ("escape" in t) {
      out.push(t.codePoint !== undefined ? { escape: t.escape, codePoint: t.codePoint, title: describe(t.codePoint) } : { escape: t.escape, title: `invalid byte 0x${t.byte!.toString(16).toUpperCase().padStart(2, "0")}` });
    } else {
      let run = "";
      for (const ch of t.text) {
        if (ch !== " " && unusualRE.test(ch)) {
          if (run) out.push({ text: run });
          run = "";
          out.push({ unusual: ch, title: describe(ch.codePointAt(0)!) });
        } else run += ch;
      }
      if (run) out.push({ text: run });
    }
  }
  return out;
}

const segText = (s: Segment) => ("text" in s ? s.text : "backslash" in s ? "\\\\" : "escape" in s ? s.escape : s.unusual);
const length = (s: Segment) => Array.from(segText(s)).length;

/** mixedScripts reports whether s has letters from more than one of Latin, Cyrillic and Greek (look-alike risk). */
export function mixedScripts(s: string): boolean {
  let n = 0;
  for (const re of [/\p{Script=Latin}/u, /\p{Script=Cyrillic}/u, /\p{Script=Greek}/u]) if (re.test(s)) n++;
  return n > 1;
}

/**
 * mixedWords reports whether one word of s mixes scripts: for text that is in one language around identifiers in
 * another (a Russian sentence naming a service label or an op id), where only a word that mixes them is a look-alike
 * risk.
 */
export function mixedWords(s: string): boolean {
  return s.split(/[\s«»"“”„:;,()]+/u).some(mixedScripts);
}

/** truncate keeps segments up to max code points, never splitting an escape or a surrogate pair. */
export function truncate(segs: Segment[], max: number): { segs: Segment[]; cut: boolean } {
  const out: Segment[] = [];
  let left = max;
  for (const s of segs) {
    const n = length(s);
    if (n <= left) {
      out.push(s);
      left -= n;
      continue;
    }
    if ("text" in s && left > 0) out.push({ text: Array.from(s.text).slice(0, left).join("") });
    return { segs: out, cut: true };
  }
  return { segs: out, cut: false };
}

/** escapedOf returns the text PlainText shows for a prop pair. */
export function escapedOf(p: { text?: string; escaped?: string; multiline?: boolean }): string {
  if (p.escaped !== undefined) return p.escaped;
  const raw = p.text ?? "";
  return (p.multiline ? display.escapeForDisplay(raw) : display.escapeLine(raw)).text;
}

export type PlainTextProps = {
  /** Code points (of the escaped text) shown before "Show all". */
  max?: number;
  /** A preview body: newlines and tabs stay (EscapeForDisplay); otherwise they are escaped (EscapeLine). */
  multiline?: boolean;
  mono?: boolean;
  /** Look for mixed scripts word by word (mixedWords), not across the whole text: for a sentence in one language that
   * names identifiers in another. */
  perWord?: boolean;
  className?: string;
} & (
  | {
      /** A raw value (a statement field, an id, a label): escaped here, as the gateway escapes it. */
      text: string;
      escaped?: never;
    }
  | {
      /** A value the API sent display-escaped: shown as it is. */
      escaped: string;
      text?: never;
    }
);

/** PlainText renders untrusted text safely. */
export function PlainText({ text, escaped, max = 2000, multiline = false, mono = false, perWord = false, className }: PlainTextProps) {
  const [all, setAll] = useState(false);
  const id = useId();
  const shown = escapedOf({ text, escaped, multiline });
  const segs = segments(shown);
  const { segs: visible, cut } = all ? { segs, cut: false } : truncate(segs, max);
  const mixed = perWord ? mixedWords(shown) : mixedScripts(shown);
  const Tag = multiline ? "div" : "span";
  const chip = "mx-px rounded-sm bg-warning px-1 font-mono text-[0.75em] text-warning-foreground";
  return (
    <Tag className={cn(multiline && "whitespace-pre-wrap", mono && "font-mono", "break-words [overflow-wrap:anywhere]", className)} dir="auto">
      <span id={id}>
        {visible.map((seg, i) =>
          "text" in seg ? (
            <span key={i}>{seg.text}</span>
          ) : "backslash" in seg ? (
            <span key={i} data-backslash="" title="a backslash">
              {"\\\\"}
            </span>
          ) : "escape" in seg ? (
            <span key={i} data-escape={seg.escape} data-hidden-char={seg.codePoint} title={seg.title} className={chip} dir="ltr">
              {seg.escape}
            </span>
          ) : (
            <span key={i} data-unusual-char={seg.unusual.codePointAt(0)} title={seg.title} className="rounded-sm bg-warning px-0.5 text-warning-foreground">
              {seg.unusual}
            </span>
          ),
        )}
      </span>
      {mixed ? (
        <span className="ms-1 rounded-sm bg-warning px-1 text-[0.75em] font-medium text-warning-foreground" data-mixed-scripts="">
          mixed scripts: check for look-alike letters
        </span>
      ) : null}
      {cut ? (
        <>
          <span aria-hidden="true">…</span>{" "}
          <button type="button" className="text-xs font-medium underline underline-offset-2" aria-describedby={id} onClick={() => setAll(true)}>
            Show all ({Array.from(shown).length} characters)
          </button>
        </>
      ) : null}
    </Tag>
  );
}
