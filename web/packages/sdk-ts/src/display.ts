// Display escaping, byte for byte the gateway's (screen.EscapeForDisplay and screen.EscapeLine, pinned in
// api/testvectors/display.json). The gateway escapes every text an approver reads before it sends it
// ("display-escaped" in the OpenAPI); the approval statement the passkey signs holds the raw values. The web admin
// escapes those raw values with these functions, so it can compare the statement with the approval it shows and
// render both alike, and so an approver reads the same text in the browser and the CLI.
//
// Hidden characters (zero-width, BiDi controls, tags, other controls except newline and tab, line separators) and
// invalid UTF-8 become "\u{200B}" and "\x{FF}"; look-alike letters inside words that mix them with Latin ones, and
// fullwidth ASCII, become "\u{0456}"; a backslash is doubled where it could be read as part of an escape (before a
// backslash, "u{" or "x{", or a byte outside printable ASCII) and shown as it is elsewhere ("\Seen"), so the escaping
// is injective. Nothing is dropped.

/** DisplayReport counts what the escaping made visible. */
export interface DisplayReport {
  /** Zero-width, BiDi, tag and control characters, and invalid bytes. */
  hidden: number;
  /** Fullwidth ASCII, and look-alike letters inside words that mix them with Latin letters. */
  confusables: number;
}

/** Escaped is an escaped text and its report. */
export interface Escaped extends DisplayReport {
  text: string;
}

// Cyrillic, Greek and Armenian letters that render like a Latin one (screen/normalize latinLookalike; the shared
// vectors list the same code points).
const lookalikes = new Set<number>(
  [
    // Cyrillic
    "авеёкмнорстухѕіїјһԁԛԝүАВЕКМНОРСТХЅІЈҮԀԚԜ",
    // Greek
    "αορντυικχεΑΒΕΖΗΙΚΜΝΟΡΤΥΧ",
    // Armenian
    "օսցհոա",
  ]
    .join("")
    .split("")
    .map((c) => c.codePointAt(0)!),
);

/** lookalikeCodePoints lists the code points treated as Latin look-alikes, ascending. */
export function lookalikeCodePoints(): number[] {
  return [...lookalikes].sort((a, b) => a - b);
}

const RuneError = 0xfffd;

/** decodeRune decodes one rune at b[i] as Go's utf8.DecodeRune does: an invalid or truncated sequence, an overlong
 * form, an encoded surrogate or a value above U+10FFFF gives RuneError with size 1. */
function decodeRune(b: Uint8Array, i: number): [number, number] {
  const b0 = b[i]!;
  if (b0 < 0x80) return [b0, 1];
  const cont = (k: number) => i + k < b.length && (b[i + k]! & 0xc0) === 0x80;
  if (b0 >= 0xc2 && b0 <= 0xdf) {
    return cont(1) ? [((b0 & 0x1f) << 6) | (b[i + 1]! & 0x3f), 2] : [RuneError, 1];
  }
  if (b0 >= 0xe0 && b0 <= 0xef) {
    if (!cont(1)) return [RuneError, 1];
    const b1 = b[i + 1]!;
    if ((b0 === 0xe0 && b1 < 0xa0) || (b0 === 0xed && b1 > 0x9f)) return [RuneError, 1];
    if (!cont(2)) return [RuneError, 1];
    return [((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b[i + 2]! & 0x3f), 3];
  }
  if (b0 >= 0xf0 && b0 <= 0xf4) {
    if (!cont(1)) return [RuneError, 1];
    const b1 = b[i + 1]!;
    if ((b0 === 0xf0 && b1 < 0x90) || (b0 === 0xf4 && b1 > 0x8f)) return [RuneError, 1];
    if (!cont(2) || !cont(3)) return [RuneError, 1];
    return [((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b[i + 2]! & 0x3f) << 6) | (b[i + 3]! & 0x3f), 4];
  }
  return [RuneError, 1];
}

const letter = /^\p{L}$/u;
const digit = /^\p{Nd}$/u;
const mark = /^\p{M}$/u;
const format = /^[\p{Cf}\p{Cc}]$/u;
const control = /^\p{Cc}$/u;

const ch = (r: number) => String.fromCodePoint(r);

/** hiddenRune is screen/normalize.Hidden: tags, variation selectors, fillers, and format and control characters
 * other than tab, newline and carriage return. */
export function hiddenRune(r: number): boolean {
  if (r === 0x09 || r === 0x0a || r === 0x0d || r === RuneError) return false;
  if (r >= 0xe0000 && r <= 0xe007f) return true;
  if ((r >= 0xfe00 && r <= 0xfe0f) || (r >= 0xe0100 && r <= 0xe01ef)) return true;
  if (r === 0x034f || r === 0x115f || r === 0x1160 || r === 0x3164 || r === 0xffa0 || r === 0x180e) return true;
  return format.test(ch(r));
}

// Go's unicode.IsControl: C0, DEL and C1 only.
const isControl = (r: number) => r <= 0xff && control.test(ch(r));
const lineBreak = (r: number) => r === 0x2028 || r === 0x2029 || r === 0x85;
const fullwidth = (r: number) => r >= 0xff01 && r <= 0xff5e;
const wordRune = (r: number) => {
  const c = ch(r);
  return letter.test(c) || digit.test(c) || mark.test(c);
};
const confusable = (r: number) => fullwidth(r) || lookalikes.has(r);
const asciiLetter = (r: number) => (r >= 0x41 && r <= 0x5a) || (r >= 0x61 && r <= 0x7a);

const hex = (n: number, w: number) => n.toString(16).toUpperCase().padStart(w, "0");
const uEsc = (r: number) => `\\u{${hex(r, 4)}}`;

const encoder = new TextEncoder();

// The API sends JSON strings, which a Go server decoded from UTF-8: a JavaScript string's lone surrogates become
// U+FFFD the same way when encoded.
const bytesOf = (s: string | Uint8Array) => (typeof s === "string" ? encoder.encode(s) : s);

/** backslash is how the backslash at b[i] is written: doubled when what follows could make it read as an escape
 * (another backslash, "u{" or "x{", or a byte outside printable ASCII, which may be written as an escape). */
function backslash(b: Uint8Array, i: number): string {
  if (i + 1 >= b.length) return "\\";
  const c = b[i + 1]!;
  const brace = i + 2 < b.length && b[i + 2] === 0x7b && (c === 0x75 || c === 0x78);
  return c === 0x5c || c < 0x20 || c > 0x7e || brace ? "\\\\" : "\\";
}

/** escapeForDisplay escapes a preview body (newlines and tabs stay): screen.EscapeForDisplay. */
export function escapeForDisplay(input: string | Uint8Array): Escaped {
  return escape(bytesOf(input), false);
}

/** escape is escapeForDisplay, and with line also escapeLine's newline and tab escapes. */
function escape(b: Uint8Array, line: boolean): Escaped {
  const rep = { hidden: 0, confusables: 0 };
  let out = "";
  for (let i = 0; i < b.length; ) {
    const [r, size] = decodeRune(b, i);
    if (r === RuneError && size <= 1) {
      out += `\\x{${hex(b[i]!, 2)}}`;
      rep.hidden++;
      i += 1;
      continue;
    }
    if (r === 0x5c) {
      out += backslash(b, i);
      i += size;
      continue;
    }
    if (hiddenRune(r) || (isControl(r) && (line || (r !== 0x0a && r !== 0x09))) || lineBreak(r)) {
      out += uEsc(r);
      rep.hidden++;
      i += size;
      continue;
    }
    if (fullwidth(r) && !wordRune(r)) {
      out += uEsc(r);
      rep.confusables++;
      i += size;
      continue;
    }
    if (!wordRune(r)) {
      out += ch(r);
      i += size;
      continue;
    }
    // a word: letters, digits and marks
    const word: number[] = [];
    let j = i;
    let latin = false;
    let look = false;
    let wide = false;
    while (j < b.length) {
      const [w, n] = decodeRune(b, j);
      if ((w === RuneError && n <= 1) || !wordRune(w) || hiddenRune(w)) break;
      if (w < 0x80 && asciiLetter(w)) latin = true;
      else if (confusable(w)) {
        look = true;
        wide ||= fullwidth(w);
      }
      word.push(w);
      j += n;
    }
    const escape = (latin && look) || wide;
    for (const w of word) {
      if (escape && confusable(w)) {
        out += uEsc(w);
        rep.confusables++;
      } else out += ch(w);
    }
    i = j;
  }
  return { text: out, ...rep };
}

/** escapeLine escapes a single-line field (summary, bind keys and values, notes, comments): escapeForDisplay, and
 * newline and tab as "\u{000A}" and "\u{0009}" (counted as hidden). screen.EscapeLine. */
export function escapeLine(input: string | Uint8Array): Escaped {
  return escape(bytesOf(input), true);
}

/** Token is one piece of an escaped text: ordinary text, a backslash ("\\"), or an escape of a code point
 * ("\u{…}") or of an invalid byte ("\x{…}"). */
export type Token = { text: string } | { backslash: true } | { escape: string; codePoint?: number; byte?: number };

const tokenRE = /\\\\|\\u\{([0-9A-F]{4,6})\}|\\x\{([0-9A-F]{2})\}/g;

/** tokens splits an escaped text into ordinary runs, backslashes and escapes. A lone backslash that starts no escape
 * (a backslash the escaping shows as it is, "\Seen") stays in a text run. */
export function tokens(escaped: string): Token[] {
  const out: Token[] = [];
  let at = 0;
  for (const m of escaped.matchAll(tokenRE)) {
    if (m.index > at) out.push({ text: escaped.slice(at, m.index) });
    if (m[0] === "\\\\") out.push({ backslash: true });
    else if (m[1] !== undefined) out.push({ escape: m[0], codePoint: parseInt(m[1], 16) });
    else out.push({ escape: m[0], byte: parseInt(m[2]!, 16) });
    at = m.index + m[0].length;
  }
  if (at < escaped.length) out.push({ text: escaped.slice(at) });
  return out;
}

/** Reading is an escaped text as most programs show it (readable), escaped again, and what makes it differ. */
export interface Reading {
  text: string;
  /** Invisible characters left out. */
  invisible: number;
  /** Fullwidth characters shown as the ordinary ones. */
  wide: number;
}

// Characters with no look and no effect on the look of the text around them.
const harmless = (r: number) => r === 0x200b || r === 0x2060 || r === 0xfeff;

// Characters that shape the text around them in some scripts and in emoji (a soft hyphen, the joiners, the variation selectors),
// and do nothing between ASCII characters.
const shaping = (r: number) => r === 0x00ad || r === 0x200c || r === 0x200d || (r >= 0xfe00 && r <= 0xfe0f);

/**
 * readable reads an escaped text for a person, next to the exact one and never in its place: harmless invisible
 * characters are left out and fullwidth ASCII becomes ASCII. Null when nothing would change, or when the text holds
 * anything else that had to be escaped (a direction control, a tag, a control character, an invalid byte, a look-alike
 * letter, a joiner beside other than ASCII), also once read: such a text has no honest plain reading.
 */
export function readable(escaped: string): Reading | null {
  let raw = "";
  let invisible = 0;
  let wide = 0;
  const shaped: number[] = []; // where in raw one was left out
  for (const t of tokens(escaped)) {
    if ("text" in t) raw += t.text;
    else if ("backslash" in t) raw += "\\";
    else if (t.codePoint !== undefined && harmless(t.codePoint)) invisible++;
    else if (t.codePoint !== undefined && shaping(t.codePoint)) {
      invisible++;
      shaped.push(raw.length);
    }
    else if (t.codePoint !== undefined && fullwidth(t.codePoint)) {
      raw += ch(t.codePoint - 0xfee0);
      wide++;
    } else return null;
  }
  if (!invisible && !wide) return null;
  if (!shaped.every((at) => raw.charCodeAt(at - 1) < 0x80 && raw.charCodeAt(at) < 0x80)) return null;
  const read = escapeForDisplay(raw);
  return read.hidden || read.confusables ? null : { text: read.text, invisible, wide };
}
