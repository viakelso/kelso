#!/usr/bin/env node
// Fails when a file names something private: a word of a list kept OUTSIDE the repository.
//
//   KELSO_BANNED_NAMES_FILE=<path> node scripts/check-names.mjs     (make check-names, part of make check)
//
// The list is UTF-8 with one entry per line; blank lines and lines starting with # are skipped. An entry matches anywhere,
// in any letter case; written as =entry it matches only as a whole word (for a short name that is also part of other
// words). Between the words of an entry with spaces any space, line break, - or _ matches, or nothing. The list is itself
// private: it is never committed (a list inside the repository is refused), and the output never shows an entry or the
// text that matched, only file:line and the entry's number, its line in the list. A path that holds an
// entry is printed only as "file N": git ls-files -co --exclude-standard --deduplicate | sed -n Np. That goes further than
// what counts as a match: also an =entry inside a longer word, an entry split by / or other punctuation, and short base64 or
// hex. Not recognised in a path, and so printed: base32, HTML's named entities and escapes escaped more than three times.
//
// It reads every tracked file, and every untracked one git doesn't ignore, as it is in the working tree (a file deleted
// there but still in the index, from the index): the path, the text, \x, \u, octal, %, &#; and quoted-printable escapes, and what base64,
// hex, gzip, zlib, deflate, zip and zstd data in it decodes to, recursively; brotli only as a .br file. A match in decoded
// data is reported at the line where the data starts. xz, bzip2 and 7z data, and data nested too deep, is refused.
// The API document embedded in the gateway's generated code is checked unpacked only (apiDocument).
//
// Not found: a single word split over lines or string literals; HTML's named entities (&uuml;); a base64 value under 16
// characters that holds an =entry or an entry of 5 letters or fewer; hex of an entry of 3 letters; base32; 8-bit encodings
// other than Latin-1 and Windows-1251, and Windows-1251 in escapes; a whole file of raw deflate; WOFF2 fonts;
// text in pictures; UTF-16 without a byte order mark that has no NUL byte. Commits, their messages and authors are not read.
//
// Without a list it says so and passes, in CI too: a pull request from a fork gets no repository secrets. Where the list
// must be there, KELSO_REQUIRE_BANNED_NAMES=1 makes a missing one a failure. In GitHub Actions the notice also goes to the
// job's summary. Exit 1: a match, or data it can't read; exit 2: no usable list.
import { execFileSync } from "node:child_process";
import { appendFileSync, lstatSync, readFileSync, readlinkSync, realpathSync } from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

const MAX_DEPTH = 6;
const MAX_OUTPUT = 128 * 1024 * 1024; // of one decompressed blob
const MAX_PRINTED = 200;

function die(message) {
  console.error(`check-names: ${message}`);
  process.exit(2);
}

const root = execFileSync("git", ["rev-parse", "--show-toplevel"], { encoding: "utf8" }).trim();
const listFile = process.env.KELSO_BANNED_NAMES_FILE;
if (!listFile) {
  if (!["", "0", undefined].includes(process.env.KELSO_REQUIRE_BANNED_NAMES)) {
    die("KELSO_REQUIRE_BANNED_NAMES is set, but KELSO_BANNED_NAMES_FILE names no list");
  }
  const notice = "check-names: SKIPPED, no list of private names (set KELSO_BANNED_NAMES_FILE to a file outside the repository)";
  console.log(notice);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, `**${notice}**\n`);
  process.exit(0);
}

// Compatibility forms (full-width letters) and invisible characters (soft hyphen, zero-width space) don't hide a name.
const lower = (s) => s.normalize("NFKC").replace(/[\u00AD\u200B-\u200F\u2060\uFEFF]/g, "").toLowerCase();
const squash = (s) => lower(s).replace(/[^\p{L}\p{N}]/gu, "");
const entries = readList();
const nonASCII = entries.some((e) => /[^\0-\x7f]/.test(e.word));
process.chdir(root);

// Between two words of an entry: spaces, line breaks (with a comment's or quote's mark on the next line), - and _.
function readList() {
  const BETWEEN = String.raw`(?:[ \t]*\r?\n[ \t]*(?:\*|\/\/+|#+|>))?[\s_\-]*`;
  let bytes;
  try {
    const real = realpathSync(listFile);
    const rel = path.relative(realpathSync(root), real);
    if (rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel)) {
      die("the list is inside the repository; keep it outside, so that it can't be committed");
    }
    bytes = readFileSync(real);
  } catch (e) {
    die(`can't read the file KELSO_BANNED_NAMES_FILE names (${e.code ?? "error"})`);
  }
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    die("the list is not UTF-8");
  }
  const list = [];
  text.split(/\r\n|\n|\r/).forEach((raw, i) => {
    let word = raw.trim();
    if (!word || word.startsWith("#")) return;
    const whole = word.startsWith("=");
    if (whole) word = word.slice(1).trim();
    if (/[\p{C}\p{Zl}\p{Zp}\uFFFD]/u.test(word)) die(`entry ${i + 1} of the list has a control or invisible character`);
    if (/\s#/.test(word)) die(`entry ${i + 1} of the list has a comment; put it on a line of its own`);
    if ([...word].length < 3) die(`entry ${i + 1} of the list is shorter than 3 characters`);
    const words = lower(word).split(/\s+/);
    const pattern = words.length > 1 ? new RegExp(words.map((w) => w.replace(/[\\^$.*+?()[\]{}|/-]/g, "\\$&")).join(BETWEEN), "gu") : null;
    list.push({ number: i + 1, word: lower(word), pattern, whole, squashed: squash(word), encoded: whole ? [] : base64Forms(word) });
  });
  if (list.length === 0) die("the list has no entries");
  return list;
}

// What base64 text contains when the word is somewhere in the encoded data: one form for each of the three alignments,
// without the characters that also depend on the neighbouring bytes, for the usual letter cases. This finds short
// values, which are not told from ordinary words by their look; longer data is decoded (blobs). Forms under 7
// characters are left out: they are too short to be more than chance.
function base64Forms(word) {
  const l = word.toLowerCase();
  const forms = new Set();
  for (const w of [word, l, word.toUpperCase(), l[0].toUpperCase() + l.slice(1)]) {
    const bytes = Buffer.from(w);
    for (let pad = 0; pad < 3; pad++) {
      const b64 = Buffer.concat([Buffer.alloc(pad), bytes]).toString("base64url");
      const form = b64.slice([0, 2, 3][pad], Math.floor(((pad + bytes.length) * 8) / 6));
      if (form.length < 7) continue;
      forms.add(form);
      forms.add(form.replaceAll("-", "+").replaceAll("_", "/"));
    }
  }
  return [...forms];
}

const isWordChar = (c) => c !== undefined && /[\p{L}\p{N}]/u.test(c);
const isText = (s) => !/[\0-\x08\x0e-\x1f\x7f\uFFFD]/.test(s);

// The [start, end] of every occurrence of an entry in text that went through lower.
function* places(e, t) {
  if (e.pattern) {
    for (const m of t.matchAll(e.pattern)) yield [m.index, m.index + m[0].length];
  } else {
    for (let i = t.indexOf(e.word); i >= 0; i = t.indexOf(e.word, i + 1)) yield [i, i + e.word.length];
  }
}

// Every occurrence of an entry in text: hit(entry, index, the text the index is in). In noise (decoded base64 or hex, which
// may be random bytes) a short entry counts only with text around it.
function search(text, noise, hit) {
  const t = lower(text);
  for (const e of entries) {
    for (const [i, end] of places(e, t)) {
      if (e.whole && (isWordChar(t[i - 1]) || isWordChar(t[end]))) continue;
      if (noise && e.word.length < 6 && !isText(t.slice(Math.max(0, i - 4), end + 4))) continue;
      hit(e, i, t);
    }
    for (const form of e.encoded) {
      for (let i = text.indexOf(form); i >= 0; i = text.indexOf(form, i + 1)) hit(e, i, text, "base64");
    }
  }
}

// The text with its escapes resolved, on the same lines (an escaped line break becomes a space). A run of byte escapes
// (%D1%81, \xd1\x81, \321\201) is text in the given encoding: UTF-8, or Latin-1, where \xfc is one letter, as in JavaScript.
const ESCAPES = /((?:%[0-9a-f]{2})+|(?:\\x[0-9a-f]{2})+|(?:\\[0-3][0-7]{2})+)|\\u(?:([0-9a-f]{4})|\{([0-9a-f]{1,6})\})|&#x([0-9a-f]{2,6});|&#(\d{2,7});/gi;
function unescape(text, encoding) {
  return text.replace(ESCAPES, (m, run, u, braced, hex, dec) => {
    let s;
    if (run) {
      const octal = run[0] === "\\" && run[1] !== "x" && run[1] !== "X";
      const bytes = octal ? run.slice(1).split("\\").map((o) => parseInt(o, 8)) : run.match(/[0-9a-f]{2}/gi).map((h) => parseInt(h, 16));
      s = Buffer.from(bytes).toString(encoding);
    } else {
      const code = dec ? parseInt(dec, 10) : parseInt(u ?? braced ?? hex, 16);
      if (code > 0x10ffff) return m;
      s = String.fromCodePoint(code);
    }
    return s.replace(/[\r\n]/g, " ");
  });
}

// Base64 and hex data in text, also when wrapped over lines or split into adjacent string literals.
const GAP = String.raw`["'\x60]?[ \t]*[,+\\]?[ \t]*(?:\r?\n|\\r\\n|\\n)[ \t]*["'\x60]?`;
const BASE64 = new RegExp(String.raw`[A-Za-z0-9+/_-]{16,}(?:${GAP}[A-Za-z0-9+/_-]{16,})*(?:${GAP}[A-Za-z0-9+/_-]{2,15}(?=[="'\x60]))?`, "g");
const HEX = new RegExp(String.raw`[0-9a-f]{8,}(?:${GAP}[0-9a-f]{8,})*|[0-9a-f]{2}(?:[ :][0-9a-f]{2}){5,}|0x[0-9a-f]{2}(?:\s*,\s*0x[0-9a-f]{2}){5,}`, "gi");
const GAPS = new RegExp(GAP, "g");

function* blobs(text) {
  for (const m of text.matchAll(BASE64)) {
    const s = m[0].replace(GAPS, "");
    // Four alignments: the data may follow other characters of the alphabet (a path, a word).
    for (let k = 0; k < 4; k++) yield { kind: "base64", index: m.index, data: Buffer.from(s.slice(k), "base64"), start: k === 0 };
  }
  for (const m of text.matchAll(HEX)) {
    const s = m[0].replace(GAPS, "").replace(/0x|[\s,:]/gi, "");
    for (let k = 0; k < 2; k++) yield { kind: "hex", index: m.index, data: Buffer.from(s.slice(k), "hex"), start: k === 0 };
  }
}

const GZIP = Buffer.from([0x1f, 0x8b, 0x08]);
const ZIP = Buffer.from("PK\x03\x04", "latin1");
const ZSTD = Buffer.from([0x28, 0xb5, 0x2f, 0xfd]);
const ZLIB = [0x01, 0x5e, 0x9c, 0xda].map((b) => Buffer.from([0x78, b]));

function* occurrences(buf, magic) {
  for (let i = buf.indexOf(magic); i >= 0; i = buf.indexOf(magic, i + 1)) yield i;
}

class TooLarge extends Error {}

// Compressed streams in buf, wherever they start; raw deflate has no signature, so it is tried only where data starts.
function* inflated(buf, start) {
  const options = { maxOutputLength: MAX_OUTPUT, finishFlush: zlib.constants.Z_SYNC_FLUSH };
  const run = (f, from, o = options) => {
    try {
      return f(buf.subarray(from), o);
    } catch (e) {
      if (e.code === "ERR_BUFFER_TOO_LARGE") throw new TooLarge();
      return null; // not a stream of this kind
    }
  };
  for (const i of occurrences(buf, GZIP)) yield ["gzip", run(zlib.gunzipSync, i)];
  for (const magic of ZLIB) for (const i of occurrences(buf, magic)) yield ["zlib", run(zlib.inflateSync, i)];
  for (const i of occurrences(buf, ZIP)) {
    if (i + 30 > buf.length || buf.readUInt16LE(i + 8) !== 8) continue; // stored members are read as they are
    yield ["zip", run(zlib.inflateRawSync, i + 30 + buf.readUInt16LE(i + 26) + buf.readUInt16LE(i + 28))];
  }
  for (const i of occurrences(buf, ZSTD)) {
    if (zlib.zstdDecompressSync) yield ["zstd", run(zlib.zstdDecompressSync, i, { maxOutputLength: MAX_OUTPUT })];
    else if (i === 0) throw Object.assign(new Error(), { code: "zstd data, which needs Node 22.15" });
  }
  if (start && buf.length >= 16) yield ["deflate", run(zlib.inflateRawSync, 0)];
}

// Archives this script can't open: refused wherever they start, not passed unread. The signature alone is no archive
// (this list, for one): the smallest has 32 bytes.
const UNREADABLE = [
  ["xz", Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])],
  ["7z", Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])],
  ...Array.from("123456789", (level) => ["bzip2", Buffer.from(`BZh${level}1AY&SY`, "latin1")]),
];

const problems = [];
const seen = new Set();
// Where scan sends what it finds in a file that is printed as name.
function reporter(name) {
  return (what, line, via) => {
    const where = line ? `${name}:${line}` : name;
    const key = `${where}\0${what}`;
    if (seen.has(key)) return;
    seen.add(key);
    problems.push(`${where}: ${what}${via?.length ? ` (in ${via.join(" > ")} data)` : ""}`);
  };
}

const lineAt = (text, index) => {
  let n = 1;
  for (let i = text.indexOf("\n"); i >= 0 && i < index; i = text.indexOf("\n", i + 1)) n++;
  return n;
};

// Scans buf and calls report(what, line, via, entry) for every match and for everything it can't read. line gives the line
// of the file its data starts at (null: buf is the file itself); it is called only for a match, since counting lines for
// every piece of data would take most of the run. via: how buf was decoded. noise: buf may be random bytes.
function scan(buf, report, line = null, via = [], { noise = false, start = true } = {}) {
  const at = (text, i) => (line ? line() : lineAt(text, i));
  const from = line ?? (() => 1);
  let text = buf.toString("utf8");
  if (buf.length > 1 && ((buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff))) {
    text = new TextDecoder(buf[0] === 0xff ? "utf-16le" : "utf-16be").decode(buf);
  }
  const hit = (e, i, t, how) => report(`entry ${e.number}`, at(t, i), how ? [...via, how] : via, e);
  search(text, noise, hit);
  if (text.includes("\0")) {
    search(text.replaceAll("\0", ""), noise, hit); // UTF-16 without a mark, inside other data
    if (nonASCII && !noise) {
      for (const encoding of ["utf-16le", "utf-16be"]) {
        for (const k of [0, 1]) search(new TextDecoder(encoding).decode(buf.subarray(k)), noise, hit);
      }
    }
  }
  if (nonASCII && !noise && text.includes("\uFFFD")) {
    for (const encoding of ["latin1", "windows-1251"]) search(new TextDecoder(encoding).decode(buf), noise, hit);
  }
  for (const [kind, magic] of UNREADABLE) {
    const i = buf.indexOf(magic);
    if (i >= 0 && buf.length - i >= 32) report(`${kind} data can't be checked; commit it unpacked`, from(), via);
  }

  const deepest = via.length >= MAX_DEPTH;
  const tooDeep = () => report(`data nested more than ${MAX_DEPTH} deep can't be checked`, from(), via);
  try {
    for (const [kind, data] of inflated(buf, start && via.length > 0)) {
      if (!data?.length) continue;
      if (deepest) return tooDeep();
      scan(data, report, from, [...via, kind]);
    }
  } catch (e) {
    if (!(e instanceof TooLarge)) throw e;
    report("compressed data too large to check", from(), via);
  }
  if (noise && !isText(text)) return; // random bytes hold no further encoding
  // Escapes may be escaped again (%25D1), so up to three rounds.
  for (const encoding of ["utf8", "latin1"]) {
    let plain = text;
    for (let round = 0; round < 3; round++) {
      const next = unescape(plain, encoding);
      if (next === plain) break;
      search((plain = next), noise, hit);
    }
    // Quoted-printable apart from the others: =ac in q=ac%6De is no escape.
    const quoted = text.replace(/(?:=[0-9A-F]{2})+/g, (run) => Buffer.from(run.replaceAll("=", ""), "hex").toString(encoding).replace(/[\r\n]/g, " "));
    if (quoted !== text) search(quoted, noise, hit);
  }
  for (const b of blobs(text)) {
    if (!deepest) scan(b.data, report, () => at(text, b.index), [...via, b.kind], { noise: true, start: b.start });
    else if (b.data.length >= 12 && isText(b.data.toString("utf8"))) return tooDeep();
  }
}

// The generated file that embeds the compressed API document. Its encoded text is over 100,000 random letters and digits,
// new after every change of the API, so a short entry turns up in it by chance. It is therefore checked only unpacked.
const API_DOCUMENT = "gateway/internal/httpapi/gen/api.gen.go";
const EMBEDDED = /^var swaggerSpec = \[\]string\{\n((?:\t"[A-Za-z0-9+/]+={0,2}",\n)+)\}$/m;

// Splits buf, the content of that file, into the unpacked document (data, starting at line) and the rest, with the encoded
// lines left empty. Null unless those lines are exactly one compressed JSON document: then nothing else can be in them.
function apiDocument(buf) {
  const text = buf.toString("utf8");
  const m = EMBEDDED.exec(text);
  if (!m || !Buffer.from(text).equals(buf)) return null; // the rest would lose bytes that are not UTF-8
  const encoded = m[1].replace(/[\t",\n]/g, "");
  const packed = Buffer.from(encoded, "base64");
  if (packed.toString("base64") !== encoded) return null;
  let data;
  try {
    const r = zlib.inflateRawSync(packed, { maxOutputLength: MAX_OUTPUT, info: true });
    if (r.engine.bytesWritten !== packed.length) return null; // more data after the document
    data = r.buffer;
    JSON.parse(data.toString("utf8"));
  } catch {
    return null;
  }
  const start = m.index + m[0].indexOf("\n") + 1;
  const rest = text.slice(0, start) + m[1].replace(/[^\n]/g, "") + text.slice(start + m[1].length);
  return { data, line: lineAt(text, start), rest: Buffer.from(rest) };
}

// How a path is printed: as it is, with control and invisible characters escaped (a line break in a name must not start a
// line of its own), or, when it holds an entry, only as its number. Hiding a path costs little, so it takes less than a match.
function* pathForms(text) {
  yield text;
  for (const [run] of text.matchAll(/[A-Za-z0-9+/_-]{4,}/g)) {
    for (let k = 0; k < 4; k++) yield Buffer.from(run.slice(k), "base64").toString("utf8");
  }
  for (const [run] of text.matchAll(/[0-9a-f]{6,}/gi)) {
    for (let k = 0; k < 2; k++) yield Buffer.from(run.slice(k), "hex").toString("utf8");
  }
}
function shownPath(file, number) {
  const found = new Set();
  let hidden = false;
  scan(file, (what, _line, _via, entry) => {
    hidden = true;
    if (entry) found.add(entry);
  });
  const text = file.toString("utf8");
  for (const form of pathForms(text)) {
    const squashed = squash(form);
    if (entries.some((e) => e.squashed && squashed.includes(e.squashed))) hidden = true;
  }
  const name = hidden ? `file ${number}` : text.replace(/[\p{C}\p{Zl}\p{Zp}\uFFFD]/gu, (c) => `\\u{${c.codePointAt(0).toString(16)}}`);
  return [name, found];
}

// The content of a file: from the working tree, or from the index when it is deleted only in the working tree.
function read(file) {
  let st;
  try {
    st = lstatSync(file);
  } catch (e) {
    if (e.code !== "ENOENT" && e.code !== "ENOTDIR") throw e;
    const oid = staged().get(file.toString("latin1"));
    return oid ? execFileSync("git", ["cat-file", "blob", oid], { maxBuffer: 1 << 30 }) : null;
  }
  if (st.isDirectory()) return null; // a submodule
  return st.isSymbolicLink() ? readlinkSync(file, "buffer") : readFileSync(file);
}

let index;
function staged() {
  // "mode oid stage<TAB>path"
  index ??= new Map(
    lsFiles("--stage").filter((l) => !l.toString("latin1").startsWith("160000 ")).map((l) => {
      const s = l.toString("latin1");
      return [s.slice(s.indexOf("\t") + 1), s.split(" ")[1]];
    }),
  );
  return index;
}

// Paths as bytes: they need not be UTF-8.
function lsFiles(...args) {
  const out = execFileSync("git", ["ls-files", "-z", ...args], { maxBuffer: 1 << 28 });
  const list = [];
  for (let from = 0, end; (end = out.indexOf(0, from)) >= 0; from = end + 1) list.push(out.subarray(from, end));
  return list;
}

let count = 0;
lsFiles("--cached", "--others", "--exclude-standard", "--deduplicate").forEach((file, i) => {
  let report = reporter(`file ${i + 1}`);
  try {
    const [name, inPath] = shownPath(file, i + 1);
    report = reporter(name);
    for (const e of inPath) report(`entry ${e.number} in the path`);
    const buf = read(file);
    if (!buf) return;
    count++;
    const doc = file.toString("latin1") === API_DOCUMENT ? apiDocument(buf) : null;
    scan(doc?.rest ?? buf, report);
    if (doc) scan(doc.data, report, () => doc.line, ["base64", "deflate"]);
    if (/\.br$/i.test(file.toString("latin1"))) {
      let data;
      try {
        data = zlib.brotliDecompressSync(buf, { maxOutputLength: MAX_OUTPUT });
      } catch {
        report("not brotli data, or too large to check", 1);
        return;
      }
      scan(data, report, () => 1, ["brotli"]);
    }
  } catch (e) {
    report(`can't be checked (${e.code ?? e.name})`); // fails, and never with the error's text, which may name the path
  }
});

if (problems.length) {
  console.error(`check-names: ${problems.length} problem(s). An entry's number is its line in the list; the matched text is not shown.`);
  for (const p of problems.slice(0, MAX_PRINTED)) console.error(`  ${p}`);
  if (problems.length > MAX_PRINTED) console.error(`  and ${problems.length - MAX_PRINTED} more`);
  process.exit(1);
}
console.log(`check-names: OK, ${count} files, ${entries.length} entries`);
