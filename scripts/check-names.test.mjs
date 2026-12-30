// Tests of check-names.mjs in throwaway repositories: node --test scripts/check-names.test.mjs (make check-names runs
// them first). The banned words here are invented.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

const script = fileURLToPath(new URL("check-names.mjs", import.meta.url));
const tmp = mkdtempSync(path.join(tmpdir(), "check-names-"));
after(() => rmSync(tmp, { recursive: true, force: true }));

const LIST = "# private\n\nZorblatt\n=quux\nсекретное\norbla\nmüller\nfrob nitz\n"; // entries 3 to 8
const list = path.join(tmp, "list.txt");
writeFileSync(list, LIST);

let n = 0;
// Runs the guard on a repository with these files; env replaces what it sees of the list and of CI.
function run(files, env = { KELSO_BANNED_NAMES_FILE: list }) {
  const dir = path.join(tmp, `repo${n++}`);
  mkdirSync(dir);
  execFileSync("git", ["init", "-q", dir]);
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    if (content.target) symlinkSync(content.target, path.join(dir, name));
    else writeFileSync(path.join(dir, name), content);
  }
  execFileSync("git", ["-C", dir, "add", "-A"]);
  const rest = { ...process.env };
  for (const k of ["CI", "GITHUB_STEP_SUMMARY", "KELSO_BANNED_NAMES_FILE", "KELSO_REQUIRE_BANNED_NAMES"]) delete rest[k];
  const r = spawnSync(process.execPath, [script], { cwd: dir, env: { ...rest, ...env }, encoding: "utf8" });
  const out = r.stdout + r.stderr;
  assert.doesNotMatch(out, /zor|latt|em9yYmxhdHQ|quux|секретное|müller|frob|nitz|::warning/i, "the output shows a private name");
  return { code: r.status, out, dir };
}

function finds(files, ...expected) {
  const r = run(files);
  assert.equal(r.code, 1, r.out);
  for (const e of expected) assert.ok(r.out.includes(e), `${e} not in:\n${r.out}`);
}

const wrap = (s, width) => s.match(new RegExp(`.{1,${width}}`, "g"));
const text = "a longer text that names Zorblatt somewhere in the middle of it, and goes on after it for a while";

test("clean files pass", () => {
  const r = run({ "a.txt": "nothing here\n" });
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /OK, 1 files, 6 entries/);
});

test("plain text, any case, with the line and the entry's number", () => {
  finds({ "a.txt": "one\ntwo xZORBLATTx\n" }, "a.txt:2: entry 3");
  finds({ "a.txt": "one\n\nСЕКРЕТНОЕ\n" }, "a.txt:3: entry 5");
});

test("=entry matches whole words only", () => {
  assert.equal(run({ "a.txt": "quuxes aquux quux2\n" }).code, 0);
  finds({ "a.txt": "my_quux.go\n" }, "a.txt:1: entry 4");
});

test("UTF-16, with and without a mark", () => {
  finds({ "a.txt": Buffer.from("\uFEFFone\nZorblatt", "utf16le") }, "a.txt:2: entry 3");
  finds({ "a.bin": Buffer.concat([Buffer.from([1, 2, 3]), Buffer.from("Zorblatt", "utf16le")]) }, "a.bin:1: entry 3");
});

test("escapes", () => {
  finds({ "a.js": String.raw`"\x5aorblatt"` }, "a.js:1: entry 3");
  finds({ "a.js": String.raw`"\u005aorblatt"` }, "a.js:1: entry 3");
  finds({ "a.txt": "x\n%5Aorblatt" }, "a.txt:2: entry 3");
  finds({ "a.html": "&#90;orblatt" }, "a.html:1: entry 3");
});

test("base64: short values, url-safe, wrapped, at any alignment", () => {
  for (const prefix of ["", "a", "ab"]) {
    finds({ "a.txt": `x\nkey: ${Buffer.from(`${prefix}zorblatt`).toString("base64")}\n` }, "a.txt:2: entry 3");
  }
  finds({ "a.txt": `x\n${Buffer.from(text).toString("base64url")}\n` }, "a.txt:2: entry 3");
  finds({ "a.pem": `x\n${wrap(Buffer.from(text).toString("base64"), 20).join("\n")}\n` }, "a.pem:2: entry 3 (in base64 data)");
  finds({ "a.txt": `some/path/${Buffer.from(text).toString("base64")}` }, "a.txt:1: entry 3");
});

test("hex: plain, spaced, byte lists", () => {
  const hex = Buffer.from("the zorblatt").toString("hex");
  finds({ "a.txt": `x\n${hex}` }, "a.txt:2: entry 3 (in hex data)");
  finds({ "a.txt": hex.toUpperCase().match(/../g).join(" ") }, "a.txt:1: entry 3");
  finds({ "a.go": `[]byte{${hex.match(/../g).map((b) => `0x${b}`).join(", ")}}` }, "a.go:1: entry 3");
});

test("compressed files", () => {
  finds({ "a.gz": zlib.gzipSync(text) }, "a.gz:1: entry 3 (in gzip data)");
  finds({ "a.z": zlib.deflateSync(text) }, "a.z:1: entry 3 (in zlib data)");
  finds({ "a.br": zlib.brotliCompressSync(text) }, "a.br:1: entry 3 (in brotli data)");
  if (zlib.zstdCompressSync) finds({ "a.zst": zlib.zstdCompressSync(text) }, "a.zst:1: entry 3 (in zstd data)");
  const data = zlib.deflateRawSync(text);
  const header = Buffer.alloc(30);
  header.write("PK\x03\x04", "latin1");
  header.writeUInt16LE(8, 8);
  header.writeUInt32LE(data.length, 18);
  header.writeUInt16LE(5, 26);
  finds({ "a.zip": Buffer.concat([header, Buffer.from("a.txt"), data]) }, "a.zip:1: entry 3 (in zip data)");
});

test("compressed data as split string literals, as generated Go code embeds it", () => {
  const long = Array.from({ length: 200 }, (_, i) => `line ${i * 7919}`).join("\n") + text;
  for (const [name, f] of [["deflate", zlib.deflateRawSync], ["gzip", zlib.gzipSync]]) {
    const lines = wrap(f(long).toString("base64"), 76).map((l) => `\t"${l}",\n`);
    finds({ "a.go": `package a\n\nvar spec = []string{\n${lines.join("")}}\n` }, `a.go:4: entry 3 (in base64 > ${name} data)`);
  }
});

test("nested encodings", () => {
  const twice = Buffer.from(JSON.stringify({ v: Buffer.from(text).toString("base64") })).toString("base64");
  finds({ "a.json": twice }, "a.json:1: entry 3 (in base64 > base64 data)");
  finds({ "a.gz": zlib.gzipSync(`x ${Buffer.from(text).toString("hex")}`) }, "a.gz:1: entry 3 (in gzip > hex data)");
});

test("archives it can't open are refused", () => {
  const xz = Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, ...Array(40).fill(1)]);
  finds({ "a.xz": xz }, "a.xz:1: xz data can't be checked");
  finds({ "a.gz": zlib.gzipSync(Buffer.concat([Buffer.from("x"), xz])) }, "a.gz:1: xz data can't be checked");
});

test("paths and link targets, without showing the name", () => {
  finds({ "b.txt": "x", "dir/Zorblatt.txt": "zorblatt" }, "  file 2: entry 3 in the path", "  file 2:1: entry 3", "  file 2: entry 6 in the path");
  for (const name of ["em9yYmxhdHQ.txt", "%5Aorblatt.txt", "7a6f72626c617474.txt", "%D1%81%D0%B5%D0%BA%D1%80%D0%B5%D1%82%D0%BD%D0%BE%D0%B5"]) {
    const r = run({ [name]: "zorblatt" });
    assert.match(r.out, /^ {2}file 1: entry \d in the path$/m);
    assert.match(r.out, /^ {2}file 1:1: entry 3$/m);
    assert.ok(!r.out.includes(name), r.out);
  }
  finds({ a: { target: "/home/zorblatt/x" } }, "a:1: entry 3");
});

test("without a list: a notice, in CI too, and a failure when the list is required", () => {
  const summary = path.join(tmp, "summary.md");
  for (const env of [{}, { CI: "true", GITHUB_STEP_SUMMARY: summary }, { KELSO_REQUIRE_BANNED_NAMES: "0" }]) {
    const r = run({ "a.txt": "zorblatt" }, env);
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, /SKIPPED/);
  }
  assert.match(readFileSync(summary, "utf8"), /SKIPPED/);
  const required = { KELSO_REQUIRE_BANNED_NAMES: "1" };
  assert.equal(run({ "a.txt": "x" }, required).code, 2);
  assert.equal(run({ "a.txt": "x" }, { ...required, KELSO_BANNED_NAMES_FILE: "" }).code, 2);
  assert.equal(run({ "a.txt": "x" }, { ...required, KELSO_BANNED_NAMES_FILE: list }).code, 0);
});

test("a path is hidden when it only resembles an entry", () => {
  const b64 = (s) => Buffer.from(s).toString("base64url");
  for (const name of ["quuxes.txt", "aquux/x.txt", "zorb/latt.txt", "frob.x/ni.tz/frob/nitz", b64("ZoRbLaTt"), b64("quux"), b64("aquux"), Buffer.from("quux").toString("hex")]) {
    const r = run({ [name]: "a quux" });
    assert.match(r.out, /^ {2}file 1:1: entry 4$/m);
    assert.ok(!r.out.includes(name), `${name} in:\n${r.out}`);
  }
  finds({ "plain/name.txt": "a quux" }, "plain/name.txt:1: entry 4");
});

test("control characters in a path are escaped", () => {
  finds({ "a\n::error::x": "zorblatt" }, "a\\u{a}::error::x:1: entry 3");
});

test("escaped names that are not ASCII", () => {
  const bytes = Buffer.from("секретное");
  const esc = (f) => Array.from(bytes, f).join("");
  finds({ "a.txt": `x\n${esc((b) => `%${b.toString(16)}`)}` }, "a.txt:2: entry 5");
  finds({ "a.txt": esc((b) => `%25${b.toString(16)}`) }, "a.txt:1: entry 5");
  finds({ "a.txt": esc((b) => `\\x${b.toString(16)}`) }, "a.txt:1: entry 5");
  finds({ "a.txt": esc((b) => `\\${b.toString(8)}`) }, "a.txt:1: entry 5");
  finds({ "a.txt": "m%C3%BCller" }, "a.txt:1: entry 7");
  finds({ "a.js": String.raw`"m\xfcller"` }, "a.js:1: entry 7");
  finds({ "a.js": String.raw`"m\u00fcller"` }, "a.js:1: entry 7");
});

test("other encodings and forms of letters", () => {
  finds({ "a.txt": Buffer.from("x\nMüller", "latin1") }, "a.txt:2: entry 7");
  finds({ "a.txt": Buffer.from([0x78, 0x0a, 0xd1, 0xe5, 0xea, 0xf0, 0xe5, 0xf2, 0xed, 0xee, 0xe5]) }, "a.txt:2: entry 5"); // Windows-1251
  finds({ "a.eml": "x\nm=C3=BCller" }, "a.eml:2: entry 7");
  finds({ "a.eml": "m=FCller" }, "a.eml:1: entry 7");
  finds({ "a.txt": "q=zorb%6Catt&q=AC%7Aorblatt" }, "a.txt:1: entry 3");
  finds({ "a.txt": Buffer.from("das секретное x", "utf16le") }, "a.txt:1: entry 5");
  finds({ "a.txt": "ｚｏｒｂｌａｔｔ" }, "a.txt:1: entry 3");
  finds({ "a.txt": "zor\u00ADbl\u200Batt" }, "a.txt:1: entry 3");
});

test("an entry of two words, however they are joined", () => {
  for (const s of ["frob nitz", "Frob  Nitz", "frob-nitz", "frob_nitz", "FrobNitz", "frob\nnitz", "// frob\n\t// nitz"]) finds({ "a.txt": s }, "a.txt:1: entry 8");
  assert.equal(run({ "a.txt": "frob, nitz\nfrob a nitz\n" }).code, 0);
});

test("a file deleted in the working tree is read from the index", () => {
  const { dir } = run({ "a.txt": "x", "b.txt": "x\nzorblatt" });
  rmSync(path.join(dir, "b.txt"));
  const r = spawnSync(process.execPath, [script], { cwd: dir, env: { ...process.env, KELSO_BANNED_NAMES_FILE: list }, encoding: "utf8" });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /b\.txt:2: entry 3/);
});

test("data nested too deep and files it fails on are refused", () => {
  let data = "deep down there is some text";
  for (let i = 0; i < 8; i++) data = Buffer.from(data).toString("base64");
  finds({ "a.txt": data }, "a.txt:1: data nested more than 6 deep can't be checked");
  finds({ "a.br": "not brotli" }, "a.br:1: not brotli data");
});

test("a list that is missing, empty, too short or in the repository is refused", () => {
  const with_ = (content) => {
    const f = path.join(tmp, `list${n}`);
    writeFileSync(f, content);
    return run({ "a.txt": "x" }, { KELSO_BANNED_NAMES_FILE: f }).code;
  };
  assert.equal(with_(""), 2);
  assert.equal(with_("# only a comment\n"), 2);
  assert.equal(with_("ab\n"), 2);
  assert.equal(with_(Buffer.from("müller\n", "latin1")), 2);
  assert.equal(with_(Buffer.from("\uFEFFwobble\n", "utf16le")), 2);
  assert.equal(with_(Buffer.from("wobble\n", "utf16le")), 2);
  assert.equal(with_("wob\u200Bble\n"), 2);
  assert.equal(with_("wobble # the project\n"), 2);
  assert.equal(with_("\uFEFFwobble\r\nwibble\r\n"), 0);
  const cr = path.join(tmp, "cr");
  writeFileSync(cr, "wobble\rwibble\r");
  assert.match(run({ "a.txt": "a wibble" }, { KELSO_BANNED_NAMES_FILE: cr }).out, /a\.txt:1: entry 2/);
  assert.equal(run({ "a.txt": "x" }, { KELSO_BANNED_NAMES_FILE: path.join(tmp, "none") }).code, 2);
  assert.equal(run({ "list.txt": "wobble\n" }, { KELSO_BANNED_NAMES_FILE: "list.txt" }).code, 2);
});

// The gateway's generated file with an API document embedded the way oapi-codegen does it. The document is long enough
// that its encoded text has runs of letters nobody wrote: chance is the longest of them, as a list.
const API_DOC = "gateway/internal/httpapi/gen/api.gen.go";
const apiDoc = (extra = {}) => JSON.stringify({ paths: Array.from({ length: 400 }, (_, i) => `/v1/${(i * 2654435761) >>> 0}`), ...extra });
const goFile = (data, { before = "", after = "" } = {}) =>
  `package gen\n${before}\nvar swaggerSpec = []string{\n${wrap(data.toString("base64"), 80).map((l) => `\t"${l}",\n`).join("")}}\n${after}`;
function chance(go) {
  const encoded = go.match(/^\t"[A-Za-z0-9+/=]+",$/gm).join("\n");
  const word = encoded.match(/[a-z]+/gi).reduce((a, b) => (b.length > a.length ? b : a));
  const file = path.join(tmp, `chance${n}`);
  writeFileSync(file, word);
  return { env: { KELSO_BANNED_NAMES_FILE: file }, line: go.slice(0, go.indexOf(word)).split("\n").length };
}

test("letters in the encoded text of the generated API document are no match", () => {
  const go = goFile(zlib.deflateRawSync(apiDoc()));
  const { env, line } = chance(go);
  assert.equal(run({ [API_DOC]: go }, env).code, 0);
  // Only there: any other file, and any other variable of that file, is read as it is.
  for (const files of [{ "a.go": go }, { [API_DOC]: go.replace("swaggerSpec", "other") }]) {
    const r = run(files, env);
    assert.equal(r.code, 1, r.out);
    assert.ok(r.out.includes(`:${line}: entry 1`), r.out);
  }
});

test("the unpacked API document and the rest of its file are checked", () => {
  const clean = zlib.deflateRawSync(apiDoc());
  finds({ [API_DOC]: goFile(zlib.deflateRawSync(apiDoc({ info: text }))) }, `${API_DOC}:4: entry 3 (in base64 > deflate data)`);
  finds({ [API_DOC]: goFile(zlib.deflateRawSync(apiDoc({ info: Buffer.from(text).toString("base64") }))) }, `${API_DOC}:4: entry 3`);
  finds({ [API_DOC]: goFile(clean, { before: "// Zorblatt" }) }, `${API_DOC}:2: entry 3`);
  finds({ [API_DOC]: Buffer.from(goFile(clean, { before: "// M\xfcller" }), "latin1") }, `${API_DOC}:2: entry 7`);
  const go = goFile(clean, { after: `\n// Zorblatt\nvar b = "${Buffer.from(text).toString("base64")}"\n` });
  const at = go.split("\n").indexOf("// Zorblatt") + 1;
  finds({ [API_DOC]: go }, `${API_DOC}:${at}: entry 3`, `${API_DOC}:${at + 1}: entry 3 (in base64 data)`);
});

test("encoded text that is not exactly one API document is read as it is", () => {
  const data = zlib.deflateRawSync(apiDoc());
  const good = goFile(data);
  const noDocument = goFile(zlib.deflateRawSync(apiDoc().slice(1)));
  for (const go of [
    goFile(Buffer.concat([data, Buffer.from("more")])), // data after the document
    goFile(data.subarray(0, -40)), // cut off
    noDocument,
    good.replace(/",\n\}/, '", // a comment\n}'),
    good.replace(/^\t"/m, '\t"!'),
  ]) {
    const { env, line } = chance(go);
    const r = run({ [API_DOC]: go }, env);
    assert.equal(r.code, 1, r.out);
    assert.ok(r.out.includes(`${API_DOC}:${line}: entry 1`), r.out);
  }
});

// Fails when the generator embeds the document in another way: the check would go back to reading the encoded text.
test("the repository's own API document is recognised", () => {
  const go = readFileSync(new URL(`../${API_DOC}`, import.meta.url), "utf8");
  assert.equal(run({ [API_DOC]: go }, chance(go).env).code, 0);
});
