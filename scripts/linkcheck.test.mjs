// Tests of linkcheck.mjs in throwaway repositories: node --test scripts/linkcheck.test.mjs (make links runs them first).
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("linkcheck.mjs", import.meta.url));
const tmp = mkdtempSync(path.join(tmpdir(), "linkcheck-"));
after(() => rmSync(tmp, { recursive: true, force: true }));

// Runs the check on a repository with these files.
function run(files) {
  const dir = mkdtempSync(path.join(tmp, "repo-"));
  execFileSync("git", ["init", "-q", dir]);
  for (const [name, content] of Object.entries(files)) writeFileSync(path.join(dir, name), content);
  execFileSync("git", ["-C", dir, "add", "-A"]);
  const r = spawnSync(process.execPath, [script], { cwd: dir, encoding: "utf8" });
  return { code: r.status, out: r.stdout + r.stderr };
}

test("visible text passes, other scripts and emoji included", () => {
  assert.equal(run({ "a.md": "# Größe\n\nпривет, 日本語, ✅ ⚠\ufe0f [up](#größe)\n" }).code, 0);
});

test("an invisible character fails with its line and code point", () => {
  for (const [char, name] of [
    ["\u200b", "U+200B"], // zero-width space
    ["\u202e", "U+202E"], // right-to-left override
    ["\ufeff", "U+FEFF"], // byte order mark
    ["\u{e0041}", "U+E0041"], // tag character
    ["\u{e0100}", "U+E0100"], // supplementary variation selector
    ["\ufe00", "U+FE00"], // variation selector
    ["\ufe0f", "U+FE0F"], // emoji presentation, here after a letter
    ["\u3164", "U+3164"], // Hangul filler
  ]) {
    const r = run({ "a.md": `one\ntwo${char}\n` });
    assert.equal(r.code, 1, name);
    assert.ok(r.out.includes(`a.md:2: ${name}\n`), r.out);
  }
});

test("code blocks and code spans are read too", () => {
  assert.match(run({ "a.md": "```\nmake\u200b check\n```\n`x\u2060`\n" }).out, /a\.md:2: U\+200B\n\s+a\.md:4: U\+2060\n/);
});

test("golden files may contain them", () => {
  assert.equal(run({ "a.md": "text\n", "case.golden": "zero\u200bwidth\n" }).code, 0);
});

test("a broken link still fails, together with an invisible character", () => {
  const r = run({ "a.md": "[gone](gone.md)\n\u200b\n" });
  assert.equal(r.code, 1);
  assert.match(r.out, /a\.md:1: gone\.md: no such file/);
  assert.match(r.out, /a\.md:2: U\+200B/);
});
