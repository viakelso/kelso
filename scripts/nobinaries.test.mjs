// Tests of nobinaries.mjs in throwaway repositories: node --test scripts/nobinaries.test.mjs (make nobinaries runs them
// first).
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("nobinaries.mjs", import.meta.url));
const tmp = mkdtempSync(path.join(tmpdir(), "nobinaries-"));
after(() => rmSync(tmp, { recursive: true, force: true }));

function run(files, prepare = () => {}) {
  const dir = mkdtempSync(path.join(tmp, "repo-"));
  execFileSync("git", ["init", "-q", dir]);
  for (const [name, content] of Object.entries(files)) writeFileSync(path.join(dir, name), content);
  prepare(dir);
  execFileSync("git", ["-C", dir, "add", "-A", "-f"]);
  const r = spawnSync(process.execPath, [script], { cwd: dir, encoding: "utf8" });
  return { code: r.status, out: r.stdout + r.stderr };
}

test("text, an empty file, a link and a file of exactly 2 MiB pass", () => {
  const r = run({ "a.txt": "MIT\n", empty: "", full: Buffer.alloc(2 << 20) }, (dir) => symlinkSync("a.txt", path.join(dir, "link")));
  assert.deepEqual(r, { code: 0, out: "" });
});

test("a compiled binary fails, whatever its name, attributes and neighbours", () => {
  for (const magic of ["7f454c46", "feedface", "feedfacf", "cefaedfe", "cffaedfe", "cafebabe", "4d5a9000"]) {
    const r = run({
      ".gitattributes": "* text\n",
      "a-empty": "",
      "b.txt": `${"0".repeat(40)} blob 4\n`, // looks like the output the script parses
      "c tool\n.txt": Buffer.concat([Buffer.from(magic, "hex"), Buffer.from("\0\nrest")]),
      "d.txt": "text\n",
    });
    assert.equal(r.code, 1, magic);
    assert.ok(r.out.includes("c tool\\n.txt (compiled binary)"), r.out);
    assert.equal(r.out.match(/compiled binary/g).length, 1, r.out);
  }
});

test("a file over 2 MiB fails with its size", () => {
  const r = run({ big: Buffer.alloc((2 << 20) + 1), "z.txt": "text\n" });
  assert.equal(r.code, 1);
  assert.match(r.out, /big \(2097153 bytes\)/);
});

test("a tracked file that .gitignore ignores fails", () => {
  const r = run({ ".gitignore": "*.log\n", "a.log": "text\n" });
  assert.equal(r.code, 1);
  assert.match(r.out, /\.gitignore ignores it.*\na\.log/);
});

test("outside a repository it fails", () => {
  assert.notEqual(spawnSync(process.execPath, [script], { cwd: tmp, env: { ...process.env, GIT_CEILING_DIRECTORIES: path.dirname(tmp) } }).status, 0);
});
