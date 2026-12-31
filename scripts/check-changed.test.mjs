// Tests what make check-changed plans: node --test scripts/check-changed.test.mjs (make ci-guard runs them).
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const script = path.join(path.dirname(fileURLToPath(import.meta.url)), "check-changed.sh");

// The plan for one new file in an otherwise empty repository.
function plan(t, file, content) {
  const dir = mkdtempSync(path.join(tmpdir(), "check-changed-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  // A git hook that runs these tests sets GIT_DIR and the like, which would lead git back to this repository.
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("GIT_")));
  const git = (...args) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", ...args], { cwd: dir, env });
  git("init", "-q", "-b", "main");
  git("commit", "-q", "--allow-empty", "-m", "empty");
  mkdirSync(path.join(dir, "scripts"));
  cpSync(script, path.join(dir, "scripts/check-changed.sh"));
  mkdirSync(path.join(dir, path.dirname(file)), { recursive: true });
  writeFileSync(path.join(dir, file), content);
  return execFileSync("scripts/check-changed.sh", { cwd: dir, env: { ...env, PLAN: "1", BASE: "main" }, encoding: "utf8" });
}

test("a changed Go file runs sqlguard on its package, also when it is a test", (t) => {
  for (const file of ["gateway/cmd/x/x.go", "gateway/cmd/x/x_test.go"]) {
    assert.match(plan(t, file, "package x\n"), /^ {2}go +sqlguard gateway$/m, file);
  }
});

test("a change without Go files runs no sqlguard", (t) => {
  assert.doesNotMatch(plan(t, "docs/x.md", "x\n"), /sqlguard/);
});
