// Tests scripts/vet.sh with a finding in the build cache: node --test scripts/vet.test.mjs (make ci-guard runs them).
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const script = path.join(path.dirname(fileURLToPath(import.meta.url)), "vet.sh");

test("a finding that another checkout put in the cache fails, and names this checkout's file", (t) => {
  const dir = realpathSync(mkdtempSync(path.join(tmpdir(), "vet-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const env = { ...process.env, GOFLAGS: "-trimpath", GOWORK: "off", GOCACHE: path.join(dir, "cache") };
  const vet = (name) => {
    const cwd = path.join(dir, name);
    mkdirSync(cwd);
    writeFileSync(path.join(cwd, "go.mod"), "module example.test/vet\n\ngo 1.27.0\n");
    writeFileSync(path.join(cwd, "x.go"), "package vet\n\nfunc f(x int) { x = x }\n");
    const r = spawnSync(script, ["./..."], { cwd, env, encoding: "utf8" });
    return { status: r.status, out: r.stdout + r.stderr };
  };
  for (const name of ["first", "second"]) {
    const r = vet(name);
    assert.equal(r.status, 1, r.out);
    assert.match(r.out, /^(\.\/)?x\.go:3:\d+: self-assignment/m, `${name}: ${r.out}`);
  }
});
