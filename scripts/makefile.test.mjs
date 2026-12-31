// Tests that a failed command fails its make target, and which GOFLAGS a target gets:
// node --test scripts/makefile.test.mjs (make ci-guard runs them).
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));

// Runs a recipe under the repository's Makefile. The flags of the make that runs this test must not reach it.
function make(recipe, ...args) {
  return makeWith({}, recipe, ...args);
}

function makeWith(extra, recipe, ...args) {
  const { MAKEFLAGS, MFLAGS, MAKELEVEL, ...inherited } = process.env;
  const env = { ...inherited, ...extra };
  const input = `include Makefile\n.PHONY: probe\nprobe:\n\t${recipe}\n`;
  const r = spawnSync("make", ["-f", "-", ...args, "probe"], { cwd: root, env, input, encoding: "utf8" });
  return { ok: r.status === 0, out: r.stdout + r.stderr };
}

test("a recipe that succeeds passes", () => {
  const r = make("@true; echo reached");
  assert.ok(r.ok && r.out.includes("reached"), r.out);
});

test("a failed command fails the target, whatever follows it", () => {
  for (const failing of ["false;", "false | cat;", 'echo "$$UNSET_VARIABLE";']) {
    const r = make(`@${failing} echo reached`);
    assert.ok(!r.ok && !r.out.includes("reached"), `${failing} ${r.out}`);
  }
});

test("a make that ignores .SHELLFLAGS is refused, and the message names the fix", () => {
  const r = make("@echo reached", ".FEATURES=else-if archives jobserver"); // what 3.81 says of itself, in part
  assert.ok(!r.ok && !r.out.includes("reached"), r.out);
  assert.match(r.out, /GNU make 4\.0 or newer is needed.*brew install make/);
});

test("a target and its sub-makes build with -trimpath, and keep the caller's GOFLAGS", () => {
  const recipes = [
    '@echo "[$$GOFLAGS]"',
    `@$(MAKE) --no-print-directory --eval='sub: ; @echo "[$$$$GOFLAGS]"' sub`,
  ];
  for (const [given, want] of [["", "[-trimpath]"], ["-p=2", "[-trimpath -p=2]"], ["-p=2 -trimpath", "[-trimpath -p=2]"]]) {
    for (const recipe of recipes) {
      const r = makeWith({ GOFLAGS: given, GOENV: "off" }, recipe);
      assert.ok(r.ok, r.out);
      assert.equal(r.out.trim(), want, `GOFLAGS=${given}: ${recipe}`);
    }
  }
});
