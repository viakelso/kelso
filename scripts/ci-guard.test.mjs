// Tests of ci-guard.mjs, and of the gate job's own command in check.yml: node --test scripts/ci-guard.test.mjs
// (make ci-guard runs them first).
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { parseJobs, parseShards, shardErrors, workflowErrors } from "./ci-guard.mjs";

const workflow = readFileSync(new URL("../.github/workflows/check.yml", import.meta.url), "utf8");
const shards = parseShards(readFileSync(new URL("test-shards.txt", import.meta.url), "utf8"));
const parts = ["prelude", "lint", "analysis", "stack"];

const check = (text) => shardErrors(parseShards(text), ["m/a", "m/b", "m/b/c"]);

test("every package in one shard passes", () => {
  assert.deepEqual(check("# comment\none m/a\ntwo m/b/... # both\n"), []);
});

test("a package in no shard fails", () => {
  assert.deepEqual(check("one m/a\ntwo m/b\n"), ["m/b/c is in no shard: no CI job tests it"]);
});

test("a package in two shards, or twice in one, fails", () => {
  assert.deepEqual(check("one m/a\none m/b/c\ntwo m/b/...\n"), ["m/b/c is in more than one shard: one, two"]);
  assert.deepEqual(check("one m/a\none m/b/c\none m/b/...\n"), ["m/b/c is in more than one shard: one, one"]);
});

test("a pattern that matches nothing fails", () => {
  assert.deepEqual(check("one m/...\none m/gone\n"), ["one: m/gone matches no package"]);
});

test("the workflow as it is passes", () => {
  assert.deepEqual(workflowErrors(workflow, shards, parts), []);
});

test("a workflow that leaves something out fails", () => {
  const broken = (from, to) => {
    assert.ok(workflow.includes(from), from);
    return workflowErrors(workflow.replace(from, to), shards, parts).join("\n");
  };
  assert.match(broken("needs: [generate, lint, ", "needs: [generate, "), /gate does not need the job lint/);
  assert.match(broken("  gate:\n    if: ${{ !cancelled() }}\n", "  gate:\n"), /gate must have "if: /);
  assert.match(broken("|| 'gate' }}\"", "|| 'gate' }} \""), /gate must have "name: /);
  assert.match(broken("'draft: full checks not run'", "'gate'"), /gate must have "name: /);
  const draft = "          DRAFT: ${{ github.event.pull_request.draft }}\n";
  assert.match(broken(draft, "          DRAFT: true\n"), /gate must set DRAFT once/);
  assert.match(broken(draft, ""), /gate must set DRAFT once/);
  assert.match(broken("          if [[ $DRAFT == true ]]", "          DRAFT=true\n          if [[ $DRAFT == true ]]"), /gate must set DRAFT once/);
  assert.match(broken("  gate:\n", "  other:\n"), /no gate job/);
  assert.match(broken("  gate:\n", "  extra:\n    runs-on: ubuntu-24.04\n\n  gate:\n"), /gate does not need the job extra/);
  assert.match(broken("[gateway-1, ", "["), /does not run the shard gateway-1/);
  assert.match(broken("[gateway-1, ", "[gateway-0, gateway-1, "), /unknown shard gateway-0/);
  assert.match(broken("PART=analysis", "PART=lint"), /no job runs make check-part PART=analysis/);
  assert.match(broken("make test-hooks", "true"), /no job runs make test-hooks/);
  assert.match(broken("  lint:\n", "  lint:\n    continue-on-error: true\n"), /lint has continue-on-error/);
});

// The command of the workflow itself, run as the runner runs it.
function gate(needs, draft = "") {
  const lines = parseJobs(workflow).get("gate");
  const script = lines.slice(lines.indexOf("        run: |") + 1).map((l) => l.slice(10)).join("\n");
  return spawnSync("bash", ["-e", "-c", script], { env: { ...process.env, NEEDS: JSON.stringify(needs), DRAFT: draft } }).status;
}

test("gate passes only when every job succeeded", () => {
  const ok = { result: "success", outputs: {} };
  assert.equal(gate({ a: ok, b: ok }), 0);
  for (const result of ["failure", "cancelled", "skipped", "", undefined]) {
    assert.notEqual(gate({ a: ok, b: { result } }), 0, `${result}`);
  }
  assert.notEqual(gate({}), 0);
  assert.notEqual(gate({ leaks: ok, lint: ok, go: { result: "skipped" } }, "false"), 0);
});

test("a draft's job passes only when leaks and lint succeeded", () => {
  const ok = { result: "success", outputs: {} };
  const skipped = { result: "skipped", outputs: {} };
  assert.equal(gate({ leaks: ok, lint: ok, go: skipped }, "true"), 0);
  for (const result of ["failure", "cancelled", "skipped", "", undefined]) {
    assert.notEqual(gate({ leaks: { result }, lint: ok, go: skipped }, "true"), 0, `leaks ${result}`);
    assert.notEqual(gate({ leaks: ok, lint: { result }, go: skipped }, "true"), 0, `lint ${result}`);
  }
  assert.notEqual(gate({}, "true"), 0);
});
