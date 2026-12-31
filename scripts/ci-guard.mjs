// Keeps the CI jobs (.github/workflows/check.yml) complete: what `make check` runs in one go, CI runs in parts, and a
// part that falls out would leave no failure behind.
//
//   node scripts/ci-guard.mjs                    fails when a Go package is in no shard of scripts/test-shards.txt or
//                                                in two, when the workflow doesn't run every shard, when a list of
//                                                check's steps has no job, or when a job is missing from `gate`
//   node scripts/ci-guard.mjs packages <shard>   prints the shard's package patterns (make test-packages SHARD=)
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/** parseShards reads "<shard> <pattern>" lines into a map of shard to patterns. */
export function parseShards(text) {
  const shards = new Map();
  for (const [i, raw] of text.split("\n").entries()) {
    const line = raw.replace(/#.*/, "").trim();
    if (!line) continue;
    const words = line.split(/\s+/);
    if (words.length !== 2) throw new Error(`test-shards.txt:${i + 1}: want "<shard> <package pattern>"`);
    shards.set(words[0], [...(shards.get(words[0]) ?? []), words[1]]);
  }
  return shards;
}

/** expand lists the packages a pattern matches: a directory, or with /... the directory and everything below it. */
const expand = (pattern, packages) =>
  packages.filter((p) => (pattern.endsWith("/...") ? `${p}/`.startsWith(pattern.slice(0, -3)) : p === pattern));

/** shardErrors compares the shards with every package (both as directories, ./module/dir). */
export function shardErrors(shards, packages) {
  const errors = [];
  const owners = new Map(packages.map((p) => [p, []]));
  for (const [shard, patterns] of shards) {
    for (const pattern of patterns) {
      const matched = expand(pattern, packages);
      if (matched.length === 0) errors.push(`${shard}: ${pattern} matches no package`);
      for (const p of matched) owners.get(p).push(shard);
    }
  }
  for (const [p, in_] of owners) {
    if (in_.length === 0) errors.push(`${p} is in no shard: no CI job tests it`);
    if (in_.length > 1) errors.push(`${p} is in more than one shard: ${in_.join(", ")}`);
  }
  return errors;
}

/**
 * parseJobs splits a workflow's jobs into their lines. It reads the layout check.yml has (two spaces per level, lists
 * in brackets), not YAML in general; a layout it can't read gives a job without the expected keys, which is an error.
 */
export function parseJobs(workflow) {
  const jobs = new Map();
  let body = null;
  let inJobs = false;
  for (const line of workflow.split("\n")) {
    if (/^\S/.test(line) && !line.startsWith("#")) inJobs = line.startsWith("jobs:");
    if (!inJobs) continue;
    const name = line.match(/^ {2}([\w-]+):\s*$/);
    if (name) jobs.set(name[1], (body = []));
    else body?.push(line);
  }
  return jobs;
}

const list = (s) => s.split(",").map((w) => w.trim()).filter(Boolean);

function bracketList(body, key, indent) {
  const m = body.join("\n").match(new RegExp(`^ {${indent}}${key}: \\[([^\\]]*)\\]`, "m"));
  return m ? list(m[1]) : null;
}

const missing = (want, have) => want.filter((w) => !have.includes(w));

/** The job's name: `gate`, the required check, only where every job runs. */
const GATE_NAME = "    name: \"${{ github.event.pull_request.draft && 'draft: full checks not run' || 'gate' }}\"";

/** What the job's script takes for a draft, and then looks at leaks and lint only: the same value as the name's. */
const GATE_DRAFT = "          DRAFT: ${{ github.event.pull_request.draft }}";

/** workflowErrors checks the jobs against the shards and against the lists of check's steps. */
export function workflowErrors(workflow, shards, parts) {
  const errors = [];
  const jobs = parseJobs(workflow);
  const gate = jobs.get("gate");
  if (!gate) return ["check.yml has no gate job"];
  const others = [...jobs.keys()].filter((j) => j !== "gate");
  const needs = bracketList(gate, "needs", 4) ?? [];
  for (const j of missing(others, needs)) errors.push(`gate does not need the job ${j}: its failure would not count`);
  // Without it, GitHub skips gate when a job it needs fails, and a skipped required check counts as passed.
  if (!gate.includes("    if: ${{ !cancelled() }}")) errors.push('gate must have "if: ${{ !cancelled() }}"');
  // On a draft the job passes without the full checks: under the name `gate` it would allow the merge.
  if (!gate.includes(GATE_NAME)) errors.push(`gate must have "${GATE_NAME.trim()}"`);
  // With another value, a job named `gate` could pass without looking at the full checks.
  const drafts = gate.filter((l) => /\bDRAFT[:=]/.test(l));
  if (drafts.length !== 1 || drafts[0] !== GATE_DRAFT) errors.push(`gate must set DRAFT once, as "${GATE_DRAFT.trim()}"`);
  for (const j of others) {
    if (jobs.get(j).some((l) => /^ {4}continue-on-error:/.test(l))) errors.push(`the job ${j} has continue-on-error: gate would see it as a success`);
  }

  const go = jobs.get("go");
  const matrix = (go && bracketList(go, "shard", 8)) ?? [];
  for (const s of missing([...shards.keys()], matrix)) errors.push(`the go job's matrix does not run the shard ${s}`);
  for (const s of missing(matrix, [...shards.keys()])) errors.push(`the go job's matrix names an unknown shard ${s}`);

  const runs = others.flatMap((j) => jobs.get(j)).join("\n");
  for (const p of parts) {
    if (!new RegExp(`make check-part PART=${p}(\\s|$)`, "m").test(runs)) errors.push(`no job runs make check-part PART=${p}`);
  }
  // The rest of check's lanes, which the jobs run by target.
  for (const t of ["test-packages", "test-hooks", "web-static", "web-e2e", "check-names", "check-secrets"]) {
    if (!new RegExp(`make( [\\w-]+)* ${t}(\\s|$)`, "m").test(runs)) errors.push(`no job runs make ${t}`);
  }
  return errors;
}

function main(args) {
  const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
  const read = (f) => readFileSync(path.join(root, f), "utf8");
  const shards = parseShards(read("scripts/test-shards.txt"));
  if (args[0] === "packages") {
    if (!shards.has(args[1])) throw new Error(`no shard ${args[1]} in scripts/test-shards.txt (${[...shards.keys()].join(", ")})`);
    console.log(shards.get(args[1]).join("\n"));
    return;
  }
  const go = (...a) => execFileSync("go", a, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] }).split("\n").filter(Boolean);
  // The modules come from go.work, so a module missing from the Makefile's MODULES shows here too.
  const packages = go("list", "-f", "{{.Dir}}", ...go("list", "-m").map((m) => `${m}/...`)).map((d) => `./${path.relative(root, d)}`);
  const parts = [...read("Makefile").matchAll(/^PART_(\w+)\s*:=/gm)].map((m) => m[1]);
  if (parts.length === 0) throw new Error("the Makefile has no PART_ lists");
  const errors = [
    ...shardErrors(shards, packages),
    ...workflowErrors(read(".github/workflows/check.yml"), shards, parts),
  ];
  if (errors.length > 0) {
    console.error(`ci-guard: ${errors.join("\nci-guard: ")}`);
    process.exit(1);
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    main(process.argv.slice(2));
  } catch (e) {
    console.error(`ci-guard: ${e.message}`);
    process.exit(1);
  }
}
