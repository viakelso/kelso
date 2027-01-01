// Tests of scripts/pull-image.sh, and of scripts/pg.sh with it, with a docker and a sleep of their own first on the PATH:
// node --test scripts/pull-image.test.mjs (make ci-guard runs them).
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const scripts = path.dirname(fileURLToPath(import.meta.url));
const digest = `@sha256:${"a".repeat(64)}`;

// Runs a script where the registry fails that many pulls. An image is here once a file says so, and docker run fetches one that
// isn't, as the real one does.
function run(script, args, { failures = 0, here = [], env = {} } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pull-image-"));
  try {
    const write = (name, text) => fs.writeFileSync(path.join(dir, name), `#!/usr/bin/env bash\n${text}`, { mode: 0o755 });
    write("sleep", `echo "sleep $1" >>"${dir}/log"\n`);
    write(
      "docker",
      `echo "$*" >>"${dir}/log"
here() { grep -qxF "$1" "${dir}/here"; }
fetch() {
  n=$(($(cat "${dir}/failures") - 1))
  if [ "$n" -ge 0 ]; then echo "$n" >"${dir}/failures"; echo "received unexpected HTTP status: 502 Bad Gateway" >&2; exit 1; fi
  echo "$1" >>"${dir}/here"
  echo "$1"
}
case "$1" in
  image) here "$3" || { echo "No such image" >&2; exit 1; } ;;
  pull) fetch "\${@: -1}" ;;
  run) for a; do case $a in *@sha256:*) here "$a" || fetch "$a" ;; esac; done; touch "${dir}/up" ;;
  ps) [ ! -e "${dir}/up" ] || echo c1 ;;
  inspect) case $3 in *port*) echo 20001 ;; *pass*) echo word ;; esac ;;
esac
`,
    );
    fs.writeFileSync(path.join(dir, "log"), "");
    fs.writeFileSync(path.join(dir, "here"), here.map((i) => `${i}\n`).join(""));
    fs.writeFileSync(path.join(dir, "failures"), `${failures}\n`);
    const { KELSO_CONTAINER_ENGINE, KELSO_PG_IMAGE, KELSO_PG_NETWORK, ...inherited } = process.env;
    const r = spawnSync(path.join(scripts, script), args, {
      env: { ...inherited, ...env, PATH: `${dir}:${process.env.PATH}` },
      encoding: "utf8",
    });
    const log = fs.readFileSync(path.join(dir, "log"), "utf8").trim().split("\n");
    const count = (what) => log.filter((l) => l.startsWith(what)).length;
    return { status: r.status, out: r.stdout, err: r.stderr, pulls: count("pull"), runs: count("run"), sleeps: log.filter((l) => l.startsWith("sleep")) };
  } finally {
    fs.rmSync(dir, { recursive: true });
  }
}

test("a registry that fails twice is asked again, each time later", () => {
  const r = run("pull-image.sh", [`one${digest}`, `two${digest}`], { failures: 2 });
  assert.equal(r.status, 0, r.err);
  assert.equal(r.pulls, 4); // three for the first image, one for the second
  assert.deepEqual(r.sleeps, ["sleep 5", "sleep 10"]);
  assert.equal(r.out, "");
});

test("an image that is here is not asked for", () => {
  const r = run("pull-image.sh", [`one${digest}`], { failures: 9, here: [`one${digest}`] });
  assert.equal(r.status, 0, r.err);
  assert.equal(r.pulls, 0);
});

test("a registry that never answers ends it after a minute, and the message says so", () => {
  const r = run("pull-image.sh", [`one${digest}`, `two${digest}`], { failures: 99 });
  assert.equal(r.status, 1);
  assert.equal(r.pulls, 5);
  assert.deepEqual(r.sleeps, ["sleep 5", "sleep 10", "sleep 15", "sleep 30"]);
  assert.match(r.err, /502 Bad Gateway\npull-image: the registry didn't give one@sha256:a+ in 5 tries/);
});

test("the test Postgres starts though the registry fails twice, and prints only its DSN", () => {
  const r = run("pg.sh", ["up"], { failures: 2 });
  assert.equal(r.status, 0, r.err);
  assert.equal(r.pulls, 3);
  assert.equal(r.runs, 1);
  assert.equal(r.out, "postgres://postgres:word@127.0.0.1:20001/kelso_test?sslmode=disable\n");
});

test("the test Postgres isn't started without its image, and nothing else is blamed", () => {
  const r = run("pg.sh", ["up"], { failures: 99 });
  assert.equal(r.status, 1);
  assert.equal(r.runs, 0);
  assert.match(r.err, /the registry didn't give docker\.io\/library\/postgres@sha256:/);
  assert.doesNotMatch(r.err, /did not become ready/);
});
