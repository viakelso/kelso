// Fails if a tracked file is a build artefact: larger than 2 MiB, or a compiled binary (an ELF, Mach-O or PE header),
// whatever its mode. It checks what git would commit (the index), not the working tree. Built binaries belong in
// dist/ (make dist), never in git (.gitignore lists the usual places).
//
// Also fails if a tracked file is one the repository's .gitignore files ignore (added with git add -f): build output,
// or an agent's local settings and notes. Only .gitignore counts, not a contributor's own ignore files, so the result
// is the same on every machine.
//
// One git cat-file reads every blob: a process per file took minutes on a busy CI runner.
import { spawnSync } from "node:child_process";

const limit = 2 * 1024 * 1024;
const magics = ["7f454c46", "feedface", "feedfacf", "cefaedfe", "cffaedfe", "cafebabe", "4d5a"];

function git(args, input) {
  const r = spawnSync("git", args, { input, maxBuffer: Infinity });
  if (r.error) throw r.error;
  if (r.status !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr.toString().trim()}`);
  return r.stdout;
}

// "mode object stage<TAB>path", NUL-separated, so any byte in a path is fine. A gitlink (160000) has no blob here.
const files = git(["ls-files", "-s", "-z", "--full-name", ":/"])
  .toString()
  .split("\0")
  .filter(Boolean)
  .map((entry) => {
    const tab = entry.indexOf("\t");
    const [mode, oid] = entry.slice(0, tab).split(" ");
    return { mode, oid, path: JSON.stringify(entry.slice(tab + 1)).slice(1, -1) };
  })
  .filter((f) => f.mode !== "160000");

const bad = [];
const oids = files.map((f) => `${f.oid}\n`).join("");
const sizes = git(["cat-file", "--batch-check=%(objectsize)"], oids).toString().split("\n");
files.forEach((f, i) => {
  f.size = Number(sizes[i]);
  if (!Number.isInteger(f.size)) throw new Error(`${f.path}: ${sizes[i]}`);
  if (f.size > limit) bad.push(`${f.path} (${f.size} bytes)`);
});

// The first bytes of every blob, whatever .gitattributes says about text or diff (git's own binary detection follows
// those attributes). The output is "<oid> blob <size>\n<content>\n" per object. A file over the limit has failed.
const small = files.filter((f) => f.size <= limit);
const blobs = git(["cat-file", "--batch"], small.map((f) => `${f.oid}\n`).join(""));
let at = 0;
for (const f of small) {
  const start = blobs.indexOf(10, at) + 1;
  if (blobs.toString("latin1", at, start) !== `${f.oid} blob ${f.size}\n`) throw new Error(`${f.path}: unexpected git cat-file output`);
  const head = blobs.toString("hex", start, start + Math.min(4, f.size));
  if (magics.some((m) => head.startsWith(m))) bad.push(`${f.path} (compiled binary)`);
  at = start + f.size + 1;
}

if (bad.length > 0) {
  console.error(`nobinaries: build output is tracked; remove it from git (and from history if not yet pushed):\n  ${bad.join("\n  ")}`);
}
const ignored = git(["ls-files", "-ci", "--exclude-per-directory=.gitignore", "--full-name", ":/"]).toString().trim();
if (ignored) {
  console.error(`nobinaries: tracked, but .gitignore ignores it; remove it from git (git rm --cached) or change .gitignore:\n${ignored}`);
}
if (bad.length > 0 || ignored) process.exit(1);
