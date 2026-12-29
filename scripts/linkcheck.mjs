#!/usr/bin/env node
// Checks the relative links of Markdown files: every [text](target) and [label]: target that is not a URL must name
// a file or directory that exists, and a #fragment must name a heading of the target Markdown file (GitHub's anchor
// for it) or an explicit <a id="..."> / <a name="...">. Links inside code spans and fenced code are not links.
//
// Also fails on characters that display as nothing (Unicode's \p{Cf} and \p{DI}: zero-width, bidirectional and tag
// characters, variation selectors, a byte order mark, the soft hyphen) anywhere in the file, code included: a reviewer
// doesn't see them, but an agent that reads the file does. U+FE0F right after an emoji is allowed (it asks for color). Golden files, some of which contain them on purpose, are not .md files and so not read.
//
//   node scripts/linkcheck.mjs [file.md...]   the given files; with none, every tracked and untracked .md file
//
// make links runs it, the first step of make check's prelude (and so of make check-changed). Prints each broken
// link and each such character as file:line and exits 1 if any. Tests: scripts/linkcheck.test.mjs.
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import path from "node:path";

const root = execFileSync("git", ["rev-parse", "--show-toplevel"], { encoding: "utf8" }).trim();
process.chdir(root);

let files = process.argv.slice(2);
if (files.length === 0) {
  files = execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "*.md"], { encoding: "utf8" })
    .split("\0")
    .filter((f) => f && existsSync(f));
}

// The parts of a Markdown file that are prose: fenced code blocks blanked out (keeping line numbers), and code spans
// too, or with code, only their backticks.
function prose(text, code = false) {
  const lines = text.split("\n");
  let fence = null;
  return lines.map((line) => {
    const m = /^\s*(`{3,}|~{3,})/.exec(line);
    if (fence) {
      if (m && m[1][0] === fence[0] && m[1].length >= fence.length) fence = null;
      return "";
    }
    if (m) {
      fence = m[1];
      return "";
    }
    return line.replace(/(`+)([\s\S]*?)\1/g, code ? "$2" : "");
  });
}

// GitHub's heading anchors: lower case, punctuation other than - and _ dropped, spaces to -, -n for repeats.
const anchorCache = new Map();
function anchors(file) {
  if (anchorCache.has(file)) return anchorCache.get(file);
  const set = new Set();
  const seen = new Map();
  for (const line of prose(readFileSync(file, "utf8"), true)) {
    const h = /^\s{0,3}#{1,6}\s+(.*?)\s*#*\s*$/.exec(line);
    if (h) {
      const text = h[1]
        .replace(/!?\[([^\]]*)\]\([^)]*\)/g, "$1")
        .replace(/<[^>]+>/g, "")
        .replace(/[*~]/g, "");
      const slug = text
        .toLowerCase()
        .replace(/[^\p{L}\p{N}\s_-]/gu, "")
        .replace(/\s/g, "-");
      const n = seen.get(slug) ?? 0;
      seen.set(slug, n + 1);
      set.add(n === 0 ? slug : `${slug}-${n}`);
    }
    for (const a of line.matchAll(/<a\s+(?:id|name)="([^"]+)"/g)) set.add(a[1]);
  }
  anchorCache.set(file, set);
  return set;
}

const broken = [];
const hidden = [];
for (const file of files) {
  if (!file.endsWith(".md")) continue;
  const text = readFileSync(file, "utf8");
  text.split("\n").forEach((line, i) => {
    for (const [c] of line.matchAll(/(?!(?<=\p{Emoji})\uFE0F)[\p{Cf}\p{DI}]/gu)) {
      hidden.push(`${file}:${i + 1}: U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}`);
    }
  });
  prose(text).forEach((line, i) => {
    const targets = [];
    for (const m of line.matchAll(/\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/g)) targets.push(m[1]);
    const ref = /^\s{0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+.*)?$/.exec(line);
    if (ref) targets.push(ref[1]);
    for (const t of targets) {
      if (/^[a-z][a-z0-9+.-]*:/i.test(t) || t.startsWith("//")) continue; // a URL: http:, mailto:, ...
      const [p, frag] = t.split("#", 2);
      let target = file;
      if (p) {
        let dec;
        try {
          dec = decodeURIComponent(p);
        } catch {
          dec = p;
        }
        target = dec.startsWith("/") ? path.join(root, dec) : path.join(path.dirname(file), dec);
        if (!existsSync(target)) {
          broken.push(`${file}:${i + 1}: ${t}: no such file`);
          continue;
        }
      }
      if (frag && target.endsWith(".md") && statSync(target).isFile() && !anchors(target).has(decodeURIComponent(frag).toLowerCase())) {
        broken.push(`${file}:${i + 1}: ${t}: no heading #${frag} in ${path.relative(root, target) || file}`);
      }
    }
  });
}

if (broken.length > 0) {
  console.log(`broken links in Markdown (${broken.length}):`);
  for (const b of broken) console.log(`  ${b}`);
}
if (hidden.length > 0) {
  console.log(`invisible characters in Markdown (${hidden.length}); remove them:`);
  for (const h of hidden) console.log(`  ${h}`);
}
if (broken.length + hidden.length > 0) process.exit(1);
console.log(`links OK in ${files.length} Markdown file(s)`);
