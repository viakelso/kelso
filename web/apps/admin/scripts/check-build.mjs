// Checks the production build against the strict CSP and Trusted Types (22 Security requirements). Run after
// `vite build`; any finding fails `pnpm check` and so `make check`.
//   index.html: the CSP meta tag equals security-headers.json; no inline script, inline style or event handler;
//               every script and stylesheet carries a Subresource Integrity hash that matches the file.
//   bundles:    no eval or new Function, no runtime <style>/<script> creation, no constructed stylesheets, no mock code.
//   sources:    no raw-HTML API (dangerouslySetInnerHTML, innerHTML and the like) and no runtime style creation in
//               any web package (React's own bundled code mentions innerHTML; our code must not).
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const root = new URL("..", import.meta.url).pathname;
const dist = join(root, "dist");
const headers = JSON.parse(readFileSync(join(root, "security-headers.json"), "utf8"));
const csp = headers["Content-Security-Policy"];
const errors = [];

const html = readFileSync(join(dist, "index.html"), "utf8");
const meta = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]*)"/);
// The meta tag repeats the header policy minus the header-only directives (vite.config.ts metaCSP).
const metaWant = csp.split(";").map((d) => d.trim()).filter((d) => d && !/^(frame-ancestors|report-uri|sandbox)\b/.test(d)).join("; ");
if (!meta || meta[1].replaceAll("&#39;", "'") !== metaWant) errors.push("index.html: CSP meta tag missing or different from security-headers.json");
for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)) {
  if (!/\bsrc=/.test(m[1]) || m[2].trim() !== "") errors.push("index.html: inline <script>");
}
if (/<style\b/i.test(html)) errors.push("index.html: inline <style>");
if (/\sstyle=/i.test(html)) errors.push("index.html: style attribute");
if (/\son[a-z]+=/i.test(html)) errors.push("index.html: inline event handler");
for (const p of ["default-src 'none'", "script-src 'self'", "style-src 'self'", "require-trusted-types-for 'script'", "trusted-types kelso", "frame-ancestors 'none'", "base-uri 'none'", "object-src 'none'"]) {
  if (!csp.includes(p)) errors.push(`CSP lacks ${p}`);
}
if (/unsafe-(inline|eval|hashes)|\*|strict-dynamic|data:\s*;?\s*$|script-src[^;]*data:/.test(csp)) errors.push("CSP allows unsafe-*, a wildcard, strict-dynamic or data: scripts");

// Subresource Integrity on everything index.html loads.
let loaded = 0;
for (const m of html.matchAll(/<(script|link)\b([^>]*)>/g)) {
  const attrs = m[2];
  const ref = attrs.match(/\b(?:src|href)="\/([^"]+)"/);
  if (!ref) continue;
  if (m[1] === "link" && !/\brel="(stylesheet|modulepreload)"/.test(attrs)) continue;
  loaded++;
  const integ = attrs.match(/\bintegrity="sha384-([^"]+)"/);
  if (!integ) {
    errors.push(`index.html: ${ref[1]} has no integrity hash`);
    continue;
  }
  const want = createHash("sha384").update(readFileSync(join(dist, ref[1]))).digest("base64");
  if (integ[1] !== want) errors.push(`index.html: integrity of ${ref[1]} does not match the file`);
}
if (!loaded) errors.push("index.html: loads no script");

const walk = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)]));
// The react-dom chunk holds React's resource hoisting (createElement("style"/"script") for <style precedence> and
// <script async>). It runs only for those JSX elements, which eslint.shared.js bans, and the e2e tests enforce the CSP.
const vendor = /[\\/]react-dom-[\w-]+\.js$/;
let vendorSeen = false;
for (const f of walk(dist).filter((f) => f.endsWith(".js"))) {
  const js = readFileSync(f, "utf8");
  if (vendor.test(f)) vendorSeen = true;
  if (/(?<![\w$.])eval\s*\(/.test(js)) errors.push(`${f}: eval(`);
  if (/new\s+Function\s*\(|(?<![\w$.])Function\s*\(\s*["'`]/.test(js)) errors.push(`${f}: Function constructor`);
  if (!vendor.test(f) && /createElement\(\s*["'`](style|script|iframe)["'`]/i.test(js)) errors.push(`${f}: creates a <style>, <script> or <iframe> element at runtime`);
  if (/adoptedStyleSheets|new\s+CSSStyleSheet|\.insertRule\(/.test(js)) errors.push(`${f}: constructs or edits stylesheets at runtime`);
  if (/ENR-MOCK-CODE|__mock\/|kelso-mock/.test(js)) errors.push(`${f}: contains mock API code`);
}

if (!vendorSeen) errors.push("dist: no react-dom chunk; the vendor exemption no longer matches vite.config.ts");

const banned = [
  [/dangerouslySetInnerHTML/, "dangerouslySetInnerHTML"],
  [/\.(innerHTML|outerHTML|srcdoc)\s*=(?!=)/, "innerHTML assignment"],
  [/insertAdjacentHTML|createContextualFragment|setHTMLUnsafe|parseHTMLUnsafe/, "raw HTML parsing"],
  [/document\.write/, "document.write"],
  [/createElement\(\s*["'`](style|script|iframe)["'`]/i, "runtime <style>/<script>/<iframe>"],
  [/adoptedStyleSheets|new\s+CSSStyleSheet|\.insertRule\(/, "runtime stylesheets"],
  [/(?<![\w$.])eval\s*\(|new\s+Function\s*\(/, "eval or new Function"],
];
const web = join(root, "..", "..");
const sources = [join(root, "src"), join(web, "packages", "ui", "src"), join(web, "packages", "sdk-ts", "src")];
for (const dir of sources) {
  for (const f of walk(dir).filter((f) => /\.(ts|tsx|js|mjs)$/.test(f) && !f.includes("/gen/") && !/\.test\.tsx?$/.test(f))) {
    const text = readFileSync(f, "utf8").replace(/\/\/[^\n]*|\/\*[\s\S]*?\*\//g, "");
    for (const [re, what] of banned) if (re.test(text)) errors.push(`${f}: ${what}`);
  }
}

if (errors.length) {
  console.error(errors.join("\n"));
  process.exit(1);
}
console.log(`check-build: CSP, Trusted Types and SRI checks passed (${loaded} files with integrity, ${sources.length} source trees scanned)`);
