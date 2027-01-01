import type { Schemas } from "@kelso/sdk-ts";
import type { Lang } from "./permissions";

// Helpers for the Policy screen (07 Policy model, 22 Screens): a line diff between two versions' sources, the rules
// of a version grouped by where they apply, the lint fixes an editor applies, and whether a connection's explicit op
// is named by any rule yet.

export type DiffLine = { kind: "same" | "add" | "del"; text: string };

/** Above this many cells the middle of a diff is shown as removed-then-added instead of aligned line by line. */
const maxCells = 4_000_000;

/**
 * lineDiff is the line diff from a to b: the common head and tail, then the longest common subsequence of the rest.
 * A very large changed middle (over maxCells line pairs) isn't aligned: its old lines are shown removed, then its
 * new lines added, which is still a correct diff, only a longer one.
 */
export function lineDiff(a: string, b: string): DiffLine[] {
  const x = splitLines(a);
  const y = splitLines(b);
  let head = 0;
  while (head < x.length && head < y.length && x[head] === y[head]) head++;
  let tail = 0;
  while (tail < x.length - head && tail < y.length - head && x[x.length - 1 - tail] === y[y.length - 1 - tail]) tail++;
  const xm = x.slice(head, x.length - tail);
  const ym = y.slice(head, y.length - tail);
  const out: DiffLine[] = x.slice(0, head).map((text) => ({ kind: "same", text }));
  if (xm.length * ym.length > maxCells) {
    out.push(...xm.map((text): DiffLine => ({ kind: "del", text })), ...ym.map((text): DiffLine => ({ kind: "add", text })));
  } else {
    out.push(...lcsDiff(xm, ym));
  }
  out.push(...x.slice(x.length - tail).map((text): DiffLine => ({ kind: "same", text })));
  return out;
}

function splitLines(s: string): string[] {
  if (s === "") return [];
  const l = s.split(/\r?\n/);
  if (l[l.length - 1] === "") l.pop();
  return l;
}

function lcsDiff(x: string[], y: string[]): DiffLine[] {
  const n = x.length;
  const m = y.length;
  // len[i][j] is the LCS length of x[i:] and y[j:], in one flat array.
  const len = new Uint32Array((n + 1) * (m + 1));
  const at = (i: number, j: number) => i * (m + 1) + j;
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      len[at(i, j)] = x[i] === y[j] ? len[at(i + 1, j + 1)]! + 1 : Math.max(len[at(i + 1, j)]!, len[at(i, j + 1)]!);
    }
  }
  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (x[i] === y[j]) {
      out.push({ kind: "same", text: x[i]! });
      i++;
      j++;
    } else if (len[at(i + 1, j)]! >= len[at(i, j + 1)]!) {
      out.push({ kind: "del", text: x[i++]! });
    } else {
      out.push({ kind: "add", text: y[j++]! });
    }
  }
  while (i < n) out.push({ kind: "del", text: x[i++]! });
  while (j < m) out.push({ kind: "add", text: y[j++]! });
  return out;
}

/** diffStat counts the added and removed lines of a diff. */
export function diffStat(d: DiffLine[]): { added: number; removed: number } {
  let added = 0;
  let removed = 0;
  for (const l of d) {
    if (l.kind === "add") added++;
    else if (l.kind === "del") removed++;
  }
  return { added, removed };
}

/** A rule as the gateway returns it in a version's document (the normalized policy, as JSON). */
export interface DocRule {
  id: string;
  outcome: string;
  reason?: string;
  when?: string;
  match: Record<string, unknown>;
}

/** RuleGroup is where a set of rules applies: the whole workspace, or one connection (with its permission shortcut). */
export interface RuleGroup {
  /** undefined for the workspace's rules. */
  connection?: string;
  /** The connection's permission shortcut (permissions.services.<label>.shortcut), "custom" for settings of its own
   * that match none, undefined when it follows the workspace's settings. */
  shortcut?: string;
  rules: DocRule[];
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

function rulesOf(v: unknown): DocRule[] {
  if (!Array.isArray(v)) return [];
  return v.filter(isObject).map((r) => ({
    id: typeof r["id"] === "string" ? r["id"] : "",
    outcome: typeof r["outcome"] === "string" ? r["outcome"] : "",
    ...(typeof r["reason"] === "string" && r["reason"] ? { reason: r["reason"] } : {}),
    ...(typeof r["when"] === "string" && r["when"] ? { when: r["when"] } : {}),
    match: isObject(r["match"]) ? r["match"] : {},
  }));
}

/**
 * ruleGroups lists a version's rules by where they apply: the workspace's first (they apply on every connection), then
 * each connection by label with its permission shortcut, also those with no rules of their own (the permission
 * settings decide there).
 */
export function ruleGroups(doc: Schemas["JSONObject"] | undefined): RuleGroup[] {
  if (!doc) return [];
  const out: RuleGroup[] = [{ rules: rulesOf(doc["rules"]) }];
  const conns = doc["connections"];
  const perms = doc["permissions"];
  const services = isObject(perms) && isObject(perms["services"]) ? perms["services"] : {};
  if (isObject(conns)) {
    for (const label of Object.keys(conns).sort()) {
      const c = conns[label];
      if (!isObject(c)) continue;
      const svc = services[label];
      const shortcut = isObject(svc) ? (typeof svc["shortcut"] === "string" && svc["shortcut"] ? svc["shortcut"] : Object.keys(svc).length ? "custom" : "") : typeof c["shortcut"] === "string" ? c["shortcut"] : "";
      out.push({ connection: label, ...(shortcut ? { shortcut } : {}), rules: rulesOf(c["rules"]) });
    }
  }
  return out;
}

/** DocLock is one lock of a version's masking section (10 Item classes): what never reaches agents from a connection. */
export interface DocLock {
  connection: string;
  scope: Record<string, string>;
  neverPass: string[];
}

/** neverPassText names a lock's never-pass classes in plain words. */
export const neverPassText: Record<string, string> = { auth_mail: "sign-in mail", auth_link: "sign-in links", otp: "one-time codes" };

/** docLocks lists a version's locks (masking.locks), in the document's order. */
export function docLocks(doc: Schemas["JSONObject"] | undefined): DocLock[] {
  const m = doc?.["masking"];
  const locks = isObject(m) ? m["locks"] : undefined;
  if (!Array.isArray(locks)) return [];
  return locks.filter(isObject).map((l) => ({
    connection: typeof l["connection"] === "string" ? l["connection"] : "",
    scope: isObject(l["scope"]) ? Object.fromEntries(Object.entries(l["scope"]).filter((e): e is [string, string] => typeof e[1] === "string")) : {},
    neverPass: Array.isArray(l["never_pass"]) ? l["never_pass"].filter((c): c is string => typeof c === "string") : [],
  }));
}

/** lockText is a lock in one line: "sign-in links, sign-in mail and one-time codes that kelso recognises are held back (mailbox: every mailbox)". */
export function lockText(l: DocLock): string {
  const words = l.neverPass.map((c) => neverPassText[c] ?? c);
  const what = words.length > 1 ? `${words.slice(0, -1).join(", ")} and ${words[words.length - 1]}` : (words[0] ?? "nothing");
  const scope = Object.entries(l.scope).map(([k, v]) => `${k}: ${v === "*" ? `every ${k}` : v}`);
  return `${what} that kelso recognises are held back${scope.length ? ` (${scope.join(", ")})` : ""}`;
}

/** matchText is a rule's match as one short line: "op.id: [a, b] · principal.app: [app_x]". */
export function matchText(m: Record<string, unknown>): string {
  const parts: string[] = [];
  const walk = (prefix: string, v: unknown) => {
    if (isObject(v)) {
      for (const k of Object.keys(v)) walk(prefix ? `${prefix}.${k}` : k, v[k]);
    } else if (Array.isArray(v)) {
      parts.push(`${prefix}: [${v.map((x) => (typeof x === "string" || typeof x === "number" ? String(x) : JSON.stringify(x))).join(", ")}]`);
    } else if (v !== undefined && v !== null && v !== false) {
      parts.push(`${prefix}: ${typeof v === "string" || typeof v === "number" || typeof v === "boolean" ? String(v) : JSON.stringify(v)}`);
    }
  };
  walk("", m);
  return parts.length ? parts.join(" · ") : "every call";
}

type Coverage = Schemas["PolicyCoverage"]["items"][number];

/** What a coverage status means on a connection's page, from the engine's own matchers (policyCoverage). */
export const coverageText: Record<Coverage["status"], { label: string; detail: string; tone: "secondary" | "outline" | "warning" | "destructive" }> = {
  needs_rule: { label: "needs a rule", detail: "no rule allows or asks for it and defaults.unmatched refuses it, so every call is refused", tone: "outline" },
  conditional: { label: "some calls", detail: "some calls may be allowed or asked for and others refused, by who calls, the input or a condition", tone: "warning" },
  covered: { label: "allowed or asked", detail: "every call is allowed or asked for", tone: "secondary" },
  refused: { label: "refused", detail: "a deny rule, or a check outside the rules, refuses every call", tone: "destructive" },
};

/** What decides per call, for each kind of condition a rule adds (RuleCoverage.conditions). */
export const conditionText: Record<string, string> = {
  principal: "who calls",
  session: "what the session read",
  targets: "the targets",
  args: "the input",
  files: "the file",
  when: "a condition",
};

/** coverageTextOf is coverageText in a language. */
export function coverageTextOf(lang: Lang): typeof coverageText {
  return coverageTexts[lang];
}

const coverageTexts: Record<Lang, typeof coverageText> = { en: coverageText };

/** The words around a coverage item's rules, one entry per locale. */
const rulesText: Record<Lang, { conditions: Record<string, string>; preset: string; when: (conds: string[]) => string }> = {
  en: { conditions: conditionText, preset: " (permission settings)", when: (conds) => `, when ${conds.join(" and ")} fits` },
};

/** coverageRules is the deciding rules of a coverage item as one line: the admin's own first, the permission
 * settings' marked. */
export function coverageRules(c: Coverage, lang: Lang = "en"): string {
  const w = rulesText[lang];
  return c.rules.map((r) => `${r.id}${r.preset ? w.preset : ""}: ${r.outcome}${r.conditions?.length ? w.when(r.conditions.map((x) => w.conditions[x] ?? x)) : ""}`).join("; ");
}

/**
 * conditionProbe is the smallest document that checks a condition: one rule with it, of the outcome it would have
 * (allow and restrictive rules compile apart), scoped to an op when one is given, so the gateway type-checks args
 * against the op's input. Its gateway test (cel_reference_test.go) compiles the reference's examples the same way.
 */
export function conditionProbe(expr: string, outcome: "allow" | "ask" | "deny", op?: string): string {
  const scope = op ? `, op: { id: [${JSON.stringify(op)}] }` : "";
  return `version: 1\nrules:\n  - id: condition\n    match: { tier: [op]${scope} }\n    outcome: ${outcome}\n    when: ${JSON.stringify(expr)}\n`;
}

/**
 * applyFix applies a lint finding's fix to the source: the value's own token, at the finding's line and column (the
 * gateway places a fix on the list item it is about), becomes the replacement, keeping its quotes. null when that
 * token isn't the value any more (the source changed since the check, or the finding has no position), so the
 * editor never rewrites a rule id or another matcher that happens to hold the same text.
 */
export function applyFix(source: string, f: Pick<Schemas["PolicyLint"], "line" | "column" | "fix">): string | null {
  if (!f.fix || !f.line || !f.column || f.line < 1 || f.column < 1 || f.fix.value === "") return null;
  const lines = source.split("\n");
  const l = lines[f.line - 1];
  if (l === undefined) return null;
  // The gateway counts columns in characters; a string index counts UTF-16 units.
  const chars = Array.from(l);
  if (f.column > chars.length) return null;
  const at = chars.slice(0, f.column - 1).join("").length;
  const { value, replacement } = f.fix;
  const rest = l.slice(at);
  for (const q of ['"', "'"]) {
    if (rest.startsWith(q + value + q)) {
      lines[f.line - 1] = l.slice(0, at) + q + replacement + q + rest.slice(value.length + 2);
      return lines.join("\n");
    }
  }
  // A plain scalar ends at a flow indicator, a comment or the end of the line.
  if (rest.startsWith(value) && /^(\s*$|\s*[,\]}]|\s+#)/.test(rest.slice(value.length))) {
    lines[f.line - 1] = l.slice(0, at) + replacement + rest.slice(value.length);
    return lines.join("\n");
  }
  return null;
}

/** problemsByLine groups a check's problems and lint findings by source line (0: no line known). */
export function problemsByLine(c: Schemas["PolicyCheck"] | undefined): Map<number, string[]> {
  const out = new Map<number, string[]>();
  const add = (line: number | undefined, msg: string) => {
    const k = line && line > 0 ? line : 0;
    out.set(k, [...(out.get(k) ?? []), msg]);
  };
  if (c?.error) add(c.error.line, c.error.message);
  for (const l of c?.lint ?? []) add(l.line, l.message);
  return out;
}

/** The structured rules the form writes (draftPolicyRule), as the admin reads them. trust_shared is no rule: a refused
 * version offers it. */
export const draftKinds: { kind: Exclude<Schemas["PolicyRuleDraft"]["kind"], "trust_shared">; title: string; detail: string }[] = [
  { kind: "allow_op", title: "Allow one explicit op", detail: "Allows exactly this op on this connection, also where its category alone doesn't. The settings' asks and refusals still apply. A search returns results from everything the account can read, also when your other rules allow only some repositories." },
  { kind: "read_only", title: "Read-only", detail: "Refuses every write on this connection, whatever the permission settings allow." },
  { kind: "ask_writes", title: "Ask for writes", detail: "Every write on this connection waits for an approval." },
];

/** The what-if caller of the Explain card: empty fields keep the signed-in admin's own attributes. */
export interface WhatIf {
  kind: "" | "workspace" | NonNullable<Schemas["ExplainPrincipal"]["kind"]>; // workspace: an agent of the workspace
  level: "" | Schemas["Level"];
  app: string;
}

/** explainPrincipal turns the card's what-if into the request's principal; undefined explains as the admin. */
export function explainPrincipal(w: WhatIf): Schemas["ExplainPrincipal"] | undefined {
  const level = w.level ? { level: w.level } : {};
  if (w.kind === "workspace") return { of: "workspace", ...level };
  const p: Schemas["ExplainPrincipal"] = { ...(w.kind ? { kind: w.kind } : {}), ...level, ...(w.app ? { app: w.app } : {}) };
  return Object.keys(p).length ? p : undefined;
}

/** parseInput reads the Explain card's input: empty is no input, otherwise a JSON object or an error to show. */
export function parseInput(text: string): { input?: Record<string, unknown>; error?: string } {
  if (text.trim() === "") return {};
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch (e) {
    return { error: `Not JSON: ${(e as Error).message}` };
  }
  if (v === null || typeof v !== "object" || Array.isArray(v)) return { error: "The input is a JSON object, e.g. {\"repo\": \"acme/web\"}." };
  return { input: v as Record<string, unknown> };
}

/** isConditionError: a check's first problem is in a rule's condition (its path ends in .when). */
export const isConditionError = (path: string | undefined) => !!path && /(^|\.)when$/.test(path);

/** conditionMessage is a condition probe's error as the admin wrote it: the probe's own path and line dropped. */
export function conditionMessage(e: Schemas["PolicyProblem"] | undefined): string {
  return (e?.message ?? "invalid").replace(/^rules\[0\]\.when:\s*/, "");
}
