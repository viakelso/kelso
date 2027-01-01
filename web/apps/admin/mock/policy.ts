// The mock gateway's policy part (07 Policy model): stored versions with one active, create, activate (If-Match on
// the active ETag, a step-up exactly when the version widens the active one), check with lint findings, the
// structured rule drafts and the policy test. It is not the gateway's policy engine: it reads only the YAML shapes
// its own seed and drafts write (flow-style matches, one key per line otherwise), which is all the screens and the
// end-to-end tests send. The gateway's own behaviour is tested in gateway/internal/policy.

import type { Schemas } from "@kelso/sdk-ts";

import { boardApp, type Ctx, type Route, type StepUpWorld, stepUpCheck } from "./apps";
import { githubID, gmailID, slackID } from "./ids";
import { MockError } from "./verify";

type S = Schemas;

const iso = (ms: number) => new Date(ms).toISOString();
const hashOf = (n: number) => `h${String(n).padStart(42, "0")}`;

interface MockRule {
  id: string;
  outcome: string;
  reason?: string;
  when?: string;
  match: Record<string, unknown>;
  line: number;
}

/** The seeded documents: version 2 is active, version 3 adds a rule that allows an explicit op (so it widens). */
const v1 = `version: 1
defaults:
  unmatched: deny
connections:
  ${githubID}:
    shortcut: read-only
  ${slackID}:
    shortcut: read-only
  ${gmailID}:
    shortcut: read-only
`;
const v2 = `version: 1
defaults:
  unmatched: deny
rules:
  - id: no-raw-http
    match: { tier: [http] }
    outcome: deny
    reason: raw HTTP is off
connections:
  ${githubID}:
    shortcut: approve-writes
    rules:
      - id: board-labels
        match: { op: { id: [github.issue.label.add] }, principal: { app: [${boardApp}] } }
        outcome: allow
  ${slackID}:
    shortcut: read-only
  ${gmailID}:
    shortcut: read-only
masking:
  locks:
    - { connection: ${gmailID}, scope: { mailbox: "*" }, never_pass: [auth_link, auth_mail, otp] }
`;
const v3 = v2.replace(
  "        outcome: allow\n",
  "        outcome: allow\n      - id: allow-github.search.issues\n        match: { tier: [op], op: { id: [github.search.issues] } }\n        outcome: allow\n",
);

const list = (s: string | undefined) =>
  (s ?? "")
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);

/** matchOf reads a flow-style match: tier, op.id, op.kind, principal.app and principal.kind. */
function matchOf(flow: string): Record<string, unknown> {
  const m: Record<string, unknown> = {};
  const tier = /tier: \[([^\]]*)\]/.exec(flow);
  if (tier) m["tier"] = list(tier[1]);
  const op = /op: \{([^}]*)\}/.exec(flow);
  if (op) {
    const o: Record<string, string[]> = {};
    const id = /id: \[([^\]]*)\]/.exec(op[1]!);
    const kind = /kind: \[([^\]]*)\]/.exec(op[1]!);
    if (id) o["id"] = list(id[1]);
    if (kind) o["kind"] = list(kind[1]);
    m["op"] = o;
  }
  const pr = /principal: \{([^}]*)\}/.exec(flow);
  if (pr) {
    const p: Record<string, string[]> = {};
    const app = /app: \[([^\]]*)\]/.exec(pr[1]!);
    const kind = /kind: \[([^\]]*)\]/.exec(pr[1]!);
    if (app) p["app"] = list(app[1]);
    if (kind) p["kind"] = list(kind[1]);
    m["principal"] = p;
  }
  return m;
}

/** The condition variables' roots and the functions a condition may call (the gateway's CEL environment). */
const celRoots = new Set(["workspace", "connection", "tier", "action", "op", "http", "graphql", "mcp", "args", "targets", "principal", "session", "now", "ctx", "true", "false", "null", "in", "has", "size", "glob", "matchesTarget", "ip", "cidr", "int", "string", "double", "duration", "timestamp"]);

/**
 * whenProblem is the mock's stand-in for compiling a condition: quotes and brackets balance, every identifier is a
 * variable or a function of the environment, and the result is a comparison or a boolean call, not a bare string.
 * The gateway compiles it with CEL (its cel_reference_test checks the web's reference against the real environment).
 */
function whenProblem(raw: string): string | undefined {
  let expr = raw.trim();
  if (/^".*"$/.test(expr)) {
    try {
      expr = JSON.parse(expr) as string;
    } catch {
      return "invalid YAML: a bad string";
    }
  }
  const bare = expr.replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/g, '""');
  if (/["']/.test(bare.replace(/""/g, ""))) return "does not compile: Syntax error: an unterminated string";
  let depth = 0;
  for (const ch of bare) {
    depth += ch === "(" || ch === "[" ? 1 : ch === ")" || ch === "]" ? -1 : 0;
    if (depth < 0) return "does not compile: Syntax error: mismatched input";
  }
  if (depth !== 0) return "does not compile: Syntax error: missing a closing bracket";
  if (/(==|!=|<=|>=|<|>|&&|\|\||!|\+|-|\*|\/|\bin|,)\s*$/.test(bare) || bare.trim() === "") return "does not compile: Syntax error: mismatched input '<EOF>'";
  for (const m of bare.matchAll(/(?<![.\w])([A-Za-z_]\w*)/g)) {
    if (!celRoots.has(m[1]!)) return `does not compile: undeclared reference to '${m[1]}'`;
  }
  if (/^\s*""\s*$/.test(bare) || /^\s*\d+\s*$/.test(bare)) return "does not compile: a condition must be a bool";
  return undefined;
}

interface Parsed {
  workspace: MockRule[];
  connections: Map<string, { preset: string; rules: MockRule[]; line: number }>;
  locks: { connection: string; scope: Record<string, string>; never_pass: string[] }[];
}

/** parse reads a mock document, or throws the first problem as the gateway's check reports it. */
function parse(src: string): Parsed {
  const lines = src.split("\n");
  const fail = (line: number, path: string, message: string): never => {
    throw Object.assign(new Error(message), { problem: { path, line, message } satisfies S["PolicyProblem"] });
  };
  if (!/^version: 1\s*$/.test(lines[0] ?? "")) fail(1, "version", "must be 1");
  const out: Parsed = { workspace: [], connections: new Map(), locks: [] };
  let section: "top" | "rules" | "connections" | "masking" = "top";
  let label: string | undefined;
  let rule: MockRule | undefined;
  lines.forEach((l, i) => {
    const n = i + 1;
    if (l.includes("\t")) fail(n, "", "invalid YAML: tabs are not indentation");
    if (/^\S/.test(l)) {
      section = l.startsWith("rules:") ? "rules" : l.startsWith("connections:") ? "connections" : l.startsWith("masking:") ? "masking" : "top";
      label = undefined;
      rule = undefined;
      return;
    }
    // A lock, flow style: - { connection: ${gmailID}, scope: { mailbox: "*" }, never_pass: [otp] }
    const lock = /^\s+- \{ connection: ([^,\s]+), scope: \{ (\w+): "?([^"}]*)"? \}, never_pass: \[([^\]]*)\] \}\s*$/.exec(l);
    if (section === "masking" && lock) {
      out.locks.push({ connection: lock[1]!, scope: { [lock[2]!]: lock[3]!.trim() }, never_pass: list(lock[4]) });
      return;
    }
    if (section === "masking") return;
    const conn = /^ {2}([A-Za-z0-9._-]+):\s*$/.exec(l);
    if (section === "connections" && conn) {
      label = conn[1]!;
      out.connections.set(label, { preset: "", rules: [], line: n });
      rule = undefined;
      return;
    }
    const preset = /^ {4}shortcut: (\S+)/.exec(l);
    if (section === "connections" && label && preset) {
      out.connections.get(label)!.preset = preset[1]!;
      return;
    }
    const id = /^\s*- id: (\S+)/.exec(l);
    if (id) {
      rule = { id: id[1]!, outcome: "", match: {}, line: n };
      if (section === "rules") out.workspace.push(rule);
      else if (section === "connections" && label) out.connections.get(label)!.rules.push(rule);
      return;
    }
    const where = () => (section === "rules" ? `rules[${out.workspace.length - 1}]` : `connections.${label}.rules[${out.connections.get(label!)!.rules.length - 1}]`);
    const outcome = /^\s+outcome: (\S+)/.exec(l);
    if (rule && outcome) {
      if (!["allow", "ask", "deny"].includes(outcome[1]!)) fail(n, `${where()}.outcome`, "must be allow, ask or deny");
      rule.outcome = outcome[1]!;
    }
    const match = /^\s+match: (\{.*\})\s*$/.exec(l);
    if (rule && match) rule.match = matchOf(match[1]!);
    const reason = /^\s+reason: (.+)$/.exec(l);
    if (rule && reason) rule.reason = reason[1]!;
     const when = /^\s+when: (.+)$/.exec(l);
    if (rule && when) {
      const problem = whenProblem(when[1]!);
      if (problem) fail(n, `${where()}.when`, problem);
      rule.when = when[1]!;
    }
  });
  return out;
}

const ruleJSON = (r: MockRule) => ({ id: r.id, match: r.match, outcome: r.outcome, ...(r.reason ? { reason: r.reason } : {}), ...(r.when ? { when: r.when } : {}) });

function documentOf(p: Parsed): S["JSONObject"] {
  const connections: Record<string, unknown> = {};
  for (const [label, c] of p.connections) connections[label] = { ...(c.preset ? { shortcut: c.preset } : {}), ...(c.rules.length ? { rules: c.rules.map(ruleJSON) } : {}) };
  return {
    version: 1,
    defaults: { unmatched: "deny" },
    ...(p.workspace.length ? { rules: p.workspace.map(ruleJSON) } : {}),
    connections,
    ...(p.locks.length ? { masking: { locks: p.locks } } : {}),
  };
}

/** everyRule is each rule with where it applies (undefined: the workspace). */
const everyRule = (p: Parsed) => [...p.workspace.map((r) => ({ label: undefined as string | undefined, r })), ...[...p.connections].flatMap(([label, c]) => c.rules.map((r) => ({ label: label as string | undefined, r })))];

const key = (label: string | undefined, r: MockRule) => `${label ?? ""}/${r.id}/${r.outcome}/${JSON.stringify(r.match)}`;

/** wideningReasons: an allow or ask rule the active version doesn't have, as the gateway's conservative diff counts. */
function wideningReasons(active: Parsed, next: Parsed): string[] {
  const have = new Set(everyRule(active).map((x) => key(x.label, x.r)));
  return everyRule(next)
    .filter((x) => x.r.outcome !== "deny" && !have.has(key(x.label, x.r)))
    .map((x) => `${x.label ? `connection ${x.label}: ` : ""}rule ${x.r.id} (${x.r.outcome}) is new or less restrictive`);
}

/** lint finds principal.kind [app] and app names in principal.app, as the gateway's lint does (07 Lint). */
function lint(p: Parsed, apps: { id: string; name: string }[], src: string): S["PolicyLint"][] {
  const lines = src.split("\n");
  // The column of a list value on the match line, as the gateway places a fix on its token.
  const columnOf = (line: number, v: string) => {
    const m = new RegExp(`[\\[,]\\s*(${v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")})\\s*[,\\]]`).exec(lines[line - 1] ?? "");
    return m ? m.index + m[0].indexOf(v) + 1 : undefined;
  };
  const out: S["PolicyLint"][] = [];
  everyRule(p).forEach(({ label, r }) => {
    const base = label ? `connections.${label}.rules[${p.connections.get(label)!.rules.indexOf(r)}]` : `rules[${p.workspace.indexOf(r)}]`;
    const pr = r.match["principal"] as { app?: string[]; kind?: string[] } | undefined;
    if (pr?.kind?.includes("app")) {
      out.push({ code: "principal_kind_app", path: `${base}.match.principal.kind`, rule: r.id, line: r.line + 1, message: "no caller's kind is app: a consented app calls as its user (kind user, principal.app set); match principal.app instead" });
    }
    for (const v of pr?.app ?? []) {
      if (v.startsWith("app_")) continue;
      const named = apps.filter((a) => a.name === v);
      out.push({
        code: "principal_app_name",
        path: `${base}.match.principal.app`,
        rule: r.id,
        line: r.line + 1,
        ...(columnOf(r.line + 1, v) ? { column: columnOf(r.line + 1, v) } : {}),
        message: named.length === 1 ? "an app's name, not its id: principal.app matches ids only, so this never matches; use the app's id" : "not an app id: principal.app matches ids only, so this never matches",
        ...(named.length === 1 ? { fix: { value: v, replacement: named[0]!.id } } : {}),
      });
    }
  });
  return out;
}

/** trusted is what the document trusts for whole services on every connection. The mock reads one shape:
 * "  connectors: { google: { domains: [corp.example] } }" under trust. */
const trustLine = /^ {2}connectors: \{ (\w+): \{ (domains: \[[^\]]*\]) \} \}$/m;
const trusted = (src: string) => trustLine.exec(src);
/** sharedTrust is the form that draft kind trust_shared writes: the same for the shared connections only. */
const sharedTrust = (src: string) => /^ {2}connectors: \{ (\w+): \{ shared: \{ domains: /m.exec(src);

export class PolicyWorld {
  /** Other members' personal connections: a version that trusts more on them can't be activated. */
  others: () => { label: string; connector: string }[] = () => [];
  versions: S["PolicyVersion"][] = [];
  /** What the last checks and tests were asked about, for tests. */
  checked: string[] = [];

  seed(now: number, author: string) {
    const pv = (version: number, source: string, active: boolean): S["PolicyVersion"] => ({ version, hash: hashOf(version), author, created_at: iso(now - (4 - version) * 3600e3), active, widening: false, source, document: documentOf(parse(source)), lint: [] });
    this.versions = [pv(1, v1, false), pv(2, v2, true), pv(3, v3, false)];
    this.rewiden();
  }

  active(): S["PolicyVersion"] {
    return this.versions.find((v) => v.active)!;
  }

  /** rewiden sets widening on every version against the active one, as the gateway computes it on read. */
  rewiden() {
    const a = parse(this.active().source!);
    for (const v of this.versions) {
      const reasons = v.active ? [] : wideningReasons(a, parse(v.source!));
      const more = v.active || trusted(this.active().source!) ? null : trusted(v.source!);
      if (more) reasons.push(`trust.connectors.${more[1]}.domains adds an entry`);
      const shared = v.active || sharedTrust(this.active().source!) ? null : sharedTrust(v.source!);
      if (shared) reasons.push(`trust.connectors.${shared[1]}.shared.domains adds an entry`);
      const no = more ? this.others().filter((c) => c.connector === more[1]).map((c) => `personal connection ${c.connector}@${c.label}: trust.connectors.${more[1]}.domains adds an entry`) : [];
      if (no.length) v.personal_refusal = { reasons: no, trust_shared: true };
      else delete v.personal_refusal;
      v.widening = reasons.length > 0;
      if (reasons.length) v.widening_reasons = reasons;
      else delete v.widening_reasons;
    }
  }
}

export const policyETag = (v: S["PolicyVersion"]) => `"v${v.version}"`;

/** policyRoutes registers the policy routes; the step-up page's two reads (active, one version) are among them. */
/** A connection as coverage and explain read it: its label and its connector's ops. */
export interface MockConnection {
  id: string;
  label: string;
  ops: S["ConnectorOp"][];
}

const globMatch = (g: string, v: string) => new RegExp(`^${g.split("*").map((x) => x.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`).test(v);

const shortcutOutcomes: Record<string, Record<string, string>> = {
  "read-only": { read: "allow", write: "deny", outward: "deny", high_risk: "deny" },
  "approve-writes": { read: "allow", write: "ask", outward: "ask", high_risk: "ask" },
  "trusted-writes": { read: "allow", write: "allow", outward: "ask", high_risk: "ask" },
  "reviewer-assisted": { read: "allow", write: "ask", outward: "ask", high_risk: "ask" },
  "full-access": { read: "allow", write: "allow", outward: "allow", high_risk: "allow" },
};

/**
 * presetRule is the rule a connection's permission shortcut generates for an op (gateway/internal/policy
 * permissions.go): one per call, named after the op's strictest category, whose allow skips explicit ops.
 */
function presetRule(preset: string, op: S["ConnectorOp"]): { id: string; outcome: string } | undefined {
  const cats: string[] = op.categories?.length ? op.categories : [op.kind === "read" ? "read" : "write"];
  const cat = ["high_risk", "outward", "write", "read"].find((c) => cats.includes(c))!;
  const outcome = shortcutOutcomes[preset]?.[cat];
  if (!outcome || (outcome === "allow" && op.explicit)) return undefined;
  return { id: cat, outcome };
}

/** callMatches is the mock's call matchers: tier, op id globs and kind. */
function callMatches(m: Record<string, unknown>, op: S["ConnectorOp"]): boolean {
  const tier = m["tier"] as string[] | undefined;
  if (tier && !tier.includes("op")) return false;
  const o = m["op"] as { id?: string[]; kind?: string[] } | undefined;
  if (o?.id && !o.id.some((g) => globMatch(g, op.id))) return false;
  if (o?.kind && !o.kind.includes(op.kind)) return false;
  return true;
}

const restrictiveness: Record<string, number> = { allow: 0, ask: 1, deny: 2 };

export function policyRoutes(pw: PolicyWorld, sw: StepUpWorld, apps: () => { id: string; name: string }[], author: () => string, route: Route, connection: (idOrLabel: string) => MockConnection | undefined, all: () => { id: string; label: string; connector: string }[]) {
  // As the gateway: a person writes names, the stored source holds ids.
  const byID = (src: string) =>
    all().reduce((s, c) => {
      const name = `(?:${c.connector}@)?${c.label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`;
      return s.replace(new RegExp(`^( {2})${name}:$`, "gm"), `$1${c.id}:`).replace(new RegExp(`connection: ${name}(?=[ ,}])`, "g"), `connection: ${c.id}`);
    }, src);
  const B = <T>(c: Ctx) => (c.body ?? {}) as T;
  const parsed = (src: string) => {
    try {
      return parse(src);
    } catch (e) {
      const p = (e as { problem?: S["PolicyProblem"] }).problem;
      throw new MockError(400, "invalid_input", p ? `${p.path ? `${p.path}: ` : ""}${p.message} (line ${p.line})` : "invalid policy");
    }
  };
  // As the gateway: only a version's own GET says that it can't be activated.
  const listed = (v: S["PolicyVersion"]) => ({ ...withLint(v), personal_refusal: undefined });
  const withLint = (v: S["PolicyVersion"]): S["PolicyVersion"] => ({ ...v, lint: lint(parse(v.source!), apps(), v.source!) });

  route("GET", "/v1/admin/policies", {}, () => ({ items: [...pw.versions].reverse().map((v) => ({ ...listed(v), source: undefined, document: undefined })), complete: true }));
  route("GET", "/v1/admin/policies/active", {}, () => {
    const v = pw.active();
    return new Response(JSON.stringify(withLint(v)), { status: 200, headers: { "Content-Type": "application/json", ETag: policyETag(v) } });
  });
  route("GET", "/v1/admin/policies/{version}", {}, (c) => {
    const v = pw.versions.find((x) => String(x.version) === c.params.version);
    if (!v) throw new MockError(404, "not_found");
    pw.rewiden();
    return withLint(v);
  });
  route("POST", "/v1/admin/policies", { status: 201 }, (c) => {
    const source = byID(B<{ source: string }>(c).source ?? "");
    const p = parsed(source);
    const n = pw.versions.length + 1;
    const v: S["PolicyVersion"] = { version: n, hash: hashOf(n), author: author(), created_at: iso(Date.now()), active: false, widening: false, source, document: documentOf(p) };
    pw.versions.push(v);
    pw.rewiden();
    return listed(v);
  });
  route("POST", "/v1/admin/policies/check", {}, (c) => {
    const { source } = B<{ source: string }>(c);
    pw.checked.push(source);
    try {
      return { valid: true, lint: lint(parse(source ?? ""), apps(), source ?? "") } satisfies S["PolicyCheck"];
    } catch (e) {
      const p = (e as { problem?: S["PolicyProblem"] }).problem;
      if (!p) throw e;
      return { valid: false, error: p, lint: [] } satisfies S["PolicyCheck"];
    }
  });
  route("POST", "/v1/admin/policies/draft-rule", {}, (c) => {
    const d = B<S["PolicyRuleDraft"]>(c);
    const src = d.source ?? pw.active().source!;
    const p = parsed(src);
    if (d.kind === "trust_shared") {
      const source = src.replace(trustLine, "  connectors: { $1: { shared: { $2 } } }");
      const path = `trust.connectors.${trusted(src)?.[1] ?? ""}.shared`;
      return { source, rule: path, path, lint: [] } satisfies S["PolicyDraft"];
    }
    const conn = p.connections.get(d.connection ?? "");
    if (!conn) throw new MockError(400, "invalid_input", "connections: no entry for this connection; every connection gets one when it is created");
    if (d.app !== undefined && d.app !== "" && !/^app_[a-z0-9]+$/.test(d.app)) throw new MockError(400, "invalid_input", "app: an app id (app_...), never its name");
    if (d.kind === "allow_op" && (!d.op || d.op.includes("*"))) throw new MockError(400, "invalid_input", "op: one exact op id");
    const who = d.app ? `, principal: { app: [${d.app}] }` : "";
    const [base, match, outcome, reason] =
      d.kind === "allow_op"
        ? [`allow-${d.op}`, `{ tier: [op], op: { id: [${d.op}] }${who} }`, "allow", undefined]
        : d.kind === "read_only"
          ? ["read-only", `{ op: { kind: [write] }${who} }`, "deny", "read-only"]
          : ["ask-writes", `{ op: { kind: [write] }${who} }`, "ask", undefined];
    const taken = new Set(everyRule(p).map((x) => x.r.id));
    let id = d.app ? `${base}-${d.app}` : base;
    for (let i = 2; taken.has(id); i++) id = `${d.app ? `${base}-${d.app}` : base}-${i}`;
    const lines = src.replace(/\n$/, "").split("\n");
    const start = conn.line - 1;
    let end = start + 1;
    while (end < lines.length && (lines[end] === "" || /^ {3}/.test(lines[end]!))) end++;
    const hasRules = lines.slice(start, end).some((l) => /^ {4}rules:/.test(l));
    const add = [...(hasRules ? [] : ["    rules:"]), `      - id: ${id}`, `        match: ${match}`, `        outcome: ${outcome}`, ...(reason ? [`        reason: ${reason}`] : [])];
    lines.splice(end, 0, ...add);
    const source = lines.join("\n") + "\n";
    const line = end + (hasRules ? 1 : 2);
    return { source, rule: id, path: `connections.${d.connection}.rules[${conn.rules.length}]`, line, lint: lint(parse(source), apps(), source) } satisfies S["PolicyDraft"];
  });
  route("POST", "/v1/admin/policies/{version}/activate", {}, async (c) => {
    const v = pw.versions.find((x) => String(x.version) === c.params.version);
    if (!v) throw new MockError(404, "not_found");
    const ifm = c.req.headers.get("If-Match");
    if (!ifm) throw new MockError(428, "precondition_required", "If-Match");
    if (ifm !== policyETag(pw.active())) throw new MockError(412, "conflict", "the active policy changed");
    const stepped = await stepUpCheck(sw, c, "POST", "/v1/admin/policies/{version}/activate");
    if (v.personal_refusal) throw new MockError(403, "personal_connection", v.personal_refusal.reasons.join("; "));
    if (v.widening && !stepped) throw new MockError(401, "step_up_required");
    for (const x of pw.versions) x.active = x === v;
    pw.rewiden();
    return withLint(v);
  });
  route("POST", "/v1/admin/policies/coverage", {}, (c) => {
    const b = B<{ connection: string; source?: string; all?: boolean }>(c);
    const con = connection(b.connection);
    if (!con) throw new MockError(404, "not_found", "connection");
    const p = parsed(b.source ?? pw.active().source!);
    const entry = p.connections.get(con.id);
    const items = con.ops
      .filter((o) => b.all || o.explicit)
      .map((op) => {
        const rules: { id: string; outcome: "allow" | "ask" | "deny"; preset?: boolean; conditions?: ("principal" | "when")[] }[] = [];
        for (const { label, r } of everyRule(p)) {
          if (label !== undefined && label !== con.id) continue;
          if (!callMatches(r.match, op)) continue;
          rules.push({ id: label ? `connections.${label}.${r.id}` : r.id, outcome: r.outcome as "allow", ...(r.match["principal"] ? { conditions: ["principal" as const] } : {}) });
        }
        const pr = entry ? presetRule(entry.preset, op) : undefined;
        if (pr) rules.unshift({ id: `permissions.services.${con.id}.${pr.id}`, outcome: pr.outcome as "allow", preset: true });
        // As the gateway's Policy.Coverage: no entry refuses; the unconditional rules (or defaults.unmatched, deny in
        // the mock's documents) decide a call no conditional rule matches; conditional rules can change that.
        const always = rules.filter((r) => !r.conditions?.length);
        const sometimes = rules.filter((r) => r.conditions?.length);
        const order = { allow: 0, ask: 1, deny: 2 } as const;
        const base = always.length ? always.reduce<"allow" | "ask" | "deny">((o, r) => (order[r.outcome] > order[o] ? r.outcome : o), "allow") : "deny";
        if (!always.length) rules.push({ id: "defaults.unmatched", outcome: "deny" });
        const status: S["PolicyCoverage"]["items"][number]["status"] = !entry
          ? "refused"
          : base === "deny"
            ? always.length
              ? "refused"
              : sometimes.some((r) => r.outcome !== "deny")
                ? "conditional"
                : "needs_rule"
            : sometimes.some((r) => r.outcome === "deny")
              ? "conditional"
              : "covered";
        if (!entry) return { op: op.id, title: op.title, explicit: op.explicit === true, status, rules, reason: "the connection has no entry in the policy" };
        return { op: op.id, title: op.title, explicit: op.explicit === true, status, rules };
      });
    return { connection: con.label, items } satisfies S["PolicyCoverage"];
  });
  // Explain: the mock's matchers over the active version or a draft, for the caller or a what-if one.
  route("POST", "/v1/policy/explain", {}, (c) => {
    const b = B<S["ExplainRequest"]>(c);
    const con = connection(b.connection);
    const op = con?.ops.find((o) => o.id === b.op);
    if (!con || !op) throw new MockError(404, "not_found", "op");
    if (b.principal?.app && !b.principal.app.startsWith("app_")) throw new MockError(400, "invalid_input", "principal.app: an app id (app_...), never a name");
    const who = { kind: b.principal?.kind ?? "user", app: b.principal?.app ?? "" };
    const p = parsed(b.source ?? pw.active().source!);
    const matched: S["Explanation"]["matched"] = [];
    const entry = p.connections.get(con.id);
    const pr = entry ? presetRule(entry.preset, op) : undefined;
    if (pr) matched.push({ id: `permissions.services.${con.id}.${pr.id}`, outcome: pr.outcome });
    for (const { label, r } of everyRule(p)) {
      if ((label !== undefined && label !== con.id) || !callMatches(r.match, op)) continue;
      const pm = r.match["principal"] as { app?: string[]; kind?: string[] } | undefined;
      if (pm?.app && !pm.app.includes(who.app)) continue;
      if (pm?.kind && !pm.kind.includes(who.kind)) continue;
      matched.push({ id: label ? `connections.${label}.${r.id}` : r.id, outcome: r.outcome, ...(r.reason ? { reason: r.reason } : {}) });
    }
    if (!matched.length) {
      return {
        outcome: "deny",
        rules: ["defaults.unmatched"],
        reasons: ["no rule matched; defaults.unmatched is deny", ...(op.explicit ? ["explicit op: no permission setting allows it; a rule of the admin's must"] : [])],
        matched: [],
        unmatched: "deny",
      } satisfies S["Explanation"];
    }
    const top = matched.reduce((a, m) => ((restrictiveness[m.outcome] ?? 0) > (restrictiveness[a.outcome] ?? 0) ? m : a));
    const deciding = matched.filter((m) => m.outcome === top.outcome);
    return {
      outcome: top.outcome as "allow",
      rules: deciding.map((m) => m.id),
      reasons: deciding.map((m) => m.reason ?? `rule ${m.id}: ${m.outcome}`),
      matched,
      ...(op.critical ? { floor: ["critical op: a person decides with a passkey"] } : {}),
    } satisfies S["Explanation"];
  });
  route("POST", "/v1/policy/test", {}, (c) => {
    const { source } = B<{ source: string }>(c);
    pw.checked.push(source);
    const next = parsed(source ?? "");
    const have = new Set(everyRule(parse(pw.active().source!)).map((x) => key(x.label, x.r)));
    const changed = everyRule(next)
      .filter((x) => !have.has(key(x.label, x.r)))
      .map((x, i) => {
        const op = ((x.r.match["op"] as { id?: string[] } | undefined)?.id ?? ["github.issue.create"])[0]!;
        return { seq: 4100 + i, op, connection: x.label ?? githubID, before: x.r.outcome === "allow" ? "deny" : "allow", after: x.r.outcome, rules: [x.r.id] };
      });
    return { replayed: 120, changed, fixtures: [], lint: lint(next, apps(), source ?? "") } satisfies S["PolicyTestResult"];
  });
}
