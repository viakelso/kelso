// The mock gateway's permission settings (30 Permission settings, API): GET and PUT /v1/admin/permissions and the
// preview. It resolves a draft the way gateway/internal/policy/permview.go does for the shapes the settings page sends
// (each op's permission is the strictest of its categories', an explicit op is reached only by an override's allow, an
// override whose recorded categories the op has outgrown stops applying), groups ops into actions by the connectors'
// message catalogs, and counts a change as a loosening when any action or setting moves toward allow. A loosening is
// saved only with a step-up bound to the PUT, its query, its body and If-Match. The gateway's own behaviour is tested in
// gateway/internal/policy.

import { b64url, type Schemas, stepup } from "@kelso/sdk-ts";

import githubEn from "../../../../api/manifests/github/messages/en.json" with { type: "json" };
import googleEn from "../../../../api/manifests/google/messages/en.json" with { type: "json" };
import atlassianEn from "../../../../api/manifests/atlassian/messages/en.json" with { type: "json" };
import slackEn from "../../../../api/manifests/slack/messages/en.json" with { type: "json" };

import { type Lang, localeOf } from "./health";
import type { Ctx, Route, StepUpWorld } from "./apps";
import { githubID } from "./ids";
import { MockError, mockWorkspace } from "./verify";

type S = Schemas;
type Perm = S["Permission"];
type Settings = S["PermissionSettings"];
type Catalog = Record<string, { label: string; description: string }>;

const catalogs: Record<string, Record<Lang, Catalog>> = {
  atlassian: { en: atlassianEn },
  github: { en: githubEn },
  google: { en: googleEn },
  slack: { en: slackEn },
};

const cats = ["read", "write", "outward", "high_risk"] as const;
type Cat = (typeof cats)[number];
const rank: Record<Perm, number> = { allow: 0, ask: 1, deny: 2 };
const four: Record<S["Shortcut"], Record<Cat, Perm>> = {
  "read-only": { read: "allow", write: "deny", outward: "deny", high_risk: "deny" },
  "approve-writes": { read: "allow", write: "ask", outward: "ask", high_risk: "ask" },
  "trusted-writes": { read: "allow", write: "allow", outward: "ask", high_risk: "ask" },
  "reviewer-assisted": { read: "allow", write: "ask", outward: "ask", high_risk: "ask" },
  "full-access": { read: "allow", write: "allow", outward: "allow", high_risk: "allow" },
};

const words = {
  en: {
    read: ["Read", "Read and search what the connected accounts can see", "read"],
    write: ["Write", "Change things inside a service that reach no new person: label, move, save a draft", "make changes"],
    outward: ["Outward", "What other people receive or see: send mail and messages, comment, publish", "send and publish"],
    high_risk: ["Risky actions", "Delete, make changes that can't be undone, or give someone access", "take risky actions"],
  },
} as const;

export interface PermConnection {
  id: string;
  label: string;
  connector: string;
  ops: S["ConnectorOp"][];
  /** Another member's personal connection: loosening the workspace leaves it as it is. */
  other?: boolean;
}

/** PermWorld is the active settings: trusted-writes, with one per-action override on GitHub, as version 4. */
export class PermWorld {
  settings: Settings = { read: "allow", write: "allow", outward: "ask", high_risk: "ask" };
  version = 4;
  puts: { settings: Settings; stepUp: boolean }[] = [];
  /** The workspace's own limits on accesses: the time without use and in all, in seconds. */
  limits: Required<S["AccessLimits"]> = { idle_max_s: 0, age_max_s: 0 };
  seed(): void {
    this.limits = { idle_max_s: 0, age_max_s: 0 };
    this.settings = {
      read: "allow",
      write: "allow",
      outward: "ask",
      high_risk: "ask",
      services: { [githubID]: { ops: { "github.issue.comment.create": { permission: "allow", categories: ["outward"] } } } },
    };
    this.version = 4;
    this.puts = [];
  }
  etag(): string {
    return `"perm-v${this.version}"`;
  }
}

/** written checks a draft and writes it out as the gateway stores it: shortcuts expanded, steering off left out. */
function written(raw: unknown, cons: PermConnection[]): Settings {
  const bad = (path: string) => new MockError(400, "invalid_input", path);
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw bad("permissions");
  const s = structuredClone(raw) as Settings & Record<string, unknown>;
  const known = new Set(["shortcut", "read", "write", "outward", "high_risk", "high_risk_touch", "confirm_by", "steering", "send_as_you", "marked", "unknown", "tool_definitions", "sensitive", "services"]);
  for (const k of Object.keys(s)) if (!known.has(k)) throw bad(`permissions.${k}`);
  const perm = (p: unknown, path: string) => {
    if (p !== undefined && !(typeof p === "string" && p in rank)) throw bad(path);
  };
  const expand = (x: { shortcut?: S["Shortcut"]; marked?: S["MarkedActions"]; unknown?: S["UnknownRequests"]; tool_definitions?: S["ToolDefinitions"]; sensitive?: S["SensitiveText"] } & Partial<Record<Cat, Perm>>, path: string) => {
    if (x.shortcut !== undefined) {
      const f = four[x.shortcut];
      if (!f) throw bad(`${path}.shortcut`);
      for (const c of cats) x[c] ??= f[c];
      const full = x.shortcut === "full-access";
      x.marked ??= full ? "follow" : "own_choice";
      x.unknown ??= full ? "allow" : "deny";
      x.tool_definitions ??= full ? "any" : "pinned";
      x.sensitive ??= full ? "mark" : "hold";
      delete x.shortcut;
    }
    for (const c of cats) perm(x[c], `${path}.${c}`);
  };
  expand(s, "permissions");
  for (const c of cats) if (!s[c]) throw bad(`permissions.${c}`);
  if (s.steering !== undefined && s.steering !== "off" && s.steering !== "ask") throw bad("permissions.steering");
  if (s.steering === "off") delete s.steering;
  if (s.marked === "own_choice") delete s.marked;
  if (s.unknown === "deny") delete s.unknown;
  if (s.tool_definitions === "pinned") delete s.tool_definitions;
  if (s.sensitive === "hold") delete s.sensitive;
  perm(s.send_as_you, "permissions.send_as_you");
  if (s.high_risk_touch !== undefined && s.high_risk_touch !== "each" && s.high_risk_touch !== "group") throw bad("permissions.high_risk_touch");
  for (const [label, svc] of Object.entries(s.services ?? {})) {
    const con = cons.find((x) => x.id === label);
    if (!con) throw bad(`permissions.services.${label}`);
    expand(svc, `permissions.services.${label}`);
    if (svc.steering !== undefined && svc.steering !== "off" && svc.steering !== "ask") throw bad(`permissions.services.${label}.steering`);
    perm(svc.send_as_you, `permissions.services.${label}.send_as_you`);
    for (const [id, o] of Object.entries(svc.ops ?? {})) {
      const op = con.ops.find((x) => x.id === id);
      if (!op) throw bad(`permissions.services.${label}.ops.${id}`);
      perm(o.permission, `permissions.services.${label}.ops.${id}.permission`);
      // Sent without categories, an override records the op's categories now.
      if (!o.categories) o.categories = [...(op.categories ?? [])];
    }
  }
  return s;
}

const eff = (s: Settings, label: string, c: Cat): Perm => s.services?.[label]?.[c] ?? s[c]!;
const steeringOf = (s: Settings, label?: string) => ((label ? (s.services?.[label]?.steering ?? s.steering) : s.steering) === "ask" ? "ask" : "off");

/** reachOf is how far the permissions reach, resolved: a service's own values, else the workspace's, else the defaults. */
const reachOf = (s: Settings, label?: string) => {
  const svc = label ? s.services?.[label] : undefined;
  return {
    marked: svc?.marked ?? s.marked ?? "own_choice",
    unknown: svc?.unknown ?? s.unknown ?? "deny",
    tool_definitions: svc?.tool_definitions ?? s.tool_definitions ?? "pinned",
    sensitive: svc?.sensitive ?? s.sensitive ?? "hold",
  } as const;
};

/** sendAsYouOf is "Send as you" as the gateway resolves it: own value, else what all four own imply, else the workspace's. */
function sendAsYouOf(s: Settings, label?: string): Perm {
  const implied = (f: Record<Cat, Perm>): Perm => (cats.every((c) => four["full-access"][c] === f[c]) ? "allow" : cats.every((c) => four["read-only"][c] === f[c]) ? "deny" : "ask");
  const svc = label ? s.services?.[label] : undefined;
  if (svc?.send_as_you) return svc.send_as_you;
  if (svc && cats.every((c) => svc[c] !== undefined)) return implied(Object.fromEntries(cats.map((c) => [c, svc[c]!])) as Record<Cat, Perm>);
  return s.send_as_you ?? implied(Object.fromEntries(cats.map((c) => [c, s[c]!])) as Record<Cat, Perm>);
}
const sendAsYouWords = {
  en: ["Send as you", "Messages and edits an agent sends as you, from your own chat account (Slack, Mattermost). A bot's account isn't covered: Outward decides for it"],
} as const;

/** resolve is an op's permission on a connection, what decides it, and whether its override stopped applying. */
function resolve(s: Settings, label: string, op: S["ConnectorOp"]): { perm: Perm | undefined; by: "category" | "override" | "rules"; changed: boolean } {
  const oc = (op.categories ?? []) as Cat[];
  const o = s.services?.[label]?.ops?.[op.id];
  const outgrown = !!o?.categories && oc.some((c) => !o.categories!.includes(c));
  if (o && !outgrown) return { perm: o.permission, by: "override", changed: false };
  const p = oc.map((c) => eff(s, label, c)).reduce<Perm>((a, b) => (rank[b] > rank[a] ? b : a), "allow");
  if (op.explicit && p === "allow" && reachOf(s, label).marked !== "follow") return { perm: undefined, by: "rules", changed: outgrown };
  return { perm: p, by: "category", changed: outgrown };
}

function shortcutOf(f: Record<Cat, Perm>, cb: Settings["confirm_by"], reach: ReturnType<typeof reachOf>): string {
  const reviewers = !!cb?.write?.includes("reviewer") && !!cb?.outward?.includes("reviewer");
  const further = reach.marked !== "own_choice" || reach.unknown !== "deny" || reach.tool_definitions !== "pinned" || reach.sensitive !== "hold";
  for (const [name, x] of Object.entries(four)) if (cats.every((c) => x[c] === f[c]) && (name === "reviewer-assisted") === reviewers && (name === "full-access" || !further)) return name;
  return "custom";
}
const fourOf = (s: Settings, label?: string) => Object.fromEntries(cats.map((c) => [c, label ? eff(s, label, c) : s[c]!])) as Record<Cat, Perm>;

function summary(lang: Lang, s: Settings): string {
  const by: Record<Perm, string[]> = { allow: [], ask: [], deny: [] };
  for (const c of cats) by[s[c]!].push(words[lang][c][2]);
  const join = (l: string[], and: string) => (l.length < 2 ? (l[0] ?? "") : `${l.slice(0, -1).join(", ")} ${and} ${l[l.length - 1]}`);
  const own = Object.keys(s.services ?? {}).length;
  const out: string[] = [];
  if (by.allow.length) out.push(`Agents can ${join(by.allow, "and")} without asking.`);
  if (by.ask.length) out.push(`They ask you before they ${join(by.ask, "or")}.`);
  if (by.deny.length) out.push(`They can't ${join(by.deny, "or")}.`);
  if (own) out.push(own === 1 ? "1 service has its own settings." : `${own} services have their own settings.`);
  return out.join(" ");
}

/** loosens lists how next is looser than prev, as the gateway's widening check names it. */
function loosens(prev: Settings, next: Settings, all: PermConnection[]): string[] {
  const cons = all.filter((c) => !c.other);
  const out: string[] = [];
  for (const c of cats) if (rank[next[c]!] < rank[prev[c]!]) out.push(`permissions.${c} is looser`);
  if (steeringOf(next) === "off" && steeringOf(prev) === "ask") out.push("permissions.steering is off");
  if (rank[sendAsYouOf(next)] < rank[sendAsYouOf(prev)]) out.push("permissions.send_as_you is looser");
  if (next.high_risk_touch === "group" && prev.high_risk_touch !== "group") out.push("permissions.high_risk_touch is group");
  if (next.confirm_by?.write?.includes("reviewer") && !prev.confirm_by?.write?.includes("reviewer")) out.push("permissions.confirm_by lets a reviewer confirm");
  // As the gateway's ownStep: a connection with a value of its own says from what to what.
  const ownStep = (id: string) => {
    const own = [prev, next].some((s) => { const v = s.services?.[id]; return v && (v.send_as_you || cats.every((c) => v[c] !== undefined)); });
    return own && rank[sendAsYouOf(next)] < rank[sendAsYouOf(prev)] ? `, from ${sendAsYouOf(prev, id)} to ${sendAsYouOf(next, id)}` : "";
  };
  for (const con of cons) {
    if (steeringOf(next, con.id) === "off" && steeringOf(prev, con.id) === "ask") out.push(`permissions.services.${con.label}.steering is off`);
    if (rank[sendAsYouOf(next, con.id)] < rank[sendAsYouOf(prev, con.id)]) out.push(`permissions for ${con.label}: send_as_you is looser${ownStep(con.id)}`);
    for (const op of con.ops) {
      const a = resolve(prev, con.id, op).perm;
      const b = resolve(next, con.id, op).perm;
      if ((b === undefined ? 3 : rank[b]) < (a === undefined ? 3 : rank[a])) out.push(`permissions for ${con.label}: ${op.id} is looser`);
    }
  }
  return out;
}

/** keepsOf are the other members' personal connections that next would loosen: they keep their settings. */
export function keepsOf(prev: Settings, next: Settings, cons: PermConnection[]): string[] {
  return cons.filter((c) => c.other && loosens(prev, next, [{ ...c, other: false }]).some((r) => r.includes(c.label))).map((c) => c.label);
}

function actionsOf(s: Settings, con: PermConnection, lang: Lang): S["PermissionAction"][] {
  const cat = catalogs[con.connector];
  const out: S["PermissionAction"][] = [];
  const index = new Map<string, number>();
  for (const op of con.ops) {
    const r = resolve(s, con.id, op);
    const msg = cat?.[lang][op.id] ?? cat?.en[op.id];
    const a: S["PermissionAction"] = {
      label: msg?.label ?? op.title,
      ...(msg?.description ? { description: msg.description } : {}),
      ops: [op.id],
      categories: [...(op.categories ?? [])],
      explicit: !!op.explicit,
      decided_by: r.by,
      ...(r.perm ? { permission: r.perm } : {}),
      ...(r.changed ? { changed_since_set: true } : {}),
      coverage: r.perm === undefined ? "needs_rule" : r.perm === "deny" ? "refused" : "covered",
    };
    const key = [a.label.toLowerCase(), a.categories.join(","), a.explicit, a.permission, a.decided_by, a.changed_since_set].join("\u0000");
    const i = index.get(key);
    if (i !== undefined) out[i]!.ops.push(op.id);
    else {
      index.set(key, out.length);
      out.push(a);
    }
  }
  return out;
}

function entry(lang: Lang, c: Cat, p: Perm): S["PermissionCategory"] {
  const w = words[lang][c];
  return { category: c, name: w[0], description: w[1], permission: p };
}

function viewOf(pw: PermWorld, cons: PermConnection[], rules: S["PermissionRule"][]): S["PermissionsView"] {
  const s = pw.settings;
  return {
    version: pw.version,
    settings: { ...s, steering: steeringOf(s), high_risk_touch: s.high_risk_touch ?? "each" },
    shortcut: shortcutOf(fourOf(s), s.confirm_by, reachOf(s)),
    steering: steeringOf(s),
    send_as_you: sendAsYouOf(s),
    ...reachOf(s),
    services: cons.map((con) => {
      const f = fourOf(s, con.id);
      const ops = s.services?.[con.id]?.ops ?? {};
      return {
        connection: con.label,
        connection_id: con.id,
        connector: con.connector,
        own: !!s.services?.[con.id],
        shortcut: shortcutOf(f, s.services?.[con.id]?.confirm_by ?? s.confirm_by, reachOf(s, con.id)),
        steering: steeringOf(s, con.id),
        send_as_you: sendAsYouOf(s, con.id),
        ...reachOf(s, con.id),
        sensitive_held_by_rule: false,
        permissions: f,
        confirm_by: {},
        overrides: Object.entries(ops).map(([id, o]) => {
          const op = con.ops.find((x) => x.id === id);
          return { op: id, label: catalogs[con.connector]?.en[id]?.label ?? id, permission: o.permission, ...(o.categories ? { categories: o.categories } : {}), current_categories: [...(op?.categories ?? [])], changed_since_set: op ? resolve(s, con.id, op).changed : false };
        }),
      };
    }),
    rules,
  };
}

function previewOf(prev: Settings, s: Settings, cons: PermConnection[], lang: Lang): S["PermissionsPreview"] {
  const reasons = loosens(prev, s, cons);
  return {
    summary: summary(lang, s),
    shortcut: shortcutOf(fourOf(s), s.confirm_by, reachOf(s)),
    steering: steeringOf(s),
    send_as_you: { category: "send_as_you", name: sendAsYouWords[lang][0], description: sendAsYouWords[lang][1], permission: sendAsYouOf(s) },
    widening: reasons.length > 0,
    widening_reasons: reasons,
    ...(keepsOf(prev, s, cons).length ? { keeps_settings: keepsOf(prev, s, cons) } : {}),
    settings: s,
    categories: cats.map((c) => entry(lang, c, s[c]!)),
    services: cons.map((con) => {
      const f = fourOf(s, con.id);
      const sp: S["PermissionServicePreview"] = {
        connection: con.label,
        connection_id: con.id,
        connector: con.connector,
        own: !!s.services?.[con.id],
        shortcut: shortcutOf(f, s.services?.[con.id]?.confirm_by ?? s.confirm_by, reachOf(s, con.id)),
        steering: steeringOf(s, con.id),
        send_as_you: sendAsYouOf(s, con.id),
        categories: cats.map((c) => entry(lang, c, f[c])),
      };
      for (const a of actionsOf(s, con, lang)) {
        const strictest = cats.filter((c) => a.categories.includes(c)).pop() ?? "high_risk";
        const e = sp.categories.find((x) => x.category === strictest)!;
        (e.actions ??= []).push(a);
      }
      return sp;
    }),
  };
}

/** workspacePermissions is what the connector list says of the settings: the workspace's own, no connection's. */
export function workspacePermissions(pw: PermWorld): Schemas["WorkspacePermissions"] {
  const s = pw.settings;
  return { ...fourOf(s), ...reachOf(s), shortcut: shortcutOf(fourOf(s), s.confirm_by, reachOf(s)), ...(s.confirm_by ? { confirm_by: s.confirm_by } : {}) };
}

/** permissionRoutes registers the settings' routes. cons lists the connections with their ops; rules the active
 * policy's own rules. */
export function permissionRoutes(pw: PermWorld, sw: StepUpWorld, route: Route, cons: () => PermConnection[], rules: () => S["PermissionRule"][], keep: (labels: string[]) => void = () => {}) {
  route("GET", "/v1/admin/permissions", {}, () => new Response(JSON.stringify(viewOf(pw, cons(), rules())), { status: 200, headers: { "Content-Type": "application/json", ETag: pw.etag() } }));
  route("POST", "/v1/admin/permissions/preview", {}, (c) => previewOf(pw.settings, written(c.body, cons()), cons(), localeOf(c)));
  route("PUT", "/v1/admin/permissions", {}, async (c) => {
    const ifm = c.req.headers.get("If-Match");
    if (!ifm) throw new MockError(400, "invalid_input", "If-Match is required");
    if (ifm !== pw.etag()) throw new MockError(409, "conflict", "the settings changed since you read them");
    const next = written(c.body, cons());
    const reasons = loosens(pw.settings, next, cons());
    const stepped = await stepUpCheck(sw, c, "/v1/admin/permissions");
    if (reasons.length && !stepped) throw new MockError(401, "step_up_required", reasons.join("; "));
    pw.puts.push({ settings: next, stepUp: stepped });
    const keeps = keepsOf(pw.settings, next, cons());
    keep(keeps);
    pw.settings = next;
    pw.version++;
    const v = { ...viewOf(pw, cons(), rules()), changed: true, widening: reasons.length > 0, ...(reasons.length ? { widening_reasons: reasons } : {}), ...(keeps.length ? { keeps_settings: keeps } : {}) };
    return new Response(JSON.stringify(v), { status: 200, headers: { "Content-Type": "application/json", ETag: pw.etag() } });
  });
}

/** accessLimitRoutes registers the workspace's limits on accesses. A new limit shorter than 10 days without use reaches the owner's
 * quarterly agent and two of another member's. */
export function accessLimitRoutes(pw: PermWorld, sw: StepUpWorld, route: Route, other: () => string, holds: () => boolean, keep: (a: S["Approval"]) => void) {
  const etag = () => `"${pw.limits.idle_max_s}-${pw.limits.age_max_s}"`;
  const answer = () =>
    new Response(JSON.stringify({ workspace: pw.limits, operator: { idle_default_s: 30 * 86400, idle_max_s: 0, age_max_s: 365 * 86400 } } satisfies S["AccessLimitsView"]), {
      status: 200,
      headers: { "Content-Type": "application/json", ETag: etag() },
    });
  const wanted = (body: unknown): Required<S["AccessLimits"]> => {
    const { idle_max_s, age_max_s } = body as S["AccessLimits"];
    if (idle_max_s === undefined || age_max_s === undefined) throw new MockError(400, "invalid_input", "idle_max_s and age_max_s are required; 0 is no limit");
    for (const s of [idle_max_s, age_max_s]) if (s && s < 86400) throw new MockError(400, "invalid_input", "at least a day and at most 50 years");
    if (age_max_s > 365 * 86400) throw new MockError(400, "invalid_input", "age_max_s: longer than whoever runs this kelso allows, which is 365d");
    return { idle_max_s, age_max_s };
  };
  const longer = (a: number, b: number) => a !== b && (a === 0 || (b !== 0 && a > b));
  const loosens = (l: Required<S["AccessLimits"]>) => longer(l.idle_max_s, pw.limits.idle_max_s) || longer(l.age_max_s, pw.limits.age_max_s);
  route("GET", "/v1/admin/settings/access-limits", {}, answer);
  route("POST", "/v1/admin/settings/access-limits/preview", {}, (c) => {
    const l = wanted(c.body);
    const reaches = l.idle_max_s > 0 && l.idle_max_s < 10 * 86400 && longer(pw.limits.idle_max_s, l.idle_max_s);
    const access: S["AccessEnd"] = { ends_at: new Date(Date.now() + 7 * 86400e3).toISOString(), unless_used: true, soon: true, until_ended: false, limited_by: "workspace", idle_limit_s: l.idle_max_s };
    return { loosens: loosens(l), own: reaches ? [{ holder: "agt_quarterlyquarterlyquarterl", name: "quarterly", access }] : [], others: reaches ? [{ user: other(), count: 2 }] : [], workspace_agents: 0 } satisfies S["AccessLimitsPreview"];
  });
  route("PUT", "/v1/admin/settings/access-limits", {}, async (c) => {
    const l = wanted(c.body);
    const ifm = c.req.headers.get("If-Match");
    if (!ifm) throw new MockError(400, "invalid_input", "If-Match is required: the ETag of GET");
    if (ifm !== etag()) throw new MockError(409, "conflict", "these limits changed; reload them");
    const stepped = await stepUpCheck(sw, c, "/v1/admin/settings/access-limits");
    if (loosens(l) && !stepped) throw new MockError(401, "step_up_required", "a longer time for accesses, or none, needs step-up");
    if (loosens(l) && holds()) {
      const now = Date.now();
      const a = { id: "apr_access", call: "", requester: { root: "usr_owner", leaf: "usr_owner", chain: ["usr_owner"] }, connection: "", target: mockWorkspace, op: "kelso.settings.access@1", tier: "op", effects: [], critical: false,
        summary: "Change how long agents, apps and devices keep their access", status: "pending", created_at: new Date(now).toISOString(), expires_at: new Date(now + 86400e3).toISOString(),
        bind: { idle_max_s: String(l.idle_max_s), age_max_s: String(l.age_max_s), base: `${pw.limits.idle_max_s}-${pw.limits.age_max_s}` } } satisfies S["Approval"];
      keep(a);
      return new Response(JSON.stringify(a), { status: 202, headers: { "Content-Type": "application/json" } });
    }
    pw.limits = l;
    return answer();
  });
}

/** The step-up details' heading, as the gateway's (policy.looseningHeading). */
export const loosensHeading: Record<Lang, string> = { en: "This loosens what agents may do:" };

// Display words follow policy.LocaliseLoosening; the reasons used by the mock's checks stay unchanged.
function permissionReason(reason: string): string {
  const actions: Record<string, string> = { read: "read and search more", write: "make more changes inside a service", outward: "send and publish more", high_risk: "take more risky actions", send_as_you: "send more messages as you" };
  const global = /^permissions\.([a-z_]+) is looser$/.exec(reason);
  if (global && actions[global[1]!]) return `Agents may ${actions[global[1]! ]}.`;
  if (reason === "permissions.steering is off") return "Protection against instructions found in service content is turned off.";
  if (reason === "permissions.high_risk_touch is group") return "One confirmation may cover a group of risky actions.";
  if (reason === "permissions.confirm_by lets a reviewer confirm") return "Reviewer agents may now confirm changes inside a service.";
  const local = /^permissions for (.+): (.+) is looser(?:, from (\w+) to (\w+))?$/.exec(reason);
  const named: Record<string, string> = { deny: "Forbidden", ask: "Ask me", allow: "Allowed" };
  if (local) return actions[local[2]!] ? `Connection ${JSON.stringify(local[1])}: agents may ${actions[local[2]!]}${local[3] ? ` (${named[local[3]]} → ${named[local[4]!]})` : ""}.` : `Connection ${JSON.stringify(local[1])}: action ${JSON.stringify(local[2])} has a less restrictive permission.`;
  const steering = /^permissions\.services\.(.+)\.steering is off$/.exec(reason);
  if (steering) return `Connection ${JSON.stringify(steering[1])}: protection against instructions found in service content is turned off.`;
  return reason;
}

/** permissionDetails is what the gateway's step-up options add for a PUT of body over the settings If-Match names:
 * a heading and every reason it loosens, in lang. */
export function permissionDetails(pw: PermWorld, cons: PermConnection[], body: unknown, ifMatch: string | null, lang: Lang): string[] {
  if (ifMatch !== pw.etag()) throw new MockError(409, "conflict", "the settings changed since you read them");
  const reasons = loosens(pw.settings, written(body, cons), cons);
  if (!reasons.length) return [];
  // As the gateway: a connection that loosens as far as the workspace does is named in the workspace's line.
  const whole = new Map<string, string[]>();
  for (const r of reasons) if (/^permissions\.[a-z_]+ is looser$/.test(r)) whole.set(r.slice("permissions.".length), []);
  const own = reasons.filter((r) => {
    const m = /^permissions for (.+): (.+ is looser)$/.exec(r);
    return !m || !whole.get(m[2]!)?.push(JSON.stringify(m[1]));
  });
  return [loosensHeading[lang], ...own.map((r) => {
    const held = whole.get(r.replace(/^permissions\./, ""));
    return `- ${permissionReason(r)}${held?.length ? ` Connections this changes: ${held.join(", ")}.` : ""}`;
  })];
}

/** stepUpCheck verifies a step-up bound to this PUT: its query parameters (the locale) are in the hash, as the gateway's. */
async function stepUpCheck(sw: StepUpWorld, c: Ctx, route: string): Promise<boolean> {
  const h = c.req.headers.get(stepup.stepUpHeader);
  if (!h) return false;
  const a = JSON.parse(new TextDecoder().decode(b64url.decode(h))) as stepup.StepUpAssertion;
  const ch = sw.take(a.challenge_id, "stepup");
  const params: Record<string, string> = {};
  c.url.searchParams.forEach((v, k) => (params[k] = v));
  const target: stepup.StepUpTarget = { workspace: mockWorkspace, method: "PUT", route, params, body: (c.body ?? null) as never, expected_version: c.req.headers.get("If-Match") };
  if ((await stepup.requestHash(target)) !== ch.requestHash) throw new MockError(401, "step_up_required", "request hash mismatch");
  await sw.assertion(a.credential_id, a.client_data_json, a.authenticator_data, a.signature, ch.challenge);
  return true;
}
