import type { Schemas } from "@kelso/sdk-ts";
import type { Change } from "@kelso/ui";

// The settings page's model (30 Permission settings, 22 Agent permissions): the draft is the permissions section as
// the gateway writes it out (no shortcut keys), edited in place by the controls and sent whole to the preview and the
// save. The gateway decides what a draft means (the summary, each action's permission, whether saving loosens
// anything); the page only diffs two of its previews to say what changes.

export type Perm = Schemas["Permission"];
export type Shortcut = Schemas["Shortcut"];
export type Settings = Schemas["PermissionSettings"];
export type Service = Schemas["ServicePermissionSettings"];
export type Preview = Schemas["PermissionsPreview"];
/** The locales the admin ships a table of words for. A locale is added by listing it here and giving every
 * Record<Lang, …> table its entry; the type checker then names each table still missing one. */
export const langs = ["en"] as const;
export type Lang = (typeof langs)[number];

export const categories = ["read", "write", "outward", "high_risk"] as const;
export type Category = (typeof categories)[number];
export const perms: readonly Perm[] = ["allow", "ask", "deny"];
/** The connectors that tell a person's account from a bot's, where "Send as you" applies (their manifests'
 * account.kind). */
export const chatConnectors: readonly string[] = ["slack", "mattermost"];

/** The shortcuts' four permissions (30 Shortcuts), as gateway/internal/policy/permissions.go sets them. */
export const shortcutFour: Record<Shortcut, Record<Category, Perm>> = {
  "read-only": { read: "allow", write: "deny", outward: "deny", high_risk: "deny" },
  "approve-writes": { read: "allow", write: "ask", outward: "ask", high_risk: "ask" },
  "trusted-writes": { read: "allow", write: "allow", outward: "ask", high_risk: "ask" },
  "reviewer-assisted": { read: "allow", write: "ask", outward: "ask", high_risk: "ask" },
  "full-access": { read: "allow", write: "allow", outward: "allow", high_risk: "allow" },
};
/** The chips above the rows; reviewer-assisted sits under Advanced, beside who confirms. */
export const chipShortcuts: readonly Shortcut[] = ["read-only", "approve-writes", "trusted-writes", "full-access"];
export const defaultShortcut: Shortcut = "trusted-writes";

/** How far an allowed category reaches (30 How far allow reaches), each setting's values from the strictest: the first is
 * the default, the last what Full access sets. */
export const reachValues = {
  marked: ["own_choice", "follow"],
  unknown: ["deny", "reads", "reads_ask", "allow"],
  tool_definitions: ["pinned", "any"],
  sensitive: ["hold", "mark"],
} as const;
export const reachFields = ["marked", "unknown", "tool_definitions", "sensitive"] as const;
export type ReachField = (typeof reachFields)[number];
export type Reach = { [F in ReachField]: (typeof reachValues)[F][number] };
export const strictReach: Reach = { marked: "own_choice", unknown: "deny", tool_definitions: "pinned", sensitive: "hold" };
export const fullReach: Reach = { marked: "follow", unknown: "allow", tool_definitions: "any", sensitive: "mark" };

const reviewerConfirm = (): NonNullable<Settings["confirm_by"]> => ({ write: ["person", "reviewer"], outward: ["person", "reviewer"] });

/** langOf picks the page's language from the browser's: the first of them that kelso ships, else English. */
export function langOf(languages: readonly string[]): Lang {
  for (const l of languages) {
    const base = l.toLowerCase().split(/[-_]/)[0];
    const hit = langs.find((x) => x === base);
    if (hit) return hit;
  }
  return "en";
}

const clone = <T>(v: T): T => structuredClone(v);

/** without is obj less the keys drop. */
const without = <T extends Record<string, unknown>>(obj: T, drop: (k: string) => boolean): T => Object.fromEntries(Object.entries(obj).filter(([k]) => !drop(k))) as T;

/** canon is a stable JSON form, so two drafts compare equal whatever their key order. */
export function canon(v: unknown): string {
  return JSON.stringify(v, (_, x: unknown) => (x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.entries(x as Record<string, unknown>).sort(([a], [b]) => a.localeCompare(b))) : x));
}

/** normalise drops what the gateway leaves out of a stored version (empty entries, steering off) so a draft that
 * changes nothing equals the saved settings. */
export function normalise(s: Settings): Settings {
  const out = without(clone(s), (k) => reachFields.some((f) => f === k && s[f] === strictReach[f]));
  if (out.steering === "off") delete out.steering;
  if (out.send_as_you && out.send_as_you === sendAsYouImplied(fourOf(out))) delete out.send_as_you;
  for (const svc of Object.values(out.services ?? {})) {
    const f = ownFour(svc);
    if (svc.send_as_you && f && svc.send_as_you === sendAsYouImplied(f)) delete svc.send_as_you;
  }
  if (out.high_risk_touch === "each") delete out.high_risk_touch;
  if (out.confirm_by && !out.confirm_by.write?.includes("reviewer") && !out.confirm_by.outward?.includes("reviewer")) delete out.confirm_by;
  for (const svc of Object.values(out.services ?? {})) if (svc.ops && Object.keys(svc.ops).length === 0) delete svc.ops;
  if (out.services) out.services = without(out.services, (l) => Object.keys(out.services![l]!).length === 0);
  if (out.services && Object.keys(out.services).length === 0) delete out.services;
  return out;
}

export const same = (a: Settings, b: Settings) => canon(normalise(a)) === canon(normalise(b));

/** fourOf is the workspace's four, or a service's resolved four (its own value, else the workspace's). */
export function fourOf(s: Settings, label?: string): Record<Category, Perm> {
  const svc = label ? s.services?.[label] : undefined;
  return {
    read: svc?.read ?? s.read ?? "allow",
    write: svc?.write ?? s.write ?? "allow",
    outward: svc?.outward ?? s.outward ?? "ask",
    high_risk: svc?.high_risk ?? s.high_risk ?? "ask",
  };
}

/** ownFour is a service's own four when it sets all four, else undefined. */
function ownFour(svc: Service): Record<Category, Perm> | undefined {
  if (!categories.every((c) => svc[c] !== undefined)) return undefined;
  return { read: svc.read!, write: svc.write!, outward: svc.outward!, high_risk: svc.high_risk! };
}

/** sendAsYouImplied is the "Send as you" four permissions imply, as the gateway's sendAsYouOf: their shortcut's (full
 * access means full; read-only forbids), else ask. */
export function sendAsYouImplied(four: Record<Category, Perm>): Perm {
  if (categories.every((c) => shortcutFour["full-access"][c] === four[c])) return "allow";
  if (categories.every((c) => shortcutFour["read-only"][c] === four[c])) return "deny";
  return "ask";
}

/** sendAsYouOf is "Send as you" for the workspace, or a service: its own value, else what its own four imply when it
 * sets all four, else the workspace's (its value, else what its four imply). */
export function sendAsYouOf(s: Settings, label?: string): Perm {
  const svc = label ? s.services?.[label] : undefined;
  if (svc?.send_as_you) return svc.send_as_you;
  const f = svc && ownFour(svc);
  if (f) return sendAsYouImplied(f);
  return s.send_as_you ?? sendAsYouImplied(fourOf(s));
}

/** setSendAsYou sets "Send as you" for the workspace, or for one service (undefined: as the workspace). */
export function setSendAsYou(s: Settings, p: Perm | undefined, label?: string): Settings {
  const out = clone(s);
  if (!label) {
    if (p) out.send_as_you = p;
    else delete out.send_as_you;
    return normalise(out);
  }
  out.services ??= {};
  const svc = { ...(out.services[label] ?? {}) };
  if (p) svc.send_as_you = p;
  else delete svc.send_as_you;
  out.services[label] = svc;
  return normalise(out);
}

const reviewers = (cb: Settings["confirm_by"]) => !!cb && !!cb.write?.includes("reviewer") && !!cb.outward?.includes("reviewer");

/** shortcutOf names the shortcut four permissions, who confirms and how far they reach match, as the gateway's
 * shortcutOrCustom does: all four allowed are full access however far they reach (heldBack says what is shut). */
export function shortcutOf(four: Record<Category, Perm>, confirmBy: Settings["confirm_by"], sendAsYou?: Perm, reach: Reach = strictReach): Shortcut | "custom" {
  if (sendAsYou && sendAsYou !== sendAsYouImplied(four)) return "custom";
  for (const [name, f] of Object.entries(shortcutFour) as [Shortcut, Record<Category, Perm>][]) {
    if (!categories.every((c) => f[c] === four[c])) continue;
    if ((name === "reviewer-assisted") !== reviewers(confirmBy)) continue;
    if (name !== "full-access" && reachFields.some((f) => reach[f] !== strictReach[f])) continue;
    return name;
  }
  return "custom";
}

/** reachOf is how far allow reaches for the workspace, or for a service: its own value, else the workspace's. */
export function reachOf(s: Settings, label?: string): Reach {
  const own = label ? s.services?.[label] : undefined;
  return { marked: own?.marked ?? s.marked ?? "own_choice", unknown: own?.unknown ?? s.unknown ?? "deny", tool_definitions: own?.tool_definitions ?? s.tool_definitions ?? "pinned", sensitive: own?.sensitive ?? s.sensitive ?? "hold" };
}

/** setReach sets some of the four for the workspace, or for one service (undefined: as the workspace). */
export function setReach(s: Settings, v: Partial<Record<ReachField, string | undefined>>, label?: string): Settings {
  const out = clone(s);
  const put = <T extends Settings | Service>(x: T): T => without({ ...x, ...v }, (k) => k in v && v[k as ReachField] === undefined) as T;
  if (!label) return normalise(put(out));
  out.services = { ...out.services, [label]: put(out.services?.[label] ?? {}) };
  return normalise(out);
}

/** ownCategories and ownReach name the services a change of the workspace's four (and "Send as you") or of its reach
 * doesn't reach, or not wholly: they have a value of their own for one of them. */
export const ownCategories = (s: Settings): string[] => ownIn(s, [...categories, "send_as_you"]);
export const ownReach = (s: Settings): string[] => ownIn(s, reachFields);
const ownIn = (s: Settings, fields: readonly (keyof Service)[]): string[] =>
  Object.entries(s.services ?? {}).filter(([, svc]) => fields.some((f) => svc[f] !== undefined)).map(([label]) => label).sort();

/** heldBack lists what full access leaves shut: settings that allow all four categories and were made before the four
 * settings, or changed since. Nothing for any other choice. */
export function heldBack(s: Settings, label?: string): ReachField[] {
  const r = reachOf(s, label);
  return categories.every((c) => fourOf(s, label)[c] === "allow") ? reachFields.filter((f) => r[f] !== fullReach[f]) : [];
}

/** beyond names the shortcut that everything but the reach matches, and what reaches further than it: the settings show as
 * custom then. Undefined for any other choice. */
export function beyond(s: Settings, label?: string): { shortcut: Shortcut; fields: ReachField[] } | undefined {
  const r = reachOf(s, label);
  const fields = reachFields.filter((f) => r[f] !== strictReach[f]);
  const own = label ? s.services?.[label] : undefined;
  const sc = shortcutOf(fourOf(s, label), own?.confirm_by ?? s.confirm_by, sendAsYouOf(s, label));
  return fields.length && sc !== "custom" && sc !== "full-access" ? { shortcut: sc, fields } : undefined;
}

/** applyShortcut sets the four (who confirms and how far allow reaches with them) of the workspace, or of one service, to a
 * shortcut's. */
export function applyShortcut(s: Settings, sc: Shortcut, label?: string): Settings {
  const out = clone(s);
  const f = { ...shortcutFour[sc], ...(sc === "full-access" ? fullReach : strictReach) };
  if (!label) {
    Object.assign(out, f);
    if (sc === "reviewer-assisted") out.confirm_by = reviewerConfirm();
    else delete out.confirm_by;
    delete out.send_as_you; // the shortcut sets it
    return normalise(out);
  }
  out.services ??= {};
  const svc = { ...(out.services[label] ?? {}), ...f };
  if (sc === "reviewer-assisted") svc.confirm_by = reviewerConfirm();
  else delete svc.confirm_by;
  delete svc.send_as_you;
  out.services[label] = svc;
  return out;
}

/** setCategory sets one category for the workspace, or for one service (undefined: back to the workspace's). */
export function setCategory(s: Settings, c: Category, p: Perm | undefined, label?: string): Settings {
  const out = clone(s);
  if (!label) {
    if (p) out[c] = p;
    return out;
  }
  out.services ??= {};
  const svc = without({ ...(out.services[label] ?? {}) }, (k) => k === c);
  if (p) svc[c] = p;
  out.services[label] = svc;
  return normalise(out);
}

/** setOverride sets the per-action override of ops (one action) on a service, or drops it (undefined). An override
 * goes without categories, so the gateway records the ops' categories now. */
export function setOverride(s: Settings, label: string, ops: readonly string[], p: Perm | undefined): Settings {
  const out = clone(s);
  out.services ??= {};
  const svc = { ...(out.services[label] ?? {}) };
  const o = without({ ...(svc.ops ?? {}) }, (k) => ops.includes(k));
  if (p) for (const id of ops) o[id] = { permission: p };
  svc.ops = o;
  out.services[label] = svc;
  return normalise(out);
}

/** resetService drops a service's own settings: it follows the workspace's again. */
export function resetService(s: Settings, label: string): Settings {
  const out = clone(s);
  if (out.services) out.services = without(out.services, (l) => l === label);
  return normalise(out);
}

/** setSteering sets the protection against steering for the workspace, or for one service (undefined: as the workspace). */
export function setSteering(s: Settings, v: "off" | "ask" | undefined, label?: string): Settings {
  const out = clone(s);
  if (!label) {
    out.steering = v ?? "off";
    return normalise(out);
  }
  out.services ??= {};
  const svc = { ...(out.services[label] ?? {}) };
  if (v) svc.steering = v;
  else delete svc.steering;
  out.services[label] = svc;
  return normalise(out);
}

export function setTouch(s: Settings, v: "each" | "group"): Settings {
  return normalise({ ...clone(s), high_risk_touch: v });
}

/** setReviewer lets a reviewer agent confirm the workspace's write and outward asks, or not. */
export function setReviewer(s: Settings, on: boolean): Settings {
  const out = clone(s);
  if (on) out.confirm_by = reviewerConfirm();
  else delete out.confirm_by;
  return out;
}

export const steeringOf = (s: Settings, label?: string): "off" | "ask" => (label ? (s.services?.[label]?.steering ?? s.steering) : s.steering) === "ask" ? "ask" : "off";

/** ActionChange is one action whose permission a draft changes. */
export interface ActionChange {
  service: string;
  connector?: string;
  label: string;
  ops: string[];
  from: Perm | undefined; // undefined: the settings don't decide it (it needs a rule)
  to: Perm | undefined;
}

/** serviceKey is a service's key in settings.services, serviceName how the page names it. */
export const serviceKey = (s: { connection: string; connection_id?: string }): string => s.connection_id ?? s.connection;
export const serviceName = (s: { connection: string; connector?: string }): string => (s.connector ? `${s.connector}@${s.connection}` : s.connection);
/** serviceNames are the names of a preview's services by their keys. */
export const serviceNames = (p: { services: { connection: string; connection_id?: string; connector?: string }[] } | undefined): Record<string, string> => Object.fromEntries((p?.services ?? []).map((s) => [serviceKey(s), serviceName(s)]));

type Flat = Map<string, { service: string; connector?: string; label: string; perm: Perm | undefined }>;
function flatten(p: Preview): Flat {
  const m: Flat = new Map();
  for (const s of p.services) for (const c of s.categories) for (const a of c.actions ?? []) for (const op of a.ops) m.set(`${serviceKey(s)}\u0000${op}`, { service: serviceName(s), ...(s.connector ? { connector: s.connector } : {}), label: a.label, perm: a.effective ?? a.permission });
  return m;
}

/** actionChanges lists what a draft changes, action by action: ops of the same service, label and change are one. */
export function actionChanges(before: Preview, after: Preview): ActionChange[] {
  const b = flatten(before);
  const out = new Map<string, ActionChange>();
  for (const [key, a] of flatten(after)) {
    const from = b.get(key)?.perm;
    if (!b.has(key) || from === a.perm) continue;
    const k = [a.service, a.label, from, a.perm].join("\u0000");
    const op = key.split("\u0000")[1]!;
    const x = out.get(k);
    if (x) x.ops.push(op);
    else out.set(k, { service: a.service, ...(a.connector ? { connector: a.connector } : {}), label: a.label, ops: [op], from, to: a.perm });
  }
  return [...out.values()];
}

/** CategoryChange is a change to one of the four, for the workspace or a service. */
export interface CategoryChange {
  service?: string;
  category: Category;
  from: Perm;
  to: Perm;
}

/** categoryChanges lists the changes to the four, the workspace's first, then each service's resolved four. */
export function categoryChanges(before: Settings, after: Settings, names: Record<string, string> = {}): CategoryChange[] {
  const out: CategoryChange[] = [];
  const fb = fourOf(before);
  const fa = fourOf(after);
  for (const c of categories) if (fb[c] !== fa[c]) out.push({ category: c, from: fb[c], to: fa[c] });
  const labels = new Set([...Object.keys(before.services ?? {}), ...Object.keys(after.services ?? {})]);
  for (const l of [...labels].sort()) {
    const b = fourOf(before, l);
    const a = fourOf(after, l);
    // A service that follows the workspace's value changes with it: the workspace's line says so.
    const own = (c: Category) => before.services?.[l]?.[c] !== undefined || after.services?.[l]?.[c] !== undefined;
    for (const c of categories) if (b[c] !== a[c] && own(c)) out.push({ service: names[l] ?? l, category: c, from: b[c], to: a[c] });
  }
  return out;
}

const reviewerOn = (cb: Settings["confirm_by"]) => !!cb && (!!cb.write?.includes("reviewer") || !!cb.outward?.includes("reviewer"));

const rankOf = (f: ReachField, v: string) => (reachValues[f] as readonly string[]).indexOf(v);

/** of names a setting of the whole workspace, as signedAs does. */
type SettingChange = { label: string; value: string; loosens: boolean; of?: keyof typeof signedAs };

/** settingChanges lists the changes a draft makes besides the four permissions and the actions: the protection against
 * steering, how far allow reaches and who confirms, for the workspace and each service, and whether risky requests may be approved in a
 * group. Each line says whether it loosens, so neither the page nor the step-up hides one. */
export function settingChanges(t: Text, before: Settings, after: Settings, names: Record<string, string> = {}): SettingChange[] {
  const out: SettingChange[] = [];
  const steer = (label: string, b: "off" | "ask", a: "off" | "ask", of?: "steering") => {
    if (b !== a) out.push({ label, value: `${b === "ask" ? t.ask : t.off} → ${a === "ask" ? t.ask : t.off}`, loosens: a === "off", ...(of ? { of } : {}) });
  };
  const confirm = (label: string, b: boolean, a: boolean) => {
    if (b !== a) out.push({ label, value: `${b ? t.meOrReviewer : t.onlyMe} → ${a ? t.meOrReviewer : t.onlyMe}`, loosens: a });
  };
  const asYou = (label: string, b: Perm, a: Perm, of?: "send_as_you") => {
    const rank = { allow: 0, ask: 1, deny: 2 } as const;
    if (b !== a) out.push({ label, value: `${t.perm[b]} → ${t.perm[a]}`, loosens: rank[a] < rank[b], ...(of ? { of } : {}) });
  };
  steer(t.steeringService, steeringOf(before), steeringOf(after), "steering");
  asYou(t.sendAsYou, sendAsYouOf(before), sendAsYouOf(after), "send_as_you");
  const reach = (l?: string) => {
    const b = reachOf(before, l);
    const a = reachOf(after, l);
    for (const f of reachFields) {
      const [from, to] = [b[f], a[f]];
      if (from !== to) out.push({ label: l ? `${names[l] ?? l} · ${t.reach[f].name}` : t.reach[f].name, value: `${t.reachValue[from]} → ${t.reachValue[to]}`, loosens: rankOf(f, to) > rankOf(f, from), ...(l ? {} : { of: f }) });
    }
  };
  reach();
  confirm(t.whoConfirms, reviewerOn(before.confirm_by), reviewerOn(after.confirm_by));
  const bt = before.high_risk_touch ?? "each";
  const at = after.high_risk_touch ?? "each";
  if (bt !== at) out.push({ label: t.touch, value: `${bt === "group" ? t.touchGroup : t.touchEach} → ${at === "group" ? t.touchGroup : t.touchEach}`, loosens: at === "group" });
  const labels = [...new Set([...Object.keys(before.services ?? {}), ...Object.keys(after.services ?? {})])].sort();
  for (const l of labels) {
    // A service that follows the workspace's value changes with it: the workspace's line says so.
    if (before.services?.[l]?.steering !== undefined || after.services?.[l]?.steering !== undefined) steer(`${names[l] ?? l} · ${t.steeringService}`, steeringOf(before, l), steeringOf(after, l));
    if (before.services?.[l]?.send_as_you !== undefined || after.services?.[l]?.send_as_you !== undefined) asYou(`${names[l] ?? l} · ${t.sendAsYou}`, sendAsYouOf(before, l), sendAsYouOf(after, l));
    // One with its own four permissions is named also where it follows the workspace here: nobody would expect it to change.
    if ([before, after].some((s) => { const x = s.services?.[l]; return !!x && (reachFields.some((f) => x[f] !== undefined) || !!ownFour(x)); })) reach(l);
    const cb = (s: Settings) => s.services?.[l]?.confirm_by;
    if (cb(before) !== undefined || cb(after) !== undefined) confirm(`${names[l] ?? l} · ${t.whoConfirms}`, reviewerOn(cb(before) ?? before.confirm_by), reviewerOn(cb(after) ?? after.confirm_by));
  }
  return out;
}

const reachWords = (fs: readonly ReachField[]) => fs.map((f) => ({ marked: "actions a service marks as far-reaching", unknown: "requests kelso doesn't recognise", tool_definitions: "tools you haven't reviewed", sensitive: "sign-in codes, links and keys" })[f]).join(", ");

/** The page's words, one table per locale. Category names and descriptions, action labels and the summary come
 * from the gateway in the same language. */
export const text = {
  en: {
    title: "What agents may do",
    intro: "Choose what AI agents can do with your connected services without asking you. Every call is still screened and logged.",
    shortcuts: "Shortcuts",
    custom: "Custom",
    default: "default",
    shortcut: { "read-only": "Read only", "approve-writes": "Ask for changes", "trusted-writes": "Balanced", "reviewer-assisted": "Reviewer assists", "full-access": "Full access" } as Record<Shortcut, string>,
    shortcutHint: {
      "read-only": "Agents can look, but change nothing.",
      "approve-writes": "Agents ask you before every change.",
      "trusted-writes": "Agents make everyday changes; they ask before reaching people or risky actions.",
      "reviewer-assisted": "Every change asks; a reviewer agent may confirm changes and messages.",
      "full-access": "Agents act with your accounts' full rights.",
    } as Record<Shortcut, string>,
    fullAccess:
      "Agents can do anything your connected accounts can, including deleting and sending, without asking. kelso still keeps your credentials away from them, screens content and logs every call, but it can't undo what an agent did.",
    // What full access leaves in place (30 Shortcuts), by what the brokers allow new connections (stillStopped).
    fullAccessStill: "A new connection can still only read unless changes were allowed on its broker.",
    fullAccessStillAll: "A new connection can still only read until changes are allowed on its broker (see Brokers).",
    fullAccessStillOn: (brokers: readonly string[]) => `A new connection on ${brokers.join(", ")} can still only read until changes are allowed there (see Brokers).`,
    fullAccessStillLimits: "A broker's own limits still hold.",
    fullAccessStillLabel: "Still stopped",
    heldBack: (fs: readonly ReachField[]) => `Still held back: ${reachWords(fs)}.`,
    heldBackHere: (fs: readonly ReachField[]) => `Your settings allow these, and an admin's setting for this connection or what it keeps still holds them back: ${reachWords(fs)}.`,
    reachesFurther: (name: string, fs: readonly ReachField[]) => `Reaches further than ${name}: ${reachWords(fs)}.`,
    openRest: "Allow these too",
    notReached: (labels: readonly string[]) => {
      const names = labels.length > 1 ? `${labels.slice(0, -1).join(", ")} and ${labels.at(-1)!}` : labels.join("");
      return `A change here doesn't reach ${names} where ${labels.length > 1 ? "they have their" : "it has its"} own values (see Per service).`;
    },
    sensitiveByRule: (labels: string) => `A lock or a data rule in the policy still holds some sign-in codes, links or keys back${labels ? ` for ${labels}` : ""}.`,
    reachTitle: "How far Allowed reaches",
    reachHint: "What an allowed category includes. A rule, a setting for one action and the limits on the broker still hold.",
    reach: {
      marked: { name: "Far-reaching actions", hint: "Actions a service marks because they reach further than others, such as a search across everything the account can read." },
      unknown: { name: "Requests kelso doesn't recognise", hint: "Requests to a service that match no action kelso knows. Where a single action asks or is forbidden, a change among them still asks, as it could be that one." },
      tool_definitions: { name: "A service's own tools", hint: "On any version, a tool also runs when nobody reviewed it or it changed since. The log says which version ran." },
      sensitive: { name: "Sign-in codes, links and keys", hint: "Those that kelso recognises reach the agent, marked, when you let them. Whoever tricks this agent can use such a code. kelso marks what it recognises; it can miss some. Some services have tools of their own that kelso can't filter as well: those stay closed until you let these through." },
    } as Record<ReachField, { name: string; hint: string }>,
    reachValue: {
      own_choice: "Need your choice", follow: "Follow their category",
      deny: "Refused", reads: "Reads only", reads_ask: "Reads; changes ask me", allow: "Follow the categories",
      pinned: "Only the version you reviewed", any: "Any version, reviewed or not",
      hold: "Held back", mark: "Reach the agent, marked",
    } as Record<Reach[ReachField], string>,
    perm: { allow: "Allowed", ask: "Ask me", deny: "Forbidden" } as Record<Perm, string>,
    permShort: { allow: "Allowed", ask: "Ask me", deny: "Forbid" } as Record<Perm, string>,
    permMeans: {
      allow: "Agents do it without asking. Every call is still logged.",
      ask: "Agents wait until you confirm.",
      deny: "Agents can't do it; they're told why.",
    } as Record<Perm, string>,
    riskyAllowed: "kelso can't undo what an agent deletes, pays or shares.",
    categoriesTitle: "Action categories",
    categoriesHint: "An action in several categories gets the strictest setting.",
    rulesNote: (n: number) => (n === 1 ? "A rule on the Policy page also applies. The strictest outcome wins." : `${n} rules on the Policy page also apply. The strictest outcome wins.`),
    viewRules: "View rules",
    rulesTab: "Policy rules",
    steering: "Protection against steering agents through other people's text",
    steeringOn: "Ask before acting on other people's text",
    steeringHint:
      "Partial protection. kelso asks before an agent that read other people's text through kelso sends or publishes something. It can't see what agents read elsewhere (a web page, a file, another tool), and it can't stop an agent from sending data out through tools that don't go through kelso.",
    steeringPerService: "Some services have their own setting (see Per service).",
    sendAsYou: "Send as you",
    sendAsYouHint:
      "Messages and edits an agent sends as you, from your own Slack or Mattermost account. A bot's account isn't covered: Outward decides for it. The stricter of this and Outward applies.",
    sendAsYouAsWorkspace: (v: string) => `As above (${v})`,
    whatChanges: "What changes",
    nothingChanges: "No action changes. Save to keep the new setting.",
    nothingYet: "This holds for the services you connect.",
    becomes: { allow: "Will run without asking", ask: "Will ask you first", deny: "Will be forbidden" } as Record<Perm, string>,
    needsRule: "Will need a policy rule",
    loosens: "This loosens what agents may do: saving asks for your passkey.",
    keeps: (labels: string[]) =>
      `Not for ${labels.length === 1 ? "this personal connection of another member, which keeps the settings it has until its owner follows" : "these personal connections of other members, which keep the settings they have until their owner follows"} the workspace again: ${labels.join(", ")}`,
    keepsLabel: "Stays as it is",
    reached: {
      label: "Can use it at once",
      names: (names: string) => `${names}, within what each of them was given.`,
      none: "None of your agents or apps that this page knows of.",
      unread: "Your signed-in agents and apps couldn't be read. It holds for all of them.",
      unknown: "This page can't tell which of your agents and apps can use the change.",
      others: "Other members' agents and apps can use it too, within what they were given. They aren't named here.",
    },
    tightens: "This only tightens what agents may do: it saves at once.",
    advanced: "Advanced",
    advancedHint: "Per service, how far Allowed reaches, who confirms, risky actions in a group",
    differ: (n: number) => (n === 0 ? "All services follow these settings" : n === 1 ? "1 service has its own settings" : `${n} services have their own settings`),
    perService: "Per service",
    perServiceHint: "A service follows the settings above until you change it here or choose a shortcut for it. Its actions follow their category until you set them.",
    noServices: "No services are connected yet.",
    asWorkspace: "Same as above",
    own: "Own settings",
    resetService: "Reset to workspace",
    asCategory: (cat: string, p: string) => `as ${cat}: ${p}`,
    set: "Set",
    useCategory: "Follow category",
    explicit: "Need your choice before agents can use them",
    notSet: "Not set: agents can't use it",
    changedSince: "Changed since you set it: it now follows its category.",
    ruleDecides: "A policy rule decides",
    follows: (ops: string[], p: string) => `${p}, because it also does what ${ops.join(", ")} does`,
    steeringService: "Protection against steering",
    steeringAsWorkspace: (v: string) => `As above (${v})`,
    off: "Off",
    ask: "Ask",
    whoConfirms: "Who confirms changes and messages",
    whoConfirmsHint: "The person here is the owner. A reviewer agent can also confirm when selected; Approvers decide only when a policy rule names them. Risky actions always need a person.",
    onlyMe: "Only me",
    meOrReviewer: "Me or a reviewer agent",
    touch: "Risky actions in a group",
    touchHint: "With one touch each, every risky request is approved on its own with your passkey.",
    touchEach: "One touch each",
    touchGroup: "Can be approved together",
    alwaysYours: "Always yours",
    alwaysYoursText:
      "Credentials, keys, these settings, new connections, trust and other people's approvals. An agent can change some of them, but only after your passkey: when you confirm what it proposes, or for a short time in setup mode.",
    unsaved: "Unsaved changes",
    discard: "Discard",
    save: "Save",
    saveWithPasskey: "Save with passkey",
    saving: "Saving…",
    saved: (v: number) => `Saved as policy version ${v}.`,
    readOnly: "You can see these settings; changing them needs the Change policy permission.",
    noPolicy: "Nobody has chosen yet, so the defaults apply. What you choose here holds for every connection you add, unless you give one settings of its own.",
    notChosen: "Nobody has chosen yet",
    keepDefaults: "Keep these",
    addConnection: "Add a connection",
    stepUpTitle: "Change what agents may do",
    summaryLabel: "After the change",
    previewing: "Working out what changes…",
    loading: "permission settings",
    actions: (n: number) => (n === 1 ? "1 action" : `${n} actions`),
    actionsChange: (n: number) => (n === 1 ? "1 action changes" : `${n} actions change`),
    more: (n: number) => `and ${n} more`,
    workspace: "All services",
    stepUp: { heading: "Confirm with your passkey", description: "Your passkey prompt names only this site. Check here what you are confirming.", cancel: "Cancel", confirm: "Confirm with passkey", loadingReview: "Loading what you will confirm…", changedReview: "The gateway’s details changed. Review them before confirming.", waiting: "Waiting for your passkey…", signs: "What your passkey signs", sign: "Sign with passkey" },
  },
};

export type Text = (typeof text)["en"];

/** signedAs is how the gateway's step-up details begin to name what loosens for the workspace (the gateway's display
 * words, looseningtext.go): a line of the page that says the same change goes with that detail. */
export const signedAs = {
  read: "Agents may read and search more.",
  write: "Agents may make more changes inside a service.",
  outward: "Agents may send and publish more.",
  high_risk: "Agents may take more risky actions.",
  send_as_you: "Agents may send more messages as you.",
  unknown: "Agents may make more requests kelso cannot classify.",
  marked: "Actions that reach further than usual,",
  tool_definitions: "Tools may run on any definition, reviewed or not.",
  sensitive: "Sensitive text: ",
  steering: "Protection against instructions found in service content is turned off.",
} as const;

/** stillStopped is what full access leaves in place for connections made from now on. brokers is undefined where the reader
 * can't see them: then it is a condition, true either way, as it is while an active broker is offline and so reports no
 * mode. A broker in confirmed mode has no cap of its own for them: the
 * owner confirms what each may do. */
export function stillStopped(t: Text, brokers: readonly Pick<Schemas["Broker"], "id" | "name" | "status" | "settings" | "management_mode">[] | undefined): string {
  const active = brokers?.filter((b) => b.status === "active");
  if (!active?.length || active.some((b) => !b.management_mode || (!b.settings && b.management_mode !== "confirmed"))) return t.fullAccessStill;
  const reads = active.filter((b) => b.management_mode !== "confirmed" && b.settings?.creation_cap.access === "read");
  if (reads.length === active.length) return t.fullAccessStillAll;
  return reads.length ? t.fullAccessStillOn(reads.map((b) => b.name || b.id)) : t.fullAccessStillLimits;
}

/** stepUpLines are the step-up dialog's lines: the changes category by category, then action by action, the full-access
 * warning when the draft is full access, and the summary after the change unless that warning says it all. */
export function stepUpLines(t: Text, names: Record<string, string>, before: Settings, after: Settings, changes: ActionChange[], summary: string, services: Record<string, string> = {}, still: string = t.fullAccessStill): Change["lines"] {
  const lines: Change["lines"] = [];
  const signs = (loosens: boolean, text: string | undefined) => (loosens && text ? { signs: text } : {});
  const rank = { allow: 0, ask: 1, deny: 2 } as const;
  for (const c of categoryChanges(before, after, services))
    lines.push({ label: c.service ? `${c.service} · ${names[c.category] ?? c.category}` : (names[c.category] ?? c.category), value: `${t.perm[c.from]} → ${t.perm[c.to]}`, ...signs(!c.service && rank[c.to] < rank[c.from], signedAs[c.category]) });
  for (const p of perms) {
    const xs = changes.filter((c) => c.to === p);
    if (xs.length) lines.push({ label: t.becomes[p], value: xs.map((x) => `${x.label} (${x.service})`).join(", ") });
  }
  for (const x of settingChanges(t, before, after, services)) lines.push({ label: x.label, value: x.value, ...signs(x.loosens, x.of && signedAs[x.of]) });
  const full = shortcutOf(fourOf(after), after.confirm_by) === "full-access";
  if (full && shortcutOf(fourOf(before), before.confirm_by) !== "full-access") {
    lines.push({ label: t.shortcut["full-access"], value: t.fullAccess }, { label: t.fullAccessStillLabel, value: still });
    if (!Object.keys(after.services ?? {}).length) return lines;
  }
  if (summary) lines.push({ label: t.summaryLabel, value: summary });
  return lines;
}
