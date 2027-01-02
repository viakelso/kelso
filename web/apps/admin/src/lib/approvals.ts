// The approvals inbox's logic (22 Screens: Approvals inbox; 08 Approvals), apart from the screens so it is tested on
// its own: how the waiting requests group (30 Approving in bulk), which may be approved together, how a refreshed list merges into the shown one without moving
// what the person is looking at, the history filters and the labels a card shows.

import type { Schemas } from "@kelso/sdk-ts";

import { day, dayRange } from "./days";

type Approval = Schemas["Approval"];

/** The statuses after a decision: the history tab's "any". */
export const decidedStatuses: Schemas["ApprovalStatus"][] = ["approved", "executing", "executed", "denied", "expired", "cancelled", "failed", "unknown"];

/** MaxBatch is the most approvals one passkey touch approves (30 Approving in bulk). */
export const maxBatch = 20;

/**
 * groupable reports whether a may be approved together with others: pending, the caller may decide it, and the
 * gateway gave no reason to approve it on its own (single_reason). The gateway checks it again when it builds the
 * statement.
 */
export function groupable(a: Approval): boolean {
  return a.status === "pending" && a.can_decide === true && !a.single_reason;
}

/** Why a request is approved on its own, in the inbox's words. */
export const singleReasonText: Record<NonNullable<Approval["single_reason"]>, string> = {
  not_own: "another member's request",
  internal: "a content release",
  taint: "asked after reading outside content",
  high_risk: "a risky action",
  service: "the service asks for a person",
};

/** How many requests of each single_reason, as a phrase: "1 risky action", "2 asked after the agent read…". */
const reasonCount: Record<NonNullable<Approval["single_reason"]>, (n: number) => string> = {
  not_own: (n) => (n === 1 ? "1 request of another member" : `${n} requests of other members`),
  internal: (n) => (n === 1 ? "1 content release" : `${n} content releases`),
  taint: (n) => `${n} asked after the agent read outside content`,
  high_risk: (n) => (n === 1 ? "1 risky action" : `${n} risky actions`),
  service: (n) => n === 1 ? "1 service question" : `${n} service questions`,
};

/**
 * excludedText says which waiting requests "approve all" leaves out and why, for the line next to the button:
 * "Not included: 1 risky action and 1 asked after the agent read outside content. Each needs its own approval, below."
 * Empty when nothing is left out.
 */
export function excludedText(single: Approval[]): string {
  if (!single.length) return "";
  const n = new Map<NonNullable<Approval["single_reason"]>, number>();
  for (const a of single) if (a.single_reason) n.set(a.single_reason, (n.get(a.single_reason) ?? 0) + 1);
  const parts = (["high_risk", "taint", "not_own", "internal", "service"] as const).filter((r) => n.has(r)).map((r) => reasonCount[r](n.get(r)!));
  const other = single.length - [...n.values()].reduce((x, y) => x + y, 0);
  if (other) parts.push(other === 1 ? "1 other request" : `${other} other requests`);
  const list = parts.length > 1 ? `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}` : parts[0]!;
  return `Not included: ${list}. ${single.length === 1 ? "It needs" : "Each needs"} its own approval, below.`;
}

/** A group of the inbox: the pending requests of one account, service and action. */
export interface InboxGroup {
  key: string;
  account: string;
  service: string;
  action: string;
  items: Approval[];
}

/**
 * groupsOf groups the groupable requests by the gateway's group (account, service and action), largest first and
 * then in the order they first appear; the rest are the ones approved one by one.
 */
export function groupsOf(items: Approval[]): { groups: InboxGroup[]; single: Approval[] } {
  const byKey = new Map<string, InboxGroup>();
  const single: Approval[] = [];
  for (const a of items) {
    if (!groupable(a)) {
      if (a.status === "pending" && a.can_decide === true) single.push(a);
      continue;
    }
    const g = a.group;
    const key = g?.key ?? `${a.connection}\u0000${opName(a.op)}`;
    let e = byKey.get(key);
    if (!e) {
      e = { key, account: g?.connection_label ?? a.connection_label ?? g?.connection ?? a.connection, service: g?.service ?? "", action: g?.action ?? opName(a.op), items: [] };
      byKey.set(key, e);
    }
    e.items.push(a);
  }
  const groups = [...byKey.values()];
  const first = new Map(groups.map((g, i) => [g.key, i]));
  groups.sort((x, y) => y.items.length - x.items.length || first.get(x.key)! - first.get(y.key)!);
  return { groups, single };
}

/** batchHref is the review page for up to maxBatch of ids; of is how many there were, for "the first 20 of 140". */
export function batchHref(ids: string[]): string {
  const q = new URLSearchParams({ ids: ids.slice(0, maxBatch).join(",") });
  if (ids.length > maxBatch) q.set("of", String(ids.length));
  return `/approvals/batch?${q.toString().replace(/%2C/g, ",")}`;
}

/**
 * merge folds a refreshed list of waiting approvals into the shown one without moving it: shown approvals keep their
 * place and take their fresh state, ones no longer waiting leave (they can't be decided here any more), and new ones
 * are held back as arrivals until the person shows them.
 */
export function merge(shown: Approval[], fresh: Approval[]): { list: Approval[]; arrived: Approval[]; gone: Approval[] } {
  const byId = new Map(fresh.map((a) => [a.id, a]));
  const known = new Set(shown.map((a) => a.id));
  const list: Approval[] = [];
  const gone: Approval[] = [];
  for (const a of shown) {
    const f = byId.get(a.id);
    if (f && f.status === "pending") list.push(f);
    else gone.push(a);
  }
  return { list, arrived: fresh.filter((a) => !known.has(a.id) && a.status === "pending"), gone };
}

/** The history tab's filters, as the page's query keeps them. */
export interface HistoryFilter {
  status: "" | Schemas["ApprovalStatus"];
  connection: string;
  op: string;
  requester: string;
  since: string; // yyyy-mm-dd, local day
  until: string; // yyyy-mm-dd, inclusive local day
}

export const noFilter: HistoryFilter = { status: "", connection: "", op: "", requester: "", since: "", until: "" };

/** filterOf reads the filters from the page's query; anything malformed is dropped. */
export function filterOf(q: URLSearchParams): HistoryFilter {
  const status = q.get("status") ?? "";
  return {
    status: (decidedStatuses as string[]).includes(status) ? (status as Schemas["ApprovalStatus"]) : "",
    connection: /^con_[a-z0-9]+$/.test(q.get("connection") ?? "") ? q.get("connection")! : "",
    op: (q.get("op") ?? "").trim().slice(0, 200),
    requester: (q.get("requester") ?? "").trim().slice(0, 200),
    since: day.test(q.get("since") ?? "") ? q.get("since")! : "",
    until: day.test(q.get("until") ?? "") ? q.get("until")! : "",
  };
}

/** queryOf writes the filters into a page query (tab=history plus the set filters). */
export function queryOf(f: HistoryFilter): string {
  const q = new URLSearchParams({ tab: "history" });
  for (const k of ["status", "connection", "op", "requester", "since", "until"] as const) if (f[k]) q.set(k, f[k]);
  return q.toString();
}

/** listQuery turns the filters into listApprovals' query: local days become the instants they start and end at. */
export function listQuery(f: HistoryFilter): { status: Schemas["ApprovalStatus"][]; connection?: string; op?: string; requester?: string; since?: string; until?: string } {
  return {
    status: f.status ? [f.status] : decidedStatuses,
    ...(f.connection ? { connection: f.connection } : {}),
    ...(f.op ? { op: f.op } : {}),
    ...(f.requester ? { requester: f.requester } : {}),
    ...dayRange(f.since, f.until),
  };
}

/** A label on an approval card: what makes the request riskier or its input untrusted. */
export interface RiskLabel {
  text: string;
  tone: "destructive" | "warning" | "outline";
  title: string;
}

/** What each effect means: a label, and a sentence of riskWhy for the risky ones. */
const effectText: Record<string, { text: string; why: string }> = {
  irreversible: { text: "can't be undone", why: "It can't be undone." },
  destructive: { text: "deletes or overwrites", why: "It deletes or overwrites data." },
  money: { text: "moves money", why: "It moves money." },
  security: { text: "changes access", why: "It changes who can access what." },
  outward: { text: "others see it", why: "" },
};
/** Opening a browser profile changes nobody's access, but the gateway marks it so: it gives the agent what the profile is signed in to. */
const effectOf = (a: Approval, e: string) =>
  e === "security" && a.op?.startsWith("kelso.browser.open@")
    ? { text: "uses signed-in accounts", why: "The agent can act as whoever is signed in to websites in this browser." }
    : effectText[e];
const riskyEffects = ["irreversible", "destructive", "money", "security"];

/** labels lists an approval's passkey floor, taint, confidentiality and effects in plain words, the riskiest first. */
export function labels(a: Approval): RiskLabel[] {
  const out: RiskLabel[] = [];
  if (a.critical) out.push({ text: "a person decides", tone: "destructive", title: "a risky action: a person decides it with a passkey, never a reviewer agent" });
  const taint = a.context?.taint;
  if (taint === "high") out.push({ text: "read suspicious content", tone: "destructive", title: "the agent read untrusted content that tripped screening" });
  else if (taint === "base") out.push({ text: "read outside content", tone: "warning", title: "the agent read content from outside before asking" });
  const conf = a.context?.conf_max;
  if (conf && conf !== "public") out.push({ text: `read ${conf} data`, tone: "outline", title: `the agent read data labelled ${conf}` });
  if (a.context?.escapes?.length) out.push({ text: "hidden characters", tone: "warning", title: "hidden or look-alike characters were made visible" });
  for (const e of a.effects) out.push({ text: effectOf(a, e)?.text ?? e, tone: riskyEffects.includes(e) ? "warning" : "outline", title: e });
  return out;
}

/**
 * riskWhy says in a sentence or two why a request needs care, for the risky ones only (a risky effect, outside
 * content read first, hidden characters, a passkey floor); empty for an ordinary request.
 */
export function riskWhy(a: Approval): string {
  const out: string[] = [];
  for (const e of a.effects) if (riskyEffects.includes(e)) out.push(effectOf(a, e)!.why);
  const taint = a.context?.taint;
  if (taint === "high") out.push("The agent read content that tripped screening just before asking: it may have been steered.");
  else if (taint === "base") out.push("The agent read content from outside just before asking: check that the targets are what you expect.");
  if (a.context?.escapes?.length) out.push("Hidden or look-alike characters are shown as codes.");
  if (!out.length && a.critical) out.push("Only a person can approve it.");
  return out.join(" ");
}

/** targets is the approval's bound target fields as "key value" pairs, in a stable order. */
export function targets(a: Approval): [string, string][] {
  return Object.entries(a.bind ?? {}).sort(([x], [y]) => x.localeCompare(y));
}

/** The kind of a principal id, for "who asked". */
export function principalKind(id: string): string {
  const p = id.slice(0, 4);
  return p === "usr_" ? "user" : p === "agt_" ? "agent" : p === "dev_" ? "device" : p === "svc_" ? "service" : "caller";
}

/** opName is an op without its version, for display next to op@version. */
export const opName = (op: string) => op.replace(/@\d+$/, "");
