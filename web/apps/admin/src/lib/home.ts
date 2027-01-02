// The owner home's pure parts (22 Screens: Home): what needs the owner, summed up from the pages' own lists. The
// screen (screens/home.tsx) reads each list with the endpoint its page uses; this only counts, orders and names.

import type { Schemas } from "@kelso/sdk-ts";

import { type HealthState, sortReports } from "./health";
import { homeText } from "./home-i18n";
import type { Lang } from "./permissions";

type Approval = Schemas["Approval"];
type Broker = Schemas["Broker"];
type Watch = Schemas["Watch"];
type Report = Schemas["ConnectionHealthReport"];
type Issue = Schemas["ConnectionHealthIssue"];
type AuditEntry = Schemas["AuditEntry"];
type Me = Schemas["Me"];

/** The most pages of pending approvals, and of watches, the home reads (200 each); past that it says "more than". */
export const listPages = 5;
export const listPageSize = 200;

/** What the home read of a paged list: complete is false when there was more than it reads. */
export interface Read<T> {
  items: T[];
  complete: boolean;
}

/** readPages follows a list's cursor for at most pages pages. */
export async function readPages<T>(page: (cursor: string | undefined) => Promise<{ items: T[]; complete: boolean; next?: string }>, pages = listPages): Promise<Read<T>> {
  const items: T[] = [];
  let cursor: string | undefined;
  for (let i = 0; i < pages; i++) {
    const pg = await page(cursor);
    items.push(...pg.items);
    if (pg.complete || !pg.next) return { items, complete: true };
    cursor = pg.next;
  }
  return { items, complete: false };
}

export interface PendingSummary {
  count: number;
  /** True when there are more pending than the home read. */
  more: boolean;
  oldest?: Approval;
}

/** pendingSummary counts the pending approvals read and finds the one waiting longest. */
export function pendingSummary(items: readonly Approval[], complete: boolean): PendingSummary {
  let oldest: Approval | undefined;
  for (const a of items) if (!oldest || Date.parse(a.created_at) < Date.parse(oldest.created_at)) oldest = a;
  return { count: items.length, more: !complete, ...(oldest ? { oldest } : {}) };
}

export interface HealthSummary {
  counts: Record<HealthState, number>;
  total: number;
  /** The issues of failing and attention connections, errors first, then by the connections' order. */
  issues: { r: Report; i: Issue }[];
}

const severityRank: Record<Issue["severity"], number> = { error: 0, warning: 1, info: 2 };

/** healthSummary counts connections by state and lists the issues that need someone. */
export function healthSummary(reports: readonly Report[]): HealthSummary {
  const counts: Record<HealthState, number> = { failing: 0, attention: 0, unknown: 0, ok: 0, inactive: 0 };
  const issues: { r: Report; i: Issue }[] = [];
  for (const r of sortReports(reports)) {
    counts[r.state]++;
    if (r.state === "failing" || r.state === "attention") for (const i of r.issues) issues.push({ r, i });
  }
  issues.sort((a, b) => severityRank[a.i.severity] - severityRank[b.i.severity]);
  return { counts, total: reports.length, issues };
}

export interface BrokerSummary {
  online: Broker[];
  offline: Broker[];
  /** Registered brokers waiting for an owner to compare the SAS and approve them. */
  pending: Broker[];
}

/** brokerSummary splits the active brokers by their tunnel and lists those waiting for approval; revoked ones are left out. */
export function brokerSummary(brokers: readonly Broker[]): BrokerSummary {
  const out: BrokerSummary = { online: [], offline: [], pending: [] };
  for (const b of brokers) {
    if (b.status === "pending") out.pending.push(b);
    else if (b.status === "active") (b.connected ? out.online : out.offline).push(b);
  }
  return out;
}

/** brokerName is a broker's name, or its id when it has none. */
export const brokerName = (b: Pick<Broker, "id" | "name">) => b.name || b.id;

export const storeModeText = homeText.en.brokers.store;

/** What the admin may manage on a broker, by the management mode its host set (27); a connected broker reports it. */
export const managementModeText = homeText.en.brokers.management;

/** The scopes (any of) each area's endpoint needs (gateway scopeOf); approvals need none, each caller sees its own. */
export const areaScopes = {
  health: ["admin:connections", "admin:personal_connections"],
  brokers: ["admin:brokers"],
  watches: ["events:watch", "events:read", "admin:connections"],
  watchKinds: ["events:watch", "admin:connections"],
  audit: ["audit:read"],
  policy: ["admin:policy"],
  apps: ["admin:apps"],
  sharedConnections: ["admin:connections"],
} as const satisfies Record<string, readonly string[]>;

/** mayRead says whether a session with these scopes may read an area: one it can't isn't requested at all. */
export const mayRead = (scopes: readonly string[] | undefined, area: keyof typeof areaScopes) => areaScopes[area].some((s) => scopes?.includes(s));

/** A watch that isn't working as asked: its source is slow or failing, or something other than its owner paused it. */
export interface WatchProblem {
  w: Watch;
  level: "failing" | "degraded" | "paused";
  text: string;
}

/** watchProblems lists the watches that need someone, failing first; a watch its owner paused is no problem. */
export function watchProblems(watches: readonly Watch[], lang: Lang = "en"): WatchProblem[] {
  const t = homeText[lang].watches;
  const out: WatchProblem[] = [];
  for (const w of watches) {
    if (w.status === "paused") {
      if (w.paused_reason && w.paused_reason !== "user") out.push({ w, level: "paused", text: t.paused[w.paused_reason] ?? w.paused_reason });
      continue;
    }
    if (w.source_status === "failing" || w.source_status === "degraded") {
      // A reason code the admin doesn't know is shown as the code; a known one keeps its code as a secondary hint.
      const why = w.source_reason ? (t.reasons[w.source_reason] ? `${t.reasons[w.source_reason]} (${w.source_reason})` : w.source_reason) : undefined;
      out.push({ w, level: w.source_status, text: `${t.level[w.source_status]}${why ? `: ${why}` : ""}` });
    }
  }
  const rank = { failing: 0, degraded: 1, paused: 2 };
  return out.sort((a, b) => rank[a.level] - rank[b.level]);
}

/** How far back the home looks for notable audit entries, in days; the Audit page has the rest. */
export const auditDays = 7;

/** auditSince is where the home's window starts at now: the API's since (entries inserted at or after it). */
export const auditSince = (now: number) => new Date(now - auditDays * 86_400_000).toISOString();

/**
 * The most pages of auditPageSize entries of each kind (config, admin) one read of the home takes. The window is the
 * last auditDays days of those kinds, by the API's kind and since filters, not the log's latest entries of every kind:
 * calls fill a busy log's latest thousands of entries within the hour, and a window counted that way showed no change
 * from a few hours back while it said "the last 7 days". A week with more than these pages of config and admin
 * entries is read on at the next refresh (ChangesSeen.more).
 */
export const auditPageSize = 1000;
export const auditPages = 3;

/** How many notable changes the home shows; the audit log has the rest. */
export const notableShown = 6;

/** The events the home calls notable: policy activations, credential and connection changes (a ceiling the broker changed included) and broker approvals or revocations. */
const notable: Record<string, string> = {
  "policy.activated": "Policy activated",
  "connection.credential_put": "Credential stored",
  "connection.credential_rotate": "Credential rotated",
  "connection.oauth_completed": "Signed in to a service",
  "connection.created": "Connection created",
  "connection.removed": "Connection removed",
  "connection.drafts_ended": "Drafts of a connection that ended",
  "connection.disabled": "Connection disabled",
  "connection.ceiling_changed": "Connection ceiling changed",
  "connection.record_changed": "Connection record changed at its broker",
  "connection.disabled_at_broker": "Connection disabled at its broker",
  "connection.deleted_at_broker": "Connection was deleted on its broker's host",
  "connection.enabled_at_broker": "Connection enabled on its broker's host",
  "connection.kept_disabled": "Connection stays disabled after a change on its broker's host",
  "broker.approved": "Broker approved",
  "broker.revoked": "Broker revoked",
  "broker.store_restored": "Broker came back with an older store",
  "broker.renewed_after_expiry": "Broker came back after its certificate had expired",
  "broker.rejoined": "Broker joined again with a new token",
  "broker.settings_narrowed": "Broker settings narrowed",
};

export interface NotableEvent {
  seq: number;
  time: string;
  title: string;
  event: string;
  /** What it was about: the policy version, the connection's label or the broker, as the entry names it. */
  subject?: string;
  /** The connection's id, when the entry names one but not its label (an entry from before it was recorded). */
  connection?: string;
  /** The policy version, when the entry names one (the subject then says "version N"). */
  version?: number;
  widening?: boolean;
  /** The refusal's code when the action failed (a credential put the broker refused, say): the entry records tries too. */
  failed?: string;
}

const str = (v: unknown) => (typeof v === "string" && v ? v : undefined);

/** wholeEntry has the members of both parts of an entry as one object; an object that lies in both is merged. */
export function wholeEntry(e: Pick<AuditEntry, "entry" | "content">): Record<string, unknown> | undefined {
  if (!e.entry) return undefined;
  const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
  const merge = (a: Record<string, unknown>, b: Record<string, unknown>): Record<string, unknown> => {
    const out = { ...a };
    for (const [k, v] of Object.entries(b)) {
      const have = out[k];
      out[k] = isObject(have) && isObject(v) ? merge(have, v) : v;
    }
    return out;
  };
  return merge(e.entry, e.content ?? {});
}

/** notableEvents picks the notable entries, newest first, at most n. */
export function notableEvents(entries: readonly AuditEntry[], n = notableShown): NotableEvent[] {
  const out: NotableEvent[] = [];
  for (const e of entries) {
    const x = wholeEntry(e);
    const event = str(x?.event);
    if (!x || !event || !(event in notable)) continue;
    const version = typeof x.version === "number" ? `version ${x.version}` : undefined;
    const subject = version ?? str(x.label) ?? str(x.connection) ?? str(x.broker);
    const bare = !version && !str(x.label) ? str(x.connection) : undefined;
    const outcome = str(x.outcome);
    // clipped: done, with less than was asked because the broker allows no more (the gateway counts it as applied too).
    const failed = outcome && outcome !== "ok" && outcome !== "clipped" ? outcome : undefined;
    out.push({ seq: e.seq, time: e.time, title: notable[event]!, event, ...(subject ? { subject } : {}), ...(bare ? { connection: bare } : {}), ...(typeof x.version === "number" ? { version: x.version } : {}), ...(x.widening === true ? { widening: true } : {}), ...(failed ? { failed } : {}) });
  }
  return out.sort((a, b) => b.seq - a.seq).slice(0, n);
}

/** subjectOf is what a change row names: an entry that names a connection only by id shows its label from labels
 * (connection id to label, as the health reports have it) when known, like the rows whose entry has the label. */
export function subjectOf(e: NotableEvent, labels: ReadonlyMap<string, string>): string | undefined {
  return (e.connection ? labels.get(e.connection) : undefined) ?? e.subject;
}

/** What the home keeps of the audit log between polls, so a poll reads only the entries after the last it read. */
export interface ChangesSeen {
  /** The highest sequence number read so far, by kind. */
  seen: Record<"config" | "admin", number>;
  /** The newest notable events read. */
  events: NotableEvent[];
  /** A kind had more entries than one read takes: the next refresh reads on from seen. */
  more: boolean;
}

type AuditPage = Pick<Schemas["AuditEntryPage"], "items" | "complete">;

/**
 * recentChanges reads the config and admin entries of the last auditDays days (the API's kind and since filters), at
 * most auditPages pages of each kind per read, and keeps the notable ones. Later reads ask only for what came after
 * the last entry read of each kind, so a poll costs two short pages, and events that have left the window are dropped.
 */
export async function recentChanges(list: (q: { since_seq: number; kind: "config" | "admin"; since: string; limit: number }) => Promise<AuditPage>, prev: ChangesSeen | undefined, now: number): Promise<ChangesSeen> {
  const since = auditSince(now);
  const seen = { ...(prev?.seen ?? { config: 0, admin: 0 }) };
  let more = false;
  const fresh = await Promise.all(
    (["config", "admin"] as const).map(async (kind) => {
      const out: AuditEntry[] = [];
      for (let i = 0; ; i++) {
        const pg = await list({ since_seq: seen[kind], kind, since, limit: auditPageSize });
        out.push(...pg.items);
        for (const e of pg.items) seen[kind] = Math.max(seen[kind], e.seq);
        if (pg.complete || !pg.items.length) break;
        if (i + 1 >= auditPages) {
          more = true;
          break;
        }
      }
      return out;
    }),
  );
  return { seen, more, events: mergeEvents(prev?.events ?? [], notableEvents(fresh.flat()), since) };
}

/** mergeEvents adds newly read notable events to those kept, drops those older than since, newest first, at most n. */
export function mergeEvents(kept: readonly NotableEvent[], fresh: readonly NotableEvent[], since: string, n = notableShown): NotableEvent[] {
  const from = Date.parse(since);
  return [...new Map([...kept, ...fresh].map((e) => [e.seq, e])).values()]
    .filter((e) => !(Date.parse(e.time) < from))
    .sort((a, b) => b.seq - a.seq)
    .slice(0, n);
}

export interface SessionLeft {
  /** Milliseconds until the session ends if nothing else happens (idle, or the absolute end if sooner). */
  ms: number;
  /** The absolute end, when the session has one. */
  ends?: number;
  /** True when idleness ends it first. */
  idle: boolean;
}

/** sessionLeft is how long the session has left at now, from the session's deadline and the absolute expiry. */
export function sessionLeft(me: Pick<Me, "session_expires_at"> | null, deadline: number | null, now: number): SessionLeft | undefined {
  if (!me || deadline === null) return undefined;
  const ends = me.session_expires_at ? Date.parse(me.session_expires_at) : NaN;
  const abs = Number.isNaN(ends) ? undefined : ends;
  return { ms: Math.max(0, deadline - now), ...(abs !== undefined ? { ends: abs } : {}), idle: abs === undefined || deadline < abs };
}

/** The units duration names, per locale. */
const durationUnits: Record<Lang, [sec: string, min: string, hr: string, days: string]> = { en: ["s", "min", "h", "days"] };

/** duration formats a length of time for people: "45 s", "12 min", "3 h 5 min", "2 days". */
export function duration(ms: number, lang: Lang = "en"): string {
  const [sec, min, hr, days] = durationUnits[lang];
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s} ${sec}`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} ${min}`;
  const h = Math.floor(m / 60);
  if (h < 48) return m % 60 ? `${h} ${hr} ${m % 60} ${min}` : `${h} ${hr}`;
  return `${Math.floor(h / 24)} ${days}`;
}

/** One step of the first run, with where it is done. */
export interface SetupStep {
  id: "broker" | "connection" | "credential" | "permissions" | "agent";
  /** preset: nobody decided it, and what every workspace starts with is in force; it holds up nothing. */
  state: "done" | "waiting" | "todo" | "preset";
  to: string;
}

export interface Setup {
  steps: SetupStep[];
  done: boolean;
  /** The steps without which no agent can use an account (broker, connection, credential) are done. */
  core: boolean;
}

/** waitingForAdoption identifies a connection that cannot take calls until somebody reviews it. */
export const waitingForAdoption = (r: Pick<Report, "issues">): boolean => r.issues.some((i) => i.code === "pending");

/** What else the first run reads, each left out when the session can't read it (the step is then left out too). */
export interface SetupExtra {
  /** How many CLIs, agents and apps are signed in or registered. */
  clients?: number;
  /** Whether somebody chose what agents may do: the workspace has a policy version. */
  chosen?: boolean;
}

/**
 * setupSteps is the first run as the home shows it, until it is behind the owner: a broker
 * approved, what agents may do chosen, a connection on it, a credential given to one, and a first agent, CLI or
 * app signed in. The choice comes before the connection, which would complete it on the way past. A broker that
 * registered and waits for its code to be compared is "waiting".
 * A credential counts once one is in a slot, whether or not it was checked or still works: a rejected or unchecked
 * one is a problem the verdict and Health report, not a step of the first run (an install whose only token expired
 * is not set up again). The permissions step is done only once somebody chose. With an active connection and no choice
 * it is "preset": the shortcut that every workspace has from the start applies, and the home names it. Each step links to where it is done; the credential, to the first connection
 * without one.
 */
export function setupSteps(bs: BrokerSummary, reports: readonly Report[], extra: SetupExtra = {}): Setup {
  const broker: SetupStep = { id: "broker", state: bs.online.length + bs.offline.length ? "done" : bs.pending.length ? "waiting" : "todo", to: bs.pending.length === 1 && !(bs.online.length + bs.offline.length) ? `/brokers/${bs.pending[0]!.id}` : "/brokers" };
  const adopted = reports.filter((r) => !waitingForAdoption(r));
  const live = adopted.filter((r) => r.state !== "inactive");
  const connection: SetupStep = { id: "connection", state: adopted.length ? "done" : reports.length ? "waiting" : "todo", to: !adopted.length && reports.length ? "/connections" : "/connections/new" };
  const given = adopted.some((r) => r.credential.state !== "missing");
  const next = live.find((r) => r.credential.state === "missing") ?? adopted[0];
  const credential: SetupStep = { id: "credential", state: given ? "done" : "todo", to: next ? `/connections/${encodeURIComponent(next.connection)}` : "/connections" };
  const core = [broker, connection, credential];
  const steps: SetupStep[] = [];
  steps.push(broker, { id: "permissions", state: extra.chosen ? "done" : live.length ? "preset" : "todo", to: "/settings/permissions" }, connection, credential);
  if (extra.clients !== undefined) steps.push({ id: "agent", state: extra.clients ? "done" : "todo", to: "/connect" });
  return { steps, done: steps.every((s) => s.state === "done" || s.state === "preset"), core: core.every((s) => s.state === "done") };
}
