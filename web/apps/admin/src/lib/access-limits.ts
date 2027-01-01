// How long a workspace lets agents, apps and devices keep their access (05 A workspace's own limits), in days on the page and in
// seconds in the API, one table of words per locale.

import type { Schemas } from "@kelso/sdk-ts";

import { spanText } from "./access-end-i18n";
import type { Lang } from "./permissions";

export type Limits = { idle: number; age: number };

const day = 86400;

/** daysOf is a limit as the field shows it: empty for none, and in hours where it is no whole number of days. */
export const daysOf = (seconds: number): string => (seconds % day ? spanText(seconds) : seconds ? String(seconds / day) : "");

/** secondsOf reads a field; undefined when it holds no time of a day or more. A value that the API set in hours stays as it is while
 * nobody touches it. */
export function secondsOf(field: string, was: number): number | undefined {
  const s = field.trim();
  if (s === daysOf(was)) return was;
  if (!s) return 0;
  return /^[1-9]\d{0,4}$/.test(s) && Number(s) <= 18250 ? Number(s) * day : undefined;
}

/** weekend is about how long an agent rests from Friday evening to Monday morning. */
const weekend = 3 * day;

const en = {
  loading: "How long agents keep their access",
  title: "How long agents keep their access",
  hint: "For the agents, apps and devices of everybody in this workspace, also those that somebody keeps until they end them. Empty: no limit of this workspace.",
  idle: "Longest time without use, in days",
  age: "Longest time in all, in days",
  hostIdle: (d: number, max: number) =>
    `Whoever runs this kelso: ${d ? `${spanText(d)}, unless somebody keeps the access` : "no limit"}${max ? `, and ${spanText(max)} at the longest` : ""}.`,
  hostAge: (max: number) => `Whoever runs this kelso: ${max ? spanText(max) : "no limit"}.`,
  ageHint: "The only one that also stops somebody who uses a stolen login. Everybody then connects their agents and apps again each time it is over.",
  wrong: "Whole days, from 1 to 18250, or nothing",
  tooLong: (max: number) => `At most ${spanText(max)}: that is what whoever runs this kelso allows`,
  effects: "What this does",
  reaches: "Stops within 7 days",
  told: "Its person is told, and the owners and admins for an agent of the workspace.",
  helps: {
    idle: "Using it keeps it.",
    age: "Using it doesn't help: its person has to connect it again.",
    both: "Using it keeps it where the time without use ends it. Where the longest time in all does, its person has to connect it again.",
  },
  mine: (names: string) => `${names} (yours)`,
  more: (n: number) => `${n} more`,
  member: (name: string, n: number) => `${name}: ${accesses(n)}`,
  others: (n: number, people: number) => `${accesses(n)} of ${people === 1 ? "1 other member" : `${people} other members`}`,
  ofWorkspace: (n: number) => `${n} ${n === 1 ? "agent" : "agents"} of the workspace`,
  nobody: "This ends no access within the next 7 days.",
  weekend: "An agent, app or device that rests over a weekend can lose its access, and its person has to give it again.",
  oftenEnough: (s: number) => `One use isn't enough from then on: each has to be used at least every ${every(s)}.`,
  keptOften: (s: number, host: number) => `Those that somebody keeps have to be used at least every ${every(s)}. The others end after ${spanText(host)} without use as before: whoever runs this kelso set that.`,
  loosens: "This lets accesses last longer: saving asks for your confirmation. What has ended doesn't come back.",
  none: "none",
  save: "Save",
  saveConfirmed: "Save and confirm",
  discard: "Discard",
  saving: "Saving…",
  saved: "Saved.",
  waits: (idle: number, age: number) => `the longest time without use ${idle ? spanText(idle) : "none"}, in all ${age ? spanText(age) : "none"}`,
  previewing: "Looking whom this reaches…",
  again: "Try again",
  changed: "Somebody else changed these limits in the meantime. The ones that hold now are loaded; what you entered is still here. Look at it again before you save.",
  stepUpTitle: "Let agents, apps and devices keep their access longer",
};

const every = (s: number): string => (s === day ? "day" : spanText(s));
const accesses = (n: number): string => (n === 1 ? "1 access" : `${n} accesses`);

export type LimitsText = typeof en;
export const accessLimitsText: Record<Lang, LimitsText> = { en };

/** shortForAWeekend: an agent that works on weekdays would stop over the weekend. */
export const shortForAWeekend = (l: Limits): boolean => l.idle > 0 && l.idle < weekend;

/** helps says whether using an access keeps it, by which limit gets shorter. */
export function helps(t: LimitsText, was: Limits, next: Limits): string | undefined {
  const shorter = (k: keyof Limits) => next[k] > 0 && (was[k] === 0 || next[k] < was[k]);
  if (shorter("idle")) return shorter("age") ? t.helps.both : t.helps.idle;
  return shorter("age") ? t.helps.age : undefined;
}

/** often says how often an access has to be used under a time without use. Whoever runs kelso ends one that nobody keeps after their
 * own time (0: none), if that is shorter. */
export const often = (t: LimitsText, idle: number, host: number): string => (host && idle > host ? t.keptOften(idle, host) : t.oftenEnough(idle));

/** inEffect is what really ends an access: the shortest of the limits, 0 for none. */
export function inEffect(l: Schemas["AccessLimitsView"]): { unused: number; kept: number; age: number } {
  const least = (...s: (number | undefined)[]) => Math.min(...s.map((x) => x || Infinity));
  const some = (s: number) => (s === Infinity ? 0 : s);
  const kept = least(l.operator.idle_max_s, l.workspace.idle_max_s);
  return { unused: some(least(l.operator.idle_default_s, kept)), kept: some(kept), age: some(least(l.operator.age_max_s, l.workspace.age_max_s)) };
}

const named = 8;

/** reachedLine says whose accesses end soon under the limits, or undefined when none does. names are the members' by id; without
 * them they are counted together. */
export function reachedLine(t: LimitsText, p: Schemas["AccessLimitsPreview"], names: ReadonlyMap<string, string>): string | undefined {
  const parts: string[] = [];
  if (p.own.length) {
    const own = p.own.map((a) => a.name || a.holder);
    parts.push(t.mine(own.slice(0, named).join(", ") + (own.length > named ? `, ${t.more(own.length - named)}` : "")));
  }
  const known = p.others.filter((o) => names.has(o.user)).slice(0, named);
  const rest = p.others.filter((o) => !known.includes(o));
  for (const o of known) parts.push(t.member(names.get(o.user)!, o.count));
  if (rest.length) parts.push(t.others(rest.reduce((n, o) => n + o.count, 0), rest.length));
  if (p.workspace_agents) parts.push(t.ofWorkspace(p.workspace_agents));
  return parts.length ? parts.join("; ") : undefined;
}

/** changedLines are the limits that change, for the confirmation. */
export function changedLines(t: LimitsText, was: Limits, next: Limits): { label: string; value: string }[] {
  const say = (s: number) => (s ? spanText(s) : t.none);
  return (["idle", "age"] as const).filter((k) => was[k] !== next[k]).map((k) => ({ label: t[k], value: `${say(was[k])} → ${say(next[k])}` }));
}
