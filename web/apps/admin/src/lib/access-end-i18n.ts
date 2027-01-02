// When an access ends (05 The clock), as the Devices and Apps pages say it, one table per locale.

import type { Schemas } from "@kelso/sdk-ts";

import type { Lang } from "./permissions";
import { relative, when } from "./ui";

type AccessEnd = Schemas["AccessEnd"];

/** spanText is a limit in words, in days or, where they aren't whole, in hours, as the CLI and the notices say it. */
export function spanText(seconds: number): string {
  const day = 86400;
  const [n, unit] = seconds % day === 0 ? [seconds / day, "day"] : [Math.floor(seconds / 3600), "hour"];
  return `${n} ${unit}${n === 1 ? "" : "s"}`;
}

const en = {
  ends: "Ends",
  unlessUsed: (at: string, rel: string) => `${at} (${rel}), unless it is used before`,
  fixed: (at: string, rel: string) => `${at} (${rel}), used or not`,
  /** Why an access that its person keeps still has an end, by whose limit it is. */
  keptEnds: {
    person: "You keep it until you end it, but this end stays: it was chosen when the login was made.",
    operator: "You keep it until you end it, but not past the longest time that whoever runs this gateway allows.",
    workspace: "You keep it until you end it, but not past the longest time that your workspace allows.",
  },
  workspaceIdle: (time: string) => `Your workspace ends an access after ${time} without use, so it has to be used at least that often.`,
  never: "When you end it",
  keep: "Keep it",
  keepLabel: (name: string) => `Keep it: ${name}`,
  keepUntilEnded: "Keep until I end it",
  keepUntilEndedLabel: (name: string) => `Keep until I end it: ${name}`,
  whileUsed: "End it when unused",
  whileUsedLabel: (name: string) => `End it when unused: ${name}`,
  keptApp: "You keep this app until you end it. That stays so when you allow this.",
  onDevices: "The Devices page shows when it ends.",
  stepUp: "Keep an access until you end it",
  removeEnd: "Take this end off",
  removeEndLabel: (name: string) => `Take this end off: ${name}`,
  removeEndTitle: "Take the chosen end off a login",
  removeEndEffect: "The end you chose",
  removeEndValue: "goes away. Lack of use still ends it, unless you keep it until you end it, and so does a maximum of whoever runs this gateway or of your workspace",
  soonTitle: "These will stop working for you soon",
  soonBody: "Keep them, or connect them again later.",
  moreDevices: (n: number) => (n === 1 ? "1 more device or agent" : `${n} more devices and agents`),
  moreApps: (n: number) => (n === 1 ? "1 more app" : `${n} more apps`),
  ofWorkspace: "(agent of the workspace)",
  moreOfWorkspace: (n: number) => (n === 1 ? "1 more agent of the workspace" : `${n} more agents of the workspace`),
  againOfWorkspace: "Give it a new key under Agents of the workspace.",
  /** A new key before the end would stop the agent and keep the end. */
  onceEndedOfWorkspace: "Once it has ended, not before, give it a new key under Agents of the workspace.",
  againAgent: "Make a new login for the agent.",
  againApp: "Connect the app again, from the app.",
  againDevice: "Sign in again there, with kelso login.",
  /** Why one that nobody chose an end for ends, used or not. */
  longest: {
    person: undefined,
    operator: "It is the longest this gateway allows: whoever runs it sees that with kelso-gateway admin access-limits show.",
    workspace: "It is the longest your workspace allows. Its admins set that.",
  },
  endedTitle: "These stopped working for you",
  endedAt: (at: string, reason: Schemas["EndedAccess"]["reason"]) => (reason === "authorization_inactive" ? `ended ${at}: not used for a while.` : `ended ${at}, used or not: at the end chosen for it, or at the longest time this gateway or your workspace allows.`),
  moreEnded: (n: number) => `${n} more`,
  seen: "Dismiss",
  holder: "Access of",
  effect: "Lack of use",
  effectValue: "no longer ends it, unless whoever runs this gateway or your workspace set a maximum",
};

export const accessEndText: Record<Lang, typeof en> = { en };

/** endText says when an access ends. */
export function endText(a: AccessEnd, lang: Lang = "en", now = Date.now()): string {
  const t = accessEndText[lang];
  if (!a.ends_at) return t.never;
  return (a.unless_used ? t.unlessUsed : t.fixed)(when(a.ends_at), relative(a.ends_at, now, lang));
}

/** soonFirst puts what ends soon on top, the nearest end first, and leaves the rest in its order. */
export function soonFirst<T extends { access?: AccessEnd | undefined }>(items: T[]): T[] {
  const end = (x: T) => (x.access?.soon && x.access.ends_at ? Date.parse(x.access.ends_at) : Infinity);
  return [...items].sort((a, b) => (end(a) === end(b) ? 0 : end(a) - end(b)));
}

/** limitText says what somebody has to know about whose limit ends an access: how often it must be used under the workspace's time
 * without use, why one that they keep has an end at all, and why one ends though it is used. */
export function limitText(a: AccessEnd, lang: Lang = "en"): string | undefined {
  const t = accessEndText[lang];
  const parts: string[] = [];
  const why = a.limited_by && (a.until_ended ? t.keptEnds : a.unless_used ? undefined : t.longest)?.[a.limited_by];
  if (why) parts.push(why);
  if (a.limited_by === "workspace" && a.idle_limit_s) parts.push(t.workspaceIdle(spanText(a.idle_limit_s)));
  return parts.join(" ") || undefined;
}

/** accessChoices are what the page offers for an access: only what would change its end. Keeping one doesn't lift the workspace's
 * limit. */
export function accessChoices(a: AccessEnd): { keep: boolean; untilEnded: boolean; whileUsed: boolean; removeEnd: boolean } {
  return { keep: a.soon && a.unless_used, untilEnded: a.unless_used && !a.until_ended && a.limited_by !== "workspace", whileUsed: a.until_ended, removeEnd: a.chosen === true };
}
