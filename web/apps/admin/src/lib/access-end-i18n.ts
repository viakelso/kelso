// When an access ends (05 The clock), as the Devices and Apps pages say it, one table per locale.

import type { Schemas } from "@kelso/sdk-ts";

import type { Lang } from "./permissions";
import { relative, when } from "./ui";

type AccessEnd = Schemas["AccessEnd"];

const en = {
  ends: "Ends",
  unlessUsed: (at: string, rel: string) => `${at} (${rel}), unless it is used before`,
  fixed: (at: string, rel: string) => `${at} (${rel}), used or not`,
  fixedKept: "You keep it until you end it, but this end stays: it was chosen when the login was made, or it is the longest this gateway allows.",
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
  removeEndLabel: (name: string) => `Take the end off: ${name}`,
  removeEndTitle: "Take the chosen end off a login",
  removeEndEffect: "The end you chose",
  removeEndValue: "goes away. Lack of use still ends it, unless you keep it until you end it, and so does a maximum of whoever runs this gateway",
  soonTitle: "These will stop working for you soon",
  soonBody: "Keep them, or connect them again later.",
  moreDevices: (n: number) => (n === 1 ? "1 more device or agent" : `${n} more devices and agents`),
  moreApps: (n: number) => (n === 1 ? "1 more app" : `${n} more apps`),
  againAgent: "Make a new login for the agent.",
  againApp: "Connect the app again, from the app.",
  againDevice: "Sign in again there, with kelso login.",
  longest: "If nobody chose this end, it is the longest this gateway allows: whoever runs it sees that with kelso-gateway admin access-limits show.",
  endedTitle: "These stopped working for you",
  endedAt: (at: string, reason: Schemas["EndedAccess"]["reason"]) => (reason === "authorization_inactive" ? `ended ${at}: not used for a while.` : `ended ${at}, used or not: at the end chosen for it, or at the longest time this gateway allows.`),
  moreEnded: (n: number) => `${n} more`,
  seen: "Dismiss",
  holder: "Access of",
  effect: "Lack of use",
  effectValue: "no longer ends it, unless whoever runs this gateway set a maximum",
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

/** accessChoices are what the page offers for an access: only what would change its end. */
export function accessChoices(a: AccessEnd): { keep: boolean; untilEnded: boolean; whileUsed: boolean; removeEnd: boolean } {
  return { keep: a.soon && a.unless_used, untilEnded: a.unless_used && !a.until_ended, whileUsed: a.until_ended, removeEnd: a.chosen === true };
}
