// What an agent's login may do on one of its connections (05 Delegation: `may`). A limit only takes away: the policy still
// decides each call that is left.

import { categories, type Category } from "./permissions";
import { tiers } from "./presets";

/** Choice is what the person chose for a connection: reading only, or the ticked kinds. Without one it has no limit. */
export type Choice = "read" | readonly Category[];

/** limitOf is the limit to send for a choice, undefined when it allows everything. Reading has to be in it. */
export function limitOf(c: Choice | undefined): Category[] | undefined {
  if (c === undefined) return undefined;
  const limit = c === "read" ? [c] : categories.filter((x) => x === "read" || c.includes(x));
  return limit.length === categories.length ? undefined : [...limit];
}

/** limitText says what a limit leaves, such as "only reads, writes". */
export function limitText(limit: readonly string[]): string {
  const left = tiers.filter((t) => limit.includes(t.id)).map((t) => t.name.toLowerCase());
  return left.length ? `only ${left.join(", ")}` : "may do nothing";
}

/** keeps says whether the gateway's answer has each limit that was asked for, by connection id, and none that allows more. */
export const keeps = (asked: readonly { id: string; limit: readonly string[] }[], got: Readonly<Record<string, readonly string[]>> | undefined) =>
  asked.every(({ id, limit }) => got?.[id]?.every((c) => limit.includes(c)));

/** withLimit is a connection's name with the limit a login has there, if any. */
export const withLimit = (name: string, limit: readonly string[] | undefined) => (limit ? `${name} (${limitText(limit)})` : name);
