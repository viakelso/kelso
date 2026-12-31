// Narrow-only editing of a broker ceiling (06 Ceiling, 06 Object formats). The admin offers only changes that narrow:
// lower access levels, fewer op patterns, lower rates. The broker decides with pkg/brokerlocal.IsNarrowing and
// refuses anything else; for a widening the screen shows the local command instead.

import type { Schemas } from "@kelso/sdk-ts";

type Ceiling = Schemas["Ceiling"];

const accessRank = { read: 0, read_write: 1 } as const;
const tierRank = { deny: 0, read: 1, allow: 2 } as const;

/** accessBelow lists the access values not above c.access. */
export const accessBelow = (a: Ceiling["access"]) => (Object.keys(accessRank) as Ceiling["access"][]).filter((x) => accessRank[x] <= accessRank[a]);
/** tierBelow lists the raw/mcp values not above t. */
export const tierBelow = (t: Ceiling["raw"]) => (Object.keys(tierRank) as Ceiling["raw"][]).filter((x) => tierRank[x] <= tierRank[t]);

/** looksNarrowing is the admin's own conservative check: every field equal or lower, ops a subset. */
export function looksNarrowing(stored: Ceiling, proposed: Ceiling): boolean {
  if (accessRank[proposed.access] > accessRank[stored.access]) return false;
  if (tierRank[proposed.raw] > tierRank[stored.raw] || tierRank[proposed.mcp] > tierRank[stored.mcp]) return false;
  if (proposed.ops.some((o) => !stored.ops.includes(o))) return false;
  for (const k of ["rps", "burst", "concurrency"] as const) if (proposed.rate[k] > stored.rate[k]) return false;
  const roots = stored.root_principals ?? [];
  if (roots.length && (proposed.root_principals ?? []).some((r) => !roots.includes(r))) return false;
  return true;
}

export function sameCeiling(a: Ceiling, b: Ceiling): boolean {
  return JSON.stringify(normal(a)) === JSON.stringify(normal(b));
}
const normal = (c: Ceiling) => ({ ...c, ops: [...c.ops].sort(), root_principals: [...(c.root_principals ?? [])].sort() });

/** What a connection's broker can keep shut beyond reading. */
export type Reach = "writes" | "uploads" | "raw" | "tools";

/**
 * notOpen lists what of a connection's use its broker keeps shut, in the order the page names it: what the connection asked
 * for and doesn't have. One made on the broker's host asked for nothing, and one made read only for no more than reading:
 * there only changes are named. It can't tell who shut it.
 */
export function notOpen({ requested_ceiling, stored_ceiling: stored }: Pick<Schemas["Connection"], "requested_ceiling" | "stored_ceiling">): Reach[] {
  if (!stored) return [];
  const asked = requested_ceiling?.access === "read" ? undefined : requested_ceiling;
  if (!asked) return stored.access === "read" ? ["writes"] : [];
  const files = (c: Ceiling) => tierRank[c.files ?? "read"];
  const out: Reach[] = [];
  if (accessRank[stored.access] < accessRank[asked.access]) out.push("writes");
  if (files(stored) < files(asked)) out.push("uploads");
  if (tierRank[stored.raw] < tierRank[asked.raw]) out.push("raw");
  if (tierRank[stored.mcp] < tierRank[asked.mcp]) out.push("tools");
  return out;
}

/** opened reports whether a ceiling allows all that `kelso-broker ceiling apply --allow-changes` opens. Uploads need a second slot. */
export function opened(c: Ceiling | undefined): boolean {
  return !!c && c.access === "read_write" && c.raw === "allow" && c.mcp === "allow" && (c.files === "allow" || c.rate.concurrency < 2);
}

/**
 * noChanges reports whether the permission settings let an agent change nothing on a connection, so that its broker needn't
 * either. s is the connection in the workspace's settings, shortcut the one a personal connection's owner set.
 */
export function noChanges(s: Pick<Schemas["PermissionService"], "own" | "permissions" | "overrides"> | undefined, shortcut?: string): boolean {
  if (shortcut === "read-only") return true;
  if (!s || (shortcut && !s.own)) return false; // unknown, or the owner's shortcut stands in for the workspace's settings
  return ["write", "outward", "high_risk"].every((k) => s.permissions[k] === "deny") && s.overrides.every((o) => o.permission === "deny");
}
