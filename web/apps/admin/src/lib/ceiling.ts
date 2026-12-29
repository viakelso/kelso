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
