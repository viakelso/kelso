// Plain names for what an agent does: the service a connector stands for, and an op as an action a person reads
// ("Merge a pull request", not github.pull.merge@1). The connector catalog's op titles come first; an op the catalog
// doesn't list (an older connector, or no admin:connections) gets a name made from its id. The op id stays on screen
// next to the name wherever it is the thing being decided.

import type { Schemas } from "@kelso/sdk-ts";

// Service names for headings, by connector id; another connector shows its id.
const serviceNames: Record<string, string> = { github: "GitHub", google: "Google", microsoft: "Microsoft", slack: "Slack", linear: "Linear", notion: "Notion", gitlab: "GitLab", atlassian: "Atlassian", mattermost: "Mattermost", telegram: "Telegram" };
export const serviceName = (connector: string) => serviceNames[connector] ?? connector;

/** serviceOf is the connector an op belongs to: its first segment. */
export const serviceOf = (op: string) => op.split(".")[0] ?? "";

const nouns: Record<string, string> = { pull: "pull request", repo: "repository" };
const joins: Record<string, string> = { comment: "comment on", post: "post in", reply: "reply to" };

/**
 * opTitle names an op for a person: the catalog's title when it has one, else one made from the id, the verb first
 * ("github.pull.merge" gives "Merge pull request", "github.repo.delete_branch" gives "Delete branch").
 */
export function opTitle(op: string, titles?: ReadonlyMap<string, string>): string {
  const id = op.replace(/@\d+$/, "");
  const t = titles?.get(id);
  if (t) return t;
  const segs = id.split(".").slice(1);
  if (!segs.length) return id;
  const last = segs[segs.length - 1]!;
  let words: string;
  if (last.includes("_")) words = last.replace(/_/g, " ");
  else if (segs.length === 1) words = last;
  else {
    const obj = segs[segs.length - 2]!;
    words = `${joins[last] ?? last} ${nouns[obj] ?? obj}`;
  }
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/** titlesOf maps every op id of a connector catalog to its title. */
export function titlesOf(items: Schemas["ConnectorList"]["items"] | undefined): Map<string, string> {
  const m = new Map<string, string>();
  for (const c of items ?? []) for (const o of c.ops ?? []) if (o.title && o.title !== o.id) m.set(o.id, o.title);
  return m;
}

/** matchesPattern reports whether an op id falls under a ceiling pattern: an exact id, "*", or a "prefix.*" glob. */
export function matchesPattern(op: string, pattern: string): boolean {
  if (pattern === "*") return true;
  if (pattern.endsWith(".*")) return op.startsWith(pattern.slice(0, -1));
  return op === pattern;
}

/** withinCeiling reports whether the broker's ceiling lets an op through: its access level and op patterns. */
export function withinCeiling(op: Pick<Schemas["ConnectorOp"], "id" | "kind">, c: Pick<Schemas["Ceiling"], "access" | "ops">): boolean {
  if (op.kind === "write" && c.access === "read") return false;
  return c.ops.some((p) => matchesPattern(op.id, p));
}
