// The names behind the ids in audit entries. They come from the lists that the reader's other pages show, so they are the
// current ones and only those the reader may see; an id without one stays. Names are for reading only: the raw entry
// keeps the ids.

import type { Api, Schemas } from "@kelso/sdk-ts";
import { escapedOf } from "@kelso/ui";

import { readPages } from "./home";

/** AuditNames maps an id to its name as display-escaped text. */
export type AuditNames = ReadonlyMap<string, string>;

type Reader = Pick<Schemas["Me"], "principal" | "display_name" | "roles">;

/** principalNames reads the names of people, devices, agents and browser workers, each list once. */
export async function principalNames(api: Api, me: Reader | null | undefined): Promise<AuditNames> {
  const manager = !!me?.roles.some((r) => r === "owner" || r === "admin");
  const [users, agents, devices, workers] = await Promise.all([
    manager ? readPages((cursor) => api.listUsers(cursor ? { cursor } : {})).then((r) => r.items).catch(() => []) : [],
    manager ? api.listWorkspaceAgents().then((r) => r.items).catch(() => []) : [],
    api.listSignedInDevices().then((r) => r.items).catch(() => []),
    api.listBrowserHosts().then((r) => r.items).catch(() => []),
  ]);
  const out = new Map<string, string>();
  if (me?.display_name) out.set(me.principal, escapedOf({ text: me.display_name }));
  for (const u of users) if (u.display_name) out.set(u.id, escapedOf({ text: u.display_name }));
  for (const a of agents) if (a.name) out.set(a.id, `${a.name} (agent)`);
  for (const d of devices) if (d.name) out.set(d.id, `${d.name} (${d.kind})`);
  for (const w of workers) if (w.name) out.set(w.id, `${w.name} (worker)`);
  return out;
}

/** namedValue is an entry's value as display-escaped text, every string in it that is a known id replaced by the name. */
export function namedValue(names: AuditNames, value: unknown): string {
  if (typeof value === "string") return names.get(value) ?? escapedOf({ text: value });
  const quote = escapedOf({ text: '\\"' }); // a quote in a name doesn't end the string it stands in
  return escapedOf({ text: JSON.stringify(value) ?? "" }).replace(/"([a-z]{3}_[a-z0-9]+)"/g, (whole, id: string) => {
    const name = names.get(id);
    return name === undefined ? whole : `"${name.replaceAll('"', () => quote)}"`;
  });
}
