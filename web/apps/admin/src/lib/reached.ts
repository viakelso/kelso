// Whom a looser permission reaches at once (30 The shortcuts): the agents, CLIs and apps that already work with the
// reader's connections. The page names them before the reader confirms, since none of them asks again.

import type { Schemas } from "@kelso/sdk-ts";
import { useMemo } from "react";

import { same, type Settings, type Text } from "./permissions";
import { useSession } from "./session";
import { useLoad } from "./use-async";

type Device = Pick<Schemas["SignedInDevice"], "name" | "scopes" | "connections" | "stopped">;
type App = Pick<Schemas["ConnectedApp"], "name" | "scopes" | "connections" | "access">;

/** Holders are the accesses the reader has given; undefined while they load, "unread" when they couldn't be read. */
export type Holders = { devices: readonly Device[]; apps: readonly App[] } | "unread" | undefined;

/** The scopes whose calls the permission settings decide. */
const callScopes = ["ops:read", "ops:write", "http:raw", "graphql:raw"];

/** reachedNames are the names (display-escaped) of those that can call one of the connections, or any when undefined. */
export function reachedNames(h: { devices: readonly Device[]; apps: readonly App[] }, connections?: readonly string[]): string[] {
  const calls = (x: { scopes: readonly string[]; connections?: readonly string[] }) =>
    x.scopes.some((s) => callScopes.includes(s)) && (x.connections === undefined || x.connections.some((c) => !connections || connections.includes(c)));
  const names = [...h.devices.filter((d) => !d.stopped && calls(d)), ...h.apps.filter((a) => a.access && calls(a))].map((x) => x.name);
  return [...new Set(names)].sort((a, b) => a.localeCompare(b));
}

/** changedConnections are the connections whose own settings differ, or undefined when the workspace's do too. */
export function changedConnections(before: Settings, after: Settings): string[] | undefined {
  if (!same({ ...before, services: {} }, { ...after, services: {} })) return undefined;
  const ids = new Set([...Object.keys(before.services ?? {}), ...Object.keys(after.services ?? {})]);
  const only = (s: Settings, id: string): Settings => ({ ...s, services: s.services?.[id] ? { [id]: s.services[id] } : {} });
  return [...ids].filter((id) => !same(only(before, id), only(after, id)));
}

const named = 8;

/** reachedText is the sentence for the page and the confirmation, undefined while the accesses load. everybody: the settings
 * hold for the whole workspace, of which the reader sees only their own accesses. */
export function reachedText(t: Text, h: Holders, connections: readonly string[] | undefined, everybody: boolean): string | undefined {
  if (h === undefined) return undefined;
  const others = everybody ? ` ${t.reached.others}` : "";
  if (h === "unread") return t.reached.unread + others;
  const names = reachedNames(h, connections);
  if (!names.length) return t.reached.none + others;
  return t.reached.names(names.slice(0, named).join(", ") + (names.length > named ? `, ${t.more(names.length - named)}` : "")) + others;
}

/** useHolders reads the reader's accesses. */
export function useHolders(): Holders {
  const { api } = useSession();
  const r = useLoad(async () => {
    const [d, a] = await Promise.all([api.listSignedInDevices(), api.listMyApps()]);
    return { devices: d.items, apps: a.items };
  }, [api]);
  return useMemo(() => (r.error ? "unread" : (r.data ?? undefined)), [r.error, r.data]);
}
