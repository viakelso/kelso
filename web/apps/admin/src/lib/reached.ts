// Whom a looser permission reaches at once (30 The shortcuts): the agents, CLIs and apps that already work with the
// reader's connections. The page names them before the reader confirms, since none of them asks again. The lists sum up what
// each may do, and the gateway cuts very long ones, so the words promise no more than that.

import type { Schemas } from "@kelso/sdk-ts";
import { useMemo } from "react";

import { canon, categories, type Category, fourOf, type Perm, reachFields, reachOf, reachValues, sendAsYouOf, type Service, type Settings, steeringOf, type Text } from "./permissions";
import { useSession } from "./session";
import { useLoad } from "./use-async";

type Device = Pick<Schemas["SignedInDevice"], "name" | "scopes" | "connections" | "may" | "stopped">;
type App = Pick<Schemas["ConnectedApp"], "name" | "scopes" | "connections" | "access">;

/** Holders are the accesses the reader has given; undefined while they load, "unread" when they couldn't be read. */
export type Holders = { devices: readonly Device[]; apps: readonly App[] } | "unread" | undefined;

/** Loosens are the kinds of calls that a change lets run more freely on a connection: all it can reach where that isn't known. */
export type Loosens = readonly Category[];

/** Looser are the connections that a change loosens, or "unknown". */
export type Looser = ReadonlyMap<string, Loosens> | "unknown";

/** The scopes whose calls the permission settings decide. A raw request that writes needs ops:write beside its own. */
const callScopes = (c: Category): readonly string[] => (c === "read" ? ["ops:read", "ops:write", "http:raw", "graphql:raw"] : ["ops:write"]);

/** reachedNames are the names (display-escaped) of those that may make such a call on one of the connections. */
export function reachedNames(h: { devices: readonly Device[]; apps: readonly App[] }, looser: ReadonlyMap<string, Loosens>): string[] {
  // A login's own limit on a connection stays, however loose the settings get.
  const left = (may: readonly string[] | undefined, l: Loosens) => l.filter((c) => !may || may.includes(c));
  const calls = (x: { scopes: readonly string[]; connections?: readonly string[]; may?: Schemas["ConnectionRights"] }) =>
    [...looser].some(([id, l]) => (!x.connections || x.connections.includes(id)) && left(x.may?.[id], l).some((c) => x.scopes.some((s) => callScopes(c).includes(s))));
  const names = [...h.devices.filter((d) => !d.stopped && calls(d)), ...h.apps.filter((a) => a.access && calls(a))].map((x) => x.name);
  return [...new Set(names)].sort((a, b) => a.localeCompare(b));
}

const freer = <T>(order: readonly T[], before: T, after: T) => order.indexOf(after) > order.indexOf(before);
const strictest: readonly Perm[] = ["deny", "ask", "allow"];

/** opsLoosen compares a connection's own word for single actions. Whether one with a new word reads or writes, and how it was
 * decided before, isn't known here, so only a change that is surely stricter doesn't count. */
function opsLoosen(before: Service["ops"] = {}, after: Service["ops"] = {}): boolean {
  return [...new Set([...Object.keys(before), ...Object.keys(after)])].some((op) => {
    const [b, a] = [before[op], after[op]];
    if (canon(b) === canon(a) || a?.permission === "deny" || (!a && b?.permission === "allow")) return false;
    return !a || !b || strictest.indexOf(a.permission) >= strictest.indexOf(b.permission);
  });
}

/** Every kind of call but a read: for a change that lets writes run more freely and doesn't say which. */
export const changes: readonly Category[] = categories.filter((c) => c !== "read");

function loosens(before: Settings, after: Settings, id: string): Loosens {
  const [b, a] = [fourOf(before, id), fourOf(after, id)];
  const [rb, ra] = [reachOf(before, id), reachOf(after, id)];
  // None of these says which kinds of calls it lets through.
  if (reachFields.some((f) => f !== "unknown" && freer<string>(reachValues[f], rb[f], ra[f])) || (rb.unknown === "deny" && ra.unknown !== "deny") || opsLoosen(before.services?.[id]?.ops, after.services?.[id]?.ops)) return categories;
  const reviewed = (s: Settings) => {
    const by = s.services?.[id]?.confirm_by ?? s.confirm_by;
    return !!by?.write?.includes("reviewer") || !!by?.outward?.includes("reviewer");
  };
  const anyChange =
    freer<string>(reachValues.unknown, rb.unknown, ra.unknown) || // from "reads" on, only what becomes of the writes differs
    freer(strictest, sendAsYouOf(before, id), sendAsYouOf(after, id)) ||
    (steeringOf(before, id) === "ask" && steeringOf(after, id) === "off") ||
    (!reviewed(before) && reviewed(after)) ||
    (before.high_risk_touch !== "group" && after.high_risk_touch === "group");
  return categories.filter((c) => freer(strictest, b[c], a[c]) || (anyChange && changes.includes(c)));
}

/** looserConnections are those of the connections on which something runs more freely after the change. One with a value of its
 * own keeps that when the workspace's changes, so there may be none. "unknown": none was found, and the settings are the same or
 * differ in who confirms, of which this page compares only a part. */
export function looserConnections(before: Settings, after: Settings, connections: readonly string[]): Looser {
  const out = new Map<string, Loosens>();
  for (const id of connections) {
    const l = loosens(before, after, id);
    if (l.length) out.set(id, l);
  }
  const confirm = (s: Settings) => canon([s.confirm_by, ...connections.map((id) => s.services?.[id]?.confirm_by)]);
  return !out.size && (canon(before) === canon(after) || confirm(before) !== confirm(after)) ? "unknown" : out;
}

const named = 8;

/** reachedText is the sentence for the page and the confirmation, undefined while the accesses load. everybody: the settings
 * hold for the whole workspace, of which the reader sees only their own accesses. */
export function reachedText(t: Text, h: Holders, looser: Looser, everybody: boolean): string | undefined {
  if (h === undefined) return undefined;
  const others = everybody ? ` ${t.reached.others}` : "";
  if (h === "unread") return t.reached.unread + others;
  if (looser === "unknown") return t.reached.unknown + others;
  const names = reachedNames(h, looser);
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
