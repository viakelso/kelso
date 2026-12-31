// A policy names connections by their ids, so that a rename moves no right. Pages show them as <connector>@<label>.

import type { Api, Schemas } from "@kelso/sdk-ts";
import { useCallback, useMemo } from "react";

import { useSession } from "./session";
import { useLoad } from "./use-async";

type Named = Pick<Schemas["Connection"], "id" | "label" | "connector">;

const idIn = /con_[a-z2-7]{26}/g;

/** showNames writes the connections in text by their names. An id that is no connection's stays. */
export const showNames = (names: ReadonlyMap<string, string>, text: string): string => text.replace(idIn, (id) => names.get(id) ?? id);

export const namesOf = (cons: readonly Named[]): Map<string, string> => new Map(cons.map((c) => [c.id, `${c.connector}@${c.label}`]));

/** allConnections reads every page of the connections the caller sees, so nothing is left out of a list or count. */
export async function allConnections(api: Api): Promise<Schemas["Connection"][]> {
  const out: Schemas["Connection"][] = [];
  let cursor: string | undefined;
  for (;;) {
    const page = await api.listConnections(cursor ? { cursor } : {});
    out.push(...page.items);
    if (page.complete || !page.next || page.next === cursor) return out;
    cursor = page.next;
  }
}

/** useConnectionNames returns showNames for the workspace's connections; until they are read, and without them, ids stay. */
export function useConnectionNames(): (text: string) => string {
  const { api } = useSession();
  const cons = useLoad(() => allConnections(api).catch(() => [] as Named[]), [api]);
  const names = useMemo(() => namesOf(cons.data ?? []), [cons.data]);
  return useCallback((text: string) => showNames(names, text), [names]);
}
