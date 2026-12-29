// The Audit page's filters (22 Screens: Audit): kind, the connection an entry is about and the days entries were
// written in, kept in the page's query.

import type { Schemas } from "@kelso/sdk-ts";

import { day, dayRange } from "./days";

export const auditKinds: Schemas["AuditKind"][] = ["call", "refusal", "approval", "content", "admin", "auth", "config", "staff", "system"];

export interface AuditFilter {
  kind: "" | Schemas["AuditKind"];
  connection: string; // a connection id (con_…)
  since: string; // yyyy-mm-dd, local day
  until: string; // yyyy-mm-dd, inclusive local day
}

export const noAuditFilter: AuditFilter = { kind: "", connection: "", since: "", until: "" };

/** A connection id as the gateway mints it. */
const connectionID = /^con_[a-z0-9]{1,64}$/;

/** auditFilterOf reads the filters from the page's query; anything malformed is dropped. */
export function auditFilterOf(q: URLSearchParams): AuditFilter {
  const kind = q.get("kind") ?? "";
  return {
    kind: (auditKinds as string[]).includes(kind) ? (kind as Schemas["AuditKind"]) : "",
    connection: connectionID.test(q.get("connection") ?? "") ? q.get("connection")! : "",
    since: day.test(q.get("since") ?? "") ? q.get("since")! : "",
    until: day.test(q.get("until") ?? "") ? q.get("until")! : "",
  };
}

/** auditQueryOf writes the set filters into a page query. */
export function auditQueryOf(f: AuditFilter): string {
  const q = new URLSearchParams();
  for (const k of ["kind", "connection", "since", "until"] as const) if (f[k]) q.set(k, f[k]);
  return q.toString();
}

/** auditListQuery turns the filters into listAuditEntries' query. */
export function auditListQuery(f: AuditFilter): { kind?: Schemas["AuditKind"]; connection?: string; since?: string; until?: string } {
  return { ...(f.kind ? { kind: f.kind } : {}), ...(f.connection ? { connection: f.connection } : {}), ...dayRange(f.since, f.until) };
}

/** auditRangeError says why a filter can't be applied: a From day after the To day matches nothing. */
export function auditRangeError(f: AuditFilter): string | undefined {
  return f.since && f.until && f.since > f.until ? "From is after To." : undefined;
}
