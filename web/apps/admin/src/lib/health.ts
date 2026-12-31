// The connection health view's pure parts (22 Screens: Health): what a fix leads to on this site, how states are
// named and ordered, and the page's filter. The gateway decides the issues and fixes (gateway/internal/admin/health.go);
// this only maps them to places and words.

import type { Schemas } from "@kelso/sdk-ts";

import { healthText } from "./health-i18n";
import type { Lang } from "./permissions";
import { p } from "./router";

type Report = Schemas["ConnectionHealthReport"];
type Issue = Schemas["ConnectionHealthIssue"];
export type HealthState = Report["state"];

/** Where a fix's button goes: a page here, a check run from this page, or nothing (a command or a wait). */
export type FixTarget = { kind: "link"; to: string; label: string } | { kind: "check" } | { kind: "none" };

/**
 * fixTarget maps a fix to the page that carries it out. Commands are shown alongside whatever this returns. A policy
 * rule for a denied call opens the Policy page with the rule drafted for the call's connection and op, as the
 * connection page's "Add rule" does.
 */
export function fixTarget(r: Pick<Report, "connection" | "label" | "broker" | "calls">, i: Issue, lang: Lang = "en"): FixTarget {
  const t = healthText[lang].fix;
  switch (i.fix.action) {
    case "reauth":
    case "repaste":
    case "add_credential":
    case "workspace_setting": // the connection's page explains the ways out and carries the setting
      return { kind: "link", to: p`/connections/${r.connection}`, label: i.fix.label };
    case "adopt":
      return { kind: "link", to: "/connections", label: i.fix.label };
    case "broker_online":
      return r.broker.id ? { kind: "link", to: p`/brokers/${r.broker.id}`, label: t.openBroker } : { kind: "link", to: "/brokers", label: t.openBrokers };
    case "check_now":
      return { kind: "check" };
    case "loosen_watches":
      return { kind: "link", to: "/watches", label: t.openWatches };
    case "policy_rule": {
      const op = i.code === "policy_denied" ? r.calls.last_error?.op?.split("@")[0] : undefined;
      return { kind: "link", to: op ? `/policy?${new URLSearchParams({ draft: "allow_op", connection: r.connection, op }).toString()}` : "/policy", label: op ? t.draftRule : t.openPolicy };
    }
    default:
      return { kind: "none" };
  }
}

/** The order the page lists connections in: what is broken first, inactive last. */
export const stateOrder: readonly HealthState[] = ["failing", "attention", "unknown", "ok", "inactive"];


/** The page's filter: every connection, or one state. */
export type HealthFilter = HealthState | "all";

/** sortReports orders reports by state (stateOrder), then by label. It doesn't change its argument. */
export function sortReports<T extends Pick<Report, "state" | "label">>(rs: readonly T[]): T[] {
  return [...rs].sort((a, b) => stateOrder.indexOf(a.state) - stateOrder.indexOf(b.state) || a.label.localeCompare(b.label));
}

/** countStates counts reports per state; every state has an entry. */
export function countStates(rs: readonly Pick<Report, "state">[]): Record<HealthState, number> {
  const n: Record<HealthState, number> = { failing: 0, attention: 0, unknown: 0, ok: 0, inactive: 0 };
  for (const r of rs) n[r.state] += 1;
  return n;
}

/** rateLimited reports whether the service's rate limit still holds at now. */
export function rateLimited(r: Pick<Report, "calls">, now = Date.now()): boolean {
  const u = r.calls.rate_limited_until;
  return !!u && Date.parse(u) > now;
}

/**
 * cachedCheck reports whether Check now answered with an earlier result instead of probing: the gateway probes a
 * connection at most every 15 seconds (admin.CheckInterval) and otherwise returns the last result, whose time is then
 * before the press (with a second's slack for clocks).
 */
export function cachedCheck(checkedAt: string | undefined, pressedAt: number): boolean {
  return !!checkedAt && Date.parse(checkedAt) < pressedAt - 1000;
}

/** hasWatches reports whether the connection has any watch or event source to show. */
export function hasWatches(r: Pick<Report, "watches">): boolean {
  const w = r.watches;
  return w.active + w.paused + w.sources_active + w.sources_degraded + w.sources_failing > 0;
}
