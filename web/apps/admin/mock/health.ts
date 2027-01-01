// The mock gateway's connection health view (22 Screens: Connections, Health). It follows the gateway's rules
// (gateway/internal/admin/health.go) for what the mock world holds: the connection's status and probe, its broker's
// tunnel, the last call outcomes seeded below, and its watches from the apps world (apps.ts). Not shipped: the build
// includes only src/.

import type { Schemas } from "@kelso/sdk-ts";

import type { Ctx, Route } from "./apps";
import { MockError } from "./verify";

type S = Schemas;
type Report = S["ConnectionHealthReport"];
type Issue = S["ConnectionHealthIssue"];
type Activity = S["ConnectionHealthCalls"] & { source?: S["ConnectionHealthCredential"]["source"] };

/** What healthRoutes needs of the world. */
export interface HealthWorld {
  connections: Map<string, S["Connection"]>;
  brokers: Map<string, S["Broker"]>;
  appsWorld: { watches: Map<string, S["Watch"]> };
}

const iso = (ms: number) => new Date(ms).toISOString();

/** Seeded call outcomes, the gateway's connection_activity rows: keyed by the world's connections, which every reset
 * replaces, so a reset seeds them again. */
const activity = new WeakMap<HealthWorld["connections"], Map<string, Activity>>();

function activityOf(w: HealthWorld) {
  let a = activity.get(w.connections);
  if (!a) {
    const now = Date.now();
    a = new Map([
      [
        "con_bbbbbbbbbbbbbbbbbbbbbbbbbb",
        {
          source: "oauth",
          last_ok_at: iso(now - 25 * 60e3),
          last_error: { at: iso(now - 4 * 60e3), code: "policy_denied", detail: "no-merges", op: "github.pull.merge@1", call: "call_mockmockmockmockmockmockmo" },
        },
      ],
    ]);
    activity.set(w.connections, a);
  }
  return a;
}

/** setActivity replaces a connection's call outcomes (test control, mock only: POST /__mock/health). */
export function setActivity(w: HealthWorld, connection: string, a: Activity) {
  activityOf(w).set(connection, a);
}

function issue(code: Issue["code"], severity: Issue["severity"], summary: string, action: Issue["fix"]["action"], label: string, command?: string): Issue {
  return { code, severity, summary, fix: { action, label, ...(command ? { command } : {}) } };
}

const rank = { error: 0, warning: 1, info: 2 } as const;

/** The locales the gateway ships (manifest.Locales). */
const locales = ["en"] as const;
export type Lang = (typeof locales)[number];

/** pickLocale is a locale the gateway ships for a requested one (a locale parameter or an Accept-Language value):
 * its first language when shipped, else English. */
export const pickLocale = (raw: string | null): Lang => {
  const want = (raw || "en").toLowerCase().split(/[-_,;]/)[0];
  return locales.find((l) => l === want) ?? "en";
};

/** The request's locale, as the gateway reads it: the locale parameter, else Accept-Language's first language. */
export const localeOf = (c: Ctx): Lang => pickLocale(c.url.searchParams.get("locale") || c.req.headers.get("Accept-Language"));

const sources = (n: number) => (n === 1 ? "1 event source" : `${n} event sources`);

/** The gateway's words for the issues the mock raises (gateway/internal/admin/health_text.go). */
const words = {
  en: {
    pending: ["A broker's operator created this connection on the broker host; it takes no calls until it is adopted.", "Adopt it"],
    disabled: ["The connection is disabled; only the broker host can enable it again.", "Enable it on the broker host. If it stays disabled, wait a moment and run the command again"],
    unassigned: ["No broker holds this connection yet: none of its group's brokers has recorded it.", "Start a broker in its group"],
    offline: ["The broker that holds this connection isn't connected to the gateway, so no call can reach the service.", "Check the broker is running"],
    signInExpired: ["The service no longer renews this connection's sign-in: its refresh token expired or was revoked, so every call fails until you sign in again.", "Sign in to the service again"],
    missing: ["The connection has no credential, so the broker can't call the service.", "Add a credential"],
    mismatch: "The credential belongs to another account than the one the connection is pinned to.",
    forPinned: (label: string) => `${label} for the pinned account`,
    rejected: "The service refused the credential: it expired, was revoked, or lost access.",
    signInAgain: "Sign in to the service again",
    pasteNew: "Paste a new credential",
    unchecked: ["The credential hasn't been checked through the gateway yet.", "Check it now"],
    policyDenied: (op: string | undefined) => `The policy denied the last call${op ? ` (${op})` : ""}. If agents should be able to make it, a rule must allow it.`,
    addRule: "Add a policy rule",
    rateLimited: ["The service or the broker's budget limited the calls; they work again after the retry time.", "Wait for the retry time"],
    watchFailing: (n: number) => `${sources(n)} can't poll the service; their watches pause if it lasts.`,
    checkCredential: "Check the credential",
    watchDegraded: (n: number) => `${sources(n)} deliver events later than usual (the service limits or slows the polls).`,
    nothingToDo: "Nothing to do; it recovers on its own",
  },
} as const satisfies Record<Lang, unknown>;

/** Help is the connector's setup guide troubleshooting text for a cause in a language (the gateway's guideHelp). */
export type Help = (connector: string, when: string, lang: Lang) => string | undefined;

export function reportOf(w: HealthWorld, c: S["Connection"], help: Help = () => undefined, lang: Lang = "en"): Report {
  const t = words[lang];
  const act = activityOf(w).get(c.id) ?? {};
  const b = c.broker ? w.brokers.get(c.broker) : undefined;
  const online = !!b && b.status === "active" && b.connected === true;
  const watches = [...w.appsWorld.watches.values()].filter((x) => x.connection === c.id);
  const lastBatch = watches.map((x) => x.last_batch_at).filter((x): x is string => !!x).sort().at(-1);
  const failingReason = watches.find((x) => x.source_status === "failing" || x.source_status === "degraded")?.source_reason;
  const limitedUntil = act.rate_limited_until && Date.parse(act.rate_limited_until) > Date.now() ? act.rate_limited_until : undefined;
  const r: Report = {
    connection: c.id,
    label: c.label,
    connector: c.connector,
    status: c.status,
    state: "unknown",
    probe: { health: c.health, ...(c.health_checked_at ? { checked_at: c.health_checked_at } : {}), ...(c.health_code ? { code: c.health_code } : {}) },
    credential: { state: "unknown", source: act.source ?? "unknown", ...(c.account_label ? { account_label: c.account_label } : {}) },
    broker: { online, ...(c.broker ? { id: c.broker } : {}), ...(b?.name ? { name: b.name } : {}), ...(b?.last_seen ? { last_seen: b.last_seen } : {}) },
    calls: { ...(act.last_ok_at ? { last_ok_at: act.last_ok_at } : {}), ...(act.last_error ? { last_error: act.last_error } : {}), ...(limitedUntil ? { rate_limited_until: limitedUntil } : {}) },
    watches: {
      active: watches.filter((x) => x.status === "active").length,
      paused: watches.filter((x) => x.status === "paused").length,
      paused_by_policy: watches.filter((x) => x.paused_reason === "policy").length,
      sources_active: watches.filter((x) => x.source_status === "active").length,
      sources_degraded: watches.filter((x) => x.source_status === "degraded").length,
      sources_failing: watches.filter((x) => x.source_status === "failing").length,
      ...(lastBatch ? { last_event_at: lastBatch } : {}),
      ...(failingReason ? { reason: failingReason } : {}),
    },
    issues: [],
  };
  if (c.status === "pending" || c.status === "disabled") {
    r.state = c.status === "pending" ? "attention" : "inactive";
    r.issues.push(
      c.status === "pending"
        ? issue("pending", "warning", t.pending[0], "adopt", t.pending[1])
        : issue("disabled", "info", t.disabled[0], "enable", t.disabled[1], `kelso-broker connection enable ${c.id}`),
    );
    return r;
  }
  if (!c.broker) r.issues.push(issue("broker_unassigned", "error", t.unassigned[0], "broker_online", t.unassigned[1], "kelso-broker status"));
  else if (!online) r.issues.push(issue("broker_offline", "error", t.offline[0], "broker_online", t.offline[1], "kelso-broker status"));
  // The newest evidence wins: a call that worked after the probe overrides its failure, a probe that passed after a
  // failed call overrides the call's (goodAt: the latest call that worked or probe that passed).
  const lastOK = act.last_ok_at;
  const probeAt = c.health_checked_at;
  const goodAt = c.health === "ok" && probeAt && (!lastOK || Date.parse(probeAt) > Date.parse(lastOK)) ? probeAt : lastOK;
  const probeFailed = c.health === "failing" && (!lastOK || (!!probeAt && Date.parse(probeAt) > Date.parse(lastOK)));
  const e = act.last_error;
  const newer = !!e && (!lastOK || Date.parse(e.at) > Date.parse(lastOK));
  const afterGood = !!e && (!goodAt || Date.parse(e.at) > Date.parse(goodAt));
  // A call the service refused for its credential counts like a failed probe.
  const authRejected = afterGood && e.code === "upstream_error" && e.detail === "auth_invalid";
  const mismatch = probeFailed && c.health_code === "account_mismatch";
  // The service refused to renew the OAuth sign-in (the broker's oauth_refresh_rejected): only a new sign-in helps.
  const renewal = probeFailed && c.health_code === "oauth_refresh_rejected" ? "oauth_refresh_rejected" : afterGood && e.refusal === "oauth_refresh_rejected" ? "oauth_refresh_rejected" : "";
  if (renewal) {
    r.credential.state = "rejected";
    const h = help(c.connector, renewal, lang);
    r.issues.push({
      ...issue("sign_in_expired", "error", t.signInExpired[0], "reauth", t.signInExpired[1], `kelso connections oauth ${c.label}`),
      ...(h ? { help: h } : {}),
    });
  } else if ((probeFailed && c.health_code === "change_required") || (!c.account_id && c.health === "unknown" && !lastOK)) {
    r.credential.state = "missing";
    r.issues.push(issue("credential_missing", "error", t.missing[0], "add_credential", t.missing[1], `kelso connections credential ${c.label}`));
  } else if (mismatch || (probeFailed && c.health_code === "account_probe_failed") || authRejected) {
    r.credential.state = "rejected";
    const reauth = act.source !== "pasted";
    const label = reauth ? t.signInAgain : t.pasteNew;
    r.issues.push(
      issue(
        mismatch ? "account_mismatch" : "credential_rejected",
        "error",
        mismatch ? t.mismatch : t.rejected,
        reauth ? "reauth" : "repaste",
        mismatch ? t.forPinned(label) : label,
        reauth ? undefined : `kelso connections credential ${c.label} --rotate`,
      ),
    );
  } else if (goodAt || c.health === "ok") {
    r.credential.state = "ok";
  } else if (c.account_id && c.health === "unknown") {
    r.issues.push(issue("unchecked", "info", t.unchecked[0], "check_now", t.unchecked[1], `kelso connections check ${c.label}`));
  }
  if (renewal) {
    // explained above
  } else if (newer && e.code === "policy_denied") {
    const op = e.op?.split("@")[0];
    r.issues.push(issue("policy_denied", "warning", t.policyDenied(op), "policy_rule", t.addRule, op ? `kelso policy explain --connection ${c.label} --op ${op}` : undefined));
  } else if (newer && e.code === "rate_limited" && limitedUntil) {
    r.issues.push(issue("rate_limited", "warning", t.rateLimited[0], "wait", t.rateLimited[1]));
  }
  if (r.watches.sources_failing > 0) {
    const n = r.watches.sources_failing;
    r.issues.push(issue("watch_failing", "warning", t.watchFailing(n), "check_now", t.checkCredential, `kelso connections check ${c.label}`));
  } else if (r.watches.sources_degraded > 0) {
    const n = r.watches.sources_degraded;
    r.issues.push(issue("watch_degraded", "info", t.watchDegraded(n), "wait", t.nothingToDo));
  }
  r.issues.sort((x, y) => rank[x.severity] - rank[y.severity]);
  r.state = r.issues.some((i) => i.severity === "error") ? "failing" : r.issues.some((i) => i.severity === "warning") ? "attention" : r.credential.state === "ok" ? "ok" : "unknown";
  return r;
}

/** stateOf is the connection's state for an app, reduced from its report as the gateway does (admin/state.go). */
export function stateOf(w: HealthWorld, c: S["Connection"]): S["ConnectionState"] {
  if (c.status === "removed") return "removed";
  if (c.status === "pending" || c.status === "disabled") return "unavailable";
  const r = reportOf(w, c);
  const has = (...codes: string[]) => r.issues.some((i) => codes.includes(i.code));
  if (has("sign_in_expired")) return "sign_in_expired";
  if (has("credential_missing")) return "disconnected";
  if (has("credential_rejected", "account_mismatch")) return "no_access";
  if (has("broker_unassigned", "broker_offline", "person_token_shared")) return "unavailable";
  return r.credential.state === "ok" ? "ok" : "unchecked";
}

export function healthRoutes(w: HealthWorld, route: Route, help: Help = () => undefined) {
  const visible = () => [...w.connections.values()].filter((c) => c.status !== "removed").sort((a, b) => a.label.localeCompare(b.label));
  route("GET", "/v1/admin/connection-health", {}, (c) => ({ items: visible().map((x) => reportOf(w, x, help, localeOf(c))), generated_at: iso(Date.now()) }) satisfies S["ConnectionHealthReportList"]);
  route("GET", "/v1/admin/connections/{connection}/health", {}, (c) => {
    const ref = c.params.connection!;
    const x = w.connections.get(ref) ?? [...w.connections.values()].find((y) => y.label === ref);
    if (!x || x.status === "removed") throw new MockError(404, "not_found", "connection");
    return reportOf(w, x, help, localeOf(c));
  });
}
