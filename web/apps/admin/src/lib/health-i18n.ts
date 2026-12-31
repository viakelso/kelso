// The Health page's words and the Home page's health card (22 Screens: Health, Home), one table per locale. The
// language follows the browser's (pageLang), as the connection pages and the Permissions page do. The gateway writes
// an issue's summary and fix label in the locale the page asks for (listConnectionHealth(lang)), and its help where
// the connector's setup guide has that language; a last error's detail stays as sent, its codes read as words
// (codes-i18n) with the code kept; values people or services wrote go through PlainText.

import type { Schemas } from "@kelso/sdk-ts";

import type { Lang } from "./permissions";

type Report = Schemas["ConnectionHealthReport"];
type Issue = Schemas["ConnectionHealthIssue"];
type HealthState = Report["state"];

const en = {
  title: "Health",
  description: "Whether each connection works, and what to do when it doesn't.",
  refresh: "Refresh",
  loading: "connection health",
  show: "Show connections",
  all: "All",
  states: { failing: "Failing", attention: "Needs attention", unknown: "Unknown", ok: "Working", inactive: "Inactive" } satisfies Record<HealthState, string>,
  asOf: (t: string) => `As of ${t}. Refreshes every 30 seconds.`,
  /** The empty page: before the link, the link, after it. */
  noConnections: ["No connections yet. ", "Add one", " to see its health here."] as readonly [string, string, string],
  noneIn: (s: HealthState) => `No connection is ${en.states[s].toLowerCase()}.`,
  list: "Connections",
  issuesWith: (label: string) => `Issues with ${label}`,
  noIssues: "No issues. Calls reach the service.",
  facts: {
    credential: "Credential",
    probe: "Probe",
    broker: "Broker",
    lastOk: "Last successful call",
    lastError: "Last error",
    rateLimit: "Rate limit",
    watches: "Watches",
    dailyLimit: (server: string) => (server ? `Daily limit of the service (${server})` : "Daily limit of the service"),
  },
  usage: {
    estimate: (used: number | undefined, all: number | undefined, limit: number) =>
      `${used === undefined ? `kelso has counted no calls today; the limit is ${limit}` : `about ${used} of ${limit} calls today`}${(all ?? 0) > (used ?? 0) ? `, about ${all} with the workspace's other connections to this service` : ""}`,
    resets: (rel: string) => ` · starts again ${rel}`,
    caller: (who: string, n: number) => `${({ kelso: "kelso's pages", programs: "people's programs", "": "not known" } as Record<string, string>)[who] ?? who}: ${n}`,
    source: "The service names its limit at",
    note: "Counted by kelso. The service may count differently, and other software may use the same app there.",
  },
  credential: { ok: "working", missing: "none stored", rejected: "refused by the service", unknown: "not checked yet" } satisfies Record<Report["credential"]["state"], string>,
  source: { oauth: "signed in (OAuth)", pasted: "pasted token", unknown: "" } satisfies Record<Report["credential"]["source"], string>,
  expires: (rel: string) => `expires ${rel}`,
  probe: { ok: "ok", failing: "failing", offline: "offline", unknown: "unknown" } satisfies Record<Report["probe"]["health"], string>,
  checked: (rel: string) => `checked ${rel}`,
  neverChecked: "never checked",
  online: "online",
  offline: "offline",
  refused: (why: string) => `the gateway refuses it: ${why}`,
  lastSeen: (rel: string) => `last seen ${rel}`,
  noneYet: "none yet",
  limitedUntil: (t: string) => `calls are limited until ${t}`,
  watches: {
    counts: (active: number, paused: number, byPolicy: number) => `${active} active, ${paused} paused${byPolicy ? ` (${byPolicy} by policy)` : ""}`,
    sources: (ok: number) => ` · sources ${ok} ok`,
    slow: (n: number) => `, ${n} slow`,
    failing: (n: number) => `, ${n} failing`,
    lastEvent: (rel: string | undefined) => ` · last event ${rel ?? "never"}`,
  },
  severity: { error: "error", warning: "warning", info: "info" } satisfies Record<Issue["severity"], string>,
  checking: "Checking…",
  orRun: "Or run:",
  until: (t: string) => ` (until ${t})`,
  cached: (rel: string) => `This is the check from ${rel}: the gateway checks a connection at most every 15 seconds. Try again shortly for a new one.`,
  /** The fixes this page names itself (lib/health fixTarget); the gateway names the rest. */
  fix: { openBroker: "Open the broker", openBrokers: "Open brokers", openWatches: "Open watches", draftRule: "Draft the rule", openPolicy: "Open the policy" },
  /** The Home page's health card. */
  home: {
    title: "Connection health",
    description: "Issues and their fixes, most urgent first.",
    link: "Open Health",
    noConnections: ["No connections yet. ", "Add one", "."] as readonly [string, string, string],
    allClear: (ok: number, unknown: number) => `${ok} working${unknown ? `, ${unknown} not checked yet` : ""}. No issues.`,
    failing: (n: number) => `${n} failing`,
    attention: (n: number) => `${n} ${n === 1 ? "needs" : "need"} attention`,
    working: (n: number) => `${n} working`,
    issues: "Connection issues",
    more: (n: number) => `And ${n} more on the Health page.`,
  },
};

export type HealthText = typeof en;

export const healthText: Record<Lang, HealthText> = { en };
