// The Watches page's words and the connection page's Watches card (22 Screens; 23 Events and watches), one table
// per locale. The language follows the browser's (pageLang), as the connection pages and the Permissions page do.
// Watch kinds, events, reason codes and ids are the API's own and stay as written; labels and names that people or
// connectors wrote go through PlainText.

import type { Schemas } from "@kelso/sdk-ts";

import type { Lang } from "./permissions";

type Watch = Schemas["Watch"];

const en = {
  // The Watches page.
  title: "Watches",
  description: "What apps and CLIs watch on your connections for new events, and how well their sources keep up.",
  subscriptions: "Subscriptions",
  groupBy: "Group by",
  byApp: "App",
  byUser: "User",
  loading: "watches",
  emptyTitle: "No watches.",
  emptyBody: "An app or the CLI creates a watch to receive a service's events; they show here.",
  ownOnly: "Without connection admin rights you see only your own watches, those your apps, agents and the CLI created, and you can pause or delete them.",
  first200: "Showing the first 200 watches.",
  groupOf: (who: string) => `Watches of ${who}`,
  ownClients: "kelso's own clients",
  unknownUser: "unknown user",
  you: "you",
  createdBy: "Created by",
  status: { active: "active", paused: "paused" } as Record<string, string>,
  sourceLabel: { failing: "source failing", degraded: "source degraded", pending: "starting", shared: "shared source" },
  pendingDetail: "The broker hasn't taken the source yet.",
  outdatedDetail: "No events arrive: the connection's broker has to be updated first. They start by themselves then.",
  on: "on",
  for: "for",
  pause: "Pause",
  delete: "Delete",
  pauseLabel: (kind: string, on: string) => `Pause watch ${kind} on ${on}`,
  deleteLabel: (kind: string, on: string) => `Delete watch ${kind} on ${on}`,
  paused: (why: string) => `Paused: ${why}.`,
  noReason: "no reason given",
  resumeApp: "The app resumes it once it may again.",
  resumeYou: "Let it go on if you know it. Delete it if you don't.",
  resumeRule: "It goes on by itself once its person states on Devices, or an admin on the app's page, that no AI agent or model is behind it.",
  resumeRuleAgent: "It stays paused as long as the service has this rule. Nobody can state for an agent that no AI agent is behind it.",
  resumeRoom: "It goes on by itself once there is room: delete a watch on the connection that you don't need, or accept a longer latency on one.",
  resumePerson: "The person whose agent it is lets it go on, or an owner or admin if it is the workspace's.",
  goOn: "Let it go on",
  goOnLabel: (kind: string, on: string) => `Let watch ${kind} on ${on} go on`,
  resumeCli: "The CLI that made it resumes it (kelso watches resume).",
  pausedReasons: {
    user: "paused by its owner or an admin",
    policy: "policy no longer allows it",
    revoked: "the app was disabled",
    connection: "the connection is disabled or gone",
    membership: "its user lost access to the connection",
    source_failing: "its source kept failing",
    consent: "the user revoked the app or unticked this connection",
    stopped: "the workspace or the app that runs it was stopped; it goes on once it is resumed",
    reset: "its agent got a new key, and whoever had the old one may have made it",
    provider_rule: "the service's own rule doesn't let AI agents read this way, and this watch counts as an agent's",
    no_room: "the connection has no room for it at the moment",
  } satisfies Record<NonNullable<Watch["paused_reason"]>, string>,
  uses: { agent: "may be an AI agent", without_agent: "no AI agent or model" } satisfies Record<Watch["use"], string>,
  fields: { use: "Reads for", made: "Made", events: "Events", latency: "Latency", cadence: "Cadence", lastBatch: "Last batch", lastGap: "Last gap", subscription: "Subscription", arguments: "Arguments" },
  noneYet: "none yet",
  none: "none",
  gap: (rel: string) => `${rel}: changes may have been missed; the app was told with a gap event`,
  within: (d: string) => `within ${d}`,
  nowAbout: (d: string) => `now about ${d}`,
  every: (d: string) => `every ${d}`,
  everyRange: (min: string, max: string) => `every ${min} to ${max}`,
  deleteTitle: "Delete this watch?",
  deleteBody: "Its events stop. When it is the last watch on its source, the broker stops polling. The app or CLI can create it again if policy allows.",
  cancel: "Cancel",
  deleteWatch: "Delete watch",
  // Both: what a source's state means.
  /** What a broker's source reason code means (tunnel.proto SourceStatus.reason); an unknown code is shown as is. */
  reasons: {
    retry_after: "the service asked to slow down",
    rate_limit: "the service's rate limit is reached",
    backoff: "backing off after errors",
    poll_budget: "the connection's poll budget is used up",
    poll_budget_shared: "the poll budget this connection shares with other connections of the same account or app is used up",
    poll_late: "its polls start late or take too long, because other polls or unconfirmed events hold them up",
    unauthorized: "the service refused the credential",
    forbidden: "the service refused access",
    status: "the service answered with an error",
    invalid_response: "the service's answer was not usable",
    store_unavailable: "the broker can't read its store or its list of products: whoever runs kelso has to look at the broker's host",
    connection_unknown: "the broker doesn't know the connection",
    ceiling_denied: "the connection's ceiling refuses the poll",
    use_not_permitted: "the connection's account may not be used for this watch: nobody agreed to it, they withdrew it, or the watch may need more than was agreed to",
    provider_rule: "the service's own rule doesn't let AI agents read this way, and this watch counts as an agent's. If no AI agent or model is behind its program, its person can state that on Devices, or an admin on the app's page",
    broker_outdated: "the connection's broker has to be updated before the watch gets a source apart from those of AI agents",
    no_own_source: "the connection has no room to keep the watches of AI agents and the others apart. Delete a watch on it that you don't need, or accept a longer latency on one",
    route_mismatch: "the poll doesn't match the connector's routes",
    fence_violation: "the poll left the connection's allowed hosts",
    expired: "the source lapsed without renewal",
    stream_unavailable: "these events come only over the service's stream, and the connection has no working stream credential",
    stream_shared: "the service sends some of these events to another connection of the same app",
    stream_down: "they come only over the service's stream, which is down",
  } as Record<string, string>,
  reasonUnknown: "the broker reported a problem",
  sharedDetail: (why: string) => `Events arrive. But the service has a rule about AI agents, and ${why}. kelso tries again by itself.`,
  failingDetail: (why: string | undefined) => `No events arrive: ${why ?? "the broker can't poll the service"}. The broker retries on its own.`,
  degradedDetail: (why: string | undefined, late: [string, string] | undefined, shared: number | undefined) =>
    `Events are late: ${why ?? "the source is held back"}.` +
    (late ? ` Events arrive within about ${late[0]}, over the ${late[1]} cap.` : "") +
    (shared ? ` ${shared} connections of the same account or app share one poll budget: accept a looser latency on some of their watches, or remove some.` : ""),
  streamDownDetail: (why: string) => `Events are being lost: ${why}. The broker reconnects on its own; the app is told with a gap event.`,
  streamSharedDetail: (why: string) => `Some events don't arrive: ${why}. Watch from that connection instead.`,
  duration: (s: number) => (s < 60 ? `${Math.round(s)} s` : s < 3600 ? `${Math.round(s / 60)} min` : `${Math.round(s / 3600)} h`),
  /** The app page's section. */
  appHeading: "Its watches",
  // The connection page's card.
  card: {
    count: (n: number) => (n === 1 ? "1 watch on this connection." : `${n} watches on this connection.`),
    seeAll: "See all watches",
    none: "No app or CLI watches this connection yet.",
    partial: " Checked among the first 200 watches only.",
    failing: "A source is failing",
    degraded: "A source is degraded",
    stream: "Real time needs the stream credential; without it, messages arrive within 30 s. Some kinds, such as edits and reactions in Slack, arrive only with it.",
    now: (d: string) => ` Right now its watches get messages within about ${d}.`,
  },
};

export type WatchesText = typeof en;

export const watchesText: Record<Lang, WatchesText> = { en };
