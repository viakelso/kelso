// The Home page's words (22 Screens: Home), one table per locale, besides the first run's steps (screens/home.tsx
// setupText) and the health card (health-i18n home). The language follows the browser's, as the translated screens
// do. Broker names, watch kinds, approval summaries, ops and audit subjects stay as written (PlainText); an event or
// reason code the admin doesn't know is shown as the code.

import type { Schemas } from "@kelso/sdk-ts";

import type { Lang } from "./permissions";

type Broker = Schemas["Broker"];
type Watch = Schemas["Watch"];

const en = {
  title: "Home",
  description: "Whether everything works, and what needs you.",
  refresh: "Refresh",
  recovery: {
    title: "Save the gateway's recovery key",
    body: "Without it, a lost gateway host can't be restored from backup.",
    action: "Save the recovery key",
    dismiss: "Put this reminder away",
  },
  verdict: {
    needs: (n: number) => `${n} ${n === 1 ? "thing needs" : "things need"} you`,
    needsBody: "Each area below says what and links to where you fix it.",
    fine: "Everything looks fine",
    fineBody: "Nothing is waiting for you, and every connection, broker and watch works.",
  },
  glance: "At a glance",
  tiles: { approvals: "Approvals waiting", health: "Connections needing you", brokers: "Brokers offline", watches: "Watches with problems" },
  of: (n: number, total: number) => `${n} of ${total}`,
  roleCant: "Your role can't see this.",
  loading: "Loading…",
  approvals: {
    title: "Approvals",
    description: "Requests waiting for a decision.",
    link: "Open the inbox",
    none: "Nothing is waiting for a decision.",
    /** The count is shown large; before and after are the words around it. */
    waiting: (more: boolean) => (more ? ["More than ", " waiting."] : ["", " waiting."]) as [string, string],
    oldest: "Oldest, waiting since",
    expires: " · expires ",
  },
  brokers: {
    title: "Brokers",
    description: "Where credentials live and calls run.",
    link: "Open Brokers",
    none: ["No broker yet. A broker holds the credentials; ", "add one", " before connecting services."] as [string, string, string],
    asksToJoin: (rel: string) => ` asks to join, registered ${rel}. The installer approves its own broker by itself; approve one on another computer here.`,
    approve: "Compare the code and approve",
    list: "Brokers",
    online: "online",
    offline: "offline",
    refused: (why: string) => `the gateway refuses it: ${why}`,
    lastSeen: (rel: string) => `last seen ${rel}`,
    maxInflight: (n: number) => `at most ${n} calls at once (set on the host)`,
    version: "version",
    unknownVersion: "unknown",
    store: { local: "credentials on the host", "gateway-sealed": "credentials sealed at the gateway" } as Record<NonNullable<Broker["store_mode"]>, string>,
    management: {
      remote: "managed from the admin",
      confirmed: "new connections need an owner's passkey",
      local: "managed on its host",
    } as Record<NonNullable<Broker["management_mode"]>, string>,
  },
  watches: {
    title: "Watches",
    description: "Sources that are slow, failing or paused for a reason.",
    link: "Open Watches",
    none: "No watches. Apps create them to hear about new events.",
    allClear: (total: number, complete: boolean) => (complete ? `All ${total} watches run as asked.` : `The first ${total} watches run as asked; the Watches page has the rest.`),
    list: "Watch problems",
    level: { failing: "failing", degraded: "slow", paused: "paused" },
    lastEvents: (rel: string) => ` · last events ${rel}`,
    more: (n: number) => `And ${n} more on the Watches page.`,
    partial: (total: number) => `Only the first ${total} watches were read; the Watches page has the rest.`,
    /** What a source's reason code means (tunnel.proto SourceStatus.reason). */
    reasons: {
      poll_budget: "over its share of the connection's poll budget",
      poll_late: "its polls start late or take too long",
      retry_after: "the service asked it to slow down",
      backoff: "backing off after errors",
      poll_interval: "polling less often than asked",
      unauthorized: "the service refused the credential",
      ceiling_denied: "the connection's ceiling refuses its polls",
      use_not_permitted: "the connection's account may not be used for it",
      provider_rule: "the service's own rule doesn't let AI agents read this way",
      broker_outdated: "the connection's broker has to be updated first",
      no_own_source: "the connection has no room for a source apart from those of AI agents",
    } as Record<string, string>,
    paused: {
      user: "paused by its owner",
      policy: "paused by policy",
      revoked: "its app's access was revoked",
      connection: "its connection is disabled",
      membership: "its owner left the team",
      source_failing: "paused after its source kept failing",
      consent: "its app needs consent again",
      stopped: "paused by a stop until it is resumed",
      reset: "paused since its agent got a new key",
      provider_rule: "paused because the service's own rule doesn't let AI agents read this way",
      no_room: "paused until its connection has room for it",
    } as Record<NonNullable<Watch["paused_reason"]>, string>,
  },
  changes: {
    title: "Recent changes",
    description: (days: number) => `Policy, credential, connection and broker changes in the last ${days} days.`,
    link: "Open the audit log",
    none: (days: number) => `No policy, credential, connection or broker changes in the last ${days} days.`,
    list: "Recent changes",
    widens: "widens access",
    failed: "failed",
    reach: (n: number) => `The ${n} newest at most; the audit log has every entry.`,
    more: "More changes than one read takes: the next refresh reads on, and the audit log has every entry.",
    version: (v: number) => `version ${v}`,
    notable: {
      "policy.activated": "Policy activated",
      "connection.credential_put": "Credential stored",
      "connection.credential_rotate": "Credential rotated",
      "connection.oauth_completed": "Signed in to a service",
      "connection.created": "Connection created",
      "connection.removed": "Connection removed",
      "connection.drafts_ended": "Drafts of a connection that ended",
      "connection.disabled": "Connection disabled",
      "connection.ceiling_changed": "Connection ceiling changed",
      "connection.record_changed": "Connection record changed at its broker",
      "connection.disabled_at_broker": "Connection disabled at its broker",
      "connection.deleted_at_broker": "Connection was deleted on its broker's host",
      "connection.enabled_at_broker": "Connection enabled on its broker's host",
      "connection.kept_disabled": "Connection stays disabled after a change on its broker's host",
      "broker.approved": "Broker approved",
      "broker.revoked": "Broker revoked",
      "broker.store_restored": "Broker came back with an older store",
      "broker.renewed_after_expiry": "Broker came back after its certificate had expired",
      "broker.rejoined": "Broker joined again with a new token",
      "broker.settings_narrowed": "Broker settings narrowed",
    } as Record<string, string>,
  },
  session: {
    title: "Your session",
    link: "Open Account",
    description: "How long this admin session lasts on this browser.",
    left: (idle: boolean): string => (idle ? " left if you stay idle." : " left, then you sign in again."),
    signedInAs: "Signed in as",
    noRole: "no role",
    ends: "Ends at the latest",
    stay: "Stay signed in",
    none: "This sign-in has no web session.",
  },
};

export type HomeText = typeof en;

export const homeText: Record<Lang, HomeText> = { en };
