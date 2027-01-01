// What a connection's list card and page header say about it (22 Screens: Connections): one state with the next
// step it needs, what it may do (the broker's ceiling), and the name agents use for it. One table per locale, as
// the Permissions page has; the language follows the browser's (langOf).

import type { Schemas } from "@kelso/sdk-ts";

import { serviceName } from "./actions";
import { langOf, type Lang } from "./permissions";

export type { Lang };
type Connection = Schemas["Connection"];

/** pageLang is this browser's language among those kelso ships. */
export const pageLang = (): Lang => langOf(typeof navigator === "undefined" ? [] : navigator.languages?.length ? navigator.languages : [navigator.language]);

/**
 * ConnState is one word for whether agents can use a connection now and, if not, what it waits for. A failed
 * check whose cause is the credential (expired, revoked, another account, none stored) asks for a reconnect; a
 * broker that can't be reached is not the credential's fault and says so.
 */
export type ConnState = "reconnect" | "attention" | "shared_person" | "broker_offline" | "needs_credential" | "pending" | "ready" | "disabled" | "removed";

/** The check failures a new credential fixes: sign in again or paste a new token. */
const credentialCodes = new Set(["account_probe_failed", "upstream_error", "change_required", "account_mismatch", "account_renamed", "credential_moved"]);

export function connState(c: Pick<Connection, "status" | "health" | "health_code" | "account_label" | "health_checked_at" | "person_token_shared"> & Partial<Pick<Connection, "connector">>): ConnState {
  if (c.status === "pending") return "pending";
  if (c.status === "disabled") return "disabled";
  if (c.status === "removed") return "removed";
  // A shared connection holding a person's token the workspace doesn't allow: every call is refused, whatever the
  // credential's health (chat actors, person_token_shared).
  if (c.person_token_shared) return "shared_person";
  if (c.health === "failing") return credentialCodes.has(c.health_code ?? "") ? "reconnect" : "attention";
  if (c.health === "offline") return "broker_offline";
  // Browser profiles keep site sign-ins on their worker, not in a broker credential.
  if (c.connector === "browser") return "ready";
  if (!c.account_label && !c.health_checked_at) return "needs_credential";
  return "ready";
}

/** showsHistory is whether the page says something of whole histories: including unsupported histories. */
export const showsHistory = (c: Pick<Connection, "abilities">): boolean => {
  const h = c.abilities?.history;
  return !!h;
};

/** stateTone is the badge variant of a state: red only for what is broken, outlined for a choice (disabled). */
export const stateTone: Record<ConnState, "secondary" | "destructive" | "warning" | "outline"> = {
  reconnect: "destructive",
  attention: "destructive",
  shared_person: "destructive",
  broker_offline: "warning",
  needs_credential: "warning",
  pending: "warning",
  ready: "secondary",
  disabled: "outline",
  removed: "outline",
};

/** broken is whether a state means agents' calls fail now (a red card and line). */
export const broken = (st: ConnState) => stateTone[st] === "destructive";

/** The list's order: what needs the owner first, then what works, then what is off. */
const stateOrder: readonly ConnState[] = ["reconnect", "attention", "shared_person", "broker_offline", "needs_credential", "pending", "ready", "disabled", "removed"];

/** sortConnections orders connections by state (stateOrder), then service, then label, so several accounts at one
 * service sit together. It doesn't change its argument. */
export function sortConnections<T extends Parameters<typeof connState>[0] & Pick<Connection, "connector" | "label">>(cs: readonly T[]): T[] {
  return [...cs].sort((a, b) => stateOrder.indexOf(connState(a)) - stateOrder.indexOf(connState(b)) || serviceName(a.connector).localeCompare(serviceName(b.connector)) || a.label.localeCompare(b.label));
}

/** connRef is how agents and the CLI name a connection: service@label (a CLI profile may add an alias of its own). */
export const connRef = (c: Pick<Connection, "connector" | "label">) => `${c.connector}@${c.label}`;

/** Access is what the broker's ceiling lets through at most: reads, or reads and writes. */
export type Access = Schemas["Ceiling"]["access"];
export const accessOf = (c: Pick<Connection, "stored_ceiling">): Access | undefined => c.stored_ceiling?.access;

const en = {
  listTitle: "Connections",
  listDescription: "Accounts at services that your agents act through.",
  newConnection: "New connection",
  listLabel: "Connections",
  emptyTitle: "No connections yet.",
  emptyBody: "A connection is one account at a service (GitHub, Slack, Google…). Agents name it service@label, for example github@work.",
  emptyAction: "Add the first connection",
  loading: "connections",
  noAccount: "no account yet",
  agentsName: "Agents name it",
  copyRef: "Copy",
  copiedRef: "Copied",
  copyRefLabel: (ref: string) => `Copy ${ref}`,
  attentionSummary: (n: number) => (n === 1 ? "1 connection needs you." : `${n} connections need you.`),
  badge: {
    reconnect: "Credential refused",
    attention: "Needs attention",
    shared_person: "Refused",
    broker_offline: "Broker offline",
    needs_credential: "No credential",
    pending: "Pending",
    ready: "Ready",
    disabled: "Disabled",
    removed: "Removed",
  } satisfies Record<ConnState, string>,
  line: {
    reconnect: "The service refused the stored credential (expired, revoked or another account). Sign in again or paste a new token.",
    attention: "The last account check failed. Open it to see why.",
    shared_person: "Shared, but it holds a person's token, which this workspace doesn't allow: agents' calls are refused. Open it to fix.",
    broker_offline: "Its broker didn't answer the last check. Calls wait until the broker is back.",
    needs_credential: "Agents can't use it yet: give the broker its credential.",
    pending: "Created at the broker, waiting for you to adopt it.",
    ready: "Agents can use it within its permissions.",
    disabled: "Disabled: agents can't use it. Re-enabling takes a command on the broker host.",
    removed: "Removed.",
  } satisfies Record<ConnState, string>,
  personal: "Personal",
  noAccess: "Not yours to use",
  noAccessHint: "You see this connection because of your role. You and your agents can't use it: it belongs to somebody else, or is shared with members who don't include you.",
  access: { read: "Read only", read_write: "Read and write" } satisfies Record<Access, string>,
  accessHint: { read: "Agents can read; every write is blocked at the broker.", read_write: "Agents can read and write, as the permissions allow." } satisfies Record<Access, string>,
};

type Text = typeof en;

export const connText: Record<Lang, Text> = { en };
