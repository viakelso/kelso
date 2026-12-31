// Which place's limit refused a request, and where it can be changed (13 Errors, decided_by): one sentence for the person
// who reads it on the page, and the page that shows the limit, where this admin has one that the reader may open.

import type { Lang } from "./permissions";
import { p } from "./router";

/** Layer is the place that refused. The gateway may add places; one that isn't here is left to the code beside it. */
type Layer = "kelso" | "service" | "broker" | "operator" | "authorization" | "workspace" | "connection" | "protection";

const en = {
  says: {
    kelso: "A fixed rule of kelso refused this. No setting changes it.",
    service: "The service refused this: the connected account lacks the permission there. It can be changed at the service.",
    broker: "The connection's limit at its broker refused this. Whoever runs the broker can widen it on the broker's host.",
    operator: "The gateway's configuration refused this. Whoever runs the gateway can change it on its host.",
    authorization: "What this app or agent was given doesn't include this. Whoever gave it the access can give it a new login with more.",
    workspace: "The workspace's permissions refused this. An owner or admin can change them.",
    connection: "The connection's owner doesn't allow this. Only they can change it.",
    protection: "One of kelso's protections refused this, not the service. An owner or admin can change what it stops.",
  } satisfies Record<Layer, string> as Record<string, string>,
  yours: "You don't allow this on your connection. You can change it.",
  app: "What this app was given doesn't include this. Whoever gave it the access can give it more.",
  tainted: "One of kelso's protections refused this, not the service, because the agent has read untrusted content. Starting the task in a new work session helps. An owner or admin can change what is stopped.",
  open: { permissions: "Open permissions", connection: "Open the connection", limits: "Open its permissions", access: "Open devices", apps: "Open apps" },
};

const text: Record<Lang, typeof en> = { en };

/** Decided is what the page says about a refusal. */
export interface Decided {
  text: string;
  link?: { to: string; label: string };
}

export interface Refused {
  layer: unknown;
  rule?: unknown;
  /** The reader owns the connection whose owner's limit refused. */
  caller?: boolean | undefined;
  /** The refused app or agent is the reader's, so that the pages which list only their own have it. */
  own?: boolean;
  /** The reader may read the workspace's permissions. */
  policy?: boolean;
  connection?: unknown;
  app?: unknown;
}

/** decided explains a refusal by its layer, or returns undefined for a layer this page doesn't know. */
export function decided(d: Refused, lang: Lang = "en"): Decided | undefined {
  const t = text[lang];
  if (typeof d.layer !== "string" || !Object.hasOwn(t.says, d.layer)) return undefined;
  const says = t.says[d.layer]!;
  const id = typeof d.connection === "string" && d.connection ? d.connection : undefined;
  const say = (text: string, to?: string | false, label = ""): Decided => (to ? { text, link: { to, label } } : { text });
  switch (d.layer as Layer) {
    case "workspace":
      return say(says, d.policy && "/settings/permissions", t.open.permissions);
    case "protection":
      return say(typeof d.rule === "string" && d.rule.startsWith("taint.") ? t.tainted : says, d.policy && "/settings/permissions", t.open.permissions);
    case "broker":
      return say(says, id && p`/connections/${id}`, t.open.connection);
    case "connection":
      return d.caller ? say(t.yours, id && p`/connections/${id}/policy`, t.open.limits) : say(says);
    case "authorization":
      return d.app ? say(t.app, d.own && "/apps", t.open.apps) : say(says, d.own && "/devices", t.open.access);
    default:
      return say(says);
  }
}
