// Which place's limit refused a request, and where it can be changed (13 Errors, decided_by): one sentence for the person
// who reads it on the page, and the page that shows the limit, where this admin has one.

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
    authorization: "What this app or agent was given doesn't include this. Whoever gave it the access can give it more.",
    workspace: "The workspace's permissions refused this. An owner or admin can change them.",
    connection: "The connection's owner doesn't allow this. Only they can change it.",
    protection: "One of kelso's protections refused this, not the service. An owner or admin can change what it stops.",
  } satisfies Record<Layer, string> as Record<string, string>,
  yours: "You don't allow this on your connection. You can change it.",
  open: { permissions: "Open permissions", connection: "Open the connection", access: "Open devices", apps: "Open apps" },
};

const text: Record<Lang, typeof en> = { en };

/** Decided is what the page says about a refusal. */
export interface Decided {
  text: string;
  link?: { to: string; label: string };
}

/** decided explains a refusal by its layer, or returns undefined for a layer this page doesn't know. own: the refused app or
 * agent is the reader's, so that the pages which list only their own have it. */
export function decided(d: { layer: unknown; caller?: boolean | undefined; own?: boolean; connection?: unknown; app?: unknown }, lang: Lang = "en"): Decided | undefined {
  const t = text[lang];
  if (typeof d.layer !== "string" || !Object.hasOwn(t.says, d.layer)) return undefined;
  const said = d.layer === "connection" && d.caller ? t.yours : t.says[d.layer]!;
  const connection = typeof d.connection === "string" && d.connection ? { to: p`/connections/${d.connection}`, label: t.open.connection } : undefined;
  switch (d.layer as Layer) {
    case "workspace":
    case "protection":
      return { text: said, link: { to: "/settings/permissions", label: t.open.permissions } };
    case "broker":
    case "connection":
      return connection ? { text: said, link: connection } : { text: said };
    case "authorization":
      if (!d.own) return { text: said };
      return { text: said, link: d.app ? { to: "/apps", label: t.open.apps } : { to: "/devices", label: t.open.access } };
    default:
      return { text: said };
  }
}
