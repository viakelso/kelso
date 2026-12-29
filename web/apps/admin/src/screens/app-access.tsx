// One connection and the user's connected apps (27 Connection grant rules for apps, The add-account link):
//   - an app sends its user to /connections/new?app=…&connector=…&return_to=…; the page says which app asked and
//     which apps take the new connection by a grant rule;
//   - the connection's page then lets the app use it with one passkey confirmation, and offers the link back with
//     connection=… and result=connected (pending while it has no account), or result=cancelled;
//   - without a link, the same card shows which of the user's apps may use the connection, and adds or removes one.
// The link proves nothing by itself: the app is named from the user's own consents, and the way back is offered only
// when the gateway accepts it for that app (checkAppReturn).

import { Alert, Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, PlainText, useStepUp } from "@kelso/ui";
import type { Schemas } from "@kelso/sdk-ts";
import { useEffect, useMemo } from "react";

import { serviceName } from "../lib/actions";
import { appsText } from "../lib/apps-i18n";
import type { Lang } from "../lib/permissions";
import { useSession } from "../lib/session";
import { ErrorAlert } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { returnHref } from "./approvals";

type Connection = Schemas["Connection"];
type ConnectedApp = Schemas["ConnectedApp"];

/** AppLink is an add-account link's request: the app that sent the user, and where it wants them back. */
export interface AppLink {
  app: string;
  returnTo?: string;
}

const appPattern = /^app_[a-z0-9]{1,64}$/;

/** appLink reads an add-account link's query; null when no app is named in it. */
export function appLink(q: URLSearchParams): AppLink | null {
  const app = q.get("app") ?? "";
  if (!appPattern.test(app)) return null;
  const returnTo = q.get("return_to") ?? "";
  return { app, ...(returnTo ? { returnTo } : {}) };
}

/** appLinkQuery is the link's query for the created connection's page. */
export const appLinkQuery = (l: AppLink | null) => (l ? `?${new URLSearchParams({ app: l.app, ...(l.returnTo ? { return_to: l.returnTo } : {}) }).toString()}` : "");

/**
 * Outcome is what the way back tells the app: the connection it got, connected or (pending) still without an account,
 * or nothing.
 */
export type Outcome = { result: "connected" | "pending"; connection: string } | { result: "cancelled" };

/** outcomeFor is the outcome of leaving connection c's page: a connection the app may use, and whether it has an account. */
export const outcomeFor = (c: Pick<Connection, "id" | "state">, held: boolean): Outcome => (held ? { result: c.state && c.state !== "disconnected" ? "connected" : "pending", connection: c.id } : { result: "cancelled" });

/** returnWith is the way back to the app with the outcome. */
export function returnWith(href: string, o: Outcome): string {
  const u = new URL(href);
  u.searchParams.delete("connection");
  if (o.result !== "cancelled") u.searchParams.set("connection", o.connection);
  u.searchParams.set("result", o.result);
  return u.href;
}

const linkKey = "kelso-app-link";

/** rememberLink keeps the link for connection in this tab, so an OAuth trip through the service doesn't lose it. */
export function rememberLink(connection: string, link: AppLink): void {
  try {
    sessionStorage.setItem(linkKey, JSON.stringify({ connection, ...link }));
  } catch {
    // no storage: after a sign-in in this tab the card shows without the link back
  }
}

/** rememberedLink is this tab's link for connection. */
function rememberedLink(connection: string): AppLink | null {
  try {
    const v = JSON.parse(sessionStorage.getItem(linkKey) ?? "null") as { connection?: unknown; app?: unknown; returnTo?: unknown } | null;
    if (!v || v.connection !== connection || typeof v.app !== "string" || !appPattern.test(v.app)) return null;
    return { app: v.app, ...(typeof v.returnTo === "string" ? { returnTo: v.returnTo } : {}) };
  } catch {
    return null;
  }
}

/** useAppLink resolves a link against the user's own consents and checks its way back with the gateway. */
export function useAppLink(link: AppLink | null) {
  const { api } = useSession();
  const mine = useLoad(() => api.listMyApps(), [api]);
  const app = link ? mine.data?.items.find((a) => a.app === link.app) : undefined;
  const id = app?.app;
  const returnTo = link?.returnTo;
  const back = useLoad(async () => (id && returnTo ? api.checkAppReturn(id, returnTo) : null), [api, id, returnTo]);
  const href = back.data ? returnHref(back.data) : null;
  return {
    link: app ? link : null,
    /** The app that sent the user, once it is known to be one they connected. */
    app,
    /** A link that names an app the user didn't connect. */
    unknown: link !== null && mine.data !== undefined && !app,
    href,
    refused: !!id && !!returnTo && !back.loading && !href,
    items: mine.data?.items ?? [],
    reload: () => mine.reload({ background: true }),
  };
}

type Resolved = ReturnType<typeof useAppLink>;

/** AppLinkNotice opens the new-connection form: which app asked, and which apps take the connection by a rule. */
export function AppLinkNotice({ link, connector, lang }: { link: Resolved; connector: string; lang: Lang }) {
  const t = appsText[lang].access;
  const joins = link.items.filter((a) => a.rules.includes(connector));
  if (!link.app && !link.unknown && !joins.length) return null;
  return (
    <Alert data-testid="app-link" variant={link.unknown ? "warning" : undefined}>
      <div className="flex flex-col gap-2">
        {link.unknown ? <p>{t.unknownApp}</p> : null}
        {link.app ? (
          <p>
            <span className="font-medium">{t.sentBy(link.app.name)}</span> {t.sentNew}
          </p>
        ) : null}
        {joins.map((a) => (
          <p key={a.app} data-testid="app-joins">
            {t.joins(a.name, serviceName(connector))}
          </p>
        ))}
        <ReturnButton link={link} outcome={{ result: "cancelled" }} lang={lang} />
      </div>
    </Alert>
  );
}

function ReturnButton({ link, outcome, lang }: { link: Resolved; outcome: Outcome; lang: Lang }) {
  const t = appsText[lang].access;
  if (link.refused) return <p data-testid="return-refused">{t.refusedReturn}</p>;
  const { app, href } = link;
  if (!app || !href) return null;
  return (
    <Button variant={outcome.result === "connected" ? "default" : "outline"} className="w-fit" data-testid="app-return" onClick={() => window.location.assign(returnWith(href, outcome))}>
      {t.back(app.name)}
    </Button>
  );
}

/** AppAccess says which of the user's connected apps may use connection c, and changes it one app at a time. */
export function AppAccess({ c, query, lang }: { c: Connection; query: URLSearchParams; lang: Lang }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const t = appsText[lang].access;
  const asked = useMemo(() => appLink(query) ?? rememberedLink(c.id), [query, c.id]);
  const link = useAppLink(asked);
  const found = link.link;
  useEffect(() => {
    if (found) rememberLink(c.id, found);
  }, [c.id, found]);
  const allow = useAction(async (a: ConnectedApp) => {
    const lines = [
      { label: t.app, value: a.name },
      { label: t.connection, value: `${c.connector}@${c.label}` },
    ];
    await api.addMyAppConnection(a.app, c.id, stepUp({ title: t.stepUp, lines }));
    link.reload();
  });
  const remove = useAction(async (a: ConnectedApp) => {
    await api.removeMyAppConnection(a.app, c.id);
    link.reload();
  });
  const has = (a: ConnectedApp) => a.connections.includes(c.id);
  // A connection not in use can't be given to an app; one an app holds can still be taken away.
  const items = link.items.filter((a) => has(a) || c.status === "active");
  if (!items.length && !link.unknown) return null;
  const sent = link.app;
  const outcome = outcomeFor(c, !!sent && has(sent));
  const busy = allow.busy || remove.busy;
  return (
    <Card data-testid="app-access">
      <CardHeader>
        <CardTitle className="text-base">{sent ? t.sentBy(sent.name) : t.title}</CardTitle>
        <CardDescription>{sent && !has(sent) ? t.sentConnect : sent && outcome.result === "pending" ? t.sentNoAccount(sent.name) : t.body}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-sm">
        {link.unknown ? <Alert variant="warning">{t.unknownApp}</Alert> : null}
        <ErrorAlert error={allow.error ?? remove.error} />
        <ul className="flex flex-col gap-2">
          {items.map((a) => (
            <li key={a.app} className="flex flex-wrap items-center gap-2" data-testid="app-access-item" data-id={a.app}>
              <span className="font-medium">
                <PlainText escaped={a.name} max={64} />
              </span>
              <Badge variant={has(a) ? "secondary" : "outline"}>{has(a) ? t.allowed : t.notAllowed}</Badge>
              {has(a) ? (
                <Button size="sm" variant="outline" disabled={busy} aria-label={t.removeLabel(a.name)} onClick={() => void remove.run(a)}>
                  {t.remove}
                </Button>
              ) : (
                <Button size="sm" variant={a === sent ? "default" : "outline"} disabled={busy} onClick={() => void allow.run(a)}>
                  {t.allow(a.name)}
                </Button>
              )}
            </li>
          ))}
        </ul>
        <ReturnButton link={link} outcome={outcome} lang={lang} />
      </CardContent>
    </Card>
  );
}
