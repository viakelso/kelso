// Watches (22 Screens; 23 Events and watches). Each watch an app or CLI keeps on a connection, per app or per user,
// with its status, its source's cadence and state, its latency cap and the latency the source meets now, and when
// the gateway last accepted a batch and a gap from it. An admin may pause or delete any watch; only the chain that
// owns a watch resumes it (its app, or `kelso watches resume` on the CLI that made it), except for one from before an agent's new
// key: that one its person lets go on here. The connection page shows a
// connection's failing or degraded sources, and on a connection with a stream kind says what real time needs.

import { Alert, Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Code, Dialog, Field, PlainText, Select } from "@kelso/ui";
import { ApiError, type Schemas } from "@kelso/sdk-ts";
import { useMemo, useState } from "react";

import { mayRead } from "../lib/home";
import { allConnections } from "../lib/connection-names";
import { pageLang } from "../lib/connstate";
import type { Lang } from "../lib/permissions";

import { Link, p } from "../lib/router";
import { useSession } from "../lib/session";
import { Empty, ErrorAlert, Loading, Page, PageLang, relative, when } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { isManager } from "./users";
import { watchesText, type WatchesText } from "../lib/watches-i18n";
import { LimitNotice } from "./workspace-settings";

type Watch = Schemas["Watch"];
type Kind = Schemas["WatchKind"];

const enText = watchesText.en;

/** seconds says a duration the short way: "30 s", "5 min", "2 h" (in t's language). */
export function seconds(s: number, t: WatchesText = enText): string {
  if (!Number.isFinite(s) || s < 0) return "—";
  return t.duration(s);
}

/** Why a watch is paused, in plain words (the API's codes, never values). */
export const pausedText = enText.pausedReasons;

/** What a broker's source reason code means (tunnel.proto SourceStatus.reason); an unknown code is shown as is. */
export const sourceReasons = enText.reasons;

/** reasonText is a source reason in plain words, with its code. */
export const reasonText = (code: string | undefined, t: WatchesText = enText) => (code ? `${t.reasons[code] ?? t.reasonUnknown} (${code})` : undefined);

/** cadenceText is how often a watch's source polls ("every 15 s to 1 min"). */
export function cadenceText(w: Pick<Watch, "cadence">, t: WatchesText = enText): string | undefined {
  const c = w.cadence;
  if (!c || c.max_s <= 0) return undefined;
  return c.min_s === c.max_s || c.min_s <= 0 ? t.every(seconds(c.max_s, t)) : t.everyRange(seconds(c.min_s, t), seconds(c.max_s, t));
}

/** sourceState is what a watch's source state means for its events, or undefined while all is well or unknown. */
export function sourceState(
  w: Pick<Watch, "status" | "source_status" | "source_reason" | "expected_latency_s" | "cap_s" | "budget_shared_connections">,
  t: WatchesText = enText,
): { label: string; tone: "destructive" | "warning" | "outline"; detail: string } | undefined {
  if (w.status !== "active") return undefined;
  const why = reasonText(w.source_reason, t);
  switch (w.source_status) {
    case "failing":
      return { label: t.sourceLabel.failing, tone: "destructive", detail: t.failingDetail(why) };
    case "degraded": {
      if (w.source_reason === "stream_shared" && why) return { label: t.sourceLabel.degraded, tone: "warning", detail: t.streamSharedDetail(why) };
      if (w.source_reason === "stream_down" && why) return { label: t.sourceLabel.degraded, tone: "warning", detail: t.streamDownDetail(why) };
      const late: [string, string] | undefined = w.expected_latency_s && w.cap_s && w.expected_latency_s > w.cap_s ? [seconds(w.expected_latency_s, t), seconds(w.cap_s, t)] : undefined;
      const shared = w.source_reason === "poll_budget_shared" && w.budget_shared_connections && w.budget_shared_connections > 1 ? w.budget_shared_connections : undefined;
      return { label: t.sourceLabel.degraded, tone: "warning", detail: t.degradedDetail(why, late, shared) };
    }
    case "pending":
      if (w.source_reason === "broker_outdated") return { label: t.sourceLabel.pending, tone: "warning", detail: t.outdatedDetail };
      return { label: t.sourceLabel.pending, tone: "outline", detail: t.pendingDetail };
    default:
      if ((w.source_reason === "broker_outdated" || w.source_reason === "no_own_source") && why) return { label: t.sourceLabel.shared, tone: "outline", detail: t.sharedDetail(why) };
      return undefined;
  }
}

/** latencyText is the watch's latency cap and, when the broker reported one, the latency its source meets now. */
export function latencyText(w: Pick<Watch, "cap_s" | "expected_latency_s">, t: WatchesText = enText): string {
  const cap = w.cap_s ? t.within(seconds(w.cap_s, t)) : "—";
  if (!w.expected_latency_s) return cap;
  return `${cap}; ${t.nowAbout(seconds(w.expected_latency_s, t))}`;
}

/** worst is the most serious source state among a connection's active watches. */
export function worst(ws: readonly Watch[]): Watch | undefined {
  const rank = (w: Watch) => (w.status !== "active" ? 0 : w.source_status === "failing" ? 3 : w.source_status === "degraded" ? 2 : 0);
  return [...ws].sort((a, b) => rank(b) - rank(a)).find((w) => rank(w) > 0);
}

/** hasStream reports whether a connection has a watch kind the connector can push over a stream. */
export const hasStream = (kinds: readonly Kind[]) => kinds.some((k) => k.streamed === true);

export type GroupBy = "app" | "user";

/** groupWatches groups watches by their app (kelso's own clients under "") or by their owning user, keys sorted. */
export function groupWatches<T extends { app?: string; owner?: string }>(items: readonly T[], by: GroupBy): [string, T[]][] {
  const m = new Map<string, T[]>();
  for (const w of items) {
    const k = (by === "app" ? w.app : w.owner) ?? "";
    m.set(k, [...(m.get(k) ?? []), w]);
  }
  return [...m.entries()].sort(([a], [b]) => (a === "" ? 1 : b === "" ? -1 : a.localeCompare(b)));
}

/** Names the screens show for ids: connection labels and app names (display-escaped by the gateway), and the words
 * for kelso's own clients, this user and an unknown one in the page's language. */
export interface Names {
  connections: Map<string, string>;
  apps: Map<string, string>;
  /** The agents the user looks after, their own and as an owner or admin the workspace's: only they let the watches of these go on after a new key. */
  agents: Map<string, string>;
  me: string | undefined;
  lang: Lang;
  t: WatchesText;
}

/** useNames loads the labels and names to show instead of ids; an account that may not list apps gets ids. */
export function useNames(lang: Lang = "en"): Names {
  const { api, me } = useSession();
  const manager = isManager(me);
  const ofWorkspace = useLoad(async () => (manager ? (await api.listWorkspaceAgents()).items : []), [api, manager]);
  const cons = useLoad(() => allConnections(api), [api]);
  const apps = useLoad(() => api.listApps({ limit: 200 }).catch((e: unknown) => (e instanceof ApiError && (e.status === 403 || e.status === 404) ? { items: [], complete: true } : Promise.reject(e))), [api]);
  const devices = useLoad(() => api.listSignedInDevices().catch((e: unknown) => (e instanceof ApiError ? { items: [] } : Promise.reject(e))), [api]);
  return {
    connections: new Map((cons.data ?? []).map((c) => [c.id, c.label])),
    apps: new Map((apps.data?.items ?? []).map((a) => [a.id, a.name])),
    agents: new Map([...(devices.data?.items ?? []).filter((d) => d.kind === "agent"), ...(ofWorkspace.data ?? [])].map((d) => [d.id, d.name || d.id])),
    me: me?.principal,
    lang,
    t: watchesText[lang],
  };
}

/** AppName shows an app by its display-escaped name, or its id. */
export function AppName({ id, names }: { id: string | undefined; names: Names }) {
  if (!id) return <span>{names.t.ownClients}</span>;
  const n = names.apps.get(id);
  return n ? <PlainText escaped={n} max={64} /> : <Code className="text-xs">{id}</Code>;
}

/**
 * GroupHeading names a group of watches or subscriptions: a section heading on their own page, or, nested under an
 * app page's own heading ("Its watches"), a smaller "Created by" line.
 */
export function GroupHeading({ by, id, names, nested }: { by: GroupBy; id: string | undefined; names: Names; nested: boolean }) {
  const who = by === "app" ? <AppName id={id} names={names} /> : <UserName id={id} names={names} />;
  if (nested)
    return (
      <h3 className="text-sm font-medium text-muted-foreground">
        {names.t.createdBy} {who}
      </h3>
    );
  return <h2 className="text-lg font-semibold">{who}</h2>;
}

/** UserName shows an owner: "you" for this user, else the principal id. */
export function UserName({ id, names }: { id: string | undefined; names: Names }) {
  if (!id) return <span>{names.t.unknownUser}</span>;
  const agent = names.agents.get(id);
  if (agent) return <PlainText escaped={agent} max={64} />;
  return id === names.me ? <span>{names.t.you}</span> : <Code className="text-xs">{id}</Code>;
}

/**
 * OwnOnly is the empty state of a list the gateway narrows for an account without admin:connections: it lists only
 * what this web session's own chain created, not the user's apps' or CLI's (a listing by user is for team mode).
 */
export function OwnOnly({ what, sentence }: { what: string; sentence?: string }) {
  const { me } = useSession();
  if (me?.scopes.includes("admin:connections")) return null;
  return (
    <p className="text-sm text-muted-foreground" data-testid="own-only">
      {sentence ?? `Without connection admin rights you see only the ${what} this browser session created, not those of your apps or the CLI.`}
    </p>
  );
}

/** WatchEntry is one watch with its status and actions. */
function WatchEntry({ w, names, onPause, onGoOn, onDelete, busy }: { w: Watch; names: Names; onPause: () => void; onGoOn: () => void; onDelete: () => void; busy: boolean }) {
  const { t, lang } = names;
  const state = sourceState(w, t);
  const cadence = cadenceText(w, t);
  const f = t.fields;
  const label = names.connections.get(w.connection);
  const reset = w.status === "paused" && w.paused_reason === "reset";
  const mine = reset && names.agents.has(w.owner);
  return (
    <Card data-testid="watch" data-id={w.id} data-status={w.status}>
      <CardHeader className="gap-1">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="flex min-w-0 flex-col gap-0.5">
            <CardTitle className="flex flex-wrap items-center gap-2 text-base">
              <span className="font-mono text-sm break-all">{w.kind}</span>
              <Badge variant={w.status === "active" ? "secondary" : "warning"}>{t.status[w.status] ?? w.status}</Badge>
              {state ? <Badge variant={state.tone}>{state.label}</Badge> : null}
            </CardTitle>
            <CardDescription className="flex flex-wrap gap-x-2">
              <span>
                {t.on}{" "}
                <Link to={p`/connections/${w.connection}`} className="underline underline-offset-2">
                  {label ? <PlainText text={label} max={64} /> : w.connection}
                </Link>
              </span>
              <span>
                {t.for} <AppName id={w.app} names={names} />, <UserName id={w.owner} names={names} />
              </span>
            </CardDescription>
          </div>
          <div className="flex flex-wrap gap-2">
            {w.status === "active" ? (
              <Button size="sm" variant="outline" disabled={busy} onClick={onPause} aria-label={t.pauseLabel(w.kind, label ?? w.connection)}>
                {t.pause}
              </Button>
            ) : null}
            {mine ? (
              <Button size="sm" variant="outline" disabled={busy} onClick={onGoOn} aria-label={t.goOnLabel(w.kind, label ?? w.connection)}>
                {t.goOn}
              </Button>
            ) : null}
            <Button size="sm" variant="outline" disabled={busy} onClick={onDelete} aria-label={t.deleteLabel(w.kind, label ?? w.connection)}>
              {t.delete}
            </Button>
          </div>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-sm">
        {state ? (
          <Alert variant={state.tone === "destructive" ? "destructive" : "default"} data-testid="watch-source">
            {state.detail}
          </Alert>
        ) : null}
        {w.status === "paused" ? (
          <p className="text-muted-foreground" data-testid="watch-paused">
            {t.paused(w.paused_reason ? t.pausedReasons[w.paused_reason] : t.noReason)} {w.paused_reason === "provider_rule" ? (w.owner.startsWith("agt_") ? t.resumeRuleAgent : t.resumeRule) : w.paused_reason === "no_room" ? t.resumeRoom : mine ? t.resumeYou : reset ? t.resumePerson : w.app ? t.resumeApp : t.resumeCli}
          </p>
        ) : null}
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
          <dt className="text-muted-foreground">{f.made}</dt>
          <dd>
            {when(w.created_at)} ({relative(w.created_at, undefined, lang)})
          </dd>
          <dt className="text-muted-foreground">{f.events}</dt>
          <dd className="font-mono text-xs break-all">{w.events.join(", ") || "—"}</dd>
          <dt className="text-muted-foreground">{f.use}</dt>
          <dd data-testid="watch-use">{t.uses[w.use]}</dd>
          <dt className="text-muted-foreground">{f.latency}</dt>
          <dd>{latencyText(w, t)}</dd>
          <dt className="text-muted-foreground">{f.cadence}</dt>
          <dd>{cadence ?? "—"}</dd>
          <dt className="text-muted-foreground">{f.lastBatch}</dt>
          <dd data-testid="watch-last-batch">{w.last_batch_at ? `${relative(w.last_batch_at, undefined, lang)} (${when(w.last_batch_at)})` : w.status === "active" ? t.noneYet : "—"}</dd>
          <dt className="text-muted-foreground">{f.lastGap}</dt>
          <dd data-testid="watch-last-gap">{w.last_gap_at ? t.gap(relative(w.last_gap_at, undefined, lang)) : w.status === "active" ? t.none : "—"}</dd>
          <dt className="text-muted-foreground">{f.subscription}</dt>
          <dd>
            <Code className="text-xs">{w.subscription}</Code>
          </dd>
          {w.args && Object.keys(w.args).length ? (
            <>
              <dt className="text-muted-foreground">{f.arguments}</dt>
              <dd className="min-w-0">
                <PlainText text={JSON.stringify(w.args)} mono max={200} />
              </dd>
            </>
          ) : null}
        </dl>
      </CardContent>
    </Card>
  );
}

/**
 * WatchList lists watches, grouped by app or user, with pause and delete. only narrows it (an app's page shows that
 * app's watches); without it every watch the account may see is listed.
 */
export function WatchList({ only, by = "app", heading = true, nested = false, lang = "en" }: { only?: (w: Watch) => boolean; by?: GroupBy; heading?: boolean; nested?: boolean; lang?: Lang }) {
  const { api } = useSession();
  const names = useNames(lang);
  const t = names.t;
  const list = useLoad(() => api.listWatches({ limit: 200 }), [api]);
  const [confirm, setConfirm] = useState<Watch | null>(null);
  const pause = useAction(async (w: Watch) => {
    await api.pauseWatch(w.id);
    list.reload();
  });
  const goOn = useAction(async (w: Watch) => {
    await api.resumeWatch(w.id);
    list.reload();
  });
  const del = useAction(async (w: Watch) => {
    await api.deleteWatch(w.id);
    setConfirm(null);
    list.reload();
  });
  const items = (list.data?.items ?? []).filter((w) => !only || only(w));
  const groups = groupWatches(items, by);
  return (
    <div className="flex flex-col gap-3">
      {list.loading && !list.data ? <Loading what={t.loading} lang={lang} /> : null}
      <ErrorAlert error={list.error ?? pause.error ?? goOn.error} />
      {list.data && items.length === 0 ? (
        <>
          <Empty title={t.emptyTitle}>{t.emptyBody}</Empty>
          <OwnOnly what="watches" sentence={t.ownOnly} />
        </>
      ) : null}
      {list.data && !list.data.complete ? <p className="text-sm text-muted-foreground">{t.first200}</p> : null}
      {groups.map(([key, ws]) => (
        <section key={key || "-"} aria-label={t.groupOf(by === "app" ? (key ? (names.apps.get(key) ?? key) : t.ownClients) : key || t.unknownUser)} className="flex flex-col gap-2" data-testid="watch-group">
          {heading ? <GroupHeading by={by} id={key || undefined} names={names} nested={nested} /> : null}
          <ul className="flex flex-col gap-2">
            {ws.map((w) => (
              <li key={w.id}>
                <WatchEntry w={w} names={names} busy={pause.busy || goOn.busy || del.busy} onPause={() => void pause.run(w)} onGoOn={() => void goOn.run(w)} onDelete={() => setConfirm(w)} />
              </li>
            ))}
          </ul>
        </section>
      ))}
      <Dialog open={confirm !== null} onClose={() => setConfirm(null)} title={t.deleteTitle} description={t.deleteBody}>
        <ErrorAlert error={del.error} />
        <div className="flex flex-wrap justify-end gap-2">
          <Button variant="outline" onClick={() => setConfirm(null)}>
            {t.cancel}
          </Button>
          <Button variant="destructive" disabled={del.busy} onClick={() => confirm && void del.run(confirm)}>
            {t.deleteWatch}
          </Button>
        </div>
      </Dialog>
    </div>
  );
}

export function Watches() {
  const [by, setBy] = useState<GroupBy>("app");
  const lang = useMemo(() => pageLang(), []);
  const t = watchesText[lang];
  return (
    <PageLang value={lang}>
      <div lang={lang} className="contents" data-testid="watches-page">
        <Page
          title={t.title}
          description={t.description}
          actions={
            <Link to="/subscriptions" className="inline-flex h-9 items-center rounded-md border px-3 text-sm font-medium hover:bg-accent">
              {t.subscriptions}
            </Link>
          }
        >
          <LimitNotice of="watches" />
          <Field label={t.groupBy} htmlFor="watches-by" className="w-48">
            <Select id="watches-by" value={by} onChange={(e) => setBy(e.target.value === "user" ? "user" : "app")}>
              <option value="app">{t.byApp}</option>
              <option value="user">{t.byUser}</option>
            </Select>
          </Field>
          <WatchList by={by} lang={lang} />
        </Page>
      </div>
    </PageLang>
  );
}

/**
 * ConnectionWatches is the connection page's part: the worst state of the connection's sources (source.failing,
 * source.degraded) and, for a connector with a stream kind, what real time needs.
 */
export function ConnectionWatches({ c }: { c: Pick<Schemas["Connection"], "id" | "label"> }) {
  const { api, me } = useSession();
  const lang = useMemo(() => pageLang(), []);
  const t = watchesText[lang];
  const ct = t.card;
  const mayKinds = mayRead(me?.scopes, "watchKinds");
  const kinds = useLoad(async () => (mayKinds ? api.listWatchKinds(c.id).catch(() => ({ items: [] as Kind[] })) : { items: [] as Kind[] }), [api, c.id, mayKinds]);
  const watches = useLoad(() => api.listWatches({ limit: 200 }).catch(() => ({ items: [] as Watch[], complete: true })), [api]);
  const mine = (watches.data?.items ?? []).filter((w) => w.connection === c.id);
  const bad = worst(mine);
  const state = bad ? sourceState(bad, t) : undefined;
  const stream = hasStream(kinds.data?.items ?? []);
  if (!state && !stream && mine.length === 0) return null;
  const streamed = mine.filter((w) => w.status === "active" && kinds.data?.items.some((k) => k.kind === w.kind && k.streamed));
  const now = Math.max(0, ...streamed.map((w) => w.expected_latency_s ?? 0));
  return (
    <Card data-testid="connection-watches" lang={lang}>
      <CardHeader>
        <CardTitle>{t.title}</CardTitle>
        <CardDescription>
          {mine.length ? (
            <>
              {ct.count(mine.length)}{" "}
              <Link to="/watches" className="underline underline-offset-2">
                {ct.seeAll}
              </Link>
            </>
          ) : (
            ct.none
          )}
          {watches.data && !watches.data.complete ? ct.partial : null}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-2 text-sm">
        {state && bad ? (
          <Alert variant={state.tone === "destructive" ? "destructive" : "default"} data-testid="connection-source-state">
            <span className="font-medium">{bad.source_status === "failing" ? ct.failing : ct.degraded}</span> ({bad.kind}): {state.detail}
          </Alert>
        ) : null}
        {stream ? (
          <p data-testid="stream-note">
            {ct.stream}
            {now > 0 ? ct.now(t.duration(now)) : null}
          </p>
        ) : null}
      </CardContent>
    </Card>
  );
}
