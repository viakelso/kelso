// Subscriptions (22 Screens; 23 Subscriptions and delivery). The queues apps and CLIs read events from, per app or
// per user: what they carry, how many watches feed them, what waits unacknowledged, what moved to the dead letters,
// and whether a stream is open. An admin sees their metadata only, never events, and may delete one: its key is
// destroyed, so its queued events are gone at once, and the watches that fed it stop delivering.

import { Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Code, Dialog, Field, PlainText, Select } from "@kelso/ui";
import type { Schemas } from "@kelso/sdk-ts";
import { useMemo, useState } from "react";

import { pageLang } from "../lib/connstate";
import type { Lang } from "../lib/permissions";
import { Link } from "../lib/router";
import { useSession } from "../lib/session";
import { contentKey, subscriptionsText, type SubscriptionsText } from "../lib/subscriptions-i18n";
import { Empty, ErrorAlert, Loading, Page, PageLang, when } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { watchesText } from "../lib/watches-i18n";
import { AppName, type GroupBy, GroupHeading, groupWatches, type Names, OwnOnly, seconds, UserName, useNames } from "./watches";
import { LimitNotice } from "./workspace-settings";

type Subscription = Schemas["Subscription"];

const enText = subscriptionsText.en;

/** contentText says what a subscription's events carry (in t's language). */
export const contentText = (c: Subscription["content"], t: SubscriptionsText = enText) => t.content[contentKey(c)];

/** backlogText says what waits in a subscription, or undefined when nothing does (in lang). */
export function backlogText(s: Pick<Subscription, "unacked" | "dead_letters" | "ttl_s">, lang: Lang = "en"): string | undefined {
  const t = subscriptionsText[lang];
  const parts: string[] = [];
  if (s.unacked) parts.push(t.unacked(s.unacked, seconds(s.ttl_s, watchesText[lang])));
  if (s.dead_letters) parts.push(t.dead(s.dead_letters));
  return parts.length ? parts.join("; ") : undefined;
}

function Entry({ s, names, t, onDelete }: { s: Subscription; names: Names; t: SubscriptionsText; onDelete: () => void }) {
  const backlog = backlogText(s, names.lang);
  const f = t.fields;
  return (
    <Card data-testid="subscription" data-id={s.id}>
      <CardHeader className="gap-1">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="flex min-w-0 flex-col gap-0.5">
            <CardTitle className="flex flex-wrap items-center gap-2 text-base">
              {s.name ? <PlainText text={s.name} max={64} /> : <span className="text-muted-foreground">{t.unnamed}</span>}
              {s.streaming ? <Badge variant="secondary">{t.streamOpen}</Badge> : null}
              {s.dead_letters ? <Badge variant="warning">{t.deadLetters}</Badge> : null}
            </CardTitle>
            <CardDescription className="flex flex-wrap gap-x-2">
              <Code className="text-xs">{s.id}</Code>
              <span>
                {t.for} <AppName id={s.app} names={names} />, <UserName id={s.owner} names={names} />
              </span>
            </CardDescription>
          </div>
          <Button size="sm" variant="outline" onClick={onDelete} aria-label={t.deleteLabel(s.name ?? s.id)}>
            {t.delete}
          </Button>
        </div>
      </CardHeader>
      <CardContent className="text-sm">
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
          <dt className="text-muted-foreground">{f.carries}</dt>
          <dd>{contentText(s.content, t)}</dd>
          <dt className="text-muted-foreground">{f.watches}</dt>
          <dd>
            {s.watches ?? 0}{" "}
            {s.watches ? (
              <Link to="/watches" className="underline underline-offset-2">
                {t.seeWatches}
              </Link>
            ) : null}
          </dd>
          <dt className="text-muted-foreground">{f.kelsoEvents}</dt>
          <dd className="font-mono text-xs break-all">{s.system_types.join(", ") || t.none}</dd>
          <dt className="text-muted-foreground">{f.waiting}</dt>
          <dd data-testid="subscription-backlog">{backlog ?? t.nothing}</dd>
          <dt className="text-muted-foreground">{f.created}</dt>
          <dd>{when(s.created_at)}</dd>
        </dl>
      </CardContent>
    </Card>
  );
}

/** SubscriptionList lists subscriptions grouped by app or user; only narrows it (an app's page). */
export function SubscriptionList({ only, by = "app", heading = true, nested = false, lang = "en" }: { only?: (s: Subscription) => boolean; by?: GroupBy; heading?: boolean; nested?: boolean; lang?: Lang }) {
  const { api } = useSession();
  const names = useNames(lang);
  const t = subscriptionsText[lang];
  const list = useLoad(() => api.listSubscriptions({ limit: 200 }), [api]);
  const [confirm, setConfirm] = useState<Subscription | null>(null);
  const del = useAction(async (s: Subscription) => {
    await api.deleteSubscription(s.id);
    setConfirm(null);
    list.reload();
  });
  const items = (list.data?.items ?? []).filter((s) => !only || only(s));
  return (
    <div className="flex flex-col gap-3">
      {list.loading && !list.data ? <Loading what={t.loading} lang={lang} /> : null}
      <ErrorAlert error={list.error} />
      {list.data && items.length === 0 ? (
        <>
          <Empty title={t.emptyTitle}>{t.emptyBody}</Empty>
          <OwnOnly what="subscriptions" sentence={t.ownOnly} />
        </>
      ) : null}
      {list.data && !list.data.complete ? <p className="text-sm text-muted-foreground">{t.first200}</p> : null}
      {groupWatches(items, by).map(([key, ss]) => (
        <section key={key || "-"} aria-label={t.groupOf(by === "app" ? (key ? (names.apps.get(key) ?? key) : names.t.ownClients) : key || names.t.unknownUser)} className="flex flex-col gap-2">
          {heading ? <GroupHeading by={by} id={key || undefined} names={names} nested={nested} /> : null}
          <ul className="flex flex-col gap-2">
            {ss.map((s) => (
              <li key={s.id}>
                <Entry s={s} names={names} t={t} onDelete={() => setConfirm(s)} />
              </li>
            ))}
          </ul>
        </section>
      ))}
      <Dialog
        open={confirm !== null}
        onClose={() => setConfirm(null)}
        title={t.deleteTitle}
        description={t.deleteBody}
      >
        <ErrorAlert error={del.error} />
        <div className="flex flex-wrap justify-end gap-2">
          <Button variant="outline" onClick={() => setConfirm(null)}>
            {t.cancel}
          </Button>
          <Button variant="destructive" disabled={del.busy} onClick={() => confirm && void del.run(confirm)}>
            {t.deleteSubscription}
          </Button>
        </div>
      </Dialog>
    </div>
  );
}

export function Subscriptions() {
  const [by, setBy] = useState<GroupBy>("app");
  const lang = useMemo(() => pageLang(), []);
  const t = subscriptionsText[lang];
  const wt = watchesText[lang];
  return (
    <PageLang value={lang}>
      <div lang={lang} className="contents" data-testid="subscriptions-page">
        <Page
          title={t.title}
          description={t.description}
          actions={
            <Link to="/watches" className="inline-flex h-9 items-center rounded-md border px-3 text-sm font-medium hover:bg-accent">
              {t.watches}
            </Link>
          }
        >
          <LimitNotice of="subscriptions" />
          <Field label={wt.groupBy} htmlFor="subscriptions-by" className="w-48">
            <Select id="subscriptions-by" value={by} onChange={(e) => setBy(e.target.value === "user" ? "user" : "app")}>
              <option value="app">{wt.byApp}</option>
              <option value="user">{wt.byUser}</option>
            </Select>
          </Field>
          <SubscriptionList by={by} lang={lang} />
        </Page>
      </div>
    </PageLang>
  );
}
