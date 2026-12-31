// Health (22 Screens: Health): whether each connection works and what to do when it doesn't. One card per connection
// with what the gateway knows (the credential probe, the broker's tunnel, the last successful and failed calls, the
// service's rate limit, the watches' event sources) and the gateway's issues, most urgent first, each with one fix:
// a page here (sign in again, paste a credential, the broker), a check run from here, or a command to run. The same
// reports back `kelso connections status`.

import { Badge, Button, Card, CardContent, CardHeader, CardTitle, cn, PlainText } from "@kelso/ui";
import type { Schemas } from "@kelso/sdk-ts";
import { useMemo, useState } from "react";

import { codesText } from "../lib/codes-i18n";
import { pageLang } from "../lib/connstate";
import { cachedCheck, countStates, fixTarget, type HealthFilter, type HealthState, hasWatches, rateLimited, sortReports, stateOrder } from "../lib/health";
import { healthText, type HealthText } from "../lib/health-i18n";
import type { Lang } from "../lib/permissions";
import { Link, p } from "../lib/router";
import { useSession } from "../lib/session";
import { Command, ErrorAlert, Loading, Page, PageLang, relative, when } from "../lib/ui";
import { useAction, useLoad, usePoll } from "../lib/use-async";
import { watchesText } from "../lib/watches-i18n";

type Report = Schemas["ConnectionHealthReport"];
type Issue = Schemas["ConnectionHealthIssue"];

const stateBadge: Record<HealthState, "destructive" | "warning" | "secondary" | "outline"> = { failing: "destructive", attention: "warning", ok: "secondary", unknown: "outline", inactive: "outline" };

const stateDot: Record<HealthState, string> = {
  failing: "bg-destructive",
  attention: "bg-warning-foreground/70",
  ok: "bg-success",
  unknown: "bg-muted-foreground/50",
  inactive: "bg-muted-foreground/30",
};

export function Health() {
  const { api } = useSession();
  // Polls are background calls: an open page must not keep an idle session alive (05 Sessions).
  const lang = useMemo(() => pageLang(), []);
  // The gateway writes each issue's summary and fix label in the page's language.
  const list = useLoad(({ background }) => (background ? api.background : api).listConnectionHealth(lang), [api, lang]);
  const [filter, setFilter] = useState<HealthFilter>("all");
  usePoll(() => list.reload({ background: true }), 30_000);
  const reports = sortReports(list.data?.items ?? []);
  const counts = countStates(reports);
  const shown = filter === "all" ? reports : reports.filter((r) => r.state === filter);
  const t = healthText[lang];
  return (
    <PageLang value={lang}>
      <div lang={lang} className="contents" data-testid="health-page">
        <Page
          title={t.title}
          description={t.description}
          actions={
            <Button variant="outline" size="sm" onClick={() => list.reload()} disabled={list.loading}>
              {t.refresh}
            </Button>
          }
        >
          <ErrorAlert error={list.error} />
          {list.loading && !list.data ? <Loading what={t.loading} /> : null}
          {list.data ? (
            <>
              <div role="group" aria-label={t.show} className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
                <StatTile label={t.all} n={reports.length} active={filter === "all"} onClick={() => setFilter("all")} />
                {stateOrder.map((s) => (
                  <StatTile key={s} label={t.states[s]} n={counts[s]} dot={stateDot[s]} active={filter === s} onClick={() => setFilter(filter === s ? "all" : s)} />
                ))}
              </div>
              <p className="text-xs text-muted-foreground" data-testid="health-generated">
                {t.asOf(when(list.data.generated_at))}
              </p>
              {reports.length === 0 ? (
                <Card className="p-6 text-center text-sm text-muted-foreground">
                  {t.noConnections[0]}
                  <Link to="/connections/new" className="font-medium text-foreground underline underline-offset-2">
                    {t.noConnections[1]}
                  </Link>
                  {t.noConnections[2]}
                </Card>
              ) : shown.length === 0 ? (
                <p className="text-sm text-muted-foreground">{t.noneIn(filter as HealthState)}</p>
              ) : (
                <ul className="flex flex-col gap-3" aria-label={t.list}>
                  {shown.map((r) => (
                    <li key={r.connection}>
                      <HealthCard r={r} t={t} lang={lang} onChanged={() => list.reload()} />
                    </li>
                  ))}
                </ul>
              )}
            </>
          ) : null}
        </Page>
      </div>
    </PageLang>
  );
}

/** StatTile is one count in the summary row; pressing it shows only that state. */
function StatTile({ label, n, dot, active, onClick }: { label: string; n: number; dot?: string; active: boolean; onClick: () => void }) {
  return (
    <button
      type="button"
      aria-pressed={active}
      onClick={onClick}
      className={cn(
        "flex flex-col items-start gap-1 rounded-lg border bg-card px-3 py-2 text-left shadow-sm transition-colors hover:bg-accent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring",
        active && "border-primary ring-1 ring-primary",
      )}
    >
      <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
        {dot ? <span aria-hidden className={cn("size-2 rounded-full", dot)} /> : null}
        {label}
      </span>
      <span className="text-2xl font-semibold tabular-nums">{n}</span>
    </button>
  );
}

function HealthCard({ r, t, lang, onChanged }: { r: Report; t: HealthText; lang: Lang; onChanged: () => void }) {
  const id = `health-${r.connection}`;
  return (
    <Card data-testid="health-card" data-state={r.state} aria-labelledby={`${id}-h`}>
      <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 border-b py-3 sm:px-4 sm:py-3">
        <div className="flex min-w-0 items-center gap-2">
          <span aria-hidden className={cn("size-2.5 shrink-0 rounded-full", stateDot[r.state])} />
          <CardTitle id={`${id}-h`} className="truncate text-base">
            <Link to={p`/connections/${r.connection}`} className="underline-offset-2 hover:underline">
              {r.label}
            </Link>
          </CardTitle>
          <span className="truncate text-xs text-muted-foreground">
            <PlainText text={r.connector} max={60} />
          </span>
        </div>
        <Badge variant={stateBadge[r.state]} data-testid="health-state">
          {t.states[r.state]}
        </Badge>
      </CardHeader>
      <CardContent className="flex flex-col gap-4 pt-4 sm:p-4 sm:pt-4">
        <Facts r={r} t={t} lang={lang} />
        {r.issues.length ? (
          <ul className="flex flex-col gap-2" aria-label={t.issuesWith(r.label)}>
            {r.issues.map((i) => (
              <li key={i.code}>
                <IssueRow r={r} i={i} t={t} lang={lang} onChanged={onChanged} />
              </li>
            ))}
          </ul>
        ) : r.state === "ok" ? (
          <p className="flex items-center gap-1.5 text-sm text-muted-foreground" data-testid="health-no-issues">
            <CheckIcon className="size-4 text-success" />
            {t.noIssues}
          </p>
        ) : null}
      </CardContent>
    </Card>
  );
}

/** Facts is what the gateway knows about the connection; values that people or services wrote are PlainText. */
function Facts({ r, t, lang }: { r: Report; t: HealthText; lang: Lang }) {
  const rel = (at: string) => relative(at, undefined, lang);
  const f = t.facts;
  const e = r.calls.last_error;
  const w = r.watches;
  const codes = codesText[lang];
  return (
    <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2 [&_dt]:text-xs [&_dt]:text-muted-foreground" data-testid="health-facts">
      <div>
        <dt>{f.credential}</dt>
        <dd>
          {t.credential[r.credential.state]}
          {r.credential.account_label ? (
            <>
              {" · "}
              <PlainText escaped={r.credential.account_label} max={80} />
            </>
          ) : null}
          {t.source[r.credential.source] ? <span className="text-muted-foreground"> · {t.source[r.credential.source]}</span> : null}
          {r.credential.expires_at ? <span className="text-muted-foreground"> · {t.expires(rel(r.credential.expires_at))}</span> : null}
        </dd>
      </div>
      <div>
        <dt>{f.probe}</dt>
        <dd>
          {t.probe[r.probe.health] ?? r.probe.health}
          {r.probe.code ? (
            <span className="text-muted-foreground">
              {": "}
              <Coded text={codes.refusals[r.probe.code] ?? codes.errors[r.probe.code]} code={r.probe.code} />
            </span>
          ) : null}
          <span className="text-muted-foreground"> · {r.probe.checked_at ? t.checked(rel(r.probe.checked_at)) : t.neverChecked}</span>
        </dd>
      </div>
      <div>
        <dt>{f.broker}</dt>
        <dd>
          {r.broker.id ? (
            <>
              <Link to={p`/brokers/${r.broker.id}`} className={cn("underline-offset-2 hover:underline", !r.broker.name && "font-mono text-xs")}>
                {r.broker.name ? <PlainText text={r.broker.name} max={64} /> : r.broker.id}
              </Link>
              {" · "}
              <span className={r.broker.online ? "" : "font-medium text-destructive"}>{r.broker.online ? t.online : t.offline}</span>
              {!r.broker.online && r.broker.refused ? <span className="[overflow-wrap:anywhere]"> · {t.refused(r.broker.refused)}</span> : null}
              {!r.broker.online && r.broker.last_seen ? <span className="text-muted-foreground"> · {t.lastSeen(rel(r.broker.last_seen))}</span> : null}
            </>
          ) : (
            <span className="text-muted-foreground">{t.noneYet}</span>
          )}
        </dd>
      </div>
      <div>
        <dt>{f.lastOk}</dt>
        <dd>
          {r.calls.last_ok_at ? (
            <time dateTime={r.calls.last_ok_at} title={when(r.calls.last_ok_at)}>
              {rel(r.calls.last_ok_at)}
            </time>
          ) : (
            <span className="text-muted-foreground">{t.noneYet}</span>
          )}
        </dd>
      </div>
      {e ? (
        <div className="sm:col-span-2" data-testid="health-last-error">
          <dt>{f.lastError}</dt>
          <dd className="flex flex-wrap items-center gap-x-1.5 gap-y-1">
            <time dateTime={e.at} title={when(e.at)}>
              {rel(e.at)}
            </time>
            {/* The codes read as words, each with its code: what the audit log and the CLI name. */}
            <span data-testid="health-last-error-code">
              <Coded text={codes.errors[e.code]} code={e.code} />
            </span>
            {e.refusal ? (
              <span data-testid="health-last-error-refusal">
                {"· "}
                <Coded text={codes.refusals[e.refusal]} code={e.refusal} />
              </span>
            ) : null}
            {e.op ? <span className="font-mono text-xs">{e.op}</span> : null}
            {e.detail ? (
              <span className="text-muted-foreground">
                <PlainText text={e.detail} max={200} />
              </span>
            ) : null}
            {e.call ? <span className="font-mono text-xs text-muted-foreground">{e.call}</span> : null}
          </dd>
        </div>
      ) : null}
      {rateLimited(r) ? (
        <div>
          <dt>{f.rateLimit}</dt>
          <dd>{t.limitedUntil(when(r.calls.rate_limited_until))}</dd>
        </div>
      ) : null}
      {(r.usage ?? []).map((u) => (
        <div key={u.server} className="sm:col-span-2" data-testid="health-usage">
          <dt>{f.dailyLimit(u.server)}</dt>
          <dd>
            {t.usage.estimate(u.used, u.used_by_all, u.limit)}
            <span className="text-muted-foreground">
              {t.usage.resets(rel(u.resets_at))}
              {u.callers.length ? ` · ${u.callers.map((c) => t.usage.caller(c.consumer, c.used)).join(", ")}` : ""}
            </span>
            <span className="block text-xs text-muted-foreground">
              {t.usage.note} {t.usage.source} <PlainText text={u.source} max={200} />
            </span>
          </dd>
        </div>
      ))}
      {hasWatches(r) ? (
        <div className="sm:col-span-2" data-testid="health-watches">
          <dt>{f.watches}</dt>
          <dd>
            {t.watches.counts(w.active, w.paused, w.paused_by_policy)}
            {t.watches.sources(w.sources_active)}
            {w.sources_degraded ? t.watches.slow(w.sources_degraded) : ""}
            {w.sources_failing ? <span className="font-medium text-destructive">{t.watches.failing(w.sources_failing)}</span> : null}
            {w.reason ? (
              <span className="text-muted-foreground" data-testid="health-watch-reason">
                {" — "}
                <Coded text={(watchesText[lang].reasons as Record<string, string>)[w.reason]} code={w.reason} />
              </span>
            ) : null}
            <span className="text-muted-foreground">{t.watches.lastEvent(w.last_event_at ? rel(w.last_event_at) : undefined)}</span>
          </dd>
        </div>
      ) : null}
    </dl>
  );
}

const severityStyle: Record<Issue["severity"], string> = {
  error: "border-destructive/50 bg-destructive/5",
  warning: "border-warning-foreground/30 bg-warning/40",
  info: "bg-muted/40",
};

/** IssueRow is one issue and its fix: a page here, a check run from here, or words; and the command when there is one. */
function IssueRow({ r, i, t, lang, onChanged }: { r: Report; i: Issue; t: HealthText; lang: Lang; onChanged: () => void }) {
  const { api } = useSession();
  const target = fixTarget(r, i, lang);
  const [cached, setCached] = useState<string | undefined>(undefined);
  const check = useAction(async () => {
    setCached(undefined);
    const pressed = Date.now();
    const c = await api.checkConnection(r.connection);
    if (cachedCheck(c.health_checked_at, pressed)) setCached(c.health_checked_at);
    onChanged();
  });
  return (
    <div className={cn("flex flex-col gap-2 rounded-md border p-3", severityStyle[i.severity])} data-testid="health-issue" data-code={i.code}>
      <div className="flex items-start gap-2">
        <SeverityIcon severity={i.severity} />
        <p className="text-sm">
          <span className="sr-only">{t.severity[i.severity]}: </span>
          {i.summary}
        </p>
      </div>
      {i.help ? (
        <p className="pl-6 text-sm text-muted-foreground" data-testid="health-issue-help">
          {i.help}
        </p>
      ) : null}
      <div className="flex flex-col gap-2 pl-6">
        {target.kind === "link" ? (
          <div>
            <Button asChild size="sm" variant={i.severity === "error" ? "default" : "outline"}>
              <Link to={target.to}>{target.label}</Link>
            </Button>
          </div>
        ) : target.kind === "check" ? (
          <div>
            <Button size="sm" variant="outline" onClick={() => void check.run()} disabled={check.busy}>
              {check.busy ? t.checking : i.fix.label}
            </Button>
          </div>
        ) : !i.fix.command ? (
          <p className="text-sm text-muted-foreground" data-testid="health-fix-text">
            {i.fix.label}
            {i.fix.action === "wait" && rateLimited(r) ? t.until(when(r.calls.rate_limited_until)) : ""}.
          </p>
        ) : null}
        {i.fix.command ? <Command label={target.kind === "none" ? `${i.fix.label}:` : t.orRun} command={i.fix.command} /> : null}
        {cached ? (
          <p className="text-sm text-muted-foreground" role="status" data-testid="health-check-cached">
            {t.cached(relative(cached, undefined, lang))}
          </p>
        ) : null}
        <ErrorAlert error={check.error} />
      </div>
    </div>
  );
}

function SeverityIcon({ severity }: { severity: Issue["severity"] }) {
  const tone = severity === "error" ? "text-destructive" : severity === "warning" ? "text-warning-foreground" : "text-muted-foreground";
  return (
    <svg className={cn("mt-0.5 size-4 shrink-0", tone)} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth={1.5} aria-hidden>
      {severity === "info" ? (
        <>
          <circle cx="8" cy="8" r="6.25" />
          <path d="M8 7.25v3.5M8 5.25v.01" strokeLinecap="round" />
        </>
      ) : (
        <>
          <path d="M8 1.75 14.75 13.5H1.25L8 1.75Z" strokeLinejoin="round" />
          <path d="M8 6.25v3.25M8 11.5v.01" strokeLinecap="round" />
        </>
      )}
    </svg>
  );
}

function CheckIcon({ className }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth={1.75} aria-hidden>
      <path d="m3.5 8.5 3 3 6-7" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

/** Coded is a code's meaning with the code after it, or the code alone when this admin doesn't know it. */
function Coded({ text, code }: { text: string | undefined; code: string }) {
  const c = (
    <code className="font-mono text-xs text-muted-foreground">
      <PlainText text={code} max={80} />
    </code>
  );
  return text ? (
    <>
      {text} ({c})
    </>
  ) : (
    c
  );
}
