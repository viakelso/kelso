// Home (22 Screens: Home): is everything ok, and what needs me. One glance per area, each read with the endpoint its
// own page uses and linking there: approvals waiting (and the oldest), connection health issues with their fixes,
// brokers online or offline (and those waiting for approval), watches that are slow, failing or paused by something
// other than their owner, recent notable audit entries, and how long this session has left. An area the person's
// role can't read says so and links nowhere; the others still show. Polls are background calls (05 Sessions).

import { ApiError } from "@kelso/sdk-ts";
import { Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, cn, PlainText } from "@kelso/ui";
import { type ReactNode, useMemo, useRef, useState } from "react";

import { fixTarget } from "../lib/health";
import { healthText } from "../lib/health-i18n";
import { homeText, type HomeText } from "../lib/home-i18n";
import { auditDays, brokerName, brokerSummary, type ChangesSeen, duration, healthSummary, listPageSize, mayRead, type NotableEvent, notableShown, pendingSummary, readPages, recentChanges, sessionLeft, subjectOf, type Setup, type SetupStep, setupSteps, waitingForAdoption, watchProblems } from "../lib/home";
import { langOf, type Lang, text as permText } from "../lib/permissions";
import { Link, p } from "../lib/router";
import { useSession } from "../lib/session";
import { ErrorAlert, Page, PageLang, relative, when } from "../lib/ui";
import { useLoad, useNow, usePoll } from "../lib/use-async";
import { isOwner } from "./recovery-key";
import { Ended, EndingSoon } from "./access-end";
import { AskedAboutNews } from "./asked-about";

/** NoScope stands for an area the session's scopes don't reach: it is never requested, and says so like a 403. */
class NoScope extends Error {}

/** forbidden is a refusal for the person's role: the area is left out, not shown as an error. */
const forbidden = (e: unknown) => e instanceof NoScope || (e instanceof ApiError && e.status === 403);

/** gated runs load only when the session may read the area. */
const gated = <T,>(may: boolean, load: () => Promise<T>): Promise<T> => (may ? load() : Promise.reject(new NoScope()));

export function Home() {
  const { api, me } = useSession();
  const a = (bg: boolean) => (bg ? api.background : api);
  const may = (area: Parameters<typeof mayRead>[1]) => mayRead(me?.scopes, area);
  const changesSeen = useRef<ChangesSeen | undefined>(undefined);
  const approvals = useLoad(({ background }) => readPages((cursor) => a(background).listApprovals({ status: ["pending"], limit: listPageSize, ...(cursor ? { cursor } : {}) })), [api]);
  const lang = useMemo(() => langOf(navigator.languages?.length ? navigator.languages : [navigator.language]), []);
  // The health card speaks the browser's language, as the Health page: the gateway writes its issues in it too.
  const health = useLoad(({ background }) => gated(may("health"), () => a(background).listConnectionHealth(lang)), [api, may("health"), lang]);
  const brokers = useLoad(({ background }) => gated(may("brokers"), () => a(background).listBrokers()), [api, may("brokers")]);
  const watches = useLoad(({ background }) => gated(may("watches"), () => readPages((cursor) => a(background).listWatches({ limit: listPageSize, ...(cursor ? { cursor } : {}) }))), [api, may("watches")]);
  const audit = useLoad(
    ({ background }) =>
      gated(may("audit"), async () => {
        changesSeen.current = await recentChanges((q) => a(background).listAuditEntries(q), changesSeen.current, Date.now());
        return changesSeen.current;
      }),
    [api, may("audit")],
  );
  // The first run also reads what agents may do and whether a first client is signed in.
  const owner = isOwner(me);
  const clients = useLoad(async ({ background }) => {
    const [devices, apps] = await Promise.all([a(background).listSignedInDevices(), may("apps") ? a(background).listApps({ limit: 1 }) : Promise.resolve(undefined)]);
    return { own: devices.items.length, total: devices.items.length + (apps?.items.length ?? 0) };
  }, [api, may("apps")]);
  const [hidden, setHidden] = useSetupHidden();
  const counted = clients.data !== undefined ? { clients: clients.data.total } : {};
  const mayPolicy = may("policy");
  const perms = useLoad(({ background }) => (mayPolicy ? a(background).getPermissions(lang) : Promise.resolve(undefined)), [api, lang, mayPolicy]);
  const all = [approvals, health, brokers, watches, audit];
  const reload = (background: boolean) => [...all, clients, perms].forEach((l) => l.reload({ background }));
  usePoll(() => reload(true), 30_000);
  // The installer approves and starts its broker within seconds of the enrolment: while none is there yet, look often,
  // for two minutes. A broker that stays away is for the ordinary refresh.
  const joining = brokers.data !== undefined && !brokers.data.items.some((b) => b.connected && b.status === "active") && health.data?.items.length === 0;
  const looks = useRef(0);
  const [waited, setWaited] = useState(false);
  usePoll(() => {
    looks.current = joining ? looks.current + 1 : 0;
    setWaited(looks.current > 40);
    if (joining && looks.current <= 40 && !brokers.busy()) brokers.reload({ background: true });
  }, 3_000);

  const pending = approvals.data ? pendingSummary(approvals.data.items, approvals.data.complete) : undefined;
  const hs = health.data ? healthSummary(health.data.items) : undefined;
  // An older ceiling change names its connection by id only: the row shows the label the connection has today.
  const labels = useMemo(() => new Map((health.data?.items ?? []).map((r) => [r.connection, r.label] as const)), [health.data]);
  const bs = brokers.data ? brokerSummary(brokers.data.items) : undefined;
  const wp = watches.data ? watchProblems(watches.data.items, lang) : undefined;
  const needs = (pending?.count ?? 0) + (hs ? hs.counts.failing + hs.counts.attention : 0) + (bs ? bs.offline.length + bs.pending.length : 0) + (wp?.length ?? 0);
  const loaded = all.every((l) => l.data !== undefined || l.error !== undefined);
  // First run: until its steps are done, or the owner hides them, the home leads with them; the verdict joins once a
  // connection works.
  const setup = bs && health.data ? setupSteps(bs, health.data.items, { ...(perms.data ? { chosen: perms.data.data.version > 0 } : {}), ...counted }) : undefined;
  const steps = setup && !setup.done && !hidden ? setup : undefined;
  // The card is there from the start, so that nothing takes its place once the installer is through with its broker.
  // A broker that was connected before is offline, not new.
  const [asksSteps, showSteps] = useState(false);
  const finishing = joining && !waited && !asksSteps && !brokers.data?.items.some((b) => b.status === "active" && b.last_seen);
  const firstAccount = owner && !hidden && ((bs?.online.length ?? 0) > 0 || finishing) && health.data?.items.length === 0 && clients.data?.total === 0;
  const ht = healthText[lang].home;
  const t = homeText[lang];
  return (
    <PageLang value={lang}>
    <div lang={lang} className="contents" data-testid="home-page">
    <Page
      title={t.title}
      description={t.description}
      actions={
        <div className="flex flex-wrap gap-2">
          {setup && !setup.done && hidden ? (
            <Button variant="ghost" size="sm" onClick={() => setHidden(false)} data-testid="home-setup-show">
              {setupText[lang].show}
            </Button>
          ) : null}
          <Button variant="outline" size="sm" onClick={() => reload(false)} disabled={all.some((l) => l.loading)}>
            {t.refresh}
          </Button>
        </div>
      }
    >
      {!owner && clients.data?.own === 0 ? (
        <Card data-testid="home-connect">
          <CardHeader>
            <CardTitle>Connect your computer or an agent</CardTitle>
            <CardDescription>Connect a CLI or agent to use the connections open to you. Team shows the people in your workspace.</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-wrap gap-2">
            <Button asChild><Link to="/connect">Connect a CLI or agent</Link></Button>
            <Button asChild variant="outline"><Link to="/team">Team</Link></Button>
          </CardContent>
        </Card>
      ) : null}
      {firstAccount ? <Card data-testid="home-first-account">
        <CardHeader><CardTitle>Connect an account for my agent</CardTitle><CardDescription>Choose what it may do, connect an account, then pair the agent on its own machine. Your personal CLI does not need to sign in.</CardDescription></CardHeader>
        <CardContent className="flex flex-wrap items-center gap-2">
          {finishing ? <p role="status" className="basis-full text-sm" data-testid="home-finishing">Waiting for the broker, which makes the calls. The installer on kelso's computer starts and approves it by itself, in a few seconds.</p> : null}
          {finishing ? <Button disabled>Connect an account for my agent</Button> : <Button asChild><Link to="/connections/new?for_agent=1">Connect an account for my agent</Link></Button>}
          {finishing ? <Button variant="ghost" onClick={() => showSteps(true)}>Show the setup steps</Button> : null}
          <Button variant="ghost" onClick={() => setHidden(true)}>Use the ordinary pages</Button>
        </CardContent>
      </Card> : null}
      <RecoveryKeyPrompt lang={lang} working={health.data?.items.some((r) => r.state === "ok" && !waitingForAdoption(r)) ?? false} />
      <EndingSoon lang={lang} />
      <Ended lang={lang} />
      <AskedAboutNews />
      {steps && !firstAccount ? <GetStarted s={steps} lang={lang} shortcut={perms.data?.data.shortcut} onHide={() => setHidden(true)} /> : null}
      {loaded && (!setup || setup.core) ? <Verdict needs={needs} t={t} /> : null}
      {perms.data && !steps && !firstAccount ? (
        <p className="text-sm" data-testid="home-permissions">
          What agents may do: <span className="font-medium">{(permText[lang].shortcut as Record<string, string>)[perms.data.data.shortcut ?? ""] ?? setupText[lang].custom}</span>.{" "}
          <Link to="/settings/permissions" className="underline underline-offset-4">{setupText[lang].change}</Link>
        </p>
      ) : null}
      <div role="group" aria-label={t.glance} className="grid grid-cols-2 gap-2 lg:grid-cols-4">
        <Tile to="/approvals" label={t.tiles.approvals} value={pending ? `${pending.count}${pending.more ? "+" : ""}` : undefined} tone={pending?.count ? "warn" : "ok"} hidden={forbidden(approvals.error)} />
        <Tile to="/health" label={t.tiles.health} value={hs ? String(hs.counts.failing + hs.counts.attention) : undefined} tone={hs?.counts.failing ? "bad" : hs?.counts.attention ? "warn" : "ok"} hidden={forbidden(health.error)} />
        <Tile to="/brokers" label={t.tiles.brokers} value={bs ? t.of(bs.offline.length, bs.online.length + bs.offline.length) : undefined} tone={bs?.offline.length ? "bad" : bs?.pending.length ? "warn" : "ok"} hidden={forbidden(brokers.error)} />
        <Tile to="/watches" label={t.tiles.watches} value={wp ? `${wp.length}${watches.data?.complete ? "" : "+"}` : undefined} tone={wp?.some((x) => x.level === "failing") ? "bad" : wp?.length ? "warn" : "ok"} hidden={forbidden(watches.error)} />
      </div>
      <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-2">
        <Area id="approvals" title={t.approvals.title} description={t.approvals.description} to="/approvals" link={t.approvals.link} error={approvals.error} loading={!approvals.data} t={t}>
          {pending ? <ApprovalsBody s={pending} lang={lang} /> : null}
        </Area>
        <Area id="health" title={ht.title} description={ht.description} to="/health" link={ht.link} error={health.error} loading={!health.data} t={t}>
          {hs ? <HealthBody s={hs} lang={lang} /> : null}
        </Area>
        <Area id="brokers" title={t.brokers.title} description={t.brokers.description} to="/brokers" link={t.brokers.link} error={brokers.error} loading={!brokers.data} t={t}>
          {bs ? <BrokersBody s={bs} lang={lang} /> : null}
        </Area>
        <Area id="watches" title={t.watches.title} description={t.watches.description} to="/watches" link={t.watches.link} error={watches.error} loading={!watches.data} t={t}>
          {wp ? <WatchesBody problems={wp} total={watches.data?.items.length ?? 0} complete={watches.data?.complete ?? true} lang={lang} /> : null}
        </Area>
        <Area id="changes" title={t.changes.title} description={t.changes.description(auditDays)} to="/audit" link={t.changes.link} error={audit.error} loading={!audit.data} t={t}>
          {audit.data ? <ChangesBody events={audit.data.events} more={audit.data.more} labels={labels} lang={lang} /> : null}
        </Area>
        <SessionArea lang={lang} />
      </div>
    </Page>
    </div>
    </PageLang>
  );
}

/** Recovery is offered after a connection works; Account keeps it available before then. */
export function RecoveryKeyPrompt({ lang = "en", working }: { lang?: Lang; working?: boolean }) {
  const { me } = useSession();
  if (!isOwner(me) || !me) return null;
  const preference = `kelso.recovery-reminder.${me.workspace}.${me.principal}`;
  return <RecoveryReminder key={preference} lang={lang} working={working} preference={preference} />;
}

function RecoveryReminder({ lang, working, preference }: { lang: Lang; working: boolean | undefined; preference: string }) {
  const { api } = useSession();
  const t = homeText[lang].recovery;
  const offered = useRef(false);
  const [hidden, setHidden] = useState(false);
  const status = useLoad(async ({ background }) => {
    const read = background ? api.background : api;
    const [key, health] = await Promise.all([read.getRecoveryKey(), working === undefined ? read.listConnectionHealth(lang).catch(() => undefined) : Promise.resolve(undefined)]);
    let previous: string | null = null;
    try { previous = localStorage.getItem(preference); } catch { /* storage unavailable: keep the choice for this page */ }
    if (working ?? health?.items.some((r) => r.state === "ok" && !waitingForAdoption(r))) {
      offered.current = true;
      if (previous !== "hidden") {
        try { localStorage.setItem(preference, "offered"); } catch { /* storage unavailable: the ref keeps this page's reminder */ }
      }
    }
    return { ...key, offered: offered.current || previous === "offered", hidden: previous === "hidden" };
  }, [api, lang, working, preference]);
  usePoll(() => status.reload({ background: true }), 30_000);
  if (hidden || !status.data?.offered || status.data.set || status.data.hidden) return null;
  const dismiss = () => {
    setHidden(true);
    try { localStorage.setItem(preference, "hidden"); } catch { /* storage unavailable: the choice lasts for this page */ }
  };
  return (
    <div role="status" data-testid="home-recovery-key" className="flex flex-wrap items-center gap-3 rounded-xl border border-warning-foreground/30 bg-warning/40 p-4 shadow-sm">
      <span aria-hidden className="flex size-9 shrink-0 items-center justify-center rounded-full bg-warning text-warning-foreground"><AlertIcon /></span>
      <div className="flex min-w-0 grow basis-64 flex-col">
        <p className="font-medium">{t.title}</p>
        <p className="text-sm text-muted-foreground">{t.body}</p>
      </div>
      <Button asChild size="sm"><Link to="/account#recovery-key">{t.action}</Link></Button>
      <Button size="sm" variant="ghost" onClick={dismiss}>{t.dismiss}</Button>
    </div>
  );
}

function Verdict({ needs, t }: { needs: number; t: HomeText }) {
  const v = t.verdict;
  return (
    <div role="status" data-testid="home-verdict" data-needs={needs} className={cn("flex items-center gap-3 rounded-xl border p-4 shadow-sm", needs ? "border-warning-foreground/30 bg-warning/40" : "bg-card")}>
      <span aria-hidden className={cn("flex size-9 shrink-0 items-center justify-center rounded-full", needs ? "bg-warning text-warning-foreground" : "bg-success/15 text-success")}>
        {needs ? <AlertIcon /> : <CheckIcon />}
      </span>
      <div className="flex min-w-0 flex-col">
        <p className="font-medium">{needs ? v.needs(needs) : v.fine}</p>
        <p className="text-sm text-muted-foreground">{needs ? v.needsBody : v.fineBody}</p>
      </div>
    </div>
  );
}

type StepText = { title: string; todo: string; waiting?: string; action: string; waitingAction?: string };

/** The first run's words, in the languages the permission settings page speaks (langOf picks one). */
const setupText: Record<Lang, { title: string; description: (n: number, done: number) => string; hide: string; show: string; done: string; current: (name: string) => string; preset: (name: string) => string; change: string; custom: string; steps: Record<SetupStep["id"], StepText> }> = {
  en: {
    title: "Set up kelso",
    description: (n, done) => `${done} of ${n} steps done. Each one opens the page where it is done.`,
    hide: "Hide these steps",
    show: "Show the setup steps",
    done: "done",
    current: (name) => `Now: ${name}.`,
    preset: (name) => `Nobody chose yet. Now: ${name}.`,
    change: "Change",
    custom: "your own settings",
    steps: {
      broker: {
        title: "Join a broker",
        todo: "A broker is a small program on a machine you control (a laptop, a home server) that holds your credentials and makes the calls. Create a join token, then run the command it shows on that machine.",
        waiting: "The installer approves the broker on this computer by itself; this page then goes on. For a broker on another computer, compare the code it printed there, then approve it.",
        action: "Join a broker",
        waitingAction: "Open the broker",
      },
      connection: {
        title: "Add a connection",
        todo: "A connection is one account at a service (GitHub, Google, Slack, Jira) and the policy its agents' calls follow.",
        action: "Add a connection",
        waiting: "A broker has a connection waiting for you to check who may use it. It cannot take calls yet.",
        waitingAction: "Review waiting connections",
      },
      credential: {
        title: "Connect your account",
        todo: "Give the broker the connection's credential: sign in at the service, or paste a token. The connection's page walks you through it.",
        action: "Finish the connection",
      },
      permissions: {
        title: "Choose what agents may do",
        todo: "Read only, Ask for changes, Balanced or Full access: one choice for every connection, which you can refine per service later.",
        action: "Open the permission settings",
      },
      agent: {
        title: "Connect an agent or app",
        todo: "Sign in the kelso CLI or your coding agent on its machine, or register an app, so it can use your accounts through kelso.",
        action: "Connect a CLI or agent",
      },
    },
  },
};

/** useSetupHidden is whether the owner hid the first run's steps: a UI preference, kept in this browser (22 Browser storage). */
function useSetupHidden(): [boolean, (v: boolean) => void] {
  const [hidden, setHidden] = useState(() => {
    try {
      return localStorage.getItem("kelso.setup.hidden") === "1";
    } catch {
      return false;
    }
  });
  const set = (v: boolean) => {
    setHidden(v);
    try {
      if (v) localStorage.setItem("kelso.setup.hidden", "1");
      else localStorage.removeItem("kelso.setup.hidden");
    } catch {
      // storage unavailable: the choice lasts for this page only
    }
  };
  return [hidden, set];
}

/**
 * GetStarted leads the home on the first run: the steps from an empty gateway to an agent that uses an account, each
 * done or not from the gateway's state and linking to its page. The first one not done says what to do; the owner
 * may hide the steps.
 */
function GetStarted({ s, lang, shortcut, onHide }: { s: Setup; lang: Lang; shortcut: string | undefined; onHide: () => void }) {
  const t = setupText[lang];
  const current = s.steps.findIndex((x) => x.state !== "done" && x.state !== "preset");
  const doneCount = s.steps.filter((x) => x.state === "done").length;
  const names = permText[lang].shortcut as Record<string, string>;
  return (
    <Card aria-labelledby="home-setup-h" data-testid="home-setup" lang={lang}>
      <CardHeader className="gap-1">
        <CardTitle id="home-setup-h">{t.title}</CardTitle>
        <CardDescription>{t.description(s.steps.length, doneCount)}</CardDescription>
      </CardHeader>
      <CardContent>
        <ol className="flex flex-col gap-4">
          {s.steps.map((x, i) => {
            const st = t.steps[x.id];
            const done = x.state === "done";
            const label = x.state === "waiting" ? st.waitingAction! : st.action;
            return (
              <li key={x.id} className="flex gap-3" data-testid={`setup-${x.id}`} data-state={x.state} aria-current={i === current ? "step" : undefined}>
                <span
                  aria-hidden
                  className={cn(
                    "flex size-7 shrink-0 items-center justify-center rounded-full border text-sm font-medium tabular-nums",
                    done ? "border-transparent bg-success/15 text-success" : i === current ? "border-transparent bg-primary text-primary-foreground" : "text-muted-foreground",
                  )}
                >
                  {done ? <CheckIcon className="size-4" /> : i + 1}
                </span>
                <div className="flex min-w-0 flex-col gap-1.5 pt-0.5">
                  <p className={cn("text-sm font-medium", done && "text-muted-foreground")}>
                    {i === current ? (
                      st.title
                    ) : (
                      <Link to={x.to} className={cn("underline-offset-2", done ? "line-through decoration-muted-foreground/50 hover:text-foreground" : "hover:underline")}>
                        {st.title}
                      </Link>
                    )}
                    {done ? <span className="sr-only"> ({t.done})</span> : null}
                  </p>
                  {i === current ? (
                    <>
                      <p className="text-sm text-muted-foreground">
                        {x.state === "waiting" ? st.waiting : st.todo}
                        {x.id === "permissions" && shortcut ? ` ${t.current(names[shortcut] ?? t.custom)}` : null}
                      </p>
                      <div>
                        <Button asChild size="sm">
                          <Link to={x.to}>{label}</Link>
                        </Button>
                      </div>
                    </>
                  ) : null}
                  {x.state === "preset" ? (
                    <p className="text-sm text-muted-foreground">
                      {shortcut ? `${t.preset(names[shortcut] ?? t.custom)} ` : null}
                      <Link to={x.to} className="font-medium text-foreground underline underline-offset-2">
                        {t.change}
                      </Link>
                    </p>
                  ) : null}
                </div>
              </li>
            );
          })}
        </ol>
        <div className="mt-4 flex justify-end border-t pt-3">
          <Button variant="ghost" size="sm" onClick={onHide} data-testid="home-setup-hide">
            {t.hide}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

const toneDot = { ok: "bg-success", warn: "bg-warning-foreground/70", bad: "bg-destructive" } as const;

/** Tile is one count at a glance, linking to its page; it waits for its data and is left out for a role that can't read it. */
function Tile({ to, label, value, tone, hidden }: { to: string; label: string; value: string | undefined; tone: keyof typeof toneDot; hidden: boolean }) {
  if (hidden) return null;
  return (
    <Link
      to={to}
      className="flex min-h-20 flex-col justify-between gap-1 rounded-xl border bg-card p-3 shadow-sm transition-colors hover:bg-accent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
      data-testid="home-tile"
    >
      <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
        {value !== undefined ? <span aria-hidden className={cn("size-2 rounded-full", toneDot[tone])} /> : null}
        {label}
      </span>
      <span className="text-2xl font-semibold tabular-nums">{value ?? "…"}</span>
    </Link>
  );
}

/** Area is one card of the home: its title, its body or why it has none, and the page it summarises. */
function Area({ id, title, description, to, link, error, loading, t, children }: { id: string; title: string; description: string; to: string; link: string; error: unknown; loading: boolean; t: HomeText; children: ReactNode }) {
  return (
    <Card aria-labelledby={`home-${id}-h`} data-testid={`home-${id}`} className="flex flex-col">
      <CardHeader className="gap-1">
        <div className="flex flex-wrap items-center justify-between gap-x-2">
          <CardTitle id={`home-${id}-h`} className="text-base">{title}</CardTitle>
          {forbidden(error) ? null : (
            <Button asChild size="sm" variant="ghost" className="-me-3 shrink-0">
              <Link to={to}>
                {link}
                <span aria-hidden> →</span>
              </Link>
            </Button>
          )}
        </div>
        <CardDescription>{description}</CardDescription>
      </CardHeader>
      <CardContent className="flex grow flex-col gap-3">
        {forbidden(error) ? <p className="text-sm text-muted-foreground">{t.roleCant}</p> : <ErrorAlert error={error} />}
        {!error && loading ? <p className="text-sm text-muted-foreground">{t.loading}</p> : null}
        {!error ? children : null}
      </CardContent>
    </Card>
  );
}

function ApprovalsBody({ s, lang }: { s: ReturnType<typeof pendingSummary>; lang: Lang }) {
  const t = homeText[lang].approvals;
  const rel = (at: string) => relative(at, undefined, lang);
  if (!s.count) return <AllClear>{t.none}</AllClear>;
  const o = s.oldest!;
  const [before, after] = t.waiting(s.more);
  return (
    <>
      <p className="text-sm">
        {before}
        <span className="text-2xl font-semibold tabular-nums">{s.count}</span>
        {after}
      </p>
      <div className="rounded-lg border bg-muted/30 p-3 text-sm" data-testid="home-oldest">
        <p className="text-xs text-muted-foreground">
          {t.oldest} <time dateTime={o.created_at} title={when(o.created_at)}>{rel(o.created_at)}</time>
          {o.expires_at ? (
            <>
              {t.expires}
              <time dateTime={o.expires_at} title={when(o.expires_at)}>
                {rel(o.expires_at)}
              </time>
            </>
          ) : null}
        </p>
        <Link to={p`/approvals/${o.id}`} className="mt-1 block py-0.5 font-medium underline-offset-2 hover:underline">
          <PlainText escaped={o.summary} max={140} />
        </Link>
        <p className="mt-1 text-xs text-muted-foreground">
          <PlainText text={o.connection_label ?? o.connection} max={60} /> · <PlainText text={o.op} mono max={80} />
        </p>
      </div>
    </>
  );
}

/** upperFirst starts a sentence: a locale's counts may begin with a word rather than the number. */
const upperFirst = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

const severityBadge = { error: "destructive", warning: "warning", info: "outline" } as const;

function HealthBody({ s, lang }: { s: ReturnType<typeof healthSummary>; lang: Lang }) {
  const ht = healthText[lang];
  const t = ht.home;
  if (!s.total)
    return (
      <p className="text-sm text-muted-foreground">
        {t.noConnections[0]}
        <Link to="/connections/new" className="font-medium text-foreground underline underline-offset-2">
          {t.noConnections[1]}
        </Link>
        {t.noConnections[2]}
      </p>
    );
  if (!s.issues.length) return <AllClear>{t.allClear(s.counts.ok, s.counts.unknown)}</AllClear>;
  const shown = s.issues.slice(0, 4);
  return (
    <>
      <p className="text-sm text-muted-foreground">
        {s.counts.failing ? <span className="font-medium text-destructive">{upperFirst(t.failing(s.counts.failing))}</span> : null}
        {s.counts.failing && s.counts.attention ? ", " : null}
        {s.counts.attention ? (s.counts.failing ? t.attention(s.counts.attention) : upperFirst(t.attention(s.counts.attention))) : null} · {t.working(s.counts.ok)}
      </p>
      <ul className="flex flex-col gap-2" aria-label={t.issues}>
        {shown.map(({ r, i }) => {
          const target = fixTarget(r, i, lang);
          return (
            <li key={`${r.connection}-${i.code}`} className="flex flex-col gap-2 rounded-lg border p-3 text-sm" data-testid="home-issue" data-code={i.code}>
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant={severityBadge[i.severity]}>{ht.severity[i.severity]}</Badge>
                <Link to={p`/connections/${r.connection}`} className="inline-flex min-h-6 items-center font-medium underline-offset-2 hover:underline">
                  {r.label}
                </Link>
              </div>
              <p>{i.summary}</p>
              <div>
                <Button asChild size="sm" variant={i.severity === "error" ? "default" : "outline"}>
                  {target.kind === "link" ? <Link to={target.to}>{target.label}</Link> : <Link to="/health">{i.fix.label}</Link>}
                </Button>
              </div>
            </li>
          );
        })}
      </ul>
      {s.issues.length > shown.length ? <p className="text-xs text-muted-foreground">{t.more(s.issues.length - shown.length)}</p> : null}
    </>
  );
}

function BrokersBody({ s, lang }: { s: ReturnType<typeof brokerSummary>; lang: Lang }) {
  const t = homeText[lang].brokers;
  const rel = (at: string) => relative(at, undefined, lang);
  const active = [...s.offline, ...s.online];
  if (!active.length && !s.pending.length)
    return (
      <p className="text-sm text-muted-foreground">
        {t.none[0]}
        <Link to="/brokers" className="font-medium text-foreground underline underline-offset-2">
          {t.none[1]}
        </Link>
        {t.none[2]}
      </p>
    );
  return (
    <>
      {s.pending.map((b) => (
        <div key={b.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-warning-foreground/30 bg-warning/40 p-3 text-sm" data-testid="home-broker-pending">
          <span>
            <span className={cn("font-medium", !b.name && "font-mono text-xs [overflow-wrap:anywhere]")}>
              <PlainText text={brokerName(b)} max={64} />
            </span>
            {t.asksToJoin(rel(b.created_at))}
          </span>
          {/* Before the first broker it is the installer's own, most often: nothing to press then. */}
          <Button asChild size="sm" variant={active.length ? "default" : "outline"}>
            <Link to={p`/brokers/${b.id}`}>{t.approve}</Link>
          </Button>
        </div>
      ))}
      {active.length ? (
        <ul className="flex flex-col divide-y rounded-lg border" aria-label={t.list}>
          {active.map((b) => (
            <li key={b.id} className="flex flex-col gap-0.5 p-3 text-sm" data-testid="home-broker" data-online={b.connected ? "true" : "false"}>
              <div className="flex flex-wrap items-center gap-2">
                <span aria-hidden className={cn("size-2 rounded-full", b.connected ? "bg-success" : "bg-destructive")} />
                <Link to={p`/brokers/${b.id}`} className={cn("inline-flex min-h-6 items-center font-medium [overflow-wrap:anywhere] underline-offset-2 hover:underline", !b.name && "font-mono text-xs")}>
                  <PlainText text={brokerName(b)} max={64} />
                </Link>
                <span className={b.connected ? "text-muted-foreground" : "font-medium text-destructive"}>{b.connected ? t.online : t.offline}</span>
                {!b.connected && b.refused ? <span className="text-xs [overflow-wrap:anywhere]">{t.refused(b.refused)}</span> : null}
                {!b.connected && b.last_seen ? <span className="text-xs text-muted-foreground">{t.lastSeen(rel(b.last_seen))}</span> : null}
              </div>
              <p className="text-xs text-muted-foreground" data-testid="home-broker-facts">
                {[
                  b.store_mode ? (t.store[b.store_mode] ?? b.store_mode) : undefined,
                  // A mode this admin doesn't know is shown as local, as the gateway does.
                  b.management_mode ? (t.management[b.management_mode] ?? t.management.local) : undefined,
                  b.settings ? t.maxInflight(b.settings.max_inflight) : undefined,
                ]
                  .filter(Boolean)
                  .map((x) => `${x} · `)}
                {t.version} {b.version ? <PlainText text={b.version} max={40} /> : t.unknownVersion}
              </p>
            </li>
          ))}
        </ul>
      ) : null}
    </>
  );
}

function WatchesBody({ problems, total, complete, lang }: { problems: ReturnType<typeof watchProblems>; total: number; complete: boolean; lang: Lang }) {
  const t = homeText[lang].watches;
  if (!total) return <p className="text-sm text-muted-foreground">{t.none}</p>;
  if (!problems.length) return <AllClear>{t.allClear(total, complete)}</AllClear>;
  const shown = problems.slice(0, 4);
  return (
    <>
      <ul className="flex flex-col divide-y rounded-lg border" aria-label={t.list}>
        {shown.map(({ w, level, text }) => (
          <li key={w.id} className="flex flex-col gap-1 p-3 text-sm" data-testid="home-watch" data-level={level}>
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant={level === "failing" ? "destructive" : level === "degraded" ? "warning" : "outline"}>{t.level[level]}</Badge>
              <PlainText text={w.kind} mono max={80} />
            </div>
            <p className="text-muted-foreground">
              {text}
              {w.last_batch_at ? t.lastEvents(relative(w.last_batch_at, undefined, lang)) : ""}
            </p>
          </li>
        ))}
      </ul>
      {problems.length > shown.length || !complete ? (
        <p className="text-xs text-muted-foreground" data-testid="home-watches-more">
          {complete ? t.more(problems.length - shown.length) : t.partial(total)}
        </p>
      ) : null}
    </>
  );
}

function ChangesBody({ events, more, labels, lang }: { events: NotableEvent[]; more: boolean; labels: ReadonlyMap<string, string>; lang: Lang }) {
  const t = homeText[lang].changes;
  if (!events.length) return <p className="text-sm text-muted-foreground">{t.none(auditDays)}</p>;
  return (
    <>
      <ol className="flex flex-col gap-2" aria-label={t.list}>
        {events.map((e) => (
          <li key={e.seq} className="flex items-baseline gap-3 text-sm" data-testid="home-change" data-event={e.event}>
            <time dateTime={e.time} title={when(e.time)} className="w-20 shrink-0 text-xs text-muted-foreground tabular-nums">
              {relative(e.time, undefined, lang)}
            </time>
            <span className="min-w-0 [overflow-wrap:anywhere]">
              <span className="font-medium">{t.notable[e.event] ?? e.title}</span>
              {e.subject ? (
                <>
                  {" · "}
                  <PlainText text={e.version !== undefined ? t.version(e.version) : (subjectOf(e, labels) ?? e.subject)} max={80} />
                </>
              ) : null}
              {e.widening ? (
                <Badge variant="warning" className="ms-2">
                  {t.widens}
                </Badge>
              ) : null}
              {e.failed ? (
                <>
                  <Badge variant="destructive" className="ms-2">
                    {t.failed}
                  </Badge>{" "}
                  {/* The refusal's code, seen and not only hovered: it is what the audit log and the docs name. */}
                  <code className="text-xs text-muted-foreground">{e.failed}</code>
                </>
              ) : null}
            </span>
          </li>
        ))}
      </ol>
      {/* The precise reach of the card, below the list rather than in its subtitle. */}
      <p className="text-xs text-muted-foreground" data-testid="home-changes-reach">
        {more ? t.more : t.reach(notableShown)}
      </p>
    </>
  );
}

function SessionArea({ lang }: { lang: Lang }) {
  const t = homeText[lang].session;
  const { me, deadline, refresh } = useSession();
  const now = useNow(15_000);
  const left = sessionLeft(me, deadline, now);
  return (
    <Card aria-labelledby="home-session-h" data-testid="home-session" className="flex flex-col">
      <CardHeader className="gap-1">
        <div className="flex flex-wrap items-center justify-between gap-x-2">
          <CardTitle id="home-session-h" className="text-base">{t.title}</CardTitle>
          <Button asChild size="sm" variant="ghost" className="-me-3 shrink-0">
            <Link to="/account">
              {t.link}
              <span aria-hidden> →</span>
            </Link>
          </Button>
        </div>
        <CardDescription>{t.description}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-sm">
        {left ? (
          <>
            <p>
              <span className="text-2xl font-semibold tabular-nums" data-testid="home-session-left">
                {duration(left.ms, lang)}
              </span>
              {t.left(left.idle)}
            </p>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs [&_dt]:text-muted-foreground">
              <dt>{t.signedInAs}</dt>
              <dd>
                <PlainText text={me?.display_name || me?.handle || me?.principal || ""} max={64} /> <span className="text-muted-foreground">({me?.roles.join(", ") || t.noRole})</span>
              </dd>
              {left.ends !== undefined ? (
                <>
                  <dt>{t.ends}</dt>
                  <dd>{when(new Date(left.ends).toISOString())}</dd>
                </>
              ) : null}
            </dl>
            {left.idle ? (
              <div>
                <Button size="sm" variant="outline" onClick={() => void refresh()}>
                  {t.stay}
                </Button>
              </div>
            ) : null}
          </>
        ) : (
          <p className="text-muted-foreground">{t.none}</p>
        )}
      </CardContent>
    </Card>
  );
}

function AllClear({ children }: { children: ReactNode }) {
  return (
    <p className="flex items-center gap-1.5 text-sm text-muted-foreground">
      <CheckIcon className="size-4 text-success" />
      {children}
    </p>
  );
}

function CheckIcon({ className = "size-5" }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth={1.75} strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      <path d="M3.5 8.5l3 3 6-7" />
    </svg>
  );
}

function AlertIcon() {
  return (
    <svg className="size-5" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth={1.75} strokeLinecap="round" aria-hidden>
      <path d="M8 2.5l6 11H2l6-11z" strokeLinejoin="round" />
      <path d="M8 6.75v3M8 11.75v.01" />
    </svg>
  );
}
