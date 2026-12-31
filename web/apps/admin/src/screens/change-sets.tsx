// Agent-driven setup (30 Agent-driven setup): the change sets agents proposed and the
// logs of setup modes, and the review page of one set. The review page shows what kelso itself worked out from the
// changes (each item's diff, what loosens) apart from what the agent wrote, which is labelled as the agent's and shown
// as plain text. One passkey touch, bound to the set's digest, applies every ticked change; unticking some first
// narrows the set (a new set with a new digest) and the touch confirms that one. Deny needs no touch. An applied set,
// or an ended setup mode, is undone with one touch.

import { Alert, Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Code, Dialog, PlainText, useStepUp } from "@kelso/ui";
import { ApiError, type Schemas } from "@kelso/sdk-ts";
import { type ReactNode, useMemo, useState } from "react";

import { type ChangeSetsText, changeSetsText, stepUpChange } from "../lib/changesets-i18n";
import { pageLang } from "../lib/connstate";
import type { Lang } from "../lib/permissions";
import { Link, p, useRouter } from "../lib/router";
import { useSession } from "../lib/session";
import { BackLink, Empty, ErrorAlert, Loading, Page, PageLang, PermissionTabs, relative, when } from "../lib/ui";

/** The first two Permissions tabs, in English as the policy page shows them. */
const permissionTabLabels = ["What agents may do", "Policy rules"] as const;
import { useAction, useLoad } from "../lib/use-async";

type ChangeSet = Schemas["ChangeSet"];
type Item = Schemas["ChangeSetItem"];

const decided = (v: ChangeSet) => v.status !== "proposed" && v.status !== "open";

/** who names a set's agent: its name when the gateway knows it, else its id. */
export const who = (a: Schemas["ChangeSetActor"]) => a.name || a.principal;

function statusVariant(s: ChangeSet["status"]): "default" | "secondary" | "destructive" | "warning" | "outline" {
  switch (s) {
    case "proposed":
    case "open":
      return "warning";
    case "failed":
      return "destructive";
    case "applied":
      return "secondary";
    default:
      return "outline";
  }
}

function Lang({ lang, testid, children }: { lang: Lang; testid?: string; children: ReactNode }) {
  return (
    <PageLang value={lang}>
      <div lang={lang} className="contents" data-testid={testid}>
        {children}
      </div>
    </PageLang>
  );
}

/** ChangeSets lists the sets: those waiting for a decision first, then the rest, newest first. */
export function ChangeSets() {
  const { api } = useSession();
  const lang = useMemo(() => pageLang(), []);
  const t = changeSetsText[lang];
  // The list is paged (no cap on it): every page is read, so the sets waiting for a decision come first.
  const got = useLoad(async () => {
    const all: ChangeSet[] = [];
    let cursor: string | undefined;
    for (;;) {
      const page = await api.listChangeSets({ cursor });
      all.push(...page.change_sets);
      if (page.complete || !page.next || page.next === cursor) return all;
      cursor = page.next;
    }
  }, [api]);
  const sets = got.data ?? [];
  const waiting = sets.filter((v) => !decided(v));
  const earlier = sets.filter(decided);
  return (
    <Lang lang={lang} testid="change-sets">
      <Page title={t.title} description={t.description} actions={<PermissionTabs current="changes" labels={[...permissionTabLabels, t.title]} />}>
        <div>
          <Link to="/setup-mode" className="inline-flex min-h-9 items-center rounded-md border px-3 text-sm font-medium hover:bg-accent">
            {t.setupMode}
          </Link>
        </div>
        {got.loading && !got.data ? <Loading what={t.loading} lang={lang} /> : null}
        <ErrorAlert error={got.error} />
        {got.data && sets.length === 0 ? <Empty title={t.emptyTitle}>{t.emptyBody}</Empty> : null}
        {waiting.length ? <SetList heading={t.waiting} sets={waiting} t={t} lang={lang} /> : null}
        {earlier.length ? <SetList heading={t.earlier} sets={earlier} t={t} lang={lang} /> : null}
      </Page>
    </Lang>
  );
}

function SetList({ heading, sets, t, lang }: { heading: string; sets: ChangeSet[]; t: ChangeSetsText; lang: Lang }) {
  return (
    <section className="flex flex-col gap-2" aria-label={heading}>
      <h2 className="text-lg font-semibold">{heading}</h2>
      <ul className="flex flex-col gap-2">
        {sets.map((v) => (
          <li key={v.id}>
            <Card data-testid="change-set" data-id={v.id}>
              <CardContent className="flex flex-col gap-1 pt-4 text-sm sm:pt-6">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant={statusVariant(v.status)}>{t.status[v.status] ?? v.status}</Badge>
                  {v.loosens ? <Badge variant="warning">{t.loosensBadge}</Badge> : null}
                  <span className="text-muted-foreground">
                    {t.by}{" "}
                    <PlainText text={who(v.proposed_by)} max={80} />
                    {" · "}
                    {relative(v.created_at, undefined, lang)}
                  </span>
                </div>
                <p className="[overflow-wrap:anywhere]">
                  <PlainText text={v.summary} max={300} />
                </p>
                <p className="text-muted-foreground [overflow-wrap:anywhere]">
                  {t.agentWords(who(v.proposed_by))}: <PlainText text={v.title} max={200} />
                </p>
                <div>
                  <Link to={p`/change-sets/${v.id}`} className="text-sm font-medium underline underline-offset-4">
                    {t.review}
                  </Link>
                </div>
              </CardContent>
            </Card>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** ChangeSetDetail is the review page of one set. */
export function ChangeSetDetail({ id }: { id: string }) {
  const { api, me } = useSession();
  const { navigate } = useRouter();
  const stepUp = useStepUp();
  const lang = useMemo(() => pageLang(), []);
  const t = changeSetsText[lang];
  const got = useLoad(() => api.getChangeSet(id), [api, id]);
  const v = got.data;
  const [unticked, setUnticked] = useState<Set<number>>(new Set());
  const [joins, setJoins] = useState<NonNullable<Schemas["ChangeSetApplied"]["join_tokens"]>>([]);
  const [denying, setDenying] = useState(false);
  const [undoing, setUndoing] = useState(false);
  const [note, setNote] = useState<string | null>(null);

  const confirm = useAction(async () => {
    if (!v) return;
    let target = v;
    if (unticked.size) {
      const keep = v.items.map((it) => it.index).filter((i) => !unticked.has(i));
      target = await api.narrowChangeSet(v.id, keep);
    }
    const out = await api.confirmChangeSet(target.id, target.digest, stepUp(stepUpChange(t, target, "confirm")));
    setJoins(out.join_tokens ?? []);
    setNote(null);
    setUnticked(new Set());
    if (target.id !== v.id) navigate(p`/change-sets/${target.id}`);
    else got.reload();
  });
  const deny = useAction(async () => {
    if (!v) return;
    await api.denyChangeSet(v.id);
    setDenying(false);
    got.reload();
  });
  const others = v?.policy_changes_by_others ?? [];
  const undo = useAction(async () => {
    if (!v) return;
    const out = await api.undoChangeSet(v.id, stepUp(stepUpChange(t, v, "undo", me?.principal)), { undoOthers: others.length > 0 });
    setUndoing(false);
    // The gateway shows the set undone only when nothing is left: a change still applied, or one whose log was never
    // finished, stays for the person.
    setNote(out.status === "undone" ? t.undone : t.undonePartly);
    got.reload();
  });

  if (got.loading && !v) return <Loading what={t.loadingSet} lang={lang} />;
  if (!v)
    return (
      <Lang lang={lang}>
        <Page title={t.setTitle}>
          <ErrorAlert error={got.error} />
        </Page>
      </Lang>
    );
  const agent = who(v.proposed_by);
  const proposal = v.kind === "proposal";
  const reasons = v.items.flatMap((it) => (it.diff.loosens ? (it.diff.reasons?.length ? it.diff.reasons : [it.diff.summary]) : []));
  const ticked = v.items.length - unticked.size;
  const stale = confirm.error instanceof ApiError && confirm.error.code === "change_set_stale";
  // What Undo all covers, as the gateway sees it: offered for nothing, it would take a passkey and then be refused.
  const undoable =
    (v.status === "applied" || v.status === "failed" || v.status === "ended") &&
    v.items.some((it) => it.status === "applied" || (v.kind === "setup_mode" && it.status === "pending"));
  const failedAt = v.items.find((it) => it.status === "failed");
  return (
    <Lang lang={lang} testid="change-set-page">
      <Page
        title={proposal ? t.setTitle : t.loggedBy(agent)}
        description={proposal ? t.proposedBy(agent, relative(v.created_at, undefined, lang)) : undefined}
        actions={<BackLink to="/change-sets">{t.allSets}</BackLink>}
      >
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant={statusVariant(v.status)} data-testid="change-set-status">
            {t.status[v.status] ?? v.status}
          </Badge>
          <span className="text-sm text-muted-foreground">{t.changes(v.items.length)}</span>
        </div>

        <Card data-testid="gateway-summary">
          <CardHeader>
            <CardTitle className="text-base">{t.gatewaySays}</CardTitle>
            <CardDescription>{t.gatewaySaysHint}</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2 text-sm">
            {reasons.length ? (
              <Alert variant="warning" data-testid="loosens">
                <p className="font-medium">{t.loosens}</p>
                <ul className="ms-4 list-disc">
                  {reasons.map((r, i) => (
                    <li key={i} className="[overflow-wrap:anywhere]">
                      <PlainText text={r} max={300} />
                    </li>
                  ))}
                </ul>
              </Alert>
            ) : (
              <p className="text-muted-foreground">{t.noLoosening}</p>
            )}
          </CardContent>
        </Card>

        {proposal ? (
          <section aria-label={t.agentWords(agent)} data-testid="agent-words" className="rounded-lg border border-dashed bg-muted/40 px-4 py-3 text-sm">
            <p className="text-xs font-medium tracking-wide text-muted-foreground uppercase">{t.agentWords(agent)}</p>
            <p className="mt-1 font-medium [overflow-wrap:anywhere]">
              <PlainText text={v.title} max={200} />
            </p>
            {v.notes ? (
              <p className="mt-1 whitespace-pre-wrap [overflow-wrap:anywhere]">
                <PlainText text={v.notes} max={4000} />
              </p>
            ) : null}
            <p className="mt-2 text-xs text-muted-foreground">{t.agentWordsHint}</p>
          </section>
        ) : null}

        <ol className="flex flex-col gap-2" aria-label={t.changes(v.items.length)}>
          {v.items.map((it) => (
            <li key={it.index}>
              <ItemCard
                it={it}
                t={t}
                tickable={v.status === "proposed" && v.items.length > 1}
                ticked={!unticked.has(it.index)}
                onTick={(on) =>
                  setUnticked((s) => {
                    const n = new Set(s);
                    if (on) n.delete(it.index);
                    else n.add(it.index);
                    return n;
                  })
                }
              />
            </li>
          ))}
        </ol>

        {v.status === "confirmed" ? <Alert role="status">{t.confirmed}</Alert> : null}
        {v.status === "applied" ? <Alert role="status">{t.applied}</Alert> : null}
        {v.status === "failed" && failedAt ? <Alert variant="destructive">{t.failedAt(failedAt.index + 1)}</Alert> : null}
        {v.status === "denied" ? <Alert role="status">{t.denied}</Alert> : null}
        {v.status === "expired" ? <Alert role="status">{t.expired}</Alert> : null}
        {v.status === "superseded" ? (
          <Alert role="status">
            {t.superseded}{" "}
            {v.superseded_by ? (
              <Link to={p`/change-sets/${v.superseded_by}`} className="font-medium underline underline-offset-4">
                {t.openNarrowed}
              </Link>
            ) : null}
          </Alert>
        ) : null}
        {note ? <Alert role="status">{note}</Alert> : null}

        {joins.length ? (
          <Card data-testid="join-tokens">
            <CardHeader>
              <CardTitle className="text-base">{t.joinTokens}</CardTitle>
              <CardDescription>{t.joinTokensHint}</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-2">
              {joins.map((j) => (
                <Code key={j.index} className="text-xs break-all">
                  {j.token}
                </Code>
              ))}
            </CardContent>
          </Card>
        ) : null}

        {v.follow_ups.length ? (
          <Card data-testid="follow-ups">
            <CardHeader>
              <CardTitle className="text-base">{t.toFinish}</CardTitle>
            </CardHeader>
            <CardContent>
              <ul className="ms-4 list-disc text-sm">
                {v.follow_ups.map((f, i) => (
                  <li key={i}>
                    {f.connection ? (
                      <Link to={p`/connections/${f.connection}`} className="underline underline-offset-4">
                        <PlainText text={f.summary} max={300} />
                      </Link>
                    ) : (
                      <PlainText text={f.summary} max={300} />
                    )}
                  </li>
                ))}
              </ul>
            </CardContent>
          </Card>
        ) : null}

        {v.status === "proposed" ? (
          <div className="flex flex-col gap-2">
            {stale ? <Alert variant="destructive">{t.stale}</Alert> : <ErrorAlert error={confirm.error} />}
            {ticked === 0 ? <p className="text-sm text-muted-foreground">{t.noneTicked}</p> : null}
            <div className="flex flex-wrap gap-2">
              <Button disabled={confirm.busy || ticked === 0} onClick={() => void confirm.run()} data-testid="confirm-set">
                {unticked.size ? t.confirmSome(ticked, v.items.length) : t.confirm}
              </Button>
              <Button variant="outline" onClick={() => setDenying(true)} data-testid="deny-set">
                {t.deny}
              </Button>
            </div>
          </div>
        ) : null}
        {undoable ? (
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" onClick={() => setUndoing(true)} data-testid="undo-set">
              {t.undo}
            </Button>
          </div>
        ) : null}

        <Dialog open={denying} onClose={() => setDenying(false)} title={t.denyTitle} description={t.denyBody}>
          <ErrorAlert error={deny.error} />
          <div className="flex flex-wrap justify-end gap-2">
            <Button variant="outline" onClick={() => setDenying(false)}>
              {t.cancel}
            </Button>
            <Button variant="destructive" disabled={deny.busy} onClick={() => void deny.run()}>
              {t.deny}
            </Button>
          </div>
        </Dialog>
        <Dialog open={undoing} onClose={() => setUndoing(false)} title={t.undoTitle} description={t.undoBody}>
          {others.length ? (
            <Alert variant="warning" data-testid="changes-by-others">
              <p className="font-medium">{t.othersTitle}</p>
              <p>{t.othersBody}</p>
              <ul className="mt-2 flex flex-col gap-2">
                {others.map((c, i) => (
                  <li key={i} className="flex flex-col gap-1">
                    <span>
                      <PlainText text={c.by === me?.principal ? t.you : c.name || c.by} max={64} />: {t.othersChange(c.version, when(c.at))}
                    </span>
                    {c.lines?.length ? <DiffLines lines={c.lines.filter((l) => l.op !== " ")} label={t.othersDiff(c.version)} /> : null}
                  </li>
                ))}
              </ul>
            </Alert>
          ) : null}
          <ErrorAlert error={undo.error} />
          <div className="flex flex-wrap justify-end gap-2">
            <Button variant="outline" onClick={() => setUndoing(false)}>
              {others.length ? t.leaveIt : t.cancel}
            </Button>
            <Button disabled={undo.busy} onClick={() => void undo.run()}>
              {others.length ? t.undoOthers : t.undoWithPasskey}
            </Button>
          </div>
        </Dialog>
      </Page>
    </Lang>
  );
}

function DiffLines({ lines, label }: { lines: NonNullable<Item["diff"]["lines"]>; label: string }) {
  return (
    <pre tabIndex={0} aria-label={label} className="max-h-96 overflow-auto rounded-md border bg-muted/40 p-2 text-xs leading-5 focus-visible:outline-2 focus-visible:outline-ring" data-testid="item-diff">
      {lines.map((l, i) => (
        <div
          key={i}
          className={l.op === "+" ? "bg-emerald-500/15 text-emerald-900 dark:text-emerald-200" : l.op === "-" ? "bg-red-500/15 text-red-900 line-through decoration-red-500/50 dark:text-red-200" : "text-muted-foreground"}
        >
          <span aria-hidden="true">{l.op === "+" ? "+ " : l.op === "-" ? "- " : "  "}</span>
          <span className="sr-only">{l.op === "+" ? "added: " : l.op === "-" ? "removed: " : ""}</span>
          <PlainText text={l.text} max={2000} />
        </div>
      ))}
    </pre>
  );
}

function ItemCard({ it, t, tickable, ticked, onTick }: { it: Item; t: ChangeSetsText; tickable: boolean; ticked: boolean; onTick: (on: boolean) => void }) {
  const n = it.index + 1;
  return (
    <Card data-testid="change-set-item" data-index={it.index} className={tickable && !ticked ? "opacity-60" : undefined}>
      <CardContent className="flex flex-col gap-2 pt-4 text-sm sm:pt-6">
        <div className="flex flex-wrap items-start gap-2">
          {tickable ? (
            <label className="flex min-h-6 items-center gap-2">
              <input type="checkbox" className="size-4" checked={ticked} onChange={(e) => onTick(e.target.checked)} aria-label={t.includeLabel(n)} />
              <span className="sr-only">{t.include}</span>
            </label>
          ) : null}
          <span className="font-medium tabular-nums">{n}.</span>
          <span className="min-w-0 grow font-medium [overflow-wrap:anywhere]">
            <PlainText text={it.diff.summary} max={300} />
          </span>
          {it.diff.loosens ? <Badge variant="warning">{t.loosensBadge}</Badge> : null}
          {it.status !== "pending" ? <Badge variant={it.status === "failed" ? "destructive" : "outline"}>{t.itemStatus[it.status] ?? it.status}</Badge> : null}
          <Badge variant="outline">{t.undoKind[it.undo] ?? it.undo}</Badge>
        </div>
        <p className="text-xs text-muted-foreground">
          {t.request}:{" "}
          <code className="break-all">
            {it.method} <PlainText text={it.path} max={300} />
          </code>
        </p>
        {it.diff.lines?.length ? (
          <DiffLines lines={it.diff.lines} label={t.diffLabel(n)} />
        ) : null}
        {it.diff.fields?.length ? (
          <dl className="grid grid-cols-[fit-content(40%)_minmax(0,1fr)] gap-x-4 gap-y-1 text-xs">
            {it.diff.fields.map((f) => (
              <div key={f.name} className="contents">
                <dt className="text-muted-foreground">
                  <PlainText text={f.name} max={80} />
                </dt>
                <dd className="font-mono break-all">
                  <PlainText text={f.value} max={500} />
                </dd>
              </div>
            ))}
          </dl>
        ) : null}
        {it.diff.loosens && it.diff.reasons?.length ? (
          <ul className="ms-4 list-disc text-xs text-muted-foreground">
            {it.diff.reasons.map((r, i) => (
              <li key={i}>
                <PlainText text={r} max={300} />
              </li>
            ))}
          </ul>
        ) : null}
        {it.status === "failed" ? (
          <p className="text-xs text-destructive">
            {t.failed} {it.problem} {it.problem_detail ? <PlainText text={it.problem_detail} max={500} /> : null}
          </p>
        ) : null}
      </CardContent>
    </Card>
  );
}
