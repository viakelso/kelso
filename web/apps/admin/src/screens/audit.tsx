// Audit (22 Screens: Audit; 12 Verification). Every visit checks the log before it shows entries: the latest
// checkpoint must open under the pinned audit log keys and extend the checkpoint verified before, by the gateway's
// consistency proof (lib/audit, the CLI's checks). A rollback or fork is an alarm; the anchors stay as they were.

import { Alert, Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Code, Field, Input, PlainText, Select, WithheldNote, escapedOf } from "@kelso/ui";
import { type Schemas, tlog } from "@kelso/sdk-ts";
import { useMemo, useState } from "react";

import { serviceName } from "../lib/actions";
import { type AuditCheck, checkAudit, forgetAnchors } from "../lib/audit";
import { auditText, type AuditText } from "../lib/audit-i18n";
import { type AuditNames, namedValue, principalNames } from "../lib/audit-names";
import { allConnections, namesOf } from "../lib/connection-names";
import { decided } from "../lib/decided";
import { type AuditFilter, auditFilterOf, auditKinds, auditListQuery, auditQueryOf, auditRangeError, noAuditFilter } from "../lib/audit-filter";
import { pageLang } from "../lib/connstate";
import { mayRead, wholeEntry } from "../lib/home";
import type { Lang } from "../lib/permissions";
import { Link, p, useRouter } from "../lib/router";
import { useSession } from "../lib/session";
import { ErrorAlert, Loading, Page, PageLang, relative, when } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";

const shown = 50;

/** auditScope is what the viewer's audit view covers: a member's own calls, or the whole log for an owner, admin or
 * auditor (14 Roles; the gateway scopes the list, this only says so). */
export function auditScope(v: { principal?: string; roles: readonly string[] }): "own" | "all" {
  return v.roles.some((r) => r === "owner" || r === "admin" || r === "auditor") ? "all" : "own";
}

/** isRedacted: the gateway left something of the entry out: all but the metadata on a member's personal connection, for anyone else, or
 * the content that nobody may have now (withheld). */
export function isRedacted(entry: Record<string, unknown> | undefined): boolean {
  return entry?.redacted === true;
}

export function Audit() {
  const { api, me } = useSession();
  const gateway = window.location.origin;
  const check = useLoad(() => checkAudit(api, gateway, me?.workspace ?? ""), [api, gateway, me?.workspace]);
  const { loc } = useRouter();
  const err = check.error instanceof tlog.TlogError ? check.error : undefined;
  const lang = useMemo(() => pageLang(), []);
  const t = auditText[lang];
  return (
    <PageLang value={lang}>
      <div lang={lang} className="contents" data-testid="audit-page">
        <Page
          title={t.title}
          description={t.description}
          actions={
            <Button variant="outline" onClick={() => check.reload()}>
              {t.checkAgain}
            </Button>
          }
        >
          {check.loading && !check.data && !check.error ? <Loading what={t.loading} /> : null}
          {err ? <AuditAlarm e={err} t={t} onForget={() => (forgetAnchors(gateway), check.reload())} /> : <ErrorAlert error={check.error} />}
          {check.data && !check.error ? <Status c={check.data} t={t} /> : null}
          {me ? (
            <Alert data-testid="audit-scope">{auditScope(me) === "own" ? t.scopeOwn : t.scopeAll}</Alert>
          ) : null}
          {check.data && !check.error ? <Entries key={loc.query.toString()} filter={auditFilterOf(loc.query)} size={check.data.checkpoint.size} t={t} lang={lang} /> : null}
        </Page>
      </div>
    </PageLang>
  );
}

/** Entries lists the latest entries, or with filters every matching entry in sequence order, a page at a time. */
function Entries({ filter, size, t, lang }: { filter: AuditFilter; size: number; t: AuditText; lang: Lang }) {
  const { api, me } = useSession();
  const { navigate } = useRouter();
  const active = JSON.stringify(filter) !== JSON.stringify(noAuditFilter);
  const [draft, setDraft] = useState<AuditFilter>(filter);
  const conns = useLoad(() => allConnections(api).catch(() => [] as Schemas["Connection"][]), [api]);
  const people = useLoad(() => principalNames(api, me), [api, me?.principal]);
  const names = useMemo<AuditNames>(() => new Map([...(people.data ?? []), ...[...namesOf(conns.data ?? [])].map(([id, name]) => [id, escapedOf({ text: name })] as const)]), [people.data, conns.data]);
  const connOptions = [...(conns.data ?? [])].sort((a, b) => serviceName(a.connector).localeCompare(serviceName(b.connector)) || a.label.localeCompare(b.label));
  const [more, setMore] = useState<Schemas["AuditEntry"][]>([]);
  const [next, setNext] = useState<number | undefined>(undefined);
  const first = useLoad(async () => {
    const page = active ? await api.listAuditEntries({ ...auditListQuery(filter), limit: shown }) : await api.listAuditEntries({ since_seq: Math.max(0, size - shown), limit: shown });
    setMore([]);
    setNext(active ? after(page) : undefined);
    return page;
  }, [api, size]);
  const loadMore = useAction(async () => {
    if (next === undefined) return;
    const page = await api.listAuditEntries({ ...auditListQuery(filter), since_seq: next, limit: shown });
    setMore((m) => [...m, ...page.items]);
    setNext(after(page));
  });
  const items = [...(first.data?.items ?? []), ...more];
  const rangeError = auditRangeError(draft) ? t.rangeError : undefined;
  const set = (k: keyof AuditFilter) => (e: { target: { value: string } }) => setDraft({ ...draft, [k]: e.target.value });
  return (
    <section aria-labelledby="entries-h" className="flex flex-col gap-2">
      <h2 id="entries-h" className="text-lg font-semibold">
        {active ? t.matching : t.latest}
      </h2>
      <form
        className="grid gap-3 rounded-lg border p-3 sm:grid-cols-2 lg:grid-cols-4"
        aria-label={t.filter}
        onSubmit={(e) => {
          e.preventDefault();
          if (rangeError) return;
          const q = auditQueryOf(draft);
          navigate(q ? `/audit?${q}` : "/audit", { replace: true });
        }}
      >
        <Field label={t.kind} htmlFor="a-kind">
          <Select id="a-kind" value={draft.kind} onChange={set("kind")}>
            <option value="">{t.anyKind}</option>
            {auditKinds.map((k) => (
              <option key={k} value={k}>
                {k}
              </option>
            ))}
          </Select>
        </Field>
        <Field label={t.connection} htmlFor="a-connection">
          <Select id="a-connection" value={draft.connection} onChange={set("connection")}>
            <option value="">{t.anyConnection}</option>
            {connOptions.map((c) => (
              <option key={c.id} value={c.id}>
                {serviceName(c.connector)} · {c.label}
              </option>
            ))}
            {draft.connection && !connOptions.some((c) => c.id === draft.connection) ? <option value={draft.connection}>{draft.connection}</option> : null}
          </Select>
        </Field>
        <Field label={t.from} htmlFor="a-since" hint={t.fromHint}>
          <Input id="a-since" type="date" value={draft.since} onChange={set("since")} aria-invalid={rangeError ? true : undefined} aria-describedby={rangeError ? "a-range-error" : undefined} />
        </Field>
        <Field label={t.to} htmlFor="a-until" hint={t.toHint}>
          <Input id="a-until" type="date" value={draft.until} onChange={set("until")} aria-invalid={rangeError ? true : undefined} aria-describedby={rangeError ? "a-range-error" : undefined} />
        </Field>
        {rangeError ? (
          <p id="a-range-error" role="alert" className="text-sm text-destructive sm:col-span-2 lg:col-span-4">
            {rangeError}
          </p>
        ) : null}
        <div className="flex flex-wrap gap-2 sm:col-span-2 lg:col-span-4">
          <Button type="submit" size="sm" disabled={!!rangeError}>
            {t.apply}
          </Button>
          {active ? (
            <Button size="sm" variant="ghost" onClick={() => navigate("/audit", { replace: true })}>
              {t.clear}
            </Button>
          ) : null}
        </div>
      </form>
      <ErrorAlert error={first.error ?? loadMore.error} />
      {first.loading && !first.data ? <Loading what={t.loadingEntries} /> : null}
      {first.data && !items.length ? <p className="text-sm text-muted-foreground">{active ? t.noMatch : t.noEntries}</p> : null}
      <ol className="flex flex-col divide-y rounded-xl border bg-card shadow-sm empty:hidden" data-testid="audit-entries">
        {(active ? items : [...items].reverse()).map((e) => (
          <li key={e.seq} className="flex flex-col gap-2 p-3 text-sm sm:flex-row sm:items-baseline sm:gap-3">
            <div className="flex flex-wrap items-center gap-2 sm:w-48 sm:shrink-0">
              <span className="font-mono text-xs text-muted-foreground">#{e.seq}</span>
              <Badge variant="secondary">{e.kind}</Badge>
              <span className="text-xs text-muted-foreground" title={when(e.time)}>
                {relative(e.time, undefined, lang)}
              </span>
              {e.seq > size ? <Badge variant="warning">{t.afterCheckpoint}</Badge> : null}
            </div>
            <div className="min-w-0 flex-1">{e.entry ? <EntryBody entry={wholeEntry(e) ?? e.entry} withheld={e.withheld} names={names} t={t} lang={lang} /> : <span className="text-muted-foreground">{t.state[e.state ?? "present"] ?? e.state}</span>}</div>
          </li>
        ))}
      </ol>
      {next !== undefined ? (
        <Button variant="outline" className="w-fit" onClick={() => void loadMore.run()} disabled={loadMore.busy}>
          {loadMore.busy ? t.loadingMore : t.loadMore}
        </Button>
      ) : null}
    </section>
  );
}

/** after is the since_seq of the page after p, or undefined when p is the last. */
function after(p: Schemas["AuditEntryPage"]): number | undefined {
  if (p.complete || !p.items.length) return undefined;
  const n = Number(p.next ?? p.items[p.items.length - 1]!.seq);
  return Number.isSafeInteger(n) ? n : undefined;
}

// The members every entry has (12 Entry shape); the event is the heading, the rest are shown as fields.
const fixedMembers = new Set(["v", "kind", "event", "time", "tenant", "content_commit"]);

/** entryFields lists an entry's own members as label and text: scalars as they are, objects and arrays as compact JSON. */
export function entryFields(entry: Record<string, unknown>): [string, string][] {
  return Object.keys(entry)
    .filter((k) => !fixedMembers.has(k))
    .sort()
    .map((k) => {
      const v = entry[k];
      return [k, typeof v === "string" ? v : JSON.stringify(v)];
    });
}

/** decidedOf explains a refused call's entry by the place it names (12, refusal.layer). A personal connection's refusals
 * are shown to its owner only, so a limit of the connection on the reader's own call is the reader's. */
export function decidedOf(entry: Record<string, unknown>, me: { principal: string; scopes: readonly string[] } | null | undefined, lang: Lang) {
  const { refusal: r, chain, connection, consumer } = entry;
  if (typeof r !== "object" || r === null || !("layer" in r)) return undefined;
  const own = typeof chain === "object" && chain !== null && "root" in chain && !!me && chain.root === me.principal;
  const app = typeof consumer === "string" && consumer.startsWith("app_") ? consumer : undefined;
  return decided({ layer: r.layer, rule: "rule" in r ? r.rule : undefined, connection, app, own, caller: own, policy: mayRead(me?.scopes, "policy") }, lang);
}

export function EntryBody({ entry, withheld, names, t, lang }: { entry: Record<string, unknown>; withheld?: Schemas["Withheld"]; names: AuditNames; t: AuditText; lang: Lang }) {
  const by = decidedOf(entry, useSession().me, lang);
  const event = typeof entry.event === "string" ? entry.event : undefined;
  return (
    <div className="flex flex-col gap-1">
      {event || isRedacted(entry) ? (
        <span className="flex flex-wrap items-center gap-2">
          {event ? <PlainText text={event} mono className="text-xs font-medium" /> : null}
          {isRedacted(entry) && !withheld ? (
            <Badge variant="outline" title={t.redactedHint} data-testid="redacted">
              {t.redacted}
            </Badge>
          ) : null}
        </span>
      ) : null}
      {withheld ? <WithheldNote withheld={withheld} /> : null}
      {by ? (
        <p data-testid="decided-by">
          {by.text}
          {by.link ? (
            <>
              {" "}
              <Link to={by.link.to} className="font-medium underline underline-offset-2">
                {by.link.label}
              </Link>
            </>
          ) : null}
        </p>
      ) : null}
      <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-xs">
        {entryFields(entry).map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="text-muted-foreground">
              <PlainText text={k} />
            </dt>
            <dd className="min-w-0 font-mono break-all">
              {names.has(v) && v.startsWith("con_") ? (
                <Link to={p`/connections/${v}`} className="underline underline-offset-2">
                  <PlainText escaped={names.get(v)!} max={160} />
                </Link>
              ) : (
                <PlainText escaped={namedValue(names, entry[k])} max={160} />
              )}
            </dd>
          </div>
        ))}
      </dl>
      <details className="text-xs">
        <summary className="cursor-pointer text-muted-foreground">{t.raw}</summary>
        <div className="max-h-64 overflow-auto break-all rounded-md border bg-muted/40 p-2 font-mono">
          <PlainText text={JSON.stringify(entry, null, 2)} max={Number.MAX_SAFE_INTEGER} multiline />
        </div>
      </details>
    </div>
  );
}

function Status({ c, t }: { c: AuditCheck; t: AuditText }) {
  const firstPin = t.firstPin(c.pins.length);
  return (
    <Card data-testid="audit-status">
      <CardHeader>
        <CardTitle>{t.verified(c.checkpoint.size)}</CardTitle>
        <CardDescription>{c.previous === undefined ? t.firstCheck : c.proven ? t.proven(c.previous) : t.same(c.previous)}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-2 text-sm">
        {c.change.first ? (
          <Alert variant="warning" data-testid="audit-first-pin">
            {firstPin[0]}
            <Code>kelso audit verify</Code>
            {firstPin[1]}
          </Alert>
        ) : null}
        {c.change.added.length ? <Alert variant="warning">{t.keyAdded}</Alert> : null}
        {c.change.narrowed.length ? <Alert variant="warning">{t.keyNarrowed}</Alert> : null}
        <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
          <dt className="text-muted-foreground">{t.log}</dt>
          <dd className="font-mono text-xs break-all">
            <PlainText text={c.origin} />
          </dd>
          <dt className="text-muted-foreground">{t.keys}</dt>
          <dd className="flex flex-col gap-0.5 text-xs" data-testid="audit-key-ids">
            {c.pins.map((p) => (
              <span key={p.vkey + p.from}>
                {t.keyId} <span className="font-mono font-medium">{tlog.vkeyHash(p.vkey)}</span> <span className="text-muted-foreground">{t.checkpoints(p.from, p.until)}</span>
              </span>
            ))}
          </dd>
        </dl>
        {c.storage === "page" ? <p className="text-muted-foreground">{t.pageOnly}</p> : null}
        <p className="text-xs text-muted-foreground">{t.originNote}</p>
      </CardContent>
    </Card>
  );
}

function AuditAlarm({ e, t, onForget }: { e: tlog.TlogError; t: AuditText; onForget: () => void }) {
  return (
    <Alert variant="destructive" data-testid="audit-alarm" data-code={e.code}>
      <p className="font-medium">{e.alarm ? t.alarm : t.noVerify}</p>
      <p>
        <PlainText text={e.message} />
      </p>
      <p className="mt-1">
        {e.alarm ? t.alarmBody : t.unchanged}
      </p>
      {e.code === "pins_changed" || e.code === "state" ? (
        <Button variant="outline" size="sm" className="mt-2" onClick={onForget}>
          {t.forget}
        </Button>
      ) : null}
    </Alert>
  );
}
