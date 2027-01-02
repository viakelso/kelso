// The approvals inbox and the approval page (22 Screens: Approvals inbox; 08 Approvals). Phone layout first, every
// action reachable from the keyboard. The inbox shows each waiting request as a card that answers who asks, on which
// connection, for which op and targets, what it would write, and what makes it riskier (a floor op, a tainted
// session, hidden characters); a request can be denied there with a reason, and approved on its own page, where the
// passkey signs the statement the page decoded and checked itself. The waiting requests are grouped by account,
// service and action (30 Approving in bulk): a group, any selection or "approve all" is reviewed request by request
// and approved with one touch, at most 20 at a time; requests the gateway keeps to one touch each (single_reason)
// are listed one by one. The list refreshes in the background without moving: new requests wait behind "Show new", and the
// history tab filters decided requests by status, connection, op, requester and day.

import { Alert, ApprovalPreview, Badge, Button, Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle, Field, FileCard, inconsistencies, Input, PlainText, ScreeningMarkers, Select, StatementFields, Textarea, WithheldNote } from "@kelso/ui";
import { ApiError, checkServiceStatement, selectedAnswers, type Schemas, statement, webauthn } from "@kelso/sdk-ts";
import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";

import { opTitle, serviceName, serviceOf, titlesOf } from "../lib/actions";
import { batchHref, excludedText, filterOf, groupable, groupsOf, type HistoryFilter, labels, listQuery, maxBatch, merge, noFilter, opName, principalKind, queryOf, riskWhy, singleReasonText, targets } from "../lib/approvals";
import { allConnections } from "../lib/connection-names";
import { decided } from "../lib/decided";
import { describe } from "../lib/errors";
import { mayRead } from "../lib/home";
import { Link, p, useRouter } from "../lib/router";
import { useConfirmWords, wordsFor } from "../lib/confirm-words";
import { useSession } from "../lib/session";
import { BackLink, ErrorAlert, Loading, Page, relative, when } from "../lib/ui";
import { useAction, useLoad, useNow, usePoll } from "../lib/use-async";
import { statementChallenge, useUpstream } from "./confirm";
import { internalTitle, isRelease, ReleaseCard } from "./content";
import { RecoveryKeyPrompt } from "./home";
import { callText, GivenAnswers, ServiceQuestion, statusText, verdictText } from "./service-question";

type Approval = Schemas["Approval"];
const terminal = new Set(["denied", "expired", "cancelled", "executed", "failed", "unknown"]);
const statusVariant = (s: string) => (s === "pending" ? "warning" : s === "denied" || s === "failed" || s === "unknown" ? "destructive" : "secondary");
const pollMs = 5000;

/**
 * quorumOf is an approval's progress when it needs more than one person (14 Team mode, Quorum): the distinct people
 * who approved so far, of how many it needs. Null when one approval is enough.
 */
export function quorumOf(a: Pick<Approval, "quorum" | "decisions">): { have: number; need: number; text: string } | null {
  const need = a.quorum ?? 1;
  if (need <= 1) return null;
  const have = new Set((a.decisions ?? []).filter((d) => d.verdict !== "deny").map((d) => d.by)).size;
  return { have, need, text: `${have} of ${need}` };
}

/** ActionName is what a request does, from its op. A vendor tool is named too, in its server's words. */
function ActionName({ a, titles }: { a: Pick<Approval, "op" | "tool">; titles?: ReadonlyMap<string, string> }) {
  const name = internalTitle(a.op) ?? opTitle(a.op, titles);
  return a.tool ? <>{name} <PlainText escaped={a.tool} max={80} mono className="font-normal" /></> : <>{name}</>;
}

/** Tools names the vendor tools of a group of requests, each once. */
function Tools({ items }: { items: Pick<Approval, "tool">[] }) {
  const names = [...new Set(items.flatMap((a) => a.tool ?? []))];
  return names.map((n, i) => <span key={n}>{i ? ", " : " "}<PlainText escaped={n} max={80} mono className="font-normal" /></span>);
}

/** unsettled: decided, and its call or its answer still on the way. */
const unsettled = (a: Approval) => a.status === "approved" || a.status === "executing" || (a.status !== "pending" && (a.service_status === "pending" || a.service_status === "executing"));

/** pendingText says why a request still waits after someone acted on it (the gateway's pending_reason). */
export function pendingText(r: Schemas["PendingReason"] | undefined): string | undefined {
  switch (r) {
    case "second_person_required":
      return "Held for a second owner or admin: the two-person rule keeps whoever asked from approving it themselves.";
    case "quorum_incomplete":
      return "It needs more approvals, each from a different person, before it runs.";
    case "floor_passkey_required":
      // ADR-0027 §7: in upstream mode a floor action needs the passkey half as well, and nobody eligible has one.
      return "A floor action: it needs a sign-in at the identity provider and a passkey, and nobody who may decide it has a passkey yet.";
    case "passkey_required":
      // ADR-0027 §1: under per_person a person whose provider sign-in doesn't prove enough confirms with a passkey.
      return "It needs a passkey: the people who may decide it confirm with one, and haven't added it yet (they are asked to at sign-in).";
    default:
      return undefined;
  }
}

/** Progress is a waiting request's quorum, why it still waits, and a release's note; nothing for a plain one. */
function Progress({ a }: { a: Approval }) {
  const q = quorumOf(a);
  const why = a.status === "pending" ? pendingText(a.pending_reason) : undefined;
  if (!q && !why && !isRelease(a)) return null;
  return (
    <div className="flex flex-col gap-1.5 text-sm">
      {q ? (
        <span className="flex flex-wrap items-center gap-2">
          <Badge variant={q.have >= q.need ? "secondary" : "warning"} data-testid="quorum">
            {q.text} approvals
          </Badge>
          <span className="text-xs text-muted-foreground">from different people</span>
        </span>
      ) : null}
      {why ? (
        <p className="text-muted-foreground" data-testid="pending-reason">
          {why}
        </p>
      ) : null}
      {isRelease(a) ? <p className="text-muted-foreground">Approved on its own: a content release gives a withheld value to the agent that asked, once.</p> : null}
    </div>
  );
}

/**
 * returnHref re-checks the gateway's answer for a return_to URL before the page navigates to it: an https URL with
 * no userinfo on the origin the gateway matched against a registered redirect URI. Anything else gives null.
 */
export function returnHref(r: Schemas["ApprovalReturn"]): string | null {
  let u: URL;
  try {
    u = new URL(r.url);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" || u.username || u.password || u.hash || u.origin !== r.origin) return null;
  return u.href;
}

/** isTyping: a key press belongs to a field, so the page's shortcuts leave it alone. */
const isTyping = (e: KeyboardEvent) => {
  const t = e.target as HTMLElement | null;
  return !!t && (t.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(t.tagName));
};

/** useAppNames maps app ids to their names for "through app"; without admin:apps it maps nothing (ids show). */
function useAppNames(): Map<string, string> {
  const { api } = useSession();
  const apps = useLoad(() => api.listApps({ limit: 200 }).catch(() => ({ items: [] as Schemas["App"][], complete: true })), [api]);
  return useMemo(() => new Map((apps.data?.items ?? []).map((a) => [a.id, a.name])), [apps.data]);
}

/** useOpTitles maps op ids to the connector catalog's titles; without admin:connections it maps nothing (names are made from the ids). */
function useOpTitles(): Map<string, string> {
  const { api } = useSession();
  const cat = useLoad(() => api.listConnectors().catch(() => ({ items: [] as Schemas["ConnectorList"]["items"] })), [api]);
  return useMemo(() => titlesOf(cat.data?.items), [cat.data]);
}

/**
 * Who asked: the leaf, for whom (the chain's root) and through which app. The names come first, because a person approves
 * only what they understand; the ids stand beneath, because whoever registers a device or an agent names it as they like.
 */
export function Requester({ a, apps }: { a: Pick<Approval, "requester">; apps: Map<string, string> }) {
  const r = a.requester;
  const app = r.app_name ?? (r.app ? apps.get(r.app) : undefined);
  const ids = [r.leaf_name ? r.leaf : undefined, r.root !== r.leaf && r.root_name ? r.root : undefined, app ? r.app : undefined].filter((id) => id !== undefined);
  return (
    <span className="min-w-0">
      {principalKind(r.leaf)} {r.leaf_name ? <q><PlainText escaped={r.leaf_name} max={60} className="font-medium" /></q> : <PlainText text={r.leaf} mono max={40} />}
      {r.root !== r.leaf ? <> for {r.root_name ? <q><PlainText escaped={r.root_name} max={60} className="font-medium" /></q> : <PlainText text={r.root} mono max={40} />}</> : null}
      {r.app ? <> through {app ? <q><PlainText escaped={app} max={60} className="font-medium" /></q> : <PlainText text={r.app} mono max={40} />}</> : null}
      {ids.length > 0 ? (
        <span className="block text-xs text-muted-foreground" data-testid="requester-ids">
          {ids.map((id, i) => (
            <span key={id}>
              {i > 0 ? " · " : null}
              <PlainText text={id} mono max={40} />
            </span>
          ))}
        </span>
      ) : null}
    </span>
  );
}

/** askedAs says which rule asks when it is one on an action that this one covers or counts as. */
export function askedAs(a: Pick<Approval, "rules" | "decided_as">): string {
  return `This counts as ${(a.decided_as ?? []).join(", ")} too. Asked by: ${(a.rules ?? []).join(", ")}`;
}

/** Facts is the request at a glance: who, where, which op and targets. */
function Facts({ a, apps, titles }: { a: Approval; apps: Map<string, string>; titles?: Map<string, string> }) {
  const t = targets(a);
  // On a phone the label sits above its value, so long ids keep the whole width instead of a narrow column.
  const row = (label: string, body: ReactNode) => (
    <div className="grid grid-cols-1 sm:grid-cols-[6.5rem_1fr] sm:gap-2">
      <dt className="text-xs leading-5 font-medium text-muted-foreground">{label}</dt>
      <dd className="min-w-0 text-sm leading-5 [overflow-wrap:anywhere]">{body}</dd>
    </div>
  );
  return (
    <dl className="flex flex-col gap-1" data-testid="approval-facts">
      {row("Who", <Requester a={a} apps={apps} />)}
      {row(
        "Connection",
        <>
          {a.connection ? <PlainText text={a.connection_label ?? a.connection} max={60} /> : "This workspace"}
          {a.connection_label ? (
            // Its own line: next to the label, the long id made a phone wrap the label at its hyphen.
            <span className="block text-xs text-muted-foreground" data-testid="approval-connection-id">
              <PlainText text={a.connection} mono max={40} />
            </span>
          ) : null}
        </>,
      )}
      {row(
        "Action",
        <>
          <ActionName a={a} titles={titles} />{" "}
          <span className="block text-xs text-muted-foreground sm:inline">
            <PlainText text={a.op} mono max={80} />
          </span>
        </>,
      )}
      {a.decided_as?.length ? row("Asks because", <PlainText text={askedAs(a)} />) : null}
      {t.length
        ? row(
            "Targets",
            <span className="flex flex-wrap gap-1">
              {t.map(([k, v]) => (
                <span key={k} className="inline-flex max-w-full items-baseline gap-1 rounded bg-muted px-1.5 py-0.5 font-mono text-xs">
                  <PlainText escaped={k} max={30} />
                  <span className="text-muted-foreground">=</span>
                  <PlainText escaped={v} max={80} />
                </span>
              ))}
            </span>,
          )
        : null}
    </dl>
  );
}

/** Labels are the request's risk and screening badges and, for a risky request, a sentence or two on why. */
function Labels({ a }: { a: Approval }) {
  const ls = labels(a);
  const why = riskWhy(a);
  if (!ls.length) return null;
  return (
    <div className="flex flex-col gap-1.5">
      <ul className="flex flex-wrap gap-1.5" aria-label="Risk and screening">
        {ls.map((l) => (
          <li key={l.text}>
            <Badge variant={l.tone} title={l.title}>
              {l.text}
            </Badge>
          </li>
        ))}
      </ul>
      {why ? (
        <p className="text-sm text-muted-foreground" data-testid="risk-why">
          <span className="font-medium text-foreground">Why it needs care: </span>
          {why}
        </p>
      ) : null}
    </div>
  );
}

/** PreviewBody is the write's masked, display-escaped content: before and after, the text, and the risk notes. */
function PreviewBody({ a }: { a: Approval }) {
  const pv = a.preview;
  if (a.withheld) return <WithheldNote withheld={a.withheld} />;
  if (!pv) return <p className="text-sm text-muted-foreground">The connector gives no preview for this operation.</p>;
  const box = "max-h-64 overflow-auto rounded-md border bg-muted/40 p-2 text-xs";
  return (
    <div className="flex flex-col gap-2">
      {pv.before !== undefined || pv.after !== undefined ? (
        <div className="grid gap-2 sm:grid-cols-2">
          {pv.before !== undefined ? (
            <figure className="min-w-0">
              <figcaption className="text-xs font-medium text-muted-foreground">Before</figcaption>
              <PlainText escaped={pv.before} multiline mono className={box} />
            </figure>
          ) : null}
          {pv.after !== undefined ? (
            <figure className="min-w-0">
              <figcaption className="text-xs font-medium text-muted-foreground">After</figcaption>
              <PlainText escaped={pv.after} multiline mono className={box} />
            </figure>
          ) : null}
        </div>
      ) : null}
      {pv.text !== undefined ? <PlainText escaped={pv.text} multiline className={`${box} text-sm`} /> : null}
      {pv.risk_notes?.length ? (
        <ul className="list-disc ps-5 text-sm">
          {pv.risk_notes.map((n, i) => (
            <li key={i}>
              <PlainText escaped={n} />
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

export function Inbox() {
  const { loc, navigate } = useRouter();
  const tab = loc.query.get("tab") === "history" ? "history" : "waiting";
  const tabs = [
    { key: "waiting", label: "Waiting", to: "/approvals" },
    { key: "history", label: "History", to: "/approvals?tab=history" },
  ] as const;
  return (
    <Page
      title="Approvals"
      description="Requests waiting for your decision. The list stays current while this page is open; press ? for keyboard shortcuts."
      actions={
        <Button asChild variant="outline" size="sm">
          <Link to="/content">Withheld content</Link>
        </Button>
      }
    >
      {/* Enrolling at /enrol (the URL init and the installer print) lands here: the owner is sent on to the recovery key. */}
      <RecoveryKeyPrompt />
      <div role="tablist" aria-label="Approval lists" className="inline-flex w-fit rounded-lg bg-muted p-1">
        {tabs.map((t) => (
          <button
            key={t.key}
            id={`tab-${t.key}`}
            role="tab"
            type="button"
            aria-selected={tab === t.key}
            aria-controls={`panel-${t.key}`}
            className={`rounded-md px-4 py-1.5 text-sm font-medium transition-colors ${tab === t.key ? "bg-background shadow-sm" : "text-muted-foreground hover:text-foreground"}`}
            onClick={() => navigate(t.to, { replace: true })}
          >
            {t.label}
          </button>
        ))}
      </div>
      <div id={`panel-${tab}`} role="tabpanel" aria-labelledby={`tab-${tab}`} className="flex flex-col gap-3">
        {tab === "waiting" ? <Waiting /> : <History key={loc.query.toString()} filter={filterOf(loc.query)} />}
      </div>
    </Page>
  );
}

/** Waiting is the live list of requests waiting for a decision. */
function Waiting() {
  const { api } = useSession();
  const { navigate } = useRouter();
  const apps = useAppNames();
  const titles = useOpTitles();
  const load = useLoad(({ background }) => (background ? api.background : api).listApprovals({ status: ["pending"], limit: 100 }), [api]);
  // Polls are background calls: an open inbox must not keep an idle session alive (05 Sessions).
  usePoll(() => load.reload({ background: true }), pollMs);
  useEffect(() => {
    const on = () => document.visibilityState === "visible" && load.reload({ background: true });
    document.addEventListener("visibilitychange", on);
    return () => document.removeEventListener("visibilitychange", on);
  }, [load]);

  // The shown list moves only when the person asks: arrivals wait, decided ones leave.
  const [shown, setShown] = useState<Approval[] | null>(null);
  const [arrived, setArrived] = useState<Approval[]>([]);
  const [folded, setFolded] = useState<unknown>(undefined);
  const [notice, setNotice] = useState("");
  // Requests denied from this list leave it without the "decided elsewhere" notice.
  const [decidedHere] = useState(() => new Set<string>());
  const fresh = load.data?.items;
  if (fresh && fresh !== folded) {
    setFolded(fresh);
    if (shown === null) {
      setShown(fresh.filter((a) => a.status === "pending"));
    } else {
      const m = merge(shown, fresh);
      setShown(m.list);
      setArrived(m.arrived);
      const elsewhere = m.gone.filter((a) => !decidedHere.has(a.id));
      if (elsewhere.length) setNotice(elsewhere.length === 1 ? "A request was decided or ended elsewhere and left the list." : `${elsewhere.length} requests were decided or ended elsewhere and left the list.`);
    }
  }
  const items = useMemo(() => shown ?? [], [shown]);
  const showNew = () => {
    setShown([...arrived, ...items]);
    setArrived([]);
    setNotice("");
  };

  const [selected, setSelected] = useState<string[]>([]);
  const picked = items.filter((a) => selected.includes(a.id));
  if (picked.length !== selected.length) setSelected(picked.map((a) => a.id));
  const canPick = (a: Approval) => groupable(a) && (picked.length < maxBatch || selected.includes(a.id));
  const toggle = (a: Approval, on: boolean) => setSelected((s) => (on ? (canPick(a) && !s.includes(a.id) ? [...s, a.id] : s) : s.filter((x) => x !== a.id)));

  const [focus, setFocus] = useState(0);
  const [denying, setDenying] = useState<string | null>(null);
  const [help, setHelp] = useState(false);
  const rows = useRef<(HTMLLIElement | null)[]>([]);
  const move = (i: number) => {
    const n = Math.max(0, Math.min(items.length - 1, i));
    setFocus(n);
    rows.current[n]?.focus();
  };
  useEffect(() => {
    const on = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.key === "Escape" && denying && isTyping(e)) {
        // Escape leaves the deny form and goes back to its request.
        setDenying(null);
        rows.current[focus]?.focus();
        e.preventDefault();
        return;
      }
      if (isTyping(e)) return;
      const a = items[focus];
      const inList = !!(e.target as HTMLElement | null)?.closest?.("[data-approval-row]");
      if (e.key === "?") setHelp((h) => !h);
      else if (e.key === "Escape") {
        setHelp(false);
        setDenying(null);
        setSelected([]);
      } else if (e.key === "j" || (inList && e.key === "ArrowDown")) move(focus + (inList ? 1 : 0));
      else if (e.key === "k" || (inList && e.key === "ArrowUp")) move(focus - 1);
      else if (!a) return;
      else if (e.key === "o" || (e.key === "Enter" && (e.target as HTMLElement | null)?.dataset?.approvalRow !== undefined)) navigate(p`/approvals/${a.id}`);
      else if (e.key === "x") toggle(a, !selected.includes(a.id));
      else if (e.key === "d") setDenying(a.id);
      else return;
      e.preventDefault();
    };
    document.addEventListener("keydown", on);
    return () => document.removeEventListener("keydown", on);
  });

  useEffect(() => {
    document.title = items.length ? `(${items.length}) Approvals · kelso` : "Approvals · kelso";
    return () => {
      document.title = "kelso";
    };
  }, [items.length]);

  return (
    <>
      {help ? <Shortcuts onClose={() => setHelp(false)} /> : null}
      <p role="status" aria-live="polite" className="sr-only">
        {arrived.length ? `${arrived.length} new request${arrived.length === 1 ? "" : "s"} waiting.` : ""} {notice}
      </p>
      {arrived.length ? (
        <div className="flex justify-center">
          <Button size="sm" variant="secondary" className="rounded-full shadow-sm" onClick={showNew} data-testid="show-new">
            Show {arrived.length} new request{arrived.length === 1 ? "" : "s"}
          </Button>
        </div>
      ) : null}
      {notice ? (
        <Alert className="flex items-center justify-between gap-2 py-2" data-testid="inbox-notice">
          <span>{notice}</span>
          <Button size="sm" variant="ghost" onClick={() => setNotice("")}>
            Dismiss
          </Button>
        </Alert>
      ) : null}
      <ErrorAlert error={load.error} />
      {load.loading && shown === null ? <Loading what="approvals" /> : null}
      {shown !== null && !items.length ? (
        <div className="flex flex-col items-center gap-1 rounded-lg border border-dashed px-4 py-10 text-center">
          <p className="font-medium">Nothing is waiting for you.</p>
          <p className="text-sm text-muted-foreground">New requests appear here on their own.</p>
        </div>
      ) : null}
      {items.length > 1 ? <Groups items={items} titles={titles} /> : null}
      <ul className="flex flex-col gap-3" aria-label="Approvals">
        {items.map((a, i) => (
          <WaitingRow
            key={a.id}
            a={a}
            apps={apps}
            titles={titles}
            rowRef={(el) => {
              rows.current[i] = el;
            }}
            focusable={i === focus}
            onFocus={() => setFocus(i)}
            selectable={canPick(a)}
            selected={selected.includes(a.id)}
            onSelect={(on) => toggle(a, on)}
            denying={denying === a.id}
            setDenying={(on) => setDenying(on ? a.id : null)}
            onDecided={() => {
              decidedHere.add(a.id);
              load.reload();
            }}
          />
        ))}
      </ul>
      {selected.length ? (
        <div className="sticky bottom-2 z-10 flex flex-wrap items-center gap-2 rounded-lg border bg-card p-3 shadow-lg" data-testid="batch-bar">
          <span className="grow text-sm">
            {selected.length} selected · one touch approves exactly these{selected.length >= maxBatch ? ` (at most ${maxBatch})` : ""}
          </span>
          <Button size="sm" variant="ghost" onClick={() => setSelected([])}>
            Clear
          </Button>
          <Button size="sm" disabled={selected.length < 2} onClick={() => navigate(batchHref(selected))}>
            Review {selected.length} together
          </Button>
        </div>
      ) : null}
    </>
  );
}

/**
 * Groups is the inbox at a glance (22 Approvals in bulk): the groupable requests by account, service and action with
 * their counts, each opening a review of every request in it; "approve all" over all of them, saying which waiting
 * requests it leaves out and why; and those requests, kept to one approval each, with their reason.
 */
function Groups({ items, titles }: { items: Approval[]; titles: Map<string, string> }) {
  const words = useConfirmWords();
  const { navigate } = useRouter();
  const { groups, single } = groupsOf(items);
  const all = groups.flatMap((g) => g.items.map((a) => a.id));
  if (!groups.length && !single.length) return null;
  // The name keeps at least 10rem: on a phone a long reason wraps below it instead of squeezing it.
  const row = "flex flex-wrap items-center justify-between gap-x-3 gap-y-1 rounded-md px-2 py-2 text-sm outline-none hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring";
  const left = excludedText(single);
  // The plain name is made from the op id, so the id stays next to it.
  const where = (account: string, op: string, service?: string) => (
    <span className="block text-xs text-muted-foreground">
      <PlainText text={account} max={60} /> · {service || serviceName(serviceOf(op))} · <PlainText text={opName(op)} mono max={80} />
    </span>
  );
  const rest = all.length > maxBatch ? `${all.length - maxBatch} more wait for the next batch.` : "";
  return (
    <Card data-testid="approval-groups">
      <CardHeader className="gap-1">
        <CardTitle className="text-base">At a glance</CardTitle>
        <CardDescription>Waiting requests by account and action. A group is reviewed request by request and approved {words.once}.</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {groups.length ? (
          <section aria-labelledby="groups-title" className="flex flex-col gap-1">
            <h3 id="groups-title" className="px-2 text-xs font-medium text-muted-foreground">
              Can be approved together
            </h3>
            <ul aria-label="Groups" className="flex flex-col">
              {groups.map((g) => (
                <li key={g.key}>
                  <Link to={g.items.length === 1 ? p`/approvals/${g.items[0]!.id}` : batchHref(g.items.map((a) => a.id))} className={row} data-testid={`group-${g.key}`}>
                    <span className="min-w-0 flex-1 basis-40 [overflow-wrap:anywhere]">
                      <span className="font-medium">{opTitle(g.action, titles)}<Tools items={g.items} /></span>
                      {where(g.account, g.action, g.service)}
                    </span>
                    <span className="flex shrink-0 items-center gap-2">
                      <Badge variant="secondary">
                        {g.items.length} request{g.items.length === 1 ? "" : "s"}
                      </Badge>
                      <span aria-hidden className="text-muted-foreground">
                        ›
                      </span>
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          </section>
        ) : null}
        {single.length ? (
          <section aria-labelledby="single-title" className="flex flex-col gap-1">
            <h3 id="single-title" className="px-2 text-xs font-medium text-muted-foreground">
              Need their own approval
            </h3>
            <ul aria-label="One by one" className="flex flex-col">
              {single.map((a) => (
                <li key={a.id}>
                  <Link to={p`/approvals/${a.id}`} className={row} data-testid={`single-${a.id}`}>
                    <span className="min-w-0 flex-1 basis-40 [overflow-wrap:anywhere]">
                      <span className="font-medium"><ActionName a={a} titles={titles} /></span>
                      {where(a.connection_label ?? a.connection, a.op)}
                    </span>
                    <span className="flex shrink-0 items-center gap-2">
                      {a.single_reason ? <Badge variant={a.single_reason === "high_risk" || a.single_reason === "taint" ? "warning" : "outline"}>{singleReasonText[a.single_reason]}</Badge> : null}
                      <span aria-hidden className="text-muted-foreground">
                        ›
                      </span>
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          </section>
        ) : null}
      </CardContent>
      {all.length > 1 ? (
        <CardFooter className="flex flex-col items-stretch gap-2 border-t pt-4 sm:flex-row sm:items-center sm:pt-4">
          <Button onClick={() => navigate(batchHref(all))} data-testid="approve-all" aria-describedby="approve-all-left" className="sm:shrink-0">
            {all.length > maxBatch ? `Approve the first ${maxBatch} of ${all.length}…` : `Approve all ${all.length}…`}
          </Button>
          <p id="approve-all-left" className="text-sm text-muted-foreground" data-testid="approve-all-left">
            {left || rest ? [left, rest].filter(Boolean).join(" ") : "Every waiting request is included; you review each one before you confirm."}
          </p>
        </CardFooter>
      ) : null}
    </Card>
  );
}

function Shortcuts({ onClose }: { onClose: () => void }) {
  const words = useConfirmWords();
  const keys: [string, string][] = [
    ["j / k", "next / previous request"],
    ["o or Enter", "open the request"],
    ["x", "select for one-touch approval (not the requests kept to one touch each)"],
    ["d", "deny, with an optional reason"],
    ["Esc", "close, clear the selection"],
    ["?", "show or hide this list"],
  ];
  return (
    <Card data-testid="shortcuts">
      <CardHeader className="flex-row items-center justify-between gap-2">
        <CardTitle className="text-base">Keyboard shortcuts</CardTitle>
        <Button size="sm" variant="ghost" onClick={onClose}>
          Close
        </Button>
      </CardHeader>
      <CardContent>
        <dl className="grid grid-cols-[7rem_1fr] gap-x-3 gap-y-1 text-sm">
          {keys.map(([k, v]) => (
            <div key={k} className="contents">
              <dt>
                <kbd className="rounded border bg-muted px-1.5 py-0.5 font-mono text-xs">{k}</kbd>
              </dt>
              <dd className="text-muted-foreground">{v}</dd>
            </div>
          ))}
        </dl>
        <p className="mt-2 text-xs text-muted-foreground">Approving always {words.asks}, on the request&apos;s page.</p>
      </CardContent>
    </Card>
  );
}

function WaitingRow({
  a,
  apps,
  titles,
  rowRef,
  focusable,
  onFocus,
  selectable,
  selected,
  onSelect,
  denying,
  setDenying,
  onDecided,
}: {
  a: Approval;
  apps: Map<string, string>;
  titles: Map<string, string>;
  rowRef: (el: HTMLLIElement | null) => void;
  focusable: boolean;
  onFocus: () => void;
  selectable: boolean;
  selected: boolean;
  onSelect: (on: boolean) => void;
  denying: boolean;
  setDenying: (on: boolean) => void;
  onDecided: () => void;
}) {
  const { api } = useSession();
  const now = useNow(30_000);
  const [opened, setOpened] = useState<number | null>(null);
  const [shownMs, setShownMs] = useState(0);
  const [reason, setReason] = useState("");
  const deny = useAction(async () => {
    const ms = shownMs + (opened ? Date.now() - opened : 0);
    await api.decideApproval(a.id, { verdict: "deny", preview_opened: opened !== null || shownMs > 0, preview_ms: ms, ...(reason.trim() ? { comment: reason.trim() } : {}) });
    setDenying(false);
    onDecided();
  });
  const left = Date.parse(a.expires_at) - now;
  return (
    <li
      ref={rowRef}
      tabIndex={focusable ? 0 : -1}
      onFocus={onFocus}
      data-approval-row=""
      data-testid={`approval-${a.id}`}
      aria-label={`Request ${a.id}`}
      className={`rounded-xl border bg-card text-card-foreground shadow-sm outline-none transition-shadow focus-visible:ring-2 focus-visible:ring-ring ${selected ? "ring-2 ring-primary" : ""}`}
    >
      <div className="flex flex-col gap-2.5 p-3 sm:p-4">
        <div className="flex items-start gap-2">
          {selectable || selected ? (
            // A 32 px target around the 20 px box, for a thumb; in the title row, so every card's facts line up.
            <label className="-my-1 -ml-1.5 flex size-8 shrink-0 cursor-pointer items-center justify-center rounded-md hover:bg-accent">
              <input type="checkbox" className="size-5 accent-primary" checked={selected} onChange={(e) => onSelect(e.target.checked)} aria-label={`Select ${a.id} for one-touch approval`} />
            </label>
          ) : null}
          <div className="flex min-w-0 grow flex-wrap items-start justify-between gap-x-3 gap-y-1">
            <Link to={p`/approvals/${a.id}`} className="min-w-0 py-0.5 font-medium leading-snug underline-offset-2 hover:underline">
              <PlainText escaped={a.summary} max={160} />
            </Link>
            <span className={`shrink-0 text-xs ${left < 15 * 60_000 ? "font-medium text-destructive" : "text-muted-foreground"}`} title={when(a.expires_at)}>
              expires {relative(a.expires_at, now)}
            </span>
          </div>
        </div>
        <Facts a={a} apps={apps} titles={titles} />
        <Labels a={a} />
        <Progress a={a} />
        <details
          className="group rounded-md border"
          onToggle={(e) => {
            if (e.currentTarget.open) setOpened(Date.now());
            else if (opened) {
              setShownMs((x) => x + Date.now() - opened);
              setOpened(null);
            }
          }}
        >
          <summary className="flex cursor-pointer list-none items-center justify-between gap-2 px-3 py-2 text-sm font-medium [&::-webkit-details-marker]:hidden">
            What it would write
            <span aria-hidden className="text-muted-foreground transition-transform group-open:rotate-90">
              ›
            </span>
          </summary>
          <div className="border-t p-3">
            <PreviewBody a={a} />
          </div>
        </details>
        {denying ? (
          <div className="flex flex-col gap-2 rounded-md border border-destructive/40 p-3" data-testid="deny-form">
            <Field label="Reason (optional)" htmlFor={`reason-${a.id}`} hint="The requester sees it; it goes into the audit log.">
              <Textarea id={`reason-${a.id}`} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} rows={2} autoFocus />
            </Field>
            <ErrorAlert error={deny.error} />
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="destructive" onClick={() => void deny.run()} disabled={deny.busy}>
                {deny.busy ? "Denying…" : "Deny request"}
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setDenying(false)}>
                Cancel
              </Button>
            </div>
          </div>
        ) : (
          <div className="flex flex-wrap gap-2">
            <Button asChild size="sm">
              <Link to={p`/approvals/${a.id}`}>{a.can_decide === true || a.can_decide_with_passkey === true ? a.kind === "service" ? "Review and answer" : "Review and approve" : "View request"}</Link>
            </Button>
            <Button size="sm" variant="outline" onClick={() => setDenying(true)}>
              Deny…
            </Button>
          </div>
        )}
      </div>
    </li>
  );
}

/** History lists decided requests, filtered by the page's query. */
function History({ filter }: { filter: HistoryFilter }) {
  const { api } = useSession();
  const { navigate } = useRouter();
  const apps = useAppNames();
  const conns = useLoad(() => allConnections(api).catch(() => [] as Schemas["Connection"][]), [api]);
  const [draft, setDraft] = useState<HistoryFilter>(filter);
  const [pages, setPages] = useState<Approval[][]>([]);
  const [cursor, setCursor] = useState<string | undefined>(undefined);
  const first = useLoad(() => api.listApprovals({ ...listQuery(filter), limit: 50 }), [api]);
  const [folded, setFolded] = useState<unknown>(undefined);
  if (first.data && first.data !== folded) {
    setFolded(first.data);
    setPages([first.data.items]);
    setCursor(first.data.complete ? undefined : (first.data.next ?? undefined));
  }
  const loadMore = useAction(async () => {
    if (!cursor) return;
    const page = await api.listApprovals({ ...listQuery(filter), limit: 50, cursor });
    setPages((ps) => [...ps, page.items]);
    setCursor(page.complete ? undefined : (page.next ?? undefined));
  });
  const items = pages.flat();
  // Somebody who decides also sees requests on connections they can't use themselves, which the list leaves out.
  const connOptions = new Map((conns.data ?? []).map((c) => [c.id, c.label]));
  for (const a of items) if (a.connection && !connOptions.has(a.connection)) connOptions.set(a.connection, a.connection_label ?? a.connection);
  if (draft.connection && !connOptions.has(draft.connection)) connOptions.set(draft.connection, draft.connection);
  const active = JSON.stringify(filter) !== JSON.stringify(noFilter);
  const set = (k: keyof HistoryFilter) => (e: { target: { value: string } }) => setDraft({ ...draft, [k]: e.target.value });
  return (
    <>
      <form
        className="grid gap-3 rounded-lg border p-3 sm:grid-cols-3"
        aria-label="Filter the history"
        onSubmit={(e) => {
          e.preventDefault();
          navigate(`/approvals?${queryOf(draft)}`, { replace: true });
        }}
      >
        <Field label="Status" htmlFor="h-status">
          <Select id="h-status" value={draft.status} onChange={set("status")}>
            <option value="">Any decided</option>
            {(["executed", "approved", "denied", "expired", "cancelled", "failed", "unknown"] as const).map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Connection" htmlFor="h-connection">
          <Select id="h-connection" value={draft.connection} onChange={set("connection")}>
            <option value="">Any connection</option>
            {[...connOptions].map(([id, label]) => (
              <option key={id} value={id}>
                {label === id ? id : `${label} (${id})`}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Operation" htmlFor="h-op" hint="An op id, e.g. github.pull.merge.">
          <Input id="h-op" value={draft.op} onChange={set("op")} className="font-mono" spellCheck={false} autoCapitalize="off" />
        </Field>
        <Field label="Requester" htmlFor="h-requester" hint="A user, agent or device id anywhere in the chain.">
          <Input id="h-requester" value={draft.requester} onChange={set("requester")} className="font-mono" spellCheck={false} autoCapitalize="off" />
        </Field>
        <Field label="From" htmlFor="h-since">
          <Input id="h-since" type="date" value={draft.since} onChange={set("since")} />
        </Field>
        <Field label="To" htmlFor="h-until">
          <Input id="h-until" type="date" value={draft.until} onChange={set("until")} />
        </Field>
        <div className="flex flex-wrap gap-2 sm:col-span-3">
          <Button type="submit" size="sm">
            Apply filters
          </Button>
          {active ? (
            <Button size="sm" variant="ghost" onClick={() => navigate("/approvals?tab=history", { replace: true })}>
              Clear filters
            </Button>
          ) : null}
        </div>
      </form>
      <ErrorAlert error={first.error ?? loadMore.error} />
      {first.loading && !first.data ? <Loading what="the history" /> : null}
      {first.data && !items.length ? <p className="text-sm text-muted-foreground">{active ? "No decided requests match these filters." : "No decided requests yet."}</p> : null}
      <ul className="flex flex-col gap-2" aria-label="Approvals">
        {items.map((a) => (
          <HistoryRow key={a.id} a={a} apps={apps} />
        ))}
      </ul>
      {cursor ? (
        <Button variant="outline" className="w-fit" onClick={() => void loadMore.run()} disabled={loadMore.busy}>
          {loadMore.busy ? "Loading…" : "Load more"}
        </Button>
      ) : null}
    </>
  );
}

function HistoryRow({ a, apps }: { a: Approval; apps: Map<string, string> }) {
  return (
    <li className="rounded-lg border bg-card p-3 text-sm" data-testid={`history-${a.id}`}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Link to={p`/approvals/${a.id}`} className="min-w-0 py-0.5 font-medium underline-offset-2 hover:underline">
          <PlainText escaped={a.summary} max={160} />
        </Link>
        <span className="flex items-center gap-2 text-xs text-muted-foreground">
          <Badge variant={statusVariant(a.status)}>{statusText(a)}</Badge>
          <span title={when(a.created_at)}>{relative(a.created_at)}</span>
        </span>
      </div>
      <p className="mt-1 text-xs text-muted-foreground">
        <PlainText text={a.connection_label ?? a.connection} max={60} /> · <PlainText text={opName(a.op)} mono max={80} /> · <Requester a={a} apps={apps} />
      </p>
      {a.decisions?.length ? (
        <ul className="mt-1.5 flex flex-col gap-0.5 text-xs">
          {a.decisions.map((d, j) => (
            <li key={j}>
              <Badge variant={d.verdict === "deny" ? "destructive" : "secondary"}>{verdictText(a, d.verdict)}</Badge> <GivenAnswers a={a} d={d} /> by <PlainText text={d.by} mono /> {relative(d.at)}
              {d.comment ? (
                <>
                  {": "}
                  <PlainText escaped={d.comment} />
                </>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}
      {a.result_summary ? (
        <p className="mt-1 text-xs">
          <PlainText escaped={a.result_summary} />
        </p>
      ) : null}
    </li>
  );
}

/**
 * ApprovalDetail shows one approval, or a batch, with the decision. In a batch every request has a tick (all ticked):
 * the statement lists exactly the ticked ones, and an unticked request stays pending. of is how many requests the
 * person chose when the page shows only the first maxBatch. returnTo is the app's return_to
 * (/approve/{id}?return_to=…): offered as a link back once the approval is decided, only when the gateway accepts it
 * for the app the requester acts with (checkApprovalReturn). The page never uses window.opener: it works in a new
 * tab, a popup whose opener was severed, or on another device.
 */
export function ApprovalDetail({ ids, returnTo, of }: { ids: string[]; returnTo?: string; of?: number }) {
  const { api, ceremonies, me } = useSession();
  const upstream = useUpstream();
  const apps = useAppNames();
  const titles = useOpTitles();
  const back = useLoad(async () => (returnTo && ids.length === 1 ? api.checkApprovalReturn(ids[0]!, returnTo) : null), [api, ids.join(","), returnTo]);
  const [opened] = useState(() => Date.now());
  const now = useNow();
  const approvals = useLoad(({ background }) => Promise.all(ids.map((id) => (background ? api.background : api).getApproval(id))), [api, ids.join(",")]);
  const [built, setSt] = useState<{ raw: Schemas["ApprovalStatement"]; decoded: statement.Decoded; selectionKey: string } | null>(null);
  const [serviceChoices, setServiceChoices] = useState<Readonly<Record<string, Readonly<Record<number, number>>>>>({});
  const [stError, setStError] = useState<unknown>(undefined);
  const [seen, setSeen] = useState<ReadonlySet<string>>(new Set());
  const main = useRef<HTMLDivElement>(null);
  const [comment, setComment] = useState("");
  const [waits, setWaits] = useState<Record<string, Schemas["ApprovalWait"]>>({});
  const [decidedHere, setDecidedHere] = useState(false);
  const items = approvals.data ?? [];
  const multi = ids.length > 1;
  const [unticked, setUnticked] = useState<ReadonlySet<string>>(new Set());
  // A request decided or ended elsewhere (or no longer the person's to decide) drops out of the ticked ones, so the
  // rest stay approvable; the statement is rebuilt for what is left.
  const open = (id: string) => {
    const a = items.find((x) => x.id === id);
    return !a || (a.status === "pending" && a.can_decide === true);
  };
  const chosen = ids.filter((id) => !unticked.has(id) && open(id));
  const chosenItems = items.filter((a) => chosen.includes(a.id));
  const pending = chosenItems.length > 0 && chosenItems.length === chosen.length;
  // Whoever asked and can't decide may take their request back: the gateway lets anyone in the requester's chain cancel it. One who
  // can decide it denies it instead.
  const first = multi ? undefined : items[0];
  const own = first?.status === "pending" && first.can_decide !== true && !!me && first.requester.chain.includes(me.principal) ? first.id : undefined;
  const service = chosenItems.find((a) => a.kind === "service");
  const serviceQuestion = service?.service_question;
  const answers = serviceQuestion && chosen.length === 1 ? selectedAnswers(serviceQuestion, serviceChoices[service!.id] ?? {}) : undefined;
  const serviceReady = !service || !!answers;
  const selectionKey = JSON.stringify([chosen, serviceQuestion?.display_digest, answers]);
  // The statement in use is the one built for exactly the ticked requests; after a tick changes, none until rebuilt.
  const st = built && built.decoded.items.map((x) => x.aid).join(",") === chosen.join(",") && built.selectionKey === selectionKey ? built : null;
  const tick = (id: string, on: boolean) => setUnticked((u) => (on ? new Set([...u].filter((x) => x !== id)) : new Set([...u, id])));
  // Which approvals were waiting when the page first showed them: only those can be "decided elsewhere".
  const [wasPending, setWasPending] = useState<ReadonlySet<string>>(new Set());
  const [seenIds, setSeenIds] = useState<ReadonlySet<string>>(new Set());
  if (items.some((a) => !seenIds.has(a.id))) {
    setSeenIds(new Set([...seenIds, ...items.map((a) => a.id)]));
    setWasPending(new Set([...wasPending, ...items.filter((a) => !seenIds.has(a.id) && a.status === "pending").map((a) => a.id)]));
  }
  const elsewhere = !decidedHere && items.some((a) => a.status !== "pending" && wasPending.has(a.id));

  // Live: while it waits, the page follows the approval, so a decision made elsewhere shows and ends this one. Once
  // decided it follows the call: a service may ask its own question in the middle of it, and waiting for the
  // approval's end wouldn't tell.
  usePoll(() => {
    if (((pending || own) && !decidedHere) || items.some(unsettled)) approvals.reload({ background: true });
  }, pollMs);

  // Only the newest build counts: after quick unticks an older build may answer last.
  const buildSeq = useRef(0);
  const build = useAction(async () => {
    const seq = ++buildSeq.current;
    setSt(null);
    setSeen(new Set());
    setStError(undefined);
    let raw: Schemas["ApprovalStatement"];
    try {
      if (!serviceReady) return;
      raw = await api.buildApprovalStatement(chosen, answers);
    } catch (e) {
      if (seq === buildSeq.current) throw e;
      return;
    }
    if (seq !== buildSeq.current) return;
    try {
      const decoded = await statement.checkStatement(raw.statement, webauthn.challengeOf(raw.public_key), { approvals: chosen, now: new Date() });
      if (serviceQuestion && answers) {
        if (decoded.items.length !== 1) throw new Error("a service question is confirmed on its own");
        await checkServiceStatement(decoded.items[0]!, serviceQuestion, answers);
      }
      if (seq === buildSeq.current) setSt({ raw, decoded, selectionKey });
    } catch (e) {
      if (seq === buildSeq.current) setStError(e);
    }
  });
  const pendingKey = pending && serviceReady ? selectionKey : "";
  useEffect(() => {
    if (pendingKey) void build.run();
    // eslint-disable-next-line react-hooks/exhaustive-deps -- build once per set of pending approvals
  }, [pendingKey]);

  // Approve stays off until every statement has been on screen: on a phone the decision bar comes after the
  // statements, and a statement nobody saw is not a decision (22 Screens: Approvals inbox). A statement counts as
  // seen once its end has reached the bottom of the viewport, checked on every scroll and resize, so a scroll that
  // jumps past it (a keyboard End, a focus move) counts as well as a slow one.
  useEffect(() => {
    const root = main.current;
    if (!st || !root) return;
    const check = () => {
      const shown = [...root.querySelectorAll<HTMLElement>("[data-statement-end]")].filter((e) => e.getBoundingClientRect().top <= window.innerHeight).map((e) => e.dataset.statementEnd!);
      if (shown.length) setSeen((prev) => (shown.every((x) => prev.has(x)) ? prev : new Set([...prev, ...shown])));
    };
    check();
    window.addEventListener("scroll", check, { passive: true });
    window.addEventListener("resize", check);
    return () => {
      window.removeEventListener("scroll", check);
      window.removeEventListener("resize", check);
    };
  }, [st]);
  const allSeen = chosen.every((id) => seen.has(id));
  const stOf = (id: string) => st?.decoded.items.find((s) => s.aid === id);

  const problems = st ? st.decoded.items.flatMap((s) => {
    const a = chosenItems.find((x) => x.id === s.aid);
    return a ? inconsistencies(a, s) : ["an approval is missing"];
  }) : [];
  const expired = st ? st.decoded.items.some((s) => s.exp * 1000 <= now) : false;

  const watch = async (id: string) => {
    for (let i = 0; i < 20; i++) {
      const w = await api.waitApproval(id, 30);
      setWaits((x) => ({ ...x, [id]: w }));
      if (w.approval.next_approval) return;
      if (w.approval.service_call
        ? ["completed", "refused", "unknown"].includes(w.approval.service_status ?? "")
        : terminal.has(w.approval.status)) return;
    }
  };

  // The workspace's method: the statement names it once built, the session until then.
  const viaProvider = (st?.raw.method ?? me?.confirmation_method) === "upstream";
  const words = wordsFor({ confirmation_method: viaProvider ? "upstream" : "passkey" });
  const approve = useAction(async () => {
    if (!st) return;
    // Check again right before signing: the statement may have expired while the page was open.
    const current = await statement.checkStatement(st.raw.statement, webauthn.challengeOf(st.raw.public_key), { approvals: chosen, now: new Date() });
    if (serviceQuestion) {
      if (!answers || current.items.length !== 1) return;
      await checkServiceStatement(current.items[0]!, serviceQuestion, answers);
    }
    if (st.raw.method === "upstream") {
      // In the identity provider method a fresh sign-in there confirms the statement, and its callback records the
      // decision; a floor action asks for the passkey half too (screens/confirm.tsx).
      await upstream({
        change: { title: service ? "Send this answer" : chosen.length === 1 ? "Approve this request" : `Approve ${chosen.length} requests`, lines: [{ label: "Statement expires", value: when(st.raw.expires_at) }] },
        challenge: () => Promise.resolve(statementChallenge(st.raw)),
      });
      setDecidedHere(true);
    } else {
      const cred = await ceremonies.get(webauthn.requestOptions(st.raw.public_key));
      const input = { verdict: service ? ("answer" as const) : ("approve" as const), challenge_id: st.raw.challenge_id, credential: webauthn.assertionJSON(cred), preview_opened: true, preview_ms: Date.now() - opened, ...(comment.trim() ? { comment: comment.trim() } : {}) };
      setDecidedHere(true);
      if (chosen.length === 1) await api.decideApproval(chosen[0]!, input);
      else await api.decideApprovalBatch({ ...input, approvals: chosen });
    }
    approvals.reload();
    await Promise.all(chosen.map(watch));
  });
  const deny = useAction(async () => {
    setDecidedHere(true);
    for (const id of chosen) await api.decideApproval(id, { verdict: "deny", preview_opened: true, preview_ms: Date.now() - opened, ...(comment.trim() ? { comment: comment.trim() } : {}) });
    approvals.reload();
    if (service) await Promise.all(chosen.map(watch));
  });
  const takeBack = useAction(async () => {
    try {
      await api.cancelApproval(ids[0]!);
      setDecidedHere(true);
    } finally {
      // Also after a refusal: somebody may have decided it meanwhile.
      approvals.reload();
    }
  });

  if (approvals.loading && !approvals.data) return <Loading what="the approval" />;
  if (approvals.error && !approvals.data) {
    return (
      <Page title="Approval">
        <ErrorAlert error={approvals.error} />
        <Link to="/approvals" className="text-sm underline">
          Back to approvals
        </Link>
      </Page>
    );
  }
  return (
    <Page
      title={multi ? `Review ${ids.length} requests` : "Approval"}
      description={multi ? `Check each request, untick any you don't want, then approve the ticked ones ${words.once}.` : undefined}
      actions={<BackLink to="/approvals">All approvals</BackLink>}
    >
      {multi && items.length ? <BatchSummary items={items} chosen={chosen} titles={titles} /> : null}
      {elsewhere ? (
        <Alert data-testid="decided-elsewhere">
          {items.length > 1 ? "Some of these requests were" : "This request was"} decided or ended elsewhere while this page was open;{" "}
          {pending ? "they are left out, and the statement covers only the requests still waiting." : "there is nothing left to decide here."}
        </Alert>
      ) : null}
      {of && of > ids.length ? (
        <Alert data-testid="first-of">
          Approving the first {ids.length} of {of}; the rest stay waiting for the next touch.
        </Alert>
      ) : null}
      <div ref={main} className="flex flex-col gap-4">
        {items.map((a) => (
          <Card key={a.id} data-testid="approval" className={multi && unticked.has(a.id) ? "opacity-60" : undefined}>
            <CardHeader>
              <CardTitle>
                <span className="flex items-center gap-2">
                  {multi && a.status === "pending" ? (
                    <label className="-my-1 flex size-8 cursor-pointer items-center justify-center rounded-md hover:bg-accent">
                      <input type="checkbox" className="size-5 accent-primary" checked={!unticked.has(a.id)} onChange={(e) => tick(a.id, e.target.checked)} disabled={approve.busy || deny.busy} aria-label={`Include ${a.id}`} />
                    </label>
                  ) : null}
                  {/* The action's name from the op id, not the requester's summary: what the passkey signs comes first. */}
                  <span className="min-w-0 flex-1 basis-40 [overflow-wrap:anywhere]">
                    <ActionName a={a} titles={titles} />
                    <span className="font-normal text-muted-foreground">
                      {" · "}
                      {a.connection ? <PlainText text={a.connection_label ?? a.connection} max={60} /> : "this workspace"}
                    </span>
                  </span>
                </span>
              </CardTitle>
              <CardDescription className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <Badge variant={statusVariant(a.status)}>{statusText(a)}</Badge>
                <span>{a.status === "pending" ? `Expires ${relative(a.expires_at, now)}` : `Created ${relative(a.created_at, now)}`}</span>
                <span className="font-mono text-xs [overflow-wrap:anywhere]">{a.id}</span>
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-4">
              {stOf(a.id) ? (
                <section aria-labelledby={`st-${a.id}`} className="rounded-lg border p-3">
                  <h3 id={`st-${a.id}`} className="mb-1 text-sm font-semibold">
                    {words.signs}
                  </h3>
                  <StatementFields s={stOf(a.id)!} approval={a} now={now} />
                  <div data-statement-end={a.id} className="h-px" aria-hidden="true" />
                </section>
              ) : null}
              <Facts a={a} apps={apps} titles={titles} />
              <Labels a={a} />
              <Progress a={a} />
              {a.kind === "service" ? a.service_question && !a.withheld ? <ServiceQuestion question={a.service_question} selected={serviceChoices[a.id] ?? {}}
                now={now} disabled={a.status !== "pending" || a.can_decide !== true || multi || approve.busy || deny.busy}
                onChoice={(q, choice) => {
                  ++buildSeq.current;
                  setSt(null);
                  setSeen(new Set());
                  setServiceChoices((old) => ({ ...old, [a.id]: { ...old[a.id], [q]: choice } }));
                }} /> : <p>The service's question is not available with your current access.</p>
                : isRelease(a) ? <ReleaseCard a={a} /> : <ApprovalPreview approval={a} />}
              {a.service_status && !waits[a.id] ? <p>{callText(a.service_status)}{a.service_detail ? <> <PlainText escaped={a.service_detail} /></> : null}</p> : null}
              {nextOf(a, waits[a.id]) ? (
                <p>
                  {a.kind === "service" ? "The service asks another question." : "The service now asks a question of its own."}{" "}
                  <Link to={p`/approve/${nextOf(a, waits[a.id])!}`} className="underline">Open the service's question</Link>
                </p>
              ) : null}
              <FileCard approval={a} />
              {a.decisions?.length ? (
                <ul className="text-sm">
                  {a.decisions.map((d, j) => (
                    <li key={j}>
                      <Badge variant={d.verdict === "deny" ? "destructive" : "secondary"}>{verdictText(a, d.verdict)}</Badge> <GivenAnswers a={a} d={d} /> by <PlainText text={d.by} mono /> {relative(d.at, now)}
                      {d.comment ? (
                        <>
                          {": "}
                          <PlainText escaped={d.comment} />
                        </>
                      ) : null}
                    </li>
                  ))}
                </ul>
              ) : null}
              {waits[a.id] ? <WaitResult w={waits[a.id]!} now={newest(a, waits[a.id]!)} /> : a.result_summary ? <PlainText escaped={a.result_summary} /> : null}
            </CardContent>
          </Card>
        ))}
      </div>
      {pending ? (
        <Card data-testid="decision">
          <CardContent className="flex flex-col gap-3 pt-4 sm:pt-6">
            {build.busy ? <Loading what="the statement to sign" /> : null}
            <ErrorAlert error={build.error} />
            {stError ? <Alert variant="destructive">Not signing: {describe(stError)}</Alert> : null}
            {problems.length ? <Alert variant="destructive">Not signing: {problems.join("; ")}.</Alert> : null}
            {expired ? (
              <Alert variant="warning">
                The statement expired.{" "}
                <Button size="sm" variant="outline" onClick={() => void build.run()}>
                  Build a new one
                </Button>
              </Alert>
            ) : null}
            {st && !allSeen && !problems.length ? <p className="text-sm text-muted-foreground">Scroll through {words.signs.charAt(0).toLowerCase() + words.signs.slice(1)} to enable {service ? "sending the answer" : "Approve"}.</p> : null}
            {/* At the identity provider the gateway's callback records the approval, and nothing carries a
                comment to it: the page says so before any typing, and again beside a typed one. A denial keeps it. */}
            <Field
              label="Reason or comment (optional)"
              htmlFor="comment"
              hint={
                viaProvider
                  ? `Kept with a ${service ? "refusal" : "denial"} in the audit log; the requester sees it. An ${service ? "answer" : "approval"} at your identity provider records no comment.`
                  : "Kept with the decision in the audit log; the requester sees it."
              }
            >
              <Textarea id="comment" value={comment} onChange={(e) => setComment(e.target.value)} maxLength={500} rows={2} />
            </Field>
            {viaProvider && comment.trim() ? (
              <Alert variant="warning" data-testid="comment-not-recorded">
                {service ? "An answer confirmed" : "Approving"} at your identity provider records no comment: this one would be kept only with a {service ? "refusal" : "denial"}.
              </Alert>
            ) : null}
            <ErrorAlert error={approve.error ?? deny.error} />
          </CardContent>
          <CardFooter className="flex flex-wrap gap-2">
            <Button size="lg" className="grow sm:grow-0" disabled={!st || !allSeen || problems.length > 0 || expired || approve.busy || deny.busy} onClick={() => void approve.run()}>
              {/* The workspace's method: the statement names it. */}
              {viaProvider
                ? approve.busy
                  ? "Waiting for your identity provider…"
                  : service
                  ? "Send this answer at your identity provider"
                  : chosen.length > 1
                    ? `Approve ${chosen.length} at your identity provider`
                    : "Approve at your identity provider"
                : approve.busy
                  ? "Waiting for your passkey…"
                  : service
                  ? "Send this answer with passkey"
                  : chosen.length > 1
                    ? `Approve ${chosen.length} with passkey`
                    : "Approve with passkey"}
            </Button>
            <Button size="lg" variant="outline" className="grow sm:grow-0" disabled={deny.busy || approve.busy} onClick={() => void deny.run()}>
              {service ? "Decline at service" : chosen.length > 1 ? `Deny ${chosen.length}` : "Deny"}
            </Button>
          </CardFooter>
        </Card>
      ) : null}
      {own ? (
        <Card data-testid="take-back">
          <CardContent className="flex flex-col gap-3 pt-4 sm:pt-6">
            <p className="text-sm text-muted-foreground">You asked for this, so somebody else decides it. Until then you can take it back, and nothing of it happens.</p>
            <ErrorAlert error={takeBack.error} />
          </CardContent>
          <CardFooter>
            <Button size="lg" variant="outline" className="grow sm:grow-0" disabled={takeBack.busy} onClick={() => void takeBack.run()}>
              {takeBack.busy ? "Taking it back…" : "Take back"}
            </Button>
          </CardFooter>
        </Card>
      ) : null}
      {returnTo ? <ReturnLink check={back} decided={items.length > 0 && items.every((a) => a.status !== "pending")} /> : null}
    </Page>
  );
}

/**
 * BatchSummary is a batch at a glance: how many of which action on which account are ticked, with the op id each
 * name is made from, and how many unticked ones stay waiting. Requests no longer waiting count in neither.
 */
function BatchSummary({ items, chosen, titles }: { items: Approval[]; chosen: string[]; titles: Map<string, string> }) {
  const by = new Map<string, { account: string; service: string; op: string; items: Approval[] }>();
  for (const a of items) {
    if (!chosen.includes(a.id)) continue;
    const key = a.group?.key ?? `${a.connection}\u0000${opName(a.op)}`;
    const e = by.get(key) ?? { account: a.connection_label ?? a.connection, service: a.group?.service || serviceName(serviceOf(a.op)), op: a.op, items: [] };
    e.items.push(a);
    by.set(key, e);
  }
  const waiting = items.filter((a) => a.status === "pending" && a.can_decide === true).length;
  if (!waiting) return null;
  const out = waiting - chosen.length;
  return (
    <div className="flex flex-col gap-1 rounded-lg border bg-muted/40 px-3 py-2 text-sm" data-testid="batch-summary">
      <p className="font-medium">
        {chosen.length ? `Ticked: ${chosen.length} of ${waiting}` : "Nothing is ticked"}
        {out > 0 ? <span className="font-normal text-muted-foreground"> · {out} left out stay{out === 1 ? "s" : ""} waiting</span> : null}
      </p>
      <ul className="flex flex-col">
        {[...by.entries()].map(([key, g]) => (
          <li key={key} className="[overflow-wrap:anywhere]">
            {g.items.length} × {opTitle(g.op, titles)}<Tools items={g.items} /> <span className="text-muted-foreground">on</span> <PlainText text={g.account} max={60} />{" "}
            <span className="text-muted-foreground">(<PlainText text={g.service} max={40} />)</span>{" "}
            <span className="text-xs text-muted-foreground">
              <PlainText text={opName(g.op)} mono max={80} />
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** ReturnLink is the way back to the app that sent the user here, once the decision is made. */
function ReturnLink({ check, decided }: { check: { data: Schemas["ApprovalReturn"] | null | undefined; error: unknown; loading: boolean }; decided: boolean }) {
  if (check.loading) return null;
  const href = check.data ? returnHref(check.data) : null;
  if (!check.data || !href) {
    return (
      <Alert variant="warning" data-testid="return-refused">
        The link back to the app that sent you here is not on a registered app&apos;s address, so it isn&apos;t offered.
      </Alert>
    );
  }
  if (!decided) return null;
  return (
    <Card data-testid="return-link">
      <CardContent className="flex flex-col gap-2 pt-4 sm:pt-6">
        <p className="text-sm">
          Decided. You can go back to <PlainText text={check.data.app_name} /> (<PlainText text={check.data.origin} mono />).
        </p>
        <Button size="lg" className="w-fit" onClick={() => window.location.assign(href)}>
          Back to <PlainText text={check.data.app_name} />
        </Button>
      </CardContent>
    </Card>
  );
}

const callEnded = (a: Approval) => (a.service_call ? ["completed", "refused", "unknown"].includes(a.service_status ?? "") : terminal.has(a.status));

/** newest is the later of what the page polled and what its wait returned: the wait answers only once it is over. */
const newest = (polled: Approval, w: Schemas["ApprovalWait"]): Approval => (polled.status === "pending" || callEnded(w.approval) ? w.approval : polled);

/** nextOf is the service's question that holds a decided call, while it is open. */
function nextOf(polled: Approval, w: Schemas["ApprovalWait"] | undefined): string | undefined {
  const a = w ? newest(polled, w) : polled;
  return callEnded(a) ? undefined : a.next_approval ?? w?.approval.next_approval;
}

function WaitResult({ w, now: a }: { w: Schemas["ApprovalWait"]; now: Approval }) {
  const { me } = useSession();
  const by = w.problem?.decided_by && decided({ ...w.problem.decided_by, connection: a.connection, policy: mayRead(me?.scopes, "policy") });
  const s = a.status;
  const said = a.kind === "service" ? a.decisions?.at(-1) : undefined;
  return (
    <div className="flex flex-col gap-2 rounded-lg border p-3" role="status" data-testid="wait-result">
      <p className="text-sm">
        {said?.verdict === "answer" && said.service_answers?.length ? <>You answered: <GivenAnswers a={a} d={said} />. </> : said?.verdict === "deny" ? "You declined the service's request. " : null}
        {a.service_call ? callText(a.service_status) : s === "executed" ? "Executed." : terminal.has(s) ? `Ended: ${s}.` : `Waiting for execution (${s})…`}
        {a.result_summary ? (
          <>
            {" "}
            <PlainText escaped={a.result_summary} />
          </>
        ) : null}
      </p>
      {a.service_detail ? <PlainText escaped={a.service_detail} /> : null}
      {w.problem ? <Alert variant="destructive">
          {describe(new ApiError(w.problem.status, w.problem))}
          {by?.link ? (
            <>
              {" "}
              <Link to={by.link.to} className="font-medium underline underline-offset-2">
                {by.link.label}
              </Link>
            </>
          ) : null}
        </Alert> : null}
      {w.result?.screening ? <ScreeningMarkers screening={w.result.screening} /> : null}
    </div>
  );
}
