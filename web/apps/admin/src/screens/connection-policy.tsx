// A personal connection's permissions (29 Workspaces and teams, Personal connections). The connection's
// owner sets what agents may do with it: a shortcut of their own, or the workspace's. A change that lets agents do
// more is a step-up bound to that request; one that lets them do less is not. Nobody else edits it: an owner or admin
// of the workspace sees the connection's metadata only (whose it is, its state), never the owner's entry and never
// content from it, and the page doesn't ask the gateway for the entry. A shared connection follows the workspace's
// permission settings.

import { Alert, Badge, Button, Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle, Field, PlainText, Select, useStepUp } from "@kelso/ui";
import { ApiError, type Schemas } from "@kelso/sdk-ts";
import { useState } from "react";

import { connPageText } from "../lib/connections-i18n";
import type { Lang } from "../lib/connstate";
import { describe } from "../lib/errors";
import { categories, fullReach, reachFields, strictReach, text as permText, type Shortcut } from "../lib/permissions";
import { presets } from "../lib/presets";
import { changes, reachedText, useHolders } from "../lib/reached";
import { Link } from "../lib/router";
import { useConfirmWords } from "../lib/confirm-words";
import { useSession } from "../lib/session";
import { BackLink, ErrorAlert, Loading, Page, relative, when } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { isManager } from "./users";

type Policy = Schemas["PersonalPolicy"];
type Viewer = { principal: string; roles: readonly string[] };

/** policyAccess is what the viewer does on a connection's policy page: edit their own, see another's metadata, or
 * follow the workspace for a shared one. */
export function policyAccess(v: Viewer, c: { scope: "shared" | "personal"; owner?: string }): "owner" | "metadata" | "shared" {
  if (c.scope === "shared") return "shared";
  return c.owner === v.principal ? "owner" : "metadata";
}

/** How much a shortcut lets agents do, least first (the gateway's order for a widening). */
const shortcutRank: Record<Shortcut, number> = { "read-only": 0, "approve-writes": 1, "reviewer-assisted": 2, "trusted-writes": 3, "full-access": 4 };

/** policyWidens: the new entry lets agents do more. Following the workspace instead of a shortcut, or the other way
 * round, may go either way, so it counts as a widening (the gateway asks for the step-up too). */
export function policyWidens(old: Shortcut | undefined, next: Shortcut | undefined): boolean {
  if (old === next) return false;
  if (old === undefined || next === undefined) return true;
  return shortcutRank[next] > shortcutRank[old];
}

export function ConnectionPolicy({ id }: { id: string }) {
  const { api, me } = useSession();
  const viewer: Viewer = { principal: me?.principal ?? "", roles: me?.roles ?? [] };
  const conn = useLoad(async () => (await api.getConnection(id)).data, [api, id]);
  const access = conn.data ? policyAccess(viewer, conn.data) : undefined;
  const label = conn.data?.label ?? id;
  const [followed, setFollowed] = useState(0);
  return (
    <Page title={`Permissions for ${label}`} description="What agents may do with this connection.">
      <BackLink to="/team/connections">Connection access</BackLink>
      {conn.error ? <ErrorAlert error={conn.error} /> : null}
      {conn.loading && !conn.data ? <Loading what="the connection" /> : null}
      {conn.data && access === "owner" ? <KeptNotice c={conn.data} onFollowed={() => setFollowed((n) => n + 1)} /> : null}
      {conn.data && access === "owner" ? <OwnerPolicy key={followed} id={id} label={label} /> : null}
      {conn.data && access === "metadata" ? <PersonalMetadata c={conn.data} manager={isManager(me)} /> : null}
      {conn.data && access === "shared" ? (
        <Alert>
          A shared connection follows the workspace's permissions. <Link to="/settings/permissions" className="font-medium underline underline-offset-4">Open What agents may do</Link>
        </Alert>
      ) : null}
    </Page>
  );
}

/** KeptNotice tells the owner of a personal connection what somebody else's loosening of the workspace left with it: what it
 * keeps, with the one button that lets it follow again, and what loosened for it too. The gateway adds to the step-up what
 * following loosens; a notice alone goes without one. */
export function KeptNotice({ c, lang = "en", onFollowed }: { c: Pick<Schemas["Connection"], "id" | "label">; lang?: Lang; onFollowed: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const t = connPageText[lang].kept;
  const words = permText[lang].reached;
  const holders = useHolders();
  const entry = useLoad(() => api.getPersonalPolicy(c.id), [api, c.id]);
  const k = entry.data?.data.kept;
  const follow = useAction(async () => {
    await api.followWorkspacePolicy(c.id, k?.kept.length ? stepUp({ title: t.stepUp(c.label), lines: [{ label: t.stepUpLabel, value: t.stepUpValue }, { label: words.label, value: reachedText(permText[lang], holders, new Map([[c.id, categories]]), false) ?? words.unread }] }) : undefined);
    entry.reload();
    onFollowed();
  });
  if (!k) return null;
  const list = (l: string[]) => (
    <ul className="list-disc pl-5">
      {l.map((r) => (
        <li key={r}>
          <PlainText text={r} max={300} />
        </li>
      ))}
    </ul>
  );
  return (
    <Alert className="flex flex-col items-start gap-2" data-testid="keeps-settings">
      <p className="font-medium">{k.kept.length ? t.title : t.loosenedTitle}</p>
      {k.kept.length ? (
        <>
          <p>{t.body(when(k.since))}</p>
          {list(k.kept)}
        </>
      ) : null}
      {k.loosened.length ? (
        <>
          <p>{t.loosened}</p>
          {list(k.loosened)}
        </>
      ) : null}
      <Button variant="outline" onClick={() => void follow.run()} disabled={follow.busy}>
        {k.kept.length ? t.follow : t.seen}
      </Button>
      <ErrorAlert error={follow.error} />
    </Alert>
  );
}

/** PersonalMetadata is what anyone but its owner sees of a personal connection: whose it is and its state. */
export function PersonalMetadata({ c, manager }: { c: Schemas["Connection"]; manager: boolean }) {
  const { api } = useSession();
  const o = useLoad(async () => (manager && c.owner && !c.owner_name ? api.getUser(c.owner) : undefined), [api, manager, c.owner, c.owner_name]);
  const owner = { display_name: c.owner_name ?? o.data?.display_name };
  return (
    <Card data-testid="personal-metadata">
      <CardHeader>
        <CardTitle>A personal connection</CardTitle>
        <CardDescription>
          It belongs to <PlainText text={owner?.display_name ?? c.owner ?? "another member"} max={64} />. Only they set what agents may do with it. You see its metadata only: whose it is and its state, never
          their settings or anything it returned.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
          <dt className="text-muted-foreground">Owner</dt>
          <dd className="min-w-0">
            <PlainText text={owner?.display_name ?? c.owner ?? "—"} max={64} />
            {c.owner ? (
              <span className="ml-2 text-xs text-muted-foreground">
                <PlainText text={c.owner} mono max={40} />
              </span>
            ) : null}
          </dd>
          <dt className="text-muted-foreground">Service</dt>
          <dd>
            <PlainText text={c.connector} max={64} />
          </dd>
          <dt className="text-muted-foreground">State</dt>
          <dd>
            <Badge variant="outline">{c.status}</Badge>
          </dd>
          {c.health_checked_at ? (
            <>
              <dt className="text-muted-foreground">Last checked</dt>
              <dd title={when(c.health_checked_at)}>{relative(c.health_checked_at)}</dd>
            </>
          ) : null}
        </dl>
        {c.keeps_settings_since ? (
          <p className="mt-3 text-sm text-muted-foreground" data-testid="keeps-settings">
            {connPageText.en.kept.others}
          </p>
        ) : null}
      </CardContent>
    </Card>
  );
}

function OwnerPolicy({ id, label }: { id: string; label: string }) {
  const { api } = useSession();
  const cur = useLoad(() => api.getPersonalPolicy(id), [api, id]);
  if (cur.error) return <ErrorAlert error={cur.error} />;
  if (!cur.data) return <Loading what="your permissions" />;
  return <PolicyForm id={id} label={label} saved={cur.data.data} etag={cur.data.etag} />;
}

function PolicyForm({ id, label, saved, etag }: { id: string; label: string; saved: Policy; etag: string | undefined }) {
  const { api } = useSession();
  const words = useConfirmWords();
  const stepUp = useStepUp();
  const t = permText.en;
  const holders = useHolders();
  const [base, setBase] = useState({ entry: saved, etag });
  const [shortcut, setShortcut] = useState<Shortcut | "">(saved.shortcut ?? "");
  const [done, setDone] = useState(false);
  const next: Shortcut | undefined = shortcut || undefined;
  const name = (s: Shortcut | undefined) => (s ? t.shortcut[s] : "Follow the workspace");
  // The stored entry keeps the shortcut's word, which sets the four permissions alone; how far they reach goes beside it. An
  // entry from before that names the word only: it stays so until its owner opens the rest.
  // What counts is what holds for the connection: the workspace's value where the entry names none, and an admin's cap.
  const now = next && base.entry.shortcut === next ? base.entry.reach : undefined;
  const shut = now && next === "full-access" ? reachFields.filter((f) => now[f] !== fullReach[f]) : [];
  const held = shut.filter((f) => base.entry[f] !== fullReach[f]);
  const capped = shut.filter((f) => base.entry[f] === fullReach[f]);
  const further = now && next !== "full-access" ? reachFields.filter((f) => now[f] !== strictReach[f]) : [];
  const save = useAction(async (rest: boolean) => {
    setDone(false);
    const kept = { marked: base.entry.marked, unknown: base.entry.unknown, tool_definitions: base.entry.tool_definitions, sensitive: base.entry.sensitive };
    const reach = !next ? {} : next === base.entry.shortcut && !rest ? kept : next === "full-access" ? fullReach : strictReach;
    const body: Policy = { ...(next ? { shortcut: next } : {}), ...reach, rules: base.entry.rules ?? [] };
    const signer = () => stepUp({ title: `Change your permissions for ${label}`, lines: [{ label: "What agents may do", value: `${name(base.entry.shortcut)} → ${name(next)}` }, ...(next === "full-access" ? reachFields.map((f) => ({ label: t.reach[f].name, value: t.reachValue[body[f] ?? strictReach[f]] })) : []), { label: t.reached.label, value: reachedText(t, holders, new Map([[id, base.entry.shortcut && next && next !== "full-access" ? changes : categories]]), false) ?? t.reached.unread }] });
    // The shortcuts all let agents read, so between two of them only writes get freer, unless the rest opens too.
    // The gateway decides what widens (against the effective policy); the page's guess only saves a refused try.
    const put = (withStepUp: boolean) => api.putPersonalPolicy(id, body, base.etag, withStepUp ? signer() : undefined);
    const widens = rest || policyWidens(base.entry.shortcut, next);
    const r = await put(widens).catch((e: unknown) => {
      if (!widens && e instanceof ApiError && e.code === "step_up_required") return put(true);
      throw e;
    });
    setBase({ entry: r.data, etag: r.etag ?? r.data.etag });
    setDone(true);
  });
  const rules = base.entry.rules ?? [];
  return (
    <Card>
      <form
        data-testid="personal-policy"
        onSubmit={(e) => {
          e.preventDefault();
          void save.run(false);
        }}
      >
        <CardHeader>
          <CardTitle>Your connection</CardTitle>
          <CardDescription>Only you set what agents may do with it. Letting them do more {words.asks}.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <Field label="What agents may do" htmlFor="pp-shortcut" hint={next ? t.shortcutHint[next] : "The workspace's permission settings decide."}>
            <Select
              id="pp-shortcut"
              value={shortcut}
              onChange={(e) => {
                setDone(false);
                setShortcut(e.target.value as Shortcut | "");
              }}
            >
              <option value="">Follow the workspace</option>
              {presets.map((s) => (
                <option key={s} value={s}>
                  {t.shortcut[s]}
                </option>
              ))}
            </Select>
          </Field>
          {next === "full-access" ? <Alert variant="warning">{t.fullAccess}</Alert> : null}
          {held.length ? (
            <div className="flex flex-wrap items-center justify-between gap-2 text-sm" data-testid="held-back">
              <span className="text-muted-foreground">{t.heldBack(held)}</span>
              <Button type="button" size="sm" variant="outline" onClick={() => void save.run(true)} disabled={save.busy}>
                {t.openRest}
              </Button>
            </div>
          ) : null}
          {capped.length ? <p className="text-sm text-muted-foreground" data-testid="held-back-here">{t.heldBackHere(capped)}</p> : null}
          {next && further.length ? <p className="text-sm text-muted-foreground" data-testid="reaches-further">{t.reachesFurther(t.shortcut[next], further)}</p> : null}
          {base.entry.sensitive_held_by_rule ? <p className="text-sm text-muted-foreground" data-testid="held-by-rule">{t.sensitiveByRule("")}</p> : null}
          <div className="flex flex-col gap-1.5">
            <h3 className="text-sm font-medium">Your rules for this connection</h3>
            {rules.length ? (
              <ul className="flex flex-col gap-1 text-xs">
                {rules.map((r, i) => (
                  <li key={i} className="rounded-md border bg-muted/40 px-2 py-1">
                    <PlainText text={JSON.stringify(r)} mono max={240} />
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-xs text-muted-foreground">None: the choice above decides.</p>
            )}
          </div>
          {save.error ? <Alert variant="destructive">{describe(save.error)}</Alert> : null}
        </CardContent>
        <CardFooter className="flex flex-wrap items-center gap-3">
          <Button type="submit" disabled={save.busy || next === base.entry.shortcut}>
            Save
          </Button>
          {done ? (
            <span role="status" className="text-sm text-muted-foreground">
              Saved.
            </span>
          ) : null}
        </CardFooter>
      </form>
    </Card>
  );
}
