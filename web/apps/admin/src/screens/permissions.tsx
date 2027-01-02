// What agents may do (30 Permission settings, 22 Agent permissions): the four action categories with a shortcut
// picker, the protection against steering, a live account of what a draft changes, and under Advanced each service's
// own settings with its actions by the connectors' labels, who confirms and whether risky requests may be approved in
// a group. Changes are a draft until Save; a draft that loosens anything saves with a passkey step-up bound to the
// exact settings and the version they replace, one that only tightens saves at once.

import type { ApiError, Schemas } from "@kelso/sdk-ts";
import { Alert, Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, cn, Field, PlainText, SegmentedControl, Spinner, Select, StepUpCancelled, Switch, useStepUp } from "@kelso/ui";
import { type ReactNode, useEffect, useId, useMemo, useState } from "react";

import {
  type ActionChange,
  actionChanges,
  applyShortcut,
  categories,
  type Category,
  categoryChanges,
  chatConnectors,
  chipShortcuts,
  defaultShortcut,
  fourOf,
  fullReach,
  heldBack,
  langOf,
  normalise,
  ownCategories,
  ownReach,
  type Perm,
  perms,
  type Preview,
  reachFields,
  reachOf,
  reachValues,
  resetService,
  same,
  setCategory,
  setOverride,
  setReach,
  setReviewer,
  sendAsYouOf,
  setSendAsYou,
  setSteering,
  serviceKey,
  serviceName,
  serviceNames,
  settingChanges,
  setTouch,
  type Settings,
  type Shortcut,
  beyond,
  shortcutOf,
  steeringOf,
  stepUpLines,
  stillStopped,
  text,
  type Text,
} from "../lib/permissions";
import { looserConnections, reachedText, useHolders } from "../lib/reached";
import { Link, useRouter } from "../lib/router";
import { useSession } from "../lib/session";
import { AccessLimits } from "./access-limits";
import { ErrorAlert, Loading, Page, PermissionTabs } from "../lib/ui";
import { useLoad } from "../lib/use-async";

type View = Schemas["PermissionsView"];
type CategoryEntry = Schemas["PermissionCategory"];
type ServicePreview = Schemas["PermissionServicePreview"];
type Action = Schemas["PermissionAction"];

const permOptions = (t: Text, short: boolean) => perms.map((p) => ({ value: p, label: short ? t.permShort[p] : t.perm[p], description: t.permMeans[p] }));

/** usePreview asks the gateway what settings would do, a moment after they stop changing; the previous answer stays
 * until the next arrives. */
function usePreview(settings: Settings | undefined, lang: string): { data: Preview | undefined; error: unknown; pending: boolean } {
  const { api } = useSession();
  const key = settings ? JSON.stringify(settings) : "";
  const [state, setState] = useState<{ key: string; data: Preview | undefined; error: unknown }>({ key: "", data: undefined, error: undefined });
  useEffect(() => {
    if (!key) return;
    const ctl = new AbortController();
    const id = setTimeout(() => {
      api.previewPermissions(JSON.parse(key) as Settings, lang, ctl.signal).then(
        (data) => setState({ key, data, error: undefined }),
        (error: unknown) => {
          if (!ctl.signal.aborted) setState((s) => ({ key, data: s.data, error }));
        },
      );
    }, 200);
    return () => {
      clearTimeout(id);
      ctl.abort();
    };
  }, [api, key, lang]);
  return { data: state.data, error: state.error, pending: state.key !== key };
}

export function Permissions() {
  const { api, me } = useSession();
  const { loc } = useRouter();
  const lang = useMemo(() => langOf(navigator.languages?.length ? navigator.languages : [navigator.language]), []);
  const t = text[lang];
  const mayEdit = me?.scopes.includes("admin:policy") ?? false;
  const stepUp = useStepUp();

  const [loaded, setLoaded] = useState<{ view: View; etag: string } | undefined>();
  const [loadError, setLoadError] = useState<unknown>();
  const [draft, setDraft] = useState<Settings | undefined>();
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<unknown>();
  const [saved, setSaved] = useState<number | undefined>();

  useEffect(() => {
    let live = true;
    api.getPermissions(lang).then(
      (r) => {
        if (!live) return;
        setLoaded({ view: r.data, etag: r.etag ?? "" });
        setDraft(normalise(r.data.settings));
      },
      (e: unknown) => live && setLoadError(e),
    );
    return () => {
      live = false;
    };
  }, [api, lang]);

  const base = loaded ? normalise(loaded.view.settings) : undefined;
  const before = usePreview(base, lang);
  const after = usePreview(draft, lang);
  const dirty = !!draft && !!base && !same(draft, base);
  const holders = useHolders();
  const seesBrokers = me?.scopes.includes("admin:brokers") ?? false;
  const brokers = useLoad(async () => (seesBrokers ? (await api.listBrokers()).items : undefined), [api, seesBrokers]);
  const still = stillStopped(t, brokers.data);

  if (loadError && !loaded) return <Page title={t.title}><ErrorAlert error={loadError} /></Page>;
  if (!loaded || !draft || !base) return <Loading what={t.loading} lang={lang} />;
  const { view, etag } = loaded;
  // Version 0: no policy yet (a fresh install). The view shows the defaults; what is saved here is the first version,
  // which every connection added later starts from.
  const noPolicy = view.version === 0;
  const canEdit = mayEdit;
  const addConnection = me?.scopes.some((s) => s === "admin:connections" || s === "admin:personal_connections") ? (
    <Link to="/connections/new" className="font-medium text-foreground underline underline-offset-4">
      {t.addConnection}
    </Link>
  ) : null;

  const prev = after.data ?? before.data;
  const names: Record<string, string> = Object.fromEntries((prev?.categories ?? []).map((c) => [c.category, c.name]));
  const changes = dirty && before.data && after.data && !after.pending ? actionChanges(before.data, after.data) : [];
  const reached = reachedText(t, holders, looserConnections(base, draft, (prev?.services ?? view.services).map(serviceKey)), true);
  const edit = (f: (s: Settings) => Settings) => {
    setSaved(undefined);
    setSaveError(undefined);
    setDraft((d) => (d ? f(d) : d));
  };

  const save = async () => {
    // Both previews must be current, so the account of what changes the step-up shows is complete.
    if (!after.data || after.pending || before.pending) return;
    setSaving(true);
    setSaveError(undefined);
    const body = normalise(draft);
    const signer = () => stepUp({ title: t.stepUpTitle, words: t.stepUp, locale: lang, lines: [...stepUpLines(t, names, base, body, changes, after.data!.summary, serviceNames(after.data), still), ...(after.data!.keeps_settings?.length ? [{ label: t.keepsLabel, value: t.keeps(after.data!.keeps_settings) }] : []), { label: t.reached.label, value: reached ?? t.reached.unread }] });
    try {
      let r;
      try {
        r = await api.putPermissions(body, etag, lang, after.data.widening ? signer() : undefined);
      } catch (e) {
        // The preview was of another version, or the gateway counts the change as a loosening the preview didn't.
        if ((e as ApiError).code !== "step_up_required" || after.data.widening) throw e;
        r = await api.putPermissions(body, etag, lang, signer());
      }
      setSaved(r.data.version);
      setLoaded({ view: r.data, etag: r.etag ?? "" });
      setDraft(normalise(r.data.settings));
    } catch (e) {
      if (!(e instanceof StepUpCancelled)) setSaveError(e);
    } finally {
      setSaving(false);
    }
  };

  const four = fourOf(draft);
  const current = shortcutOf(four, draft.confirm_by, sendAsYouOf(draft), reachOf(draft));
  const ownServices = (after.data ?? before.data)?.services.filter((s) => s.own).length ?? view.services.filter((s) => s.own).length;
  const shown = serviceNames(view);
  const byRule = view.services.filter((s) => s.sensitive_held_by_rule).map((s) => shown[serviceKey(s)] ?? s.connection);
  const steeringDiffers = view.services.some((s) => steeringOf(draft, serviceKey(s)) !== steeringOf(draft));
  const focus = loc.query.get("connection") ?? undefined;

  return (
    <Page title={t.title} description={t.intro} actions={<PermissionTabs current="settings" labels={[t.title, t.rulesTab]} />}>
      {noPolicy ? (
        <Alert data-testid="permissions-no-policy">
          {t.noPolicy} {addConnection}
        </Alert>
      ) : null}
      {!canEdit ? <Alert>{t.readOnly}</Alert> : null}

      {/* The summary sentence, live. On a phone, where the header scrolls away, it sticks to the top while the rows scroll, but not
          over what comes after them, which it says nothing about. */}
      <div className="flex flex-col gap-4">
      <div className="sticky top-0 z-30 -mx-3 bg-background/95 px-3 py-2 backdrop-blur supports-[backdrop-filter]:bg-background/80 sm:static sm:mx-0 sm:bg-transparent sm:p-0 sm:backdrop-blur-none">
        <p aria-live="polite" data-testid="permissions-summary" className="rounded-lg border bg-muted/40 px-4 py-3 text-sm leading-relaxed">
          {prev ? prev.summary : <Spinner label={t.previewing} />}
        </p>
      </div>

      <section aria-labelledby="perm-shortcuts" className="flex flex-col gap-2">
        <div className="flex flex-wrap items-baseline gap-2">
          <h2 id="perm-shortcuts" className="text-sm font-medium">
            {t.shortcuts}
          </h2>
          {current === "custom" ? <Badge variant="outline">{t.custom}</Badge> : null}
        </div>
        <ShortcutPicker t={t} value={current} onChange={(sc) => edit((s) => applyShortcut(s, sc))} disabled={!canEdit} labelledBy="perm-shortcuts" />
        {current === "full-access" ? (
          <Alert variant="warning" data-testid="full-access-warning">
            <p>{t.fullAccess}</p>
            <p className="mt-2">{still}</p>
          </Alert>
        ) : null}
        <HeldBack t={t} draft={draft} edit={edit} disabled={!canEdit} />
        {byRule.length ? (
          <p className="text-sm text-muted-foreground" data-testid="held-by-rule">
            {t.sensitiveByRule(byRule.join(", "))}
          </p>
        ) : null}
      </section>

      <Card>
        <CardHeader>
          <CardTitle>
            <h2>{t.categoriesTitle}</h2>
          </CardTitle>
          <CardDescription>{t.categoriesHint}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col divide-y">
          {categories.map((c) => {
            const entry = prev?.categories.find((x) => x.category === c);
            return <CategoryRow key={c} t={t} category={c} entry={entry} value={four[c]} onChange={(p) => edit((s) => setCategory(s, c, p))} disabled={!canEdit} />;
          })}
          {/* "Send as you" (30 Send as you): with outward, the stricter decides a message sent from a
              person's own chat account. */}
          <CategoryRow
            t={t}
            category="send_as_you"
            entry={prev?.send_as_you ?? { category: "send_as_you", name: t.sendAsYou, description: t.sendAsYouHint, permission: sendAsYouOf(draft) }}
            value={sendAsYouOf(draft)}
            onChange={(p) => edit((s) => setSendAsYou(s, p))}
            disabled={!canEdit}
          />
          <NotReached t={t} services={ownCategories(draft)} names={serviceNames(prev)} />
          {view.rules.length ? (
            <p className="pt-3 text-sm text-muted-foreground">
              {t.rulesNote(view.rules.length)}{" "}
              <Link to="/policy" className="font-medium text-foreground underline underline-offset-4">
                {t.viewRules}
              </Link>
            </p>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardContent className="flex flex-col gap-3 pt-4 sm:pt-6">
          <div className="flex items-start justify-between gap-4">
            <div className="flex min-w-0 flex-col gap-1">
              <h2 id="perm-steering" className="font-medium leading-snug">
                {t.steering}
              </h2>
              <p id="perm-steering-hint" className="text-sm text-muted-foreground">
                {t.steeringHint}
              </p>
            </div>
            <Switch checked={steeringOf(draft) === "ask"} onChange={(on) => edit((s) => setSteering(s, on ? "ask" : "off"))} labelledBy="perm-steering" describedBy="perm-steering-hint" disabled={!canEdit} />
          </div>
          {steeringDiffers ? <p className="text-sm text-muted-foreground">{t.steeringPerService}</p> : null}
        </CardContent>
      </Card>

      {dirty ? <WhatChanges t={t} names={names} services={serviceNames(prev)} before={base} after={draft} changes={changes} pending={after.pending || before.pending} widening={after.data?.widening} keeps={after.data?.keeps_settings ?? []} connected={view.services.length > 0} reached={reached} /> : null}

      <details className="group rounded-xl border bg-card" open={focus !== undefined || undefined}>
        <summary className="flex min-h-12 cursor-pointer list-none flex-wrap items-center justify-between gap-x-3 gap-y-1 rounded-xl px-4 py-3 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring [&::-webkit-details-marker]:hidden">
          <span className="flex items-center gap-2 font-medium">
            <span aria-hidden="true" className="transition-transform group-open:rotate-90">
              ›
            </span>
            {t.advanced}
            <span className="hidden text-sm font-normal text-muted-foreground sm:inline">· {t.advancedHint}</span>
          </span>
          <span className="text-sm text-muted-foreground">{t.differ(ownServices)}</span>
        </summary>
        <div className="flex flex-col gap-6 border-t px-4 py-4">
          <Services t={t} draft={draft} preview={prev} focus={focus} edit={edit} disabled={!canEdit} />
          <ReachSettings t={t} draft={draft} names={serviceNames(prev)} edit={edit} disabled={!canEdit} />
          <Confirmers t={t} draft={draft} edit={edit} disabled={!canEdit} />
        </div>
      </details>

      </div>

      {/* Saved apart from the settings above: it is no part of the policy. */}
      {mayEdit ? <AccessLimits lang={lang} /> : null}

      <section aria-labelledby="perm-always" className="rounded-xl border border-dashed p-4">
        <h2 id="perm-always" className="font-medium">
          {t.alwaysYours}
        </h2>
        <p className="mt-1 text-sm text-muted-foreground">{t.alwaysYoursText}</p>
      </section>

      {/* While nobody has chosen, the defaults can be saved as they are: from then on they are the workspace's choice. */}
      {canEdit && (dirty || noPolicy || saved !== undefined) ? (
        <div className="sticky bottom-0 z-30 -mx-3 border-t bg-background/95 px-3 py-3 backdrop-blur supports-[backdrop-filter]:bg-background/80 sm:-mx-6 sm:px-6" data-testid="save-bar">
          {/* Here and not below: at the end of a long page somebody who chose at the top wouldn't see why nothing was saved. */}
          {saveError ? (
            <div className="mb-2">
              <ErrorAlert error={saveError} />
            </div>
          ) : null}
          {saved !== undefined && !dirty ? (
            <p role="status" className="text-sm">
              {t.saved(saved)} {view.services.length === 0 ? addConnection : null}
            </p>
          ) : (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-sm">
                <span className="font-medium">{dirty ? t.unsaved : t.notChosen}</span>
                {changes.length ? (
                  <>
                    {" · "}
                    <a href="#perm-changes" className="text-muted-foreground underline underline-offset-4 hover:text-foreground">
                      {t.actionsChange(changes.length)}
                    </a>
                  </>
                ) : null}
              </span>
              <div className="flex grow justify-end gap-2 sm:grow-0">
                {dirty ? (
                  <Button variant="outline" onClick={() => edit(() => base)} disabled={saving}>
                    {t.discard}
                  </Button>
                ) : null}
                <Button onClick={() => void save()} disabled={saving || after.pending || before.pending || !after.data} className="grow sm:grow-0">
                  {saving ? t.saving : after.data?.widening ? t.saveWithPasskey : dirty ? t.save : t.keepDefaults}
                </Button>
              </div>
            </div>
          )}
        </div>
      ) : null}
      {after.error && !after.pending ? <ErrorAlert error={after.error} /> : null}
    </Page>
  );
}

function ShortcutPicker({ t, value, onChange, disabled, labelledBy, withReviewer, inherit }: { t: Text; value: Shortcut | "custom" | "inherit"; onChange: (s: Shortcut) => void; disabled: boolean; labelledBy: string; withReviewer?: boolean; inherit?: () => void }) {
  const list: Shortcut[] = withReviewer ? [...chipShortcuts.slice(0, 3), "reviewer-assisted", "full-access"] : [...chipShortcuts];
  return (
    // Disabled (read-only), the chips take no focus: the row itself does, so a keyboard can still scroll it on a phone.
    <div role="radiogroup" aria-labelledby={labelledBy} tabIndex={disabled ? 0 : undefined} className="-mx-1 flex gap-2 overflow-x-auto px-1 py-1 focus-visible:outline-2 focus-visible:outline-ring sm:flex-wrap sm:overflow-visible">
      {inherit ? <Chip checked={value === "inherit"} onClick={inherit} disabled={disabled} label={t.asWorkspace} /> : null}
      {list.map((sc) => (
        <Chip key={sc} checked={value === sc} onClick={() => onChange(sc)} disabled={disabled} label={t.shortcut[sc]} hint={t.shortcutHint[sc]} tag={sc === defaultShortcut ? t.default : undefined} warn={sc === "full-access"} />
      ))}
    </div>
  );
}

function Chip({ checked, onClick, disabled, label, hint, tag, warn }: { checked: boolean; onClick: () => void; disabled: boolean; label: string; hint?: string; tag?: string; warn?: boolean }) {
  return (
    <button
      type="button"
      role="radio"
      aria-checked={checked}
      title={hint}
      disabled={disabled}
      onClick={onClick}
      className={cn(
        "inline-flex min-h-9 shrink-0 items-center gap-1.5 rounded-full border px-3.5 text-sm font-medium whitespace-nowrap transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:cursor-not-allowed disabled:opacity-60",
        checked ? "border-primary bg-primary text-primary-foreground" : "border-input bg-background hover:bg-accent",
        warn && !checked && "border-dashed",
      )}
    >
      {checked ? (
        <svg aria-hidden="true" viewBox="0 0 16 16" className="size-3.5">
          <path d="M3 8.5l3 3 7-7" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      ) : null}
      {label}
      {tag ? <span className={cn("text-xs font-normal", checked ? "text-primary-foreground/80" : "text-muted-foreground")}>· {tag}</span> : null}
    </button>
  );
}

function CategoryRow({ t, category, entry, value, onChange, disabled }: { t: Text; category: Category | "send_as_you"; entry: CategoryEntry | undefined; value: Perm; onChange: (p: Perm) => void; disabled: boolean }) {
  const id = useId();
  return (
    <div className="flex flex-col gap-2 py-4 first:pt-0 sm:flex-row sm:items-start sm:justify-between sm:gap-6" data-category={category}>
      <div className="flex min-w-0 flex-1 flex-col gap-0.5">
        <h3 id={`${id}-name`} className="font-medium">
          {entry?.name ?? category}
        </h3>
        <p id={`${id}-desc`} className="text-sm text-muted-foreground">
          {entry?.description}
        </p>
      </div>
      <div className="flex flex-col gap-1 sm:min-w-80 sm:shrink-0 sm:items-end">
        <div className="hidden sm:block">
          <SegmentedControl labelledBy={`${id}-name`} describedBy={`${id}-means`} value={value} options={permOptions(t, false)} onChange={onChange} disabled={disabled} />
        </div>
        <div className="sm:hidden">
          <SegmentedControl labelledBy={`${id}-name`} describedBy={`${id}-means`} value={value} options={permOptions(t, true)} onChange={onChange} disabled={disabled} full />
        </div>
        <p id={`${id}-means`} className={cn("text-xs text-muted-foreground sm:max-w-80 sm:text-right", category === "high_risk" && value === "allow" && "font-medium text-foreground")}>
          {t.permMeans[value]}
          {category === "high_risk" && value === "allow" ? ` ${t.riskyAllowed}` : ""}
        </p>
      </div>
    </div>
  );
}

function WhatChanges({ t, names, services, before, after, changes, pending, widening, keeps, connected, reached }: { t: Text; names: Record<string, string>; services: Record<string, string>; before: Settings; after: Settings; changes: ActionChange[]; pending: boolean; widening: boolean | undefined; keeps: string[]; connected: boolean; reached: string | undefined }) {
  const cats = categoryChanges(before, after, services);
  const others = settingChanges(t, before, after, services);
  const [expanded, setExpanded] = useState(false);
  const few = 8;
  const groups = [...perms.map((p) => ({ title: t.becomes[p], tone: p, items: changes.filter((c) => c.to === p) })), { title: t.needsRule, tone: "rule" as const, items: changes.filter((c) => c.to === undefined) }].filter((g) => g.items.length);
  return (
    <section aria-labelledby="perm-changes" aria-live="polite" className="flex flex-col gap-3 rounded-xl border border-primary/40 bg-primary/5 p-4" data-testid="what-changes">
      <h2 id="perm-changes" className="font-medium">
        {t.whatChanges}
      </h2>
      {cats.length ? (
        <ul className="flex flex-col gap-1 text-sm">
          {cats.map((c, i) => (
            <li key={i}>
              <span className="font-medium">{c.service ? `${c.service} · ` : ""}{names[c.category] ?? c.category}:</span> {t.perm[c.from]} → <span className="font-medium">{t.perm[c.to]}</span>
            </li>
          ))}
        </ul>
      ) : null}
      {others.length ? (
        <ul className="flex flex-col gap-1 text-sm">
          {others.map((x) => (
            <li key={x.label} className={cn(x.loosens && "text-amber-700 dark:text-amber-300")}>
              <span className="font-medium">{x.label}:</span> {x.value}
            </li>
          ))}
        </ul>
      ) : null}
      {pending ? (
        <Spinner label={t.previewing} />
      ) : groups.length ? (
        <div className="flex flex-col gap-3">
          {groups.map((g) => (
            <div key={g.title} className="flex flex-col gap-1">
              <h3 className={cn("text-sm font-medium", g.tone === "allow" && "text-amber-700 dark:text-amber-300")}>{g.title}:</h3>
              <ul className="flex flex-wrap gap-1.5">
                {(expanded ? g.items : g.items.slice(0, few)).map((c) => (
                  <li key={`${c.service}/${c.label}/${c.ops[0]}`}>
                    <Badge variant="outline" className="font-normal whitespace-normal">
                      {c.label} <span className="ms-1 text-muted-foreground">· {c.service}</span>
                    </Badge>
                  </li>
                ))}
                {!expanded && g.items.length > few ? (
                  <li>
                    <button type="button" onClick={() => setExpanded(true)} className="min-h-6 rounded-md px-1 text-xs font-medium underline underline-offset-4 focus-visible:outline-2 focus-visible:outline-ring">
                      {t.more(g.items.length - few)}
                    </button>
                  </li>
                ) : null}
              </ul>
            </div>
          ))}
        </div>
      ) : (
        <p className="text-sm text-muted-foreground">{connected ? t.nothingChanges : t.nothingYet}</p>
      )}
      {widening !== undefined && !pending ? <p className="text-sm font-medium">{widening ? t.loosens : t.tightens}</p> : null}
      {widening && !pending && reached ? (
        <p className="text-sm" data-testid="reached">
          <span className="font-medium">{t.reached.label}:</span> <PlainText escaped={reached} max={1000} />
        </p>
      ) : null}
      {keeps.length && !pending ? (
        <p className="text-sm" data-testid="keeps-settings">
          <PlainText text={t.keeps(keeps)} max={1000} />
        </p>
      ) : null}
    </section>
  );
}

function Services({ t, draft, preview, focus, edit, disabled }: { t: Text; draft: Settings; preview: Preview | undefined; focus: string | undefined; edit: (f: (s: Settings) => Settings) => void; disabled: boolean }) {
  const services = preview?.services ?? [];
  return (
    <section aria-labelledby="perm-services" className="flex flex-col gap-3">
      <div className="flex flex-col gap-1">
        <h3 id="perm-services" className="font-medium">
          {t.perService}
        </h3>
        <p className="text-sm text-muted-foreground">{t.perServiceHint}</p>
      </div>
      {services.length === 0 ? <p className="text-sm text-muted-foreground">{t.noServices}</p> : null}
      <div className="flex flex-col gap-2">
        {services.map((s) => (
          <ServiceBlock key={serviceKey(s)} t={t} service={s} draft={draft} open={focus === serviceKey(s) || focus === s.connection} edit={edit} disabled={disabled} />
        ))}
      </div>
    </section>
  );
}

function ServiceBlock({ t, service, draft, open, edit, disabled }: { t: Text; service: ServicePreview; draft: Settings; open: boolean; edit: (f: (s: Settings) => Settings) => void; disabled: boolean }) {
  const label = serviceKey(service);
  const name = serviceName(service);
  const id = useId();
  const own = draft.services?.[label];
  const four = fourOf(draft, label);
  const ws = fourOf(draft);
  const differs = categories.filter((c) => own?.[c] !== undefined && own[c] !== ws[c]);
  const count = service.categories.reduce((n, c) => n + (c.actions?.length ?? 0), 0);
  const sc: Shortcut | "custom" | "inherit" = !own || categories.every((c) => own[c] === undefined) ? "inherit" : shortcutOf(four, own.confirm_by ?? draft.confirm_by, sendAsYouOf(draft, label), reachOf(draft, label));
  const follow = reachOf(draft, label).marked === "follow";
  const explicit = follow ? [] : service.categories.flatMap((c) => (c.actions ?? []).filter((a) => a.explicit));
  return (
    <details className="group/svc rounded-lg border" open={open || undefined} data-service={service.connection}>
      <summary className="flex min-h-11 cursor-pointer list-none flex-wrap items-center justify-between gap-x-3 gap-y-1 rounded-lg px-3 py-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring [&::-webkit-details-marker]:hidden">
        <span className="flex min-w-0 items-center gap-2">
          <span aria-hidden="true" className="transition-transform group-open/svc:rotate-90">
            ›
          </span>
          <span className="font-medium [overflow-wrap:anywhere]">{name}</span>
        </span>
        <span className="flex flex-wrap gap-1.5 text-xs">
          {differs.length ? differs.map((c) => <Badge key={c} variant="secondary">{`${service.categories.find((x) => x.category === c)?.name ?? c}: ${t.perm[four[c]]}`}</Badge>) : <span className="text-muted-foreground">{sc === "inherit" ? t.asWorkspace : t.own}</span>}
          <span className="text-muted-foreground">· {t.actions(count)}</span>
        </span>
      </summary>
      <div className="flex flex-col gap-4 border-t px-3 py-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span id={`${id}-sc`} className="sr-only">
            {t.shortcuts} · {name}
          </span>
          <ShortcutPicker t={t} value={sc} onChange={(x) => edit((s) => applyShortcut(s, x, label))} inherit={() => edit((s) => resetService(s, label))} disabled={disabled} labelledBy={`${id}-sc`} withReviewer />
        </div>
        {own ? <HeldBack t={t} draft={draft} label={label} edit={edit} disabled={disabled} /> : null}
        {service.categories.map((c) => (
          <ServiceCategory key={c.category} t={t} label={label} entry={follow ? { ...c, actions: c.actions?.map((a) => ({ ...a, explicit: false })) } : c} own={own?.[c.category as Category]} wsValue={ws[c.category as Category]} edit={edit} disabled={disabled} />
        ))}
        {explicit.length ? (
          <div className="flex flex-col gap-1">
            <h4 className="text-sm font-medium">{t.explicit}</h4>
            <ul className="flex flex-col divide-y">
              {explicit.map((a) => (
                <ActionRow key={a.ops.join(",")} t={t} label={label} action={a} catName="" edit={edit} disabled={disabled} />
              ))}
            </ul>
          </div>
        ) : null}
        {service.connector && chatConnectors.includes(service.connector) ? (
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between" data-testid="service-send-as-you">
            <span id={`${id}-asyou`} className="text-sm font-medium">
              {t.sendAsYou}
            </span>
            <SegmentedControl
              labelledBy={`${id}-asyou`}
              size="sm"
              value={draft.services?.[label]?.send_as_you ?? "inherit"}
              options={[{ value: "inherit", label: t.sendAsYouAsWorkspace(t.perm[sendAsYouOf(draft)]) }, ...perms.map((p) => ({ value: p, label: t.permShort[p] }))]}
              onChange={(v) => edit((s) => setSendAsYou(s, v === "inherit" ? undefined : v, label))}
              disabled={disabled}
            />
          </div>
        ) : null}
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <span id={`${id}-steer`} className="text-sm font-medium">
            {t.steeringService}
          </span>
          <SegmentedControl
            labelledBy={`${id}-steer`}
            size="sm"
            value={draft.services?.[label]?.steering ?? "inherit"}
            options={[
              { value: "inherit", label: t.steeringAsWorkspace(steeringOf(draft) === "ask" ? t.ask : t.off) },
              { value: "off", label: t.off },
              { value: "ask", label: t.ask },
            ]}
            onChange={(v) => edit((s) => setSteering(s, v === "inherit" ? undefined : v, label))}
            disabled={disabled}
          />
        </div>
        <ReachSettings t={t} draft={draft} label={label} edit={edit} disabled={disabled} />
      </div>
    </details>
  );
}

function ServiceCategory({ t, label, entry, own, wsValue, edit, disabled }: { t: Text; label: string; entry: CategoryEntry; own: Perm | undefined; wsValue: Perm; edit: (f: (s: Settings) => Settings) => void; disabled: boolean }) {
  const id = useId();
  const c = entry.category as Category;
  const actions = (entry.actions ?? []).filter((a) => !a.explicit);
  return (
    <div className="flex flex-col gap-1.5" data-category={c}>
      <div className="flex flex-col gap-1.5 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex flex-wrap items-baseline gap-x-2">
          <h4 id={`${id}-n`} className="text-sm font-medium">
            {entry.name}
          </h4>
          <span className="text-xs text-muted-foreground">{own === undefined ? `${t.asWorkspace}: ${t.perm[wsValue]}` : t.own}</span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {own !== undefined ? (
            <Button size="sm" variant="ghost" onClick={() => edit((s) => setCategory(s, c, undefined, label))} disabled={disabled}>
              {t.asWorkspace}
            </Button>
          ) : null}
          <SegmentedControl labelledBy={`${id}-n`} size="sm" value={entry.permission} options={permOptions(t, true)} onChange={(p) => edit((s) => setCategory(s, c, p, label))} disabled={disabled} />
        </div>
      </div>
      {actions.length ? (
        <ul className="ms-1 flex flex-col divide-y border-s ps-3">
          {actions.map((a) => (
            <ActionRow key={a.ops.join(",")} t={t} label={label} action={a} catName={entry.name} edit={edit} disabled={disabled} />
          ))}
        </ul>
      ) : null}
    </div>
  );
}

function ActionRow({ t, label, action, catName, edit, disabled }: { t: Text; label: string; action: Action; catName: string; edit: (f: (s: Settings) => Settings) => void; disabled: boolean }) {
  const id = useId();
  const [setting, setSetting] = useState(false);
  const override = action.decided_by === "override";
  const showControl = override || setting || (action.explicit && action.permission !== undefined);
  let state: ReactNode;
  if (action.changed_since_set) state = <span className="text-amber-700 dark:text-amber-300">{t.changedSince}</span>;
  else if (action.explicit && action.permission === undefined) state = t.notSet;
  else if (action.decided_by === "rules") state = t.ruleDecides;
  else if (!override) state = t.asCategory(catName, action.permission ? t.perm[action.permission] : "—");
  const follows = action.effective && action.decided_as?.length ? t.follows(action.decided_as, t.perm[action.effective]) : undefined;
  return (
    <li className={cn("flex gap-1.5 py-2 sm:flex-row sm:items-center sm:justify-between sm:gap-4", showControl || action.explicit ? "flex-col" : "flex-row items-start justify-between gap-3")} data-action={action.label}>
      <div className="flex min-w-0 flex-col">
        <span id={`${id}-l`} className="text-sm [overflow-wrap:anywhere]" title={action.description}>
          {action.label}
        </span>
        {action.description ? (
          <span id={`${id}-d`} className="text-xs text-muted-foreground">
            {action.description}
          </span>
        ) : null}
        {state ? <span className="text-xs text-muted-foreground">{state}</span> : null}
        {follows ? <span className="text-xs text-muted-foreground [overflow-wrap:anywhere]">{follows}</span> : null}
      </div>
      <div className="flex flex-wrap items-center gap-2 sm:shrink-0">
        {showControl || action.explicit ? (
          <>
            {override ? (
              <Button size="sm" variant="ghost" onClick={() => edit((s) => setOverride(s, label, action.ops, undefined))} disabled={disabled}>
                {t.useCategory}
              </Button>
            ) : null}
            <SegmentedControl
              labelledBy={`${id}-l`}
              describedBy={action.description ? `${id}-d` : undefined}
              size="sm"
              value={override ? action.permission : undefined}
              options={permOptions(t, true)}
              onChange={(p) => {
                setSetting(false);
                edit((s) => setOverride(s, label, action.ops, p));
              }}
              disabled={disabled}
            />
          </>
        ) : (
          <Button size="sm" variant="outline" onClick={() => setSetting(true)} disabled={disabled} aria-describedby={`${id}-l`}>
            {t.set}
          </Button>
        )}
      </div>
    </li>
  );
}

type Edit = { t: Text; draft: Settings; label?: string; names?: Record<string, string>; edit: (f: (s: Settings) => Settings) => void; disabled: boolean };

/** HeldBack names what settings that allow all four categories still keep shut, with one button that opens it, or what
 * settings with the categories of another shortcut let through beyond it. */
function HeldBack({ t, draft, label, edit, disabled }: Edit) {
  const further = beyond(draft, label);
  if (further) return <p className="text-sm text-muted-foreground" data-testid="reaches-further">{t.reachesFurther(t.shortcut[further.shortcut], further.fields)}</p>;
  const held = heldBack(draft, label);
  if (!held.length) return null;
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 text-sm" data-testid="held-back">
      <span className="text-muted-foreground">{t.heldBack(held)}</span>
      <Button size="sm" variant="outline" onClick={() => edit((s) => setReach(s, fullReach, label))} disabled={disabled}>
        {t.openRest}
      </Button>
    </div>
  );
}

/** ReachSettings are the four settings for how far an allowed category reaches, for the workspace or one service. */
function ReachSettings({ t, draft, label, names = {}, edit, disabled }: Edit) {
  const id = useId();
  const ws = reachOf(draft);
  const own = label ? draft.services?.[label] : undefined;
  return (
    <section aria-labelledby={`${id}-reach`} className="flex flex-col gap-3" data-testid="reach">
      <div className="flex flex-col gap-0.5">
        <h3 id={`${id}-reach`} className={label ? "text-sm font-medium" : "font-medium"}>
          {t.reachTitle}
        </h3>
        {label ? null : <p className="text-sm text-muted-foreground">{t.reachHint}</p>}
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        {reachFields.map((f) => (
          <Field key={f} label={t.reach[f].name} htmlFor={`${id}-${f}`} hint={label ? undefined : t.reach[f].hint}>
            <Select id={`${id}-${f}`} value={label ? (own?.[f] ?? "") : ws[f]} onChange={(e) => edit((s) => setReach(s, { [f]: e.target.value || undefined }, label))} disabled={disabled}>
              {label ? <option value="">{t.steeringAsWorkspace(t.reachValue[ws[f]])}</option> : null}
              {reachValues[f].map((v) => (
                <option key={v} value={v}>
                  {t.reachValue[v]}
                </option>
              ))}
            </Select>
          </Field>
        ))}
      </div>
      {label ? null : <NotReached t={t} services={ownReach(draft)} names={names} />}
    </section>
  );
}

/** NotReached names the services that keep their own values when the workspace's above it change: a tightening doesn't
 * close them either. */
function NotReached({ t, services, names }: { t: Text; services: string[]; names: Record<string, string> }) {
  if (!services.length) return null;
  const labels = services.map((s) => names[s] ?? s).sort();
  return <p className="pt-3 text-sm text-muted-foreground [overflow-wrap:anywhere]" data-testid="not-reached">{t.notReached(labels)}</p>;
}

function Confirmers({ t, draft, edit, disabled }: { t: Text; draft: Settings; edit: (f: (s: Settings) => Settings) => void; disabled: boolean }) {
  const reviewer = !!draft.confirm_by?.write?.includes("reviewer");
  return (
    <section className="flex flex-col gap-4">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex flex-col gap-0.5">
          <h3 id="perm-confirm" className="font-medium">
            {t.whoConfirms}
          </h3>
          <p className="text-sm text-muted-foreground">{t.whoConfirmsHint}</p>
        </div>
        <SegmentedControl className="self-start sm:shrink-0 sm:self-auto" labelledBy="perm-confirm" value={reviewer ? "reviewer" : "me"} options={[{ value: "me", label: t.onlyMe }, { value: "reviewer", label: t.meOrReviewer }]} onChange={(v) => edit((s) => setReviewer(s, v === "reviewer"))} disabled={disabled} />
      </div>
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex flex-col gap-0.5">
          <h3 id="perm-touch" className="font-medium">
            {t.touch}
          </h3>
          <p className="text-sm text-muted-foreground">{t.touchHint}</p>
        </div>
        <SegmentedControl className="self-start sm:shrink-0 sm:self-auto" labelledBy="perm-touch" value={draft.high_risk_touch ?? "each"} options={[{ value: "each", label: t.touchEach }, { value: "group", label: t.touchGroup }]} onChange={(v) => edit((s) => setTouch(s, v))} disabled={disabled} />
      </div>
    </section>
  );
}
