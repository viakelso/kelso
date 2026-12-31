// Apps (ADR-0031 registered app clients; 22 Screens; 23 Taint). Two parts:
//   - every user's connected apps: what each may do, on which connections and by which grant rules, each of which
//     the user adds (a passkey) or takes away without a new consent (27), with revoke, which ends the app's
//     tokens for the user, deletes its watches and its subscriptions with their queued events;
//   - the admin's registrations: register an app (always with a passkey step-up), change it (a step-up exactly when
//     the change widens it, as the gateway decides: automated to interactive, a lower agent taint floor, more scopes,
//     grants or redirect URIs, new keys, re-enabling), and disable it.
// automation has no default and is explained where it is chosen; granting agents:mint asks for the agent taint
// floor and says what it does, so it is never left at none without a decision.

import { Alert, Badge, Button, Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle, Code, Dialog, Field, Input, PlainText, Select, Textarea, useStepUp } from "@kelso/ui";
import { ApiError, type Schemas } from "@kelso/sdk-ts";
import { type ReactNode, useId, useMemo, useState } from "react";

import { accessEndText, soonFirst } from "../lib/access-end-i18n";
import { serviceName } from "../lib/actions";
import { type AppsText, appsText } from "../lib/apps-i18n";
import { pageLang } from "../lib/connstate";
import type { Lang } from "../lib/permissions";
import { Link, p, useRouter } from "../lib/router";
import { scopeIn, scopeTitleIn } from "../lib/scopes";
import { useSession } from "../lib/session";
import { subscriptionsText } from "../lib/subscriptions-i18n";
import { BackLink, Empty, ErrorAlert, Loading, newKey, Page, PageLang, relative, when } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { watchesText } from "../lib/watches-i18n";
import { AccessEnd } from "./access-end";
import { SubscriptionList } from "./subscriptions";
import { WatchList } from "./watches";

type App = Schemas["App"];
type Grant = Schemas["AppGrant"];
type Automation = Schemas["AppAutomation"];
type Taint = Schemas["Taint"];

/** The scopes an app may hold (ADR-0031 §4); never http:raw or graphql:raw. */
export const appScopes = ["catalog:read", "ops:read", "ops:write", "approvals:read", "approvals:wait", "events:read", "events:watch", "agents:mint"] as const;

/** The grants an app may use. The device flow isn't open to apps yet, so it isn't offered. */
export const appGrants = ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:token-exchange"] as const satisfies readonly Grant[];

const taintRank: Record<Taint, number> = { none: 0, base: 1, high: 2 };

/** The registration form as the admin fills it. Empty strings are choices not made yet. */
export interface AppForm {
  name: string;
  redirects: string;
  /** keep: the app's current keys (a change only); url: a JWKS URL; jwks: a key set pasted as JSON. */
  keys: "keep" | "url" | "jwks";
  jwksURL: string;
  jwks: string;
  grants: Grant[];
  scopes: string[];
  automation: Automation | "";
  floor: Taint | "";
  /** signed_approval_decisions (35 Client approvals): the form adds approvals:decide to the scopes with it. */
  signed: boolean;
  /** With signed: approvals:read_all, every approval the person may decide, not only the app's own requests. */
  readAll: boolean;
  /** approval_max_age in seconds as typed; empty is the default. */
  maxAge: string;
  status: "active" | "disabled";
  /** without_agent: the admin states that no AI agent or model is behind the app. Only with automation interactive. */
  withoutAgent: boolean;
}

/** defaultApprovalMaxAge is the gateway's approval_max_age when none is set (core.DefaultApprovalMaxAge). */
export const defaultApprovalMaxAge = 300;

/** The scopes that go with signed_approval_decisions; the form shows them as the client approvals setting. */
const clientScopes: readonly string[] = ["approvals:decide", "approvals:read_all"];

/**
 * plainName reports whether a display-escaped app name reads the same as the raw name, so the edit form may start
 * from it. Otherwise its escapes would be saved as literal text: the form starts empty and an empty name keeps it.
 */
export const plainName = (escaped: string) => /^[\x20-\x7e]{1,64}$/.test(escaped) && !escaped.includes("\\");

/**
 * formOf is the form for a new app, or for changing app. The agent taint floor starts unset unless the app already
 * grants agents:mint: granting it later asks for the floor, never a pre-filled none.
 */
export function formOf(app?: App): AppForm {
  if (!app) return { name: "", redirects: "", keys: "url", jwksURL: "", jwks: "", grants: ["authorization_code", "refresh_token"], scopes: [], automation: "", floor: "", signed: false, readAll: false, maxAge: "", status: "active", withoutAgent: false };
  return {
    name: plainName(app.name) ? app.name : "",
    redirects: app.redirect_uris.join("\n"),
    keys: "keep",
    jwksURL: app.jwks_url ?? "",
    jwks: "",
    grants: [...app.grants],
    // approvals:decide and approvals:read_all go with signed_approval_decisions: the form shows the setting.
    scopes: app.scopes.filter((s) => !clientScopes.includes(s)),
    signed: app.signed_approval_decisions ?? false,
    readAll: app.scopes.includes("approvals:read_all"),
    maxAge: app.approval_max_age && app.approval_max_age !== defaultApprovalMaxAge ? String(app.approval_max_age) : "",
    // A record without automation reads as automated (ADR-0031 §1).
    automation: app.automation ?? "automated",
    floor: app.scopes.includes("agents:mint") ? (app.mint_taint_floor ?? "none") : "",
    status: app.status,
    withoutAgent: app.without_agent ?? false,
  };
}

/** lines splits a textarea into its non-empty trimmed lines. */
export const lines = (s: string) =>
  s
    .split(/\r?\n/)
    .map((x) => x.trim())
    .filter(Boolean);

/** httpsURL reports whether u is an absolute https URL without user info or fragment, as the gateway requires. */
export function httpsURL(u: string): boolean {
  if (u.length > 2048 || [...u].some((ch) => ch.charCodeAt(0) <= 0x20 || ch.charCodeAt(0) >= 0x7f) || u.includes("#")) return false;
  try {
    const x = new URL(u);
    return x.protocol === "https:" && x.hostname !== "" && x.username === "" && x.password === "";
  } catch {
    return false;
  }
}

/**
 * parseJWKS reads a pasted key set. It refuses anything that isn't {"keys": [...]} of public keys: a private or
 * symmetric key pasted here by mistake is stopped in the browser, before it reaches the gateway.
 */
export function parseJWKS(text: string, t: AppsText["errors"] = appsText.en.errors): { jwks?: Record<string, unknown>; error?: string } {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return { error: t.jwksJSON };
  }
  const keys = (v as { keys?: unknown } | null)?.keys;
  if (typeof v !== "object" || v === null || Array.isArray(v) || !Array.isArray(keys) || keys.length === 0) return { error: t.jwksShape };
  for (const k of keys as unknown[]) {
    if (typeof k !== "object" || k === null) return { error: t.jwksObject };
    const o = k as Record<string, unknown>;
    if ("d" in o || "p" in o || "q" in o || "k" in o || o.kty === "oct") return { error: t.jwksPrivate };
    if (typeof o.kid !== "string" || o.kid === "") return { error: t.jwksKid };
  }
  return { jwks: v as Record<string, unknown> };
}

/** needsFloor: granting agents:mint asks for the floor (always at registration; on a change when newly granted). */
export const needsFloor = (scopes: readonly string[], old?: App) => scopes.includes("agents:mint") && (!old || !old.scopes.includes("agents:mint"));

export type FormErrors = Partial<Record<"name" | "redirects" | "keys" | "grants" | "scopes" | "automation" | "floor" | "maxAge", string>>;

/** maxAgeOf reads the typed approval age: undefined for empty (the default), NaN when it isn't whole seconds. */
export function maxAgeOf(s: string): number | undefined {
  const v = s.trim();
  if (v === "") return undefined;
  return /^[1-9][0-9]{0,9}$/.test(v) && Number(v) <= 2147483647 ? Number(v) : NaN;
}

/** checkForm validates the form; with no errors it returns the registration it describes. */
export function checkForm(f: AppForm, old?: App, lang: Lang = "en"): { errors: FormErrors; reg?: Schemas["AppRegistration"]; jwks?: Record<string, unknown> } {
  const t = appsText[lang].errors;
  const errors: FormErrors = {};
  // An empty name on a change keeps the current one (formOf leaves it empty when the shown name is escaped).
  const name = old && f.name.trim() === "" ? old.name : f.name.trim();
  if (!(old && name === old.name) && !/^[\x20-\x7e]{1,64}$/.test(name)) errors.name = t.name;
  const redirects = lines(f.redirects);
  if (redirects.length < 1 || redirects.length > 10) errors.redirects = t.redirectsCount;
  else if (redirects.some((u) => !httpsURL(u))) errors.redirects = t.redirectsHttps;
  else if (new Set(redirects).size !== redirects.length) errors.redirects = t.redirectsOnce;
  let jwks: Record<string, unknown> | undefined;
  if (f.keys === "url" && !httpsURL(f.jwksURL.trim())) errors.keys = t.jwksURL;
  if (f.keys === "jwks") {
    const r = parseJWKS(f.jwks, t);
    if (r.error) errors.keys = r.error;
    jwks = r.jwks;
  }
  if (f.keys === "keep" && !old) errors.keys = t.keys;
  if (!f.grants.includes("authorization_code")) errors.grants = t.grants;
  if (f.scopes.length === 0) errors.scopes = t.scopes;
  if (f.automation === "") errors.automation = t.automation;
  const mint = f.scopes.includes("agents:mint");
  if (mint && f.floor === "") errors.floor = t.floor;
  if (needsFloor(f.scopes, old) && !f.grants.includes("urn:ietf:params:oauth:grant-type:token-exchange")) errors.grants = t.exchange;
  const maxAge = maxAgeOf(f.maxAge);
  if (Number.isNaN(maxAge)) errors.maxAge = t.maxAge;
  if (Object.keys(errors).length) return { errors };
  const scopes = f.scopes.filter((s) => !clientScopes.includes(s));
  if (f.signed) scopes.push("approvals:decide");
  if (f.signed && f.readAll) scopes.push("approvals:read_all");
  const reg: Schemas["AppRegistration"] = {
    name,
    redirect_uris: redirects,
    grants: [...f.grants].sort(),
    scopes: scopes.sort(),
    automation: f.automation as Automation,
    signed_approval_decisions: f.signed,
    without_agent: f.withoutAgent && f.automation === "interactive",
    // On a change, empty puts the default back (0); at registration it is left out.
    ...(maxAge !== undefined ? { approval_max_age: maxAge } : old ? { approval_max_age: 0 } : {}),
    ...(f.keys === "url" ? { jwks_url: f.jwksURL.trim() } : {}),
    ...(f.keys === "jwks" && jwks ? { jwks } : {}),
    ...(f.floor !== "" && (mint || old) ? { mint_taint_floor: f.floor } : {}),
  };
  return { errors, reg, ...(jwks ? { jwks } : {}) };
}

const sameSet = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((x) => b.includes(x));

/**
 * patchOf is the change from old to the checked registration: only the fields that differ, and the floor whenever
 * agents:mint is newly granted (the gateway refuses that grant without it, even when it equals the stored floor).
 */
export function patchOf(old: App, reg: Schemas["AppRegistration"], f: Pick<AppForm, "keys" | "status">): Schemas["AppPatch"] {
  const out: Schemas["AppPatch"] = {};
  if (reg.name !== old.name) out.name = reg.name;
  if (!sameSet(reg.redirect_uris, old.redirect_uris)) out.redirect_uris = reg.redirect_uris;
  if (!sameSet(reg.grants, old.grants)) out.grants = reg.grants;
  if (!sameSet(reg.scopes, old.scopes)) out.scopes = reg.scopes;
  if (reg.automation !== (old.automation ?? "automated")) out.automation = reg.automation;
  if (reg.mint_taint_floor !== undefined && (needsFloor(reg.scopes, old) || reg.mint_taint_floor !== (old.mint_taint_floor ?? "none"))) out.mint_taint_floor = reg.mint_taint_floor;
  if ((reg.signed_approval_decisions ?? false) !== (old.signed_approval_decisions ?? false)) out.signed_approval_decisions = reg.signed_approval_decisions;
  if ((reg.without_agent ?? false) !== (old.without_agent ?? false)) out.without_agent = reg.without_agent;
  if (reg.approval_max_age !== undefined && ageOf(reg.approval_max_age) !== ageOf(old.approval_max_age)) out.approval_max_age = reg.approval_max_age;
  if (f.keys === "url" && reg.jwks_url !== old.jwks_url) out.jwks_url = reg.jwks_url!;
  if (f.keys === "jwks" && reg.jwks) out.jwks = reg.jwks;
  if (f.status !== old.status) out.status = f.status;
  return out;
}

/** ageOf is the approval_max_age in force: 0 or unset is the default. */
const ageOf = (v: number | undefined) => (v ? v : defaultApprovalMaxAge);

/**
 * widening lists why a change widens an app, as the gateway's widening() does; a non-empty list needs a step-up.
 * Keys sent at all count as changed: the page never sees the stored key set to compare.
 */
export function widening(old: App, patch: Schemas["AppPatch"], lang: Lang = "en"): string[] {
  const t = appsText[lang].widening;
  const out: string[] = [];
  const sub = (a: readonly string[] | undefined, b: readonly string[]) => (a ?? b).every((x) => b.includes(x));
  if ((old.automation ?? "automated") === "automated" && patch.automation === "interactive") out.push(t.automation);
  if (patch.mint_taint_floor !== undefined && taintRank[patch.mint_taint_floor] < taintRank[old.mint_taint_floor ?? "none"]) out.push(t.floor);
  if (!sub(patch.scopes, old.scopes)) out.push(t.scopes);
  if (!sub(patch.grants, old.grants)) out.push(t.grants);
  if (!sub(patch.redirect_uris, old.redirect_uris)) out.push(t.redirects);
  if (patch.jwks !== undefined || (patch.jwks_url !== undefined && patch.jwks_url !== old.jwks_url)) out.push(t.keys);
  if (patch.level !== undefined && patch.level !== old.level && (old.level ?? "standard") === "standard") out.push(t.level);
  if (old.status === "disabled" && patch.status === "active") out.push(t.enabled);
  if (patch.signed_approval_decisions && !old.signed_approval_decisions) out.push(t.signed);
  if (patch.approval_max_age !== undefined && ageOf(patch.approval_max_age) > ageOf(old.approval_max_age)) out.push(t.maxAge);
  if (patch.without_agent && !old.without_agent) out.push(t.withoutAgent);
  return out;
}

/** summaryLines are what the step-up dialog shows of a registration or change. */
export function summaryLines(reg: Schemas["AppRegistration"], lang: Lang = "en"): { label: string; value: string }[] {
  const t = appsText[lang].stepUp;
  return [
    { label: t.app, value: reg.name },
    { label: t.automation, value: reg.automation },
    { label: t.use, value: reg.without_agent ? t.withoutAgent : t.mayBeAgent },
    { label: t.floor, value: reg.scopes.includes("agents:mint") ? (reg.mint_taint_floor ?? "none") : t.noAgents },
    { label: t.clientApprovals, value: reg.signed_approval_decisions ? t.on : t.off },
    ...(reg.signed_approval_decisions ? [{ label: t.maxAge, value: `${ageOf(reg.approval_max_age)} s` }] : []),
    { label: t.scopes, value: reg.scopes.join(" ") },
    { label: t.grants, value: reg.grants.map((g) => g.replace("urn:ietf:params:oauth:grant-type:", "")).join(" ") },
    { label: t.redirects, value: reg.redirect_uris.join(" ") },
  ];
}

function Choice({ name, value, checked, onChange, title, detail, testid }: { name: string; value: string; checked: boolean; onChange: () => void; title: string; detail: string; testid?: string }) {
  const id = useId();
  return (
    <label htmlFor={id} className="flex items-start gap-2 rounded-md border p-2 text-sm" data-testid={testid}>
      <input id={id} type="radio" name={name} value={value} checked={checked} onChange={onChange} className="mt-1" />
      <span className="flex flex-col">
        <span className="font-medium">{title}</span>
        <span className="text-muted-foreground">{detail}</span>
      </span>
    </label>
  );
}

function Check({ checked, onChange, title, detail, disabled }: { checked: boolean; onChange: (v: boolean) => void; title: string; detail: string; disabled?: boolean }) {
  const id = useId();
  return (
    <label htmlFor={id} className="flex items-start gap-2 text-sm">
      <input id={id} type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} className="mt-1" />
      <span className="flex flex-col">
        <span className="font-medium">{title}</span>
        <span className="text-muted-foreground">{detail}</span>
      </span>
    </label>
  );
}

const fieldError = (e: string | undefined, id: string) =>
  e ? (
    <p id={id} className="text-sm text-destructive">
      {e}
    </p>
  ) : null;

/** AppFormFields edits an AppForm. old is the app being changed, if any. */
function AppFormFields({ f, set, errors, old, lang }: { f: AppForm; set: (f: AppForm) => void; errors: FormErrors; old?: App; lang: Lang }) {
  const at = appsText[lang];
  const t = at.form;
  const toggle = <T extends string>(list: T[], v: T, on: boolean) => (on ? [...list.filter((x) => x !== v), v] : list.filter((x) => x !== v));
  const mint = f.scopes.includes("agents:mint");
  const askFloor = needsFloor(f.scopes, old);
  return (
    <div className="flex flex-col gap-4">
      <Field label={t.name} htmlFor="app-name" hint={old && !plainName(old.name) ? t.nameEscaped : t.nameHint}>
        <Input id="app-name" value={f.name} onChange={(e) => set({ ...f, name: e.target.value })} maxLength={64} autoComplete="off" aria-describedby={errors.name ? "app-name-error" : undefined} />
      </Field>
      {fieldError(errors.name, "app-name-error")}
      <Field label={t.redirects} htmlFor="app-redirects" hint={t.redirectsHint}>
        <Textarea id="app-redirects" value={f.redirects} onChange={(e) => set({ ...f, redirects: e.target.value })} rows={2} spellCheck={false} className="font-mono" aria-describedby={errors.redirects ? "app-redirects-error" : undefined} />
      </Field>
      {fieldError(errors.redirects, "app-redirects-error")}

      <fieldset className="flex flex-col gap-2">
        <legend className="mb-1 text-sm font-medium">{t.keys}</legend>
        <p className="text-sm text-muted-foreground">{t.keysHint}</p>
        {old ? <Choice name="app-keys" value="keep" checked={f.keys === "keep"} onChange={() => set({ ...f, keys: "keep" })} title={t.keep} detail={old.jwks_url ? t.keepFrom(old.jwks_url) : t.keepInline} /> : null}
        <Choice name="app-keys" value="url" checked={f.keys === "url"} onChange={() => set({ ...f, keys: "url" })} title={t.url} detail={t.urlDetail} />
        <Choice name="app-keys" value="jwks" checked={f.keys === "jwks"} onChange={() => set({ ...f, keys: "jwks" })} title={t.paste} detail={t.pasteDetail} />
        {f.keys === "url" ? (
          <Field label={t.urlLabel} htmlFor="app-jwks-url">
            <Input id="app-jwks-url" value={f.jwksURL} onChange={(e) => set({ ...f, jwksURL: e.target.value })} inputMode="url" spellCheck={false} className="font-mono" />
          </Field>
        ) : null}
        {f.keys === "jwks" ? (
          <Field label={t.jwksLabel} htmlFor="app-jwks">
            <Textarea id="app-jwks" value={f.jwks} onChange={(e) => set({ ...f, jwks: e.target.value })} rows={4} spellCheck={false} className="font-mono text-xs" />
          </Field>
        ) : null}
        {fieldError(errors.keys, "app-keys-error")}
      </fieldset>

      <fieldset className="flex flex-col gap-2" aria-describedby={errors.scopes ? "app-scopes-error" : undefined}>
        <legend className="mb-1 text-sm font-medium">{t.scopes}</legend>
        <p className="text-sm text-muted-foreground">{t.scopesHint}</p>
        {appScopes.map((s) => (
          <Check key={s} checked={f.scopes.includes(s)} onChange={(on) => set({ ...f, scopes: toggle(f.scopes, s, on) })} title={scopeTitleIn(s, lang)} detail={`${scopeIn(s, lang)?.detail ?? ""} (${s})`} />
        ))}
        {fieldError(errors.scopes, "app-scopes-error")}
      </fieldset>

      <fieldset className="flex flex-col gap-2">
        <legend className="mb-1 text-sm font-medium">{t.grants}</legend>
        {appGrants.map((g) => (
          <Check key={g} checked={f.grants.includes(g)} disabled={g === "authorization_code"} onChange={(on) => set({ ...f, grants: toggle(f.grants, g, on) })} title={at.grants[g].title} detail={at.grants[g].detail} />
        ))}
        {fieldError(errors.grants, "app-grants-error")}
      </fieldset>

      <fieldset className="flex flex-col gap-2" data-testid="app-automation">
        <legend className="mb-1 text-sm font-medium">{t.automation}</legend>
        <p className="text-sm text-muted-foreground">{t.automationHint}</p>
        {(["automated", "interactive"] as const).map((a) => (
          <Choice key={a} name="app-automation" value={a} checked={f.automation === a} onChange={() => set({ ...f, automation: a })} title={at.automation[a].title} detail={at.automation[a].detail} />
        ))}
        {old && (old.automation ?? "automated") === "automated" && f.automation === "interactive" ? <Alert>{t.loosenInteractive}</Alert> : null}
        <Check
          checked={f.withoutAgent && f.automation === "interactive"}
          disabled={f.automation !== "interactive"}
          onChange={(on) => set({ ...f, withoutAgent: on })}
          title={t.withoutAgent}
          detail={f.automation === "interactive" ? t.withoutAgentDetail : t.withoutAgentNeeds}
        />
        {old && !old.without_agent && f.withoutAgent && f.automation === "interactive" ? <Alert>{t.loosenWithoutAgent}</Alert> : null}
        {fieldError(errors.automation, "app-automation-error")}
      </fieldset>

      {mint ? (
        <fieldset className="flex flex-col gap-2" data-testid="app-floor">
          <legend className="mb-1 text-sm font-medium">{t.floor}</legend>
          <p className="text-sm text-muted-foreground">
            {t.floorHint}
            {askFloor ? t.floorNow : null}
          </p>
          <Field label={t.floorLabel} htmlFor="app-floor-select">
            <Select id="app-floor-select" value={f.floor} onChange={(e) => set({ ...f, floor: e.target.value as Taint | "" })}>
              <option value="" disabled>
                {t.choose}
              </option>
              <option value="none">none</option>
              <option value="base">base</option>
              <option value="high">high</option>
            </Select>
          </Field>
          {f.floor !== "" ? <p className="text-sm">{at.floorInfo[f.floor]}</p> : null}
          {old && f.floor !== "" && taintRank[f.floor] < taintRank[old.mint_taint_floor ?? "none"] ? <Alert>{t.loosenFloor}</Alert> : null}
          {fieldError(errors.floor, "app-floor-error")}
        </fieldset>
      ) : null}
      <fieldset className="flex flex-col gap-2" data-testid="app-client-approvals">
        <legend className="mb-1 text-sm font-medium">{t.clientApprovals}</legend>
        <p className="text-sm text-muted-foreground">{t.clientApprovalsHint}</p>
        <Check checked={f.signed} onChange={(on) => set({ ...f, signed: on })} title={t.signed} detail={t.signedDetail} />
        {old && !old.signed_approval_decisions && f.signed ? <Alert>{t.loosenSigned}</Alert> : null}
        {f.signed ? <Check checked={f.readAll} onChange={(on) => set({ ...f, readAll: on })} title={t.readAll} detail={t.readAllDetail} /> : null}
        {old && f.signed && f.readAll && !old.scopes.includes("approvals:read_all") ? <Alert>{t.loosenReadAll}</Alert> : null}
        {f.signed ? (
          <Field label={t.maxAge} htmlFor="app-max-age" hint={t.maxAgeHint}>
            <Input id="app-max-age" value={f.maxAge} onChange={(e) => set({ ...f, maxAge: e.target.value })} inputMode="numeric" placeholder={String(defaultApprovalMaxAge)} aria-describedby={errors.maxAge ? "app-max-age-error" : undefined} />
          </Field>
        ) : null}
        {old && f.signed && !Number.isNaN(maxAgeOf(f.maxAge)) && ageOf(maxAgeOf(f.maxAge)) > ageOf(old.approval_max_age) ? <Alert>{t.loosenMaxAge}</Alert> : null}
        {fieldError(errors.maxAge, "app-max-age-error")}
      </fieldset>
      <p className="text-sm text-muted-foreground">{t.level}</p>
    </div>
  );
}

/** NewApp registers an app (admin:apps), always with a step-up bound to the registration. */
export function NewApp() {
  const { api } = useSession();
  const { navigate } = useRouter();
  const stepUp = useStepUp();
  const [f, setF] = useState<AppForm>(() => formOf());
  const [errors, setErrors] = useState<FormErrors>({});
  const [key] = useState(newKey);
  const lang = useMemo(() => pageLang(), []);
  const t = appsText[lang];
  const save = useAction(async () => {
    const r = checkForm(f, undefined, lang);
    setErrors(r.errors);
    if (!r.reg) return;
    const a = await api.registerApp(r.reg, key, stepUp({ title: t.stepUp.register, lines: summaryLines(r.reg, lang) }));
    navigate(p`/apps/${a.id}`);
  });
  return (
    <AppsLang lang={lang} testid="app-new-page">
    <Page title={t.newTitle} description={t.newDescription} actions={<BackLink to="/apps">{t.allApps}</BackLink>}>
      <Card>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void save.run();
          }}
          noValidate
        >
          <CardContent className="pt-4 sm:pt-6">
            <AppFormFields f={f} set={setF} errors={errors} lang={lang} />
          </CardContent>
          <CardFooter className="flex flex-col items-stretch gap-2">
            {Object.keys(errors).length ? <Alert variant="destructive">{t.needsAttention}</Alert> : null}
            <ErrorAlert error={save.error} />
            <Button type="submit" disabled={save.busy}>
              {t.registerWithPasskey}
            </Button>
          </CardFooter>
        </form>
      </Card>
    </Page>
    </AppsLang>
  );
}

/** AppDetail shows a registration, changes it, disables it, and lists its watches and subscriptions. */
export function AppDetail({ id }: { id: string }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const got = useLoad(() => api.getApp(id), [api, id]);
  const app = got.data?.data;
  const lang = useMemo(() => pageLang(), []);
  const t = appsText[lang];
  const [f, setF] = useState<AppForm | null>(null);
  const [errors, setErrors] = useState<FormErrors>({});
  const [confirm, setConfirm] = useState(false);
  const [saved, setSaved] = useState<string | null>(null);
  const save = useAction(async () => {
    if (!app || !f) return;
    const r = checkForm(f, app, lang);
    setErrors(r.errors);
    if (!r.reg) return;
    const change = patchOf(app, r.reg, f);
    if (Object.keys(change).length === 0) {
      setSaved(t.nothingChanged);
      setF(null);
      return;
    }
    const why = widening(app, change, lang);
    await api.updateApp(app.id, change, got.data?.etag, why.length ? stepUp({ title: t.stepUp.change(app.name), lines: [{ label: t.stepUp.loosens, value: why.join("; ") }, ...summaryLines(r.reg, lang)] }) : undefined);
    setSaved(why.length ? t.changedWithPasskey : t.changed);
    setF(null);
    got.reload();
  });
  const disable = useAction(async () => {
    if (!app) return;
    await api.disableApp(app.id);
    setConfirm(false);
    got.reload();
  });
  if (got.loading && !app) return <Loading what={t.loadingApp} lang={lang} />;
  if (!app)
    return (
      <AppsLang lang={lang}>
        <Page title={t.appTitle}>
          <ErrorAlert error={got.error} />
        </Page>
      </AppsLang>
    );
  const fl = t.fields;
  return (
    <AppsLang lang={lang} testid="app-page">
    <Page title={app.name} description={t.appDescription} actions={<BackLink to="/apps">{t.allApps}</BackLink>}>
      <Card data-testid="app-summary">
        <CardContent className="pt-4 text-sm sm:pt-6">
          {/* Labels take at most 40% of the card: a long label wraps, and the values keep room on a phone. */}
          <dl className="grid grid-cols-[fit-content(40%)_minmax(0,1fr)] gap-x-4 gap-y-1">
            <dt className="text-muted-foreground">{fl.status}</dt>
            <dd>
              <Badge variant={app.status === "active" ? "secondary" : "warning"}>{t.status[app.status] ?? app.status}</Badge>
            </dd>
            <dt className="text-muted-foreground">{fl.clientId}</dt>
            <dd>
              <Code className="text-xs">{app.client_id}</Code>
            </dd>
            <dt className="text-muted-foreground">{fl.howItWorks}</dt>
            <dd data-testid="app-automation-value">
              {t.automation[app.automation ?? "automated"].title}
              {app.changed_by ? (
                <span className="text-muted-foreground">
                  {` (${fl.setBy} `}
                  <PlainText text={app.changed_by} max={120} />
                  {")"}
                </span>
              ) : null}
            </dd>
            <dt className="text-muted-foreground">{fl.use}</dt>
            <dd data-testid="app-use-value">
              {app.without_agent ? fl.useWithout : fl.useAgent}
              {app.without_agent_at && app.without_agent_by ? (
                <span className="text-muted-foreground">
                  {` (${fl.statedBy(when(app.without_agent_at))} `}
                  <PlainText text={app.without_agent_by} max={120} />
                  {")"}
                </span>
              ) : null}
            </dd>
            {app.scopes.includes("agents:mint") ? (
              <>
                <dt className="text-muted-foreground">{fl.floor}</dt>
                <dd data-testid="app-floor-value">{app.mint_taint_floor ?? "none"}</dd>
              </>
            ) : null}
            <dt className="text-muted-foreground">{fl.clientApprovals}</dt>
            <dd data-testid="app-client-approvals-value">{app.signed_approval_decisions ? fl.clientApprovalsOn(ageOf(app.approval_max_age), app.scopes.includes("approvals:read_all")) : fl.clientApprovalsOff}</dd>
            <dt className="text-muted-foreground">{fl.scopes}</dt>
            <dd className="flex flex-wrap gap-1">
              {app.scopes.map((s) => (
                <Badge key={s} variant="outline" title={s}>
                  {scopeTitleIn(s, lang)}
                </Badge>
              ))}
            </dd>
            <dt className="text-muted-foreground">{fl.redirects}</dt>
            <dd className="flex flex-col font-mono text-xs break-all">
              {app.redirect_uris.map((u) => (
                <PlainText key={u} text={u} max={200} />
              ))}
            </dd>
            <dt className="text-muted-foreground">{fl.keys}</dt>
            <dd className="font-mono text-xs break-all">{app.jwks_url ? <PlainText text={app.jwks_url} max={200} /> : fl.keysInline}</dd>
            <dt className="text-muted-foreground">{fl.registered}</dt>
            <dd>{when(app.created_at)}</dd>
          </dl>
        </CardContent>
        <CardFooter className="flex flex-wrap gap-2">
          {f ? null : (
            <Button
              variant="outline"
              onClick={() => {
                setSaved(null);
                setErrors({});
                setF(formOf(app));
              }}
            >
              {t.change}
            </Button>
          )}
          {app.status === "active" ? (
            <Button variant="outline" onClick={() => setConfirm(true)}>
              {t.disable}
            </Button>
          ) : (
            <Button
              variant="outline"
              onClick={() => {
                setSaved(null);
                setF({ ...formOf(app), status: "active" });
              }}
            >
              {t.enableAgain}
            </Button>
          )}
        </CardFooter>
      </Card>
      {saved ? <Alert role="status">{saved}</Alert> : null}
      {f ? (
        <Card>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void save.run();
            }}
            noValidate
          >
            <CardHeader>
              <CardTitle>{f.status === "active" && app.status === "disabled" ? t.enableAgain : t.change}</CardTitle>
              <CardDescription>{t.changeDescription}</CardDescription>
            </CardHeader>
            <CardContent>
              <AppFormFields f={f} set={setF} errors={errors} old={app} lang={lang} />
            </CardContent>
            <CardFooter className="flex flex-col items-stretch gap-2">
              {Object.keys(errors).length ? <Alert variant="destructive">{t.needsAttention}</Alert> : null}
              <ErrorAlert error={save.error} />
              <div className="flex flex-wrap gap-2">
                <Button type="submit" disabled={save.busy}>
                  {t.save}
                </Button>
                <Button type="button" variant="outline" onClick={() => setF(null)}>
                  {t.cancel}
                </Button>
              </div>
            </CardFooter>
          </form>
        </Card>
      ) : null}
      <section aria-labelledby="app-watches" className="flex flex-col gap-2" data-testid="app-watches">
          <h2 id="app-watches" className="text-lg font-semibold">
            {watchesText[lang].appHeading}
          </h2>
          <WatchList only={(w) => w.app === app.id} by="user" nested lang={lang} />
      </section>
      <section aria-labelledby="app-subscriptions" className="flex flex-col gap-2" data-testid="app-subscriptions">
          <h2 id="app-subscriptions" className="text-lg font-semibold">
            {subscriptionsText[lang].appHeading}
          </h2>
          <SubscriptionList only={(s) => s.app === app.id} by="user" nested lang={lang} />
      </section>
      <Dialog open={confirm} onClose={() => setConfirm(false)} title={t.disableTitle(app.name)} description={t.disableBody}>
        <ErrorAlert error={disable.error} />
        <div className="flex flex-wrap justify-end gap-2">
          <Button variant="outline" onClick={() => setConfirm(false)}>
            {t.cancel}
          </Button>
          <Button variant="destructive" disabled={disable.busy} onClick={() => void disable.run()}>
            {t.disableApp}
          </Button>
        </div>
      </Dialog>
    </Page>
    </AppsLang>
  );
}

/** ConnectedApps is the user's own consents, with revoke. */
function ConnectedApps({ lang }: { lang: Lang }) {
  const { api, me } = useSession();
  const at = appsText[lang];
  const t = at.connected;
  const mine = useLoad(() => api.listMyApps(), [api]);
  const cons = useLoad(() => api.listConnections(), [api]);
  const labels = new Map((cons.data?.items ?? []).map((c) => [c.id, c.label]));
  const [confirm, setConfirm] = useState<Schemas["ConnectedApp"] | null>(null);
  const revoke = useAction(async (a: Schemas["ConnectedApp"]) => {
    await api.revokeMyApp(a.app);
    setConfirm(null);
    mine.reload();
  });
  // Taking a connection or a rule away needs no passkey, as revoking the app doesn't.
  const change = useAction(async (f: () => Promise<unknown>) => {
    await f();
    mine.reload();
  });
  const catalog = useLoad(() => api.listConnectors().catch(() => ({ items: [] as Schemas["ConnectorList"]["items"] })), [api]);
  // What the user may let an app use, as the consent page offers it: shared connections and their own.
  const usable = (cons.data?.items ?? []).filter((c) => c.status === "active" && (c.scope !== "personal" || c.owner === me?.principal));
  const services = [...new Set([...(catalog.data?.items ?? []).map((x) => x.connector), ...usable.map((c) => c.connector)])].sort();
  const items = soonFirst(mine.data?.items ?? []);
  return (
    <section aria-labelledby="apps-connected" className="flex flex-col gap-2">
      <h2 id="apps-connected" className="text-lg font-semibold">
        {t.heading}
      </h2>
      {mine.loading && !mine.data ? <Loading what={t.loading} lang={lang} /> : null}
      <ErrorAlert error={mine.error ?? change.error} />
      {mine.data && items.length === 0 ? <Empty title={t.emptyTitle}>{t.emptyBody}</Empty> : null}
      <ul className="flex flex-col gap-2">
        {items.map((a) => (
          <li key={a.app}>
            <Card data-testid="connected-app" data-id={a.app}>
              <CardHeader className="gap-1">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="flex min-w-0 flex-col gap-0.5">
                    <CardTitle className="text-base">
                      <PlainText escaped={a.name} max={64} />
                    </CardTitle>
                    <CardDescription>{t.connectedAt(relative(a.consented_at, undefined, lang))}</CardDescription>
                  </div>
                  <Button size="sm" variant="outline" onClick={() => setConfirm(a)} aria-label={t.revokeLabel(a.name)}>
                    {t.revoke}
                  </Button>
                </div>
              </CardHeader>
              <CardContent className="flex flex-col gap-2 text-sm">
                <div>
                  <p className="font-medium">{accessEndText[lang].ends}</p>
                  {a.access ? <AccessEnd holder={a.app} name={a.name} access={a.access} lang={lang} onDone={mine.reload} /> : <p className="text-muted-foreground">{t.ended}</p>}
                </div>
                <div>
                  <p className="font-medium">{t.mayUse}</p>
                  <ul className="mt-1 flex flex-wrap gap-1" aria-label={t.connections}>
                    {a.connections.length ? (
                      a.connections.map((c) => (
                        <li key={c}>
                          <Badge variant="outline" className="gap-1">
                            {labels.has(c) ? <PlainText text={labels.get(c)!} max={64} /> : c}
                            <Take label={t.remove(labels.get(c) ?? c, a.name)} busy={change.busy} onClick={() => void change.run(() => api.removeMyAppConnection(a.app, c))} />
                          </Badge>
                        </li>
                      ))
                    ) : (
                      <li className="text-muted-foreground">{t.noConnections}</li>
                    )}
                  </ul>
                </div>
                <div>
                  <p className="font-medium">{t.rules}</p>
                  <ul className="mt-1 flex flex-wrap gap-1" aria-label={t.rules}>
                    {a.rules.length ? (
                      a.rules.map((r) => (
                        <li key={r}>
                          <Badge variant="outline" className="gap-1">
                            {t.ruleOf(serviceName(r))}
                            <Take label={t.remove(t.ruleOf(serviceName(r)), a.name)} busy={change.busy} onClick={() => void change.run(() => api.removeMyAppRule(a.app, r))} />
                          </Badge>
                        </li>
                      ))
                    ) : (
                      <li className="text-muted-foreground">{t.noRules}</li>
                    )}
                  </ul>
                </div>
                <AllowMore
                  a={a}
                  lang={lang}
                  connections={usable.filter((c) => !a.connections.includes(c.id))}
                  services={services.filter((s) => !a.rules.includes(s))}
                  onDone={mine.reload}
                />
                <ul className="flex flex-col gap-0.5" aria-label={t.scopes}>
                  {a.scopes.map((s) => (
                    <li key={s}>
                      <span className="font-medium">{scopeTitleIn(s, lang)}</span>
                      {scopeIn(s, lang) ? <span className="text-muted-foreground">: {scopeIn(s, lang)!.detail}</span> : null}
                    </li>
                  ))}
                </ul>
              </CardContent>
            </Card>
          </li>
        ))}
      </ul>
      <Dialog
        open={confirm !== null}
        onClose={() => setConfirm(null)}
        title={t.revokeTitle(confirm?.name)}
        description={t.revokeBody}
      >
        <ErrorAlert error={revoke.error} />
        <div className="flex flex-wrap justify-end gap-2">
          <Button variant="outline" onClick={() => setConfirm(null)}>
            {at.cancel}
          </Button>
          <Button variant="destructive" disabled={revoke.busy} onClick={() => confirm && void revoke.run(confirm)}>
            {t.revoke}
          </Button>
        </div>
      </Dialog>
    </section>
  );
}

/** Take is the small button on a connection or rule that takes it away from the app. */
function Take({ label, busy, onClick }: { label: string; busy: boolean; onClick: () => void }) {
  return (
    <button type="button" className="-mr-1 inline-flex size-6 items-center justify-center rounded hover:bg-accent" aria-label={label} title={label} disabled={busy} onClick={onClick}>
      <span aria-hidden="true">×</span>
    </button>
  );
}

/** AllowMore lets a connected app use one more connection, or a service's connections added later, with a passkey. */
function AllowMore({ a, connections, services, lang, onDone }: { a: Schemas["ConnectedApp"]; connections: Schemas["Connection"][]; services: string[]; lang: Lang; onDone: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const id = useId();
  const [choice, setChoice] = useState("");
  const t = appsText[lang].connected;
  const w = appsText[lang].access;
  const allow = useAction(async () => {
    const [kind, what = ""] = choice.split(":");
    const app = { label: w.app, value: a.name };
    if (kind === "rule") await api.addMyAppRule(a.app, what, stepUp({ title: w.stepUpRule, lines: [app, { label: w.addedLater, value: t.ruleOf(serviceName(what)) }] }));
    else {
      const c = connections.find((x) => x.id === what);
      if (!c) return;
      await api.addMyAppConnection(a.app, c.id, stepUp({ title: w.stepUp, lines: [app, { label: w.connection, value: `${c.connector}@${c.label}` }] }));
    }
    setChoice("");
    onDone();
  });
  if (!connections.length && !services.length) return null;
  return (
    <div className="flex flex-col gap-1">
      <label htmlFor={id} className="font-medium">
        {t.allowMore(a.name)}
      </label>
      <div className="flex flex-wrap items-center gap-2">
        <Select id={id} value={choice} onChange={(e) => setChoice(e.target.value)} className="w-auto max-w-full">
          <option value="">{t.choose}</option>
          {connections.length ? (
            <optgroup label={t.existing}>
              {connections.map((c) => (
                <option key={c.id} value={`connection:${c.id}`}>
                  {c.connector}@{c.label}
                </option>
              ))}
            </optgroup>
          ) : null}
          {services.length ? (
            <optgroup label={t.rules}>
              {services.map((s) => (
                <option key={s} value={`rule:${s}`}>
                  {t.ruleOf(serviceName(s))}
                </option>
              ))}
            </optgroup>
          ) : null}
        </Select>
        <Button size="sm" variant="outline" disabled={!choice || allow.busy} onClick={() => void allow.run()}>
          {t.allow}
        </Button>
      </div>
      <ErrorAlert error={allow.error} />
    </div>
  );
}

/** RegisteredApps is the admin's list; an account without admin:apps doesn't see it. */
function RegisteredApps({ lang }: { lang: Lang }) {
  const { api } = useSession();
  const at = appsText[lang];
  const t = at.registered;
  const list = useLoad(() => api.listApps({ limit: 200 }), [api]);
  if (list.error instanceof ApiError && (list.error.status === 403 || list.error.code === "insufficient_scope")) return null;
  const items = list.data?.items ?? [];
  return (
    <section aria-labelledby="apps-registered" className="flex flex-col gap-2">
      <div className="flex flex-wrap items-end justify-between gap-2">
        <h2 id="apps-registered" className="text-lg font-semibold">
          {t.heading}
        </h2>
        <Button asChild variant="outline" size="sm">
          <Link to="/apps/new">{t.register}</Link>
        </Button>
      </div>
      {list.loading && !list.data ? <Loading what={t.loading} lang={lang} /> : null}
      <ErrorAlert error={list.error} />
      {list.data && items.length === 0 ? <Empty title={t.emptyTitle}>{t.emptyBody}</Empty> : null}
      <ul className="flex flex-col gap-2">
        {items.map((a) => (
          <li key={a.id}>
            <Card data-testid="registered-app" data-id={a.id}>
              <CardHeader className="gap-1">
                <CardTitle className="flex flex-wrap items-center gap-2 text-base">
                  <Link to={p`/apps/${a.id}`} className="underline underline-offset-2">
                    <PlainText escaped={a.name} max={64} />
                  </Link>
                  <Badge variant={a.status === "active" ? "secondary" : "warning"}>{at.status[a.status] ?? a.status}</Badge>
                  <Badge variant={a.automation === "interactive" ? "warning" : "outline"}>{at.automation[a.automation ?? "automated"].title.toLowerCase()}</Badge>
                </CardTitle>
                <CardDescription>
                  {a.scopes.map((s) => scopeTitleIn(s, lang)).join(", ")}
                  {a.scopes.includes("agents:mint") ? ` · ${t.agentsStart(a.mint_taint_floor ?? "none")}` : ""}
                </CardDescription>
              </CardHeader>
            </Card>
          </li>
        ))}
      </ul>
    </section>
  );
}

export function Apps() {
  const lang = useMemo(() => pageLang(), []);
  const t = appsText[lang];
  return (
    <AppsLang lang={lang} testid="apps-page">
      <Page title={t.title} description={t.description}>
        <ConnectedApps lang={lang} />
        <RegisteredApps lang={lang} />
      </Page>
    </AppsLang>
  );
}

/** AppsLang marks an Apps page with the browser's language, for its words and the shared parts' (Loading, Copy). */
function AppsLang({ lang, testid, children }: { lang: Lang; testid?: string; children: ReactNode }) {
  return (
    <PageLang value={lang}>
      <div lang={lang} className="contents" data-testid={testid}>
        {children}
      </div>
    </PageLang>
  );
}
