// Connections (22 Screens: Connections; 06 Who can change it). Secrets are sealed to the broker in the browser and the
// fields are write-only. Remove deletes the gateway row and disables the broker record; destroying the secret stays
// a local command, which the screen shows. The OAuth app's client id and secret are sealed the same way (or set on the
// broker host, which is stricter). Disabling is one-way from the UI; the screen shows the local command to re-enable.

import { Alert, Badge, Button, Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle, Code, Dialog, Field, Input, JsonDiff, PlainText, SecretField, type SecretFieldHandle, Select, Spinner, useStepUp } from "@kelso/ui";
import { ApiError, connstatement, hpke, type Schemas, webauthn } from "@kelso/sdk-ts";
import { Fragment, type ReactNode, type Ref, useEffect, useMemo, useRef, useState } from "react";

import { allConnections, showNames } from "../lib/connection-names";
import { opTitle, serviceName, withinCeiling } from "../lib/actions";
import { accessBelow, looksNarrowing, noChanges, notOpen, opened, type Reach, sameCeiling, tierBelow } from "../lib/ceiling";
import { advanced, type ConfigField, configBody, fenceFields, fillFence, needed, statement, valueValid, wellKnown } from "../lib/connconfig";
import { guideHref } from "../lib/guide-links";
import { mayRead } from "../lib/home";
import { confirmed, describeOutcome, flowOutcome, isMessage, newChannel, type OAuthOutcome, openSignIn, outcomeOf, type Pending, pendingFor, savePending, clearPending } from "../lib/oauth";
import { type Access, accessOf, broken, connRef, type ConnState, connState, connText, type Lang, pageLang, showsHistory, sortConnections, stateTone } from "../lib/connstate";
import { connPageText, type ConnPageText } from "../lib/connections-i18n";
import { coverageRules, coverageTextOf, docLocks, lockText as policyLockText } from "../lib/policy";
import { defaultPreset, opsByTier, type Outcome, type Preset, type PresetChoice, presetOutcomes, presets, presetText, sendAsYouOutcome, type Tier, workspaceOutcomes } from "../lib/presets";
import { strictReach, text as permText } from "../lib/permissions";
import { Link, p, useRouter } from "../lib/router";
import { putSealed, sealTarget } from "../lib/sealing";
import { useSession } from "../lib/session";
import { BackLink, Command, Empty, ErrorAlert, Loading, newKey, Page, PageLang, relative, when } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { bringIntoView } from "../lib/view";
import { isWizard, type Kinds, kindsOf, mustChoose } from "../lib/oauth-wizard";
import { BrowserProfileDetail } from "./browser-profiles";
import { OAuthAppWizard, ServiceLink, SignInAsks } from "./oauth-wizard";
import { KeptNotice, PersonalMetadata } from "./connection-policy";
import { AppAccess, AppLinkNotice, appLink, appLinkQuery, useAppLink } from "./app-access";
import { isManager } from "./users";
import { useFirstAccountAccess } from "./first-account-access";
import { FirstAgent } from "./first-agent";
import { DraftsEnded, DraftsWaiting } from "./drafts";
import { lacksSlot, UpdateFirst } from "./update-first";
import { VendorTools } from "./vendor-tools";
import { HeldMail, holdsMail } from "./held-mail";
import { ConnectionWatches } from "./watches";
import { LimitSettings, settingsText, SharedPersonSetting } from "./workspace-settings";

type Connection = Schemas["Connection"];
// A disabled connection is a choice, not a failure: outlined, not red. Anything else unexpected stays destructive.
const statusVariant = (s: string) => (s === "active" ? "secondary" : s === "pending" ? "warning" : s === "disabled" ? "outline" : "destructive");

/** oauthCallback is the redirect URI every OAuth app for this gateway registers: the gateway relays the answer to the
 * broker that started the sign-in (06 OAuth). */
export const oauthCallback = (origin = window.location.origin) => `${origin}/oauth/callback`;

/** useGatewayOrigin is the gateway's configured origin (discovery's issuer, KELSO_ORIGIN): the broker builds its OAuth
 * redirect URI from it, so the callback shown must not depend on the name this page was opened by (an IP address, a
 * tailnet name). Until discovery answers, or if it names none, it is this page's origin. */
function useGatewayOrigin(): string {
  const { api } = useSession();
  const d = useLoad(() => api.getDiscovery(), [api]);
  return d.data?.issuer || window.location.origin;
}

/** useText is this screen's words in the browser's language (langOf), and the language for a lang attribute. */
function useText(): { lang: Lang; t: ConnPageText } {
  const lang = useMemo(() => pageLang(), []);
  return { lang, t: connPageText[lang] };
}

export function Connections() {
  const { api, me } = useSession();
  const list = useLoad(() => allConnections(api), [api]);
  const lang = useMemo(() => pageLang(), []);
  const t = connText[lang];
  const items = useMemo(() => sortConnections(list.data ?? []), [list.data]);
  const needYou = items.filter((c) => ["reconnect", "attention", "shared_person", "broker_offline", "needs_credential", "pending"].includes(connState(c))).length;
  return (
    <PageLang value={lang}>
    <div lang={lang} className="contents">
      <Page
        title={t.listTitle}
        description={t.listDescription}
        actions={
          <div className="flex flex-wrap gap-2">
            <Button asChild>
              <Link to="/connections/new">{t.newConnection}</Link>
            </Button>
          </div>
        }
      >
        <p><Link to="/connections/website" className="underline underline-offset-2">Website</Link> — sign in to a site without an API.</p>
        <ErrorAlert error={list.error} />
        {list.loading && !list.data ? <Loading what={t.loading} /> : null}
        {list.data && !items.length ? (
          <Empty
            title={t.emptyTitle}
            action={
              // Not "New connection" again: the page's own action has that name, and one name should mean one link.
              <Button asChild variant="outline" size="sm">
                <Link to="/connections/new">{t.emptyAction}</Link>
              </Button>
            }
          >
            {t.emptyBody}
          </Empty>
        ) : null}
        {needYou ? (
          <p className="text-sm font-medium" data-testid="connections-need-you">
            {t.attentionSummary(needYou)}
          </p>
        ) : null}
        <ul className="grid gap-2 sm:grid-cols-2" aria-label={t.listLabel}>
          {items.map((c) => {
            if (c.connector === "browser") return <li key={c.id}>
              <Link to={(c.scope === "personal" && c.owner !== me?.principal ? p`/connections/${c.id}` : p`/browser-profiles/${c.id}`) + "?website=1"} className="flex flex-col gap-2 rounded-xl border p-4 hover:bg-accent/50" data-testid={`connection-${c.id}`} data-state={connState(c)}>
                <span className="flex items-center justify-between gap-2"><PlainText text={c.label} max={64} /><StateBadge state={connState(c)} text={t.badge[connState(c)]} /></span>
                <span className="text-sm text-muted-foreground">{c.scope === "personal" && c.owner !== me?.principal ? "Another person's website account. Open to manage access." : "Website account. Open to sign in or manage saved sign-ins."}</span>
              </Link>
            </li>;
            const st = connState(c);
            const access = c.status === "active" ? accessOf(c) : undefined;
            return (
              <li key={c.id}>
                {/* The whole card is the link: a bigger target, and one stop per connection for the keyboard. Its
                    name is the label, the state and the next step, in that order, for a screen reader. */}
                <Link
                  to={p`/connections/${c.id}`}
                  className={`flex h-full flex-col gap-2 rounded-xl border bg-card p-4 text-card-foreground shadow-sm outline-none transition-colors hover:bg-accent/50 focus-visible:ring-2 focus-visible:ring-ring ${broken(st) ? "border-destructive/60" : ""}`}
                  data-testid={`connection-${c.id}`}
                  data-state={st}
                >
                  <span className="flex items-start justify-between gap-2">
                    <span className="flex min-w-0 flex-col">
                      <span className="font-medium [overflow-wrap:anywhere]">
                        <PlainText text={c.label} max={64} />
                      </span>
                      <span className="text-xs text-muted-foreground [overflow-wrap:anywhere]">
                        {serviceName(c.connector)} · {c.account_label ? <AccountWho c={c} viewer={me?.principal} max={60} lang={lang} /> : t.noAccount}
                      </span>
                    </span>
                    <StateBadge state={st} text={t.badge[st]} />
                  </span>
                  <span className={`text-xs ${broken(st) ? "text-destructive" : "text-muted-foreground"}`}>{t.line[st]}</span>
                  {c.account_admin ? (
                    <span className="text-xs text-muted-foreground" data-testid="admin-token-badge">
                      <Badge variant="warning">{connPageText[lang].adminToken.badge}</Badge> {connPageText[lang].adminToken.line}
                    </span>
                  ) : null}
                  {c.keeps_settings_since ? (
                    <span className="text-xs text-muted-foreground" data-testid="keeps-settings-badge">
                      <Badge variant="outline">{connPageText[lang].kept.badge}</Badge> {connPageText[lang].kept.line}
                    </span>
                  ) : null}
                  {c.status === "active" ? (
                    <span className="mt-auto flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted-foreground">
                      {c.scope === "personal" ? (
                        <Badge variant="outline" data-testid="personal-badge">
                          {t.personal}
                        </Badge>
                      ) : null}
                      {c.no_access ? (
                        <Badge variant="outline" title={t.noAccessHint} data-testid="no-access-badge">
                          {t.noAccess}
                        </Badge>
                      ) : null}
                      {access ? (
                        <Badge variant="outline" title={t.accessHint[access]} data-testid="connection-access">
                          {t.access[access]}
                        </Badge>
                      ) : null}
                      <span className="inline-flex min-w-0 items-center gap-1">
                        <span className="sr-only">{t.agentsName}</span>
                        <Code className="text-[0.95em]" data-testid="connection-ref">
                          <PlainText text={connRef(c)} max={80} />
                        </Code>
                      </span>
                    </span>
                  ) : null}
                </Link>
              </li>
            );
          })}
        </ul>
        {list.data ? (
          <section aria-labelledby="workspace-settings-h" className="flex flex-col gap-2" data-testid="workspace-settings">
            <h2 id="workspace-settings-h" className="text-lg font-semibold">
              {settingsText.heading}
            </h2>
            <SharedPersonSetting onChanged={() => list.reload({ background: true })} />
            <LimitSettings />
          </section>
        ) : null}
      </Page>
    </div>
    </PageLang>
  );
}

/** StateBadge is a connection's one state: a dot before "Ready" so a working one reads at a glance, not by colour alone. */
function StateBadge({ state, text }: { state: ConnState; text: string }) {
  return (
    <Badge variant={stateTone[state]} className="shrink-0 gap-1.5" data-testid="connection-state">
      {state === "ready" ? <span aria-hidden="true" className="size-1.5 rounded-full bg-success" /> : null}
      {text}
    </Badge>
  );
}

/** connectorPattern is a connector id in the query of /connections/new. */
const connectorPattern = /^[a-z][a-z0-9_-]{0,63}$/;

export function NewConnection() {
  const { api, ceremonies, me } = useSession();
  const { loc, navigate } = useRouter();
  // The add-account link (27): an app sent the user here with the service filled in; the created connection's page
  // goes on with it.
  const link = useAppLink(useMemo(() => appLink(loc.query), [loc.query]));
  const forAgent = loc.query.get("for_agent") === "1" && !link.link;
  const asked = connectorPattern.exec(loc.query.get("connector") ?? "")?.[0] ?? "";
  // The services and the groups they are in: all a member may read of the brokers, and all this form needs.
  const catalog = useLoad(() => api.listConnectors(), [api]);
  const groups = catalog.data?.broker_groups ?? [];
  // Labels already in use: a taken one is said at the field, before the passkey, not refused after it.
  const existing = useLoad(() => allConnections(api).catch(() => [] as Connection[]), [api]);
  const [group, setGroup] = useState("");
  const [connector, setConnector] = useState("");
  const [labelChoice, setLabel] = useState<string>();
  // A member creates only personal connections (14 Roles): the gateway refuses them a shared one, so none is offered.
  const mayShare = mayRead(me?.scopes, "sharedConnections");
  // Until something is chosen it is the gateway's default: personal for the workspace's only member, who isn't asked.
  const [scopeChoice, setScope] = useState<"shared" | "personal">();
  const [askScope, setAskScope] = useState(false);
  const defaultScope = catalog.data?.default_scope ?? "shared";
  const alone = mayShare && defaultScope === "personal" && !askScope;
  const scope = mayShare ? (scopeChoice ?? defaultScope) : "personal";
  const [preset, setPreset] = useState<PresetChoice>("");
  const [config, setConfig] = useState<Record<string, string>>({});
  const [moreOpen, setMoreOpen] = useState(false);
  // A statement the owner is about to confirm (26 Owner-confirmed connections), decoded here from its own bytes.
  const [confirming, setConfirming] = useState<{ prep: Schemas["ConnectionConfirmation"]; st: connstatement.ConnectionStatement; body: Schemas["ConnectionCreate"]; revision: number } | null>(null);
  const revision = useRef(0);
  const invalidate = () => {
    revision.current++;
    setConfirming(null);
  };
  const firstAccess = useFirstAccountAccess(forAgent, invalidate);
  const [key] = useState(newKey);
  const stepUp = useStepUp();
  const { lang, t } = useText();
  const tc = t.create;
  const offers = (id: string) => (catalog.data?.items ?? []).some((x) => x.broker_group === id && x.connector === asked);
  const g = group || groups.find((x) => offers(x.id))?.id || groups[0]?.id || "";
  const connectors = useMemo(() => {
    const s = new Map<string, number>();
    for (const x of catalog.data?.items ?? []) if (x.broker_group === g) for (const v of x.versions) s.set(x.connector, Math.max(s.get(x.connector) ?? 0, Number(v.split(".")[0]) || 1));
    return [...s.entries()].sort();
  }, [catalog.data, g]);
  // A service asked for that isn't offered here is said, never replaced by another one.
  const missing = asked !== "" && connectors.length > 0 && !connectors.some(([id]) => id === asked);
  // Nothing is chosen for the person, unless there is one service only.
  const c = connector || (missing ? "" : asked && connectors.length ? asked : connectors.length === 1 ? connectors[0]![0] : "");
  const label = labelChoice ?? (c ? freeLabel(`${c}-account`, existing.data ?? []) : "");
  const item = catalog.data?.items.find((x) => x.broker_group === g && x.connector === c);
  const fields = item?.config ?? [];
  const templates = item?.fence ?? [];
  const values = Object.fromEntries(fields.map((f) => [f.name, config[f.name] ?? ""]));
  const folded = fields.filter((f) => advanced(f, templates));
  const sent = configBody(values);
  const configOK = fields.every((f) => valueValid(f, values[f.name] ?? ""));
  // A connector may declare settings no fence template uses (Google's sizes): they are asked for, with their
  // defaults, but never send the credential anywhere new, so only fence config asks for a confirmation.
  const takes = fenceFields(templates).length > 0;
  const provider = takes && wellKnown(fields, templates, values);
  // A group whose brokers take only confirmed creates (27) goes straight to the passkey confirmation; a refusal
  // (confirmation_required) leads there too.
  const confirmOnly = groups.find((x) => x.id === g)?.confirmation_required ?? false;
  const confirmFirst = (takes && !provider) || confirmOnly;
  const taken = label !== "" && (existing.data ?? []).some((x) => x.label === label && x.status !== "removed");
  const create = useAction(async () => {
    const preparing = revision.current;
    await firstAccess.save();
    if (revision.current !== preparing) return;
    const major = connectors.find(([id]) => id === c)?.[1] ?? 1;
    const body: Schemas["ConnectionCreate"] = { connector: c, major, label, broker_group: g, scope, ...(preset ? { shortcut: preset } : {}), ...(fields.length ? { config: sent } : {}) };
    // A self-hosted service, or a broker whose host asks for it: the owner confirms this exact connection with a
    // passkey, and the broker checks it.
    const prepare = async () => {
      try {
        const prep = await api.prepareConnectionConfirmation(body);
        if (revision.current !== preparing) return;
        const st = await connstatement.checkConnectionStatement(prep.statement, webauthn.challengeOf(prep.public_key), { label, connector: c, config: fields.length ? sent : {}, now: new Date() });
        if (revision.current === preparing) setConfirming({ prep, st, body, revision: preparing });
      } catch (e) {
        if (revision.current === preparing) throw e;
      }
    };
    if (confirmFirst) return prepare();
    const lines = [{ label: t.fields.label, value: label }, { label: t.fields.connector, value: c }, { label: t.fields.sharedOrPersonal, value: t.scope[scope] ?? scope }, ...fields.filter((f) => sent[f.name] !== undefined).map((f) => ({ label: f.name === "host" ? tc.host : f.name, value: sent[f.name] ?? "" })), { label: t.preset.label, value: preset || t.preset.asWorkspace }];
    try {
      const made = await api.createConnection(body, key, stepUp({ title: tc.stepUp, lines }));
      navigate(p`/connections/${made.id}` + (forAgent ? "?for_agent=1" : appLinkQuery(link.link)));
    } catch (e) {
      if (e instanceof ApiError && e.problem?.refusal === "confirmation_required") return prepare();
      throw e;
    }
  });
  const confirm = useAction(async () => {
    if (!confirming || confirming.revision !== revision.current) return;
    const cred = await ceremonies.get(webauthn.requestOptions(confirming.prep.public_key));
    if (confirming.revision !== revision.current) return;
    const made = await api.createConfirmedConnection({ ...confirming.body, confirmation: { statement: confirming.prep.statement, credential: webauthn.assertionJSON(cred) } }, key);
    navigate(p`/connections/${made.id}` + (forAgent ? "?for_agent=1" : appLinkQuery(link.link)));
  });
  const reset = (f: () => void) => {
    invalidate();
    f();
  };
  const setting = (f: ConfigField) => {
    const v = values[f.name] ?? "";
    if (statement(f)) {
      return (
        <div key={f.name} className="flex flex-col gap-1">
          <label className="flex items-center gap-2 text-sm font-medium">
            <input
              type="checkbox"
              className="size-4 accent-primary"
              checked={v === "yes"}
              onChange={(e) => reset(() => setConfig({ ...config, [f.name]: e.target.checked ? "yes" : "" }))}
              aria-describedby={`nc-config-${f.name}-hint`}
            />
            {f.name}
          </label>
          <p id={`nc-config-${f.name}-hint`} className="text-xs text-muted-foreground">
            {f.description}
          </p>
        </div>
      );
    }
    return (
      <Field key={f.name} label={f.name === "host" ? tc.host : f.name} htmlFor={`nc-config-${f.name}`} hint={configHint(f, tc)}>
        <Input
          id={`nc-config-${f.name}`}
          value={v}
          placeholder={f.default}
          onChange={(e) => reset(() => setConfig({ ...config, [f.name]: e.target.value.trim() }))}
          required={needed(f)}
          autoCapitalize="off"
          spellCheck={false}
          aria-invalid={v !== "" && !valueValid(f, v)}
        />
      </Field>
    );
  };
  return (
    <PageLang value={lang}>
    <div lang={lang} className="contents">
    <Page title={forAgent ? "Connect an account for my agent" : tc.title} description={forAgent ? "Choose what your agent may do, connect the account, then pair it on its own machine." : tc.description} actions={<BackLink to="/connections">{t.allConnections}</BackLink>}>
      <AppLinkNotice link={link} connector={c} lang={lang} />
      <p><Link to="/connections/website" className="underline underline-offset-2">Website</Link> — sign in to a site without an API.</p>
      <Card>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void create.run();
          }}
        >
          <CardContent className="flex flex-col gap-3 pt-4 sm:pt-6">
            {firstAccess.fields}
            <ErrorAlert error={catalog.error} />
            {catalog.loading && !catalog.data ? <Loading what={tc.loading} /> : null}
            {/* One group is the usual case: it is where the connection goes, nothing to choose. */}
            {groups.length > 1 ? (
              <Field label={tc.brokerGroup} htmlFor="nc-group" hint={tc.brokerGroupHint}>
                <Select id="nc-group" value={g} onChange={(e) => reset(() => setGroup(e.target.value))} required>
                  {groups.map((x) => (
                    <option key={x.id} value={x.id}>
                      {x.name}
                    </option>
                  ))}
                </Select>
              </Field>
            ) : null}
            {catalog.data && !connectors.length ? (
              <Alert variant="warning" data-testid="no-connectors">
                {groups.length > 1 ? tc.noServicesGroup : tc.noServices}
                {mayRead(me?.scopes, "brokers") ? (
                  <>
                    {tc.noServicesMore}
                    <Link to="/brokers" className="font-medium underline underline-offset-2">
                      {tc.goBrokers}
                    </Link>
                  </>
                ) : (
                  tc.noServicesAsk
                )}
              </Alert>
            ) : null}
            {missing ? (
              <Alert variant="warning" data-testid="not-offered">
                {tc.notOffered(serviceName(asked))}
              </Alert>
            ) : null}
            <Field
              label={tc.service}
              htmlFor="nc-connector"
              hint={groups.length > 1 ? tc.serviceHintGroup : tc.serviceHint(groups[0]?.name)}
            >
              <Select id="nc-connector" value={c} onChange={(e) => reset(() => setConnector(e.target.value))} required>
                {c ? null : <option value="">{tc.choose}</option>}
                {connectors.map(([id, major]) => (
                  <option key={id} value={id}>
                    {serviceName(id)}
                    {major > 1 ? ` v${major}` : ""}
                  </option>
                ))}
              </Select>
            </Field>
            {fields.filter((f) => !advanced(f, templates)).map(setting)}
            {takes ? <SendsTo urls={fillFence(templates, values, fields)} provider={provider} ready={configOK} t={tc} /> : null}
            {confirmOnly ? (
              <p className="text-sm text-muted-foreground" data-testid="confirm-only">
                {tc.confirmOnly}
              </p>
            ) : null}
            <Field label={t.fields.label} htmlFor="nc-label" hint={tc.labelHint(`${c || "service"}@${label || "label"}`)}>
              <Input
                id="nc-label"
                value={label}
                onChange={(e) => reset(() => setLabel(e.target.value))}
                pattern="[a-z0-9][a-z0-9\-]{0,62}"
                required
                autoCapitalize="off"
                spellCheck={false}
                aria-invalid={taken}
                aria-describedby={taken ? "nc-label-taken nc-label-hint" : "nc-label-hint"}
              />
              {taken ? (
                <p id="nc-label-taken" className="text-xs font-medium text-destructive" data-testid="label-taken">
                  {tc.taken(label)}
                </p>
              ) : null}
            </Field>
            {alone ? (
              <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-muted-foreground" data-testid="scope-alone">
                {tc.alone}
                <Button type="button" variant="outline" size="sm" onClick={() => reset(() => { setAskScope(true); setScope("shared"); })}>
                  {tc.aloneShare}
                </Button>
              </p>
            ) : (
              <Field label={t.fields.sharedOrPersonal} htmlFor="nc-scope" hint={mayShare ? tc.scopeHint : tc.scopeHintPersonal}>
                <Select id="nc-scope" value={scope} onChange={(e) => reset(() => setScope(e.target.value as "shared" | "personal"))}>
                  {mayShare ? <option value="shared">{t.scope.shared}</option> : null}
                  <option value="personal">{t.scope.personal}</option>
                </Select>
              </Field>
            )}
            {forAgent || !c ? null : <PresetField id="nc-preset" value={preset} onChange={(x) => reset(() => setPreset(x))} connector={c} ops={item?.ops} workspace={catalog.data?.workspace_permissions} />}
            {folded.length ? (
              // A value that can't be right opens it: the button below waits for that field.
              <details open={moreOpen || folded.some((f) => !valueValid(f, values[f.name] ?? ""))} onToggle={(e) => setMoreOpen(e.currentTarget.open)} className="rounded-md border px-3 py-2" data-testid="advanced-settings">
                <summary className="cursor-pointer text-sm font-medium marker:text-muted-foreground">
                  {tc.advanced}
                  <span className="block truncate text-xs font-normal text-muted-foreground">{tc.advancedHint(folded.map((f) => f.name).join(", "))}</span>
                </summary>
                <div className="flex flex-col gap-3 pt-3 pb-1">{folded.map(setting)}</div>
              </details>
            ) : null}
            <ErrorAlert error={create.error} />
          </CardContent>
          <CardFooter>
            {confirming ? null : (
              <Button type="submit" disabled={create.busy || !firstAccess.ready || !g || !c || !label || taken || !configOK}>
                {confirmFirst ? tc.continue : tc.submit}
              </Button>
            )}
          </CardFooter>
        </form>
      </Card>
      {confirming ? <ConfirmHost second={firstAccess.saved} st={confirming.st} broker={confirming.prep.broker} busy={confirm.busy} error={confirm.error} onConfirm={() => void confirm.run()} onCancel={invalidate} /> : null}
    </Page>
    </div>
    </PageLang>
  );
}

/** freeLabel is name, or name with the first number that no connection has yet. */
function freeLabel(name: string, existing: readonly Pick<Connection, "label" | "status">[]): string {
  const taken = new Set(existing.filter((x) => x.status !== "removed").map((x) => x.label));
  for (let n = 1; ; n++) {
    const l = n === 1 ? name : `${name}-${n}`;
    if (!taken.has(l)) return l;
  }
}

/** configHint is a config field's description, then what an empty value means: its default, or nothing (optional). */
function configHint(f: ConfigField, t: ConnPageText["create"]): string | undefined {
  const tail = f.default ? t.configDefault(f.default) : f.optional ? t.configOptional : "";
  return [f.description, tail].filter(Boolean).join(" ") || undefined;
}

/** SendsTo shows where the credential will be sent, filled from the typed values, and which path the host takes. */
function SendsTo({ urls, provider, ready, t }: { urls: string[]; provider: boolean; ready: boolean; t: ConnPageText["create"] }) {
  return (
    <div className="flex flex-col gap-1 rounded-md border p-3 text-sm" data-testid="sends-to">
      <p className="font-medium">{t.sendsTo}</p>
      <ul className="flex flex-col gap-0.5">
        {urls.map((u) => (
          <li key={u}>
            <Code>
              <PlainText text={u} max={200} />
            </Code>
          </li>
        ))}
      </ul>
      {!ready ? null : provider ? (
        <p className="text-muted-foreground">{t.provider}</p>
      ) : (
        <p className="text-muted-foreground">{t.ownServer}</p>
      )}
    </div>
  );
}

/** ConfirmHost shows what the owner confirms, from the statement's own bytes (not from what the gateway says beside
 * it), and asks for the passkey. */
function ConfirmHost({ second, st, broker, busy, error, onConfirm, onCancel }: { second: boolean; st: connstatement.ConnectionStatement; broker: string; busy: boolean; error: unknown; onConfirm: () => void; onCancel: () => void }) {
  const tc = useText().t.create;
  // It appears below the form, often below the window's edge, where the button that led here was.
  const card = useRef<HTMLDivElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => bringIntoView(card.current, heading.current), []);
  return (
    <Card ref={card} data-testid="confirm-host" className="scroll-mt-20">
      <CardHeader>
        <CardTitle ref={heading} tabIndex={-1} className="outline-none">{tc.confirmTitle}</CardTitle>
        <CardDescription>{second ? "1 of 2 saved: what your agent may do. This is 2 of 2, the connection. " : null}{tc.confirmBody}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-sm">
        <StatementDetails st={st} broker={broker} />
        <ErrorAlert error={error} />
      </CardContent>
      <CardFooter className="flex gap-2">
        <Button onClick={onConfirm} disabled={busy}>
          {busy ? tc.waitingPasskey : tc.confirmCreate}
        </Button>
        <Button variant="outline" onClick={onCancel} disabled={busy}>
          {tc.change}
        </Button>
      </CardFooter>
    </Card>
  );
}

/** StatementDetails is everything an owner's passkey confirms, from the statement's own bytes (26, 28): the
 * connection, its config, where the credential is sent, the whole ceiling, the broker and the expiry. */
export function StatementDetails({ st, broker }: { st: connstatement.ConnectionStatement; broker: string }) {
  const rec = st.rec;
  const { t } = useText();
  return (
    <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
      <dt className="text-muted-foreground">{t.fields.connection}</dt>
      <dd>
        <PlainText text={st.label} max={64} /> ({rec.connector} v{rec.major}, {t.scope[rec.scope] ?? rec.scope}, {rec.access === "read_write" ? t.statement.readWrite : t.statement.readOnly})
      </dd>
      {Object.entries(rec.config).map(([k, v]) => (
        <Fragment key={k}>
          <dt className="text-muted-foreground">{k === "host" ? t.details.host : k}</dt>
          <dd>
            <Code>
              <PlainText text={v} max={253} />
            </Code>
          </dd>
        </Fragment>
      ))}
      <dt className="text-muted-foreground">{t.details.credentialSentTo}</dt>
      <dd className="flex flex-col">
        {connstatement.fenceURLs(rec).map((u) => (
          <Code key={u}>
            <PlainText text={u} max={300} />
          </Code>
        ))}
      </dd>
      <ConfirmedCeiling c={rec.ceiling} />
      <dt className="text-muted-foreground">{t.statement.broker}</dt>
      <dd>
        <Code>{broker}</Code>
      </dd>
      <dt className="text-muted-foreground">{t.statement.validUntil}</dt>
      <dd>{when(new Date(st.exp * 1000).toISOString())}</dd>
    </dl>
  );
}

/** ConfirmedCeiling lists the whole ceiling the owner confirms, from the statement: what the connection may do. */
function ConfirmedCeiling({ c }: { c: connstatement.ConfirmedCeiling }) {
  const { me } = useSession();
  const { t } = useText();
  const s = t.statement;
  const tier = (v: string) => t.ceiling.tierNames[v as keyof typeof t.ceiling.tierNames] ?? v;
  // [test id, label, value]: the ids stay English whatever the page's language.
  const rows: [string, string, string][] = [
    ["operations", s.ops, c.ops.length === 1 && c.ops[0] === "*" ? s.allOps : c.ops.length ? c.ops.join(", ") : s.none],
    ["raw-http", s.raw, tier(c.raw)],
    ["mcp", s.mcp, tier(c.mcp)],
    ["rate", s.rate, s.rateValue(c.rate.rps, c.rate.burst, c.rate.concurrency)],
  ];
  if (c.rootPrincipals.length) rows.push(["root-principals", s.roots, c.rootPrincipals.map((x) => (x === me?.principal ? s.you(x) : x)).join(", ")]);
  if (c.files !== undefined) rows.push(["files", s.files, c.maxFileBytes === undefined ? c.files : s.upTo(c.files, c.maxFileBytes)]);
  return (
    <>
      {rows.map(([id, k, v]) => (
        <Fragment key={id}>
          <dt className="text-muted-foreground">{k}</dt>
          <dd data-testid={`confirm-ceiling-${id}`}>
            <PlainText text={v} max={400} />
          </dd>
        </Fragment>
      ))}
    </>
  );
}

/** stateLine says in a few words whether agents can use a connection now, and if not, what it waits for. */
export function stateLine(c: Pick<Connection, "status" | "health" | "health_code" | "account_label" | "health_checked_at">, lang: Lang = "en"): string {
  return connText[lang].line[connState(c)];
}

export function ConnectionDetail({ id }: { id: string }) {
  const { api, me } = useSession();
  const { loc } = useRouter();
  const conn = useLoad(() => api.getConnection(id), [api, id]);
  const c = conn.data?.data;
  const ready = !!c && connState(c) === "ready" && c.health === "ok";
  // Whether the account was connected on this page just now: what comes next then appears at its top, far above.
  const [arrived, setArrived] = useState(false);
  // A page opened without a credential leads with the place for it, and keeps it there.
  const [leads, setLeads] = useState<boolean>();
  if (c && leads === undefined) setLeads(connState(c) === "needs_credential");
  const signIn = useOAuthSignIn(id, c?.label ?? id, c ? accessOf(c) : undefined, c?.health_checked_at ?? null, conn.reload, loc.query, kindsOf(c ?? {}));
  const { lang, t } = useText();
  const d = t.details;
  if (conn.loading && !c) return <Loading what={t.loadingConnection} lang={lang} />;
  if (!c) {
    return (
      <Page title={t.connection}>
        <ErrorAlert error={conn.error} />
      </Page>
    );
  }
  if (c.connector === "browser" && (c.scope !== "personal" || c.owner === me?.principal)) return <BrowserProfileDetail id={id} />;
  // Another member's personal connection: its metadata, and for an owner or admin disabling or removing it
  // (offboarding). Its credential, sign-in, settings, checks and held mail are its owner's alone.
  if (c.scope === "personal" && c.owner !== me?.principal) {
    return (
      <PageLang value={lang}>
        <div lang={lang} className="contents" data-testid="connection-page">
          <Page title={c.label} description={serviceName(c.connector)} actions={<BackLink to="/connections">{t.allConnections}</BackLink>}>
            <ErrorAlert error={conn.error} />
            <PersonalMetadata c={c} manager={isManager(me)} />
            {isManager(me) ? <Lifecycle c={c} onDone={conn.reload} offboarding={c.owner_name ?? c.owner ?? "another member"} /> : null}
          </Page>
        </div>
      </PageLang>
    );
  }
  const credential = c.status === "active" && !c.deleted_at_broker && !hostKeepsCredential(c) ? <Credential c={c} onDone={() => { if (!ready) setArrived(true); conn.reload(); }} signIn={signIn} reconnect={connState(c) === "reconnect"} /> : null;
  return (
    <PageLang value={lang}>
    <div lang={lang} className="contents" data-testid="connection-page">
    <Page title={c.label} description={
        // The account is the service's text: shown through PlainText (22 Untrusted text), as everywhere else.
        <span data-testid="page-account">
          {serviceName(c.connector)} · {c.account_label ? <AccountWho c={c} viewer={me?.principal} max={80} lang={lang} /> : accountUnknown(c) ? t.accountUnknown : t.noAccountYet}
        </span>
      } actions={<BackLink to="/connections">{t.allConnections}</BackLink>}>
      {signIn.outcome && (signIn.outcome.result !== "connected" || signIn.verified || confirmed(signIn.pending, c)) ? <OAuthOutcomeBanner c={c} o={signIn.outcome} signIn={signIn} /> : null}
      <ErrorAlert error={conn.error} />
      {ready ? <FirstAgent connection={c} requested={loc.query.get("for_agent") === "1"} arrived={arrived} /> : loc.query.get("for_agent") === "1" ? <Alert>Connect the account below. Pairing your agent comes next; this connection stays here if you need to return later.</Alert> : null}
      {c.no_access ? <Alert data-testid="no-access">{connText[lang].noAccessHint}</Alert> : null}
      <AppAccess c={c} query={loc.query} lang={lang} />
      <AdminTokenWarning c={c} lang={lang} />
      {c.scope === "personal" ? <KeptNotice c={c} lang={lang} onFollowed={conn.reload} /> : null}
      <PersonSharedWarning c={c} lang={lang} onChanged={() => conn.reload({ background: true })} />
      <AtAGlance c={c} credentialHere={c.status === "active" && !hostKeepsCredential(c)} />
      {leads ? credential : null}
      <Card>
        <CardContent className="pt-4 sm:pt-6">
          <dl className="grid min-w-0 gap-x-4 gap-y-0.5 text-sm max-sm:[&>dd]:mb-2 sm:grid-cols-[auto_1fr] sm:gap-y-1" data-testid="connection-details">
            <dt className="text-muted-foreground">{d.status}</dt>
            <dd>
              <Badge variant={statusVariant(c.status)}>{t.status[c.status] ?? c.status}</Badge>
              {c.lock ? (
                <Badge variant="outline" className="ml-2" data-testid="locked-badge">
                  {lockText(c.lock, lang)}
                </Badge>
              ) : null}
            </dd>
            <dt className="text-muted-foreground">{d.service}</dt>
            <dd>
              {serviceName(c.connector)}{" "}
              <span className="text-muted-foreground">
                ({c.connector} v{c.connector_major}, {t.scope[c.scope] ?? c.scope}, {c.origin === "local" ? d.createdAtBroker : d.createdHere})
              </span>
            </dd>
            <dt className="text-muted-foreground">{d.account}</dt>
            <dd data-testid="account-who">{c.account_label ? <AccountWho c={c} viewer={me?.principal} lang={lang} /> : <span className="text-muted-foreground">{accountUnknown(c) ? t.accountUnknown : d.noCredential}</span>}</dd>
            <dt className="text-muted-foreground">{d.health}</dt>
            <dd>
              <HealthLine c={c} onChecked={conn.reload} />
            </dd>
            {showsHistory(c) ? (
              <>
                <dt className="text-muted-foreground">{d.history}</dt>
                <dd data-testid="connection-history">
                  {c.abilities?.history?.permitted ? d.historyOpen : <PlainText text={c.abilities?.history?.detail ?? ""} max={400} />}
                </dd>
              </>
            ) : null}
            {c.abilities?.socket_mode_events ? (
              <>
                <dt className="text-muted-foreground">{d.socketModeEvents}</dt>
                <dd data-testid="connection-socket-mode-events">
                  <PlainText text={c.abilities.socket_mode_events.detail ?? ""} max={400} />
                </dd>
              </>
            ) : null}
            {c.abilities?.agents ? (
              <>
                <dt className="text-muted-foreground">{d.agents}</dt>
                <dd data-testid="connection-agents" className="flex flex-col gap-1">
                  <AgentsRule a={c.abilities.agents} d={d} />
                </dd>
              </>
            ) : null}
            <dt className="text-muted-foreground">{d.id}</dt>
            <dd>
              <Code>{c.id}</Code>
            </dd>
            <dt className="text-muted-foreground">{d.brokerGroup}</dt>
            <dd>
              <Code>{c.broker_group}</Code>
            </dd>
            <dt className="text-muted-foreground">{d.created}</dt>
            <dd>{when(c.created_at)}</dd>
            <dt className="text-muted-foreground">{d.activity}</dt>
            <dd>
              {/* The audit log filtered to this connection: what agents called through it and what changed. */}
              <Link to={`/audit?${new URLSearchParams({ connection: c.id }).toString()}`} className="font-medium underline underline-offset-2" data-testid="connection-activity">
                {d.activityLink}
              </Link>
            </dd>
            {Object.entries(c.config ?? {}).map(([k, v]) => (
              <Fragment key={k}>
                <dt className="text-muted-foreground">{k === "host" ? d.host : k}</dt>
                <dd>
                  <Code>
                    <PlainText text={v} max={253} />
                  </Code>
                  {/* Only of a setting that is part of an address: another one says nothing about the host. */}
                  {k === "host" || c.fence?.some((f) => f.includes(v)) ? <span className="block text-xs text-muted-foreground">{d.fixedHost}</span> : null}
                </dd>
              </Fragment>
            ))}
            {c.fence?.length ? (
              <>
                <dt className="text-muted-foreground">{d.credentialSentTo}</dt>
                <dd className="flex flex-col" data-testid="connection-fence">
                  {c.fence.map((u) => (
                    <Code key={u}>
                      <PlainText text={u} max={300} />
                    </Code>
                  ))}
                </dd>
              </>
            ) : null}
          </dl>
        </CardContent>
      </Card>
      {c.status === "pending" ? <Adopt c={c} onDone={conn.reload} /> : null}
      {c.stored_ceiling && (c.status === "active" || c.status === "disabled") ? <AgentsMayDo c={c} /> : null}
      {c.status === "active" && !c.deleted_at_broker && hostKeepsCredential(c) ? <Locked c={c} /> : null}
      {leads ? null : credential}
      {c.status === "active" && !c.deleted_at_broker && !hostKeepsCredential(c) ? <MCPSignIn c={c} signIn={signIn} onDone={conn.reload} /> : null}
      {c.status === "active" && c.stored_ceiling && c.stored_ceiling.mcp !== "deny" ? <VendorTools c={c} lang={lang} /> : null}
      {c.status !== "removed" ? <ConnectionWatches c={c} /> : null}
      {c.status === "active" && holdsMail(c) ? <HeldMail c={c} /> : null}
      {/* Both read the workspace's policy, which a member may not. */}
      {mayRead(me?.scopes, "policy") ? <ConnectionLocks c={c} /> : null}
      {c.status === "active" && mayRead(me?.scopes, "policy") ? <ExplicitOps c={c} /> : null}
      {c.stored_ceiling && c.status !== "removed" ? <CeilingCard c={c} etag={conn.data?.etag} onDone={conn.reload} /> : null}
      {c.status === "active" || c.status === "disabled" ? <Refresh c={c} signIn={signIn} onDone={conn.reload} /> : null}
      {c.status === "active" || c.status === "disabled" ? <Rename c={c} onDone={conn.reload} /> : null}
      <Lifecycle c={c} onDone={conn.reload} />
    </Page>
    </div>
    </PageLang>
  );
}

/**
 * AtAGlance opens a connection's page with what the owner most often came for: whether agents can use it and, if not,
 * the one next step; how far the broker lets it go (read only or read and write, and how to widen that); and the name
 * agents use for it. In the browser's language (langOf), as the list is.
 */
function AtAGlance({ c, credentialHere }: { c: Connection; credentialHere: boolean }) {
  const lang = useMemo(() => pageLang(), []);
  const t = connText[lang];
  const g = glanceText[lang];
  const nothing = useNoChanges(c);
  const shut = nothing === undefined ? [] : notOpen(c);
  const st = connState(c);
  const access = c.status === "active" || c.status === "disabled" ? accessOf(c) : undefined;
  const ref = connRef(c);
  const [copied, setCopied] = useState(false);
  const next =
    (st === "reconnect" || st === "needs_credential") && credentialHere ? (
      <Button asChild size="sm" variant={st === "reconnect" ? "default" : "outline"}>
        <a href="#credential">{st === "reconnect" ? g.reconnect : g.setUp}</a>
      </Button>
    ) : st === "broker_offline" ? (
      <Button asChild size="sm" variant="outline">
        <Link to={c.broker ? p`/brokers/${c.broker}` : "/brokers"}>{g.openBroker}</Link>
      </Button>
    ) : st === "pending" ? (
      <Button asChild size="sm" variant="outline">
        <a href="#adopt">{g.adopt}</a>
      </Button>
    ) : null;
  return (
    <Card lang={lang} data-testid="at-a-glance" className={broken(st) ? "border-destructive/60" : undefined}>
      <CardContent className="flex flex-col gap-4 pt-4 sm:pt-6">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <p className="flex items-start gap-2 text-sm">
            <StateBadge state={st} text={t.badge[st]} />
            <span className={broken(st) ? "text-destructive" : undefined} data-testid="state-line">
              {t.line[st]}
            </span>
          </p>
          {next ? <div className="shrink-0">{next}</div> : null}
        </div>
        <dl className="grid gap-3 text-sm sm:grid-cols-2">
          {access ? (
            <div className="flex flex-col gap-1" data-testid="glance-access">
              <dt className="text-muted-foreground">{g.access}</dt>
              <dd className="flex flex-col gap-1">
                <span className="font-medium">{t.access[access]}</span>
                <span className="text-xs text-muted-foreground">
                  {t.accessHint[access]}
                </span>
                {shut.length ? (
                  <span className="text-xs text-muted-foreground" data-testid="glance-not-open">
                    {nothing ? g.nothingToOpen : g.notOpen(shut)}
                  </span>
                ) : null}
                {shut.length && !nothing && !c.deleted_at_broker ? <OpenOnHost c={c} shut={shut} testid="glance-widen" /> : null}
              </dd>
            </div>
          ) : null}
          <div className="flex flex-col gap-1">
            <dt className="text-muted-foreground">{t.agentsName}</dt>
            <dd className="flex flex-col gap-1">
              <span className="flex flex-wrap items-center gap-2">
                <Code data-testid="glance-ref">
                  <PlainText text={ref} max={80} />
                </Code>
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-7 px-2"
                  aria-label={t.copyRefLabel(ref)}
                  onClick={() => void navigator.clipboard?.writeText(ref).then(() => setCopied(true))}
                >
                  {copied ? t.copiedRef : t.copyRef}
                </Button>
                <span role="status" className="sr-only">
                  {copied ? t.copiedRef : ""}
                </span>
              </span>
              <span className="text-xs text-muted-foreground">{g.refHint(c.connector)}</span>
            </dd>
          </div>
        </dl>
      </CardContent>
    </Card>
  );
}

/** useNoChanges is noChanges for connection c by the settings in force; undefined while they load. Who can't read them goes by
 * the shortcut the connection was made with. */
function useNoChanges(c: Connection): boolean | undefined {
  const { api, me } = useSession();
  const reads = mayRead(me?.scopes, "policy");
  const own = c.scope === "personal";
  const settings = useLoad(async () => {
    const [view, entry] = await Promise.all([reads ? api.getPermissions() : undefined, own ? api.getPersonalPolicy(c.id) : undefined]);
    return { service: view?.data.services.find((s) => s.connection_id === c.id), shortcut: entry?.data.shortcut };
  }, [api, c.id, reads, own]);
  if (settings.loading && !settings.data) return undefined;
  if (!settings.data?.service && !settings.data?.shortcut) return c.preset_hint === "read-only";
  return noChanges(settings.data.service, settings.data.shortcut);
}

/**
 * OpenOnHost is how a connection is opened for changes: the command for its broker's host, why it is there, and the rest
 * behind a detail. Not before it has an account: opened first, the broker would refuse to connect one from here (06 Local
 * connections and the gateway). shut is what the page has just named as closed.
 */
function OpenOnHost({ c, shut, testid }: { c: Connection; shut?: readonly Reach[]; testid: string }) {
  const t = openText[pageLang()];
  if (!c.account_id) {
    return (
      <p className="text-xs text-muted-foreground" data-testid={`${testid}-later`}>
        {t.accountFirst}
      </p>
    );
  }
  return (
    <div className="flex flex-col gap-1.5" data-testid={testid}>
      <Command label={shut?.length === Object.keys(reach).length ? t.runThem : t.run} command={c.local_ceiling_command} />
      <p className="text-xs text-muted-foreground">{t.why}</p>
      <details className="text-xs text-muted-foreground">
        <summary className="cursor-pointer">{t.more}</summary>
        <ul className="mt-1.5 flex list-disc flex-col gap-1 pl-4">
          <li>{t.stays}</li>
          <li>{t.where}</li>
          <li>
            {t.compose[0]}
            <Code>docker compose exec broker /usr/local/bin/kelso</Code>
            {t.compose[1]}
            <Code>kelso-broker</Code>.
          </li>
          <li>{t.older}</li>
          <li>{t.next}</li>
        </ul>
      </details>
    </div>
  );
}

const openText = {
  en: {
    accountFirst: "Connect the account first; then this page shows how to open it for changes.",
    run: "This opens changes, file uploads, requests kelso doesn't recognise and the service's own tools. Run it on the computer where kelso's broker runs:",
    runThem: "To open them, run this on the computer where kelso's broker runs:",
    why: "It only works there, so that somebody who breaks into the gateway can't open it.",
    more: "More about this command",
    stays: "The connection's list of actions, its rates, people and file size stay, and your permission settings still decide each call.",
    where: "The broker runs where kelso was installed, unless you added another.",
    compose: ["With Docker Compose, run it in the install directory, with ", " in place of "],
    older: "If the broker doesn't know --allow-changes, update it first.",
    next: "A broker joined with --allow-changes opens new connections by itself, so later ones don't need this.",
  },
} satisfies Record<Lang, unknown>;

const reach: Record<Reach, string> = { writes: "changes", uploads: "file uploads", raw: "requests kelso doesn't recognise", tools: "the service's own tools" };

const glanceText = {
  en: {
    reconnect: "Reconnect",
    setUp: "Set up the credential",
    openBroker: "Open the broker",
    adopt: "Adopt it",
    access: "The broker allows",
    notOpen: (shut: readonly Reach[]) => `Closed for this connection: ${shut.map((r) => reach[r]).join(", ")}.`,
    nothingToOpen: "The permissions allow no changes, so nothing needs opening.",
    refHint: (svc: string) => `In kelso call, the CLI and MCP, with --account. A CLI profile can add an alias of its own, such as ${svc}@work.`,
  },
} satisfies Record<Lang, unknown>;

/**
 * AgentsMayDo is what an agent may do with this connection, in the connector's own action names, by category (30
 * Categories): the actions the broker's ceiling lets through, and how many it blocks. Whether an allowed action runs
 * on its own or asks first is the permission settings' to say; the shortcut the connection was adopted with is shown
 * when the gateway kept it.
 */
function AgentsMayDo({ c }: { c: Connection }) {
  const { api } = useSession();
  const cat = useLoad(() => api.listConnectors(), [api]);
  const ops = cat.data?.items.find((x) => x.broker_group === c.broker_group && x.connector === c.connector)?.ops;
  const { lang, t: all } = useText();
  const t = all.may;
  const pt = presetText(lang);
  if (cat.error || (!ops && cat.loading)) return null;
  const byTier = opsByTier(ops ?? []);
  const ceiling = c.stored_ceiling!;
  const preset = (presets as readonly string[]).includes(c.preset_hint ?? "") ? (c.preset_hint as Preset) : undefined;
  return (
    <Card data-testid="agents-may-do">
      <CardHeader>
        <CardTitle>{t.title}</CardTitle>
        <CardDescription>{t.description(c.status === "disabled", serviceName(c.connector), preset)}</CardDescription>
      </CardHeader>
      <CardContent>
        <ul className="flex flex-col divide-y rounded-md border">
          {pt.tiers.map((tier) => {
            const every = byTier[tier.id];
            if (!every.length) return null;
            const allowed = every.filter((o) => withinCeiling(o, ceiling));
            const blocked = every.length - allowed.length;
            const outcome = preset ? pt.outcome[presetOutcomes[preset][tier.id]] : undefined;
            return (
              <li key={tier.id} className="flex flex-col gap-1.5 px-3 py-2.5" data-testid={`may-${tier.id}`}>
                <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
                  <span className="text-sm font-medium">
                    {tier.name} <span className="font-normal text-muted-foreground">({tier.what})</span>
                  </span>
                  <span className="flex flex-wrap items-center gap-1.5">
                    {/* What the shortcut would do means nothing when the ceiling lets none of the kind through:
                        "Runs, 0 of 8" read as if writes ran. Say the ceiling blocks them instead. */}
                    {!allowed.length ? (
                      <Badge variant="outline" title={t.blockedTitle} data-testid="blocked-by-ceiling">
                        {t.blocked}
                      </Badge>
                    ) : outcome ? (
                      <Badge variant={outcome.tone} title={outcome.detail}>
                        {outcome.label}
                      </Badge>
                    ) : null}
                    <span className="text-xs text-muted-foreground">{t.count(allowed.length, every.length)}</span>
                  </span>
                </div>
                {allowed.length ? (
                  <ul className="flex flex-wrap gap-1" aria-label={t.allowedList(tier.name)}>
                    {allowed.map((o) => (
                      <li key={o.id} className="rounded-md bg-muted px-2 py-0.5 text-xs" title={o.id}>
                        {o.title && o.title !== o.id ? o.title : opTitle(o.id)}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs text-muted-foreground">{ceiling.access === "read" && tier.id !== "read" ? t.noneReadOnly : t.none}</p>
                )}
                {allowed.length && blocked ? <p className="text-xs text-muted-foreground">{t.moreBlocked(blocked)}</p> : null}
                {/* A person's chat account: what it sends goes out as them, which "Send as you" governs too (30). */}
                {tier.id === "outward" && allowed.length && preset && c.account_kind === "person" ? (
                  <p className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground" data-testid="may-send-as-you">
                    <span className="font-medium text-foreground">{t.sendAsYou}:</span>
                    <Badge variant={pt.outcome[sendAsYouOutcome(preset)].tone} title={pt.outcome[sendAsYouOutcome(preset)].detail}>
                      {pt.outcome[sendAsYouOutcome(preset)].label}
                    </Badge>
                    <span>{t.sendAsYouHint}</span>
                  </p>
                ) : null}
              </li>
            );
          })}
        </ul>
      </CardContent>
    </Card>
  );
}

/**
 * ConnectionLocks shows the active policy's locks on this connection (masking.locks): what never
 * reaches agents from it, whatever the other rules say. A connection without one shows nothing.
 */
function ConnectionLocks({ c }: { c: Connection }) {
  const { api } = useSession();
  const active = useLoad(() => api.getActivePolicy(), [api]);
  const locks = docLocks(active.data?.data.document).filter((l) => l.connection === c.id);
  if (!locks.length) return null;
  return (
    <Card data-testid="connection-locks">
      <CardHeader>
        <CardTitle>Locked from agents</CardTitle>
        <CardDescription>
          The active policy&apos;s lock on this connection: whatever the other rules say, this never reaches agents. Removing it on the <Link to="/policy">Policy</Link> page needs your passkey.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <ul className="flex flex-col gap-1 text-sm">
          {locks.map((l, i) => (
            <li key={i}>
              <PlainText text={policyLockText(l)} max={300} />
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}

/**
 * ExplicitOps lists the connector's explicit ops (their category alone doesn't allow them) with what the active policy does
 * with each on this connection, from the engine's own matchers (policyCoverage): a glob or a kind-only rule counts,
 * and the permission settings' asks and refusals apply. "Add rule" opens the Policy page with a rule drafted that allows exactly that op
 * here, nothing wider; the admin tests, saves and activates it there.
 */
function ExplicitOps({ c }: { c: Connection }) {
  const { api } = useSession();
  const data = useLoad(() => api.policyCoverage({ connection: c.id }), [api, c.id]);
  const items = data.data?.items ?? [];
  const { lang, t } = useText();
  const cov = coverageTextOf(lang);
  if (data.loading && !data.data) return null;
  if (!data.error && items.length === 0) return null;
  return (
    <Card data-testid="explicit-ops">
      <CardHeader>
        <CardTitle>{t.explicit.title}</CardTitle>
        <CardDescription>{t.explicit.description}</CardDescription>
      </CardHeader>
      <CardContent>
        <ErrorAlert error={data.error} />
        <ul className="flex flex-col divide-y rounded-md border text-sm">
          {items.map((o) => {
            const ct = cov[o.status];
            return (
              <li key={o.op} className="flex flex-col gap-1 px-3 py-2 sm:flex-row sm:items-center sm:gap-3" data-testid={`explicit-op-${o.op}`}>
                <span className="flex min-w-0 flex-col">
                  <span>{o.title}</span>
                  <Code className="w-fit text-xs">{o.op}</Code>
                </span>
                <span className="flex flex-col gap-1 sm:ml-auto sm:items-end">
                  <span className="flex items-center gap-2">
                    <Badge variant={ct.tone} title={ct.detail}>
                      {ct.label}
                    </Badge>
                    {o.status === "needs_rule" || o.status === "conditional" ? (
                      <Button asChild size="sm" variant="outline">
                        <Link to={`/policy?${new URLSearchParams({ draft: "allow_op", connection: c.id, op: o.op }).toString()}`}>{t.explicit.addRule}</Link>
                      </Button>
                    ) : null}
                  </span>
                  {o.reason ? (
                    <span className="text-xs text-muted-foreground" data-testid="coverage-reason">
                      <PlainText text={o.reason} max={200} />
                    </span>
                  ) : o.rules.length ? (
                    <span className="text-xs text-muted-foreground">
                      <PlainText text={showNames(new Map([[c.id, `${c.connector}@${c.label}`]]), coverageRules(o, lang))} max={300} />
                    </span>
                  ) : (
                    <span className="text-xs text-muted-foreground">{ct.detail}</span>
                  )}
                </span>
              </li>
            );
          })}
        </ul>
      </CardContent>
    </Card>
  );
}

/** healthText is the plain-language state of a connection's credential, from the last identity probe (the broker's
 * refusal codes, 06 Identity probe; broker_unavailable). */
export function healthText(c: Pick<Connection, "health" | "health_code"> & Partial<Pick<Connection, "account_label">>, lang: Lang = "en"): { label: string; detail: string; tone: "secondary" | "destructive" | "warning" | "outline" } {
  const t = connPageText[lang].health;
  switch (c.health) {
    case "ok":
      return { label: t.ok, detail: t.okDetail, tone: "secondary" };
    case "failing":
      return { label: t.failed, detail: t.failedDetail(t.codes[c.health_code ?? ""] ?? t.refusedFallback, c.health_code), tone: "destructive" };
    case "offline":
      return { label: t.offline, detail: t.offlineDetail, tone: "warning" };
    default:
      // An account the broker recorded when its host set the credential: known, just not checked from here.
      if (c.account_label) return { label: t.notChecked, detail: t.notCheckedDetail, tone: "outline" };
      return { label: t.unknown, detail: t.unknownDetail, tone: "outline" };
  }
}

/**
 * PasteDisclosure holds the token form. Under an OAuth app wizard it is folded: the sign-in is the path the page leads
 * with, and a pasted token (sealed in this browser, so only as safe as this page) is the alternative a click away.
 * Without a wizard it is the form itself, open.
 */
function PasteDisclosure({ folded, children }: { folded: boolean; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const { t } = useText();
  if (!folded) return <div className="border-t pt-4">{children}</div>;
  return (
    <details open={open} onToggle={(e) => setOpen(e.currentTarget.open)} className="border-t pt-4" data-testid="paste-token">
      <summary className="cursor-pointer text-sm font-semibold marker:text-muted-foreground">{t.credential.pasteInstead}</summary>
      <div className="mt-3">{children}</div>
    </details>
  );
}

/** maxCheckTimeout is the longest check timeout a gateway allows (--check-timeout at most 2 m, the longest a broker
 * runs a request; WorkspaceSettings.check_timeout_ms's maximum). */
export const maxCheckTimeout = 120_000;

/** checkMargin is how much longer than the gateway's check timeout this page waits for Check now: the gateway gives
 * up on a silent broker after its check timeout and answers that it is offline, and the margin is that answer's way
 * back. Past it, the gateway itself didn't answer. */
export const checkMargin = 15_000;

/** checkWait bounds how long this page waits for Check now: the gateway's check timeout (the workspace settings'
 * check_timeout_ms, its --check-timeout) plus checkMargin, so the page never gives up on a check the gateway still
 * waits for. While the timeout isn't known (the settings haven't loaded, a gateway before the field) it waits as long
 * as the longest a gateway allows. An admin's check is recorded even if the page stops waiting (reloading shows it),
 * a member's unrecorded probe is not. */
export function checkWait(checkTimeoutMs?: number): number {
  const tmo = checkTimeoutMs !== undefined && checkTimeoutMs > 0 ? Math.min(checkTimeoutMs, maxCheckTimeout) : maxCheckTimeout;
  return tmo + checkMargin;
}

/** withTimeout settles as p does, or rejects with message after ms. */
export function withTimeout<T>(p: Promise<T>, ms: number, message: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([p, new Promise<never>((_, reject) => (timer = setTimeout(() => reject(new Error(message)), ms)))]).finally(() => clearTimeout(timer));
}

/** HealthLine: "connected as <account> · checked <time> · ok/failed", what that means, and Check now. */
function HealthLine({ c, onChecked }: { c: Connection; onChecked: () => void }) {
  const { api } = useSession();
  const { lang, t: all } = useText();
  const t = all.health;
  // After a few seconds the button says what it waits for, and that the wait is bounded.
  const [slow, setSlow] = useState(false);
  // The gateway's check timeout, which bounds how long Check now waits (checkWait).
  const settings = useLoad(() => api.getWorkspaceSettings(), [api]);
  const checkTmo = settings.data?.check_timeout_ms;
  const check = useAction(async () => {
    const tm = setTimeout(() => setSlow(true), 3000);
    try {
      await withTimeout(api.checkConnection(c.id), checkWait(checkTmo), t.gatewaySilent);
      onChecked();
    } finally {
      clearTimeout(tm);
      setSlow(false);
    }
  });
  const h = healthText(c, lang);
  return (
    <div className="flex flex-col gap-1.5">
      {/* The verdict first, then the account and the time as one sentence that wraps as text: on a phone the parts
          no longer land on separate lines with a stray separator. */}
      <p className="flex flex-wrap items-start gap-x-2 gap-y-1" data-testid="health-line">
        <Badge variant={h.tone} className="shrink-0">{h.label}</Badge>
        <span className="min-w-0 [overflow-wrap:anywhere]">
          {c.account_label ? (
            <>
              {t.connectedAs} <PlainText escaped={c.account_label} />,{" "}
            </>
          ) : null}
          <span title={c.health_checked_at ? when(c.health_checked_at) : undefined}>{c.health_checked_at ? t.checked(relative(c.health_checked_at, undefined, lang)) : t.notCheckedYet}</span>
        </span>
      </p>
      <p className="text-xs text-muted-foreground">{h.detail}</p>
      {c.status === "active" ? (
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="outline" onClick={() => void check.run()} disabled={check.busy} aria-describedby={c.account_id || c.health_checked_at ? undefined : "check-before-credential"}>
            {check.busy ? t.checking : t.checkNow}
          </Button>
          {check.busy && slow ? (
            <span role="status" className="text-xs text-muted-foreground" data-testid="check-slow">
              {t.slow(checkTmo)}
            </span>
          ) : null}
          {/* Kept, not hidden: a credential set on the broker host is only seen here after a check. */}
          {c.account_id || c.health_checked_at ? null : (
            <span id="check-before-credential" className="text-xs text-muted-foreground" data-testid="check-before-credential">
              {t.noCredentialHint}
            </span>
          )}
        </div>
      ) : null}
      <ErrorAlert error={check.error} />
    </div>
  );
}

/** PresetField picks the connection's permission shortcut (30 Shortcuts), or none: then it follows the workspace. A
 * shortcut is explained with the connector's own ops: for each action category, what an agent's call does and who
 * decides. */
function PresetField({ id, value, onChange, connector, ops, workspace }: { id: string; value: PresetChoice; onChange: (p: PresetChoice) => void; connector: string; ops?: Schemas["ConnectorOp"][]; workspace?: Schemas["WorkspacePermissions"] }) {
  const { me } = useSession();
  const { lang, t: all } = useText();
  const t = all.preset;
  return (
    <Field label={t.label} htmlFor={id}>
      <Select id={id} value={value} onChange={(e) => onChange(e.target.value as PresetChoice)} aria-describedby={`${id}-explain`}>
        <option value="">{t.asWorkspace}</option>
        {/* Named as on the permission settings page, with the id the API and the CLI use. */}
        {presets.map((x) => (
          <option key={x} value={x}>
            {permText[lang].shortcut[x]} ({x}){x === defaultPreset ? `, ${permText[lang].default}` : ""}
          </option>
        ))}
      </Select>
      {value ? <PresetExplainer id={`${id}-explain`} value={value} connector={connector} ops={ops} /> : (
        <div id={`${id}-explain`} data-testid="preset-as-workspace" className="mt-2 flex flex-col gap-2 text-sm text-muted-foreground">
          <p>
            {t.asWorkspaceExplain}{" "}
            {mayRead(me?.scopes, "policy") ? (
              <Link to="/settings/permissions" className="font-medium underline underline-offset-4">
                {t.openWorkspace}
              </Link>
            ) : null}
          </p>
          {workspace ? <WorkspaceExplainer workspace={workspace} connector={connector} ops={ops} /> : null}
        </div>
      )}
    </Field>
  );
}

function PresetExplainer({ id, value, connector, ops }: { id: string; value: Preset; connector: string; ops?: Schemas["ConnectorOp"][] }) {
  const { lang, t: all } = useText();
  const t = all.preset;
  return (
    <TierList id={id} testid="preset-explainer" outcomes={presetOutcomes[value]} connector={connector} ops={ops} footer={t.footer}>
      <span className="font-medium text-foreground">{value}</span>: {t.explain(presetText(lang).summary[value])} <span className="font-medium text-foreground">{value}</span>
      {connector ? t.withService(connector) : null}
      {t.byCategory}
    </TierList>
  );
}

/** WorkspaceExplainer is what the workspace's permissions, which the connection will follow, do now. */
function WorkspaceExplainer({ workspace, connector, ops }: { workspace: Schemas["WorkspacePermissions"]; connector: string; ops?: Schemas["ConnectorOp"][] }) {
  const { lang, t: all } = useText();
  const t = all.preset;
  const shortcut = presets.find((x) => x === workspace.shortcut);
  const p = permText[lang];
  // Marked actions have their row among the tiers.
  const reach = (["unknown", "tool_definitions", "sensitive"] as const).filter((f) => workspace[f] !== strictReach[f]).map((f) => `${p.reach[f].name}: ${p.reachValue[workspace[f]]}`);
  return (
    <TierList testid="workspace-explainer" outcomes={workspaceOutcomes(workspace)} connector={connector} ops={ops} footer={[...(reach.length ? [t.workspaceReach(reach.join("; "))] : []), t.workspaceFooter].join(" ")}>
      {t.workspaceNow(shortcut ? permText[lang].shortcut[shortcut] : t.workspaceCustom)}
      {connector ? t.withService(connector) : null}
      {t.byCategory}
    </TierList>
  );
}

/** TierList says, for each action category, what an agent's call does and who decides, with the connector's own ops. */
function TierList({ id, testid, outcomes, connector, ops, footer, children }: { id?: string; testid: string; outcomes: Record<Tier, Outcome>; connector: string; ops?: Schemas["ConnectorOp"][]; footer: string; children: ReactNode }) {
  const byTier = opsByTier(ops ?? []);
  const { lang, t: all } = useText();
  const t = all.preset;
  const pt = presetText(lang);
  return (
    <div id={id} data-testid={testid} className={`${id ? "mt-2 " : ""}rounded-md border`}>
      <p className="border-b px-3 py-2 text-sm text-muted-foreground">{children}</p>
      <ul className="divide-y">
        {pt.tiers.map((tier) => {
          const o = pt.outcome[outcomes[tier.id]];
          const ex = byTier[tier.id];
          return (
            <li key={tier.id} data-testid={`preset-tier-${tier.id}`} className="flex flex-col gap-1 px-3 py-2 sm:flex-row sm:items-start sm:justify-between sm:gap-4">
              <div className="min-w-0 sm:flex-1">
                <div className="text-sm font-medium">
                  {tier.name} <span className="font-normal text-muted-foreground">({tier.what})</span>
                </div>
                <div className="text-xs text-muted-foreground">{ops === undefined ? null : ex.length === 0 ? t.noneIn(connector || t.thisConnector) : `${ex.slice(0, 3).map((x) => x.title).join(", ")}${ex.length > 3 ? t.andMore(ex.length - 3) : ""}.`}</div>
              </div>
              <div className="flex flex-col gap-0.5 sm:w-64 sm:shrink-0 sm:items-end">
                <Badge variant={o.tone}>{o.label}</Badge>
                <span className="text-xs text-muted-foreground sm:text-right">{o.detail}</span>
              </div>
            </li>
          );
        })}
      </ul>
      <p className="border-t px-3 py-2 text-xs text-muted-foreground">{footer}</p>
    </div>
  );
}

function Adopt({ c, onDone }: { c: Connection; onDone: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const [label, setLabel] = useState(c.label);
  const [scopeChoice, setScope] = useState<"shared" | "personal">();
  const [preset, setPreset] = useState<PresetChoice>("");
  const catalog = useLoad(() => api.listConnectors(), [api]);
  // The broker's host records shared unless it was told otherwise, so a shared record is no choice: it starts at the
  // default of a new connection. A personal record is one. Without the list there is no default to show, so the person chooses.
  const scope = scopeChoice ?? (c.scope === "personal" ? "personal" : catalog.data ? (catalog.data.default_scope ?? c.scope) : "");
  const { lang, t } = useText();
  const access = accessOf(c);
  const ct = connText[lang];
  const g = glanceText[lang];
  const shut = notOpen(c);
  const adopt = useAction(async () => {
    if (!scope) return; // the form asks for it
    // The adoption names the broker record shown (its fence is what the step-up lists); none yet, the gateway refuses.
    await api.adoptConnection(c.id, { label, scope, ...(preset ? { shortcut: preset } : {}), record: c.record_digest ?? "" }, stepUp({
        title: t.adopt.stepUp,
        lines: [
          { label: t.fields.connection, value: c.id },
          { label: t.fields.label, value: label },
          { label: t.fields.sharedOrPersonal, value: t.scope[scope] ?? scope },
          { label: t.preset.label, value: preset || t.preset.asWorkspace },
        ],
      }));
    onDone();
  });
  return (
    <Card id="adopt" className="scroll-mt-20">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void adopt.run();
        }}
      >
        <CardHeader>
          <CardTitle>{t.adopt.title}</CardTitle>
          <CardDescription>{t.adopt.description}</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <AccountUnknownWarning c={c} lang={lang} />
          <Field label={t.fields.label} htmlFor="ad-label">
            <Input id="ad-label" value={label} onChange={(e) => setLabel(e.target.value)} pattern="[a-z0-9][a-z0-9\-]{0,62}" required />
          </Field>
          <Field label={t.fields.sharedOrPersonal} htmlFor="ad-scope" hint={t.create.scopeHint}>
            <Select id="ad-scope" value={scope} onChange={(e) => setScope(e.target.value as "shared" | "personal")} required>
              {scope ? null : <option value="">{t.create.choose}</option>}
              <option value="shared">{t.scope.shared}</option>
              <option value="personal">{t.scope.personal}</option>
            </Select>
          </Field>
          {access ? (
            // What the broker's ceiling lets through, whatever the shortcut: a connection made on the broker host
            // starts read only, and only a command there widens it.
            <div className="flex flex-col gap-1 rounded-lg border p-3 text-sm" data-testid="adopt-access">
              <span>
                <span className="text-muted-foreground">{g.access}: </span>
                <span className="font-medium">{ct.access[access]}</span>
              </span>
              <span className="text-xs text-muted-foreground">
                {ct.accessHint[access]} {shut.length ? g.notOpen(shut) : null}
              </span>
              {shut.length ? <OpenOnHost c={c} shut={shut} testid="adopt-widen" /> : null}
            </div>
          ) : null}
          <PresetField id="ad-preset" value={preset} onChange={setPreset} connector={c.connector} ops={catalog.data?.items.find((x) => x.broker_group === c.broker_group && x.connector === c.connector)?.ops} workspace={catalog.data?.workspace_permissions} />
          <ErrorAlert error={adopt.error} />
        </CardContent>
        <CardFooter>
          <Button type="submit" disabled={adopt.busy || catalog.loading}>
            {t.adopt.submit}
          </Button>
        </CardFooter>
      </form>
    </Card>
  );
}

/**
 * useSealing holds the seal target from before the person types: the credential is sealed for the servers the form shows,
 * and the broker refuses it once the connection goes to others. It is fetched again when the broker's record changes. A
 * broker that isn't connected is told here, before anything is typed. A slot the connection doesn't have yet is not asked
 * for: the broker could only refuse it.
 */
function useSealing(c: Connection, slot: string) {
  const { api } = useSession();
  const lacks = lacksSlot(c, slot);
  return useLoad(() => (lacks ? Promise.resolve(undefined) : sealTarget(api, c.id, slot)), [api, c.id, c.record_digest, slot, lacks]);
}

/**
 * SealedSecret is the field for a secret to seal, with the servers it is sealed for. It is there once they are known, and
 * empties when they change: what was typed was for the ones shown.
 */
function SealedSecret({ sealing, slot, onFilledChange, ...field }: { sealing: ReturnType<typeof useSealing>; slot: string; ref: Ref<SecretFieldHandle>; name: string; label: string; hint: string; onFilledChange: (filled: boolean) => void }) {
  const t = useText().t.sealedFor;
  const destination = sealing.data?.target.destination;
  const key = destination?.join("\n");
  useEffect(() => () => onFilledChange(false), [key, onFilledChange]);
  if (!destination) return sealing.error ? <ErrorAlert error={sealing.error} /> : <p className="text-sm text-muted-foreground">{t.loading}</p>;
  let servers: string[];
  let files: string[];
  try {
    servers = hpke.destinationServers(destination, slot);
    files = hpke.destinationFileServers(destination, slot);
  } catch (e) {
    return <ErrorAlert error={e} />;
  }
  return (
    <>
      <SecretField key={key} {...field} onFilledChange={onFilledChange} required />
      <p className="text-sm text-muted-foreground" data-testid={`sealed-for-${slot}`}>
        {t.only} <ServerList servers={servers} />
        {files.length > 0 && (
          <>
            {". "}
            {t.files} <ServerList servers={files} />
          </>
        )}
      </p>
    </>
  );
}

function ServerList({ servers }: { servers: string[] }) {
  return servers.map((s, i) => (
    <span key={s}>
      {i ? ", " : ""}
      <Code>{s}</Code>
    </span>
  ));
}

/**
 * AppCredentialForm sets an OAuth app of the connection (slot app, or mcp_app for its MCP servers' own sign-in): the client id and secret are sealed together in this
 * browser to the broker key (hpke.sealAppCredential), with a passkey step-up, like a pasted token. The broker host's
 * command is the stricter way and stays next to it, with the trade-off in one line (06 OAuth apps).
 */
function AppCredentialForm({ c, slot = "app", onDone }: { c: Connection; slot?: string; onDone: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const secret = useRef<SecretFieldHandle>(null);
  const [clientId, setClientId] = useState("");
  const [filled, setFilled] = useState(false);
  const [stored, setStored] = useState<string | null>(null);
  const uses = slot === "app" ? c.app_client_id : undefined; // the gateway knows only that one's id
  const replace = uses !== undefined || !!c.credentials?.some((x) => x.slot === slot);
  const { t: all } = useText();
  const t = all.app;
  const sealing = useSealing(c, slot);
  const put = useAction(async () => {
    if (!sealing.data) return;
    const bytes = secret.current?.take();
    if (!bytes) throw new Error(t.enterSecret);
    let md: Schemas["CredentialMetadata"];
    try {
      md = await putSealed(api, sealing.data, {
        slot,
        op: replace ? "rotate" : "put",
        bytes,
        changed: all.sealedFor.changed,
        seal: ({ target, pk }, number) => hpke.sealAppCredential(pk, number, target.workspace, target.broker, target.connection, slot, target.destination, clientId, bytes),
        confirm: (again) =>
          stepUp({
            title: replace ? t.stepUpReplace : t.stepUpSet,
            lines: [...(again ? [{ label: all.sealedFor.again, value: all.sealedFor.why }] : []), { label: all.fields.connection, value: c.label }, { label: all.fields.clientId, value: clientId }, { label: all.fields.sealedTo, value: sealing.data!.target.broker }],
          }),
      });
    } catch (e) {
      sealing.reload(); // the servers may have changed: the next try shows the ones the connection has now
      throw e;
    }
    setStored(md.client_id ?? clientId);
    setClientId("");
    onDone();
  });
  if (lacksSlot(c, slot)) return <UpdateFirst />;
  return (
    <form
      className="flex flex-col gap-3 rounded-md border p-3"
      data-testid={slot === "app" ? "app-credential" : "mcp-app-credential"}
      onSubmit={(e) => {
        e.preventDefault();
        void put.run();
      }}
    >
      {uses ? (
        <p className="text-sm">
          {t.uses} <Code>{uses}</Code>
          {t.usesAfter}
        </p>
      ) : null}
      <Field label={all.fields.clientId} htmlFor={`${slot}-client-id`}>
        <Input id={`${slot}-client-id`} value={clientId} onChange={(e) => setClientId(e.target.value.trim())} pattern="[!-~]{1,256}" required autoComplete="off" autoCapitalize="off" spellCheck={false} className="font-mono" />
      </Field>
      <SealedSecret sealing={sealing} slot={slot} ref={secret} name="client-secret" label={t.secret} hint={t.secretHint} onFilledChange={setFilled} />
      <p className="text-sm text-muted-foreground">{t.tradeOff}</p>
      <ErrorAlert error={put.error} />
      {stored ? (
        <Alert>
          {t.stored} <Code>{stored}</Code>
          {t.storedAfter}
        </Alert>
      ) : null}
      <div>
        <Button type="submit" variant="outline" disabled={put.busy || !filled || clientId === ""}>
          {replace ? t.replace : t.store}
        </Button>
      </div>
    </form>
  );
}

/** credentialCommand fills the slot into the API's credential command template ({slot}); slot names are checked. */
export function credentialCommand(c: Pick<Connection, "local_credential_command">, slot: string): string | undefined {
  if (!c.local_credential_command || !/^[a-z][a-z0-9_-]{0,31}$/.test(slot)) return undefined;
  return c.local_credential_command.replaceAll("{slot}", slot);
}

/** lockText describes a lock the broker host set (27 Broker management modes and locks): full, or its maximum. */
export function lockText(l: NonNullable<Connection["lock"]>, lang: Lang = "en"): string {
  const t = connPageText[lang].lock;
  if (l.full) return t.locked;
  const m = l.max;
  if (!m) return t.locked;
  const parts = [m.access === "read" ? t.readOnly : t.readWrite];
  if (m.raw === "deny") parts.push(t.noRaw);
  if (m.mcp === "deny") parts.push(t.noMcp);
  return t.atMost(parts.join(", "));
}

/** hostKeepsCredential reports whether the broker host keeps the connection's credential (27 Broker management modes
 * and locks), as its broker reports: a full lock, or a local broker and no account pinned yet. A local broker lets
 * the admin re-authorise the account a connection already pins. The broker refuses it regardless. */
export function hostKeepsCredential(c: Pick<Connection, "lock" | "management_mode" | "account_id">): boolean {
  return !!c.lock?.full || (c.management_mode === "local" && !c.account_id);
}

/** takesToken is a slot somebody puts a token into: an app slot takes the OAuth app in its own form, and "oauth" only
 * names where the sign-in's token endpoint is. */
const takesToken = (slot: string) => !hpke.isAppSlot(slot) && slot !== "oauth";

/** Locked explains a connection whose credential the broker host keeps: a full lock, or a local broker's first
 * credential. The gateway may still narrow or disable it. */
function Locked({ c }: { c: Connection }) {
  const slots = (c.credential_slots ?? ["default"]).filter(takesToken);
  const full = !!c.lock?.full;
  const t = useText().t.lock;
  return (
    <Card data-testid="locked">
      <CardHeader>
        <CardTitle>{t.title}</CardTitle>
        <CardDescription>{full ? t.full : t.local}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {slots.map((slot) => (
          <Command key={slot} label={slots.length > 1 ? t.setSlot(slot) : t.set} command={credentialCommand(c, slot)} />
        ))}
        {full ? (
          <Command label={t.clear} command={`kelso-broker lock clear ${c.id}`} />
        ) : (
          <Command label={t.remote} command="kelso-broker manage set remote" />
        )}
      </CardContent>
    </Card>
  );
}

/** appCredentialCommand is the broker host's command for an OAuth app's client secret: its slot, kind app, and the client id. */
export function appCredentialCommand(c: Pick<Connection, "local_credential_command">, slot = "app"): string | undefined {
  const cmd = credentialCommand(c, slot);
  return cmd ? `${cmd} --kind app --client-id CLIENT_ID` : undefined;
}

/** httpsOnly returns the URL when it is https, for sending the browser to a service's sign-in page. */
export function httpsOnly(u: string): URL {
  const url = new URL(u);
  if (url.protocol !== "https:") throw new Error("The authorization URL is not https.");
  return url;
}

type SetupVariant = Schemas["ConnectorSetupVariant"];

/**
 * SetupGuide shows a connector's guide for one auth variant (api/manifests setup.yaml, via the gateway): numbered
 * steps with links to the service's pages, and the values of this gateway and connection they need, each with a copy
 * button (the callback URL, the address, the scopes, the broker host's commands), then what the person sees after.
 */
function SetupGuide({ v, c, slot, onDone }: { v: SetupVariant; c: Connection; slot: string; onDone: () => void }) {
  const origin = useGatewayOrigin();
  const t = useText().t.guide;
  const value = (show: Schemas["ConnectorSetupStep"]["show"]) => {
    switch (show) {
      case "callback":
        return <Command label={t.callback} command={oauthCallback(origin)} />;
      case "origin":
        return <Command label={t.origin} command={origin} />;
      case "scopes":
        return <Command label={t.scopes} command={v.scopes?.join(" ")} />;
      case "app_secret_command":
        return (
          <>
            <AppCredentialForm c={c} onDone={onDone} />
            <Command label={t.appSecretHost} command={appCredentialCommand(c)} />
          </>
        );
      case "token_command":
        return <Command label={t.tokenHost} command={credentialCommand(c, slot || "default")} />;
      default:
        return null;
    }
  };
  return (
    <div className="flex flex-col gap-2" data-testid={`setup-${v.variant}`}>
      <h4 className="text-sm font-medium">
        <PlainText text={v.title} max={120} />
      </h4>
      <ol className="flex list-decimal flex-col gap-3 pl-5 text-sm marker:text-muted-foreground">
        {v.steps.map((st, i) => {
          const href = st.link ? guideHref(st.link.url) : undefined;
          return (
            // The li stays a list item (a flex li loses its number); its content stacks inside.
            <li key={i} className="pl-1">
              <div className="flex flex-col gap-1.5">
                <PlainText text={st.text} />
                {st.link ? <ServiceLink link={st.link} bundled={href} /> : null}
                {value(st.show)}
              </div>
            </li>
          );
        })}
      </ol>
      {v.after ? (
        <p className="text-sm text-muted-foreground">
          <span className="font-medium text-foreground">{t.whenItWorked}</span>
          <PlainText text={v.after} />
        </p>
      ) : null}
    </div>
  );
}

type SignIn = ReturnType<typeof useOAuthSignIn>;

/**
 * useOAuthSignIn runs a connection's OAuth sign-in from its page: the broker begins it (step-up), the page names the
 * service's host, and the sign-in goes on in a new window (or this tab when the browser blocks one). While a window
 * is out, the page listens on the result channel for this connection and acknowledges, so the result window can
 * close; a result for another connection, or one that arrives when no sign-in is out, is ignored. A result that came
 * back in this tab arrives in the query (?oauth=…&reason=…).
 */
function useOAuthSignIn(id: string, label: string, access: Access | undefined, checked: string | null, reload: () => void, query: URLSearchParams, kinds: Kinds) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const { t } = useText();
  const [redirect, setRedirect] = useState<URL | null>(null);
  const [waiting, setWaiting] = useState(false);
  // The sign-in this tab started for this connection (kept across the trip to the service in this tab).
  const [pending, setPending] = useState<Pending | null>(() => pendingFor(id));
  const fromQuery = useMemo(() => {
    const o = outcomeOf(query, "oauth");
    return o ? { ...o, connection: id } : null;
  }, [query, id]);
  const [told, setTold] = useState<OAuthOutcome | null>(null);
  // The gateway's own record of how the sign-in ended (getConnectionOAuthFlow), when it began it: asked while the
  // result window is open (it may close before telling this tab, or the browser has no BroadcastChannel) and once an
  // outcome arrived by address or channel. It replaces the address's codes, which anyone can put in a link; when
  // the gateway has no record (an older gateway, which kept it in one instance's memory), the address's codes stand.
  const [verified, setVerified] = useState<OAuthOutcome | null>(null);
  const [dismissed, setDismissed] = useState(false);
  // The variant the last sign-in ran, so "Try again" runs the same one.
  const [variant, setVariant] = useState<string | undefined>(() => pendingFor(id)?.variant);
  // Set when a button elsewhere would sign in again and the present kind isn't known: the credential card opens for the choice.
  const [choosing, setChoosing] = useState(false);
  // The begun sign-in asks for more than the present one was granted (the gateway compares them).
  const [asksMore, setAsksMore] = useState(false);
  // The slot the last sign-in filled: undefined for the connection's own sign-in, the MCP server's own slot otherwise.
  const [slot, setSlot] = useState<string | undefined>(undefined);
  const begin = useAction(async (v?: string, s?: string) => {
    const lines = [{ label: t.fields.connection, value: label }, ...(v ?? (s ? undefined : kinds.present) ? [{ label: t.fields.signIn, value: (v ?? kinds.present)! }] : []), ...(s ? [{ label: t.fields.slot, value: s }] : [])];
    const r = await api.beginConnectionOAuth(id, stepUp({ title: s ? t.oauth.stepUpMCP : t.oauth.stepUp, lines }), undefined, v, s);
    const runs = s ? undefined : (r.variant ?? v);
    setVariant(runs);
    setSlot(s);
    setChoosing(false);
    setAsksMore(r.asks_more === true);
    setRedirect(httpsOnly(r.authorize_url));
    const p: Pending = { connection: id, at: Date.now(), checked, ...(r.flow ? { flow: r.flow } : {}), ...(runs ? { variant: runs } : {}) };
    savePending(p);
    setPending(p);
    setTold(null);
    setVerified(null);
    setDismissed(true);
  });
  const arrived = told ?? fromQuery;
  const flow = pending?.flow;
  useEffect(() => {
    if (!flow || verified || (!waiting && !arrived)) return;
    let stop = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const ask = async () => {
      try {
        const o = flowOutcome(await api.getConnectionOAuthFlow(id, flow));
        if (stop) return;
        if (o) {
          setVerified(o);
          setDismissed(false);
          if (waiting) {
            setWaiting(false);
            reload();
          }
          return;
        }
      } catch {
        return; // no record here: the address and the connection's state decide
      }
      if (waiting && !stop) timer = setTimeout(() => void ask(), 2000);
    };
    // While the window is open, the window's own message usually comes first; the record is asked after a pause.
    if (waiting) timer = setTimeout(() => void ask(), 2000);
    else void ask();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [api, id, flow, waiting, arrived, verified, reload]);
  // The channel stays open after the gateway's record arrived first, so the result window still gets its ack and
  // closes.
  const listening = waiting || verified !== null;
  useEffect(() => {
    if (!listening) return;
    const ch = newChannel();
    if (!ch) return;
    ch.onmessage = (e: MessageEvent) => {
      if (!isMessage(e.data) || e.data.type !== "result" || e.data.connection !== id) return;
      ch.postMessage({ type: "ack", id: e.data.id });
      const m = e.data;
      setTold({ result: m.result, ...(m.reason ? { reason: m.reason } : {}) });
      setDismissed(false);
      setWaiting(false);
      reload();
    };
    return () => ch.close();
  }, [listening, id, reload]);
  const go = (inWindow: boolean) => {
    if (!redirect) return;
    setRedirect(null);
    if (inWindow && openSignIn(redirect.href)) setWaiting(true);
    else window.location.assign(redirect.href);
  };
  /** again signs in again; without a kind to name the connection keeps its own, and when that isn't known the person chooses. */
  const again = (v?: string, s?: string) => {
    if (v || s || !mustChoose(kinds)) return void begin.run(v, s);
    setChoosing(true);
    document.getElementById("credential")?.scrollIntoView();
  };
  return {
    begin,
    again,
    choosing,
    stopChoosing: () => setChoosing(false),
    asksMore,
    kinds,
    runs: variant,
    variant,
    slot,
    redirect,
    readOnly: access === "read" && !slot,
    waiting,
    pending,
    outcome: dismissed ? null : (verified ?? arrived),
    /** verified: the outcome is the gateway's record of this tab's sign-in, not only the address's codes. */
    verified: !dismissed && verified !== null,
    go,
    cancel: () => {
      setRedirect(null);
      setWaiting(false);
      clearPending();
      setPending(null);
    },
  };
}

/** SignInProgress is a begun sign-in: where it goes (in a new window or this tab), then the wait for its answer. */
function SignInProgress({ signIn }: { signIn: SignIn }) {
  const { t: all } = useText();
  const t = all.credential;
  const { redirect, waiting } = signIn;
  return (
    <>
      {redirect ? (
        <Alert className="flex flex-col gap-2">
          <span>
            {t.aboutToGo(redirect.host)[0]}
            <strong>{redirect.host}</strong>
            {t.aboutToGo(redirect.host)[2]}
          </span>
          <SignInAsks redirect={redirect} readOnly={signIn.readOnly} kinds={signIn.kinds} runs={signIn.runs} asksMore={signIn.asksMore} />
          <span className="flex flex-wrap gap-2">
            <Button size="sm" onClick={() => signIn.go(true)}>
              {t.continueTo(redirect.host)}
            </Button>
            <Button size="sm" variant="outline" onClick={() => signIn.go(false)}>
              {t.thisTab}
            </Button>
          </span>
        </Alert>
      ) : null}
      {waiting ? (
        <Alert className="flex flex-wrap items-center gap-2" data-testid="oauth-waiting">
          <Spinner label={t.waiting} />
          <Button size="sm" variant="ghost" onClick={signIn.cancel}>
            {t.stopWaiting}
          </Button>
        </Alert>
      ) : null}
    </>
  );
}

/**
 * mcpSlotLine says what fills an MCP server's own slot, from what the broker reported: empty, signed in
 * (when, and until when the token holds) or a pasted token. Null while the broker reports nothing (not connected).
 */
export function mcpSlotLine(c: Pick<Connection, "credentials">, slot: string, lang: Lang = "en", now = Date.now()): string | null {
  const t = connPageText[lang].credential;
  if (!c.credentials) return null;
  const s = c.credentials.find((x) => x.slot === slot);
  if (!s) return t.mcpSlotEmpty(slot);
  const stored = s.stored_at ? relative(s.stored_at, now, lang) : "";
  let line = s.kind === "oauth2" ? t.mcpSlotSignedIn(stored) : t.mcpSlotToken(stored);
  if (s.expires_at) {
    line += Date.parse(s.expires_at) > now ? t.mcpSlotValid(when(s.expires_at)) : t.mcpSlotExpired(relative(s.expires_at, now, lang));
  }
  return line;
}

/** AgentsRule says what the service's own rule about AI agents means here: the rule, what agents lose, and the sign-in that is missing. */
function AgentsRule({ a, d }: { a: Schemas["ConnectionAgents"]; d: ConnPageText["details"] }) {
  const lost = [...a.api_only.map((o) => o.title), ...a.watches.map(d.agentsWatch), ...(a.raw_requests ? [d.agentsRaw] : [])];
  return (
    <>
      <PlainText text={a.detail} max={800} />
      {lost.length ? <PlainText text={d.agentsLose(a.in_force, lost.join(", "))} max={2000} /> : null}
      {a.next_step ? (
        <span className="font-medium" data-testid="connection-agents-next">
          {d.agentsSignIn} <PlainText text={a.next_step} max={800} />
        </span>
      ) : null}
    </>
  );
}

/**
 * MCPSignIn fills the sign-in slot of a connector's MCP server (Notion's server takes only its own tokens; Atlassian's
 * takes its own sign-in beside the connection's API token) by signing in to that server: the broker finds its
 * authorization server, registers with it and signs in with PKCE. The token stays at the broker like every credential;
 * a token pasted in the credential card fills the same slot. The card says what fills the slot now. Where the sign-in has an
 * OAuth app of its own (slot mcp_app), the card takes that too.
 */
function MCPSignIn({ c, signIn, onDone }: { c: Connection; signIn: SignIn; onDone: () => void }) {
  const { t: all, lang } = useText();
  const t = all.credential;
  const slot = c.mcp_sign_in_slot;
  if (!slot) return null;
  const status = mcpSlotLine(c, slot, lang);
  const ownApp = !!c.credential_slots?.includes("mcp_app");
  return (
    <Card aria-labelledby="mcp-sign-in-h" data-testid="mcp-sign-in">
      <CardHeader>
        <CardTitle id="mcp-sign-in-h">{t.mcpSignInTitle}</CardTitle>
        <CardDescription>{ownApp ? t.mcpOwnAppBody(serviceName(c.connector)) : t.mcpSignInBody(serviceName(c.connector), slot)}</CardDescription>
      </CardHeader>
      {lacksSlot(c, slot) ? <CardContent><UpdateFirst /></CardContent> : <CardContent className="flex flex-col gap-3">
        {status ? (
          <p className="text-sm" data-testid="mcp-slot-status">
            {status}
          </p>
        ) : null}
        {ownApp ? (
          <>
            <AppCredentialForm c={c} slot="mcp_app" onDone={onDone} />
            <Command label={t.appHost} command={appCredentialCommand(c, "mcp_app")} />
          </>
        ) : null}
        <div>
          <Button variant="outline" onClick={() => void signIn.begin.run(undefined, slot)} disabled={signIn.begin.busy}>
            {t.mcpSignIn}
          </Button>
        </div>
        {signIn.slot === slot ? (
          <>
            <ErrorAlert error={signIn.begin.error} />
            <SignInProgress signIn={signIn} />
          </>
        ) : null}
      </CardContent>}
    </Card>
  );
}

/** OAuthOutcomeBanner shows how a sign-in ended, from codes only, with "Try again" where acting again can help. */
function OAuthOutcomeBanner({ c, o, signIn }: { c: Connection; o: OAuthOutcome; signIn: SignIn }) {
  const { lang, t } = useText();
  const text = describeOutcome(o, lang);
  return (
    <Alert variant={text.warning ? "warning" : text.ok ? "default" : "destructive"} data-testid="oauth-outcome" className="flex flex-col gap-2">
      <p className="font-medium">
        {text.title}
        {text.ok && c.account_label ? (
          <>
            {" "}
            {t.oauth.as} <PlainText escaped={c.account_label} />
          </>
        ) : null}
      </p>
      <p>{text.detail}</p>
      {o.reason === "account_pinned_elsewhere" ? <Command label={t.oauth.shareAccount} command={`kelso-broker connection set ${c.id} --allow-shared-account=true`} /> : null}
      {text.retry && c.status === "active" ? (
        <div>
          <Button size="sm" variant="outline" onClick={() => signIn.again(signIn.variant, signIn.slot)} disabled={signIn.begin.busy}>
            {t.oauth.tryAgain}
          </Button>
        </div>
      ) : null}
    </Alert>
  );
}

function Credential({ c, onDone, signIn, reconnect }: { c: Connection; onDone: () => void; signIn: SignIn; reconnect: boolean }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const origin = useGatewayOrigin();
  const secret = useRef<SecretFieldHandle>(null);
  // The connector's slots for a pasted token.
  const tokenSlots = (c.credential_slots ?? []).filter(takesToken);
  const hasApp = c.credential_slots === undefined || c.credential_slots.includes("app");
  const [signInOpen, setSignInOpen] = useState(false);
  const [slot, setSlot] = useState(tokenSlots[0] ?? "default");
  const [filled, setFilled] = useState(false);
  const [stored, setStored] = useState<Schemas["CredentialMetadata"] | null>(null);
  const { t: all } = useText();
  const t = all.credential;
  const g = all.guide;
  // With an account in place the guide is folded under "Replace credential": the page leads with what is connected.
  const [replacing, setReplacing] = useState<boolean | null>(null);
  const sealing = useSealing(c, slot);
  const put = useAction(async () => {
    if (hpke.isAppSlot(slot)) throw new Error(t.appSlot);
    if (!sealing.data) return;
    const bytes = secret.current?.take();
    if (!bytes) throw new Error(t.enterToken);
    try {
      setStored(
        await putSealed(api, sealing.data, {
          slot,
          op: c.account_id ? "rotate" : "put",
          bytes,
          changed: all.sealedFor.changed,
          seal: ({ target, pk }, number) => hpke.sealCredential(pk, number, target.workspace, target.broker, target.connection, slot, target.destination, bytes),
          confirm: (again) =>
            stepUp({
              title: c.account_id ? t.stepUpRotate : t.stepUpStore,
              lines: [...(again ? [{ label: all.sealedFor.again, value: all.sealedFor.why }] : []), { label: all.fields.connection, value: c.label }, { label: all.fields.slot, value: slot }, { label: all.fields.sealedTo, value: sealing.data!.target.broker }],
            }),
        }),
      );
    } catch (e) {
      sealing.reload(); // as in AppCredentialForm
      throw e;
    }
    // Stored: the card folds back to the connected account; the confirmation stays in its header.
    setReplacing(false);
    onDone();
  });
  const oauthGuide = c.setup?.variants.find((v) => v.kind === "oauth2");
  // OAuth variants the gateway split into phases get the setup wizard; a guide without phases (an older gateway) the plain steps.
  const wizard = c.setup?.variants.filter(isWizard) ?? [];
  const guideValue = (v: SetupVariant, show: Schemas["ConnectorSetupStep"]["show"]) => {
    switch (show) {
      case "callback":
        return <Command label={g.callbackExact} command={oauthCallback(origin)} />;
      case "origin":
        return <Command label={g.origin} command={origin} />;
      case "scopes":
        return <Command label={g.scopes} command={v.scopes?.join(" ")} />;
      default:
        return null;
    }
  };
  const tokenGuides = c.setup?.variants.filter((v) => v.kind !== "oauth2") ?? [];
  const { begin, redirect, waiting } = signIn;
  // A sign-in that went wrong (or worked with a catch) opens it too, so the wizard can show where to fix it.
  const trouble = signIn.outcome !== null && !(signIn.outcome.result === "connected" && !signIn.outcome.reason);
  // A token is one step, an OAuth app of one's own three: where the service takes both, the token leads, unless the app is
  // there already or a sign-in is what the person is in the middle of.
  // Once the person opened the sign-in there, it stays where it is.
  const signInLeads = c.app_client_id !== undefined || (c.credentials ?? []).some((x) => x.slot === "default" && x.kind === "oauth2") || trouble || redirect !== null || waiting || signIn.choosing;
  const tokenFirst = tokenGuides.length > 0 && wizard.length > 0 && (signInOpen || !signInLeads);
  // A credential the service refused opens it too: replacing it is the one thing to do.
  const open = !c.account_id || redirect !== null || waiting || signIn.choosing || (replacing ?? (trouble || reconnect));
  const signInWay = wizard.length ? (
    <OAuthAppWizard
      variants={wizard}
      service={serviceName(c.connector)}
      {...(c.app_client_id !== undefined ? { appClientId: c.app_client_id } : {})}
      connected={!!c.account_id}
      {...(c.account_label ? { accountLabel: <PlainText escaped={c.account_label} /> } : {})}
      value={(v, show) => (show === "app_secret_command" ? <Command label={g.appSecretHost} command={appCredentialCommand(c)} /> : guideValue(v, show))}
      appForm={<AppCredentialForm c={c} onDone={onDone} />}
      signIn={signIn.slot ? { ...signIn, redirect: null, waiting: false, begin: { ...signIn.begin, error: undefined } } : signIn}
      errorAlert={(e) => <ErrorAlert error={e} />}
    />
  ) : (
    <section className="flex flex-col gap-2">
      <h3 className="text-sm font-semibold">{t.signInTitle}</h3>
      <p className="text-sm text-muted-foreground">{t.signInBody}</p>
      {oauthGuide ? <SetupGuide v={oauthGuide} c={c} slot={slot} onDone={onDone} /> : null}
      <div>
        <Button variant="outline" onClick={() => signIn.again()} disabled={begin.busy}>
          {t.startSignIn}
        </Button>
      </div>
      {signIn.slot ? null : <ErrorAlert error={begin.error} />}
      {signIn.slot ? null : <SignInProgress signIn={signIn} />}
      {oauthGuide ? null : (
        <>
          <Command label={t.registerCallback} command={oauthCallback(origin)} />
          {hasApp ? (
            <>
              <AppCredentialForm c={c} onDone={onDone} />
              <Command label={t.appHost} command={appCredentialCommand(c)} />
            </>
          ) : null}
        </>
      )}
    </section>
  );
  const tokenWay = (
    <PasteDisclosure folded={wizard.length > 0 && !tokenFirst}>
      <form
        className="flex flex-col gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          void put.run();
        }}
      >
        {wizard.length && !tokenFirst ? null : <h3 className="text-sm font-semibold">{tokenFirst ? t.pasteFirst : t.pasteTitle}</h3>}
        <Alert variant="warning">{t.sealWarning}</Alert>
        {tokenGuides.length ? (
          tokenGuides.map((v) => <SetupGuide key={v.variant} v={v} c={c} slot={slot} onDone={onDone} />)
        ) : (
          <Command label={t.hostInstead} command={credentialCommand(c, slot || "default")} />
        )}
        {/* One place for a token is nothing to choose. */}
        {tokenSlots.length === 1 ? null : (
          <Field label={t.tokenFor} htmlFor="cred-slot">
            {tokenSlots.length ? (
              <Select id="cred-slot" value={slot} onChange={(e) => setSlot(e.target.value)} required>
                {tokenSlots.map((x) => (
                  <option key={x} value={x}>
                    {t.slotNames[x] ? `${t.slotNames[x]} (${x})` : x}
                  </option>
                ))}
              </Select>
            ) : (
              <Input id="cred-slot" value={slot} onChange={(e) => setSlot(e.target.value.trim())} pattern="[a-z][a-z0-9_\-]{0,31}" required />
            )}
          </Field>
        )}
        {lacksSlot(c, slot) ? <UpdateFirst /> : <SealedSecret sealing={sealing} slot={slot} ref={secret} name="secret" label={t.token} hint={t.tokenHint} onFilledChange={setFilled} />}
        <ErrorAlert error={put.error} />
        <div>
          <Button type="submit" disabled={put.busy || !filled}>
            {t.submit}
          </Button>
        </div>
      </form>
    </PasteDisclosure>
  );
  return (
    <Card id="credential" aria-labelledby="credential-h" className="scroll-mt-20">
      <CardHeader>
        <CardTitle id="credential-h">{t.title}</CardTitle>
        <CardDescription>{reconnect ? t.refused : c.account_id ? t.held : tokenFirst ? t.twoWays : t.none}</CardDescription>
        {stored && !open ? (
          <Alert role="status" data-testid="credential-stored">
            {stored.account_label ? <PlainText text={t.storedFor(stored.account_label)} /> : t.stored}
          </Alert>
        ) : null}
        {c.account_id ? (
          <div>
            <Button
              size="sm"
              variant="outline"
              aria-expanded={open}
              onClick={() => {
                setReplacing(!open);
                signIn.stopChoosing();
              }}
            >
              {open ? t.hide : t.replace}
            </Button>
          </div>
        ) : null}
      </CardHeader>
      {open ? (
        <CardContent className="flex flex-col gap-4">
          {tokenFirst ? (
            <>
              {tokenWay}
              <details open={signInOpen} onToggle={(e) => setSignInOpen(e.currentTarget.open)} className="border-t pt-4" data-testid="sign-in-way">
                <summary className="cursor-pointer text-sm font-semibold marker:text-muted-foreground">
                  {t.appInstead(serviceName(c.connector))}
                  <span className="block text-xs font-normal text-muted-foreground">{t.appInsteadHint}</span>
                </summary>
                <div className="mt-3">{signInWay}</div>
              </details>
            </>
          ) : (
            <>
              {signInWay}
              {tokenWay}
            </>
          )}
        </CardContent>
      ) : null}
    </Card>
  );
}

function CeilingCard({ c, etag, onDone }: { c: Connection; etag: string | undefined; onDone: () => void }) {
  const { api } = useSession();
  const stored = c.stored_ceiling!;
  const [draft, setDraft] = useState<Schemas["Ceiling"]>(() => structuredClone(stored));
  const narrowing = looksNarrowing(stored, draft);
  const changed = !sameCeiling(stored, draft);
  const t = useText().t.ceiling;
  const apply = useAction(async () => {
    try {
      await api.narrowConnectionCeiling(c.id, draft, etag);
    } catch (e) {
      // The broker has no such connection: the page then says so (deleted_at_broker).
      if (e instanceof ApiError && e.problem?.refusal === "connection_unknown") onDone();
      throw e;
    }
    onDone();
  });
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t.title}</CardTitle>
        <CardDescription>{t.description}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label={t.access} htmlFor="ce-access">
            <Select id="ce-access" value={draft.access} onChange={(e) => setDraft({ ...draft, access: e.target.value as Schemas["Ceiling"]["access"] })}>
              {accessBelow(stored.access).map((x) => (
                <option key={x} value={x}>
                  {t.accessNames[x]}
                </option>
              ))}
            </Select>
          </Field>
          <Field label={t.raw} htmlFor="ce-raw">
            <Select id="ce-raw" value={draft.raw} onChange={(e) => setDraft({ ...draft, raw: e.target.value as Schemas["Ceiling"]["raw"] })}>
              {tierBelow(stored.raw).map((x) => (
                <option key={x} value={x}>
                  {t.tierNames[x]}
                </option>
              ))}
            </Select>
          </Field>
          <Field label={t.mcp} htmlFor="ce-mcp">
            <Select id="ce-mcp" value={draft.mcp} onChange={(e) => setDraft({ ...draft, mcp: e.target.value as Schemas["Ceiling"]["mcp"] })}>
              {tierBelow(stored.mcp).map((x) => (
                <option key={x} value={x}>
                  {t.tierNames[x]}
                </option>
              ))}
            </Select>
          </Field>
        </div>
        <fieldset className="flex flex-col gap-1">
          <legend className="text-sm font-medium">{t.actions}</legend>
          {stored.ops.map((o) => (
            <label key={o} className="flex items-center gap-2 font-mono text-sm">
              <input type="checkbox" checked={draft.ops.includes(o)} onChange={(e) => setDraft({ ...draft, ops: e.target.checked ? [...draft.ops, o] : draft.ops.filter((x) => x !== o) })} />
              <PlainText text={o} />
            </label>
          ))}
        </fieldset>
        <div className="grid gap-3 sm:grid-cols-3">
          {(["rps", "burst", "concurrency"] as const).map((k) => (
            <Field key={k} label={t.rateNames[k]} htmlFor={`ce-${k}`}>
              <Input id={`ce-${k}`} type="number" min={0} max={stored.rate[k]} value={draft.rate[k]} onChange={(e) => setDraft({ ...draft, rate: { ...draft.rate, [k]: Math.max(0, Math.min(stored.rate[k], Number(e.target.value) || 0)) } })} />
            </Field>
          ))}
        </div>
        {changed ? <JsonDiff before={stored} after={draft} /> : null}
        {changed && !narrowing ? <Alert variant="warning">{t.widens}</Alert> : null}
        {c.deleted_at_broker || opened(stored) ? null : <OpenOnHost c={c} testid="ceiling-widen" />}
        <ErrorAlert error={apply.error} />
      </CardContent>
      <CardFooter>
        <Button disabled={!changed || !narrowing || apply.busy} onClick={() => void apply.run()}>
          {t.narrow}
        </Button>
        <Button variant="ghost" disabled={!changed} onClick={() => setDraft(structuredClone(stored))}>
          {t.reset}
        </Button>
      </CardFooter>
    </Card>
  );
}

/** labelOK is the connection label rule (api/openapi ConnectionRename.label). */
export const labelOK = (s: string) => /^[a-z0-9][a-z0-9-]{0,62}$/.test(s);

/**
 * Refresh moves a connection to its connector's current default fence and credential slots in place (09 Connector
 * updates): the plan says what the credential will newly reach; the owner steps up, or on a broker in confirmed
 * mode confirms the exact record with a passkey, and signs in again when the connector asks for new OAuth scopes.
 */
function Refresh({ c, signIn, onDone }: { c: Connection; signIn: SignIn; onDone: () => void }) {
  const { api, ceremonies } = useSession();
  const stepUp = useStepUp();
  const { t: all } = useText();
  const t = all.refresh;
  const plan = useLoad(() => api.getConnectionRefresh(c.id), [api, c.id, c.status]);
  const [confirming, setConfirming] = useState<{ prep: Schemas["ConnectionConfirmation"]; st: connstatement.ConnectionStatement } | null>(null);
  const [done, setDone] = useState<{ signIn: boolean } | null>(null);
  const pl = plan.data;
  const finish = () => {
    setConfirming(null);
    setDone({ signIn: pl?.sign_in_again ?? false });
    plan.reload();
    onDone();
  };
  const prepare = async () => {
    if (!pl) return;
    const prep = await api.prepareConnectionRefreshConfirmation(c.id);
    const st = await connstatement.checkRefreshStatement(prep.statement, webauthn.challengeOf(prep.public_key), { connection: c.id, label: c.label, connector: c.connector, fence: pl.fence, now: new Date() });
    setConfirming({ prep, st });
  };
  const update = useAction(async () => {
    if (!pl) return;
    if (pl.confirmation) return prepare();
    try {
      await api.refreshConnection(
        c.id,
        pl.plan,
        stepUp({
          title: t.stepUp,
          lines: [
            { label: all.fields.connection, value: c.label },
            { label: t.versions, value: `${pl.from_version ?? t.unrecorded} → ${pl.to_version}` },
            ...pl.added.map((u) => ({ label: t.added, value: u })),
            ...pl.slots_added.map((s) => ({ label: t.slots, value: s })),
          ],
        }),
      );
    } catch (e) {
      if (e instanceof ApiError && e.problem?.refusal === "confirmation_required") return prepare();
      throw e;
    }
    finish();
  });
  const confirm = useAction(async () => {
    if (!confirming) return;
    const cred = await ceremonies.get(webauthn.requestOptions(confirming.prep.public_key));
    await api.refreshConfirmedConnection(c.id, pl!.plan, { statement: confirming.prep.statement, credential: webauthn.assertionJSON(cred) });
    finish();
  });
  if (!pl) return null;
  const stale = !pl.up_to_date;
  return (
    <Card id="connector-updates" data-testid="connection-refresh" className="scroll-mt-20">
      <CardHeader>
        <CardTitle>{t.title}</CardTitle>
        <CardDescription>{t.description}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-sm">
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
          <dt className="text-muted-foreground">{t.versions}</dt>
          <dd>
            {stale ? `${pl.from_version ?? t.unrecorded} → ${pl.to_version}` : <span data-testid="refresh-up-to-date">{t.upToDate} ({pl.to_version})</span>}
          </dd>
          {pl.added.length ? (
            <>
              <dt className="text-muted-foreground">{t.added}</dt>
              <dd className="flex flex-col" data-testid="refresh-added">
                {pl.added.map((u) => (
                  <Code key={u}>
                    <PlainText text={u} max={300} />
                  </Code>
                ))}
              </dd>
            </>
          ) : null}
          {pl.removed.length ? (
            <>
              <dt className="text-muted-foreground">{t.removed}</dt>
              <dd className="flex flex-col">
                {pl.removed.map((u) => (
                  <Code key={u}>
                    <PlainText text={u} max={300} />
                  </Code>
                ))}
              </dd>
            </>
          ) : null}
          {pl.slots_added.length ? (
            <>
              <dt className="text-muted-foreground">{t.slots}</dt>
              <dd>{pl.slots_added.join(", ")}</dd>
            </>
          ) : null}
          {pl.slots_removed.length ? (
            <>
              <dt className="text-muted-foreground">{t.slotsRemoved}</dt>
              <dd>{pl.slots_removed.join(", ")}</dd>
            </>
          ) : null}
          {pl.sign_in_again && pl.scopes?.length ? (
            <>
              <dt className="text-muted-foreground">{t.scopes}</dt>
              <dd className="flex flex-wrap gap-1">
                {pl.scopes.map((s) => (
                  <Code key={s}>{s}</Code>
                ))}
              </dd>
            </>
          ) : null}
        </dl>
        {pl.confirmation && stale ? <Alert>{t.confirmed}</Alert> : null}
        {confirming ? (
          <div className="flex flex-col gap-3" data-testid="refresh-confirm">
            <p className="font-medium">{t.confirmTitle}</p>
            <p className="text-muted-foreground">{t.confirmBody}</p>
            <StatementDetails st={confirming.st} broker={confirming.prep.broker} />
          </div>
        ) : null}
        {done ? (
          <Alert data-testid="refresh-done">
            {t.done}
            {done.signIn && c.status === "active" ? (
              <div className="mt-2">
                <Button size="sm" variant="outline" onClick={() => signIn.again(undefined, signIn.slot)} disabled={signIn.begin.busy}>
                  {t.signIn}
                </Button>
              </div>
            ) : null}
          </Alert>
        ) : null}
        <ErrorAlert error={update.error ?? confirm.error} />
      </CardContent>
      {stale ? (
        <CardFooter className="flex gap-2">
          {confirming ? (
            <>
              <Button onClick={() => void confirm.run()} disabled={confirm.busy}>
                {confirm.busy ? t.waitingPasskey : t.confirm}
              </Button>
              <Button variant="outline" onClick={() => setConfirming(null)} disabled={confirm.busy}>
                {t.cancel}
              </Button>
            </>
          ) : (
            <Button onClick={() => void update.run()} disabled={update.busy}>
              {t.submit}
            </Button>
          )}
        </CardFooter>
      ) : null}
    </Card>
  );
}

function Rename({ c, onDone }: { c: Connection; onDone: () => void }) {
  const { api } = useSession();
  const { navigate } = useRouter();
  const stepUp = useStepUp();
  const [label, setLabel] = useState(c.label);
  const { t: all } = useText();
  const t = all.rename;
  const rename = useAction(async () => {
    const r = await api.renameConnection(c.id, label, stepUp({ title: t.stepUp, lines: [{ label: all.fields.connection, value: c.id }, { label: all.fields.from, value: c.label }, { label: all.fields.to, value: label }] }));
    // The page may have been opened by the old label, which no longer resolves: go on by id.
    navigate(p`/connections/${r.id}`, { replace: true });
    onDone();
  });
  const changed = label !== c.label;
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t.title}</CardTitle>
        <CardDescription>{t.description}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <Field label={all.fields.label} htmlFor="rename-label" hint={t.hint}>
          <Input id="rename-label" value={label} onChange={(e) => setLabel(e.target.value.trim())} className="font-mono" autoComplete="off" spellCheck={false} maxLength={63} />
        </Field>
        {changed ? (
          <Alert data-testid="rename-effects">
            {t.effects[0]}
            <Code>{c.label}</Code>
            {t.effects[1]}
            <Code>{c.label}</Code>
            {t.effects[2]}
          </Alert>
        ) : null}
        <ErrorAlert error={rename.error} />
      </CardContent>
      <CardFooter>
        <Button onClick={() => void rename.run()} disabled={!changed || !labelOK(label) || rename.busy}>
          {t.submit}
        </Button>
      </CardFooter>
    </Card>
  );
}

function Lifecycle({ c, onDone, offboarding }: { c: Connection; onDone: () => void; offboarding?: string }) {
  const { api } = useSession();
  const { navigate } = useRouter();
  const stepUp = useStepUp();
  const [confirm, setConfirm] = useState(false);
  const [result, setResult] = useState<Connection | null>(null);
  const { t: all } = useText();
  const t = all.lifecycle;
  const disable = useAction(async () => {
    setResult(await api.disableConnection(c.id));
    setConfirm(false);
    onDone();
  });
  const remove = useAction(async () => {
    setResult(await api.removeConnection(c.id, stepUp({ title: t.stepUp, lines: [{ label: all.fields.connection, value: c.label }, { label: all.details.id, value: c.id }] })));
  });
  const status = result?.status ?? c.status;
  const untold = (result ?? c).disabled_at_broker === false;
  const gone = (result ?? c).deleted_at_broker === true;
  const enable = (result ?? c).local_enable_command;
  const del = (result ?? c).local_delete_command;
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t.title}</CardTitle>
        <CardDescription>{t.description}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {offboarding !== undefined ? (
          <Alert variant="warning" data-testid="offboarding">
            {t.offboarding(offboarding)}
          </Alert>
        ) : null}
        {status !== "disabled" && status !== "removed" ? gone ? <Alert variant="warning">{t.activeDeleted}</Alert> : <p className="text-sm">{t.suspected}</p> : null}
        {status === "disabled" ? (
          <>
            {untold ? <Alert variant="warning">{t.untold}</Alert> : null}
            <DraftsWaiting d={(result ?? c).drafts} gone={gone} t={all.drafts} />
            {gone ? (
              <Alert variant="warning">{t.deletedAtBroker}</Alert>
            ) : (
              <>
                <Command label={t.enable} command={enable} />
                <p className="text-sm text-muted-foreground">{t.enableAgain}</p>
              </>
            )}
          </>
        ) : null}
        {status === "removed" ? (
          <>
            <Alert variant={untold ? "warning" : undefined}>{gone ? t.removedDeleted : untold ? t.removedUntold : t.removed}</Alert>
            <DraftsEnded d={result?.drafts} t={all.drafts} />
            {gone ? null : <Command label={t.delete} command={del} />}
          </>
        ) : null}
        <ErrorAlert error={disable.error ?? remove.error} />
      </CardContent>
      <CardFooter>
        {(status !== "disabled" && status !== "removed") || untold ? (
          <Button variant="outline" onClick={() => setConfirm(true)}>
            {t.disable}
          </Button>
        ) : null}
        {status !== "removed" ? (
          <Button variant="destructive" onClick={() => void remove.run()} disabled={remove.busy}>
            {t.remove}
          </Button>
        ) : (
          <Button variant="outline" onClick={() => navigate("/connections")}>
            {t.back}
          </Button>
        )}
      </CardFooter>
      <Dialog open={confirm} onClose={() => setConfirm(false)} title={t.confirmTitle(c.label)} description={status === "removed" ? t.confirmUntoldBody : t.confirmBody}>
        <DraftsWaiting d={c.drafts} gone={gone} t={all.drafts} />
        <div className="flex justify-end gap-2">
          <Button variant="outline" onClick={() => setConfirm(false)}>
            {t.cancel}
          </Button>
          <Button variant="destructive" onClick={() => void disable.run()} disabled={disable.busy}>
            {t.disable}
          </Button>
        </div>
      </Dialog>
    </Card>
  );
}

/** AccountWho says who a connection acts as (06 Identity probe): "acts as you: alex in Acme" for a person's
 * token the viewer owns, "acts as Alex: alex in Acme" for one another member owns (owner_name), "acts as the
 * person alex in Acme" when nobody owns it, "acts as the bot kelso-bot in Acme" for a bot's, the account label
 * alone when the service doesn't say; in the page's language. The label, context and owner name are display-escaped
 * by the gateway. */
export function AccountWho({ c, viewer, max, lang = "en" }: { c: Pick<Connection, "account_label" | "account_kind" | "account_context" | "owner" | "owner_name">; viewer?: string; max?: number; lang?: Lang }) {
  if (!c.account_label) return null;
  const w = connPageText[lang].who;
  const where = c.account_context ? (
    <>
      {w.in}
      <PlainText escaped={c.account_context} max={max} />
    </>
  ) : null;
  const who = <PlainText escaped={c.account_label} max={max} />;
  if (c.account_kind === "person") {
    if (!c.owner)
      return (
        <span data-kind="person">
          {w.nobodysPerson}
          <strong>{who}</strong>
          {where}
        </span>
      );
    const mine = viewer !== undefined && c.owner === viewer;
    return (
      <span data-kind="person">
        {w.person}
        {mine ? (
          <strong>{w.you}</strong>
        ) : (
          <>
            {w.onBehalfOf}
            <strong>{c.owner_name ? <PlainText escaped={c.owner_name} max={max} /> : w.itsOwner}</strong>
          </>
        )}
        : {who}
        {where}
      </span>
    );
  }
  if (c.account_kind === "bot")
    return (
      <span data-kind="bot">
        {w.bot}
        <strong>{who}</strong>
        {where}
      </span>
    );
  return (
    <span>
      {who}
      {where}
    </span>
  );
}

/** PersonSharedWarning explains why a shared connection holding a person's token is refused (chat actors,
 * person_token_shared) and the ways out, with the workspace setting at hand. */
export function PersonSharedWarning({ c, lang = "en", onChanged }: { c: Pick<Connection, "person_token_shared" | "status" | "account_kind">; lang?: Lang; onChanged?: () => void }) {
  if (!c.person_token_shared || c.status !== "active") return null;
  const t = connPageText[lang].personShared;
  return (
    <div className="flex flex-col gap-3" data-testid="person-token-shared">
      <Alert variant="destructive" className="flex flex-col gap-1">
        <p className="font-medium">{t.title}</p>
        <p>{t.body}</p>
        {c.account_kind ? null : <p data-testid="person-token-unchecked">{t.unchecked}</p>}
        <p>{t.fixes}</p>
      </Alert>
      {onChanged ? <SharedPersonSetting onChanged={onChanged} /> : null}
    </div>
  );
}

type AccountFacts = Pick<Connection, "account_id" | "account_label" | "account_kind" | "account_admin">;

/** accountUnknown: the connection has an account, but the report that described it never arrived. */
export function accountUnknown(c: AccountFacts): boolean {
  return !!c.account_id && !c.account_label && !c.account_kind && !c.account_admin;
}

/** AccountUnknownWarning says at adoption that the account's details are missing, so that no warning about an
 * administrator isn't read as "no administrator". */
export function AccountUnknownWarning({ c, lang = "en" }: { c: AccountFacts; lang?: Lang }) {
  if (!accountUnknown(c)) return null;
  return (
    <Alert variant="warning" data-testid="account-unknown">
      {connPageText[lang].adopt.accountUnknown}
    </Alert>
  );
}

/** AdminTokenWarning warns that a connection's token belongs to the service's administrator (a Mattermost system
 * admin; 06 Identity probe): it reads and can change everything on the server. A warning, nothing more. */
export function AdminTokenWarning({ c, lang = "en" }: { c: Pick<Connection, "account_admin" | "connector">; lang?: Lang }) {
  if (!c.account_admin) return null;
  return (
    <Alert variant="warning" data-testid="admin-token">
      {connPageText[lang].adminToken.warning(serviceName(c.connector))}
    </Alert>
  );
}
