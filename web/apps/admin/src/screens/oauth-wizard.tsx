// The OAuth app setup wizard (22 Screens: Connections; 06 OAuth apps: the setup wizard). Connecting an OAuth connector
// needs an OAuth app the owner creates at the service first. The wizard walks through it in three steps taken from
// the connector's setup guide: create the app (the service's console pages, this gateway's exact callback URL, the
// scopes and consent-screen settings), give the broker its client ID and secret (sealed in this browser to the
// broker, or set on the broker host), and sign in, which runs the whole OAuth round trip and so tests the app. When
// it fails, the guide's troubleshooting entry for the outcome says what to fix and the wizard opens the step to fix it
// in. All text comes from the guide or this bundle; nothing from the service's answer is shown (only codes).

import { Badge, Button, PlainText, Spinner, cn } from "@kelso/ui";
import { useId, useMemo, useState, type ReactNode } from "react";

import { wizardText, type WizardText } from "../lib/connections-i18n";
import { pageLang } from "../lib/connstate";
import { guideHref } from "../lib/guide-links";
import { askedScopes, type OAuthOutcome } from "../lib/oauth";
import { done, fixPhase, openPhase, type Phase, phases, type Step, stepsOf, type Kinds, mustChoose, type Trouble, troubleCode, troubleFor, type Variant } from "../lib/oauth-wizard";
import { Command } from "../lib/ui";

/** WizardSignIn is what the wizard needs of the connection page's sign-in (useOAuthSignIn). */
export interface WizardSignIn {
  begin: { run: (variant?: string) => Promise<void>; busy: boolean; error: unknown };
  redirect: URL | null;
  /** the connection's ceiling lets only reads through, and it is the connection's own sign-in */
  readOnly: boolean;
  /** the connector's kinds of sign-in, and the one that is about to run */
  kinds: Kinds;
  runs: string | undefined;
  /** it asks for more than the present sign-in was granted */
  asksMore: boolean;
  /** the kind this tab's last sign-in ran */
  variant: string | undefined;
  waiting: boolean;
  outcome: OAuthOutcome | null;
  go: (inWindow: boolean) => void;
  cancel: () => void;
}

export interface WizardProps {
  /** the connector's OAuth variants, each split into phases by the gateway */
  variants: Variant[];
  /** the service's name, for headings ("GitHub") */
  service: string;
  appClientId?: string;
  connected: boolean;
  accountLabel?: ReactNode;
  /** a value a step shows (the callback URL, the origin, the scopes, the commands), with a copy button */
  value: (v: Variant, show: Step["show"]) => ReactNode;
  /** the form that seals the client ID and secret to the broker (AppCredentialForm) */
  appForm: ReactNode;
  signIn: WizardSignIn;
  errorAlert: (e: unknown) => ReactNode;
}

/** useWizardText is the wizard's words in this browser's language (pageLang). */
function useWizardText(): WizardText {
  const lang = useMemo(() => pageLang(), []);
  return wizardText[lang];
}

export function OAuthAppWizard({ variants, service, appClientId, connected, accountLabel, value, appForm, signIn, errorAlert }: WizardProps) {
  const t = useWizardText();
  // Signing in again keeps the kind the connection has; when that isn't known the person chooses, and nothing runs before.
  const [chosen, setChosen] = useState(signIn.variant);
  const { present } = signIn.kinds;
  const picked = variants.find((x) => x.variant === (chosen ?? present));
  const v = picked ?? variants[0]!;
  const choose = !picked && mustChoose(signIn.kinds);
  const [created, setCreated] = useState(false);
  const progress = { appSet: appClientId !== undefined, connected, created };
  const d = done(progress);
  const [open, setOpen] = useState<Phase | null>(() => openPhase(progress, signIn.outcome));
  // A new outcome opens the step where its cause is fixed (the sign-in for a success).
  const [seen, setSeen] = useState(signIn.outcome);
  if (seen !== signIn.outcome) {
    setSeen(signIn.outcome);
    if (signIn.outcome) setOpen(fixPhase(troubleCode(signIn.outcome)) ?? "sign_in");
  }
  // A sign-in on its way (the notice before leaving, or the wait) opens step 3, where both show.
  const busy = signIn.redirect !== null || signIn.waiting;
  const [wasBusy, setWasBusy] = useState(false);
  if (busy !== wasBusy) {
    setWasBusy(busy);
    if (busy) setOpen("sign_in");
  }
  const trouble = troubleFor(v, signIn.outcome);
  const base = useId();
  return (
    <section className="flex flex-col gap-4" data-testid="oauth-wizard" aria-labelledby={`${base}-title`}>
      <div className="flex flex-col gap-1">
        <h3 id={`${base}-title`} className="text-base font-semibold">
          {t.title(service)}
        </h3>
        <p className="text-sm text-muted-foreground">{t.intro(service)}</p>
      </div>
      {variants.length > 1 ? (
        <fieldset className="flex flex-col gap-2">
          <legend className="mb-1 text-sm font-medium">{t.whichKind}</legend>
          {choose ? (
            <p className="text-sm" data-testid="kind-unknown">
              {t.kindUnknown}
            </p>
          ) : null}
          <div className="grid gap-2 sm:grid-cols-3" role="radiogroup">
            {variants.map((x) => (
              <label
                key={x.variant}
                className={cn(
                  "flex cursor-pointer flex-col gap-0.5 rounded-lg border p-3 text-sm transition-colors has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-ring",
                  !choose && x.variant === v.variant ? "border-primary bg-primary/5" : "hover:bg-muted/60",
                )}
              >
                <input type="radio" name={`${base}-variant`} value={x.variant} checked={!choose && x.variant === v.variant} onChange={() => setChosen(x.variant)} className="sr-only" />
                <span className="font-medium">
                  <PlainText text={x.title} max={120} />
                </span>
                {x.variant === present ? <span className="text-xs text-muted-foreground">{t.kindNow}</span> : null}
              </label>
            ))}
          </div>
        </fieldset>
      ) : null}
      <ol className="flex flex-col" data-testid={`setup-${v.variant}`}>
        {phases.map((ph, i) => {
          const state = d[ph] ? "done" : open === ph ? "current" : "upcoming";
          const expanded = open === ph;
          const panel = `${base}-${ph}`;
          return (
            <li key={ph} className="relative flex gap-3 pb-4 last:pb-0" data-testid={`wizard-${ph}`} data-state={state}>
              {i < phases.length - 1 ? <span aria-hidden="true" className={cn("absolute top-9 bottom-0 left-[0.9375rem] w-px", d[ph] ? "bg-primary/60" : "bg-border")} /> : null}
              <StepMark n={i + 1} state={state} />
              <div className="flex min-w-0 grow flex-col gap-2">
                <button
                  type="button"
                  className="flex min-h-8 items-center justify-between gap-2 rounded-md text-left focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
                  aria-expanded={expanded}
                  aria-controls={panel}
                  onClick={() => setOpen(expanded ? null : ph)}
                >
                  <span className="flex flex-col">
                    <span className="text-sm font-medium">
                      {t.step(i + 1, t.phases[ph] + (ph === "create" ? t.at(service) : ""))}
                    </span>
                    <span className="text-xs text-muted-foreground">{summary(t, ph, d[ph], appClientId)}</span>
                  </span>
                  <span aria-hidden="true" className={cn("text-muted-foreground transition-transform", expanded ? "rotate-180" : "")}>
                    ▾
                  </span>
                </button>
                {expanded ? (
                  <div id={panel} className="flex flex-col gap-3 rounded-lg border bg-card p-4">
                    {trouble && ph !== "sign_in" && fixPhase(trouble.when) === ph ? <TroubleCard text={t} t={trouble} highlighted onFix={setOpen} here /> : null}
                    <StepList steps={stepsOf(v, ph)} start={v.steps.findIndex((s) => s.phase === ph)} value={(show) => value(v, show)} />
                    {ph === "create" ? (
                      <div className="flex flex-wrap items-center gap-2 border-t pt-3">
                        <Button
                          size="sm"
                          onClick={() => {
                            setCreated(true);
                            setOpen("app");
                          }}
                        >
                          {t.created}
                        </Button>
                        <span className="text-xs text-muted-foreground">{t.keepOpen(service)}</span>
                      </div>
                    ) : null}
                    {ph === "app" ? (
                      <>
                        {appForm}
                        {d.app ? (
                          <div className="border-t pt-3">
                            <Button size="sm" onClick={() => setOpen("sign_in")}>
                              {t.toSignIn}
                            </Button>
                          </div>
                        ) : null}
                      </>
                    ) : null}
                    {ph === "sign_in" ? <SignInStep t={t} v={v} service={service} appSet={d.app} connected={connected} accountLabel={accountLabel} choose={choose} signIn={signIn} trouble={trouble} errorAlert={errorAlert} onFix={setOpen} /> : null}
                  </div>
                ) : null}
              </div>
            </li>
          );
        })}
      </ol>
      <Troubleshooting text={t} v={v} active={troubleCode(signIn.outcome)} onFix={setOpen} />
    </section>
  );
}

function summary(t: WizardText, ph: Phase, isDone: boolean, clientId: string | undefined): string {
  const s = t.summary;
  switch (ph) {
    case "create":
      return isDone ? s.createDone : s.create;
    case "app":
      return isDone && clientId ? s.appDone(clientId) : s.app;
    default:
      return isDone ? s.signInDone : s.signIn;
  }
}

function StepMark({ n, state }: { n: number; state: "done" | "current" | "upcoming" }) {
  return (
    <span
      aria-hidden="true"
      className={cn(
        "relative z-10 flex size-8 shrink-0 items-center justify-center rounded-full border text-sm font-semibold",
        state === "done" && "border-primary bg-primary text-primary-foreground",
        state === "current" && "border-primary bg-background text-primary ring-4 ring-primary/15",
        state === "upcoming" && "bg-muted text-muted-foreground",
      )}
    >
      {state === "done" ? (
        <svg viewBox="0 0 16 16" className="size-4" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
          <path d="M3.5 8.5l3 3 6-7" />
        </svg>
      ) : (
        n
      )}
    </span>
  );
}

/** StepList shows a phase's steps, numbered on from the guide's own order, with the service's page and the value each needs. */
function StepList({ steps, start, value }: { steps: Step[]; start: number; value: (show: Step["show"]) => ReactNode }) {
  return (
    <ol className="flex list-decimal flex-col gap-3 pl-5 text-sm marker:text-muted-foreground" start={start + 1}>
      {steps.map((st, i) => {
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
  );
}

/**
 * SignInAsks says which kind of sign-in runs, what it asks the service for and that this isn't what agents get: a sign-in asks for all
 * rights of its kind, whatever the connection's ceiling.
 */
export function SignInAsks({ redirect, readOnly, kinds, runs, asksMore }: { redirect: URL; readOnly: boolean; kinds: Kinds; runs: string | undefined; asksMore: boolean }) {
  const t = useWizardText();
  const asked = askedScopes(redirect);
  const title = (id: string) => kinds.all.find((k) => k.id === id)?.title ?? id;
  return (
    <span data-testid="sign-in-asks">
      {runs && kinds.all.length > 1 ? (
        <>
          {t.kindRuns}
          <PlainText text={title(runs)} max={120} />
          {kinds.present === runs ? `, ${t.kindKept}` : null}
          {kinds.present && kinds.present !== runs ? (
            <>
              ; {t.kindChanges}
              <PlainText text={title(kinds.present)} max={120} />
            </>
          ) : null}
          .{" "}
        </>
      ) : null}
      {asked.length ? (
        <>
          {t.asksFor}
          <PlainText text={asked.join(", ")} />.
        </>
      ) : (
        t.asksForNothing
      )}{" "}
      {asksMore ? `${t.asksMore} ` : null}
      {readOnly ? t.stillReadOnly : t.stillLimited}
    </span>
  );
}

/** ServiceLink opens a page of the service's console (a first-party guide link), or shows its address to copy. */
export function ServiceLink({ link, bundled }: { link: { label: string; url: string }; bundled: string | undefined }) {
  const t = useWizardText();
  if (!bundled) return <Command label={t.open} command={link.url} />;
  return (
    // eslint-disable-next-line no-restricted-syntax -- the href is this bundle's copy of a first-party guide URL (lib/guide-links), never the gateway's string
    <a href={bundled} target="_blank" rel="noopener noreferrer" className="inline-block min-h-8 w-fit max-w-full rounded-md border px-2.5 py-1.5 text-xs font-medium [overflow-wrap:anywhere] hover:bg-muted">
      <PlainText text={link.label} max={120} /> <span aria-hidden="true">↗</span>
      <span className="sr-only">{t.newTab}</span>
    </a>
  );
}

function SignInStep({
  t,
  v,
  service,
  appSet,
  connected,
  accountLabel,
  choose,
  signIn,
  trouble,
  errorAlert,
  onFix,
}: {
  t: WizardText;
  v: Variant;
  service: string;
  appSet: boolean;
  connected: boolean;
  accountLabel?: ReactNode;
  choose: boolean;
  signIn: WizardSignIn;
  trouble: Trouble | undefined;
  errorAlert: (e: unknown) => ReactNode;
  onFix: (p: Phase) => void;
}) {
  const { begin, redirect, waiting } = signIn;
  const noReturn = v.troubleshooting?.find((t) => t.when === "no_return");
  return (
    <div className="flex flex-col gap-3 border-t pt-3" data-testid="wizard-test">
      {connected && !signIn.outcome ? (
        <p className="text-sm">
          <Badge variant="secondary">{t.connected}</Badge> {accountLabel ? (
            <>
              {t.as}
              {accountLabel}.{" "}
            </>
          ) : null}
          {t.signInAgainHint}
        </p>
      ) : null}
      {!appSet ? <p className="text-sm text-muted-foreground">{t.noApp}</p> : null}
      <div className="flex flex-wrap items-center gap-2">
        <Button onClick={() => void begin.run(v.variant)} disabled={begin.busy || waiting || choose}>
          {connected ? t.signInAgain : t.testSignIn}
        </Button>
        <span className="text-xs text-muted-foreground">{t.passkeyThen(service)}</span>
      </div>
      {errorAlert(begin.error)}
      {redirect ? (
        <div className="flex flex-col gap-2 rounded-lg border border-primary/40 bg-primary/5 p-3 text-sm" role="note">
          <span>
            {t.aboutToGo[0]}
            <strong>{redirect.host}</strong>
            {t.aboutToGo[1]}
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
        </div>
      ) : null}
      {waiting ? (
        <div className="flex flex-col gap-2 rounded-lg border p-3" data-testid="oauth-waiting">
          <div className="flex flex-wrap items-center gap-2">
            <Spinner label={t.waiting} />
            <Button size="sm" variant="ghost" onClick={signIn.cancel}>
              {t.stopWaiting}
            </Button>
          </div>
          {noReturn ? (
            <p className="text-xs text-muted-foreground" data-testid="wizard-no-return">
              <span className="font-medium text-foreground">{t.noReturn(service)}</span>
              <PlainText text={noReturn.text} />
            </p>
          ) : null}
        </div>
      ) : null}
      {trouble ? <TroubleCard text={t} t={trouble} highlighted onFix={onFix} /> : null}
      {v.after ? (
        <p className="text-sm text-muted-foreground">
          <span className="font-medium text-foreground">{t.whenWorked}</span>
          <PlainText text={v.after} />
        </p>
      ) : null}
    </div>
  );
}

/** TroubleCard explains one way the sign-in failed and offers the step that fixes it, unless it shows in that step (here). */
function TroubleCard({ text, t, highlighted, here, onFix }: { text: WizardText; t: Trouble; highlighted?: boolean; here?: boolean; onFix: (p: Phase) => void }) {
  const fix = fixPhase(t.when);
  const href = t.link ? guideHref(t.link.url) : undefined;
  return (
    <div className={cn("flex flex-col gap-1.5 rounded-lg border p-3 text-sm", highlighted && "border-destructive/50 bg-destructive/5")} data-testid={`trouble-${t.when}`}>
      <p className="font-medium">{text.trouble[t.when]}</p>
      <PlainText text={t.text} />
      <div className="flex flex-wrap items-center gap-2">
        {t.link ? <ServiceLink link={t.link} bundled={href} /> : null}
        {fix && fix !== "sign_in" && !here ? (
          <Button size="sm" variant="outline" onClick={() => onFix(fix)}>
            {text.goToStep(phases.indexOf(fix) + 1)}
          </Button>
        ) : null}
      </div>
    </div>
  );
}

/** Troubleshooting lists every way the sign-in can go wrong at this service, the outcome at hand first and open. */
function Troubleshooting({ text, v, active, onFix }: { text: WizardText; v: Variant; active: string | undefined; onFix: (p: Phase) => void }) {
  const list = v.troubleshooting ?? [];
  if (!list.length) return null;
  return (
    <details className="group rounded-lg border px-4 py-3 text-sm" data-testid="wizard-troubleshooting">
      <summary className="cursor-pointer font-medium marker:text-muted-foreground">{text.troubleshooting}</summary>
      <div className="mt-3 flex flex-col gap-2">
        {list.map((t) => (
          <TroubleCard key={t.when} text={text} t={t} highlighted={t.when === active} onFix={onFix} />
        ))}
      </div>
    </details>
  );
}
