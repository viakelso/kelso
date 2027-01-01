// Policy (07 Policy model, 22 Screens): the active version with its rules by where they apply, the stored versions
// with a diff against the active one, and an editor for the next version. The editor checks the draft as it is typed
// (the first error with its line, then the lint findings: rules that never match, app names where ids belong, a trust
// section that trusts nobody) and offers each finding's fix; a form adds the common rules (allow one explicit op,
// read-only, ask for writes) through the gateway, which keeps the draft's comments; the draft can be tested against
// recent decisions, saved as a new version, and activated. Activating a version that widens the active one takes a
// passkey step-up bound to it.
// A connection's "Add rule" for an explicit op opens this page with the form filled and the rule drafted.
// Explain asks the engine which rule decides a call, as the admin or a what-if caller, against the active version or
// the draft; the editor's condition reference checks a `when:` as it is typed (policy-tools.tsx).

import { Alert, Badge, Button, Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle, Code, Field, Input, PlainText, Select, Textarea, useStepUp } from "@kelso/ui";
import { type Api, ApiError, type Schemas, type StepUpSigner } from "@kelso/sdk-ts";
import { useEffect, useMemo, useRef, useState } from "react";

import { useConnectionNames } from "../lib/connection-names";
import { applyFix, diffStat, docLocks, draftKinds, isConditionError, lineDiff, lockText, matchText, ruleGroups } from "../lib/policy";
import { text as permText } from "../lib/permissions";
import { useRouter } from "../lib/router";
import { useSession } from "../lib/session";
import { ErrorAlert, Loading, newKey, Page, PermissionTabs, relative, when } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { ConditionHelp, Explain } from "./policy-tools";
import { HeldRoleRules } from "./workspace-agents";

type Version = Schemas["PolicyVersion"];
type Lint = Schemas["PolicyLint"];
type DraftKind = (typeof draftKinds)[number]["kind"];

const outcomeTone: Record<string, "secondary" | "outline" | "destructive"> = { allow: "secondary", ask: "outline", deny: "destructive" };

/** The rule form's state; the page's query (?draft=allow_op&connection=…&op=…) fills it from a connection page. */
interface RuleForm {
  connection: string;
  kind: DraftKind;
  op: string;
  app: string;
}

const isKind = (k: string | null): k is DraftKind => draftKinds.some((d) => d.kind === k);

export function Policy() {
  const { api } = useSession();
  const { loc } = useRouter();
  const active = useLoad(() => api.getActivePolicy(), [api]);
  const versions = useLoad(() => api.listPolicyVersions({ limit: 50 }), [api]);
  const reload = () => {
    active.reload();
    versions.reload();
  };
  const a = active.data?.data;
  const apps = useLoad(() => allApps(api), [api]);
  const labels = useMemo(() => (a ? ruleGroups(a.document).flatMap((g) => (g.connection ? [g.connection] : [])) : []), [a]);
  const [draft, setDraft] = useState<string | null>(null);
  // The editor starts from the active version's source, once; a later activation doesn't overwrite an edit.
  if (a?.source !== undefined && draft === null) setDraft(a.source);
  const asked = loc.query.get("draft");
  const initial: RuleForm = {
    connection: loc.query.get("connection") ?? "",
    kind: isKind(asked) ? asked : "allow_op",
    op: loc.query.get("op") ?? "",
    app: "",
  };
  if (active.loading && !a) return <Loading what="the policy" />;
  return (
    <Page title="Policy" actions={<PermissionTabs current="policy" />} description="Who may do what, on which connection. The permission settings decide unless a rule here matches the call; no setting ever allows an explicit op.">
      <ErrorAlert error={active.error} />
      {a ? <ActiveVersion v={a} /> : null}
      {a && draft !== null ? <Editor active={a} etag={active.data?.etag} draft={draft} setDraft={setDraft} initial={initial} autoDraft={isKind(asked) && initial.connection !== ""} labels={labels} apps={apps.data ?? []} onStored={reload} /> : null}
      {a ? (
        <Card data-testid="policy-explain-card">
          <CardHeader>
            <CardTitle>Explain a call</CardTitle>
            <CardDescription>
              Which rule decides a call and why, from the gateway&apos;s engine, as <code>kelso policy explain</code> prints it. Explain as yourself or as another kind of caller, against the active version or the draft.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Explain key={labels.join("\n")} api={api} labels={labels} apps={apps.data ?? []} draft={draft !== null && draft !== a.source ? draft : undefined} />
          </CardContent>
        </Card>
      ) : null}
      <Versions versions={versions} active={a} etag={active.data?.etag} onActivated={reload} />
    </Page>
  );
}

function ActiveVersion({ v }: { v: Version }) {
  const groups = ruleGroups(v.document);
  const locks = docLocks(v.document);
  const name = useConnectionNames();
  return (
    <Card data-testid="policy-active">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          Active: version {v.version}
          <Badge variant="secondary">active</Badge>
        </CardTitle>
        <CardDescription>
          Stored by <PlainText text={v.author} mono /> {relative(v.created_at)} ({when(v.created_at)}). <code>kelso policy show</code> prints it.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {v.warnings?.length ? (
          <Alert variant="warning">
            <p className="font-medium">This version fails checks it passed when it was saved:</p>
            <ul className="list-disc pl-5">
              {v.warnings.map((w) => (
                <li key={w}>
                  <PlainText text={w} />
                </li>
              ))}
            </ul>
          </Alert>
        ) : null}
        <LintList lint={v.lint ?? []} omitted={v.lint_omitted} />
        {locks.length ? (
          <section className="flex flex-col gap-1" data-testid="policy-locks">
            <h3 className="text-sm font-medium">Locks</h3>
            <p className="text-sm text-muted-foreground">
              What is held back from agents on a connection when kelso recognises it, whatever the other rules say (<code>masking.locks</code>). Removing or narrowing a lock loosens the policy and needs your passkey.
            </p>
            <ul className="flex flex-col divide-y rounded-md border text-sm">
              {locks.map((l, i) => (
                <li key={`${l.connection}-${i}`} className="flex flex-wrap items-center gap-2 px-3 py-2" data-testid={`policy-lock-${name(l.connection)}`}>
                  <span>
                    Connection <PlainText text={name(l.connection)} mono />:
                  </span>
                  <span>
                    <PlainText text={lockText(l)} max={300} />
                  </span>
                </li>
              ))}
            </ul>
          </section>
        ) : null}
        {groups.map((g) => (
          <section key={g.connection ?? ""} className="flex flex-col gap-1" data-testid={g.connection ? `policy-group-${name(g.connection)}` : "policy-group-workspace"}>
            <h3 className="flex flex-wrap items-center gap-2 text-sm font-medium">
              {g.connection ? (
                <>
                  Connection <PlainText text={name(g.connection)} mono />
                  {g.shortcut ? <Badge variant="outline">{g.shortcut === "custom" ? "own permission settings" : `shortcut ${g.shortcut}`}</Badge> : null}
                </>
              ) : (
                "Every connection"
              )}
            </h3>
            {g.rules.length ? (
              <ul className="flex flex-col divide-y rounded-md border text-sm">
                {g.rules.map((r) => (
                  <li key={r.id} className="flex flex-col gap-0.5 px-3 py-2">
                    <span className="flex flex-wrap items-center gap-2">
                      <PlainText text={r.id} mono />
                      <Badge variant={outcomeTone[r.outcome] ?? "outline"}>{r.outcome}</Badge>
                      {r.reason ? (
                        <span className="text-muted-foreground">
                          <PlainText text={r.reason} max={120} />
                        </span>
                      ) : null}
                    </span>
                    <span className="text-xs text-muted-foreground">
                      <PlainText text={name(matchText(r.match))} max={300} mono />
                      {r.when ? (
                        <>
                          {" "}
                          · when <PlainText text={name(r.when)} max={200} mono />
                        </>
                      ) : null}
                    </span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-muted-foreground">{g.connection ? "No rules of its own: the permission settings and the rules for every connection decide." : "No rules for every connection."}</p>
            )}
          </section>
        ))}
      </CardContent>
    </Card>
  );
}

/** LintList shows lint findings, each with its line; onFix (an editor) offers the finding's fix. */
function LintList({ lint, omitted, onFix, onLine }: { lint: Lint[]; omitted?: number | undefined; onFix?: (l: Lint) => void; onLine?: (line: number) => void }) {
  if (!lint.length) return null;
  return (
    <Alert variant="warning" data-testid="policy-lint">
      <p className="font-medium">
        {/* Not only rules: a trust section can save and trust nobody (trust_collaborators_without_orgs). */}
        This policy may not do what it says{lint.length > 1 ? ` (${lint.length} findings)` : ""}:
      </p>
      <ul className="mt-1 flex flex-col gap-1">
        {lint.map((l) => (
          <li key={`${l.path}/${l.code}/${l.fix?.value ?? ""}`} className="flex flex-wrap items-baseline gap-x-2">
            {l.line ? onLine ? <Button size="sm" variant="link" className="h-auto p-0" onClick={() => onLine(l.line!)}>line {l.line}</Button> : <span>line {l.line}</span> : null}
            <PlainText text={l.path} mono className="text-xs" />
            <span>
              <PlainText text={l.message} />
            </span>
            <code className="text-xs">{l.code}</code>
            {l.fix && onFix ? (
              <Button size="sm" variant="outline" onClick={() => onFix(l)}>
                Replace <PlainText text={l.fix.value} max={40} /> with <PlainText text={l.fix.replacement} max={40} mono />
              </Button>
            ) : null}
          </li>
        ))}
      </ul>
      {omitted ? <p className="mt-1">…and {omitted} more, not listed. Fix these and check again.</p> : null}
    </Alert>
  );
}

function Editor({
  active,
  etag,
  draft,
  setDraft,
  initial,
  autoDraft,
  labels,
  apps,
  onStored,
}: {
  active: Version;
  etag: string | undefined;
  draft: string;
  setDraft: (s: string) => void;
  initial: RuleForm;
  autoDraft: boolean;
  labels: string[];
  apps: Schemas["App"][];
  onStored: () => void;
}) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const area = useRef<HTMLTextAreaElement>(null);
  // The last check's answer with the draft it checked: a check of an older draft isn't shown as this one's.
  const [checked, setChecked] = useState<{ source: string; result: Schemas["PolicyCheck"] } | undefined>(undefined);
  const check = checked?.source === draft ? checked.result : undefined;
  const [form, setForm] = useState<RuleForm>(initial);
  const [added, setAdded] = useState<Schemas["PolicyDraft"] | undefined>(undefined);
  const [tested, setTested] = useState<Schemas["PolicyTestResult"] | undefined>(undefined);
  const [saved, setSaved] = useState<Version | undefined>(undefined);
  const [fixMiss, setFixMiss] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const help = useRef<HTMLDetailsElement>(null);
  const openHelp = () => {
    setHelpOpen(true);
    setTimeout(() => help.current?.scrollIntoView({ block: "start", behavior: "smooth" }), 0);
  };

  // Check the draft a moment after the last keystroke; a stale answer never replaces a newer one.
  const [checkError, setCheckError] = useState<unknown>(undefined);
  useEffect(() => {
    let live = true;
    const t = setTimeout(() => {
      api.checkPolicy(draft).then(
        (c) => {
          if (!live) return;
          setChecked({ source: draft, result: c });
          setCheckError(undefined);
        },
        (e: unknown) => live && setCheckError(e),
      );
    }, 400);
    return () => {
      live = false;
      clearTimeout(t);
    };
  }, [api, draft]);

  const edit = (s: string) => {
    setDraft(s);
    setTested(undefined);
    setSaved(undefined);
    setFixMiss(false);
  };
  const toLine = (line: number) => {
    const el = area.current;
    if (!el) return;
    const starts = [0];
    for (let i = 0; i < el.value.length; i++) if (el.value[i] === "\n") starts.push(i + 1);
    const from = starts[line - 1] ?? 0;
    const to = (starts[line] ?? el.value.length + 1) - 1;
    el.focus();
    el.setSelectionRange(from, Math.max(from, to));
  };
  const fix = (l: Lint) => {
    const next = applyFix(draft, l);
    if (next === null) setFixMiss(true);
    else edit(next);
  };

  const addRule = useAction(async (f: RuleForm) => {
    const d = await api.draftPolicyRule({ source: draft, connection: f.connection, kind: f.kind, ...(f.kind === "allow_op" ? { op: f.op.trim() } : {}), ...(f.app ? { app: f.app } : {}) });
    edit(d.source);
    setAdded(d);
    if (d.line) setTimeout(() => toLine(d.line!), 0);
  });
  // From a connection page: draft the rule it asked for, once, into the active source.
  const drafted = useRef(false);
  useEffect(() => {
    if (!autoDraft || drafted.current) return;
    drafted.current = true;
    void addRule.run(initial);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- once, on arrival
  }, [autoDraft]);

  const test = useAction(async () => setTested(await api.testPolicy({ source: draft, since: "168h" })));
  const save = useAction(async () => {
    // Read again: only the version's own view says what it does to other members' personal connections.
    setSaved(await api.getPolicyVersion((await api.createPolicyVersion(draft, newKey())).version));
    onStored();
  });
  const activate = useAction(async (v: Version) => {
    if (!etag) throw new Error("The active version's ETag is missing; reload the page.");
    await activateVersion(api, v, etag, () => stepUp(activationChange(active, v)));
    setSaved(undefined);
    onStored();
  });

  const unchanged = draft === active.source;
  const invalid = check?.valid === false;
  return (
    <Card data-testid="policy-editor">
      <CardHeader>
        <CardTitle>Edit the next version</CardTitle>
        <CardDescription>
          Starts from the active version. Nothing changes until you save a new version and activate it. The policy is YAML; <code>kelso policy check FILE</code> checks the same way from a terminal.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <RuleFormView form={form} setForm={setForm} labels={labels} apps={apps} busy={addRule.busy} onAdd={() => void addRule.run(form)} />
        <ErrorAlert error={addRule.error} />
        {added ? (
          <Alert data-testid="policy-added">
            Added rule <PlainText text={added.rule} mono /> {added.line ? `at line ${added.line}` : null} to the draft below. Test it against recent decisions, then save and activate it.
          </Alert>
        ) : null}
        <Field label="Policy (YAML)" htmlFor="policy-source">
          <Textarea
            id="policy-source"
            ref={area}
            data-testid="policy-source"
            value={draft}
            onChange={(e) => edit(e.target.value)}
            rows={Math.min(30, Math.max(12, draft.split("\n").length + 1))}
            // YAML's meaning is its indentation: a long line scrolls sideways rather than wrapping to the left edge.
            wrap="off"
            className="overflow-x-auto font-mono text-xs whitespace-pre"
            spellCheck={false}
            autoCapitalize="off"
            autoComplete="off"
            aria-invalid={invalid}
            aria-describedby="policy-check"
          />
        </Field>
        <HeldRoleRules query={{ source: draft }} skip={check?.valid !== true} />
        <div id="policy-check" role="status" className="flex flex-col gap-2 text-sm" data-testid="policy-check">
          {checkError ? <ErrorAlert error={checkError} /> : null}
          {check === undefined ? (
            <span className="text-muted-foreground">Checking…</span>
          ) : invalid ? (
            <Alert variant="destructive" data-testid="policy-error">
              {check.error?.line ? (
                <Button size="sm" variant="link" className="h-auto p-0" onClick={() => toLine(check.error!.line!)}>
                  Line {check.error.line}
                </Button>
              ) : null}
              {check.error?.path ? (
                <>
                  {" "}
                  <PlainText text={check.error.path} mono />
                </>
              ) : null}
              : <PlainText text={check.error?.message ?? "invalid"} /> The gateway stops at the first problem.
              {isConditionError(check.error?.path) ? (
                <>
                  {" "}
                  <Button size="sm" variant="link" className="h-auto p-0" onClick={openHelp} data-testid="policy-condition-help">
                    See the condition reference
                  </Button>
                </>
              ) : null}
            </Alert>
          ) : (
            <span className="text-muted-foreground">{check.lint.length ? "Valid, with warnings:" : "Valid."}</span>
          )}
          {check && !invalid ? <LintList lint={check.lint} omitted={check.lint_omitted} onFix={fix} onLine={toLine} /> : null}
          {fixMiss ? <p className="text-destructive">That line changed since the check; wait for the next check and try again.</p> : null}
        </div>
        <details ref={help} open={helpOpen} onToggle={(e) => setHelpOpen(e.currentTarget.open)} className="group rounded-md border">
          <summary className="flex cursor-pointer list-none items-center justify-between gap-2 px-3 py-2 text-sm font-medium [&::-webkit-details-marker]:hidden">
            <span>
              Conditions (<code>when:</code>): reference, examples and a checker
            </span>
            <span aria-hidden className="text-muted-foreground transition-transform group-open:rotate-90">
              ›
            </span>
          </summary>
          <div className="border-t p-3">{helpOpen ? <ConditionHelp api={api} /> : null}</div>
        </details>
        <ErrorAlert error={test.error ?? save.error ?? activate.error} />
        {tested ? <TestResult r={tested} /> : null}
        {saved ? (
          <div className="flex flex-col gap-2 rounded-md border p-3 text-sm" data-testid="policy-saved">
            <p className="flex flex-wrap items-center gap-2 font-medium">
              Saved as version {saved.version}
              {saved.widening ? <Badge variant="warning">widens the active policy</Badge> : <Badge variant="secondary">doesn&apos;t widen</Badge>}
            </p>
            <Widening v={saved} />
            {saved.warnings?.length ? <Alert variant="warning">It fails save-time checks and can&apos;t be activated until a fixed version is saved.</Alert> : null}
            <PersonalRefused
              v={saved}
              active={active}
              etag={etag}
              onActivated={(source) => {
                edit(source);
                onStored();
              }}
            />
            <div>
              <Button size="sm" onClick={() => void activate.run(saved)} disabled={activate.busy || !!saved.warnings?.length || !!saved.personal_refusal}>
                {saved.widening ? "Activate with passkey" : "Activate"}
              </Button>
            </div>
          </div>
        ) : null}
      </CardContent>
      <CardFooter className="flex flex-wrap gap-2">
        <Button variant="outline" onClick={() => void test.run()} disabled={test.busy || invalid}>
          {test.busy ? "Testing…" : "Test against recent decisions"}
        </Button>
        <Button onClick={() => void save.run()} disabled={save.busy || invalid || unchanged || saved !== undefined}>
          Save as a new version
        </Button>
        <Button variant="ghost" onClick={() => edit(active.source ?? "")} disabled={unchanged}>
          Start over from the active version
        </Button>
      </CardFooter>
    </Card>
  );
}

/** allApps lists the workspace's apps for the rule form, page by page, up to 1000. */
async function allApps(api: Api): Promise<Schemas["App"][]> {
  const out: Schemas["App"][] = [];
  let cursor: string | undefined;
  for (let i = 0; i < 5; i++) {
    const page = await api.listApps({ limit: 200, ...(cursor ? { cursor } : {}) });
    out.push(...page.items);
    if (page.complete || !page.next) break;
    cursor = page.next;
  }
  return out;
}

/**
 * activateVersion activates v over the active version etag names, with a step-up when v widens it. The flag on v was
 * computed against the active version when the page read it; if another version was activated since, the gateway
 * may find v widening after all and answer step_up_required: then it asks for the passkey and sends it again.
 */
async function activateVersion(api: Api, v: Version, etag: string, signer: () => StepUpSigner): Promise<void> {
  if (v.widening) {
    await api.activatePolicyVersion(v.version, etag, signer());
    return;
  }
  try {
    await api.activatePolicyVersion(v.version, etag);
  } catch (e) {
    if (!(e instanceof ApiError && e.code === "step_up_required")) throw e;
    await api.activatePolicyVersion(v.version, etag, signer());
  }
}

/** activationChange is what the step-up dialog shows for an activation: which version replaces which, and why it widens. */
export function activationChange(active: Version | undefined, v: Version) {
  return {
    title: `Activate policy version ${v.version}`,
    lines: [
      ...(active ? [{ label: "Replaces", value: `version ${active.version}` }] : []),
      { label: "Widens", value: v.widening_reasons?.length ? v.widening_reasons.join("; ") : "yes" },
      ...(v.keeps_settings?.length ? [{ label: permText.en.keepsLabel, value: permText.en.keeps(v.keeps_settings) }] : []),
    ],
  };
}

/** PersonalRefused says why a version can't be activated because of other members' personal connections, and offers in one
 * step the version that trusts the same on the shared connections only. */
function PersonalRefused({ v, active, etag, onActivated }: { v: Version; active: Version; etag: string | undefined; onActivated: (source: string) => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const share = useAction(async () => {
    if (!etag) throw new Error("The active version's ETag is missing; reload the page.");
    const d = await api.draftPolicyRule({ source: v.source ?? "", kind: "trust_shared" });
    const next = await api.getPolicyVersion((await api.createPolicyVersion(d.source, newKey())).version);
    await activateVersion(api, next, etag, () => stepUp(activationChange(active, next)));
    onActivated(d.source);
  });
  const no = v.personal_refusal;
  if (!no) return null;
  return (
    <Alert variant="warning" className="flex flex-col items-start gap-2" data-testid="policy-personal-refused">
      <p className="font-medium">Only the owner of a personal connection may loosen this for it, so this version can&apos;t be activated:</p>
      <ul className="list-disc pl-5">
        {no.reasons.map((r) => (
          <li key={r}>
            <PlainText text={r} />
          </li>
        ))}
      </ul>
      {no.trust_shared ? (
        <>
          <p>You can trust the same on the shared connections only. A shared connection made later is covered too; the personal ones stay as they are.</p>
          <Button size="sm" onClick={() => void share.run()} disabled={share.busy}>
            Activate for the shared connections only
          </Button>
        </>
      ) : (
        <p>Leave these connections out of the change, or let their owner make it.</p>
      )}
      <ErrorAlert error={share.error} />
    </Alert>
  );
}

function Widening({ v }: { v: Version }) {
  if (!v.widening || !v.widening_reasons?.length) return null;
  return (
    <div data-testid="policy-widening">
      <p className="text-muted-foreground">Why it widens (a conservative check: an added ask rule counts too), so activating it takes your passkey:</p>
      <ul className="list-disc pl-5">
        {v.widening_reasons.map((r) => (
          <li key={r}>
            <PlainText text={r} />
          </li>
        ))}
      </ul>
      {v.keeps_settings?.length ? (
        <p>
          <PlainText text={permText.en.keeps(v.keeps_settings)} max={1000} />
        </p>
      ) : null}
    </div>
  );
}

function RuleFormView({ form, setForm, labels, apps, busy, onAdd }: { form: RuleForm; setForm: (f: RuleForm) => void; labels: string[]; apps: Schemas["App"][]; busy: boolean; onAdd: () => void }) {
  const name = useConnectionNames();
  const k = draftKinds.find((d) => d.kind === form.kind)!;
  const ready = form.connection !== "" && (form.kind !== "allow_op" || /^[a-z0-9][a-z0-9._-]*$/.test(form.op.trim()));
  return (
    <fieldset className="flex flex-col gap-3 rounded-md border p-3" data-testid="policy-rule-form">
      <legend className="px-1 text-sm font-medium">Add a common rule</legend>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Connection" htmlFor="rule-connection">
          <Select id="rule-connection" value={form.connection} onChange={(e) => setForm({ ...form, connection: e.target.value })}>
            <option value="">Choose a connection</option>
            {labels.map((l) => (
              <option key={l} value={l}>
                {name(l)}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Rule" htmlFor="rule-kind" hint={k.detail}>
          <Select id="rule-kind" value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value as DraftKind })}>
            {draftKinds.map((d) => (
              <option key={d.kind} value={d.kind}>
                {d.title}
              </option>
            ))}
          </Select>
        </Field>
        {form.kind === "allow_op" ? (
          <Field label="Op" htmlFor="rule-op" hint="The exact op id, as the connection page lists it, e.g. github.search.issues.">
            <Input id="rule-op" value={form.op} onChange={(e) => setForm({ ...form, op: e.target.value })} className="font-mono" spellCheck={false} autoCapitalize="off" />
          </Field>
        ) : null}
        <Field label="Only for calls through" htmlFor="rule-app" hint="An app's calls match by its id, never its name: names can change and two apps may share one.">
          <Select id="rule-app" value={form.app} onChange={(e) => setForm({ ...form, app: e.target.value })}>
            <option value="">Any caller</option>
            {apps.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name} ({a.id})
              </option>
            ))}
          </Select>
        </Field>
      </div>
      <div>
        <Button variant="outline" onClick={onAdd} disabled={busy || !ready}>
          Add to the draft
        </Button>
      </div>
    </fieldset>
  );
}

function TestResult({ r }: { r: Schemas["PolicyTestResult"] }) {
  const name = useConnectionNames();
  const failed = (r.fixtures ?? []).filter((f) => !f.passed);
  return (
    <div className="flex flex-col gap-2 rounded-md border p-3 text-sm" data-testid="policy-test">
      <p className="font-medium">
        Replayed {r.replayed} recent decision{r.replayed === 1 ? "" : "s"} (the last 7 days):{" "}
        {r.changed.length ? `${r.changed.length} would change.` : "none would change."}
      </p>
      {r.changed.length ? (
        <ul className="flex flex-col divide-y rounded-md border">
          {r.changed.map((c) => (
            <li key={c.seq} className="flex flex-wrap items-center gap-2 px-3 py-1.5">
              <span className="text-muted-foreground">#{c.seq}</span>
              {c.op ? <PlainText text={c.op} mono /> : null}
              {c.connection ? (
                <span className="text-muted-foreground">
                  on <PlainText text={name(c.connection)} mono />
                </span>
              ) : null}
              <Badge variant={outcomeTone[c.before] ?? "outline"}>{c.before}</Badge>→<Badge variant={outcomeTone[c.after] ?? "outline"}>{c.after}</Badge>
              {c.rules?.length ? (
                <span className="text-xs text-muted-foreground">
                  by <PlainText text={name(c.rules.join(", "))} mono />
                </span>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}
      {failed.length ? (
        <Alert variant="destructive">
          {failed.length} fixture{failed.length === 1 ? "" : "s"} failed:{" "}
          {failed.map((f) => (
            <span key={f.name}>
              <PlainText text={f.name} mono /> {f.message ? <PlainText text={f.message} /> : null}{" "}
            </span>
          ))}
        </Alert>
      ) : null}
      <LintList lint={r.lint ?? []} omitted={r.lint_omitted} />
    </div>
  );
}

function Versions({
  versions,
  active,
  etag,
  onActivated,
}: {
  versions: { data: Schemas["PolicyVersionPage"] | undefined; error: unknown; loading: boolean };
  active: Version | undefined;
  etag: string | undefined;
  onActivated: () => void;
}) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const [open, setOpen] = useState<number | undefined>(undefined);
  const activate = useAction(async (v: Version) => {
    if (!etag) throw new Error("The active version's ETag is missing; reload the page.");
    try {
      await activateVersion(api, v, etag, () => stepUp(activationChange(active, v)));
    } catch (e) {
      if (e instanceof ApiError && e.code === "personal_connection") setOpen(v.version); // says why, and what to do instead
      throw e;
    }
    setOpen(undefined);
    onActivated();
  });
  return (
    <Card data-testid="policy-versions">
      <CardHeader>
        <CardTitle>Versions</CardTitle>
        <CardDescription>Every stored version, newest first. Activating an older one rolls back to it.</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-2">
        <ErrorAlert error={versions.error ?? activate.error} />
        {versions.loading && !versions.data ? <Loading what="the versions" /> : null}
        <ul className="flex flex-col divide-y rounded-md border">
          {(versions.data?.items ?? []).map((v) => (
            <li key={v.version} className="flex flex-col gap-2 px-3 py-2 text-sm" data-testid={`policy-version-${v.version}`}>
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium">Version {v.version}</span>
                {v.active ? <Badge variant="secondary">active</Badge> : v.widening ? <Badge variant="warning">widens</Badge> : null}
                {v.warnings?.length ? <Badge variant="destructive">fails checks</Badge> : null}
                {v.lint?.length ? <Badge variant="outline">{v.lint.length} warning{v.lint.length === 1 ? "" : "s"}</Badge> : null}
                <span className="text-muted-foreground">
                  by <PlainText text={v.author} mono /> <span title={when(v.created_at)}>{relative(v.created_at)}</span>
                </span>
                <span className="ml-auto flex gap-2">
                  {!v.active ? (
                    <Button size="sm" variant="outline" onClick={() => setOpen(open === v.version ? undefined : v.version)} aria-expanded={open === v.version}>
                      {open === v.version ? "Hide changes" : "Changes from active"}
                    </Button>
                  ) : null}
                  {!v.active ? (
                    <Button size="sm" variant="outline" onClick={() => void activate.run(v)} disabled={activate.busy || !!v.warnings?.length}>
                      {v.widening ? "Activate with passkey" : "Activate"}
                    </Button>
                  ) : null}
                </span>
              </div>
              {open === v.version && active ? <VersionDiff active={active} version={v.version} etag={etag} onActivated={onActivated} /> : null}
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}

function VersionDiff({ active, version, etag, onActivated }: { active: Version; version: number; etag: string | undefined; onActivated: () => void }) {
  const { api } = useSession();
  const v = useLoad(() => api.getPolicyVersion(version), [api, version]);
  if (v.loading && !v.data) return <Loading what={`version ${version}`} />;
  if (!v.data) return <ErrorAlert error={v.error} />;
  const d = lineDiff(active.source ?? "", v.data.source ?? "");
  const s = diffStat(d);
  return (
    <div className="flex flex-col gap-2" data-testid="policy-diff">
      <p className="text-muted-foreground">
        From the active version {active.version} to version {version}: {s.added} line{s.added === 1 ? "" : "s"} added, {s.removed} removed.
      </p>
      <Widening v={v.data} />
      <PersonalRefused v={v.data} active={active} etag={etag} onActivated={onActivated} />
      <pre className="max-h-96 overflow-auto rounded-md border bg-muted/40 p-2 text-xs" aria-label={`Changes from version ${active.version} to version ${version}`}>
        {d.map((l, i) => (
          <div key={i} className={l.kind === "add" ? "bg-green-500/15" : l.kind === "del" ? "bg-red-500/15" : "text-muted-foreground"}>
            <span aria-hidden="true">{l.kind === "add" ? "+ " : l.kind === "del" ? "- " : "  "}</span>
            <span className="sr-only">{l.kind === "add" ? "added: " : l.kind === "del" ? "removed: " : ""}</span>
            <PlainText text={l.text} max={400} />
          </div>
        ))}
      </pre>
      <p className="text-xs text-muted-foreground">
        <Code>kelso policy show --version {version}</Code> prints the whole version.
      </p>
    </div>
  );
}
