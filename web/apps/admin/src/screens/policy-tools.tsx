// The Policy page's tools beside the editor (07 Policy model, 22 Screens): Explain asks the gateway's engine, the one
// `kelso policy explain` asks, which rule decides a call and why, for the signed-in admin or a what-if caller,
// against the active version or the draft; the condition reference documents what a rule's `when:` may read and
// call, and checks a condition as it is typed by compiling it in the smallest document that holds it.

import { Alert, Badge, Button, Field, Input, PlainText, Select, Textarea } from "@kelso/ui";
import type { Api, Schemas } from "@kelso/sdk-ts";
import { useEffect, useMemo, useState } from "react";

import { allConnections, useConnectionNames } from "../lib/connection-names";
import reference from "../lib/cel-reference.json";
import { conditionMessage, conditionProbe, coverageText, explainPrincipal, parseInput, type WhatIf } from "../lib/policy";
import { ErrorAlert } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";

const outcomeTone: Record<string, "secondary" | "outline" | "destructive" | "warning"> = { allow: "secondary", ask: "outline", ask_judge: "outline", deny: "destructive" };

type Outcome = "allow" | "ask" | "deny";

/** Explain: pick a connection, an op and a caller; the engine answers with the deciding rules and every match. */
export function Explain({ api, labels, apps, draft }: { api: Api; labels: string[]; apps: Schemas["App"][]; draft: string | undefined }) {
  // The policy's labels include connections that are not active (disabled, pending), whose ops the gateway doesn't
  // list: until a connection is picked, the first active one is chosen, or none (the chooser) when none is active.
  const conns = useLoad(() => allConnections(api), [api]);
  const name = useConnectionNames();
  const status = new Map((conns.data ?? []).map((c) => [c.id, c.status]));
  const firstActive = conns.data ? (labels.find((l) => status.get(l) === "active") ?? "") : "";
  const [picked, setPicked] = useState<string | undefined>(undefined);
  const connection = picked ?? firstActive;
  const [op, setOp] = useState("");
  const [who, setWho] = useState<WhatIf>({ kind: "", level: "", app: "" });
  const [inputText, setInputText] = useState("");
  const [against, setAgainst] = useState<"active" | "draft">("active");
  const [result, setResult] = useState<{ key: string; e: Schemas["Explanation"] } | undefined>(undefined);
  // Every op of the connection, explicit ones marked, with how the active version covers each.
  const ops = useLoad(() => (connection ? api.policyCoverage({ connection, all: true }) : Promise.resolve(undefined)), [api, connection]);
  const items = ops.data?.items ?? [];
  const parsed = parseInput(inputText);
  const useDraft = against === "draft" && draft !== undefined;
  const request: Schemas["ExplainRequest"] | undefined =
    connection && op && !parsed.error
      ? { connection, op, ...(parsed.input ? { input: parsed.input } : {}), ...(explainPrincipal(who) ? { principal: explainPrincipal(who)! } : {}), ...(useDraft ? { source: draft } : {}) }
      : undefined;
  const key = JSON.stringify(request ?? null);
  const run = useAction(async () => {
    if (!request) return;
    setResult({ key, e: await api.explainPolicy(request) });
  });
  // An answer for other choices than the ones shown is never shown as theirs.
  const shown = result?.key === key ? result.e : undefined;
  const item = items.find((i) => i.op === op);

  return (
    <div className="flex flex-col gap-4" data-testid="policy-explain">
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Connection" htmlFor="explain-connection">
          <Select
            id="explain-connection"
            value={connection}
            onChange={(e) => {
              setPicked(e.target.value);
              setOp("");
            }}
          >
            <option value="">Choose a connection</option>
            {labels.map((l) => (
              <option key={l} value={l}>
                {name(l)}
                {status.has(l) && status.get(l) !== "active" ? ` (${status.get(l)})` : ""}
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Op" htmlFor="explain-op" hint={item ? `${coverageText[item.status].label}: ${coverageText[item.status].detail}.` : "Explicit ops are marked; no permission setting ever allows one."}>
          <Select id="explain-op" value={op} onChange={(e) => setOp(e.target.value)} disabled={!items.length}>
            <option value="">{ops.loading ? "Loading the ops…" : "Choose an op"}</option>
            {items.map((i) => (
              <option key={i.op} value={i.op}>
                {i.op}
                {i.explicit ? " (explicit)" : ""} · {i.title}
              </option>
            ))}
          </Select>
        </Field>
      </div>
      <ErrorAlert error={ops.error} />
      <fieldset className="flex flex-col gap-3 rounded-md border p-3">
        <legend className="px-1 text-sm font-medium">Caller</legend>
        <p className="text-xs text-muted-foreground">Empty fields are yours. A consented app calls as its user (kind user, with the app); an app&apos;s agents are kind agent, with the app. An agent of the workspace has no role and no app.</p>
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="Kind" htmlFor="explain-kind">
            <Select id="explain-kind" value={who.kind} onChange={(e) => setWho({ ...who, kind: e.target.value as WhatIf["kind"] })}>
              <option value="">As me</option>
              <option value="user">user</option>
              <option value="agent">agent</option>
              <option value="workspace">agent of the workspace</option>
              <option value="device">device</option>
              <option value="service">service</option>
            </Select>
          </Field>
          <Field label="Level" htmlFor="explain-level">
            <Select id="explain-level" value={who.level} onChange={(e) => setWho({ ...who, level: e.target.value as WhatIf["level"] })}>
              <option value="">As me</option>
              <option value="standard">standard</option>
              <option value="reviewer">reviewer</option>
              <option value="top">top</option>
            </Select>
          </Field>
          <Field label="Through app" htmlFor="explain-app">
            <Select id="explain-app" value={who.kind === "workspace" ? "" : who.app} disabled={who.kind === "workspace"} onChange={(e) => setWho({ ...who, app: e.target.value })}>
              <option value="">No app</option>
              {apps.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name} ({a.id})
                </option>
              ))}
            </Select>
          </Field>
        </div>
      </fieldset>
      <Field label="Input (JSON, optional)" htmlFor="explain-input" hint="The op's input, for rules that read args or targets. Describing the call may send its declared reads through the broker (audited).">
        <Textarea
          id="explain-input"
          value={inputText}
          onChange={(e) => setInputText(e.target.value)}
          rows={3}
          className="font-mono text-xs"
          spellCheck={false}
          autoCapitalize="off"
          placeholder='{"repo": "acme/web"}'
          aria-invalid={!!parsed.error}
        />
      </Field>
      {parsed.error ? <p className="text-sm text-destructive">{parsed.error}</p> : null}
      <div className="flex flex-wrap items-center gap-3">
        <div role="radiogroup" aria-label="Policy to explain against" className="inline-flex h-10 items-stretch rounded-md border p-1 text-sm">
          {(["active", "draft"] as const).map((k) => (
            <button
              key={k}
              type="button"
              role="radio"
              aria-checked={against === k}
              disabled={k === "draft" && draft === undefined}
              onClick={() => setAgainst(k)}
              className={`rounded px-3 transition-colors disabled:opacity-50 ${against === k ? "bg-secondary font-medium text-secondary-foreground" : "text-muted-foreground hover:text-foreground"}`}
            >
              {k === "active" ? "Active version" : "The draft"}
            </button>
          ))}
        </div>
        <Button onClick={() => void run.run()} disabled={!request || run.busy}>
          {run.busy ? "Explaining…" : "Explain"}
        </Button>
        {against === "draft" && draft === undefined ? <span className="text-xs text-muted-foreground">The draft is the active version.</span> : null}
      </div>
      <ErrorAlert error={run.error} />
      {shown ? <ExplanationView e={shown} /> : null}
    </div>
  );
}

function ExplanationView({ e }: { e: Schemas["Explanation"] }) {
  const name = useConnectionNames();
  const deciding = new Set(e.rules);
  const notes: [string, string[] | undefined][] = [
    ["Floor", e.floor],
    ["Taint", e.taint],
    ["Hard limits", e.hard],
  ];
  return (
    <div className="flex flex-col gap-3 rounded-md border p-3 text-sm" data-testid="policy-explanation" aria-live="polite">
      <p className="flex flex-wrap items-center gap-2">
        <span className="font-medium">Outcome</span>
        <Badge variant={outcomeTone[e.outcome] ?? "outline"} data-testid="explain-outcome">
          {e.outcome}
        </Badge>
        {e.rules.length ? (
          <span className="text-muted-foreground">
            decided by <PlainText text={name(e.rules.join(", "))} mono />
          </span>
        ) : null}
      </p>
      {e.reasons?.length ? (
        <ul className="list-disc pl-5">
          {e.reasons.map((r) => (
            <li key={r}>
              <PlainText text={r} />
            </li>
          ))}
        </ul>
      ) : null}
      {e.matched.length ? (
        <div className="flex flex-col gap-1">
          <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Every rule that matched</p>
          <ul className="flex flex-col divide-y rounded-md border">
            {e.matched.map((m) => (
              <li key={`${m.id}/${m.outcome}`} className={`flex flex-wrap items-center gap-2 px-3 py-1.5 ${deciding.has(m.id) ? "bg-muted/50" : ""}`}>
                <PlainText text={name(m.id)} mono />
                <Badge variant={outcomeTone[m.outcome] ?? "outline"}>{m.outcome}</Badge>
                {deciding.has(m.id) ? <Badge variant="outline">decides</Badge> : null}
                {m.reason ? (
                  <span className="text-muted-foreground">
                    <PlainText text={m.reason} max={120} />
                  </span>
                ) : null}
                {m.when ? (
                  <span className="text-xs text-muted-foreground">
                    when <PlainText text={name(m.when)} max={160} mono />
                  </span>
                ) : null}
              </li>
            ))}
          </ul>
        </div>
      ) : (
        <p className="text-muted-foreground">No rule matched{e.unmatched ? `; defaults.unmatched is ${e.unmatched}` : ""}.</p>
      )}
      {notes.map(([title, xs]) =>
        xs?.length ? (
          <div key={title}>
            <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">{title}</p>
            <ul className="list-disc pl-5">
              {xs.map((x) => (
                <li key={x}>
                  <PlainText text={x} />
                </li>
              ))}
            </ul>
          </div>
        ) : null,
      )}
    </div>
  );
}

/** ConditionHelp: a condition field checked as it is typed, examples to try, and the variables and functions. */
export function ConditionHelp({ api }: { api: Api }) {
  const [expr, setExpr] = useState("");
  const [outcome, setOutcome] = useState<Outcome>("allow");
  const [op, setOp] = useState("");
  const [filter, setFilter] = useState("");
  const [copied, setCopied] = useState<string | undefined>(undefined);
  const [answer, setAnswer] = useState<{ key: string; c: Schemas["PolicyCheck"] } | undefined>(undefined);
  const [failed, setFailed] = useState<unknown>(undefined);
  const scope = /^[a-z0-9][a-z0-9._-]*$/.test(op.trim()) ? op.trim() : undefined;
  const key = `${outcome}\n${scope ?? ""}\n${expr}`;
  useEffect(() => {
    if (expr.trim() === "") return;
    let live = true;
    const t = setTimeout(() => {
      api.checkPolicy(conditionProbe(expr, outcome, scope)).then(
        (c) => {
          if (!live) return;
          setAnswer({ key, c });
          setFailed(undefined);
        },
        (e: unknown) => live && setFailed(e),
      );
    }, 300);
    return () => {
      live = false;
      clearTimeout(t);
    };
  }, [api, expr, outcome, scope, key]);
  const check = answer?.key === key ? answer.c : undefined;
  const vars = useMemo(() => {
    const f = filter.trim().toLowerCase();
    return f ? reference.variables.filter((v) => v.name.toLowerCase().includes(f) || v.doc.toLowerCase().includes(f)) : reference.variables;
  }, [filter]);
  const copy = (text: string, what: string) => void navigator.clipboard?.writeText(text).then(() => setCopied(what));

  return (
    <div className="flex flex-col gap-4" data-testid="policy-conditions">
      <p className="text-sm text-muted-foreground">
        A rule&apos;s <code>when:</code> is a CEL expression that must be true, besides its <code>match</code>, for the rule to apply. Match what you can with <code>match</code> (it is checked first and shows in explain and coverage); use <code>when</code> for the rest. A condition that fails at run time (a field the call lacks, over budget) fails closed: a deny or ask rule applies, an allow rule doesn&apos;t.
      </p>
      <div className="grid gap-3 sm:grid-cols-[1fr_10rem_14rem]">
        <Field label="Try a condition" htmlFor="condition-expr">
          <Input id="condition-expr" value={expr} onChange={(e) => setExpr(e.target.value)} className="font-mono text-xs" spellCheck={false} autoCapitalize="off" autoComplete="off" placeholder='principal.level == "top"' aria-describedby="condition-status" />
        </Field>
        <Field label="In a rule that" htmlFor="condition-outcome">
          <Select id="condition-outcome" value={outcome} onChange={(e) => setOutcome(e.target.value as Outcome)}>
            <option value="allow">allows</option>
            <option value="ask">asks</option>
            <option value="deny">denies</option>
          </Select>
        </Field>
        <Field label="For op (optional)" htmlFor="condition-op">
          <Input id="condition-op" value={op} onChange={(e) => setOp(e.target.value)} className="font-mono text-xs" spellCheck={false} autoCapitalize="off" placeholder="github.issue.create" />
        </Field>
      </div>
      <div id="condition-status" role="status" className="flex flex-wrap items-center gap-2 text-sm" data-testid="condition-status">
        {expr.trim() === "" ? (
          <span className="text-muted-foreground">Type a condition, or try an example below. With an op, args are checked against its input.</span>
        ) : failed ? (
          <ErrorAlert error={failed} />
        ) : check === undefined ? (
          <span className="text-muted-foreground">Checking…</span>
        ) : check.valid ? (
          <>
            <Badge variant="secondary">compiles</Badge>
            <Button size="sm" variant="outline" onClick={() => copy(`when: ${JSON.stringify(expr)}`, "field")}>
              {copied === "field" ? "Copied" : "Copy as when:"}
            </Button>
          </>
        ) : (
          <span className="text-destructive" data-testid="condition-error">
            <PlainText text={conditionMessage(check.error)} />
          </span>
        )}
      </div>
      <section className="flex flex-col gap-2">
        <h4 className="text-sm font-medium">Examples</h4>
        <ul className="grid gap-2 md:grid-cols-2">
          {reference.examples.map((x) => (
            <li key={x.title} className="flex flex-col gap-1.5 rounded-md border p-2.5">
              <span className="flex flex-wrap items-center gap-2 text-sm">
                {x.title}
                <Badge variant={outcomeTone[x.outcome] ?? "outline"}>{x.outcome}</Badge>
              </span>
              <code className="block break-all rounded bg-muted px-2 py-1 font-mono text-xs">{x.expr}</code>
              <span className="flex gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    setExpr(x.expr);
                    setOutcome(x.outcome as Outcome);
                  }}
                >
                  Try
                </Button>
                <Button size="sm" variant="ghost" onClick={() => copy(`when: ${JSON.stringify(x.expr)}`, x.title)}>
                  {copied === x.title ? "Copied" : "Copy"}
                </Button>
              </span>
            </li>
          ))}
        </ul>
      </section>
      <section className="flex flex-col gap-2">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <h4 className="text-sm font-medium">Variables</h4>
          <Input aria-label="Filter the variables" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter, e.g. principal" className="h-8 w-56 text-xs" />
        </div>
        <div className="max-h-72 overflow-auto rounded-md border">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-background">
              <tr className="border-b">
                <th className="px-2 py-1.5 font-medium">Name</th>
                <th className="px-2 py-1.5 font-medium">Type</th>
                <th className="px-2 py-1.5 font-medium">Meaning</th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {vars.map((v) => (
                <tr key={v.name}>
                  <td className="whitespace-nowrap px-2 py-1 font-mono">{v.name}</td>
                  <td className="whitespace-nowrap px-2 py-1 font-mono text-muted-foreground">{v.type}</td>
                  <td className="px-2 py-1">{v.doc}</td>
                </tr>
              ))}
              {vars.length ? null : (
                <tr>
                  <td colSpan={3} className="px-2 py-2 text-muted-foreground">
                    No variable matches.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
      <section className="flex flex-col gap-2">
        <h4 className="text-sm font-medium">Functions</h4>
        <dl className="grid gap-x-4 gap-y-1 text-xs sm:grid-cols-[max-content_1fr]">
          {reference.functions.map((f) => (
            <div key={f.name} className="contents">
              <dt className="font-mono">{f.name}</dt>
              <dd className="text-muted-foreground">{f.doc}</dd>
            </div>
          ))}
        </dl>
      </section>
      <Alert>
        Conditions are checked when a version is checked or saved, against the same environment: a condition that compiles here compiles in the policy. To name a connection, compare <code>connection.id</code>: a name can move to another connection.
      </Alert>
    </div>
  );
}
