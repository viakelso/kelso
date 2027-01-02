// Agents of the workspace (05 Agents of the workspace, 22 Screens: Team), for an owner or admin: what there is and what each was given,
// a new one with its login, other connections, a new key, and its end. What gives one more is a step-up. Before one is made, and before a policy
// is saved, the page names the rules about roles that hold for these agents too, because they were written for people.

import { Alert, Badge, Button, Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle, Code, Dialog, Field, PlainText, Select, useStepUp } from "@kelso/ui";
import { ApiError, type Schemas } from "@kelso/sdk-ts";
import { useEffect, useState } from "react";

import { allConnections } from "../lib/connection-names";
import { agentKey, agentName, loginFile, slug } from "../lib/agent-login";
import { Link } from "../lib/router";
import { identityOf } from "../lib/install";
import { scopeInfo, scopeTitle } from "../lib/scopes";
import { useSession } from "../lib/session";
import { Empty, ErrorAlert, Loading, Page, relative, when } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { AccessEnd } from "./access-end";
import { defaultScopes, endsUnder, type Issued, IssuedLogin, ttls } from "./connect";
import { AgentOffers } from "./agent-offers";
import { AgentNameField } from "./agent-name";
import { NewKey } from "./new-key";
import { allUsers, isManager, TeamTabs } from "./users";

type Agent = Schemas["WorkspaceAgent"];
/** The workspace's members by their ids. */
export type People = Map<string, { name: string; active: boolean }>;
export type Choice = { every: boolean; ids: string[]; readOnly: string[] };

/** What such an agent may hold: nothing that decides or administers. */
export const scopeChoices = [...defaultScopes, "http:raw", "graphql:raw", "events:read", "events:watch", "content:release"];
export const none: Choice = { every: false, ids: [], readOnly: [] };

/** bodyOf is a choice as the API takes it. A limit counts only for a connection that is chosen. */
export function bodyOf(c: Choice): Schemas["WorkspaceAgentChoice"] {
  if (c.every) return { every_shared: true };
  const limited = c.readOnly.filter((id) => c.ids.includes(id));
  return { connections: c.ids, ...(limited.length ? { may: Object.fromEntries(limited.map((id) => [id, ["read" as const]])) } : {}) };
}

/** opensNothing says that a rule allows by role, which does nothing for an agent without one. */
const opensNothing = (r: Schemas["AgentRule"]) => !r.data && r.outcome === "allow";

/** rulesLine says what one rule does to these agents. */
export function rulesLine(r: Schemas["AgentRule"]): string {
  const what = r.data ? `${r.rule} (a rule about data: ${r.outcome})` : `${r.rule} (${opensNothing(r) ? "allows by role" : r.outcome === "deny" ? "refuses" : "asks"})`;
  return `${what} on ${r.connections.join(", ")}${r.agents.length ? `, for ${r.agents.join(", ")}` : ""}`;
}

/** HeldRoleRules names the rules about roles that hold for agents of the workspace, and those that open nothing for them. It shows nothing while there is none, and to nobody who
 * can't have such agents. */
export function HeldRoleRules({ query, skip = false }: { query: Schemas["AgentRulesQuery"]; skip?: boolean }) {
  const { api, me } = useSession();
  const may = isManager(me) && !skip;
  const asked = JSON.stringify(query);
  const [answer, setAnswer] = useState<{ asked: string; rules?: Schemas["AgentRule"][]; warnings?: string[]; error?: unknown }>();
  useEffect(() => {
    if (!may) return;
    let live = true;
    const t = setTimeout(() => {
      api.previewAgentRules(JSON.parse(asked) as Schemas["AgentRulesQuery"]).then(
        (r) => live && setAnswer({ asked, rules: r.rules, warnings: r.handover_warnings }),
        (error: unknown) => live && setAnswer({ asked, error }),
      );
    }, 400);
    return () => {
      live = false;
      clearTimeout(t);
    };
  }, [api, asked, may]);
  if (!may || answer?.asked !== asked) return null;
  if (answer.error) return <ErrorAlert error={answer.error} />;
  if (!answer.rules?.length && !answer.warnings?.length) return null;
  const closed = (answer.rules ?? []).filter(opensNothing);
  const hold = (answer.rules ?? []).filter((r) => !opensNothing(r));
  const list = (rules: Schemas["AgentRule"][]) => (
    <ul className="list-disc ps-5">
      {rules.map((r) => (
        <li key={`${r.data}${r.rule}`}>
          <PlainText text={rulesLine(r)} />
        </li>
      ))}
    </ul>
  );
  return (
    <>
      <HandoverWarnings warnings={answer.warnings} />
      {answer.rules?.length ? (
        <Alert data-testid="held-role-rules" role="status" className="flex flex-col gap-1 text-sm">
          {hold.length ? (
            <>
              <span className="font-medium">These rules about roles hold for agents of the workspace too</span>
              {list(hold)}
              <span className="text-muted-foreground">
                Such an agent has no role, so a rule that refuses, asks or withholds goes for it as well. <code>of: person</code> under <code>principal</code> leaves these agents out of a rule.
              </span>
            </>
          ) : null}
          {closed.length ? (
            <>
              <span className="font-medium">These rules allow by role, so they open nothing for agents of the workspace</span>
              {list(closed)}
            </>
          ) : null}
        </Alert>
      ) : null}
    </>
  );
}

export function HandoverWarnings({ warnings }: { warnings?: string[] }) {
  if (!warnings?.length) return null;
  return (
    <Alert data-testid="handover-policy-rules" role="status" className="text-sm">
      <ul className="list-disc ps-5">{warnings.map((line) => <li key={line}><PlainText text={line} /></li>)}</ul>
    </Alert>
  );
}

export function WorkspaceAgents() {
  const { api, me } = useSession();
  const manager = isManager(me);
  const list = useLoad(() => (manager ? api.listWorkspaceAgents() : Promise.resolve(undefined)), [api, manager]);
  const people = useLoad(async () => (manager ? new Map((await allUsers(api)).map((u) => [u.id, { name: u.display_name || u.id, active: u.status === "active" }])) : undefined), [api, manager]);
  const shared = useLoad(async () => (manager ? (await allConnections(api)).filter((c) => c.scope === "shared" && (c.status === "active" || c.status === "pending")) : []), [api, manager]);
  const items = list.data?.items ?? [];
  return (
    <Page title="Agents of the workspace" description="For automation that has to outlast a person. Such an agent belongs to nobody: it uses shared connections only, has no role, and goes on when people leave.">
      <TeamTabs current="agents" />
      {!manager ? (
        <Empty title="Owners and admins look after these agents.">
          Agents of your own are on{" "}
          <Link to="/devices" className="underline underline-offset-2">
            Devices
          </Link>
          .
        </Empty>
      ) : (
        <>
          {list.loading && !list.data ? <Loading what="agents" /> : null}
          <ErrorAlert error={list.error} />
          <AgentOffers people={people.data} onAccepted={list.reload} />
          {list.data && !items.length ? <Empty title="The workspace has no agents of its own.">Make one below. An agent that a person made ends with that person.</Empty> : null}
          {items.length ? (
            <>
              <HeldRoleRules query={{}} />
              <ul className="flex flex-col gap-2">
                {items.map((a) => (
                  <li key={a.id}>
                    <Entry a={a} people={people.data} shared={shared.data ?? []} onDone={list.reload} />
                  </li>
                ))}
              </ul>
            </>
          ) : null}
          <Make shared={shared.data} error={shared.error} onMade={list.reload} />
        </>
      )}
    </Page>
  );
}

export const reachOf = (a: Pick<Agent, "every_shared" | "connections" | "left_out">) =>
  a.every_shared
    ? `every shared one, also those made later${a.left_out?.length ? `, but not ${a.left_out.map((c) => c.label).join(", ")}: their list of who may use them doesn't name it` : ""}`
    : a.connections.map((c) => `${c.label}${c.may ? (c.may.length === 1 ? " (read only)" : " (limited)") : ""}${c.usable ? "" : " (not usable now)"}`).join(", ") || "none: it reaches no connection";

function Entry({ a, people, shared, onDone }: { a: Agent; people: People | undefined; shared: Schemas["Connection"][]; onDone: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const [open, setOpen] = useState<"connections" | "end" | null>(null);
  const [choice, setChoice] = useState<Choice>(none);
  const close = () => setOpen(null);
  const change = useAction(async () => {
    const body = bodyOf(choice);
    try {
      await api.setWorkspaceAgentConnections(a.id, body);
    } catch (e) {
      if (!(e instanceof ApiError) || e.code !== "step_up_required") throw e;
      await api.setWorkspaceAgentConnections(
        a.id,
        body,
        stepUp({
          title: "Give an agent more connections or rights",
          lines: [
            { label: "Agent", value: a.name },
            { label: "Now", value: reachOf(a) },
            { label: "Then", value: wordsOf(choice, shared) },
          ],
        }),
      );
    }
    close();
    onDone();
  });
  const end = useAction(async () => {
    await api.endWorkspaceAgent(a.id);
    close();
    onDone();
  });
  // A limit that isn't "read only" came from the command line: saving here would change it, so that is said.
  const other = a.connections.filter((c) => c.may && !(c.may.length === 1 && c.may[0] === "read")).map((c) => c.label);
  return (
    <Card data-testid="workspace-agent" data-id={a.id}>
      <CardHeader className="gap-1">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="flex min-w-0 flex-col gap-0.5">
            <CardTitle className="flex flex-wrap items-center gap-2 text-base">
              <PlainText escaped={a.name} max={64} />
              {a.stopped ? <Badge variant="warning">stopped</Badge> : a.awaits_key ? <Badge variant="warning">waits for its new key</Badge> : !a.access ? <Badge variant="warning">its access has ended</Badge> : null}
            </CardTitle>
            <CardDescription>
              <Code className="text-xs">{a.id}</Code>
            </CardDescription>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button
              size="sm"
              variant="outline"
              aria-label={`Connections of ${a.name}`}
              onClick={() => {
                setChoice({ every: a.every_shared, ids: a.connections.map((c) => c.id), readOnly: a.connections.filter((c) => c.may?.length === 1 && c.may[0] === "read").map((c) => c.id) });
                setOpen("connections");
              }}
            >
              Connections
            </Button>
            <NewKey agent={a.id} name={a.name} waits={a.awaits_key ?? false} ofWorkspace ended={!a.access || !!a.stopped} onDone={onDone} />
            <Button size="sm" variant="outline" aria-label={`End ${a.name}`} onClick={() => setOpen("end")}>
              End
            </Button>
          </div>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-sm">
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
          <dt className="text-muted-foreground">Connections</dt>
          <dd>
            <PlainText escaped={reachOf(a)} max={2000} />
          </dd>
          <dt className="text-muted-foreground">Made</dt>
          <dd>{when(a.created_at)}</dd>
          <dt className="text-muted-foreground">Last used</dt>
          <dd>
            {a.last_used_at ? relative(a.last_used_at) : "not yet"}
            {a.last_address ? (
              <>
                {" "}
                from <PlainText escaped={a.last_address} mono max={64} />
              </>
            ) : null}
          </dd>
          <dt className="text-muted-foreground">Ask about it</dt>
          <dd>
            <Responsible a={a} people={people} onDone={onDone} />
          </dd>
          <dt className="text-muted-foreground">Ends</dt>
          <dd>
            {a.stopped ? "It has stopped: its work session was closed. A new key brings it back." : a.access ? <AccessEnd holder={a.id} name={a.name} access={a.access} onDone={onDone} /> : "Its access has ended, so it can't sign in any more. A new key brings it back."}
          </dd>
        </dl>
        <ul className="flex flex-wrap gap-1" aria-label="Scopes">
          {a.scopes.map((s) => (
            <li key={s}>
              <Badge variant="outline" title={`${s}: ${scopeInfo[s]?.detail ?? ""}`}>
                {scopeTitle(s)}
              </Badge>
            </li>
          ))}
        </ul>
      </CardContent>
      <Dialog open={open === "connections"} onClose={close} title={`Connections of ${a.name}`} description="It holds from the agent's next use on, also for the logins it has. Anything more than now takes your passkey.">
        <div className="flex flex-col gap-3">
          <ChoiceFields id={a.id} shared={shared} c={choice} set={setChoice} />
          {other.length ? <Alert variant="warning">It has limits that this page doesn&apos;t show, set with the CLI or the API, on {other.join(", ")}. Saving here takes them off.</Alert> : null}
          {complete(choice) ? <HeldRoleRules query={queryOf(choice)} /> : null}
          <ErrorAlert error={change.error} />
          <div className="flex flex-wrap justify-end gap-2">
            <Button variant="outline" onClick={close}>
              Cancel
            </Button>
            <Button disabled={change.busy || !complete(choice)} onClick={() => void change.run()}>
              Save
            </Button>
          </div>
        </div>
      </Dialog>
      <Dialog open={open === "end"} onClose={close} title={`End ${a.name}?`} description="It ends for good: the agent, its logins and helpers, its watches and subscriptions, and what waits for an approval. Nothing brings it back.">
        {a.drafts ? <p className="text-sm" data-testid="agent-drafts">{a.drafts === 1 ? "A draft that it made stays" : `${a.drafts} drafts that it made stay`}: kelso goes on keeping {a.drafts === 1 ? "it" : "them"} until somebody sends or deletes {a.drafts === 1 ? "it" : "them"}.</p> : null}
        <ErrorAlert error={end.error} />
        <div className="flex flex-wrap justify-end gap-2">
          <Button variant="outline" onClick={close}>
            Cancel
          </Button>
          <Button variant="destructive" disabled={end.busy} onClick={() => void end.run()}>
            End agent
          </Button>
        </div>
      </Dialog>
    </Card>
  );
}

/** Responsible is whom to ask about the agent, and another one in their place. It gives nobody a right, so it takes no passkey. */
function Responsible({ a, people, onDone }: { a: Agent; people: People | undefined; onDone: () => void }) {
  const { api } = useSession();
  const [next, setNext] = useState<string | null>(null);
  /** Two people can have one name; then only the id tells them apart. */
  const shared = (name: string | undefined) => name !== undefined && [...(people ?? []).values()].filter((u) => u.name === name).length > 1;
  const save = useAction(async () => {
    await api.setWorkspaceAgentResponsible(a.id, next!);
    setNext(null);
    onDone();
  });
  if (next === null)
    return (
      <>
        {a.responsible_name ? <PlainText escaped={a.responsible_name} max={64} /> : (a.responsible ?? "nobody is named")}
        {a.responsible && shared(people?.get(a.responsible)?.name) ? <span className="font-mono text-xs"> {a.responsible}</span> : null}
        {a.responsible_inactive ? <span data-testid="responsible-inactive"> (not active here any more: name somebody else)</span> : null}
        <Button size="sm" variant="outline" className="ms-2" aria-label={`Change whom to ask about ${a.name}`} onClick={() => setNext("")}>
          Change
        </Button>
      </>
    );
  return (
    <form
      className="flex flex-col gap-1"
      onSubmit={(e) => {
        e.preventDefault();
        void save.run();
      }}
    >
      <span className="flex flex-wrap items-center gap-2">
        <Select className="w-56" aria-label={`Who to ask about ${a.name}`} value={next} onChange={(e) => setNext(e.target.value)}>
          <option value="" disabled>
            Choose a person
          </option>
          {[...(people ?? [])].map(([id, u]) =>
            u.active && id !== a.responsible ? (
              <option key={id} value={id}>
                {shared(u.name) ? `${u.name} (${id})` : u.name}
              </option>
            ) : null,
          )}
        </Select>
        <Button size="sm" type="submit" disabled={!next || save.busy}>
          Save
        </Button>
        <Button size="sm" variant="outline" onClick={() => setNext(null)}>
          Cancel
        </Button>
      </span>
      <span className="text-xs text-muted-foreground">It only says whom to ask, and gives no right. They and the person before read it on Home.</span>
      <ErrorAlert error={save.error} />
    </form>
  );
}

export const complete = (c: Choice) => c.every || c.ids.length > 0;
export const queryOf = (c: Choice): Schemas["AgentRulesQuery"] => (c.every ? { every_shared: true } : { connections: c.ids });
export const wordsOf = (c: Choice, shared: Schemas["Connection"][]) =>
  c.every ? "every shared one, also those made later" : c.ids.map((id) => `${shared.find((x) => x.id === id)?.label ?? id}${c.readOnly.includes(id) ? " (read only)" : ""}`).join(", ");

export function ChoiceFields({ id, shared, c, set }: { id: string; shared: Schemas["Connection"][]; c: Choice; set: (c: Choice) => void }) {
  const toggle = (list: string[], x: string, on: boolean) => (on ? [...list, x] : list.filter((y) => y !== x));
  // One that is off now stays in the choice, so that saving doesn't take it away unseen.
  const gone = c.ids.filter((x) => !shared.some((s) => s.id === x));
  return (
    <fieldset className="flex flex-col gap-2">
      <legend className="mb-1 text-sm font-medium">Shared connections it may use</legend>
      <label className="flex items-center gap-2 text-sm">
        <input type="radio" name={`conns-${id}`} checked={!c.every} onChange={() => set({ ...c, every: false })} /> Only these
      </label>
      {c.every ? null : shared.length || gone.length ? (
        <ul className="ms-6 flex flex-col gap-1 text-sm">
          {[...shared.map((s) => ({ id: s.id, label: s.label })), ...gone.map((x) => ({ id: x, label: `${x} (not usable now)` }))].map((s) => (
            <li key={s.id} className="flex flex-wrap items-center gap-x-4">
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={c.ids.includes(s.id)} onChange={(e) => set({ ...c, ids: toggle(c.ids, s.id, e.target.checked) })} />
                <span className="font-mono">{s.label}</span>
              </label>
              {c.ids.includes(s.id) ? (
                <label className="flex items-center gap-2 text-muted-foreground">
                  <input type="checkbox" aria-label={`Read only: ${s.label}`} checked={c.readOnly.includes(s.id)} onChange={(e) => set({ ...c, readOnly: toggle(c.readOnly, s.id, e.target.checked) })} />
                  read only
                </label>
              ) : null}
            </li>
          ))}
        </ul>
      ) : (
        <p className="ms-6 text-sm text-muted-foreground">
          There is no shared connection yet, and the agent uses no others.{" "}
          <Link to="/connections/new" className="underline underline-offset-2">
            Make a connection
          </Link>{" "}
          that is shared first.
        </p>
      )}
      <label className="flex items-center gap-2 text-sm">
        <input type="radio" name={`conns-${id}`} checked={c.every} onChange={() => set({ ...c, every: true })} /> Every shared connection, also those made later
      </label>
      <p className="text-xs text-muted-foreground">A connection with a list of members has to name the agent too, on Connection access. Personal connections are never open to it.</p>
    </fieldset>
  );
}

function Make({ shared, error, onMade }: { shared: Schemas["Connection"][] | undefined; error: unknown; onMade: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const [name, setName] = useState("");
  const [choice, setChoice] = useState<Choice>(none);
  const [scopes, setScopes] = useState<string[]>(defaultScopes);
  const [end, setEnd] = useState<"unused" | "kept" | "chosen">("unused");
  const [ttl, setTTL] = useState("168h");
  const [issued, setIssued] = useState<Issued | null>(null);
  const make = useAction(async () => {
    const n = agentName(name);
    // Read first: afterwards nothing may stand between the person and the only sight of the login.
    const identity = await identityOf(await api.getDiscovery());
    const key = await agentKey();
    const ordered = scopeChoices.filter((s) => scopes.includes(s));
    const connections = wordsOf(choice, shared ?? []);
    const l = await api.createWorkspaceAgent(
      { name: n, jkt: key.jkt, ...bodyOf(choice), scopes: ordered, ...(end === "chosen" ? { ttl } : end === "kept" ? { until_ended: true } : {}) },
      stepUp({
        title: "Make an agent of the workspace",
        lines: [
          { label: "Agent", value: n },
          { label: "Connections", value: connections },
          { label: "Scopes", value: ordered.join(" ") },
          { label: "Ends", value: end === "chosen" ? `after ${ttls.find((t) => t.value === ttl)?.label ?? ttl} at the latest` : end === "kept" ? "only when an owner or admin ends it, or at a maximum of this gateway or the workspace" : "when it isn't used, if this gateway or the workspace sets a time for that" },
        ],
      }),
    );
    setIssued({ name: n, file: JSON.stringify(loginFile(window.location.origin, identity, key, l), null, 2) + "\n", fileName: `kelso-agent-${slug(n)}.json`, scopes: l.scopes, connections, resources: "both" });
    setName("");
    setChoice(none);
    onMade();
  });
  if (issued) return <IssuedLogin issued={issued} at={{ to: "/team/agents", label: "this page" }} onDone={() => setIssued(null)} />;
  return (
    <Card data-testid="make-workspace-agent">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void make.run();
        }}
      >
        <CardHeader>
          <CardTitle>Make an agent of the workspace</CardTitle>
          <CardDescription>
            It gets its own key and login, shown once. <code>kelso team agent add</code> does the same.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <AgentNameField id="workspace-agent-name" value={name} onChange={setName} hint="Shown in the audit log." placeholder="nightly" />
          <ErrorAlert error={error} />
          {shared ? <ChoiceFields id="new" shared={shared} c={choice} set={setChoice} /> : error ? null : <Loading what="connections" />}
          {complete(choice) ? <HeldRoleRules query={queryOf(choice)} /> : null}
          <fieldset className="flex flex-col gap-1">
            <legend className="mb-1 text-sm font-medium">What it may do</legend>
            {scopeChoices.map((s) => (
              <label key={s} className="flex items-start gap-2 text-sm">
                <input type="checkbox" className="mt-0.5" checked={scopes.includes(s)} onChange={(e) => setScopes(e.target.checked ? [...scopes, s] : scopes.filter((x) => x !== s))} />
                <span>
                  <span className="font-medium">{scopeInfo[s]?.title ?? s}</span> <span className="text-muted-foreground">{scopeInfo[s]?.detail}</span>
                </span>
              </label>
            ))}
            <p className="mt-1 text-xs text-muted-foreground">Policy still decides each call. Where it asks, those whom the rule names decide; such an agent has no person of its own to ask. It can decide and administer nothing.</p>
          </fieldset>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Its login ends" htmlFor="workspace-agent-end" hint="An access that isn't used for the set time ends; a new key brings it back. An owner or admin can end the agent at any time.">
              <Select id="workspace-agent-end" value={end} onChange={(e) => setEnd(e.target.value as typeof end)}>
                {endsUnder(undefined).map((x) => (
                  <option key={x.value} value={x.value}>
                    {x.value === "kept" ? "Only when somebody ends it" : x.title}
                  </option>
                ))}
              </Select>
            </Field>
            {end === "chosen" ? (
              <Field label="After" htmlFor="workspace-agent-ttl" hint="It stops working then, used or not.">
                <Select id="workspace-agent-ttl" value={ttl} onChange={(e) => setTTL(e.target.value)}>
                  {ttls.map((t) => (
                    <option key={t.value} value={t.value}>
                      {t.label}
                    </option>
                  ))}
                </Select>
              </Field>
            ) : null}
          </div>
          <ErrorAlert error={make.error} />
        </CardContent>
        <CardFooter>
          <Button type="submit" disabled={name.trim() === "" || !complete(choice) || !scopes.length || make.busy}>
            Make it with passkey
          </Button>
        </CardFooter>
      </form>
    </Card>
  );
}
