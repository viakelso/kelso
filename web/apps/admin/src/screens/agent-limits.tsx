// What an agent may do on its connections: the choice beside one connection, when its login is made (Connect) and later, and the form
// that changes an agent that has its login already (05 Changing an agent's limits), on Devices.

import { Button, PlainText, Select, useStepUp } from "@kelso/ui";
import { ApiError, type Schemas } from "@kelso/sdk-ts";
import { useId, useState } from "react";

import { type Choice, choiceOf, limitOf, limitsLine } from "../lib/agent-limits";
import { allConnections } from "../lib/connection-names";
import { categories } from "../lib/permissions";
import { tiers } from "../lib/presets";
import { useSession } from "../lib/session";
import { ErrorAlert, Loading } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";

/** ConnectionLimit chooses what the agent may do on one connection: everything unless the person opens it. */
export function ConnectionLimit({ label, choice, onChange }: { label: string; choice: Choice | undefined; onChange: (c: Choice | undefined) => void }) {
  const what = `What it may do on ${label}`;
  const ids = useId();
  return (
    <>
      <Select
        aria-label={what}
        className="h-8 w-auto py-1"
        value={choice === undefined ? "everything" : choice === "read" ? "read" : "choose"}
        onChange={(e) => onChange(e.target.value === "everything" ? undefined : e.target.value === "read" ? "read" : ["read", "write"])}
      >
        <option value="everything">everything</option>
        <option value="read">only read</option>
        <option value="choose">choose</option>
      </Select>
      {choice !== undefined && choice !== "read" ? (
        <span role="group" aria-label={what} className="flex basis-full flex-col gap-1">
          {categories.map((c) => {
            const t = tiers.find((x) => x.id === c)!;
            return (
              <span key={c} className="flex flex-wrap items-baseline gap-x-2 text-sm">
                <label className="flex items-center gap-1">
                  <input
                    type="checkbox"
                    aria-describedby={`${ids}-${c}`}
                    checked={choice.includes(c)}
                    onChange={(e) => onChange(e.target.checked ? [...choice, c] : choice.filter((x) => x !== c))}
                  />
                  {t.name}
                </label>
                <span id={`${ids}-${c}`} className="text-xs text-muted-foreground">
                  {t.what}
                </span>
              </span>
            );
          })}
          {!choice.length ? (
            <span className="text-sm" role="status">
              Tick at least one, or untick the connection.
            </span>
          ) : !choice.includes("read") ? (
            <span className="text-sm" role="status">
              It gets only the outcome of each change. From that it can tell whether what it names exists, its state, and whether a value it
              gives is already there. A few changes still need reading, such as linking another page in Notion.
            </span>
          ) : null}
        </span>
      ) : null}
    </>
  );
}

type Draft = { personal: boolean; all: boolean; picked: readonly string[]; choices: Readonly<Record<string, Choice | undefined>>; readOnly: boolean };

/** AgentLimits changes what an agent may do, from what the gateway says it may do now. Whether the change is more, and needs the
 * passkey, is the gateway's to say: the page sends it without one first. */
export function AgentLimits({ agent, name, onDone, onCancel }: { agent: string; name: string; onDone: () => void; onCancel: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const loaded = useLoad(async () => {
    const [now, conns] = await Promise.all([api.getAgentLimits(agent), allConnections(api)]);
    return { now: now.data, etag: now.etag ?? "", conns };
  }, [api, agent]);
  const [draft, setDraft] = useState<Draft | undefined>(); // only once the person touched something
  const now = loaded.data?.now;
  const was: Draft = {
    personal: now?.personal_only ?? false,
    all: !now?.connections,
    picked: now?.connections ?? [],
    choices: Object.fromEntries(Object.entries(now?.may ?? {}).map(([id, limit]) => [id, choiceOf(limit)])),
    readOnly: now?.read_only ?? false,
  };
  const d = draft ?? was;
  const follows = now?.following ?? false;
  const fixed = follows && !was.all; // nothing can be added to what it has
  const empty = !d.all && !d.picked.length && !fixed;
  const usable = (loaded.data?.conns ?? []).filter((c) => !c.no_access && (c.status === "active" || c.status === "pending"));
  const label = (id: string) => loaded.data?.conns.find((c) => c.id === id)?.label ?? id;
  // One that the agent has and the person can't use now stays in the list, or an unrelated change would take it away.
  const rows = [...(fixed ? usable.filter((c) => was.picked.includes(c.id)) : usable).map((c) => ({ id: c.id, label: c.label, lost: false })), ...was.picked.filter((id) => !usable.some((c) => c.id === id)).map((id) => ({ id, label: label(id), lost: true }))];
  const sent = (x: Draft): Schemas["AgentLimits"] => {
    // A limit that names every kind is one all the same: only "everything" takes it off.
    const limit = (id: string) => limitOf(x.choices[id]) ?? (x.choices[id] && now?.may?.[id]?.length === categories.length ? now.may[id] : undefined);
    const may = Object.fromEntries(x.picked.flatMap((id) => (limit(id) ? [[id, limit(id)!]] : [])));
    return { read_only: x.readOnly, ...(x.all ? (x.personal ? { personal_only: true } : {}) : { connections: [...x.picked], ...(Object.keys(may).length ? { may } : {}) }) };
  };
  const next = sent(d);
  const nothing = next.read_only ? Object.entries(next.may ?? {}).filter(([, x]) => x.length && !x.includes("read")) : [];
  const save = useAction(async () => {
    const etag = loaded.data?.etag ?? "";
    try {
      await api.putAgentLimits(agent, next, etag);
    } catch (e) {
      if (!(e instanceof ApiError) || e.code !== "step_up_required") throw e;
      await api.putAgentLimits(
        agent,
        next,
        etag,
        stepUp({
          title: "Let an agent do more",
          lines: [
            { label: "Agent", value: name },
            { label: now?.differ ? "Now, its logins together" : "Now", value: limitsLine(sent(was), label) },
            { label: "Then", value: limitsLine(next, label) },
          ],
        }),
      );
    }
    onDone();
  });
  if (!loaded.data)
    return loaded.error ? (
      <ErrorAlert error={loaded.error} />
    ) : (
      <Loading what="limits" />
    );
  const group = `limits-${agent}`;
  return (
    <form
      className="flex flex-col gap-4 rounded-md border p-3"
      aria-label={`What ${name} may do`}
      data-testid="agent-limits"
      onSubmit={(e) => {
        e.preventDefault();
        void save.run();
      }}
    >
      {now?.differ ? (
        <p role="status">
          This agent has several logins with different limits. You see what they may do together; {follows ? "each keeps what is left of its own" : "saving gives all of them the same"}.
        </p>
      ) : null}
      {follows ? (
        <p data-testid="agent-limits-follows">
          {now?.follows?.length ? (
            <>
              It follows <PlainText escaped={now.follows.map((b) => b.name).join(", ")} max={200} />
            </>
          ) : (
            "It followed access bundles, and none of them is left. It"
          )}{" "}
          {now?.follows?.length ? "and " : ""}reaches {was.all ? "all connections you can use" : was.picked.length ? "the connections below" : "no connection now"}. Here you can take connections from this agent.
          {now?.follows?.length ? " Those from the bundle stay away from it whatever you do with the bundle." : ""} To give it more, change the bundle, or give the agent a new login and remove this one.
        </p>
      ) : null}
      {fixed && !was.picked.length ? null : (
        <fieldset className="flex flex-col gap-2">
          <legend className="mb-1 font-medium">Connections it may use</legend>
          {fixed ? null : (
            <label className="flex items-center gap-2">
              <input type="radio" name={`${group}-conns`} checked={!d.all} onChange={() => setDraft({ ...d, all: false, personal: false })} /> Only these
            </label>
          )}
          {!d.all ? (
            <ul className="ms-6 flex flex-col gap-1">
              {rows.map((c) => (
                <li key={c.id} className="flex flex-wrap items-center gap-2">
                  <label className="flex items-center gap-2">
                    <input type="checkbox" checked={d.picked.includes(c.id)} onChange={(e) => setDraft({ ...d, picked: e.target.checked ? [...d.picked, c.id] : d.picked.filter((x) => x !== c.id) })} />
                    <span className="font-mono">{c.label}</span>
                    {c.lost ? <span className="text-muted-foreground">(you can&apos;t use it now)</span> : null}
                  </label>
                  {d.picked.includes(c.id) ? <ConnectionLimit label={c.label} choice={d.choices[c.id]} onChange={(x) => setDraft({ ...d, choices: { ...d.choices, [c.id]: x } })} /> : null}
                </li>
              ))}
            </ul>
          ) : null}
          {fixed ? null : (
            <label className="flex items-center gap-2">
              <input type="radio" name={`${group}-conns`} checked={d.all && d.personal} onChange={() => setDraft({ ...d, all: true, personal: true })} /> All of my own accounts, later ones too
            </label>
          )}
          {fixed ? null : (
            <label className="flex items-center gap-2">
              <input type="radio" name={`${group}-conns`} checked={d.all && !d.personal} onChange={() => setDraft({ ...d, all: true, personal: false })} /> All connections you can use, now and later
            </label>
          )}
          {d.all && !d.readOnly && d.picked.some((id) => limitOf(d.choices[id])) ? (
            <p className="ms-6" role="status">
              The limits you chose don&apos;t apply to all connections.
            </p>
          ) : null}
        </fieldset>
      )}
      <div role="radiogroup" aria-label="It may" className="flex flex-wrap gap-x-4 gap-y-1">
        <span>It may:</span>
        <label className="flex items-center gap-2">
          <input type="radio" name={`${group}-may`} checked={!d.readOnly} onChange={() => setDraft({ ...d, readOnly: false })} /> do what you may
        </label>
        <label className="flex items-center gap-2">
          <input type="radio" name={`${group}-may`} checked={d.readOnly} onChange={() => setDraft({ ...d, readOnly: true })} /> only read
        </label>
      </div>
      {nothing.length ? <p role="status">It can do nothing on {nothing.map(([id]) => label(id)).join(", ")}: it may only read, and not there.</p> : null}
      <p className="text-xs text-muted-foreground">
        It keeps its key and login. What you take away is gone from its next request, also for a call that waits for an approval; a request that a service has already can&apos;t be called back. Anything more asks for your passkey and can take up to 10 minutes. What the agent lent to others loses with it, and gets back no more than it was lent.
      </p>
      <ErrorAlert error={save.error} />
      <div className="flex flex-wrap gap-2">
        <Button type="submit" size="sm" disabled={!draft || save.busy || empty || Object.values(next.may ?? {}).some((x) => !x.length)}>
          Save
        </Button>
        <Button type="button" size="sm" variant="outline" onClick={onCancel}>
          Cancel
        </Button>
      </div>
      {empty ? <p role="status">Choose at least one connection, or remove the agent.</p> : null}
    </form>
  );
}
