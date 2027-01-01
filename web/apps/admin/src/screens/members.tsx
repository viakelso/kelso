// Connection access (29 Workspaces and teams): which connections are shared and which personal, whose a
// personal one is, and who may use a shared one. A shared connection is open to everyone in the workspace or to the
// people an owner or admin chose; a widening (more people) is a step-up bound to that request, a narrowing is not. A
// personal connection is its owner's alone: nobody chooses its users, and its policy is the owner's page.

import { Alert, Badge, Button, Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle, PlainText, useStepUp } from "@kelso/ui";
import { ApiError, type Schemas } from "@kelso/sdk-ts";
import { useState } from "react";

import { allConnections } from "../lib/connection-names";
import { describe } from "../lib/errors";
import { Link, p } from "../lib/router";
import { useConfirmWords } from "../lib/confirm-words";
import { useSession } from "../lib/session";
import { BackLink, Empty, ErrorAlert, Loading, Page } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { allUsers, isManager, TeamTabs } from "./users";

type Members = Schemas["ConnectionMembers"];
type Connection = Schemas["Connection"];
type User = Schemas["TeamUser"];

/** membersWiden: the change lets someone use the connection who couldn't before (the gateway's step-up rule). */
export function membersWiden(old: Members, next: Members): boolean {
  if (next.everyone) return !old.everyone;
  if (old.everyone) return false;
  return next.users.some((u) => !old.users.includes(u)) || (next.agents ?? []).some((a) => !old.agents?.includes(a));
}

/**
 * droppedOnSave names the people chosen before who aren't active members (disabled, left or gone): the gateway takes
 * active members only, so saving takes them off. The page says so rather than narrowing in silence.
 */
export function droppedOnSave(saved: Members, all: User[]): { id: string; name: string }[] {
  if (saved.everyone) return [];
  const byId = new Map(all.map((u) => [u.id, u] as const));
  return saved.users.filter((id) => byId.get(id)?.status !== "active").map((id) => ({ id, name: byId.get(id)?.display_name ?? id }));
}

/** useUsers is the workspace's members by id, for a manager (a member's session can't list them). */
function useUsers(enabled: boolean) {
  const { api } = useSession();
  const list = useLoad(async () => (enabled ? allUsers(api) : []), [api, enabled]);
  return { users: list.data ?? [], byId: new Map((list.data ?? []).map((u) => [u.id, u] as const)) };
}

export function ConnectionAccess() {
  const { api, me } = useSession();
  const manager = isManager(me);
  const conns = useLoad(async () => ({ items: await allConnections(api) }), [api]);
  const { byId } = useUsers(manager);
  const items = (conns.data?.items ?? []).filter((c) => c.status !== "removed");
  const ownerName = (c: Connection) => (c.owner === me?.principal ? "you" : (byId.get(c.owner ?? "")?.display_name ?? c.owner ?? "another member"));
  return (
    <Page title="Team" description="Shared connections are the workspace's; a personal connection is one member's own, with its own permissions.">
      <TeamTabs current="connections" />
      {conns.error ? <ErrorAlert error={conns.error} /> : null}
      {conns.loading && !conns.data ? <Loading what="connections" /> : null}
      {conns.data && !items.length ? <Empty title="No connections yet" /> : null}
      {items.length ? (
        <Card>
          <ul className="divide-y" aria-label="Connections">
            {items.map((c) => (
              <li key={c.id} data-testid="connection-access" className="flex flex-col gap-2 p-4 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex min-w-0 flex-col gap-1">
                  <span className="flex flex-wrap items-center gap-2 font-medium">
                    <PlainText text={c.label} max={64} />
                    <Badge variant={c.scope === "personal" ? "outline" : "secondary"}>{c.scope === "personal" ? "Personal" : "Shared"}</Badge>
                  </span>
                  <span className="text-xs text-muted-foreground">
                    {c.scope === "personal" ? (
                      <>
                        Belongs to <PlainText text={ownerName(c)} max={64} />. Only its owner uses it and sets its permissions.
                      </>
                    ) : (
                      <>Follows the workspace's permissions.</>
                    )}
                  </span>
                </div>
                <div className="flex shrink-0 flex-wrap gap-2">
                  {c.scope === "shared" && manager ? (
                    <Button asChild size="sm" variant="outline">
                      <Link to={p`/connections/${c.id}/members`} aria-label={`Who may use it: ${c.label}`}>
                        Who may use it
                      </Link>
                    </Button>
                  ) : null}
                  {c.scope === "personal" && c.owner === me?.principal ? (
                    <Button asChild size="sm" variant="outline">
                      <Link to={p`/connections/${c.id}/policy`}>Your permissions</Link>
                    </Button>
                  ) : null}
                </div>
              </li>
            ))}
          </ul>
        </Card>
      ) : null}
    </Page>
  );
}

export function ConnectionMembers({ id }: { id: string }) {
  const { api, me } = useSession();
  const manager = isManager(me);
  const conn = useLoad(async () => (await api.getConnection(id)).data, [api, id]);
  const personal = conn.data?.scope === "personal";
  const current = useLoad(async () => (manager && conn.data && !personal ? api.getConnectionMembers(id) : undefined), [api, id, manager, conn.data, personal]);
  const { users } = useUsers(manager);
  const agents = useLoad(async () => (manager ? (await api.listWorkspaceAgents()).items : []), [api, manager]);
  const label = conn.data?.label ?? id;
  return (
    <Page title={`Who may use ${label}`} description="A shared connection is open to everyone in the workspace, or to the people you choose.">
      <BackLink to="/team/connections">Connection access</BackLink>
      {conn.error ? <ErrorAlert error={conn.error} /> : null}
      {!manager ? <Alert>Only owners and admins choose who may use a shared connection.</Alert> : null}
      {personal ? <Alert>A personal connection is its owner's alone: nobody else may use it, and nobody chooses its users.</Alert> : null}
      {current.error ? <ErrorAlert error={current.error} /> : null}
      {(conn.loading && !conn.data) || (current.loading && !current.data) ? <Loading what="who may use it" /> : null}
      {agents.error ? <ErrorAlert error={agents.error} /> : null}
      {current.data && conn.data && agents.data ? <MembersForm key={JSON.stringify(current.data)} id={id} label={label} saved={current.data} agents={agents.data} users={users.filter((u) => u.status === "active")} dropped={droppedOnSave(current.data, users)} /> : null}
    </Page>
  );
}

function MembersForm({ id, label, saved, users, agents, dropped }: { id: string; label: string; saved: Members; users: User[]; agents: Schemas["WorkspaceAgent"][]; dropped: { id: string; name: string }[] }) {
  const { api } = useSession();
  const words = useConfirmWords();
  const stepUp = useStepUp();
  const [base, setBase] = useState(saved);
  const [everyone, setEveryone] = useState(saved.everyone);
  const [chosen, setChosen] = useState<Set<string>>(new Set([...saved.users, ...(saved.agents ?? [])]));
  const [done, setDone] = useState(false);
  // In the list's order, so the request reads the same as the page.
  const named = agents.filter((a) => chosen.has(a.id));
  const next: Members = { everyone, users: everyone ? [] : users.filter((u) => chosen.has(u.id)).map((u) => u.id), ...(agents.length && !everyone ? { agents: named.map((a) => a.id) } : {}) };
  // A list that leaves one out which was given the connection takes it away from that agent, without a word of it anywhere else.
  const cut = everyone ? [] : agents.filter((a) => !chosen.has(a.id) && (a.every_shared || a.connections.some((c) => c.id === id)));
  const save = useAction(async () => {
    setDone(false);
    const widens = membersWiden(base, next);
    const names = next.everyone ? "everyone in the workspace" : [...users.filter((u) => chosen.has(u.id)).map((u) => u.display_name), ...named.map((a) => a.name)].join(", ");
    const put = (withStepUp: boolean) => api.putConnectionMembers(id, next, withStepUp ? stepUp({ title: `Change who may use ${label}`, lines: [{ label: "May use it", value: names }] }) : undefined);
    // The gateway decides what widens; the page's guess only saves a refused try.
    const r = await put(widens).catch((e: unknown) => {
      if (!widens && e instanceof ApiError && e.code === "step_up_required") return put(true);
      throw e;
    });
    setBase(r);
    setDone(true);
  });
  const empty = !everyone && next.users.length + named.length === 0;
  const toggle = (u: string, on: boolean) => {
    setDone(false);
    setChosen((s) => {
      const n = new Set(s);
      if (on) n.add(u);
      else n.delete(u);
      return n;
    });
  };
  return (
    <Card>
      <form
        data-testid="members-form"
        onSubmit={(e) => {
          e.preventDefault();
          void save.run();
        }}
      >
        <CardHeader>
          <CardTitle>Who may use it</CardTitle>
          <CardDescription>Adding people {words.asks}; taking people away doesn't.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <fieldset className="flex flex-col gap-2">
            <legend className="sr-only">Who may use {label}</legend>
            {[
              { v: true, name: "Everyone in the workspace", hint: "Every member, including people who join later." },
              { v: false, name: "Only the people chosen", hint: "The members ticked below; people who join later don't get it." },
            ].map((o) => (
              <label key={String(o.v)} className="flex cursor-pointer gap-3 rounded-lg border p-3 transition-colors hover:bg-accent/50 has-[:checked]:border-primary has-[:checked]:bg-primary/5">
                <input
                  type="radio"
                  name="everyone"
                  checked={everyone === o.v}
                  onChange={() => {
                    setDone(false);
                    setEveryone(o.v);
                  }}
                  className="mt-0.5 size-4 accent-primary"
                />
                <span className="flex flex-col gap-0.5">
                  <span className="text-sm font-medium">{o.name}</span>
                  <span className="text-xs text-muted-foreground">{o.hint}</span>
                </span>
              </label>
            ))}
          </fieldset>
          {!everyone ? (
            <fieldset className="flex flex-col gap-1">
              <legend className="mb-1 text-sm font-medium">People</legend>
              {users.map((u) => (
                <label key={u.id} className="flex min-h-10 cursor-pointer items-center gap-3 rounded-md px-2 hover:bg-accent/50">
                  <input type="checkbox" checked={chosen.has(u.id)} onChange={(e) => toggle(u.id, e.target.checked)} className="size-4 accent-primary" />
                  <span className="flex min-w-0 flex-wrap items-center gap-2 text-sm">
                    <PlainText text={u.display_name} max={64} />
                    <span className="text-xs text-muted-foreground">{u.roles.join(", ")}</span>
                  </span>
                </label>
              ))}
              {agents.length ? <p className="mt-2 text-sm font-medium">Agents of the workspace</p> : null}
              {agents.map((a) => (
                <label key={a.id} className="flex min-h-10 cursor-pointer items-center gap-3 rounded-md px-2 hover:bg-accent/50">
                  <input type="checkbox" checked={chosen.has(a.id)} onChange={(e) => toggle(a.id, e.target.checked)} className="size-4 accent-primary" />
                  <span className="text-sm">
                    <PlainText escaped={a.name} max={64} />
                  </span>
                </label>
              ))}
              {cut.length ? (
                <p className="text-xs text-muted-foreground" data-testid="members-cut">
                  {cut.map((a) => a.name).join(", ")} {cut.length === 1 ? "was" : "were"} given this connection and can&apos;t use it while the list leaves {cut.length === 1 ? "it" : "them"} out.
                </p>
              ) : null}
              {empty ? <p className="text-xs text-muted-foreground">Choose at least one person, or open it to everyone.</p> : null}
              {dropped.length ? (
                <Alert variant="warning" data-testid="members-dropped">
                  Saving takes off {dropped.map((d) => d.name).join(", ")}: chosen before, but no longer active members.
                </Alert>
              ) : null}
            </fieldset>
          ) : null}
          {save.error ? <Alert variant="destructive">{describe(save.error)}</Alert> : null}
        </CardContent>
        <CardFooter className="flex flex-wrap items-center gap-3">
          <Button type="submit" disabled={save.busy || empty}>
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
