// Team (14 Team mode, 29 Workspaces and teams): the workspace's members with their roles, what an owner or
// admin may change about each, the two-person rule, and the viewer's own membership with the leave procedure. A
// member's session renders none of the admin actions: it sees its own membership only. Every change to a member is
// a step-up bound to that request; a change the two-person rule holds answers 202 with the approval, which the page
// names and links ("held for a second owner or admin"). The leave and removal dialogs list what will be revoked
// before anything is sent.

import { Alert, Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, cn, Dialog, PlainText, useStepUp } from "@kelso/ui";
import { type Api, ApiError, type Schemas } from "@kelso/sdk-ts";
import { type ReactNode, useState } from "react";

import { allConnections } from "../lib/connection-names";
import { serviceName } from "../lib/actions";
import { connPageText } from "../lib/connections-i18n";
import { pageLang } from "../lib/connstate";
import { describe } from "../lib/errors";
import { Link, p } from "../lib/router";
import { useConfirmWords } from "../lib/confirm-words";
import { useSession } from "../lib/session";
import { ErrorAlert, Loading, Page, relative, when } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { DraftsEnded } from "./drafts";

type User = Schemas["TeamUser"];
type Approval = Schemas["Approval"];
type Viewer = { principal: string; roles: readonly string[] };

/** The built-in roles, highest first (14 Roles), with what each may do. */
export const roles = ["owner", "admin", "approver", "member", "auditor"] as const;
export const roleWords: Record<string, string> = {
  owner: "Everything, other owners included. The workspace always keeps one.",
  admin: "Members, invites, connections, policy and settings; never an owner.",
  approver: "Decides only approvals that a policy rule sends to approvers. The person asked by permission settings is the owner.",
  member: "Uses the shared connections open to them and their own personal ones.",
  auditor: "Reads the whole audit log; personal connections' entries as metadata only.",
};
const managerRoles = new Set(["owner", "admin"]);

/** allUsers reads every page of the workspace's members (the gateway pages the list; the page shows all of it). */
export async function allUsers(api: Api): Promise<User[]> {
  const out: User[] = [];
  let cursor: string | undefined;
  for (;;) {
    const page = await api.listUsers(cursor ? { cursor } : {});
    out.push(...page.items);
    if (page.complete || !page.next || page.next === cursor) return out;
    cursor = page.next;
  }
}

/** isManager: an owner or admin, who sees the members and may change them. */
export function isManager(me: Pick<Viewer, "roles"> | null | undefined): boolean {
  return !!me?.roles.some((r) => managerRoles.has(r));
}

export interface RoleActions {
  grant: string[];
  revoke: string[];
  disable: boolean;
  enable: boolean;
  remove: boolean;
  /** Take an owner offer: an admin's own request, with their own step-up. */
  takeOwner: boolean;
}

/**
 * roleActions is what viewer may ask to change about t, as the gateway allows it: nothing for a member's
 * session or a left member; an admin never changes an owner; owner is offered by an owner to an admin; one's own row
 * offers the roles below owner (a self-grant, audited on its own and held while the two-person rule holds) and taking an
 * offered owner, while disabling or removing oneself is leaving. The gateway decides; this only keeps buttons away that
 * would be refused.
 */
export function roleActions(viewer: Viewer, t: User): RoleActions {
  const none: RoleActions = { grant: [], revoke: [], disable: false, enable: false, remove: false, takeOwner: false };
  if (!isManager(viewer) || t.status === "left") return none;
  const vOwner = viewer.roles.includes("owner");
  if (t.id === viewer.principal) {
    return { ...none, grant: ["approver", "auditor"].filter((r) => !t.roles.includes(r)), revoke: t.roles.filter((r) => r !== "owner" || vOwner), takeOwner: !t.roles.includes("owner") };
  }
  if (t.roles.includes("owner") && !vOwner) return none;
  const active = t.status === "active";
  const grant = active ? roles.filter((r) => !t.roles.includes(r) && (r !== "owner" || (vOwner && t.roles.includes("admin")))) : [];
  return { grant, revoke: active ? [...t.roles] : [], disable: active, enable: t.status === "disabled", remove: true, takeOwner: false };
}

/** heldOf is the approval a held change answered (202), or undefined for a change that was made. */
export function heldOf(r: unknown): Approval | undefined {
  if (typeof r !== "object" || r === null) return undefined;
  const a = r as Partial<Approval>;
  return typeof a.id === "string" && a.id.startsWith("apr_") && typeof a.op === "string" && typeof a.status === "string" ? (a as Approval) : undefined;
}

/**
 * leaveConsequences lists what the leave procedure revokes (14 Members leaving, 29 Leaving), for "you" or a member's
 * name: tokens and devices, personal connections disabled here and then at their brokers, with the services where their credentials
 * should be revoked too, watches and subscriptions, pending approvals reassigned, and what stays.
 */
export function leaveConsequences(o: { who: string; personal: { label: string; connector: string }[] | undefined; devices?: number; watches?: number; leaving?: Schemas["MemberLeaving"] }): string[] {
  const you = o.who === "you";
  const their = you ? "Your" : "Their";
  const out: string[] = [];
  out.push(
    `${their} sign-ins here end at once: web sessions, token families, agents and devices${o.devices !== undefined ? ` (${o.devices} signed-in CLIs and agents)` : ""}.`,
  );
  const l = o.leaving;
  if (l?.agents.length) out.push(`${their} agents stop: ${named(l.agents.map((a) => `${a.name} (${a.last_used_at ? `last used ${relative(a.last_used_at)}` : "never used"})`))}.`);
  const offered = (l?.agents ?? []).filter((a) => a.offered).map((a) => a.name);
  if (offered.length) out.push(`${you ? "You offer" : "They offer"} ${named(offered)} to the workspace, and nobody has accepted yet. ${you ? "Leaving" : "Removing them"} ends the offer. If the agent is to go on, ${you ? "have it accepted" : "accept it"} first, under Agents of the workspace.`);
  if (l?.agents.length || (you && o.devices)) out.push(`An agent that others rely on can go on only if ${you ? "you hand it over to the workspace before, on your" : "they hand it over to the workspace before, on their"} Devices page. Nobody else can do that.`);
  if (l?.asked_about) out.push(askedAbout(l.asked_about, you));
  if (l?.apps.length) out.push(`Apps ${you ? "you" : "they"} let in lose their access: ${named(l.apps.map((a) => a.name))}.`);
  if (!o.personal) {
    // The list isn't known (still loading, or it failed): say what happens without claiming there is none.
    out.push(`${their} personal connections, if any, are disabled here at once, and at their brokers once the drafts kelso made with them are deleted; revoke ${you ? "your" : "their"} credentials at those services too.`);
  } else if (o.personal.length) {
    const services = [...new Set(o.personal.map((c) => serviceName(c.connector)))];
    out.push(`${their} personal connections are disabled here at once, and at their brokers once the drafts kelso made with them are deleted: ${o.personal.map((c) => `${c.label} (${serviceName(c.connector)})`).join(", ")}.`);
    out.push(`Revoke ${you ? "your" : "their"} credentials at ${services.join(", ")} too: kelso disables the connections, the service still has the grant.`);
  } else {
    out.push(`${you ? "You have" : `${o.who} has`} no personal connections here.`);
  }
  if (l?.drafts) out.push(`Drafts kelso keeps with ${you ? "your" : "their"} personal connections are deleted: ${l.drafts}.`);
  const watches = l?.watches ?? o.watches;
  out.push(`${their} ${watches ? `${watches} ${watches === 1 ? "watch" : "watches"}` : "watches"} and ${you ? "your" : "their"} subscriptions are deleted with their queued events.`);
  if (l?.requests) out.push(`Requests of ${you ? "yours" : "theirs"} that wait for a decision are cancelled: ${l.requests}.`);
  if (l?.invites) out.push(`Open invites ${you ? "you" : "they"} made stop working: ${l.invites}.`);
  out.push(`Pending approvals ${you ? "you" : "they"} could decide go to the others who may decide them; decided ones stay in the audit log.`);
  out.push(`The membership stays in the audit log as left. Joining again later is a new membership, and old personal connections stay disabled.${you ? " Your account and its other workspaces stay." : " Their account stays."}`);
  return out;
}

/** named lists the first ten names and counts the rest. */
function named(names: string[]): string {
  return names.length > 10 ? `${names.slice(0, 10).join(", ")} and ${names.length - 10} more` : names.join(", ");
}

/** askedAbout names the agents of the workspace whose person to ask goes, or is disabled. */
function askedAbout(agents: Schemas["LeavingAgent"][], you: boolean): string {
  return `${you ? "You are" : "They are"} the person to ask about ${named(agents.map((a) => a.name))}, which ${agents.length === 1 ? "belongs to the workspace and goes" : "belong to the workspace and go"} on. ${you ? "An owner or admin can name somebody else" : "Name somebody else"} under Agents of the workspace.`;
}

/** SharedAccounts names the shared connections that go on after a removal, or while the member is disabled, and may use their account. */
function SharedAccounts({ l, who }: { l: Schemas["MemberLeaving"]; who: string }) {
  if (!l.shared_theirs.length) return null;
  const you = who === "you";
  const whose = you ? "your" : `${who}'s`;
  const other = (c: Schemas["LeavingConnection"], text: string) => (
    <Link to={`/connections/new?connector=${encodeURIComponent(c.connector)}`} className="underline underline-offset-4">
      {text}
    </Link>
  );
  return (
    <Alert variant="warning" data-testid="shared-accounts" className="flex flex-col gap-1 text-sm">
      <span className="font-medium">Shared connections that may use {whose} account</span>
      <span>They aren&apos;t switched off: kelso goes on using the account until somebody disables the connection or the service ends the access.</span>
      <ul className="flex list-disc flex-col gap-1 ps-5">
        {l.shared_theirs.map((c) => (
          <li key={c.id}>
            <SharedName c={c} />.{" "}
            {c.reason === "same_account" ? (
              <>
                This is {whose} account. To use another one, {other(c, "connect it as a new connection")} and disable this one.
              </>
            ) : (
              <>
                {you ? "You" : who} signed this in. If it is {whose} own account, {other(c, "connect another one")}; a team&apos;s or bot&apos;s account can stay.
              </>
            )}
          </li>
        ))}
      </ul>
    </Alert>
  );
}

/** UnknownAccounts folds the connections of which nobody knows who signed them in, so that they don't hide the ones that are known. */
function UnknownAccounts({ l }: { l: Schemas["MemberLeaving"] }) {
  if (!l.shared_unknown.length) return null;
  return (
    <details data-testid="shared-unknown" className="text-sm">
      <summary className="cursor-pointer">Shared connections of which kelso doesn&apos;t know who signed them in: {l.shared_unknown.length}</summary>
      <p className="pt-1">kelso knows it once somebody signs in to the connection again.</p>
      <ul className="flex list-disc flex-col gap-1 ps-5 pt-1">
        {l.shared_unknown.map((c) => (
          <li key={c.id}>
            <SharedName c={c} />
          </li>
        ))}
      </ul>
    </details>
  );
}

function SharedName({ c }: { c: Schemas["LeavingConnection"] }) {
  return (
    <>
      <Link to={p`/connections/${c.id}`} className="font-medium underline underline-offset-4">
        {c.label}
      </Link>{" "}
      ({serviceName(c.connector)}
      {c.account_label ? (
        <>
          , <PlainText escaped={c.account_label} max={60} />
        </>
      ) : null}
      )
    </>
  );
}

/** teamError explains the team's refusals; anything else as the other pages do. */
export function teamError(e: unknown): string {
  if (e instanceof ApiError) {
    const m: Record<string, string> = {
      last_owner: "That would leave the workspace without an owner: it always keeps one, and this is the last owner. Give another admin the owner role first.",
      forbidden: "Not allowed: an admin doesn't change an owner, and only an owner offers the owner role.",
      personal_connection: "This is a member's personal connection: only its owner decides about it.",
      not_a_member: "You're not a member of that workspace.",
    };
    if (m[e.code]) return m[e.code]!;
  }
  return describe(e);
}

function TeamErrorAlert({ error }: { error: unknown }) {
  if (error === undefined || error === null) return null;
  return <Alert variant="destructive">{teamError(error)}</Alert>;
}

/** Held says a change waits for a second owner or admin, and links its approval. */
export function Held({ a, what }: { a: Approval; what?: string }) {
  return (
    <Alert data-testid="held" className="flex flex-col gap-1">
      <span className="font-medium">Held for a second owner or admin{what ? `: ${what}` : ""}.</span>
      <span>Nothing changes until another owner or admin approves it. It expires {relative(a.expires_at)} if nobody does.</span>
      <Link to={p`/approvals/${a.id}`} className="w-fit font-medium underline underline-offset-4">
        Open the approval
      </Link>
    </Alert>
  );
}

/** TeamTabs switches between the team's pages; an owner's or admin's session also gets the invites. */
export function TeamTabs({ current }: { current: "members" | "invites" | "connections" | "agents" }) {
  const { api, me } = useSession();
  // Alone in the workspace there is nobody to outlast, so the page shows only while there are such agents.
  const runs = isManager(me);
  const alone = runs && !me?.with_others && current !== "agents";
  const left = useLoad(async () => (alone ? (await api.listWorkspaceAgents()).items.length > 0 : false), [api, alone]);
  const tabs = [
    { to: "/team", key: "members", label: "Members", show: true },
    { to: "/team/invites", key: "invites", label: "Invites", show: isManager(me) },
    { to: "/team/connections", key: "connections", label: "Connection access", show: true },
    { to: "/team/agents", key: "agents", label: "Agents of the workspace", show: runs && (!alone || left.data === true) },
  ] as const;
  return (
    <nav aria-label="Team" className="inline-flex max-w-full flex-wrap rounded-lg border border-input bg-muted/50 p-0.5">
      {tabs
        .filter((t) => t.show)
        .map((t) => (
          <Link
            key={t.key}
            to={t.to}
            aria-current={current === t.key ? "page" : undefined}
            className={cn(
              "inline-flex min-h-9 items-center rounded-md px-3 text-sm font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring",
              current === t.key && "bg-background text-foreground shadow-sm ring-1 ring-border",
            )}
          >
            {t.label}
          </Link>
        ))}
    </nav>
  );
}

const initials = (name: string) =>
  name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((w) => [...w][0]!.toUpperCase())
    .join("") || "?";

function Avatar({ name, muted }: { name: string; muted?: boolean }) {
  return (
    <span aria-hidden="true" className={cn("flex size-9 shrink-0 items-center justify-center rounded-full bg-primary/10 text-sm font-semibold text-primary", muted && "bg-muted text-muted-foreground")}>
      {initials(name)}
    </span>
  );
}

const statusBadge = (u: User) =>
  u.status === "active" ? null : u.status === "disabled" ? <Badge variant="warning">Disabled</Badge> : <Badge variant="outline">Left{u.left_at ? ` ${relative(u.left_at)}` : ""}</Badge>;

export function Users() {
  const { me } = useSession();
  const words = useConfirmWords();
  const manager = isManager(me);
  return (
    <Page title="Team" description={manager ? `Who belongs to this workspace, with which roles. Each change ${words.asks}; while the two-person rule holds, a change that takes an owner's or admin's standing, or gives any role above member, waits for a second owner or admin.` : "Your membership of this workspace."}>
      <TeamTabs current="members" />
      {manager ? <TwoPerson /> : null}
      {manager ? <Members /> : null}
      <MyMembership />
    </Page>
  );
}

/** TwoPerson is the two-person rule's setting: on, a widening change by one owner or admin waits for another. */
function TwoPerson() {
  const { api } = useSession();
  const stepUp = useStepUp();
  const s = useLoad(() => api.getTeamSettings(), [api]);
  const [held, setHeld] = useState<Approval | undefined>();
  const on = s.data?.two_person === "on";
  const undecided = s.data?.two_person_undecided === true;
  const change = useAction(async (next: "on" | "off") => {
    setHeld(undefined);
    // Turning the rule on narrows and needs no step-up; turning it off widens.
    const r = await api.putTeamSettings({ two_person: next }, next === "off" ? stepUp({ title: "Change the team settings", lines: [{ label: "Two-person rule", value: "off" }] }) : undefined);
    const h = heldOf(r);
    if (h) setHeld(h);
    else s.reload();
  });
  return (
    <Card data-testid="two-person">
      <CardHeader>
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="flex min-w-0 flex-col gap-1">
            <CardTitle className="flex items-center gap-2">
              Two-person rule {s.data ? <Badge variant={on ? "secondary" : "outline"}>{undecided ? "Not decided" : on ? "On" : "Off"}</Badge> : null}
            </CardTitle>
            <CardDescription>
              While it is on, a change that gives more power waits for a second owner or admin: giving anyone, yourself too, a role above member, a looser policy or permission setting, raising an approval limit, or turning the rule off. It holds only if somebody turns it on.
            </CardDescription>
          </div>
          {s.data && !undecided ? (
            <Button variant="outline" size="sm" disabled={change.busy} onClick={() => void change.run(on ? "off" : "on")}>
              {on ? "Turn off…" : "Turn on"}
            </Button>
          ) : null}
        </div>
      </CardHeader>
      {s.loading && !s.data ? (
        <CardContent>
          <Loading what="the team settings" />
        </CardContent>
      ) : null}
      {undecided ? (
        <CardContent className="flex flex-col gap-3" data-testid="two-person-question">
          <p className="text-sm">This workspace now has more than one owner or admin. Should a change that gives more power wait until another of them agrees? Until somebody decides, each can make it alone.</p>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" disabled={change.busy} onClick={() => void change.run("on")}>
              Yes, ask another one
            </Button>
            <Button variant="outline" size="sm" disabled={change.busy} onClick={() => void change.run("off")}>
              No, each decides alone…
            </Button>
          </div>
        </CardContent>
      ) : null}
      {held || change.error || s.error ? (
        <CardContent className="flex flex-col gap-2">
          {held ? <Held a={held} what="turning the rule off" /> : null}
          <TeamErrorAlert error={change.error ?? s.error} />
        </CardContent>
      ) : null}
    </Card>
  );
}

function Members() {
  const { api, me } = useSession();
  const list = useLoad(async () => ({ items: await allUsers(api) }), [api]);
  const conns = useLoad(async () => ({ items: await allConnections(api) }), [api]);
  const [managing, setManaging] = useState<User | null>(null);
  const [removing, setRemoving] = useState<User | null>(null);
  const viewer: Viewer = { principal: me?.principal ?? "", roles: me?.roles ?? [] };
  const order = (u: User) => (u.status === "active" ? 0 : u.status === "disabled" ? 1 : 2);
  const users = [...(list.data?.items ?? [])].sort((a, b) => order(a) - order(b) || roles.indexOf(a.roles[0] as never) - roles.indexOf(b.roles[0] as never) || a.display_name.localeCompare(b.display_name));
  const active = users.filter((u) => u.status === "active").length;
  return (
    <section aria-labelledby="members-h" className="flex flex-col gap-2">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id="members-h" className="text-lg font-semibold">
          Members
        </h2>
        {list.data ? <span className="text-sm text-muted-foreground">{active} active</span> : null}
      </div>
      {list.loading && !list.data ? <Loading what="the members" /> : null}
      <ErrorAlert error={list.error} />
      <ul className="flex flex-col divide-y rounded-xl border bg-card text-card-foreground shadow-sm empty:hidden">
        {users.map((u) => {
          const can = roleActions(viewer, u);
          const any = can.grant.length || can.revoke.length || can.disable || can.enable || can.remove || can.takeOwner;
          return (
            <li key={u.id} data-testid="team-member" className={cn("flex flex-col gap-2 p-3 sm:flex-row sm:items-center sm:gap-3 sm:p-4", u.status === "left" && "bg-muted/30")}>
              <div className="flex min-w-0 grow items-start gap-3">
                <Avatar name={u.display_name} muted={u.status !== "active"} />
                <div className="flex min-w-0 flex-col gap-1">
                  <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    <span className="font-medium">
                      <PlainText text={u.display_name} max={64} />
                    </span>
                    {u.id === viewer.principal ? <Badge variant="outline">you</Badge> : null}
                    {statusBadge(u)}
                  </span>
                  <span className="flex flex-wrap gap-1" aria-label="Roles">
                    {u.roles.map((r) => (
                      <Badge key={r} variant={managerRoles.has(r) ? "warning" : "secondary"} title={roleWords[r]}>
                        {r}
                      </Badge>
                    ))}
                  </span>
                  <span className="flex flex-col text-xs text-muted-foreground sm:flex-row sm:gap-2">
                    <PlainText text={u.id} mono max={40} />
                    {u.account ? (
                      <span>
                        account <PlainText text={u.account} mono max={40} />
                      </span>
                    ) : (
                      <span>managed, no account</span>
                    )}
                    <span>joined {when(u.created_at)}</span>
                  </span>
                </div>
              </div>
              {any ? (
                <Button size="sm" variant="outline" className="self-start sm:self-center" onClick={() => setManaging(u)} aria-label={`Manage ${u.display_name}`}>
                  Manage
                </Button>
              ) : null}
            </li>
          );
        })}
      </ul>
      {managing ? (
        <Manage
          key={managing.id}
          u={users.find((x) => x.id === managing.id) ?? managing}
          can={roleActions(viewer, users.find((x) => x.id === managing.id) ?? managing)}
          onClose={() => setManaging(null)}
          onChanged={() => list.reload()}
          onRemove={() => {
            setRemoving(managing);
            setManaging(null);
          }}
        />
      ) : null}
      {removing ? (
        <LeaveDialog
          key={removing.id}
          target={removing}
          personal={conns.data?.items.filter((c) => c.scope === "personal" && c.owner === removing.id && c.status !== "removed")}
          onClose={() => setRemoving(null)}
          onDone={() => {
            setRemoving(null);
            list.reload();
          }}
        />
      ) : null}
    </section>
  );
}

/** restWhileDisabled says what rests while a member is disabled. */
export function restWhileDisabled(l: Schemas["MemberLeaving"]): string {
  const n = (k: number, one: string, more: string) => (k ? [`${k} ${k === 1 ? one : more}`] : []);
  const parts = [...n(l.agents.length, "agent", "agents"), ...n(l.apps.length, "app", "apps"), ...n(l.personal.length, "personal connection", "personal connections"), ...n(l.watches_active, "watch", "watches")];
  const offered = l.agents.filter((a) => a.offered).map((a) => a.name);
  const more = [
    l.asked_about ? askedAbout(l.asked_about, false) : "",
    offered.length ? `Their offer of ${named(offered)} to the workspace ends for good.` : "",
    l.watches_active ? "Watches stay paused until somebody resumes them." : "",
    l.requests ? `Requests of theirs (${l.requests}) wait on, but one that is approved meanwhile ends without running.` : "",
    l.invites ? `Open invites they made (${l.invites}) stop working for good.` : "",
  ];
  return `While a member is disabled, their sign-ins${parts.length ? ` and what runs for them (${parts.join(", ")})` : ""} don't work. Enabling brings the sign-ins back.${more.filter(Boolean).map((m) => ` ${m}`).join("")}`;
}

/** Manage is one member's roles and status, each change a step-up (and perhaps a held approval). */
function Manage({ u, can, onClose, onChanged, onRemove }: { u: User; can: RoleActions; onClose: () => void; onChanged: () => void; onRemove: () => void }) {
  const { api, me } = useSession();
  const stepUp = useStepUp();
  const words = useConfirmWords();
  const [held, setHeld] = useState<Approval | undefined>();
  const [done, setDone] = useState("");
  const self = u.id === me?.principal;
  const act = useAction(async (what: string, run: () => Promise<unknown>) => {
    setHeld(undefined);
    setDone("");
    const r = await run();
    const h = heldOf(r);
    if (h) setHeld(h);
    else setDone(what);
    onChanged();
  });
  // Information only: without it the dialog works as it does.
  const leaving = useLoad(async () => (can.disable || can.remove ? api.getUserLeaving(u.id).catch(() => null) : null), [api, u.id, can.disable, can.remove]);
  const line = [{ label: "Member", value: `${u.display_name} (${u.id})` }];
  const give = (role: string) =>
    act.run(role === "owner" ? `Offered the owner role: ${u.display_name} takes it ${words.own}.` : `Gave ${u.display_name} the role ${role}.`, () =>
      api.grantUserRole(u.id, role, stepUp({ title: role === "owner" ? `Offer ${u.display_name} the role owner` : `Give ${u.display_name} the role ${role}`, lines: line })),
    );
  const take = (role: string) => act.run(`Took the role ${role} from ${u.display_name}.`, () => api.revokeUserRole(u.id, role, stepUp({ title: `Take the role ${role} from ${u.display_name}`, lines: line })));
  const status = (s: "active" | "disabled") =>
    act.run(s === "disabled" ? `Disabled ${u.display_name}.` : `Enabled ${u.display_name}.`, () => api.updateUser(u.id, { status: s }, stepUp({ title: `${s === "disabled" ? "Disable" : "Enable"} ${u.display_name}`, lines: line })));
  const roleRow = (r: string): ReactNode => {
    const has = u.roles.includes(r);
    const action = has ? (can.revoke.includes(r) ? "take" : null) : can.grant.includes(r) ? "give" : r === "owner" && can.takeOwner ? "claim" : null;
    return (
      <li key={r} className="flex flex-wrap items-center justify-between gap-2 py-2">
        <div className="flex min-w-0 flex-col">
          <span className="flex items-center gap-2 text-sm font-medium">
            {r} {has ? <Badge variant="secondary">has it</Badge> : null}
          </span>
          <span className="text-xs text-muted-foreground">{roleWords[r]}</span>
        </div>
        {action === "give" ? (
          <Button size="sm" variant="outline" disabled={act.busy} onClick={() => void give(r)}>
            {r === "owner" ? "Offer owner" : `Give ${r}`}
          </Button>
        ) : action === "take" ? (
          <Button size="sm" variant="ghost" disabled={act.busy} onClick={() => void take(r)}>
            Take {r}
          </Button>
        ) : action === "claim" ? (
          <Button size="sm" variant="outline" disabled={act.busy} onClick={() => void act.run("You are an owner now.", () => api.grantUserRole(u.id, "owner", stepUp({ title: "Take the owner role offered to you", lines: line })))}>
            Take an offered owner role
          </Button>
        ) : null}
      </li>
    );
  };
  return (
    <Dialog open onClose={onClose} title={`Manage ${u.display_name}`} description={self ? "Your own roles. Disabling or removing yourself is leaving, below the list." : `Each change ${words.asks}.`}>
      <ul className="flex flex-col divide-y" aria-label="Roles">
        {roles.map(roleRow)}
      </ul>
      {self && can.takeOwner ? <p className="text-xs text-muted-foreground">An owner offers the owner role; you take it here, and confirm it yourself. Without an offer the gateway refuses.</p> : null}
      {held ? <Held a={held} /> : null}
      {done ? (
        <p role="status" className="text-sm">
          {done}
        </p>
      ) : null}
      <TeamErrorAlert error={act.error} />
      {leaving.data ? (
        <div className="flex flex-col gap-2 border-t pt-3">
          <SharedAccounts l={leaving.data} who={u.display_name} />
          {can.disable ? (
            <details data-testid="disable-effects" className="text-sm">
              <summary className="cursor-pointer">What disabling does</summary>
              <div className="flex flex-col gap-2 pt-1">
                <p className="text-muted-foreground">{restWhileDisabled(leaving.data)}</p>
                <UnknownAccounts l={leaving.data} />
              </div>
            </details>
          ) : null}
        </div>
      ) : null}
      <div className="flex flex-wrap justify-between gap-2 border-t pt-3">
        <div className="flex flex-wrap gap-2">
          {can.disable ? (
            <Button size="sm" variant="outline" disabled={act.busy} onClick={() => void status("disabled")}>
              Disable
            </Button>
          ) : null}
          {can.enable ? (
            <Button size="sm" variant="outline" disabled={act.busy} onClick={() => void status("active")}>
              Enable
            </Button>
          ) : null}
          {can.remove ? (
            <Button size="sm" variant="destructive" disabled={act.busy} onClick={onRemove}>
              Remove from the workspace…
            </Button>
          ) : null}
        </div>
        <Button size="sm" variant="ghost" onClick={onClose}>
          Close
        </Button>
      </div>
    </Dialog>
  );
}

/** MyMembership is the viewer's own membership: who they are here, their roles, and leaving. */
function MyMembership() {
  const { me } = useSession();
  const [leaving, setLeaving] = useState(false);
  const { api } = useSession();
  const conns = useLoad(async () => ({ items: await allConnections(api) }), [api]);
  if (!me) return null;
  return (
    <Card data-testid="my-membership">
      <CardHeader>
        <CardTitle>Your membership</CardTitle>
        <CardDescription>Leaving ends this membership only; your account and its other workspaces stay.</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-sm">
        <div className="flex items-start gap-3">
          <Avatar name={me.display_name ?? me.principal} />
          <div className="flex min-w-0 flex-col gap-1">
            <span className="font-medium">
              <PlainText text={me.display_name ?? me.principal} max={64} />
            </span>
            <span className="flex flex-wrap gap-1" aria-label="Your roles">
              {me.roles.map((r) => (
                <Badge key={r} variant={managerRoles.has(r) ? "warning" : "secondary"} title={roleWords[r]}>
                  {r}
                </Badge>
              ))}
            </span>
            <span className="text-xs text-muted-foreground">
              <PlainText text={me.principal} mono max={40} />
            </span>
          </div>
        </div>
        <div>
          <Button variant="outline" onClick={() => setLeaving(true)}>
            Leave this workspace…
          </Button>
        </div>
      </CardContent>
      {leaving ? <LeaveDialog personal={conns.data?.items.filter((c) => c.scope === "personal" && c.owner === me.principal && c.status !== "removed")} onClose={() => setLeaving(false)} onDone={() => setLeaving(false)} /> : null}
    </Card>
  );
}

/**
 * LeaveDialog runs the leave procedure: the viewer's own leave (target absent) or an admin's removal of target. It
 * lists what will be revoked first, then asks for the confirmation. After the viewer's own leave the session has ended.
 */
function LeaveDialog({ target, personal, onClose, onDone }: { target?: User; personal: Schemas["Connection"][] | undefined; onClose: () => void; onDone: () => void }) {
  const { api, me, expire } = useSession();
  const stepUp = useStepUp();
  const words = useConfirmWords();
  const self = !target;
  const mine = useLoad(async () => {
    if (!self) return null;
    const [devices, watches] = await Promise.all([api.listSignedInDevices().catch(() => undefined), api.listWatches().catch(() => undefined)]);
    // A count only when the list is whole; otherwise the dialog says "watches" without a number.
    return { devices: devices?.items.length, watches: watches?.complete ? watches.items.filter((w) => w.owner === me?.principal).length : undefined };
  }, [api, self]);
  const whom = target?.id ?? (me?.roles.some((r) => r === "owner" || r === "admin") ? me.principal : undefined);
  // Information only: if it can't be read, the dialog says what it knows without it.
  const leaving = useLoad(async () => (whom ? api.getUserLeaving(whom).catch(() => null) : null), [api, whom]);
  const [held, setHeld] = useState<Approval | undefined>();
  // Drafts that are left post by themselves: the dialog stays, with each named, until it is closed.
  const [left, setLeft] = useState<Schemas["ConnectionDrafts"] | undefined>();
  const finish = () => {
    onDone();
    // The leave ended this session's grant: the gateway answers 401 now, which signs this tab out.
    if (self) expire();
  };
  const go = useAction(async () => {
    if (self) {
      const r = await api.leaveWorkspace(me!.workspace, stepUp({ title: `Leave workspace ${me!.workspace}`, lines: [{ label: "Member", value: me!.display_name ?? me!.principal }] }));
      if (r.drafts?.waiting) setLeft(r.drafts);
      else finish();
      return;
    }
    const r = await api.removeUser(target.id, stepUp({ title: `Remove user ${target.display_name}`, lines: [{ label: "Member", value: `${target.display_name} (${target.id})` }] }));
    const h = heldOf(r);
    if (h) setHeld(h);
    else if ("drafts" in r && r.drafts?.waiting) setLeft(r.drafts);
    else finish();
  });
  if (left) {
    return (
      <Dialog open onClose={finish} title={self ? "You left this workspace" : `${target.display_name} was removed`}>
        <DraftsEnded d={left} t={connPageText[pageLang()].drafts} />
        <div className="flex justify-end">
          <Button variant="outline" onClick={finish}>
            Close
          </Button>
        </div>
      </Dialog>
    );
  }
  const lines = leaveConsequences({ who: self ? "you" : target.display_name, personal, ...(self && mine.data?.devices !== undefined ? { devices: mine.data.devices } : {}), ...(self && mine.data?.watches !== undefined ? { watches: mine.data.watches } : {}), ...(leaving.data ? { leaving: leaving.data } : {}) });
  return (
    <Dialog open onClose={onClose} title={self ? "Leave this workspace?" : `Remove ${target.display_name}?`} description={self ? `Leaving runs at once, and ${words.asks} first.` : `Removing runs the leave procedure for them at once, and ${words.asks} first.`}>
      <div className="flex flex-col gap-1.5">
        <p className="text-sm font-medium">What happens</p>
        {self && mine.loading ? <Loading what="your sign-ins" /> : null}
        <ul data-testid="leave-consequences" className="flex list-disc flex-col gap-1 ps-5 text-sm">
          {lines.map((l) => (
            <li key={l}>{l}</li>
          ))}
        </ul>
      </div>
      {leaving.data ? (
        <>
          <SharedAccounts l={leaving.data} who={self ? "you" : target.display_name} />
          <UnknownAccounts l={leaving.data} />
        </>
      ) : null}
      {held ? <Held a={held} what={`removing ${target?.display_name ?? ""}`} /> : null}
      <TeamErrorAlert error={go.error} />
      <div className="flex flex-wrap justify-end gap-2">
        <Button variant="outline" onClick={onClose}>
          Cancel
        </Button>
        {held ? null : (
          <Button variant="destructive" disabled={go.busy} onClick={() => void go.run()}>
            {go.busy ? words.waiting : words.button(self ? "Leave" : "Remove")}
          </Button>
        )}
      </div>
    </Dialog>
  );
}
