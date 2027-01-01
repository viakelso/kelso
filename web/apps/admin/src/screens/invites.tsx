// Invites (29 Invitations): an owner or admin invites someone with a role. kelso sends no
// mail: the page shows the link once, with its token in the URL fragment, to copy and pass on, and says it is a
// bearer link. Open invites can be revoked; the list never shows a token again.

import { Alert, Badge, Button, Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle, Code, Field, Input, PlainText, Select, useStepUp } from "@kelso/ui";
import type { Schemas } from "@kelso/sdk-ts";
import { useMemo, useState } from "react";

import { methodOf, useConfirmWords } from "../lib/confirm-words";
import { allConnections } from "../lib/connection-names";
import { useSession } from "../lib/session";
import { onlyThisComputer } from "../lib/install";
import { Empty, ErrorAlert, Loading, newKey, Page, relative, when } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { allUsers, Held, heldOf, isManager, roleWords, TeamTabs } from "./users";

type Invite = Schemas["Invite"];
export type InviteState = "open" | "accepted" | "revoked" | "expired";

/** inviteState is where an invite stands at now. */
export function inviteState(i: Pick<Invite, "accepted_at" | "revoked_at" | "expires_at">, now = Date.now()): InviteState {
  if (i.accepted_at) return "accepted";
  if (i.revoked_at) return "revoked";
  return Date.parse(i.expires_at) <= now ? "expired" : "open";
}

const stateWords: Record<InviteState, { text: string; variant: "secondary" | "outline" | "warning" | "destructive" }> = {
  open: { text: "Open", variant: "warning" },
  accepted: { text: "Accepted", variant: "secondary" },
  revoked: { text: "Revoked", variant: "outline" },
  expired: { text: "Expired", variant: "outline" },
};

/** The roles an invite may carry: at most admin (no invite grants owner, 29 Invitations step 5). */
const inviteRoles = ["member", "approver", "auditor", "admin"] as const;
/** The units a lifetime is given in, in seconds. */
const units = { minutes: 60, hours: 3600, days: 86400 } as const;
export type Unit = keyof typeof units;

/** durationText says a lifetime in the largest unit that divides it: "7 days", "36 hours", "90 minutes". */
export function durationText(secs: number): string {
  const [n, u] = secs % 86400 === 0 ? [secs / 86400, "day"] : secs % 3600 === 0 ? [secs / 3600, "hour"] : [Math.round(secs / 60), "minute"];
  return `${n} ${u}${n === 1 ? "" : "s"}`;
}

/** unitOf is the largest unit that divides secs, with the amount in it (a lifetime's form fields). */
function unitOf(secs: number): { amount: string; unit: Unit } {
  const unit: Unit = secs % 86400 === 0 ? "days" : secs % 3600 === 0 ? "hours" : "minutes";
  return { amount: String(Math.round(secs / units[unit])), unit };
}

/** The presets an invite may be open for, besides the workspace's lifetime and a custom value. */
const presets = [86400, 3600];

/**
 * lifetimeChoices is what the "Open for" select offers: the workspace's lifetime (an invite that asks for none),
 * the presets shorter than it, and a custom value. value is the ttl in seconds, "" for the workspace's, "custom".
 */
export function lifetimeChoices(max: number): { value: string; label: string }[] {
  return [
    { value: "", label: `Workspace lifetime (${durationText(max)})` },
    ...presets.filter((p) => p < max).map((p) => ({ value: String(p), label: durationText(p) })),
    { value: "custom", label: "Custom…" },
  ];
}

/** customTtl checks a custom lifetime (an amount in a unit) against the workspace's, max, when known. */
export function customTtl(amount: string, unit: Unit, max: number | undefined): { ttl: number } | { error: string } {
  if (!/^\d+$/.test(amount.trim())) return { error: "A whole number." };
  const ttl = Number(amount.trim()) * units[unit];
  if (ttl < 60) return { error: "At least 1 minute." };
  if (max !== undefined && ttl > max) return { error: `At most the workspace's invite lifetime, ${durationText(max)}.` };
  return { ttl };
}

function UnitSelect({ id, label, value, onChange }: { id: string; label: string; value: Unit; onChange: (u: Unit) => void }) {
  return (
    <Select id={id} aria-label={label} value={value} onChange={(e) => onChange(e.target.value as Unit)} className="w-32">
      {(Object.keys(units) as Unit[]).map((u) => (
        <option key={u} value={u}>
          {u}
        </option>
      ))}
    </Select>
  );
}

const article = (role: string) => (/^[aeiou]/.test(role) ? "an" : "a");

export function Invites() {
  const { api, me } = useSession();
  const words = useConfirmWords();
  const stepUp = useStepUp();
  const list = useLoad(() => api.listInvites(), [api]);
  const users = useLoad(() => allUsers(api).catch(() => [] as Schemas["TeamUser"][]), [api]);
  const names = useMemo(() => new Map((users.data ?? []).map((u) => [u.id, u.display_name])), [users.data]);
  const [role, setRole] = useState<string>("member");
  const settings = useLoad(() => api.getTeamSettings(), [api]);
  const cons = useLoad(() => allConnections(api).catch(() => [] as Schemas["Connection"][]), [api]);
  const kept = (cons.data ?? []).filter((c) => c.status === "active");
  // Somebody who joins can't use these, and who invites them learns it here: a scope can't be changed later.
  const personal = kept.filter((c) => c.scope === "personal").length;
  const which =
    personal === kept.length
      ? "Every connection here is personal, so whoever joins can't use any of them"
      : `${personal} of the ${kept.length} connections here ${personal === 1 ? "is personal, so whoever joins can't use it" : "are personal, so whoever joins can't use them"}`;
  const max = settings.data?.invite_ttl;
  const [ttl, setTtl] = useState("");
  const [amount, setAmount] = useState("3");
  const [unit, setUnit] = useState<Unit>("days");
  const custom = ttl === "custom" ? customTtl(amount, unit, max) : undefined;
  // While the rule holds (two owners or admins and the rule on), a new user joins as a member only.
  const managers = (users.data ?? []).filter((u) => u.status === "active" && u.roles.some((r) => r === "owner" || r === "admin")).length;
  const memberOnly = settings.data?.two_person === "on" && managers >= 2;
  const [made, setMade] = useState<Invite | null>(null);
  const [copied, setCopied] = useState(false);
  const create = useAction(async () => {
    setMade(null);
    setCopied(false);
    const secs = ttl === "custom" ? (custom && "ttl" in custom ? custom.ttl : undefined) : ttl ? Number(ttl) : undefined;
    if (ttl === "custom" && secs === undefined) return;
    const life = secs !== undefined ? durationText(secs) : max !== undefined ? `the workspace's lifetime, ${durationText(max)}` : "the workspace's lifetime";
    const inv = await api.createInvite({ role, ...(secs !== undefined ? { ttl: secs } : {}) }, newKey(), stepUp({ title: "Invite someone", lines: [{ label: "Role", value: role }, { label: "Open for", value: life }] }));
    setMade(inv);
    list.reload();
  });
  const revoke = useAction(async (id: string) => {
    await api.revokeInvite(id);
    list.reload();
  });
  const items = list.data?.items ?? [];
  if (!isManager(me)) {
    return (
      <Page title="Invites">
        <TeamTabs current="invites" />
        <Alert>Only owners and admins invite people.</Alert>
      </Page>
    );
  }
  return (
    <Page title="Invites" description="Invite someone with a role. kelso sends no mail: you pass the link on yourself.">
      <TeamTabs current="invites" />
      {onlyThisComputer(window.location.hostname) ? (
        <Alert variant="warning" data-testid="invite-localhost">
          Nobody on another computer can open an invite: kelso runs at {window.location.host}, which only this computer reaches. Run the installer again with <Code>--origin</Code> and a name the others reach, before you invite them: passkeys belong to the
          address, so the ones made here stop working then.
        </Alert>
      ) : null}
      <Card>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void create.run();
          }}
        >
          <CardHeader>
            <CardTitle>Invite someone</CardTitle>
            <CardDescription>The link works once. The person opens it, sees this workspace and the role, and joins {methodOf(me) === "upstream" ? "through the workspace's identity provider" : "with a passkey or the workspace's identity provider"}.</CardDescription>
          </CardHeader>
          <CardContent className="grid gap-3 sm:grid-cols-2">
            <Field label="Role" htmlFor="inv-role" hint={roleWords[role]}>
              <Select id="inv-role" value={role} onChange={(e) => setRole(e.target.value)}>
                {inviteRoles.map((r) => (
                  <option key={r} value={r} disabled={r !== "member" && memberOnly}>
                    {r !== "member" && memberOnly ? `${r} (not while the two-person rule holds)` : r}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="Open for" htmlFor="inv-ttl" hint="Never longer than the workspace's invite lifetime.">
              <Select id="inv-ttl" value={ttl} onChange={(e) => setTtl(e.target.value)}>
                {lifetimeChoices(max ?? settings.data?.invite_ttl_default ?? 7 * 86400).map((l) => (
                  <option key={l.value} value={l.value}>
                    {l.label}
                  </option>
                ))}
              </Select>
            </Field>
            {ttl === "custom" ? (
              <div className="flex flex-col gap-1.5 sm:col-span-2">
                <label htmlFor="inv-amount" className="text-sm font-medium">
                  How long
                </label>
                <div className="flex gap-2">
                  <Input id="inv-amount" inputMode="numeric" value={amount} onChange={(e) => setAmount(e.target.value)} className="w-28" aria-invalid={custom && "error" in custom ? true : undefined} aria-describedby="inv-amount-error" />
                  <UnitSelect id="inv-unit" label="Unit" value={unit} onChange={setUnit} />
                </div>
                {custom && "error" in custom ? (
                  <p id="inv-amount-error" className="text-xs text-destructive">
                    {custom.error}
                  </p>
                ) : null}
              </div>
            ) : null}
            {memberOnly ? <p className="text-xs text-muted-foreground sm:col-span-2">While the two-person rule holds, everybody joins as a member: give them another role afterwards, which a second owner or admin approves.</p> : null}
            {personal > 0 ? (
              <p className="text-xs text-muted-foreground sm:col-span-2" data-testid="invite-personal">
                {which}: to share one, make a new connection and choose shared.
              </p>
            ) : null}
            <div className="sm:col-span-2">
              <ErrorAlert error={create.error} />
            </div>
          </CardContent>
          <CardFooter>
            <Button type="submit" disabled={create.busy || (!!custom && "error" in custom)}>
              {create.busy ? words.waiting : "Create invite link"}
            </Button>
          </CardFooter>
        </form>
      </Card>
      <InviteLifetime settings={settings.data} onChanged={() => settings.reload()} />
      {made?.url ? (
        <Card data-testid="invite-link" className="border-primary/40">
          <CardHeader>
            <CardTitle>
              Invite link for {article(made.role)} {made.role}
            </CardTitle>
            <CardDescription>Copy it now: it is shown once. Send it to the person yourself.</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <Field label="Invite link" htmlFor="inv-url">
              <div className="flex gap-2">
                <Input id="inv-url" readOnly value={made.url} className="font-mono text-xs" onFocus={(e) => e.currentTarget.select()} />
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => {
                    void navigator.clipboard?.writeText(made.url!).then(() => setCopied(true));
                  }}
                >
                  {copied ? "Copied" : "Copy"}
                </Button>
              </div>
            </Field>
            <Alert variant="warning">
              This is a bearer link: anyone who has it can join as {made.role} until it is used, revoked or expires ({relative(made.expires_at)}). Send it only to the person you invite, over a channel you trust.
            </Alert>
          </CardContent>
          <CardFooter>
            <Button variant="ghost" onClick={() => setMade(null)}>
              Done
            </Button>
          </CardFooter>
        </Card>
      ) : null}
      <section aria-labelledby="invites-h" className="flex flex-col gap-2">
        <h2 id="invites-h" className="text-lg font-semibold">
          Recent invites
        </h2>
        {list.loading && !list.data ? <Loading what="the invites" /> : null}
        <ErrorAlert error={list.error ?? revoke.error} />
        {list.data && !items.length ? <Empty title="No invites yet.">Invites you create show here until a while after they end.</Empty> : null}
        <ul data-testid="invites" className="flex flex-col divide-y rounded-xl border bg-card text-card-foreground shadow-sm empty:hidden">
          {items.map((i) => {
            const st = inviteState(i);
            const w = stateWords[st];
            return (
              <li key={i.id} data-testid="invite" className="flex flex-col gap-2 p-3 sm:flex-row sm:items-center sm:justify-between sm:p-4">
                <div className="flex min-w-0 flex-col gap-1">
                  <span className="flex flex-wrap items-center gap-2">
                    <Badge variant="secondary">{i.role}</Badge>
                    <Badge variant={w.variant}>{w.text}</Badge>
                  </span>
                  <span className="text-xs text-muted-foreground">
                    by <PlainText text={names.get(i.created_by) ?? i.created_by} max={64} /> {relative(i.created_at)}
                    {" · "}
                    {st === "accepted" ? (
                      <>
                        accepted {when(i.accepted_at)}
                        {i.accepted_by ? (
                          <>
                            {" "}
                            by <PlainText text={names.get(i.accepted_by) ?? i.accepted_by} max={64} />
                          </>
                        ) : null}
                      </>
                    ) : st === "revoked" ? (
                      <>revoked {when(i.revoked_at)}</>
                    ) : (
                      <>
                        {st === "open" ? "expires" : "expired"} {relative(i.expires_at)}
                      </>
                    )}
                  </span>
                  <span className="font-mono text-xs text-muted-foreground">{i.id}</span>
                </div>
                {st === "open" ? (
                  <Button size="sm" variant="outline" className="self-start sm:self-center" disabled={revoke.busy} onClick={() => void revoke.run(i.id)} aria-label={`Revoke the ${i.role} invite ${i.id}`}>
                    Revoke
                  </Button>
                ) : null}
              </li>
            );
          })}
        </ul>
      </section>
    </Page>
  );
}

/**
 * InviteLifetime is the workspace's invite lifetime (29 Invitations): the longest an invite may be open, and how
 * long one stays open that asks for none. Shortening it goes ahead; lengthening it is a widening, which asks for the
 * confirmation and, while the two-person rule holds, waits for a second owner or admin.
 */
function InviteLifetime({ settings, onChanged }: { settings: Schemas["TeamSettings"] | undefined; onChanged: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const words = useConfirmWords();
  const cur = settings?.invite_ttl;
  const [editing, setEditing] = useState(false);
  const [amount, setAmount] = useState("");
  const [unit, setUnit] = useState<Unit>("days");
  const [held, setHeld] = useState<Schemas["Approval"] | undefined>();
  const next = customTtl(amount, unit, undefined);
  const save = useAction(async () => {
    if (!("ttl" in next) || cur === undefined) return;
    setHeld(undefined);
    const longer = next.ttl > cur;
    const r = await api.putTeamSettings(
      { invite_ttl: next.ttl },
      longer ? stepUp({ title: "Change the team settings", lines: [{ label: "Invite lifetime", value: `${durationText(cur)} → ${durationText(next.ttl)}` }] }) : undefined,
    );
    const h = heldOf(r);
    if (h) setHeld(h);
    setEditing(false);
    onChanged();
  });
  if (cur === undefined) return null;
  return (
    <Card data-testid="invite-lifetime">
      <CardHeader>
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="flex min-w-0 flex-col gap-1">
            <CardTitle>Invite lifetime: {durationText(cur)}</CardTitle>
            <CardDescription>
              The longest an invite link stays usable, and how long one stays open by default
              {settings?.invite_ttl_default !== undefined && settings.invite_ttl_default !== cur ? ` (the default is ${durationText(settings.invite_ttl_default)})` : ""}. Making it longer {words.asks}.
            </CardDescription>
          </div>
          {!editing ? (
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                const u = unitOf(cur);
                setAmount(u.amount);
                setUnit(u.unit);
                setEditing(true);
              }}
            >
              Change…
            </Button>
          ) : null}
        </div>
      </CardHeader>
      {editing || held || save.error ? (
        <CardContent className="flex flex-col gap-2">
          {editing ? (
            <form
              className="flex flex-col gap-1.5"
              onSubmit={(e) => {
                e.preventDefault();
                void save.run();
              }}
            >
              <label htmlFor="inv-life" className="text-sm font-medium">
                Invite lifetime
              </label>
              <div className="flex flex-wrap gap-2">
                <Input id="inv-life" inputMode="numeric" value={amount} onChange={(e) => setAmount(e.target.value)} className="w-28" aria-invalid={"error" in next ? true : undefined} aria-describedby="inv-life-error" />
                <UnitSelect id="inv-life-unit" label="Lifetime unit" value={unit} onChange={setUnit} />
                <Button type="submit" size="sm" disabled={save.busy || "error" in next}>
                  {save.busy ? words.waiting : "Save"}
                </Button>
                <Button type="button" size="sm" variant="ghost" onClick={() => setEditing(false)}>
                  Cancel
                </Button>
              </div>
              {"error" in next ? (
                <p id="inv-life-error" className="text-xs text-destructive">
                  {next.error}
                </p>
              ) : null}
            </form>
          ) : null}
          {held ? <Held a={held} what="letting invites stay open longer" /> : null}
          <ErrorAlert error={save.error} />
        </CardContent>
      ) : null}
    </Card>
  );
}
