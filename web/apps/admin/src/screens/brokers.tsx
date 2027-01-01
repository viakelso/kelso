// Brokers (22 Screens: Brokers; 06 Registration, Broker enrolment). Joining needs a step-up and the join token is
// shown once. A pending broker is approved like a device pairing: the user types the code (SAS) that `kelso-broker
// join` or the installer printed on the broker host, the gateway checks it against this waiting broker, and the
// passkey step-up shows which broker is approved (host, address, since when, group), never the typed code back. The
// UI narrows settings; widening is local. Groups can be renamed and relabelled, brokers named and moved between
// groups (03 Broker groups and binding), each with a step-up that says what changes.

import { Badge, Button, Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle, Code, Field, Input, JsonDiff, PlainText, Select, Textarea, useStepUp } from "@kelso/ui";
import { gatewayid, type Schemas, statement } from "@kelso/sdk-ts";
import { Fragment, useState } from "react";

import { accessBelow, looksNarrowing, sameCeiling, tierBelow } from "../lib/ceiling";
import { allConnections } from "../lib/connection-names";
import { type Assurance, assurances, formatLabels, meetsAssurance, parseLabels, sameLabels } from "../lib/groups";
import { Link, p } from "../lib/router";
import { useSession } from "../lib/session";
import { BackLink, Command, Empty, ErrorAlert, Loading, newKey, Page, relative, when } from "../lib/ui";
import { useAction, useLoad, usePoll } from "../lib/use-async";

type Broker = Schemas["Broker"];
type Group = Schemas["BrokerGroup"];

/** brokerName is how a broker is shown: its name when it has one, else its id. */
export const brokerName = (b: Pick<Broker, "id" | "name">) => b.name || b.id;

/** normaliseSAS compares strings the way people type them: case, spaces and hyphens don't matter. */
export const normaliseSAS = (s: string) => s.toUpperCase().replace(/[\s-]+/g, "");

export function Brokers() {
  const { api } = useSession();
  const stepUp = useStepUp();
  const groups = useLoad(() => api.listBrokerGroups(), [api]);
  const brokers = useLoad(({ background }) => (background ? api.background : api).listBrokers(), [api]);
  const [name, setName] = useState("");
  const [token, setToken] = useState<Schemas["JoinToken"] | null>(null);
  const [groupKey] = useState(newKey);
  const create = useAction(async () => {
    await api.createBrokerGroup(name, groupKey);
    setName("");
    groups.reload();
  });
  const join = useAction(async (g: Schemas["BrokerGroup"]) => {
    setToken(null);
    setToken(await api.createJoinToken(g.id, "1h", newKey(), stepUp({ title: "Create a join token", lines: [{ label: "Broker group", value: g.name }, { label: "Valid for", value: "1 hour, one use" }] })));
  });
  // While a join token is shown, the broker it is for registers on its own: look for it every few seconds.
  usePoll(() => {
    if (token) brokers.reload({ background: true });
  }, 5_000);
  const pending = (brokers.data?.items ?? []).filter((b) => b.status === "pending");
  const others = (brokers.data?.items ?? []).filter((b) => b.status !== "pending");
  return (
    <Page title="Brokers" description="Brokers hold the credentials and run the calls. They dial out to this gateway.">
      <ErrorAlert error={groups.error ?? brokers.error} />
      <ErrorAlert error={join.error} />
      {token ? (
        <Card data-testid="join-token">
          <CardHeader>
            <CardTitle>Join token</CardTitle>
            <CardDescription>Shown once. It expires {relative(token.expires_at)} and works for one broker.</CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <Command label="Run on the broker host:" command={token.command} />
            <p className="text-sm text-muted-foreground">
              The broker pins gateway identity <Code>{gatewayid.fingerprintOf(token.gateway_identity)}</Code>
            </p>
            <div className="rounded-lg border bg-muted/30 p-3 text-sm" data-testid="join-next">
              <p className="font-medium">What happens next</p>
              <ol className="mt-1 list-decimal ps-5 text-muted-foreground">
                <li>The command registers the broker and prints a code on its host.</li>
                <li>The broker shows up on this page under Waiting for approval (the page looks for it on its own).</li>
                <li>Type the code from the host there and approve the broker with your passkey.</li>
              </ol>
              {pending.length ? null : (
                <p className="mt-2 text-xs text-muted-foreground" role="status">
                  Waiting for the broker to register…
                </p>
              )}
            </div>
          </CardContent>
          <CardFooter>
            <Button variant="outline" onClick={() => setToken(null)}>
              Done, hide it
            </Button>
          </CardFooter>
        </Card>
      ) : null}
      {pending.length ? (
        <section aria-labelledby="pending-h" className="flex flex-col gap-2">
          <h2 id="pending-h" className="text-lg font-semibold">
            Waiting for approval
          </h2>
          {pending.map((b) => (
            <PendingBroker key={b.id} b={b} group={groups.data?.items.find((g) => g.id === b.group)?.name} onDone={brokers.reload} />
          ))}
        </section>
      ) : null}
      <section aria-labelledby="brokers-h" className="flex flex-col gap-2">
        <h2 id="brokers-h" className="text-lg font-semibold">
          All brokers
        </h2>
        {brokers.loading && !brokers.data ? <Loading what="brokers" /> : null}
        {brokers.data && !others.length && !pending.length && !token ? (
          <Empty
            title="No broker yet."
            action={
              groups.data?.items.length === 1 ? (
                <Button onClick={() => void join.run(groups.data!.items[0]!)} disabled={join.busy}>
                  Create a join token
                </Button>
              ) : undefined
            }
          >
            A broker is a small program on a machine you control (a laptop, a home server) that holds your credentials and makes the calls; it dials out to this gateway, so it needs no open port. Create a join token, run the command it shows on that machine, then approve the broker here.
            {groups.data && groups.data.items.length > 1 ? " Pick the group it joins under Groups below." : null}
          </Empty>
        ) : null}
        <ul className="grid gap-2 sm:grid-cols-2">
          {others.map((b) => (
            <li key={b.id}>
              <Card className="flex flex-col gap-1 p-3">
                <Link to={p`/brokers/${b.id}`} className={`${b.name ? "" : "font-mono "}inline-block py-0.5 text-sm font-medium [overflow-wrap:anywhere] underline-offset-2 hover:underline`}>
                  {brokerName(b)}
                </Link>
                {b.name ? <span className="font-mono text-xs text-muted-foreground">{b.id}</span> : null}
                <span className="flex flex-wrap gap-1.5 text-xs text-muted-foreground">
                  <Badge variant={b.status === "active" ? "secondary" : "destructive"}>{b.status}</Badge>
                  <Badge variant="outline">{b.connected ? "connected" : "offline"}</Badge>
                  {!b.connected && b.refused ? <span className="font-medium text-destructive [overflow-wrap:anywhere]">the gateway refuses it: {b.refused}</span> : null}
                  {b.management_mode && b.management_mode !== "remote" ? <Badge variant="outline">managed {b.management_mode === "local" ? "on its host" : "with confirmations"}</Badge> : null}
                  <span>
                    group <PlainText text={groups.data?.items.find((g) => g.id === b.group)?.name ?? b.group} /> · <PlainText text={b.version || "version unknown"} max={40} /> · assurance {b.assurance}
                  </span>
                </span>
              </Card>
            </li>
          ))}
        </ul>
      </section>
      <section aria-labelledby="groups-h" className="flex flex-col gap-2">
        <h2 id="groups-h" className="text-lg font-semibold">
          Groups
        </h2>
        <p className="text-sm text-muted-foreground" data-testid="groups-explained">
          A group is a set of interchangeable brokers that serve the same connections, such as the brokers of one network or one laptop. Each connection is bound to one group when it is created, and its credentials stay on the broker that holds it. A group's labels (network=corp) and required assurance are what policy can test: for example, a personal connection only on a group labelled with its owner.
        </p>
        {groups.loading && !groups.data ? <Loading what="groups" /> : null}
        <ul className="flex flex-col gap-2">
          {(groups.data?.items ?? []).map((g) => (
            <li key={g.id}>
              <GroupCard g={g} brokers={(brokers.data?.items ?? []).filter((b) => b.group === g.id && b.status !== "revoked")} onJoin={() => void join.run(g)} joining={join.busy} onChanged={groups.reload} />
            </li>
          ))}
        </ul>
        <Card className="flex flex-col gap-3 p-4 sm:p-6">
          <form
            aria-labelledby="bg-new-h"
            className="flex flex-col gap-3"
            onSubmit={(e) => {
              e.preventDefault();
              void create.run();
            }}
          >
            <div className="flex flex-col gap-1">
              <h3 id="bg-new-h" className="text-sm font-semibold">
                Add a group
              </h3>
              <p className="text-xs text-muted-foreground">For brokers that serve other connections than the groups above, such as another network.</p>
            </div>
            <div className="flex flex-wrap items-end gap-2">
              <Field label="New group name" htmlFor="bg-name" className="min-w-48 grow">
                <Input id="bg-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={64} required />
              </Field>
              <Button type="submit" variant="outline" disabled={create.busy || !name}>
                Create group
              </Button>
            </div>
          </form>
          <ErrorAlert error={create.error} />
        </Card>
      </section>
    </Page>
  );
}

/** GroupCard shows a group with its labels and brokers, and edits its name, labels and required assurance. */
function GroupCard({ g, brokers, onJoin, joining, onChanged }: { g: Group; brokers: Broker[]; onJoin: () => void; joining: boolean; onChanged: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const [editing, setEditing] = useState(false);
  const [name, setName] = useState(g.name);
  const [labelText, setLabelText] = useState(formatLabels(g.labels));
  const [assurance, setAssurance] = useState<Assurance>(g.required_assurance);
  const parsed = parseLabels(labelText);
  const below = brokers.filter((b) => b.status === "active" && !meetsAssurance(b.assurance, assurance));
  const change: Schemas["BrokerGroupUpdate"] = {
    ...(name !== g.name ? { name } : {}),
    ...(!sameLabels(parsed.labels, g.labels) ? { labels: parsed.labels } : {}),
    ...(assurance !== g.required_assurance ? { required_assurance: assurance } : {}),
  };
  const changed = Object.keys(change).length > 0;
  const save = useAction(async () => {
    const lines = [{ label: "Group", value: g.name }];
    if (change.name !== undefined) lines.push({ label: "Name", value: `${g.name} → ${change.name}` });
    if (change.labels !== undefined) lines.push({ label: "Labels", value: `${formatLabels(g.labels).replace(/\n/g, ", ") || "none"} → ${formatLabels(change.labels).replace(/\n/g, ", ") || "none"}` });
    if (change.required_assurance !== undefined) lines.push({ label: "Required assurance", value: `${g.required_assurance} → ${change.required_assurance}` });
    await api.updateBrokerGroup(g.id, change, stepUp({ title: "Change a broker group", lines }));
    setEditing(false);
    onChanged();
  });
  const labels = Object.entries(g.labels ?? {}).sort(([a], [b]) => a.localeCompare(b));
  return (
    <Card className="flex flex-col gap-2 p-3" data-testid={`group-${g.name}`}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="grow">
          <span className="font-medium">
            <PlainText text={g.name} />
          </span>{" "}
          <span className="text-xs text-muted-foreground">
            {brokers.length === 1 ? "1 broker" : `${brokers.length} brokers`} · {g.auto_approve ? "auto-approves brokers" : "brokers need approval"} · assurance {g.required_assurance}
          </span>
        </span>
        {/* One button per group: the accessible name says which (it contains the visible text). */}
        <Button size="sm" variant="outline" aria-label={`Edit group ${g.name}`} aria-expanded={editing} onClick={() => setEditing(!editing)}>
          Edit
        </Button>
        <Button size="sm" variant="outline" aria-label={`Join a broker to ${g.name}`} onClick={onJoin} disabled={joining}>
          Join a broker
        </Button>
      </div>
      {labels.length ? (
        <ul className="flex flex-wrap gap-1.5" aria-label={`Labels of ${g.name}`}>
          {labels.map(([k, v]) => (
            <li key={k}>
              <Badge variant="outline" className="font-mono">
                <PlainText text={`${k}=${v}`} max={80} />
              </Badge>
            </li>
          ))}
        </ul>
      ) : null}
      {editing ? (
        <form
          className="flex flex-col gap-3 border-t pt-3"
          onSubmit={(e) => {
            e.preventDefault();
            void save.run();
          }}
        >
          <Field label="Name" htmlFor={`gn-${g.id}`} hint="Join commands and requests that name the group by its old name stop working; its id stays.">
            <Input id={`gn-${g.id}`} value={name} onChange={(e) => setName(e.target.value)} pattern="[a-z0-9][a-z0-9\-]{0,62}" required autoCapitalize="off" spellCheck={false} />
          </Field>
          <Field label="Labels" htmlFor={`gl-${g.id}`} hint="One key=value per line. Policy reads them at each call, so a change reaches every connection of the group at once.">
            <Textarea id={`gl-${g.id}`} value={labelText} onChange={(e) => setLabelText(e.target.value)} rows={3} className="font-mono" autoCapitalize="off" spellCheck={false} aria-invalid={parsed.error ? true : undefined} />
            {parsed.error ? <p className="text-sm text-destructive">{parsed.error}</p> : null}
          </Field>
          <Field label="Required assurance" htmlFor={`ga-${g.id}`} hint="The least a broker of this group must prove about its host. A broker below it can't move into the group, and only a group that requires none may approve brokers on its own.">
            <Select id={`ga-${g.id}`} value={assurance} onChange={(e) => setAssurance(e.target.value as Assurance)}>
              {assurances.map((a) => (
                <option key={a} value={a}>
                  {a}
                </option>
              ))}
            </Select>
            {below.length ? (
              <p className="text-sm text-destructive">
                {below.map(brokerName).join(", ")} {below.length === 1 ? "has" : "have"} a lower assurance: move or revoke {below.length === 1 ? "it" : "them"} first.
              </p>
            ) : null}
          </Field>
          <ErrorAlert error={save.error} />
          <div className="flex flex-wrap gap-2">
            <Button type="submit" disabled={!changed || !!parsed.error || below.length > 0 || save.busy}>
              Save with passkey
            </Button>
            <Button
              type="button"
              variant="outline"
              onClick={() => {
                setName(g.name);
                setLabelText(formatLabels(g.labels));
                setAssurance(g.required_assurance);
                setEditing(false);
              }}
            >
              Cancel
            </Button>
          </div>
        </form>
      ) : null}
    </Card>
  );
}

/** pendingFacts are what identifies a waiting broker to the person approving it: the card and the step-up show them. */
export function pendingFacts(b: Broker, group?: string): { label: string; value: string }[] {
  const host = b.host_claims?.hostname;
  const os = b.host_claims?.os;
  return [
    { label: "Broker", value: b.id },
    { label: "Host", value: host ? (os ? `${host} (${os}, as the host says)` : `${host} (as the host says)`) : "not given" },
    // The TCP peer of the first registration (a resumed join keeps it): behind a NAT, a load balancer or Docker's
    // proxy it is that hop's address, not the host's.
    { label: "Registered from", value: b.registered_from ? `${b.registered_from} (as the gateway saw it)` : "unknown address" },
    { label: "Waiting since", value: `${when(b.created_at)} (${relative(b.created_at)})` },
    { label: "Group", value: group ?? b.group },
    { label: "Version", value: b.version || "unknown" },
  ];
}

function PendingBroker({ b, group, onDone }: { b: Broker; group?: string; onDone: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const [typed, setTyped] = useState("");
  const facts = pendingFacts(b, group);
  const matches = typed !== "" && statement.constantTimeEqual(normaliseSAS(typed), normaliseSAS(b.sas));
  const complete = normaliseSAS(typed).length >= normaliseSAS(b.sas).length;
  const approve = useAction(async () => {
    // The gateway checks the typed code against this broker too; the step-up names the broker, not the code.
    await api.approveBroker(b.id, typed.trim(), stepUp({ title: "Approve this broker", lines: facts }));
    onDone();
  });
  return (
    <Card data-testid="pending-broker">
      <CardHeader>
        <CardTitle>
          {/* The hostname is the registrant's own claim: say so, or name the broker by its id. */}
          <PlainText text={b.host_claims?.hostname ? `${b.host_claims.hostname} (as the host says)` : b.id} max={100} />
        </CardTitle>
        <CardDescription>A broker asked to join. Approve it only if you started it yourself, just now, on that host.</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm" data-testid="pending-broker-facts">
          {facts.map((f) => (
            <Fragment key={f.label}>
              <dt className="text-muted-foreground">{f.label}</dt>
              <dd className={f.label === "Broker" || f.label === "Registered from" ? "font-mono" : undefined}>
                <PlainText text={f.value} max={120} />
              </dd>
            </Fragment>
          ))}
        </dl>
        <p className="text-sm text-muted-foreground">The address is where the gateway saw the registration come from: behind a NAT, a load balancer or Docker it is that hop's address, not the host's.</p>
        {/* The page never shows the code: the person reads it on the broker host and types it here, so it can't be
            copied from this page, and a match ties this card to that host (22 Screens: Brokers). */}
        <Field label="Code printed on the broker host (SAS)" htmlFor={`sas-${b.id}`}>
          <Input id={`sas-${b.id}`} value={typed} onChange={(e) => setTyped(e.target.value)} className="font-mono" autoComplete="off" autoCapitalize="characters" spellCheck={false} placeholder="XXXXX-XXXXX-XXXXX-XXXXX" maxLength={40} />
          <p className="text-sm" role="status" data-testid="pending-broker-status">
            {matches ? (
              "Matches this broker."
            ) : typed && complete ? (
              <span className="text-destructive">Doesn't match this broker. If you typed it right, don't approve it: this is not the broker on your host.</span>
            ) : (
              <span className="text-muted-foreground">
                On the broker host, <Code className="whitespace-nowrap">kelso-broker join</Code> (or the installer) printed it after <Code>SAS:</Code>;{" "}
                <Code className="whitespace-nowrap">kelso-broker status</Code> shows it again.
              </span>
            )}
          </p>
        </Field>
        <ErrorAlert error={approve.error} />
      </CardContent>
      <CardFooter>
        <Button disabled={!matches || approve.busy} onClick={() => void approve.run()}>
          Approve with passkey
        </Button>
      </CardFooter>
    </Card>
  );
}

/** What each management mode (27) lets the admin do, as the broker reports it. The gateway shows a mode it doesn't
 * know as local. */
const managementText: Record<string, string> = {
  remote: "from the admin: connections and credentials (remote)",
  confirmed: "from the admin, each new connection confirmed with an owner's passkey (confirmed)",
  local: "on its host: the admin may only narrow, disable and re-authorise an account a connection already has (local)",
};

export function BrokerDetail({ id }: { id: string }) {
  const { api } = useSession();
  const broker = useLoad(() => api.getBroker(id), [api, id]);
  const b = broker.data;
  const groups = useLoad(() => api.listBrokerGroups(), [api]);
  const stepUp = useStepUp();
  const revoke = useAction(async () => {
    await api.revokeBroker(id, stepUp({ title: "Revoke a broker", lines: [{ label: "Broker", value: b ? brokerName(b) : id }, { label: "Effect", value: "its tunnel closes for good; the accounts it holds must be connected again at another broker" }] }));
    broker.reload();
  });
  if (broker.loading && !b) return <Loading what="the broker" />;
  if (!b)
    return (
      <Page title="Broker">
        <ErrorAlert error={broker.error} />
      </Page>
    );
  return (
    <Page title={b.name ? `Broker ${b.name}` : "Broker"} description={b.id} actions={<BackLink to="/brokers">All brokers</BackLink>}>
      <Card>
        <CardContent className="pt-4 sm:pt-6">
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
            <dt className="text-muted-foreground">Group</dt>
            <dd>
              <PlainText text={groups.data?.items.find((g) => g.id === b.group)?.name ?? b.group} />
            </dd>
            <dt className="text-muted-foreground">Status</dt>
            <dd>
              <Badge variant={b.status === "active" ? "secondary" : "destructive"}>{b.status}</Badge> {b.connected ? "connected" : "offline"}
              {!b.connected && b.refused ? <span className="[overflow-wrap:anywhere]"> · the gateway refuses it: {b.refused}</span> : null} · last seen {when(b.last_seen)}
            </dd>
            <dt className="text-muted-foreground">Version</dt>
            <dd>
              <PlainText text={b.version || "unknown"} />
            </dd>
            <dt className="text-muted-foreground">Assurance</dt>
            <dd>{b.assurance}</dd>
            <dt className="text-muted-foreground">Store</dt>
            <dd>{b.store_mode ?? "—"}</dd>
            <dt className="text-muted-foreground">Connectors</dt>
            <dd>{(b.manifests ?? []).map((m) => `${m.id}@${m.version}`).join(", ") || "—"}</dd>
            <dt className="text-muted-foreground">Managed</dt>
            <dd data-testid="management-mode">{b.management_mode ? managementText[b.management_mode] : "unknown while the broker is offline"}</dd>
          </dl>
          <div className="mt-3">
            <Command label="The broker host chooses how much the admin manages; to see or change it, run on the broker host:" command="kelso-broker manage show" />
          </div>
        </CardContent>
      </Card>
      {b.status !== "revoked" ? <RenameBroker b={b} onDone={broker.reload} /> : null}
      {b.status !== "revoked" && groups.data ? <MoveBroker b={b} groups={groups.data.items} onDone={broker.reload} /> : null}
      {b.settings && b.status === "active" ? <Settings b={b} onDone={broker.reload} /> : null}
      {b.status !== "revoked" ? (
        <Card>
          <CardHeader>
            <CardTitle>Revoke</CardTitle>
            <CardDescription>Closes the broker's tunnel for good, for example after its disk was lost. The accounts it holds have to be connected again at another broker.</CardDescription>
          </CardHeader>
          <CardContent>
            <ErrorAlert error={revoke.error} />
          </CardContent>
          <CardFooter>
            <Button variant="destructive" onClick={() => void revoke.run()} disabled={revoke.busy}>
              Revoke broker
            </Button>
          </CardFooter>
        </Card>
      ) : null}
    </Page>
  );
}

function RenameBroker({ b, onDone }: { b: Broker; onDone: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const [name, setName] = useState(b.name ?? "");
  const rename = useAction(async () => {
    await api.renameBroker(b.id, name, stepUp({ title: name ? "Rename a broker" : "Clear a broker's name", lines: [{ label: "Broker", value: b.id }, { label: "Name", value: `${b.name || "none"} → ${name || "none"}` }] }));
    onDone();
  });
  return (
    <Card>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void rename.run();
        }}
      >
        <CardHeader>
          <CardTitle>Name</CardTitle>
          <CardDescription>A name for people, shown instead of the id. Commands and the API still address the broker by its id.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <Field label="Broker name" htmlFor="br-name" hint="Lower-case letters, digits and hyphens, for example office-nas. Leave empty to clear it.">
            <Input id="br-name" value={name} onChange={(e) => setName(e.target.value)} pattern="[a-z0-9][a-z0-9\-]{0,62}" autoCapitalize="off" spellCheck={false} />
          </Field>
          <ErrorAlert error={rename.error} />
        </CardContent>
        <CardFooter>
          <Button type="submit" variant="outline" disabled={name === (b.name ?? "") || rename.busy}>
            Rename with passkey
          </Button>
        </CardFooter>
      </form>
    </Card>
  );
}

/** MoveBroker moves a broker to another group, saying first which connections go with it and what changes for them. */
function MoveBroker({ b, groups, onDone }: { b: Broker; groups: Group[]; onDone: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const connections = useLoad(() => allConnections(api), [api]);
  const targets = groups.filter((g) => g.id !== b.group);
  const [to, setTo] = useState("");
  const [moved, setMoved] = useState<Schemas["BrokerMoved"] | null>(null);
  const target = targets.find((g) => g.id === to) ?? targets[0];
  const from = groups.find((g) => g.id === b.group);
  const held = (connections.data ?? []).filter((c) => c.broker === b.id && c.status !== "removed");
  const allowed = target ? meetsAssurance(b.assurance, target.required_assurance) : false;
  const labelsChange = target && !sameLabels(from?.labels, target.labels);
  const move = useAction(async () => {
    if (!target) return;
    setMoved(
      await api.moveBroker(
        b.id,
        target.id,
        stepUp({
          title: "Move a broker to another group",
          lines: [
            { label: "Broker", value: brokerName(b) },
            { label: "Group", value: `${from?.name ?? b.group} → ${target.name}` },
            { label: "Connections that move with it", value: held.length ? held.map((c) => c.label).join(", ") : "none" },
          ],
        }),
      ),
    );
    onDone();
    connections.reload();
  });
  return (
    <Card data-testid="move-broker">
      <CardHeader>
        <CardTitle>Group</CardTitle>
        <CardDescription>
          In <PlainText text={from?.name ?? b.group} />. Moving the broker takes the connections it holds along, because their credentials stay on it.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {moved ? (
          <p role="status" className="text-sm">
            Moved. {moved.connections.length === 1 ? "1 connection" : `${moved.connections.length} connections`} moved with it; the broker reconnects into its new group.
          </p>
        ) : null}
        {targets.length === 0 ? (
          <p className="text-sm text-muted-foreground">There is no other group. Create one on the Brokers page first.</p>
        ) : (
          <>
            <Field label="Move to" htmlFor="bm-group">
              <Select id="bm-group" value={target?.id ?? ""} onChange={(e) => setTo(e.target.value)}>
                {targets.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
              </Select>
            </Field>
            <div className="rounded-md border px-3 py-2 text-sm" data-testid="move-effects">
              <p className="font-medium">What happens</p>
              <ul className="ml-4 list-disc text-muted-foreground">
                <li>
                  {held.length === 0 ? (
                    "It holds no connections, so none move."
                  ) : (
                    <>
                      {held.length === 1 ? "1 connection moves" : `${held.length} connections move`} with it: <PlainText text={held.map((c) => c.label).join(", ")} />. Their credentials stay on the broker.
                    </>
                  )}
                </li>
                {held.length ? (
                  <li>
                    From their next call, policy matches them with the group <PlainText text={target?.name ?? ""} />
                    {labelsChange ? <> and its labels ({formatLabels(target?.labels).replace(/\n/g, ", ") || "none"}, instead of {formatLabels(from?.labels).replace(/\n/g, ", ") || "none"})</> : null}.
                  </li>
                ) : null}
                <li>Connections of <PlainText text={from?.name ?? b.group} /> that no broker holds yet stay there.</li>
                <li>The broker's tunnel closes and it reconnects into the new group, so calls wait a moment.</li>
              </ul>
            </div>
            {!allowed && target ? (
              <p className="text-sm text-destructive">
                <PlainText text={target.name} /> requires assurance {target.required_assurance}; this broker has {b.assurance}.
              </p>
            ) : null}
          </>
        )}
        <ErrorAlert error={move.error ?? connections.error} />
      </CardContent>
      {targets.length ? (
        <CardFooter>
          <Button variant="outline" disabled={!allowed || !connections.data || move.busy} onClick={() => void move.run()}>
            Move with passkey
          </Button>
        </CardFooter>
      ) : null}
    </Card>
  );
}

function Settings({ b, onDone }: { b: Broker; onDone: () => void }) {
  const { api } = useSession();
  const stored = b.settings!;
  const [cap, setCap] = useState(() => structuredClone(stored.creation_cap));
  const [inflight, setInflight] = useState(stored.max_inflight);
  const draft = { creation_cap: cap, max_inflight: inflight };
  const changed = !sameCeiling(stored.creation_cap, cap) || inflight !== stored.max_inflight;
  const narrowing = looksNarrowing(stored.creation_cap, cap) && inflight <= stored.max_inflight;
  const apply = useAction(async () => {
    await api.narrowBrokerSettings(b.id, draft);
    onDone();
  });
  return (
    <Card>
      <CardHeader>
        <CardTitle>Creation cap</CardTitle>
        <CardDescription>The most a connection created over the tunnel may start with. Here you can only lower it.</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="grid gap-3 sm:grid-cols-4">
          <Field label="Access" htmlFor="bs-access">
            <select id="bs-access" className="h-10 rounded-md border border-input bg-background px-2 text-sm" value={cap.access} onChange={(e) => setCap({ ...cap, access: e.target.value as typeof cap.access })}>
              {accessBelow(stored.creation_cap.access).map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          </Field>
          <Field label="Raw HTTP" htmlFor="bs-raw">
            <select id="bs-raw" className="h-10 rounded-md border border-input bg-background px-2 text-sm" value={cap.raw} onChange={(e) => setCap({ ...cap, raw: e.target.value as typeof cap.raw })}>
              {tierBelow(stored.creation_cap.raw).map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          </Field>
          <Field label="MCP" htmlFor="bs-mcp">
            <select id="bs-mcp" className="h-10 rounded-md border border-input bg-background px-2 text-sm" value={cap.mcp} onChange={(e) => setCap({ ...cap, mcp: e.target.value as typeof cap.mcp })}>
              {tierBelow(stored.creation_cap.mcp).map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          </Field>
          <Field label="Max in flight" htmlFor="bs-inflight">
            <Input id="bs-inflight" type="number" min={1} max={stored.max_inflight} value={inflight} onChange={(e) => setInflight(Math.max(1, Math.min(stored.max_inflight, Number(e.target.value) || 1)))} />
          </Field>
        </div>
        {changed ? <JsonDiff before={stored} after={draft} /> : null}
        <Command label="To raise it, run on the broker host:" command={b.local_settings_command} />
        <ErrorAlert error={apply.error} />
      </CardContent>
      <CardFooter>
        <Button disabled={!changed || !narrowing || apply.busy} onClick={() => void apply.run()}>
          Lower the cap
        </Button>
      </CardFooter>
    </Card>
  );
}
