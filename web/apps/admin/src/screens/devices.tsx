// Devices (22 Screens: Devices). Every CLI the user signed in (kelso login) and every agent registered under the
// user or those CLIs that still holds a token, with what it may do, when it signed in, and when and from where it
// was last used. Signing one out revokes its token families at once; a CLI's agents go with it. The code entry for
// a waiting `kelso login` stays one click away.

import { Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Code, Dialog, Field, Input, PlainText } from "@kelso/ui";
import type { Schemas } from "@kelso/sdk-ts";
import { useState } from "react";

import { soonFirst } from "../lib/access-end-i18n";
import { withLimit } from "../lib/agent-limits";
import { agentOrigin } from "../lib/devices";
import { newKeyText } from "../lib/new-key-i18n";
import { Link, p, useRouter } from "../lib/router";
import { scopeInfo, scopeTitle } from "../lib/scopes";
import { useSession } from "../lib/session";
import { Empty, ErrorAlert, Loading, Page, relative, when } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { AccessEnd } from "./access-end";
import { AgentLimits } from "./agent-limits";
import { AskedAbout } from "./asked-about";
import { Bundles } from "./bundles";
import { normaliseCode } from "./device";
import { HandOver, OpenOffer } from "./agent-offers";
import { NewKey } from "./new-key";
import { WithoutAgent } from "./without-agent";

type Item = Schemas["SignedInDevice"];

/** minutes says a duration in seconds the way the session card does. */
export const minutes = (sec: number) => (sec % 3600 === 0 ? `${sec / 3600} h` : `${Math.round(sec / 60)} min`);

/** ThisBrowser is the web session of this browser: when it ends, and why that matters (04: a copied profile plus the
 * cookie works until then). */
function ThisBrowser() {
  const { me, deadline, signOut } = useSession();
  const [busy, setBusy] = useState(false);
  if (!me?.session_expires_at) return null;
  const idle = me.session_idle_timeout;
  return (
    <Card data-testid="this-browser">
      <CardHeader>
        <CardTitle>This browser</CardTitle>
        <CardDescription>Your web session here, kept across reloads by a key this browser stores in its profile.</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-sm">
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
          <dt className="text-muted-foreground">Ends</dt>
          <dd>
            {when(me.session_expires_at)} ({relative(me.session_expires_at)}), active or not
          </dd>
          {idle ? (
            <>
              <dt className="text-muted-foreground">Idle limit</dt>
              <dd>
                signs out after {minutes(idle)} without activity in any tab{deadline ? <> (at this pace {relative(new Date(deadline).toISOString())})</> : null}
              </dd>
            </>
          ) : null}
        </dl>
        <p className="text-muted-foreground">
          Until then, anyone who copies this browser's profile together with its cookie can use the session to read what you can and to narrow or stop things. Approving, widening access and entering secrets still ask for your passkey. Sign out when you leave a shared or untrusted computer.
        </p>
        <p className="text-muted-foreground">
          The gateway's operator sets both limits (<code>KELSO_WEB_SESSION_IDLE</code>, 2 h by default, at most 8 h; <code>KELSO_WEB_SESSION_LIFETIME</code>, 12 h by default, at most 72 h).
        </p>
        <div className="flex flex-wrap gap-2">
          <Button
            variant="outline"
            disabled={busy}
            onClick={() => {
              setBusy(true);
              void signOut(true).finally(() => setBusy(false));
            }}
          >
            Sign out everywhere
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

export function Devices() {
  const { api, me } = useSession();
  const { navigate } = useRouter();
  const list = useLoad(() => api.listSignedInDevices(), [api]);
  const [code, setCode] = useState("");
  const [confirm, setConfirm] = useState<Item | null>(null);
  const [handing, setHanding] = useState<Item | null>(null);
  const revoke = useAction(async (d: Item) => {
    await api.revokeSignedInDevice(d.id);
    setConfirm(null);
    list.reload();
  });
  const items = soonFirst(list.data?.items ?? []);
  const devices = items.filter((d) => d.kind === "device");
  const agents = items.filter((d) => d.kind === "agent");
  const agentsOf = (id: string) => agents.filter((a) => a.parent === id);
  return (
    <Page
      title="Devices"
      description="The CLIs and agents signed in as you. Signing one out ends its tokens at once."
      actions={
        <Button asChild variant="outline">
          <Link to="/connect">Connect a CLI or agent</Link>
        </Button>
      }
    >
      <Card>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            navigate(p`/device?user_code=${normaliseCode(code)}`);
          }}
        >
          <CardHeader>
            <CardTitle>Confirm a code</CardTitle>
            <CardDescription>
              <code>kelso login</code> shows a code and this gateway's <code>/device</code> address. Enter the code to see what the CLI asks for and approve it.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-wrap items-end gap-2">
            <Field label="Code" htmlFor="devices-code" className="w-48">
              <Input id="devices-code" value={code} onChange={(e) => setCode(normaliseCode(e.target.value))} className="font-mono tracking-widest" autoComplete="off" autoCapitalize="characters" spellCheck={false} placeholder="ABCD-EFGH" required />
            </Field>
            <Button type="submit" variant="outline" disabled={code === ""}>
              Look up
            </Button>
          </CardContent>
        </form>
      </Card>

      {list.loading && !list.data ? <Loading what="devices" /> : null}
      <ErrorAlert error={list.error} />
      {list.data && items.length === 0 ? (
        <Empty title="Nothing is signed in as you.">Connect a CLI or agent (above) and it shows here, with what it may do and when its sign-in ends.</Empty>
      ) : null}

      {devices.length ? (
        <section aria-labelledby="devices-cli" className="flex flex-col gap-2">
          <h2 id="devices-cli" className="text-lg font-semibold">
            CLIs
          </h2>
          <ul className="flex flex-col gap-2">
            {devices.map((d) => (
              <li key={d.id}>
                <Entry d={d} onRevoke={() => setConfirm(d)} onKept={list.reload} agents={agentsOf(d.id).length} />
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      {agents.length ? (
        <section aria-labelledby="devices-agents" className="flex flex-col gap-2">
          <h2 id="devices-agents" className="text-lg font-semibold">
            Agents
          </h2>
          <ul className="flex flex-col gap-2">
            {agents.map((d) => (
              <li key={d.id}>
                <Entry d={d} onRevoke={() => setConfirm(d)} onKept={list.reload} origin={agentOrigin(d, devices)} {...(me?.with_others ? { onHandOver: () => setHanding(d) } : {})} />
              </li>
            ))}
          </ul>
        </section>
      ) : null}

      <Dialog
        open={confirm !== null}
        onClose={() => setConfirm(null)}
        title={confirm?.kind === "agent" ? `Remove agent ${confirm.name}?` : `Sign out ${confirm?.name ?? ""}?`}
        description={
          confirm?.kind === "agent"
            ? "Its tokens stop working at once and the agent is removed. Give it a new login to bring it back."
            : agentsOf(confirm?.id ?? "").length
              ? `Its tokens stop working at once, and its ${agentsOf(confirm?.id ?? "").length} agent(s) are removed with it. Run kelso login there to sign in again.`
              : "Its tokens stop working at once. Run kelso login there to sign in again."
        }
      >
        <ErrorAlert error={revoke.error} />
        <div className="flex flex-wrap justify-end gap-2">
          <Button variant="outline" onClick={() => setConfirm(null)}>
            Cancel
          </Button>
          <Button variant="destructive" disabled={revoke.busy} onClick={() => confirm && void revoke.run(confirm)}>
            {confirm?.kind === "agent" ? "Remove agent" : "Sign out"}
          </Button>
        </div>
      </Dialog>
      {handing ? <HandOver key={handing.id} d={handing} onClose={() => setHanding(null)} onDone={list.reload} /> : null}
      <AskedAbout />
      <Bundles />
      <ThisBrowser />
    </Page>
  );
}

/** Reach names the connections a login is limited to, and what it may do on one that has a limit of its own. An empty list is a limit too: the login reaches none. */
function Reach({ d }: { d: Item }) {
  if (d.limits_unreadable)
    return (
      <>
        {d.connections?.length === 0 ? null : (
          <>
            <Reach d={{ ...d, limits_unreadable: undefined }} />.{" "}
          </>
        )}
        This gateway doesn't know the limits stored for {d.connections?.length === 0 ? "this login" : "one of its logins"} and refuses it until the gateway is updated.
      </>
    );
  if (d.reach === "personal") return (
    <>
      all of your own accounts, later ones too
      {d.connections?.length ? <>; also these named accounts: <Reach d={{ ...d, reach: "fixed" }} /></> : "; no workspace accounts or other people’s accounts"}
    </>
  );
  if (!d.connections) return "all you can use, also ones added later";
  if (!d.connections.length && d.follows?.length) return "none now: nothing it can use is in the bundles it follows";
  if (!d.connections.length)
    return (
      <>
        none: it reaches no connection.{" "}
        <Link to="/connect" className="underline underline-offset-2">
          Give the agent a new login
        </Link>
      </>
    );
  return d.connections.map((id) => withLimit(d.connection_labels?.[id] ?? `${id} (you can't use it now)`, d.may?.[id])).join(", ");
}

function Entry({ d, onRevoke, onKept, agents, origin, onHandOver }: { d: Item; onRevoke: () => void; onKept: () => void; agents?: number; origin?: string; onHandOver?: () => void }) {
  const [limits, setLimits] = useState(false);
  return (
    <Card data-testid="signed-in" data-id={d.id}>
      <CardHeader className="gap-1">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="flex min-w-0 flex-col gap-0.5">
            <CardTitle className="flex flex-wrap items-center gap-2 text-base">
              <PlainText escaped={d.name || (d.kind === "agent" ? "agent" : "device")} max={64} />
              {d.stopped ? <Badge variant="warning">stopped</Badge> : null}
              {d.awaits_key ? <Badge variant="warning">{newKeyText.en.waiting}</Badge> : null}
              {d.level !== "standard" ? <Badge variant="warning">{d.level}</Badge> : null}
            </CardTitle>
            <CardDescription className="flex flex-wrap gap-x-2">
              <Code className="text-xs">{d.id}</Code>
              {d.client_name ? <PlainText escaped={d.client_name} max={64} /> : null}
              {d.kind === "agent" && origin ? <PlainText escaped={origin} max={96} /> : null}
            </CardDescription>
          </div>
          <div className="flex flex-wrap gap-2">
            {d.kind === "agent" && d.access && !d.stopped ? <NewKey agent={d.id} name={d.name || d.id} waits={d.awaits_key ?? false} onDone={onKept} /> : null}
            {onHandOver && d.access && !d.stopped && (!d.offer || d.offer.requires_named_connections && d.offer.every_shared) ? (
              <Button size="sm" variant="outline" onClick={onHandOver} aria-label={`Hand over ${d.name || d.id}`}>
                Hand over
              </Button>
            ) : null}
            <Button size="sm" variant="outline" onClick={onRevoke} aria-label={`${d.kind === "agent" ? "Remove" : "Sign out"} ${d.name}`}>
              {d.kind === "agent" ? "Remove" : "Sign out"}
            </Button>
          </div>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 text-sm">
        {d.offer ? <OpenOffer d={d} offer={d.offer} onDone={onKept} /> : null}
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
          <dt className="text-muted-foreground">Signed in</dt>
          <dd>{when(d.created_at)}</dd>
          <dt className="text-muted-foreground">Last used</dt>
          <dd>
            {d.last_used_at ? relative(d.last_used_at) : "not yet"}
            {d.last_address ? (
              <>
                {" "}
                from <PlainText escaped={d.last_address} mono max={64} />
              </>
            ) : null}
          </dd>
          <dt className="text-muted-foreground">Connections</dt>
          <dd>
            <Reach d={d} />
            {d.follows?.length ? (
              <span className="text-muted-foreground">
                {" "}
                (follows <PlainText escaped={d.follows.map((b) => b.name).join(", ")} max={200} />: what you add there reaches it)
              </span>
            ) : null}
            {d.bundles?.length ? (
              <span className="text-muted-foreground">
                {" "}
                (made from <PlainText escaped={d.bundles.map((b) => b.name).join(", ")} max={200} />, as it was then)
              </span>
            ) : null}
            {d.kind === "agent" && d.access && !d.stopped && !d.limits_unreadable && !limits ? (
              <Button size="sm" variant="outline" className="ms-2" onClick={() => setLimits(true)} aria-label={`Change what ${d.name || d.id} may do`}>
                Change
              </Button>
            ) : null}
          </dd>
          <dt className="text-muted-foreground">Ends</dt>
          <dd>
            {d.stopped ? (
              "It has stopped: its work session was closed. Remove it to take it off this list."
            ) : d.access ? (
              <AccessEnd holder={d.id} name={d.name || d.id} access={d.access} onDone={onKept} />
            ) : d.expires_at ? (
              `${when(d.expires_at)} (${relative(d.expires_at)})`
            ) : (
              "with the sign-in that lent it its access"
            )}
          </dd>
          {d.kind === "device" ? (
            <>
              <dt className="text-muted-foreground">Who is behind it</dt>
              <dd>
                <WithoutAgent device={d.id} name={d.name || d.id} statedAt={d.without_agent_at} onDone={onKept} />
              </dd>
            </>
          ) : null}
          {agents ? (
            <>
              <dt className="text-muted-foreground">Agents</dt>
              <dd>{agents}</dd>
            </>
          ) : null}
        </dl>
        {limits ? (
          <AgentLimits
            agent={d.id}
            name={d.name || d.id}
            onCancel={() => setLimits(false)}
            onDone={() => {
              setLimits(false);
              onKept();
            }}
          />
        ) : null}
        <ul className="flex flex-wrap gap-1" aria-label="Scopes">
          {d.scopes.map((s) => (
            <li key={s}>
              <Badge variant={scopeInfo[s]?.tier === "admin" ? "warning" : "outline"} title={`${s}: ${scopeInfo[s]?.detail ?? ""}`}>
                {scopeTitle(s)}
              </Badge>
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}
