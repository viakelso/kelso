// Handing an agent over (05 Handing an agent over): on Devices its person offers it to the workspace, on Agents of the workspace an owner or
// admin accepts or declines. Nobody can do it in the person's place. Both are step-ups, and accepting ends at once what the old key began, so the
// dialogs say first what goes, what stays and what stops.

import { Alert, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Dialog, Field, Input, PlainText, useStepUp } from "@kelso/ui";
import type { Schemas } from "@kelso/sdk-ts";
import { useState } from "react";

import { allConnections } from "../lib/connection-names";
import { scopeTitle } from "../lib/scopes";
import { useSession } from "../lib/session";
import { ErrorAlert, Loading, relative, when } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { identityOf } from "../lib/install";
import { type Given, givenCode, KeyCode } from "./new-key";
import { isManager } from "./users";
import { bodyOf, type Choice, ChoiceFields, complete, HeldRoleRules, HandoverWarnings, type People, queryOf, reachOf, scopeChoices, wordsOf } from "./workspace-agents";

type Offer = Schemas["AgentOffer"];
type Device = Schemas["SignedInDevice"];

const stops = "Its key and all its logins, its helpers, what it is doing, and what waits for an approval. Its watches wait until somebody lets each go on.";
const offeredReach = (o: Offer) => reachOf({ every_shared: o.every_shared, connections: o.connections.map((c) => ({ ...c, usable: true })) });
const rights = (scopes: string[]) => scopes.map(scopeTitle).join(", ");
/** kept is what of an agent's scopes one of the workspace may have. */
const kept = (scopes: string[]) => scopes.filter((s) => s === "approvals:read" || scopeChoices.includes(s));

/** startOf is what the person's agent has now, as far as an agent of the workspace can have it. An agent that may use everything starts with
 * nothing chosen: what it is to keep is for its person to say. */
export function startOf(d: Pick<Device, "connections" | "may">, shared: { id: string }[]): Choice {
  const ids = (d.connections ?? []).filter((id) => shared.some((s) => s.id === id));
  return { every: false, ids, readOnly: ids.filter((id) => d.may?.[id]?.length === 1 && d.may[id][0] === "read") };
}

/** HandOver is the dialog in which a person offers an agent of theirs. The page holds it, not the agent's entry: an agent that is handed over
 * leaves the list while its code still shows. */
export function HandOver({ d, onClose, onDone }: { d: Device; onClose: () => void; onDone: () => void }) {
  const { api } = useSession();
  const shared = useLoad(async () => (await allConnections(api)).filter((c) => c.scope === "shared" && c.status === "active"), [api]);
  const [given, setGiven] = useState<Given | null>(null);
  const name = d.name || d.id;
  if (given)
    return (
      <Dialog open onClose={onClose} title={`${name} belongs to the workspace now`}>
        <KeyCode given={given} watches onDone={onClose} />
      </Dialog>
    );
  return (
    <Dialog open onClose={onClose} title={`Hand ${name} over to the workspace?`} description="For an agent that others rely on: it goes on when you leave. Nobody can do this in your place.">
      <ErrorAlert error={shared.error} />
      {shared.data ? <OfferForm d={d} name={name} shared={shared.data} onClose={onClose} onDone={onDone} onGiven={setGiven} /> : shared.error ? null : <Loading what="connections" />}
    </Dialog>
  );
}

function OfferForm({ d, name, shared, onClose, onDone, onGiven }: { d: Device; name: string; shared: Schemas["Connection"][]; onClose: () => void; onDone: () => void; onGiven: (g: Given) => void }) {
  const { api, me } = useSession();
  const stepUp = useStepUp();
  const manager = isManager(me);
  const [choice, setChoice] = useState<Choice>(() => startOf(d, shared));
  const [accept, setAccept] = useState(false);
  const [newName, setNewName] = useState("");
  const offer = useAction(async () => {
    // Read first: afterwards nothing may stand between the person and the only sight of the code.
    const identity = accept ? await identityOf(await api.getDiscovery()) : undefined;
    const as = accept ? newName.trim() : "";
    const r = await api.offerAgent(
      d.id,
      { ...bodyOf(choice), ...(accept ? { accept: true } : {}), ...(as ? { name: as } : {}) },
      stepUp({
        title: accept ? "Hand an agent over to the workspace" : "Offer an agent to the workspace",
        lines: [
          { label: "Agent", value: as ? `${name}, from now on ${as}` : name },
          { label: "Connections", value: wordsOf(choice, shared) },
          { label: "Rights", value: rights(kept(d.scopes)) },
          { label: "Afterwards", value: "It isn't yours: you can't take it back, and it goes on when you leave" },
        ],
      }),
    );
    if (r.key) onGiven(givenCode(r.key, d.id, as || name, identity));
    else onClose();
    onDone();
  });
  return (
    <form
      className="flex flex-col gap-3 text-sm"
      onSubmit={(e) => {
        e.preventDefault();
        void offer.run();
      }}
    >
      <ChoiceFields id={d.id} shared={shared} c={choice} set={setChoice} />
      {d.handover_named_connections ? <Alert data-testid="handover-action-limits">Its logins limit actions on individual connections. Choose named shared connections to keep those limits; every shared connection cannot keep them.</Alert> : null}
      {accept || me?.scopes.includes("admin:policy") ? (
        complete(choice) && me ? <HeldRoleRules query={{ ...queryOf(choice), handover_from: me.principal, handover_agent: d.id }} /> : null
      ) : (
        <p className="text-muted-foreground">Workspace rules about you no longer hold for the agent after handover; whoever accepts sees which rules change.</p>
      )}

      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
        <dt className="text-muted-foreground">It keeps</dt>
        <dd>{rights(kept(d.scopes)) || "nothing that an agent of the workspace may have"}</dd>
        <dt className="text-muted-foreground">Goes with it</dt>
        <dd>What it keeps on its machine, also what it read from your personal connections.</dd>
        <dt className="text-muted-foreground">Stays with you</dt>
        <dd>Your personal connections, and kelso&apos;s records, files and drafts of what it did so far.</dd>
        <dt className="text-muted-foreground">Stops then</dt>
        <dd>{stops}</dd>
      </dl>
      {manager ? (
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={accept} onChange={(e) => setAccept(e.target.checked)} /> Accept it for the workspace right away
        </label>
      ) : null}
      {accept ? (
        <>
          <NameField id="hand-over-name" now={name} value={newName} set={setNewName} />
        </>
      ) : (
        <p className="text-muted-foreground">It stays yours, as it is, until an owner or admin accepts it under Agents of the workspace. kelso doesn&apos;t tell them, so you do. The offer is open for 7 days, and you can take it back until then.</p>
      )}
      <ErrorAlert error={offer.error} />
      <div className="flex flex-wrap justify-end gap-2">
        <Button variant="outline" onClick={onClose}>
          Cancel
        </Button>
        <Button type="submit" disabled={!complete(choice) || offer.busy || !!d.handover_named_connections && choice.every}>
          {accept ? "Hand it over with passkey" : "Offer it with passkey"}
        </Button>
      </div>
    </form>
  );
}

const NameField = ({ id, now, value, set }: { id: string; now: string; value: string; set: (v: string) => void }) => (
  <Field label="Its name from then on" htmlFor={id} hint="Empty keeps the one it has. The workspace can't have two agents with one name.">
    <Input id={id} value={value} onChange={(e) => set(e.target.value)} maxLength={64} placeholder={now} />
  </Field>
);

/** OpenOffer is what a person's agent shows while it is offered. */
export function OpenOffer({ d, offer, onDone }: { d: Device; offer: Offer; onDone: () => void }) {
  const { api } = useSession();
  const back = useAction(async () => {
    await api.withdrawAgentOffer(d.id);
    onDone();
  });
  return (
    <Alert role="status" data-testid="open-offer" className="flex flex-col gap-2 text-sm">
      <span>
        You offer it to the workspace, with <PlainText escaped={offeredReach(offer)} max={2000} />. It stays yours until an owner or admin accepts it, at the latest {when(offer.expires_at)}.
      </span>
      {offer.requires_named_connections ? <span>Its logins have action limits on individual connections; the offer must name shared connections to keep them.</span> : null}
      <HandoverWarnings warnings={offer.policy_warnings} />
      <ErrorAlert error={back.error} />
      <span>
        <Button size="sm" variant="outline" disabled={back.busy} aria-label={`Take it back: the offer of ${d.name || d.id}`} onClick={() => void back.run()}>
          Take it back
        </Button>
      </span>
    </Alert>
  );
}

/** AgentOffers are the agents that their persons offer, for an owner or admin to answer. It shows nothing without one. */
export function AgentOffers({ people, onAccepted }: { people: People | undefined; onAccepted: () => void }) {
  const { api } = useSession();
  const list = useLoad(() => api.listAgentOffers(), [api]);
  const [accepting, setAccepting] = useState<Offer | null>(null);
  const [given, setGiven] = useState<{ name: string; code: Given } | null>(null);
  const decline = useAction(async (o: Offer) => {
    await api.declineAgentOffer(o.agent, { offer: o.id });
    list.reload();
  });
  const items = list.data?.items ?? [];
  return (
    <>
      <ErrorAlert error={list.error} />
      {items.length ? (
        <section aria-labelledby="offers-h" className="flex flex-col gap-2">
          <h2 id="offers-h" className="text-lg font-semibold">
            Offered to the workspace
          </h2>
          <ErrorAlert error={decline.error} />
          <ul className="flex flex-col gap-2">
            {items.map((o) => (
              <li key={o.id}>
                <Card data-testid="agent-offer" data-id={o.agent}>
                  <CardHeader className="gap-1">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="flex min-w-0 flex-col gap-0.5">
                        <CardTitle className="text-base">
                          <PlainText escaped={o.name} max={64} />
                        </CardTitle>
                        <CardDescription>
                          <PlainText text={people?.get(o.by)?.name ?? o.by} max={64} />
                          &apos;s agent, offered {relative(o.created_at)}, open until {when(o.expires_at)}
                        </CardDescription>
                      </div>
                      <div className="flex flex-wrap gap-2">
                        <Button size="sm" aria-label={`Accept ${o.name}`} onClick={() => setAccepting(o)}>
                          Accept
                        </Button>
                        <Button size="sm" variant="outline" disabled={decline.busy} aria-label={`Decline ${o.name}`} onClick={() => void decline.run(o)}>
                          Decline
                        </Button>
                      </div>
                    </div>
                  </CardHeader>
                  <CardContent className="flex flex-col gap-3 text-sm">
                    <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
                      <dt className="text-muted-foreground">Connections</dt>
                      <dd>
                        <PlainText escaped={offeredReach(o)} max={2000} />
                      </dd>
                      <dt className="text-muted-foreground">Rights</dt>
                      <dd>{rights(o.scopes)}</dd>
                    </dl>
                    {o.requires_named_connections ? <p className="text-muted-foreground">Its existing action limits require named shared connections.</p> : null}
                    <HandoverWarnings warnings={o.policy_warnings} />
                  </CardContent>
                </Card>
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      {accepting ? (
        <Accept
          o={accepting}
          by={people?.get(accepting.by)?.name ?? accepting.by}
          onClose={() => setAccepting(null)}
          onGiven={(name, code) => {
            setAccepting(null);
            setGiven({ name, code });
            list.reload();
            onAccepted();
          }}
        />
      ) : null}
      {given ? (
        <Dialog open onClose={() => setGiven(null)} title={`${given.name} belongs to the workspace now`}>
          <KeyCode given={given.code} watches onDone={() => setGiven(null)} />
        </Dialog>
      ) : null}
    </>
  );
}

function Accept({ o, by, onClose, onGiven }: { o: Offer; by: string; onClose: () => void; onGiven: (name: string, g: Given) => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const [newName, setNewName] = useState("");
  const accept = useAction(async () => {
    // Read first: afterwards nothing may stand between the person and the only sight of the code.
    const identity = await identityOf(await api.getDiscovery());
    const as = newName.trim();
    const code = await api.acceptAgentOffer(
      o.agent,
      { offer: o.id, ...(as ? { name: as } : {}) },
      stepUp({
        title: "Accept an agent for the workspace",
        lines: [
          { label: "Agent", value: as ? `${o.name}, from now on ${as}` : o.name },
          { label: "Offered by", value: by },
          { label: "Connections", value: offeredReach(o) },
          { label: "Rights", value: rights(o.scopes) },
        ],
      }),
    );
    onGiven(as || o.name, givenCode(code, o.agent, as || o.name, identity));
  });
  return (
    <Dialog open onClose={onClose} title={`Accept ${o.name} for the workspace?`} description="It belongs to the workspace from then on and has the rights below. You are who to ask about it, until you name another person.">
      <form
        className="flex flex-col gap-3 text-sm"
        onSubmit={(e) => {
          e.preventDefault();
          void accept.run();
        }}
      >
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
          <dt className="text-muted-foreground">Connections</dt>
          <dd>
            <PlainText escaped={offeredReach(o)} max={2000} />
          </dd>
          <dt className="text-muted-foreground">Rights</dt>
          <dd>{rights(o.scopes)}</dd>
          <dt className="text-muted-foreground">Stops at once</dt>
          <dd>{stops}</dd>
          <dt className="text-muted-foreground">Then</dt>
          <dd>You get a code. Somebody enters it on the agent&apos;s machine within 10 minutes, or takes a new one here.</dd>
        </dl>
        <HeldRoleRules query={o.every_shared ? { every_shared: true } : { connections: o.connections.map((c) => c.id) }} skip={!o.every_shared && !o.connections.length} />
        <HandoverWarnings warnings={o.policy_warnings} />
        {o.requires_named_connections ? <p>Its existing action limits require named shared connections.</p> : null}
        <NameField id="accept-name" now={o.name} value={newName} set={setNewName} />
        <ErrorAlert error={accept.error} />
        <div className="flex flex-wrap justify-end gap-2">
          <Button variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={accept.busy}>
            Accept with passkey
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
