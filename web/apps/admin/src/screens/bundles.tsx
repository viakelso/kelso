// Access bundles (05 Access bundles): a person's saved selections of connections, kept on the Devices page and chosen from
// when an agent gets a login. The login copies its connections, or follows the bundle: then each change here reaches it.

import { Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Dialog, Field, Input, PlainText, useStepUp } from "@kelso/ui";
import { ApiError, type Schemas } from "@kelso/sdk-ts";
import { useState } from "react";

import { allConnections } from "../lib/connection-names";
import { useSession } from "../lib/session";
import { ErrorAlert, newKey } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";

export type Bundle = Schemas["AccessBundle"];
type Entry = Schemas["AccessBundleEntry"];

/** usableIds are the connections of a bundle that a login can get now. */
export const usableIds = (b: Bundle) => b.entries.filter((e) => e.state === "usable").map((e) => e.connection);

const names = (of: { name: string }[]) => of.map((x) => x.name).join(", ");

const stateText: Record<Entry["state"], string> = { usable: "", unavailable: "not available to you now", removed: "removed" };

/** Entries names a bundle's connections; one that can't be used says so and why. */
function Entries({ b }: { b: Bundle }) {
  return (
    <ul className="flex flex-wrap gap-1" aria-label={`Connections of ${b.name}`}>
      {b.entries.map((e) => (
        <li key={e.connection}>
          <Badge variant={e.state === "usable" ? "outline" : "warning"}>
            {e.label ?? e.connection}
            {e.state === "usable" ? "" : ` (${stateText[e.state]})`}
          </Badge>
        </li>
      ))}
    </ul>
  );
}

/** Bundles is the section on Devices: with no bundle one button, else each bundle with the agents made from it. */
export function Bundles() {
  const { api } = useSession();
  const list = useLoad(() => api.listAccessBundles(), [api]);
  const [editing, setEditing] = useState<Bundle | "new" | null>(null);
  const [deleting, setDeleting] = useState<Bundle | null>(null);
  const remove = useAction(async (b: Bundle) => {
    try {
      await api.deleteAccessBundle(b);
    } catch (e) {
      if (e instanceof ApiError && e.code === "conflict") {
        // Who follows it changed: the dialog shows it as it is now before the person decides again.
        setDeleting((await api.listAccessBundles()).items.find((x) => x.id === b.id) ?? null);
        list.reload();
      }
      throw e;
    }
    setDeleting(null);
    list.reload();
  });
  const items = list.data?.items ?? [];
  return (
    <section aria-labelledby="devices-bundles" className="flex flex-col gap-2" data-testid="bundles">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="devices-bundles" className="text-lg font-semibold">
          Access bundles
        </h2>
        <Button size="sm" variant="outline" onClick={() => setEditing("new")}>
          New bundle
        </Button>
      </div>
      <p className="text-sm text-muted-foreground">Save connections you often give together, and choose them at once for each agent. Only you see your bundles.</p>
      <ErrorAlert error={list.error} />
      {items.length ? (
        <ul className="flex flex-col gap-2">
          {items.map((b) => (
            <li key={b.id}>
              <Card data-testid="bundle" data-id={b.id}>
                <CardHeader className="gap-1">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="flex min-w-0 flex-col gap-0.5">
                      <CardTitle className="text-base">
                        <PlainText escaped={b.name} max={64} />
                      </CardTitle>
                      {b.description ? (
                        <CardDescription>
                          <PlainText escaped={b.description} max={200} />
                        </CardDescription>
                      ) : null}
                    </div>
                    <div className="flex gap-2">
                      <Button size="sm" variant="outline" onClick={() => setEditing(b)} aria-label={`Edit ${b.name}`}>
                        Edit
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => {
                          remove.reset();
                          setDeleting(b);
                        }}
                        aria-label={`Delete ${b.name}`}
                      >
                        Delete
                      </Button>
                    </div>
                  </div>
                </CardHeader>
                <CardContent className="flex flex-col gap-2 text-sm">
                  <Entries b={b} />
                  {b.agents.length ? (
                    <p className="text-muted-foreground">
                      Agents made from it: <PlainText escaped={names(b.agents)} max={400} />
                    </p>
                  ) : null}
                  {b.followers.length ? (
                    <p>
                      Followed by: <PlainText escaped={names(b.followers)} max={400} />
                    </p>
                  ) : null}
                </CardContent>
              </Card>
            </li>
          ))}
        </ul>
      ) : null}
      {editing ? (
        <Edit
          key={editing === "new" ? "new" : editing.id}
          bundle={editing === "new" ? undefined : editing}
          onClose={() => setEditing(null)}
          onDone={() => {
            setEditing(null);
            list.reload();
          }}
        />
      ) : null}
      <Dialog open={deleting !== null} onClose={() => setDeleting(null)} title={`Delete the bundle ${deleting?.name ?? ""}?`} description="Agents that got a copy of it keep the connections they have.">
        {deleting?.followers.length ? <Losing b={deleting} /> : null}
        <ErrorAlert error={remove.error} />
        <div className="flex flex-wrap justify-end gap-2">
          <Button variant="outline" onClick={() => setDeleting(null)}>
            Cancel
          </Button>
          <Button variant="destructive" disabled={remove.busy} onClick={() => deleting && void remove.run(deleting)}>
            Delete bundle
          </Button>
        </div>
      </Dialog>
    </section>
  );
}

/** Losing says what each login that follows a bundle loses when it is deleted, and which of them then reach nothing. */
function Losing({ b }: { b: Bundle }) {
  const label = (id: string) => b.entries.find((e) => e.connection === id)?.label ?? id;
  return (
    <div className="flex flex-col gap-1 text-sm">
      <p>These follow it, and lose at once:</p>
      <ul className="flex flex-col gap-1" aria-label="What each login loses">
        {b.followers.map((f) => (
          <li key={f.id}>
            <PlainText escaped={f.name} max={64} />: {f.loses.length ? <PlainText escaped={f.loses.map(label).join(", ")} max={400} /> : f.only_this ? "nothing, it can use no connection now" : "nothing, it has all of it from elsewhere"}
            {f.only_this && f.loses.length ? <span className="font-medium"> (then reaches nothing)</span> : null}
          </li>
        ))}
      </ul>
    </div>
  );
}

function Edit({ bundle, onClose, onDone }: { bundle: Bundle | undefined; onClose: () => void; onDone: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const conns = useLoad(() => allConnections(api), [api]);
  const [name, setName] = useState(bundle?.name ?? "");
  const [description, setDescription] = useState(bundle?.description ?? "");
  const [picked, setPicked] = useState<string[]>(bundle?.entries.map((e) => e.connection) ?? []);
  const kept = (bundle?.entries ?? []).filter((e) => e.state !== "usable");
  const usable = (conns.data ?? []).filter((c) => !c.no_access && (c.status === "active" || c.status === "pending") && !kept.some((e) => e.connection === c.id));
  // One passkey for all logins that follow. Who they are is read again when one began to follow after this page was loaded.
  const update = async (was: Bundle, body: Schemas["AccessBundleUpdate"]) => {
    const added = picked.filter((id) => !was.entries.some((e) => e.connection === id)).map((id) => usable.find((c) => c.id === id)?.label ?? id);
    let followers = was.followers;
    if (!added.length || !followers.length) {
      try {
        return await api.updateAccessBundle(was.id, body);
      } catch (e) {
        if (!(e instanceof ApiError && e.code === "step_up_required")) throw e;
        followers = (await api.listAccessBundles()).items.find((b) => b.id === was.id)?.followers ?? [];
      }
    }
    return api.updateAccessBundle(
      was.id,
      body,
      stepUp({
        title: "Add to a bundle that logins follow",
        lines: [
          { label: "Bundle", value: was.name },
          { label: "Added", value: added.join(", ") },
          { label: "Reaches at once", value: `${names(followers)}, and what these have lent to others` },
        ],
      }),
    );
  };
  const save = useAction(async () => {
    const body = { name: name.trim(), ...(description.trim() ? { description: description.trim() } : {}), entries: picked.map((connection) => ({ connection })) };
    if (bundle) await update(bundle, { ...body, version: bundle.version });
    else await api.createAccessBundle(body, newKey());
    onDone();
  });
  const tick = (id: string, on: boolean) => setPicked(on ? [...picked, id] : picked.filter((x) => x !== id));
  return (
    <Dialog
      open
      onClose={onClose}
      title={bundle ? `Edit ${bundle.name}` : "New access bundle"}
      description={
        bundle
          ? `${bundle.followers.length ? `Changes reach these at once, and you confirm what you add: ${names(bundle.followers)}. ` : ""}Agents that got a copy keep what they have. To take a connection from all agents at once, disable it.`
          : "A bundle gives no access by itself. You choose it when you give an agent a login."
      }
    >
      <form
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          void save.run();
        }}
      >
        <Field label="Name" htmlFor="bundle-name">
          <Input id="bundle-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={64} placeholder="work" required />
        </Field>
        <Field label="Description (optional)" htmlFor="bundle-description">
          <Input id="bundle-description" value={description} onChange={(e) => setDescription(e.target.value)} maxLength={200} />
        </Field>
        <fieldset className="flex flex-col gap-1">
          <legend className="mb-1 text-sm font-medium">Connections</legend>
          <ErrorAlert error={conns.error} />
          {usable.map((c) => (
            <label key={c.id} className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={picked.includes(c.id)} onChange={(e) => tick(c.id, e.target.checked)} />
              <span className="font-mono">{c.label}</span>
            </label>
          ))}
          {kept.map((e) => (
            <label key={e.connection} className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={picked.includes(e.connection)} onChange={(x) => tick(e.connection, x.target.checked)} />
              <span>
                <span className="font-mono">{e.label ?? e.connection}</span> ({stateText[e.state]})
              </span>
            </label>
          ))}
          {conns.data && !usable.length && !kept.length ? <p className="text-sm text-muted-foreground">You have no connection to save yet.</p> : null}
        </fieldset>
        <ErrorAlert error={save.error} />
        <div className="flex flex-wrap justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={save.busy || !name.trim() || !picked.length}>
            Save bundle
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
