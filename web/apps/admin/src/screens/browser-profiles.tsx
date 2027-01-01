import { ApiError, type Schemas } from "@kelso/sdk-ts";
import { Button, Card, CardContent, CardHeader, CardTitle, Field, Input, PlainText, Select, Textarea, useStepUp } from "@kelso/ui";
import { useState } from "react";

import { Link, p, useRouter } from "../lib/router";
import { useSession } from "../lib/session";
import { BackLink, Command, ErrorAlert, Loading, Page, when } from "../lib/ui";
import { useAction, useLoad, usePoll } from "../lib/use-async";

type Profile = Schemas["BrowserProfile"];

export function BrowserProfiles() {
  const { api } = useSession();
  const { navigate } = useRouter();
  const stepUp = useStepUp();
  const profiles = useLoad(() => api.listBrowserProfiles(), [api]);
  const [label, setLabel] = useState("");
  const [worker, setWorker] = useState("");
  const create = useAction(async () => {
    const body = { label, shared: false, ...(worker ? { worker } : {}) };
    const made = await api.createBrowserProfile(body, stepUp({
      title: "Create a browser profile",
      lines: [
        { label: "Name", value: label },
        { label: "Sites", value: "All public sites" },
        { label: "Agent access", value: "Your existing connection permissions apply" },
      ],
    }));
    navigate(p`/browser-profiles/${made.id}`);
  });
  const workers = profiles.data?.workers ?? [];
  const chosen = workers.find((h) => h.id === worker) ?? (workers.length === 1 ? workers[0] : undefined);
  return (
    <Page title="Browser profiles" description="A profile keeps a browser's cookies and sign-ins on its worker. Agents use it with your existing connection permissions.">
      <ErrorAlert error={profiles.error ?? create.error} />
      {profiles.loading && !profiles.data ? <Loading what="browser profiles" /> : null}
      <ul className="flex flex-col gap-3">
        {profiles.data?.items.map((v) => (
          <li key={v.id}>
            <Link to={p`/browser-profiles/${v.id}`}>{v.label}</Link> · {v.status}
            {v.deletion_requested_at && !v.deleted_at ? " · data deletion unconfirmed" : ""}
          </li>
        ))}
      </ul>
      <Card>
        <CardHeader><CardTitle>New profile</CardTitle></CardHeader>
        <CardContent className="flex flex-col gap-3">
          <Field label="Name" htmlFor="profile-name">
            <Input id="profile-name" value={label} onChange={(e) => setLabel(e.target.value)} placeholder="personal" />
          </Field>
          {workers.length > 1 ? (
            <Field label="Worker" htmlFor="profile-worker">
              <Select id="profile-worker" value={worker} onChange={(e) => setWorker(e.target.value)}>
                <option value="">Choose a worker</option>
                {workers.map((h) => <option key={h.id} value={h.id}>{h.name} · {h.scope}</option>)}
              </Select>
            </Field>
          ) : workers.length === 1 ? <p>Worker: {workers[0]!.name}</p> : <Command label="Set up a worker on a machine you control:" command="kelso browser setup" />}
          {chosen?.operator ? <p>Recorded worker operator: <PlainText text={chosen.operator} /></p> : null}
          <p>All public sites are allowed. An empty profile can browse public pages straight away. Whoever may open it can act as its signed-in accounts. With Full access your agents can open it without asking; your existing rules still apply.</p>
          <Button disabled={create.busy || !label.trim() || workers.length === 0 || workers.length > 1 && !worker} onClick={() => void create.run()}>Create profile</Button>
        </CardContent>
      </Card>
    </Page>
  );
}

export function BrowserProfileDetail({ id }: { id: string }) {
  const { api } = useSession();
  const profile = useLoad(({ background }) => (background ? api.background : api).getBrowserProfile(id), [api, id]);
  usePoll(() => {
    if (profile.data?.deletion_requested_at && !profile.data.deleted_at) profile.reload({ background: true });
  }, 5_000);
  return (
    <Page title={profile.data?.label ?? "Browser profile"}>
      <BackLink to="/browser-profiles">Browser profiles</BackLink>
      <ErrorAlert error={profile.error} />
      {profile.data ? <ProfilePage key={`${profile.data.label}:${profile.data.status}:${profile.data.hosts.join(",")}`} v={profile.data} reload={profile.reload} /> : profile.loading ? <Loading what="browser profile" /> : null}
    </Page>
  );
}

function ProfilePage({ v, reload }: { v: Profile; reload: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const [label, setLabel] = useState(v.label);
  const [sites, setSites] = useState(v.hosts.join("\n"));
  const [all, setAll] = useState(v.hosts.includes("*"));
  const [deleting, setDeleting] = useState(false);
  const [releaseRun, setReleaseRun] = useState("");
  const action = useAction(async (change: { label?: string; hosts?: string[]; paused?: boolean }) => {
    try {
      await api.updateBrowserProfile(v.id, change);
    } catch (e) {
      if (!(e instanceof ApiError && e.code === "step_up_required")) throw e;
      await api.updateBrowserProfile(v.id, change, stepUp({
        title: "Change browser profile",
        lines: [
          { label: "Profile", value: v.label },
          ...Object.entries(change).map(([label, value]) => ({ label, value: Array.isArray(value) ? value.join(", ") : String(value) })),
        ],
      }));
    }
    reload();
  });
  const remove = useAction(async () => {
    await api.deleteBrowserProfile(v.id, stepUp({
      title: "Delete browser profile",
      lines: [
        { label: "Profile", value: v.label },
        { label: "Destroy", value: "Cookies and site storage on its worker; deletion remains unconfirmed until the worker answers" },
      ],
    }));
    setDeleting(false);
    reload();
  });
  const release = useAction(async () => {
    await api.releaseBrowserProfile(v.id, releaseRun, stepUp({
      title: "Release uncertain browser profile",
      lines: [
        { label: "Profile", value: v.label },
        { label: "Risk", value: "The old browser may still run. Two browsers can overwrite or mix the profile's state." },
      ],
    }));
    setReleaseRun("");
    reload();
  });
  return (
    <>
      <ErrorAlert error={action.error ?? remove.error ?? release.error} />
      <p>{v.scope} · {v.status} · worker {v.worker_name || v.worker || "at provider"}</p>
      {v.operator ? <p>Recorded worker operator: <PlainText text={v.operator} />. This is the owner or approver recorded by kelso.</p> : v.worker ? <p>The worker operator is not recorded.</p> : null}
      {v.status !== "removed" ? <Command label="Open a browser for an agent:" command={`kelso browser open ${v.label} --purpose "browse"`} /> : null}
      {v.deletion_requested_at ? (
        <p role="status">
          {v.deleted_at ? `The worker confirmed data deletion ${when(v.deleted_at)}.` : v.deletion_failed ? "The worker could not delete the data. Access is removed; retry deletion or ask its operator to delete it on the machine." : "Access is removed. Data deletion is unconfirmed until the worker answers."}
          {" "}Audit records and the deletion marker stay. Copies, snapshots and backups may remain.
        </p>
      ) : v.status === "removed" ? <p>{v.worker ? "Access is removed. Data deletion on the worker has not been confirmed. Use Delete profile to request it." : "Access is removed. Data held by a provider is kept there; remove it with that provider."}</p> : null}
      {v.uncertain.map((u) => (
        <Card key={u.run || "worker"}>
          <CardContent className="flex flex-col gap-3">
            <p>End unconfirmed since {when(u.since)}: {u.reason}. {u.until ? `The provider's guarantee ends ${when(u.until)}.` : "The profile waits for a confirmed end."}</p>
            {u.released_by ? <p>Already released by <PlainText text={u.released_by} />; the gateway still asks the old browser to end.</p> : u.run && v.can_release ? <Button variant="outline" onClick={() => setReleaseRun(u.run)}>Review manual release</Button> : <p>The profile stays with its worker. Ask its operator to reconnect it, or delete the profile.</p>}
          </CardContent>
        </Card>
      ))}
      {releaseRun ? (
        <Card>
          <CardContent className="flex flex-col gap-3">
            <p>The old browser may still run. Two browsers can overwrite or mix the profile's state. Release only if you accept this risk.</p>
            <Button disabled={release.busy} onClick={() => void release.run()}>Accept risk and release</Button>
            <Button variant="outline" onClick={() => setReleaseRun("")}>Cancel</Button>
          </CardContent>
        </Card>
      ) : null}
      {v.can_manage && v.status !== "removed" ? (
        <Card>
          <CardHeader><CardTitle>Settings</CardTitle></CardHeader>
          <CardContent className="flex flex-col gap-3">
            <Field label="Name" htmlFor="profile-name">
              <Input id="profile-name" value={label} onChange={(e) => setLabel(e.target.value)} />
            </Field>
            <Button disabled={action.busy || !label || label === v.label} onClick={() => void action.run({ label })}>Rename</Button>
            <Button disabled={action.busy} onClick={() => void action.run({ paused: v.status !== "disabled" })}>{v.status === "disabled" ? "Resume" : "Pause"}</Button>
            <Link to="/settings/permissions">Connection permissions</Link>
            <p>Pausing ends current and waiting sessions. Resuming permits new requests under the existing connection permissions.</p>
            {v.worker ? (
              <>
                <Field label="Allowed sites" htmlFor="profile-sites">
                  <Select id="profile-sites" value={all ? "all" : "named"} onChange={(e) => {
                    const next = e.target.value === "all";
                    setAll(next);
                    if (!next && sites === "*") setSites("");
                  }}>
                    <option value="all">All public sites</option>
                    <option value="named">Only named hosts</option>
                  </Select>
                </Field>
                {!all ? <Field label="Hosts, one per line" htmlFor="profile-hosts"><Textarea id="profile-hosts" value={sites} onChange={(e) => setSites(e.target.value)} placeholder="example.com" /></Field> : null}
                <p>Sites apply to the next session. All public sites excludes private addresses. An explicit host can reach a private address only if the worker operator permits it, so naming a new host needs a touch. A page allowed all public sites can send what it sees anywhere.</p>
                {v.hosts.includes("*") && v.hosts.length > 1 ? <p>Also explicitly named: <PlainText text={v.hosts.filter((h) => h !== "*").join(", ")} />. Saving All public sites removes these extra entries.</p> : null}
                <Button disabled={action.busy || !all && !sites.trim()} onClick={() => void action.run({ hosts: all ? ["*"] : sites.split(/\s+/).filter(Boolean) })}>Save sites</Button>
              </>
            ) : null}
          </CardContent>
        </Card>
      ) : null}
      {v.can_manage && !v.deleted_at ? deleting ? (
        <Card>
          <CardContent className="flex flex-col gap-3">
            <p>Remove access and end sessions. On an own worker this destroys the profile's cookies and site storage when the worker confirms deletion. If it is unavailable or fails, its data remains unconfirmed. This cannot be undone. Data at a provider is kept there.</p>
            <Button disabled={remove.busy} onClick={() => void remove.run()}>Delete profile and request data removal</Button>
            <Button variant="outline" onClick={() => setDeleting(false)}>Cancel</Button>
          </CardContent>
        </Card>
      ) : <Button variant="outline" onClick={() => setDeleting(true)}>{v.deletion_requested_at ? "Retry data deletion" : "Delete profile"}</Button> : null}
    </>
  );
}
