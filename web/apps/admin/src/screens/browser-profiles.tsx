import { ApiError, type Schemas } from "@kelso/sdk-ts";
import { Button, Card, CardContent, CardHeader, CardTitle, Field, Input, PlainText, Select, Textarea, useStepUp } from "@kelso/ui";
import { useState } from "react";

import { mayRead } from "../lib/home";
import { profileName, profileNameRule } from "../lib/profile-name";
import { Link, p, useRouter } from "../lib/router";
import { useInstall, useSession } from "../lib/session";
import { BackLink, Choice, Command, ErrorAlert, Loading, Page, when } from "../lib/ui";
import { BrowserSetup } from "./browser-setup";
import { MadeNameField } from "./made-name";
import { useAction, useLoad, usePoll } from "../lib/use-async";

type Profile = Schemas["BrowserProfile"];

export function BrowserProfiles({ website = false }: { website?: boolean }) {
  const { api, me } = useSession();
  const { loc, navigate } = useRouter();
  const stepUp = useStepUp();
  const profiles = useLoad(() => api.listBrowserProfiles(), [api]);
  const hostInfo = useLoad(async () => {
    try { return await api.listBrowserHosts(); }
    catch (e) { if (e instanceof ApiError && e.status === 403) return undefined; throw e; }
  }, [api]);
  const knownWorkers = (hostInfo.data?.items ?? []).filter((h) => h.scope === "shared" || h.owner === me?.principal);
  const [typedName, setTypedName] = useState("");
  const label = profileName(typedName);
  const [worker, setWorker] = useState("");
  const [shared, setShared] = useState(false);
  const mayShare = mayRead(me?.scopes, "sharedConnections") && me?.roles.some((r) => r === "owner" || r === "admin") && profiles.data?.workers.some((w) => w.scope === "shared");
  const workers = (profiles.data?.workers ?? []).filter((w) => !shared || w.scope === "shared");
  const chosen = workers.find((h) => h.id === (worker || loc.query.get("worker"))) ?? (workers.length === 1 ? workers[0] : undefined);
  const create = useAction(async () => {
    if (!chosen) throw new Error("Choose a worker");
    const body = { label, shared, worker: chosen.id };
    const made = await api.createBrowserProfile(body, stepUp({
      title: "Create a browser profile",
      lines: [
        { label: "Name", value: label },
        { label: "Worker", value: chosen.name },
        ...(chosen.operator ? [{ label: "Recorded worker operator", value: chosen.operator }] : []),
        { label: "Sites", value: "All public sites" },
        { label: "Who it belongs to", value: shared ? "The workspace" : "You" },
        { label: "Agent access", value: "Your existing connection permissions apply" },
      ],
    }));
    navigate(p`/browser-profiles/${made.id}` + (website ? "?website=1" : ""));
  });
  return (
    <Page title={website ? "Website accounts" : "Browser profiles"} description={website ? "Sign in to a website without an API, then let an agent use that signed-in account." : "Your saved browsers, ready for your agents."}>
      {website ? <BackLink to="/connections">Accounts</BackLink> : null}
      <ErrorAlert error={profiles.error ?? hostInfo.error ?? create.error} />
      {profiles.loading && !profiles.data ? <Loading what="browser profiles" /> : null}
      <ul className="flex flex-col gap-3">
        {profiles.data?.items.map((v) => (
          <li key={v.id}>
            <Link to={p`/browser-profiles/${v.id}` + (website ? "?website=1" : "")}>{v.label}</Link> · {profileState(v)}
            {v.deletion_requested_at && !v.deleted_at ? " · data deletion unconfirmed" : ""}
          </li>
        ))}
      </ul>
      <WorkerRecovery workers={knownWorkers} usable={(profiles.data?.workers.length ?? 0) > 0} chosen={chosen?.id} reload={() => { hostInfo.reload(); profiles.reload(); }} />
      {website && (!profiles.data || hostInfo.loading) ? null : website && workers.length === 0 ? (knownWorkers.length ? null : <BrowserSetup />) : <Card>
        <CardHeader><CardTitle>{website ? "Connect a website" : "New profile"}</CardTitle></CardHeader>
        <CardContent className="flex flex-col gap-3">
          <ProfileNameField value={typedName} onChange={setTypedName} placeholder="my-shop" />
          {mayShare ? (
            <Field label="Who it belongs to" htmlFor="profile-scope">
              <Select id="profile-scope" value={shared ? "shared" : "personal"} onChange={(e) => { setShared(e.target.value === "shared"); setWorker(""); }}>
                <option value="personal">You</option>
                <option value="shared">The workspace</option>
              </Select>
            </Field>
          ) : null}
          {workers.length > 1 ? (
            <Field label="Worker" htmlFor="profile-worker">
              <Select id="profile-worker" value={chosen?.id ?? ""} onChange={(e) => setWorker(e.target.value)}>
                <option value="">Choose a worker</option>
                {workers.map((h) => <option key={h.id} value={h.id}>{h.name} · {h.scope}</option>)}
              </Select>
            </Field>
          ) : workers.length === 1 ? <p>Worker: {workers[0]!.name}</p> : hostInfo.loading || knownWorkers.length ? null : <BrowserSetup />}
          {chosen?.operator ? <p>Recorded worker operator: <PlainText text={chosen.operator} /></p> : null}
          <p>Sign-ins stay on that machine. An agent that may open this profile can act as whoever is signed in there.</p>
          <Button disabled={create.busy || !label || !chosen} onClick={() => void create.run()}>{website ? "Connect website" : "Create profile"}</Button>
        </CardContent>
      </Card>}
      {website ? null : <WorkerPause workers={knownWorkers} reload={() => { hostInfo.reload(); profiles.reload(); }} />}
    </Page>
  );
}

/** ProfileNameField takes any name; the form sends profileName(value). */
function ProfileNameField({ value, onChange, placeholder }: { value: string; onChange: (typed: string) => void; placeholder?: string }) {
  return <MadeNameField id="profile-name" label="Name" hint={profileNameRule} will="It will be called" made={profileName} value={value} onChange={onChange} placeholder={placeholder} />;
}

/** mayManageWorker: an owner or admin manages every worker, a member their own. The gateway decides. */
function mayManageWorker(me: ReturnType<typeof useSession>["me"], w: Schemas["BrowserHost"]) {
  return mayRead(me?.scopes, "brokers") || w.scope === "personal" && w.owner === me?.principal && mayRead(me?.scopes, "health");
}

/** WorkerPause stops a whole worker, unlike Pause on a profile's page. WorkerRecovery resumes it. */
function WorkerPause({ workers, reload }: { workers: Schemas["BrowserHost"][]; reload: () => void }) {
  const { api, me } = useSession();
  const stepUp = useStepUp();
  const [unreached, setUnreached] = useState("");
  const pause = useAction(async (w: Schemas["BrowserHost"]) => {
    setUnreached("");
    const r = await api.pauseBrowserHost(w.id, stepUp({
      title: "Pause browser worker",
      lines: [
        { label: "Worker", value: w.name },
        { label: "Stops", value: `Every profile on this worker${w.scope === "shared" ? ", also other people's" : ""}, until it is resumed. Who uses one of its browsers now loses the connection.` },
        { label: "Keeps", value: "The profiles and their saved sign-ins stay on its machine." },
      ],
    }));
    if (r.unreached.length) setUnreached(w.id);
    reload();
  });
  const mine = workers.filter((w) => w.status === "active" && mayManageWorker(me, w));
  const ending = workers.find((w) => w.id === unreached && w.status === "paused");
  if (!mine.length && !ending && !pause.error) return null;
  return <Card data-testid="worker-pause">
    <CardHeader><CardTitle>Browser workers</CardTitle></CardHeader>
    <CardContent className="flex flex-col gap-3">
      <ErrorAlert error={pause.error} />
      {ending ? <p role="status"><PlainText text={ending.name} /> is paused. A part of the gateway has not confirmed it yet; connections there end within 30 seconds.</p> : null}
      {mine.length ? <p>Pausing a worker stops every profile on it. To stop one account only, open its page and pause it there.</p> : null}
      {mine.map((w) => <div key={w.id}><Button variant="outline" disabled={pause.busy} onClick={() => void pause.run(w)}>Pause worker <PlainText text={w.name} /></Button></div>)}
    </CardContent>
  </Card>;
}

function WorkerRecovery({ workers, usable, chosen, reload }: { workers: Schemas["BrowserHost"][]; usable: boolean; chosen: string | undefined; reload: () => void }) {
  const { api, me } = useSession();
  const stepUp = useStepUp();
  const resume = useAction(async (worker: Schemas["BrowserHost"]) => {
    await api.resumeBrowserHost(worker.id, stepUp({ title: "Resume browser worker", lines: [{ label: "Worker", value: worker.name }] }));
    reload();
  });
  const withdrawn = usable ? [] : workers.filter((w) => w.status === "removed" || w.status === "gone");
  return <div className="flex flex-col gap-3">
    <ErrorAlert error={resume.error} />
    {workers.filter((w) => w.status === "paused" || w.status === "pending" || w.id === chosen && w.status === "active" && w.last_connection === 0).map((w) => {
      const mayResume = mayManageWorker(me, w);
      return <div key={w.id} className="flex flex-col gap-2">
        <p><PlainText text={w.name} />: {w.status === "active" ? "No worker connection has been accepted yet. Check Docker and the network on that machine." : w.status === "paused" ? "Paused." : "Waiting for enrolment. Finish setup on its machine."}</p>
        {w.status === "paused" ? mayResume ? <Button disabled={resume.busy} onClick={() => void resume.run(w)}>Resume <PlainText text={w.name} /></Button> : <p>Ask the worker's operator or a workspace owner or administrator to resume it.</p> : w.status === "pending" ? <BrowserSetup workerName={w.name} /> : null}
      </div>;
    })}
    {withdrawn.length ? <div className="flex flex-col gap-2">
      <p>Withdrawn workers: {withdrawn.map((w, i) => <span key={w.id}>{i ? ", " : ""}<PlainText text={w.name} /></span>)}. Profiles on them can&apos;t be opened any more. For new profiles, set up a worker.</p>
      <BrowserSetup compact workerName={withdrawn.length === 1 ? withdrawn[0]!.name : undefined} />
    </div> : null}
  </div>;
}

export function BrowserProfileDetail({ id }: { id: string }) {
  const { api } = useSession();
  const { loc } = useRouter();
  const profile = useLoad(async ({ background }): Promise<{ profile?: Profile; review?: Schemas["BrowserProfileReleaseReview"] }> => {
    const client = background ? api.background : api;
    try {
      return { profile: await client.getBrowserProfile(id) };
    } catch (e) {
      if (!(e instanceof ApiError && e.code === "not_found")) throw e;
      return { review: await client.getBrowserProfileUncertain(id) };
    }
  }, [api, id]);
  const v = profile.data?.profile;
  usePoll(() => {
    if (v?.deletion_requested_at && !v.deleted_at) profile.reload({ background: true });
  }, 5_000);
  return (
    <Page title={v?.label ?? (profile.data?.review ? "Review uncertain browser" : "Browser profile")}>
      <BackLink to={loc.query.has("website") ? "/connections/website" : "/browser-profiles"}>{loc.query.has("website") ? "Website accounts" : "Browser profiles"}</BackLink>
      <ErrorAlert error={profile.error} />
      {v ? <ProfilePage key={`${v.label}:${v.status}:${v.hosts.join(",")}`} v={v} reload={profile.reload} /> : profile.data?.review ? <ReleaseOnly id={id} review={profile.data.review} reload={profile.reload} /> : profile.loading ? <Loading what="browser profile" /> : null}
    </Page>
  );
}

function ReleaseOnly({ id, review, reload }: { id: string; review: Schemas["BrowserProfileReleaseReview"]; reload: () => void }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const release = useAction(async (run: string) => {
    await api.releaseBrowserProfile(id, run, stepUp({
      title: "Release uncertain browser profile",
      lines: [
        { label: "Run", value: run },
        { label: "Risk", value: "The old browser may still run. Two browsers can overwrite or mix the profile's state. Release only if you accept this risk." },
      ],
    }));
    reload();
  });
  return <>
    <ErrorAlert error={release.error} />
    {review.uncertain.length === 0 ? <p>No uncertain runs need a manual release.</p> : null}
    {review.uncertain.map((u) => <Card key={u.run || "worker"}><CardContent className="flex flex-col gap-3">
      <p>Run <PlainText text={u.run || "awaiting its worker"} />. End unconfirmed since {when(u.since)}: {u.reason}.</p>
      {u.released_by ? <p>Already released by <PlainText text={u.released_by} />; the gateway still asks the old browser to end.</p> : u.run ? <Button variant="outline" disabled={release.busy} onClick={() => void release.run(u.run)}>Release uncertain browser</Button> : <p>The profile waits for its worker.</p>}
    </CardContent></Card>)}
  </>;
}

function ProfilePage({ v, reload }: { v: Profile; reload: () => void }) {
  const { api, me } = useSession();
  const install = useInstall();
  const { loc, navigate } = useRouter();
  const stepUp = useStepUp();
  const [typedName, setTypedName] = useState(v.label);
  const label = profileName(typedName);
  const [sites, setSites] = useState(v.hosts.join("\n"));
  const [all, setAll] = useState(v.hosts.includes("*"));
  const action = useAction(async (change: { label?: string; hosts?: string[]; paused?: boolean; dismiss?: boolean }) => {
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
    if (change.dismiss) navigate(loc.query.has("website") ? "/connections/website" : "/browser-profiles");
    else reload();
  });
  const remove = useAction(async () => {
    await api.deleteBrowserProfile(v.id, stepUp({
      title: "Delete browser profile",
      lines: [
        { label: "Profile", value: v.label },
        { label: "Remove", value: "Access ends and sessions close. This cannot be undone." },
        { label: "Destroy", value: "Cookies and site storage on its worker. Deletion remains unconfirmed until the worker answers; it can be retried if the worker is unavailable or fails." },
        { label: "Keep", value: "Audit records and reserved names stay. Copies, snapshots and backups may remain. Data at a provider is kept there." },
      ],
    }));
    reload();
  });
  const release = useAction(async (run: string) => {
    await api.releaseBrowserProfile(v.id, run, stepUp({
      title: "Release uncertain browser profile",
      lines: [
        { label: "Profile", value: v.label },
        { label: "Run", value: run },
        { label: "Risk", value: "The old browser may still run. Two browsers can overwrite or mix the profile's state." },
      ],
    }));
    reload();
  });
  return (
    <>
      <ErrorAlert error={action.error ?? remove.error ?? release.error} />
      <p>{v.scope === "personal" ? v.owner === me?.principal ? "Yours." : "A personal profile." : "Shared with your workspace."} {profileState(v)}. {v.worker ? `Runs on ${v.worker_name || v.worker}.` : "Stored with its provider."}</p>
      {v.status === "active" && v.worker_status === "paused" ? <p>Nobody can open it or sign in until the worker is resumed on <Link to="/browser-profiles" className="underline underline-offset-2">Browser profiles</Link>. Its saved sign-ins stay.</p> : null}
      {v.status === "active" && ["removed", "gone", "leaving"].includes(v.worker_status ?? "") ? <p>This profile can&apos;t be opened any more. Make a new one on an active worker and sign in there.</p> : null}
      {v.operator ? <p>Recorded worker operator: <PlainText text={v.operator} />. This is the owner or approver recorded by kelso.</p> : null}
      {v.can_manage && v.status === "active" && v.worker ? <SignInProfile v={v} /> : null}
      {v.status !== "removed" ? <Command label="Open a browser for a Playwright MCP client:" command={`kelso browser open ${v.label} --purpose browse -- npx @playwright/mcp`} /> : null}
      {v.status !== "removed" && install?.private_ca ? <p>This gateway&apos;s certificate is not from a public authority. If the client refuses it, put <code>NODE_EXTRA_CA_CERTS=FILE</code> in front of the command. <code>FILE</code> is a copy, on the machine where the command runs, of the authority that signed the certificate. The installer keeps its own as <code>ca/kelso-ca.pem</code> in its folder. For a certificate of your own, take your authority&apos;s certificate, or the gateway&apos;s certificate itself if it is self-signed. The command then trusts that file for every site it visits.</p> : null}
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
            {u.released_by ? <p>Already released by <PlainText text={u.released_by} />; the gateway still asks the old browser to end.</p> : u.run && v.can_release ? <Button variant="outline" disabled={release.busy} onClick={() => void release.run(u.run)}>Release uncertain browser</Button> : <p>The profile stays with its worker. Ask its operator to reconnect it, or delete the profile.</p>}
          </CardContent>
        </Card>
      ))}
      {v.can_manage && v.status !== "removed" ? (
        <Card>
          <CardHeader><CardTitle>Settings</CardTitle></CardHeader>
          <CardContent className="flex flex-col gap-3">
            <ProfileNameField value={typedName} onChange={setTypedName} />
            <Button disabled={action.busy || !label || label === v.label} onClick={() => void action.run({ label })}>Rename</Button>
            <Button disabled={action.busy} onClick={() => void action.run({ paused: v.status !== "disabled" })}>{v.status === "disabled" ? "Resume" : "Pause"}</Button>
            <Link to="/settings/permissions">Connection permissions</Link>
            <p>Pausing ends current and waiting sessions of this profile. Resuming permits new requests under the existing connection permissions.{v.worker ? <> The worker and its other profiles go on; <Link to="/browser-profiles" className="underline underline-offset-2">Browser profiles</Link> can pause the whole worker.</> : null}</p>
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
      {v.dismissed_at ? <p>This removed profile was put away. Its record stays; this does not confirm data deletion.</p> : null}
      {v.can_manage && !v.deleted_at ? <Button variant="outline" disabled={remove.busy} onClick={() => void remove.run()}>{v.deletion_requested_at ? "Retry data deletion" : "Delete profile"}</Button> : null}
      {v.can_manage && v.status === "removed" && !v.deleted_at && !v.dismissed_at ? (
        <div className="flex flex-col gap-3">
          <p>Data deletion is unconfirmed. You can put this profile away from the list; its record stays without claiming that the data was destroyed.</p>
          <Button variant="outline" disabled={action.busy} onClick={() => void action.run({ dismiss: true })}>Put away this removed profile</Button>
        </div>
      ) : null}
    </>
  );
}

/** profileState is what a person can do with a profile, which also depends on the worker it is on. */
function profileState({ status, worker_status: worker }: Profile) {
  if (status === "active" && worker === "paused") return "Its worker is paused";
  if (status === "active" && worker === "pending") return "Its worker waits for approval";
  if (status === "active" && worker && worker !== "active") return "Its worker was withdrawn";
  if (status === "active") return "Ready to use";
  if (status === "disabled") return "Paused";
  if (status === "removed") return "Removed";
  return "Not ready to use";
}

/** startReviews is what the passkey confirms for each start; "" is an unused profile, which has nothing to choose. */
const startReviews = {
  "": "None: no browser has run on this profile yet.",
  clean: "Destroy existing cookies and site storage and start empty.",
  keep: "Keep existing cookies and site storage. Websites already signed in may identify you as that account. Scripts left by an agent may read what you enter.",
};

function SignInProfile({ v }: { v: Profile }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const session = useLoad(() => api.getBrowserProfileSignIn(v.id), [api, v.id]);
  const [existing, setExisting] = useState<"" | "clean" | "keep">("");
  const [minutes, setMinutes] = useState("15");
  const state = session.data;
  const ask = state?.used !== false;
  const choice = ask ? existing : "";
  const waits = !state && !session.error ? "Reading what the profile holds."
    : v.worker_status && v.worker_status !== "active" ? `${profileState(v)}.`
    : ask && !choice ? "First choose what happens to the existing sign-ins." : "";
  const running = Boolean(state?.session && state.state !== "ended" && state.state !== "ending");
  usePoll(() => { if (state?.session && state.state !== "ended") session.reload({ background: true }); }, 2_000);
  const start = useAction(async () => {
    try {
      await api.beginBrowserProfileSignIn(v.id, { length_s: Number(minutes) * 60, ...(choice ? { clean: choice === "clean" } : {}) }, stepUp({
        title: "Sign in to browser profile",
        lines: [
          { label: "Profile", value: v.label },
          { label: "Worker", value: v.worker_name || v.worker },
          ...(v.operator ? [{ label: "Recorded worker operator", value: v.operator }] : []),
          { label: "Existing sign-ins", value: startReviews[choice] },
          { label: "Session length", value: `${minutes} minutes` },
          { label: "Access", value: "Sign-ins stay on this worker. Agents allowed to open this profile can act as you." },
      ],
      }));
      setExisting("");
    } finally {
      session.reload();
    }
  });
  const finish = useAction(async () => { await api.endBrowserProfileSignIn(v.id); session.reload(); });
  const view = useAction(async () => {
    // Open synchronously from the person's click; the secret never goes to an external command or persistent link.
    const tab = window.open("about:blank", "_blank");
    if (!tab) throw new Error("Allow this page to open the live browser, then try again.");
    tab.opener = null;
    try {
      const grant = await api.openBrowserProfileViewer(v.id);
      const address = new URL(grant.address);
      if (address.origin !== window.location.origin || !address.pathname.startsWith("/browser-view/")) throw new Error("The viewer address does not belong to this gateway.");
      tab.location.replace(address.href);
    } catch (e) { tab.close(); throw e; }
  });
  return <Card>
    <CardHeader><CardTitle>Sign in to your accounts</CardTitle></CardHeader>
    <CardContent className="flex flex-col gap-3">
      <ErrorAlert error={session.error ?? start.error ?? view.error ?? finish.error} />
      {v.operator ? <p>The recorded worker operator is <PlainText text={v.operator} />. Whoever runs that machine can read or use its saved sign-ins.</p> : null}
      <p>If sign-in waits, check Docker and the network on that machine.</p>
      <p>Agents cannot use this profile while you sign in. Pictures and keystrokes are passed directly and are never saved in kelso.</p>
      {state && (running || state.state === "ending") ? <>
        <p role="status">{state.state === "ending" ? "Closing the browser and waiting for the worker to save your sign-ins." : `This sign-in session ends ${when(state.ends_at)}. Closing the live view does not end it.`}</p>
        {running ? <>
          {state.state !== "person" ? <p>The worker is starting your browser. The live view is available when it is ready.</p> : null}
          <Button disabled={view.busy || state.state !== "person"} onClick={() => void view.run()}>Go on with it</Button>
          <p>Go on with it opens the live browser again after a reload or lost connection. Finish it closes the browser and saves your sign-ins.</p>
          <Button variant="outline" disabled={finish.busy} onClick={() => void finish.run()}>Finish it</Button>
        </> : null}
      </> : <>
        {state?.state === "ended" ? <p role="status">{state.saved ? "The worker confirmed your sign-ins are saved. Agents with access can use them." : "The session ended without confirmation that your sign-ins were saved. Open it again to check before relying on them."}</p> : null}
        {state && ask || session.error ? <fieldset className="flex flex-col gap-2">
          <legend className="mb-1 text-sm font-medium">Existing sign-ins</legend>
          <Choice name="sign-in-existing" value="clean" checked={existing === "clean"} onChange={() => setExisting("clean")} title="Start empty" detail="Ends the saved sign-ins for all sites." />
          <Choice name="sign-in-existing" value="keep" checked={existing === "keep"} onChange={() => setExisting("keep")} title="Keep current sign-ins" detail="What an agent left behind in the browser stays too, and may read what you type." />
        </fieldset> : null}
        <Field label="Session length (minutes)" htmlFor="sign-in-minutes">
          <Input id="sign-in-minutes" type="number" min="1" max="240" value={minutes} onChange={(e) => setMinutes(e.target.value)} />
        </Field>
        {state?.busy ? <p>A browser already holds this profile. End it before signing in.</p> : null}
        {waits ? <p id="sign-in-waits">{waits}</p> : null}
        <Button aria-describedby={waits ? "sign-in-waits" : undefined} disabled={start.busy || !!waits || state?.busy || !Number.isInteger(Number(minutes)) || Number(minutes) < 1 || Number(minutes) > 240} onClick={() => void start.run()}>Start sign-in</Button>
      </>}
    </CardContent>
  </Card>;
}
