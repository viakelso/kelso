// Connect a CLI or agent (22 Screens: Connect a CLI or agent). Three things a person needs after the first sign-in:
// the exact `kelso login` line for this gateway, with its identity so the CLI pins it; the CLI builds this gateway
// serves, with their checksums; and a login for an agent, made here and shown once.

import { Alert, Badge, Button, Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle, Code, Field, Select, useStepUp } from "@kelso/ui";
import type { Schemas } from "@kelso/sdk-ts";
import { useEffect, useRef, useState } from "react";

import { accessEndText, endText, spanText } from "../lib/access-end-i18n";
import { inEffect } from "../lib/access-limits";
import { type Choice, keeps, limitOf, limitText, withLimit } from "../lib/agent-limits";
import { agentKey, agentName, loginFile, slug } from "../lib/agent-login";
import { allConnections } from "../lib/connection-names";
import { describe } from "../lib/errors";
import { identityOf, importCommand, loginCommand, pairCommand } from "../lib/install";
import { Link } from "../lib/router";
import { scopeInfo } from "../lib/scopes";
import { useInstall, useSession } from "../lib/session";
import { Command, ErrorAlert, Loading, Page, newKey } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { ConnectionLimit } from "./agent-limits";
import { AgentNameField } from "./agent-name";
import { usableIds } from "./bundles";
import { isManager } from "./users";

export function Connect() {
  const { api } = useSession();
  const identity = useLoad(async () => identityOf(await api.getDiscovery()), [api]);
  const origin = window.location.origin;
  const install = useInstall();
  const login = loginCommand(origin, identity.data, install);
  return (
    <Page title="Connect a CLI or agent" description="Give an agent a login of its own, or sign in the kelso CLI for yourself.">
      <Card>
        <CardHeader>
          <CardTitle>1. Get the CLI</CardTitle>
          <CardDescription>
            On the computer that runs kelso you have it: the installer put it beside the installation and printed its path, with Docker Compose <code>~/kelso/kelso</code>. For another computer, take a build from here and check its checksum before you run it.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Downloads />
        </CardContent>
      </Card>
      <Card data-testid="connect-pair">
        <CardHeader>
          <CardTitle>2. Pair an agent</CardTitle>
          <CardDescription>
            Run this where the agent works. The agent makes its own key there, and you confirm it here with your passkey: compare the names and the fingerprint. It reaches all of your own accounts unless you choose otherwise. You don&apos;t need to sign in the CLI for yourself.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {identity.data ? <Command command={pairCommand({ origin, identity: identity.data, name: "my-agent", directory: "~/.config/kelso-agent-my-agent" }, install)} label="Pair an agent" /> : identity.loading ? <Loading what="the gateway identity" /> : null}
          <p className="text-sm text-muted-foreground">The command then offers to set up Claude Code and codex. Put another name in place of <code>my-agent</code>, in both places, for a second agent.</p>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>3. Sign in the CLI for yourself (optional)</CardTitle>
          <CardDescription>
            Run this where the CLI is. It shows a code; confirm it on{" "}
            <Link to="/devices" className="underline underline-offset-2">
              Devices
            </Link>{" "}
            with your passkey.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {identity.loading && !identity.data ? <Loading what="the gateway identity" /> : <Command command={login} label="Sign in" />}
          <ErrorAlert error={identity.error} />
          {!install && identity.data ? <p className="text-sm text-muted-foreground">The install details have not loaded. With a local or private CA, add <Code>--tls-binding-only</Code> after checking the gateway identity against the installer.</p> : null}
          <p className="text-sm text-muted-foreground">
            <code>--gateway-identity</code> pins this gateway: from then on the CLI refuses any server at this address that can&apos;t prove it holds the identity key, whatever certificate it shows. If you didn&apos;t install the gateway yourself, check the identity
            with whoever did: the installer printed it as <q>Gateway identity</q>. To limit what the CLI may do, add <code>--scope</code>, for example <code>--scope &quot;ops:read catalog:read&quot;</code>.
          </p>
        </CardContent>
      </Card>
      <AgentLogin identity={identity.data} />
    </Page>
  );
}

const platformNames: Record<string, string> = { linux: "Linux", darwin: "macOS", windows: "Windows", freebsd: "FreeBSD" };
const archNames: Record<string, string> = { amd64: "x86-64", arm64: "ARM64" };

/** guessPlatform is the visitor's OS, from the user agent: only to put that build first. */
function guessPlatform(): string | undefined {
  const ua = navigator.userAgent;
  if (/Mac OS X|Macintosh/.test(ua)) return "darwin";
  if (/Windows/.test(ua)) return "windows";
  if (/Linux/.test(ua)) return "linux";
  return undefined;
}

/** downloadPath is where the gateway serves a build: built here from the platform enums, never the API's url. */
export function downloadPath(f: { os: string; arch: string }): string {
  if (!Object.hasOwn(platformNames, f.os) || !Object.hasOwn(archNames, f.arch)) throw new Error("unknown platform");
  return `/downloads/cli/${f.os}_${f.arch}/${f.os === "windows" ? "kelso.exe" : "kelso"}`;
}

/** licenceFiles are the licence and notice files a release carries: links are built from these names, never the API's. */
const licenceFiles = ["LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.txt"] as const;

/** save hands the person a file made in the page, through a short-lived blob: URL. */
function save(name: string, text: string) {
  const u = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = u;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(u), 0);
}

function Downloads() {
  const { api } = useSession();
  const list = useLoad(() => api.listCLIDownloads(), [api]);
  if (list.loading && !list.data) return <Loading what="downloads" />;
  if (list.error) return <ErrorAlert error={list.error} />;
  const items = (list.data?.items ?? []).filter((f) => Object.hasOwn(platformNames, f.os) && Object.hasOwn(archNames, f.arch));
  if (items.length === 0) {
    return (
      <Alert>
        This gateway offers no builds for other computers. Take <code>kelso</code> from the release you installed, and check it against that release&apos;s <code>SHA256SUMS</code>. Whoever runs the gateway can offer them here with <code>--cli-downloads</code>; the installer does that.
      </Alert>
    );
  }
  const licences = licenceFiles.filter((n) => list.data?.licenses?.includes(n));
  const mine = guessPlatform();
  const sorted = [...items].sort((a, b) => Number(b.os === mine) - Number(a.os === mine));
  return (
    <div className="flex flex-col gap-3">
      {list.data?.version ? (
        <p className="text-sm">
          Release <Code>{list.data.version}</Code>
        </p>
      ) : null}
      <ul className="divide-y rounded-md border">
        {sorted.map((f) => (
          <li key={f.url} className="flex flex-col gap-1 p-3 text-sm sm:flex-row sm:items-center sm:gap-3">
            <span className="flex min-w-40 items-center gap-2 font-medium">
              {platformNames[f.os] ?? f.os} {archNames[f.arch] ?? f.arch}
              {f.os === mine ? <Badge variant="secondary">this computer</Badge> : null}
            </span>
            <code className="min-w-0 grow break-all text-xs text-muted-foreground" title="SHA-256">
              {f.sha256}
            </code>
            {/* eslint-disable-next-line no-restricted-syntax -- a fixed same-origin path built from the two enums, checked by downloadPath */}
            <a href={downloadPath(f)} download={f.file} className="inline-flex h-8 shrink-0 items-center justify-center rounded-md border px-3 text-sm font-medium hover:bg-accent">
              Download ({(f.size / 1048576).toFixed(1)} MB)
            </a>
          </li>
        ))}
      </ul>
      <p className="text-sm text-muted-foreground">
        Check the file before running it: <code>sha256sum kelso</code> on Linux, <code>shasum -a 256 kelso</code> on macOS; the output must match the line above. Then <code>chmod +x kelso</code> and move it onto your <code>PATH</code>, e.g. <code>~/.local/bin</code>. All
        checksums:{" "}
        <a href="/downloads/cli/SHA256SUMS" className="underline underline-offset-2">
          SHA256SUMS
        </a>
        .
      </p>
      {licences.length > 0 ? (
        <p className="text-sm text-muted-foreground" data-testid="licences">
          Licences and third-party notices of these builds:{" "}
          {licences.map((n, i) => (
            <span key={n}>
              {i > 0 ? ", " : ""}
              {/* eslint-disable-next-line no-restricted-syntax -- a fixed same-origin path and a name from licenceFiles */}
              <a href={`/downloads/cli/licenses/${n}`} className="underline underline-offset-2">
                {n}
              </a>
            </span>
          ))}
          .
        </p>
      ) : null}
      <p className="text-sm text-muted-foreground" data-testid="checksum-scope">
        These checksums come from this gateway, like the files: they catch a broken download, not a gateway that serves something else. To verify a build for real, check its signatures and the signed <code>SHA256SUMS</code> from where the release is published, not from this page.
      </p>
    </div>
  );
}

export const ttls = [
  { value: "1h", label: "1 hour" },
  { value: "8h", label: "8 hours" },
  { value: "24h", label: "1 day" },
  { value: "168h", label: "7 days" },
];
/** ends are the ways a login ends (05 The clock), under the limits l where the reader may know them. The first is what happens when
 * nobody chooses. */
export const endsUnder = (l: ReturnType<typeof inEffect> | undefined) => [
  {
    value: "unused",
    title: "When it isn't used",
    detail: l
      ? `${l.unused ? `After ${spanText(l.unused)} without use.` : "No time without use is set here, so it stays until you end it."}${l.age ? ` After ${spanText(l.age)} in any case.` : ""}`
      : "After 30 days without use, unless whoever runs this gateway or your workspace set another time. An agent that works goes on.",
  },
  {
    value: "kept",
    title: "Only when I end it",
    detail: `For an agent that works rarely, such as once a quarter.${l?.kept ? ` Here it still ends after ${spanText(l.kept)} without use.` : ""}${l?.age ? ` ${l.kept ? "It" : "Here it"} ends after ${spanText(l.age)} in any case.` : ""}`,
  },
  { value: "chosen", title: "At a time I choose", detail: "For one job: it stops then, used or not." },
] as const satisfies readonly { value: string; title: string; detail: string }[];
export const defaultScopes = ["ops:read", "ops:write", "catalog:read", "approvals:wait"];
const optionalScopes = ["http:raw", "graphql:raw", "events:read", "events:watch", "content:release"];

export type Issued = { name: string; file: string; fileName: string; access?: Schemas["AccessEnd"] | undefined; scopes: string[]; connections: string; resources: string };

/** AgentLogin is the form, or the login it made. Each agent starts from an empty form: what was chosen for one is not carried to
 * the next. */
function AgentLogin({ identity }: { identity: string | undefined }) {
  const [issued, setIssued] = useState<Issued | null>(null);
  if (issued) return <IssuedLogin issued={issued} onDone={() => setIssued(null)} />;
  return <AgentForm identity={identity} setIssued={setIssued} />;
}

function AgentForm({ identity, setIssued }: { identity: string | undefined; setIssued: (next: (now: Issued | null) => Issued | null) => void }) {
  const { api, me } = useSession();
  const stepUp = useStepUp();
  const conns = useLoad(() => allConnections(api), [api]);
  const mayRead = !!me?.scopes.includes("admin:policy");
  const limits = useLoad(async () => (mayRead ? inEffect((await api.getAccessLimits()).data) : undefined), [api, mayRead]);
  const ends = endsUnder(limits.data);
  const bundles = useLoad(() => api.listAccessBundles(), [api]);
  const [name, setName] = useState("");
  const [all, setAll] = useState(false);
  const [picked, setPicked] = useState<string[]>([]); // connection ids: a login keeps them, whatever the connections are called later
  const [from, setFrom] = useState<string[]>([]); // ids of the bundles ticked; their connections count beside picked
  const [choices, setChoices] = useState<Readonly<Record<string, Choice | undefined>>>({}); // by connection id
  const [wasAll, setWasAll] = useState(false); // the list was made from all connections, to limit one
  const [follow, setFollow] = useState(false); // the login follows the bundles ticked, rather than getting a copy of them
  const [end, setEnd] = useState<"unused" | "kept" | "chosen">("unused");
  const [ttl, setTTL] = useState("8h");
  const [scopes, setScopes] = useState<string[]>(defaultScopes);
  const [resources, setResources] = useState<"both" | "api" | "mcp">("both");
  const list = useRef<HTMLUListElement>(null);
  // The button that made the list is gone, and the choices it offered are what comes next.
  useEffect(() => {
    if (wasAll) list.current?.querySelector("select")?.focus();
  }, [wasAll]);
  const usable = (conns.data ?? []).filter((c) => !c.no_access && (c.status === "active" || c.status === "pending"));
  const chosen = (bundles.data?.items ?? []).filter((b) => from.includes(b.id));
  // The list the person sees is the list sent: a bundle changed meanwhile changes nothing here.
  const sum = usable.filter((c) => picked.includes(c.id) || chosen.some((b) => usableIds(b).includes(c.id)));
  const held = (c: { id: string }) => chosen.some((b) => usableIds(b).includes(c.id));
  const follows = !all && follow && chosen.length > 0;
  const beside = sum.filter((c) => !held(c));
  const readOnly = !scopes.includes("ops:write");
  // Without any of these the login can't even read, so "only read" would promise too much.
  const reads = scopes.some((s) => s === "ops:read" || s === "http:raw" || s === "graphql:raw");
  // A limit stands in the login's own list, and what a followed bundle holds isn't in it.
  const chosenLimits = readOnly ? [] : (follows ? beside : sum).flatMap((c) => (limitOf(choices[c.id]) ? [{ ...c, limit: limitOf(choices[c.id])! }] : []));
  const limited = all ? [] : chosenLimits;
  const may = Object.fromEntries(limited.map((c) => [c.id, c.limit]));
  const reaches = (may?: Readonly<Record<string, readonly string[]>>) => {
    const labels = (of: typeof sum) => of.map((c) => withLimit(c.label, may?.[c.id])).join(", ");
    if (all) return "all you can use, also ones added later";
    if (!follows) return labels(sum);
    return `${labels(sum.filter(held))} (in ${chosen.map((b) => b.name).join(", ")} now), and what you add there later${beside.length ? `; always: ${labels(beside)}` : ""}`;
  };
  // A following login is given no list of what the bundles hold: it would keep what is taken out of them later.
  const own = follows ? beside : sum;
  const reached = all ? {} : { ...(follows ? { follow: chosen.map((b) => ({ bundle: b.id, version: b.version })) } : {}), ...(own.length ? { connections: own.map((c) => c.id) } : {}), ...(limited.length ? { may } : {}) };
  const create = useAction(async () => {
    const n = agentName(name);
    const key = await agentKey();
    const agent = await api.createAgent(n, key.jkt, newKey(), all || follows ? [] : from);
    let made = false;
    try {
      const res = resources === "both" ? undefined : ([resources] as ("api" | "mcp")[]);
      const ordered = [...defaultScopes, ...optionalScopes].filter((s) => scopes.includes(s));
      const l = await api.createAgentLogin(
        agent.id,
        { ...(end === "chosen" ? { ttl } : end === "kept" ? { until_ended: true } : {}), ...reached, scopes: ordered, ...(res ? { resources: res } : {}) },
        stepUp({
          title: "Give an agent a login",
          lines: [
            { label: "Agent", value: n },
            { label: "Connections", value: reaches() },
            ...limited.map((c) => ({ label: c.label, value: limitText(c.limit) })),
            ...(readOnly ? [{ label: "It may", value: reads ? "only read" : "neither read nor change anything through connections" }] : []),
            { label: "Scopes", value: ordered.join(" ") },
            { label: "Ends", value: end === "chosen" ? `after ${ttls.find((t) => t.value === ttl)?.label ?? ttl} at the latest` : end === "kept" ? "only when you end it, or at a maximum of this gateway or your workspace" : "when it isn't used, if this gateway or your workspace sets a time for that" },
          ],
        }),
      );
      made = true;
      if (!keeps(limited, l.may)) throw new Error("This gateway doesn't know limits for single connections, and made a login without them. Update the gateway, or choose “only read”.");
      const file = JSON.stringify(loginFile(window.location.origin, identity, key, l), null, 2) + "\n";
      setIssued(() => ({ name: n, file, fileName: `kelso-agent-${slug(n)}.json`, scopes: l.scopes, connections: reaches(l.may), resources }));
      // The end comes from the gateway: only that knows the limits of whoever runs it. The file, which is shown once, doesn't
      // wait for it.
      void api.listSignedInDevices().then(
        (d) => setIssued((now) => now && (now.file === file ? { ...now, access: d.items.find((x) => x.id === agent.id)?.access } : now)),
        () => undefined,
      );
    } catch (e) {
      // The agent is registered but the person gets no login for it: remove it, which also ends a login that was made.
      try {
        await api.deleteAgent(agent.id);
      } catch {
        throw new Error(`${describe(e)} The agent “${n}” couldn't be removed again${made ? " and has that login: remove it on Devices." : ": if Devices shows it, remove it there."}`, { cause: e });
      }
      if (follows) bundles.reload(); // one that changed since it was shown is refused: show it as it is now
      throw e;
    }
  });
  const valid = agentName(name) !== "" && (all || sum.length > 0) && limited.every((c) => c.limit.length > 0) && scopes.length > 0;
  return (
    <Card>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void create.run();
        }}
      >
        <CardHeader>
          <CardTitle>4. Make a login file for an agent (optional)</CardTitle>
          <CardDescription>
            For an agent that can&apos;t run the pairing command, or that should reach only some accounts. It gets its own key and a narrower login that ends by itself unless you say otherwise, so it never holds yours. From a signed-in CLI, <code>kelso agent token</code> does the same.
          </CardDescription>
          {me?.with_others ? (
            <CardDescription data-testid="outlasts-hint">
              It is yours and ends when you leave. For automation that has to outlast a person, make it the workspace&apos;s from the start:{" "}
              {isManager(me) ? (
                <Link to="/team/agents" className="underline underline-offset-2">
                  Agents of the workspace
                </Link>
              ) : (
                "an owner or admin does that on the Team page"
              )}
              .
            </CardDescription>
          ) : null}
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <AgentNameField id="agent-name" value={name} onChange={setName} hint="Shown on Devices and in the audit log." placeholder="triage-bot" />
          <fieldset className="flex flex-col gap-2">
            <legend className="text-sm font-medium">Connections it may use</legend>
            <label className="flex items-center gap-2 text-sm">
              <input
                type="radio"
                name="agent-conns"
                checked={!all}
                onChange={() => {
                  setAll(false);
                  setWasAll(false);
                }}
              />{" "}
              Only these
            </label>
            {!all ? (
              conns.loading && !conns.data ? (
                <Loading what="connections" />
              ) : usable.length ? (
                <>
                  {bundles.data?.items.length ? (
                    <fieldset className="ms-6 flex flex-col gap-1" data-testid="agent-bundles">
                      <legend className="mb-1 text-sm text-muted-foreground">From your bundles</legend>
                      {bundles.data.items.map((b) => {
                        const left = b.entries.filter((e) => e.state !== "usable");
                        return (
                          <label key={b.id} className="flex items-start gap-2 text-sm">
                            <input
                              type="checkbox"
                              className="mt-0.5"
                              disabled={!usableIds(b).length}
                              checked={from.includes(b.id)}
                              onChange={(e) => setFrom(e.target.checked ? [...from, b.id] : from.filter((x) => x !== b.id))}
                            />
                            <span>
                              <span className="font-medium">{b.name}</span>
                              {left.length ? (
                                <span className="text-muted-foreground"> {usableIds(b).length ? `without ${left.map((e) => e.label ?? e.connection).join(", ")}, which can't be used now` : "nothing in it can be used now"}</span>
                              ) : null}
                            </span>
                          </label>
                        );
                      })}
                    </fieldset>
                  ) : null}
                  <ul ref={list} className="ms-6 flex flex-wrap gap-x-4 gap-y-1">
                    {usable.map((c) => (
                      <li key={c.id} className="flex flex-wrap items-center gap-2">
                        <label className="flex items-center gap-2 text-sm">
                          <input
                            type="checkbox"
                            checked={sum.includes(c)}
                            disabled={held(c)}
                            onChange={(e) => setPicked(e.target.checked ? [...picked, c.id] : picked.filter((x) => x !== c.id))}
                          />
                          <span className="font-mono">{c.label}</span>
                        </label>
                        {sum.includes(c) && !readOnly && !(follows && held(c)) ? <ConnectionLimit label={c.label} choice={choices[c.id]} onChange={(x) => setChoices({ ...choices, [c.id]: x })} /> : null}
                      </li>
                    ))}
                  </ul>
                  {chosen.length ? (
                    <>
                      <fieldset className="ms-6 flex flex-col gap-1" data-testid="agent-follow">
                        <legend className="mb-1 text-sm text-muted-foreground">When you change a bundle later</legend>
                        <label className="flex items-start gap-2 text-sm">
                          <input type="radio" name="agent-follow" className="mt-0.5" checked={!follow} onChange={() => setFollow(false)} />
                          <span>
                            <span className="font-medium">Stays as it is</span> <span className="text-muted-foreground">The agent keeps what the bundle holds now.</span>
                          </span>
                        </label>
                        <label className="flex items-start gap-2 text-sm">
                          <input type="radio" name="agent-follow" className="mt-0.5" checked={follow} onChange={() => setFollow(true)} />
                          <span>
                            <span className="font-medium">Follows its bundle</span> <span className="text-muted-foreground">What you add reaches the agent, and what you take out is gone at once, unless it also has it from elsewhere.</span>
                          </span>
                        </label>
                      </fieldset>
                      <p className="ms-6 text-sm" role="status" data-testid="agent-sum">
                        It can use: {reaches(may) || "nothing"}.
                      </p>
                      {follows && !readOnly ? (
                        <p className="ms-6 text-sm text-muted-foreground" data-testid="agent-follow-limits">
                          What comes from the bundle can&apos;t be limited one by one. “Only read” for everything can be chosen below.
                        </p>
                      ) : null}
                    </>
                  ) : null}
                  {!follows && sum.length && (limited.length || wasAll) ? (
                    <p className="ms-6 text-sm" role="status" data-testid="agent-exactly">
                      This agent gets exactly {sum.length === 1 ? "this connection" : `these ${sum.length} connections`}. Ones you add later aren&apos;t included.
                    </p>
                  ) : null}
                </>
              ) : (
                <p className="ms-6 text-sm text-muted-foreground">
                  No connections yet.{" "}
                  <Link to="/connections/new" className="underline underline-offset-2">
                    Add one
                  </Link>{" "}
                  first, or allow all.
                </p>
              )
            ) : null}
            <label className="flex items-center gap-2 text-sm">
              <input
                type="radio"
                name="agent-conns"
                checked={all}
                onChange={() => {
                  setAll(true);
                  setWasAll(false);
                }}
              />{" "}
              All connections you can use, now and later
            </label>
            {all && chosenLimits.length ? (
              <p className="ms-6 text-sm" role="status" data-testid="agent-limits-off">
                The limits you chose don&apos;t apply to all connections.
              </p>
            ) : null}
            {all && !readOnly && usable.length ? (
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="ms-6 self-start"
                onClick={() => {
                  setAll(false);
                  setWasAll(true);
                  setPicked(usable.map((c) => c.id));
                }}
              >
                Limit what it may do on some of them
              </Button>
            ) : null}
          </fieldset>
          <fieldset className="flex flex-col gap-1">
            <legend className="mb-1 text-sm font-medium">What it may do</legend>
            <div role="radiogroup" aria-label="It may" className="mb-2 flex flex-wrap gap-x-4 gap-y-1">
              <span className="text-sm">It may:</span>
              <label className="flex items-center gap-2 text-sm">
                <input type="radio" name="agent-may" checked={!readOnly} onChange={() => setScopes([...scopes, "ops:write"])} /> do what you may
              </label>
              <label className="flex items-center gap-2 text-sm">
                <input type="radio" name="agent-may" checked={readOnly} onChange={() => setScopes(scopes.filter((x) => x !== "ops:write"))} /> only read
              </label>
            </div>
            {[...defaultScopes, ...optionalScopes].filter((s) => s !== "ops:write").map((s) => (
              <label key={s} className="flex items-start gap-2 text-sm">
                <input type="checkbox" className="mt-0.5" checked={scopes.includes(s)} onChange={(e) => setScopes(e.target.checked ? [...scopes, s] : scopes.filter((x) => x !== s))} />
                <span>
                  <span className="font-medium">{scopeInfo[s]?.title ?? s}</span> <span className="text-muted-foreground">{scopeInfo[s]?.detail}</span>
                </span>
              </label>
            ))}
            {readOnly && !reads ? (
              <p className="mt-1 text-sm" role="status">
                Without “{scopeInfo["ops:read"]?.title}” it can&apos;t read anything there either.
              </p>
            ) : null}
            {readOnly && scopes.some((s) => s === "http:raw" || s === "graphql:raw") ? (
              <p className="mt-1 text-sm" role="status">
                Reading only: raw calls that change something are refused too, whatever the policy allows.
              </p>
            ) : null}
            <p className="mt-1 text-xs text-muted-foreground">Policy still decides each call, and asks you for approval where it says so. By itself, this login can't decide approvals or change settings.</p>
          </fieldset>
          <fieldset className="flex flex-col gap-2" data-testid="agent-end">
            <legend className="mb-1 text-sm font-medium">When the login ends</legend>
            <div className="grid gap-2 sm:grid-cols-3">
              {ends.map((x) => (
                <label key={x.value} className="flex items-start gap-2 rounded-md border p-3 text-sm">
                  <input type="radio" name="agent-end" className="mt-0.5" checked={end === x.value} onChange={() => setEnd(x.value)} />
                  <span className="flex flex-col gap-0.5">
                    <span className="font-medium">{x.title}</span>
                    <span className="text-muted-foreground">{x.detail}</span>
                  </span>
                </label>
              ))}
            </div>
            <p className="text-xs text-muted-foreground">You can end it on Devices at any time, and change this choice there. Whoever runs this gateway, and your workspace, may set a maximum that ends any login.</p>
          </fieldset>
          <div className="grid gap-3 sm:grid-cols-2">
            {end === "chosen" ? (
              <Field label="Login ends after" htmlFor="agent-ttl" hint="It stops working then, used or not.">
                <Select id="agent-ttl" value={ttl} onChange={(e) => setTTL(e.target.value)}>
                  {ttls.map((t) => (
                    <option key={t.value} value={t.value}>
                      {t.label}
                    </option>
                  ))}
                </Select>
              </Field>
            ) : null}
            <Field label="For" htmlFor="agent-res">
              <Select id="agent-res" value={resources} onChange={(e) => setResources(e.target.value as "both" | "api" | "mcp")}>
                <option value="both">kelso mcp and kelso call</option>
                <option value="mcp">kelso mcp only</option>
                <option value="api">kelso call only</option>
              </Select>
            </Field>
          </div>
          <ErrorAlert error={create.error} />
        </CardContent>
        <CardFooter>
          <Button type="submit" disabled={!valid || create.busy}>
            Create login with passkey
          </Button>
        </CardFooter>
      </form>
    </Card>
  );
}

export function IssuedLogin({ issued, at = { to: "/devices", label: "Devices" }, onDone }: { issued: Issued; at?: { to: "/devices" | "/team/agents"; label: string }; onDone: () => void }) {
  const [copied, setCopied] = useState(false);
  const install = useInstall();
  const dir = `~/.config/kelso-agent-${slug(issued.name)}`;
  const run = issued.resources === "api" ? "kelso call" : "kelso mcp";
  return (
    <Card data-testid="agent-login">
      <CardHeader>
        <CardTitle>Login for {issued.name}</CardTitle>
        <CardDescription>
          {issued.access ? `Ends: ${endText(issued.access)}.` : at.to === "/devices" ? accessEndText.en.onDevices : null} Connections: {issued.connections}. Scopes: {issued.scopes.join(" ")}.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <Alert variant="destructive">This is shown once. The file holds the agent&apos;s key and tokens: anyone who has it can act as the agent until the login ends. Import it, then delete it.</Alert>
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => save(issued.fileName, issued.file)}>Download {issued.fileName}</Button>
          <Button variant="outline" onClick={() => void navigator.clipboard?.writeText(issued.file).then(() => setCopied(true))}>
            {copied ? "Copied" : "Copy as text"}
          </Button>
        </div>
        <Command command={importCommand(window.location.origin, issued.fileName, dir, install)} label="Import it where the agent runs" />
        <Command command={`KELSO_CONFIG_DIR=${dir} ${run}`} label="Then run the agent with" />
        {issued.resources !== "api" ? <AgentMCPClients name={issued.name} /> : null}
        <p className="text-sm text-muted-foreground">
          It shows on{" "}
          <Link to={at.to} className="underline underline-offset-2">
            {at.label}
          </Link>
          , where you can {at.to === "/devices" ? "remove" : "end"} it at any time.
        </p>
      </CardContent>
      <CardFooter>
        <Button variant="outline" onClick={onDone}>
          Done
        </Button>
      </CardFooter>
    </Card>
  );
}


export function AgentMCPClients({ name, paired = false }: { name: string; paired?: boolean }) {
  const [copied, setCopied] = useState<string>();
  const cli = useInstall()?.cli;
  // Only the slug enters shell syntax; the original name may contain quotes or substitutions.
  const dir = `"$HOME/.config/kelso-agent-${slug(name)}"`;
  const commands = [
    { client: "Claude Code", command: `claude mcp add --scope user kelso --env KELSO_CONFIG_DIR=${dir} --transport stdio -- ${cli ?? "kelso"} mcp` },
    { client: "codex", command: `codex mcp add kelso --env KELSO_CONFIG_DIR=${dir} -- ${cli ?? "kelso"} mcp` },
  ];
  return (
    <div className="flex flex-col gap-3" data-testid="agent-mcp-clients">
      <p className="text-sm text-muted-foreground">{paired ? "These commands use the agent’s separate login directory. They never use your personal CLI login." : `After import${cli ? "" : ", with kelso on PATH"}, add it to your client. These commands use the imported agent login.`}</p>
      <p className="text-sm text-muted-foreground">
        They add kelso for every folder of yours. For one project only, run the Claude Code command in its folder with <code>--scope local</code> in place of <code>--scope user</code>; for codex, put the entry into the project&apos;s <code>.codex/config.toml</code>. If Claude Code says that kelso exists already, run <code>claude mcp remove --scope user kelso</code> first.
      </p>
      {commands.map(({ client, command }) => (
        <div key={client} className="flex flex-col gap-1.5">
          <span className="text-sm font-medium">{client}</span>
          <div className="flex items-start gap-2">
            <Code className="block grow p-2" data-command="">{command}</Code>
            <Button className="shrink-0" size="sm" variant="outline" aria-label={`Copy the ${client} command`} onClick={() => void navigator.clipboard?.writeText(command).then(() => setCopied(client))}>
              {copied === client ? "Copied" : "Copy"}
            </Button>
          </div>
        </div>
      ))}
    </div>
  );
}
