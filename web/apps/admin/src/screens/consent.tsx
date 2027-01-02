// Consent for /oauth2/authorize (05 Authorization server, 22 Screens). `kelso login --admin` (or another
// first-party client) sends the browser here with the authorization request as the query. After sign-in, the page
// shows which client asks, from which of the user's signed-in devices (a loopback request is bound to its key), for
// which resource, level and scopes, and allows it with a passkey step-up bound to this decision, or denies it. The gateway checks the request again and returns where to send the browser.
// For a registered app (ADR-0031 §3) it also lists the connections the app may use, each with a checkbox: only the
// ones left ticked are sent, the step-up names them, and the gateway refuses any it didn't offer. Below them, the
// grant rules: services whose connections the user adds later join without asking, none ticked on a first consent.
// For the admin level (`kelso login --admin`) the user chooses how long the session lasts, up to the operator's cap:
// the choice is sent as kelso_ttl, the step-up names it, and the gateway records it in the audit log.

import { Alert, Badge, Button, Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle, Field, Input, PlainText, Select, useStepUp } from "@kelso/ui";
import type { Schemas } from "@kelso/sdk-ts";
import { useEffect, useMemo, useState } from "react";

import { accessEndText } from "../lib/access-end-i18n";
import { serviceName } from "../lib/actions";
import { useRouter } from "../lib/router";
import { scopeInfo, scopeTitle } from "../lib/scopes";
import { useSession } from "../lib/session";
import { ErrorAlert, relative, when } from "../lib/ui";
import { useAction } from "../lib/use-async";
import { useConfirmWords } from "../lib/confirm-words";

type Params = Schemas["AuthorizeParams"];
type TopSession = NonNullable<Schemas["AuthorizationConsent"]["top_session"]>;

const fields = ["response_type", "client_id", "redirect_uri", "code_challenge", "code_challenge_method", "state", "scope", "resource", "kelso_level", "dpop_jkt", "kelso_ticket"] as const;

/**
 * authorizeParams reads the authorization request from the page's query, as /oauth2/authorize received it. A
 * kelso_ttl that isn't a whole number of seconds is passed on as 0, which the gateway refuses, rather than dropped:
 * dropping it would quietly turn the request into one for the default length.
 */
export function authorizeParams(q: URLSearchParams): Params {
  const out: Record<string, string> = {};
  for (const f of fields) {
    const v = q.get(f);
    if (v !== null) out[f] = v;
  }
  const ttl = q.get("kelso_ttl");
  return {
    response_type: "",
    client_id: "",
    redirect_uri: "",
    code_challenge: "",
    code_challenge_method: "",
    resource: "",
    ...out,
    ...(ttl !== null ? { kelso_ttl: /^[1-9][0-9]{0,8}$/.test(ttl) ? Number(ttl) : 0 } : {}),
  };
}

/** The admin session lengths the page offers, in seconds, before the operator's cap filters them. */
export const sessionLengths = [900, 3600, 8 * 3600] as const;

/**
 * sessionChoices is the admin session lengths to offer: 15 min, 1 h and 8 h, plus the default, the cap itself and
 * the length the command asked for, none above the cap, shortest first.
 */
export function sessionChoices(t: TopSession): number[] {
  const all = new Set<number>([...sessionLengths, t.default_s, t.max_s, ...(t.requested_s ? [t.requested_s] : [])]);
  return [...all].filter((s) => s > 0 && s <= t.max_s).sort((a, b) => a - b);
}

/**
 * initialSession is the length the page preselects: the one the command asked for (kelso login --admin --ttl), on
 * every sign-in, or the default. The page shows it, a remote sign-in says the command asked for it, and the passkey
 * step-up names it, so the length is never confirmed unseen.
 */
export const initialSession = (t: TopSession) => t.requested_s ?? t.default_s;

/** sessionText reads a length in seconds: "15 min", "1 h", "1 h 30 min", "90 s". */
export function sessionText(s: number): string {
  if (s % 60 !== 0) return `${s} s`;
  const h = Math.floor(s / 3600);
  const m = (s % 3600) / 60;
  if (h === 0) return `${m} min`;
  return m === 0 ? `${h} h` : `${h} h ${m} min`;
}

/** normaliseCheck upper-cases a check value and drops spaces and hyphens, so "abc def" matches "ABC-DEF". */
export const normaliseCheck = (s: string) => s.toUpperCase().replace(/[\s-]+/g, "");

/** recentDevice: a device that signed in less than an hour ago gets a warning on a remote sign-in. */
export const recentDevice = (signedInAt: string, now = Date.now()) => now - Date.parse(signedInAt) < 3600_000;

/** backTo returns the URL the gateway sends the browser back to, refusing anything but http(s). */
export function backTo(u: string): URL {
  const url = new URL(u);
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error("The client's redirect URI is not http(s).");
  return url;
}

/** initialTicks is the connections ticked when the page opens: those the gateway marks selected (all by default). */
export const initialTicks = (cs: readonly Schemas["ConsentConnection"][] | undefined) => new Set((cs ?? []).filter((c) => c.selected !== false).map((c) => c.id));

/**
 * chosenConnections is what an allow sends for an app: the offered connections the user left ticked, in the order
 * offered. Nothing the gateway didn't offer can be sent, whatever the set holds. undefined for a client that offers
 * no choice (kelso's own clients).
 */
export function chosenConnections(offered: readonly Schemas["ConsentConnection"][] | undefined, ticked: ReadonlySet<string>): string[] | undefined {
  if (offered === undefined) return undefined;
  return offered.filter((c) => ticked.has(c.id)).map((c) => c.id);
}

/**
 * ruleServices is what the page offers under "Connections you add later": the connectors the gateway's brokers offer,
 * those of the connections offered, and those a rule names already, sorted.
 */
export const ruleServices = (found: Pick<Schemas["AuthorizationConsent"], "connections" | "rules">, connectors: readonly string[]) =>
  [...new Set([...connectors, ...(found.connections ?? []).map((c) => c.service), ...(found.rules ?? [])])].sort();

/** toggled is set with x added (on) or taken out. */
const toggled = (set: ReadonlySet<string>, x: string, on: boolean): ReadonlySet<string> => {
  const next = new Set(set);
  if (on) next.add(x);
  else next.delete(x);
  return next;
};

export function Consent() {
  const { api } = useSession();
  const { loc, navigate } = useRouter();
  const stepUp = useStepUp();
  const words = useConfirmWords();
  const req = useMemo(() => authorizeParams(loc.query), [loc.query]);
  const [found, setFound] = useState<Schemas["AuthorizationConsent"] | null>(null);
  const [leaving, setLeaving] = useState<URL | null>(null);
  const [typedCheck, setTypedCheck] = useState("");
  const [ticked, setTicked] = useState<ReadonlySet<string>>(new Set());
  // The grant rules (27 Connection grant rules for apps): services whose connections added later join too.
  const [rules, setRules] = useState<ReadonlySet<string>>(new Set());
  const [services, setServices] = useState<string[]>([]);
  const [session, setSession] = useState(0);
  const [kept, setKept] = useState(false);
  const describe = useAction(async () => {
    const d = await api.describeAuthorization(req);
    setTicked(initialTicks(d.connections));
    setRules(new Set(d.rules ?? []));
    if (d.connections !== undefined) {
      const offered = await api.listConnectors().catch(() => ({ items: [] as Schemas["ConnectorList"]["items"] }));
      setServices(ruleServices(d, offered.items.map((x) => x.connector)));
    }
    // Only a hint: without an answer the page says nothing about it.
    if (d.connections !== undefined) {
      const mine = await api.listMyApps().catch(() => undefined);
      setKept(mine?.items.find((a) => a.app === req.client_id)?.access?.until_ended === true);
    }
    setSession(d.top_session ? initialSession(d.top_session) : 0);
    setFound(d);
  });
  useEffect(() => {
    void describe.run();
    // eslint-disable-next-line react-hooks/exhaustive-deps -- once per request
  }, [req]);
  const leave = (u: string) => {
    const url = backTo(u);
    setLeaving(url);
    // The copy-the-code page is this app's own: go there without a reload, so nothing (a sign-in) stands between
    // the user and the code's one minute.
    if (url.origin === window.location.origin && url.pathname === "/cli/code") {
      navigate(url.pathname + url.search, { replace: true });
      return;
    }
    window.location.assign(url.href);
  };
  const allow = useAction(async () => {
    if (!found) return;
    const chosen = chosenConnections(found.connections, ticked);
    const later = chosen ? [...rules].sort() : undefined;
    const labelOf = (id: string) => found.connections?.find((c) => c.id === id)?.label ?? id;
    // The admin session's length is part of the decision the step-up binds; for any other level none is sent.
    const ttl = found.top_session && session > 0 ? session : undefined;
    const rest = { ...req };
    delete rest.kelso_ttl;
    const r = await api.allowAuthorization(
      ttl ? { ...rest, kelso_ttl: ttl } : rest,
      stepUp({
        title: "Sign in a client",
        lines: [
          { label: "Client", value: found.client_name ?? found.client_id },
          ...(found.device ? [{ label: "Device", value: found.device }] : []),
          ...(found.remote
            ? [
                { label: "Check", value: found.remote.check },
                { label: "Started from", value: found.remote.asked_from ?? "unknown address" },
              ]
            : []),
          { label: "Resource", value: found.resource ?? "" },
          { label: "Level", value: found.level ?? "standard" },
          ...(ttl ? [{ label: "Session", value: sessionText(ttl) }] : []),
          { label: "Scopes", value: found.scopes.join(" ") || "none" },
          ...(chosen ? [{ label: "Connections", value: chosen.map(labelOf).join(", ") || "none" }] : []),
          ...(later?.length ? [{ label: "Added later", value: `every new ${later.map(serviceName).join(", ")} connection` }] : []),
        ],
      }),
      chosen,
      later,
    );
    leave(r.redirect_uri);
  });
  const deny = useAction(async () => leave((await api.denyAuthorization(req)).redirect_uri));
  const top = found?.level === "top";
  const remote = found?.remote;
  const checked = !remote || normaliseCheck(typedCheck) === normaliseCheck(remote.check);
  return (
    <div className="mx-auto flex max-w-md flex-col gap-4">
      <h1 className="text-2xl font-semibold tracking-tight">Sign in a client</h1>
      <ErrorAlert error={describe.error} />
      {found ? (
        <Card data-testid="consent-request">
          <CardHeader>
            <CardTitle>
              <PlainText text={found.client_name ?? found.client_id} />
            </CardTitle>
            <CardDescription>
              {found.client_id === "kelso-cli" ? (
                <>
                  Only continue if you ran <code>{found.top_session ? "kelso login --admin" : "kelso login"}</code> or <code>kelso browser setup</code> yourself, just now, on a machine you control.
                </>
              ) : (
                "Only continue if you started this yourself, just now, on a machine you control."
              )}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {found.error ? (
              <Alert>
                The gateway refuses this request (<PlainText text={found.error} max={80} />
                ). You can send the client back with that answer.
              </Alert>
            ) : (
              <>
                {remote ? (
                  <Alert variant="destructive" data-testid="consent-remote-warning">
                    This sign-in shows a code on the next page for you to paste into a terminal. Continue only if you ran <code>kelso login --admin --remote</code> or{" "}
                    <code>kelso browser setup</code> yourself, just now, and that terminal shows the check below. Never confirm a link someone sent you, and never send the code to anyone: whoever
                    pastes it into the terminal that started this gets admin access for {found.top_session && session > 0 ? sessionText(session) : "15 min"}, the session
                    chosen below.
                  </Alert>
                ) : null}
                <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
                  <dt className="text-muted-foreground">Client</dt>
                  <dd className="font-mono">
                    <PlainText text={found.client_id} max={80} />
                  </dd>
                  {found.device ? (
                    <>
                      <dt className="text-muted-foreground">Device</dt>
                      <dd data-testid="consent-device">
                        <PlainText escaped={found.device} max={80} />
                      </dd>
                    </>
                  ) : null}
                  {remote ? (
                    <>
                      <dt className="text-muted-foreground">Device signed in</dt>
                      <dd data-testid="consent-device-age">
                        {when(remote.device_signed_in_at)} ({relative(remote.device_signed_in_at)})
                        {recentDevice(remote.device_signed_in_at) ? (
                          <Badge variant="warning" className="ml-2">
                            new device
                          </Badge>
                        ) : null}
                      </dd>
                      <dt className="text-muted-foreground">Started from</dt>
                      <dd className="font-mono" data-testid="consent-asked-from">
                        {remote.asked_from ? <PlainText text={remote.asked_from} max={64} /> : <span className="text-muted-foreground">unknown address</span>}
                        <span className="ml-2 font-sans text-muted-foreground">{relative(remote.asked_at)}</span>
                      </dd>
                    </>
                  ) : null}
                  <dt className="text-muted-foreground">Resource</dt>
                  <dd className="font-mono">
                    <PlainText text={found.resource ?? ""} max={120} />
                  </dd>
                  <dt className="text-muted-foreground">Level</dt>
                  <dd>
                    <Badge variant={top ? "warning" : "outline"}>{found.level ?? "standard"}</Badge>
                    {top && !found.top_session ? <span className="ml-2 text-muted-foreground">15 minutes</span> : null}
                  </dd>
                  {top && found.top_session ? (
                    <>
                      <dt className="text-muted-foreground">
                        <label htmlFor="consent-session">Session</label>
                      </dt>
                      <dd className="flex flex-col gap-1">
                        <Select id="consent-session" data-testid="consent-session" value={String(session)} onChange={(e) => setSession(Number(e.target.value))} aria-describedby="consent-session-hint">
                          {sessionChoices(found.top_session).map((s) => (
                            <option key={s} value={s}>
                              {sessionText(s)}
                              {s === found.top_session?.default_s ? " (default)" : ""}
                            </option>
                          ))}
                        </Select>
                        <span id="consent-session-hint" data-testid="consent-session-hint" className="text-muted-foreground">
                          How long the command keeps admin access. Up to {sessionText(found.top_session.max_s)}, as the operator allows; choose the shortest that does the job. Signing out of the
                          command (kelso logout) ends it early.
                          {found.top_session.requested_s ? (
                            <>
                              {" "}
                              The command asked for {sessionText(found.top_session.requested_s)}
                              {remote ? ": keep it only if you ran that command." : "."}
                            </>
                          ) : null}
                        </span>
                      </dd>
                    </>
                  ) : null}
                  <dt className="text-muted-foreground">Returns to</dt>
                  <dd className="font-mono">
                    <PlainText escaped={found.redirect_uri} max={120} />
                  </dd>
                </dl>
                {kept ? <p className="text-sm">{accessEndText.en.keptApp}</p> : null}
                <div>
                  <p className="text-sm font-medium">Requested access</p>
                  <ul className="mt-1 flex flex-col gap-1 text-sm" data-testid="consent-scopes">
                    {found.scopes.length ? (
                      found.scopes.map((s) => (
                        <li key={s} className="flex flex-wrap items-baseline gap-x-2">
                          <Badge variant={s.startsWith("admin:") || s === "approvals:decide" || s === "approvals:read_all" ? "warning" : "outline"}>{scopeInfo[s] ? scopeTitle(s) : <PlainText text={s} max={80} />}</Badge>
                          {scopeInfo[s] ? <span className="text-muted-foreground">{scopeInfo[s].detail}</span> : null}
                          <code className="text-xs text-muted-foreground">
                            <PlainText text={s} max={80} />
                          </code>
                        </li>
                      ))
                    ) : (
                      <li className="text-muted-foreground">no scopes</li>
                    )}
                  </ul>
                </div>
                {found.connections !== undefined ? (
                  <fieldset className="flex flex-col gap-1" data-testid="consent-connections">
                    <legend className="text-sm font-medium">Connections it may use</legend>
                    <p className="text-sm text-muted-foreground">Untick any it shouldn&apos;t use. It can&apos;t reach the others, and you can change this later on the Apps page.</p>
                    {found.connections.length ? (
                      found.connections.map((c) => (
                        <label key={c.id} className="flex items-center gap-2 text-sm">
                          <input
                            type="checkbox"
                            checked={ticked.has(c.id)}
                            onChange={(e) => setTicked(toggled(ticked, c.id, e.target.checked))}
                          />
                          <PlainText escaped={c.label} max={64} />
                          <span className="text-muted-foreground">
                            <PlainText text={c.service} max={32} />
                          </span>
                        </label>
                      ))
                    ) : (
                      <p className="text-sm text-muted-foreground">You have no connection it may use. Allowing records your consent, but the app can&apos;t sign in until a connection it may use exists and you connect it again.</p>
                    )}
                    {found.connections.length && ticked.size === 0 ? <p className="text-sm text-muted-foreground">With every connection unticked, the app can&apos;t sign in: kelso refuses an app that may reach no service.</p> : null}
                  </fieldset>
                ) : null}
                {found.connections !== undefined && services.length ? (
                  <fieldset className="flex flex-col gap-1" data-testid="consent-rules">
                    <legend className="text-sm font-medium">Connections you add later</legend>
                    <p className="text-sm text-muted-foreground">
                      Tick a service to let the app use every connection of it that you add from now on, with the access above and without asking again. Leave it unticked to decide for each one. You can stop
                      this on the Apps page.
                    </p>
                    <div className="flex flex-wrap gap-x-4 gap-y-1">
                      {services.map((s) => (
                        <label key={s} className="flex items-center gap-2 text-sm">
                          <input type="checkbox" checked={rules.has(s)} onChange={(e) => setRules(toggled(rules, s, e.target.checked))} />
                          <PlainText text={serviceName(s)} max={64} />
                        </label>
                      ))}
                    </div>
                  </fieldset>
                ) : null}
                {remote ? (
                  <Field label="Type the check your terminal shows" htmlFor="consent-check-input">
                    <Input
                      id="consent-check-input"
                      value={typedCheck}
                      onChange={(e) => setTypedCheck(e.target.value)}
                      className="font-mono tracking-widest"
                      autoComplete="off"
                      autoCapitalize="characters"
                      spellCheck={false}
                      maxLength={16}
                    />
                    {/* The page never shows the check itself: the user reads it only from the terminal, so typing it
                        ties this page to that terminal (05 Access levels). */}
                    <p className="text-sm" role="status" data-testid="consent-check-status">
                      {checked ? (
                        "Matches the request your terminal started."
                      ) : normaliseCheck(typedCheck).length >= normaliseCheck(remote.check).length ? (
                        <span className="text-destructive">Doesn't match this request. If you typed it right, deny it: this page belongs to another terminal.</span>
                      ) : (
                        <span className="text-muted-foreground">Read it from the terminal where you ran the command, not from anywhere else.</span>
                      )}
                    </p>
                  </Field>
                ) : null}
              </>
            )}
            {leaving ? <Alert>Returning to {leaving.host}…</Alert> : null}
            <ErrorAlert error={allow.error ?? deny.error} />
          </CardContent>
          <CardFooter>
            {found.error ? null : (
              <Button onClick={() => void allow.run()} disabled={allow.busy || leaving !== null || !checked}>
                {words.button("Allow")}
              </Button>
            )}
            <Button variant="outline" onClick={() => void deny.run()} disabled={deny.busy || leaving !== null}>
              {found.error ? "Return to the client" : "Deny"}
            </Button>
          </CardFooter>
        </Card>
      ) : null}
    </div>
  );
}
