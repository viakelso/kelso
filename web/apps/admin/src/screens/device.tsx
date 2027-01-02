// Device confirm (22 Screens: Device confirm, 05 Authorization server). A machine running `kelso login` shows a code;
// the user enters or confirms it here and sees which client asked before approving with a passkey step-up. The
// approver may narrow the scopes asked for: the device gets exactly the ones left ticked, and the step-up covers them.

import { Alert, Badge, Button, Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle, Code, Field, Input, PlainText, useStepUp } from "@kelso/ui";
import type { Schemas } from "@kelso/sdk-ts";
import { useState } from "react";

import { Link, useRouter } from "../lib/router";
import { scopeInfo } from "../lib/scopes";
import { useSession } from "../lib/session";
import { ErrorAlert, relative } from "../lib/ui";
import { useAction } from "../lib/use-async";
import { useConfirmWords } from "../lib/confirm-words";
import { OutlastsHint } from "./asked-about";

/** normaliseCode upper-cases a user code and drops spaces; the hyphen stays as typed. */
export const normaliseCode = (s: string) => s.toUpperCase().replace(/\s+/g, "");

/**
 * isLoopback says whether an address is this machine's own: the gateway's host, or a TCP proxy in front of it that
 * doesn't pass the client's address on (`tailscale serve --tcp` without `--proxy-protocol=2`, docs/design/03).
 */
export const isLoopback = (addr: string) => /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(addr) || addr === "::1";

export function Device() {
  const { api } = useSession();
  const { loc } = useRouter();
  const stepUp = useStepUp();
  const words = useConfirmWords();
  const [code, setCode] = useState(() => normaliseCode(loc.query.get("user_code") ?? ""));
  const [found, setFound] = useState<Schemas["DeviceAuthorization"] | null>(null);
  const [pairingReach, setPairingReach] = useState<Schemas["AgentPairingChoice"]["reach"]>("personal");
  const [untilEnded, setUntilEnded] = useState(false);
  const [account, setAccount] = useState<Schemas["Connection"] | null>(null);
  const [deviceName, setDeviceName] = useState("");
  const [granted, setGranted] = useState<string[]>([]);
  const lookup = useAction(async () => {
    const d = await api.getDeviceAuthorization(normaliseCode(code));
    setFound(d);
    setGranted(d.scopes);
    setPairingReach("personal");
    setUntilEnded(false);
    setAccount(null);
    if (d.pairing?.connection) {
      try { setAccount((await api.getConnection(d.pairing.connection)).data); } catch { /* The pairing may still choose personal accounts. */ }
    }
  });
  const narrowed = found !== null && granted.length < found.scopes.length;
  const approve = useAction(async () => {
    if (!found) return;
    // The order of the request, so the step-up summary reads the same as the list.
    const scopes = found.scopes.filter((s) => granted.includes(s));
    if (found.pairing) {
      setFound(await api.approveAgentPairing(found.user_code, { reach: pairingReach, ...(untilEnded ? { until_ended: true } : {}) }, stepUp({ title: "Give this agent its own login", lines: [{ label: "Code", value: found.user_code }] }), narrowed ? scopes : undefined));
      return;
    }
    setFound(
      await api.approveDevice(
        found.user_code,
        deviceName.trim() || undefined,
        stepUp({
          title: "Sign in a device",
          lines: [
            { label: "Code", value: found.user_code },
            { label: "Client", value: found.client_id },
            { label: "Address seen by gateway", value: found.client_address ?? "unknown address" },
            { label: "Level", value: found.requested_level ?? "standard" },
            { label: narrowed ? "Scopes (narrowed)" : "Scopes", value: scopes.join(" ") || "none" },
          ],
        }),
        narrowed ? scopes : undefined,
      ),
    );
  });
  const deny = useAction(async () => {
    if (found) setFound(await api.denyDevice(found.user_code));
  });
  return (
    <div className="mx-auto flex max-w-md flex-col gap-4">
      <h1 className="text-2xl font-semibold tracking-tight">{(found ? !!found.pairing : loc.query.get("agent") === "1") ? "Pair an agent" : "Confirm a device"}</h1>
      <Card>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void lookup.run();
          }}
        >
          <CardHeader>
            <CardDescription>Enter the code your terminal shows. Only confirm a code you started yourself, on a machine you control.</CardDescription>
          </CardHeader>
          <CardContent>
            <Field label="Code" htmlFor="user-code">
              <Input id="user-code" value={code} onChange={(e) => setCode(normaliseCode(e.target.value))} className="font-mono text-lg tracking-widest" autoComplete="off" autoCapitalize="characters" spellCheck={false} required />
            </Field>
            <ErrorAlert error={lookup.error} />
          </CardContent>
          <CardFooter>
            <Button type="submit" variant="outline" disabled={lookup.busy || code === ""}>
              Look up
            </Button>
          </CardFooter>
        </form>
      </Card>
      {found ? (
        <Card data-testid="device-request">
          <CardHeader>
            <CardTitle>
              {found.pairing ? "An agent asks for a login of its own" : <PlainText text={found.client_id} />}
            </CardTitle>
            <CardDescription>
              Code <Code>{found.user_code}</Code> · <Badge variant={found.status === "pending" ? "warning" : "secondary"}>{found.status}</Badge>
              {/* The code ends then, not what was confirmed with it. */}
              {found.status === "pending" ? <> · expires {relative(found.expires_at)}</> : null}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            {found.pairing ? (
              <div className="flex min-w-0 flex-col gap-2" data-testid="agent-pairing">
                <p>These names were chosen by whoever ran the command. Compare them and the key fingerprint with your terminal. If this wasn&apos;t you, end the request below.</p>
                <p>Agent <q><PlainText escaped={found.pairing.name} /></q></p>
                <p>Machine <q><PlainText escaped={found.pairing.machine} /></q></p>
                <p>Agent id<br /><Code>{found.pairing.id}</Code></p>
                <p>Key fingerprint<br /><Code className="break-all">{found.pairing.jkt}</Code></p>
                {found.status === "pending" ? (
                  <>
                    <fieldset className="flex flex-col gap-2">
                      <legend className="font-medium">Accounts this agent may use</legend>
                      <label><input type="radio" name="pairing-reach" checked={pairingReach === "personal"} onChange={() => setPairingReach("personal")} /> All of my own accounts, later ones too</label>
                      <p className="text-sm text-muted-foreground">No workspace accounts or other people&apos;s accounts. Permission settings and broker limits still decide what it may do.</p>
                      {found.pairing.connection ? <label><input type="radio" name="pairing-reach" checked={pairingReach === "connection"} disabled={!account} onChange={() => setPairingReach("connection")} /> Only this account: {account ? <><PlainText text={account.label} /> <Code>{account.id}</Code>{account.account_label ? <> · <PlainText escaped={account.account_label} /></> : null}</> : <span>details unavailable</span>}</label> : null}
                      <label><input type="radio" name="pairing-reach" checked={pairingReach === "all"} onChange={() => setPairingReach("all")} /> Include workspace accounts and other people&apos;s accounts I can use, later ones too</label>
                    </fieldset>
                    <OutlastsHint what="This agent" />
                    <p className="text-sm">Ends after 30 days without use, or the limit set by the gateway or workspace.</p>
                    <label className="text-sm"><input type="checkbox" checked={untilEnded} onChange={(e) => setUntilEnded(e.target.checked)} /> Keep until I end it, within the gateway&apos;s limits</label>
                  </>
                ) : null}
              </div>
            ) : null}
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
              <dt className="text-muted-foreground">Address seen by gateway</dt>
              <dd className="font-medium">
                {found.client_address ? <PlainText escaped={found.client_address} mono max={80} /> : <span className="text-muted-foreground">unknown address</span>}
              </dd>
              <dt className="text-muted-foreground">Level</dt>
              <dd>
                <Badge variant={found.requested_level && found.requested_level !== "standard" ? "warning" : "outline"}>{found.requested_level ?? "standard"}</Badge>
              </dd>
            </dl>
            {found.client_address ? (
              <p className="text-xs text-muted-foreground" data-testid="address-hint">
                {isLoopback(found.client_address) ? "The gateway saw a loopback address: its own host or a proxy." : "This may be a container or proxy address."} The address does not identify a computer or person. Confirm only a code you just started yourself.
              </p>
            ) : null}
            {found.status === "pending" && found.scopes.length > 0 ? (
              <fieldset className="flex flex-col gap-2">
                <legend className="text-sm font-medium">{found.pairing ? "What this agent may do" : "What this device may do"}</legend>
                <p className="text-xs text-muted-foreground">Untick what it doesn't need. It gets only what stays ticked; {found.pairing ? "Change it later on Devices." : <>Ask again with <code>kelso login --scope</code> to change it later.</>}</p>
                <ul className="flex flex-col gap-1">
                  {found.scopes.map((s) => {
                    const info = scopeInfo[s];
                    const on = granted.includes(s);
                    return (
                      <li key={s}>
                        <label className="flex items-start gap-3 rounded-md border p-2 text-sm has-[:checked]:border-primary/40">
                          <input
                            type="checkbox"
                            className="mt-0.5 size-4 shrink-0"
                            checked={on}
                            disabled={on && granted.length === 1}
                            onChange={(e) => setGranted(e.target.checked ? [...granted, s] : granted.filter((x) => x !== s))}
                          />
                          <span className="flex min-w-0 flex-col gap-0.5">
                            <span className="font-medium">
                              {info?.title ?? <PlainText text={s} max={80} />}
                              {info?.tier === "admin" ? (
                                <Badge variant="warning" className="ms-2">
                                  admin
                                </Badge>
                              ) : null}
                            </span>
                            {info ? <span className="text-muted-foreground">{info.detail}</span> : null}
                            <code className="text-xs text-muted-foreground">
                              <PlainText text={s} max={80} />
                            </code>
                          </span>
                        </label>
                      </li>
                    );
                  })}
                </ul>
              </fieldset>
            ) : (
              <div>
                <p className="text-sm font-medium">{found.status === "approved" ? "Granted access" : "Requested access"}</p>
                <ul className="mt-1 flex flex-wrap gap-1">
                  {found.scopes.length ? (
                    found.scopes.map((s) => (
                      <li key={s}>
                        <Badge variant="outline" title={scopeInfo[s]?.detail}>
                          <PlainText text={s} max={80} />
                        </Badge>
                      </li>
                    ))
                  ) : (
                    <li className="text-sm text-muted-foreground">no scopes</li>
                  )}
                </ul>
              </div>
            )}
            {found.status === "pending" && !found.pairing ? (
              <Field label="Name this device (optional)" htmlFor="device-name">
                <Input id="device-name" value={deviceName} onChange={(e) => setDeviceName(e.target.value)} maxLength={100} />
              </Field>
            ) : found.status !== "pending" ? (
              <Alert>
                {found.status === "approved" ? (
                  <>
                    <p className="font-medium">{found.pairing ? "Approved. Go back to your terminal: the command finishes there, and asks about Claude Code and codex if it finds them." : "Approved. Go back to your terminal: the CLI is signed in there."}</p>
                    {found.pairing ? "The agent then shows on" : "It shows on"}{" "}
                    <Link to="/devices" className="underline underline-offset-2">
                      Devices
                    </Link>
                    , where you can end its access.
                  </>
                ) : (
                  `This request is ${found.status}.`
                )}
              </Alert>
            ) : null}
            <ErrorAlert error={approve.error ?? deny.error} />
          </CardContent>
          {found.status === "pending" ? (
            <CardFooter>
              <Button onClick={() => void approve.run()} disabled={approve.busy || (found.scopes.length > 0 && granted.length === 0)}>
                {found.pairing ? words.button("Pair this agent") : narrowed ? "Approve narrowed access" : words.button("Approve")}
              </Button>
              <Button variant="outline" onClick={() => void deny.run()} disabled={deny.busy}>
                {found.pairing ? "This wasn’t me" : "Deny"}
              </Button>
            </CardFooter>
          ) : null}
        </Card>
      ) : null}
    </div>
  );
}
