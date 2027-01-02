import { Alert, Badge, Button, Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle, Code, PlainText, useStepUp } from "@kelso/ui";
import { ApiError, type Schemas } from "@kelso/sdk-ts";
import { useState } from "react";

import { type Lang } from "../lib/permissions";
import { untrustedText } from "../lib/untrusted";
import { useSession } from "../lib/session";
import { ErrorAlert } from "../lib/ui";
import { useAction, useLoad } from "../lib/use-async";
import { UpdateFirst } from "./update-first";

type Connection = Schemas["Connection"];
type Tool = Schemas["MCPTool"];
type Settings = Schemas["PermissionSettings"];

const text: Record<Lang, {
  title: string;
  description: string;
  pinned: string;
  changed: string;
  unpinned: string;
  unknownWrite: string;
  serverSays: (hints: string) => string;
  select: (name: string) => string;
  pinSelected: (n: number) => string;
  pinAll: (n: number) => string;
  unpinSelected: (n: number) => string;
  stepUpPin: string;
  stepUpTools: string;
  saved: string;
  none: string;
  missing: (servers: string[]) => string;
  missingWhy: Record<"timeout" | "too_large", string>;
  saidByServer: string;
  needAccount: string;
  retry: string;
}> = {
  en: {
    title: "The service's own MCP tools",
    description:
      "Tools the service's MCP server offers agents through kelso, with your credential kept at the broker. A tool you pin is " +
      "trusted on the definition shown here and gets the class its pattern gives it, and calls are refused if the service " +
      "changes it, until you pin it again. An unpinned tool is a change kelso doesn't know, which your setting for unknown " +
      "requests decides. Where tools may run on any version, pins don't count and the patterns alone decide. What the server says of a tool (read only, destructive) is shown, never trusted.",
    pinned: "Pinned",
    changed: "Changed since pinned",
    unpinned: "Not pinned",
    unknownWrite: "unknown write",
    serverSays: (h) => `The server says: ${h}`,
    select: (n) => `Select ${n}`,
    pinSelected: (n) => `Pin ${n} selected`,
    pinAll: (n) => `Pin all ${n} on these definitions`,
    unpinSelected: (n) => `Unpin ${n} selected`,
    stepUpPin: "Pin MCP tools",
    stepUpTools: "Tools",
    saved: "Saved.",
    none: "The server lists no tools.",
    missing: (s) => `This list isn't complete. Tools are missing from ${s.join(", ")}. Pinning all covers only the tools shown.`,
    missingWhy: { timeout: "no answer in time", too_large: "too large beside the others" },
    saidByServer: "Said by the server",
    needAccount: "Connect this account above, or complete its separate MCP sign-in if one is offered. Then load the tools again.",
    retry: "Load tools again",
  },
};

/**
 * ServerText shows text the service's server wrote (a tool's description) as such: in a quoted block labelled as the
 * server's words, its line breaks kept, without the untrusted delimiters the gateway wraps it in for agents.
 */
function ServerText({ text, label }: { text: string; label: string }) {
  const u = untrustedText(text);
  return (
    <figure className="flex flex-col gap-0.5 border-s-2 border-muted ps-2 text-xs text-muted-foreground" data-testid="server-text">
      <figcaption className="font-medium">{label}</figcaption>
      <blockquote>
        <PlainText text={u.text} max={400} multiline />
      </blockquote>
    </figure>
  );
}

/** pinState is the badge of a tool's pin state. */
function pinBadge(t: Tool, tx: (typeof text)["en"]) {
  switch (t.pin) {
    case "pinned":
      return <Badge variant="secondary">{tx.pinned}</Badge>;
    case "changed":
      return <Badge variant="destructive">{tx.changed}</Badge>;
    default:
      return <Badge variant="outline">{tx.unpinned}</Badge>;
  }
}

/** missingServers names each server whose tools aren't in the list, with why. */
export function missingServers(list: Schemas["MCPToolList"] | undefined, why: Record<"timeout" | "too_large", string>): string[] {
  return (list?.servers ?? [])
    .filter((s) => s.error)
    .map((s) => `${s.id ?? s.url} (${s.reason ? why[s.reason] : s.error})`);
}

/** hints are the annotations the server sets: shown as what it says, never as kelso's class. */
function hints(t: Tool): string {
  const a = (t.definition as { annotations?: Record<string, unknown> }).annotations ?? {};
  return ["readOnlyHint", "destructiveHint", "openWorldHint"].filter((h) => a[h] === true).map((h) => h.replace(/Hint$/, "")).join(", ");
}

/** An empty credential before the first account is setup; a known account's failure remains an error. */
export const toolsNeedCredential = (c: Pick<Connection, "account_id">, error: unknown): boolean =>
  !c.account_id && error instanceof ApiError && error.code === "broker_refused" && error.problem?.refusal === "credential_missing";

/**
 * VendorTools is a connection's vendor MCP tools (31 Custom MCP servers): the list the broker reads from the service's
 * MCP server, screened, with kelso's pin state and class. The owner pins all of them in one confirmation right after
 * the credential is set (the add-connection flow's last step), and reviews them here later: a changed tool is
 * selected for pinning again. A connector without an MCP server shows nothing; the page shows this only once the
 * broker's ceiling lets the connection's MCP tier through (the listing is refused under mcp: deny).
 */
export function VendorTools({ c, lang }: { c: Connection; lang: Lang }) {
  const { api } = useSession();
  const stepUp = useStepUp();
  const tx = text[lang];
  const waits = !!c.update_first?.tools;
  const list = useLoad(() => (waits ? Promise.resolve(undefined) : api.listMCPTools(c.id)), [api, c.id, c.account_id, waits]);
  const needsAccount = toolsNeedCredential(c, list.error);
  const tools = list.data?.tools ?? [];
  const missing = missingServers(list.data, tx.missingWhy);
  const [picked, setPicked] = useState<Set<string> | undefined>();
  const [saved, setSaved] = useState(false);
  // Selected by default: what needs the owner, a tool not pinned or changed since.
  const selected = picked ?? new Set(tools.filter((t) => t.pin !== "pinned").map((t) => t.name));

  const save = useAction(async (pin: Tool[], unpin: string[]) => {
    setSaved(false);
    const cur = await api.getPermissions();
    const settings: Settings = structuredClone(cur.data.settings);
    const services = { ...(settings.services ?? {}) };
    const svc = { ...(services[c.id] ?? {}) };
    const pins: Record<string, string> = Object.fromEntries(Object.entries(svc.tools ?? {}).filter(([n]) => !unpin.includes(n)));
    for (const t of pin) pins[t.name] = t.definition_hash;
    svc.tools = Object.keys(pins).length ? pins : undefined;
    services[c.id] = svc;
    settings.services = services;
    // Pinning loosens (a passkey step-up over the exact change); unpinning only tightens.
    const signer = () =>
      stepUp({ title: tx.stepUpPin, lines: [{ label: "Connection", value: c.label }, { label: tx.stepUpTools, value: pin.map((t) => t.name).join(", ") }] });
    try {
      await api.putPermissions(settings, cur.etag ?? "", undefined, pin.length ? signer() : undefined);
    } catch (e) {
      if (!(e instanceof ApiError) || e.code !== "step_up_required" || pin.length) throw e;
      await api.putPermissions(settings, cur.etag ?? "", undefined, signer());
    }
    setPicked(undefined);
    setSaved(true);
    list.reload();
  });

  if (waits) {
    return (
      <Card data-testid="vendor-tools">
        <CardHeader>
          <CardTitle>{tx.title}</CardTitle>
        </CardHeader>
        <CardContent>
          <UpdateFirst />
        </CardContent>
      </Card>
    );
  }
  if (list.loading && !list.data) return null;
  if (list.error instanceof ApiError && list.error.code === "not_found") return null;
  const chosen = tools.filter((t) => selected.has(t.name));
  const toPin = chosen.filter((t) => t.pin !== "pinned");
  const toUnpin = chosen.filter((t) => t.pin !== "unpinned").map((t) => t.name);
  const unpinnedAll = tools.filter((t) => t.pin !== "pinned");
  const toggle = (name: string) => {
    const next = new Set(selected);
    if (next.has(name)) next.delete(name);
    else next.add(name);
    setPicked(next);
  };
  return (
    <Card data-testid="vendor-tools">
      <CardHeader>
        <CardTitle>{tx.title}</CardTitle>
        <CardDescription>{tx.description}</CardDescription>
      </CardHeader>
      <CardContent>
        <ErrorAlert error={needsAccount ? save.error : list.error ?? save.error} />
        {needsAccount ? (
          <div className="flex flex-col items-start gap-3" data-testid="tools-need-account">
            <p className="text-sm text-muted-foreground">{tx.needAccount}</p>
            <Button size="sm" variant="outline" onClick={() => list.reload()} disabled={list.loading}>{tx.retry}</Button>
          </div>
        ) : null}
        {missing.length ? <Alert variant="warning" data-testid="vendor-tools-missing">{tx.missing(missing)}</Alert> : null}
        {tools.length === 0 && !missing.length && !list.error ? <p className="text-sm text-muted-foreground">{tx.none}</p> : null}
        <ul className="flex flex-col divide-y rounded-md border text-sm">
          {tools.map((t) => {
            const d = t.definition as { title?: string; description?: string };
            const h = hints(t);
            return (
              <li key={t.name} className="flex gap-3 px-3 py-2" data-testid={`vendor-tool-${t.name}`}>
                <input type="checkbox" className="mt-1" aria-label={tx.select(t.name)} checked={selected.has(t.name)} onChange={() => toggle(t.name)} />
                <span className="flex min-w-0 flex-col gap-1">
                  <span className="flex flex-wrap items-center gap-2">
                    <Code className="w-fit text-xs">{t.name}</Code>
                    {pinBadge(t, tx)}
                    <Badge variant="outline">{t.class.pattern ? `${t.class.kind} (${t.class.pattern})` : tx.unknownWrite}</Badge>
                  </span>
                  {d.title ? <PlainText text={untrustedText(d.title).text} max={200} /> : null}
                  {d.description ? <ServerText text={d.description} label={tx.saidByServer} /> : null}
                  {h ? <span className="text-xs text-muted-foreground">{tx.serverSays(h)}</span> : null}
                </span>
              </li>
            );
          })}
        </ul>
      </CardContent>
      {tools.length ? (
        <CardFooter className="flex flex-wrap gap-2">
          {unpinnedAll.length ? (
            <Button size="sm" onClick={() => void save.run(unpinnedAll, [])} disabled={save.busy} data-testid="vendor-tools-pin-all">
              {tx.pinAll(unpinnedAll.length)}
            </Button>
          ) : null}
          {toPin.length && toPin.length !== unpinnedAll.length ? (
            <Button size="sm" variant="outline" onClick={() => void save.run(toPin, [])} disabled={save.busy}>
              {tx.pinSelected(toPin.length)}
            </Button>
          ) : null}
          {toUnpin.length ? (
            <Button size="sm" variant="outline" onClick={() => void save.run([], toUnpin)} disabled={save.busy}>
              {tx.unpinSelected(toUnpin.length)}
            </Button>
          ) : null}
          {saved ? <span className="text-sm text-muted-foreground">{tx.saved}</span> : null}
        </CardFooter>
      ) : null}
    </Card>
  );
}
