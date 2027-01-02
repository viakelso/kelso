import { Alert, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Code } from "@kelso/ui";
import type { Schemas } from "@kelso/sdk-ts";
import { useEffect, useRef, useState } from "react";

import { agentName, slug } from "../lib/agent-login";
import { identityOf, pairCommand, withCLI } from "../lib/install";
import { Link, p } from "../lib/router";
import { useInstall, useSession } from "../lib/session";
import { ErrorAlert, Loading } from "../lib/ui";
import { useLoad, usePoll } from "../lib/use-async";
import { bringIntoView } from "../lib/view";
import { AgentNameField } from "./agent-name";
import { AgentMCPClients } from "./connect";

/** FirstAgent is the step after an account is connected. arrived says that the person just connected it on this page, far below. */
export function FirstAgent({ connection, requested = false, arrived = false }: { connection: Schemas["Connection"]; requested?: boolean; arrived?: boolean }) {
  const { api } = useSession();
  const install = useInstall();
  const clients = useLoad(({ background }) => (background ? api.background : api).listSignedInDevices(), [api, connection.id]);
  usePoll(() => clients.reload({ background: true }), 30_000);
  const gateway = useLoad(async () => {
    const discovery = await api.getDiscovery();
    return { origin: discovery.issuer || window.location.origin, identity: await identityOf(discovery) };
  }, [api]);
  const [typed, setTyped] = useState("my-agent");
  const [copied, setCopied] = useState(false);
  const name = agentName(typed);
  const valid = name !== "";
  const directory = `"$HOME/.config/kelso-agent-${slug(name)}"`;
  const command = gateway.data?.identity && valid ? withCLI(pairCommand({ origin: gateway.data.origin, identity: gateway.data.identity, name, directory, connection: connection.id }, install), install) : undefined;
  const shown = requested || (!!clients.data && !clients.data.items.some((x) => x.kind === "agent"));
  const card = useRef<HTMLDivElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (arrived && shown) bringIntoView(card.current, heading.current);
  }, [arrived, shown]);
  if (!shown) return (
    <p className="text-sm"><Link to={p`/connections/${connection.id}` + "?for_agent=1"} className="underline underline-offset-4">Pair your agent</Link></p>
  );
  return (
    <Card ref={card} data-testid="first-agent" className="scroll-mt-20">
      <CardHeader>
        <CardTitle ref={heading} tabIndex={-1} className="outline-none">Pair your agent</CardTitle>
        <CardDescription>The account is connected. Run this on the machine where the agent works; it makes its own key there. Your personal CLI does not need to sign in.</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <AgentNameField id="first-agent-name" value={typed} onChange={(v) => { setTyped(v); setCopied(false); }} hint="Change it if this name is already in use." />
        {gateway.loading && !gateway.data ? <Loading what="the gateway identity" /> : null}
        <ErrorAlert error={gateway.error} />
        {gateway.data && !gateway.data.identity ? <Alert>The gateway identity is unavailable. Reload this page, or ask whoever runs kelso before pairing.</Alert> : null}
        {command ? <div className="flex items-start gap-2">
          <Code className="block min-w-0 grow break-all p-2" data-testid="first-agent-command">{command}</Code>
          <Button size="sm" variant="outline" aria-label="Copy the pairing command" onClick={() => void navigator.clipboard?.writeText(command).then(() => setCopied(true))}>{copied ? "Copied" : "Copy"}</Button>
        </div> : null}
        <p className="text-sm text-muted-foreground">{install?.cli ? "The command names the CLI by its path on this computer." : <>On the computer that runs kelso, the CLI is beside the installation: where <Code>kelso</Code> isn&apos;t found, write the path the installer printed, such as <Code>~/kelso/kelso</Code>.</>} For another computer, <Link to="/connect" className="underline underline-offset-4">get the CLI</Link> first.</p>
        {!install && gateway.data?.identity ? <Alert>Install details have not loaded. With a local or private certificate authority, insert <Code>--tls-binding-only</Code> before <Code>--</Code> after checking this identity against the installer's Gateway identity line.</Alert> : null}
        <p>In the pairing page, compare the agent and machine names and the whole fingerprint with your terminal. If you did not run the command, choose <q>This wasn’t me</q>.</p>
        {connection.scope === "shared" ? <Alert>This is a workspace account. The personal-account default does not include it; choose <q>Only this account</q> or include workspace accounts when pairing.</Alert> : null}
        <p>The default reaches all of your own accounts, later ones too; <q>Only this account</q> is one click away. Workspace accounts and other people's accounts need their own choice. Permission settings and broker limits still apply.</p>
        <p>If interrupted, run the same command with the same directory to resume. After the CLI says it has saved the login, accept its offer to set up Claude Code or codex, or use these commands{install?.cli ? "" : ", with the same path for kelso"}:</p>
        {valid ? <AgentMCPClients name={name} paired /> : null}
        <p>Ask your agent to list the available actions, then make one read request. <Link to="/devices" className="underline underline-offset-4">Devices</Link> shows its access and lets you end it. A personal CLI sign-in remains optional on <Link to="/connect" className="underline underline-offset-4">Connect</Link>.</p>
      </CardContent>
    </Card>
  );
}
