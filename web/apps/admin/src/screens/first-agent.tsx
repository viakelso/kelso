import { Alert, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Code, Field, Input } from "@kelso/ui";
import type { Schemas } from "@kelso/sdk-ts";
import { useState } from "react";

import { slug } from "../lib/agent-login";
import { identityOf, shellArgument } from "../lib/install";
import { Link, p } from "../lib/router";
import { useInstall, useSession } from "../lib/session";
import { ErrorAlert, Loading } from "../lib/ui";
import { useLoad, usePoll } from "../lib/use-async";
import { AgentMCPClients } from "./connect";

export function FirstAgent({ connection, requested = false }: { connection: Schemas["Connection"]; requested?: boolean }) {
  const { api } = useSession();
  const install = useInstall();
  const clients = useLoad(({ background }) => (background ? api.background : api).listSignedInDevices(), [api, connection.id]);
  usePoll(() => clients.reload({ background: true }), 30_000);
  const gateway = useLoad(async () => {
    const discovery = await api.getDiscovery();
    return { origin: discovery.issuer || window.location.origin, identity: await identityOf(discovery) };
  }, [api]);
  const [name, setName] = useState("my-agent");
  const [copied, setCopied] = useState(false);
  const valid = /^[A-Za-z0-9._-]{1,64}$/.test(name);
  const directory = `"$HOME/.config/kelso-agent-${slug(name)}"`;
  const command = gateway.data?.identity && valid ? `kelso agent pair --out ${directory} --gateway ${shellArgument(gateway.data.origin)} --gateway-identity ${shellArgument(gateway.data.identity)}${install?.private_ca ? " --tls-binding-only" : ""} --connection ${shellArgument(connection.id)} -- ${shellArgument(name)}` : undefined;
  if (!requested && (!clients.data || clients.data.items.some((x) => x.kind === "agent"))) return (
    <p className="text-sm"><Link to={p`/connections/${connection.id}` + "?for_agent=1"} className="underline underline-offset-4">Pair your agent</Link></p>
  );
  return (
    <Card data-testid="first-agent">
      <CardHeader>
        <CardTitle>Pair your agent</CardTitle>
        <CardDescription>The account is connected. Run this on the machine where the agent works; it makes its own key there. Your personal CLI does not need to sign in.</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <Field label="Agent name" htmlFor="first-agent-name" hint="Change it if this name is already in use. Letters, digits, dot, underscore and hyphen; at most 64 characters.">
          <Input id="first-agent-name" value={name} onChange={(e) => { setName(e.target.value); setCopied(false); }} pattern="[A-Za-z0-9._\-]{1,64}" maxLength={64} aria-invalid={!valid} />
        </Field>
        {gateway.loading && !gateway.data ? <Loading what="the gateway identity" /> : null}
        <ErrorAlert error={gateway.error} />
        {gateway.data && !gateway.data.identity ? <Alert>The gateway identity is unavailable. Reload this page, or ask whoever runs kelso before pairing.</Alert> : null}
        {command ? <div className="flex items-start gap-2">
          <Code className="block min-w-0 grow break-all p-2" data-testid="first-agent-command">{command}</Code>
          <Button size="sm" variant="outline" aria-label="Copy the pairing command" onClick={() => void navigator.clipboard?.writeText(command).then(() => setCopied(true))}>{copied ? "Copied" : "Copy"}</Button>
        </div> : null}
        {!install && gateway.data?.identity ? <Alert>Install details have not loaded. With a local or private certificate authority, insert <Code>--tls-binding-only</Code> before <Code>--</Code> after checking this identity against the installer's Gateway identity line.</Alert> : null}
        <p>In the pairing page, compare the agent and machine names and the whole fingerprint with your terminal. If you did not run the command, choose <q>This wasn’t me</q>.</p>
        {connection.scope === "shared" ? <Alert>This is a workspace account. The personal-account default does not include it; choose <q>Only this account</q> or include workspace accounts when pairing.</Alert> : null}
        <p>The default reaches all of your own accounts, later ones too; <q>Only this account</q> is one click away. Workspace accounts and other people's accounts need their own choice. Permission settings and broker limits still apply.</p>
        <p>If interrupted, run the same command with the same directory to resume. After the CLI says it has saved the login, accept its offer to set up Claude Code or codex, or use these commands with kelso on PATH:</p>
        {valid ? <AgentMCPClients name={name} paired /> : null}
        <p>Ask your agent to list the available actions, then make one read request. <Link to="/devices" className="underline underline-offset-4">Devices</Link> shows its access and lets you end it. A personal CLI sign-in remains optional on <Link to="/connect" className="underline underline-offset-4">Connect</Link>.</p>
      </CardContent>
    </Card>
  );
}
