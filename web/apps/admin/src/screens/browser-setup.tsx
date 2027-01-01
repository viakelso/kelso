import { browserSetupCommand, identityOf, onlyThisComputer, shellArgument } from "../lib/install";
import { useInstall, useSession } from "../lib/session";
import { Command, ErrorAlert, Loading } from "../lib/ui";
import { useLoad } from "../lib/use-async";

export function BrowserSetup({ workerName, compact = false }: { workerName?: string; compact?: boolean }) {
  const { api } = useSession();
  const install = useInstall();
  const gateway = useLoad(async () => {
    const discovery = await api.getDiscovery();
    const origin = discovery.issuer || window.location.origin;
    return { origin, identity: await identityOf(discovery), local: onlyThisComputer(new URL(origin).hostname) };
  }, [api]);
  const command = gateway.data ? <Command label={compact ? "Set up again on the worker's machine:" : "Run on that Linux machine:"} command={browserSetupCommand(gateway.data.origin, gateway.data.identity, install) + (workerName ? ` --name ${shellArgument(workerName)}` : "")} /> : gateway.loading ? <Loading what="setup command" /> : null;
  if (compact) return <><ErrorAlert error={gateway.error} />{command}</>;
  return <div className="flex flex-col gap-3">
    <p>A browser worker needs a Linux machine with Docker. The gateway can stay where it is.</p>
    <ErrorAlert error={gateway.error} />
    {command}
    {gateway.data?.local ? <p>This address works only on the gateway's computer. Another machine needs a gateway address it can reach.</p> : null}
    <p>The command signs you in, starts the worker and opens this page again. Sign-ins stay on that machine.</p>
    <p>Worker images are not published yet. Run from a checkout of kelso, or add <code>--source DIR</code> naming one.</p>
  </div>;
}
