// How this gateway is installed (Me.install), as far as the pages' commands and warnings depend on it.

import { b64url, gatewayid, type Schemas } from "@kelso/sdk-ts";

type Install = Schemas["GatewayInstall"];

/**
 * hostCommand is a kelso-gateway or kelso-broker command as it works on the gateway's host: with Compose the programs are
 * only in the containers, and the install folder has a script of each name. Any other command stays as it is, and so
 * does a join, which is for a broker on a host of its own.
 */
export function hostCommand(command: string, install: Install | undefined): string {
  return install?.compose && /^kelso-(gateway|broker) /.test(command) && !command.startsWith("kelso-broker join ") ? `./${command}` : command;
}

/**
 * withCLI is a kelso command as it works where the page is open: with the CLI's path when the gateway gives one, since a bare
 * kelso would be another program there or none.
 */
export function withCLI(command: string, install: Install | undefined): string {
  return install?.cli ? command.replace(/^(KELSO_CONFIG_DIR=\S+ )?kelso(?= )/, (_, env: string | undefined) => `${env ?? ""}${install.cli}`) : command;
}

/** shellArgument keeps a displayed argument intact in a POSIX shell, including bracketed IPv6 hosts. */
export function shellArgument(value: string): string {
  return /^[a-zA-Z0-9._:/-]+$/.test(value) ? value : `'${value.replaceAll("'", "'\\''")}'`;
}

/** loginCommand is the line that signs a CLI in. Without a public authority the identity alone vouches for the gateway. */
export function loginCommand(origin: string, identity: string | undefined, install: Install | undefined): string {
  if (!identity) return `kelso login --gateway ${shellArgument(origin)}`;
  return `kelso login --gateway ${shellArgument(origin)} --gateway-identity ${identity}${byIdentity(origin, install)}`;
}

/** importCommand is the line that takes over an agent's login file, which names the gateway and its identity. */
export function importCommand(origin: string, file: string, dir: string, install: Install | undefined): string {
  return `kelso agent import ${file} --out ${dir}${byIdentity(origin, install)}`;
}

/** keyCommand is the line that gives an agent's machine its new key. */
export function keyCommand(origin: string, agent: string, dir: string, identity: string | undefined, install: Install | undefined): string {
  const line = `kelso agent key ${agent} --out ${dir} --gateway ${shellArgument(origin)}`;
  return identity ? `${line} --gateway-identity ${identity}${byIdentity(origin, install)}` : line;
}

function byIdentity(origin: string, install: Install | undefined): string {
  return install?.private_ca && origin.startsWith("https:") ? " --tls-binding-only" : "";
}

/** pairCommand is the line that gives an agent its own login; directory is shell text, as the other commands use it. */
export function pairCommand(o: { origin: string; identity: string; name: string; directory: string; connection?: string }, install: Install | undefined): string {
  return `kelso agent pair --out ${o.directory} --gateway ${shellArgument(o.origin)} --gateway-identity ${shellArgument(o.identity)}${byIdentity(o.origin, install)}${o.connection ? ` --connection ${shellArgument(o.connection)}` : ""} -- ${shellArgument(o.name)}`;
}

/** onlyThisComputer reports whether an address leads every computer to itself. */
export function onlyThisComputer(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === "localhost" || h.endsWith(".localhost") || h === "[::1]" || /^127(\.\d{1,3}){3}$/.test(h);
}

/** browserSetupCommand carries the same public gateway trust details as ordinary CLI sign-in. */
export function browserSetupCommand(origin: string, identity: string | undefined, install: Install | undefined): string {
  return loginCommand(origin, identity, install).replace(/^kelso login/, "kelso browser setup");
}

/** identityOf is the gateway identity fingerprint from discovery's identity public key, or undefined. */
export async function identityOf(d: Schemas["Discovery"]): Promise<string | undefined> {
  if (!d.gateway_identity_pub) return undefined;
  const pub = b64url.decode(d.gateway_identity_pub);
  if (pub.length !== 32) return undefined;
  return gatewayid.fingerprint(new Uint8Array(await crypto.subtle.digest("SHA-256", pub)));
}
