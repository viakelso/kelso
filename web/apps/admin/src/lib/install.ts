// How this gateway is installed (Me.install), as far as the pages' commands and warnings depend on it.

import type { Schemas } from "@kelso/sdk-ts";

type Install = Schemas["GatewayInstall"];

/**
 * hostCommand is a kelso-gateway or kelso-broker command as it works on the gateway's host: with Compose the programs are
 * only in the containers, and the install folder has a script of each name. Any other command stays as it is, and so
 * does a join, which is for a broker on a host of its own.
 */
export function hostCommand(command: string, install: Install | undefined): string {
  return install?.compose && /^kelso-(gateway|broker) /.test(command) && !command.startsWith("kelso-broker join ") ? `./${command}` : command;
}

/** loginCommand is the line that signs a CLI in. Without a public authority the identity alone vouches for the gateway. */
export function loginCommand(origin: string, identity: string | undefined, install: Install | undefined): string {
  if (!identity) return `kelso login --gateway ${origin}`;
  return `kelso login --gateway ${origin} --gateway-identity ${identity}${install?.private_ca && origin.startsWith("https:") ? " --tls-binding-only" : ""}`;
}

/** onlyThisComputer reports whether an address leads every computer to itself. */
export function onlyThisComputer(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === "localhost" || h.endsWith(".localhost") || h === "[::1]" || /^127(\.\d{1,3}){3}$/.test(h);
}
