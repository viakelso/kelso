// What the Devices screen says of where an agent was registered (22 Screens: Devices). An agent's parent is the
// principal that registered it: a CLI's device (kelso agent token) or the person (Connect an agent in the web admin).
// A CLI's device may have no name, so the parent's kind decides, never whether a name was found.

/** agentOrigin says where the agent whose parent is parent was registered, among the signed-in devices. */
export function agentOrigin(parent: string | undefined, devices: readonly { id: string; name?: string }[]): string {
  if (!parent || parent.startsWith("usr_")) return "registered from the web";
  const d = devices.find((x) => x.id === parent);
  return `under ${d?.name || parent}`;
}
