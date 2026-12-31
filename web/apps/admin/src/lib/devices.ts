// What the Devices screen says of where an agent was registered (22 Screens: Devices). An agent's parent is the
// principal that registered it: a CLI's device (kelso agent token) or the person (Connect an agent in the web admin). An
// app that registers one acts as the person, and the gateway names it beside the parent.
// A CLI's device may have no name, so the parent's kind decides, never whether a name was found.

/** agentOrigin says where an agent was registered, among the signed-in devices. */
export function agentOrigin({ parent, app_name: app }: { parent?: string; app_name?: string }, devices: readonly { id: string; name?: string }[]): string {
  if (app) return `made by the app ${app}`;
  if (!parent || parent.startsWith("usr_")) return "registered from the web";
  const d = devices.find((x) => x.id === parent);
  return `under ${d?.name || parent}`;
}
