import type { Schemas } from "@kelso/sdk-ts";

import { defaultShortcut, type Lang } from "./permissions";

// Permission shortcuts (30 Shortcuts): what each sets for the four action categories an op falls in (30
// Categories). The gateway compiles them in gateway/internal/policy/permissions.go. A risky action that asks is
// always a person's to decide, with a passkey. Only full-access allows an op the manifest marks explicit: under the others
// it needs a setting or a rule of its own.

export const presets = ["read-only", "approve-writes", "trusted-writes", "reviewer-assisted", "full-access"] as const;
export type Preset = (typeof presets)[number];

/**
 * The one default of 30 Shortcuts, which the permission settings page shows as "Balanced", the connection forms mark as
 * the default and the gateway starts a workspace at (policy.DefaultShortcut). Balanced is `trusted-writes`: reads and
 * changes inside the service run, what other people see and risky actions ask.
 */
export const defaultPreset: Preset = defaultShortcut;

/** A connection form's choice: a shortcut of the connection's own, or "" for none, which follows the workspace. */
export type PresetChoice = Preset | "";

export const presetSummary: Record<Preset, string> = {
  "read-only": "reads only",
  "approve-writes": "every change asks",
  "trusted-writes": "changes inside the service run; what others see and risky actions ask",
  "reviewer-assisted": "every change asks, and a reviewer may approve writes and what others see",
  "full-access": "everything runs, like a plain MCP server",
};

/** Tier is where the explainer lists an op: its strictest category, or explicit. */
export type Tier = "read" | "write" | "outward" | "high_risk" | "explicit";

export const tiers: { id: Tier; name: string; what: string }[] = [
  { id: "read", name: "Reads", what: "look, change nothing" },
  { id: "write", name: "Writes", what: "change data in the service, nobody new is told" },
  { id: "outward", name: "Writes other people see", what: "post, comment, send" },
  { id: "high_risk", name: "Risky actions", what: "delete, can't be undone, money or access" },
  { id: "explicit", name: "Explicit", what: "reach past the connection's usual targets, such as a search across every repository" },
];

export type Outcome = "allow" | "ask" | "ask_reviewer" | "ask_person" | "deny" | "needs_rule";

export const presetOutcomes: Record<Preset, Record<Tier, Outcome>> = {
  "read-only": { read: "allow", write: "deny", outward: "deny", high_risk: "deny", explicit: "needs_rule" },
  "approve-writes": { read: "allow", write: "ask", outward: "ask", high_risk: "ask_person", explicit: "needs_rule" },
  "trusted-writes": { read: "allow", write: "allow", outward: "ask", high_risk: "ask_person", explicit: "needs_rule" },
  "reviewer-assisted": { read: "allow", write: "ask_reviewer", outward: "ask_reviewer", high_risk: "ask_person", explicit: "needs_rule" },
  "full-access": { read: "allow", write: "allow", outward: "allow", high_risk: "allow", explicit: "allow" },
};

/** workspaceOutcomes is what the workspace's own permissions set for each tier, for a connection that follows them. Where
 * far-reaching actions follow their category, they are shown as reads are: only searches are marked so today. */
export function workspaceOutcomes(w: Schemas["WorkspacePermissions"]): Record<Tier, Outcome> {
  const of = (c: "write" | "outward"): Outcome => (w[c] === "ask" && w.confirm_by?.[c]?.includes("reviewer") ? "ask_reviewer" : w[c]);
  return { read: w.read, write: of("write"), outward: of("outward"), high_risk: w.high_risk === "ask" ? "ask_person" : w.high_risk, explicit: w.marked === "follow" ? w.read : "needs_rule" };
}

export const outcomeText: Record<Outcome, { label: string; detail: string; tone: "secondary" | "outline" | "warning" | "destructive" }> = {
  allow: { label: "Runs", detail: "without asking", tone: "secondary" },
  ask: { label: "Asks the owner", detail: "waits in Approvals until the owner approves", tone: "outline" },
  ask_reviewer: { label: "Asks a reviewer", detail: "an agent with a reviewer token, or the owner, approves", tone: "outline" },
  ask_person: { label: "Asks the owner, with a passkey", detail: "a person decides, never a reviewer agent", tone: "warning" },
  deny: { label: "Refused", detail: "the gateway refuses the call", tone: "destructive" },
  needs_rule: { label: "Needs a rule", detail: "this shortcut doesn't allow it: refused until a setting for it or a rule on the Policy page does (the connection's page adds one); the settings' asks and refusals still apply", tone: "outline" },
};

/**
 * sendAsYouOutcome is what a shortcut sets for "Send as you" (30 Send as you): messages an agent sends from a
 * person's own chat account. Allowed under full-access, refused under read-only, else an ask that a person decides
 * (a reviewer agent never confirms a message sent as a person). The gateway's policy.sendAsYouOf.
 */
export function sendAsYouOutcome(p: Preset): Outcome {
  if (p === "full-access") return "allow";
  if (p === "read-only") return "deny";
  return "ask_person";
}

/** presetText is the shortcuts' words in a language: the summaries, the tiers and the outcomes. */
export function presetText(lang: Lang): { summary: Record<Preset, string>; tiers: typeof tiers; outcome: typeof outcomeText } {
  return presetTexts[lang];
}

const presetTexts: Record<Lang, { summary: Record<Preset, string>; tiers: typeof tiers; outcome: typeof outcomeText }> = {
  en: { summary: presetSummary, tiers, outcome: outcomeText },
};

const strictest: Tier[] = ["high_risk", "outward", "write", "read"];

/**
 * tierOf places an op: explicit ops (no category allows them by itself) in their own tier, any other in the strictest of its
 * categories, which is the permission it gets. Without categories (an older gateway) it falls back on kind, risk and
 * critical.
 */
export function tierOf(op: Pick<Schemas["ConnectorOp"], "kind" | "risk" | "critical" | "explicit"> & { categories?: Schemas["ConnectorOp"]["categories"] }): Tier {
  if (op.explicit) return "explicit";
  if (op.categories?.length) return strictest.find((t) => (op.categories as string[]).includes(t)) ?? "high_risk";
  if (op.kind === "read") return "read";
  if (op.critical || op.risk >= 4) return "high_risk";
  return op.risk === 3 ? "outward" : "write";
}

/** opsByTier groups a connector's ops by tier, keeping their order. */
export function opsByTier(ops: Schemas["ConnectorOp"][]): Record<Tier, Schemas["ConnectorOp"][]> {
  const out: Record<Tier, Schemas["ConnectorOp"][]> = { read: [], write: [], outward: [], high_risk: [], explicit: [] };
  for (const o of ops) out[tierOf(o)].push(o);
  return out;
}
